//! Replay every prefix of a lossless exchange. A step is a carrier write
//! (bytes enqueued) or read (bytes taken), never a scheduler poll.
#[path = "common/basics.rs"]
mod basics;
#[path = "common/mp_net.rs"]
mod mp_net;

use mp_net::{A, B, MpNet};
use std::time::Duration;
use zmux::__private::frame::Dir;
use zmux::__private::session::{
    Config, PipeAuth, PipeId, PipeOptions, PipeWrite, Scheduler, State, StreamKey, TransmitBuf,
};
use zmux::{DeadTimeout, SessionError, VarInt};

const IDLE: Duration = Duration::from_secs(4);
const GRACE: Duration = Duration::from_secs(3);
const HANDSHAKE: Duration = Duration::from_secs(2);
const CODE: VarInt = VarInt::from_u32(42);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Eof,
    Reset,
    Half,
    Sink,
    Block,
    OneWay,
}
const FAULTS: [Fault; 6] = [
    Fault::Eof,
    Fault::Reset,
    Fault::Half,
    Fault::Sink,
    Fault::Block,
    Fault::OneWay,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    Traffic,
    Peer,
    Together,
    Abort,
    Join,
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Step {
    pipe: u64,
    from: usize,
    write: bool,
    len: usize,
    short: bool,
    transferring: bool,
}

#[derive(Debug, Clone, Copy)]
struct Cut {
    at: usize,
    prefix: usize,
    from: usize,
    fault: Fault,
    target: Option<u64>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Phase {
    #[default]
    Setup,
    Transfer,
    Removing,
    Closing,
}

#[derive(Default)]
struct Tape {
    phase: Phase,
    pending: Vec<(u64, usize, TransmitBuf)>,
    close_code: u32,
    original: Vec<u8>,
    unfinished: Option<StreamKey>,
    age: [Duration; 2],
    trace: Vec<Step>,
    budget: Option<zmux::MemoryBudget>,
    cut: Option<Cut>,
    hit: bool,
    short: bool,
}
type Net = MpNet<(), Tape>;

fn setup(script: Script, cut: Option<Cut>) -> Net {
    setup_with_linger(script, cut, None)
}

fn setup_with_linger(script: Script, cut: Option<Cut>, linger: Option<Duration>) -> Net {
    let mut cfg = basics::small_windows(Config::default());
    cfg.enable_datagrams = true;
    let budget = zmux::MemoryBudget::new(None);
    cfg.memory_budget = Some(budget.clone());
    cfg.timeouts.max_idle_timeout = Some(IDLE);
    cfg.timeouts.handshake_timeout = Some(HANDSHAKE);
    cfg.timeouts.join_timeout = HANDSHAKE;
    cfg.scheduling.liveness.keep_alive_period = None;
    cfg.scheduling.liveness.dead_timeout = DeadTimeout::Off;
    let h = cfg.test_hooks();
    h.linger_timeout = linger;
    h.grease_tp = Some((27, vec![1]));
    h.grease_tlv = zmux::__private::payload::grease_tlv_type(3).map(|id| (id, vec![2]));
    h.ping_seq_start = Some(55);
    h.probe_seed = Some(1);
    h.session_nonce = Some([7; 16]);
    h.unpaced = true;
    if matches!(script, Script::Join | Script::Resume) {
        cfg.multipath.steady_attachments = 2;
        cfg.multipath.pipe_auth = PipeAuth {
            psk: Some(zmux::JoinSecret::new([3; 32])),
            end_to_end: true,
            ..Default::default()
        };
        cfg.scheduling.scheduler = Scheduler::SpreadRoundRobin;
        cfg.scheduling.spread_chunk = 8192;
        cfg.scheduling.probation = None;
        cfg.scheduling.redundancy = zmux::Redundancy::Off;
        if script == Script::Resume {
            cfg.multipath.resume_timeout = Some(GRACE);
        }
    }
    let mut server = cfg.clone();
    server.test_hooks().locator = b"server".to_vec();
    server.test_hooks().session_nonce = Some([8; 16]);
    let mut n = Net::new(
        cfg,
        server,
        Tape {
            cut,
            close_code: if script == Script::Together { 0 } else { 42 },
            budget: Some(budget),
            short: true,
            ..Default::default()
        },
    );
    n.prove_writes = true;
    n
}

impl Net {
    // Hold delivery at the existing flow queues. Replies made inline by
    // the listener and Confirm writes go through these same queues.
    fn exchange(&mut self) -> bool {
        loop {
            let mut moved = false;
            let ids: Vec<_> = self.links.keys().copied().collect();
            for id in ids {
                for from in [A, B] {
                    // Permit one writer at a time, including during setup.
                    for (&p, l) in &mut self.links {
                        for w in [A, B] {
                            l.flows[w].takes = (p, w) == (id, from);
                        }
                    }
                    self.step(0);
                    while let Some((_, data)) = self.links.get_mut(&id).unwrap().flows[from]
                        .chunks
                        .pop_front()
                    {
                        moved = true;
                        self.links.get_mut(&id).unwrap().flows[from].queued -= data.len();
                        let step = Step {
                            pipe: id,
                            from,
                            write: true,
                            len: data.len(),
                            short: self.s.short,
                            transferring: self.s.phase == Phase::Transfer,
                        };
                        self.s.trace.push(step);
                        if self.checkpoint(id, Some(&data)) {
                            return false;
                        }
                        self.receive_batch(id, 1 - from, &data);
                        self.s.trace.push(Step {
                            write: false,
                            ..step
                        });
                        if self.checkpoint(id, None) {
                            return false;
                        }
                    }
                }
            }
            if !moved {
                return true;
            }
        }
    }

    fn receive_batch(&mut self, id: u64, to: usize, mut data: &[u8]) {
        use zmux::__private::frame::{Frame, Gates};
        use zmux::__private::record::{Event, RecordReader};
        self.feed(id, to, data);
        // During the close wait the sender can still reinject stream
        // data. A complete copy refreshes the receiver's idle timer.
        if !self.s.age[to].is_zero() {
            let mut reader = RecordReader::new(1 << 20);
            while let Ok(Some(ev)) = reader.read(&mut data, &Gates::ALL) {
                if matches!(ev, Event::Frame(Frame::Stream(_))) {
                    self.s.age[to] = Duration::ZERO;
                }
            }
        }
    }

    fn checkpoint(&mut self, id: u64, data: Option<&[u8]>) -> bool {
        let Some(c) = self.s.cut else { return false };
        if self.s.trace.len() != c.at {
            return false;
        }
        self.s.hit = true;
        for l in self.links.values_mut() {
            for f in &mut l.flows {
                f.takes = true;
            }
        }
        if c.prefix != 0 {
            let bytes = data.unwrap();
            assert_eq!(self.s.trace.last().unwrap().from, c.from);
            self.receive_batch(id, 1 - c.from, &bytes[..c.prefix]);
        }
        if let Some(bytes) = data
            && (c.target.is_some_and(|p| p != id)
                || matches!(c.fault, Fault::Half | Fault::OneWay)
                    && c.from != self.s.trace.last().unwrap().from)
        {
            self.receive_batch(id, 1 - self.s.trace.last().unwrap().from, bytes);
        }
        let ids: Vec<_> = self
            .links
            .keys()
            .copied()
            .filter(|&p| c.target.is_none_or(|target| target == p))
            .collect();
        for p in ids {
            if c.fault == Fault::Reset {
                self.fail(p);
                continue;
            }
            let link = self.links.get_mut(&p).unwrap();
            for w in [c.from, 1 - c.from] {
                if w != c.from && matches!(c.fault, Fault::Half | Fault::OneWay) {
                    continue;
                }
                let f = &mut link.flows[w];
                f.clear();
                f.blackhole = true;
                f.write_err_reported = true; // A network partition also masks errors from a later peer shutdown.
                match c.fault {
                    Fault::Eof | Fault::Half => {
                        f.fin = true;
                        f.takes = false;
                    }
                    Fault::Block => {
                        f.stalled = true;
                        f.takes = false;
                    }
                    _ => f.stalled = true,
                }
            }
        }
        self.settle(c);
        true
    }

    fn pump(&mut self) {
        for (&id, link) in &self.links {
            if !link.attached() {
                continue;
            }
            for w in [A, B] {
                let f = &link.flows[w];
                let pipe = PipeId::new(id);
                if f.takes
                    || !f.stalled
                    || !self.ends[w].wants_write(pipe)
                    || self
                        .s
                        .pending
                        .iter()
                        .any(|&(p, side, _)| (p, side) == (id, w))
                {
                    continue;
                }
                let mut batch = TransmitBuf::default();
                let _ = self.ends[w].poll_transmit(pipe, self.now, &mut batch);
                if !batch.is_empty() {
                    self.ends[w].pipe_write(
                        pipe,
                        PipeWrite::started(self.now, batch.len() as u64),
                        self.now,
                    );
                    self.s.pending.push((id, w, batch));
                }
            }
        }
        self.step(usize::MAX);
    }

    fn tick_at(&mut self, d: Duration) {
        let end = self.now + d;
        while let Some(next) = self
            .ends
            .iter()
            .filter_map(zmux::__private::session::SessionCore::poll_timeout)
            .filter(|&due| due > self.now && due < end)
            .min()
        {
            self.now = next;
            for e in &mut self.ends {
                e.handle_timeout(self.now);
            }
            self.pump();
        }
        self.now = end;
        for e in &mut self.ends {
            e.handle_timeout(self.now);
        }
        self.pump();
    }

    fn verify_stream(&mut self, dir: Dir, expected: &[u8]) {
        let mut incoming = None;
        let mut got = Vec::new();
        let mut ended = false;
        let deadline = self.now + IDLE;
        while !ended && self.alive() && self.now < deadline {
            self.advance(10);
            self.pump();
            if incoming.is_none() {
                incoming = self.ends[B].accept(dir).unwrap();
            }
            if let Some(k) = incoming
                && let Some((_, fin)) = self.ends[B].read_append(k, &mut got, usize::MAX).unwrap()
            {
                ended = fin;
            }
        }
        assert!(
            ended && self.alive(),
            "{dir:?} got {} of {}",
            got.len(),
            expected.len()
        );
        assert_eq!(got, expected);
    }

    fn settle(&mut self, c: Cut) {
        self.pump();
        if c.target.is_some()
            && self.alive()
            && (c.target != Some(0)
                || (self.s.phase != Phase::Removing
                    && (self.links.iter().any(|(&id, l)| id != 0 && l.attached())
                        || matches!(c.fault, Fault::Sink | Fault::Block | Fault::OneWay))))
            && self.s.phase != Phase::Closing
        {
            // Let the unaffected Join finish even when the bootstrap is lost.

            let original = std::mem::take(&mut self.s.original);
            if let Some(stream) = self.s.unfinished.take() {
                assert_eq!(self.ends[A].write(stream, &original[8192..]), Ok(8192));
                self.ends[A].finish(stream).unwrap();
            }
            if !original.is_empty() {
                self.verify_stream(Dir::Bidi, &original);
            }
            let key = self.ends[A].open(Dir::Uni).unwrap();
            assert_eq!(self.ends[A].write(key, b"survived"), Ok(8));
            self.ends[A].finish(key).unwrap();
            self.verify_stream(Dir::Uni, b"survived");
            for e in &mut self.ends {
                e.abort(CODE, b"", self.now);
            }
        }
        let before = self
            .ends
            .each_ref()
            .map(zmux::__private::session::SessionCore::state);
        let tick = Duration::from_nanos(1);
        let mut elapsed = Duration::ZERO;
        let mut resuspended = [false; 2];
        let silent = |i| {
            c.target.is_none()
                && (matches!(c.fault, Fault::Block | Fault::Sink)
                    || c.fault == Fault::OneWay && c.from != i)
        };
        for limit in [HANDSHAKE, GRACE, IDLE, HANDSHAKE + GRACE] {
            self.tick_at(limit.checked_sub(elapsed + tick).unwrap());
            for (i, e) in self.ends.iter().enumerate() {
                if resuspended[i] {
                    assert_eq!(e.state(), State::Suspended);
                    continue;
                }
                let expected = match before[i] {
                    State::Establishing => HANDSHAKE,
                    State::Suspended => GRACE,
                    State::Active | State::Draining => IDLE.saturating_sub(self.s.age[i]),
                    _ => continue,
                };
                if limit == expected && silent(i) {
                    assert_eq!(e.state(), before[i]);
                }
            }
            self.tick_at(tick);
            let receiver = 1 - c.from;
            if limit == HANDSHAKE
                && c.fault == Fault::OneWay
                && silent(receiver)
                && before == [State::Active; 2]
                && self.ends[c.from].state() == State::Suspended
                && self.ends[receiver].state() == State::Active
            {
                // The unproven Join expired. The next probe on the return
                // path encounters the closed carrier and starts a new grace.
                let delay = self.ends[receiver].poll_timeout().unwrap() - self.now;
                self.tick_at(delay.checked_sub(tick).unwrap());
                assert_eq!(self.ends[receiver].state(), State::Active);
                self.tick_at(tick);
                assert_eq!(self.ends[receiver].state(), State::Suspended);
                self.tick_at(GRACE.checked_sub(tick).unwrap());
                assert_eq!(self.ends[receiver].state(), State::Suspended);
                self.tick_at(tick);
                assert!(matches!(
                    self.ends[receiver].error(),
                    Some(SessionError::ResumeTimeout { .. })
                ));
                break;
            }
            for (i, e) in self.ends.iter().enumerate() {
                if silent(i) {
                    if limit == HANDSHAKE
                        && before[i] == State::Active
                        && e.state() == State::Suspended
                    {
                        resuspended[i] = true;
                    }
                    if resuspended[i] {
                        if limit == HANDSHAKE + GRACE {
                            assert!(matches!(
                                e.error(),
                                Some(SessionError::ResumeTimeout { .. })
                            ));
                        }
                        continue;
                    }
                    match before[i] {
                        State::Establishing if limit == HANDSHAKE => {
                            assert_eq!(e.error(), Some(&SessionError::HandshakeTimeout));
                        }
                        State::Suspended if limit == GRACE => assert!(matches!(
                            e.error(),
                            Some(SessionError::ResumeTimeout { .. })
                        )),
                        State::Active | State::Draining if limit + self.s.age[i] == IDLE => {
                            assert!(
                                matches!(e.error(), Some(SessionError::IdleTimeout { .. })),
                                "side {i} before {before:?} error {:?}",
                                e.error()
                            );
                        }
                        _ => {}
                    }
                }
            }
            elapsed = limit;
        }
        // Handoff, linger and the peer's read drain have separate origins.
        self.tick_at(IDLE + 2 * Duration::from_secs(2));
        self.released();
    }

    fn released(&mut self) {
        for e in &mut self.ends {
            assert_eq!(e.state(), State::Closed);
            assert!(
                matches!(
                    e.error(),
                    Some(
                        SessionError::PipesLost { .. }
                            | SessionError::IdleTimeout { .. }
                            | SessionError::HandshakeTimeout
                            | SessionError::ResumeTimeout { .. }
                            | SessionError::ApplicationClosed { .. }
                            | SessionError::TransportClosed {
                                remote: true,
                                code: zmux::TransportErrorCode::NO_VIABLE_PATH
                                    | zmux::TransportErrorCode::ZMUX_RESUME_TIMEOUT,
                                ..
                            }
                    )
                ),
                "{:?}",
                e.error()
            );
            if let Some(SessionError::ApplicationClosed { code, .. }) = e.error() {
                assert_eq!(*code, VarInt::from_u32(self.s.close_code));
            }
            assert!(e.open(Dir::Bidi).is_err());
            assert!(e.accept(Dir::Uni).is_err());
            assert!(e.poll_timeout().is_none());
            let stats = e.stats();
            assert_eq!(stats.streams.active, 0);
            assert_eq!(
                (
                    stats.send.bytes_unsent,
                    stats.receive.bytes_unread,
                    stats.send.bytes_retained
                ),
                (0, 0, 0)
            );
            let m = e.diagnostics().memory;
            assert_eq!((m.send_buffered, m.recv_buffered, m.retained), (0, 0, 0));
        }
    }

    fn traffic(&mut self) -> bool {
        let key = self.ends[A].open(Dir::Bidi).unwrap();
        let data = vec![7; 16385];
        assert_eq!(self.ends[A].write(key, &data), Ok(data.len()));
        self.ends[A].finish(key).unwrap();
        if !self.exchange() {
            return false;
        }
        let peer = self.ends[B].accept(Dir::Bidi).unwrap().unwrap();
        let mut got = Vec::new();
        while got.len() < data.len() {
            let (n, _) = self.ends[B]
                .read_append(peer, &mut got, data.len())
                .unwrap()
                .unwrap();
            assert_ne!(n, 0);
            if !self.exchange() {
                return false;
            }
        }
        assert_eq!(got, data);
        self.ends[B].write(peer, b"answer").unwrap();
        self.ends[B].finish(peer).unwrap();
        let uni = self.ends[B].open(Dir::Uni).unwrap();
        self.ends[B].write(uni, b"stop").unwrap();
        if !self.exchange() {
            return false;
        }
        let k = self.ends[A].accept(Dir::Uni).unwrap().unwrap();
        self.ends[A].stop(k, CODE).unwrap();
        let reset = self.ends[A].open(Dir::Uni).unwrap();
        self.ends[A].reset(reset, CODE).unwrap();
        self.ends[A]
            .try_send_datagram(
                bytes::Bytes::from_static(b"packet"),
                zmux::DatagramSendOptions::default(),
                true,
                self.now,
            )
            .unwrap();
        if !self.exchange() {
            return false;
        }
        assert_eq!(
            self.ends[B].recv_datagram(self.now).unwrap().unwrap(),
            &b"packet"[..]
        );
        self.ends[A].shutdown(CODE, b"", self.now);
        self.exchange()
    }

    fn run_script(&mut self, script: Script) {
        if self.checkpoint(0, None) || !self.exchange() {
            return;
        }
        self.s.short = false;
        match script {
            Script::Traffic => {
                if !self.traffic() {
                    return;
                }
            }
            Script::Join | Script::Resume => {
                if script == Script::Resume {
                    self.fail(0);
                }
                let id = self.add_pipe(&PipeOptions::default()).unwrap();
                self.s.short = true;
                if !self.exchange() {
                    return;
                }
                assert!(self.links[&id].attached());
                self.s.short = false;
                let k = self.ends[A].open(Dir::Bidi).unwrap();
                self.s.phase = Phase::Transfer;
                self.s.original = (0..16384u32)
                    .map(|x| (x.wrapping_mul(17_436_791) >> 24) as u8)
                    .collect();
                self.s.unfinished = Some(k);
                for offset in [0, 8192] {
                    if offset > 0 && script == Script::Join {
                        self.ends[A]
                            .update_pipe(
                                PipeId::new(0),
                                &zmux::PipeUpdate {
                                    send_standby: zmux::Change::Set(true),
                                    ..Default::default()
                                },
                            )
                            .unwrap();
                    }
                    assert_eq!(
                        self.ends[A].write(k, &self.s.original[offset..offset + 8192]),
                        Ok(8192)
                    );
                    if offset > 0 {
                        self.ends[A].finish(k).unwrap();
                        self.s.unfinished = None;
                    }
                    if !self.exchange() {
                        return;
                    }
                }
                self.s.phase = Phase::Setup;
                if script == Script::Join {
                    self.s.phase = Phase::Removing;
                    self.ends[A]
                        .remove_pipe(PipeId::new(id), true, self.now)
                        .unwrap();
                    if !self.exchange() {
                        return;
                    }
                }
            }
            Script::Peer => {
                let key = self.ends[B].open(Dir::Uni).unwrap();
                self.ends[B].write(key, b"offer").unwrap();
                self.ends[B].finish(key).unwrap();
                if !self.exchange() {
                    return;
                }
            }
            _ => {}
        }
        self.s.short = true;
        self.s.phase = Phase::Closing;
        match script {
            Script::Abort => self.ends[A].abort(CODE, b"", self.now),
            Script::Peer => self.ends[B].close(CODE, b"", self.now),
            Script::Together => {
                for e in &mut self.ends {
                    e.close(VarInt::from_u32(0), b"", self.now);
                }
            }
            _ => self.ends[A].close(CODE, b"", self.now),
        }
        if !self.exchange() {
            return;
        }
        if script == Script::Peer {
            let k = self.ends[A].accept(Dir::Uni).unwrap().unwrap();
            let mut got = Vec::new();
            assert_eq!(
                self.ends[A].read_append(k, &mut got, 5),
                Ok(Some((5, true)))
            );
            assert_eq!(got, b"offer");
        }
        for _ in 0..4 {
            self.advance(2000);
            for age in &mut self.s.age {
                *age += Duration::from_secs(2);
            }
            if !self.exchange() {
                return;
            }
        }
        self.released();
    }
}

#[test]
fn every_carrier_step() {
    for script in [
        Script::Traffic,
        Script::Peer,
        Script::Together,
        Script::Abort,
        Script::Join,
        Script::Resume,
    ] {
        let mut clean = setup(script, None);
        clean.run_script(script);
        let steps = &clean.s.trace;
        if script == Script::Join {
            for bootstrap in [true, false] {
                // Each pipe takes its part of the transfer.
                let part: usize = steps
                    .iter()
                    .filter(|s| {
                        s.transferring && s.write && s.from == A && (s.pipe == 0) == bootstrap
                    })
                    .map(|s| s.len)
                    .sum();
                assert!(part >= 8192, "{steps:?}");
            }
        }
        let joined = steps.iter().find(|s| s.pipe != 0).map(|s| s.pipe);
        let first_join = steps.iter().position(|s| s.pipe != 0).map(|i| i + 1);
        let mut count = 0;
        for at in 0..=steps.len() {
            let step = at.checked_sub(1).map(|i| steps[i]);
            for from in [A, B] {
                let bytes = step
                    .filter(|s| s.write && s.from == from)
                    .map_or(1, |s| if s.short { s.len } else { s.len.min(2) });
                for prefix in 0..bytes {
                    for fault in FAULTS {
                        for target in [None, Some(0), joined].into_iter().take(
                            if script == Script::Join && first_join.is_some_and(|i| at >= i) {
                                3
                            } else {
                                1
                            },
                        ) {
                            if prefix > 0 && target.is_some_and(|p| p != step.unwrap().pipe) {
                                continue;
                            }
                            let cut = Cut {
                                at,
                                prefix,
                                from,
                                fault,
                                target,
                            };
                            let result = std::panic::catch_unwind(|| {
                                let mut replay = setup(script, Some(cut));
                                replay.run_script(script);
                                assert!(replay.s.hit);
                                assert_eq!(replay.s.trace, steps[..at]);
                                let budget = replay.s.budget.take().unwrap();
                                drop(replay);
                                assert_eq!(budget.used(), 0);
                            });
                            assert!(result.is_ok(), "Rust {script:?} {cut:?}");
                            count += 1;
                        }
                    }
                }
            }
        }
        eprintln!("Rust {script:?} steps={} cuts={count}", steps.len());
    }
}

#[test]
fn mixed_close_handoff() {
    use zmux::__private::session::CoreEvent;
    for queued in [false, true] {
        let what = format!("Rust Join step=close pipe=1 direction=out block queued={queued}");
        let mut n = setup_with_linger(Script::Join, None, Some(Duration::from_secs(2)));
        assert!(n.exchange());
        let id = n.add_pipe(&PipeOptions::default()).unwrap();
        assert!(n.exchange());
        let s = &mut n.ends[A];
        s.abort(CODE, b"", n.now);
        let mut out = TransmitBuf::default();
        let _ = s.poll_transmit(PipeId::new(0), n.now, &mut out);
        let len = out.stream_len();
        assert_ne!(len, 0, "{what}");
        s.transmit_progress(PipeId::new(0).into(), &mut out, len, true, n.now);
        s.pipe_written(PipeId::new(0), len, n.now);
        if queued {
            let _ = s.poll_transmit(PipeId::new(id), n.now, &mut out);
            assert!(!out.is_empty(), "{what}");
        }
        let due = n.now + Duration::from_secs(1);
        let tick = Duration::from_nanos(1);
        s.handle_timeout(due.checked_sub(tick).unwrap());
        assert!(!s.close_handed_off(), "{what}");
        s.handle_timeout(due);
        assert_eq!(s.state(), State::Closing, "{what}");
        assert!(s.close_handed_off(), "{what}");
        let mut aborted = 0;
        while let Some(e) = s.poll_event() {
            if let CoreEvent::ClosePipe {
                pipe, abort: true, ..
            } = e
            {
                assert_eq!(pipe, PipeId::new(id), "{what}");
                aborted += 1;
            }
        }
        assert_eq!(aborted, 2, "{what}");
        let end = due + Duration::from_secs(2);
        s.handle_timeout(end.checked_sub(tick).unwrap());
        assert_eq!(s.state(), State::Closing, "{what}");
        s.handle_timeout(end);
        assert_eq!(s.state(), State::Closed, "{what}");
        assert!(s.poll_timeout().is_none(), "{what}");
    }
}
