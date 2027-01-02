//! Datagram feedback is evidence of arrival. Its dispatch ledger and arrival
//! history have independent bounds and never change reliable pipe positions.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::proto::frame::{DatagramAck, DatagramChannelKind, Frame, MAX_DATAGRAM_ACK_SIZE};
use crate::proto::memory::{Ledger, Reservation};
use crate::proto::varint;
use crate::util::Reclaim;

use super::output::Records;
use super::reading::{Reading, after};
use super::{DatagramFeedback, PipeError, PipeId, SessionCore};

const TUPLE_INTERVAL: Duration = Duration::from_millis(25);
const RATE_WINDOW: Duration = Duration::from_secs(1);
const OBSERVATION_WINDOW: Duration = Duration::from_secs(10);
/// Decided dispatches stay this many at a time, so that a quiet path still
/// has evidence to show.
const HISTORY: usize = 1024;
/// The bytes of ranges after which a report ends, with room for its header
/// and one more range. A report with more of them may omit older arrivals.
const REPORT_ROOM: usize = MAX_DATAGRAM_ACK_SIZE - 64;
/// The most ranges one report can carry.
const REPORT_RANGES: usize = REPORT_ROOM / 2 + 2;
const ADAPTIVE_LATCH: Duration = Duration::from_millis(100);
type Path = (u64, DatagramChannelKind);

#[derive(Debug)]
pub(super) struct AdaptivePair {
    original: Path,
    alternate: Path,
    revisions: (u64, u64),
    urgent: bool,
}

impl AdaptivePair {
    pub(super) fn channel(&self) -> DatagramChannelKind {
        self.alternate.1
    }
}

/// Authoritative finalized outcomes of original datagrams on one outbound path.
/// Report only attributable final outcomes, excluding copies and unresolved attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramLossSample {
    /// Local monotonic observation time.
    pub observed_at: Instant,
    /// Positive source generation scoped to this pipe and representation,
    /// the one `set_datagram_source_generation` installs. A strictly higher
    /// generation replaces the source; with zero finalized attempts it only
    /// announces it, and announcing the first source keeps the evidence.
    pub source_generation: u64,
    /// Original attempts for which the provider knows the final outcome.
    pub finalized: u64,
    /// Finalized attempts known to be lost.
    pub lost: u64,
}

/// The engine replaced the path identity since this source was registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatagramLossSourceExpired {
    /// The expired source generation. A replacement must use a higher value.
    pub source_generation: u64,
}

impl std::fmt::Display for DatagramLossSourceExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "datagram loss source generation {} expired; use a higher generation",
            self.source_generation
        )
    }
}

impl std::error::Error for DatagramLossSourceExpired {}

#[derive(Clone, Copy, Debug)]
struct Report {
    at: Instant,
    delay: Option<Duration>,
}

/// A report that overtook the carrier's outcome.
#[derive(Clone, Copy, Debug)]
struct Early {
    /// Microseconds from the dispatch to the report.
    after: u32,
    /// The reported delay in microseconds.
    delay: Option<u32>,
}

impl Early {
    fn new(dispatched: Instant, report: Report) -> Self {
        // A longer wait or delay than the observation window tells nothing.
        let micros = |d: Duration| u32::try_from(d.as_micros()).unwrap_or(u32::MAX);
        Self {
            after: micros(report.at.saturating_duration_since(dispatched)),
            delay: report.delay.map(micros),
        }
    }

    fn report(self, dispatched: Instant) -> Report {
        Report {
            at: dispatched + Duration::from_micros(self.after.into()),
            delay: self.delay.map(|d| Duration::from_micros(d.into())),
        }
    }
}

#[derive(Debug)]
enum DispatchState {
    Pending(Option<Early>),
    Refused,
    Awaiting,
    Arrived,
}

#[derive(Debug)]
struct Dispatch {
    sequence: u64,
    at: Instant,
    /// The low bits of the path's generation.
    generation: u32,
    state: DispatchState,
}

/// A queue of evidence that the memory budget funds as it grows.
#[derive(Debug)]
struct History<T> {
    items: VecDeque<T>,
    space: Option<Reservation>,
}

impl<T> Default for History<T> {
    fn default() -> Self {
        Self {
            items: VecDeque::new(),
            space: None,
        }
    }
}

impl<T> History<T> {
    /// Makes room for one more entry unless the budget refuses it.
    fn room(&mut self, budget: Option<&Arc<Ledger>>) -> bool {
        let Self { items, space } = self;
        items.len() < items.capacity()
            || budget.is_none_or(|budget| {
                budget.grow_observations::<T>(space, items.capacity(), |n| items.reserve_exact(n))
            })
    }

    /// Returns the space that the remaining entries no longer need.
    fn settle(&mut self) {
        if self.items.is_empty() {
            *self = Self::default();
            return;
        }
        self.items.reclaim();
        if let Some(space) = &mut self.space {
            let bytes = (self.items.capacity() * size_of::<T>()) as u64;
            if bytes < space.bytes() {
                space.resize(bytes);
            }
        }
    }
}

/// Dispatches that left the history, in about half an observation window.
#[derive(Clone, Copy, Debug)]
struct Retired {
    since: Instant,
    arrived: u64,
    unconfirmed: u64,
}

/// How long a path may take to report on a dispatch.
#[derive(Clone, Copy)]
struct ReportTime {
    rtt: Duration,
    spacing: Duration,
}

#[derive(Debug)]
struct Timing {
    rtt: i64,
    variation: i64,
    recent: [Option<Instant>; 3],
    since: Instant,
    samples: u64,
}

impl Timing {
    fn at(&self) -> Instant {
        self.recent[2].expect("at least one timing sample")
    }

    fn evidence(&self, now: Instant) -> Option<(Instant, i64)> {
        fresh(self.recent[0]?, now).then_some((self.since, self.rtt + 4 * self.variation))
    }

    fn update(&mut self, sample: i64, at: Instant) {
        if self.evidence(at).is_none() {
            self.since = at;
        }
        let gap = at.duration_since(self.at()).max(TUPLE_INTERVAL);
        let adjust = |delta: i64, window: Duration| {
            let span = i64::try_from(gap.min(window).as_micros()).unwrap();
            delta * span / i64::try_from(window.as_micros()).unwrap()
        };
        self.variation += adjust(
            (self.rtt - sample).abs() - self.variation,
            4 * TUPLE_INTERVAL,
        );
        self.rtt += adjust(sample - self.rtt, 8 * TUPLE_INTERVAL);
        self.recent.rotate_left(1);
        self.recent[2] = Some(at);
        self.samples = self.samples.saturating_add(1);
    }
}

fn fresh(at: Instant, now: Instant) -> bool {
    now >= at && now.duration_since(at) < OBSERVATION_WINDOW
}

#[derive(Debug)]
struct Loss {
    observed_at: Instant,
    finalized: u64,
    lost: u64,
    since: Instant,
    alternative_since: Instant,
}

/// The provider source of one outbound path's evidence. Generation 0 is no
/// source yet; `expired` marks a generation whose path identity the engine
/// replaced.
#[derive(Clone, Copy, Debug, Default)]
struct Source {
    generation: u64,
    expired: bool,
}

impl Loss {
    fn evidence(&self, now: Instant) -> Option<&Self> {
        (self.finalized >= 32 && fresh(self.observed_at, now)).then_some(self)
    }

    fn qualifies_as_alternative(&self, now: Instant) -> bool {
        self.evidence(now).is_some() && self.compare(2).is_le()
    }

    fn compare(&self, percent: u8) -> std::cmp::Ordering {
        (u128::from(self.lost) * 100).cmp(&(u128::from(self.finalized) * u128::from(percent)))
    }
}

#[derive(Default, Debug)]
struct Impairments {
    loss: Option<Instant>,
    timing: Option<Instant>,
}

fn latch(
    entry: Option<Instant>,
    now: Instant,
    since: Instant,
    above_entry: bool,
    above_retention: bool,
) -> Option<Instant> {
    if let Some(entry) = entry.filter(|&entry| entry >= since)
        && (now.duration_since(entry) < ADAPTIVE_LATCH || above_retention)
    {
        return Some(entry);
    }
    above_entry.then_some(now)
}

/// The dispatches of one path and channel in sequence order. The history
/// covers everything a report can still confirm. Older ones remain as counts.
#[derive(Debug, Default)]
struct Dispatches {
    recent: History<Dispatch>,
    /// The older and the newer counts.
    retired: [Option<Retired>; 2],
    /// Since when nothing was lost from the evidence.
    gap: Option<Instant>,
    /// One past the highest sequence reported on.
    covered: u64,
    timing: Option<Timing>,
    source: Source,
    loss: Option<Loss>,
    revision: u64,
}

impl Dispatches {
    fn forget(&mut self) {
        self.recent = History::default();
        self.retired = [None; 2];
        self.gap = None;
    }

    /// Adds a dispatch in sequence order. A copy can follow a newer original.
    fn push(
        &mut self,
        dispatch: Dispatch,
        now: Instant,
        path: ReportTime,
        budget: Option<&Arc<Ledger>>,
    ) {
        if self.recent.items.len() > HISTORY {
            self.retire(now, path, HISTORY);
        }
        let recent = &self.recent.items;
        let mut index = recent.len();
        if recent
            .back()
            .is_some_and(|last| last.sequence >= dispatch.sequence)
        {
            index = match recent.binary_search_by_key(&dispatch.sequence, |d| d.sequence) {
                Ok(_) => return,
                Err(index) => index,
            };
        }
        if !self.recent.room(budget) {
            // The oldest entries make room. What they held can no longer be
            // told from a loss.
            self.gap = Some(now);
            let drop = self.recent.items.len().div_ceil(4);
            if drop == 0 {
                return;
            }
            self.recent.items.drain(..drop);
            index = index.saturating_sub(drop);
        }
        self.recent.items.insert(index, dispatch);
    }

    /// Moves the oldest entries to the counts once a report cannot change
    /// them: they are settled, or older than a report takes. The newest
    /// `keep` stay.
    fn retire(&mut self, now: Instant, path: ReportTime, keep: usize) {
        let mut cutoff = None;
        let mut gone = 0;
        let excess = self.recent.items.len().saturating_sub(keep);
        for dispatch in self.recent.items.iter().take(excess) {
            let arrived = match dispatch.state {
                DispatchState::Pending(_) => break,
                DispatchState::Refused => {
                    gone += 1;
                    continue;
                }
                DispatchState::Arrived => true,
                DispatchState::Awaiting => false,
            };
            let wait = || Self::confirmation(self.timing.as_ref(), now, path);
            if !arrived && dispatch.at + *cutoff.get_or_insert_with(wait) > now {
                break;
            }
            gone += 1;
            let [older, newer] = &mut self.retired;
            if newer.is_none_or(|n| dispatch.at >= n.since + OBSERVATION_WINDOW / 2) {
                *older = newer.replace(Retired {
                    since: dispatch.at,
                    arrived: 0,
                    unconfirmed: 0,
                });
            }
            let counts = newer.as_mut().expect("counts since this dispatch");
            if arrived {
                counts.arrived += 1;
            } else {
                counts.unconfirmed += 1;
            }
        }
        if gone != 0 {
            self.recent.items.drain(..gone);
            self.recent.settle();
        }
    }

    /// Gives up what reports can no longer change. Returns when the rest is
    /// decided.
    fn trim(&mut self, now: Instant, path: ReportTime) -> Option<Instant> {
        self.retire(now, path, 0);
        let wait = Self::confirmation(self.timing.as_ref(), now, path);
        // Past that time the carrier's own outcome is missing.
        let at = self.recent.items.back()?.at + wait;
        Some(if at > now { at } else { now + wait })
    }

    /// One round trip, the wait for a turn under the limit of reports per
    /// second, and the spacing.
    fn confirmation(timing: Option<&Timing>, now: Instant, path: ReportTime) -> Duration {
        let measured = timing
            .filter(|t| fresh(t.at(), now))
            .map_or(Duration::ZERO, |t| {
                Duration::from_micros((t.rtt + 4 * t.variation).cast_unsigned())
            });
        (path.rtt.max(measured) + RATE_WINDOW + path.spacing).min(OBSERVATION_WINDOW)
    }

    fn observe(
        dispatch: &mut Dispatch,
        timing: &mut Option<Timing>,
        report: Report,
        generation: u32,
        now: Instant,
    ) {
        // An acknowledgement stamped before the dispatch still counts as arrival, but times nothing.
        let elapsed = report.at.checked_duration_since(dispatch.at);
        if elapsed.is_some_and(|elapsed| elapsed >= OBSERVATION_WINDOW) {
            return;
        }
        match &mut dispatch.state {
            DispatchState::Pending(early) => {
                early.get_or_insert(Early::new(dispatch.at, report));
                return;
            }
            DispatchState::Awaiting => dispatch.state = DispatchState::Arrived,
            DispatchState::Refused | DispatchState::Arrived => return,
        }
        if dispatch.generation != generation || !fresh(report.at, now) {
            return;
        }
        let Some(sample) = elapsed
            .zip(report.delay)
            .and_then(|(elapsed, delay)| elapsed.checked_sub(delay))
            .and_then(|rtt| i64::try_from(rtt.as_micros()).ok())
        else {
            return;
        };
        if let Some(prior) = timing.as_mut() {
            if report.at < prior.at() {
                return;
            }
            if fresh(prior.at(), report.at) {
                prior.update(sample, report.at);
                return;
            }
        }
        *timing = Some(Timing {
            rtt: sample,
            variation: sample / 2,
            recent: [None, None, Some(report.at)],
            since: report.at,
            samples: 1,
        });
    }
}

/// Consecutive arrived sequences. The time is the arrival of the highest.
#[derive(Debug)]
struct Run {
    low: u64,
    high: u64,
    at: Instant,
}

/// What a report can carry: runs in sequence order, at most twice the number
/// that fits, each for one observation window.
#[derive(Debug, Default)]
struct Arrivals {
    runs: History<Run>,
    dirty: bool,
    /// The pipe ended: no more arrive.
    ended: bool,
}

impl Arrivals {
    fn record(&mut self, sequence: u64, now: Instant, budget: Option<&Arc<Ledger>>) {
        let runs = &mut self.runs.items;
        // The first run that ends at or above the sequence.
        let i = if runs.back().is_none_or(|run| run.high < sequence) {
            runs.len()
        } else {
            runs.partition_point(|run| run.high < sequence)
        };
        let above = match runs.get_mut(i) {
            Some(run) if run.low <= sequence => {
                if run.high == sequence {
                    run.at = now;
                }
                return;
            }
            run => run.is_some_and(|run| run.low == sequence + 1),
        };
        let below = i
            .checked_sub(1)
            .filter(|&below| runs[below].high + 1 == sequence);
        match (below, above) {
            (Some(below), true) => {
                runs[i].low = runs[below].low;
                runs.remove(below);
            }
            (Some(below), false) => {
                runs[below].high = sequence;
                runs[below].at = now;
            }
            (None, true) => runs[i].low = sequence,
            (None, false) => {
                // The next report would not reach the oldest runs.
                let drop = if runs.len() >= 2 * REPORT_RANGES {
                    REPORT_RANGES
                } else if self.runs.room(budget) {
                    0
                } else if self.runs.items.is_empty() {
                    return;
                } else {
                    self.runs.items.len().div_ceil(2)
                };
                self.runs.items.drain(..drop);
                let run = Run {
                    low: sequence,
                    high: sequence,
                    at: now,
                };
                self.runs.items.insert(i.saturating_sub(drop), run);
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Feedback {
    arrivals: BTreeMap<Path, Arrivals>,
    sent_at: VecDeque<Instant>,
    tuple_sent: BTreeMap<Path, Instant>,
    dispatched: BTreeMap<Path, Dispatches>,
    impairments: BTreeMap<Path, (Path, Impairments)>,
}

impl Feedback {
    fn clear_pairings(&mut self, path: Path) {
        self.impairments
            .retain(|&a, (b, _)| a != path && *b != path);
    }

    fn reset_evidence(&mut self, path: Path, source: Source) {
        let dispatches = self.dispatched.entry(path).or_default();
        dispatches.revision += 1;
        dispatches.timing = None;
        dispatches.loss = None;
        dispatches.source = source;
        self.clear_pairings(path);
    }

    /// The engine replaced the identity of `path`: its registered source
    /// generation expires.
    fn reset_outbound(&mut self, path: Path) {
        self.dispatched.entry(path).or_default().forget();
        self.expire_source(path);
    }

    fn expire_source(&mut self, path: Path) {
        let generation = self.source(path).generation;
        self.reset_evidence(
            path,
            Source {
                generation,
                expired: generation != 0,
            },
        );
    }

    fn source(&self, path: Path) -> Source {
        self.dispatched
            .get(&path)
            .map(|d| d.source)
            .unwrap_or_default()
    }

    fn set_source_generation(&mut self, path: Path, generation: u64) -> bool {
        if generation <= self.source(path).generation {
            return false;
        }
        self.dispatched.entry(path).or_default().forget();
        self.reset_evidence(
            path,
            Source {
                generation,
                expired: false,
            },
        );
        true
    }

    fn report_loss(
        &mut self,
        path: Path,
        sample: DatagramLossSample,
        now: Instant,
    ) -> Result<bool, DatagramLossSourceExpired> {
        let generation = sample.source_generation;
        let source = self.source(path);
        if source.expired && generation == source.generation {
            return Err(DatagramLossSourceExpired {
                source_generation: generation,
            });
        }
        if generation == 0
            || generation < source.generation
            || sample.lost > sample.finalized
            || !fresh(sample.observed_at, now)
        {
            return Ok(false);
        }
        if generation > source.generation {
            // Announcing the first source keeps the evidence gathered without one.
            if source.generation == 0 && sample.finalized == 0 {
                self.dispatched.entry(path).or_default().source.generation = generation;
            } else {
                self.set_source_generation(path, generation);
            }
            if sample.finalized == 0 {
                return Ok(true);
            }
        }
        let dispatches = self.dispatched.entry(path).or_default();
        let prior = dispatches.loss.as_ref();
        let at = sample.observed_at;
        if prior.is_some_and(|loss| at <= loss.observed_at) {
            return Ok(false);
        }
        dispatches.loss = Some(Loss {
            observed_at: at,
            finalized: sample.finalized,
            lost: sample.lost,
            since: prior.and_then(|p| p.evidence(at)).map_or(at, |p| p.since),
            alternative_since: prior
                .filter(|p| p.qualifies_as_alternative(at))
                .map_or(at, |p| p.alternative_since),
        });
        Ok(true)
    }

    fn revisions(&self, original: Path, alternate: Path) -> (u64, u64) {
        let revision = |path| self.dispatched.get(&path).map_or(0, |d| d.revision);
        (revision(original), revision(alternate))
    }

    fn try_pair(&mut self, primary: Path, alternate: Path, now: Instant) -> bool {
        let impairments = self.evaluate(primary, alternate, now);
        if impairments.loss.is_some() || impairments.timing.is_some() {
            self.impairments.insert(primary, (alternate, impairments));
            true
        } else {
            // A failed comparison only invalidates its own prior entry.
            if self
                .impairments
                .get(&primary)
                .is_some_and(|(path, _)| *path == alternate)
            {
                self.impairments.remove(&primary);
            }
            false
        }
    }

    fn evaluate(&self, primary: Path, alternate: Path, now: Instant) -> Impairments {
        let Some(a) = self.dispatched.get(&primary) else {
            return Impairments::default();
        };
        let Some(b) = self.dispatched.get(&alternate) else {
            return Impairments::default();
        };
        let prior = self
            .impairments
            .get(&primary)
            .filter(|(path, _)| *path == alternate)
            .map(|(_, impairments)| impairments);
        let loss = match (a.loss.as_ref(), b.loss.as_ref()) {
            (Some(a), Some(b)) if a.evidence(now).is_some() && b.qualifies_as_alternative(now) => {
                latch(
                    prior.and_then(|p| p.loss),
                    now,
                    a.since.max(b.alternative_since),
                    a.compare(5).is_ge(),
                    a.compare(2).is_gt(),
                )
            }
            _ => None,
        };
        let timing = a
            .timing
            .as_ref()
            .and_then(|a| a.evidence(now))
            .zip(b.timing.as_ref().and_then(|b| b.evidence(now)))
            .and_then(|((a_since, a), (b_since, b))| {
                latch(
                    prior.and_then(|p| p.timing),
                    now,
                    a_since.max(b_since),
                    2 * a > 3 * b,
                    4 * a > 5 * b,
                )
            });
        Impairments { loss, timing }
    }

    fn prune(&mut self, now: Instant) {
        while self
            .sent_at
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW)
        {
            self.sent_at.pop_front();
        }
    }
}

impl SessionCore {
    fn datagram_feedback_mut(&mut self) -> &mut Feedback {
        self.dgram_mut().feedback.get_or_insert_with(Box::default)
    }

    pub(super) fn note_datagram_arrival(
        &mut self,
        pipe: u64,
        channel: DatagramChannelKind,
        sequence: u64,
    ) {
        let now = self.now;
        let d = self.dgram_mut();
        let arrivals = d
            .feedback
            .get_or_insert_with(Box::default)
            .arrivals
            .entry((pipe, channel))
            .or_default();
        arrivals.record(sequence, now, d.send.ledger.as_ref());
        arrivals.dirty = true;
        arrivals.ended = false;
    }

    pub(super) fn note_datagram_dispatch(&mut self, path: Path, sequence: u64) {
        let now = self.now;
        let time = self.datagram_report_time(path.0);
        let pressure = self.streams.memory_pressure();
        let state = if path.1 == DatagramChannelKind::Native {
            DispatchState::Pending(None)
        } else {
            DispatchState::Awaiting
        };
        let dispatch = Dispatch {
            sequence,
            at: now,
            generation: self.path_generation(path.0),
            state,
        };
        let d = self.dgram_mut();
        let history = d.feedback.get_or_insert_with(Box::default);
        let dispatches = history.dispatched.entry(path).or_default();
        dispatches.push(dispatch, now, time, d.send.ledger.as_ref());
        if pressure && d.trim_at.is_none() {
            d.trim_at = Some(now + Dispatches::confirmation(dispatches.timing.as_ref(), now, time));
        }
    }

    /// The low bits of the path's generation, which a dispatch remembers.
    fn path_generation(&self, pipe: u64) -> u32 {
        self.att(pipe).map_or(0, |a| {
            let low = a.path_generation() & u64::from(u32::MAX);
            u32::try_from(low).expect("32 bits")
        })
    }

    fn datagram_report_time(&self, pipe: u64) -> ReportTime {
        ReportTime {
            rtt: self
                .rtt_of(self.out_ref(pipe))
                .unwrap_or_else(|| self.rtt_or_default()),
            spacing: self.datagram_ack_interval(pipe),
        }
    }

    /// Under memory pressure, gives up the evidence that reports can no longer
    /// change and the window width that recent arrivals no longer justify.
    /// What is undecided stays until its time has passed, so nothing turns
    /// into a gap: while the pressure lasts, a timer comes back for it.
    pub(super) fn trim_datagram_state(&mut self) {
        let now = self.now;
        let pressure = self.streams.memory_pressure();
        let Some(d) = self.dgram.as_deref_mut() else {
            return;
        };
        d.trim_at = None;
        if !pressure {
            return;
        }
        let mut next = d
            .window
            .as_mut()
            .and_then(|window| window.trim(now, d.send.ledger.as_ref()));
        if let Some(mut history) = d.feedback.take() {
            for (&(pipe, _), dispatches) in &mut history.dispatched {
                let decided = dispatches.trim(now, self.datagram_report_time(pipe));
                next = next.into_iter().chain(decided).min();
            }
            self.dgram_mut().feedback = Some(history);
        }
        self.dgram_mut().trim_at = next;
    }

    pub(super) fn settle_native_dispatch(&mut self, pipe: PipeId, sequence: u64, accepted: bool) {
        let generation = self.path_generation(pipe.0);
        let Some(h) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
            .and_then(|h| h.dispatched.get_mut(&(pipe.0, DatagramChannelKind::Native)))
        else {
            return;
        };
        let recent = &mut h.recent.items;
        if let Ok(index) = recent.binary_search_by_key(&sequence, |d| d.sequence)
            && let Some(dispatch) = recent.get_mut(index)
            && let DispatchState::Pending(early) = dispatch.state
        {
            dispatch.state = if accepted {
                DispatchState::Awaiting
            } else {
                DispatchState::Refused
            };
            if let Some(early) = early {
                let report = early.report(dispatch.at);
                Dispatches::observe(dispatch, &mut h.timing, report, generation, self.now);
            }
        }
    }

    pub(super) fn on_datagram_ack(&mut self, ack: DatagramAck<'_>) {
        let generation = self.path_generation(ack.pipe);
        let now = self.now;
        let Some(h) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
            .and_then(|h| h.dispatched.get_mut(&(ack.pipe, ack.channel)))
        else {
            return;
        };
        // Both histories are ordered. A large range still costs one visit per
        // tracked dispatch rather than one per sequence value.
        let mut ranges = ack.ranges().peekable();
        let largest = ranges.peek().expect("first ACK range").1;
        let recent = &mut h.recent.items;
        let end = recent.partition_point(|d| d.sequence <= largest);
        for dispatch in recent.range_mut(..end).rev() {
            while ranges
                .next_if(|&(start, _)| start > dispatch.sequence)
                .is_some()
            {}
            let Some(&(_, end)) = ranges.peek() else {
                break;
            };
            if dispatch.sequence <= end {
                let delay =
                    (dispatch.sequence == largest).then(|| Duration::from_micros(ack.delay_micros));
                Dispatches::observe(
                    dispatch,
                    &mut h.timing,
                    Report { at: now, delay },
                    generation,
                    now,
                );
            }
        }
        // A full report may omit older arrivals. Only the dispatches above
        // every earlier report then remain without any.
        if ack.pairs_len() > REPORT_ROOM
            && let Some((floor, _)) = ack.ranges().last()
            && let missed = recent.partition_point(|d| d.sequence < h.covered)
            && recent.get(missed).is_some_and(|d| d.sequence < floor)
        {
            h.gap = Some(now);
        }
        h.covered = h.covered.max(largest + 1);
    }

    /// What the peer reported about the datagrams sent on `pipe` over
    /// `channel`. Their times hold for `life`.
    pub(super) fn datagram_feedback_at(
        &self,
        pipe: PipeId,
        channel: DatagramChannelKind,
        now: Instant,
        life: Duration,
    ) -> Option<DatagramFeedback> {
        let now = now.max(self.now);
        let h = self
            .dgram()
            .feedback
            .as_ref()?
            .dispatched
            .get(&(pipe.0, channel))?;
        let recent = |at: Instant| now.saturating_duration_since(at) < OBSERVATION_WINDOW;
        let mut quality = DatagramFeedback {
            incomplete: h.gap.is_some_and(recent),
            ..DatagramFeedback::default()
        };
        for counts in h.retired.iter().flatten().filter(|r| recent(r.since)) {
            quality.tracking += counts.arrived + counts.unconfirmed;
            quality.arrived += counts.arrived;
            quality.awaiting += counts.unconfirmed;
        }
        for dispatch in &h.recent.items {
            if matches!(
                dispatch.state,
                DispatchState::Pending(_) | DispatchState::Refused
            ) {
                continue;
            }
            quality.tracking += 1;
            if !recent(dispatch.at) {
                quality.expired += 1;
            } else if matches!(dispatch.state, DispatchState::Arrived) {
                quality.arrived += 1;
            } else {
                quality.awaiting += 1;
            }
        }
        if let Some(timing) = &h.timing {
            let reading = |us: i64| {
                let (value, at) = (Duration::from_micros(us.cast_unsigned()), timing.at());
                Reading::new(value, at, after(at, life), Duration::ZERO, now)
            };
            quality.samples = timing.samples;
            quality.round_trip = reading(timing.rtt);
            quality.variation = reading(timing.variation);
        }
        (quality.tracking > 0 || quality.incomplete).then_some(quality)
    }

    /// Records a dated delta from a provider that can attribute final outcomes to this path.
    /// Returns `Ok(false)` for an invalid or inapplicable sample.
    ///
    /// # Errors
    /// Returns [`DatagramLossSourceExpired`] if the engine replaced the identity of this
    /// path and the provider is still reporting the expired generation.
    pub fn report_datagram_loss(
        &mut self,
        pipe: PipeId,
        channel: DatagramChannelKind,
        sample: DatagramLossSample,
        now: Instant,
    ) -> Result<bool, DatagramLossSourceExpired> {
        self.tick(now);
        if self.datagram_evidence_path(pipe, channel).is_err() {
            return Ok(false);
        }
        let now = self.now;
        self.datagram_feedback_mut()
            .report_loss((pipe.0, channel), sample, now)
    }

    /// Replaces the provider source of the outgoing evidence on this pipe and
    /// carrier mode: the same generation that
    /// [`DatagramLossSample::source_generation`] carries. The path's loss and
    /// timing evidence and the Adaptive pairings that depend on it are
    /// cleared, including when the first source (generation 1 or more) is
    /// installed; the next sample of the new generation starts a new sequence
    /// whatever the time of the earlier ones. To declare the first source and
    /// keep the evidence, report a sample with zero finalized attempts.
    ///
    /// # Errors
    /// [`PipeError::NotEstablished`] before the session is established,
    /// [`PipeError::UnknownPipe`] for a pipe without a live sending direction,
    /// and [`PipeError::InvalidArgument`] when the path keeps no datagram
    /// evidence (no same-family peer, or no native channel for
    /// [`DatagramChannelKind::Native`]) or `generation` is not strictly higher
    /// than the current one.
    pub fn set_datagram_source_generation(
        &mut self,
        pipe: PipeId,
        channel: DatagramChannelKind,
        generation: u64,
        now: Instant,
    ) -> Result<(), PipeError> {
        self.tick(now);
        self.datagram_evidence_path(pipe, channel)?;
        if self
            .datagram_feedback_mut()
            .set_source_generation((pipe.0, channel), generation)
        {
            Ok(())
        } else {
            Err(PipeError::InvalidArgument)
        }
    }

    /// Whether the outgoing path keeps datagram evidence from a provider.
    fn datagram_evidence_path(
        &self,
        pipe: PipeId,
        channel: DatagramChannelKind,
    ) -> Result<(), PipeError> {
        if !self.is_established() {
            return Err(PipeError::NotEstablished);
        }
        if !self
            .out_ref(pipe.0)
            .is_some_and(super::pipes::OutPipe::is_live)
        {
            return Err(PipeError::UnknownPipe);
        }
        if !self.features.same_family
            || (channel == DatagramChannelKind::Native && self.channel_for(pipe.0).is_none())
        {
            return Err(PipeError::InvalidArgument);
        }
        Ok(())
    }

    pub(super) fn datagram_impairment(&mut self, primary: Path, alternate: Path) -> bool {
        let now = self.now;
        let Some(history) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
        else {
            return false;
        };
        history.try_pair(primary, alternate, now)
    }

    pub(super) fn clear_datagram_impairment(&mut self, primary: Path) {
        if let Some(history) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
        {
            history.impairments.remove(&primary);
        }
    }

    pub(super) fn bind_adaptive_pair(
        &self,
        original: Path,
        alternate: Path,
        urgent: bool,
    ) -> AdaptivePair {
        let revisions = self
            .dgram()
            .feedback
            .as_ref()
            .map_or((0, 0), |h| h.revisions(original, alternate));
        AdaptivePair {
            original,
            alternate,
            revisions,
            urgent,
        }
    }

    pub(super) fn adaptive_pair_current(&self, pair: &AdaptivePair) -> bool {
        self.dgram()
            .feedback
            .as_ref()
            .map_or(pair.urgent, |history| {
                if history.revisions(pair.original, pair.alternate) != pair.revisions {
                    return false;
                }
                if pair.urgent {
                    return true;
                }
                let status = history.evaluate(pair.original, pair.alternate, self.now);
                status.loss.is_some() || status.timing.is_some()
            })
    }

    /// What was measured on the former path of `pipe` ends.
    pub(super) fn expire_datagram_path(&mut self, pipe: u64) {
        self.clear_native_plan(pipe);
        if let Some(history) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
        {
            for channel in [DatagramChannelKind::Record, DatagramChannelKind::Native] {
                // Old dispatches can still prove arrival.
                history.expire_source((pipe, channel));
            }
        }
        self.channel_kick();
    }

    pub(super) fn reset_datagram_outbound(&mut self, path: Path) {
        if let Some(history) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
        {
            history.reset_outbound(path);
        }
    }

    pub(super) fn reset_datagram_pairings(&mut self, pipe: u64) {
        if let Some(history) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
        {
            for channel in [DatagramChannelKind::Record, DatagramChannelKind::Native] {
                history.clear_pairings((pipe, channel));
            }
        }
    }

    pub(super) fn retire_datagram_feedback(&mut self, pipe: PipeId) {
        if let Some(history) = self
            .dgram
            .as_deref_mut()
            .and_then(|d| d.feedback.as_deref_mut())
        {
            for channel in [DatagramChannelKind::Record, DatagramChannelKind::Native] {
                let path = (pipe.0, channel);
                history.dispatched.remove(&path);
                history.clear_pairings(path);
                if let Some(arrivals) = history.arrivals.get_mut(&path) {
                    // The last arrivals can still go out on another pipe.
                    arrivals.ended = true;
                    if !arrivals.dirty {
                        history.arrivals.remove(&path);
                    }
                }
            }
        }
    }

    fn datagram_ack_limit(&self) -> usize {
        self.atts
            .iter()
            .filter(|a| a.inp().is_some_and(super::pipes::InPipe::is_live))
            .count()
            .saturating_mul(2)
    }

    fn datagram_ack_interval(&self, pipe: u64) -> Duration {
        self.rtt_of(self.out_ref(pipe))
            .map_or(TUPLE_INTERVAL, |rtt| TUPLE_INTERVAL.max(rtt / 4))
    }

    pub(super) fn datagram_ack_deadline(&self) -> Option<Instant> {
        let history = self.dgram().feedback.as_deref()?;
        let mut dirty = history.arrivals.iter().filter(|(_, h)| h.dirty).peekable();
        dirty.peek()?;
        let limit = self.datagram_ack_limit();
        if limit == 0 {
            return None;
        }
        let rate_gate = history
            .sent_at
            .iter()
            .rev()
            .nth(limit - 1)
            .map(|t| *t + RATE_WINDOW);
        dirty
            .map(|(&path, _)| {
                let tuple_gate = history
                    .tuple_sent
                    .get(&path)
                    .map(|t| *t + self.datagram_ack_interval(path.0));
                rate_gate
                    .into_iter()
                    .chain(tuple_gate)
                    .max()
                    .unwrap_or(self.now)
            })
            .min()
    }

    /// Only future rate gates need a timer. Once eligible, write opportunity
    /// or the appearance of a reverse pipe wakes the pending report.
    pub(super) fn datagram_feedback_deadline(&self) -> Option<Instant> {
        self.datagram_ack_deadline()
            .filter(|at| *at > self.now)
            .into_iter()
            .chain(self.dgram().trim_at)
            .min()
    }

    pub(super) fn expire_datagram_feedback(&mut self) {
        if self.dgram().trim_at.is_some_and(|at| at <= self.now) {
            self.trim_datagram_state();
        }
        let Some(mut history) = self.dgram.as_deref_mut().and_then(|d| d.feedback.take()) else {
            return;
        };
        history.prune(self.now);
        history.tuple_sent.retain(|&(pipe, _), at| {
            self.now.saturating_duration_since(*at) < self.datagram_ack_interval(pipe)
        });
        self.dgram_mut().feedback = Some(history);
    }

    pub(super) fn wants_datagram_ack(&self, pipe: u64) -> bool {
        self.out_ref(pipe)
            .is_some_and(|p| p.state() == super::pipes::OutState::Active)
            && self
                .datagram_ack_deadline()
                .is_some_and(|at| at <= self.now)
    }

    pub(super) fn write_datagram_acks(&mut self, pipe: u64, w: &mut Records<'_>) {
        if !self.wants_datagram_ack(pipe) {
            return;
        }
        let now = self.now;
        let limit = self.datagram_ack_limit();
        self.expire_datagram_feedback();
        while self
            .dgram()
            .feedback
            .as_ref()
            .is_some_and(|h| h.sent_at.len() < limit)
        {
            let Some(path) = self.dgram().feedback.as_ref().and_then(|h| {
                h.arrivals.iter().find_map(|(&(pipe, channel), arrivals)| {
                    (arrivals.dirty
                        && h.tuple_sent.get(&(pipe, channel)).is_none_or(|last| {
                            now.saturating_duration_since(*last) >= self.datagram_ack_interval(pipe)
                        }))
                    .then_some((pipe, channel))
                })
            }) else {
                break;
            };
            let h = self.datagram_feedback_mut();
            let arrivals = h.arrivals.get_mut(&path).expect("selected arrival tuple");
            let runs = &mut arrivals.runs;
            runs.items.retain(|run| fresh(run.at, now));
            runs.settle();
            let Some(last) = runs.items.back() else {
                arrivals.dirty = false;
                if arrivals.ended {
                    h.arrivals.remove(&path);
                }
                continue;
            };
            let delay = u64::try_from(now.saturating_duration_since(last.at).as_micros())
                .unwrap_or(varint::MAX)
                .min(varint::MAX);
            let (largest, first_range) = (last.high, last.high - last.low);
            let pairs = encode_ranges(&runs.items, w.max_record());
            let ack = DatagramAck::new(path.0, path.1, delay, largest, first_range, &pairs)
                .expect("bounded arrival ranges");
            if !w.try_frame(&Frame::DatagramAck(ack)) {
                break;
            }
            h.sent_at.push_back(now);
            h.tuple_sent.insert(path, now);
            arrivals.dirty = false;
            if arrivals.ended {
                h.arrivals.remove(&path);
            }
        }
    }
}

/// The ranges below the last run, newest first, as far as one report goes.
fn encode_ranges(runs: &VecDeque<Run>, max_record: usize) -> Vec<u8> {
    let room = REPORT_ROOM.min(max_record.saturating_sub(64));
    let mut out = Vec::new();
    let mut previous = runs.back().map_or(0, |run| run.low);
    for run in runs.iter().rev().skip(1) {
        if out.len() > room {
            break;
        }
        let mut pair = [0; 16];
        let gap = varint::encode(previous - run.high - 2, &mut pair).expect("a sequence gap");
        let len = varint::encode(run.high - run.low, &mut pair[gap..]).expect("a run of sequences");
        out.extend_from_slice(&pair[..gap + len]);
        previous = run.low;
    }
    out
}

/// Feeds a peer `DATAGRAM_ACK` to the timing owner, as a received frame does.
#[cfg(all(
    feature = "test-hooks",
    any(feature = "tokio", feature = "blocking"),
    not(loom)
))]
pub(crate) fn deliver_datagram_ack(core: &mut SessionCore, ack: DatagramAck<'_>, now: Instant) {
    core.tick(now);
    core.on_datagram_ack(ack);
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Path = (0, DatagramChannelKind::Record);
    const B: Path = (2, DatagramChannelKind::Native);

    fn evaluate(feedback: &mut Feedback, now: Instant) -> bool {
        feedback.try_pair(A, B, now)
    }

    #[test]
    fn adaptive_loss_thresholds_latch_and_source_identity() {
        let now = Instant::now();
        let mut feedback = Feedback::default();
        let report =
            |feedback: &mut Feedback, path, observed_at, source_generation, finalized, lost| {
                feedback
                    .report_loss(
                        path,
                        DatagramLossSample {
                            observed_at,
                            source_generation,
                            finalized,
                            lost,
                        },
                        observed_at,
                    )
                    .unwrap()
            };
        let start = now + Duration::from_micros(1);
        assert!(report(&mut feedback, A, now, 1, 31, 31));
        assert!(report(&mut feedback, B, now, 1, 100, 2));
        assert!(!evaluate(&mut feedback, now));
        assert!(report(&mut feedback, A, start, 1, 100, 5));
        assert!(evaluate(&mut feedback, start));
        let next = now + Duration::from_micros(2);
        assert!(!report(&mut feedback, A, start, 1, 100, 0));
        assert!(!report(&mut feedback, A, now, 1, 100, 0));
        assert!(report(&mut feedback, A, next, 1, 100, 2));
        assert!(evaluate(
            &mut feedback,
            start + Duration::from_micros(99_999)
        ));
        assert!(!evaluate(&mut feedback, start + ADAPTIVE_LATCH));

        let retry = start + ADAPTIVE_LATCH + Duration::from_micros(1);
        assert!(report(&mut feedback, A, retry, 1, 100, 5));
        assert!(report(&mut feedback, B, retry, 1, 100, 2));
        assert!(evaluate(&mut feedback, retry));
        assert!(report(&mut feedback, B, next, 2, 0, 0));
        assert!(!report(
            &mut feedback,
            B,
            retry + Duration::from_micros(1),
            1,
            100,
            0
        ));
        assert!(!evaluate(&mut feedback, retry));
        assert!(report(
            &mut feedback,
            B,
            retry + Duration::from_micros(1),
            2,
            100,
            3
        ));
        assert!(!evaluate(&mut feedback, retry + Duration::from_micros(1)));
    }

    #[test]
    fn timing_keeps_a_zero_remainder() {
        let now = Instant::now() + Duration::from_micros(7);
        let mut dispatches = Dispatches::default();
        ack(&mut dispatches, 0, now, 0);
        let timing = dispatches.timing.unwrap();
        assert_eq!(timing.samples, 1);
        assert_eq!(timing.rtt, 0);
        assert_eq!(timing.at(), now);
    }

    #[test]
    fn skipped_alternative_cannot_resume_its_old_latch() {
        let now = Instant::now();
        let mut feedback = Feedback::default();
        let c = (4, DatagramChannelKind::Record);
        for (path, lost) in [(A, 5), (B, 0), (c, 0)] {
            assert!(
                feedback
                    .report_loss(
                        path,
                        DatagramLossSample {
                            observed_at: now,
                            source_generation: 1,
                            finalized: 100,
                            lost,
                        },
                        now,
                    )
                    .unwrap()
            );
        }
        assert!(feedback.try_pair(A, B, now));
        let next = now + Duration::from_millis(1);
        assert!(feedback.try_pair(A, c, next));
        let later = now + ADAPTIVE_LATCH + Duration::from_millis(1);
        assert!(
            feedback
                .report_loss(
                    A,
                    DatagramLossSample {
                        observed_at: later,
                        source_generation: 1,
                        finalized: 100,
                        lost: 3,
                    },
                    later,
                )
                .unwrap()
        );
        assert!(!feedback.try_pair(A, B, later));
        assert!(feedback.try_pair(A, c, later));
    }

    /// The evidence of path `A`, whose pipe these cores do not have.
    fn record_feedback(core: &SessionCore) -> DatagramFeedback {
        core.datagram_feedback_at(PipeId(A.0), A.1, core.now, OBSERVATION_WINDOW)
            .unwrap()
    }

    /// A full report leaves a gap only where no earlier report has been.
    #[test]
    fn a_full_report_gap() {
        let span = REPORT_ROOM as u64 + 2;
        for (reported, gap) in [(3000, false), (2000, true)] {
            let now = Instant::now();
            let config = super::super::Config::default();
            let mut core = SessionCore::new(config, super::super::Role::Client, None, now).unwrap();
            let last = 3000 + span;
            for sequence in 0..=last {
                core.note_datagram_dispatch(A, sequence);
            }
            core.tick(now + Duration::from_millis(1));
            let report = |largest, pairs| DatagramAck::new(A.0, A.1, 0, largest, 0, pairs).unwrap();
            core.on_datagram_ack(report(reported, &[]));
            // Every other sequence, as far back as a report goes.
            let pairs = vec![0; REPORT_ROOM + 2];
            core.on_datagram_ack(report(last, &pairs));
            let feedback = record_feedback(&core);
            assert_eq!(feedback.incomplete, gap, "after {reported}");
        }
    }

    /// The history covers what a report can still confirm, and a refused
    /// record is missing evidence.
    #[test]
    fn evidence_within_the_budget() {
        for funded in [true, false] {
            let mut now = Instant::now();
            let budget = crate::MemoryBudget::new(None);
            let config = super::super::Config {
                memory_budget: Some(budget.clone()),
                ..Default::default()
            };
            let mut core = SessionCore::new(config, super::super::Role::Client, None, now).unwrap();
            core.dgram_mut();
            if !funded {
                budget.set_limit(Some(budget.used() + (2 << 10)));
            }
            let packets = 20_000;
            for sequence in 0..packets {
                now += Duration::from_micros(10);
                core.tick(now);
                core.note_datagram_dispatch(A, sequence);
            }
            let feedback = record_feedback(&core);
            assert_eq!(feedback.incomplete, !funded);
            assert_eq!(feedback.tracking == packets, funded);
        }
    }

    /// A lost datagram does not hold the confirmed ones behind it, and
    /// leaving the history does not turn it into an arrival.
    #[test]
    fn retired_dispatches_keep_their_counts() {
        let mut now = Instant::now();
        let config = super::super::Config::default();
        let mut core = SessionCore::new(config, super::super::Role::Client, None, now).unwrap();
        let packets = 300_000;
        for sequence in 0..packets {
            now += Duration::from_micros(10);
            core.tick(now);
            core.note_datagram_dispatch(A, sequence);
            // The first of every 25 ms is lost.
            if sequence % 2500 == 2499 {
                let ack = DatagramAck::new(A.0, A.1, 0, sequence, 2498, &[]).unwrap();
                core.on_datagram_ack(ack);
            }
        }
        let feedback = record_feedback(&core);
        assert_eq!(feedback.tracking, packets);
        assert_eq!(feedback.awaiting, packets / 2500);
        assert_eq!(feedback.arrived, packets - packets / 2500);
        assert!(!feedback.incomplete);
        let history = core.dgram().feedback.as_deref().unwrap();
        assert!(history.dispatched[&A].recent.items.len() < 150_000);
    }

    /// Under memory pressure what reports can no longer change goes at once,
    /// the rest when its time has passed, without a gap.
    #[test]
    fn pressure_returns_quiet_evidence() {
        let mut now = Instant::now();
        let budget = crate::MemoryBudget::new(None);
        let config = super::super::Config {
            memory_budget: Some(budget.clone()),
            ..Default::default()
        };
        let mut core = SessionCore::new(config, super::super::Role::Client, None, now).unwrap();
        core.dgram_mut();
        for sequence in 0..5000 {
            now += Duration::from_micros(10);
            core.tick(now);
            core.note_datagram_dispatch(A, sequence);
        }
        let used = budget.used();
        budget.set_limit(Some(1));
        core.handle_timeout(now);
        let feedback = record_feedback(&core);
        assert_eq!((feedback.tracking, feedback.incomplete), (5000, false));
        let end = now + 2 * OBSERVATION_WINDOW;
        while let Some(at) = core.dgram().trim_at {
            assert!(at > now && at <= end, "no progress");
            now = at;
            core.handle_timeout(now);
        }
        let history = core.dgram().feedback.as_deref().unwrap();
        assert!(history.dispatched[&A].recent.items.is_empty());
        assert!(budget.used() < used);
    }

    #[test]
    fn generation_zero_and_a_replaced_source_are_distinct_rejections() {
        let now = Instant::now();
        let mut feedback = Feedback::default();
        let record = (0, DatagramChannelKind::Record);
        let native = (0, DatagramChannelKind::Native);
        let sample = |source_generation, observed_at| DatagramLossSample {
            observed_at,
            source_generation,
            finalized: 100,
            lost: 5,
        };
        assert_eq!(feedback.report_loss(record, sample(0, now), now), Ok(false));
        assert_eq!(feedback.report_loss(record, sample(1, now), now), Ok(true));
        assert_eq!(feedback.report_loss(native, sample(1, now), now), Ok(true));

        feedback.reset_outbound(native);
        let next = now + Duration::from_millis(1);
        assert_eq!(
            feedback.report_loss(native, sample(1, next), next),
            Err(DatagramLossSourceExpired {
                source_generation: 1
            })
        );
        assert_eq!(
            feedback.report_loss(record, sample(1, next), next),
            Ok(true)
        );
        assert_eq!(feedback.report_loss(native, sample(2, now), next), Ok(true));
        assert_eq!(
            feedback.report_loss(native, sample(1, next), next),
            Ok(false)
        );
    }

    #[test]
    fn explicit_source_generation_restarts_the_evidence() {
        let origin = Instant::now();
        let now = origin + Duration::from_millis(1);
        let mut feedback = Feedback::default();
        for seq in 0..3 {
            ack(feedback.dispatched.entry(A).or_default(), seq, now, 200);
            ack(feedback.dispatched.entry(B).or_default(), seq + 3, now, 50);
        }
        assert!(evaluate(&mut feedback, now));
        // Installing the first source clears the evidence gathered without one.
        assert!(!feedback.set_source_generation(B, 0));
        assert!(feedback.set_source_generation(B, 1));
        assert!(feedback.dispatched[&B].timing.is_none());
        assert!(!evaluate(&mut feedback, now));
        assert!(!feedback.set_source_generation(B, 1));
        let sample = |source_generation, observed_at| DatagramLossSample {
            observed_at,
            source_generation,
            finalized: 100,
            lost: 0,
        };
        assert_eq!(feedback.report_loss(B, sample(1, now), now), Ok(true));
        assert!(feedback.set_source_generation(B, 2));
        assert!(feedback.dispatched[&B].loss.is_none());
        // The new sequence ignores the times of the replaced generation.
        assert_eq!(feedback.report_loss(B, sample(2, origin), now), Ok(true));
        assert_eq!(feedback.report_loss(B, sample(1, now), now), Ok(false));
        // An engine replacement expires the generation the setter installed.
        feedback.reset_outbound(B);
        assert_eq!(
            feedback.report_loss(B, sample(2, now), now),
            Err(DatagramLossSourceExpired {
                source_generation: 2
            })
        );
        assert!(feedback.set_source_generation(B, 3));
        assert_eq!(feedback.report_loss(B, sample(3, now), now), Ok(true));
    }

    fn ack(dispatches: &mut Dispatches, sequence: u64, now: Instant, sample: u64) {
        let mut dispatch = Dispatch {
            generation: 0,
            sequence,
            at: now.checked_sub(Duration::from_micros(sample + 7)).unwrap(),
            state: DispatchState::Awaiting,
        };
        let report = Report {
            at: now,
            delay: Some(Duration::from_micros(7)),
        };
        Dispatches::observe(&mut dispatch, &mut dispatches.timing, report, 0, now);
        Dispatches::observe(&mut dispatch, &mut dispatches.timing, report, 0, now);
    }

    #[test]
    fn adaptive_timing_needs_three_distinct_fresh_matches_and_strict_ratios() {
        let origin = Instant::now();
        let now = origin + Duration::from_millis(1);
        let mut feedback = Feedback::default();
        for seq in 0..2 {
            ack(feedback.dispatched.entry(A).or_default(), seq, now, 101);
        }
        for seq in 2..5 {
            ack(feedback.dispatched.entry(B).or_default(), seq, now, 66);
        }
        assert!(!evaluate(&mut feedback, now));
        ack(feedback.dispatched.entry(A).or_default(), 5, now, 101);
        let timing = feedback.dispatched[&A].timing.as_ref().unwrap();
        assert_eq!((timing.rtt, timing.variation, timing.samples), (101, 29, 3));
        assert!(evaluate(&mut feedback, now));
        assert!(
            feedback
                .report_loss(
                    A,
                    DatagramLossSample {
                        observed_at: now,
                        source_generation: 1,
                        finalized: 0,
                        lost: 0,
                    },
                    now,
                )
                .unwrap()
        );
        assert!(evaluate(&mut feedback, now));

        let start = now + ADAPTIVE_LATCH;
        let original = feedback
            .dispatched
            .get_mut(&A)
            .unwrap()
            .timing
            .as_mut()
            .unwrap();
        original.variation = 0;
        original.rtt = 180;
        let alternate = feedback
            .dispatched
            .get_mut(&B)
            .unwrap()
            .timing
            .as_mut()
            .unwrap();
        alternate.variation = 0;
        alternate.rtt = 120;
        assert!(evaluate(&mut feedback, start)); // 3/2 retains.
        feedback
            .dispatched
            .get_mut(&A)
            .unwrap()
            .timing
            .as_mut()
            .unwrap()
            .rtt = 150;
        assert!(!evaluate(&mut feedback, start)); // 5/4 clears at equality.
        feedback
            .dispatched
            .get_mut(&A)
            .unwrap()
            .timing
            .as_mut()
            .unwrap()
            .rtt = 180;
        assert!(!evaluate(&mut feedback, start)); // 3/2 cannot enter at equality.
        feedback
            .dispatched
            .get_mut(&A)
            .unwrap()
            .timing
            .as_mut()
            .unwrap()
            .rtt = 181;
        assert!(evaluate(&mut feedback, start));
        ack(
            feedback.dispatched.get_mut(&B).unwrap(),
            6,
            now + OBSERVATION_WINDOW,
            12,
        );
        assert!(!evaluate(&mut feedback, now + OBSERVATION_WINDOW));
        assert_eq!(feedback.dispatched[&B].timing.as_ref().unwrap().samples, 1);
    }

    #[test]
    fn stale_latency_stops_triggering_adaptive_copies() {
        let mut f = Feedback::default();
        let start = Instant::now() + Duration::from_secs(1);
        for i in 0..=14 {
            let now = start + Duration::from_secs(i * 3);
            ack(
                f.dispatched.entry(A).or_default(),
                2 * i,
                now,
                if i < 5 { 500_000 } else { 10_000 },
            );
            ack(f.dispatched.entry(B).or_default(), 2 * i + 1, now, 10_000);
            let impaired = evaluate(&mut f, now);
            if i >= 4 {
                assert_eq!(impaired, i < 6);
            }
            if i >= 6 {
                assert_eq!(
                    f.dispatched[&A]
                        .timing
                        .as_ref()
                        .unwrap()
                        .evidence(now)
                        .unwrap()
                        .1,
                    10_000
                );
            }
        }
    }

    #[test]
    fn timing_weights_elapsed_microseconds_and_truncates_toward_zero() {
        let now = Instant::now() + Duration::from_secs(1);
        let mut h = Dispatches::default();
        ack(&mut h, 0, now, 1001);
        ack(&mut h, 1, now + Duration::from_micros(50_500), 750);
        let timing = h.timing.unwrap();
        assert_eq!((timing.rtt, timing.variation), (938, 375));
    }

    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    #[test]
    fn migration_preserves_arrivals_but_discards_old_timing() {
        use crate::proto::session::{CarrierConnId, Config, Role};
        use std::sync::Arc;
        let now = Instant::now();
        let cfg = Config {
            enable_datagrams: true,
            ..Config::default()
        };
        let mut core = SessionCore::new(cfg, Role::Client, None, now).unwrap();
        let id = PipeId(0);
        core.attach_pipe(id, crate::proto::record::Framing::ByteStream, now);
        let first = CarrierConnId::new(&Arc::new(()));
        core.set_pipe_connection(id, &first);
        core.set_pipe_connection(id, &first);
        assert_eq!(core.att(0).unwrap().path_generation(), 0);
        let channel = DatagramChannelKind::Native;
        let report = |seq| DatagramAck::new(0, channel, 0, seq, 0, &[]).unwrap();
        for seq in 0..3 {
            core.note_datagram_dispatch((0, channel), seq);
        }
        core.on_datagram_ack(report(0));
        core.settle_native_dispatch(id, 0, true);
        core.on_datagram_ack(report(1));
        assert_eq!(
            core.pipe_diagnostics(id)
                .unwrap()
                .datagrams_native
                .unwrap()
                .samples,
            1
        );
        core.set_pipe_connection(id, &CarrierConnId::new(&Arc::new(())));
        assert_eq!(core.att(0).unwrap().path_generation(), 1);
        core.settle_native_dispatch(id, 1, true);
        core.settle_native_dispatch(id, 2, true);
        core.on_datagram_ack(report(2));
        let quality = core.pipe_diagnostics(id).unwrap().datagrams_native.unwrap();
        assert_eq!((quality.arrived, quality.samples), (3, 0));
        core.note_datagram_dispatch((0, channel), 3);
        core.on_datagram_ack(report(3));
        core.tick(now + OBSERVATION_WINDOW);
        core.settle_native_dispatch(id, 3, true);
        assert_eq!(
            core.pipe_diagnostics(id)
                .unwrap()
                .datagrams_native
                .unwrap()
                .samples,
            0
        );
    }
}
