//! Measurements as a snapshot shows them: a value with the time it was made
//! at and the time until which it holds.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{MemberId, PipeHalf, PipeId, SessionId};

/// How long a measured round trip holds when a snapshot shows it. An idle pipe
/// is probed more often than that, so it keeps a value.
pub(super) const RTT_LIFE: Duration = super::estimator::RTT_EVIDENCE_WINDOW;

/// How long a measurement of moving data holds, from its end on. While data
/// moves the next one replaces it by then: it takes as long as this one, or up
/// to the target of a delivery window where this one was short.
pub(crate) fn flow_life(interval: Duration) -> Duration {
    interval.saturating_add(interval.max(super::delivery::WINDOW_TARGET))
}

/// The time `life` after `at`.
pub(crate) fn after(at: Instant, life: Duration) -> Instant {
    crate::util::saturating_deadline(at, life)
}

/// One measurement together with when it was made and how long it stays valid.
///
/// A reading without a current value is normal: nothing was measured yet, the
/// last measurement expired, or the network changed since. Zero is a real
/// measurement, never a stand-in for a missing one. A speed or a loss is
/// current only while data moves: shortly after the data stops it has no value.
///
/// ```
/// # use std::time::{Duration, Instant};
/// # use zmux::Reading;
/// # let now = Instant::now();
/// # let smoothed = Reading::new(Duration::from_millis(12), now, now + Duration::from_secs(1), Duration::ZERO, now);
/// if let Some(rtt) = smoothed.get() {
///     println!("round trip: {rtt:?}");
/// }
/// assert_eq!(smoothed.to_string(), "12ms");
/// ```
///
/// The default reading has never had a value. [`Reading::new`] makes others,
/// for tests.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading<T>(Option<Measured<T>>);

#[derive(Debug, Clone, PartialEq)]
struct Measured<T> {
    value: T,
    at: Instant,
    valid_until: Instant,
    /// Until when it is evidence, unlike `valid_until` not only for show.
    proof: Instant,
    interval: Duration,
    current: bool,
    unit: Unit,
    evidence: Option<Evidence>,
}

/// What a number is followed by in text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    None,
    Bytes,
    Rate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Evidence {
    kind: EvidenceKind,
    version: u64,
    detail: u64,
    binding: Arc<EvidenceBinding>,
}

/// The measurement a reference stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvidenceKind {
    Rtt,
    BaseRtt,
    Throughput,
    PeerThroughput,
    Limit,
    Loss,
    ExtraDelay,
}

/// What the readings of one direction of a pipe have in common as evidence.
/// It never changes: the pipe gets another one when the content does, so
/// snapshots share it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EvidenceBinding {
    pub(crate) session: SessionId,
    /// The generation of the control over the session.
    pub(crate) control: u64,
    pub(crate) member: MemberId,
    pub(crate) pipe: PipeId,
    pub(crate) direction: PipeHalf,
    /// The pipe's network path.
    pub(crate) path: u64,
    /// The direction's service generation.
    pub(crate) service: u64,
}

impl<T> Default for Reading<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> Reading<T> {
    /// A reading as a snapshot taken at `now` has it, to test code that uses
    /// readings: the measurement ended `at`, covers `interval` and is current
    /// before `valid_until`. Once expired it still has its [`last`](Self::last)
    /// value. It is no evidence of any pipe, so it has no
    /// [`reference`](Self::reference), and a number shows no unit.
    #[must_use]
    pub fn new(
        value: T,
        at: Instant,
        valid_until: Instant,
        interval: Duration,
        now: Instant,
    ) -> Self {
        Self(Some(Measured {
            value,
            at,
            valid_until,
            proof: valid_until,
            interval,
            current: now < valid_until,
            unit: Unit::None,
            evidence: None,
        }))
    }

    /// When the measurement ended; `None` if nothing was measured.
    #[must_use]
    pub fn at(&self) -> Option<Instant> {
        self.0.as_ref().map(|m| m.at)
    }

    /// When the measurement stops counting as current; `None` if nothing was
    /// measured.
    #[must_use]
    pub fn valid_until(&self) -> Option<Instant> {
        self.0.as_ref().map(|m| m.valid_until)
    }

    /// The time the measurement covers, zero for one taken at a single moment.
    #[must_use]
    pub fn interval(&self) -> Duration {
        self.0.as_ref().map_or(Duration::ZERO, |m| m.interval)
    }

    /// The evidence behind the value, for the calls that ask for it
    /// (`ReplaceIntent`, `CandidateQualification`); `None` for values that
    /// cannot serve as evidence. Evidence of speed and loss stays valid for a
    /// while after [`valid_until`](Self::valid_until), so that a decision can still name
    /// what led to it.
    #[must_use]
    pub fn reference(&self) -> Option<QualityReference> {
        let m = self.0.as_ref()?;
        Some(QualityReference {
            evidence: m.evidence.clone()?,
            valid_until: m.proof,
        })
    }

    /// The reading with a value made of this one's.
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Reading<U> {
        Reading(self.0.map(|m| Measured {
            value: f(m.value),
            at: m.at,
            valid_until: m.valid_until,
            proof: m.proof,
            interval: m.interval,
            current: m.current,
            unit: m.unit,
            evidence: m.evidence,
        }))
    }

    /// It can support a decision until `proof`.
    pub(crate) fn proving_until(mut self, proof: Instant) -> Self {
        if let Some(m) = &mut self.0 {
            m.proof = proof;
        }
        self
    }

    /// Makes it evidence of `binding`. `version` and `detail` identify the
    /// measurement within its kind.
    pub(crate) fn bind(
        &mut self,
        binding: Option<&Arc<EvidenceBinding>>,
        kind: EvidenceKind,
        version: u64,
        detail: u64,
    ) {
        if let (Some(m), Some(binding)) = (&mut self.0, binding) {
            m.evidence = Some(Evidence {
                kind,
                version,
                detail,
                binding: binding.clone(),
            });
        }
    }

    /// As it was last seen: no decision can refer to it any more.
    pub(crate) fn unbind(&mut self) {
        if let Some(m) = &mut self.0 {
            m.evidence = None;
        }
    }
}

impl<T: Clone> Reading<T> {
    /// The value that was current when the snapshot was taken.
    #[must_use]
    pub fn get(&self) -> Option<T> {
        let m = self.0.as_ref().filter(|m| m.current)?;
        Some(m.value.clone())
    }

    /// The latest value even if it has expired; `None` if nothing was ever
    /// measured or the network changed since. [`at`](Self::at) tells how old
    /// it is.
    #[must_use]
    pub fn last(&self) -> Option<T> {
        self.0.as_ref().map(|m| m.value.clone())
    }
}

impl<T> Reading<T> {
    /// A record of the past, which stands as of `at` whatever came since.
    #[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
    pub(crate) fn as_of(value: T, at: Instant) -> Self {
        let mut reading = Self::new(value, at, at, Duration::ZERO, at);
        if let Some(m) = &mut reading.0 {
            m.current = true;
        }
        reading
    }
}

impl Reading<u64> {
    /// A count that holds at the moment of the snapshot only.
    pub(crate) fn momentary(n: u64, now: Instant) -> Self {
        let until = after(now, Duration::from_nanos(1));
        Self::new(n, now, until, Duration::ZERO, now)
    }

    fn with_unit(mut self, unit: Unit) -> Self {
        if let Some(m) = &mut self.0 {
            m.unit = unit;
        }
        self
    }

    /// It counts bytes.
    pub(crate) fn bytes(self) -> Self {
        self.with_unit(Unit::Bytes)
    }

    /// It counts bytes per second.
    pub(crate) fn rate(self) -> Self {
        self.with_unit(Unit::Rate)
    }
}

/// The measurement behind a [`Reading`], which [`Reading::reference`] returns.
/// It can support a `ReplaceIntent` or a `CandidateQualification`.
///
/// It stays valid until [`valid_until`](Self::valid_until), and newer measurements or a new
/// target or policy of the session do not change that. It ends earlier if the
/// facts it stands for are gone:
///
/// - the measurement was withdrawn, or its connection started counting anew;
/// - the network under the pipe changed (`Session::network_changed`, a
///   migration);
/// - the pipe ended, or its direction stopped working and came back;
/// - another `SessionControl` took the session over.
///
/// A change of authorization leaves it valid: a reference is evidence of
/// quality and admits no pipe. Whether the new path may be used is checked
/// separately when a pipe is replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualityReference {
    evidence: Evidence,
    valid_until: Instant,
}

impl QualityReference {
    /// When the reference expires at the latest, which can be after
    /// [`Reading::valid_until`].
    #[must_use]
    pub const fn valid_until(&self) -> Instant {
        self.valid_until
    }
}

#[cfg(all(any(feature = "tokio", feature = "blocking"), not(loom)))]
impl QualityReference {
    pub(crate) fn binding(&self) -> &EvidenceBinding {
        &self.evidence.binding
    }

    pub(crate) const fn kind(&self) -> EvidenceKind {
        self.evidence.kind
    }

    /// What identifies the measurement within its kind.
    pub(crate) const fn measurement(&self) -> (u64, u64) {
        (self.evidence.version, self.evidence.detail)
    }
}

/// Writes the current value, "-" without one.
macro_rules! display_value {
    ($($t:ty),+ $(,)?) => {$(
        impl fmt::Display for Reading<$t> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0.as_ref().filter(|m| m.current) {
                    Some(m) => m.value.fmt(f),
                    None => f.write_str("-"),
                }
            }
        }
    )+};
}

display_value!(
    super::stats::Loss,
    super::stats::SendLimit,
    super::stats::CarrierCounters,
);

impl fmt::Display for Reading<u64> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(m) = self.0.as_ref().filter(|m| m.current) else {
            return f.write_str("-");
        };
        match m.unit {
            Unit::None => m.value.fmt(f),
            Unit::Bytes => Bytes(m.value).fmt(f),
            Unit::Rate => write!(f, "{}/s", Bytes(m.value)),
        }
    }
}

impl fmt::Display for Reading<Duration> {
    /// In milliseconds, with one decimal below 10 ms.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(d) = self.get() else {
            return f.write_str("-");
        };
        let ms = d.as_secs_f64() * 1e3;
        if d >= Duration::from_millis(10) {
            write!(f, "{ms:.0}ms")
        } else {
            write!(f, "{}ms", tenths(ms))
        }
    }
}

/// `x` with one decimal, none where it is 0.
pub(super) fn tenths(x: f64) -> String {
    let mut s = format!("{x:.1}");
    if s.ends_with(".0") {
        s.truncate(s.len() - 2);
    }
    s
}

/// A number of bytes in decimal units: 380KB, 1.2MB.
pub(super) struct Bytes(pub(super) u64);

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.0;
        if n < 1000 {
            return write!(f, "{n}B");
        }
        if n < 999_500 {
            return write!(f, "{}KB", (n + 500) / 1000);
        }
        let mut v = crate::util::f64_of(n) / 1e6;
        let mut units = ["MB", "GB", "TB", "PB", "EB"].into_iter();
        let mut unit = units.next().unwrap_or_default();
        // What would be written as 1000.0 takes the next unit.
        while v >= 999.95 {
            v /= 1000.0;
            unit = units.next().unwrap_or(unit);
        }
        write!(f, "{v:.1}{unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::super::stats::{CarrierCounters, Loss, LossUnit};
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn a_reading_is_current_before_its_end_only() {
        let t = Instant::now();
        let at = |now| Reading::new(7, t, t + 10 * MS, 3 * MS, now);
        let r = at(t + 9 * MS);
        assert_eq!((r.get(), r.last()), (Some(7), Some(7)));
        assert_eq!((r.at(), r.valid_until()), (Some(t), Some(t + 10 * MS)));
        assert_eq!(r.interval(), 3 * MS);
        assert!(r.reference().is_none());
        let r = at(t + 10 * MS);
        assert_eq!((r.get(), r.last()), (None, Some(7)));
        assert_eq!(r.to_string(), "-");
        let none = Reading::<u64>::default();
        assert_eq!((none.get(), none.last(), none.at()), (None, None, None));
    }

    #[test]
    fn a_measured_zero_is_a_value() {
        let t = Instant::now();
        let r = Reading::new(Duration::ZERO, t, t + MS, Duration::ZERO, t);
        assert_eq!(r.get(), Some(Duration::ZERO));
        assert_eq!(r.to_string(), "0ms");
    }

    #[test]
    fn text_has_short_units() {
        let t = Instant::now();
        let bytes = |n| Reading::momentary(n, t).bytes().to_string();
        for (n, text) in [
            (0, "0B"),
            (999, "999B"),
            (1000, "1KB"),
            (380_400, "380KB"),
            (999_499, "999KB"),
            (999_500, "1.0MB"),
            (1_234_000, "1.2MB"),
            (999_949_999, "999.9MB"),
            (999_950_000, "1.0GB"),
            (u64::MAX, "18.4EB"),
        ] {
            assert_eq!(bytes(n), text);
        }
        assert_eq!(
            Reading::momentary(2_500_000, t).rate().to_string(),
            "2.5MB/s"
        );
        assert_eq!(Reading::momentary(12, t).to_string(), "12");
        let time = |us| {
            let d = Duration::from_micros(us);
            Reading::new(d, t, t + MS, Duration::ZERO, t).to_string()
        };
        for (us, text) in [
            (9_940, "9.9ms"),
            (9_000, "9ms"),
            (10_400, "10ms"),
            (1_500_000, "1500ms"),
        ] {
            assert_eq!(time(us), text);
        }
    }

    #[test]
    fn a_loss_is_written_in_percent() {
        let t = Instant::now();
        let loss = |lost, sent| {
            let value = Loss {
                sent,
                lost,
                unit: None,
                carrier_id: None,
            };
            Reading::new(value, t, t + MS, MS, t).to_string()
        };
        assert_eq!(loss(0, 10), "0%");
        assert_eq!(loss(1, 10_000), "<0.1%");
        assert_eq!(loss(5, 10_000), "0.1%");
        assert_eq!(loss(15, 1000), "1.5%");
        assert_eq!(loss(1, 1), "100%");
        let counters = CarrierCounters {
            unit: LossUnit::TcpSegments,
            sent: 1000,
            lost: 3,
        };
        let counters = Reading::new(counters, t, t + MS, MS, t).to_string();
        assert_eq!(counters, "3 of 1000 tcp segments lost");
    }

    #[test]
    fn a_short_measurement_lives_for_another_window() {
        let second = Duration::from_secs(1);
        assert_eq!(flow_life(200 * MS), 200 * MS + second);
        assert_eq!(flow_life(3 * second), 6 * second);
    }
}
