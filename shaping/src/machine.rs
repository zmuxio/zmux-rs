//! The engine: state machines read from a definition, running on each pipe.

use std::collections::VecDeque;

mod structure;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use zmux::shaping::{AccountId, Budget, ChargeId, CreditAmount, Transfer};
use zmux::shaping::{
    Caps, DatagramPlan, DatagramView, Effects, Event, EventKind, Factory, Gate, Injection,
    InjectionAmount, Meters, ObservationWindow, Placement, RecordPlan, RecordView, ShapedPipe,
    Shaper, UnitPlan, gate_wait,
};

use crate::error::{Error, err};
use crate::json::{Json, known, parse};
use crate::limits::{Names, Use, switch};
use crate::random::Source;
use crate::value::{
    ALL_SCOPES, Family, Reader, Sampler, Scope, Value, idx32, int, parse_value, to_u32, to_usize,
};

type NewSource = Arc<dyn Fn() -> Box<dyn Source> + Send + Sync>;

/// The default of [`SizeLimits::max_slots`].
pub const DEFAULT_MAX_SLOTS: u64 = 4096;

/// Bounds of a definition's size. A set bound bounds as it is, zero allowing none; `None`
/// is no bound, the default of every field but [`max_slots`](Self::max_slots).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SizeLimits {
    /// Input bytes.
    pub max_bytes: Option<usize>,
    /// Machines.
    pub max_machines: Option<usize>,
    /// States per machine.
    pub max_states: Option<usize>,
    /// Actions per state.
    pub max_actions: Option<usize>,
    /// Transitions per state.
    pub max_transitions: Option<usize>,
    /// Segments per value or table.
    pub max_segments: Option<usize>,
    /// Counters and timers of all machines of a candidate together (default
    /// [`DEFAULT_MAX_SLOTS`]). They are declared by a number and allocated for each pipe,
    /// so a short document could otherwise ask for any amount of memory.
    pub max_slots: Option<u64>,
}

impl Default for SizeLimits {
    fn default() -> Self {
        Self {
            max_bytes: None,
            max_machines: None,
            max_states: None,
            max_actions: None,
            max_transitions: None,
            max_segments: None,
            max_slots: Some(DEFAULT_MAX_SLOTS),
        }
    }
}

impl SizeLimits {
    pub(crate) fn input(&self, n: usize) -> Result<(), Error> {
        over(n, self.max_bytes, "input bytes")
    }
}

pub(crate) fn over(n: usize, m: Option<usize>, what: &str) -> Result<(), Error> {
    match m {
        Some(m) if n > m => Err(err("limit", format!("{what}: {n}, limit {m}"))),
        _ => Ok(()),
    }
}

/// How configuration is read and run. The default is valid.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Options {
    new_source: Option<NewSource>,
    /// Bounds of a definition.
    pub limits: SizeLimits,
    /// The features this reader has, for the `requires` of a candidate.
    pub features: Vec<String>,
    /// A kind all of whose candidates are skipped has no entry, instead of an error.
    pub allow_unshaped: bool,
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("limits", &self.limits)
            .field("features", &self.features)
            .field("allow_unshaped", &self.allow_unshaped)
            .finish_non_exhaustive()
    }
}

impl Options {
    /// The random source of each compilation and each pipe; default: `ChaCha8` seeded
    /// from the operating system.
    #[must_use]
    pub fn with_source(mut self, f: impl Fn() -> Box<dyn Source> + Send + Sync + 'static) -> Self {
        self.new_source = Some(Arc::new(f));
        self
    }

    /// With `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: SizeLimits) -> Self {
        self.limits = limits;
        self
    }

    /// With the `features` of this reader.
    #[must_use]
    pub fn with_features(mut self, features: Vec<String>) -> Self {
        self.features = features;
        self
    }

    /// With [`Options::allow_unshaped`].
    #[must_use]
    pub fn with_allow_unshaped(mut self, allow: bool) -> Self {
        self.allow_unshaped = allow;
        self
    }

    pub(crate) fn sampler(&self) -> Sampler {
        self.new_source
            .as_ref()
            .map_or_else(Sampler::os, |f| Sampler::new(f()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trigger {
    RecordPlan,
    DatagramPlan,
    Outbound,
    InjectionAccepted,
    InjectionRejected,
    Enter,
    StreamOpen,
    StreamEnd,
    Timer(u32),
    Zero(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmp {
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Counter(u32),
    Len,
    Seq,
    StallLeft,
    EarnedBytes,
    WireOut,
    WindowOut,
    Left(AccountId),
    Consumed(AccountId),
    Ppm(AccountId),
}

#[derive(Debug, Clone)]
struct Cond {
    what: What,
    cmp: Cmp,
    value: Value,
}

#[derive(Debug, Clone)]
struct Transition {
    on: Trigger,
    to: u32,
    cond: Option<Cond>,
    prob: Option<Value>,
}

#[derive(Debug, Clone)]
enum Action {
    Inject {
        after: Value,
        amount: Value,
        target: bool,
        place: Placement,
        charge: Option<ChargeId>,
    },
    InjectCancel,
    Reset,
    Pause {
        after: Value,
    },
    Rate {
        rate: Value,
        burst: Option<Value>,
    },
    Timer {
        slot: u32,
        after: Value,
    },
    TimerCancel {
        slot: u32,
    },
    Set {
        slot: u32,
        value: Value,
    },
    Add {
        slot: u32,
        value: Value,
    },
    Sub {
        slot: u32,
        value: Value,
    },
    Weight {
        value: Value,
    },
    Release {
        account: AccountId,
        len: Value,
        lifetime: Value,
    },
    Credit {
        account: AccountId,
        amount: Value,
        target: bool,
    },
    Stop,
    Restart,
}

impl Action {
    fn values_mut(&mut self) -> [Option<&mut Value>; 2] {
        match self {
            Self::Inject { after, amount, .. } => [Some(after), Some(amount)],
            Self::Pause { after } | Self::Timer { after, .. } => [Some(after), None],
            Self::Rate { rate, burst } => [Some(rate), burst.as_mut()],
            Self::Set { value, .. }
            | Self::Add { value, .. }
            | Self::Sub { value, .. }
            | Self::Weight { value } => [Some(value), None],
            Self::Release { len, lifetime, .. } => [Some(len), Some(lifetime)],
            Self::Credit { amount, .. } => [Some(amount), None],
            _ => [None, None],
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Record {
    target: Option<Value>,
    max_len: Option<Value>,
    pad_to: Option<Value>,
    pad_multiple: Option<Value>,
    pad: Option<Value>,
    delay: Option<Value>,
    flush: bool,
    charge: Option<ChargeId>,
}

#[derive(Debug, Clone, Default)]
struct State {
    record: Option<Record>,
    datagram: Option<Record>,
    enter: Vec<Action>,
    next: Vec<Transition>,
}

#[derive(Debug, Clone)]
pub(crate) struct Machine {
    start: u32,
    counters: u32,
    timers: u32,
    states: Vec<State>,
}

fn req<'a>(x: &'a Json, k: &str, what: &str) -> Result<&'a Json, Error> {
    x.get(k).ok_or_else(|| err("type", format!("{what}.{k}")))
}

fn count(x: Option<&Json>, what: &str) -> Result<u32, Error> {
    let Some(x) = x else {
        return Ok(0);
    };
    match int(x) {
        Some(v) if v >= 0 => u32::try_from(v).map_err(|_| err("range", what.to_owned())),
        _ => Err(err("type", what.to_owned())),
    }
}

fn slot(x: &Json, limit: u32, what: &str) -> Result<u32, Error> {
    let v = x
        .get("slot")
        .and_then(int)
        .ok_or_else(|| err("type", format!("{what}.slot")))?;
    if v < 0 || v >= i128::from(limit) {
        return Err(err("reference", format!("{what}.slot")));
    }
    Ok(to_u32(v))
}

struct Ctx<'a, 'b> {
    reader: &'b Reader<'a>,
    names: &'b Names<'b>,
    n: usize,
    counters: u32,
    timers: u32,
}

impl Ctx<'_, '_> {
    fn value(&self, x: &Json, fam: Family, what: &str) -> Result<Value, Error> {
        parse_value(x, fam, self.reader, ALL_SCOPES, what)
    }

    fn opt(&self, r: &Json, k: &str, fam: Family) -> Result<Option<Value>, Error> {
        r.get(k).map(|x| self.value(x, fam, k)).transpose()
    }

    fn plan(&self, r: &Json, name: &str, fields: &[&str]) -> Result<Record, Error> {
        known(r, fields, name)?;
        if r.get("target").is_some() && (r.get("max_len").is_some() || r.get("pad_to").is_some()) {
            return Err(err("conflict", "target with max_len or pad_to"));
        }
        Ok(Record {
            target: self.opt(r, "target", Family::Length)?,
            max_len: self.opt(r, "max_len", Family::Length)?,
            pad_to: self.opt(r, "pad_to", Family::Length)?,
            pad_multiple: self.opt(r, "pad_multiple", Family::Length)?,
            pad: self.opt(r, "pad", Family::Length)?,
            delay: self.opt(r, "delay", Family::Time)?,
            flush: switch(r, "flush")?,
            charge: r.get("charge").map(|c| self.names.charge(c)).transpose()?,
        })
    }

    fn state(&self, x: &Json) -> Result<State, Error> {
        let limits = &self.reader.limits;
        known(x, &["record", "datagram", "enter", "next"], "state")?;
        let mut st = State::default();
        if let Some(r) = x.get("record") {
            st.record = Some(self.plan(
                r,
                "record",
                &[
                    "target",
                    "max_len",
                    "pad_to",
                    "pad_multiple",
                    "pad",
                    "delay",
                    "flush",
                    "charge",
                ],
            )?);
        }
        if let Some(r) = x.get("datagram") {
            st.datagram = Some(self.plan(
                r,
                "datagram",
                &["target", "pad_to", "pad_multiple", "pad", "delay", "charge"],
            )?);
        }
        if let Some(e) = x.get("enter") {
            let Json::Arr(list) = e else {
                return Err(err("type", "enter"));
            };
            over(list.len(), limits.max_actions, "actions")?;
            st.enter = list
                .iter()
                .map(|a| self.action(a))
                .collect::<Result<_, _>>()?;
        }
        if let Some(e) = x.get("next") {
            let Json::Arr(list) = e else {
                return Err(err("type", "next"));
            };
            over(list.len(), limits.max_transitions, "transitions")?;
            st.next = list
                .iter()
                .map(|t| self.transition(t))
                .collect::<Result<_, _>>()?;
        }
        Ok(st)
    }

    fn cancel(x: &Json) -> Result<bool, Error> {
        match x.get("cancel") {
            None => Ok(false),
            Some(Json::Bool(true)) => Ok(true),
            Some(_) => Err(err("type", "cancel")),
        }
    }

    fn action(&self, x: &Json) -> Result<Action, Error> {
        let Json::Obj(_) = x else {
            return Err(err("type", "action"));
        };
        let op = match x.get("op") {
            Some(Json::Str(s)) => s.as_str(),
            _ => return Err(err("type", "op")),
        };
        Ok(match op {
            "inject" => {
                known(
                    x,
                    &["op", "cancel", "after", "len", "to", "place", "charge"],
                    op,
                )?;
                if Self::cancel(x)? {
                    if ["after", "len", "to", "place", "charge"]
                        .iter()
                        .any(|key| x.get(key).is_some())
                    {
                        return Err(err("unknown_member", "inject cancel"));
                    }
                    Action::InjectCancel
                } else {
                    let after = x.get("after").map_or_else(
                        || Ok(Value::constant(0)),
                        |after| self.value(after, Family::Time, "after"),
                    )?;
                    let (amount, target) = match (x.get("len"), x.get("to")) {
                        (Some(len), None) => (len, false),
                        (None, Some(to)) => (to, true),
                        _ => {
                            return Err(err(
                                "conflict",
                                "inject requires exactly one of len and to",
                            ));
                        }
                    };
                    let place = match x.get("place") {
                        None => Placement::default(),
                        Some(Json::Str(place)) => {
                            place.parse().map_err(|()| err("type", "inject.place"))?
                        }
                        _ => return Err(err("type", "inject.place")),
                    };
                    Action::Inject {
                        after,
                        amount: self.value(
                            amount,
                            Family::Length,
                            if target { "to" } else { "len" },
                        )?,
                        target,
                        place,
                        charge: x.get("charge").map(|c| self.names.charge(c)).transpose()?,
                    }
                }
            }
            "reset" => {
                known(x, &["op"], op)?;
                Action::Reset
            }
            "pause" => {
                known(x, &["op", "after"], op)?;
                Action::Pause {
                    after: self.value(req(x, "after", op)?, Family::Time, "after")?,
                }
            }
            "rate" => {
                known(x, &["op", "rate", "burst"], op)?;
                Action::Rate {
                    rate: self.value(req(x, "rate", op)?, Family::Rate, "rate")?,
                    burst: self.opt(x, "burst", Family::Length)?,
                }
            }
            "timer" => {
                known(x, &["op", "slot", "cancel", "after"], op)?;
                let s = slot(x, self.timers, op)?;
                if Self::cancel(x)? {
                    if x.get("after").is_some() {
                        return Err(err("unknown_member", "timer cancel"));
                    }
                    Action::TimerCancel { slot: s }
                } else {
                    Action::Timer {
                        slot: s,
                        after: self.value(req(x, "after", op)?, Family::Time, "after")?,
                    }
                }
            }
            "set" | "add" | "sub" => {
                known(x, &["op", "slot", "value"], op)?;
                let s = slot(x, self.counters, op)?;
                let value = self.value(req(x, "value", op)?, Family::Counter, "value")?;
                match op {
                    "set" => Action::Set { slot: s, value },
                    "add" => Action::Add { slot: s, value },
                    _ => Action::Sub { slot: s, value },
                }
            }
            "weight" => {
                known(x, &["op", "value"], op)?;
                Action::Weight {
                    value: self.value(req(x, "value", op)?, Family::Weight, "value")?,
                }
            }
            "release" => {
                known(x, &["op", "account", "len", "for"], op)?;
                let account = req(x, "account", op)?;
                let (len, lifetime) = (req(x, "len", op)?, req(x, "for", op)?);
                Action::Release {
                    account: self.names.account(account, Use::Release)?,
                    len: self.value(len, Family::Counter, "len")?,
                    lifetime: self.value(lifetime, Family::Time, "for")?,
                }
            }
            "credit" => {
                known(x, &["op", "account", "len", "to"], op)?;
                let account = self.names.account(req(x, "account", op)?, Use::Credit)?;
                let (amount, target) = match (x.get("len"), x.get("to")) {
                    (Some(len), None) => (len, false),
                    (None, Some(to)) => (to, true),
                    _ => {
                        return Err(err("conflict", "credit requires exactly one of len and to"));
                    }
                };
                Action::Credit {
                    account,
                    amount: self.value(
                        amount,
                        Family::Counter,
                        if target { "to" } else { "len" },
                    )?,
                    target,
                }
            }
            "stop" | "restart" => {
                known(x, &["op"], op)?;
                if op == "stop" {
                    Action::Stop
                } else {
                    Action::Restart
                }
            }
            _ => return Err(err("type", format!("op {op}"))),
        })
    }

    fn transition(&self, x: &Json) -> Result<Transition, Error> {
        known(x, &["on", "slot", "to", "if", "prob"], "transition")?;
        let on = req(x, "on", "transition")?;
        let to = int(req(x, "to", "transition")?).ok_or_else(|| err("type", "to"))?;
        if to < 0 || to >= self.n as i128 {
            return Err(err("reference", "to"));
        }
        let Json::Str(on) = on else {
            return Err(err("type", "on"));
        };
        let on = match on.as_str() {
            "timer" => Trigger::Timer(slot(x, self.timers, "timer")?),
            "zero" => Trigger::Zero(slot(x, self.counters, "zero")?),
            other => {
                let t = match other {
                    "record_plan" => Trigger::RecordPlan,
                    "datagram_plan" => Trigger::DatagramPlan,
                    "outbound" => Trigger::Outbound,
                    "injection_accepted" => Trigger::InjectionAccepted,
                    "injection_rejected" => Trigger::InjectionRejected,
                    "enter" => Trigger::Enter,
                    "stream_open" => Trigger::StreamOpen,
                    "stream_end" => Trigger::StreamEnd,
                    _ => return Err(err("type", format!("on {other}"))),
                };
                if x.get("slot").is_some() {
                    return Err(err("unknown_member", "slot"));
                }
                t
            }
        };
        let cond = x.get("if").map(|c| self.cond(c)).transpose()?;
        let prob = self.opt(x, "prob", Family::Ppm)?;
        Ok(Transition {
            on,
            to: to_u32(to),
            cond,
            prob,
        })
    }

    fn cond(&self, c: &Json) -> Result<Cond, Error> {
        known(c, &["what", "slot", "account", "cmp", "value"], "if")?;
        let Json::Str(w) = req(c, "what", "if")? else {
            return Err(err("type", "if.what"));
        };
        let account = |used: fn(AccountId) -> What| {
            let account = req(c, "account", "if")?;
            self.names.account(account, Use::Read).map(used)
        };
        let what = match w.as_str() {
            "counter" => What::Counter(slot(c, self.counters, "if")?),
            "len" => What::Len,
            "seq" => What::Seq,
            "stall_left" => What::StallLeft,
            "earned_bytes" => What::EarnedBytes,
            "wire_out" => What::WireOut,
            "window_out" => What::WindowOut,
            "left" => account(What::Left)?,
            "consumed" => account(What::Consumed)?,
            "ppm" => account(What::Ppm)?,
            _ => return Err(err("type", "if.what")),
        };
        if !matches!(what, What::Counter(_)) && c.get("slot").is_some() {
            return Err(err("unknown_member", "if.slot"));
        }
        if !matches!(what, What::Left(_) | What::Consumed(_) | What::Ppm(_))
            && c.get("account").is_some()
        {
            return Err(err("unknown_member", "if.account"));
        }
        let cmp = match req(c, "cmp", "if")? {
            Json::Str(s) => match s.as_str() {
                "lt" => Cmp::Lt,
                "le" => Cmp::Le,
                "eq" => Cmp::Eq,
                "ne" => Cmp::Ne,
                "ge" => Cmp::Ge,
                "gt" => Cmp::Gt,
                _ => return Err(err("type", "if.cmp")),
            },
            _ => return Err(err("type", "if.cmp")),
        };
        Ok(Cond {
            what,
            cmp,
            value: self.value(req(c, "value", "if")?, Family::Counter, "if.value")?,
        })
    }
}

pub(crate) fn parse_machines(
    x: &Json,
    reader: &Reader<'_>,
    names: &Names<'_>,
) -> Result<Vec<Machine>, Error> {
    parse_with_layout(x, reader, names, &[])
}

fn parse_with_layout(
    x: &Json,
    reader: &Reader<'_>,
    names: &Names<'_>,
    layout: &[Trigger],
) -> Result<Vec<Machine>, Error> {
    let Json::Arr(list) = x else {
        return Err(err("type", "machines"));
    };
    if list.is_empty() {
        return Err(err("type", "machines"));
    }
    over(list.len(), reader.limits.max_machines, "machines")?;
    let machines = list
        .iter()
        .map(|m| parse_machine(m, reader, names))
        .collect::<Result<Vec<_>, _>>()?;
    structure::validate(&machines, layout)?;
    Ok(machines)
}

fn parse_machine(x: &Json, reader: &Reader<'_>, names: &Names<'_>) -> Result<Machine, Error> {
    known(x, &["start", "counters", "timers", "states"], "machine")?;
    let start = int(req(x, "start", "machine")?).ok_or_else(|| err("type", "machine.start"))?;
    if start < 0 {
        return Err(err("type", "machine.start"));
    }
    let counters = count(x.get("counters"), "machine.counters")?;
    let timers = count(x.get("timers"), "machine.timers")?;
    reader.use_slots(counters)?;
    reader.use_slots(timers)?;
    let Json::Arr(list) = req(x, "states", "machine")? else {
        return Err(err("type", "states"));
    };
    if list.is_empty() {
        return Err(err("type", "states"));
    }
    over(list.len(), reader.limits.max_states, "states")?;
    if start >= list.len() as i128 {
        return Err(err("reference", "start"));
    }
    let cx = Ctx {
        reader,
        names,
        n: list.len(),
        counters,
        timers,
    };
    let states = list.iter().map(|s| cx.state(s)).collect::<Result<_, _>>()?;
    Ok(Machine {
        start: to_u32(start),
        counters,
        timers,
        states,
    })
}

#[cfg(test)]
fn on_cycle(adj: &[Vec<usize>]) -> Vec<bool> {
    let mut result = vec![false; adj.len()];
    for group in cycle_components(adj) {
        for i in group {
            result[i] = true;
        }
    }
    result
}

/// Tarjan's strongly connected components without recursion. Retain cyclic components.
fn cycle_components(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut out = Vec::new();
    let mut index = vec![0usize; n]; // 0: not visited
    let mut low = vec![0usize; n];
    let mut open = vec![false; n];
    let mut comp: Vec<usize> = Vec::new();
    let mut calls: Vec<(usize, usize)> = Vec::new();
    let mut clock = 0;
    for root in 0..n {
        if index[root] != 0 {
            continue;
        }
        clock += 1;
        index[root] = clock;
        low[root] = clock;
        open[root] = true;
        comp.push(root);
        calls.push((root, 0));
        while let Some(&mut (v, ref mut next)) = calls.last_mut() {
            if let Some(&w) = adj[v].get(*next) {
                *next += 1;
                if index[w] == 0 {
                    clock += 1;
                    index[w] = clock;
                    low[w] = clock;
                    open[w] = true;
                    comp.push(w);
                    calls.push((w, 0));
                } else if open[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            calls.pop();
            if let Some(&(p, _)) = calls.last() {
                low[p] = low[p].min(low[v]);
            }
            if low[v] != index[v] {
                continue;
            }
            let first = comp.iter().rposition(|&w| w == v).expect("on the stack");
            if comp.len() - first > 1 || adj[v].contains(&v) {
                out.push(comp[first..].to_vec());
            }
            for w in comp.drain(first..) {
                open[w] = false;
            }
        }
    }
    out
}

/// Recovery requirements independent of the session's preamble policy.
#[derive(Clone, Copy, Default)]
struct GateBounds {
    wait: Duration,
    slowest: Option<u64>,
}

impl GateBounds {
    fn collect(machines: &[Machine]) -> Self {
        let mut bounds = Self::default();
        for action in machines
            .iter()
            .flat_map(|m| &m.states)
            .flat_map(|s| &s.enter)
        {
            let Action::Rate { rate, burst } = action else {
                continue;
            };
            let default_burst = zmux::__private::record::ZMUX_MAX_RECORD_SIZE;
            let burst = burst.as_ref().map_or(default_burst, |burst| {
                burst
                    .reachable()
                    .map(|(lo, hi)| if lo == 0 { hi.max(default_burst) } else { hi })
                    .max()
                    .unwrap_or(0)
            });
            for (lo, hi) in rate.reachable().filter(|&(_, hi)| hi != 0) {
                let lo = lo.max(1);
                bounds.slowest = Some(bounds.slowest.map_or(lo, |rate| rate.min(lo)));
                bounds.wait = bounds.wait.max(gate_wait(lo, burst, 0));
                let next_quantum = lo.div_ceil(1000) * 1000;
                if next_quantum <= hi {
                    bounds.wait = bounds.wait.max(gate_wait(next_quantum, burst, 0));
                }
            }
        }
        bounds
    }

    fn for_preamble(self, preamble: u64) -> Duration {
        self.wait.max(
            self.slowest
                .map_or(Duration::ZERO, |rate| gate_wait(rate, 0, preamble)),
        )
    }
}

pub(crate) struct Program {
    machines: Vec<Machine>,
    caps: Caps,
    pipe_slots: usize,
    counters: usize,
    timers: usize,
    /// Queue room by the structure: no event grows it further.
    queue: usize,
    shared: Vec<u64>,
    options: Options,
    gate_bounds: GateBounds,
}

/// Settles the `shared` values and places the `pipe` ones, in definition order.
fn settle(machines: &mut [Machine], s: &mut Sampler, shared: &mut Vec<u64>) -> usize {
    let mut slots = 0;
    let mut one = |v: &mut Value| {
        if v.scope == Scope::Pipe {
            v.slot = slots;
            slots += 1;
        } else {
            v.settle(s, shared);
        }
    };
    for m in machines {
        for st in &mut m.states {
            for r in [&mut st.record, &mut st.datagram].into_iter().flatten() {
                for v in [
                    &mut r.target,
                    &mut r.max_len,
                    &mut r.pad_to,
                    &mut r.pad_multiple,
                    &mut r.pad,
                    &mut r.delay,
                ]
                .into_iter()
                .flatten()
                {
                    one(v);
                }
            }
            for a in &mut st.enter {
                for v in a.values_mut().into_iter().flatten() {
                    one(v);
                }
            }
            for t in &mut st.next {
                if let Some(c) = &mut t.cond {
                    one(&mut c.value);
                }
                if let Some(p) = &mut t.prob {
                    one(p);
                }
            }
        }
    }
    slots
}

pub(crate) fn compile(
    mut machines: Vec<Machine>,
    include_control: bool,
    s: &mut Sampler,
    shared: &mut Vec<u64>,
    options: Options,
) -> Program {
    let gate_bounds = GateBounds::collect(&machines);
    let first = shared.len();
    let pipe_slots = settle(&mut machines, s, shared);
    let mut caps = Caps::PLAN;
    if include_control {
        caps = caps | Caps::INCLUDE_CONTROL;
    }
    // No enter or zero cycle: a drain enters a state at most once.
    let mut queue = 0;
    for m in &machines {
        queue += 1;
        for st in &m.states {
            if st.datagram.is_some() {
                caps = caps | Caps::DATAGRAM_PLAN;
            }
            if st
                .enter
                .iter()
                .any(|a| matches!(a, Action::Reset | Action::Inject { target: true, .. }))
            {
                caps = caps | Caps::BUDGET;
            }
            for t in &st.next {
                match t.on {
                    Trigger::Outbound => caps = caps | Caps::OUTBOUND,
                    Trigger::DatagramPlan => caps = caps | Caps::DATAGRAM_PLAN,
                    Trigger::StreamOpen | Trigger::StreamEnd => caps = caps | Caps::STREAMS,
                    _ => {}
                }
                if t.cond
                    .as_ref()
                    .is_some_and(|c| !matches!(c.what, What::Counter(_) | What::Len | What::Seq))
                {
                    caps = caps | Caps::BUDGET;
                }
            }
            queue += 1 + st.enter.len();
        }
    }
    Program {
        caps,
        pipe_slots,
        counters: machines.iter().map(|m| m.counters as usize).sum(),
        timers: machines.iter().map(|m| m.timers as usize).sum(),
        queue,
        shared: shared[first..].to_vec(),
        machines,
        options,
        gate_bounds,
    }
}

/// A [`Factory`] running a definition.
#[derive(Clone)]
pub struct MachineFactory(pub(crate) Arc<Program>);

impl fmt::Debug for MachineFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineFactory").finish_non_exhaustive()
    }
}

impl MachineFactory {
    /// Reads a definition: a JSON object with `machines` and optional `tables`. The
    /// accounts and charges it names are those of the built-in budget
    /// ([`Budget::lightweight`]); a definition under another budget is a candidate of a
    /// [`Bundle`](crate::Bundle).
    ///
    /// # Errors
    ///
    /// Fails if `b` exceeds the input limit, is not valid JSON, or a machine, table or
    /// member is malformed, out of range or exceeds the size limits.
    pub fn from_json(b: &[u8], options: Options) -> Result<Self, Error> {
        options.limits.input(b.len())?;
        let doc = parse(b)?;
        known(
            &doc,
            &["machines", "tables", "include_control"],
            "definition",
        )?;
        let tables = doc.get("tables");
        if tables.is_some_and(|t| !matches!(t, Json::Obj(_))) {
            return Err(err("type", "tables"));
        }
        let reader = Reader::new(tables, options.limits);
        let budget = Budget::lightweight();
        let names = Names::new(&budget, &budget);
        let machines = parse_machines(req(&doc, "machines", "definition")?, &reader, &names)?;
        let mut s = options.sampler();
        let mut shared = Vec::new();
        let program = compile(
            machines,
            switch(&doc, "include_control")?,
            &mut s,
            &mut shared,
            options,
        );
        if program.gate_bounds.wait > budget.max_added_delay {
            return Err(err(
                "conflict",
                format!(
                    "rate and burst require {:?} of added delay",
                    program.gate_bounds.wait
                ),
            ));
        }
        names.check()?;
        Ok(Self(Arc::new(program)))
    }

    /// A new instance.
    #[must_use]
    pub fn shaper(&self) -> MachineShaper {
        MachineShaper::new(&self.0)
    }

    /// The `shared` values, in the order they were drawn.
    #[must_use]
    pub fn shared(&self) -> &[u64] {
        &self.0.shared
    }

    /// What its instances ask for.
    #[must_use]
    pub fn capabilities(&self) -> Caps {
        self.0.caps
    }
}

impl Factory for MachineFactory {
    fn shaper(&self, _: &ShapedPipe) -> Option<Box<dyn Shaper>> {
        Some(Box::new(MachineFactory::shaper(self)))
    }

    fn required_gate_wait(&self, preamble: u64) -> Duration {
        self.0.gate_bounds.for_preamble(preamble)
    }
}

#[derive(Clone, Copy)]
struct Queued {
    machine: u32,
    gen_: u64,
    trigger: Trigger,
}

/// The [`Shaper`] of one pipe.
pub struct MachineShaper {
    p: Arc<Program>,
    run: Run,
    samples: usize,
    preview: Option<Box<Run>>,
    first: Option<Box<Run>>,
}

#[derive(Clone)]
struct Run {
    src: Sampler,
    cur: Vec<u32>,
    gens: Vec<u64>,
    /// Offsets of each machine's counters and timers.
    ctr_at: Vec<u32>,
    tm_at: Vec<u32>,
    ctr: Vec<u64>,
    tm: Vec<Option<u64>>,
    injection: Option<Injection>,
    windows: Vec<u64>,
    changed_windows: Vec<bool>,
    stream: Option<u64>,
    peer_uni: bool,
    request_seq: u64,
    rate: Vec<(u64, u64)>,
    weight: Vec<u32>,
    kept: Vec<Option<u64>>,
    q: VecDeque<Queued>,
    due: Vec<(u64, u32, u32)>,
    pause_until: u64,
    seq: u64,
    len: u64,
    meters: Meters,
    now: u64,
    stop: bool,
    last_inject: Option<Injection>,
    transfers: Vec<Transfer>,
    last_wake: Option<u64>,
    last_gate: Gate,
    last_weight: u32,
}

impl fmt::Debug for MachineShaper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MachineShaper")
            .field("seq", &self.run.seq)
            .finish_non_exhaustive()
    }
}

impl MachineShaper {
    fn new(p: &Arc<Program>) -> Self {
        let n = p.machines.len();
        let (mut ctr_at, mut tm_at) = (Vec::with_capacity(n), Vec::with_capacity(n));
        let (mut c, mut t) = (0, 0);
        for m in &p.machines {
            ctr_at.push(c);
            tm_at.push(t);
            c += m.counters;
            t += m.timers;
        }
        Self {
            samples: 0,
            preview: None,
            first: None,
            run: Run {
                src: p.options.sampler(),
                cur: p.machines.iter().map(|m| m.start).collect(),
                gens: vec![0; n],
                ctr_at,
                tm_at,
                ctr: vec![0; p.counters],
                tm: vec![None; p.timers],
                injection: None,
                windows: vec![0; n],
                changed_windows: vec![false; n],
                stream: None,
                peer_uni: false,
                request_seq: 0,
                rate: vec![(0, 0); n],
                weight: vec![0; n],
                kept: vec![None; p.pipe_slots],
                q: VecDeque::with_capacity(p.queue),
                due: Vec::with_capacity(p.timers),
                pause_until: 0,
                seq: 0,
                len: 0,
                meters: Meters::default(),
                now: 0,
                stop: false,
                last_inject: None,
                transfers: Vec::new(),
                last_wake: None,
                last_gate: Gate::default(),
                last_weight: 0,
            },
            p: p.clone(),
        }
    }

    /// The current state of each machine.
    #[must_use]
    pub fn states(&self) -> &[u32] {
        &self.run.cur
    }

    /// The counters of machine `m`; `None` for no such machine.
    #[must_use]
    pub fn counters(&self, m: usize) -> Option<&[u64]> {
        let at = *self.run.ctr_at.get(m)? as usize;
        self.run
            .ctr
            .get(at..at + self.p.machines.get(m)?.counters as usize)
    }
}

impl Run {
    fn snapshot<'a>(slot: &'a mut Option<Box<Self>>, current: &Self) -> &'a mut Self {
        if let Some(run) = slot {
            run.copy_state(current);
            run
        } else {
            let mut run = current.clone();
            // A committed snapshot becomes the live run, so keep the reserved
            // capacity of the event queue and timer scratch buffer.
            run.q.reserve_exact(current.q.capacity() - run.q.len());
            run.due
                .reserve_exact(current.due.capacity() - run.due.len());
            slot.insert(Box::new(run))
        }
    }

    fn copy_state(&mut self, current: &Self) {
        self.src.clone_from(&current.src);
        self.cur.clone_from(&current.cur);
        self.gens.clone_from(&current.gens);
        self.ctr_at.clone_from(&current.ctr_at);
        self.tm_at.clone_from(&current.tm_at);
        self.ctr.clone_from(&current.ctr);
        self.tm.clone_from(&current.tm);
        self.injection.clone_from(&current.injection);
        self.windows.clone_from(&current.windows);
        self.changed_windows.clone_from(&current.changed_windows);
        self.stream.clone_from(&current.stream);
        self.peer_uni.clone_from(&current.peer_uni);
        self.request_seq.clone_from(&current.request_seq);
        self.rate.clone_from(&current.rate);
        self.weight.clone_from(&current.weight);
        self.kept.clone_from(&current.kept);
        self.q.clone_from(&current.q);
        self.due.clone_from(&current.due);
        self.pause_until.clone_from(&current.pause_until);
        self.seq.clone_from(&current.seq);
        self.len.clone_from(&current.len);
        self.meters.clone_from(&current.meters);
        self.now.clone_from(&current.now);
        self.stop.clone_from(&current.stop);
        self.last_inject.clone_from(&current.last_inject);
        self.transfers.clone_from(&current.transfers);
        self.last_wake.clone_from(&current.last_wake);
        self.last_gate.clone_from(&current.last_gate);
        self.last_weight.clone_from(&current.last_weight);
    }

    fn sample(&mut self, p: &Program, view: &RecordView) -> RecordPlan {
        let run = self;
        let mut plan = RecordPlan::default();
        run.now = view.now;
        if run.stop {
            return plan;
        }
        run.stream = None;
        run.peer_uni = false;
        run.meters = view.meters.clone();
        let mut unit = UnitPlan::default();
        for (m, def) in p.machines.iter().enumerate() {
            if let Some(r) = &def.states[run.cur[m] as usize].record {
                let cut = run.draw_unit(r, &mut unit);
                if cut != 0 && (plan.max_len == 0 || cut < plan.max_len) {
                    plan.max_len = cut;
                }
                plan.flush |= r.flush;
                plan.charge = plan.charge.or(r.charge);
            }
        }
        plan.pad_to = unit.pad_to;
        plan.pad_multiple = unit.pad_multiple;
        plan.pad = unit.pad;
        plan.delay = unit.delay;
        run.fire(p, Trigger::RecordPlan, 0, None);
        run.seq += 1;
        plan.stop = run.stop;
        run.effects(&mut plan.effects);
        plan
    }

    #[inline]
    fn val(&mut self, v: &Value) -> u64 {
        if v.scope == Scope::Pipe {
            if let Some(x) = self.kept[v.slot] {
                return x;
            }
            let x = self.src.draw(v);
            self.kept[v.slot] = Some(x);
            return x;
        }
        self.src.draw(v)
    }

    fn fire(&mut self, p: &Program, trigger: Trigger, len: u64, only: Option<u32>) {
        self.len = len;
        match only {
            Some(m) => self.push(m, trigger),
            None => {
                for m in 0..idx32(p.machines.len()) {
                    self.push(m, trigger);
                }
            }
        }
        self.drain(p);
    }

    #[inline]
    fn push(&mut self, machine: u32, trigger: Trigger) {
        self.q.push_back(Queued {
            machine,
            gen_: self.gens[machine as usize],
            trigger,
        });
    }

    fn drain(&mut self, p: &Program) {
        while let Some(e) = self.q.pop_front() {
            if e.gen_ == self.gens[e.machine as usize] {
                self.step(p, e.machine, e.trigger);
            }
        }
    }

    fn step(&mut self, p: &Program, m: u32, trigger: Trigger) {
        let st = &p.machines[m as usize].states[self.cur[m as usize] as usize];
        for t in &st.next {
            if t.on != trigger {
                continue;
            }
            if let Some(c) = &t.cond
                && !self.cond(m, c)
            {
                continue;
            }
            if let Some(v) = &t.prob {
                let x = self.val(v);
                if !self.src.prob(x) {
                    continue;
                }
            }
            self.enter(p, m, t.to);
            return;
        }
    }

    fn cond(&mut self, m: u32, c: &Cond) -> bool {
        let x = match c.what {
            What::Counter(s) => self.ctr[(self.ctr_at[m as usize] + s) as usize],
            What::Len => self.len,
            What::Seq => self.seq,
            What::StallLeft => self.meters.stall_left,
            What::EarnedBytes => self.meters.earned_bytes,
            What::WireOut => self.meters.wire_out,
            What::WindowOut => self.meters.window(self.window(m)),
            What::Left(account) => self.meters.account(account).left,
            What::Consumed(account) => self.meters.account(account).consumed,
            What::Ppm(account) => self.meters.account(account).ppm(),
        };
        let y = self.val(&c.value);
        match c.cmp {
            Cmp::Lt => x < y,
            Cmp::Le => x <= y,
            Cmp::Eq => x == y,
            Cmp::Ne => x != y,
            Cmp::Ge => x >= y,
            Cmp::Gt => x > y,
        }
    }

    fn enter(&mut self, p: &Program, m: u32, to: u32) {
        let i = m as usize;
        let mut state = to;
        'restart: loop {
            self.cur[i] = state;
            self.gens[i] += 1;
            for a in &p.machines[i].states[state as usize].enter {
                if matches!(a, Action::Restart) {
                    state = p.machines[i].start;
                    continue 'restart;
                }
                self.act(m, a);
            }
            self.push(m, Trigger::Enter);
            break;
        }
    }

    fn window(&self, owner: u32) -> ObservationWindow {
        ObservationWindow {
            owner,
            id: self.windows[owner as usize],
        }
    }

    fn counter(&mut self, m: u32, s: u32, op: impl FnOnce(u64) -> u64, set: bool) {
        let at = (self.ctr_at[m as usize] + s) as usize;
        let was = self.ctr[at];
        self.ctr[at] = op(was);
        if self.ctr[at] == 0 && (was != 0 || !set) {
            self.push(m, Trigger::Zero(s));
        }
    }

    fn act(&mut self, m: u32, action: &Action) {
        let i = m as usize;
        match action {
            Action::Release {
                account,
                len,
                lifetime,
            } => {
                let len = self.val(len);
                if len != 0 {
                    let for_us = self.val(lifetime);
                    self.transfers.push(Transfer::Release {
                        account: *account,
                        len,
                        for_us,
                    });
                }
            }
            Action::Credit {
                account,
                amount,
                target,
            } => {
                let amount = self.val(amount);
                if amount != 0 {
                    let amount = if *target {
                        CreditAmount::To(amount)
                    } else {
                        CreditAmount::Len(amount)
                    };
                    self.transfers.push(Transfer::Credit {
                        account: *account,
                        amount,
                    });
                }
            }
            Action::Inject {
                after,
                amount,
                target,
                place,
                charge,
            } => {
                let after = self.val(after);
                let amount = self.val(amount);
                let first = *place == Placement::MergeStreamFirstFrame;
                if first && self.peer_uni {
                    return;
                }
                self.request_seq = self.request_seq.wrapping_add(1).max(1);
                let amount = if *target {
                    InjectionAmount::To {
                        bytes: amount,
                        window: self.window(m),
                    }
                } else {
                    InjectionAmount::Len(to_usize(amount))
                };
                let mut request = Injection::new(
                    self.request_seq,
                    self.now.saturating_add(after),
                    amount,
                    *place,
                );
                request.owner = m;
                request.stream_id = if first { self.stream } else { None };
                request.charge = *charge;
                self.injection = Some(request);
            }
            Action::InjectCancel => {
                if self.injection.is_some_and(|r| r.owner == m) {
                    self.injection = None;
                }
            }
            Action::Reset => {
                self.windows[i] = self.windows[i].wrapping_add(1);
                self.changed_windows[i] = true;
                if self
                    .injection
                    .is_some_and(|r| r.owner == m && matches!(r.amount, InjectionAmount::To { .. }))
                {
                    self.injection = None;
                }
            }
            Action::Restart => {}
            Action::Pause { after } => {
                let after = self.val(after);
                if after != 0 {
                    self.pause_until = self.pause_until.max(self.now.saturating_add(after));
                }
            }
            Action::Rate { rate, burst } => {
                let r = self.val(rate);
                let b = burst.as_ref().map_or(0, |b| self.val(b));
                self.rate[i] = (r, b);
            }
            Action::Timer { slot, after } => {
                let after = self.val(after);
                let at = (self.tm_at[i] + slot) as usize;
                self.tm[at] = Some(self.now.saturating_add(after));
            }
            Action::TimerCancel { slot } => self.tm[(self.tm_at[i] + slot) as usize] = None,
            Action::Set { slot, value } => {
                let x = self.val(value);
                self.counter(m, *slot, |_| x, true);
            }
            Action::Add { slot, value } => {
                let x = self.val(value);
                self.counter(m, *slot, |c| c.saturating_add(x), false);
            }
            Action::Sub { slot, value } => {
                let x = self.val(value);
                self.counter(m, *slot, |c| c.saturating_sub(x), false);
            }
            Action::Weight { value } => {
                let w = u32::try_from(self.val(value)).unwrap_or(u32::MAX);
                if w != 0 {
                    self.weight[i] = w;
                }
            }
            Action::Stop => self.stop = true,
        }
    }

    /// What changed since the last entrance.
    fn effects(&mut self, out: &mut Effects) {
        out.transfers.append(&mut self.transfers);
        for (owner, changed) in self.changed_windows.iter_mut().enumerate() {
            if std::mem::take(changed) {
                out.reset.push(ObservationWindow {
                    owner: idx32(owner),
                    id: self.windows[owner],
                });
            }
        }
        if self.injection != self.last_inject {
            out.inject = Some(self.injection);
            self.last_inject = self.injection;
        }
        let wake = self.tm.iter().flatten().copied().min();
        if wake != self.last_wake {
            out.wake = Some(wake);
            self.last_wake = wake;
        }
        let mut rb = (0, 0);
        for &(r, b) in &self.rate {
            if r != 0 && (rb.0 == 0 || r < rb.0) {
                rb = (r, b);
            }
        }
        let gate = Gate::new(self.pause_until, rb.0, rb.1);
        if gate != self.last_gate {
            out.gate = Some(gate);
            self.last_gate = gate;
        }
        let w = self
            .weight
            .iter()
            .copied()
            .filter(|w| *w != 0)
            .min()
            .unwrap_or(0);
        if w != self.last_weight {
            out.weight = Some(w);
            self.last_weight = w;
        }
    }

    fn draw_unit(&mut self, r: &Record, plan: &mut UnitPlan) -> usize {
        let cut = if let Some(v) = &r.target {
            let size = to_usize(self.val(v));
            plan.pad_to = plan.pad_to.max(size);
            size
        } else {
            r.max_len.as_ref().map_or(0, |v| to_usize(self.val(v)))
        };
        if let Some(v) = &r.pad_to {
            plan.pad_to = plan.pad_to.max(to_usize(self.val(v)));
        }
        if let Some(v) = &r.pad_multiple {
            plan.pad_multiple = plan.pad_multiple.max(to_usize(self.val(v)));
        }
        if let Some(v) = &r.pad {
            plan.pad = plan
                .pad
                .saturating_add(to_usize(self.val(v)))
                .min((1 << 31) - 1);
        }
        if let Some(v) = &r.delay {
            plan.delay = plan.delay.max(Duration::from_micros(self.val(v)));
        }
        cut
    }
}

impl Shaper for MachineShaper {
    fn capabilities(&self) -> Caps {
        self.p.caps
    }

    fn required_gate_wait(&self, preamble: u64) -> Duration {
        self.p.gate_bounds.for_preamble(preamble)
    }

    fn begin_records(&mut self) {
        Run::snapshot(&mut self.preview, &self.run);
        self.samples = 0;
    }

    fn sample_record(&mut self, view: &RecordView) -> RecordPlan {
        let preview = self.preview.as_mut().expect("open record cursor");
        if self.samples == 1 {
            Run::snapshot(&mut self.first, preview);
        }
        self.samples += 1;
        preview.sample(&self.p, view)
    }

    fn finish_records(&mut self, accepted: usize) {
        let chosen = match accepted {
            0 => return,
            n if n == self.samples => self.preview.as_mut().expect("open cursor"),
            1 => self.first.as_mut().expect("first sample"),
            _ => panic!("invalid record selection"),
        };
        self.run.src.accept(&chosen.src);
        std::mem::swap(&mut self.run.src, &mut chosen.src);
        std::mem::swap(&mut self.run, chosen);
    }

    fn plan_datagram(&mut self, view: &DatagramView, plan: &mut DatagramPlan) {
        let Self { p, run, .. } = self;
        run.now = view.now;
        if run.stop {
            return;
        }
        run.stream = None;
        run.peer_uni = false;
        run.meters = view.meters.clone();
        for (m, def) in p.machines.iter().enumerate() {
            if let Some(r) = &def.states[run.cur[m] as usize].datagram {
                run.draw_unit(r, &mut plan.unit);
                plan.unit.charge = plan.unit.charge.or(r.charge);
            }
        }
        run.fire(p, Trigger::DatagramPlan, view.len as u64, None);
        run.effects(&mut plan.effects);
        plan.effects.stop = run.stop;
    }

    fn on_event(&mut self, e: &Event, r: &mut Effects) {
        let Self { p, run, .. } = self;
        if run.stop || !e.kind.may_inject() {
            return;
        }
        run.now = e.now;
        run.meters = e.meters.clone();
        run.stream = if e.kind == EventKind::StreamOpen {
            e.stream
        } else {
            None
        };
        run.peer_uni = e.kind == EventKind::StreamOpen && e.peer_uni;
        match e.kind {
            EventKind::Start => {
                for (m, def) in p.machines.iter().enumerate() {
                    run.enter(p, idx32(m), def.start);
                }
                run.drain(p);
            }
            EventKind::Outbound => run.fire(p, Trigger::Outbound, e.len as u64, None),
            EventKind::InjectionAccepted | EventKind::InjectionRejected => {
                if e.request_id == 0 {
                    return;
                }
                let Some(owner) = e.request_owner else {
                    return;
                };
                if owner as usize >= p.machines.len() {
                    return;
                }
                if let Some(req) = run.injection.filter(|req| req.id == e.request_id) {
                    if req.owner != owner {
                        return;
                    }
                    run.injection = None;
                }
                if e.kind == EventKind::InjectionAccepted {
                    run.fire(p, Trigger::InjectionAccepted, e.len as u64, None);
                } else {
                    run.fire(p, Trigger::InjectionRejected, 0, Some(owner));
                }
            }
            EventKind::Timer => {
                let mut due = std::mem::take(&mut run.due);
                due.clear();
                for (m, def) in p.machines.iter().enumerate() {
                    let at = run.tm_at[m] as usize;
                    for s in 0..def.timers {
                        if let Some(d) = run.tm[at + s as usize].filter(|d| *d <= run.now) {
                            due.push((d, idx32(m), s));
                        }
                    }
                }
                due.sort_unstable();
                for &(d, m, s) in &due {
                    let at = (run.tm_at[m as usize] + s) as usize;
                    if run.tm[at] == Some(d) {
                        run.tm[at] = None;
                        run.fire(p, Trigger::Timer(s), 0, Some(m));
                    }
                }
                run.due = due;
            }
            EventKind::StreamOpen => run.fire(p, Trigger::StreamOpen, 0, None),
            EventKind::StreamEnd => run.fire(p, Trigger::StreamEnd, 0, None),
            _ => return,
        }
        run.effects(r);
        r.stop = run.stop;
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;
    use crate::bundle::Bundle;

    fn slots(c: u64, t: u64) -> String {
        format!(r#"{{"machines":[{{"start":0,"counters":{c},"timers":{t},"states":[{{}}]}}]}}"#)
    }

    fn class(r: Result<MachineFactory, Error>) -> String {
        r.err().map_or(String::new(), |e| e.class().to_owned())
    }

    fn with(l: SizeLimits) -> Options {
        Options::default().with_limits(l)
    }

    fn max_slots(n: Option<u64>) -> SizeLimits {
        SizeLimits {
            max_slots: n,
            ..SizeLimits::default()
        }
    }

    #[test]
    fn max_slots_bounds_counters_and_timers() {
        let default = SizeLimits::default().max_slots;
        let cases: [(u64, u64, Option<u64>, &str); 8] = [
            (1 << 25, 1 << 25, default, "limit"),
            (DEFAULT_MAX_SLOTS, 0, default, ""),
            (DEFAULT_MAX_SLOTS, 1, default, "limit"),
            (2, 2, Some(3), "limit"),
            (DEFAULT_MAX_SLOTS, 1, None, ""),
            (1 << 30, 1 << 30, Some(3), "limit"),
            // None at all.
            (0, 0, Some(0), ""),
            (1, 0, Some(0), "limit"),
        ];
        for (c, t, l, want) in cases {
            let r = MachineFactory::from_json(slots(c, t).as_bytes(), with(max_slots(l)));
            assert_eq!(class(r), want, "{c} {t} {l:?}");
        }
        // Before anything is allocated, even with no bound asked for: beyond what a slot
        // number holds.
        let r =
            MachineFactory::from_json(slots(1 << 31, 1 << 31).as_bytes(), with(max_slots(None)));
        assert_eq!(class(r), "limit");
    }

    #[test]
    fn slots_count_across_machines() {
        let js = r#"{"machines":[{"start":0,"counters":4096,"states":[{}]},{"start":0,"timers":1,"states":[{}]}]}"#;
        assert_eq!(
            class(MachineFactory::from_json(js.as_bytes(), Options::default())),
            "limit"
        );
    }

    fn table_doc(refs: usize) -> String {
        let segs = vec!["[1,1,2]"; 2000].join(",");
        let refs = vec![r#"{"t":"a"}"#; refs].join(",");
        format!(
            r#"{{"tables":{{"a":[{segs}]}},"kinds":{{"default":[{{"pool":{{"dial_after":[{refs}]}}}}]}}}}"#
        )
    }

    /// References to a table share it: thousands of them over thousands of segments take no
    /// more than one parse, and its segment count is checked once.
    #[test]
    fn a_table_is_parsed_once() {
        let doc = table_doc(50_000);
        let t0 = std::time::Instant::now();
        Bundle::from_json(doc.as_bytes(), &Options::default()).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(30));
        let l = SizeLimits {
            max_segments: Some(1999),
            ..SizeLimits::default()
        };
        let e = Bundle::from_json(doc.as_bytes(), &with(l)).unwrap_err();
        assert_eq!(e.class(), "limit");
    }

    #[test]
    fn max_bytes_counts_the_tables() {
        let doc = table_doc(1);
        let mut l = SizeLimits {
            max_bytes: Some(doc.len()),
            ..SizeLimits::default()
        };
        Bundle::from_json(doc.as_bytes(), &with(l)).unwrap();
        l.max_bytes = Some(doc.len() - 1);
        let e = Bundle::from_json(doc.as_bytes(), &with(l)).unwrap_err();
        assert_eq!(e.class(), "limit");
    }

    #[test]
    fn rejects_a_host_that_feeds_its_own_cover_back_into_planning() {
        let definition = r#"{
            "machines": [{
                "start": 0, "counters": 0, "timers": 0,
                "states": [
                    {"enter": [], "next": [{"on": "TRIGGER", "to": 1}]},
                    {"enter": [{"op": "inject", "after": 0, "place": "standalone", "len": 8}],
                     "next": [{"on": "TRIGGER", "to": 1}]}
                ]
            }]
        }"#;
        for (name, trigger) in [
            ("record_plan", Trigger::RecordPlan),
            ("outbound", Trigger::Outbound),
        ] {
            let definition = definition.replace("TRIGGER", name);
            let doc = parse(definition.as_bytes()).unwrap();
            let reader = Reader::new(None, SizeLimits::default());
            let budget = Budget::lightweight();
            let names = Names::new(&budget, &budget);
            let machines = doc.get("machines").unwrap();
            let result = parse_with_layout(machines, &reader, &names, &[trigger]);
            assert_eq!(result.unwrap_err().class(), "zero_delay_cycle", "{name}");
        }
    }

    #[test]
    fn on_cycle_finds_the_vertices_on_cycles() {
        let got = on_cycle(&[vec![1], vec![2], vec![1, 3], vec![3], vec![]]);
        assert_eq!(got, [false, true, true, true, false]);
    }

    /// A long chain of states is checked in linear time.
    #[test]
    fn the_structure_check_is_linear() {
        use std::fmt::Write as _;
        const N: usize = 200_000;
        let mut b = String::from(r#"{"machines":[{"start":0,"states":["#);
        for i in 0..N - 1 {
            write!(b, r#"{{"next":[{{"on":"enter","to":{}}}]}},"#, i + 1).unwrap();
        }
        b += "{}]}]}";
        let t0 = std::time::Instant::now();
        MachineFactory::from_json(b.as_bytes(), Options::default()).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(30));
    }

    /// A document cannot ask each pipe for the product of its states and its longest list.
    #[test]
    fn a_shapers_queue_is_linear_in_the_document() {
        let actions = vec![r#"{"op":"stop"}"#; 1000].join(",");
        let states = vec!["{}"; 1000].join(",");
        let doc = format!(
            r#"{{"machines":[{{"start":0,"states":[{{"enter":[{actions}],"next":[{}]}},{states}]}}]}}"#,
            (1..=1000)
                .map(|i| format!(r#"{{"on":"record_plan","to":{i}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let f = MachineFactory::from_json(doc.as_bytes(), Options::default()).unwrap();
        assert!(f.0.queue < 3000, "{}", f.0.queue);
    }

    /// Nesting far beyond the bound is a syntax error, not a stack overflow, on a test
    /// thread's small stack.
    #[test]
    fn deep_nesting_is_an_error() {
        for open in ["[", r#"{"a":"#] {
            let doc = open.repeat(1_000_000);
            let e = Bundle::from_json(doc.as_bytes(), &Options::default()).unwrap_err();
            assert_eq!(e.class(), "syntax");
        }
    }

    /// Duplicate names are found in time linear in the members.
    #[test]
    fn many_members_are_checked_in_linear_time() {
        let members: Vec<String> = (0..200_000)
            .map(|i| format!(r#""{i}":[[1,1,2]]"#))
            .collect();
        let doc = format!(
            r#"{{"tables":{{{}}},"kinds":{{"default":[{{}}]}}}}"#,
            members.join(",")
        );
        let t0 = std::time::Instant::now();
        Bundle::from_json(doc.as_bytes(), &Options::default()).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(30));
    }
}
