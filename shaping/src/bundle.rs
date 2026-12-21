//! Configuration bundles: for each carrier kind a list of candidates, of which the first
//! whose required features this reader has is the kind's configuration.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zmux::__private::params::MAX_PREAMBLE_FIELD;
use zmux::shaping::{ChargeId, ShapingBudget};
use zmux::shaping::{Factory, HandshakeShaper, ShapedPipe, Shaper, UnitPlan};
use zmux::{CarrierKind, Role};

use crate::error::{Error, err};
use crate::json::{Json, known, parse};
use crate::limits::{Names, directions, switch};
use crate::machine::{MachineFactory, Options, compile, parse_machines};
use crate::pool::PoolSpec;
use crate::value::{FREE_SCOPES, Family, Reader, Sampler, Value, parse_value, to_usize};

const KINDS: &[&str] = &[
    "default",
    "websocket",
    "streaming",
    "split",
    "exchange",
    "quic",
    "http3",
    "webtransport",
];

const MESSAGES: &[(&str, &[&str])] = &[
    ("establish", &["hello", "reply", "finish"]),
    ("join", &["hello", "hello_early", "reply", "confirm"]),
];

#[derive(Debug, Clone, Default)]
struct Entry {
    pad_to: Option<Value>,
    pad_multiple: Option<Value>,
    pad: Option<Value>,
    delay: Option<Value>,
    charge: Option<ChargeId>,
}

impl Entry {
    fn fields(&mut self) -> [&mut Option<Value>; 4] {
        [
            &mut self.pad_to,
            &mut self.pad_multiple,
            &mut self.pad,
            &mut self.delay,
        ]
    }
}

type Plans = BTreeMap<(String, String), Entry>;

fn parse_handshakes(x: &Json, tables: &Reader<'_>, names: &Names<'_>) -> Result<Plans, Error> {
    let Json::Obj(m) = x else {
        return Err(err("type", "handshakes"));
    };
    let mut out = Plans::new();
    for (hs, v) in m {
        let Some((_, messages)) = MESSAGES.iter().find(|(n, _)| n == hs) else {
            continue;
        };
        if matches!(v, Json::Null) {
            continue;
        }
        let Json::Obj(msgs) = v else {
            return Err(err("type", hs.clone()));
        };
        for (msg, e) in msgs {
            if !messages.contains(&msg.as_str()) || matches!(e, Json::Null) {
                continue;
            }
            known(
                e,
                &["pad_to", "pad_multiple", "pad", "delay", "charge"],
                "message",
            )?;
            let read = |k: &str, fam| {
                e.get(k)
                    .map(|x| parse_value(x, fam, tables, FREE_SCOPES, k))
                    .transpose()
            };
            out.insert(
                (hs.clone(), msg.clone()),
                Entry {
                    pad_to: read("pad_to", Family::Length)?,
                    pad_multiple: read("pad_multiple", Family::Length)?,
                    pad: read("pad", Family::Length)?,
                    delay: read("delay", Family::Time)?,
                    charge: e.get("charge").map(|c| names.charge(c)).transpose()?,
                },
            );
        }
    }
    Ok(out)
}

/// The configuration of one kind, compiled.
pub struct Compiled {
    plans: Plans,
    source: Mutex<Sampler>,
    factory: Option<MachineFactory>,
    #[cfg(feature = "tokio")]
    pool: Option<PoolSpec>,
    shared: Vec<u64>,
    #[cfg(feature = "tokio")]
    options: Options,
}

impl std::fmt::Debug for Compiled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiled").finish_non_exhaustive()
    }
}

impl Compiled {
    fn new(
        c: &Json,
        tables: Option<&Json>,
        options: &Options,
        names: &Names<'_>,
    ) -> Result<Self, Error> {
        known(
            c,
            &[
                "requires",
                "handshakes",
                "machines",
                "pool",
                "include_control",
            ],
            "candidate",
        )?;
        let tables = Reader::new(tables, options.limits);
        let mut plans = c
            .get("handshakes")
            .map(|h| parse_handshakes(h, &tables, names))
            .transpose()?
            .unwrap_or_default();
        let machines = c
            .get("machines")
            .map(|x| parse_machines(x, &tables, names))
            .transpose()?;
        let mut pool = c
            .get("pool")
            .map(|p| PoolSpec::parse(p, &tables))
            .transpose()?;

        let mut s = options.sampler();
        let mut shared = Vec::new();
        for e in plans.values_mut() {
            for f in e.fields().into_iter().flatten() {
                f.settle(&mut s, &mut shared);
            }
        }
        let include_control = switch(c, "include_control")?;
        let factory = machines.map(|machines| {
            MachineFactory(Arc::new(compile(
                machines,
                include_control,
                &mut s,
                &mut shared,
                options.clone(),
            )))
        });
        if let Some(p) = &mut pool {
            p.settle(&mut s, &mut shared);
        }
        Ok(Self {
            plans,
            source: Mutex::new(s),
            factory,
            #[cfg(feature = "tokio")]
            pool,
            shared,
            #[cfg(feature = "tokio")]
            options: options.clone(),
        })
    }

    /// The plan of a message; `None` without an entry.
    #[must_use]
    pub fn plan(&self, handshake: &str, message: &str) -> Option<UnitPlan> {
        let e = self
            .plans
            .get(&(handshake.to_owned(), message.to_owned()))?;
        let mut s = self
            .source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut draw = |v: &Option<Value>| v.as_ref().map_or(0, |v| s.draw(v));
        let pad_to = to_usize(draw(&e.pad_to));
        let pad_multiple = to_usize(draw(&e.pad_multiple));
        let pad = to_usize(draw(&e.pad));
        let delay = Duration::from_micros(draw(&e.delay));
        let mut plan = UnitPlan::new(pad_to, pad_multiple, pad).with_delay(delay);
        plan.charge = e.charge;
        Some(plan)
    }

    /// The machines' factory; `None` without machines.
    #[must_use]
    pub fn factory(&self) -> Option<&MachineFactory> {
        self.factory.as_ref()
    }

    /// Resolves the session portion of the pool profile into a controller target.
    #[cfg(feature = "tokio")]
    #[must_use]
    pub fn session_group(
        &self,
        id: impl Into<String>,
        candidates: Vec<zmux::control::TargetCandidate>,
    ) -> zmux::control::GroupTarget {
        let id = id.into();
        if let Some(pool) = &self.pool {
            return pool.session_group(id, candidates, &self.options);
        }
        zmux::control::GroupTarget {
            max_replace_batch: None,
            id,
            quotas: Vec::new(),
            rotation: zmux::control::RotationPolicy::default(),
        }
    }

    /// The `shared` values of the handshakes, the machines and the pool, in the order
    /// they were drawn.
    #[must_use]
    pub fn shared(&self) -> &[u64] {
        &self.shared
    }
}

type Kinds = BTreeMap<&'static str, (usize, Compiled)>;

/// The longest certified gate wait of the machines of `kinds`.
fn gate_wait(kinds: &Kinds, preamble: u64) -> Duration {
    kinds
        .values()
        .filter_map(|(_, c)| c.factory())
        .map(|factory| factory.required_gate_wait(preamble))
        .max()
        .unwrap_or_default()
}

/// A configuration bundle: the kinds this reader chose a candidate for, compiled.
#[derive(Debug)]
pub struct Bundle {
    kinds: Kinds,
    up: ShapingBudget,
    down: ShapingBudget,
    unshaped: Vec<&'static str>,
}

impl Bundle {
    /// Reads a bundle. Any error in what it reads fails the whole document: only a
    /// candidate requiring a feature this reader lacks is skipped, unread.
    ///
    /// # Errors
    ///
    /// Fails if the document exceeds the input limit, is not valid JSON, or has a
    /// malformed, out-of-range or inconsistent member.
    pub fn from_json(b: &[u8], options: &Options) -> Result<Self, Error> {
        options.limits.input(b.len())?;
        let doc = parse(b)?;
        known(
            &doc,
            &[
                "generated_at",
                "next_change",
                "tables",
                "session_budget",
                "kinds",
            ],
            "bundle",
        )?;
        for k in ["generated_at", "next_change"] {
            if doc.get(k).is_some_and(|v| !matches!(v, Json::Str(_))) {
                return Err(err("type", k));
            }
        }
        let tables = doc.get("tables");
        if tables.is_some_and(|t| !matches!(t, Json::Obj(_))) {
            return Err(err("type", "tables"));
        }
        let kinds = doc.get("kinds").ok_or_else(|| err("type", "kinds"))?;
        if !matches!(kinds, Json::Obj(_)) {
            return Err(err("type", "kinds"));
        }
        if kinds.get("default").is_none() {
            return Err(err("no_default", "kinds.default"));
        }
        let budgets = Reader::new(tables, options.limits);
        let [mut up, mut down] = directions(doc.get("session_budget"), &budgets)?;
        let names = Names::new(&up.budget, &down.budget);
        let mut chosen_kinds = BTreeMap::new();
        let mut unshaped = Vec::new();
        for &kind in KINDS {
            let Some(list) = kinds.get(kind) else {
                continue;
            };
            let Json::Arr(list) = list else {
                return Err(err("type", kind));
            };
            let mut chosen = None;
            for (i, c) in list.iter().enumerate() {
                if !matches!(c, Json::Obj(_)) {
                    return Err(err("type", "candidate"));
                }
                if let Some(rq) = c.get("requires") {
                    let Json::Arr(rq) = rq else {
                        return Err(err("type", "requires"));
                    };
                    let mut have = true;
                    for r in rq {
                        let Json::Str(r) = r else {
                            return Err(err("type", "requires"));
                        };
                        have &= options.features.iter().any(|f| f == r);
                    }
                    if !have {
                        continue;
                    }
                }
                chosen = Some((i, Compiled::new(c, tables, options, &names)?));
                break;
            }
            match chosen {
                Some(c) => {
                    chosen_kinds.insert(kind, c);
                }
                None if options.allow_unshaped => unshaped.push(kind),
                None => return Err(err("no_candidate", kind)),
            }
        }
        let required = gate_wait(&chosen_kinds, MAX_PREAMBLE_FIELD);
        for (dir, budget) in [("up", &up.budget), ("down", &down.budget)] {
            if required > budget.max_added_delay {
                return Err(err(
                    "conflict",
                    format!(
                        "session_budget.{dir}: rate and burst require {required:?} of added delay"
                    ),
                ));
            }
        }
        names.check()?;
        up.budget.required_gate_wait = required;
        down.budget.required_gate_wait = required;
        Ok(Self {
            kinds: chosen_kinds,
            up: up.source(options),
            down: down.source(options),
            unshaped,
        })
    }

    /// The index of the candidate chosen for `kind`.
    #[must_use]
    pub fn selected(&self, kind: &str) -> Option<usize> {
        self.kinds.get(kind).map(|(i, _)| *i)
    }

    /// The kinds whose candidates were all skipped ([`Options::allow_unshaped`]).
    #[must_use]
    pub fn unshaped(&self) -> &[&'static str] {
        &self.unshaped
    }

    /// The configuration of `kind`, or of `default` when it has none.
    #[must_use]
    pub fn resolve(&self, kind: &str) -> Option<&Compiled> {
        self.kinds
            .get(kind)
            .or_else(|| self.kinds.get("default"))
            .map(|(_, c)| c)
    }

    fn of(&self, kind: Option<CarrierKind>) -> Option<&Compiled> {
        self.resolve(kind.map_or("default", CarrierKind::name))
    }

    /// The configuration of carriers of `kind`.
    #[must_use]
    pub fn for_kind(&self, kind: Option<CarrierKind>) -> Option<&Compiled> {
        self.of(kind)
    }

    /// The hook that plans handshake messages by the view's kind.
    #[must_use]
    pub fn handshake_shaper(self: &Arc<Self>) -> HandshakeShaper {
        let this = self.clone();
        HandshakeShaper::new(move |v| this.of(v.kind)?.plan(v.handshake, v.message))
    }
}

/// Runs the machines of the pipe's kind.
impl Factory for Bundle {
    fn shaper(&self, pipe: &ShapedPipe) -> Option<Box<dyn Shaper>> {
        let f = self.of(pipe.carrier)?.factory()?;
        Some(Box::new(f.shaper()))
    }

    fn required_gate_wait(&self, preamble: u64) -> Duration {
        gate_wait(&self.kinds, preamble)
    }

    /// The sending budget for a resolved session role (client sends up, server sends
    /// down); `None` for an unresolved role. Each call to the returned source samples the
    /// session-scoped values. A direction without a budget has the built-in one. The
    /// machines and handshake plans of this bundle name accounts and charges by their
    /// positions in these budgets.
    fn direction_budget(&self, role: Role) -> Option<ShapingBudget> {
        match role {
            Role::Client => Some(self.up.clone()),
            Role::Server => Some(self.down.clone()),
            Role::Auto => None,
        }
    }
}
