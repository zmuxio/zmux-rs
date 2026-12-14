//! Local limits and a session's directional budgets, parsed from JSON.

use std::cell::RefCell;
use std::sync::Mutex;
use std::time::Duration;

use zmux::shaping::{
    Account, AccountId, AccountKind, Balance, Budget, Charge, ChargeId, Limits, MAX_ACCOUNT_BYTES,
    MAX_ACCOUNT_RATE, MAX_ACCOUNTS, Require, Scope, ShapingBudget, UnitClass, Window, valid_name,
};

use crate::error::{Error, err};
use crate::json::{Json, known, parse};
use crate::machine::Options;
use crate::value::{BUDGET_SCOPES, Family, Reader, Value, int, parse_value, to_u64};

const TIME: u64 = 1_000_000_000_000_000;
const BALANCE: [(&str, Family, u64); 4] = [
    ("ceiling", Family::Counter, MAX_ACCOUNT_BYTES),
    ("initial", Family::Counter, MAX_ACCOUNT_BYTES),
    ("per_mb", Family::Rate, MAX_ACCOUNT_RATE),
    ("per_sec", Family::Rate, MAX_ACCOUNT_RATE),
];

/// The numbers of a balance, in the order of [`BALANCE`].
type Fields = [Value; 4];

fn member<'a>(x: &'a Json, k: &str) -> Result<&'a Json, Error> {
    x.get(k).ok_or_else(|| err("type", format!("missing {k}")))
}

fn number(x: &Json, key: &str, max: u64) -> Result<u64, Error> {
    let n = int(x).ok_or_else(|| err("type", key))?;
    if !(0..=i128::from(max)).contains(&n) {
        return Err(err("range", format!("{key}: {n}")));
    }
    Ok(to_u64(n))
}

fn position(at: usize) -> u8 {
    u8::try_from(at).expect("at most 64 accounts and charges")
}

/// An account or charge name.
fn name_of<'a>(x: &'a Json, what: &str) -> Result<&'a str, Error> {
    match x {
        Json::Str(s) if valid_name(s) => Ok(s),
        _ => Err(err("type", format!("{what}: name"))),
    }
}

/// The entries of an object keyed by account or charge names, in byte order of the names.
/// A null entry is absent.
fn names<'a>(x: &'a Json, what: &str) -> Result<Vec<(&'a str, &'a Json)>, Error> {
    let Json::Obj(members) = x else {
        return Err(err("type", what));
    };
    let mut out = Vec::new();
    for (key, entry) in members {
        if matches!(entry, Json::Null) {
            continue;
        }
        if !valid_name(key) {
            return Err(err("type", format!("{what}: name {key}")));
        }
        out.push((key.as_str(), entry));
    }
    if out.len() > MAX_ACCOUNTS {
        return Err(err("limit", format!("{what}: {}", out.len())));
    }
    out.sort_unstable_by_key(|(key, _)| *key);
    Ok(out)
}

/// Reads an account. A budget's (`session`) may be open or gated and may draw the numbers
/// of a balance for each session: those are returned, and the balance is empty until drawn.
fn account(
    name: &str,
    x: &Json,
    session: Option<&Reader<'_>>,
) -> Result<(Account, Option<Fields>), Error> {
    let text = |key: &str| match x.get(key) {
        Some(Json::Str(s)) => Ok(s.as_str()),
        _ => Err(err("type", format!("account.{key}"))),
    };
    let scope: Scope = text("scope")?
        .parse()
        .map_err(|()| err("type", "account.scope"))?;
    let mut drawn = None;
    let kind = match text("kind")? {
        "balance" => {
            let allowed = [
                "scope", "kind", "ceiling", "initial", "per_mb", "per_sec", "gated",
            ];
            let local = usize::from(session.is_none());
            known(x, &allowed[..allowed.len() - local], "account")?;
            member(x, "ceiling")?;
            let mut fields: Fields = std::array::from_fn(|_| Value::constant(0));
            for (field, (key, family, max)) in fields.iter_mut().zip(BALANCE) {
                let Some(v) = x.get(key) else { continue };
                *field = match session {
                    Some(reader) => parse_value(v, family, reader, BUDGET_SCOPES, key)?,
                    None => Value::constant(number(v, key, max)?),
                };
            }
            let ceiling = fields[0].reachable().map(|(lo, _)| lo).min();
            let initial = fields[1].reachable().map(|(_, hi)| hi).max();
            if initial > ceiling {
                return Err(err("range", "initial can exceed ceiling"));
            }
            let gated = session.is_some() && switch(x, "gated")?;
            let fixed = fields.each_ref().map(Value::fixed);
            let balance = if let [Some(ceiling), Some(initial), Some(per_mb), Some(per_sec)] = fixed
            {
                Balance::new(ceiling, initial)
                    .with_per_mb(per_mb)
                    .with_per_sec(per_sec)
            } else {
                drawn = Some(fields);
                Balance::default()
            };
            AccountKind::Balance(balance.with_gated(gated))
        }
        "window" => {
            known(
                x,
                &[
                    "scope",
                    "kind",
                    "window_seconds",
                    "extra_bytes_ppm",
                    "floor_bytes",
                ],
                "account",
            )?;
            let field = |key, max| number(member(x, key)?, key, max);
            let seconds = field("window_seconds", u64::from(u32::MAX))?;
            if seconds == 0 {
                return Err(err("range", "window_seconds"));
            }
            let ppm = field("extra_bytes_ppm", 1_000_000)?;
            let floor = field("floor_bytes", MAX_ACCOUNT_BYTES)?;
            AccountKind::Window(Window::new(
                u32::try_from(seconds).expect("window"),
                u32::try_from(ppm).expect("ppm"),
                floor,
            ))
        }
        "open" if session.is_some() => {
            known(x, &["scope", "kind"], "account")?;
            AccountKind::Open
        }
        _ => return Err(err("type", "account.kind")),
    };
    Ok((Account::new(name, scope, kind), drawn))
}

fn chains(x: &Json, budget: &Budget) -> Result<Vec<Vec<AccountId>>, Error> {
    fn list(x: &Json) -> Result<&[Json], Error> {
        match x {
            Json::Arr(list) if !list.is_empty() => Ok(list),
            _ => Err(err("type", "charge")),
        }
    }
    let mut seen = 0_u64;
    let mut out = Vec::new();
    for chain in list(x)? {
        let chain = list(chain)?;
        let mut ids = Vec::with_capacity(chain.len());
        for member in chain {
            let member = name_of(member, "charge")?;
            let id = budget
                .account(member)
                .ok_or_else(|| err("reference", format!("account {member}")))?;
            if budget.accounts[id.index()].kind == AccountKind::Open && chain.len() != 1 {
                return Err(err("conflict", format!("open account {member} in a chain")));
            }
            if seen & (1 << id.0) != 0 {
                return Err(err(
                    "conflict",
                    format!("account {member} twice in a charge"),
                ));
            }
            seen |= 1 << id.0;
            ids.push(id);
        }
        out.push(ids);
    }
    Ok(out)
}

/// The budget of one direction as read.
pub(crate) struct Direction {
    /// A balance with session values is empty until [`Direction::source`] draws it.
    pub(crate) budget: Budget,
    /// The balances with session values, in byte order of their names.
    drawn: Vec<(AccountId, Fields)>,
}

impl Direction {
    fn read(x: &Json, reader: &Reader<'_>) -> Result<Self, Error> {
        known(
            x,
            &[
                "max_added_delay",
                "accounts",
                "charges",
                "defaults",
                "no_injection",
            ],
            "budget",
        )?;
        let delay = number(member(x, "max_added_delay")?, "max_added_delay", TIME)?;
        let mut budget = Budget::new(Duration::from_micros(delay));
        budget.no_injection = switch(x, "no_injection")?;
        let mut drawn = Vec::new();
        for (name, entry) in names(member(x, "accounts")?, "accounts")? {
            let (account, fields) = account(name, entry, Some(reader))?;
            let id = budget.add_account(account);
            drawn.extend(fields.map(|fields| (id, fields)));
        }
        for (name, entry) in names(member(x, "charges")?, "charges")? {
            let charge = Charge::new(name, chains(entry, &budget)?);
            budget.add_charge(charge);
        }
        let defaults = member(x, "defaults")?;
        known(defaults, &UnitClass::ALL.map(UnitClass::name), "defaults")?;
        for class in UnitClass::ALL {
            let Some(charge) = defaults.get(class.name()) else {
                continue;
            };
            let charge = name_of(charge, "defaults")?;
            let id = budget
                .charge(charge)
                .ok_or_else(|| err("reference", format!("charge {charge}")))?;
            budget.defaults[class.index()] = Some(id);
        }
        Ok(Self { budget, drawn })
    }

    /// The same budget with its accounts and charges in the order [`order`] gives them
    /// against the `other` direction.
    fn arranged(&self, other: &Budget, builtin: &Budget) -> Self {
        fn accounts(budget: &Budget) -> Vec<&str> {
            budget.accounts.iter().map(|a| &*a.name).collect()
        }
        fn charges(budget: &Budget) -> Vec<&str> {
            budget.charges.iter().map(|c| &*c.name).collect()
        }
        fn moved(order: &[usize], old: usize) -> u8 {
            position(order.iter().position(|&i| i == old).expect("a permutation"))
        }
        let from = &self.budget;
        let account_order = order(&accounts(from), &accounts(other), &accounts(builtin));
        let charge_order = order(&charges(from), &charges(other), &charges(builtin));
        let account = |old: AccountId| AccountId(moved(&account_order, old.index()));
        let mut budget = Budget::new(from.max_added_delay);
        budget.no_injection = from.no_injection;
        for &i in &account_order {
            budget.add_account(from.accounts[i].clone());
        }
        for &i in &charge_order {
            let charge = &from.charges[i];
            let chains = charge
                .chains
                .iter()
                .map(|chain| chain.iter().map(|&id| account(id)).collect())
                .collect();
            budget.add_charge(Charge::new(charge.name.clone(), chains));
        }
        budget.defaults = from
            .defaults
            .map(|charge| charge.map(|old| ChargeId(moved(&charge_order, old.index()))));
        let drawn = self.drawn.iter();
        Self {
            budget,
            drawn: drawn.map(|(id, f)| (account(*id), f.clone())).collect(),
        }
    }

    /// Draws the budget of each session: the session values by account in byte order of
    /// the names, and of an account in the order ceiling, initial, per megabyte, per second.
    pub(crate) fn source(self, options: &Options) -> ShapingBudget {
        let Self { budget, drawn } = self;
        if drawn.is_empty() {
            return ShapingBudget::new(move || budget.clone());
        }
        let sampler = Mutex::new(options.sampler());
        ShapingBudget::new(move || {
            let mut s = sampler
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut budget = budget.clone();
            for (id, fields) in &drawn {
                let account = &mut budget.accounts[id.index()];
                let gated = matches!(account.kind, AccountKind::Balance(b) if b.gated);
                let [ceiling, initial, per_mb, per_sec] = fields.each_ref().map(|v| s.draw(v));
                let balance = Balance::new(ceiling, initial)
                    .with_per_mb(per_mb)
                    .with_per_sec(per_sec);
                account.kind = AccountKind::Balance(balance.with_gated(gated));
            }
            budget
        })
    }
}

/// The positions of `own` names in the order the two directions of a bundle share: the
/// names both have first, then in the order of the built-in budget, then in byte order. A
/// name of both directions so has one position in both, and a bundle without budgets has
/// the positions of the built-in one.
fn order(own: &[&str], other: &[&str], builtin: &[&str]) -> Vec<usize> {
    let mut at: Vec<usize> = (0..own.len()).collect();
    at.sort_by_key(|&i| {
        let name = own[i];
        let builtin = builtin.iter().position(|b| *b == name);
        (!other.contains(&name), builtin.unwrap_or(usize::MAX), name)
    });
    at
}

/// Reads `session_budget`: the budgets of the directions up and down, a direction without
/// one having the built-in budget.
pub(crate) fn directions(x: Option<&Json>, reader: &Reader<'_>) -> Result<[Direction; 2], Error> {
    if let Some(x) = x {
        known(x, &["up", "down"], "session_budget")?;
    }
    let builtin = Budget::lightweight();
    let read = |dir| match x.and_then(|x| x.get(dir)) {
        Some(budget) => Direction::read(budget, reader),
        None => Ok(Direction {
            budget: builtin.clone(),
            drawn: Vec::new(),
        }),
    };
    let (up, down) = (read("up")?, read("down")?);
    Ok([
        up.arranged(&down.budget, &builtin),
        down.arranged(&up.budget, &builtin),
    ])
}

/// What a machine does with an account it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Use {
    Read,
    Credit,
    Release,
}

/// Resolves the names that machines and handshake plans use to their positions in the
/// budgets of both directions. A name that does not resolve is reported by
/// [`Names::check`], after every other error of the configuration.
pub(crate) struct Names<'a> {
    budgets: [&'a Budget; 2],
    unresolved: RefCell<Option<Error>>,
}

impl<'a> Names<'a> {
    /// Over the budgets of the two directions, arranged by [`directions`], or one budget
    /// for both.
    pub(crate) fn new(up: &'a Budget, down: &'a Budget) -> Self {
        Self {
            budgets: [up, down],
            unresolved: RefCell::default(),
        }
    }

    fn miss(&self, what: &str, name: &str) {
        self.unresolved
            .borrow_mut()
            .get_or_insert_with(|| err("reference", format!("{what} {name}")));
    }

    pub(crate) fn charge(&self, x: &Json) -> Result<ChargeId, Error> {
        let name = name_of(x, "charge")?;
        let id = self.budgets[0].charge(name);
        if id.is_none() || self.budgets[1].charge(name) != id {
            self.miss("charge", name);
        }
        Ok(id.unwrap_or(ChargeId(0)))
    }

    pub(crate) fn account(&self, x: &Json, used: Use) -> Result<AccountId, Error> {
        let name = name_of(x, "account")?;
        let id = self.budgets[0].account(name);
        let fits = |budget: &Budget| {
            let kind = id
                .filter(|_| budget.account(name) == id)
                .map(|id| budget.accounts[id.index()].kind);
            match (used, kind) {
                (Use::Read, Some(_)) | (Use::Credit, Some(AccountKind::Balance(_))) => true,
                (Use::Release, Some(AccountKind::Balance(balance))) => balance.gated,
                _ => false,
            }
        };
        if !self.budgets.iter().all(|budget| fits(budget)) {
            self.miss("account", name);
        }
        Ok(id.unwrap_or(AccountId(0)))
    }

    /// Fails with the first name that did not resolve.
    pub(crate) fn check(&self) -> Result<(), Error> {
        self.unresolved.borrow_mut().take().map_or(Ok(()), Err)
    }
}

pub(crate) fn switch(x: &Json, key: &str) -> Result<bool, Error> {
    match x.get(key) {
        None => Ok(false),
        Some(Json::Bool(b)) => Ok(*b),
        Some(_) => Err(err("type", key)),
    }
}

/// Loads local shaping limits from a development profile.
///
/// # Errors
///
/// Returns an error for malformed, unsupported or out-of-range fields.
pub fn parse_limits(json: &[u8]) -> Result<Limits, Error> {
    let x = parse(json)?;
    known(
        &x,
        &[
            "no_padding",
            "no_pause",
            "no_injection",
            "max_added_delay",
            "accounts",
            "require",
        ],
        "limits",
    )?;
    let mut limits = Limits::default();
    limits.no_padding = switch(&x, "no_padding")?;
    limits.no_pause = switch(&x, "no_pause")?;
    limits.no_injection = switch(&x, "no_injection")?;
    limits.max_added_delay = x
        .get("max_added_delay")
        .map(|delay| number(delay, "max_added_delay", TIME).map(Duration::from_micros))
        .transpose()?;
    if let Some(accounts) = x.get("accounts") {
        for (name, entry) in names(accounts, "accounts")? {
            limits.accounts.push(account(name, entry, None)?.0);
        }
    }
    let require = match x.get("require") {
        None => &[][..],
        Some(Json::Arr(list)) => list,
        Some(_) => return Err(err("type", "require")),
    };
    for entry in require {
        known(entry, &["account", "classes"], "require")?;
        let account = name_of(member(entry, "account")?, "require")?;
        let at = limits.accounts.iter().position(|a| &*a.name == account);
        let at = at.ok_or_else(|| err("reference", format!("account {account}")))?;
        let mut required = Require::new(AccountId(position(at)));
        if let Some(classes) = entry.get("classes") {
            let classes = match classes {
                Json::Arr(list) if !list.is_empty() => list.iter().map(|class| match class {
                    Json::Str(s) => s.parse().ok(),
                    _ => None,
                }),
                _ => return Err(err("type", "require.classes")),
            };
            let classes: Option<Vec<UnitClass>> = classes.collect();
            let classes = classes.ok_or_else(|| err("type", "require.classes"))?;
            required = required.with_classes(&classes);
        }
        // An account pays at most once in an increment's charge.
        if limits.require.iter().any(|r| {
            r.account == required.account
                && r.classes
                    .iter()
                    .zip(&required.classes)
                    .any(|(a, b)| *a && *b)
        }) {
            return Err(err(
                "conflict",
                format!("require {account} twice for a class"),
            ));
        }
        limits.require.push(required);
    }
    Ok(limits)
}
