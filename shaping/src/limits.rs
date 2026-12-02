//! Local limits and a session's directional budgets, parsed from JSON.

use std::sync::Mutex;
use std::time::Duration;

use zmux::shaping::{
    Account, Budget, Limits, MAX_ACCOUNT_INITIAL, MAX_ACCOUNT_RATE, ProfileLimits, ShapingBudget,
};

use crate::error::{Error, err};
use crate::json::{Json, known, parse};
use crate::machine::Options;
use crate::value::{BUDGET_SCOPES, Family, Reader, Value, int, parse_value, to_u64};

const TIME: u64 = 1_000_000_000_000_000;
const ACCOUNT: [(&str, Family, u64); 4] = [
    ("ceiling", Family::Counter, MAX_ACCOUNT_INITIAL),
    ("initial", Family::Counter, MAX_ACCOUNT_INITIAL),
    ("per_mb", Family::Rate, MAX_ACCOUNT_RATE),
    ("per_sec", Family::Rate, MAX_ACCOUNT_RATE),
];

fn account<T>(
    wire: &Json,
    parse: impl Fn(&Json, &str, Family, u64) -> Result<T, Error>,
    default: impl Fn() -> T,
) -> Result<[T; 4], Error> {
    known(wire, &["ceiling", "initial", "per_mb", "per_sec"], "wire")?;
    member(wire, "ceiling")?;
    let mut fields = ACCOUNT.into_iter().map(|(k, family, max)| {
        wire.get(k)
            .map_or_else(|| Ok(default()), |v| parse(v, k, family, max))
    });
    Ok([
        fields.next().expect("ceiling")?,
        fields.next().expect("initial")?,
        fields.next().expect("per_mb")?,
        fields.next().expect("per_sec")?,
    ])
}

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

fn profile(x: &Json) -> Result<ProfileLimits, Error> {
    known(
        x,
        &[
            "window_seconds",
            "extra_bytes_ppm",
            "floor_bytes",
            "max_added_delay",
        ],
        "profile",
    )?;
    let required = |key| member(x, key);
    let window = number(
        required("window_seconds")?,
        "window_seconds",
        u64::from(u32::MAX),
    )?;
    if window == 0 {
        return Err(err("range", "window_seconds"));
    }
    let floor = number(required("floor_bytes")?, "floor_bytes", MAX_ACCOUNT_INITIAL)?;
    let ppm = number(required("extra_bytes_ppm")?, "extra_bytes_ppm", 1_000_000)?;
    let delay = number(required("max_added_delay")?, "max_added_delay", TIME)?;
    Ok(ProfileLimits::new(
        u32::try_from(window).expect("window"),
        u32::try_from(ppm).expect("ppm"),
        floor,
        Duration::from_micros(delay),
    ))
}

pub(crate) fn direction_budget(
    x: Option<&Json>,
    dir: &str,
    reader: &Reader<'_>,
    options: &Options,
    required: Duration,
) -> Result<Option<ShapingBudget>, Error> {
    let mut base = Budget::default();
    base.required_gate_wait = required;
    let mut accounts = [None, None];
    if let Some(x) = x {
        known(x, &["wire", "grant", "profile", "no_injection"], "budget")?;
        base.profile = x.get("profile").map(profile).transpose()?;
        base.no_injection = switch(x, "no_injection")?;
        for (slot, name) in accounts.iter_mut().zip(["wire", "grant"]) {
            let Some(w) = x.get(name) else { continue };
            let values = account(
                w,
                |v, k, family, _| parse_value(v, family, reader, BUDGET_SCOPES, k),
                || Value::constant(0),
            )?;
            let ceiling = values[0]
                .reachable()
                .map(|(lo, _)| lo)
                .min()
                .expect("positive weight");
            let initial = values[1]
                .reachable()
                .map(|(_, hi)| hi)
                .max()
                .expect("positive weight");
            if initial > ceiling {
                return Err(err("range", "sampled initial can exceed ceiling"));
            }
            *slot = Some(values);
        }
    } else if required.is_zero() {
        return Ok(None);
    }
    base.validate()
        .map_err(|e| err("conflict", format!("session_budget.{dir}: {e}")))?;
    if accounts.iter().all(Option::is_none) {
        return Ok(Some(ShapingBudget::new(move || base)));
    }
    let sampler = Mutex::new(options.sampler());
    Ok(Some(ShapingBudget::new(move || {
        let mut s = sampler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut budget = base;
        [budget.wire, budget.grant] = accounts.each_ref().map(|fields| {
            fields.as_ref().map(|fields| {
                let [ceiling, initial, per_mb, per_sec] =
                    std::array::from_fn(|i| s.draw(&fields[i]));
                Account::new(ceiling, initial, per_mb, per_sec)
            })
        });
        budget
    })))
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
        &["wire", "profile", "no_padding", "no_pause", "no_injection"],
        "limits",
    )?;
    let mut limits = Limits::default();
    limits.no_padding = switch(&x, "no_padding")?;
    limits.no_pause = switch(&x, "no_pause")?;
    limits.no_injection = switch(&x, "no_injection")?;
    limits.profile = x.get("profile").map(profile).transpose()?;
    if let Some(wire) = x.get("wire") {
        let [ceiling, initial, per_mb, per_sec] =
            account(wire, |v, k, _, max| number(v, k, max), || 0)?;
        if initial > ceiling {
            return Err(err("range", "initial exceeds ceiling"));
        }
        limits.wire = Some(Account::new(ceiling, initial, per_mb, per_sec));
    }
    Ok(limits)
}
