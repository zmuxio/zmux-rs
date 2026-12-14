//! Shaping budgets, local limits and readings the tests build in the accounts model.

#![allow(dead_code, unreachable_pub)]

use std::time::Duration;

use zmux::shaping::{
    Account, AccountId, AccountKind, AccountStats, Balance, Budget, Charge, Limits, Require, Scope,
    Stats, UnitClass, Window,
};

/// The position of `cover` in the budgets of [`with_cover`] and [`window_with_cover`], for
/// [`zmux::shaping::Meters::account`].
pub const COVER: AccountId = AccountId(2);

/// The built-in budget with a direction balance `cover` that cover pays from, and from the
/// window `ongoing` as well.
pub fn with_cover(ceiling: u64, initial: u64, per_mb: u64, per_sec: u64) -> Budget {
    add_cover(
        Budget::lightweight(),
        Balance::new(ceiling, initial)
            .with_per_mb(per_mb)
            .with_per_sec(per_sec),
    )
}

/// A budget like the built-in one with the window `ongoing` of the given values and
/// `max_added_delay`.
pub fn window(seconds: u32, ppm: u32, floor: u64, delay: Duration) -> Budget {
    let mut budget = Budget::new(delay);
    let ongoing = budget.add_account(Account::new(
        "ongoing",
        Scope::Direction,
        AccountKind::Window(Window::new(seconds, ppm, floor)),
    ));
    let handshake = budget.add_account(Account::new(
        "handshake",
        Scope::Direction,
        AccountKind::Open,
    ));
    let ongoing = budget.add_charge(Charge::new("ongoing", vec![vec![ongoing]]));
    let handshake = budget.add_charge(Charge::new("handshake", vec![vec![handshake]]));
    budget.defaults[UnitClass::Record.index()] = Some(ongoing);
    budget.defaults[UnitClass::Datagram.index()] = Some(ongoing);
    budget.defaults[UnitClass::Handshake.index()] = Some(handshake);
    budget
}

/// [`window`] with the cover balance of [`with_cover`].
pub fn window_with_cover(
    (seconds, ppm, floor, delay): (u32, u32, u64, Duration),
    cover: Balance,
) -> Budget {
    add_cover(window(seconds, ppm, floor, delay), cover)
}

fn add_cover(mut budget: Budget, balance: Balance) -> Budget {
    let ongoing = budget.account("ongoing").expect("a window");
    let cover = budget.add_account(Account::new(
        "cover",
        Scope::Direction,
        AccountKind::Balance(balance),
    ));
    assert_eq!(cover, COVER);
    let charge = budget.add_charge(Charge::new("cover", vec![vec![cover], vec![ongoing]]));
    budget.defaults[UnitClass::Cover.index()] = Some(charge);
    budget
}

/// Adds a gated direction balance `burst` in front of `ongoing` in every chain that pays
/// from the window (the old grant account), and returns its id for
/// [`zmux::shaping::Transfer::Release`].
pub fn with_burst(mut budget: Budget, balance: Balance) -> (Budget, AccountId) {
    let ongoing = budget.account("ongoing").expect("a window");
    let burst = budget.add_account(Account::new(
        "burst",
        Scope::Direction,
        AccountKind::Balance(balance.with_gated(true)),
    ));
    for charge in &mut budget.charges {
        for chain in &mut charge.chains {
            if let Some(at) = chain.iter().position(|&a| a == ongoing) {
                chain.insert(at, burst);
            }
        }
    }
    (budget, burst)
}

/// Adds a pipe balance `head` and a charge `head` that pays from it first, then from the
/// window `ongoing` (the old opening account).
pub fn with_head(mut budget: Budget, balance: Balance) -> Budget {
    let ongoing = budget.account("ongoing").expect("a window");
    let head = budget.add_account(Account::new(
        "head",
        Scope::Pipe,
        AccountKind::Balance(balance),
    ));
    budget.add_charge(Charge::new("head", vec![vec![head, ongoing]]));
    budget
}

/// The readings of the account `name` among a pipe's or a session's readings; zero when
/// there is none.
pub fn reading_of(accounts: &[AccountStats], name: &str) -> AccountStats {
    AccountStats::of(accounts, name)
        .cloned()
        .unwrap_or_default()
}

/// Adds a local direction window `local-window` that every unit must also pay from.
pub fn local_window(limits: &mut Limits, seconds: u32, ppm: u32, floor: u64) {
    let id = AccountId(u8::try_from(limits.accounts.len()).unwrap());
    limits.accounts.push(Account::new(
        "local-window",
        Scope::Direction,
        AccountKind::Window(Window::new(seconds, ppm, floor)),
    ));
    limits.require.push(Require::new(id));
}

/// Adds a local direction balance `local-cover` that cover must also pay from.
pub fn local_cover(limits: &mut Limits, balance: Balance) {
    let id = AccountId(u8::try_from(limits.accounts.len()).unwrap());
    limits.accounts.push(Account::new(
        "local-cover",
        Scope::Direction,
        AccountKind::Balance(balance),
    ));
    limits
        .require
        .push(Require::new(id).with_classes(&[UnitClass::Cover]));
}

/// The readings of the budget's account `name`; zero when there is none.
pub fn reading(stats: &Stats, name: &str) -> AccountStats {
    stats.account(name).cloned().unwrap_or_default()
}

/// What the budget's account `name` paid, proved.
pub fn consumed(stats: &Stats, name: &str) -> u64 {
    reading(stats, name).consumed_bytes
}
