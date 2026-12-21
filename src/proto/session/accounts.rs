//! The configuration and the readings of shaping accounts.
//!
//! A direction budget names accounts (bounded sources of bytes), charges
//! (how an increment pays: every chain of a charge pays the whole
//! increment, its accounts in order) and the default charge of each unit
//! class. The names belong to the configuration; the engine attaches no
//! meaning to any of them.

use std::sync::Arc;
use std::time::Duration;

use crate::InvalidConfig;

/// The most accounts, and the most charges, of a budget; the most local
/// accounts of [`Limits`].
pub const MAX_ACCOUNTS: usize = 64;

/// The most unexpired tranches of one instance of a gated balance.
pub const MAX_TRANCHES: usize = 16;

/// The largest `ceiling`, `initial` and `floor_bytes`.
pub const MAX_ACCOUNT_BYTES: u64 = 1 << 53;

/// The largest `per_mb` and `per_sec`.
pub const MAX_ACCOUNT_RATE: u64 = 1 << 43;

/// The largest `max_added_delay`.
pub const MAX_ADDED_DELAY: Duration = Duration::from_secs(1_000_000_000);

/// An account of a budget (or of [`Limits`]): its position in
/// [`Budget::accounts`] (or [`Limits::accounts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId(pub u8);

impl AccountId {
    /// The position.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// A charge of a budget: its position in [`Budget::charges`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChargeId(pub u8);

impl ChargeId {
    /// The position.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Where the instances of an account live, and which bytes they see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Scope {
    /// One instance per session send direction.
    Direction,
    /// One instance per outbound attachment of a pipe.
    Pipe,
}

impl Scope {
    /// The name in a configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Direction => "direction",
            Self::Pipe => "pipe",
        }
    }
}

impl std::str::FromStr for Scope {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "direction" => Ok(Self::Direction),
            "pipe" => Ok(Self::Pipe),
            _ => Err(()),
        }
    }
}

/// A balance: bytes that leave it for good when spent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Balance {
    /// The largest balance. Zero holds nothing.
    pub ceiling: u64,
    /// The balance an instance starts with, once.
    pub initial: u64,
    /// Added per million carrier-confirmed own bytes of the scope.
    pub per_mb: u64,
    /// Added per second.
    pub per_sec: u64,
    /// The balance pays only from tranches a [`Transfer::Release`] moved
    /// out of it, which expire.
    pub gated: bool,
}

impl Balance {
    /// A balance of `ceiling` that starts with `initial`, without accrual and not gated.
    #[must_use]
    pub const fn new(ceiling: u64, initial: u64) -> Self {
        Self {
            ceiling,
            initial,
            per_mb: 0,
            per_sec: 0,
            gated: false,
        }
    }

    /// The balance, accruing `per_sec` bytes per second.
    #[must_use]
    pub const fn with_per_sec(mut self, per_sec: u64) -> Self {
        self.per_sec = per_sec;
        self
    }

    /// The balance, accruing `per_mb` bytes per million confirmed own bytes.
    #[must_use]
    pub const fn with_per_mb(mut self, per_mb: u64) -> Self {
        self.per_mb = per_mb;
        self
    }

    /// The balance, gated or not.
    #[must_use]
    pub const fn with_gated(mut self, gated: bool) -> Self {
        self.gated = gated;
        self
    }
}

/// A sliding window relative to the proved ordinary bytes of the scope;
/// unused allowance does not accumulate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Window {
    /// Number of one-second bins in the window.
    pub window_seconds: u32,
    /// Extra bytes per million proved ordinary bytes.
    pub extra_bytes_ppm: u32,
    /// Absolute allowance per window.
    pub floor_bytes: u64,
}

impl Window {
    /// A window of the given values.
    #[must_use]
    pub const fn new(window_seconds: u32, extra_bytes_ppm: u32, floor_bytes: u64) -> Self {
        Self {
            window_seconds,
            extra_bytes_ppm,
            floor_bytes,
        }
    }

    /// The allowance for `baseline` proved ordinary bytes in the window.
    #[must_use]
    pub fn allowance(self, baseline: u64) -> u64 {
        let ratio = u128::from(baseline) * u128::from(self.extra_bytes_ppm) / 1_000_000;
        self.floor_bytes
            .max(u64::try_from(ratio).unwrap_or(u64::MAX))
    }
}

/// How much an account can pay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountKind {
    /// A balance.
    Balance(Balance),
    /// A sliding window.
    Window(Window),
    /// No bound: the account only meters.
    Open,
}

impl AccountKind {
    /// The name in a configuration.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Balance(_) => "balance",
            Self::Window(_) => "window",
            Self::Open => "open",
        }
    }
}

/// A named bounded source of bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Account {
    /// The name, `[a-z][a-z0-9_-]{0,31}`.
    pub name: Arc<str>,
    /// Where its instances live.
    pub scope: Scope,
    /// How much it can pay.
    pub kind: AccountKind,
}

impl Account {
    /// The account `name`.
    #[must_use]
    pub fn new(name: impl Into<Arc<str>>, scope: Scope, kind: AccountKind) -> Self {
        Self {
            name: name.into(),
            scope,
            kind,
        }
    }
}

/// How an increment pays: every chain pays the whole increment, the
/// accounts of a chain in order, each as much as it has available.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Charge {
    /// The name, `[a-z][a-z0-9_-]{0,31}`.
    pub name: Arc<str>,
    /// The chains.
    pub chains: Vec<Vec<AccountId>>,
}

impl Charge {
    /// The charge `name`.
    #[must_use]
    pub fn new(name: impl Into<Arc<str>>, chains: Vec<Vec<AccountId>>) -> Self {
        Self {
            name: name.into(),
            chains,
        }
    }
}

/// The share of an account or charge name's allocation held by one owner.
pub(super) fn name_heap_bytes(name: &Arc<str>) -> usize {
    let bytes = (2 * size_of::<usize>() + name.len()).next_multiple_of(align_of::<usize>());
    bytes / Arc::strong_count(name)
}

/// The class of a unit: a protocol fact that only selects the default
/// charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnitClass {
    /// The accompanying padding of an ordinary record and the whole
    /// increment of a split group.
    Record,
    /// The accompanying padding of a native datagram.
    Datagram,
    /// The cost of active cover.
    Cover,
    /// The optional bytes of an Establish or Join message.
    Handshake,
}

impl UnitClass {
    /// The number of classes.
    pub const COUNT: usize = 4;

    /// Every class, in the order of [`Budget::defaults`].
    pub const ALL: [Self; Self::COUNT] =
        [Self::Record, Self::Datagram, Self::Cover, Self::Handshake];

    /// The position in [`Budget::defaults`].
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The name in a configuration.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Datagram => "datagram",
            Self::Cover => "cover",
            Self::Handshake => "handshake",
        }
    }
}

impl std::str::FromStr for UnitClass {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|class| class.name() == value)
            .ok_or(())
    }
}

/// Whether `name` is an account or charge name.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

const fn invalid(reason: &'static str) -> InvalidConfig {
    InvalidConfig::new("shaping.budget", reason)
}

fn validate_accounts(accounts: &[Account], local: bool) -> Result<(), InvalidConfig> {
    if accounts.len() > MAX_ACCOUNTS {
        return Err(invalid("limit: more than 64 accounts"));
    }
    for (i, account) in accounts.iter().enumerate() {
        if !valid_name(&account.name) {
            return Err(invalid("type: account name"));
        }
        if accounts[..i].iter().any(|a| a.name == account.name) {
            return Err(invalid("conflict: account name repeated"));
        }
        match account.kind {
            AccountKind::Balance(b) => {
                if b.ceiling > MAX_ACCOUNT_BYTES
                    || b.initial > b.ceiling
                    || b.per_mb > MAX_ACCOUNT_RATE
                    || b.per_sec > MAX_ACCOUNT_RATE
                {
                    return Err(invalid("range: balance ceiling, initial or rate"));
                }
                if local && b.gated {
                    return Err(invalid("type: a local account is not gated"));
                }
            }
            AccountKind::Window(w) => {
                if w.window_seconds == 0
                    || w.extra_bytes_ppm > 1_000_000
                    || w.floor_bytes > MAX_ACCOUNT_BYTES
                {
                    return Err(invalid("range: window seconds, ratio or floor"));
                }
                if !window_representable(w.window_seconds) {
                    return Err(invalid("limit: window seconds beyond the host's capacity"));
                }
            }
            AccountKind::Open => {
                if local {
                    return Err(invalid("type: a local account is not open"));
                }
            }
        }
    }
    Ok(())
}

/// Whether the `window_seconds + 1` one-second bins a window may keep fit in memory the
/// host can address: two 64-bit readings and the second of each bin.
fn window_representable(window_seconds: u32) -> bool {
    usize::try_from(window_seconds)
        .ok()
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_mul(3 * size_of::<u64>()))
        .is_some_and(|bytes| bytes <= isize::MAX.unsigned_abs())
}

fn validate_delay(delay: Duration) -> Result<(), InvalidConfig> {
    if delay > MAX_ADDED_DELAY || !delay.subsec_nanos().is_multiple_of(1000) {
        return Err(InvalidConfig::new(
            "shaping.budget.max_added_delay",
            "use whole microseconds up to 1,000,000,000 s",
        )
        .with_duration(delay));
    }
    Ok(())
}

/// What an enabled shaping configuration allows for one sending direction
/// of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Budget {
    /// Longest rate-gate recovery certified for this sending direction.
    pub required_gate_wait: Duration,
    /// Maximum additional local wait of a unit.
    pub max_added_delay: Duration,
    /// Disable cover injection.
    pub no_injection: bool,
    /// The accounts; an [`AccountId`] is a position here.
    pub accounts: Vec<Account>,
    /// The charges; a [`ChargeId`] is a position here.
    pub charges: Vec<Charge>,
    /// The default charge of each unit class, by [`UnitClass::index`]. A
    /// class without one has no optional bytes.
    pub defaults: [Option<ChargeId>; UnitClass::COUNT],
}

impl Default for Budget {
    fn default() -> Self {
        Self::lightweight()
    }
}

impl Budget {
    /// Heap bytes held by the budget's accounts, charges and chains.
    pub(super) fn heap_bytes(&self) -> usize {
        self.accounts.capacity() * size_of::<Account>()
            + self.charges.capacity() * size_of::<Charge>()
            + self
                .accounts
                .iter()
                .map(|a| name_heap_bytes(&a.name))
                .sum::<usize>()
            + self
                .charges
                .iter()
                .map(|c| {
                    name_heap_bytes(&c.name)
                        + c.chains.capacity() * size_of::<Vec<AccountId>>()
                        + c.chains
                            .iter()
                            .map(|chain| chain.capacity() * size_of::<AccountId>())
                            .sum::<usize>()
                })
                .sum::<usize>()
    }

    /// A budget without accounts.
    #[must_use]
    pub const fn new(max_added_delay: Duration) -> Self {
        Self {
            required_gate_wait: Duration::ZERO,
            max_added_delay,
            no_injection: false,
            accounts: Vec::new(),
            charges: Vec::new(),
            defaults: [None; UnitClass::COUNT],
        }
    }

    /// The built-in budget of a direction that configures none: a window
    /// `ongoing` (10 s, 50000 ppm, 540 bytes) for records and datagrams,
    /// an open account `handshake` for handshake messages, no charge for
    /// cover, and 2000 µs of added delay.
    #[must_use]
    pub fn lightweight() -> Self {
        let mut budget = Self::new(Duration::from_micros(2000));
        let ongoing = budget.add_account(Account::new(
            "ongoing",
            Scope::Direction,
            AccountKind::Window(Window::new(10, 50_000, 540)),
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

    /// Adds `account`; returns its identifier.
    ///
    /// # Panics
    ///
    /// When the budget already holds 256 accounts ([`Budget::validate`]
    /// accepts 64).
    pub fn add_account(&mut self, account: Account) -> AccountId {
        let id = u8::try_from(self.accounts.len()).expect("at most 256 accounts");
        self.accounts.push(account);
        AccountId(id)
    }

    /// Adds `charge`; returns its identifier.
    ///
    /// # Panics
    ///
    /// When the budget already holds 256 charges ([`Budget::validate`]
    /// accepts 64).
    pub fn add_charge(&mut self, charge: Charge) -> ChargeId {
        let id = u8::try_from(self.charges.len()).expect("at most 256 charges");
        self.charges.push(charge);
        ChargeId(id)
    }

    /// The account `name`.
    #[must_use]
    pub fn account(&self, name: &str) -> Option<AccountId> {
        let i = self.accounts.iter().position(|a| &*a.name == name)?;
        u8::try_from(i).ok().map(AccountId)
    }

    /// The charge `name`.
    #[must_use]
    pub fn charge(&self, name: &str) -> Option<ChargeId> {
        let i = self.charges.iter().position(|c| &*c.name == name)?;
        u8::try_from(i).ok().map(ChargeId)
    }

    /// The default charge of `class`.
    #[must_use]
    pub const fn default_charge(&self, class: UnitClass) -> Option<ChargeId> {
        self.defaults[class.index()]
    }

    /// Checks the budget before it takes effect.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        validate_delay(self.max_added_delay)?;
        validate_accounts(&self.accounts, false)
            .map_err(|error| error.at("shaping.budget.accounts"))?;
        if self.charges.len() > MAX_ACCOUNTS {
            return Err(invalid("limit: more than 64 charges"));
        }
        for (i, charge) in self.charges.iter().enumerate() {
            if !valid_name(&charge.name) {
                return Err(invalid("type: charge name"));
            }
            if self.charges[..i].iter().any(|c| c.name == charge.name) {
                return Err(invalid("conflict: charge name repeated"));
            }
            if charge.chains.is_empty() || charge.chains.iter().any(Vec::is_empty) {
                return Err(invalid("type: empty charge or chain"));
            }
            let mut seen = 0_u64;
            for chain in &charge.chains {
                for id in chain {
                    let Some(account) = self.accounts.get(id.index()) else {
                        return Err(invalid("reference: undefined account"));
                    };
                    if seen & (1 << id.0) != 0 {
                        return Err(invalid("conflict: account twice in a charge"));
                    }
                    seen |= 1 << id.0;
                    if account.kind == AccountKind::Open && chain.len() != 1 {
                        return Err(invalid("conflict: open account shares a chain"));
                    }
                }
            }
        }
        if self
            .defaults
            .iter()
            .flatten()
            .any(|id| id.index() >= self.charges.len())
        {
            return Err(invalid("reference: undefined default charge"));
        }
        Ok(())
    }

    /// Checks the budget and that `local` leaves room for its certified
    /// gate wait.
    pub fn validate_under(&self, local: &Limits) -> Result<(), InvalidConfig> {
        self.validate()?;
        if self.required_gate_wait > local.max_added_delay_under(self) {
            return Err(invalid(
                "conflict: certified gate wait exceeds max_added_delay",
            ));
        }
        Ok(())
    }
}

/// A local account that the units of some classes must also pay from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Require {
    /// The local account, a position in [`Limits::accounts`].
    pub account: AccountId,
    /// The classes it applies to, by [`UnitClass::index`].
    pub classes: [bool; UnitClass::COUNT],
}

impl Require {
    /// A requirement on every class.
    #[must_use]
    pub const fn new(account: AccountId) -> Self {
        Self {
            account,
            classes: [true; UnitClass::COUNT],
        }
    }

    /// The requirement on `classes` only.
    #[must_use]
    pub fn with_classes(mut self, classes: &[UnitClass]) -> Self {
        self.classes = [false; UnitClass::COUNT];
        for class in classes {
            self.classes[class.index()] = true;
        }
        self
    }
}

/// Local session bounds. They only tighten: each [`Require`] appends a
/// chain holding one local account to every charge its classes use, and
/// alone they enable nothing. The peer never receives them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Disable all padding.
    pub no_padding: bool,
    /// Disable shaping delays.
    pub no_pause: bool,
    /// Disable cover injection.
    pub no_injection: bool,
    /// A cap on the budget's `max_added_delay`.
    pub max_added_delay: Option<Duration>,
    /// The local accounts, a name space of their own: balances and
    /// windows, never gated.
    pub accounts: Vec<Account>,
    /// Which classes must also pay from which local account.
    pub require: Vec<Require>,
}

impl Limits {
    /// Checks the bounds before they take effect.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        if let Some(delay) = self.max_added_delay {
            validate_delay(delay).map_err(|error| error.at("shaping.limits.max_added_delay"))?;
        }
        validate_accounts(&self.accounts, true)
            .map_err(|error| error.at("shaping.limits.accounts"))?;
        if self
            .require
            .iter()
            .any(|r| r.account.index() >= self.accounts.len())
        {
            return Err(InvalidConfig::new(
                "shaping.limits.require",
                "choose an account declared in shaping.limits.accounts",
            ));
        }
        // An account pays at most once in an increment's charge.
        for (i, r) in self.require.iter().enumerate() {
            if self.require[..i].iter().any(|q| {
                q.account == r.account && q.classes.iter().zip(&r.classes).any(|(a, b)| *a && *b)
            }) {
                return Err(InvalidConfig::new(
                    "shaping.limits.require",
                    "require each account at most once per class",
                ));
            }
        }
        Ok(())
    }

    /// The local accounts the units of `class` must also pay from, in the
    /// order of [`Limits::require`].
    pub fn required(&self, class: UnitClass) -> impl Iterator<Item = AccountId> + '_ {
        self.require
            .iter()
            .filter(move |r| r.classes[class.index()])
            .map(|r| r.account)
    }

    /// The per-unit delay limit in force under `budget`.
    #[must_use]
    pub fn max_added_delay_under(&self, budget: &Budget) -> Duration {
        if self.no_pause {
            return Duration::ZERO;
        }
        self.max_added_delay
            .map_or(budget.max_added_delay, |d| d.min(budget.max_added_delay))
    }
}

/// How much a [`Transfer::Credit`] adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreditAmount {
    /// This many bytes.
    Len(u64),
    /// What raises the balance to this level, when it is lower.
    To(u64),
}

/// A machine's request on a balance. A request on a pipe account acts on
/// the instance of the outbound attachment whose shaper asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Transfer {
    /// Moves `min(len, balance)` bytes of a gated balance into a tranche
    /// that expires `for_us` microseconds later.
    Release {
        /// The gated balance.
        account: AccountId,
        /// The bytes.
        len: u64,
        /// The tranche's lifetime in microseconds.
        for_us: u64,
    },
    /// Adds to a balance, up to its ceiling.
    Credit {
        /// The balance.
        account: AccountId,
        /// How much.
        amount: CreditAmount,
    },
}

/// What a shaper reads of one account: of the instance its transfers act
/// on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccountMeter {
    /// What the account can pay now; `u64::MAX` for an open account.
    pub left: u64,
    /// The proved bytes the account paid.
    pub consumed: u64,
    /// The confirmed own bytes of the account's scope: the direction's, or
    /// the outbound attachment's.
    pub earned: u64,
}

impl AccountMeter {
    /// A reading of the given values.
    #[must_use]
    pub const fn new(left: u64, consumed: u64, earned: u64) -> Self {
        Self {
            left,
            consumed,
            earned,
        }
    }

    /// `consumed` as parts per million of `earned`.
    #[must_use]
    pub fn ppm(self) -> u64 {
        spent_ppm(self.consumed, self.earned)
    }
}

/// `consumed` as parts per million of `earned` confirmed own bytes.
#[must_use]
pub fn spent_ppm(consumed: u64, earned: u64) -> u64 {
    if consumed == 0 {
        return 0;
    }
    if earned == 0 {
        return u64::MAX;
    }
    let ratio = u128::from(consumed) * 1_000_000 / u128::from(earned);
    u64::try_from(ratio).unwrap_or(u64::MAX)
}

/// The readings of one account, for a session or for a pipe.
///
/// A session reports every direction instance, and for a pipe account the
/// sum over its attachments, retired ones included, without `balance` and
/// `left`. A pipe reports its own pipe instances in full, and for a
/// direction account what its own units paid: reserved, consumed,
/// unresolved and short bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccountStats {
    /// The account's name.
    pub name: Arc<str>,
    /// The balance, frozen or not; a window's current allowance.
    pub balance: Option<u64>,
    /// What the account can pay now; zero while frozen.
    pub left: Option<u64>,
    /// `initial`, accrual and credits added to the balance.
    pub credited_bytes: u64,
    /// Bytes moved into tranches.
    pub released_bytes: u64,
    /// Tranche bytes that expired unused.
    pub expired_bytes: u64,
    /// Balance discarded by a ceiling clamp or at the end of the instance,
    /// returned bytes above the ceiling, and unproved bytes settled while
    /// frozen.
    pub void_bytes: u64,
    /// Parts in flight not yet proved.
    pub reserved_bytes: u64,
    /// Proved bytes the account paid.
    pub consumed_bytes: u64,
    /// Upper estimates kept after unknown terminal results.
    pub unresolved_bytes: u64,
    /// Bytes of admitted increments that reached the account in its chain
    /// and that it passed down the chain, counted at commit.
    pub short_bytes: u64,
    /// A window's proved ordinary bytes in the window.
    pub baseline_bytes: Option<u64>,
    /// A window's consumed and unresolved bytes in the window.
    pub window_bytes: Option<u64>,
}

impl AccountStats {
    /// The readings of account `name` in `accounts`.
    #[must_use]
    pub fn of<'a>(accounts: &'a [Self], name: &str) -> Option<&'a Self> {
        accounts.iter().find(|a| &*a.name == name)
    }
}

/// Draws the budget of one sending direction for a session.
#[derive(Clone)]
pub struct ShapingBudget(pub Arc<dyn Fn() -> Budget + Send + Sync>);

impl ShapingBudget {
    /// What [`Self::ask`] reports of a source that panicked.
    pub(crate) const PANICKED: InvalidConfig =
        InvalidConfig::new("shaping.budget", "budget source panicked");

    /// A source that draws with `f`.
    #[must_use]
    pub fn new(f: impl Fn() -> Budget + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    /// Resolves one session's budget.
    ///
    /// # Errors
    ///
    /// The source panicked while sampling the policy.
    pub fn ask(&self) -> Result<Budget, InvalidConfig> {
        crate::proto::decision::host(|| self.0()).ok_or(Self::PANICKED)
    }
}

impl std::fmt::Debug for ShapingBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShapingBudget")
    }
}

/// The switches and the delay bound in force for a sending direction: the
/// budget's under the local limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rules {
    /// No padding.
    pub no_padding: bool,
    /// No shaping delays.
    pub no_pause: bool,
    /// No cover injection.
    pub no_injection: bool,
    /// The longest additional local wait of a unit; zero under `no_pause`.
    pub max_added_delay: Duration,
}

impl Limits {
    /// What is in force under `budget`.
    #[must_use]
    pub fn rules_under(&self, budget: &Budget) -> Rules {
        Rules {
            no_padding: self.no_padding,
            no_pause: self.no_pause,
            no_injection: self.no_injection || budget.no_injection,
            max_added_delay: self.max_added_delay_under(budget),
        }
    }
}
