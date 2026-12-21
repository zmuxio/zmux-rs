//! What was paid before a session existed: the receipts of a carrier's own handshake and
//! of a record written early, and their redemption by the attachment the carrier becomes.

use super::{
    AccountKind, Accounts, Arc, Ask, At, Budget, ChargeId, Limits, Payer, Payment, Pays, Scope,
    Unit, UnitClass,
};
use crate::proto::seal::HANDSHAKE_MESSAGE_FLOOR;
use std::mem::Discriminant;
use std::time::{Duration, Instant};

/// What one account paid of a unit in one chain of its charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Share {
    chain: usize,
    account: Arc<str>,
    scope: Scope,
    kind: Discriminant<AccountKind>,
    paid: u64,
}

impl Share {
    pub(super) const fn paid(&self) -> u64 {
        self.paid
    }
}

/// The payment of one unit's optional bytes by the accounts of a budget: the charge, and of
/// every chain what each account paid. Only the accounts that paid make one, and the
/// accounts of the same names redeem it at the same amounts. Local accounts stay out of it:
/// the redeeming side has its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargeReceipt {
    charge: Arc<str>,
    extra: u64,
    shares: Arc<[Share]>,
}

impl ChargeReceipt {
    /// The optional bytes paid.
    #[must_use]
    pub const fn extra(&self) -> u64 {
        self.extra
    }
}

/// One message of a carrier's own handshake, as it was written and paid.
#[derive(Debug, Clone)]
pub struct EstablishReceipt {
    /// Dispatch on the host's clock ([`Instant::now`]).
    pub(crate) at: Instant,
    /// The encoded length without the padding.
    pub(crate) baseline: u64,
    /// The padding, paid.
    pub(crate) paid: Option<ChargeReceipt>,
    /// The shaping's wait before dispatch.
    pub(crate) delay: Duration,
}

impl EstablishReceipt {
    pub(crate) fn extra(&self) -> u64 {
        self.paid.as_ref().map_or(0, ChargeReceipt::extra)
    }
}

/// The messages one end wrote of a carrier's own handshake, in order. Only a
/// [`HandshakePayer`] fills it; whoever wraps the carrier hands it on.
#[derive(Debug, Clone, Default)]
pub struct EstablishReceipts(pub(in crate::proto::session) Vec<EstablishReceipt>);

impl std::ops::Deref for EstablishReceipts {
    type Target = [EstablishReceipt];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// The transport parameters a listener wrote on a carrier before it knew what the carrier
/// becomes, as the candidate configuration's record machine wrote and paid them.
#[derive(Debug, Clone)]
pub struct OfferedRecord {
    /// Dispatch on the listener's clock, which its sessions share.
    pub(crate) at: Instant,
    /// The proved bytes that are no padding.
    pub(crate) baseline: u64,
    /// The padding, paid.
    pub(crate) paid: Vec<ChargeReceipt>,
    /// Padding the charge did not pay.
    pub(crate) clipped: u64,
    /// The shaping's wait before dispatch.
    pub(crate) delay: Duration,
}

impl OfferedRecord {
    pub(crate) fn extra(&self) -> u64 {
        self.paid.iter().map(ChargeReceipt::extra).sum()
    }
}

/// What a carrier wrote before its session attached it: the attachment takes all of it over
/// at once, or fails.
#[derive(Debug, Clone)]
pub struct CarrierPayment {
    pub(crate) messages: EstablishReceipts,
    pub(crate) record: Option<OfferedRecord>,
    /// The host's time as the carrier is handed over.
    pub(crate) taken: Instant,
}

impl CarrierPayment {
    /// The payment of a carrier handed over now.
    pub(crate) fn new(messages: EstablishReceipts, record: Option<OfferedRecord>) -> Self {
        Self {
            messages,
            record,
            taken: Instant::now(),
        }
    }
}

impl Default for CarrierPayment {
    /// Nothing was written.
    fn default() -> Self {
        Self::new(EstablishReceipts::default(), None)
    }
}

/// The accounts one end of a carrier's own handshake pays its padding from: those of an
/// attachment that does not exist yet. Payments stay reserved until the attachment redeems
/// their receipts, and the messages' ordinary bytes count there, so no message raises what
/// a later one may add.
#[derive(Debug)]
pub struct HandshakePayer {
    accounts: Accounts,
    held: Vec<Payment>,
    receipts: Vec<EstablishReceipt>,
}

impl HandshakePayer {
    const ATTACHMENT: u64 = 0;

    /// Pays under `budget` (none: the built-in one) and `limits`, both validated.
    #[must_use]
    pub fn new(budget: Option<&Budget>, limits: &Limits) -> Self {
        let mut accounts = Accounts::builtin(Some(limits));
        if let Some(budget) = budget {
            accounts = Accounts::default();
            accounts.install(At::default(), Some(budget), limits);
        }
        accounts.attach(Self::ATTACHMENT, At::default());
        Self {
            accounts,
            held: Vec::new(),
            receipts: Vec::new(),
        }
    }

    /// What the next message may add under `charge` (none: the default of handshakes).
    #[must_use]
    pub fn allowance(&self, charge: Option<ChargeId>) -> u64 {
        self.accounts
            .pays(UnitClass::Handshake, charge)
            .map_or(0, |pays| {
                self.accounts.room(Self::ATTACHMENT, pays, At::default())
            })
            .min(HANDSHAKE_MESSAGE_FLOOR as u64)
    }

    /// Pays `extra` bytes of padding on a message of `baseline` other bytes, sent after a
    /// wait of `delay`. `false`: beyond the allowance, and nothing is paid.
    #[must_use]
    pub fn pay(
        &mut self,
        charge: Option<ChargeId>,
        baseline: u64,
        extra: u64,
        delay: Duration,
    ) -> bool {
        if extra > self.allowance(charge) {
            return false;
        }
        let mut payment = Payment::default();
        let pays = self.accounts.pays(UnitClass::Handshake, charge);
        self.accounts.admit(
            &mut payment,
            Self::ATTACHMENT,
            pays,
            Ask::whole(extra),
            At::default(),
        );
        self.receipts.push(EstablishReceipt {
            at: Instant::now(),
            baseline,
            paid: self.accounts.receipts(&payment).next(),
            delay,
        });
        self.held.push(payment);
        true
    }

    /// The message paid last goes to the carrier now.
    pub fn dispatched(&mut self) {
        if let Some(last) = self.receipts.last_mut() {
            last.at = Instant::now();
        }
    }

    /// The encoded length of the message paid last.
    #[must_use]
    pub fn message_len(&self) -> u64 {
        self.receipts.last().map_or(0, |r| r.baseline + r.extra())
    }

    /// The receipts of every message, for the carrier that comes out of the handshake.
    #[must_use]
    pub fn into_receipts(self) -> EstablishReceipts {
        EstablishReceipts(self.receipts)
    }
}

impl Payment {
    /// Padding the units asked for and their charge did not pay.
    #[cfg(any(feature = "tokio", feature = "blocking"))]
    pub(crate) fn clipped(&self) -> u64 {
        self.units
            .iter()
            .fold(0, |sum, unit| sum.saturating_add(unit.clipped))
    }

    /// Adds padding given up before the payment was made.
    pub(crate) fn add_clipped(&mut self, clipped: u64) {
        match self.units.front_mut() {
            Some(unit) => unit.clipped = unit.clipped.saturating_add(clipped),
            None if clipped != 0 => self.units.push_back(Unit {
                left: 0,
                parts: 0,
                clipped,
                pays: None,
            }),
            None => {}
        }
    }
}

impl Accounts {
    /// The receipts of the units of `payment` that added bytes, none of them proved yet.
    pub(crate) fn receipts<'a>(
        &'a self,
        payment: &'a Payment,
    ) -> impl Iterator<Item = ChargeReceipt> + 'a {
        payment
            .units
            .iter()
            .enumerate()
            .filter(|(_, unit)| unit.left != 0)
            .filter_map(move |(i, unit)| {
                let charge = unit.pays?.charge.index();
                let policy = &self.tables.policy;
                let mut parts = payment.parts[payment.parts_of(i)].iter().peekable();
                let mut shares = Vec::new();
                for (chain, accounts) in policy.charges[charge].iter().enumerate() {
                    // An account after the one that paid the rest has no part.
                    let mut ended = false;
                    for &account in accounts {
                        let slot = &self.tables.slots[usize::from(account)];
                        let mut paid = 0;
                        while !ended && let Some(part) = parts.next_if(|p| p.slot == account) {
                            paid += part.bytes;
                            ended = part.last;
                        }
                        shares.push(Share {
                            chain,
                            account: slot.name.clone(),
                            scope: slot.scope,
                            kind: std::mem::discriminant(&slot.kind),
                            paid,
                        });
                    }
                }
                Some(ChargeReceipt {
                    charge: policy.names[charge].clone(),
                    extra: unit.left,
                    shares: shares.into(),
                })
            })
    }

    /// Reserves what `receipt` records for a unit of `pipe`: every account of its charge
    /// again pays its own share, and the local accounts in force theirs. `false`, with
    /// nothing reserved, when the charge has other accounts now or one of them cannot pay.
    fn redeem(
        &mut self,
        payment: &mut Payment,
        (pipe, class): (u64, UnitClass),
        receipt: &ChargeReceipt,
        at: At,
    ) -> bool {
        let names = &self.tables.policy.names;
        let Some(charge) = names.iter().position(|name| *name == receipt.charge) else {
            return false;
        };
        let pays = Pays {
            charge: ChargeId(u8::try_from(charge).expect("bounded charges")),
            class,
        };
        if !self.honours(pipe, pays, receipt, at) {
            return false;
        }
        self.reuse(payment);
        payment.units.push_back(Unit {
            left: receipt.extra,
            parts: payment.parts.len(),
            clipped: 0,
            pays: Some(pays),
        });
        self.pay_chains(
            payment,
            pipe,
            pays,
            receipt.extra,
            Some(&receipt.shares),
            at,
        );
        true
    }

    /// Whether the accounts of `pays` are those of `receipt` and can pay it.
    fn honours(&self, pipe: u64, pays: Pays, receipt: &ChargeReceipt, at: At) -> bool {
        let policy = &self.tables.policy;
        let mut shares = receipt.shares.iter();
        for (chain, accounts) in policy.charges[pays.charge.index()].iter().enumerate() {
            let mut left = receipt.extra;
            for &account in accounts {
                let slot = &self.tables.slots[usize::from(account)];
                let matched = shares.next().is_some_and(|share| {
                    let same = share.chain == chain
                        && share.account == slot.name
                        && share.scope == slot.scope
                        && share.kind == std::mem::discriminant(&slot.kind);
                    let payable = share.paid <= left
                        && (share.paid == 0
                            || share.paid <= self.available(usize::from(account), pipe, at));
                    left = left.saturating_sub(share.paid);
                    same && payable
                });
                if !matched {
                    return false;
                }
            }
            if left != 0 {
                return false;
            }
        }
        shares.next().is_none()
            && policy.require[pays.class.index()]
                .iter()
                .all(|&account| receipt.extra <= self.available(usize::from(account), pipe, at))
    }

    /// Takes over what the carrier of `pipe` was paid before its attachment, each message
    /// the receipts of its units, as one: every message is redeemed in full after those
    /// before it, or none is. On failure every reservation is released and the attachment
    /// is discarded with no readings.
    pub fn redeem_opening<'a>(
        &mut self,
        pipe: u64,
        messages: impl IntoIterator<Item = (UnitClass, &'a [ChargeReceipt])>,
        at: At,
    ) -> Option<Vec<Payment>> {
        self.attach(pipe, at);
        let payer = Payer {
            pipe,
            scope: self.pipes[&pipe].id,
        };
        let mut payments = Vec::new();
        for (class, receipts) in messages {
            let mut payment = Payment {
                payer,
                ..Payment::default()
            };
            let paid = receipts
                .iter()
                .all(|receipt| self.redeem(&mut payment, (pipe, class), receipt, at));
            payments.push(payment);
            if !paid {
                // Newest first, as every return.
                while let Some(payment) = payments.pop() {
                    self.release(payment, at);
                }
                self.detach(pipe);
                return None;
            }
        }
        Some(payments)
    }
}

#[cfg(any(test, feature = "test-hooks"))]
impl ChargeReceipt {
    /// The receipt of `extra` bytes that the accounts of each chain of `charge` in `budget`
    /// paid as `paid` says, in order; an account it leaves out paid nothing.
    #[must_use]
    pub fn of(budget: &Budget, charge: ChargeId, extra: u64, paid: &[&[u64]]) -> Self {
        let charge = &budget.charges[charge.index()];
        let mut shares = Vec::new();
        for (chain, accounts) in charge.chains.iter().enumerate() {
            for (i, id) in accounts.iter().enumerate() {
                let account = &budget.accounts[usize::from(id.0)];
                shares.push(Share {
                    chain,
                    account: account.name.clone(),
                    scope: account.scope,
                    kind: std::mem::discriminant(&account.kind),
                    paid: paid
                        .get(chain)
                        .and_then(|paid| paid.get(i))
                        .copied()
                        .unwrap_or(0),
                });
            }
        }
        Self {
            charge: charge.name.clone(),
            extra,
            shares: shares.into(),
        }
    }
}
