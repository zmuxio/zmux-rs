//! The padding of a carrier's own handshake is paid once: the attachment the
//! carrier becomes redeems it at the same amounts, at both ends of a join,
//! or the carrier is not attached.

#![cfg(all(feature = "tokio", feature = "test-hooks"))]

use std::time::Duration;

use zmux::shaping::{
    Account, AccountKind, Balance, Budget, Charge, HandshakePayer, Limits, Scope, ShapingBudget,
    UnitClass,
};
use zmux::{
    Config, HandleError, Listener, ListenerConfig, PipeAuth, PipeHint, PipeIo, PipeOptions, Session,
};

const LIMIT: Duration = Duration::from_secs(30);

fn config() -> Config {
    let mut c = Config::default();
    c.multipath.steady_attachments = 4;
    c.multipath.pipe_auth = PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"handshake-payment-psk-0123456789")),
        end_to_end: true,
        ..Default::default()
    };
    c.shaping.budget = Some(ShapingBudget::new(Budget::lightweight));
    c
}

/// A budget whose handshakes pay from `name`.
fn named(name: &str) -> Budget {
    let mut budget = Budget::new(Duration::ZERO);
    let account = budget.add_account(Account::new(
        name,
        Scope::Direction,
        AccountKind::Balance(Balance::new(1 << 16, 1 << 16)),
    ));
    let charge = budget.add_charge(Charge::new(name, vec![vec![account]]));
    budget.defaults[UnitClass::Handshake.index()] = Some(charge);
    budget
}

/// `pipe` after a handshake of one 500-byte message with `extra` bytes of
/// padding, paid under `budget`.
fn after_handshake(pipe: PipeIo, budget: &Budget, extra: u64) -> PipeIo {
    let mut payer = HandshakePayer::new(Some(budget), &Limits::default());
    assert!(payer.pay(None, 500, extra, Duration::ZERO));
    payer.dispatched();
    pipe.with_establish_receipts(payer.into_receipts())
}

/// The padding the handshake account of `session` paid.
fn paid(session: &Session) -> u64 {
    let stats = session.shaping().stats();
    let account = stats.account("handshake").unwrap();
    assert_eq!(account.reserved_bytes, 0);
    account.consumed_bytes
}

/// Joins `client` with `near` and `far` bytes of padding behind it at either
/// end, paid under the budgets given, and what each end made of it.
async fn join(
    (client, listener): (&Session, &Listener),
    near: (&Budget, u64),
    far: (&Budget, u64),
) -> (bool, Result<(), HandleError>) {
    let (a, b) = tokio::io::duplex(1 << 16);
    let carrier = after_handshake(PipeIo::new(b), far.0, far.1);
    let l = listener.clone();
    let handled = tokio::spawn(async move { l.handle_pipe(carrier, PipeHint::default()).await });
    let pipe = after_handshake(PipeIo::new(a), near.0, near.1);
    let joined = client.test_begin_join(pipe, &PipeOptions::new()).unwrap();
    let attached = joined.wait_attached().await.is_ok();
    (attached, handled.await.unwrap())
}

#[tokio::test]
async fn a_join_redeems_the_handshake_of_each_end() {
    tokio::time::timeout(LIMIT, async {
        let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let lightweight = Budget::lightweight();
        let carrier = after_handshake(PipeIo::new(b), &lightweight, 7);
        let l = listener.clone();
        let handled =
            tokio::spawn(async move { l.handle_pipe(carrier, PipeHint::default()).await });
        let pipe = after_handshake(PipeIo::new(a), &lightweight, 5);
        let client = Session::start(pipe, zmux::Role::Client, config())
            .await
            .unwrap();
        handled.await.unwrap().unwrap();
        let server = listener.accept().await.unwrap();
        assert_eq!((paid(&client), paid(&server)), (5, 7));

        let ends = (&client, &listener);
        let light = |extra| (&lightweight, extra);
        assert_eq!(join(ends, light(11), light(13)).await, (true, Ok(())));
        assert_eq!((paid(&client), paid(&server)), (16, 20));

        // An account the session does not have: that end counts nothing and
        // has no such pipe, and the session goes on. The dialer's end comes
        // after its Confirm, so the acceptor attached before it.
        let foreign = named("foreign");
        let (attached, handled) = join(ends, (&foreign, 11), light(13)).await;
        assert_eq!((attached, handled), (false, Ok(())));
        assert_eq!((paid(&client), paid(&server)), (16, 33));
        let (attached, handled) = join(ends, light(11), (&foreign, 13)).await;
        assert_eq!((attached, handled), (false, Err(HandleError::Refused)));
        assert_eq!(paid(&server), 33);

        assert_eq!(join(ends, light(1), light(1)).await, (true, Ok(())));
        let _ = client.close(zmux::VarInt::ZERO, b"").await;
    })
    .await
    .expect("in time");
}
