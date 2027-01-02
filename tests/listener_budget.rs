//! Carriers that say nothing leave a listener's memory budget to sessions.

#![cfg(all(feature = "tokio", feature = "test-hooks"))]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, DuplexStream};
use zmux::{
    Config, HandleError, Listener, ListenerConfig, MemoryBudget, PipeHint, PipeId, PipeIo,
    PipeOptions, Role, Session,
};

fn config() -> Config {
    let mut config = Config::default();
    config.multipath.steady_attachments = 4;
    config.multipath.pipe_auth = zmux::PipeAuth {
        psk: Some(zmux::JoinSecret::new(*b"silent-test-psk-0123456789abcdef")),
        end_to_end: true,
        ..Default::default()
    };
    config
}

type Handled = tokio::task::JoinHandle<Result<(), HandleError>>;

/// A carrier from the source numbered `source`.
fn carrier(listener: &Listener, source: u16) -> (DuplexStream, Handled) {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let [high, low] = source.to_be_bytes();
    let mut hint = PipeHint::default();
    hint.source = Some(SocketAddr::from((Ipv4Addr::new(10, 0, high, low), 1)));
    let listener = listener.clone();
    let handled = tokio::spawn(async move { listener.handle_pipe(PipeIo::new(far), hint).await });
    (near, handled)
}

async fn echo(a: &Session, b: &Session) {
    let (mut send, _recv) = a.open_bi(None).await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let (_send, mut recv) = b.accept_bi().await.unwrap();
    assert_eq!(recv.read_to_end(5).await.unwrap(), b"hello");
}

/// A suspended session and as many silent carriers as the listener takes at
/// its default budget: the session resumes and a new client is admitted.
#[tokio::test(start_paused = true)]
async fn silent_carriers_leave_room() {
    let budget = MemoryBudget::default();
    let mut limits = ListenerConfig::default();
    limits.memory_budget = Some(budget.clone());
    limits.limits.first_record_timeout = Duration::from_secs(3600);
    limits.limits.handshake_timeout = None;
    let most = limits.limits.max_pending.unwrap();
    let mut inbound = config();
    inbound.multipath.resume_timeout = Some(Duration::from_secs(30 * 60));
    let listener = Listener::new(inbound.clone(), limits).unwrap();

    let (near, handled) = carrier(&listener, 0);
    let client = Session::start(PipeIo::new(near), Role::Client, inbound)
        .await
        .unwrap();
    let server = listener.accept().await.unwrap();
    handled.await.unwrap().unwrap();
    echo(&client, &server).await;
    client.pipe(PipeId::new(0)).unwrap().abort().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let base = budget.used();

    // Two slots stay for the join and the new client.
    let mut silent = Vec::new();
    let mut offered = 0;
    for source in 1..u16::try_from(most).unwrap() - 1 {
        let (mut near, handled) = carrier(&listener, source);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let mut byte = [0];
        tokio::select! {
            biased;
            read = near.read(&mut byte) => {
                assert_eq!(read.unwrap(), 1);
                offered += 1;
            }
            () = std::future::ready(()) => {}
        }
        silent.push((near, handled));
    }
    let limit = budget.limit().unwrap();
    let held = budget.used() - base;
    let free = limit - budget.used();
    assert!(offered > 0 && offered < silent.len(), "{offered} offers");
    assert!(held > 0 && held <= free, "hold {held}, leave {free}");
    assert!(!budget.pressure());
    assert_eq!(listener.stats().refused, 0);

    let (near, joining) = carrier(&listener, u16::MAX);
    let pipe = client
        .test_begin_join(PipeIo::new(near), &PipeOptions::new())
        .unwrap();
    pipe.wait_joined().await.unwrap();
    joining.await.unwrap().unwrap();
    echo(&client, &server).await;
    let (near, handled) = carrier(&listener, u16::MAX - 1);
    let new = Session::start(PipeIo::new(near), Role::Client, config())
        .await
        .unwrap();
    let accepted = listener.accept().await.unwrap();
    handled.await.unwrap().unwrap();
    echo(&new, &accepted).await;

    let _ = new.close(0u32.into(), b"").await;
    accepted.closed().await;
    let _ = client.close(0u32.into(), b"").await;
    server.closed().await;
    drop((new, accepted, client, server, pipe));
    for (near, handled) in silent {
        drop(near);
        assert!(handled.await.unwrap().is_err());
    }
    for _ in 0..1000 {
        if budget.used() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{:?}", budget.snapshot());
}
