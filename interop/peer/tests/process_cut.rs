#![cfg(target_os = "linux")]

use bytes::Bytes;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::timeout;
use zmux::{Config, PipeIo, Preamble, Role, Session, SessionError};

async fn interrupt(stop: bool) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zmux-interop-peer"))
        .arg("server")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    let listen = output.next_line().await.unwrap().unwrap();
    let socket = TcpStream::connect(listen.strip_prefix("LISTEN ").unwrap())
        .await
        .unwrap();
    let mut cfg = Config::default();
    cfg.timeouts.max_idle_timeout = Some(Duration::from_secs(1));
    cfg.scheduling.liveness.keep_alive_period = None;
    let session = Session::start(PipeIo::from_tcp(socket), Role::Client, cfg)
        .await
        .unwrap();
    let (mut tx, mut rx) = session
        .open_bi(Some(
            &Preamble::new().with_info(Bytes::from_static(b"echo")),
        ))
        .await
        .unwrap();
    tx.write_all(b"live").await.unwrap();
    let mut buf = [0; 4];
    rx.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"live");
    if stop {
        let status = Command::new("kill")
            .arg("-STOP")
            .arg(child.id().unwrap().to_string())
            .status()
            .await
            .unwrap();
        assert!(status.success());
    } else {
        child.kill().await.unwrap();
    }
    let (err, read, accept) =
        tokio::join!(session.closed(), rx.read(&mut buf), session.accept_uni());
    assert!(read.is_err() && accept.is_err());
    if stop {
        child.kill().await.unwrap();
        assert_eq!(err, SessionError::IdleTimeout { remote: false });
    } else {
        assert!(matches!(err, SessionError::PipesLost { .. }), "{err:?}");
    }
    child.wait().await.unwrap();
    let memory = session.diagnostics().memory;
    assert_eq!(session.stats().streams.active, 0);
    assert_eq!(memory.send_buffered | memory.recv_buffered, 0);
}

#[tokio::test]
async fn process_cut_during_echo() {
    for stop in [false, true] {
        timeout(Duration::from_secs(20), interrupt(stop))
            .await
            .unwrap_or_else(|_| panic!("Rust echo step=1 both stop={stop}"));
    }
}
