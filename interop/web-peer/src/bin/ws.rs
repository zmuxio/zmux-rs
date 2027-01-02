//! WebSocket peer for the Java HTTP interop test: `server|client|bad ADDR`.
//!
//! Ticket fixture `ws-interop`, 30 s slots, skew 1, presented in the
//! secure upgrade request's header field. `server` prints `READY <address>` (the bound one; port 0 picks a free port), echoes one stream
//! per session (`SESSION <content>`) and answers refused requests 418, printing
//! `FALLBACK <target>`. `client` prints `OK ping`; `bad` (no token) prints
//! `REFUSED <error>`.

use std::sync::Arc;
use zmux_web_peer::common;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const KEY: &[u8] = b"ws-interop";

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (mode, addr) = (args[1].as_str(), args[2].as_str());
    match mode {
        "server" => server(addr).await,
        "client" | "bad" => client(addr, mode == "client").await,
        other => panic!("unknown mode {other}"),
    }
}

async fn server(addr: &str) {
    let fallback = zmux::Fallback::new(|t: zmux::Takeover| async move {
        let Ok(mut conn) = t.into_stream() else {
            return;
        };
        let mut head = Vec::new();
        let mut b = [0u8; 1024];
        // A test peer's fallback, bounded all the same.
        while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 << 10 {
            match conn.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&b[..n]),
            }
        }
        let line = String::from_utf8_lossy(&head);
        let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
        println!("FALLBACK {target}");
        let body = format!("fallback {target}");
        let resp = format!(
            "HTTP/1.1 418 I'm a teapot\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = conn.write_all(resp.as_bytes()).await;
        let _ = conn.shutdown().await;
    });
    let listener = common::listener(KEY, Some(fallback));
    let tcp = TcpListener::bind(addr).await.expect("bind");
    let local = tcp.local_addr().expect("local address");
    tokio::spawn(zmux_websocket::serve_tls(
        listener.clone(),
        tcp,
        common::tls_acceptor(),
        zmux_websocket::Options::default(),
    ));
    println!("READY {local}");
    common::serve_sessions(listener).await;
}

async fn client(addr: &str, authed: bool) {
    let mut options = zmux_websocket::Options::default();
    if authed {
        options = options.with_credential(Arc::new(common::auth(KEY)));
    }
    let url = format!("wss://{addr}/zmux");
    let tls = common::tls_connector(b"http/1.1");
    let session = match async {
        let pipe = zmux_websocket::dial_tls(url.as_str(), &tls, &options)
            .await
            .map_err(|e| zmux::ConnectError::Io(Arc::new(e)))?;
        zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await
    }
    .await
    {
        Ok(s) => s,
        Err(e) => {
            println!("REFUSED {e}");
            return;
        }
    };
    match common::ping(&session).await {
        Ok(got) => println!("OK {got}"),
        Err(e) => println!("REFUSED {e}"),
    }
    let _ = session.close(zmux::VarInt::ZERO, b"").await;
}
