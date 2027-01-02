//! Upgrade an HTTP connection to carry a zmux session.

use std::{error::Error, io::Write, time::Duration};
use tokio::net::TcpListener;
use zmux::{Config, Listener, ListenerConfig, Role, Session, VarInt};
use zmux_websocket::Options;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let tcp = TcpListener::bind("localhost:0").await?;
    let url = format!("ws://{}/zmux", tcp.local_addr()?);
    let listener = Listener::new(Config::default(), ListenerConfig::default())?;
    let serving = tokio::spawn(zmux_websocket::serve(listener.clone(), tcp, Options::new()));

    let pipe = zmux_websocket::dial(url, &Options::new()).await?;
    let client = Session::start(pipe, Role::Client, Config::default()).await?;
    let server = listener.accept().await.ok_or("listener closed")?;
    let (mut send, mut recv) = client.open_bi(None).await?;
    send.write_all(b"hello").await?;
    send.finish()?;

    let (mut reply, mut request) = server.accept_bi().await?;
    reply.write_all(&request.read_to_end(5).await?).await?;
    reply.finish()?;
    let received = recv.read_to_end(5).await?;
    if received != b"hello" {
        return Err("unexpected reply".into());
    }

    let _ = client.close(VarInt::ZERO, b"").await;
    listener.close();
    serving.await?;
    writeln!(output, "{}", String::from_utf8(received)?)?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn output_matches() {
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), run(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"hello\n");
}
