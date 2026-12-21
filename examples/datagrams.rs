//! Send a live reading without opening a stream.

use bytes::Bytes;
use std::{error::Error, io::Write, time::Duration};
use zmux::{Config, DatagramSendOptions, PipeIo, Role, Session};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let mut config = Config::default();
    config.enable_datagrams = true;
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::try_join!(
        Session::start(PipeIo::new(a), Role::Client, config.clone()),
        Session::start(PipeIo::new(b), Role::Server, config)
    )?;

    // Queue admission does not guarantee delivery. A later sample can replace this one.
    let sample = Bytes::from_static(b"temperature=21");
    client.try_send_datagram(sample.clone(), DatagramSendOptions::default())?;
    let received = server.receive_datagram().await?;
    if received != sample {
        return Err("unexpected sample".into());
    }
    writeln!(output, "{}", std::str::from_utf8(&received)?)?;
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
    assert_eq!(output, b"temperature=21\n");
}
