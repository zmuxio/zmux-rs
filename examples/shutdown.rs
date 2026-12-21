//! Gracefully shut down while an accepted request is still active.

use std::{error::Error, io::Write, time::Duration};
use zmux::{Config, PipeIo, Role, Session, SessionEvent, VarInt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (client, server) = tokio::try_join!(
        Session::start(PipeIo::new(a), Role::Client, Config::default()),
        Session::start(PipeIo::new(b), Role::Server, Config::default())
    )?;
    let (mut send, mut recv) = client.open_bi(None).await?;
    send.write_all(b"hello").await?;
    send.finish()?;
    let (mut reply, mut request) = server.accept_bi().await?;

    let shutdown = async {
        server.shutdown(VarInt::ZERO, b"").await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let echo = async {
        // Wait for GOAWAY before replying, while shutdown is still draining.
        while !matches!(
            client
                .next_event()
                .await
                .ok_or("session ended before GOAWAY")?,
            SessionEvent::GoAwayReceived(_)
        ) {}
        reply.write_all(&request.read_to_end(5).await?).await?;
        reply.finish()?;
        Ok(recv.read_to_end(5).await?)
    };
    let ((), response) = tokio::try_join!(shutdown, echo)?;
    if response != b"hello" {
        return Err("incomplete reply".into());
    }
    writeln!(output, "drained {}", String::from_utf8(response)?)?;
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
    assert_eq!(output, b"drained hello\n");
}
