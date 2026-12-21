//! Forward a request and its reply between two sessions.

use std::{error::Error, io::Write, time::Duration};
use zmux::{
    Config, PipeIo, Role, Session,
    helpers::{SpliceOptions, splice},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let (client, front) = pair().await?;
    let (back, server) = pair().await?;

    let (mut send, mut recv) = client.open_bi(None).await?;
    send.write_all(b"hello").await?;
    send.finish()?;

    let incoming = front.accept_bi().await?;
    let outgoing = back.open_bi(None).await?;
    // Each FIN is forwarded independently, leaving the service free to reply.
    let relay = async {
        splice(incoming, outgoing, SpliceOptions::default()).await?;
        Ok::<_, Box<dyn Error>>(())
    };
    let service = async {
        let (mut send, mut recv) = server.accept_bi().await?;
        let request = recv.read_to_end(5).await?;
        send.write_all(b"service: ").await?;
        send.write_all(&request).await?;
        send.finish()?;
        Ok(())
    };
    let receive = async { Ok(recv.read_to_end(b"service: hello".len()).await?) };
    let ((), (), reply) = tokio::try_join!(relay, service, receive)?;
    if reply != b"service: hello" {
        return Err("unexpected reply".into());
    }
    writeln!(output, "{}", String::from_utf8(reply)?)?;
    Ok(())
}

async fn pair() -> Result<(Session, Session), zmux::ConnectError> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    tokio::try_join!(
        Session::start(PipeIo::new(a), Role::Client, Config::default()),
        Session::start(PipeIo::new(b), Role::Server, Config::default())
    )
}

#[cfg(test)]
#[tokio::test]
async fn output_matches() {
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), run(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"service: hello\n");
}
