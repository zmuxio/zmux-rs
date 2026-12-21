//! Continue one transfer through a link failure and a full outage.

use std::{error::Error, io::Write, time::Duration};
use zmux::{
    Config, JoinSecret, Listener, ListenerConfig, PipeAuth, PipeHint, PipeIo, PipeOptions, Role,
    Session, SessionEvent,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    // Both ends of each in-memory connection belong to this process.
    let mut key = [0; 32];
    getrandom::fill(&mut key)?;
    let mut config = Config::default();
    config.multipath.steady_attachments = 2;
    config.multipath.pipe_auth = PipeAuth {
        psk: Some(JoinSecret::new(key)),
        end_to_end: true,
        ..PipeAuth::default()
    };
    config.multipath.resume_timeout = Some(Duration::from_secs(30));
    let listener = Listener::new(config.clone(), ListenerConfig::default())?;

    let (a, b) = tokio::io::duplex(64 * 1024);
    let (client, setup) = tokio::join!(
        Session::start(PipeIo::new(a), Role::Client, config),
        listener.handle_pipe(PipeIo::new(b), PipeHint::default())
    );
    setup?;
    let client = client?;
    let server = listener.accept().await.ok_or("listener closed")?;
    let first = client
        .pipes()
        .into_iter()
        .next()
        .ok_or("missing first pipe")?;
    let second = attach(&client, &listener).await?;
    writeln!(output, "{} pipes", client.pipes().len())?;

    let (mut send, _reply) = client.open_bi(None).await?;
    send.write_all(b"before ").await?;
    let (_reply, mut recv) = server.accept_bi().await?;
    first.abort()?;
    send.write_all(b"during ").await?;
    // Confirm progress on the surviving pipe before taking it down.
    let mut prefix = [0; b"before during ".len()];
    recv.read_exact(&mut prefix).await?;
    second.abort()?;
    for peer in [&client, &server] {
        while !matches!(
            peer.next_event()
                .await
                .ok_or("session ended before suspension")?,
            SessionEvent::SessionSuspended
        ) {}
    }

    attach(&client, &listener).await?;
    send.write_all(b"after").await?;
    send.finish()?;
    let mut result = prefix.to_vec();
    result.extend(recv.read_to_end(b"after".len()).await?);
    if result != b"before during after" {
        return Err("transfer interrupted".into());
    }
    writeln!(output, "{}", String::from_utf8(result)?)?;
    Ok(())
}

async fn attach(client: &Session, listener: &Listener) -> Result<zmux::Pipe, Box<dyn Error>> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (pipe, setup) = tokio::join!(
        client.add_pipe(PipeIo::new(a), PipeOptions::default()),
        listener.handle_pipe(PipeIo::new(b), PipeHint::default())
    );
    setup?;
    Ok(pipe?)
}

#[cfg(test)]
#[tokio::test]
async fn output_matches() {
    let mut output = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), run(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(output, b"2 pipes\nbefore during after\n");
}
