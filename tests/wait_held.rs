//! `Pipe::wait_held`: the end of this endpoint's hold of a pipe, over a real
//! listener and a joined pipe.

use std::time::Duration;

use zmux::{
    Config, Listener, ListenerConfig, PipeAuth, PipeError, PipeHint, PipeIo, PipeOptions, Session,
};

fn config() -> Config {
    let mut config = Config::default();
    config.max_idle_timeout = None;
    config.session_policy.limits.steady_attachments = 4;
    config.pipe_auth = PipeAuth::psk(*b"wait-held-----0123456789abcdef!!").with_end_to_end();
    config
}

fn serve(listener: &Listener) -> PipeIo {
    let (near, far) = tokio::io::duplex(1 << 16);
    let listener = listener.clone();
    tokio::spawn(async move {
        listener
            .handle_pipe(PipeIo::new(far), PipeHint::default())
            .await
    });
    PipeIo::new(near)
}

#[tokio::test]
async fn wait_held_ends_when_the_hold_settled_or_was_released() {
    let listener = Listener::new(config(), ListenerConfig::default()).unwrap();
    let client = Session::connect(serve(&listener), config()).await.unwrap();
    let _server = listener.accept().await.unwrap();
    let pipe = client
        .add_pipe(serve(&listener), PipeOptions::default())
        .await
        .unwrap();
    let within = |wait| tokio::time::timeout(Duration::from_secs(5), wait);

    // No hold, nothing to wait for.
    assert!(matches!(pipe.wait_held().await, Err(PipeError::NotHeld)));
    assert!(!pipe.stats().unwrap().hold_settled);

    pipe.set_hold(true).unwrap();
    within(pipe.wait_held()).await.unwrap().unwrap();
    assert!(pipe.stats().unwrap().hold_settled);
    // Settled stays settled for a later wait.
    within(pipe.wait_held()).await.unwrap().unwrap();

    pipe.set_hold(false).unwrap();
    assert!(matches!(pipe.wait_held().await, Err(PipeError::NotHeld)));
    assert!(!pipe.stats().unwrap().hold_settled);

    // A new hold settles again.
    pipe.set_hold(true).unwrap();
    within(pipe.wait_held()).await.unwrap().unwrap();

    // A pipe that goes away does not settle.
    pipe.set_hold(false).unwrap();
    pipe.set_hold(true).unwrap();
    pipe.abort().unwrap();
    let ended = within(pipe.wait_held()).await.unwrap();
    assert!(
        matches!(ended, Err(PipeError::UnknownPipe | PipeError::Failed(_))),
        "{ended:?}"
    );
}
