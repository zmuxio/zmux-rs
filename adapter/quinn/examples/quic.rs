//! Carry a zmux stream over QUIC.

use quinn::Endpoint;
use rustls::{ClientConfig, RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use std::{error::Error, io::Write, time::Duration};
use zmux::{Config, Listener, ListenerConfig, VarInt};
use zmux_quinn::Options;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let options = Options::new();
    let (server_tls, client_tls) = identity()?;
    let server_config = zmux_quinn::server_config(server_tls, &options)?;
    let server_endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse()?)?;
    let addr = server_endpoint.local_addr()?;
    let listener = Listener::new(Config::default(), ListenerConfig::default())?;
    let serving = tokio::spawn(zmux_quinn::serve(
        listener.clone(),
        server_endpoint,
        options.clone(),
    ));

    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(zmux_quinn::client_config(client_tls, &options)?);
    let (client, _) =
        zmux_quinn::connect(&endpoint, addr, "localhost", &options, Config::default()).await?;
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
    client.closed().await;
    listener.close();
    serving.await?;
    writeln!(output, "{}", String::from_utf8(received)?)?;
    Ok(())
}

fn identity() -> Result<(ServerConfig, ClientConfig), Box<dyn Error>> {
    #[allow(deprecated, reason = "the loopback demo uses the ring provider")]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cert = zmux_testcert::self_signed(vec!["localhost".into()])?;
    let leaf = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![leaf.clone()], key.into())?;
    server.alpn_protocols = zmux::next_protos(b"");
    // Trust only this run's certificate and still verify the server name.
    let mut roots = RootCertStore::empty();
    roots.add(leaf)?;
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = zmux::next_protos(b"");
    Ok((server, client))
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
