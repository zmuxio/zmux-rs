//! Authenticate a TLS server with a temporary trust root.

use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use std::{error::Error, io::Write, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zmux::{Config, PipeIo, Role, Session, VarInt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    tokio::time::timeout(Duration::from_secs(10), run(std::io::stdout())).await?
}

async fn run(mut output: impl Write) -> Result<(), Box<dyn Error>> {
    let (server_tls, client_tls) = identity()?;
    let tcp = TcpListener::bind("localhost:0").await?;
    let (client, (server, _)) =
        tokio::try_join!(TcpStream::connect(tcp.local_addr()?), tcp.accept())?;
    let (client, server) = tokio::try_join!(
        TlsConnector::from(client_tls).connect(ServerName::try_from("localhost")?, client),
        TlsAcceptor::from(server_tls).accept(server)
    )?;
    let (client, server) = tokio::try_join!(
        Session::start(PipeIo::new(client), Role::Client, Config::default()),
        Session::start(PipeIo::new(server), Role::Server, Config::default())
    )?;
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
    writeln!(output, "{}", String::from_utf8(received)?)?;
    Ok(())
}

fn identity() -> Result<(Arc<ServerConfig>, Arc<ClientConfig>), Box<dyn Error>> {
    #[allow(deprecated, reason = "the loopback demo uses the ring provider")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = zmux_testcert::self_signed(vec!["localhost".into()])?;
    let leaf = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![leaf.clone()], key.into())?;
    // Trust only this run's certificate and still verify the server name.
    let mut roots = RootCertStore::empty();
    roots.add(leaf)?;
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok((Arc::new(server), Arc::new(client)))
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
