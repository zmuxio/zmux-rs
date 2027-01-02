# zmux for Rust

[![CI](https://github.com/zmuxio/zmux-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/zmuxio/zmux-rs/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/zmux.svg)](https://crates.io/crates/zmux) [![docs.rs](https://img.shields.io/docsrs/zmux)](https://docs.rs/zmux) [![MSRV](https://img.shields.io/crates/msrv/zmux)](Cargo.toml) [![License](https://img.shields.io/crates/l/zmux.svg)](LICENSE)

[![zmux-rustls](https://img.shields.io/crates/v/zmux-rustls.svg?label=zmux-rustls)](https://crates.io/crates/zmux-rustls) [![zmux-quinn](https://img.shields.io/crates/v/zmux-quinn.svg?label=zmux-quinn)](https://crates.io/crates/zmux-quinn) [![zmux-websocket](https://img.shields.io/crates/v/zmux-websocket.svg?label=zmux-websocket)](https://crates.io/crates/zmux-websocket) [![zmux-http](https://img.shields.io/crates/v/zmux-http.svg?label=zmux-http)](https://crates.io/crates/zmux-http) [![zmux-h3](https://img.shields.io/crates/v/zmux-h3.svg?label=zmux-h3)](https://crates.io/crates/zmux-h3) [![zmux-webtransport](https://img.shields.io/crates/v/zmux-webtransport.svg?label=zmux-webtransport)](https://crates.io/crates/zmux-webtransport)

**Run many streams over one connection and keep them alive when the network changes.**

- **Share a connection.** Give a shell, a file transfer and a log feed independent streams with their own flow control.
- **Use what you have.** Carry the same streams over TCP, TLS, WebSocket, HTTP or QUIC.
- **Keep streams alive.** Two zmux peers can share traffic across authenticated connections and carry on if one fails.
- **Pick up after an outage.** With resume enabled on both zmux peers, reconnect and authenticate before the timeout to continue the same session.
- **Send live updates.** Use datagrams alongside streams when a fresh reading matters more than a missed one.
- **Talk to QMux peers.** A plain QMux draft-02 peer sees a single connection with standard QMux streams.

[Install](#install) · [Try the TCP echo](#tcp-echo-in-two-terminals) · [Find an example](#what-can-you-build)

```mermaid
flowchart LR
    A[Shell] <--> C[Client session]
    B[File transfer] <--> C
    C <-->|TLS| S[Server session]
    C <-->|WebSocket| S
    S <--> D[Shell handler]
    S <--> E[File handler]
```

Both streams can use either connection. Your code keeps the same stream
handles when traffic moves between them.

## Install

The default `tokio` feature provides async sessions and streams.
Enable `blocking` to use `zmux::blocking` with threads and standard I/O traits;
`zmux-rustls` and `zmux-websocket` have the same feature for TLS and WebSocket
connections. QUIC, HTTP and WebTransport connections need Tokio.

Create a project and put the two programs in `src/bin`.

```sh
cargo new stream-demo
cd stream-demo
cargo add zmux
cargo add tokio --features macros,rt,net,time
mkdir -p src/bin
```

## TCP echo in two terminals

You can pair this Rust example with the TCP echo example in Go, Java or Python.

The server handles one request on `localhost:7070` and exits after sending
the reply. Start the client within a minute. The demo limits each direction
to 1 MiB.

### Server

Save as `src/bin/server.rs` and run `cargo run --bin server`. Wait for `ready`.

```rust,no_run
use std::time::Duration;
use tokio::net::TcpListener;
use zmux::{Config, PipeIo, Role, Session, VarInt};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(60), async {
        let listener = TcpListener::bind("localhost:7070").await?;
        println!("ready");
        let (socket, _) = listener.accept().await?;
        let session = Session::start(PipeIo::from_tcp(socket), Role::Server, Config::default()).await?;
        let (mut send, mut recv) = session.accept_bi().await?;
        let request = recv.read_to_end(1 << 20).await?;
        send.write_all(&request).await?;
        send.finish()?;
        session.shutdown(VarInt::ZERO, b"").await?;
        Ok(())
    })
    .await?
}
```

`send.finish()` finishes the reply. `session.shutdown` lets the stream
drain before the server exits.

### Client

Save as `src/bin/client.rs` and run `cargo run --bin client` in the second terminal.

```rust,no_run
use std::{io::{self, Write}, time::Duration};
use zmux::{Config, Role, Session, VarInt, tcp};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(60), async {
        let pipe = tcp::dial("localhost:7070", Default::default()).await?;
        let session = Session::start(pipe, Role::Client, Config::default()).await?;
        let (mut send, mut recv) = session.open_bi(None).await?;
        send.write_all(b"hello from zmux\n").await?;
        send.finish()?;
        let reply = recv.read_to_end(1 << 20).await?;
        session.close(VarInt::ZERO, b"").await?;
        io::stdout().write_all(&reply)?;
        Ok(())
    })
    .await?
}
```

You should see `hello from zmux`. The client's `send.finish()` ends its
writes, so the server sees the end of the request and the client can
still read the reply.

To try this across machines, use [TLS](examples/tls.rs) with a verified
server identity.

## Configure outgoing sockets

Use the same callback with Tokio and blocking TCP, or set `socket_setup`
on TLS or HTTP options. For WebSocket use
`zmux_websocket::Options::new().with_socket_setup(setup)`. Return promptly, leaving the socket
open and unconnected. On Linux with socket2's `all` feature and BBR available:

```rust,ignore
let setup = zmux::TcpSetup::new(|socket, _peer| {
    socket2::SockRef::from(socket).set_tcp_congestion(b"bbr")
});
let options = zmux::DialOptions { socket_setup: Some(setup), ..Default::default() };
let pipe = zmux::tcp::dial(addr, options).await?;
```

For QUIC, HTTP/3 and WebTransport supply your own Quinn endpoint. Start
with the adapter's transport settings and install the resulting client
configuration on the endpoint. Quinn's BBR is experimental.

```rust,ignore
let mut transport = quic_options.transport_config();
transport.congestion_controller_factory(std::sync::Arc::new(
    quinn::congestion::BbrConfig::default(),
));
client_config.transport_config(std::sync::Arc::new(transport));
endpoint.set_default_client_config(client_config);
```

Returning `Err` drops the socket and lets other addresses compete. If all
fail, the last failure retains its source in the error chain.

Settings apply once per new socket, including retries and races. Reusing
a connection keeps its settings. Congestion control affects only local sends.
For downloads, configure the server's TCP listener or apply the transport
settings to the server instead with
`server_config.transport_config(std::sync::Arc::new(transport));`.
At a shared bottleneck the choice can also affect other traffic.

## What can you build?

Each program starts both peers and exits on its own. Run these commands
from the workspace root.

```sh
cargo run --example multipath
cargo run -p zmux-websocket --example websocket
cargo run -p zmux-quinn --example quic
```

| I want to… | Start here |
|---|---|
| Continue a transfer after one link fails and resume after losing both | [Multipath](examples/multipath.rs) |
| Verify a server's identity | [TLS](examples/tls.rs) |
| Send the latest sensor reading | [Datagrams](examples/datagrams.rs) |
| Forward a stream to another service | [Bidirectional relay](examples/relay.rs) |
| Upgrade an HTTP connection | [WebSocket](adapter/websocket/examples/websocket.rs) |
| Use QUIC as the transport | [QUIC](adapter/quinn/examples/quic.rs) |
| Let requests finish before closing | [Graceful shutdown](examples/shutdown.rs) |

## Advanced multipath example

Imagine a file transfer running over a direct link. Bring up a second
link before the first goes away, and the transfer can stay on the same
stream. Each connection attached to a session is called a pipe.

For two zmux peers with an authenticated end-to-end connection and a
shared random 32-byte key, configure both ends before starting the session.

```rust
use std::time::Duration;
use zmux::{Config, JoinSecret, PipeAuth};

fn config(key: [u8; 32]) -> Config {
    let mut config = Config::default();
    config.multipath.steady_attachments = 2;
    config.multipath.pipe_auth = PipeAuth {
        psk: Some(JoinSecret::new(key)),
        end_to_end: true,
        ..PipeAuth::default()
    };
    config.multipath.resume_timeout = Some(Duration::from_secs(30));
    config
}
```

Pass `config(key)` to `Listener::new(config(key), Default::default())?`
on the server and to `Session::start` on the client. Given another pipe
named `second` to the same listener, attach it to the client session.

```rust,no_run
async fn attach(
    session: &zmux::Session,
    second: zmux::PipeIo,
) -> Result<zmux::Pipe, zmux::ChangeError> {
    session.add_pipe(second, zmux::PipeOptions::default()).await
}
```

Set `end_to_end` only when you have verified the peer on the first connection.

If both connections go away, the session can wait up to 30 seconds in
this example. Dial a replacement and call `add_pipe` within that window.
[See how the two peers attach a pipe](examples/multipath.rs).

## When to use zmux

Reach for zmux when several jobs share a connection or a long-running
stream needs to survive a change of network. Either peer can start new
work without waiting for the other to finish.

## When a socket is enough

For one continuous byte stream over a stable link, a plain Tokio
`TcpStream` keeps things simple. Streams sharing a single TCP connection
also share its delays during packet loss.
