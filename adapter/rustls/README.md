# zmux-rustls

TLS 1.3 pipe carriers for [zmux](../../README.md) over `tokio-rustls`.

`zmux_rustls::pipe(stream)` turns an established TLS stream, client or
server, into a `zmux::PipeIo`; `zmux_rustls::over_tcp(stream)` does the same for
TLS over TCP and adds the socket's capabilities. The carrier has:

- once the handshake completed over TLS 1.3, the secure-carrier declaration
  and the TLS exporter for both labels zmux uses: the session secret of a
  bootstrap carrier with `PipeAuth { exporter: true, ..Default::default() }`, and the binding of Bound
  joins, so that a Hello copied to another connection does not verify.
  TLS 1.2 connections and connections still in their handshake (early data)
  have none, and their joins are not Bound;
- partial reads declared (tokio-rustls hands over one record per read), so
  that zmux reads again before it decides that no input is pending;
- the negotiated ALPN identifier as the session's protocol;
- over TCP: the socket's minimum RTT, unsent bytes and low-water mark, and an
  abort that shuts the socket down without TLS close_notify, so that the peer
  sees a failed pipe rather than a graceful end.

`zmux_rustls::TlsConnection` holds a TLS connection that another layer owns
(an HTTP/1.1 or HTTP/2 connection, a WebSocket); its `TlsBinding` declares the
carriers on it the same way, every carrier of one connection with that
connection's exporter. `TlsBinding::of` recognises such a connection in a
generic byte stream, and `zmux_rustls::Underlay` reads what a carrier takes from
a connection, its TCP socket and binding, before the layer above consumes it.

The adapter chooses no crypto provider, protocol version, buffer size or ALPN
identifier: the application's rustls configuration does
(`zmux::alpn_protocols(&[])` gives zmux's identifiers).

`zmux_rustls::serve` applies the listener's admission
(`ListenerConfig::admission`, a `zmux::Admission`): each connection takes its
source slot before the handshake; after it, the connection's first bytes and
its metadata (source and peer, ALPN identifier, server name, TLS exporter)
decide whether it reaches the listener, the listener's fallback
(`ListenerConfig::fallback`, a `zmux::Takeover` of the TLS stream) with the
bytes read replayed, or neither. Nothing is written above TLS before acceptance, and
TLS early data is refused. `zmux_rustls::dial`
takes a `zmux_rustls::Options`: with `Options::with_credential` (a
`zmux::CarrierCredential` such as `zmux::PrefixAuth`), its prefix goes as the
client's first bytes.

With the feature `blocking`, `zmux_rustls::blocking` has the same for
`zmux::blocking` sessions on threads: `dial` and `serve`, and `client` and
`server` for the handshake on a carrier of the application's.

```rust,no_run
# async fn example(
#     tls: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
# ) -> Result<(), Box<dyn std::error::Error>> {
let mut config = zmux::Config::default();
config.multipath.pipe_auth = zmux::PipeAuth { exporter: true, ..Default::default() };
let session = zmux::Session::start(zmux_rustls::over_tcp(tls), zmux::Role::Client, config).await?;
# Ok(())
# }
```
