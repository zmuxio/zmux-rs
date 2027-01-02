# zmux-websocket

WebSocket pipe carriers for [zmux](../../README.md) over `tokio-tungstenite`.

Every binary message carries one record's Frames field (message framing),
so intermediaries that re-chunk the byte stream cannot break records. The
subprotocol is the ALPN identifier (`qmux-02` by default, `qmux-01`
accepted).

- `dial(request, options)` opens a WebSocket carrier for `Session::start` or `add_pipe`;
- `serve(listener, tcp, options)`: WebSocket upgrades on a TCP
  listener, handed to a `zmux::Listener`; `serve_tls` the same over TLS
  (`wss://`). Behind intermediaries the listener trusts, the source is the
  client a PROXY protocol header or a forwarding header field reports;
  `accept(io, entry, info, listener,
  options)` upgrades one connection, plain or TLS, or refuses it, `info`
  giving the connection's metadata (address, TLS exporter);
- `Options` (`Options::new()` for the defaults): the subprotocols, `qmux-02[.<application>]` or an
  application's own identifier, and a client's `zmux::CarrierCredential`, presented
  in a request header field (a `zmux::PrefixAuth` token in
  `Zmux-Prefix-Auth`, bound to the TLS connection with `dial_tls`);
- `pipe(ws, protocol)`: any established WebSocket stream;
- `candidate(connect, url, options)` and `candidate_tls(url, tls, options)`:
  `zmux::control::Candidate`s for carrier modes, over a connection of the
  application's or over TLS by rustls. `connect` yields each connection
  with its `zmux::CarrierInfo`, as `dial_over` takes them, and is given the
  origin to connect to, which a redirect may upgrade from `ws` to `wss`.

A request head ends with an empty line after CRLF or bare LF line endings,
as HTTP/1.1 parsers accept.

Only a request that is a valid upgrade, offers an accepted subprotocol and
passes the listener's admission (`ListenerConfig::admission`, decided on
the upgrade request head) is upgraded. Every other request is refused before
anything is written: `serve` hands its connection to the listener's fallback
(`ListenerConfig::fallback`, a `zmux::Takeover` with the bytes read
replayed), or answers `404 Not Found` without one. The admission may defer
its decision from the head to the carrier's first message
(`AdmissionVerdict::Defer`): the upgrade completes, the first message (at
most `Admission::with_max_message` bytes) is decided on, and a carrier not
accepted goes to the listener's fallback, its first message replayed
(`Takeover::into_pipe`), and is closed once the fallback completed.

A Close frame is the graceful end of a pipe; a connection that ends
without one is a failure. Over plain TCP and TLS by rustls a failed pipe is aborted without a
Close frame. For `wss://`, `dial_tls` takes the
application's `tokio_rustls::TlsConnector`; `dial_over` upgrades an
established stream with the host's `CarrierInfo`. Mark an encrypted stream
with `with_encrypted` for a bearer ticket, or supply the connection's TLS 1.3
exporter with `with_prefix_binding` for a bound ticket. It follows no
redirect: its error carries a `RedirectError` with the status and location.
Over a `zmux_rustls::TlsConnection`, whose `info()` is that metadata, the
carrier also has the connection's exporter. A failed pipe is aborted at the
TCP socket beneath a `TcpStream`, a tokio-rustls stream or a
`TlsConnection`. With the `wss`
feature (off by default), `dial` also takes `wss://` URLs, trusting the Mozilla roots of
`webpki-roots` with rustls's ring provider; `tls_connector` makes a connector
of other roots.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let pipe = zmux_websocket::dial("ws://example.com/zmux", &Default::default()).await?;
let session = zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await?;
# drop(session);
# Ok(())
# }
```

With the feature `blocking`, `zmux_websocket::blocking` has the carriers of
`zmux::blocking` sessions on threads: `dial`, `dial_tls`, `serve` and
`serve_tls`, and `client` and `upgrade` for the handshake on a carrier of the
application's. `Options`, redirects and answers are the same.

An HTTP/2 server embedding `accept_request` takes the optional
`UpgradeFlush::take(&mut response)` receipt and sends it after flushing
the successful extended CONNECT response headers. Dropping the receipt on
error cancels the pending transfer. The HTTP endpoint does this internally.
