# zmux-h3

HTTP/3 request streams as [zmux](../../README.md) carriers over `h3` and
`quinn`.

A pipe is one HTTP/3 request: the request body carries the client's
outbound direction and the response body its inbound direction (the
server's the other way round). HTTP/3 reaches servers through front ends,
proxies and load balancers that forward HTTP/3 requests.

- `Carrier` drives an HTTP/3 connection: `open_pipe` makes a pipe on a new
  request, and the pipe's lanes are further requests on the same
  connection, opened by zmux as it needs them. Only the client opens lanes:
  an HTTP/3 server cannot open requests, so lanes in both directions need
  WebTransport.
- `serve(listener, endpoint, options)` (or `serve_connection` for one
  connection) hands every request to a `zmux::Listener` as a carrier of
  its connection, which tells new sessions, joins and client lanes apart,
  and answers 200 only once the carrier is accepted: with the listener's admission
  (`ListenerConfig::admission`, a `zmux::Admission` deciding on the first
  bytes of the request body), when it accepts; without, when the listener first
  writes on the carrier or has taken it. Requests that carry no pipe go to
  `Options::fallback` (`Fallback`, given the request with the body bytes
  read) or are answered with 404; a stalled or closed request is reset
  without a response. Admission `Fallback` selects the HTTP handler.
  `Takeover` writes the accepted response head and hands both directions
  to `ListenerConfig::fallback`, replaying any request prefix. It stalls
  when there is no byte-stream target.
- `Options::credential` makes the client write the prefix of a
  `zmux::CarrierCredential`, such as a `zmux::PrefixAuth` token, first on every
  request body, its pipes' and its lanes', given the QUIC connection's
  exporter for bound tokens.
- `Options::headers` adds fields to every request the client sends, such as
  those a gateway on the path asks for.
- `dial(&endpoint, addr, uri, &options)` opens a pipe on a new connection
  for `Session::start`. `candidate(endpoint, addr, uri, &options)` is a
  `zmux::control::Candidate` for carrier modes. Both verify the server for
  the URI's host, or for `Options::with_server_name`.

The carriers wire the TLS 1.3 exporter of the QUIC connection (for
`config.multipath.pipe_auth` with `exporter: true` and Bound joins, declared secure with a Binding of the
connection, not the request; behind a front end that
terminates TLS, use a PSK), a connection receive window that grows while it
holds the peer back and is charged to the memory budget, and failure signalling: a sent body dropped
without its end is reset with `ZMUX_CARRIER_FAILED`; dropping a received
body cancels it with the transport's STOP_SENDING(0). A request or
connection that fails under a pipe is a failure of the pipe. At most one
body write is in flight at a time.

When using `Carrier::new` or `serve_connection`, pass the established QUIC
connection's configured receive window with `LaneWindows::with_established_receive_window`.

```rust,no_run
# async fn example(endpoint: quinn::Endpoint) -> Result<(), Box<dyn std::error::Error>> {
let uri: http::Uri = "https://example.com/zmux".parse()?;
let addr = "192.0.2.1:443";
let options = zmux_h3::Options::default();
let pipe = zmux_h3::dial(&endpoint, addr, uri, &options).await?;
let session = zmux::Session::start(pipe, zmux::Role::Client, zmux::Config::default()).await?;
# drop(session);
# Ok(())
# }
```

The endpoints use the HTTP/3 ALPN identifier `h3` (`zmux_h3::ALPN`) and the
transport parameters of `Options::transport_config`.
