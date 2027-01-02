# zmux-http

HTTP/1.1 and HTTP/2 carriers of [zmux](../../README.md) pipes over `hyper`.

- **Bidirectional**: one `POST` whose request body carries the client's
  outbound direction and whose response body its inbound one, streamed at
  the same time (`dial_http1`, `Http2Connection::open_pipe`).
- **Uplink** `POST` and **downlink** `GET`: one-way carriers
  (`dial_http1_carrier_over`, `Http2Connection::open_pipe` with a
  `zmux::DialRequest`). An uplink and a downlink paired by `Zmux-Pipe-Pair` run one Join; the two together
  form a split bootstrap, paired by a random token in `Zmux-Pipe-Pair`
  (`dial_http1_split`,
  `Http2Connection::open_split`), for paths that pass a streamed request
  body and a streamed response body but not both on one request. The
  pairing token is a bearer secret until the session is established: run
  a split bootstrap over TLS to the server or to an intermediary trusted
  with the carriers' contents.
  Where an intermediary strips unknown fields, both ends may pair by
  another field (`Options::pair_field`, `PairField`).
- **Exchange**: the authenticated creating request is decided on its head.
  Fallback replays the complete encoded request to the HTTP handler. Takeover
  hands the assembled exchange byte stream to the byte-stream target.
  The transport uses bounded `POST` requests with a `Content-Length`, for paths
  that buffer whole bodies (below).

The server classifies every request by its head alone (`classify`): an
upgrade, a `GET` with the pairing field (downlink), a
`POST` with the pairing field (uplink), a `POST` with a `Content-Length`
or an HTTP/1.x `POST` with neither a `Content-Length` nor a
`Transfer-Encoding` (exchange), any other `POST` (bidirectional), and
everything else for the host's handler. A pairing field with an empty
value counts as absent. All kinds
can therefore share one request target (`Options::path`, default
`/zmux`). Nothing is answered before a carrier is accepted: with an
admission (the listener's `ListenerConfig::admission`, which every carrier
kind goes through, the exchange's new carriers included), when it accepts, on
the first bytes of the request body or, for a request without a body such
as a downlink `GET`, on the request head (a credential in a header field);
without, when the listener first writes on the carrier or has taken it.
Responses that carry a downlink are sent with `Cache-Control: no-store` and
`X-Accel-Buffering: no`, and no carrier body has a `Content-Length`, so that
reverse proxies forward them as they are written. A carrier request that an
intermediary forwarded from TLS early data (`Early-Data: 1`) is answered
`425 Too Early`. A clean end of a body is the graceful end of its
direction; a failed pipe ends its body with an error (an HTTP/2 stream
reset, an HTTP/1.1 connection closed mid-body), and a cut request is a read
error at the other end, never a clean end.

Before a session deadline that depends on peer input, a streaming carrier
can poll its idle Hyper driver once and check its body again. On TCP and
rustls over TCP this can read queued bytes even before a reactor wake.
The check never waits for a busy driver, another TLS record or another
HTTP/2 stream. Hyper delivers the first HTTP/2 response head in a separate
task. Until that task runs, even a response already read from the socket
may be unavailable to the carrier at its deadline.

An application that owns Hyper and calls `handle_request` itself controls
when it delivers body frames. Exchange carriers use only
bytes already authenticated and assembled across their requests.

- HTTP/1.1: one carrier per connection.
- HTTP/2: one connection carries many carriers (`Http2Connection`), which
  report the connection as their carrier connection. Lanes on further
  requests of the connection are off by default, since the streams of an
  HTTP/2 connection share one ordered TCP byte stream; `Options::lanes`
  turns them on (client side). `Http2Connection::dial` and `http1_dial`
  give a `zmux::Dial` for pools, rejoins.
- Server: `serve` accepts TCP connections, speaks HTTP/1.1 and HTTP/2
  (prior knowledge, as a reverse proxy that speaks HTTP/2 to its origin
  without TLS does) and hands every carrier on `Options::path` to a
  `zmux::Listener`; `handle_request` does the same for one request inside
  an HTTP server of the application's own, and gives back a request that
  carries no pipe (`Unhandled::Fallback`, its body bytes read for the
  decision replayed in front of the rest) or one to end without a response
  (`Unhandled::Abort`: an admission's stall, once over, or close). Requests
  that carry no pipe go to `Options::fallback`, an HTTP handler
  (`Fallback`), or are answered with 404. A request is the carrier here,
  so an admission `Fallback` uses that HTTP handler or returns 404, even
  when the listener has a byte-stream target. An explicit `Takeover`
  flushes the accepted response head and gives the carrier itself to
  `ListenerConfig::fallback`, or stalls when that target is absent. A WebSocket upgrade decided on its first message
  after a deferral is a carrier, and goes to the listener's. A served connection that has
  had no request or response in progress for `Options::idle_timeout`
  (60 s) is closed gracefully, on HTTP/2 as on HTTP/1.1; a carrier's
  response lasts as long as the carrier. Once a connection has opened an
  extended CONNECT tunnel, the idle timeout no longer closes it: it ends
  when the tunnel or the peer closes it, or when the TCP connection goes.
- The client entry points that take a connection (`dial_http1_over`,
  `dial_http1_carrier_over`, `Http2Connection::handshake`) take its
  `zmux::CarrierInfo` too, and a `connect` closure returns
  `(connection, CarrierInfo)`, as in `zmux-websocket`. The credential of
  each request, one repeated for a redirect or a half of a split among
  them, is given the metadata of the connection it goes out on: `info()` of
  a `zmux_rustls::TlsConnection`, or over another TLS stack
  `CarrierInfo::with_encrypted` for a bearer ticket and
  `with_prefix_binding` with the TLS 1.3 exporter for a bound one.
- On TLS this process terminates, given as a `zmux_rustls::TlsConnection`
  (to `serve_with`'s setup, `Http2Connection::handshake` or
  `dial_http1_over`), a bidirectional carrier over TLS 1.3 is declared
  secure with the connection's exporter, shared by the streams of one
  HTTP/2 connection; a client declares it for an https origin
  (`Options::https`). A server puts the connection's `TlsBinding` into each
  request's extensions, where `handle_request` and WebSocket upgrades find
  it. Split halves, exchange carriers, h2c and TLS ended at an intermediary
  are not declared.
- Behind a reverse proxy or CDN: TLS ends at the intermediary, so prefix
  tokens are unbound. A carrier's source, for its share of the
  listener's slots and the admission, is the client that an intermediary the
  listener trusts reports (`zmux::ListenerConfig::trusted_proxies`): in a
  PROXY protocol header (`serve`) or a forwarding header field such as
  `X-Forwarded-For` (`request_source`). Keep the session's keep-alive
  period and probe interval below the shortest idle limit on the path.
- Split carriers: `candidate_split(...).opener()` (or `h2.candidate_split().opener()`)
  joins a paired uplink and downlink as one further pipe of a session; a split
  bootstrap's carrier makes pipe pair 0 only, and `Membership::begin_change`
  refuses it. A `zmux::control::SessionController` can maintain those pairs.
- Candidates for a `zmux::control::SessionController` with several carrier modes: `candidate`
  (bidirectional), `candidate_split` (split bootstrap and split joins) and
  `candidate_exchange` (exchange) over HTTP/1.1 connections the caller
  makes, and `Http2Connection::candidate` and
  `Http2Connection::candidate_split` on one HTTP/2 connection.
- Client: `Options::credential` presents a `zmux::CarrierCredential`, such as an
  `zmux::PrefixAuth` ticket, as a binary prefix on each independently
  admitted request body or as a header on an encrypted downlink `GET`.
  HTTP exchange uses its request envelope for authentication. When an
  endpoint serves carriers protected by prefix tickets, configure exchange
  with a separate listener for the authenticated envelope. Exchange client
  options accept application credentials for the creating request and
  reject `PrefixAuth`.
- Client: `Options::headers` and `ExchangeOptions::headers` add fields to
  every request, such as those a gateway on the path asks for. A field the
  carrier sets itself, or one that frames the message, is refused.
- Redirects: a carrier request follows a redirect within its origin (another
  path or query, a `POST` for 307 and 308 only) or from `http` to `https` on
  the same host, at most `Options::max_redirects` (5) hops. It is repeated
  with the credential presented anew and the uplink written so far, up to
  64 KiB, on a new connection (HTTP/1.1) or, within the origin only, a
  further request of the connection (HTTP/2). The caller's `connect` is
  given the `zmux::adapter::redirect::Origin` to connect to; the built-in
  TCP dials refuse an upgrade. A carrier over one connection the caller
  gave follows none. A redirect not followed fails
  the carrier with a `zmux::adapter::redirect::RedirectError`: the last
  `source` of the error a session over it ends with.

TLS is the caller's concern: the adapter speaks HTTP over the connections
it is given.

```rust,no_run
# async fn example() -> Result<(), Box<dyn std::error::Error>> {
use zmux::{Config, Listener, ListenerConfig};
use zmux_http::Options;

let listener = Listener::new(Config::default(), ListenerConfig::default())
    .expect("valid listener configuration");
let tcp = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
tokio::spawn(zmux_http::Endpoint::new(listener.clone(), Options::default()).unwrap().serve(tcp));

let pipe = zmux_http::dial_http1("127.0.0.1:8080", &Options::default()).await?;
let session = zmux::Session::start(pipe, zmux::Role::Client, Config::default()).await?;
// The same server takes a split bootstrap on the same target.
let pipe = zmux_http::dial_http1_split("127.0.0.1:8080", &Options::default()).await?;
let split = zmux::Session::start(pipe, zmux::Role::Client, Config::default()).await?;
# drop((session, split));
# Ok(())
# }
```

## Exchange carrier

Where a long-lived exchange does not survive the path (intermediaries
that buffer whole bodies, HTTP/1.0 hops without chunked coding, limits on
request duration, caches, lost or repeated requests), the exchange
carrier builds one byte-stream carrier out of a sequence of bounded POST
requests, each with a `Content-Length`. The client numbers its bytes in
UP pieces and keeps DOWN requests outstanding, which the server answers
with numbered pieces of its bytes; requests are repeated until they have
a result, and a MAC binds every response to the request it answers, so a
cached or rewritten response is never taken. Every request body starts
with a fixed-length authentication header (66 bytes, 88 in base64) under
its own MAC, and ends with a MAC over its data.

```rust,no_run
# async fn example(shared_key: [u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
use zmux::{Config, Listener, ListenerConfig};
use zmux_http::{ExchangeOptions, ExchangeServer, Options};

let options = ExchangeOptions::default().with_psk(shared_key);

// The same listener accepts the exchange carrier on its default /zmux/exchange path.
let listener = Listener::new(Config::default(), ListenerConfig::default())
    .expect("valid listener configuration");
let exchange = ExchangeServer::new(&listener, options.clone())?;
let tcp = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
tokio::spawn(zmux_http::Endpoint::new(listener.clone(), Options::default().with_exchange(exchange)).unwrap().serve(tcp));

// Client: the carrier exists at once; zmux's first record rides the
// first UP request.
let pipe = zmux_http::dial_exchange("127.0.0.1:8080", &options)?;
let session = zmux::Session::start(pipe, zmux::Role::Client, Config::default()).await?;
# drop(session);
# Ok(())
# }
```

- `dial_exchange_with` makes the connections with a closure of the
  caller's (TLS), which is given the
  origin to connect to (a redirect may upgrade it from `http` to `https`) and
  returns each with its `CarrierInfo`; `dial_exchange_split` sends UP and DOWN requests to
  different endpoints and paths (`ExchangeOptions::down_path`), which must
  reach the same server process. `ExchangeServer::handle` answers one
  request inside an HTTP server of the application's own, or gives it
  back, its body bytes replayed, when it is not authenticated.
- Every exchange request follows redirects as the other carriers do
  (`ExchangeOptions::https`, `ExchangeOptions::max_redirects`), with its
  body unchanged; the next request starts at the configured path again, at
  the `https` origin once a redirect led there. A
  refused redirect fails the carrier with a `RedirectError`.
- Every exchange request takes a place under the listener's limits of
  pending carriers (`max_pending`) when it
  arrives; one that finds none is answered `503` without a body, its body
  unread, and does not go to the fallback. The request that creates
  a carrier keeps its place, and the carrier's next requests need another:
  `max_pending` must be at least 2 (default 1024). A closed
  listener holds no place but still authenticates requests: one of a
  carrier it does not know is answered GONE, and one whose carrier it
  refuses because it closed after the request arrived, BUSY. The server reads the authentication
  header alone, within the listener's `first_record_timeout` (2 s), and
  authenticates the request when its `Content-Length` agrees with the
  header's data length and is within the limit of its kind, its header
  MAC verifies, its Time is within `ExchangeOptions::time_window` (60 s)
  of the server's clock and its (Carrier ID, Nonce) pair is new; at most
  `ExchangeOptions::max_recorded` (262144) pairs are recorded. Every other
  request, and every request `serve` does not take, goes to
  `Options::fallback` (status 404 without one) with the bytes read
  replayed in front of the rest. A request of a known carrier then gives
  its place back; one that creates a carrier keeps it until the carrier
  enters a session, and the listener's admission decides on it.
- The rest of an authenticated body is read within the listener's
  `handshake_timeout` and buffered as it arrives, never by its declared
  length; a body that ends early, arrives late or whose data MAC does not
  verify changes nothing and is answered `400` without a body (no result
  for the client). An authenticated request of a kind the carrier does
  not define (its data limit is 0) fails its carrier and is answered GONE.
- The request path is a template: `{instance}` is a random token of the
  carrier or `ExchangeOptions::instance`, `{nonce}` a fresh value in every
  request; a path without `{nonce}` carries it in the query parameter `n`
  unless `ExchangeOptions::cache_bust` is off, so a cache keyed on the
  target never matches.
- `ExchangeOptions` documents the local parameters and their defaults:
  outstanding requests, piece sizes (`default_piece_size`: every body
  stays within 1,000,000 bytes after the encoding, below the common 1 MiB
  request body limit of reverse proxies; 999,918 bytes in binary, 749,918
  in base64) and acceptance limits (1 MiB or the piece size), hold time
  (20 s, below every intermediary's response timeout), coalescing delay,
  window, request timeout, carrier deadline, backoff, idle timeout, and
  `max_carriers` (none by default). The bytes a server carrier holds count
  against the listener's memory budget.
- Both ends must agree on the PSK and on the body encoding (binary, or
  base64 for paths that only pass text). Without a PSK both must set
  `ExchangeOptions::allow_insecure`, for tests and protected networks: then
  anyone who reaches the server can open a carrier.

**Trust.** The PSK authenticates requests and responses; it does not
encrypt them. A TLS-terminating proxy or CDN on the path reads and could
record everything the carrier carries; zmux's own guarantees assume TLS
that terminates at the zmux endpoint.

The `exchange_interop` example is a client or server for checks against
another implementation (see its documentation for the environment
variables).
