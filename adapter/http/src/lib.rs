//! HTTP carriers of zmux pipes over hyper: HTTP/1.1
//! and HTTP/2 requests whose bodies carry a pipe's directions, and the
//! exchange carrier, which builds one pipe out of many bounded requests.
//!
//! - **Bidirectional**: one `POST` whose request body is the uplink and
//!   whose response body is the downlink, streamed at the same time
//!   ([`dial_http1`], [`Http2Connection::open_pipe`]).
//! - **Uplink**: a `POST` whose request body is the uplink, and
//!   **Downlink**: a `GET` whose response body is the downlink
//!   ([`dial_http1_carrier_over`], [`Http2Connection::open_pipe`]):
//!   the two carriers of a split bootstrap or join paired by `Zmux-Pipe-Pair`
//!   (or another agreed field, [`Options::pair_field`])
//!   ([`dial_http1_split`], [`Http2Connection::open_split`]) for paths
//!   that do not pass a bidirectional request.
//! - **Exchange** ([`dial_exchange`], [`ExchangeServer`]): bounded `POST`
//!   requests with a `Content-Length`, for paths that buffer whole bodies.
//!
//! The server classifies each request by its head alone ([`classify`]), so
//! that every kind can share one request target, and answers nothing before
//! the carrier is accepted: with a `ListenerConfig::admission`, when its
//! decision is `Accept` (on the first bytes of the request body, or on the
//! request head for a request without a body); without, when the listener
//! first writes on the carrier or has taken it. Responses that carry a
//! downlink are sent with `Cache-Control: no-store` and `X-Accel-Buffering:
//! no`, and no body has a `Content-Length`, so that reverse proxies forward
//! them as they are written. A carrier request that an intermediary
//! forwarded from TLS early data (`Early-Data: 1`) is answered `425 (Too
//! Early)`. Requests that carry no pipe go to [`Options::fallback`], or are
//! answered with 404 ([`handle_request`] says which). A body that ends
//! cleanly is the graceful end of its direction; a failed pipe ends its
//! body with an error (an HTTP/2 stream reset, an HTTP/1.1 connection
//! closed mid-body), and a request that is cut is a read error at the other
//! end, never a clean end.
//!
//! - HTTP/1.1: one carrier per connection ([`dial_http1`],
//!   a split bootstrap uses two).
//! - HTTP/2: one connection carries many carriers ([`Http2Connection`]),
//!   which report the connection as their carrier connection, so that the
//!   listener knows they share it. Lanes (further requests of the same
//!   connection carrying a pipe's records) are off by default: the streams
//!   of an HTTP/2 connection share one ordered TCP byte stream, so lanes
//!   recover nothing from a loss;
//!   [`Options::lanes`] turns them on. Only the client opens lanes (a
//!   server cannot open requests).
//! - The server: [`Endpoint::serve`] accepts TCP connections and serves both
//!   protocols (HTTP/2 with prior knowledge, as a reverse proxy that speaks
//!   HTTP/2 to its origin without TLS does), handing every carrier on
//!   [`Options::path`] to a [`Listener`](zmux::Listener); [`Endpoint::serve_with`] sets each
//!   connection up first (TLS), [`Endpoint::serve_connection`] serves one
//!   established connection, and [`handle_request`] hands over one request
//!   inside an existing HTTP server, giving back the requests that carry
//!   no pipe ([`Unhandled`]).
//! - Behind a reverse proxy or CDN, a carrier's source is the client that
//!   an intermediary the listener trusts reports
//!   ([`zmux::ListenerConfig::trusted_proxies`]): in a PROXY protocol
//!   header ([`Endpoint::serve`]) or a forwarding header field
//!   ([`request_source`]).
//!
//! TLS is the caller's: the `*_over`/[`Http2Connection::handshake`] entry
//! points and [`Endpoint::serve_with`] speak HTTP over any established connection.
//! Given as a [`zmux_rustls::TlsConnection`], a TLS connection this process
//! terminates declares its bidirectional carriers
//! ([`zmux_rustls::TlsBinding`]): over TLS 1.3 they are secure
//! ([`zmux::PipeIo::with_carrier_secure`]) with the connection's exporter,
//! which every carrier of the connection shares (the streams of an HTTP/2
//! connection), on HTTP/1.1 and HTTP/2 alike. A server's connection puts
//! the binding into each request's extensions ([`handle_request`] reads it
//! there); a client declares it only for an https origin
//! ([`Options::https`]). Split halves, exchange carriers and carriers on
//! any other byte stream (TLS ended at an intermediary, h2c) have no
//! exporter and are not declared secure.
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use zmux::{Config, Listener, ListenerConfig};
//! use zmux_http::Options;
//!
//! // Server.
//! let listener = Listener::new(Config::default(), ListenerConfig::default()).expect("valid listener configuration");
//! let tcp = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
//! tokio::spawn(zmux_http::Endpoint::new(listener.clone(),Options::default()).unwrap().serve(tcp));
//!
//! // Client: one session over an HTTP/2 connection.
//! let pipe = zmux_http::Http2Connection::dial("127.0.0.1:8080", Options::default()).await?.open_pipe(&zmux::DialRequest::bidi()).await?;
//! let session = zmux::Session::start(pipe, zmux::Role::Client, Config::default()).await?;
//! let server_side = listener.accept().await;
//! # drop((session, server_side));
//! # Ok(())
//! # }
//! ```
#![forbid(unsafe_code)]

mod body;
mod classify;
mod client;
#[cfg(test)]
mod conformance_tests;
mod endpoint;
mod exchange;
mod input;
mod server;
mod tls;
mod util;

use std::sync::Arc;
use std::time::Duration;

use zmux::CarrierCredential;

pub use body::{PipeBody, ReplayBody};
pub use classify::{PairField, RequestClass, classify, classify_head, forwarded_early_data};
pub use client::{
    Http2Connection, candidate, candidate_exchange, candidate_split, dial_http1,
    dial_http1_carrier_over, dial_http1_over, dial_http1_split, dial_http1_split_with, http1_dial,
};
pub use endpoint::Endpoint;
pub use exchange::{
    BodyEncoding, ExchangeEndpoint, ExchangeOptions, ExchangeServer, default_piece_size,
    dial_exchange, dial_exchange_split, dial_exchange_with,
};
pub use server::{
    Fallback, FallbackRequest, Unhandled, handle_request, request_source, route_request, too_early,
};

/// The adapter's options.
#[derive(Clone)]
#[non_exhaustive]
pub struct Options {
    /// Runs before each built-in TCP connection attempt.
    pub socket_setup: Option<zmux::TcpSetup>,
    /// The request target of the carriers (default `/zmux`): a client's
    /// requests go to it, and a server takes carriers only on it.
    pub path: String,
    /// HTTP/2 client: open lanes on further requests of the connection
    /// (default off; see the crate documentation).
    pub lanes: bool,
    /// Client: the limit on establishing a carrier, from the connection's
    /// HTTP handshake to the response head (default 10 s); a carrier not
    /// answered within it fails with `TimedOut`. Also how long the
    /// response of an uplink or a lane, which carries no pipe bytes, is
    /// read on after the request body ended gracefully, before it is
    /// dropped with what it holds.
    pub timeout: Duration,
    /// Server: the exchange carrier's server, which answers the exchange
    /// requests whose path starts with the fixed part of its
    /// [`ExchangeOptions::path`] (none by default). Its carriers go to the
    /// listener it was made with.
    pub exchange: Option<ExchangeServer>,
    /// Server: the HTTP handler of the requests that carry no pipe: those
    /// to other paths, those the listener's admission hands to the
    /// fallback on their head (a downlink, a request whose body ends
    /// before its first byte, an exchange request), every request it hands
    /// to the fallback without a listener's fallback, and those the
    /// listener does not take (none by default: such requests are answered
    /// with 404). A request carrier decided on the start of its body goes
    /// to the listener's fallback ([`zmux::ListenerConfig::fallback`]) as a
    /// carrier when there is one ([`handle_request`]).
    pub fallback: Option<Fallback>,
    /// Client: the credential presented for a server's admission
    /// ([`zmux::ListenerConfig::admission`], none by default): its prefix
    /// ([`CarrierCredential::prefix`]) is written first on each request body that
    /// carries a pipe or a lane, and a downlink `GET`, which has no body,
    /// carries its header form ([`CarrierCredential::header`]). It is given
    /// the metadata of the connection each request goes out on, as the
    /// caller gave them with the connection ([`dial_http1_carrier_over`]).
    pub credential: Option<Arc<dyn CarrierCredential>>,
    /// Client: further fields of each request's head, a lane's included (none
    /// by default), such as those a gateway on the path asks for. One the
    /// carrier sets itself, [`Options::pair_field`] and those that frame the
    /// message or belong to the connection fail the request with
    /// `InvalidInput`.
    pub headers: http::HeaderMap,
    /// Client: the connections carry TLS, so the carriers' URL is
    /// `https://` (default `false`, `http://`): the scheme redirects are
    /// checked against and HTTP/2 requests name, and a bidirectional
    /// carrier on a [`zmux_rustls::TlsConnection`] declares its binding.
    pub https: bool,
    /// Client: the redirects a carrier request follows (default
    /// [`zmux::adapter::redirect::DEFAULT_MAX_REDIRECTS`]; 0 follows none), as
    /// [`zmux::adapter::redirect::check`] allows: within the origin (a
    /// `POST` only for 307 and 308), or from `http` to `https` on the same
    /// host. The request is repeated on a new connection that the carrier's
    /// `connect` makes to the [`zmux::adapter::redirect::Origin`] it is
    /// given; on an HTTP/2 connection it is a further request, so within the
    /// origin only. It goes out with the credential
    /// presented anew and every uplink byte written before the response,
    /// up to 64 KiB; past that a later redirect is refused. A carrier over
    /// one connection the caller gave (`*_over`) follows none. A redirect
    /// not followed fails the carrier with a [`zmux::adapter::redirect::RedirectError`].
    pub max_redirects: usize,
    /// The request field that pairs the two halves of a split bootstrap
    /// (default [`zmux::adapter::PAIR_HEADER`]): the client sends its token in it,
    /// and the server classifies by it ([`classify`]). Both ends must
    /// agree.
    pub pair_field: PairField,
    /// Server: a served connection that carried a pipe or a request of the
    /// fallback is closed gracefully once it has had no request or
    /// response in progress for this long (default 60 s; `None`: never).
    /// A carrier's response lasts as long as the carrier, so a connection
    /// is idle only once its carriers ended. HTTP/2 has no idle timeout of
    /// its own, and on HTTP/1.1 it bounds the wait for the next request.
    /// Once a connection has opened an HTTP/2 extended CONNECT tunnel, it
    /// is no longer closed by this timeout: it ends when the tunnel or the
    /// peer closes it, or when the TCP connection goes.
    pub idle_timeout: Option<Duration>,
}

impl std::fmt::Debug for Options {
    /// Of the header fields only the names: a value may be a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("socket_setup", &self.socket_setup)
            .field("path", &self.path)
            .field("lanes", &self.lanes)
            .field("timeout", &self.timeout)
            .field("exchange", &self.exchange)
            .field("fallback", &self.fallback)
            .field("credential", &self.credential)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("https", &self.https)
            .field("max_redirects", &self.max_redirects)
            .field("pair_field", &self.pair_field)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

impl Default for Options {
    fn default() -> Self {
        Self {
            path: "/zmux".into(),
            lanes: false,
            timeout: zmux::adapter::DIAL_TIMEOUT,
            exchange: None,
            fallback: None,
            socket_setup: None,
            credential: None,
            headers: http::HeaderMap::new(),
            https: false,
            max_redirects: zmux::adapter::redirect::DEFAULT_MAX_REDIRECTS,
            pair_field: PairField::default(),
            idle_timeout: Some(Duration::from_secs(60)),
        }
    }
}

impl Options {
    /// The defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// With this request target.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// With HTTP/2 lanes on or off.
    #[must_use]
    pub fn with_lanes(mut self, on: bool) -> Self {
        self.lanes = on;
        self
    }

    /// With this limit on establishing a carrier.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Serves the exchange carrier's requests with `server`.
    #[must_use]
    pub fn with_exchange(mut self, server: ExchangeServer) -> Self {
        self.exchange = Some(server);
        self
    }

    /// Validates the admission configuration for an HTTP server.
    ///
    /// # Errors
    ///
    /// `InvalidInput` for a conflict between the ticket and pairing fields.
    pub fn validate_server(&self, listener: &zmux::Listener) -> std::io::Result<()> {
        let adapter = listener.adapter();
        let ticket = adapter
            .admission()
            .and_then(zmux::Admission::prefix_ticket_header);
        self.pair_field.check_ticket_header(ticket)
    }

    /// Serves the requests that carry no pipe with `fallback`.
    #[must_use]
    pub fn with_fallback(mut self, fallback: Fallback) -> Self {
        self.fallback = Some(fallback);
        self
    }

    /// With these further request fields ([`Options::headers`]).
    #[must_use]
    pub fn with_headers(mut self, headers: http::HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// With the carriers' URL `https://` ([`Options::https`]).
    #[must_use]
    pub fn with_https(mut self, on: bool) -> Self {
        self.https = on;
        self
    }

    /// With this bound on the redirects followed ([`Options::max_redirects`]).
    #[must_use]
    pub fn with_max_redirects(mut self, redirects: usize) -> Self {
        self.max_redirects = redirects;
        self
    }

    /// Pairs split halves by `field` ([`Options::pair_field`]).
    #[must_use]
    pub fn with_pair_field(mut self, field: PairField) -> Self {
        self.pair_field = field;
        self
    }

    /// With this idle timeout of served connections
    /// ([`Options::idle_timeout`]).
    #[must_use]
    pub fn with_idle_timeout(mut self, idle: Option<Duration>) -> Self {
        self.idle_timeout = idle;
        self
    }

    /// Presents `credential` on each carrier.
    #[must_use]
    pub fn with_credential(mut self, credential: Arc<dyn CarrierCredential>) -> Self {
        self.credential = Some(credential);
        self
    }
}

#[cfg(test)]
use zmux::{ClockDomain, MonotonicClock};

#[cfg(test)]
#[path = "../../../tests/common/clock.rs"]
mod test_clock;

#[cfg(test)]
mod tests {
    #[test]
    fn options_print_no_header_value() {
        let mut options = super::Options::default();
        options
            .headers
            .insert("authorization", http::HeaderValue::from_static("hidden"));
        let printed = format!("{options:?}");
        assert!(printed.contains("authorization"), "{printed}");
        assert!(!printed.contains("hidden"), "{printed}");
    }
}
