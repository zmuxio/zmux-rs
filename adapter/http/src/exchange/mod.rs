//! The exchange carrier: one bidirectional byte-stream carrier made of a
//! sequence of bounded HTTP POST exchanges, for paths where a long-lived
//! exchange does not work (intermediaries that buffer whole bodies, HTTP/1.0
//! hops, request duration limits, caches, lost or repeated requests).
//!
//! The client numbers the bytes it sends in pieces, one per UP request, and
//! keeps DOWN requests outstanding that the server answers with numbered
//! pieces of its bytes; requests are repeated until they have a result, a
//! MAC binds every response to the request it answers, and both ends put
//! the pieces back in order. zmux runs on top as on any byte-stream
//! carrier.
//!
//! The client is [`dial_exchange`] (or [`dial_exchange_with`] over
//! connections of the caller's, such as TLS): it returns the carrier at
//! once, without a round trip. The server is an [`ExchangeServer`], served
//! by [`crate::Endpoint::serve`](crate::serve) and the other serve functions through
//! [`Options::with_exchange`](crate::Options::with_exchange), or called by
//! an HTTP server of the application's own ([`ExchangeServer::handle`]).
//!
//! The carrier authenticates its requests and responses with an optional
//! pre-shared key but does not encrypt them: an intermediary that
//! terminates TLS reads the carrier.

mod client;
mod server;
mod sizing;
mod wire;

use std::io;

use std::time::Duration;
use zmux::Backoff;
use zmux::Cap;

pub use client::{ExchangeEndpoint, dial_exchange, dial_exchange_split, dial_exchange_with};
pub use server::ExchangeServer;

/// How the binary request and response bodies travel in HTTP bodies; both
/// ends must agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BodyEncoding {
    /// As they are (the default).
    #[default]
    Binary,
    /// Base64 with padding (RFC 4648 Section 4), for paths that only pass
    /// text.
    Base64,
}

/// The default piece size of both directions for `encoding`: the largest
/// that keeps every request and response body, with the request's
/// authentication header and Data MAC, at most 1,000,000 bytes after the encoding (999,918 bytes in
/// binary, 749,918 in base64), below the request body limit of 1 MiB that
/// reverse proxies commonly apply.
#[must_use]
pub const fn default_piece_size(encoding: BodyEncoding) -> usize {
    const BODY: usize = 1_000_000;
    match encoding {
        BodyEncoding::Binary => BODY - wire::REQUEST_OVERHEAD,
        BodyEncoding::Base64 => BODY / 4 * 3 - wire::REQUEST_OVERHEAD,
    }
}

/// The default acceptance limit of a piece: 1 MiB, or the piece size if
/// larger.
const MIN_PIECE_LIMIT: usize = 1 << 20;

/// The exchange carrier's options (both ends; each uses its own). The two
/// ends must agree on [`psk`](Self::psk) and [`encoding`](Self::encoding);
/// everything else is local. Without a PSK, [`dial_exchange`](dial_exchange)
/// and the other dials, and [`ExchangeServer::new`](ExchangeServer::new),
/// fail unless [`allow_insecure`](Self::allow_insecure) is set.
#[derive(Clone)]
#[non_exhaustive]
pub struct ExchangeOptions {
    /// Runs before each built-in TCP connection attempt.
    pub socket_setup: Option<zmux::TcpSetup>,
    /// The pre-shared key that authenticates requests and responses (none
    /// by default; it must be set).
    pub psk: Vec<u8>,
    /// Runs the carrier without a PSK, for tests and protected networks
    /// (default `false`). The MACs then only bind responses to requests:
    /// anyone who reaches the server can open a carrier, and anyone who
    /// reads a request can take its carrier over. Both ends must set it,
    /// and neither a PSK.
    pub allow_insecure: bool,
    /// Client: the credential whose header ([`zmux::CarrierCredential::header`])
    /// accompanies the request that creates the exchange, for server admission
    /// ([`zmux::ListenerConfig::admission`]; none by default).
    /// Exchange uses its own request envelope and rejects `zmux::PrefixAuth`.
    pub credential: Option<std::sync::Arc<dyn zmux::CarrierCredential>>,
    /// Client: further fields of each request's head (none by default), such
    /// as those a gateway on the path asks for. One the carrier sets itself
    /// and those that frame the message or belong to the connection fail
    /// the carrier with `InvalidInput`.
    pub headers: http::HeaderMap,
    /// The body encoding (default binary).
    pub encoding: BodyEncoding,
    /// Client: the request path. `{instance}` is replaced by
    /// [`instance`](Self::instance) and `{nonce}` by a fresh random value in every request, so
    /// that no cache keyed on the target ever matches; a path without
    /// `{nonce}` gets it in the query parameter [`query`](Self::query)
    /// (default `/zmux/exchange`). Server: requests to a path that starts with its
    /// part before the first placeholder or `?` are exchanges.
    pub path: String,
    /// Client: the path of DOWN requests, a template like
    /// [`path`](Self::path) ([`Cap::Auto`], the default: `path`).
    pub down_path: Cap<String>,
    /// Client: the query parameter that carries the fresh value when the
    /// path has no `{nonce}` (default `n`).
    pub query: String,
    /// Client: whether a path without `{nonce}` gets the fresh value in
    /// [`query`](Self::query) (default `true`). Without it the path goes out
    /// as it is, for a server or intermediary that refuses or meters unknown
    /// parameters: a cached response then fails its MAC and the request is
    /// repeated, but gets through only once the cache no longer answers.
    pub cache_bust: bool,
    /// Client: what `{instance}` in a path is replaced by: the same in all
    /// requests of a carrier, for example for routing (`None`, the default: a
    /// random token per carrier).
    pub instance: Option<String>,

    /// Client: DOWN requests kept outstanding (default 2, at least 1).
    pub down_requests: usize,
    /// Client: UP requests outstanding at most (default 2, at least 1).
    pub up_requests: usize,
    /// Client: the largest UP piece ([`Cap::Auto`], the default:
    /// [`default_piece_size`] of the encoding;
    /// [`up_piece_size`](Self::up_piece_size)).
    pub up_piece: Cap<usize>,
    /// Client: the largest DOWN piece accepted ([`Cap::Auto`], the default:
    /// the larger of 1 MiB and the DOWN piece size); a larger response fails
    /// the carrier. At least the server's [`down_piece`](Self::down_piece).
    pub max_down_piece: Cap<usize>,
    /// Client: the delays between repetitions of a request that had no
    /// result (default from 20 ms to at most 2 s, each between half and
    /// all of its value).
    pub backoff: Backoff,
    /// Client: one attempt of a request, from connecting to its whole
    /// response, has no result after this (default 25 s). It must exceed
    /// the server's hold time and the path's round trip. The CLOSE sent when
    /// the carrier ends is bounded by the shorter of this and the largest
    /// backoff delay.
    pub request_timeout: Duration,
    /// Client: a request that has had no result for this long fails the
    /// carrier (default 30 s).
    pub deadline: Duration,
    /// Client: the connections carry TLS, so the requests' URL is
    /// `https://` (default `false`, `http://`): the scheme redirects are
    /// checked against.
    pub https: bool,
    /// Client: the redirects one request follows (default
    /// [`zmux::adapter::redirect::DEFAULT_MAX_REDIRECTS`]; 0 follows none), as
    /// [`zmux::adapter::redirect::check`] allows: another path or query of
    /// its endpoint's origin (a `POST`, so 307 and 308 only), or from `http`
    /// to `https` on the same host. The request is repeated with its body
    /// unchanged. The next request starts at its configured path again, at
    /// the `https` origin once a request was answered there. A refused
    /// redirect fails the carrier.
    pub max_redirects: usize,

    /// Server: a held DOWN request is answered within this (default 20 s);
    /// below every intermediary's response timeout on the path.
    pub hold: Duration,
    /// Maximum time from the first byte to combine small writes (default 2 ms).
    /// With multiple slots, an idle direction sends its first write immediately.
    pub coalesce: Duration,
    /// Server: the largest DOWN piece ([`Cap::Auto`], the default:
    /// [`default_piece_size`] of the encoding); also the bytes zmux may
    /// write ahead of the pieces.
    pub down_piece: Cap<usize>,
    /// Server: DOWN pieces assigned beyond the client's acknowledgement at
    /// most (default 32).
    pub down_window: u64,
    /// Server: the largest UP piece accepted ([`Cap::Auto`], the default:
    /// the larger of 1 MiB and the UP piece size); a request with a larger
    /// one is not authenticated. At least the client's
    /// [`up_piece`](Self::up_piece).
    pub max_up_piece: Cap<usize>,
    /// Server: uplink bytes held for zmux, and out of order, each at most
    /// (default 4 MiB); a piece beyond it is answered BUSY. Each piece held
    /// out of order also counts a fixed 64 bytes, which bounds how many are
    /// held.
    pub up_store: usize,
    /// Server: a carrier without a request for this long has failed
    /// (default 60 s); above the hold time. Unlike the connection's
    /// optional [`crate::Options::idle_timeout`], it is required: a
    /// carrier's end is decided by it, and zero is refused.
    pub idle_timeout: Duration,
    /// Server: a carrier that ended is remembered this long, to answer
    /// GONE to late requests (default 60 s).
    pub gone_memory: Duration,
    /// Server: carriers at once at most, and carriers remembered as
    /// ended (none by default: the listener's memory budget bounds what
    /// carriers hold); a request that would create one beyond it is
    /// answered BUSY.
    pub max_carriers: Option<usize>,
    /// Server: the time window W (default 60 s, whole seconds): a request
    /// whose Time differs from the server's clock by more than this, the
    /// difference taken modulo 2^32 as a signed 32-bit value, is not
    /// authenticated. A window of 2^31 s or more takes every Time.
    pub time_window: Duration,
    /// Server: the (Carrier ID, Nonce) pairs recorded at most (default
    /// 262144). A pair can be accepted once across all active timestamps.
    /// It stays recorded until its Time expires, rounded up to the end of
    /// its expiry bucket. A request that finds the record full is not
    /// authenticated.
    pub max_recorded: usize,
}

impl std::fmt::Debug for ExchangeOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeOptions")
            .field("psk", &if self.psk.is_empty() { "none" } else { "set" })
            .field("allow_insecure", &self.allow_insecure)
            .field("credential", &self.credential.is_some())
            .field("encoding", &self.encoding)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("https", &self.https)
            .field("max_redirects", &self.max_redirects)
            .finish_non_exhaustive()
    }
}

impl Default for ExchangeOptions {
    fn default() -> Self {
        Self {
            psk: Vec::new(),
            allow_insecure: false,
            socket_setup: None,
            credential: None,
            headers: http::HeaderMap::new(),
            encoding: BodyEncoding::Binary,
            path: "/zmux/exchange".into(),
            down_path: Cap::Auto,
            query: "n".into(),
            cache_bust: true,
            instance: None,
            down_requests: 2,
            up_requests: 2,
            up_piece: Cap::Auto,
            max_down_piece: Cap::Auto,
            backoff: {
                let mut b = Backoff::new(Duration::from_millis(20), Duration::from_secs(2));
                b.jitter = 0.5;
                b
            },
            request_timeout: Duration::from_secs(25),
            deadline: Duration::from_secs(30),
            https: false,
            max_redirects: zmux::adapter::redirect::DEFAULT_MAX_REDIRECTS,
            hold: Duration::from_secs(20),
            coalesce: Duration::from_millis(2),
            down_piece: Cap::Auto,
            down_window: 32,
            max_up_piece: Cap::Auto,
            up_store: 4 << 20,
            idle_timeout: Duration::from_secs(60),
            gone_memory: Duration::from_secs(60),
            max_carriers: None,
            time_window: Duration::from_secs(60),
            max_recorded: 1 << 18,
        }
    }
}

impl ExchangeOptions {
    /// Client: authenticates the creating request with the header of `credential`.
    #[must_use]
    pub fn with_credential(
        mut self,
        credential: std::sync::Arc<dyn zmux::CarrierCredential>,
    ) -> Self {
        self.credential = Some(credential);
        self
    }

    /// The defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The UP piece size in use.
    #[must_use]
    pub fn up_piece_size(&self) -> usize {
        match self.up_piece {
            Cap::Auto => default_piece_size(self.encoding),
            Cap::Fixed(n) => n,
        }
        .clamp(1, wire::MAX_DATA)
    }

    /// The DOWN piece size in use.
    #[must_use]
    pub fn down_piece_size(&self) -> usize {
        match self.down_piece {
            Cap::Auto => default_piece_size(self.encoding),
            Cap::Fixed(n) => n,
        }
        .max(1)
    }

    /// The largest UP piece a server accepts.
    #[must_use]
    pub fn max_up_piece_size(&self) -> usize {
        match self.max_up_piece {
            Cap::Auto => MIN_PIECE_LIMIT.max(self.up_piece_size()),
            Cap::Fixed(n) => n,
        }
        .min(wire::MAX_DATA)
    }

    /// The largest DOWN piece a client accepts.
    #[must_use]
    pub fn max_down_piece_size(&self) -> usize {
        match self.max_down_piece {
            Cap::Auto => MIN_PIECE_LIMIT.max(self.down_piece_size()),
            Cap::Fixed(n) => n,
        }
    }

    /// With this pre-shared key.
    #[must_use]
    pub fn with_psk(mut self, psk: impl Into<Vec<u8>>) -> Self {
        self.psk = psk.into();
        self
    }

    /// The PSK the MACs are keyed with, or an error
    /// ([`io::ErrorKind::InvalidInput`]) when the options set none and do
    /// not allow that, or set one and do.
    pub(crate) fn mac_psk(&self) -> io::Result<&[u8]> {
        let why = match (self.psk.is_empty(), self.allow_insecure) {
            (true, false) => "exchange carrier without a PSK or allow_insecure",
            (false, true) => "exchange carrier with both a PSK and allow_insecure",
            _ => return Ok(&self.psk),
        };
        Err(io::Error::new(io::ErrorKind::InvalidInput, why))
    }

    /// Without a PSK ([`allow_insecure`](Self::allow_insecure)).
    #[must_use]
    pub fn with_allow_insecure(mut self, on: bool) -> Self {
        self.allow_insecure = on;
        self
    }

    /// With these further request fields ([`headers`](Self::headers)).
    #[must_use]
    pub fn with_headers(mut self, headers: http::HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// With this value of `{instance}` ([`instance`](Self::instance)).
    #[must_use]
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    /// With the fresh query parameter on or off
    /// ([`cache_bust`](Self::cache_bust)).
    #[must_use]
    pub fn with_cache_bust(mut self, on: bool) -> Self {
        self.cache_bust = on;
        self
    }

    /// With this time window ([`time_window`](Self::time_window)).
    #[must_use]
    pub fn with_time_window(mut self, window: Duration) -> Self {
        self.time_window = window;
        self
    }

    /// With this bound on recorded pairs
    /// ([`max_recorded`](Self::max_recorded)).
    #[must_use]
    pub fn with_max_recorded(mut self, max: usize) -> Self {
        self.max_recorded = max;
        self
    }

    /// With this body encoding.
    #[must_use]
    pub fn with_encoding(mut self, encoding: BodyEncoding) -> Self {
        self.encoding = encoding;
        self
    }

    /// With the requests' URL `https://` ([`https`](Self::https)).
    #[must_use]
    pub fn with_https(mut self, on: bool) -> Self {
        self.https = on;
        self
    }

    /// With this bound on the redirects one request follows
    /// ([`max_redirects`](Self::max_redirects)).
    #[must_use]
    pub fn with_max_redirects(mut self, redirects: usize) -> Self {
        self.max_redirects = redirects;
        self
    }

    /// With this request path template.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// With this path template for DOWN requests.
    #[must_use]
    pub fn with_down_path(mut self, path: impl Into<String>) -> Self {
        self.down_path = Cap::Fixed(path.into());
        self
    }

    /// With this cache-busting query parameter name.
    #[must_use]
    pub fn with_query(mut self, name: impl Into<String>) -> Self {
        self.query = name.into();
        self
    }

    /// The path template of DOWN requests.
    fn down_path(&self) -> &str {
        match &self.down_path {
            Cap::Auto => &self.path,
            Cap::Fixed(p) => p,
        }
    }

    /// The fixed starts of the path templates (UP and DOWN), before the
    /// first placeholder or `?`.
    pub(crate) fn path_prefixes<'a>(&'a self) -> [&'a str; 2] {
        let fixed = |p: &'a str| &p[..p.find(['{', '?']).unwrap_or(p.len())];
        [fixed(&self.path), fixed(self.down_path())]
    }

    /// The request target of one request: the path with `instance` and
    /// `nonce` in its placeholders, or `nonce` in the query parameter.
    pub(crate) fn target(&self, down: bool, instance: &str, nonce: &str) -> String {
        let path = if down { self.down_path() } else { &self.path };
        let mut t = path.replace("{instance}", instance);
        if t.contains("{nonce}") {
            t = t.replace("{nonce}", nonce);
        } else if self.cache_bust {
            t.push(if t.contains('?') { '&' } else { '?' });
            t.push_str(&self.query);
            t.push('=');
            t.push_str(nonce);
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let o = ExchangeOptions::default();
        assert_eq!(o.target(false, "i", "ab"), "/zmux/exchange?n=ab");
        assert_eq!(o.path_prefixes(), ["/zmux/exchange"; 2]);
        let o = ExchangeOptions::default().with_path("/x/{instance}/{nonce}");
        assert_eq!(o.target(false, "i1", "ab"), "/x/i1/ab");
        assert_eq!(o.path_prefixes()[0], "/x/");
        let o = ExchangeOptions::default()
            .with_path("/x?a=1")
            .with_query("r");
        assert_eq!(o.target(false, "i", "ab"), "/x?a=1&r=ab");
        assert_eq!(o.path_prefixes()[0], "/x");
        let o = o.with_down_path("/d/{nonce}");
        assert_eq!(o.target(true, "i", "ab"), "/d/ab");
        assert_eq!(o.target(false, "i", "ab"), "/x?a=1&r=ab");
        assert_eq!(o.path_prefixes(), ["/x", "/d/"]);
        let o = o.with_cache_bust(false);
        assert_eq!(o.target(false, "i", "ab"), "/x?a=1");
        assert_eq!(o.target(true, "i", "ab"), "/d/ab");
    }

    #[test]
    fn a_carrier_without_a_psk_is_asked_for_explicitly() {
        let o = ExchangeOptions::default();
        assert!(o.mac_psk().is_err());
        assert_eq!(o.clone().with_allow_insecure(true).mac_psk().unwrap(), b"");
        let o = o.with_psk(*b"key");
        assert_eq!(o.mac_psk().unwrap(), b"key");
        assert!(o.with_allow_insecure(true).mac_psk().is_err());
    }

    #[test]
    fn default_bodies_fit_common_proxy_limits() {
        for e in [BodyEncoding::Binary, BodyEncoding::Base64] {
            let piece = default_piece_size(e);
            let request = wire::encoded_len(e, wire::REQUEST_OVERHEAD + piece);
            let response = wire::encoded_len(e, wire::RESPONSE_HEAD + piece);
            assert!(request <= 1_000_000 && response <= 1_000_000, "{e:?}");
            // The largest such piece.
            assert!(wire::encoded_len(e, wire::REQUEST_OVERHEAD + piece + 1) > 1_000_000);
        }
        assert_eq!(default_piece_size(BodyEncoding::Binary), 999_918);
        assert_eq!(default_piece_size(BodyEncoding::Base64), 749_918);
    }

    #[test]
    fn backoff_doubles_with_jitter() {
        let b = ExchangeOptions::default().backoff;
        for (attempt, base) in [(1, 20), (2, 40), (3, 80), (10, 2000), (40, 2000)] {
            let base = Duration::from_millis(base);
            for _ in 0..20 {
                let d = b.delay(attempt);
                assert!(d >= base / 2 && d <= base, "{attempt} {d:?}");
            }
        }
    }
}
