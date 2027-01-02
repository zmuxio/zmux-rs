//! Request-head handling for the HTTP and WebSocket adapters.

use std::io;
use std::net::SocketAddr;

use http::{Extensions, HeaderMap, Method, Version};
use zmux::__private::{RequestFallback, TrackRequestFallback};
use zmux::Listener;
use zmux::adapter::Entry;

/// How far a candidate WebSocket request satisfies the opening handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebSocket {
    /// An ordinary HTTP request.
    Other,
    /// The method and protocol name identify a WebSocket request, but
    /// required handshake fields are absent or have the wrong value.
    Incomplete,
    /// The adapter can proceed with subprotocol selection and admission.
    Opening,
}

/// Classifies the WebSocket request before subprotocol selection. Pass the
/// value of the extended CONNECT's `:protocol` pseudo-header if one was received.
#[must_use]
pub fn websocket(
    method: &Method,
    version: Version,
    headers: &HeaderMap,
    protocol: Option<&str>,
) -> WebSocket {
    let extended = *method == Method::CONNECT
        && matches!(version, Version::HTTP_2 | Version::HTTP_3)
        && protocol.is_some_and(|p| p.eq_ignore_ascii_case("websocket"));
    let upgrade = *method == Method::GET
        && version == Version::HTTP_11
        && tokens(headers, "upgrade").any(|t| t.eq_ignore_ascii_case("websocket"));
    if !extended && !upgrade {
        return WebSocket::Other;
    }
    let version_13 = headers
        .get("sec-websocket-version")
        .is_some_and(|v| v.as_bytes() == b"13");
    if version_13
        && (extended
            || (headers.contains_key("sec-websocket-key")
                && tokens(headers, "connection").any(|t| t.eq_ignore_ascii_case("upgrade"))))
    {
        WebSocket::Opening
    } else {
        WebSocket::Incomplete
    }
}

/// The comma-separated tokens of all fields with this name.
pub fn tokens<'a>(headers: &'a HeaderMap, name: &str) -> impl Iterator<Item = &'a str> {
    headers
        .get_all(name)
        .into_iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
}

/// The fields that frame a message or belong to one connection.
const MESSAGE_FIELDS: [&str; 11] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "early-data",
];

/// Adds the application's `extra` fields to the `headers` a carrier set on
/// its request.
///
/// # Errors
///
/// `InvalidInput`, naming the field, for one that the carrier's request
/// already has, one of `reserved`, and one that frames the message or
/// belongs to the connection.
pub fn add_headers(
    headers: &mut HeaderMap,
    extra: &HeaderMap,
    reserved: &[&str],
) -> io::Result<()> {
    for name in extra.keys() {
        if headers.contains_key(name)
            || reserved.contains(&name.as_str())
            || MESSAGE_FIELDS.contains(&name.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the carrier sets the request header {name} itself"),
            ));
        }
    }
    headers.extend(extra.clone());
    Ok(())
}

/// The request was forwarded from TLS early data and requires a 425 response.
#[derive(Debug, Clone, Copy)]
pub struct TooEarly;

/// Checks a carrier head before taking a slot. The peer is the
/// address of the trusted proxy, if one is present.
///
/// # Errors
///
/// Returns [`TooEarly`] and counts a setup failure for forwarded early data.
pub fn preprocess(
    listener: &Listener,
    headers: &HeaderMap,
    peer: SocketAddr,
) -> Result<SocketAddr, TooEarly> {
    if zmux::adapter::forwarded_early_data(headers) {
        listener.adapter().count_setup_failure();
        return Err(TooEarly);
    }
    Ok(listener.adapter().trusted_proxies().source(peer, headers))
}

/// Records that the HTTP router will decide whether a refused head is dispatched.
pub fn track_fallback(extensions: &mut Extensions) {
    extensions.insert(TrackRequestFallback);
}

/// Transfers a refusal to the HTTP router, or records it immediately for a
/// host that accepts returned requests directly.
pub fn return_fallback(entry: &mut Entry, extensions: &mut Extensions) {
    if extensions.get::<TrackRequestFallback>().is_some() {
        if let Some(outcome) = entry.request_fallback() {
            extensions.insert(outcome);
        }
    } else {
        entry.complete_request_fallback(true);
    }
}

/// Settles a returned request according to the HTTP router's dispatch decision.
pub fn finish_fallback(extensions: &mut Extensions, dispatched: bool) {
    extensions.remove::<TrackRequestFallback>();
    if let Some(outcome) = extensions.remove::<RequestFallback>() {
        outcome.complete(dispatched);
    }
}

/// The shared HTTP driver's bounded input poll, forwarded on message heads.
#[doc(hidden)]
#[derive(Clone)]
pub struct InputCheck(std::sync::Arc<dyn Fn() -> bool + Send + Sync>);

impl InputCheck {
    pub fn new(check: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(check))
    }
    pub fn poll<T>(
        check: Option<&Self>,
        mut poll: impl FnMut() -> std::task::Poll<T>,
    ) -> std::task::Poll<T> {
        let result = poll();
        if result.is_pending()
            && check.is_some_and(|check| zmux::__private::checking_input() && check.0())
        {
            return poll();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_headers_never_replace_the_carriers_own() {
        let mut own = HeaderMap::new();
        own.insert("content-type", "application/octet-stream".parse().unwrap());
        let mut extra = HeaderMap::new();
        extra.append("x-key", "1".parse().unwrap());
        extra.append("x-key", "2".parse().unwrap());
        add_headers(&mut own, &extra, &["x-pair"]).unwrap();
        assert_eq!(own.get_all("x-key").iter().count(), 2);
        for name in ["content-type", "x-pair", "host", "content-length"] {
            let extra = HeaderMap::from_iter([(name.parse().unwrap(), "v".parse().unwrap())]);
            let e = add_headers(&mut own, &extra, &["x-pair"]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
            assert!(e.to_string().ends_with(&format!("{name} itself")), "{e}");
        }
        assert_eq!(own.keys_len(), 2);
    }

    #[test]
    fn opening_requires_the_fields_of_its_transport() {
        let mut h = HeaderMap::new();
        h.append("upgrade", "other".parse().unwrap());
        h.append("upgrade", "websocket".parse().unwrap());
        h.insert("connection", "keep-alive, UPgrade".parse().unwrap());
        let classify =
            |headers: &HeaderMap| websocket(&Method::GET, Version::HTTP_11, headers, None);
        assert_eq!(classify(&h), WebSocket::Incomplete);
        h.insert("sec-websocket-version", "13".parse().unwrap());
        assert_eq!(classify(&h), WebSocket::Incomplete);
        assert_eq!(
            websocket(&Method::CONNECT, Version::HTTP_2, &h, Some("WebSocket")),
            WebSocket::Opening
        );
        h.insert("sec-websocket-key", "example".parse().unwrap());
        assert_eq!(classify(&h), WebSocket::Opening);
        assert_eq!(
            websocket(&Method::POST, Version::HTTP_11, &h, None),
            WebSocket::Other
        );
    }
}
