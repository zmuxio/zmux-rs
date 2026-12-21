//! Address selection before handing a socket to a carrier.

use std::{fmt, io, net::SocketAddr};

#[derive(Debug)]
struct Failure {
    address: Option<SocketAddr>,
    source: io::Error,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.address {
            Some(addr) => write!(f, "connect {addr}: {}", self.source),
            None => write!(f, "address lookup: {}", self.source),
        }
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Preserves the resolver failure and its error kind.
#[must_use]
pub fn lookup_error(source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        Failure {
            address: None,
            source,
        },
    )
}

/// Records the failed candidate and preserves the original error.
#[must_use]
pub fn connect_error(address: SocketAddr, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        Failure {
            address: Some(address),
            source,
        },
    )
}

/// Failure when a lookup returned no usable address.
#[must_use]
pub fn no_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "address lookup returned no addresses",
    )
}

/// Opens the first available TCP connection in resolver order.
///
/// # Errors
///
/// Returns the lookup error or the last connection failure if no candidate succeeds.
#[cfg(feature = "tokio")]
pub async fn connect_tcp(
    addr: impl tokio::net::ToSocketAddrs,
) -> io::Result<tokio::net::TcpStream> {
    let mut last = None;
    for address in tokio::net::lookup_host(addr).await.map_err(lookup_error)? {
        match tokio::net::TcpStream::connect(address).await {
            Ok(socket) => return Ok(socket),
            Err(error) => last = Some((address, error)),
        }
    }
    Err(last.map_or_else(no_address, |(address, error)| connect_error(address, error)))
}

#[cfg(feature = "blocking")]
pub(crate) fn connect_blocking(
    addr: impl std::net::ToSocketAddrs,
) -> io::Result<std::net::TcpStream> {
    let mut last = None;
    for address in addr.to_socket_addrs().map_err(lookup_error)? {
        match std::net::TcpStream::connect(address) {
            Ok(socket) => return Ok(socket),
            Err(error) => last = Some((address, error)),
        }
    }
    Err(last.map_or_else(no_address, |(address, error)| connect_error(address, error)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tcp_tries_the_next_candidate_and_preserves_lookup_errors() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let bound = listener.local_addr().unwrap();
        let candidates = [SocketAddr::from(([127, 0, 0, 1], 0)), bound];
        let stream = connect_tcp(&candidates[..]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), bound);
        let err = connect_tcp(&candidates[..0]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        let err = connect_tcp("missing-port").await.unwrap_err();
        assert!(err.to_string().contains("lookup"));
        let err = connect_tcp(candidates[0]).await.unwrap_err();
        assert!(err.to_string().contains("127.0.0.1:0"));
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_tcp_accepts_a_custom_resolver() {
        struct Addresses(SocketAddr);
        impl std::net::ToSocketAddrs for Addresses {
            type Iter = std::array::IntoIter<SocketAddr, 2>;
            fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
                Ok([SocketAddr::from(([127, 0, 0, 1], 0)), self.0].into_iter())
            }
        }
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let bound = listener.local_addr().unwrap();
        assert_eq!(
            connect_blocking(Addresses(bound))
                .unwrap()
                .peer_addr()
                .unwrap(),
            bound
        );
    }
}
