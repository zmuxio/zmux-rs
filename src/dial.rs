//! Address selection before handing a socket to a carrier.

use crate::driver::controller::CONTROLLER_STAGGER;
use futures_util::stream::{FuturesUnordered, StreamExt as _};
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
fn lookup_error(source: io::Error) -> io::Error {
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
fn connect_error(address: SocketAddr, source: io::Error) -> io::Error {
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
fn no_address() -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "address lookup returned no addresses",
    )
}

type Prepare = dyn Fn(&tokio::net::TcpSocket, SocketAddr) -> io::Result<()> + Send + Sync;

/// Synchronous setup for each fresh socket, before connect. Attempts can
/// overlap. Return promptly and leave ownership and connect to the dialer.
#[derive(Clone)]
pub struct TcpSetup(std::sync::Arc<Prepare>);

impl fmt::Debug for TcpSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpSetup").finish_non_exhaustive()
    }
}

impl TcpSetup {
    /// Receives the socket and resolved peer for each attempt and redial.
    pub fn new(
        prepare: impl Fn(&tokio::net::TcpSocket, SocketAddr) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(std::sync::Arc::new(prepare))
    }
}

async fn tcp_attempt(
    addr: SocketAddr,
    setup: Option<&TcpSetup>,
) -> io::Result<tokio::net::TcpStream> {
    let Some(setup) = setup else {
        return tokio::net::TcpStream::connect(addr).await;
    };
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    setup.0(&socket, addr)?;
    socket.connect(addr).await
}

/// Opens the first available TCP connection in resolver order.
///
/// # Errors
///
/// Returns the lookup error or the last connection failure if no candidate succeeds.
pub async fn connect_tcp(
    addr: impl tokio::net::ToSocketAddrs,
    setup: Option<&TcpSetup>,
) -> io::Result<tokio::net::TcpStream> {
    connect_host(addr, |_| true, |a| tcp_attempt(a, setup)).await
}

/// Resolves once, then races compatible addresses in resolver order.
///
/// # Errors
/// Returns the lookup error or the last connection failure.
pub async fn connect_host<T, F: Future<Output = io::Result<T>>>(
    addr: impl tokio::net::ToSocketAddrs,
    compatible: impl Fn(&SocketAddr) -> bool,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    let addresses = tokio::net::lookup_host(addr).await.map_err(lookup_error)?;
    connect_addresses(addresses.filter(compatible), connect).await
}

// The caller owns the deadline. Dropping the race drops all attempts.
async fn connect_addresses<T, F: Future<Output = io::Result<T>>>(
    addresses: impl Iterator<Item = SocketAddr>,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    let mut addresses = addresses.peekable();
    let first = addresses.next().ok_or_else(no_address)?;
    if addresses.peek().is_none() {
        return connect(first)
            .await
            .map_err(|error| connect_error(first, error));
    }
    let mut pending = FuturesUnordered::new();
    let attempt = |address| {
        let future = connect(address);
        async move { future.await.map_err(|error| (address, error)) }
    };
    pending.push(attempt(first));
    loop {
        let result = if addresses.peek().is_some() {
            tokio::select! {
                biased;
                result = pending.next() => result,
                () = tokio::time::sleep(CONTROLLER_STAGGER) => None,
            }
        } else {
            pending.next().await
        };
        match result {
            Some(Ok(value)) => return Ok(value),
            Some(Err((address, error))) if pending.is_empty() && addresses.peek().is_none() => {
                return Err(connect_error(address, error));
            }
            _ => {
                if let Some(next) = addresses.next() {
                    pending.push(attempt(next));
                }
            }
        }
    }
}

/// [`connect_tcp`] on the calling thread, lookup and connect within
/// `timeout`. The system's lookup cannot be cancelled: one that outlasts the
/// timeout ends by itself on its own thread.
///
/// # Errors
///
/// As for `connect_tcp`, or `TimedOut`.
#[cfg(feature = "blocking")]
pub fn connect_blocking(
    addr: impl tokio::net::ToSocketAddrs + Send,
    setup: Option<&TcpSetup>,
    timeout: std::time::Duration,
) -> io::Result<std::net::TcpStream> {
    wait_connected(connect_tcp(addr, setup), Some(timeout))
}

/// [`connect_blocking`] without a limit, the lookup on the calling thread.
///
/// # Errors
///
/// As for `connect_tcp`.
#[cfg(feature = "blocking")]
pub(crate) fn connect_unbounded(
    addr: impl std::net::ToSocketAddrs,
    setup: Option<&TcpSetup>,
) -> io::Result<std::net::TcpStream> {
    let addresses: Vec<_> = addr.to_socket_addrs().map_err(lookup_error)?.collect();
    let connect = connect_addresses(addresses.into_iter(), |a| tcp_attempt(a, setup));
    wait_connected(connect, None)
}

/// Runs `connect` to its end on a runtime of its own.
#[cfg(feature = "blocking")]
fn wait_connected(
    connect: impl Future<Output = io::Result<tokio::net::TcpStream>> + Send,
    timeout: Option<std::time::Duration>,
) -> io::Result<std::net::TcpStream> {
    let wait = move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let stream = runtime.block_on(async {
            let stream = match timeout {
                Some(limit) => tokio::time::timeout(limit, connect).await??,
                None => connect.await?,
            };
            stream.into_std()
        });
        // Leaves a lookup that is still running to its thread.
        runtime.shutdown_background();
        let stream = stream?;
        stream.set_nonblocking(false)?;
        Ok(stream)
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        // A current-thread runtime cannot be nested in another runtime.
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, wait)?
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    } else {
        wait()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn setup_failure_releases_each_candidate() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let local = probe.local_addr().unwrap();
        drop(probe);
        let attempts = Arc::new(AtomicUsize::new(0));
        let count = attempts.clone();
        let setup = TcpSetup::new(move |socket, _| {
            assert!(socket2::SockRef::from(socket).peer_addr().is_err());
            socket.bind(local)?;
            count.fetch_add(1, Ordering::Relaxed);
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "setup"))
        });
        let error = connect_tcp(&[local, local][..], Some(&setup))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        drop(std::net::TcpListener::bind(local).unwrap());
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    #[tokio::test]
    async fn tcp_congestion_survives_connect() {
        use socket2::SockRef;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let probe = tokio::net::TcpSocket::new_v4().unwrap();
        if let Err(e) = SockRef::from(&probe).set_tcp_congestion(b"reno") {
            eprintln!("skipping: reno unavailable: {e}");
            return;
        }
        let setup = TcpSetup::new(|s, _| SockRef::from(s).set_tcp_congestion(b"reno"));
        let stream = connect_tcp(listener.local_addr().unwrap(), Some(&setup))
            .await
            .unwrap();
        let name = SockRef::from(&stream).tcp_congestion().unwrap();
        assert_eq!(name.split(|b| *b == 0).next(), Some(b"reno".as_slice()));
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn blocking_setup_failure() {
        let setup = TcpSetup::new(|socket, _| {
            assert!(socket2::SockRef::from(socket).peer_addr().is_err());
            Err(io::ErrorKind::PermissionDenied.into())
        });
        let error = connect_blocking(("127.0.0.1", 0), Some(&setup), LIMIT).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn tcp_tries_the_next_candidate_and_preserves_lookup_errors() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let bound = listener.local_addr().unwrap();
        let candidates = [SocketAddr::from(([127, 0, 0, 1], 0)), bound];
        let stream = connect_tcp(&candidates[..], None).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), bound);
        let err = connect_tcp(&candidates[..0], None).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        let err = connect_tcp("missing-port", None).await.unwrap_err();
        assert!(err.to_string().contains("lookup"));
        let err = connect_tcp(candidates[0], None).await.unwrap_err();
        assert!(err.to_string().contains("127.0.0.1:0"));
    }

    #[cfg(feature = "blocking")]
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

    #[cfg(feature = "blocking")]
    #[test]
    fn the_timeout_covers_a_lookup_that_hangs() {
        let (release, held) = std::sync::mpsc::channel::<()>();
        // As the system's lookup runs.
        let lookup = async {
            let _ = tokio::task::spawn_blocking(move || held.recv()).await;
            Err(io::ErrorKind::NotFound.into())
        };
        let limit = std::time::Duration::from_millis(20);
        let error = wait_connected(lookup, Some(limit)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(release);
    }

    #[cfg(feature = "blocking")]
    #[test]
    fn a_blocking_connect_borrows_its_address() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let bound = listener.local_addr().unwrap();
        let (host, both) = (bound.ip().to_string(), bound.to_string());
        for stream in [
            connect_blocking(both.as_str(), None, LIMIT),
            connect_blocking((host.as_str(), bound.port()), None, LIMIT),
            connect_blocking(&[bound][..], None, LIMIT),
        ] {
            assert_eq!(stream.unwrap().peer_addr().unwrap(), bound);
        }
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
            connect_unbounded(Addresses(bound), None)
                .unwrap()
                .peer_addr()
                .unwrap(),
            bound
        );
    }

    #[tokio::test(start_paused = true)]
    async fn staggered_addresses_skip_immediate_failures_and_cancel_losers() {
        use std::cell::Cell;
        use tokio::time::{Duration, Instant, timeout};
        let start = Instant::now();
        let attempts = Cell::new(0);
        let (guard, mut dropped) = tokio::sync::mpsc::unbounded_channel::<()>();
        let addresses = [
            SocketAddr::from(([0; 8], 1)),
            SocketAddr::from(([127, 0, 0, 1], 2)),
            SocketAddr::from(([127, 0, 0, 1], 3)),
        ];
        let dial = connect_addresses(addresses.into_iter(), |address| {
            attempts.set(attempts.get() + 1);
            let guard = guard.clone();
            async move {
                if address.port() == 1 {
                    std::future::pending::<()>().await;
                }
                drop(guard);
                if address.port() == 2 {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(address)
                }
            }
        });
        let winner = timeout(Duration::from_millis(300), dial)
            .await
            .unwrap()
            .unwrap();
        drop(guard);
        assert_eq!(winner, addresses[2]);
        assert_eq!(Instant::now() - start, Duration::from_millis(250));
        assert_eq!(attempts.get(), 3);
        assert_eq!(
            dropped.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_deadline_cancels_every_started_address() {
        use tokio::time::{Duration, Instant, timeout};
        let start = Instant::now();
        let active = std::rc::Rc::new(());
        let addresses = (1..=4).map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        let dial = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            connect_addresses(addresses, |_| {
                let guard = active.clone();
                async move {
                    std::future::pending::<()>().await;
                    drop(guard);
                    Ok(())
                }
            })
            .await
        };
        let mut dial = Box::pin(timeout(Duration::from_millis(400), dial));
        tokio::select! {
            result = &mut dial => panic!("unexpected result {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(375)) => {}
        }
        assert_eq!(std::rc::Rc::strong_count(&active), 3);
        assert!(dial.await.is_err());
        assert_eq!(Instant::now() - start, Duration::from_millis(400));
        assert_eq!(std::rc::Rc::strong_count(&active), 1);
    }
}
