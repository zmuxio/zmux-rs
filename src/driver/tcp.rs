//! TCP socket queries and options of the drivers' TCP carriers:
//!
//! - the carrier's minimum RTT with microsecond resolution, which feeds
//!   receive-window auto-tuning and the low-water mark: Linux `TCP_INFO`
//!   `tcpi_min_rtt` (never `tcpi_rtt`, which
//!   is smoothed and includes queueing), Windows `SIO_TCP_INFO` `MinRttUs`.
//!   Darwin reports only a smoothed RTT, so the core uses independent samples.
//! - the carrier's unsent bytes (Linux `tcpi_notsent_bytes`, from the same
//!   query), reported through the carrier's unsent query
//!   ([`TcpSocket::unsent_query`], [`super::unsent::UnsentQuery`]) like any
//!   adapter's;
//! - `TCP_NOTSENT_LOWAT` (Linux, Android, Apple platforms), set from the
//!   core's wanted value by a [`Probe`].
//!
//! This is the crate's only unsafe code: `getsockopt` into a buffer the
//! kernel may fill only up to the length passed, `setsockopt` of one
//! integer, socket queue queries, a nonblocking read and `TCP_INFO`. The sans-IO
//! core stays free of unsafe code.
#![allow(unsafe_code)]

use std::time::{Duration, Instant};

use crate::proto::session::{PipeId, SessionCore as Core};

/// What one query of a TCP socket reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TcpInfo {
    /// The kernel's minimum RTT, microsecond resolution.
    pub(crate) min_rtt: Option<Duration>,
    /// Bytes written to the socket and not yet sent.
    pub(crate) unsent: Option<u64>,
}

/// A duplicate of a TCP carrier's socket, kept open for queries and an
/// abort: one duplicate per carrier, shared by its clones.
#[derive(Debug, Clone)]
pub(crate) struct TcpSocket {
    lowat: LowWater,
    socket: std::sync::Arc<std::net::TcpStream>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LowWater {
    Disabled,
    Pending,
    Installed,
}

impl TcpSocket {
    /// Only registered, exclusive writers may change socket options.
    pub(super) fn enable_low_water(&mut self, initial: u64) -> bool {
        self.lowat = LowWater::Pending;
        self.adjust(initial);
        self.lowat == LowWater::Installed
    }

    fn adjust(&mut self, want: u64) {
        if self.lowat != LowWater::Disabled && tune(self, want, self.lowat == LowWater::Installed) {
            self.lowat = LowWater::Installed;
        }
    }

    /// Duplicates the socket's descriptor (`None` when that fails).
    #[cfg(unix)]
    #[cfg(feature = "tokio")]
    pub(crate) fn new(socket: &impl std::os::fd::AsFd) -> Option<Self> {
        let fd = socket.as_fd().try_clone_to_owned().ok()?;
        Some(Self {
            lowat: LowWater::Disabled,
            socket: std::sync::Arc::new(fd.into()),
        })
    }

    /// Duplicates the socket handle (`None` when that fails).
    #[cfg(windows)]
    #[cfg(feature = "tokio")]
    pub(crate) fn new(socket: &impl std::os::windows::io::AsSocket) -> Option<Self> {
        let socket = socket.as_socket().try_clone_to_owned().ok()?;
        Some(Self {
            lowat: LowWater::Disabled,
            socket: std::sync::Arc::new(socket.into()),
        })
    }

    /// Tokio sockets are nonblocking. Reading the descriptor directly on
    /// a deadline also sees bytes the reactor has yet to report.
    #[cfg(all(feature = "tokio", unix))]
    pub(crate) fn read_now(
        socket: &impl std::os::fd::AsRawFd,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        // SAFETY: the live socket writes at most buf.len() bytes into buf.
        let n = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
    }

    #[cfg(all(feature = "tokio", windows))]
    pub(crate) fn read_now(
        socket: &impl std::os::windows::io::AsSocket,
        buf: &mut [u8],
    ) -> std::io::Result<usize> {
        let tcp = Self::new(socket).ok_or(std::io::ErrorKind::WouldBlock)?;
        std::io::Read::read(&mut &*tcp.socket, buf)
    }

    /// Bytes the blocking reader can consume without another send.
    #[cfg(feature = "blocking")]
    pub(crate) fn queued(&self) -> usize {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let mut n: libc::c_int = 0;
            // SAFETY: the socket stays open and FIONREAD writes one int.
            let rc = unsafe { libc::ioctl(self.socket.as_raw_fd(), libc::FIONREAD, &raw mut n) };
            if rc == 0 {
                return usize::try_from(n).unwrap_or_default();
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            windows::queued(self.socket.as_raw_socket())
        }
        #[cfg(not(windows))]
        0
    }

    /// A socket shared with its carrier (no duplicate).
    #[cfg(feature = "blocking")]
    pub(crate) fn shared(socket: std::sync::Arc<std::net::TcpStream>) -> Self {
        Self {
            socket,
            lowat: LowWater::Disabled,
        }
    }

    /// Shuts the socket down both ways: the carrier fails without the
    /// graceful end of a layer above it (no TLS `close_notify`), and a read
    /// or write blocked on it returns.
    #[cfg(feature = "tokio")]
    pub(crate) fn shut_down(&self) {
        let _ = self.socket.shutdown(std::net::Shutdown::Both);
    }

    /// Queries the socket once (one system call where the platform reports
    /// anything).
    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the socket is queried only on the platforms that report it"
    )]
    pub(crate) fn info(&self) -> TcpInfo {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            linux::info(self.socket.as_raw_fd())
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            windows::info(self.socket.as_raw_socket())
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
        TcpInfo::default()
    }

    /// The carrier's unsent-count query of this socket, where the platform
    /// reports one (Linux, Android: `tcpi_notsent_bytes`).
    #[allow(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "the socket is queried only on the platforms that report it"
    )]
    pub(crate) fn unsent_query(&self) -> Option<super::unsent::Unsent> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let s = self.clone();
            Some(Box::new(move || s.info().unsent))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        None
    }

    pub(crate) fn from_weak(socket: &std::sync::Weak<std::net::TcpStream>) -> Option<Self> {
        Some(Self {
            lowat: LowWater::Disabled,
            socket: socket.upgrade()?,
        })
    }

    pub(crate) fn counter_source(&self) -> super::carrier_stats::Source {
        super::carrier_stats::Source::tcp(tcp_source(), std::sync::Arc::downgrade(&self.socket))
    }

    /// Samples the platform's pair with a single socket query.
    pub(crate) fn carrier_counters(&self) -> Option<crate::CarrierCounters> {
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            use std::os::fd::AsRawFd;
            let mut buf = [0u8; 160];
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let (option, parse) = (libc::TCP_INFO, linux_counters as CounterParser);
            #[cfg(target_os = "macos")]
            let (option, parse) = (0x106, macos_counters as CounterParser);
            let len = getsockopt(self.socket.as_raw_fd(), libc::IPPROTO_TCP, option, &mut buf)?;
            parse(&buf, len)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            let _ = self;
            None
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    fn option(&self, level: libc::c_int, name: libc::c_int) -> Option<u64> {
        use std::os::fd::AsRawFd;
        let mut buf = [0u8; 4];
        let len = getsockopt(self.socket.as_raw_fd(), level, name, &mut buf)?;
        field(&buf, len, 0).map(u64::from)
    }
}

trait SocketOptions {
    fn send_buffer(&self) -> Option<u64>;
    fn mark(&self) -> Option<u64>;
    fn set_mark(&self, value: u64) -> bool;
}

impl SocketOptions for TcpSocket {
    fn send_buffer(&self) -> Option<u64> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            self.option(libc::SOL_SOCKET, libc::SO_SNDBUF)
                .filter(|&v| v > 0)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        None
    }
    fn mark(&self) -> Option<u64> {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            self.option(libc::IPPROTO_TCP, NOTSENT_LOWAT)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        None
    }
    fn set_mark(&self, value: u64) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use std::os::fd::AsRawFd;
            setsockopt(self.socket.as_raw_fd(), NOTSENT_LOWAT, value)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            let _ = value;
            false
        }
    }
}

// Do not apply hysteresis until a mark was installed successfully.
fn tune(socket: &impl SocketOptions, want: u64, installed: bool) -> bool {
    let Some(limit) = socket.send_buffer() else {
        return false;
    };
    let target = want.min(limit);
    if !installed {
        return socket.set_mark(target);
    }
    socket
        .mark()
        .is_some_and(|old| (old > limit || changed(old, target)) && socket.set_mark(target))
}

/// Cancels the I/O blocked on a socket in other threads (Windows: a
/// shutdown alone does not end a blocked `recv`). Only the std driver
/// blocks in sockets.
#[cfg(all(windows, feature = "blocking"))]
pub(crate) fn cancel_blocked(socket: &std::net::TcpStream) {
    use std::os::windows::io::AsRawSocket;
    windows::cancel_blocked(socket.as_raw_socket());
}

/// How often a [`Probe`] queries its socket and re-reads the core's wanted
/// low-water mark, at most.
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_millis(20);

/// The periodic work on a TCP carrier, in three steps so that no system call
/// runs under the core lock: [`Probe::query`] reads the socket (no lock),
/// [`Probe::feed`] hands the result to the core and reads the low-water
/// mark it wants (under the lock), [`Probe::apply`] sets the socket option
/// (after the lock).
#[derive(Debug)]
pub(crate) struct Probe {
    socket: TcpSocket,
    /// When the next query is due.
    next: Instant,
    /// The last query, for [`Probe::feed`].
    info: Option<TcpInfo>,
    /// The core's wanted low-water mark, for [`Probe::apply`].
    want: Option<u64>,
}

impl Probe {
    /// The first query is due at once.
    pub(crate) fn new(socket: TcpSocket, now: Instant) -> Self {
        Self {
            socket,
            next: now,
            info: None,
            want: None,
        }
    }

    /// Step 1, without any lock: queries the socket when due; whether it
    /// did.
    pub(crate) fn query(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now + PROBE_INTERVAL;
        self.info = Some(self.socket.info());
        true
    }

    /// Step 2, under the core lock: the carrier's minimum RTT goes to the
    /// core (per pipe in a multipath session), and the wanted low-water
    /// mark is read. Nothing when no query is pending. (The unsent bytes
    /// go through the carrier's unsent query.)
    pub(crate) fn feed(&mut self, core: &mut Core, pipe: PipeId) {
        let Some(info) = self.info.take() else {
            return;
        };
        if core.is_multipath() {
            core.set_pipe_carrier_rtt(pipe, info.min_rtt);
        } else {
            core.set_carrier_rtt(info.min_rtt);
        }
        if self.socket.lowat == LowWater::Installed {
            core.set_pipe_low_water(pipe, true);
        }
        if self.socket.lowat != LowWater::Disabled {
            self.want = Some(core.notsent_lowat(pipe));
        }
    }

    /// Step 3, after releasing the core lock.
    pub(crate) fn apply(&mut self) {
        if let Some(want) = self.want.take() {
            self.socket.adjust(want);
        }
    }
}

/// Whether `new` differs from `old` by more than 25 % of `old`.
fn changed(old: u64, new: u64) -> bool {
    u128::from(new.abs_diff(old)) * 4 > u128::from(old)
}

/// Reads a socket option into `buf`; the bytes the kernel wrote.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn getsockopt(
    fd: std::os::fd::RawFd,
    level: libc::c_int,
    name: libc::c_int,
    buf: &mut [u8],
) -> Option<usize> {
    let mut len = libc::socklen_t::try_from(buf.len()).ok()?;
    // SAFETY: `buf` is valid for writes of `len` bytes, which bounds what
    // the kernel writes, and `len` is a valid socklen_t it updates to the
    // bytes written. `fd` is open (owned by the caller's `OwnedFd`).
    let r = unsafe { libc::getsockopt(fd, level, name, buf.as_mut_ptr().cast(), &raw mut len) };
    (r == 0).then_some(len as usize)
}

/// `TCP_NOTSENT_LOWAT` (`<netinet/tcp.h>`; 0x201 on Apple platforms).
#[cfg(any(target_os = "linux", target_os = "android"))]
const NOTSENT_LOWAT: libc::c_int = libc::TCP_NOTSENT_LOWAT;
#[cfg(target_vendor = "apple")]
const NOTSENT_LOWAT: libc::c_int = 0x201;

/// Sets an integer TCP socket option (saturated to `c_int`).
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn setsockopt(fd: std::os::fd::RawFd, name: libc::c_int, value: u64) -> bool {
    let value = libc::c_int::try_from(value).unwrap_or(libc::c_int::MAX);
    let Ok(len) = libc::socklen_t::try_from(size_of::<libc::c_int>()) else {
        return false;
    };
    // SAFETY: the option value is a valid c_int of `len` bytes that the
    // kernel only reads; `fd` is open (owned by the caller's `OwnedFd`).
    let r =
        unsafe { libc::setsockopt(fd, libc::IPPROTO_TCP, name, (&raw const value).cast(), len) };
    r == 0
}

/// A native-endian u32 at `off`, when the kernel wrote all of it.
#[cfg(any(
    test,
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple"
))]
fn field(buf: &[u8], len: usize, off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4).filter(|_| len >= off + 4)?;
    Some(u32::from_ne_bytes(b.try_into().ok()?))
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
type CounterParser = fn(&[u8], usize) -> Option<crate::CarrierCounters>;

fn tcp_source() -> crate::CarrierSource {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        crate::CarrierSource::LinuxTcpInfo
    } else if cfg!(target_os = "macos") {
        crate::CarrierSource::DarwinTcpConnectionInfo
    } else if cfg!(windows) {
        crate::CarrierSource::WindowsSioTcpInfo
    } else {
        crate::CarrierSource::Unknown
    }
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn linux_counters(buf: &[u8], len: usize) -> Option<crate::CarrierCounters> {
    Some(crate::CarrierCounters::new(
        crate::LossUnit::TcpSegments,
        u64::from(field(buf, len, 156)?),
        u64::from(field(buf, len, 100)?),
    ))
}

#[cfg(any(test, target_os = "macos"))]
fn macos_counters(buf: &[u8], len: usize) -> Option<crate::CarrierCounters> {
    // XNU tcp_connection_info: txpackets at 56, txretransmitpackets at 104.
    let bytes = buf.get(..len)?;
    Some(crate::CarrierCounters::new(
        crate::LossUnit::TcpPackets,
        u64::from_ne_bytes(bytes.get(56..64)?.try_into().ok()?),
        u64::from_ne_bytes(bytes.get(104..112)?.try_into().ok()?),
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::time::Duration;

    use super::{TcpInfo, field, getsockopt};

    /// Offsets in `struct tcp_info` (stable kernel ABI, both since Linux
    /// 4.6): `tcpi_notsent_bytes` and `tcpi_min_rtt` (microseconds).
    pub(super) const NOTSENT_BYTES: usize = 144;
    pub(super) const MIN_RTT: usize = 148;

    pub(super) fn info(fd: std::os::fd::RawFd) -> TcpInfo {
        let mut buf = [0u8; MIN_RTT + 4];
        let Some(len) = getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut buf) else {
            return TcpInfo::default();
        };
        // A kernel older than 4.6 writes less (a short read: no value).
        // Before its first sample the kernel reports ~0.
        let min_rtt = field(&buf, len, MIN_RTT)
            .filter(|&us| us > 0 && us != u32::MAX)
            .map(|us| Duration::from_micros(u64::from(us)));
        let unsent = field(&buf, len, NOTSENT_BYTES).map(u64::from);
        TcpInfo { min_rtt, unsent }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::time::Duration;

    use super::TcpInfo;

    /// `SIO_TCP_INFO` = `_WSAIORW(IOC_VENDOR, 39)` (`<mstcpip.h>`).
    const SIO_TCP_INFO: u32 = 0xD800_0027;

    /// `TCP_INFO_v0` (`<mstcpip.h>`, Windows 10 1703 and later); version 0
    /// is requested, which every version since reports.
    #[repr(C)]
    #[derive(Default)]
    struct TcpInfoV0 {
        state: i32,
        mss: u32,
        connection_time_ms: u64,
        timestamps_enabled: u8,
        rtt_us: u32,
        min_rtt_us: u32,
        bytes_in_flight: u32,
        cwnd: u32,
        snd_wnd: u32,
        rcv_wnd: u32,
        rcv_buf: u32,
        bytes_out: u64,
        bytes_in: u64,
        bytes_reordered: u32,
        bytes_retrans: u32,
        fast_retrans: u32,
        dup_acks_in: u32,
        timeout_episodes: u32,
        syn_retrans: u8,
    }

    #[cfg(feature = "blocking")]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CancelIoEx(handle: *mut c_void, overlapped: *mut c_void) -> i32;
    }

    /// Cancels the I/O any thread has pending on `socket`, blocking calls
    /// included (their Winsock implementation waits for overlapped
    /// requests, which this cancels): they return with an error.
    #[cfg(feature = "blocking")]
    pub(crate) fn cancel_blocked(socket: std::os::windows::io::RawSocket) {
        // SAFETY: `socket` is an open socket handle (the caller holds the
        // socket); a null OVERLAPPED cancels every request on the handle,
        // and the call touches no memory of ours.
        #[allow(
            clippy::cast_possible_truncation,
            reason = "a SOCKET is pointer-sized; RawSocket only widens it to u64"
        )]
        let handle = socket as usize as *mut c_void;
        let _ = unsafe { CancelIoEx(handle, std::ptr::null_mut()) };
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            code: u32,
            in_buf: *const c_void,
            in_len: u32,
            out_buf: *mut c_void,
            out_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
            completion: *mut c_void,
        ) -> i32;
    }

    #[cfg(feature = "blocking")]
    pub(super) fn queued(socket: std::os::windows::io::RawSocket) -> usize {
        let Ok(s) = usize::try_from(socket) else {
            return 0;
        };
        let mut out = 0u32;
        let mut returned = 0;
        // SAFETY: synchronous FIONREAD writes a u_long and the returned length.
        let rc = unsafe {
            WSAIoctl(
                s,
                0x4004_667f,
                std::ptr::null(),
                0,
                (&raw mut out).cast(),
                4,
                &raw mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == 0 { out as usize } else { 0 }
    }

    pub(super) fn info(socket: std::os::windows::io::RawSocket) -> TcpInfo {
        let Some((out, returned)) = query(socket) else {
            return TcpInfo::default();
        };
        let min_rtt_end = std::mem::offset_of!(TcpInfoV0, min_rtt_us) + 4;
        if (returned as usize) < min_rtt_end {
            return TcpInfo::default();
        }
        let us = out.min_rtt_us;
        TcpInfo {
            min_rtt: (us > 0 && us != u32::MAX).then(|| Duration::from_micros(u64::from(us))),
            unsent: None,
        }
    }

    /// `SIO_TCP_INFO` version 0, and the bytes it wrote.
    fn query(socket: std::os::windows::io::RawSocket) -> Option<(TcpInfoV0, u32)> {
        let s = usize::try_from(socket).ok()?;
        let version: u32 = 0;
        let mut out = TcpInfoV0::default();
        let mut returned: u32 = 0;
        let out_len = u32::try_from(size_of::<TcpInfoV0>()).ok()?;
        // SAFETY: the input is a valid u32 of 4 bytes that the call only
        // reads; the output is a valid, writable `TCP_INFO_v0` of `out_len`
        // bytes (every bit pattern is valid for its integer fields), which
        // bounds what the call writes; `returned` is a valid u32. No
        // overlapped I/O: both trailing pointers are null. `s` is an open
        // socket (owned by the caller's `OwnedSocket`).
        let r = unsafe {
            WSAIoctl(
                s,
                SIO_TCP_INFO,
                (&raw const version).cast(),
                4,
                (&raw mut out).cast(),
                out_len,
                &raw mut returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (r == 0).then_some((out, returned))
    }

    #[cfg(test)]
    #[test]
    fn layout_matches_the_sdk() {
        assert_eq!(std::mem::offset_of!(TcpInfoV0, rtt_us), 20);
        assert_eq!(std::mem::offset_of!(TcpInfoV0, min_rtt_us), 24);
        assert_eq!(std::mem::offset_of!(TcpInfoV0, bytes_out), 48);
        assert_eq!(std::mem::offset_of!(TcpInfoV0, bytes_retrans), 68);
        assert_eq!(size_of::<TcpInfoV0>(), 88);
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    /// A connected loopback pair that has exchanged some data, so that the
    /// kernel has an RTT sample.
    fn pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut b, _) = l.accept().unwrap();
        for _ in 0..8 {
            a.write_all(&[1; 1000]).unwrap();
            let mut buf = [0; 1000];
            b.read_exact(&mut buf).unwrap();
            b.write_all(&buf).unwrap();
            a.read_exact(&mut buf).unwrap();
        }
        (a, b)
    }

    #[test]
    fn queries_a_connected_socket() {
        let (a, _b) = pair();
        #[cfg(feature = "tokio")]
        let s = TcpSocket::new(&a).expect("descriptor");
        #[cfg(not(feature = "tokio"))]
        let s = TcpSocket::shared(std::sync::Arc::new(a));
        let info = s.info();
        if cfg!(any(target_os = "linux", target_os = "android", windows)) {
            let rtt = info.min_rtt.expect("a minimum RTT after traffic");
            assert!(rtt < Duration::from_secs(1), "{rtt:?}");
        } else {
            // Darwin: only a smoothed millisecond RTT, which is not used.
            assert_eq!(info.min_rtt, None);
        }
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(info.unsent, Some(0));
        } else {
            assert_eq!(info.unsent, None);
        }
        assert!(s.carrier_counters().is_none_or(|pair| pair.lost == 0));
    }

    #[test]
    fn carrier_counter_layouts_require_the_complete_pair() {
        use crate::CarrierCounters;

        let mut linux = [0; 160];
        linux[100..104].copy_from_slice(&7_u32.to_ne_bytes());
        linux[156..160].copy_from_slice(&42_u32.to_ne_bytes());
        assert_eq!(linux_counters(&linux, 159), None);
        assert_eq!(
            linux_counters(&linux, 160),
            Some(CarrierCounters::new(crate::LossUnit::TcpSegments, 42, 7))
        );
        let mut macos = [0; 112];
        macos[56..64].copy_from_slice(&u64::MAX.to_ne_bytes());
        macos[104..112].copy_from_slice(&5_u64.to_ne_bytes());
        assert_eq!(macos_counters(&macos, 111), None);
        assert_eq!(
            macos_counters(&macos, 112),
            Some(CarrierCounters::new(
                crate::LossUnit::TcpPackets,
                u64::MAX,
                5
            ))
        );
    }

    #[test]
    fn unavailable_tcp_pairs_keep_their_provider() {
        use super::super::carrier_stats::Source;
        use crate::CarrierSource;

        let fixtures = [
            (CarrierSource::LinuxTcpInfo, linux_counters(&[0; 160], 159)),
            (
                CarrierSource::DarwinTcpConnectionInfo,
                macos_counters(&[0; 112], 111),
            ),
            (CarrierSource::WindowsSioTcpInfo, None),
        ];
        for (provider, counts) in fixtures {
            let mut source = Source::new(provider, move || counts);
            source.dedicated = true;
            let registration = source.attach(Instant::now).unwrap();
            let (cached, refresh) = registration.cache.read(Instant::now());
            let sample = if let Some(refresh) = refresh {
                assert!(cached.is_none());
                refresh.run();
                registration.cache.read(Instant::now()).0.unwrap()
            } else {
                cached.unwrap()
            };
            assert_eq!(sample.source, provider);
            assert_eq!(sample.counts, None);
        }
    }

    #[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
    #[test]
    fn linux_offsets_match_libc() {
        assert_eq!(
            std::mem::offset_of!(libc::tcp_info, tcpi_min_rtt),
            linux::MIN_RTT
        );
        assert_eq!(
            std::mem::offset_of!(libc::tcp_info, tcpi_notsent_bytes),
            linux::NOTSENT_BYTES
        );
    }

    #[test]
    fn lowat_changes_only_beyond_a_quarter() {
        assert!(!changed(128 * 1024, 150 * 1024));
        assert!(changed(128 * 1024, 161 * 1024));
        assert!(changed(128 * 1024, 32 * 1024));
        assert!(!changed(32 * 1024, 40 * 1024));
        assert!(changed(0, 1));
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    #[test]
    fn shared_counters_survive_the_first_socket_wrapper() {
        let (stream, _peer) = pair();
        let owner = std::sync::Arc::new(());
        let attach = |socket: &TcpSocket| {
            let mut source = socket.counter_source();
            source.set_connection(Some(crate::CarrierConnId::new(&owner)));
            source.attach(Instant::now).unwrap()
        };
        let first = TcpSocket::new(&stream).unwrap();
        let second = TcpSocket::new(&stream).unwrap();
        let a = attach(&first);
        let b = attach(&second);
        assert!(std::sync::Arc::ptr_eq(&a.cache, &b.cache));
        let now = Instant::now();
        let sample = |at| {
            b.cache.set_now(at);
            b.cache.request().unwrap().run();
            b.cache.counters().unwrap()
        };
        let before = sample(now);
        assert!(before.counts.is_some());
        drop((a, first));
        let after = sample(now + Duration::from_secs(2));
        assert!(after.counts.is_some());
        assert_eq!(after.generation, before.generation);
    }

    #[cfg(all(feature = "tokio", target_os = "linux"))]
    #[tokio::test]
    async fn shared_tcp_does_not_tune_through_wrappers() {
        let (a, _peer) = pair();
        let owner = std::sync::Arc::new(());
        let conn = crate::CarrierConnId::new(&owner);
        let s = TcpSocket::new(&a).unwrap();
        assert!(s.set_mark(777));
        let mut observed = None;
        for mode in 0..5 {
            let pipe = crate::PipeIo::new(tokio::io::duplex(64).0);
            let mut pipe = match mode {
                0 => pipe.with_tcp_socket(&a).with_carrier_conn(conn.clone()),
                1 => pipe.with_carrier_conn(conn.clone()).with_tcp_socket(&a),
                2 => pipe
                    .with_tcp_socket(&a)
                    .with_carrier_counters(crate::CarrierSource::Quinn, || None)
                    .with_carrier_counter_identity::<()>(123, conn.clone()),
                3 => {
                    let sources = pipe.with_carrier_conn(conn.clone()).record_sources();
                    crate::PipeIo::new(tokio::io::duplex(64).0)
                        .with_accounting_sources(sources)
                        .with_tcp_socket(&a)
                }
                _ => {
                    let mut pipe = pipe.with_carrier_conn(conn.clone());
                    pipe.hide_capabilities();
                    pipe.with_tcp_socket(&a)
                }
            };
            pipe.register_carrier_stats(super::super::NOTSENT_LOWAT_MULTIPATH);
            assert_eq!(s.mark(), Some(777));
            assert!(!pipe.low_water);
            if mode != 2 {
                let cache = pipe.attachment().sample_cache().unwrap();
                assert!(std::sync::Arc::ptr_eq(
                    observed.get_or_insert_with(|| cache.clone()),
                    cache
                ));
            }
            let now = Instant::now();
            let mut core =
                Core::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
            let mut probe = Probe::new(pipe.socket.take().unwrap(), now);
            assert!(probe.query(now));
            probe.feed(&mut core, PipeId(1));
            probe.apply();
            assert_eq!(s.mark(), Some(777));
        }
    }

    #[test]
    fn unknown_rtt_withdraws_the_last_kernel_reading() {
        let (a, _b) = pair();
        let socket = TcpSocket {
            lowat: LowWater::Disabled,
            socket: std::sync::Arc::new(a),
        };
        let now = Instant::now();
        let mut core = Core::new(crate::Config::default(), crate::Role::Client, None, now).unwrap();
        let mut probe = Probe::new(socket, now);
        for min_rtt in [Some(Duration::from_millis(12)), None] {
            probe.info = Some(TcpInfo {
                min_rtt,
                unsent: None,
            });
            probe.feed(&mut core, PipeId::new(0));
            assert_eq!(core.carrier_rtt(), min_rtt);
        }
    }

    #[test]
    fn probe_applies_capped_by_the_send_buffer() {
        let (a, _b) = pair();
        #[cfg(feature = "tokio")]
        let s = TcpSocket::new(&a).expect("descriptor");
        #[cfg(not(feature = "tokio"))]
        let s = TcpSocket::shared(std::sync::Arc::new(a));
        let mut s = s;
        let supported = s.enable_low_water(128 * 1024);
        let now = Instant::now();
        let mut p = Probe::new(s, now);
        assert!(p.query(now));
        assert!(
            !p.query(now + Duration::from_millis(1)),
            "at most every 20 ms"
        );
        assert!(p.query(now + PROBE_INTERVAL));
        // A wanted value far above the send buffer is capped by it.
        p.want = Some(u64::MAX / 2);
        p.apply();
        if supported {
            let cap = p.socket.send_buffer().expect("SO_SNDBUF");
            let want = if 128 * 1024 > cap || changed(128 * 1024, cap) {
                cap
            } else {
                128 * 1024
            };
            assert_eq!(p.socket.mark(), Some(want));
        }
    }

    #[derive(Default)]
    struct Options {
        buffer: std::cell::Cell<Option<u64>>,
        actual: std::cell::Cell<u64>,
        fail: std::cell::Cell<bool>,
    }
    impl SocketOptions for Options {
        fn send_buffer(&self) -> Option<u64> {
            self.buffer.get()
        }
        fn mark(&self) -> Option<u64> {
            Some(self.actual.get())
        }
        fn set_mark(&self, value: u64) -> bool {
            if self.fail.replace(false) {
                return false;
            }
            self.actual.set(value);
            true
        }
    }

    #[test]
    fn lowat_tracks_live_limits_and_retries_rejected_changes() {
        let socket = Options::default();
        socket.buffer.set(Some(64));
        let a = &socket;
        let b = &socket;
        tune(a, 512, true);
        assert_eq!(socket.actual.get(), 64);
        socket.buffer.set(Some(1024));
        socket.fail.set(true);
        tune(a, 512, true);
        assert_eq!(socket.actual.get(), 64);
        tune(a, 512, true);
        assert_eq!(socket.actual.get(), 512);
        tune(b, 128, true);
        assert_eq!(socket.actual.get(), 128);
        tune(a, 512, true);
        assert_eq!(socket.actual.get(), 512);
        socket.buffer.set(Some(480));
        tune(a, 512, true);
        assert_eq!(socket.actual.get(), 480);
        socket.buffer.set(None);
        tune(a, 1024, true);
        assert_eq!(socket.actual.get(), 480);
    }
    #[test]
    fn initial_failure_retries_even_near_the_target() {
        let socket = Options::default();
        socket.buffer.set(Some(1024));
        socket.actual.set(500);
        socket.fail.set(true);
        assert!(!tune(&socket, 512, false));
        assert!(tune(&socket, 512, false));
        assert_eq!(socket.actual.get(), 512);
    }
}
