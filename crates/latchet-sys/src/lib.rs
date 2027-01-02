//! Platform layer for the UDP fast paths.
//!
//! Two things are cheaper with kernel support than they are in portable Rust:
//! moving several datagrams with one syscall (`recvmmsg`/`sendmmsg`) and
//! letting the kernel split or coalesce UDP segments (UDP segmentation offload
//! and receive offload). Both are Linux features; everywhere else this crate
//! reports `Unsupported` and the caller keeps using the portable one-datagram
//! path.
//!
//! The crate also opens the kernel socket that announces interface, address
//! and route changes ([`open_network_monitor`]), so a node notices a new
//! network when it happens instead of on its next poll.
//!
//! The API is safe on purpose: every `unsafe` block in this crate is the
//! syscall wrapper itself and is commented with the invariant it relies on. The
//! rest of the workspace keeps `#![forbid(unsafe_code)]`.

#![deny(missing_docs)]

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(unix, windows))]
mod lookup;
#[cfg(unix)]
mod netwatch;
#[cfg(not(target_os = "linux"))]
mod portable;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
pub use portable::*;

#[cfg(any(unix, windows))]
pub use lookup::lookup_ipv4;
#[cfg(unix)]
pub use netwatch::{drain_network_monitor, open_network_monitor};

use std::net::SocketAddr;

/// True when this process was started with the hangup signal ignored.
#[cfg(unix)]
pub fn hangup_ignored() -> bool {
    // SAFETY: an all-zero sigaction is a valid value to be written over, and
    // with no new action the call only reads the current one into it.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut current) == 0
            && current.sa_sigaction == libc::SIG_IGN
    }
}

/// Takes an exclusive, nonblocking lock until the file is closed.
pub fn try_lock_exclusive(file: &std::fs::File) -> Result<(), std::fs::TryLockError> {
    #[cfg(not(target_os = "android"))]
    {
        file.try_lock()
    }

    // Rust 1.91 does not implement File::try_lock on Android.
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the borrowed file keeps its descriptor open throughout flock.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        Err(if error.kind() == std::io::ErrorKind::WouldBlock {
            std::fs::TryLockError::WouldBlock
        } else {
            std::fs::TryLockError::Error(error)
        })
    }
}

/// Bytes written to a TCP socket that its other end has not acknowledged.
///
/// 0 also where the system does not tell, and once the connection is closed.
#[cfg(unix)]
pub fn unacknowledged(socket: RawSocket) -> u64 {
    #[allow(unused_mut)]
    let mut bytes: libc::c_int = 0;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: the caller owns the socket for the duration of the call, and the
    // kernel writes one c_int to the pointer.
    unsafe {
        libc::ioctl(socket, libc::TIOCOUTQ, &mut bytes);
    }
    #[cfg(target_vendor = "apple")]
    // SAFETY: as above; the option is one c_int, which is the length given.
    unsafe {
        let mut length = std::mem::size_of_val(&bytes) as libc::socklen_t;
        libc::getsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_NWRITE,
            (&mut bytes as *mut libc::c_int).cast(),
            &mut length,
        );
    }
    // Linux goes on counting what a reset connection never delivered.
    if bytes != 0 && closed(socket) {
        return 0;
    }
    u64::try_from(bytes).unwrap_or(0)
}

/// Whether the TCP connection is gone. Asked by its state, because reading the
/// socket error would take it from whoever reads or writes next.
#[cfg(unix)]
fn closed(socket: RawSocket) -> bool {
    // Both systems start their answer with the state.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (option, closed) = (libc::TCP_INFO, 7);
    #[cfg(target_vendor = "apple")]
    let (option, closed) = (libc::TCP_CONNECTION_INFO, 0);
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        let mut state = 0u8;
        let mut length: libc::socklen_t = 1;
        // SAFETY: the caller owns the socket for the duration of the call, and
        // the kernel writes at most the one byte given as the length.
        let result = unsafe {
            libc::getsockopt(
                socket,
                libc::IPPROTO_TCP,
                option,
                (&mut state as *mut u8).cast(),
                &mut length,
            )
        };
        // Apple refuses the question about a connection that it has dropped.
        if result == 0 {
            state == closed
        } else {
            cfg!(target_vendor = "apple")
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = socket;
        false
    }
}

/// The platform's raw socket handle type.
#[cfg(unix)]
pub type RawSocket = std::os::fd::RawFd;
/// The platform's raw socket handle type.
#[cfg(windows)]
pub type RawSocket = std::os::windows::io::RawSocket;

/// The raw handle of a socket, whatever the platform calls it.
///
/// Callers stay platform-neutral: they pass their socket object and get back
/// the handle the batched functions in this crate expect. On a platform without
/// the fast paths the handle is never used, but the call still type checks.
#[cfg(unix)]
pub fn socket_of<T: std::os::fd::AsFd>(socket: &T) -> RawSocket {
    use std::os::fd::AsRawFd;
    socket.as_fd().as_raw_fd()
}

/// The raw handle of a socket, whatever the platform calls it.
#[cfg(windows)]
pub fn socket_of<T: std::os::windows::io::AsSocket>(socket: &T) -> RawSocket {
    use std::os::windows::io::AsRawSocket;
    socket.as_socket().as_raw_socket()
}

/// One event received on an unprivileged IPv4 ICMP datagram socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpRecvEvent {
    /// An ICMP reply datagram was read into the caller's buffer.
    Datagram {
        /// Number of bytes written into the caller's buffer.
        len: usize,
        /// Source IPv4 address of the datagram.
        from: std::net::Ipv4Addr,
    },
    /// An intermediate router reported ICMP Time Exceeded (TTL expired in transit).
    TimeExceeded {
        /// IPv4 address of the intermediate router that sent Time Exceeded.
        hop: std::net::Ipv4Addr,
    },
}

/// One datagram received by a batched receive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchDatagram {
    /// Offset of the datagram inside the receive buffer.
    pub offset: usize,
    /// Length of the datagram in bytes.
    pub len: usize,
    /// Where the datagram came from.
    pub addr: SocketAddr,
}

/// Why a batched or offloaded operation did not complete.
#[derive(Debug)]
pub enum UdpError {
    /// The socket has nothing to read, or no room to send, right now.
    WouldBlock,
    /// The platform has no such feature; use the portable path.
    Unsupported,
    /// The kernel refused the operation.
    Io(std::io::Error),
}

impl From<std::io::Error> for UdpError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::WouldBlock => UdpError::WouldBlock,
            _ => UdpError::Io(error),
        }
    }
}

/// The machine's host name as the operating system reports it, if it is valid
/// UTF-8.
///
/// Services started by systemd or launchd have no `HOSTNAME` in their
/// environment (it is a shell variable), so the name has to come from the OS.
#[cfg(unix)]
pub fn host_name() -> Option<String> {
    // 256 covers HOST_NAME_MAX on Linux (64) and MAXHOSTNAMELEN on macOS (256).
    let mut buffer = [0u8; 256];
    // SAFETY: the pointer and length describe `buffer`, which lives across the
    // call; gethostname writes at most `len` bytes and does not keep the pointer.
    let result = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
    if result != 0 {
        return None;
    }
    // POSIX does not promise a terminator when the name was truncated, so an
    // unterminated buffer is treated as no answer.
    let end = buffer.iter().position(|byte| *byte == 0)?;
    String::from_utf8(buffer[..end].to_vec()).ok()
}

/// The machine's host name as the operating system reports it.
///
/// Windows sets `COMPUTERNAME` for every process, services included.
#[cfg(windows)]
pub fn host_name() -> Option<String> {
    std::env::var("COMPUTERNAME").ok()
}

#[cfg(test)]
mod host_name_tests {
    #[test]
    fn the_host_name_is_reported() {
        let name = super::host_name().expect("a host name");
        assert!(!name.is_empty());
        assert!(!name.contains('\0'));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod unacknowledged_tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    #[test]
    fn nothing_waits_on_a_connection_that_was_reset() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut server = listener.accept().unwrap().0;
        // The client has sent everything, and reads nothing.
        client.shutdown(Shutdown::Write).unwrap();
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        server.set_nonblocking(true).unwrap();
        while server.write(&[7; 4096]).is_ok() {}
        server.shutdown(Shutdown::Write).unwrap();
        assert!(super::unacknowledged(server.as_raw_fd()) > 0);
        // Closing with unread bytes resets the connection.
        client.peek(&mut [0]).unwrap();
        drop(client);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(super::unacknowledged(server.as_raw_fd()), 0);
        // The error is still there for whoever uses the socket next.
        assert!(server.take_error().unwrap().is_some());
    }
}
