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
#[cfg(unix)]
mod netwatch;
#[cfg(not(target_os = "linux"))]
mod portable;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(not(target_os = "linux"))]
pub use portable::*;

#[cfg(unix)]
pub use netwatch::{drain_network_monitor, open_network_monitor};

use std::net::SocketAddr;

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

/// Returns the effective user ID of the calling process.
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no pointers and always succeeds per POSIX.
    unsafe { libc::geteuid() }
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

    #[cfg(unix)]
    #[test]
    fn effective_uid_matches_created_file_owner() {
        use std::os::unix::fs::MetadataExt;
        let path = std::env::temp_dir().join(format!("latchet-sys-uid-{}", std::process::id()));
        let file = std::fs::File::create(&path).expect("probe file");
        let expected = file.metadata().expect("metadata").uid();
        drop(file);
        let _ = std::fs::remove_file(&path);
        assert_eq!(super::effective_uid(), expected);
    }
}
