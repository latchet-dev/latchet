//! Portable fallbacks for platforms without the Linux UDP fast paths.
//!
//! Every batched or segmented operation reports `Unsupported`; callers keep
//! using the one-datagram path, which is correct everywhere. This module exists
//! so that the rest of the workspace never has to mention a target operating
//! system.

use crate::RawSocket;
use std::net::SocketAddr;

use crate::{BatchDatagram, UdpError};

/// Most datagrams one batched syscall moves; there is no batching here.
pub const MAX_BATCH: usize = 1;

/// This platform has no batched UDP syscalls.
pub fn batching_supported() -> bool {
    false
}

/// This platform has no UDP segmentation offload.
pub fn segmentation_offload_supported() -> bool {
    false
}

/// This platform has no UDP receive offload.
pub fn enable_receive_offload(_fd: RawSocket) -> bool {
    false
}

/// Always `Unsupported`.
pub fn recv_batch(
    _fd: RawSocket,
    _buffer: &mut [u8],
    _max_datagrams: usize,
    _max_len: usize,
) -> Result<Vec<BatchDatagram>, UdpError> {
    Err(UdpError::Unsupported)
}

/// Always `Unsupported`.
pub fn send_batch(_fd: RawSocket, _datagrams: &[(&[u8], SocketAddr)]) -> Result<usize, UdpError> {
    Err(UdpError::Unsupported)
}

/// Always `Unsupported`.
pub fn send_segmented(
    _fd: RawSocket,
    _payload: &[u8],
    _segment_size: usize,
    _address: SocketAddr,
) -> Result<usize, UdpError> {
    Err(UdpError::Unsupported)
}

/// Always `Unsupported`.
pub fn recv_coalesced(
    _fd: RawSocket,
    _buffer: &mut [u8],
) -> Result<(usize, usize, SocketAddr), UdpError> {
    Err(UdpError::Unsupported)
}

/// This platform has no socket buffer force option.
pub fn set_socket_buffer_force(_fd: RawSocket, _receive: usize, _send: usize) -> bool {
    false
}

/// Non-Linux platforms do not expose Linux `IP_RECVERR` on ICMP datagram sockets.
pub fn enable_ip_recverr(_fd: RawSocket) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "IP_RECVERR is only supported on Linux",
    ))
}

/// Non-Linux platforms do not expose Linux `MSG_ERRQUEUE` on ICMP datagram sockets.
pub fn recv_icmp_dgram_or_errqueue(
    _fd: RawSocket,
    _buffer: &mut [u8],
    _timeout: std::time::Duration,
) -> std::io::Result<Option<crate::IcmpRecvEvent>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "MSG_ERRQUEUE is only supported on Linux",
    ))
}

/// Socket marks only exist on Linux.
pub fn mark_open_sockets(_mark: u32) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

/// Makes the kernel refuse to fragment datagrams sent on this socket.
///
/// Without it a path MTU probe larger than the interface MTU is fragmented by
/// the sending host and "succeeds". macOS and FreeBSD have the don't-fragment
/// socket options; other platforms report `Unsupported`. An IPv6 socket also
/// gets the IPv4 option for IPv4-mapped destinations, and a refusal of that one
/// is ignored.
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
pub fn forbid_fragmentation(fd: RawSocket, ipv6: bool) -> std::io::Result<()> {
    fn set(fd: RawSocket, level: libc::c_int, option: libc::c_int) -> std::io::Result<()> {
        let value: libc::c_int = 1;
        // SAFETY: fd is a socket the caller owns for the duration of the call,
        // the option takes a c_int, and the kernel copies exactly
        // size_of::<c_int>() bytes from value without keeping the pointer.
        let result = unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    let v4 = set(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG);
    if !ipv6 {
        return v4;
    }
    set(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)
}

/// This platform has no portable way to forbid local fragmentation here.
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
pub fn forbid_fragmentation(_fd: RawSocket, _ipv6: bool) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "forbidding local fragmentation is not supported on this platform",
    ))
}
