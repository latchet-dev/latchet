//! Kernel notifications that the host's interfaces, addresses or routes changed.
//!
//! A node that only noticed a new network on its next poll would keep sending
//! into the old one for seconds. Linux announces such changes on a route
//! netlink socket and the BSD family (macOS included) on a routing socket, so
//! one descriptor that turns readable is all the caller needs.
//!
//! The messages are never parsed. A notification only means "look again": the
//! caller re-reads the addresses through the ordinary interface listing, so no
//! kernel message format becomes an input this code has to trust or validate.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

/// Most messages one drain reads, so a flood cannot hold the caller forever.
/// Whatever is left keeps the descriptor readable and is read next time.
const MAX_DRAIN: usize = 256;

/// Opens a non-blocking descriptor that turns readable when an interface,
/// address or route changes.
///
/// Platforms without such a socket report `Unsupported`; the caller then
/// keeps its periodic check, which is correct everywhere, only slower.
pub fn open_network_monitor() -> io::Result<OwnedFd> {
    open()
}

#[cfg(target_os = "linux")]
fn open() -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket(2) with constant arguments; the result is checked
    // before it is used.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor socket(2) just returned and nothing else
    // owns it, so the owning wrapper closes it exactly once.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: sockaddr_nl is a plain C struct for which all-zero is valid.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // Links going up or down, addresses and routes of both families. Neighbour
    // and rule changes do not change which addresses a node can use.
    address.nl_groups = (libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE) as u32;
    // SAFETY: the pointer and length describe `address`, which lives across
    // the call; bind(2) copies it and keeps no pointer.
    let result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
fn open() -> io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket(2) with constant arguments; the result is checked
    // before it is used.
    let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a descriptor socket(2) just returned and nothing else
    // owns it, so the owning wrapper closes it exactly once.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // The routing socket has no flags at creation on every BSD, so the
    // descriptor is made non-blocking and close-on-exec afterwards.
    // SAFETY: fcntl(2) on a live descriptor this function owns; it only reads
    // or writes the descriptor's flag words.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFD);
        if flags < 0 || libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple", target_os = "freebsd")))]
fn open() -> io::Result<OwnedFd> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Reads and discards every pending notification.
///
/// Returns true when at least one was pending, or when the kernel reported
/// that notifications were lost (its queue overflowed), which also means
/// something changed.
pub fn drain_network_monitor(fd: BorrowedFd<'_>) -> io::Result<bool> {
    let mut buffer = [0u8; 4096];
    let mut any = false;
    for _ in 0..MAX_DRAIN {
        // SAFETY: the pointer and length describe `buffer`, which lives across
        // the call; recv(2) writes at most that many bytes and keeps no pointer.
        let read = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if read >= 0 {
            any = true;
            continue;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOBUFS) => any = true,
            Some(libc::EINTR) => {}
            _ if error.kind() == io::ErrorKind::WouldBlock => return Ok(any),
            _ => return Err(error),
        }
    }
    Ok(true)
}

#[cfg(all(test, any(target_os = "linux", target_vendor = "apple")))]
mod tests {
    use std::os::fd::AsFd;

    #[test]
    fn a_fresh_monitor_opens_and_drains_without_blocking() {
        let fd = super::open_network_monitor().expect("a network monitor");
        // Nothing is promised about pending messages, only that the drain
        // returns instead of waiting for one.
        super::drain_network_monitor(fd.as_fd()).expect("a drain");
    }
}
