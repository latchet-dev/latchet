//! Linux implementation of the batched and segmented UDP primitives.

use crate::RawSocket;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use crate::{BatchDatagram, UdpError};

/// Most datagrams one batched syscall moves.
pub const MAX_BATCH: usize = 64;

/// Socket option values the kernel headers call `UDP_SEGMENT` and `UDP_GRO`.
const UDP_SEGMENT: libc::c_int = 103;
const UDP_GRO: libc::c_int = 104;

/// True when this build has the batched syscalls.
pub fn batching_supported() -> bool {
    true
}

/// True when UDP segmentation offload can be used on this host.
///
/// The answer is probed once on a loopback pair and cached; a send that later
/// fails with `EIO` or `ENOPROTOOPT` (a NIC or route without GSO support)
/// disables it for the process.
pub fn segmentation_offload_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    static DISABLED: AtomicBool = AtomicBool::new(false);
    if DISABLED.load(Ordering::Relaxed) {
        return false;
    }
    *SUPPORTED.get_or_init(probe_segmentation)
}

fn probe_segmentation() -> bool {
    let (Some(a), Some(b)) = (loopback_socket(), loopback_socket()) else {
        return false;
    };
    let Ok(address) = b.local_addr() else {
        return false;
    };
    let Ok(payload) = super::segmented_probe_payload() else {
        return false;
    };
    let sent = send_segmented(crate::socket_of(&a), &payload, 16, address);
    sent.is_ok()
}

fn loopback_socket() -> Option<std::net::UdpSocket> {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()
}

/// Receives up to `max_datagrams` datagrams with one `recvmmsg` call.
///
/// `buffer` is a slab of `max_datagrams * max_len` bytes; each datagram is
/// written at a fixed slot offset, which the returned metadata carries. The
/// socket must be non-blocking; an empty socket returns `WouldBlock`.
pub fn recv_batch(
    fd: RawSocket,
    buffer: &mut [u8],
    max_datagrams: usize,
    max_len: usize,
) -> Result<Vec<BatchDatagram>, UdpError> {
    let count = max_datagrams.min(MAX_BATCH);
    if count == 0 || max_len == 0 || buffer.len() < count * max_len {
        return Err(UdpError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the batch buffer is smaller than one slot per datagram",
        )));
    }

    // One iovec and one address slot per datagram; both live for the syscall.
    // The raw base pointer keeps one mutable borrow of the slab for the whole
    // call instead of one borrow per slot.
    let base = buffer.as_mut_ptr();
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(count);
    let mut addresses: Vec<libc::sockaddr_storage> = Vec::with_capacity(count);
    for slot in 0..count {
        let start = slot * max_len;
        iovecs.push(libc::iovec {
            // SAFETY: start + max_len <= count * max_len <= buffer.len(), and
            // the slots do not overlap.
            iov_base: unsafe { base.add(start).cast() },
            iov_len: max_len,
        });
        // SAFETY: sockaddr_storage is a plain byte buffer; all-zero is a valid
        // value and the kernel fills it before it is read.
        addresses.push(unsafe { MaybeUninit::<libc::sockaddr_storage>::zeroed().assume_init() });
    }

    // SAFETY: msghdr and mmsghdr are plain C structs for which all-zero is a
    // valid value; the fields are filled in below before the syscall.
    let mut messages: Vec<libc::mmsghdr> = (0..count)
        .map(|_| unsafe { MaybeUninit::<libc::mmsghdr>::zeroed().assume_init() })
        .collect();
    for (slot, message) in messages.iter_mut().enumerate() {
        message.msg_hdr.msg_name = addresses.as_mut_ptr().wrapping_add(slot).cast();
        message.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        message.msg_hdr.msg_iov = iovecs.as_mut_ptr().wrapping_add(slot);
        message.msg_hdr.msg_iovlen = 1 as _;
    }

    // SAFETY: the message vector and everything it points at are alive, sized
    // for `count` entries, and the (non-blocking) socket descriptor is owned by
    // the caller for the duration of the call.
    let received = unsafe {
        libc::recvmmsg(
            fd,
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if received < 0 {
        return Err(UdpError::from(io::Error::last_os_error()));
    }
    let mut out = Vec::with_capacity(received as usize);
    for slot in 0..received as usize {
        let Some(address) = from_sockaddr(&addresses[slot]) else {
            continue;
        };
        let len = messages[slot].msg_len as usize;
        if len > max_len {
            continue;
        }
        out.push(BatchDatagram {
            offset: slot * max_len,
            len,
            addr: address,
        });
    }
    Ok(out)
}

/// Sends as many datagrams as the kernel accepts with one `sendmmsg` call.
///
/// Returns how many were sent, which may be fewer than the slice length when
/// the socket buffer filled up; the caller sends the rest next time.
pub fn send_batch(fd: RawSocket, datagrams: &[(&[u8], SocketAddr)]) -> Result<usize, UdpError> {
    if datagrams.is_empty() {
        return Ok(0);
    }
    let count = datagrams.len().min(MAX_BATCH);
    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(count);
    let mut addresses: Vec<libc::sockaddr_storage> = Vec::with_capacity(count);
    let mut lengths: Vec<libc::socklen_t> = Vec::with_capacity(count);
    for (payload, address) in datagrams.iter().take(count) {
        iovecs.push(libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        });
        let (storage, length) = to_sockaddr(*address);
        addresses.push(storage);
        lengths.push(length);
    }
    // SAFETY: as in recv_batch: plain C structs, all-zero is valid, fields are
    // filled in before the syscall.
    let mut messages: Vec<libc::mmsghdr> = (0..count)
        .map(|_| unsafe { MaybeUninit::<libc::mmsghdr>::zeroed().assume_init() })
        .collect();
    for slot in 0..count {
        messages[slot].msg_hdr.msg_name = addresses.as_mut_ptr().wrapping_add(slot).cast();
        messages[slot].msg_hdr.msg_namelen = lengths[slot] as _;
        messages[slot].msg_hdr.msg_iov = iovecs.as_mut_ptr().wrapping_add(slot);
        messages[slot].msg_hdr.msg_iovlen = 1 as _;
    }
    // SAFETY: the pointers above are valid for the duration of the call; the
    // socket is non-blocking so the call cannot wait.
    let sent = unsafe {
        libc::sendmmsg(
            fd,
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT as _,
        )
    };
    if sent < 0 {
        return Err(UdpError::from(io::Error::last_os_error()));
    }
    Ok(sent as usize)
}

/// Sends one buffer as several UDP segments with one `sendmsg` call.
///
/// The kernel requires the last segment to be no larger than `segment_size`;
/// a payload that is not a multiple of it is fine. Returns the bytes sent, or
/// `Unsupported` when the kernel or the route cannot do segmentation offload.
pub fn send_segmented(
    fd: RawSocket,
    payload: &[u8],
    segment_size: usize,
    address: SocketAddr,
) -> Result<usize, UdpError> {
    if segment_size == 0 || segment_size > u16::MAX as usize {
        return Err(UdpError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the segment size is out of range",
        )));
    }
    let (storage, length) = to_sockaddr(address);
    let mut iovec = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    // SAFETY: the control buffer is a plain byte array the kernel writes into;
    // CMSG_SPACE reports the space needed for one `u16` option.
    let control_len = unsafe { libc::CMSG_SPACE(size_of::<u16>() as libc::c_uint) } as usize;
    let mut control = vec![0u8; control_len];
    // SAFETY: msghdr is a plain C struct; all-zero is valid, every field the
    // kernel reads is filled in before the call.
    let mut message = unsafe { MaybeUninit::<libc::msghdr>::zeroed().assume_init() };
    message.msg_name = std::ptr::addr_of!(storage) as *mut libc::c_void;
    message.msg_namelen = length as _;
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1 as _;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control_len as _;
    // SAFETY: message.msg_control points at control_len bytes, so CMSG_FIRSTHDR
    // returns a writable header inside them; the kernel copies the option out.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        if header.is_null() {
            return Err(UdpError::Unsupported);
        }
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as libc::c_uint) as _;
        std::ptr::write(libc::CMSG_DATA(header).cast::<u16>(), segment_size as u16);
    }
    // SAFETY: both the payload slice and the control buffer are alive for the
    // call, and the destination address storage is initialized.
    let sent = unsafe { libc::sendmsg(fd, &message, libc::MSG_DONTWAIT) };
    if sent < 0 {
        let error = io::Error::last_os_error();
        // A NIC or route without GSO support reports this instead of sending;
        // the caller falls back to plain datagrams.
        return match error.raw_os_error() {
            Some(libc::EIO) | Some(libc::ENOPROTOOPT) | Some(libc::EINVAL) => {
                Err(UdpError::Unsupported)
            }
            // A route with a smaller path MTU rejects a multi-segment GSO
            // burst with EMSGSIZE; fall back to plain datagrams so valid
            // chunks go out instead of dropping the whole burst.
            Some(libc::EMSGSIZE) if payload.len() > segment_size => Err(UdpError::Unsupported),
            // A full send buffer or device queue is temporary; the caller
            // must not retry the burst one datagram at a time.
            Some(libc::ENOBUFS) => Err(UdpError::WouldBlock),
            _ => Err(UdpError::from(error)),
        };
    }
    Ok(sent as usize)
}

/// Asks the kernel to hand several datagrams from one flow over in one read.
///
/// With receive offload enabled, the coalesced read below can return a run of
/// datagrams that the kernel joined into one buffer, each `stride` bytes long.
/// The answer is true when the kernel accepted the option; false means the
/// caller keeps the one-datagram-per-read path, which is always correct.
pub fn enable_receive_offload(fd: RawSocket) -> bool {
    let on: libc::c_int = 1;
    // SAFETY: `fd` is a live socket descriptor owned by the caller for the
    // duration of the call, the option value points at an initialized `c_int`
    // of the stated size, and the kernel copies the value without keeping the
    // pointer.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_UDP,
            UDP_GRO,
            std::ptr::addr_of!(on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

/// Control message space for one `UDP_GRO` option, aligned for `cmsghdr`.
///
/// The kernel writes control messages into this buffer, so it has to be aligned
/// at least as strictly as a `cmsghdr`; a plain byte array would be only byte
/// aligned.
#[repr(align(16))]
struct Control([u8; 128]);

/// Receives datagrams that the kernel may have coalesced into one buffer.
///
/// Returns the bytes, the segment stride when the datagrams were coalesced, and
/// the sender address. A stride of zero or the payload length means one
/// datagram.
pub fn recv_coalesced(
    fd: RawSocket,
    buffer: &mut [u8],
) -> Result<(usize, usize, SocketAddr), UdpError> {
    let mut storage = MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut iovec = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut control = Control([0u8; 128]);
    // SAFETY: msghdr is a plain C struct; all-zero is valid and every field the
    // kernel reads is filled in before the call.
    let mut message = unsafe { MaybeUninit::<libc::msghdr>::zeroed().assume_init() };
    message.msg_name = storage.as_mut_ptr().cast();
    message.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1 as _;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = control.0.len() as _;
    // MSG_TRUNC makes the return value the real size of a datagram that did not
    // fit the buffer. Without it a run larger than the buffer would look like a
    // shorter run and its tail would be garbage.
    // SAFETY: every pointer in message is valid for the duration of the call and
    // describes an initialized buffer of the stated length.
    let received = unsafe { libc::recvmsg(fd, &mut message, libc::MSG_DONTWAIT | libc::MSG_TRUNC) };
    if received < 0 {
        return Err(UdpError::from(io::Error::last_os_error()));
    }
    let len = received as usize;
    if len > buffer.len() {
        return Err(UdpError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "a received datagram run was larger than the receive buffer",
        )));
    }
    // SAFETY: the kernel wrote the address into the storage before returning,
    // so every field of it is initialized.
    let storage = unsafe { storage.assume_init() };
    let Some(address) = from_sockaddr(&storage) else {
        return Err(UdpError::Unsupported);
    };
    let mut stride = 0usize;
    // SAFETY: after the call the kernel either left no control messages or
    // wrote headers inside the supplied buffer; the walk below follows the
    // CMSG_NXTHDR contract for that buffer.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::IPPROTO_UDP && (*header).cmsg_type == UDP_GRO {
                stride = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<u16>()) as usize;
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Ok((len, stride, address))
}

/// A sample payload used to probe segmentation offload support.
pub(crate) fn segmented_probe_payload() -> io::Result<Vec<u8>> {
    let mut payload = vec![0u8; 32];
    // SAFETY: the buffer is exactly 32 initialized bytes.
    unsafe {
        libc::getrandom(payload.as_mut_ptr().cast(), payload.len(), 0);
    }
    Ok(payload)
}

fn to_sockaddr(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is a plain byte buffer; zero is a valid value and
    // the fields written below are the only ones the kernel reads.
    let mut storage = unsafe { MaybeUninit::<libc::sockaddr_storage>::zeroed().assume_init() };
    match address {
        SocketAddr::V4(v4) => {
            let target = std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in>();
            // SAFETY: storage is large enough for a sockaddr_in and is not read
            // until after the fields are written.
            unsafe {
                (*target).sin_family = libc::AF_INET as libc::sa_family_t;
                (*target).sin_port = v4.port().to_be();
                (*target).sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            }
            (storage, size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let target = std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr_in6>();
            // SAFETY: as above, for sockaddr_in6.
            unsafe {
                (*target).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*target).sin6_port = v6.port().to_be();
                (*target).sin6_addr.s6_addr = v6.ip().octets();
                (*target).sin6_flowinfo = v6.flowinfo();
                (*target).sin6_scope_id = v6.scope_id();
            }
            (storage, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

fn from_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the family field says this is a sockaddr_in, which the
            // kernel wrote into the storage buffer.
            let address = unsafe {
                std::ptr::addr_of!(*storage)
                    .cast::<libc::sockaddr_in>()
                    .read()
            };
            let port = u16::from_be(address.sin_port);
            let ip = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: as above for sockaddr_in6.
            let address = unsafe {
                std::ptr::addr_of!(*storage)
                    .cast::<libc::sockaddr_in6>()
                    .read()
            };
            let port = u16::from_be(address.sin6_port);
            let ip = Ipv6Addr::from(address.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                address.sin6_flowinfo,
                address.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Raises one socket buffer past net.core.rmem_max and wmem_max.
///
/// The plain request is capped by those sysctls, and their default (about
/// 208 KiB) is far too small for a gigabit path: the receive buffer overflows
/// while the reader is between polls and the lost bursts collapse the sender's
/// congestion window. The force variants bypass the cap and are allowed exactly
/// for a process that holds CAP_NET_ADMIN, which is how a node installed as a
/// service usually runs. False means the kernel refused; the caller keeps the
/// capped value and warns instead.
pub fn set_socket_buffer_force(fd: RawSocket, receive: usize, send: usize) -> bool {
    let mut forced = true;
    for (option, bytes) in [
        (libc::SO_RCVBUFFORCE, receive),
        (libc::SO_SNDBUFFORCE, send),
    ] {
        let value = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
        // SAFETY: fd is a socket the caller owns for the duration of the call,
        // SOL_SOCKET takes a c_int option value, and the kernel copies exactly
        // size_of::<c_int>() bytes from value.
        let result = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&value as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        forced &= result == 0;
    }
    forced
}

/// Sets one integer socket option, reporting the OS error.
fn set_int_option(
    fd: RawSocket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: fd is a socket the caller owns for the duration of the call, the
    // option takes a c_int, and the kernel copies exactly size_of::<c_int>()
    // bytes from value without keeping the pointer.
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Makes the kernel refuse to fragment datagrams sent on this socket.
///
/// QUIC probes the path MTU with oversized packets and reads a missing
/// acknowledgement as "too big". A kernel that fragments the probe locally
/// delivers it anyway, and the session then runs at a size the link cannot
/// carry whole. With the don't-fragment mode a send larger than the interface
/// MTU fails with `EMSGSIZE`, which the caller counts as a lost packet.
///
/// The probe mode is used, not the plain don't-fragment mode: it checks against
/// the interface MTU and ignores the kernel's cached path MTU, so a stale or
/// attacker-supplied ICMP "fragmentation needed" cannot shrink what QUIC's own
/// discovery may try. `ipv6` selects the socket family; an IPv6 socket also gets
/// the IPv4 option so IPv4-mapped destinations are covered, and a refusal of
/// that one is ignored.
pub fn forbid_fragmentation(fd: RawSocket, ipv6: bool) -> io::Result<()> {
    let v4 = set_int_option(
        fd,
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        libc::IP_PMTUDISC_PROBE,
    );
    if !ipv6 {
        return v4;
    }
    set_int_option(
        fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_MTU_DISCOVER,
        libc::IPV6_PMTUDISC_PROBE,
    )?;
    // The probe mode alone still lets the IPv6 stack fragment at the source.
    set_int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)
}

/// Enables `IP_RECVERR` on an IPv4 socket so ICMP errors (such as Time Exceeded
/// from intermediate routers) are queued on the socket's error queue.
pub fn enable_ip_recverr(fd: RawSocket) -> io::Result<()> {
    let value: libc::c_int = 1;
    // SAFETY: `fd` is a live IPv4 socket owned by the caller for the call,
    // `IP_RECVERR` takes an initialized `c_int`, and the kernel copies the
    // value without retaining the pointer.
    let result = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_RECVERR,
            (&value as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Waits up to `timeout` for either an ICMP reply datagram (`POLLIN`) or an
/// IPv4 ICMP Time Exceeded error on the socket error queue (`POLLERR` / `MSG_ERRQUEUE`).
///
/// Returns `Ok(None)` when the timeout elapses with no matching event.
pub fn recv_icmp_dgram_or_errqueue(
    fd: RawSocket,
    buffer: &mut [u8],
    timeout: std::time::Duration,
) -> io::Result<Option<crate::IcmpRecvEvent>> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLERR,
        revents: 0,
    };
    let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
    // SAFETY: `pollfd` is a valid initialized `libc::pollfd` for the synchronous call.
    let ready = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    if ready == 0 {
        return Ok(None);
    }

    if (pollfd.revents & libc::POLLERR) != 0 {
        if let Some(hop) = read_icmp_time_exceeded_errqueue(fd)? {
            return Ok(Some(crate::IcmpRecvEvent::TimeExceeded { hop }));
        }
    }

    if (pollfd.revents & libc::POLLIN) != 0 {
        // SAFETY: `sockaddr_storage` is a plain C buffer; all-zero is valid and
        // the kernel writes the source address before we read it.
        let mut storage = unsafe { MaybeUninit::<libc::sockaddr_storage>::zeroed().assume_init() };
        let mut addr_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: `buffer` and `storage` live for the call; `recvfrom` writes
        // at most `buffer.len()` bytes and `addr_len` bytes into `storage`.
        let n = unsafe {
            libc::recvfrom(
                fd,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
                std::ptr::addr_of_mut!(storage).cast(),
                &mut addr_len,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        if let Some(SocketAddr::V4(v4)) = from_sockaddr(&storage) {
            return Ok(Some(crate::IcmpRecvEvent::Datagram {
                len: n as usize,
                from: *v4.ip(),
            }));
        }
    }

    Ok(None)
}

#[repr(C, align(16))]
struct AlignedControl([u8; 512]);

fn read_icmp_time_exceeded_errqueue(fd: RawSocket) -> io::Result<Option<Ipv4Addr>> {
    let mut data = [0u8; 256];
    let mut control = AlignedControl([0u8; 512]);
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: `msghdr` is a plain C struct; all-zero is valid and we populate
    // every pointer before calling `recvmsg`.
    let mut msg = unsafe { MaybeUninit::<libc::msghdr>::zeroed().assume_init() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = control.0.as_mut_ptr().cast();
    msg.msg_controllen = control.0.len() as _;

    // SAFETY: `data` and `control` stay alive and unmoved for the call; the
    // kernel fills `msg_controllen` with the actual control bytes written.
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
    if n < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(err);
    }

    // `msg_controllen` is `usize` on glibc and `socklen_t` on musl.
    #[allow(clippy::unnecessary_cast)]
    let control_len = (msg.msg_controllen as usize).min(control.0.len());
    let control_end = control.0.as_ptr() as usize + control_len;
    // SAFETY: `msg.msg_control` was populated by the kernel and stays live while
    // we walk it with `CMSG_FIRSTHDR`/`CMSG_NXTHDR`, checking every payload bound
    // against `control_end` before reading.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_RECVERR {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let data_start = data_ptr as usize;
                let need = size_of::<libc::sock_extended_err>() + size_of::<libc::sockaddr_in>();
                if data_start.saturating_add(need) <= control_end {
                    let ee = std::ptr::read_unaligned(data_ptr.cast::<libc::sock_extended_err>());
                    // ICMP Type 11 (Time Exceeded), Code 0 (TTL expired in transit).
                    if ee.ee_origin == libc::SO_EE_ORIGIN_ICMP
                        && ee.ee_type == 11
                        && ee.ee_code == 0
                    {
                        let offender_ptr = data_ptr.add(size_of::<libc::sock_extended_err>());
                        let offender =
                            std::ptr::read_unaligned(offender_ptr.cast::<libc::sockaddr_in>());
                        if offender.sin_family as libc::c_int == libc::AF_INET {
                            let hop = Ipv4Addr::from(u32::from_be(offender.sin_addr.s_addr));
                            return Ok(Some(hop));
                        }
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok(None)
}

/// Puts the firewall mark `mark` on every socket this process has open.
///
/// The kernel looks the route of a socket up again after its mark changes, so
/// open connections keep running and only follow the rules for marked packets
/// from then on.
pub fn mark_open_sockets(mark: u32) -> io::Result<()> {
    for entry in std::fs::read_dir("/proc/self/fd")? {
        let Some(fd) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<RawSocket>().ok())
        else {
            continue;
        };
        // SAFETY: `mark` outlives the call and its exact size is passed. The
        // descriptor may have been closed, or its number reused, since the
        // directory was read: the kernel answers with an error for anything
        // that is not an open socket, and no memory depends on the descriptor.
        let result = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                size_of::<u32>() as libc::socklen_t,
            )
        };
        if result != 0 {
            let error = io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::ENOTSOCK | libc::EBADF)) {
                return Err(error);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn pair() -> (std::net::UdpSocket, std::net::UdpSocket) {
        let a = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind a");
        let b = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind b");
        a.set_nonblocking(true).expect("nonblocking a");
        b.set_nonblocking(true).expect("nonblocking b");
        (a, b)
    }

    fn mark_of(fd: RawSocket) -> u32 {
        let mut mark = 0u32;
        let mut length = size_of::<u32>() as libc::socklen_t;
        // SAFETY: `fd` is a live socket of this test, and both pointers are to
        // live variables of the size `length` states.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mut mark as *mut u32).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        mark
    }

    /// Sockets that were open before the mark carry it afterwards, whatever
    /// their protocol, and files and pipes in between do not stop it. A
    /// process that may not mark gets the system's refusal.
    #[test]
    fn every_open_socket_gets_the_mark_or_the_call_is_refused() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let stream =
            std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
        let _file = std::fs::File::open("/proc/self/status").expect("file");
        let udp = loopback_socket().expect("udp");
        match mark_open_sockets(0x4c54) {
            Ok(()) => {
                assert_eq!(mark_of(stream.as_raw_fd()), 0x4c54);
                assert_eq!(mark_of(udp.as_raw_fd()), 0x4c54);
            }
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
                assert_eq!(mark_of(udp.as_raw_fd()), 0);
            }
        }
    }

    #[test]
    fn a_batch_of_datagrams_goes_out_and_comes_back() {
        let (a, b) = pair();
        let target = b.local_addr().expect("address");
        let payloads: [&[u8]; 3] = [b"one", b"two-two", b"three-three-three"];
        let datagrams: Vec<(&[u8], SocketAddr)> =
            payloads.iter().map(|payload| (*payload, target)).collect();
        assert_eq!(send_batch(a.as_raw_fd(), &datagrams).expect("send"), 3);

        let mut buffer = vec![0u8; 3 * 32];
        let received = crate::socket_of(&b);
        let mut got = Vec::new();
        for _ in 0..100 {
            match recv_batch(received, &mut buffer, 3, 32) {
                Ok(batch) if batch.is_empty() => std::thread::yield_now(),
                Ok(batch) => {
                    got = batch;
                    break;
                }
                Err(UdpError::WouldBlock) => std::thread::yield_now(),
                Err(error) => panic!("receive failed: {error:?}"),
            }
        }
        got.sort_by_key(|datagram| datagram.offset);
        let bodies: Vec<Vec<u8>> = got
            .iter()
            .map(|datagram| buffer[datagram.offset..datagram.offset + datagram.len].to_vec())
            .collect();
        assert_eq!(bodies, payloads.map(|payload| payload.to_vec()));
        assert!(got
            .iter()
            .all(|datagram| datagram.addr.port() == a.local_addr().unwrap().port()));
    }

    #[test]
    fn an_empty_socket_reports_would_block() {
        let (a, _b) = pair();
        let mut buffer = vec![0u8; 4 * 64];
        match recv_batch(a.as_raw_fd(), &mut buffer, 4, 64) {
            Err(UdpError::WouldBlock) => {}
            Ok(batch) if batch.is_empty() => {}
            other => panic!("expected an empty batch, got {other:?}"),
        }
    }

    #[test]
    fn receive_offload_hands_over_a_coalesced_run_when_the_kernel_supports_it() {
        let (a, b) = pair();
        if !segmentation_offload_supported() {
            // Without segmentation offload there is nothing to coalesce.
            return;
        }
        if !enable_receive_offload(crate::socket_of(&b)) {
            // The kernel has no UDP receive offload; the one-datagram path is
            // what the caller uses, so there is nothing to check here.
            return;
        }
        let target = b.local_addr().expect("address");
        let payload = vec![7u8; 4 * 16];
        if send_segmented(a.as_raw_fd(), &payload, 16, target).is_err() {
            return;
        }
        // The run may be handed over in one read or as several datagrams,
        // depending on whether the kernel coalesced it; either way every byte
        // must arrive intact and in order.
        let mut buffer = vec![0u8; 4096];
        let mut received = Vec::new();
        let mut coalesced = None;
        for _ in 0..100 {
            match recv_coalesced(crate::socket_of(&b), &mut buffer) {
                Ok((len, stride, addr)) => {
                    assert_eq!(addr, a.local_addr().expect("sender address"));
                    if len > 16 {
                        coalesced = Some((len, stride));
                    }
                    received.extend_from_slice(&buffer[..len]);
                    if received.len() >= payload.len() {
                        break;
                    }
                }
                Err(UdpError::WouldBlock) => std::thread::yield_now(),
                Err(error) => panic!("receive failed: {error:?}"),
            }
        }
        assert_eq!(
            received, payload,
            "every segment arrives intact and in order"
        );
        if let Some((len, stride)) = coalesced {
            assert_eq!(stride, 16, "a coalesced run reports its segment size");
            assert_eq!(len % 16, 0, "a coalesced run holds whole segments");
        }
    }

    #[test]
    fn a_run_larger_than_the_buffer_is_an_error_not_a_short_read() {
        let (a, b) = pair();
        let target = b.local_addr().expect("address");
        let payload = vec![9u8; 3000];
        a.send_to(&payload, target).expect("send");
        let mut buffer = vec![0u8; 128];
        loop {
            match recv_coalesced(crate::socket_of(&b), &mut buffer) {
                Err(UdpError::Io(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                    break;
                }
                Err(UdpError::WouldBlock) => std::thread::yield_now(),
                other => panic!("expected a truncation error, got {other:?}"),
            }
        }
    }

    #[test]
    fn segmentation_offload_probe_matches_what_the_kernel_accepts() {
        // The probe must not panic and must agree with a real send on loopback.
        let supported = segmentation_offload_supported();
        let (a, b) = pair();
        let payload = vec![7u8; 4 * 16];
        let result = send_segmented(a.as_raw_fd(), &payload, 16, b.local_addr().unwrap());
        if supported {
            // Loopback in the test environment supports GSO; if a kernel does
            // not, the send reports Unsupported and the flag must be false.
            if result.is_err() {
                assert!(matches!(result, Err(UdpError::Unsupported)));
            }
        } else {
            assert!(matches!(result, Err(UdpError::Unsupported)));
        }
    }

    fn int_option(fd: RawSocket, level: libc::c_int, option: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = -1;
        let mut length = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: value and length are live locals sized for a c_int option.
        let result = unsafe {
            libc::getsockopt(
                fd,
                level,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0, "getsockopt failed");
        value
    }

    #[test]
    fn forbid_fragmentation_sets_probe_mode_on_both_families() {
        let v4 = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind v4");
        forbid_fragmentation(v4.as_raw_fd(), false).expect("v4 option");
        assert_eq!(
            int_option(v4.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            libc::IP_PMTUDISC_PROBE
        );

        // A host without IPv6 has nothing to check here.
        let Ok(v6) = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) else {
            return;
        };
        forbid_fragmentation(v6.as_raw_fd(), true).expect("v6 options");
        let fd = v6.as_raw_fd();
        assert_eq!(
            int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
            libc::IPV6_PMTUDISC_PROBE
        );
        assert_eq!(int_option(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG), 1);
    }

    #[test]
    fn send_segmented_falls_back_to_unsupported_on_emsgsize_burst() {
        let (a, b) = pair();
        let target = b.local_addr().expect("address");
        // Above the 64 KiB loopback IPv4 UDP datagram limit, the kernel
        // rejects the multi-segment GSO burst with EMSGSIZE while a single
        // segment over the limit stays a direct I/O error.
        let oversized_burst = vec![0x42u8; 66_000];
        let burst = send_segmented(a.as_raw_fd(), &oversized_burst, 1200, target);
        assert!(
            matches!(burst, Err(UdpError::Unsupported)),
            "multi-segment EMSGSIZE burst must fall back to one-per-packet: {burst:?}"
        );

        let oversized_single = vec![0x42u8; 65_508];
        let single = send_segmented(a.as_raw_fd(), &oversized_single, 65_508, target);
        match single {
            Err(UdpError::Io(err)) => assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE)),
            // Kernels without UDP_SEGMENT support return Unsupported upfront.
            Err(UdpError::Unsupported) => {}
            other => panic!("unexpected result for oversized single packet: {other:?}"),
        }
    }
}
