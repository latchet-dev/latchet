//! Unix implementation: POSIX modes and a directory flush after a rename.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv6Addr;
#[cfg(feature = "daemon")]
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
#[cfg(feature = "daemon")]
use std::time::{Duration, Instant};

use socket2::Socket;
#[cfg(feature = "daemon")]
use socket2::{Domain, Protocol, Type};

#[cfg(feature = "daemon")]
use super::{icmp_checksum, validate_icmp_payload, IcmpEchoError, IcmpEchoOutcome, IcmpSupport};
use super::{temporary_path, Ipv6AddressFlags};

/// Puts a socket into a reuse port group.
///
/// The kernel then hashes each incoming datagram over the four tuple and hands
/// it to one socket of the group, which keeps every peer's datagrams on the
/// same socket. A relay uses that to pin a session to one forwarding task.
pub(crate) fn set_reuse_port(socket: &socket2::Socket) -> io::Result<()> {
    socket.set_reuse_port(true)
}

/// Makes the kernel fail an oversized send instead of fragmenting it.
///
/// The path socket carries QUIC, whose path MTU probes only mean something when
/// a packet larger than the link is refused rather than split on the way out.
pub(crate) fn forbid_fragmentation(socket: &Socket, ipv6: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    latchet_sys::forbid_fragmentation(socket.as_raw_fd(), ipv6)
}

/// Puts a firewall mark on a socket so policy routing can steer its packets.
///
/// Only Linux has socket marks; elsewhere the request fails and the caller
/// reports it, rather than running without the isolation the operator asked for.
#[cfg(all(target_os = "linux", feature = "daemon"))]
pub(crate) fn set_socket_mark<S: std::os::fd::AsFd>(socket: &S, mark: u32) -> io::Result<()> {
    socket2::SockRef::from(socket).set_mark(mark)
}

/// Socket marks do not exist on this platform.
#[cfg(all(not(target_os = "linux"), feature = "daemon"))]
pub(crate) fn set_socket_mark<S: std::os::fd::AsFd>(_socket: &S, _mark: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "socket marks are only supported on Linux",
    ))
}

/// Whether [bind_to_interface] works here.
#[cfg(feature = "daemon")]
pub(crate) const BINDS_TO_INTERFACE: bool = cfg!(target_os = "macos");

/// Keeps what a socket sends with one address family on one interface, whatever
/// the routing table says; index zero undoes it. A socket of the other family
/// is left alone.
#[cfg(all(target_os = "macos", feature = "daemon"))]
pub(crate) fn bind_to_interface<S: std::os::fd::AsFd>(
    socket: &S,
    ipv6: bool,
    index: u32,
) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    let index = std::num::NonZeroU32::new(index);
    match (socket.local_addr()?.is_ipv6(), ipv6) {
        (true, true) => socket.bind_device_by_index_v6(index),
        (false, false) => socket.bind_device_by_index_v4(index),
        _ => Ok(()),
    }
}

/// The other systems keep the transport out of the tunnel by a socket mark or
/// have no exit routing.
#[cfg(all(not(target_os = "macos"), feature = "daemon"))]
pub(crate) fn bind_to_interface<S: std::os::fd::AsFd>(
    _socket: &S,
    _ipv6: bool,
    _index: u32,
) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Creates the directory and restricts it to the current user.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Existing keys are checked by the caller; Unix keeps rejecting open modes.
pub(crate) fn secure_existing_node_key(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Creates a new file that only the current user can read and write.
///
/// `create_new` makes the existence check and the creation one operation, so a
/// second process cannot slip a file in between and have its contents replaced.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn create_temporary(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Replaces a file atomically: temporary file, flush, rename, flush directory.
pub fn write_atomic_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_private(path, bytes)?;
    sync_parent(path)
}

/// Flushes the directory that holds `path`.
///
/// This makes a rename durable; without it a crash can leave the old name in
/// place even though the data was written.
pub fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)?.sync_all()
}

/// The first half of [`write_atomic_private`]: an error means that `path` still
/// has its old contents. [`sync_parent`] is the second half.
pub fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = temporary_path(path);
    // The temporary file is created with its final mode, so the contents are
    // never readable by other users, not even before the rename. A leftover
    // from a crash is removed and made again: opening it would keep whatever
    // mode (or link) it had.
    let mut file = match create_temporary(&temporary) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            fs::remove_file(&temporary)?;
            create_temporary(&temporary)?
        }
        other => other?,
    };
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// The POSIX permission bits of a file, or `None` when the platform has none.
pub fn file_mode(path: &Path) -> io::Result<Option<u32>> {
    Ok(Some(fs::metadata(path)?.permissions().mode() & 0o777))
}

const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;
const UNUSABLE_IF_INET6_FLAGS: u32 = IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE;

fn parse_if_inet6_addr(hex_ip: &str) -> Option<Ipv6Addr> {
    if hex_ip.len() != 32 || !hex_ip.is_ascii() {
        return None;
    }
    u128::from_str_radix(hex_ip, 16).ok().map(Ipv6Addr::from)
}

fn parse_ipv6_address_flags(contents: &str) -> Ipv6AddressFlags {
    let mut out = Ipv6AddressFlags::default();
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let (Some(hex_ip), _, _, _, Some(hex_flags)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(hex_flags, 16) else {
            continue;
        };
        let Some(ip) = parse_if_inet6_addr(hex_ip) else {
            continue;
        };
        if flags & UNUSABLE_IF_INET6_FLAGS != 0 {
            out.unusable.insert(ip);
        } else if flags & IFA_F_TEMPORARY != 0 {
            out.temporary.insert(ip);
        }
    }
    out
}

/// Returns deprecated/tentative/DAD-failed and temporary IPv6 interface addresses.
///
/// Linux dynamic prefix delegations frequently leave retired addresses on the
/// interface with `IFA_F_DEPRECATED`; excluding them prevents retired local
/// addresses from crowding out working candidates under the 16-entry cap, while
/// `IFA_F_TEMPORARY` addresses sort behind stable global addresses.
pub(crate) fn ipv6_address_flags() -> Ipv6AddressFlags {
    let Ok(contents) = fs::read_to_string("/proc/net/if_inet6") else {
        return Ipv6AddressFlags::default();
    };
    parse_ipv6_address_flags(&contents)
}

/// The resident set size of this process in bytes, when the platform reports it.
///
/// The figure comes from the kernel's own accounting rather than from page
/// counters: `VmRSS` is already in kilobytes, so the answer does not depend on
/// the page size of the host. A Unix without `/proc` has no portable way to read
/// it and reports `None` instead of guessing.
#[cfg(feature = "daemon")]
pub fn process_rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib.saturating_mul(1024))
}

/// Wakes the path layer when the host's interfaces, addresses or routes change.
///
/// The kernel socket comes from the platform crate; this wrapper only puts it
/// on the async reactor. Where the platform has no such socket, opening fails
/// and the caller keeps its periodic check.
///
/// The descriptor is held as a datagram socket because that is the safe way
/// to register an owned descriptor with the reactor: all this needs is
/// read readiness, and the platform crate does the reading.
pub(crate) struct NetworkMonitor {
    socket: tokio::net::UdpSocket,
}

impl NetworkMonitor {
    /// Opens the monitor on the current runtime.
    pub(crate) fn open() -> io::Result<Self> {
        let fd = latchet_sys::open_network_monitor()?;
        let socket = tokio::net::UdpSocket::from_std(std::net::UdpSocket::from(fd))?;
        Ok(Self { socket })
    }

    /// Waits for the next change notification and consumes it.
    pub(crate) async fn changed(&mut self) -> io::Result<()> {
        use std::os::fd::AsFd;
        loop {
            self.socket.readable().await?;
            // Reporting "would block" when nothing was pending clears the
            // readiness, so the next wait sleeps until the kernel writes again.
            let drained = self.socket.try_io(tokio::io::Interest::READABLE, || {
                match latchet_sys::drain_network_monitor(self.socket.as_fd())? {
                    true => Ok(()),
                    false => Err(io::ErrorKind::WouldBlock.into()),
                }
            });
            match drained {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Discards notifications that arrived since the last wait, so one burst
    /// of changes leads to one check.
    pub(crate) fn discard_pending(&mut self) {
        use std::os::fd::AsFd;
        let _ = latchet_sys::drain_network_monitor(self.socket.as_fd());
    }
}

/// Checks whether this process can open an unprivileged IPv4 ICMP echo socket.
#[cfg(feature = "daemon")]
pub fn probe_unprivileged_icmp() -> IcmpSupport {
    match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
        Ok(_socket) => IcmpSupport {
            supported: true,
            reason: None,
            fix_hint: None,
        },
        Err(error) => {
            let (reason, fix_hint) = describe_icmp_refusal(&error);
            IcmpSupport {
                supported: false,
                reason: Some(reason),
                fix_hint: Some(fix_hint),
            }
        }
    }
}

#[cfg(feature = "daemon")]
fn describe_icmp_refusal(error: &io::Error) -> (String, String) {
    if cfg!(target_os = "linux") {
        let range = fs::read_to_string("/proc/sys/net/ipv4/ping_group_range")
            .ok()
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "));
        let reason = match range {
            Some(range) => format!(
                "unprivileged ICMP echo socket was refused ({error}; net.ipv4.ping_group_range is {range})"
            ),
            None => format!("unprivileged ICMP echo socket was refused ({error})"),
        };
        let fix = String::from(
            "Allow unprivileged ICMP sockets for this process's group: sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"",
        );
        (reason, fix)
    } else {
        (
            format!("unprivileged ICMP echo socket was refused ({error})"),
            String::from("Check host permissions for SOCK_DGRAM IPPROTO_ICMP sockets."),
        )
    }
}

#[cfg(feature = "daemon")]
fn is_icmp_unsupported(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    ) {
        return true;
    }
    // Linux returns EACCES/EPERM when ping_group_range excludes the caller's GID,
    // and EPROTONOSUPPORT when DGRAM ICMP sockets are unavailable.
    matches!(error.raw_os_error(), Some(1 | 13 | 93 | 97))
}

#[cfg(feature = "daemon")]
fn map_icmp_io_error(error: io::Error) -> IcmpEchoError {
    if is_icmp_unsupported(&error) {
        IcmpEchoError::Unsupported
    } else {
        IcmpEchoError::Unreachable
    }
}

#[cfg(feature = "daemon")]
fn open_icmp_dgram_socket() -> Result<Socket, IcmpEchoError> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))
        .map_err(map_icmp_io_error)?;
    // Keep exit ICMP probes outside the host's tunnel when a bypass mark is active.
    if crate::egress::mark_socket(&socket).is_err() {
        return Err(IcmpEchoError::Unreachable);
    }
    Ok(socket)
}

#[cfg(feature = "daemon")]
fn build_icmp_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut request = Vec::with_capacity(8 + payload.len());
    request.extend_from_slice(&[8, 0, 0, 0]);
    request.extend_from_slice(&id.to_be_bytes());
    request.extend_from_slice(&seq.to_be_bytes());
    request.extend_from_slice(payload);
    let checksum = icmp_checksum(&request);
    request[2..4].copy_from_slice(&checksum.to_be_bytes());
    request
}

#[cfg(feature = "daemon")]
fn send_icmp_request(
    udp: &UdpSocket,
    target: Ipv4Addr,
    request: &[u8],
) -> Result<Instant, IcmpEchoError> {
    let started = Instant::now();
    udp.send_to(request, SocketAddr::V4(SocketAddrV4::new(target, 0)))
        .map_err(map_icmp_io_error)?;
    Ok(started)
}

#[cfg(feature = "daemon")]
fn remaining_icmp_timeout(started: Instant, timeout: Duration) -> Result<Duration, IcmpEchoError> {
    let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
        return Err(IcmpEchoError::Timeout);
    };
    if remaining.is_zero() {
        return Err(IcmpEchoError::Timeout);
    }
    Ok(remaining)
}

/// Sends one ICMPv4 echo or TTL-limited traceroute probe using an unprivileged
/// `SOCK_DGRAM` ICMP socket and waits up to `timeout` for either an echo reply
/// or (when `ttl` is `Some`) an intermediate router's ICMP Time Exceeded.
///
/// Uses zero raw sockets and zero Linux capabilities. On non-Linux Unix
/// platforms (including macOS, whose XNU `SOCK_DGRAM` ICMP sockets do not
/// deliver ICMP Time Exceeded), explicit-TTL probes return `Unsupported`.
#[cfg(feature = "daemon")]
pub fn send_icmp_probe(
    target: Ipv4Addr,
    id: u16,
    seq: u16,
    ttl: Option<u8>,
    payload: &[u8],
    timeout: Duration,
) -> Result<super::IcmpProbeOutcome, IcmpEchoError> {
    if ttl == Some(0) {
        return Err(IcmpEchoError::Unreachable);
    }
    let Some(ttl_val) = ttl else {
        let outcome = send_icmp_echo(target, id, seq, payload, timeout)?;
        return Ok(super::IcmpProbeOutcome::Reply {
            rtt: outcome.rtt,
            payload: outcome.payload,
        });
    };
    validate_icmp_payload(payload)?;
    if !cfg!(target_os = "linux") {
        // Non-Linux Unix (e.g. macOS XNU) does not deliver ICMP Time Exceeded
        // to unprivileged SOCK_DGRAM ICMP sockets.
        return Err(IcmpEchoError::Unsupported);
    }
    let socket = open_icmp_dgram_socket()?;
    socket
        .set_ttl_v4(u32::from(ttl_val))
        .map_err(|_| IcmpEchoError::Unreachable)?;
    let udp: UdpSocket = socket.into();
    let fd = latchet_sys::socket_of(&udp);
    latchet_sys::enable_ip_recverr(fd).map_err(|err| {
        if err.kind() == io::ErrorKind::Unsupported {
            IcmpEchoError::Unsupported
        } else {
            IcmpEchoError::Unreachable
        }
    })?;

    let request = build_icmp_echo_request(id, seq, payload);
    let started = send_icmp_request(&udp, target, &request)?;

    let mut buffer = [0u8; 2048];
    loop {
        let remaining = remaining_icmp_timeout(started, timeout)?;
        match latchet_sys::recv_icmp_dgram_or_errqueue(fd, &mut buffer, remaining) {
            Ok(Some(latchet_sys::IcmpRecvEvent::TimeExceeded { hop })) => {
                return Ok(super::IcmpProbeOutcome::TimeExceeded {
                    hop,
                    rtt: started.elapsed(),
                });
            }
            Ok(Some(latchet_sys::IcmpRecvEvent::Datagram { len, from })) => {
                if from != target {
                    continue;
                }
                if let Some(reply_payload) = parse_dgram_icmp_reply(&buffer[..len], seq) {
                    return Ok(super::IcmpProbeOutcome::Reply {
                        rtt: started.elapsed(),
                        payload: reply_payload,
                    });
                }
            }
            Ok(None) => return Err(IcmpEchoError::Timeout),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                return Err(IcmpEchoError::Unsupported);
            }
            Err(_) => return Err(IcmpEchoError::Unreachable),
        }
    }
}

/// Sends one ICMPv4 echo request using an unprivileged `SOCK_DGRAM` ICMP socket
/// and waits up to `timeout` for the matching echo reply.
///
/// Uses zero raw sockets and zero Linux capabilities.
#[cfg(feature = "daemon")]
pub fn send_icmp_echo(
    target: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
    timeout: Duration,
) -> Result<IcmpEchoOutcome, IcmpEchoError> {
    validate_icmp_payload(payload)?;
    let udp: UdpSocket = open_icmp_dgram_socket()?.into();

    let request = build_icmp_echo_request(id, seq, payload);
    let started = send_icmp_request(&udp, target, &request)?;

    let mut buffer = [0u8; 2048];
    loop {
        let remaining = remaining_icmp_timeout(started, timeout)?;
        udp.set_read_timeout(Some(remaining))
            .map_err(|_| IcmpEchoError::Unreachable)?;
        match udp.recv_from(&mut buffer) {
            Ok((len, from)) => {
                if from.ip() != IpAddr::V4(target) {
                    continue;
                }
                if let Some(reply_payload) = parse_dgram_icmp_reply(&buffer[..len], seq) {
                    return Ok(IcmpEchoOutcome {
                        rtt: started.elapsed(),
                        payload: reply_payload,
                    });
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(IcmpEchoError::Timeout);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(IcmpEchoError::Unreachable),
        }
    }
}

/// Extracts the echoed payload from a `SOCK_DGRAM` ICMPv4 reply on Linux or macOS.
///
/// Linux delivers the bare ICMP message (type 0 first byte); macOS prepends the
/// IPv4 header (version nibble 4).
#[cfg(feature = "daemon")]
fn parse_dgram_icmp_reply(packet: &[u8], expected_seq: u16) -> Option<Vec<u8>> {
    let icmp = if packet.first().is_some_and(|first| (first >> 4) == 4) {
        if packet.len() < 20 {
            return None;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 1 {
            return None;
        }
        &packet[ihl..]
    } else {
        packet
    };
    if icmp.len() < 8 || icmp[0] != 0 || icmp[1] != 0 {
        return None;
    }
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    if seq != expected_seq {
        return None;
    }
    let payload = &icmp[8..];
    if payload.len() > latchet_proto::limits::MAX_ICMP_ECHO_PAYLOAD {
        return None;
    }
    Some(payload.to_vec())
}

/// Discovers the host OS's configured DNS nameservers from `/etc/resolv.conf`
/// (and `scutil --dns` on macOS if `/etc/resolv.conf` lists none).
#[cfg(feature = "daemon")]
pub(crate) fn system_nameservers() -> Vec<std::net::IpAddr> {
    use std::io::Read;
    let mut text = String::new();
    if std::fs::File::open("/etc/resolv.conf")
        .and_then(|file| file.take(16 * 1024).read_to_string(&mut text))
        .is_ok()
    {
        let servers = parse_resolv_conf_nameservers(&text);
        if !servers.is_empty() {
            return servers;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("scutil").arg("--dns").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                return parse_scutil_dns_nameservers(&text);
            }
        }
    }
    Vec::new()
}

#[cfg(feature = "daemon")]
fn parse_resolv_conf_nameservers(text: &str) -> Vec<std::net::IpAddr> {
    let mut servers = Vec::new();
    for line in text.lines().take(256) {
        let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() != Some("nameserver") {
            continue;
        }
        let Some(raw) = parts.next() else {
            continue;
        };
        // Strip IPv6 zone identifier (e.g. `fe80::1%eth0`) before parsing.
        let addr_str = raw.split('%').next().unwrap_or(raw);
        if let Ok(ip) = addr_str.parse::<std::net::IpAddr>() {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

#[cfg(all(target_os = "macos", feature = "daemon"))]
fn parse_scutil_dns_nameservers(text: &str) -> Vec<std::net::IpAddr> {
    let mut servers = Vec::new();
    for line in text.lines().take(1024) {
        let trimmed = line.trim();
        if !trimmed.starts_with("nameserver[") {
            continue;
        }
        let Some((_, value)) = trimmed.split_once(':') else {
            continue;
        };
        let addr_str = value.trim().split('%').next().unwrap_or("");
        if let Ok(ip) = addr_str.parse::<std::net::IpAddr>() {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

#[cfg(test)]
mod icmp_tests {
    use super::*;

    #[cfg(all(target_os = "macos", feature = "daemon"))]
    #[test]
    fn a_socket_of_either_family_is_bound_to_an_interface_and_unbound() {
        let index = if_addrs::get_if_addrs()
            .expect("interfaces")
            .into_iter()
            .find(|interface| interface.is_loopback())
            .and_then(|interface| interface.index)
            .expect("loopback index");
        for any in ["0.0.0.0:0", "[::]:0"] {
            let socket = UdpSocket::bind(any).expect("bind");
            let read = || {
                let socket = socket2::SockRef::from(&socket);
                if any.starts_with('[') {
                    socket.device_index_v6()
                } else {
                    socket.device_index_v4()
                }
                .expect("index")
                .map_or(0, u32::from)
            };
            let ipv6 = any.starts_with('[');
            bind_to_interface(&socket, !ipv6, index).expect("left alone");
            assert_eq!(read(), 0);
            bind_to_interface(&socket, ipv6, index).expect("bound");
            assert_eq!(read(), index);
            bind_to_interface(&socket, ipv6, 0).expect("unbound");
            assert_eq!(read(), 0);
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn parses_linux_bare_and_macos_ip_prefixed_echo_replies() {
        let bare = [0u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x05, b'o', b'k'];
        assert_eq!(parse_dgram_icmp_reply(&bare, 5), Some(b"ok".to_vec()));
        assert_eq!(parse_dgram_icmp_reply(&bare, 6), None);

        let mut with_ip = vec![0u8; 20];
        with_ip[0] = 0x45;
        with_ip[9] = 1; // ICMP
        with_ip.extend_from_slice(&bare);
        assert_eq!(parse_dgram_icmp_reply(&with_ip, 5), Some(b"ok".to_vec()));
        with_ip[9] = 17; // UDP
        assert_eq!(parse_dgram_icmp_reply(&with_ip, 5), None);
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn send_icmp_echo_rejects_oversized_payload_before_socket() {
        let oversized = vec![0u8; latchet_proto::limits::MAX_ICMP_ECHO_PAYLOAD + 1];
        assert_eq!(
            send_icmp_echo(
                Ipv4Addr::LOCALHOST,
                1,
                1,
                &oversized,
                Duration::from_millis(100)
            ),
            Err(IcmpEchoError::Unreachable)
        );
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn builds_icmp_echo_request_with_valid_checksum() {
        for payload in [&b""[..], &b"abc"[..], &b"ping-payload"[..]] {
            let packet = build_icmp_echo_request(0x1234, 0x0056, payload);
            assert_eq!(packet.len(), 8 + payload.len());
            assert_eq!(packet[0], 8);
            assert_eq!(packet[1], 0);
            assert_eq!(&packet[4..6], &0x1234u16.to_be_bytes());
            assert_eq!(&packet[6..8], &0x0056u16.to_be_bytes());
            assert_eq!(&packet[8..], payload);

            let mut zeroed = packet.clone();
            zeroed[2..4].fill(0);
            assert_eq!(
                u16::from_be_bytes([packet[2], packet[3]]),
                icmp_checksum(&zeroed)
            );
            assert_eq!(icmp_checksum(&packet), 0);
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn maps_icmp_io_errors_to_unsupported_or_unreachable() {
        assert_eq!(
            map_icmp_io_error(io::Error::from(io::ErrorKind::PermissionDenied)),
            IcmpEchoError::Unsupported
        );
        assert_eq!(
            map_icmp_io_error(io::Error::from(io::ErrorKind::Unsupported)),
            IcmpEchoError::Unsupported
        );
        for errno in [1, 13, 93, 97] {
            assert_eq!(
                map_icmp_io_error(io::Error::from_raw_os_error(errno)),
                IcmpEchoError::Unsupported
            );
        }
        assert_eq!(
            map_icmp_io_error(io::Error::from(io::ErrorKind::NetworkUnreachable)),
            IcmpEchoError::Unreachable
        );
        assert_eq!(
            map_icmp_io_error(io::Error::from(io::ErrorKind::ConnectionRefused)),
            IcmpEchoError::Unreachable
        );
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn remaining_icmp_timeout_detects_expired_and_active_deadlines() {
        let now = Instant::now();
        assert_eq!(
            remaining_icmp_timeout(now, Duration::ZERO),
            Err(IcmpEchoError::Timeout)
        );
        if let Some(past) = now.checked_sub(Duration::from_secs(1)) {
            assert_eq!(
                remaining_icmp_timeout(past, Duration::from_millis(50)),
                Err(IcmpEchoError::Timeout)
            );
        }
        let remaining = remaining_icmp_timeout(now, Duration::from_secs(60))
            .expect("future deadline should leave remaining time");
        assert!(!remaining.is_zero());
        assert!(remaining <= Duration::from_secs(60));
    }

    #[test]
    fn parses_proc_if_inet6_deprecated_tentative_dadfailed_and_temporary_flags() {
        let sample = "\
00000000000000000000000000000001 01 80 10 80       lo
240e0000000000010000000000000001 02 40 00 00     eth0
240e0000000000020000000000000002 02 40 00 01     eth0
240e0000000000030000000000000003 02 40 00 20     eth0
24008500013010620000000000001463 02 40 00 a1     ens3
240e0000000000040000000000000004 02 40 00 40     eth0
240e0000000000050000000000000005 02 40 00 08     eth0
";
        let flags = parse_ipv6_address_flags(sample);
        assert_eq!(flags.unusable.len(), 4);
        assert!(flags
            .unusable
            .contains(&"240e:0:0:3::3".parse::<Ipv6Addr>().unwrap()));
        assert!(flags
            .unusable
            .contains(&"2400:8500:130:1062::1463".parse::<Ipv6Addr>().unwrap()));
        assert!(flags
            .unusable
            .contains(&"240e:0:0:4::4".parse::<Ipv6Addr>().unwrap()));
        assert!(flags
            .unusable
            .contains(&"240e:0:0:5::5".parse::<Ipv6Addr>().unwrap()));
        // Permanent loopback, active global, and active temporary (0x01) remain usable.
        assert!(!flags.unusable.contains(&Ipv6Addr::LOCALHOST));
        assert!(!flags
            .unusable
            .contains(&"240e:0:0:1::1".parse::<Ipv6Addr>().unwrap()));
        assert!(!flags
            .unusable
            .contains(&"240e:0:0:2::2".parse::<Ipv6Addr>().unwrap()));
        // Active temporary IPv6 is tracked separately so stable addresses rank ahead of it,
        // while deprecated+temporary (0x21 / 0xa1) stays strictly in `unusable`.
        assert_eq!(flags.temporary.len(), 1);
        assert!(flags
            .temporary
            .contains(&"240e:0:0:2::2".parse::<Ipv6Addr>().unwrap()));
    }
}

/// Whether an interface leads only to containers and virtual machines of this
/// host. What they send follows the routes of this host.
#[cfg(feature = "daemon")]
pub(crate) fn leads_to_guests(name: &str) -> bool {
    if cfg!(target_os = "macos") {
        // bridge0 joins the Thunderbolt ports. The system numbers those of
        // virtual machines and Internet Sharing from 100.
        let number = name.strip_prefix("bridge");
        let number = number.and_then(|number| number.parse::<u32>().ok());
        return number.is_some_and(|number| number >= 100);
    }
    is_guest_bridge(Path::new("/sys/class/net"), name)
}

/// Whether an interface is a Linux bridge without a port to the outside. A
/// physical card is not below `virtual`, and one that stands on another card,
/// a VLAN or a bond, has a `lower_` link.
#[cfg(feature = "daemon")]
fn is_guest_bridge(net: &Path, name: &str) -> bool {
    let Ok(ports) = fs::read_dir(net.join(name).join("brif")) else {
        return false;
    };
    ports.flatten().all(|port| {
        let Ok(device) = fs::canonicalize(net.join(port.file_name())) else {
            return false;
        };
        let is_virtual = device
            .components()
            .any(|part| part.as_os_str() == "virtual");
        let on_a_card = fs::read_dir(&device).map_or(true, |entries| {
            entries
                .flatten()
                .any(|entry| entry.file_name().to_string_lossy().starts_with("lower_"))
        });
        is_virtual && !on_a_card
    })
}

#[cfg(all(test, feature = "daemon"))]
mod guest_bridge_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_bridge_leads_to_guests_when_no_port_leads_outside() {
        let root = std::env::temp_dir().join(format!("latchet-bridges-{}", std::process::id()));
        let net = root.join("class");
        fs::create_dir_all(&net).unwrap();
        let device = |name: &str, place: &str| {
            let dir = root.join("devices").join(place).join(name);
            fs::create_dir_all(&dir).unwrap();
            symlink(&dir, net.join(name)).unwrap();
            dir
        };
        device("eth0", "pci0");
        device("veth1", "virtual");
        device("wg0", "virtual");
        let vlan = device("eth0.5", "virtual");
        fs::create_dir(vlan.join("lower_eth0")).unwrap();
        for (bridge, ports) in [
            ("docker0", vec!["veth1"]),
            ("virbr0", vec![]),
            ("br0", vec!["veth1", "eth0"]),
            ("br5", vec!["eth0.5"]),
        ] {
            let ports_dir = device(bridge, "virtual").join("brif");
            fs::create_dir(&ports_dir).unwrap();
            for port in ports {
                fs::create_dir(ports_dir.join(port)).unwrap();
            }
        }
        let guests = |name: &str| is_guest_bridge(&net, name);
        assert!(guests("docker0") && guests("virbr0"));
        for name in ["br0", "br5", "eth0", "wg0"] {
            assert!(!guests(name), "{name}");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}

#[cfg(test)]
mod private_write_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("latchet-atomic-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[test]
    fn a_leftover_temporary_file_does_not_keep_its_mode_or_link() {
        let dir = scratch("leftover");
        let path = dir.join("proxy.json");
        let victim = dir.join("victim");
        fs::write(&victim, b"keep").expect("victim");
        // A crash left a wide-open file, and someone put a link in its place.
        let temporary = temporary_path(&path);
        fs::write(&temporary, b"old").expect("leftover");
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).expect("mode");
        write_atomic_private(&path, b"secret").expect("first write");
        assert_eq!(file_mode(&path).expect("mode"), Some(0o600));

        fs::remove_file(&temporary).ok();
        symlink(&victim, &temporary).expect("link");
        write_atomic_private(&path, b"secret2").expect("second write");
        assert_eq!(fs::read(&victim).expect("victim"), b"keep");
        assert_eq!(fs::read(&path).expect("file"), b"secret2");
        assert_eq!(file_mode(&path).expect("mode"), Some(0o600));
        fs::remove_dir_all(&dir).expect("cleanup");
    }
}
