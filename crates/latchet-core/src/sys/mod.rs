//! Platform specific file handling for the node state directory.
//!
//! The node keeps one secret on disk, the 32 byte ed25519 seed in `node.key`,
//! and the rest of the runtime must not know which platform it runs on. Every
//! difference lives here: how a directory is made private, how a file is created
//! with its final permissions, and how a replacement is written atomically.
//!
//! The network change monitor lives here too: each platform announces
//! interface and address changes its own way ([NetworkMonitor]).
//!
//! A local Unix stream socket that forwards into the network also lives here,
//! because only some platforms have one ([forward]).
//!
//! Windows uses protected access control lists in place of POSIX modes.

use std::collections::HashSet;
#[cfg(feature = "routed-icmp")]
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
#[cfg(feature = "routed-icmp")]
use std::time::Duration;

#[cfg(feature = "daemon")]
pub(crate) mod forward;

#[allow(unsafe_code)]
mod open_files;
pub use open_files::raise_limit as raise_open_file_limit;

/// IPv6 interface flags read safely from the host OS when available.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Ipv6AddressFlags {
    /// Addresses marked deprecated, tentative, or DAD-failed that should not be advertised.
    pub unusable: HashSet<Ipv6Addr>,
    /// Privacy/temporary global IPv6 addresses that remain usable but rank below stable ones.
    pub temporary: HashSet<Ipv6Addr>,
}

/// Outcome of one unprivileged ICMPv4 echo sent from this host.
#[cfg(feature = "routed-icmp")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpEchoOutcome {
    /// Round-trip time measured by this host.
    pub rtt: Duration,
    /// Echoed payload returned by the target.
    pub payload: Vec<u8>,
}

/// Outcome of one unprivileged ICMPv4 echo or TTL-limited traceroute probe.
#[cfg(feature = "routed-icmp")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpProbeOutcome {
    /// The target itself answered with an ICMP echo reply.
    Reply {
        /// Round-trip time measured by this host.
        rtt: Duration,
        /// Echoed payload returned by the target.
        payload: Vec<u8>,
    },
    /// An intermediate router answered ICMP Time Exceeded (TTL expired in transit).
    TimeExceeded {
        /// IPv4 address of the intermediate router.
        hop: Ipv4Addr,
        /// Round-trip time measured by this host.
        rtt: Duration,
    },
}

/// Why an unprivileged ICMPv4 echo failed.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpEchoError {
    /// The operating system denied unprivileged ICMP echo sockets.
    Unsupported,
    /// No matching echo reply arrived within the timeout.
    Timeout,
    /// The echo could not be sent or received due to a network error.
    Unreachable,
}

/// Whether this host currently allows unprivileged ICMP echo sockets.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpSupport {
    /// True when opening an unprivileged ICMP socket succeeds.
    pub supported: bool,
    /// Human-readable explanation when `supported` is false.
    pub reason: Option<String>,
    /// Actionable host fix command when `supported` is false.
    pub fix_hint: Option<String>,
}

#[cfg(all(feature = "daemon", not(test)))]
pub(crate) use latchet_sys::lookup_ipv4;

#[cfg(unix)]
mod unix;
#[cfg(all(unix, feature = "daemon"))]
pub(crate) use unix::leads_to_guests;
#[cfg(all(unix, feature = "daemon"))]
pub(crate) use unix::{bind_to_interface, set_socket_mark, BINDS_TO_INTERFACE};
#[cfg(unix)]
pub use unix::{
    create_private_dir, file_mode, replace_private, sync_parent, write_atomic_private,
    write_new_private,
};
#[cfg(unix)]
pub(crate) use unix::{
    delivered, forbid_fragmentation, ipv6_address_flags, set_reuse_port, undelivered,
    NetworkMonitor,
};
#[cfg(all(unix, feature = "daemon"))]
pub use unix::{probe_unprivileged_icmp, process_rss_bytes, send_icmp_echo, send_icmp_probe};
/// A socket the platform can put a firewall mark on.
#[cfg(unix)]
pub trait Markable: std::os::fd::AsFd {}
#[cfg(unix)]
impl<T: std::os::fd::AsFd> Markable for T {}
/// A socket the platform can put a firewall mark on.
#[cfg(windows)]
pub trait Markable: std::os::windows::io::AsSocket {}
#[cfg(windows)]
impl<T: std::os::windows::io::AsSocket> Markable for T {}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(all(windows, feature = "daemon"))]
pub(crate) use windows::{bind_to_interface, set_socket_mark, BINDS_TO_INTERFACE};
/// Whether an interface leads only to containers and virtual machines of this
/// host. Another switch than the ones Windows makes for them can be joined to a
/// network card.
#[cfg(all(windows, feature = "daemon"))]
pub(crate) fn leads_to_guests(name: &str) -> bool {
    name.starts_with("vEthernet (WSL") || name == "vEthernet (Default Switch)"
}
#[cfg(all(windows, feature = "daemon"))]
pub use windows::{
    create_private_pipe, open_daemon_pipe, pipe_client_is_administrator, probe_daemon_pipe,
};
#[cfg(windows)]
pub(crate) use windows::{
    delivered, forbid_fragmentation, ipv6_address_flags, secure_existing_node_key, set_reuse_port,
    undelivered, NetworkMonitor,
};
#[cfg(windows)]
pub use windows::{is_account_sid, owned_by_administrators, OperatorSid};

#[cfg(unix)]
pub(crate) use unix::secure_existing_node_key;

#[cfg(feature = "daemon")]
pub use forward::connect_local_forward;
#[cfg(windows)]
pub use windows::{
    create_private_dir, file_mode, replace_private, sync_parent, write_atomic_private,
    write_new_private,
};
#[cfg(all(windows, feature = "daemon"))]
pub use windows::{probe_unprivileged_icmp, process_rss_bytes, send_icmp_echo, send_icmp_probe};

/// Validates an ICMP echo payload length before sending to the OS.
#[cfg(feature = "daemon")]
pub(crate) fn validate_icmp_payload(payload: &[u8]) -> Result<(), IcmpEchoError> {
    if payload.len() > latchet_proto::limits::MAX_ICMP_ECHO_PAYLOAD {
        return Err(IcmpEchoError::Unreachable);
    }
    Ok(())
}

/// Computes an RFC 1071 ones-complement checksum over `data`.
#[cfg(all(unix, feature = "daemon"))]
pub(crate) fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum = sum.wrapping_add(u32::from(word));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Keeps the unused import warning away on platforms where `Ipv4Addr` is used in submodules.
#[cfg(feature = "daemon")]
#[allow(dead_code)]
const _: Option<Ipv4Addr> = None;

/// Whether this build follows the memory-first profile.
///
/// Phones count every resident page against the app and kill background apps
/// with the most memory first, while their links rarely carry more than a few
/// hundred megabits; desktops and servers have the memory and want the
/// throughput. The custom cfg `latchet_memory_first` builds the same profile on
/// another platform, so the lab can measure it on a Linux host.
#[cfg(any(target_os = "android", target_os = "ios", latchet_memory_first))]
pub const MEMORY_FIRST: bool = true;
/// Whether this build follows the memory-first profile.
#[cfg(not(any(target_os = "android", target_os = "ios", latchet_memory_first)))]
pub const MEMORY_FIRST: bool = false;

/// The sibling path used while an atomic write is in progress.
///
/// It is derived from the destination rather than taken from configuration so
/// that a crash can only leave a `.tmp` file next to the file being replaced.
pub(crate) fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}
