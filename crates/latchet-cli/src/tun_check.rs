//! Address conflict checks for TUN mode.
//!
//! TUN mode takes over address ranges on the host: the local address block and
//! the targets of routes. Taking over a range that a local interface or an
//! existing route already uses either breaks that traffic or sends it into the
//! tunnel, and a control plane or relay address inside a taken range loops the
//! node's own transport back into the device. The block is therefore chosen
//! from a list of candidates so that it avoids whatever the host already uses;
//! this module turns what the host shows into the facts that choice needs and
//! holds the other pure decisions. Reading the host lives in `sys::host_net` and
//! the wiring in `tun_guard`, so everything here is testable without a kernel.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use latchet_proto::ip::Ipv4Cidr;
use latchet_tun::block::MIN_CONFLICTING_PREFIX;
use latchet_tun::{Blocked, HostAddress, HostRoute, LocalBlock};

use crate::tun_names::Note;

/// Most local addresses asked about their kernel route in one check.
///
/// A policy rule that steals the block steals a range, so a bounded sample
/// finds it; the bound keeps a large network from spawning one process per peer.
pub const MAX_EGRESS_PROBES: usize = 64;

/// One subnet a local interface is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subnet {
    /// Interface name.
    pub device: String,
    /// The subnet of the interface address.
    pub cidr: Ipv4Cidr,
}

/// One route in the host's main routing table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRoute {
    /// Destination of the route; the default route is not listed here.
    pub cidr: Ipv4Cidr,
    /// Outgoing interface, empty when the route has none (blackhole and the like).
    pub device: String,
}

/// What the host looks like before or while TUN mode runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// Interface subnets.
    pub interfaces: Vec<Subnet>,
    /// Non-default routes of the main table.
    pub routes: Vec<LocalRoute>,
    /// Gateways of default routes.
    pub gateways: Vec<Ipv4Addr>,
    /// IPv4 name servers of the system resolver.
    pub nameservers: Vec<Ipv4Addr>,
    /// Addresses of the control plane host.
    pub control: Vec<Ipv4Addr>,
    /// The same by host name.
    pub control_of: std::collections::HashMap<String, Vec<Ipv4Addr>>,
    /// What shows Tailscale on this Linux host, when it does. Its firewall drops
    /// every packet from 100.64.0.0/10 that does not arrive through its own
    /// interface, which includes the replies a Latchet device receives, so no
    /// block inside that range is chosen next to it.
    pub tailscale: Option<String>,
    /// The fake-ip address the system resolver gave for a public name, when
    /// the DNS server hands those out.
    pub fake_ip: Option<Ipv4Addr>,
}

/// What TUN mode takes over, as far as the conflict check is concerned.
#[derive(Debug, Clone)]
pub struct Takeover {
    /// Reserved mapping ranges, named for the report.
    pub mapping: Vec<(String, Ipv4Cidr)>,
    /// Relay addresses.
    pub relays: Vec<Ipv4Addr>,
}

/// One conflict between a range TUN mode takes over and something on the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Conflict {
    /// What TUN mode wants, for example "overlay address 100.64.0.5".
    pub range: String,
    /// What already uses it, for example "interface eth1 (100.64.0.0/16)".
    pub with: String,
}

impl Conflict {
    /// One line for logs and human output.
    pub fn text(&self) -> String {
        format!("{} overlaps {}", self.range, self.with)
    }
}

/// The hint for a set of conflicts.
pub fn conflict_hint(_conflicts: &[Conflict]) -> &'static str {
    "Remove the route or interface named above, or use the local proxy instead (start without --tun); it is not affected by address conflicts."
}

/// Where the kernel sends traffic to the overlay.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EgressState {
    /// The check could not be made on this platform or host.
    #[default]
    NotChecked,
    /// The check has been scheduled and has not finished.
    Pending,
    /// Every checked address leaves through the TUN device.
    Ok,
    /// At least one address leaves through another interface.
    Error,
}

/// One overlay address whose traffic does not enter the TUN device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressLeak {
    /// The overlay address.
    pub address: String,
    /// The interface the kernel would send it through, or "none".
    pub device: String,
}

/// The outcome of the egress check.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Egress {
    /// Overall state.
    pub state: EgressState,
    /// How many addresses were asked.
    pub checked: usize,
    /// How many overlay addresses exist.
    pub total: usize,
    /// Addresses that bypass the device.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leaks: Vec<EgressLeak>,
}

/// Everything the conflict checks found, for status and doctor.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunChecks {
    /// False when the host could not be inspected on this platform.
    pub checked: bool,
    /// Conflicts of the overlay, the mapping ranges or a transport address.
    /// While TUN mode runs this lists conflicts that appeared after the start.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<Conflict>,
    /// Route targets that were not installed because of a conflict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_routes: Vec<Conflict>,
    /// Notes that are not conflicts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
    /// What name resolution found on this host, what was done about it and
    /// what is left for the user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Note>,
    /// The route egress check.
    #[serde(default)]
    pub egress: Egress,
    /// Whether IPv6 is disabled on this host, when the platform can report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_disabled: Option<bool>,
    /// Why the DNS answerer is not connected to the system resolver although
    /// the host has a way to connect it, and what names the peers instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_unused: Option<String>,
    /// True when the answerer is connected to systemd-resolved but the C
    /// library of this host does not use it: only programs that ask resolved
    /// themselves get every name, the others get the hosts file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub libc_skips_resolver: bool,
    /// True when the system resolver answers with placeholder addresses that
    /// only a proxy on this machine or its network can reach.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fake_ip: bool,
}

/// The checks one bridge keeps current for status and doctor.
pub type SharedChecks = std::sync::Arc<std::sync::Mutex<TunChecks>>;

pub(crate) fn overlaps(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

/// Whether `device` is the device this node created.
///
/// The full name is compared: macOS numbers every tunnel `utunN`, so a prefix
/// match would take another VPN's `utunM` for ours and skip its conflicts.
fn is_own(device: &str, own_device: &str) -> bool {
    !own_device.is_empty() && device == own_device
}

/// The things on the host that already use address space, minus our own device.
fn occupants<'a>(
    facts: &'a HostFacts,
    own_device: &'a str,
) -> impl Iterator<Item = (String, Ipv4Cidr)> + 'a {
    let interfaces = facts
        .interfaces
        .iter()
        .filter(move |subnet| !is_own(&subnet.device, own_device))
        .map(|subnet| {
            (
                format!("interface {} ({})", subnet.device, cidr_text(subnet.cidr)),
                subnet.cidr,
            )
        });
    let routes = facts
        .routes
        .iter()
        .filter(move |route| !is_own(&route.device, own_device))
        .map(|route| {
            let via = if route.device.is_empty() {
                String::new()
            } else {
                format!(" through {}", route.device)
            };
            (format!("route {}{via}", cidr_text(route.cidr)), route.cidr)
        });
    interfaces.chain(routes)
}

/// An interface as a conflict line names it. Windows names the interface of a
/// route by its address, which is not a gateway; it is said so.
fn interface_text(device: &str) -> String {
    if device.is_empty() {
        String::from("this host")
    } else if device.parse::<Ipv4Addr>().is_ok() {
        format!("the interface with the address {device}")
    } else {
        format!("interface {device}")
    }
}

fn cidr_text(cidr: Ipv4Cidr) -> String {
    format!("{}/{}", cidr.network(), cidr.prefix())
}

/// Addresses that must keep their ordinary path, with the name for the report.
fn guarded(
    facts: &HostFacts,
    relays: &[Ipv4Addr],
    own_resolver: Option<Ipv4Addr>,
) -> Vec<(String, Ipv4Addr)> {
    let mut list = Vec::new();
    for address in &facts.gateways {
        list.push((format!("default gateway {address}"), *address));
    }
    for address in &facts.nameservers {
        if Some(*address) != own_resolver {
            list.push((format!("name server {address}"), *address));
        }
    }
    for address in &facts.control {
        list.push((format!("control plane address {address}"), *address));
    }
    for address in relays {
        list.push((format!("relay address {address}"), *address));
    }
    list
}

/// True when a more specific route keeps the address out of `range`'s route.
fn shielded(address: Ipv4Addr, range: Ipv4Cidr, facts: &HostFacts, own_device: &str) -> bool {
    occupants(facts, own_device)
        .any(|(_, cidr)| cidr.contains(address) && cidr.prefix() > range.prefix())
}

/// Judges the overlay and the mapping ranges.
///
/// Returns the conflicts that make TUN mode unsafe to enable.
pub fn check_takeover(
    takeover: &Takeover,
    facts: &HostFacts,
    own_device: &str,
    own_resolver: Option<Ipv4Addr>,
) -> Vec<Conflict> {
    let mut conflicts = Vec::new();
    for (name, range) in &takeover.mapping {
        for (with, cidr) in occupants(facts, own_device) {
            if overlaps(*range, cidr) && cidr.prefix() >= range.prefix() {
                conflicts.push(Conflict {
                    range: format!("{name} {}", cidr_text(*range)),
                    with,
                });
            }
        }
    }
    for (with, address) in guarded(facts, &takeover.relays, own_resolver) {
        for (range_name, range) in &takeover.mapping {
            if range.contains(address) && !shielded(address, *range, facts, own_device) {
                conflicts.push(Conflict {
                    range: format!("{range_name} {}", cidr_text(*range)),
                    with: format!("{with}, which would be routed into the TUN device"),
                });
            }
        }
    }
    conflicts.dedup();
    conflicts
}

/// Splits route targets into the ones that can be installed and the ones that
/// conflict with the host.
pub fn partition_targets(
    targets: &[(Ipv4Addr, u8)],
    relays: &[Ipv4Addr],
    facts: &HostFacts,
    own_device: &str,
    own_resolver: Option<Ipv4Addr>,
) -> (Vec<(Ipv4Addr, u8)>, Vec<Conflict>) {
    let mut allowed = Vec::new();
    let mut skipped = Vec::new();
    let guards = guarded(facts, relays, own_resolver);
    for (address, prefix) in targets {
        let target = Ipv4Cidr::new(*address, *prefix);
        let name = format!("route target {}", cidr_text(target));
        let mut found = Vec::new();
        for (with, cidr) in occupants(facts, own_device) {
            // Pieces this short are another tool's default route in disguise,
            // and a longer route of ours wins over them.
            let disguised =
                cidr.prefix() < MIN_CONFLICTING_PREFIX && cidr.prefix() < target.prefix();
            if overlaps(target, cidr) && !disguised {
                found.push(with);
            }
        }
        for (with, guard) in &guards {
            if target.contains(*guard) {
                found.push(format!("{with}, which would loop into the TUN device"));
            }
        }
        if found.is_empty() {
            allowed.push((*address, *prefix));
        } else {
            for with in found {
                skipped.push(Conflict {
                    range: name.clone(),
                    with,
                });
            }
        }
    }
    (allowed, skipped)
}

/// What the host already uses, in the form the block choice needs.
///
/// Interfaces and routes of our own device are left out. A route counts with its
/// owner as the user would recognise it; an interface also counts with its
/// address. Tailscale's footprint, or any foreign interface inside
/// `100.64.0.0/10`, marks that whole range as occupied. Gateways, name servers
/// other than our own answerers, the control plane and the relays have to keep
/// their ordinary path. `route_targets` are the non-exit targets of the routes
/// this node may use.
pub fn block_facts(
    facts: &HostFacts,
    own_device: &str,
    relays: &[Ipv4Addr],
    route_targets: &[(Ipv4Addr, u8)],
) -> latchet_tun::HostFacts {
    let cgnat = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    let mut out = latchet_tun::HostFacts::default();
    // The conflict line names the range itself; the owner is only who has it.
    for subnet in facts
        .interfaces
        .iter()
        .filter(|subnet| !is_own(&subnet.device, own_device))
    {
        out.routes.push(HostRoute {
            cidr: subnet.cidr,
            owner: interface_text(&subnet.device),
        });
    }
    for route in facts
        .routes
        .iter()
        .filter(|route| !is_own(&route.device, own_device))
    {
        out.routes.push(HostRoute {
            cidr: route.cidr,
            owner: interface_text(&route.device),
        });
    }
    for subnet in facts
        .interfaces
        .iter()
        .filter(|subnet| !is_own(&subnet.device, own_device))
    {
        out.addresses.push(HostAddress {
            address: subnet.cidr.network(),
            owner: if subnet.device.parse::<Ipv4Addr>().is_ok() {
                String::from("an interface")
            } else {
                format!("interface {}", subnet.device)
            },
        });
    }
    out.cgnat_occupied = facts.tailscale.clone().or_else(|| {
        facts
            .interfaces
            .iter()
            .filter(|subnet| !is_own(&subnet.device, own_device))
            .find(|subnet| {
                subnet.cidr.prefix() >= cgnat.prefix() && cgnat.contains(subnet.cidr.network())
            })
            .map(|subnet| format!("interface {} ({})", subnet.device, cidr_text(subnet.cidr)))
    });
    // A name server that is one of our own answerers was left behind by a run
    // that ended without cleaning up; it is not something to avoid.
    let ours: Vec<Ipv4Addr> = LocalBlock::candidates()
        .iter()
        .map(LocalBlock::dns)
        .collect();
    for (owner, address) in guarded(facts, relays, None) {
        if ours.contains(&address) {
            continue;
        }
        out.reserved.push(HostAddress { address, owner });
    }
    out.fake_ip = facts.fake_ip;
    out.route_targets = route_targets
        .iter()
        .filter(|(_, prefix)| *prefix != 0)
        .map(|(address, prefix)| Ipv4Cidr::new(*address, *prefix))
        .collect();
    out
}

/// The error returned when every candidate block is in use on this host.
pub fn no_free_block(blocked: &[Blocked]) -> latchet_proto::errors::ErrorObject {
    let reasons: Vec<String> = blocked
        .iter()
        .map(|blocked| blocked.reason.clone())
        .collect();
    latchet_proto::errors::ErrorObject::new(
        latchet_proto::errors::ErrorCode::InvalidArgument,
        format!(
            "TUN mode found no free local address block on this host: {}.",
            reasons.join("; ")
        ),
    )
    .with_hint(
        "Remove one of the routes or interfaces named above, or use the local proxy instead (start without --tun).",
    )
}

/// Asks where the kernel sends traffic to this node's local address and the
/// other probed addresses of the block.
///
/// `route_get` returns the egress interface for one address; `Ok(None)` means
/// the kernel has no route for it. An `Unsupported` error means this platform
/// cannot answer, and the whole check is reported as not made rather than
/// guessed.
pub fn check_egress(
    device: &str,
    own: Ipv4Addr,
    peers: &[Ipv4Addr],
    route_get: &dyn Fn(Ipv4Addr) -> io::Result<Option<String>>,
) -> Egress {
    check_egress_for(device, own, peers, route_get)
}

fn check_egress_for<T: Copy + Ord + fmt::Display>(
    device: &str,
    own: T,
    peers: &[T],
    route_get: &dyn Fn(T) -> io::Result<Option<String>>,
) -> Egress {
    let total = peers.len() + 1;
    let mut sample: Vec<T> = peers.to_vec();
    sample.sort_unstable();
    sample.dedup();
    sample.truncate(MAX_EGRESS_PROBES - 1);
    let mut leaks = Vec::new();
    let mut checked = 0;
    let mut addresses = vec![own];
    addresses.extend(sample);
    for address in addresses {
        let found = match route_get(address) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                return Egress {
                    state: EgressState::NotChecked,
                    checked: 0,
                    total,
                    leaks: Vec::new(),
                };
            }
            // The lookup itself did not run (no process slot, the tool was
            // killed). That says nothing about the route, so this address is
            // left out of this round instead of counted as a leak.
            Err(_) => continue,
        };
        checked += 1;
        // The local address is answered by the loopback device (`lo` on Linux,
        // `lo0` on macOS) and cannot be taken over by a policy rule; every
        // other address must go through our device.
        let expected = if address == own {
            is_loopback(found.as_deref()) || found.as_deref() == Some(device)
        } else {
            found.as_deref() == Some(device)
        };
        if !expected {
            leaks.push(EgressLeak {
                address: address.to_string(),
                device: found.unwrap_or_else(|| String::from("none")),
            });
        }
    }
    Egress {
        state: egress_state(&leaks, checked),
        checked,
        total,
        leaks,
    }
}

/// Leaks make an error; with none, a round that could ask about no address at
/// all has no result yet.
fn egress_state(leaks: &[EgressLeak], checked: usize) -> EgressState {
    if !leaks.is_empty() {
        EgressState::Error
    } else if checked == 0 {
        EgressState::Pending
    } else {
        EgressState::Ok
    }
}

fn is_loopback(device: Option<&str>) -> bool {
    matches!(device, Some("lo" | "lo0"))
}

/// The addresses of the block the egress check asks about, besides the
/// adapter's own address.
///
/// The fixed points of the layout (the DNS address, the first relay hop, the
/// ends of the mapped and identity ranges) find a rule that steals one part of
/// the block; a sample of the pinned addresses in use finds one that steals a
/// peer. The whole list stays within [MAX_EGRESS_PROBES] with the own address.
pub fn egress_probes(block: LocalBlock, active: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let last = |cidr: Ipv4Cidr| {
        let size = 1u32 << (32 - u32::from(cidr.prefix()));
        Ipv4Addr::from(u32::from(cidr.network()) + size - 2)
    };
    let first = |cidr: Ipv4Cidr| Ipv4Addr::from(u32::from(cidr.network()) + 1);
    let mut probes = vec![
        block.dns(),
        first(block.relay_hops()),
        first(block.dynamic()),
        last(block.dynamic()),
        first(block.flow_identities()),
        // The last /24 of the identity range holds the DNS address, so the
        // last identity ever handed out sits just below it.
        Ipv4Addr::from((u32::from(block.dns()) & 0xffff_ff00) - 2),
    ];
    let mut sample: Vec<Ipv4Addr> = active
        .iter()
        .copied()
        .filter(|address| block.pinned().contains(*address))
        .collect();
    sample.sort_unstable();
    sample.dedup();
    let room = (MAX_EGRESS_PROBES - 1).saturating_sub(probes.len());
    if sample.len() > room {
        // Spread the sample over the whole table instead of its first entries.
        let step = sample.len().div_ceil(room.max(1));
        sample = sample.into_iter().step_by(step).take(room).collect();
    }
    probes.extend(sample);
    probes
}

/// Checks whether IPv6 overlay traffic enters `device` and merges the result
/// into an existing IPv4 [Egress] report.
pub fn check_egress_v6(
    device: &str,
    own: Ipv6Addr,
    peers: &[Ipv6Addr],
    route_get: &dyn Fn(Ipv6Addr) -> io::Result<Option<String>>,
) -> Egress {
    check_egress_for(device, own, peers, route_get)
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_tun::LocalBlock;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().expect("address")
    }

    fn cidr(text: &str) -> Ipv4Cidr {
        Ipv4Cidr::parse(text).expect("cidr")
    }

    fn subnet(device: &str, text: &str) -> Subnet {
        Subnet {
            device: device.to_owned(),
            cidr: cidr(text),
        }
    }

    fn takeover() -> Takeover {
        Takeover {
            mapping: vec![
                (String::from("host mapping range"), cidr("100.127.128.0/18")),
                (String::from("identity range"), cidr("100.127.192.0/18")),
            ],
            relays: Vec::new(),
        }
    }

    fn lan() -> HostFacts {
        HostFacts {
            interfaces: vec![subnet("eth0", "10.99.1.0/24"), subnet("lo", "127.0.0.0/8")],
            gateways: vec![ip("10.99.1.1")],
            nameservers: vec![ip("10.99.1.1")],
            control: vec![ip("203.0.113.9")],
            ..HostFacts::default()
        }
    }

    #[test]
    fn overlap_is_symmetric_and_handles_containment() {
        assert!(overlaps(cidr("100.64.0.0/10"), cidr("100.100.0.0/16")));
        assert!(overlaps(cidr("100.100.0.0/16"), cidr("100.64.0.0/10")));
        assert!(overlaps(cidr("10.0.0.0/8"), cidr("10.0.0.0/8")));
        assert!(!overlaps(cidr("10.0.0.0/8"), cidr("11.0.0.0/8")));
        assert!(!overlaps(cidr("10.99.1.0/24"), cidr("10.99.2.0/24")));
    }

    #[test]
    fn a_plain_lan_has_no_conflict() {
        let conflicts = check_takeover(&takeover(), &lan(), "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn a_wider_local_range_over_a_peer_is_not_a_conflict() {
        let mut facts = lan();
        facts.interfaces.push(subnet("eth1", "100.64.0.0/16"));
        facts.routes.push(LocalRoute {
            cidr: cidr("100.64.0.0/24"),
            device: String::from("wg0"),
        });
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn our_own_device_is_not_a_conflict() {
        let mut facts = lan();
        facts.interfaces.push(subnet("latchet0", "100.64.0.0/10"));
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/18"),
            device: String::from("latchet0"),
        });
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn another_tunnel_with_the_same_name_prefix_is_not_our_device() {
        assert!(is_own("utun5", "utun5"));
        assert!(!is_own("utun7", "utun5"));
        assert!(!is_own("utun50", "utun5"));
        assert!(!is_own("latchet1", "latchet0"));
        assert!(!is_own("", ""));
        // Another VPN's utun on macOS holds the mapping range: still a conflict.
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/18"),
            device: String::from("utun7"),
        });
        let conflicts = check_takeover(&takeover(), &facts, "utun5", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].with.contains("utun7"), "{conflicts:?}");
    }

    /// Tailscale no longer stops TUN mode: its range is avoided instead, and a
    /// block outside it is chosen.
    #[test]
    fn tailscale_is_avoided_by_choosing_a_block_outside_its_range() {
        let mut facts = lan();
        facts.tailscale = Some(String::from("the interface tailscale0"));
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
        let host = block_facts(&facts, "latchet0", &[], &[]);
        assert_eq!(
            host.cgnat_occupied.as_deref(),
            Some("the interface tailscale0")
        );
        let chosen = latchet_tun::choose(&LocalBlock::candidates(), None, &host).expect("a block");
        assert_eq!(chosen.to_string(), "198.19.0.0/16");
        // Without Tailscale the first candidate is free.
        let plain = block_facts(&lan(), "latchet0", &[], &[]);
        let chosen = latchet_tun::choose(&LocalBlock::candidates(), None, &plain).expect("a block");
        assert_eq!(chosen.to_string(), "100.127.0.0/16");
    }

    /// Any foreign interface inside 100.64.0.0/10 counts like Tailscale (the
    /// macOS and Windows clients show up this way), ours does not.
    #[test]
    fn a_foreign_interface_in_the_carrier_range_occupies_it() {
        let mut facts = lan();
        facts.interfaces.push(subnet("utun3", "100.101.102.103/32"));
        let host = block_facts(&facts, "utun5", &[], &[]);
        assert!(host
            .cgnat_occupied
            .as_deref()
            .is_some_and(|text| text.contains("utun3")));
        let own = block_facts(&facts, "utun3", &[], &[]);
        assert!(own.cgnat_occupied.is_none());
    }

    /// A proxy tool's fake-ip range and a Docker bridge push the choice to the
    /// next free candidate; the transport addresses and route targets count too.
    #[test]
    fn host_routes_and_addresses_push_the_choice_to_the_next_candidate() {
        let candidates = LocalBlock::candidates();
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("198.18.0.0/15"),
            device: String::from("dummy0"),
        });
        let host = block_facts(&facts, "latchet0", &[], &[]);
        assert_eq!(
            latchet_tun::choose(&candidates, None, &host)
                .expect("block")
                .to_string(),
            "100.127.0.0/16"
        );
        facts.tailscale = Some(String::from("the interface tailscale0"));
        let host = block_facts(&facts, "latchet0", &[], &[]);
        assert_eq!(
            latchet_tun::choose(&candidates, None, &host)
                .expect("block")
                .to_string(),
            "10.213.0.0/16"
        );
        let mut docker = lan();
        docker.interfaces.push(subnet("br-1234", "100.127.0.0/16"));
        let host = block_facts(&docker, "latchet0", &[], &[]);
        assert_eq!(
            latchet_tun::choose(&candidates, None, &host)
                .expect("block")
                .to_string(),
            "198.19.0.0/16"
        );
        let host = block_facts(&lan(), "latchet0", &[ip("100.127.3.4")], &[]);
        assert_eq!(
            latchet_tun::choose(&candidates, None, &host)
                .expect("block")
                .to_string(),
            "198.19.0.0/16"
        );
        let host = block_facts(
            &lan(),
            "latchet0",
            &[],
            &[(ip("100.127.9.0"), 24), (ip("0.0.0.0"), 0)],
        );
        assert_eq!(
            latchet_tun::choose(&candidates, None, &host)
                .expect("block")
                .to_string(),
            "198.19.0.0/16"
        );
    }

    /// A conflict line names the range once and an interface by what it is:
    /// on Windows the route's interface is an address, not a gateway.
    #[test]
    fn a_conflict_names_the_range_once_and_the_interface_as_such() {
        let candidates = LocalBlock::candidates();
        let mut windows = lan();
        windows.routes.push(LocalRoute {
            cidr: cidr("100.127.0.0/16"),
            device: String::from("10.20.30.40"),
        });
        let host = block_facts(&windows, "", &[], &[]);
        assert_eq!(
            latchet_tun::block::conflict(candidates[0], &host).as_deref(),
            Some("the interface with the address 10.20.30.40 has a route to 100.127.0.0/16")
        );
        let mut linux = lan();
        linux.routes.push(LocalRoute {
            cidr: cidr("100.127.64.0/18"),
            device: String::from("tar0"),
        });
        let host = block_facts(&linux, "", &[], &[]);
        assert_eq!(
            latchet_tun::block::conflict(candidates[0], &host).as_deref(),
            Some("interface tar0 has a route to 100.127.64.0/18, which overlaps 100.127.0.0/16")
        );
    }

    /// A name server that is one of our own answerers, left behind by a run
    /// that did not clean up, does not push the block away.
    #[test]
    fn our_own_stale_answerer_is_not_a_reserved_address() {
        let mut facts = lan();
        facts.nameservers.push(ip("100.127.255.53"));
        let host = block_facts(&facts, "latchet0", &[], &[]);
        assert!(!host
            .reserved
            .iter()
            .any(|reserved| reserved.address == ip("100.127.255.53")));
        facts.nameservers.push(ip("100.127.5.5"));
        let host = block_facts(&facts, "latchet0", &[], &[]);
        assert!(host
            .reserved
            .iter()
            .any(|reserved| reserved.address == ip("100.127.5.5")));
    }

    #[test]
    fn with_every_block_taken_the_error_names_each_reason() {
        let mut facts = lan();
        facts.tailscale = Some(String::from("the interface tailscale0"));
        for (index, text) in ["198.18.0.0/15", "10.213.0.0/16"].iter().enumerate() {
            facts.routes.push(LocalRoute {
                cidr: cidr(text),
                device: format!("dummy{index}"),
            });
        }
        let host = block_facts(&facts, "latchet0", &[], &[]);
        let blocked =
            latchet_tun::choose(&LocalBlock::candidates(), None, &host).expect_err("none free");
        assert_eq!(blocked.len(), 4);
        let error = no_free_block(&blocked);
        assert!(error.message.contains("tailscale0"), "{}", error.message);
        assert!(error.message.contains("dummy1"), "{}", error.message);
        assert!(error.hint.contains("local proxy"), "{}", error.hint);
    }

    #[test]
    fn a_fake_ip_route_over_the_mapping_range_is_a_conflict() {
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/17"),
            device: String::from("utun"),
        });
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", None);
        // A /17 is wider than our /18 ranges, so the /18 keeps priority.
        assert!(conflicts.is_empty(), "{conflicts:?}");
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/18"),
            device: String::from("utun"),
        });
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].range.contains("100.127.128.0/18"));
    }

    #[test]
    fn a_default_route_split_into_pieces_does_not_take_the_subnet_routes() {
        let mut facts = lan();
        for piece in ["0.0.0.0/1", "128.0.0.0/1", "8.0.0.0/5"] {
            facts.routes.push(LocalRoute {
                cidr: cidr(piece),
                device: String::from("utun"),
            });
        }
        let targets = [(ip("10.20.0.0"), 16), (ip("172.20.0.0"), 16)];
        let (allowed, skipped) = partition_targets(&targets, &[], &facts, "latchet0", None);
        assert_eq!(allowed, targets, "{skipped:?}");
    }

    #[test]
    fn the_default_fake_ip_range_of_proxy_tools_is_not_a_conflict() {
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("198.18.0.0/15"),
            device: String::from("utun"),
        });
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn a_control_plane_address_away_from_the_peers_is_not_a_conflict() {
        // Nothing routes the rest of the shared range any more.
        let mut facts = lan();
        facts.control = vec![ip("100.80.1.1")];
        let mut taken = takeover();
        taken.relays = vec![ip("100.90.0.4")];
        facts.nameservers = vec![ip("100.100.2.136")];
        let conflicts = check_takeover(&taken, &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn a_relay_address_in_a_mapping_range_is_a_conflict() {
        let mut taken = takeover();
        taken.relays = vec![ip("100.127.130.4")];
        let conflicts = check_takeover(&taken, &lan(), "latchet0", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].with.contains("relay"));
    }

    #[test]
    fn a_name_server_in_a_mapping_range_is_a_conflict_but_our_own_is_not() {
        let mut facts = lan();
        facts.nameservers = vec![ip("100.127.200.9"), ip("100.127.255.53")];
        let conflicts = check_takeover(&takeover(), &facts, "latchet0", Some(ip("100.127.255.53")));
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].with.contains("100.127.200.9"));
    }

    #[test]
    fn a_route_target_equal_to_the_lan_is_skipped_and_the_rest_stay() {
        let targets = [(ip("10.99.1.0"), 24), (ip("10.20.0.0"), 16)];
        let (allowed, skipped) = partition_targets(&targets, &[], &lan(), "latchet0", None);
        assert_eq!(allowed, vec![(ip("10.20.0.0"), 16)]);
        assert!(!skipped.is_empty());
        assert!(skipped[0].range.contains("10.99.1.0/24"));
        assert!(skipped[0].with.contains("eth0"));
    }

    #[test]
    fn a_route_target_that_holds_the_gateway_or_a_relay_is_skipped() {
        let mut facts = lan();
        facts.interfaces.clear();
        let targets = [(ip("10.99.0.0"), 16), (ip("198.51.100.0"), 24)];
        let (allowed, skipped) =
            partition_targets(&targets, &[ip("198.51.100.5")], &facts, "latchet0", None);
        assert!(allowed.is_empty());
        assert!(skipped.iter().any(|c| c.with.contains("default gateway")));
        assert!(skipped.iter().any(|c| c.with.contains("relay address")));
    }

    #[test]
    fn egress_through_our_device_is_ok_and_a_stolen_peer_is_an_error() {
        let own = ip("100.64.0.2");
        let peers = [ip("100.64.0.3"), ip("100.64.0.4")];
        let ok = check_egress("latchet0", own, &peers, &|address| {
            Ok(Some(if address == own {
                String::from("lo")
            } else {
                String::from("latchet0")
            }))
        });
        assert_eq!(ok.state, EgressState::Ok);
        assert_eq!((ok.checked, ok.total), (3, 3));

        let stolen = check_egress("latchet0", own, &peers, &|address| {
            Ok(Some(if address == own {
                String::from("lo")
            } else {
                String::from("wg0")
            }))
        });
        assert_eq!(stolen.state, EgressState::Error);
        assert_eq!(stolen.leaks.len(), 2);
        assert_eq!(stolen.leaks[0].device, "wg0");
    }

    #[test]
    fn a_missing_route_is_reported_and_an_unsupported_platform_is_not_guessed() {
        let own = ip("100.64.0.2");
        let missing = check_egress("latchet0", own, &[ip("100.64.0.3")], &|address| {
            Ok((address == own).then(|| String::from("lo")))
        });
        assert_eq!(missing.state, EgressState::Error);
        assert_eq!(missing.leaks[0].device, "none");

        let unsupported = check_egress("latchet0", own, &[ip("100.64.0.3")], &|_| {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        });
        assert_eq!(unsupported.state, EgressState::NotChecked);
        assert!(unsupported.leaks.is_empty());
    }

    /// A lookup that did not run says nothing about the route: it is left out
    /// of the round and never counted as a leak.
    #[test]
    fn a_lookup_that_failed_to_run_is_not_a_leak() {
        let own = ip("100.127.1.1");
        let failing = |_: Ipv4Addr| Err(io::Error::other("no process slot"));
        let none = check_egress("latchet0", own, &[ip("100.127.64.9")], &failing);
        assert!(none.leaks.is_empty(), "{none:?}");
        assert_eq!(none.checked, 0);
        assert_eq!(none.state, EgressState::Pending);

        // One failing lookup among working ones leaves the rest checked.
        let some = check_egress("latchet0", own, &[ip("100.127.64.9")], &|address| {
            if address == own {
                Ok(Some(String::from("lo")))
            } else {
                Err(io::Error::other("killed"))
            }
        });
        assert!(some.leaks.is_empty(), "{some:?}");
        assert_eq!((some.checked, some.state), (1, EgressState::Ok));

        let peer = "fd12::2".parse().expect("address");
        let none6 = check_egress_v6(
            "latchet0",
            "fd12::1".parse().expect("address"),
            &[peer],
            &|_| Err(io::Error::other("no process slot")),
        );
        assert!(none6.leaks.is_empty() && none6.checked == 0, "{none6:?}");
    }

    #[test]
    fn egress_asks_about_a_bounded_sample() {
        let own = ip("100.64.0.1");
        let peers: Vec<Ipv4Addr> = (2..=200u32)
            .map(|n| Ipv4Addr::from(u32::from(ip("100.64.0.0")) + n))
            .collect();
        let asked = std::cell::Cell::new(0usize);
        let result = check_egress("latchet0", own, &peers, &|_| {
            asked.set(asked.get() + 1);
            Ok(Some(String::from("latchet0")))
        });
        assert_eq!(asked.get(), MAX_EGRESS_PROBES);
        assert_eq!(result.total, 200);
    }

    /// macOS answers its own address from lo0, Linux from lo; both are local.
    #[test]
    fn the_adapter_address_on_a_loopback_device_is_not_a_leak() {
        let own = ip("100.127.1.1");
        for loopback in ["lo", "lo0"] {
            let result = check_egress("utun5", own, &[ip("100.127.64.9")], &|address| {
                Ok(Some(if address == own {
                    String::from(loopback)
                } else {
                    String::from("utun5")
                }))
            });
            assert_eq!(result.state, EgressState::Ok, "{loopback}: {result:?}");
        }
    }

    #[test]
    fn egress_probes_cover_the_layout_and_a_bounded_sample_of_pinned_addresses() {
        let block = LocalBlock::candidates()[1];
        let active: Vec<Ipv4Addr> = (0..500u32)
            .map(|index| Ipv4Addr::from(u32::from(block.pinned().network()) + 1 + index))
            .collect();
        let probes = egress_probes(block, &active);
        assert!(probes.len() < MAX_EGRESS_PROBES, "{}", probes.len());
        assert!(probes.contains(&block.dns()));
        assert!(probes.iter().all(|address| block.contains(*address)));
        assert!(!probes.contains(&block.self_addr()));
        assert!(probes.contains(&ip("198.19.0.1")));
        assert!(probes.contains(&ip("198.19.128.1")));
        assert!(probes.contains(&ip("198.19.191.254")));
        assert!(probes.contains(&ip("198.19.192.1")));
        assert!(probes.contains(&ip("198.19.254.254")));
        let pinned = probes
            .iter()
            .filter(|address| block.pinned().contains(**address))
            .count();
        assert!(pinned > 10, "{pinned}");
        // The sample spreads over the table rather than taking its start.
        assert!(probes
            .iter()
            .any(|address| u32::from(*address) > u32::from(active[400])));
        // An address outside the pinned range is never sampled.
        let few = egress_probes(block, &[ip("10.0.0.1")]);
        assert_eq!(few.len(), 6);
    }

    #[test]
    fn ipv6_egress_detects_ok_and_stolen_routes() {
        let own: Ipv6Addr = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128".parse().unwrap();
        let peer: Ipv6Addr = "fd88:833a:6602:ed53:8f7b:d3f9:387f:220e".parse().unwrap();
        let ok = check_egress_v6("latchet0", own, &[peer], &|addr| {
            Ok(Some(if addr == own {
                String::from("lo")
            } else {
                String::from("latchet0")
            }))
        });
        assert_eq!(ok.state, EgressState::Ok);
        assert_eq!((ok.checked, ok.total), (2, 2));

        let stolen = check_egress_v6("latchet0", own, &[peer], &|addr| {
            Ok(Some(if addr == own {
                String::from("lo")
            } else {
                String::from("eth0")
            }))
        });
        assert_eq!(stolen.state, EgressState::Error);
        assert_eq!(stolen.leaks.len(), 1);
        assert_eq!(stolen.leaks[0].device, "eth0");
    }

    /// macOS answers the adapter's own IPv6 address from lo0.
    #[test]
    fn the_own_ipv6_address_on_lo0_is_not_a_leak() {
        let own: Ipv6Addr = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128".parse().unwrap();
        let peer: Ipv6Addr = "fd88:833a:6602:ed53:8f7b:d3f9:387f:220e".parse().unwrap();
        let result = check_egress_v6("utun5", own, &[peer], &|addr| {
            Ok(Some(if addr == own {
                String::from("lo0")
            } else {
                String::from("utun5")
            }))
        });
        assert_eq!(result.state, EgressState::Ok, "{result:?}");
    }

    #[test]
    fn ipv6_egress_reports_unsupported_and_bounds_probe_sample() {
        let own: Ipv6Addr = "fd88:833a:6602::1".parse().unwrap();
        let base = u128::from("fd88:833a:6602::".parse::<Ipv6Addr>().unwrap());
        let peers: Vec<Ipv6Addr> = (2..=200u128).map(|n| Ipv6Addr::from(base + n)).collect();

        let unsupported = check_egress_v6("latchet0", own, &[peers[0]], &|_| {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        });
        assert_eq!(unsupported.state, EgressState::NotChecked);
        assert_eq!(unsupported.checked, 0);
        assert_eq!(unsupported.total, 2);
        assert!(unsupported.leaks.is_empty());

        let asked = std::cell::Cell::new(0usize);
        let bounded = check_egress_v6("latchet0", own, &peers, &|_| {
            asked.set(asked.get() + 1);
            Ok(Some(String::from("latchet0")))
        });
        assert_eq!(bounded.state, EgressState::Ok);
        assert_eq!(asked.get(), MAX_EGRESS_PROBES);
        assert_eq!(bounded.checked, MAX_EGRESS_PROBES);
        assert_eq!(bounded.total, 200);
    }
}
