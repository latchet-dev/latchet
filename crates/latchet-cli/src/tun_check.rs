//! Address conflict checks for TUN mode.
//!
//! TUN mode takes over address ranges on the host: one host route per overlay
//! address of a peer, the reserved mapping ranges and the targets of routes. Taking over a range that a
//! local interface or an existing route already uses either breaks that traffic
//! or sends it into the tunnel, and a control plane or relay address inside a
//! taken range loops the node's own transport back into the device. This module
//! holds the pure decisions; reading the host lives in `sys::host_net` and the
//! wiring in `tun_guard`, so everything here is testable without a kernel.
//!
//! The network map carries no overlay range, only addresses, and the network
//! may use any private range. So no range is routed for the overlay: each peer
//! address gets its own host route, and only those addresses are judged.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use latchet_proto::ip::Ipv4Cidr;

/// Most overlay addresses asked about their kernel route in one check.
///
/// A policy rule that steals the overlay steals a range, so a bounded sample
/// finds it; the bound keeps a large network from spawning one process per peer.
pub const MAX_EGRESS_PROBES: usize = 64;

/// Ranges that other software commonly occupies. They only produce a hint,
/// because nothing proves they are in use on this host.
const COMMON_RANGES: &[(&str, u8, &str)] = &[(
    "100.100.0.0",
    16,
    "some cloud providers use 100.100.0.0/16 for their metadata service and internal DNS",
)];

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
    /// What shows Tailscale on this Linux host, when it does. Its firewall drops
    /// every packet from 100.64.0.0/10 that does not arrive through its own
    /// interface, which includes the replies a Latchet device receives.
    pub tailscale: Option<String>,
}

/// What TUN mode takes over, as far as the conflict check is concerned.
#[derive(Debug, Clone)]
pub struct Takeover {
    /// Overlay addresses of this node and its peers.
    pub in_use: Vec<Ipv4Addr>,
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

/// Words that mark a conflict as Tailscale, for the hint.
const TAILSCALE_MARK: &str = "Tailscale";

/// The hint for a set of conflicts.
pub fn conflict_hint(conflicts: &[Conflict]) -> &'static str {
    if conflicts
        .iter()
        .any(|conflict| conflict.with.contains(TAILSCALE_MARK))
    {
        "Tailscale is running on this host, and its firewall rules drop 100.64.0.0/10 traffic that does not come through its own interface, so TUN mode cannot work next to it. Turn TUN mode off with `latchet set tun off` and use the local proxy instead with `latchet set local-proxy on`."
    } else {
        "Use the library API or the local proxy instead (start without --tun); they are not affected by address conflicts. Otherwise ask the network admin to give the network a different address range."
    }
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
    /// The route egress check.
    #[serde(default)]
    pub egress: Egress,
    /// Whether IPv6 is disabled on this host, when the platform can report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_disabled: Option<bool>,
}

/// The checks one bridge keeps current for status and doctor.
pub type SharedChecks = std::sync::Arc<std::sync::Mutex<TunChecks>>;

fn overlaps(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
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
/// Returns the conflicts that make TUN mode unsafe to enable, and the hints.
pub fn check_takeover(
    takeover: &Takeover,
    facts: &HostFacts,
    own_device: &str,
    own_resolver: Option<Ipv4Addr>,
) -> (Vec<Conflict>, Vec<String>) {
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
    if let Some(found) = &facts.tailscale {
        let shared = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        let hit = takeover
            .in_use
            .iter()
            .find(|address| shared.contains(**address))
            .map(|address| format!("overlay address {address}"))
            .or_else(|| {
                takeover
                    .mapping
                    .iter()
                    .find(|(_, range)| overlaps(*range, shared))
                    .map(|(name, range)| format!("{name} {}", cidr_text(*range)))
            });
        if let Some(range) = hit {
            conflicts.push(Conflict {
                range,
                with: format!("{TAILSCALE_MARK} ({found}), which drops packets from 100.64.0.0/10 that do not arrive through its own interface"),
            });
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
    let mut hints = Vec::new();
    for (network, prefix, why) in COMMON_RANGES {
        let common = Ipv4Cidr::new(network.parse().unwrap_or(Ipv4Addr::UNSPECIFIED), *prefix);
        if takeover
            .in_use
            .iter()
            .any(|address| common.contains(*address))
        {
            hints.push(format!(
                "Some overlay addresses lie in {}; {why}. Check that those services still answer if this host uses them.",
                cidr_text(common)
            ));
        }
    }
    conflicts.dedup();
    (conflicts, hints)
}

/// Splits the overlay addresses of the peers into the ones that get a host
/// route and the ones that keep the path the host already has.
///
/// A host route wins over every wider route, so only an identical one (another
/// interface or route for exactly that address) is left alone and reported, and
/// so is an address the node's own transport or the system resolver uses, which
/// would loop into the device.
pub fn partition_peers(
    peers: &[Ipv4Addr],
    relays: &[Ipv4Addr],
    facts: &HostFacts,
    own_device: &str,
    own_resolver: Option<Ipv4Addr>,
) -> (Vec<Ipv4Addr>, Vec<Conflict>) {
    let mut allowed = Vec::new();
    let mut skipped = Vec::new();
    let guards = guarded(facts, relays, own_resolver);
    for address in peers {
        let name = format!("overlay address {address}");
        let mut found = Vec::new();
        for (with, cidr) in occupants(facts, own_device) {
            if cidr.prefix() == 32 && cidr.contains(*address) {
                found.push(with);
            }
        }
        for (with, guard) in &guards {
            if guard == address {
                found.push(format!("{with}, which would loop into the TUN device"));
            }
        }
        if found.is_empty() {
            allowed.push(*address);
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
            if overlaps(target, cidr) {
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

/// Asks where the kernel sends traffic to this node's overlay address and its
/// peers' addresses.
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
    let total = peers.len() + 1;
    let mut sample: Vec<Ipv4Addr> = peers.to_vec();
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
            Err(_) => {
                // The command ran and the kernel refused the lookup, which
                // means there is no usable route at all for this address.
                None
            }
        };
        checked += 1;
        // The local address is answered by the loopback device and cannot be
        // taken over by a policy rule; the peers must go through our device.
        let expected = if address == own {
            matches!(found.as_deref(), Some("lo")) || found.as_deref() == Some(device)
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
        state: if leaks.is_empty() {
            EgressState::Ok
        } else {
            EgressState::Error
        },
        checked,
        total,
        leaks,
    }
}

/// Checks whether IPv6 overlay traffic enters `device` and merges the result
/// into an existing IPv4 [Egress] report.
pub fn check_egress_v6(
    device: &str,
    own: Ipv6Addr,
    peers: &[Ipv6Addr],
    route_get: &dyn Fn(Ipv6Addr) -> io::Result<Option<String>>,
) -> Egress {
    let total = peers.len() + 1;
    let mut sample: Vec<Ipv6Addr> = peers.to_vec();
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
            Err(_) => None,
        };
        checked += 1;
        let expected = if address == own {
            matches!(found.as_deref(), Some("lo")) || found.as_deref() == Some(device)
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
        state: if leaks.is_empty() {
            EgressState::Ok
        } else {
            EgressState::Error
        },
        checked,
        total,
        leaks,
    }
}

/// The refusal returned when the overlay or a mapping range is occupied.
pub fn refusal(conflicts: &[Conflict]) -> latchet_proto::errors::ErrorObject {
    let shown: Vec<String> = conflicts.iter().take(3).map(Conflict::text).collect();
    let more = conflicts.len().saturating_sub(3);
    let tail = if more > 0 {
        format!(" (and {more} more)")
    } else {
        String::new()
    };
    latchet_proto::errors::ErrorObject::new(
        latchet_proto::errors::ErrorCode::InvalidArgument,
        format!(
            "TUN mode was not started because its addresses clash with this host: {}{tail}.",
            shown.join("; ")
        ),
    )
    .with_hint(conflict_hint(conflicts))
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn takeover(in_use: &[&str]) -> Takeover {
        Takeover {
            in_use: in_use.iter().map(|text| ip(text)).collect(),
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
    fn a_plain_lan_has_no_conflict_and_a_peer_in_a_common_range_only_gets_a_hint() {
        let (conflicts, hints) = check_takeover(
            &takeover(&["100.64.0.2", "100.100.0.3"]),
            &lan(),
            "latchet0",
            None,
        );
        assert!(conflicts.is_empty(), "{conflicts:?}");
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert!(hints[0].contains("100.100.0.0/16"));
        let (_, hints) = check_takeover(&takeover(&["100.64.0.2"]), &lan(), "latchet0", None);
        assert!(hints.is_empty(), "{hints:?}");
    }

    /// The overlay is routed one address at a time, so an interface or a route
    /// that covers peers with a wider prefix (another overlay tool, a carrier
    /// grade NAT uplink) keeps working and loses only the peer addresses.
    #[test]
    fn a_wider_local_range_over_a_peer_is_not_a_conflict() {
        let mut facts = lan();
        facts.interfaces.push(subnet("eth1", "100.64.0.0/16"));
        facts.routes.push(LocalRoute {
            cidr: cidr("100.64.0.0/24"),
            device: String::from("wg0"),
        });
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
        let (allowed, skipped) =
            partition_peers(&[ip("100.64.0.2")], &[], &facts, "latchet0", None);
        assert_eq!(allowed, vec![ip("100.64.0.2")]);
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn an_identical_host_route_keeps_its_path_and_is_reported() {
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("10.235.0.7/32"),
            device: String::from("wg0"),
        });
        let (allowed, skipped) = partition_peers(
            &[ip("10.235.0.7"), ip("10.235.0.8")],
            &[],
            &facts,
            "latchet0",
            None,
        );
        assert_eq!(allowed, vec![ip("10.235.0.8")]);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(skipped[0].range.contains("10.235.0.7"));
        assert!(skipped[0].with.contains("wg0"));
    }

    #[test]
    fn a_peer_address_the_transport_uses_is_not_routed() {
        let mut facts = lan();
        facts.control = vec![ip("100.80.1.1")];
        let (allowed, skipped) = partition_peers(
            &[ip("100.80.1.1"), ip("100.90.0.4"), ip("100.64.0.3")],
            &[ip("100.90.0.4")],
            &facts,
            "latchet0",
            None,
        );
        assert_eq!(allowed, vec![ip("100.64.0.3")]);
        assert!(skipped.iter().any(|c| c.with.contains("control plane")));
        assert!(skipped.iter().any(|c| c.with.contains("relay address")));
    }

    #[test]
    fn our_own_device_is_not_a_conflict() {
        let mut facts = lan();
        facts.interfaces.push(subnet("latchet0", "100.64.0.0/10"));
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/18"),
            device: String::from("latchet0"),
        });
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "latchet0", None);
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
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "utun5", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].with.contains("utun7"), "{conflicts:?}");
    }

    #[test]
    fn tailscale_next_to_a_100_64_overlay_is_a_conflict_with_its_own_hint() {
        let mut facts = lan();
        facts.tailscale = Some(String::from("the interface tailscale0"));
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "latchet0", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].with.contains("tailscale0"), "{conflicts:?}");
        let error = refusal(&conflicts);
        let hint = error.hint.as_str();
        assert!(hint.contains("latchet set tun off"), "{hint}");
        assert!(hint.contains("latchet set local-proxy on"), "{hint}");
        // Without Tailscale the same addresses are fine.
        let (none, _) = check_takeover(&takeover(&["100.64.0.2"]), &lan(), "latchet0", None);
        assert!(none.is_empty(), "{none:?}");
        // An overlay outside 100.64.0.0/10 is not touched by its rule; a
        // reserved mapping range lies inside it, so that one still counts.
        let mut outside = takeover(&["10.235.0.2"]);
        outside.mapping.clear();
        let (none, _) = check_takeover(&outside, &facts, "latchet0", None);
        assert!(none.is_empty(), "{none:?}");
        // An address conflict keeps the generic hint.
        assert!(!conflict_hint(&[Conflict {
            range: String::from("x"),
            with: String::from("interface eth1 (100.64.0.0/10)"),
        }])
        .contains("set tun off"));
    }

    #[test]
    fn a_fake_ip_route_over_the_mapping_range_is_a_conflict() {
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/17"),
            device: String::from("utun"),
        });
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "latchet0", None);
        // A /17 is wider than our /18 ranges, so the /18 keeps priority.
        assert!(conflicts.is_empty(), "{conflicts:?}");
        facts.routes.push(LocalRoute {
            cidr: cidr("100.127.128.0/18"),
            device: String::from("utun"),
        });
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "latchet0", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].range.contains("100.127.128.0/18"));
    }

    #[test]
    fn the_default_fake_ip_range_of_proxy_tools_is_not_a_conflict() {
        let mut facts = lan();
        facts.routes.push(LocalRoute {
            cidr: cidr("198.18.0.0/15"),
            device: String::from("utun"),
        });
        let (conflicts, _) = check_takeover(&takeover(&["100.64.0.2"]), &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn a_control_plane_address_away_from_the_peers_is_not_a_conflict() {
        // Nothing routes the rest of the shared range any more.
        let mut facts = lan();
        facts.control = vec![ip("100.80.1.1")];
        let mut taken = takeover(&["100.64.0.2"]);
        taken.relays = vec![ip("100.90.0.4")];
        facts.nameservers = vec![ip("100.100.2.136")];
        let (conflicts, _) = check_takeover(&taken, &facts, "latchet0", None);
        assert!(conflicts.is_empty(), "{conflicts:?}");
    }

    #[test]
    fn a_relay_address_in_a_mapping_range_is_a_conflict() {
        let mut taken = takeover(&["100.64.0.2"]);
        taken.relays = vec![ip("100.127.130.4")];
        let (conflicts, _) = check_takeover(&taken, &lan(), "latchet0", None);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].with.contains("relay"));
    }

    #[test]
    fn a_name_server_in_a_mapping_range_is_a_conflict_but_our_own_is_not() {
        let mut facts = lan();
        facts.nameservers = vec![ip("100.127.200.9"), ip("100.127.255.53")];
        let (conflicts, _) = check_takeover(
            &takeover(&["100.64.0.2"]),
            &facts,
            "latchet0",
            Some(ip("100.127.255.53")),
        );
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

    #[test]
    fn the_refusal_says_what_happened_and_what_to_do() {
        let error = refusal(&[Conflict {
            range: String::from("overlay address 100.64.0.2"),
            with: String::from("interface eth1 (100.64.0.0/16)"),
        }]);
        assert!(error.message.contains("interface eth1"));
        let hint = error.hint;
        let proxy = hint.find("proxy").expect("names proxy mode");
        let admin = hint.find("admin").expect("names the admin");
        assert!(proxy < admin, "{hint}");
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
}
