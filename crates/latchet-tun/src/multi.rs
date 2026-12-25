//! Shared-TUN multi-network multiplexing helpers.
//!
//! When one daemon or mobile extension joins several networks over a single
//! TUN device and one `/16` [`LocalBlock`], every network keeps its own
//! isolated overlay identity while sharing the local address block, DNS
//! answerer and packet path. This module holds the pure routing, precedence
//! and disambiguation rules so the CLI daemon and mobile FFI share one
//! implementation.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;

use crate::block::LocalBlock;
use crate::mapping::{self, MappingTable};
use crate::pinned::PinnedNames;

/// A subnet route claimed by one joined network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteClaim {
    /// Owning network identifier (e.g. `NetworkId::to_string()`).
    pub network_id: String,
    /// Human-readable label for diagnostics (network suffix or slot name).
    pub network_label: String,
    /// Route name from the network map.
    pub route_name: String,
    /// Destination IPv4 subnet.
    pub cidr: Ipv4Cidr,
}

/// A subnet route skipped because an earlier-joined network already owns an
/// overlapping CIDR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteConflict {
    /// Network whose route was skipped.
    pub network_id: String,
    /// Human-readable label of the skipped network.
    pub network_label: String,
    /// Name of the skipped route.
    pub route_name: String,
    /// Skipped destination CIDR.
    pub cidr: Ipv4Cidr,
    /// Earlier-joined network that won precedence.
    pub winner_network_id: String,
    /// Human-readable label of the winning network.
    pub winner_network_label: String,
    /// Winning CIDR that overlapped.
    pub winner_cidr: Ipv4Cidr,
}

impl RouteConflict {
    /// Plain-English description suitable for `status` and `doctor` output.
    pub fn reason(&self) -> String {
        format!(
            "overlaps {} from network '{}' (first-joined network takes precedence)",
            self.winner_cidr, self.winner_network_label
        )
    }
}

/// Result of resolving subnet routes across joined networks in first-joined
/// order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteSelection {
    /// Accepted routes in first-joined order.
    pub accepted: Vec<RouteClaim>,
    /// Skipped routes that conflicted with an earlier-joined network.
    pub conflicts: Vec<RouteConflict>,
}

/// True when two IPv4 CIDRs share at least one address.
pub fn cidrs_overlap(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

/// Applies deterministic first-joined precedence to subnet route claims.
///
/// Overlapping routes within the same network are allowed (for example a more
/// specific `/24` alongside a `/16` in the same network), while any route from
/// a later-joined network that overlaps an earlier-joined network's accepted
/// route is skipped and recorded in [`RouteSelection::conflicts`].
pub fn select_routes(claims: &[RouteClaim]) -> RouteSelection {
    let mut selection = RouteSelection::default();
    for claim in claims {
        let conflict = selection
            .accepted
            .iter()
            .find(|existing| {
                existing.network_id != claim.network_id && cidrs_overlap(existing.cidr, claim.cidr)
            })
            .cloned();
        if let Some(winner) = conflict {
            selection.conflicts.push(RouteConflict {
                network_id: claim.network_id.clone(),
                network_label: claim.network_label.clone(),
                route_name: claim.route_name.clone(),
                cidr: claim.cidr,
                winner_network_id: winner.network_id,
                winner_network_label: winner.network_label,
                winner_cidr: winner.cidr,
            });
        } else {
            selection.accepted.push(claim.clone());
        }
    }
    selection
}

/// Kind of cross-network DNS name collision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameConflictKind {
    /// Two networks both define a node with the same bare short name.
    ShortName,
    /// Two networks both claim the same custom domain.
    CustomDomain,
}

/// A bare short name or custom domain claimed by more than one network,
/// resolved in favor of the first-joined network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameConflict {
    /// The colliding bare short name or custom domain.
    pub name: String,
    /// Whether this is a short-name or custom-domain collision.
    pub kind: NameConflictKind,
    /// First-joined network that owns the bare/custom name.
    pub winner_network_id: String,
    /// Human-readable label of the winning network.
    pub winner_network_label: String,
    /// Later-joined network whose bare/custom name is shadowed.
    pub loser_network_id: String,
    /// Human-readable label of the shadowed network.
    pub loser_network_label: String,
}

/// Detects short-name and custom-domain collisions across netmaps in
/// first-joined order.
pub fn detect_name_conflicts(maps: &[&Netmap]) -> Vec<NameConflict> {
    let mut short_owners: HashMap<String, (String, String)> = HashMap::new();
    let mut custom_owners: HashMap<String, (String, String)> = HashMap::new();
    let mut conflicts = Vec::new();

    for map in maps {
        let net_id = map.network.id.to_string();
        let net_label = map.network.suffix.to_ascii_lowercase();
        let mut seen_short_in_net = HashSet::new();
        for name in std::iter::once(map.self_node.name.as_str())
            .chain(map.named_peers().map(|peer| peer.name.as_str()))
        {
            let short = name.to_ascii_lowercase();
            if short == "localhost" || !seen_short_in_net.insert(short.clone()) {
                continue;
            }
            if let Some((winner_id, winner_label)) = short_owners.get(&short) {
                if winner_id != &net_id {
                    conflicts.push(NameConflict {
                        name: short,
                        kind: NameConflictKind::ShortName,
                        winner_network_id: winner_id.clone(),
                        winner_network_label: winner_label.clone(),
                        loser_network_id: net_id.clone(),
                        loser_network_label: net_label.clone(),
                    });
                }
            } else {
                short_owners.insert(short, (net_id.clone(), net_label.clone()));
            }
        }

        if let Some(custom) = &map.names {
            let mut seen_custom_in_net = HashSet::new();
            for entry in custom {
                let domain = entry.name.to_ascii_lowercase();
                if !seen_custom_in_net.insert(domain.clone()) {
                    continue;
                }
                if let Some((winner_id, winner_label)) = custom_owners.get(&domain) {
                    if winner_id != &net_id {
                        conflicts.push(NameConflict {
                            name: domain,
                            kind: NameConflictKind::CustomDomain,
                            winner_network_id: winner_id.clone(),
                            winner_network_label: winner_label.clone(),
                            loser_network_id: net_id.clone(),
                            loser_network_label: net_label.clone(),
                        });
                    }
                } else {
                    custom_owners.insert(domain, (net_id.clone(), net_label.clone()));
                }
            }
        }
    }

    conflicts
}

/// Which network and target kind a TUN destination address belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketTarget {
    /// A peer's pinned IPv4 address in `.64.0/18`.
    PinnedPeer {
        /// Owning network identifier.
        network_id: String,
        /// Peer's fully-qualified name.
        fqdn: String,
    },
    /// A mapped custom domain or route-host address in `.128.0/18` or
    /// `fd6c:6174:6368:1::/64`.
    MappedHost {
        /// Owning network identifier.
        network_id: String,
        /// Target hostname.
        host: String,
    },
    /// An IPv6 overlay address belonging to one network's `/48` prefix.
    OverlayV6 {
        /// Owning network identifier.
        network_id: String,
    },
    /// A direct IPv4 subnet route owned by one network.
    SubnetRoute {
        /// Owning network identifier.
        network_id: String,
        /// Winning destination CIDR.
        cidr: Ipv4Cidr,
    },
}

/// Resolves which network owns an outbound destination IP on a shared TUN.
///
/// Checks pinned peer addresses (`.64.0/18`), dynamic mapped addresses
/// (`.128.0/18` and `fd6c:6174:6368:1::/64`), per-network IPv6 overlay `/48`
/// prefixes, and finally longest-prefix matching accepted IPv4 subnet routes.
pub fn resolve_destination(
    dest: IpAddr,
    block: LocalBlock,
    pinned: &PinnedNames,
    mapping: &MappingTable,
    now_ms: u64,
    accepted_routes: &[RouteClaim],
    v6_prefixes: &[(String, [u8; 6])],
) -> Option<PacketTarget> {
    match dest {
        IpAddr::V4(v4) => {
            if block.pinned().contains(v4) {
                let (network_id, fqdn) = pinned.entry_of(v4)?;
                return Some(PacketTarget::PinnedPeer {
                    network_id: network_id.to_owned(),
                    fqdn: fqdn.to_owned(),
                });
            }
            if block.dynamic().contains(v4) {
                let (network_id, host) = mapping.lookup_scoped(v4, now_ms)?;
                return Some(PacketTarget::MappedHost { network_id, host });
            }
            if block.cidr().contains(v4) {
                // Other addresses inside the local /16 block (adapter self,
                // DNS, flow identities) are never routed to a peer network.
                return None;
            }
            best_subnet_route(v4, accepted_routes).map(|claim| PacketTarget::SubnetRoute {
                network_id: claim.network_id.clone(),
                cidr: claim.cidr,
            })
        }
        IpAddr::V6(v6) => {
            if mapping::is_host_mapping_v6(v6) {
                let (network_id, host) = mapping.lookup_v6_scoped(v6, now_ms)?;
                return Some(PacketTarget::MappedHost { network_id, host });
            }
            let prefix = &v6.octets()[..6];
            for (network_id, net_prefix) in v6_prefixes {
                if prefix == net_prefix {
                    return Some(PacketTarget::OverlayV6 {
                        network_id: network_id.clone(),
                    });
                }
            }
            None
        }
    }
}

fn best_subnet_route(dest: Ipv4Addr, accepted_routes: &[RouteClaim]) -> Option<&RouteClaim> {
    accepted_routes
        .iter()
        .filter(|claim| claim.cidr.contains(dest))
        .max_by_key(|claim| claim.cidr.prefix())
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::identity::{NetworkId, NodeId, NodeName};
    use latchet_proto::names::{network_prefix, node_ip6, NameEntry, NameTarget};
    use latchet_proto::netmap::{Network, Peer, RelayTicket, SelfNode};

    fn cidr(text: &str) -> Ipv4Cidr {
        Ipv4Cidr::parse(text).expect("valid cidr")
    }

    fn test_map(
        net_byte: u8,
        suffix: &str,
        self_name: &str,
        peers: &[&str],
        custom: &[&str],
    ) -> Netmap {
        let net_id = NetworkId::from_bytes([net_byte; 16]);
        let key = |b: u8| NodeId::from_bytes([b; 32]);
        let name = |s: &str| NodeName::parse(s).expect("valid name");
        let self_key = key(net_byte.wrapping_mul(10).wrapping_add(1));
        let peer_list = peers
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let k = key(net_byte.wrapping_mul(10).wrapping_add(i as u8 + 2));
                Peer {
                    key: k,
                    name: name(p),
                    ip6: node_ip6(&net_id, &k),
                    tags: Vec::new(),
                    online: true,
                    paused: false,
                    endpoints: Vec::new(),
                    home_relay: None,
                    services: Vec::new(),
                    allow_in: latchet_proto::policy::AllowList::empty(),
                    allow_out: latchet_proto::policy::AllowList::empty(),
                    lock: None,
                    offers: Default::default(),
                    shared: false,
                }
            })
            .collect();
        let names = (!custom.is_empty()).then(|| {
            custom
                .iter()
                .map(|c| NameEntry {
                    name: (*c).to_owned(),
                    targets: vec![NameTarget::Node { key: self_key }],
                })
                .collect()
        });
        Netmap {
            version: 1,
            network: Network {
                id: net_id,
                suffix: suffix.to_owned(),
            },
            self_node: SelfNode {
                key: self_key,
                name: name(self_name),
                ip6: node_ip6(&net_id, &self_key),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: peer_list,
            relays: Vec::new(),
            relay_ticket: RelayTicket::from_raw(b"{}", &[0; 64]),
            endpoints: Vec::new(),
            server_time: 0,
            server_key_next: None,
            lock_policy: None,
            names,
            multihop_offers: None,
        }
    }

    #[test]
    fn first_joined_network_wins_overlapping_subnet_routes() {
        let claims = vec![
            RouteClaim {
                network_id: "net-a".into(),
                network_label: "work".into(),
                route_name: "corp".into(),
                cidr: cidr("10.0.0.0/16"),
            },
            // Same-network more-specific route is allowed.
            RouteClaim {
                network_id: "net-a".into(),
                network_label: "work".into(),
                route_name: "corp-db".into(),
                cidr: cidr("10.0.1.0/24"),
            },
            // Overlapping route from later network is rejected.
            RouteClaim {
                network_id: "net-b".into(),
                network_label: "home".into(),
                route_name: "lan".into(),
                cidr: cidr("10.0.2.0/24"),
            },
            // Non-overlapping route from later network is accepted.
            RouteClaim {
                network_id: "net-b".into(),
                network_label: "home".into(),
                route_name: "iot".into(),
                cidr: cidr("192.168.10.0/24"),
            },
        ];

        let selection = select_routes(&claims);
        assert_eq!(selection.accepted.len(), 3);
        assert_eq!(selection.conflicts.len(), 1);
        assert_eq!(selection.conflicts[0].network_id, "net-b");
        assert_eq!(selection.conflicts[0].winner_network_id, "net-a");
        assert_eq!(selection.conflicts[0].cidr, cidr("10.0.2.0/24"));
    }

    #[test]
    fn detect_name_conflicts_reports_short_and_custom_collisions() {
        let a = test_map(
            1,
            "work.internal",
            "laptop",
            &["db", "api"],
            &["app.example.com"],
        );
        let b = test_map(
            2,
            "home.internal",
            "laptop",
            &["db", "nas"],
            &["app.example.com"],
        );
        let conflicts = detect_name_conflicts(&[&a, &b]);
        assert!(conflicts
            .iter()
            .any(|c| c.name == "db" && c.kind == NameConflictKind::ShortName));
        assert!(conflicts
            .iter()
            .any(|c| c.name == "laptop" && c.kind == NameConflictKind::ShortName));
        assert!(conflicts
            .iter()
            .any(|c| c.name == "app.example.com" && c.kind == NameConflictKind::CustomDomain));
        assert!(!conflicts.iter().any(|c| c.name == "nas"));
    }

    #[test]
    fn resolve_destination_dispatches_pinned_mapped_v6_and_subnets() {
        let block = LocalBlock::candidates()[0];
        let mut pinned = PinnedNames::new(block, [1; 16]);
        pinned.sync_scoped([("net-a", "db.work.internal"), ("net-b", "db.home.internal")]);
        let mapping = MappingTable::new(block.dynamic(), 16, 60_000);
        let mapped_a = mapping.bind_in("net-a", "app.example.com", 0).unwrap();
        let mapped_b = mapping.bind_in("net-b", "app.example.com", 0).unwrap();
        let mapped_v6 = mapping.bind_v6_in("net-a", "app.example.com", 0).unwrap();

        let net_a_id = NetworkId::from_bytes([1; 16]);
        let net_b_id = NetworkId::from_bytes([2; 16]);
        let v6_a = node_ip6(&net_a_id, &NodeId::from_bytes([9; 32]));
        let v6_prefixes = vec![
            ("net-a".into(), network_prefix(&net_a_id)),
            ("net-b".into(), network_prefix(&net_b_id)),
        ];
        let routes = vec![RouteClaim {
            network_id: "net-b".into(),
            network_label: "home".into(),
            route_name: "lan".into(),
            cidr: cidr("192.168.50.0/24"),
        }];

        let peer_a = pinned.address_of_in("net-a", "db.work.internal").unwrap();
        assert_eq!(
            resolve_destination(
                IpAddr::V4(peer_a),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            Some(PacketTarget::PinnedPeer {
                network_id: "net-a".into(),
                fqdn: "db.work.internal".into(),
            })
        );
        assert_eq!(
            resolve_destination(
                IpAddr::V4(mapped_a),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            Some(PacketTarget::MappedHost {
                network_id: "net-a".into(),
                host: "app.example.com".into(),
            })
        );
        assert_eq!(
            resolve_destination(
                IpAddr::V4(mapped_b),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            Some(PacketTarget::MappedHost {
                network_id: "net-b".into(),
                host: "app.example.com".into(),
            })
        );
        assert_eq!(
            resolve_destination(
                IpAddr::V6(mapped_v6),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            Some(PacketTarget::MappedHost {
                network_id: "net-a".into(),
                host: "app.example.com".into(),
            })
        );
        assert_eq!(
            resolve_destination(
                IpAddr::V6(v6_a),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            Some(PacketTarget::OverlayV6 {
                network_id: "net-a".into(),
            })
        );
        assert_eq!(
            resolve_destination(
                IpAddr::V4(Ipv4Addr::new(192, 168, 50, 42)),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            Some(PacketTarget::SubnetRoute {
                network_id: "net-b".into(),
                cidr: cidr("192.168.50.0/24"),
            })
        );
        // Self/DNS addresses in the local block never dispatch to a peer network.
        assert_eq!(
            resolve_destination(
                IpAddr::V4(block.dns()),
                block,
                &pinned,
                &mapping,
                10,
                &routes,
                &v6_prefixes
            ),
            None
        );
    }
}
