//! What this host reads from a network map to set up its routes.

use std::net::Ipv4Addr;

use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteTarget;

/// The IP and CIDR targets of the routes this node may use, without the exit
/// route: the block must stay clear of them, and only they become kernel
/// routes.
pub fn route_targets(map: &Netmap) -> Vec<(Ipv4Addr, u8)> {
    map.self_node
        .routes_out
        .as_deref()
        .map(crate::mapping::ipv4_route_targets)
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, prefix)| *prefix != 0)
        .collect()
}

/// The addresses of the relays in a map.
pub fn relay_addresses(map: &Netmap) -> Vec<Ipv4Addr> {
    // Most relays have one address for both, and callers take only so many.
    let mut seen = std::collections::HashSet::new();
    map.relays
        .iter()
        .flat_map(|relay| relay.udp.iter().chain(relay.tcp.iter()))
        .filter_map(|address| address.ipv4())
        .filter(|address| seen.insert(*address))
        .collect()
}

/// True when a route this node may use offers to carry everything.
pub fn offers_exit(map: &Netmap) -> bool {
    map.self_node
        .routes_out
        .as_deref()
        .unwrap_or_default()
        .iter()
        .flat_map(|route| route.targets.iter())
        .any(|target| matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
}
