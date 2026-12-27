//! What this host reads from a network map to set up its routes.

use std::net::Ipv4Addr;

use latchet_proto::ip::Ipv4Cidr;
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
    map.relays
        .iter()
        .flat_map(|relay| relay.udp.iter().chain(relay.tcp.iter()))
        .filter_map(|address| address.ipv4())
        .collect()
}

/// The public endpoint addresses of the peers, which the daemon may reach
/// directly through the default route.
///
/// Private, shared and link-local addresses are left out: they are reached
/// through a more specific route (the LAN, another VPN) or not at all.
pub fn peer_endpoints(map: &Netmap) -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> = map
        .peers
        .iter()
        .flat_map(|peer| peer.endpoints.iter())
        .filter_map(|endpoint| endpoint.addr.ipv4())
        .filter(|address| is_public(*address))
        .collect();
    found.sort_unstable();
    found.dedup();
    found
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

fn is_public(address: Ipv4Addr) -> bool {
    let shared = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || shared.contains(address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_peer_endpoints_are_transport_addresses() {
        assert!(is_public(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(!is_public(Ipv4Addr::new(192, 168, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(100, 100, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(169, 254, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(10, 0, 0, 1)));
    }
}
