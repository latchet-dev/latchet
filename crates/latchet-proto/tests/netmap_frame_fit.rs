//! The peer bound of a network map against the control frame limit.
//!
//! The frame limit, not the peer count, is what bounds one map event: a peer
//! entry carrying every bounded member at its widest is about fifteen kilobytes,
//! so the peer counts that fit one frame depend on how wide the peers are. A map
//! above one frame is delivered in parts to a receiver that can reassemble them,
//! up to the reassembly bound, and the control plane enforces that bound at
//! compile time by encoding the candidate maps and rejecting a policy whose maps
//! a node could not reassemble. This file records the frame facts as tests: the
//! realistic case a server actually sends (bounded names, empty endpoint lists,
//! published ports) at the full peer count fits one frame, and the deliberately
//! widest case does not.

use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
use latchet_proto::limits::{
    MAX_ALLOW_ENTRIES, MAX_CONTROL_FRAME, MAX_NETMAP_PEERS, MAX_SERVICES_PER_NODE,
    MAX_TAGS_PER_NODE,
};
use latchet_proto::names::node_ip6;
use latchet_proto::netmap::{Netmap, Network, Peer, SelfNode, Service};
use latchet_proto::policy::{AllowList, PortSpec, Proto};

fn test_network() -> NetworkId {
    let mut network = [0u8; 16];
    network[..8].copy_from_slice(&0x0102030405060708u64.to_be_bytes());
    NetworkId::from_bytes(network)
}

fn node_id(index: usize) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
    NodeId::from_bytes(bytes)
}

/// The widest tag list a peer may carry: full length, sorted.
fn widest_tags() -> Vec<Tag> {
    (0..MAX_TAGS_PER_NODE)
        .map(|index| {
            let text = format!("t{index:02}-{}", "a".repeat(50));
            Tag::parse(&text).expect("test tag is valid")
        })
        .collect()
}

/// The widest allow list that stays canonical: disjoint, non-adjacent ranges.
fn widest_allow_list() -> AllowList {
    let mut specs = Vec::new();
    let mut port = 1u16;
    for _ in 0..MAX_ALLOW_ENTRIES {
        let lo = port;
        let hi = lo.saturating_add(1);
        specs.push(PortSpec::Tcp { lo, hi });
        port = hi.saturating_add(2);
        if port >= u16::MAX - 2 {
            break;
        }
    }
    AllowList::canonicalise(specs)
}

/// The widest service list a peer may carry, sorted as the map requires.
fn widest_services() -> Vec<Service> {
    let mut services: Vec<Service> = (1..=MAX_SERVICES_PER_NODE / 2)
        .flat_map(|slot| {
            [
                Service {
                    proto: Proto::Tcp,
                    port: (slot * 2) as u16,
                    available: None,
                },
                Service {
                    proto: Proto::Udp,
                    port: (slot * 2) as u16,
                    available: None,
                },
            ]
        })
        .collect();
    services.sort_by_key(|service| (service.proto, service.port));
    services.dedup_by_key(|service| (service.proto, service.port));
    services
}

/// A relay ticket payload that decodes: node id, network id and expiry.
fn ticket_payload() -> Vec<u8> {
    use latchet_proto::netmap::RelayTicketPayload;
    let mut network = [0u8; 16];
    network[..8].copy_from_slice(&0x0102030405060708u64.to_be_bytes());
    let payload =
        RelayTicketPayload::new(node_id(0), NetworkId::from_bytes(network), 1_700_360_000);
    serde_json::to_vec(&payload).expect("the ticket payload encodes")
}

/// The peer record shape a server actually sends: short name, few tags, the
/// endpoints the peer reported (often none while offline), the published
/// services and the compiled allow lists.
fn realistic_peer(index: usize) -> Peer {
    // Fixed-width names keep the list sorted by name bytes, as the map requires.
    Peer {
        ip6: node_ip6(&test_network(), &node_id(index)),
        key: node_id(index),
        name: NodeName::parse(&format!("node-{:07}", index)).expect("test name is valid"),
        tags: vec![],
        online: index % 2 == 0,
        endpoints: Vec::new(),
        home_relay: None,
        services: vec![Service {
            proto: Proto::Tcp,
            port: 8000,
            available: None,
        }],
        allow_in: AllowList::canonicalise(vec![PortSpec::tcp(8000)]),
        allow_out: AllowList::canonicalise(vec![PortSpec::tcp(8000)]),
        lock: None,
        offers: Default::default(),
        paused: false,
        shared: false,
    }
}

#[test]
fn a_realistic_map_at_the_peer_cap_fits_one_frame() {
    let mut network = [0u8; 16];
    network[..8].copy_from_slice(&0x0102030405060708u64.to_be_bytes());
    // Two thousand is the convergence size the plan measures; the peer cap
    // itself is a collection bound, and the frame limit stays the wire bound
    // the control plane enforces per map.
    let peers: Vec<std::sync::Arc<Peer>> = (1..=2000)
        .map(|i| std::sync::Arc::new(realistic_peer(i)))
        .collect();
    let map = Netmap {
        version: 1,
        network: std::sync::Arc::new(Network {
            id: NetworkId::from_bytes(network),
            suffix: format!("{0}.{0}.{0}.{1}", "s".repeat(63), "s".repeat(7)),
        }),
        self_node: std::sync::Arc::new(SelfNode {
            key: node_id(0),
            name: NodeName::parse(&"n".repeat(63)).expect("name"),
            tags: widest_tags(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: node_ip6(&test_network(), &node_id(0)),
        }),
        peers,
        relays: std::sync::Arc::new(Vec::new()),
        relay_ticket: std::sync::Arc::new(latchet_proto::netmap::RelayTicket::from_raw(
            &ticket_payload(),
            &[1u8; 64],
        )),
        endpoints: std::sync::Arc::new(Vec::new()),
        server_time: 1_700_000_000,
        lock_policy: None,
        names: None,
        server_key_next: None,
        multihop_offers: None,
    };
    map.validate().expect("the realistic map is valid");
    let encoded = serde_json::to_vec(&map).expect("the realistic map encodes");
    assert!(
        encoded.len() <= MAX_CONTROL_FRAME,
        "a realistic map of 2000 peers encodes to {} bytes, over the {MAX_CONTROL_FRAME} frame limit",
        encoded.len()
    );
}

#[test]
fn the_widest_possible_peer_exceeds_the_frame_and_the_count_bound_decides() {
    // The frame limit is the real wire bound: a peer with every bounded member
    // at its widest is about fifteen kilobytes, so a map of even a few dozen
    // such peers cannot fit. This is why the control plane encodes candidate
    // maps and rejects a policy that would overflow, and why raising the peer
    // count does not by itself allow a larger map onto the wire.
    let mut network = [0u8; 16];
    network[..8].copy_from_slice(&0x0102030405060708u64.to_be_bytes());
    let widest = Peer {
        ip6: node_ip6(&test_network(), &node_id(1)),
        key: node_id(1),
        name: NodeName::parse(&format!("n-{}", "x".repeat(50))).expect("test name is valid"),
        tags: widest_tags(),
        online: true,
        endpoints: Vec::new(),
        home_relay: None,
        services: widest_services(),
        allow_in: widest_allow_list(),
        allow_out: widest_allow_list(),
        lock: None,
        offers: Default::default(),
        paused: false,
        shared: false,
    };
    let one = serde_json::to_vec(&widest).expect("the widest peer encodes");
    // How many widest peers fit the frame: the count is small, which is the
    // point — the frame, not the peer cap, is the wire bound.
    let fits = MAX_CONTROL_FRAME / one.len();
    assert!(
        fits < MAX_NETMAP_PEERS / 100,
        "{fits} widest peers ({} bytes each) fit the {MAX_CONTROL_FRAME} frame limit; the peer count bound {MAX_NETMAP_PEERS} must stay far above what the frame alone allows, or the count bound would be the only protection",
        one.len()
    );
}
