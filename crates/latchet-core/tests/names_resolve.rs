//! How a dial target is resolved against a map that carries custom names.

use std::sync::Arc;

use latchet_core::node::Target;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::names::{NameEntry, NameTarget};
use latchet_proto::netmap::{Netmap, Network, Peer, RelayTicket, SelfNode};
use latchet_proto::policy::AllowList;

fn key(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn peer(byte: u8, name: &str) -> Peer {
    Peer {
        key: key(byte),
        name: NodeName::parse(name).expect("name"),
        ip6: latchet_proto::names::node_ip6(&NetworkId::from_bytes([7; 16]), &key(byte)),
        tags: Vec::new(),
        online: true,
        paused: false,
        endpoints: Vec::new(),
        home_relay: None,
        services: Vec::new(),
        allow_in: AllowList::empty(),
        allow_out: AllowList::empty(),
        lock: None,
        offers: Default::default(),
        shared: false,
    }
}

fn entry(name: &str, targets: &[u8]) -> NameEntry {
    NameEntry {
        name: name.to_owned(),
        targets: targets
            .iter()
            .map(|byte| NameTarget::Node { key: key(*byte) })
            .collect(),
    }
}

fn map() -> Netmap {
    Netmap {
        version: 1,
        network: Arc::new(Network {
            id: NetworkId::from_bytes([7; 16]),
            suffix: String::from("latchet.internal"),
        }),
        self_node: Arc::new(SelfNode {
            key: key(1),
            name: NodeName::parse("me").expect("name"),
            ip6: latchet_proto::names::node_ip6(&NetworkId::from_bytes([7; 16]), &key(1)),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
        }),
        peers: vec![Arc::new(peer(2, "web1")), Arc::new(peer(3, "web2"))],
        relays: Arc::new(Vec::new()),
        relay_ticket: Arc::new(RelayTicket::from_raw(b"{}", &[0; 64])),
        endpoints: Arc::new(Vec::new()),
        server_time: 0,
        server_key_next: None,
        lock_policy: None,
        names: Some(Arc::new(vec![
            entry("*.dev.example.com", &[2]),
            entry("api.example.com", &[2, 3]),
            entry("api.dev.example.com", &[3]),
            // The map never carries a custom name equal to a node name, but a
            // dial must still prefer the node if one did.
            entry("web1.latchet.internal", &[3]),
        ])),
        multihop_offers: None,
    }
}

#[test]
fn a_custom_name_resolves_to_every_visible_target_in_order() {
    let map = map();
    assert_eq!(
        Target::from("api.example.com").candidates(&map).unwrap(),
        vec![key(2), key(3)]
    );
    assert_eq!(
        Target::from("API.example.com.").candidates(&map).unwrap(),
        vec![key(2), key(3)]
    );
    assert_eq!(
        Target::from("api.example.com").resolve(&map).unwrap(),
        key(2)
    );
}

#[test]
fn an_exact_name_beats_a_wildcard_and_a_wildcard_covers_what_is_below() {
    let map = map();
    assert_eq!(
        Target::from("api.dev.example.com")
            .candidates(&map)
            .unwrap(),
        vec![key(3)]
    );
    assert_eq!(
        Target::from("x.y.dev.example.com")
            .candidates(&map)
            .unwrap(),
        vec![key(2)]
    );
    // The wildcard does not cover the name itself.
    let error = Target::from("dev.example.com")
        .candidates(&map)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidName);
}

#[test]
fn a_node_name_wins_over_a_custom_name() {
    let mut map = map();
    Arc::make_mut(map.names.as_mut().unwrap()).push(entry("*.internal", &[3]));
    assert_eq!(
        Target::from("WEB1.Latchet.internal.")
            .resolve(&map)
            .unwrap(),
        key(2)
    );
    assert_eq!(
        Target::from("ME.LATCHET.INTERNAL.").resolve(&map).unwrap(),
        key(1)
    );
    assert_eq!(
        Target::from("web1.latchet.internal")
            .candidates(&map)
            .unwrap(),
        vec![key(2)]
    );
    assert_eq!(Target::from("web2").candidates(&map).unwrap(), vec![key(3)]);
}

#[test]
fn an_unknown_name_is_not_visible_and_a_bad_one_is_invalid() {
    let map = map();
    assert_eq!(
        Target::from("www.example.com")
            .candidates(&map)
            .unwrap_err()
            .code,
        ErrorCode::InvalidName
    );
    assert_eq!(
        Target::from("nobody.latchet.internal")
            .candidates(&map)
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    // A map without names resolves custom names to nothing.
    let mut plain = map;
    plain.names = None;
    assert!(Target::from("api.example.com").candidates(&plain).is_err());
}

#[test]
fn a_delta_cannot_attach_an_ipv6_address_to_the_wrong_key() {
    use latchet_core::netmap_view::merge_delta;
    use latchet_proto::names::node_ip6;
    use latchet_proto::netmap::{NetmapDelta, NetmapError};

    let base = map();
    let network = base.network.id;
    let delta = |address| {
        let mut entry = peer(4, "web3");
        entry.ip6 = address;
        NetmapDelta {
            base: 1,
            version: 2,
            upsert: vec![entry],
            remove: Vec::new(),
        }
    };
    // The address derived for the key is accepted.
    let merged = merge_delta(&base, &delta(node_ip6(&network, &key(4)))).expect("valid address");
    assert_eq!(merged.peers.len(), 3);
    // Another key's address is refused, so the control plane cannot lend one.
    let forged = merge_delta(&base, &delta(node_ip6(&network, &key(2))));
    assert_eq!(forged.unwrap_err(), NetmapError::Ip6);
}

#[test]
fn short_services_require_exact_entries_and_never_shadow_nodes() {
    let mut m = map();
    m.names = Some(Arc::new(vec![
        entry("*.latchet.internal", &[2]),
        entry("db.latchet.internal", &[2, 3]),
        entry("me.latchet.internal", &[3]),
        entry("web1.latchet.internal", &[3]),
    ]));
    for name in ["db", "db.latchet.internal"] {
        assert_eq!(
            Target::from(name).candidates(&m).unwrap(),
            vec![key(2), key(3)]
        );
    }
    assert_eq!(Target::from("web1").resolve(&m).unwrap(), key(2));
    assert_eq!(Target::from("me").resolve(&m).unwrap(), key(1));
    assert!(Target::from("absent").resolve(&m).is_err());
}
