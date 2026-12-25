// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

use super::*;
use latchet_proto::identity::NetworkId;
use std::io::Write;

#[test]
fn the_ticket_refresh_threshold_stops_deltas() {
    // The default lifetime is refreshed 1500 seconds in, which is exactly
    // when 1800 seconds are left: a delta may not be sent from then on.
    assert!(ticket_keeps_map_fresh(
        1_000,
        1_000 + 1_499,
        TICKET_LIFETIME_SECS
    ));
    assert!(!ticket_keeps_map_fresh(
        1_000,
        1_000 + 1_500,
        TICKET_LIFETIME_SECS
    ));
    // A shortened lifetime refreshes a third of the way in.
    assert!(ticket_keeps_map_fresh(0, 99, 300));
    assert!(!ticket_keeps_map_fresh(0, 100, 300));
}

#[test]
fn the_reassembly_error_says_what_to_reduce() {
    let error = netmap_too_large();
    assert_eq!(error.code, ErrorCode::NetmapTooLarge);
    assert!(error.hint.starts_with("Reduce"), "hint: {}", error.hint);
}

#[test]
fn a_payload_above_the_reassembly_bound_is_split_into_at_most_48_parts() {
    assert_eq!(part_count(1), 1);
    assert_eq!(
        part_count(latchet_proto::limits::MAX_NETMAP_PART_PAYLOAD),
        1
    );
    assert_eq!(
        part_count(latchet_proto::limits::MAX_NETMAP_PART_PAYLOAD + 1),
        2
    );
    assert_eq!(part_count(MAX_NETMAP_REASSEMBLY), 48);
    assert!(part_count(MAX_NETMAP_REASSEMBLY) <= MAX_NETMAP_PARTS);
}

#[test]
fn a_map_above_one_frame_is_split_into_parts() {
    let payload = vec![0u8; latchet_proto::limits::MAX_CONTROL_FRAME + 1];
    let push = frame_push(7, NetmapKind::Full, payload.clone()).expect("parts");
    assert_eq!(push.frames.len(), 2);
    assert_eq!(push.bytes, payload.len());
    assert!(push
        .frames
        .iter()
        .all(|frame| frame.len() <= latchet_proto::limits::MAX_CONTROL_FRAME + 4));
    // The bounded writer refuses to grow past the reassembly limit, which is
    // what turns a chain wider than the map into a whole-map fallback.
    let mut writer = BoundedBuffer::new(8);
    assert!(writer.write_all(&[0u8; 8]).is_ok());
    assert!(!writer.overflowed());
    assert!(writer.write_all(&[0u8]).is_err());
    assert!(writer.overflowed());
}

#[test]
fn a_4500_peer_map_is_sharded_for_a_capable_receiver() {
    let self_key = [7u8; 32];
    let network = NetworkId::from_slice(&[7u8; 16]).unwrap();
    let mut peers = Vec::new();
    for index in 0..4500u32 {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&index.to_be_bytes());
        peers.push(Peer {
            ip6: latchet_proto::names::node_ip6(&network, &NodeId::from_slice(&bytes).unwrap()),
            key: NodeId::from_slice(&bytes).unwrap(),
            name: NodeName::parse(&format!("peer-{index:05}")).unwrap(),
            tags: vec![
                Tag::parse("service").unwrap(),
                Tag::parse("monitoring").unwrap(),
            ],
            online: true,
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            allow_in: latchet_proto::policy::AllowList::empty(),
            allow_out: latchet_proto::policy::AllowList::empty(),
            lock: None,
            offers: Default::default(),
            paused: false,
            shared: false,
        });
    }
    let ticket_payload = latchet_proto::netmap::RelayTicketPayload::new(
        NodeId::from_slice(&self_key).unwrap(),
        network,
        1_760_003_600,
    );
    let map = Netmap {
        version: 1,
        network: Network {
            id: network,
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: NodeId::from_slice(&self_key).unwrap(),
            name: NodeName::parse("node-a").unwrap(),
            tags: vec![],
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&network, &NodeId::from_slice(&self_key).unwrap()),
        },
        peers,
        relays: vec![],
        relay_ticket: latchet_proto::netmap::RelayTicket::from_raw(
            &serde_json::to_vec(&ticket_payload).unwrap(),
            &[0u8; 64],
        ),
        endpoints: vec![],
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    };
    // The map is inside the 32 MiB reassembly bound but above one frame.
    let payload = encode_map_event(&map).expect("a 4500 peer map is reassemblable");
    assert!(
        payload.len() > latchet_proto::limits::MAX_CONTROL_FRAME,
        "the fixture map must be larger than one frame: {}",
        payload.len()
    );
    // The receiver gets it in parts that concatenate back to the event.
    let sharded = frame_push(1, NetmapKind::Full, payload.clone()).expect("parts");
    assert!(sharded.frames.len() > 1);
    assert_eq!(part_count(payload.len()), sharded.frames.len());
    let mut reassembled = Vec::new();
    for frame in &sharded.frames {
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        decoder.push(frame).expect("frame");
        let bytes = decoder.next_frame().expect("decode").expect("a frame");
        match PushEvent::decode(&bytes).expect("push event") {
            PushEvent::Part(part) => {
                reassembled.extend_from_slice(&part.bytes().expect("part payload"));
            }
            other => panic!("expected a part, got {other:?}"),
        }
    }
    assert_eq!(reassembled, payload);
}

#[test]
fn a_reused_frame_buffer_carries_only_its_own_map() {
    // A large frame goes back to the pool after it is written; the next frame
    // built in that memory must be exactly its own bytes, never a tail of the
    // earlier map, whatever their sizes.
    let large = vec![b'a'; 600 * 1024];
    let first = frame_push(1, NetmapKind::Full, large).expect("frame");
    recycle(first.frames);
    let smaller = vec![b'b'; 300 * 1024];
    let second = frame_push(2, NetmapKind::Full, smaller.clone()).expect("frame");
    assert_eq!(second.frames.len(), 1);
    assert_eq!(
        second.frames[0],
        encode_frame(&smaller).expect("reference frame")
    );
}

#[test]
fn multihop_offers_require_capability_and_ticket_claim() {
    use latchet_proto::identity::{NetworkId, NodeId, NodeName};
    use latchet_proto::ip::EndpointAddr;
    use latchet_proto::netmap::{MultihopOffer, RelayTicketPayload};
    use latchet_proto::policy::AllowList;
    use latchet_proto::relay::relay_wire_id;

    let network = NetworkId::from_slice(&[0x19; 16]).unwrap();
    let policy_doc = latchet_proto::policy::PolicyDocument::parse_json(
        br#"{"rules":[],"tests":[],"endpoints":[],"routes":[]}"#,
    )
    .unwrap();
    let compiled = latchet_policy::compile(&policy_doc, &[], 1_760_000_000).unwrap();
    let r1 = Relay {
        id: RelayId::parse("r1").unwrap(),
        key: NodeId::from_bytes([0x11; 32]),
        udp: vec![EndpointAddr::parse("198.51.100.1:7301").unwrap()],
        tcp: vec![],
        region: "us".to_owned(),
        shared: false,
    };
    let r2 = Relay {
        id: RelayId::parse("r2").unwrap(),
        key: NodeId::from_bytes([0x22; 32]),
        udp: vec![EndpointAddr::parse("198.51.100.2:7301").unwrap()],
        tcp: vec![],
        region: "eu".to_owned(),
        shared: false,
    };
    let relays = [r1.clone(), r2.clone()];
    let offer = MultihopOffer {
        entry: relay_wire_id(r1.key),
        exit: relay_wire_id(r2.key),
        predicted_ms: 25,
        share: 1000,
    };
    let ghost = MultihopOffer {
        entry: [0x99; 8],
        exit: relay_wire_id(r2.key),
        predicted_ms: 10,
        share: 1000,
    };
    let name_a = NodeName::parse("alpha").unwrap();
    let key_a = NodeId::from_bytes([0xa1; 32]);
    let no_offers = Offers::default();
    let rec_a = NodeRecord {
        id: key_a,
        name: &name_a,
        tags: &[],
        expires_at: None,
        endpoints: &[],
        home_relay: None,
        services: &[],
        online: true,
        paused: false,
        offers: &no_offers,
    };
    let name_b = NodeName::parse("beta").unwrap();
    let key_b = NodeId::from_bytes([0xb2; 32]);
    let rec_b = NodeRecord {
        id: key_b,
        name: &name_b,
        ..rec_a
    };
    let nodes = [rec_a, rec_b];
    let index = HashMap::from([(key_a, 0usize), (key_b, 1usize)]);
    let net = Network {
        id: network,
        suffix: "latchet.internal".to_owned(),
    };
    let offers = [ghost, offer];
    let ctx = NetmapContext::new(
        &nodes,
        &index,
        MapInputs {
            relays: &relays,
            network: &net,
            compiled: &compiled,
            version: 10,
            now: 1_760_000_000,
            lock: None,
            names: &[],
        },
    )
    .with_multihop_offers(&offers);

    let make_ticket = |node: NodeId, mh: bool| {
        let mut payload = RelayTicketPayload::new(node, network, 1_760_003_600);
        if mh {
            payload.mh = Some(true);
        }
        RelayTicket::from_raw(&serde_json::to_vec(&payload).unwrap(), &[0u8; 64])
    };

    // A receiver with an mh: true ticket sees only valid offers.
    let map_yes = ctx
        .build(
            key_a,
            MapCredentials {
                relay_ticket: make_ticket(key_a, true),
                server_key_next: None,
                route_standby: false,
            },
        )
        .unwrap();
    assert_eq!(map_yes.multihop_offers.as_deref(), Some(&[offer][..]));

    // A receiver without mh: true on its ticket receives no offers.
    let map_no_mh = ctx
        .build(
            key_a,
            MapCredentials {
                relay_ticket: make_ticket(key_a, false),
                server_key_next: None,
                route_standby: false,
            },
        )
        .unwrap();
    assert_eq!(map_no_mh.multihop_offers, None);

    let _ = AllowList::empty();
}

#[test]
fn peer_paused_reaches_every_receiver_of_a_shared_class() {
    use latchet_proto::identity::{NetworkId, NodeId, NodeName};
    use latchet_proto::netmap::RelayTicketPayload;

    let network = NetworkId::from_slice(&[0x21; 16]).unwrap();
    let policy_doc = latchet_proto::policy::PolicyDocument::parse_json(
        br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[],"routes":[]}"#,
    )
    .unwrap();
    let name_paused = NodeName::parse("phone").unwrap();
    let key_paused = NodeId::from_bytes([0x01; 32]);
    let name_cap = NodeName::parse("cap").unwrap();
    let key_cap = NodeId::from_bytes([0x02; 32]);
    let name_other = NodeName::parse("other").unwrap();
    let key_other = NodeId::from_bytes([0x03; 32]);
    let policy_nodes = [
        latchet_policy::NodeInfo::new(key_paused, name_paused.clone(), Vec::new()),
        latchet_policy::NodeInfo::new(key_cap, name_cap.clone(), Vec::new()),
        latchet_policy::NodeInfo::new(key_other, name_other.clone(), Vec::new()),
    ];
    let compiled = latchet_policy::compile(&policy_doc, &policy_nodes, 1_760_000_000).unwrap();
    let no_offers = Offers::default();
    let nodes = [
        NodeRecord {
            id: key_paused,
            name: &name_paused,
            tags: &[],
            expires_at: None,
            endpoints: &[],
            home_relay: None,
            services: &[],
            online: false,
            paused: true,
            offers: &no_offers,
        },
        NodeRecord {
            id: key_cap,
            name: &name_cap,
            tags: &[],
            expires_at: None,
            endpoints: &[],
            home_relay: None,
            services: &[],
            online: true,
            paused: false,
            offers: &no_offers,
        },
        NodeRecord {
            id: key_other,
            name: &name_other,
            tags: &[],
            expires_at: None,
            endpoints: &[],
            home_relay: None,
            services: &[],
            online: true,
            paused: false,
            offers: &no_offers,
        },
    ];
    let index = HashMap::from([(key_paused, 0usize), (key_cap, 1usize), (key_other, 2usize)]);
    let net = Network {
        id: network,
        suffix: "latchet.internal".to_owned(),
    };
    let ctx = NetmapContext::new(
        &nodes,
        &index,
        MapInputs {
            relays: &[],
            network: &net,
            compiled: &compiled,
            version: 1,
            now: 1_760_000_000,
            lock: None,
            names: &[],
        },
    );
    let ticket_for = |node: NodeId| {
        let payload = RelayTicketPayload::new(node, network, 1_760_003_600);
        RelayTicket::from_raw(&serde_json::to_vec(&payload).unwrap(), &[0u8; 64])
    };
    let decode_push = |push: NetmapPush| -> Netmap {
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        for frame in push.frames {
            decoder.push(&frame).unwrap();
        }
        let bytes = decoder.next_frame().unwrap().unwrap();
        match PushEvent::decode(&bytes).unwrap() {
            PushEvent::Netmap(map) => *map,
            other => panic!("expected netmap, got {other:?}"),
        }
    };
    let shared = SharedPeers::new();
    let cap_map = decode_push(
        ctx.push_full_shared(
            &shared,
            key_cap,
            MapCredentials {
                relay_ticket: ticket_for(key_cap),
                server_key_next: None,
                route_standby: false,
            },
        )
        .unwrap(),
    );
    assert!(
        cap_map
            .peers
            .iter()
            .find(|p| p.key == key_paused)
            .unwrap()
            .paused
    );

    let other_map = decode_push(
        ctx.push_full_shared(
            &shared,
            key_other,
            MapCredentials {
                relay_ticket: ticket_for(key_other),
                server_key_next: None,
                route_standby: false,
            },
        )
        .unwrap(),
    );
    assert!(
        other_map
            .peers
            .iter()
            .find(|p| p.key == key_paused)
            .unwrap()
            .paused
    );
}

/// Two networks, built the way the hosted service builds them.
mod sharing {
    use super::*;
    use std::cell::Cell;

    use latchet_policy::{compile, NodeInfo};
    use latchet_proto::limits::{MAX_NETMAP_PEERS, MAX_SHARED_PEERS, MAX_SHARED_RELAYS};
    use latchet_proto::netmap::RelayTicketPayload;
    use latchet_proto::policy::{AllowList, PolicyDocument};

    use super::super::foreign::{added_relays, viewer_home_relay};

    const NOW: u64 = 1_760_000_000;

    #[derive(Clone)]
    struct Node {
        id: NodeId,
        name: NodeName,
        tags: Vec<Tag>,
        endpoints: Vec<Endpoint>,
        home_relay: Option<RelayId>,
        services: Vec<Service>,
        offers: Offers,
    }

    impl NodeSource for Node {
        fn netmap_node(&self) -> NodeRecord<'_> {
            NodeRecord {
                id: self.id,
                name: &self.name,
                tags: &self.tags,
                expires_at: None,
                endpoints: &self.endpoints,
                home_relay: self.home_relay.as_ref(),
                services: &self.services,
                online: true,
                paused: false,
                offers: &self.offers,
            }
        }
    }

    /// A row of a node table: a member or a node shared into the network.
    #[derive(Clone)]
    enum Row {
        Own(Node),
        Foreign(ForeignNode),
    }

    impl NodeSource for Row {
        fn netmap_node(&self) -> NodeRecord<'_> {
            match self {
                Row::Own(node) => node.netmap_node(),
                Row::Foreign(node) => node.netmap_node(),
            }
        }
    }

    fn id(seed: u32) -> NodeId {
        let mut bytes = [0x5a; 32];
        bytes[..4].copy_from_slice(&seed.to_be_bytes());
        NodeId::from_slice(&bytes).unwrap()
    }

    fn name(text: &str) -> NodeName {
        NodeName::parse(text).unwrap()
    }

    fn relay(text: &str, key: u8) -> Relay {
        serde_json::from_value(serde_json::json!({
            "id": text,
            "key": id(u32::from(key) + 5_000_000),
            "udp": ["198.51.100.1:7301"],
            "tcp": [],
            "region": "eu",
        }))
        .unwrap()
    }

    fn node(seed: u32, text: &str, home: Option<&str>) -> Node {
        Node {
            id: id(seed),
            name: name(text),
            tags: vec![Tag::parse("svc").unwrap()],
            endpoints: serde_json::from_value(serde_json::json!([
                {"addr": format!("203.0.113.{}:41641", seed % 250 + 1), "kind": "reflexive"}
            ]))
            .unwrap(),
            home_relay: home.map(|text| RelayId::parse(text).unwrap()),
            services: serde_json::from_value(serde_json::json!([
                {"port": 22, "proto": "tcp", "available": true},
                {"port": 5432, "proto": "tcp", "available": true},
            ]))
            .unwrap(),
            offers: Offers::default(),
        }
    }

    fn ports(range: &str) -> AllowList {
        serde_json::from_value(serde_json::json!([format!("tcp:{range}")])).unwrap()
    }

    struct Side {
        network: Network,
        relays: Vec<Relay>,
        rows: Vec<Row>,
        index: HashMap<NodeId, usize>,
        compiled: latchet_policy::CompiledPolicy,
        version: u64,
    }

    impl Side {
        fn new(
            seed: u8,
            suffix: &str,
            relays: Vec<Relay>,
            rows: Vec<Row>,
            scope: &AllowList,
            rules: serde_json::Value,
        ) -> Self {
            let mut infos = Vec::new();
            for row in &rows {
                match row {
                    Row::Own(node) => {
                        infos.push(NodeInfo::new(node.id, node.name.clone(), node.tags.clone()))
                    }
                    Row::Foreign(node) => {
                        let record = node.netmap_node();
                        infos.push(NodeInfo::foreign(
                            record.id,
                            record.name.clone(),
                            scope.clone(),
                        ));
                    }
                }
            }
            let policy: PolicyDocument = serde_json::from_value(serde_json::json!({
                "rules": rules, "tests": [], "endpoints": [], "routes": []
            }))
            .unwrap();
            let compiled = compile(&policy, &infos, NOW).unwrap();
            Self {
                network: Network {
                    id: NetworkId::from_slice(&[seed; 16]).unwrap(),
                    suffix: suffix.to_owned(),
                },
                relays,
                index: rows
                    .iter()
                    .enumerate()
                    .map(|(position, row)| (row.netmap_node().id, position))
                    .collect(),
                rows,
                compiled,
                version: 10,
            }
        }

        fn context(&self) -> NetmapContext<'_, Row> {
            NetmapContext::new(
                &self.rows,
                &self.index,
                MapInputs {
                    relays: &self.relays,
                    network: &self.network,
                    compiled: &self.compiled,
                    version: self.version,
                    now: NOW,
                    lock: None,
                    names: &[],
                },
            )
        }

        fn credentials(&self, node: NodeId, shared_into: &[NetworkId]) -> MapCredentials {
            let mut payload = RelayTicketPayload::new(node, self.network.id, NOW + 3600);
            if !shared_into.is_empty() {
                payload = payload.shared_into(shared_into.to_vec());
            }
            MapCredentials {
                relay_ticket: RelayTicket::from_raw(
                    &serde_json::to_vec(&payload).unwrap(),
                    &[0u8; 64],
                ),
                server_key_next: None,
                route_standby: false,
            }
        }
    }

    fn payload(push: &NetmapPush) -> Vec<u8> {
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        for frame in &push.frames {
            decoder.push(frame).unwrap();
        }
        decoder.next_frame().unwrap().unwrap()
    }

    fn decode(push: &NetmapPush) -> Netmap {
        match PushEvent::decode(&payload(push)).unwrap() {
            PushEvent::Netmap(map) => {
                map.validate().unwrap();
                *map
            }
            other => panic!("expected a map, got {other:?}"),
        }
    }

    const S: u32 = 1;
    const R: u32 = 100;

    /// `db` of network X (relays `ra`), shared with network Y (relays `rb`).
    fn two_networks() -> (Side, Side) {
        let scope = ports("5432");
        let x_relays = vec![relay("ra", 1)];
        let y_relays = vec![relay("rb", 2)];
        let shared = node(S, "db", Some("ra"));
        let x = Side::new(
            1,
            "acme.latchet.net",
            x_relays.clone(),
            vec![
                Row::Own(shared.clone()),
                Row::Own(node(2, "web", Some("ra"))),
                // Takes the first name the foreign node would get.
                Row::Own(node(3, "app-lab", Some("ra"))),
            ],
            &scope,
            serde_json::json!([
                {"src": ["node:web"], "dst": ["node:db"], "ports": ["tcp:22"]}
            ]),
        );
        let receiver = ReceiverRelays {
            relays: &y_relays,
            dedicated: &|_| false,
            supports: &|_| true,
        };
        let mut shared_relays = x_relays;
        shared_relays.extend(added_relays(&shared_relays, &[receiver]));
        let foreign = ForeignNode::new(
            shared.netmap_node(),
            name("db-acme"),
            &scope,
            viewer_home_relay(shared.home_relay.as_ref(), &shared_relays, &y_relays),
        );
        let y = Side::new(
            2,
            "lab.latchet.net",
            y_relays,
            vec![
                Row::Own(node(R, "app", Some("rb"))),
                Row::Own(node(101, "idle", Some("rb"))),
                Row::Foreign(foreign),
            ],
            &scope,
            serde_json::json!([
                {"src": ["node:app"], "dst": ["shared:db-acme"], "ports": ["tcp:5432", "tcp:22"]}
            ]),
        );
        (x, y)
    }

    fn view(x: &Side, y: &Side) -> SharedView {
        SharedView::new(
            &SharedNode {
                network: &x.network.id,
                relays: &x.relays,
                home_relay: Some(&RelayId::parse("ra").unwrap()),
                own_peers: 2,
            },
            |name| x.rows.iter().any(|row| row.netmap_node().name == name),
            vec![ActiveShare {
                label: network_label(&y.network.suffix),
                relays: ReceiverRelays {
                    relays: &y.relays,
                    dedicated: &|_| false,
                    supports: &|_| true,
                },
                sources: y.context().shared_sources(id(S), |_| 0),
            }],
        )
    }

    #[test]
    fn both_sides_of_a_share_see_exactly_each_other() {
        let (x, y) = two_networks();
        let view = view(&x, &y);
        let state = ReceiverState {
            active: true,
            home_relay: Some(RelayId::parse("rb").unwrap()),
            left_out: BTreeSet::new(),
        };
        assert_eq!(view.receivers, std::slice::from_ref(&state));
        let own = x
            .context()
            .build(id(S), x.credentials(id(S), &[y.network.id]))
            .unwrap();
        let shared = push_with_shared(own, &view, x.version + 4).unwrap();
        assert_eq!(shared.receivers, [state]);
        let push = shared.push;
        assert_eq!(push.version, 14);
        let map = decode(&push);
        assert_eq!(map.version, 14);
        let names: Vec<(&str, bool)> = map
            .peers
            .iter()
            .map(|peer| (peer.name.as_str(), peer.shared))
            .collect();
        // `idle` has no rule, and `app-lab` was taken.
        assert_eq!(names, [("app-lab-2", true), ("web", false)]);
        let r = &map.peers[0];
        assert_eq!(r.key, id(R));
        assert_eq!(r.allow_in, ports("5432"));
        assert!(r.allow_out.is_empty() && r.services.is_empty() && r.tags.is_empty());
        assert_eq!(r.ip6, node_ip6(&x.network.id, &id(R)));
        assert_eq!(r.home_relay, Some(RelayId::parse("rb").unwrap()));
        let relays: Vec<(&str, bool)> = map
            .relays
            .iter()
            .map(|relay| (relay.id.as_str(), relay.shared))
            .collect();
        assert_eq!(relays, [("ra", false), ("rb", true)]);

        // What R gets has nothing a released node does not know.
        let push = y
            .context()
            .push_full(id(R), y.credentials(id(R), &[]))
            .unwrap();
        assert!(!String::from_utf8(payload(&push))
            .unwrap()
            .contains("shared"));
        let map = decode(&push);
        assert_eq!(map.peers.len(), 1);
        let s = &map.peers[0];
        assert_eq!((s.key, s.name.as_str()), (id(S), "db-acme"));
        assert_eq!(s.ip6, node_ip6(&y.network.id, &id(S)));
        assert_eq!(s.allow_out, ports("5432"));
        assert!(s.allow_in.is_empty() && s.tags.is_empty());
        let services: Vec<u16> = s.services.iter().map(|service| service.port).collect();
        assert_eq!(services, [5432], "a service outside the scope was listed");
        assert_eq!(s.offers, Offers::default());
        // R does not have S's home relay, but S has been given R's.
        assert_eq!(s.home_relay, Some(RelayId::parse("rb").unwrap()));

        // Nobody else in either network notices.
        let idle = y
            .context()
            .push_full(id(101), y.credentials(id(101), &[]))
            .unwrap();
        assert!(decode(&idle).peers.is_empty());
        let web = x
            .context()
            .push_full(id(2), x.credentials(id(2), &[]))
            .unwrap();
        assert_eq!(decode(&web).peers.len(), 1);
    }

    #[test]
    fn a_node_that_did_not_declare_gets_the_map_it_got_before() {
        let (x, _) = two_networks();
        let plain = x
            .context()
            .push_full(id(S), x.credentials(id(S), &[]))
            .unwrap();
        let own = x.context().build(id(S), x.credentials(id(S), &[])).unwrap();
        let empty = push_with_shared(own, &SharedView::default(), x.version)
            .unwrap()
            .push;
        assert_eq!(payload(&plain), payload(&empty));
        let text = String::from_utf8(payload(&plain)).unwrap();
        assert!(!text.contains("shared") && !text.contains("\"xn\""));
    }

    #[test]
    fn nodes_shared_with_each_other_are_one_entry() {
        let scope = ports("5432");
        let (x, y) = two_networks();
        // `app` of Y is shared into X as well, where `db` may reach it.
        let Row::Own(app) = &y.rows[0] else {
            unreachable!()
        };
        let mut rows = x.rows.clone();
        rows.push(Row::Foreign(ForeignNode::new(
            app.netmap_node(),
            name("app-of-lab"),
            &scope,
            None,
        )));
        let x = Side::new(
            1,
            "acme.latchet.net",
            x.relays.clone(),
            rows,
            &scope,
            serde_json::json!([
                {"src": ["node:db"], "dst": ["shared:app-of-lab"], "ports": ["tcp:5432"]}
            ]),
        );
        let view = view(&x, &y);
        let own = x
            .context()
            .build(id(S), x.credentials(id(S), &[y.network.id]))
            .unwrap();
        let map = decode(&push_with_shared(own, &view, 11).unwrap().push);
        assert_eq!(map.peers.len(), 1);
        let peer = &map.peers[0];
        assert_eq!(peer.name.as_str(), "app-of-lab");
        assert!(peer.shared);
        assert_eq!(peer.allow_in, ports("5432"));
        assert_eq!(peer.allow_out, ports("5432"));
    }

    #[test]
    fn foreign_names_carry_the_network_and_fit_a_label() {
        assert_eq!(network_label("acme.latchet.net"), "acme");
        assert_eq!(
            network_label("a-very-long-network-name.example"),
            "a-very-long-network"
        );
        let free = |_: &NodeName| false;
        assert_eq!(foreign_name(&name("db"), "acme", free).as_str(), "db-acme");
        let taken = |name: &NodeName| matches!(name.as_str(), "db-acme" | "db-acme-2");
        assert_eq!(
            foreign_name(&name("db"), "acme", taken).as_str(),
            "db-acme-3"
        );
        let long = name(&"a".repeat(63));
        let first = foreign_name(&long, "acme", free);
        assert_eq!(first.as_str().len(), 63);
        assert!(first.as_str().ends_with("a-acme"));
        let second = foreign_name(&long, "acme", |name| *name == first);
        assert_eq!(second.as_str().len(), 63);
        assert!(second.as_str().ends_with("a-acme-2"));
        // A cut must not leave two hyphens or a leading one behind.
        let cut = name(&format!("{}-{}", "a".repeat(57), "b".repeat(5)));
        let cut = foreign_name(&cut, "acme", free);
        assert_eq!(cut.as_str(), format!("{}-acme", "a".repeat(57)));
    }

    #[test]
    fn relays_are_matched_by_key() {
        let x = [relay("ra", 1), relay("rb", 2)];
        let y = [relay("eu", 2), relay("us", 1)];
        let home = |text: &str| RelayId::parse(text).unwrap();
        assert_eq!(
            viewer_home_relay(Some(&home("ra")), &x, &y),
            Some(home("us"))
        );
        // Without a home in common: the lowest id the viewer has in common.
        assert_eq!(viewer_home_relay(None, &x, &y), Some(home("eu")));
        assert_eq!(
            viewer_home_relay(Some(&home("ra")), &x, &[relay("z", 9)]),
            None
        );
    }

    fn sources(first: u32, count: u32) -> Vec<SharedSource> {
        (first..first + count)
            .map(|seed| SharedSource {
                id: id(seed),
                registered_at: u64::from(seed),
                name: name(&format!("n{seed}")),
                endpoints: Vec::new(),
                home_relay: None,
                online: true,
                paused: false,
                allow: ports("5432"),
            })
            .collect()
    }

    #[test]
    fn a_relay_is_added_only_where_none_is_in_common() {
        let own = [relay("ra", 1)];
        let network = NetworkId::from_slice(&[1; 16]).unwrap();
        let build = |lists: &[Vec<Relay>], dedicated: &dyn Fn(&Relay) -> bool| {
            let shares = lists
                .iter()
                .map(|relays| ActiveShare {
                    label: "lab",
                    relays: ReceiverRelays {
                        relays,
                        dedicated,
                        supports: &|_| true,
                    },
                    sources: sources(10, 1),
                })
                .collect();
            let node = SharedNode {
                network: &network,
                relays: &own,
                home_relay: None,
                own_peers: 0,
            };
            SharedView::new(&node, |_| false, shares)
                .relays
                .iter()
                .map(|relay| relay.id.as_str().to_owned())
                .collect::<Vec<_>>()
        };
        assert!(build(&[vec![relay("other", 1)]], &|_| false).is_empty());
        // The public one, even when the dedicated one sorts first.
        let mixed = vec![relay("a-own", 3), relay("z-public", 4)];
        assert_eq!(
            build(std::slice::from_ref(&mixed), &|relay| relay.id.as_str()
                == "a-own"),
            ["z-public"]
        );
        // One relay serves two networks that both have it.
        assert_eq!(build(&[mixed.clone(), mixed], &|_| false), ["a-own"]);
        // A different relay under an id the node already uses is of no use.
        assert!(build(&[vec![relay("ra", 9)]], &|_| false).is_empty());
        let many: Vec<Vec<Relay>> = (0..12)
            .map(|index| vec![relay(&format!("r{index:02}"), 20 + index)])
            .collect();
        assert_eq!(build(&many, &|_| false).len(), MAX_SHARED_RELAYS);
    }

    #[test]
    fn room_for_foreign_peers_is_divided_between_shares() {
        let network = NetworkId::from_slice(&[1; 16]).unwrap();
        let relays = [relay("ra", 1)];
        let build = |own_peers| {
            let share = |first, count| ActiveShare {
                label: "lab",
                relays: ReceiverRelays {
                    relays: &relays,
                    dedicated: &|_| false,
                    supports: &|_| true,
                },
                sources: sources(first, count),
            };
            SharedView::new(
                &SharedNode {
                    network: &network,
                    relays: &relays,
                    home_relay: None,
                    own_peers,
                },
                |_| false,
                vec![share(1_000, 3_000), share(9_000, 10)],
            )
        };
        let view = build(0);
        assert_eq!(view.peers.len(), MAX_SHARED_PEERS);
        assert_eq!(
            view.receivers[0].left_out.len(),
            3_010 - MAX_SHARED_PEERS,
            "each share lists its own nodes"
        );
        assert!(view.receivers[1].left_out.is_empty());
        // Building again keeps the same nodes.
        assert_eq!(build(0), view);
        let crowded = build(MAX_NETMAP_PEERS - 5);
        assert_eq!(crowded.peers.len(), 5);
        assert!(build(MAX_NETMAP_PEERS).peers.is_empty());
    }

    #[test]
    fn a_node_left_out_does_not_see_the_shared_node() {
        let (_, y) = two_networks();
        let left_out = LeftOut::from([(id(S), BTreeSet::from([id(R)]))]);
        let context = y.context().with_left_out(&left_out);
        let map = decode(
            &context
                .push_full_shared(&SharedPeers::new(), id(R), y.credentials(id(R), &[]))
                .unwrap(),
        );
        assert!(map.peers.is_empty());
    }

    #[test]
    fn a_node_that_loses_its_room_is_told_in_a_delta() {
        let (_, y) = two_networks();
        let rows: Vec<std::sync::Arc<Row>> =
            y.rows.iter().cloned().map(std::sync::Arc::new).collect();
        let context = |rows, version| {
            NetmapContext::new(
                rows,
                &y.index,
                MapInputs {
                    relays: &y.relays,
                    network: &y.network,
                    compiled: &y.compiled,
                    version,
                    now: NOW,
                    lock: None,
                    names: &[],
                },
            )
        };
        let step = SnapshotVersion {
            valid_second: None,
            policy_generation: 1,
            key_switch: None,
        };
        let left_out = LeftOut::from([(id(S), BTreeSet::from([id(R)]))]);
        let before = context(&rows, 10);
        let after = context(&rows, 11).with_left_out(&left_out);
        let quiet = change_between(Some((&before, step)), &context(&rows, 11), step, 0);
        assert_eq!(quiet.records(), 0);
        let change = change_between(Some((&before, step)), &after, step, 0);
        assert_eq!(change.records(), 1);
        let mut log = ChangeLog::new();
        // The first step on record never links to an earlier one.
        log.record(change_between(None, &before, step, 0));
        log.record(change);
        assert!(log.chain(10, 11).unwrap().touches(id(S)));
        // And back, when the room returns.
        let after = context(&rows, 12);
        let left = context(&rows, 11).with_left_out(&left_out);
        assert_eq!(
            change_between(Some((&left, step)), &after, step, 0).records(),
            1
        );
    }

    /// The view of a node with the relay `x`, shared with networks that have
    /// these relays and one node each.
    fn view_with(
        receivers: &[&[Relay]],
        supports: &dyn Fn(&Relay) -> bool,
        dedicated: &dyn Fn(&Relay) -> bool,
    ) -> SharedView {
        let shares = receivers
            .iter()
            .zip(0..)
            .map(|(relays, position)| ActiveShare {
                label: "lab",
                relays: ReceiverRelays {
                    relays,
                    dedicated,
                    supports,
                },
                sources: sources(10 + position, 1),
            })
            .collect();
        SharedView::new(
            &SharedNode {
                network: &NetworkId::from_slice(&[1; 16]).unwrap(),
                relays: &[relay("x", 1)],
                home_relay: Some(&RelayId::parse("x").unwrap()),
                own_peers: 0,
            },
            |_| false,
            shares,
        )
    }

    #[test]
    fn ending_one_share_changes_the_state_of_another() {
        let first = [relay("b", 3)];
        let second = [relay("a", 2), relay("b", 3)];
        let home = |view: &SharedView, position: usize| {
            let state = &view.receivers[position];
            assert!(state.active);
            state.home_relay.clone().unwrap()
        };
        let both = view_with(&[&first, &second], &|_| true, &|_| false);
        assert_eq!(home(&both, 1).as_str(), "b");
        // Without the first share its relay goes, and the second network has
        // to hear of the relay that replaces it.
        let rest = view_with(&[&second], &|_| true, &|_| false);
        assert_eq!(home(&rest, 0).as_str(), "a");
    }

    #[test]
    fn only_a_relay_that_supports_sharing_is_added() {
        let mixed = [relay("a-old", 2), relay("b-new", 3)];
        let old = [relay("c-old", 4)];
        let supports = |relay: &Relay| !relay.id.as_str().ends_with("-old");
        // Support comes before the preference for a public relay.
        let dedicated = |relay: &Relay| relay.id.as_str() == "b-new";
        let view = view_with(&[&old, &mixed], &supports, &dedicated);
        let added: Vec<&str> = view.relays.iter().map(|relay| relay.id.as_str()).collect();
        assert_eq!(added, ["b-new"]);
        // The share without a usable relay is inactive, the other one is not.
        assert_eq!(view.receivers[0], ReceiverState::default());
        assert!(view.receivers[1].active);
        assert_eq!(view.peers.len(), 1);
        assert_eq!(view.peers[0].key, id(11));
        // A relay of the node's own network that refuses its ticket stops all.
        let view = view_with(&[&mixed], &|relay| relay.id.as_str() != "x", &|_| false);
        assert!(!view.receivers[0].active && view.peers.is_empty());
    }

    #[test]
    fn a_locked_network_keeps_its_map_without_the_shares() {
        let (x, y) = two_networks();
        let view = view(&x, &y);
        let policy = latchet_proto::b64::encode(b"policy");
        let mut inputs = x.context().inputs;
        inputs.lock = Some(LockMaterial {
            network_key: id(9),
            signed_policy: &policy,
            members: &[],
            revoked_grants: &[],
            revoked_nodes: &[],
        });
        let context = NetmapContext::new(&x.rows, &x.index, inputs);
        let own = context.build(id(S), x.credentials(id(S), &[])).unwrap();
        let shared = push_with_shared(own, &view, 11).unwrap();
        assert_eq!(shared.receivers, [ReceiverState::default()]);
        let map = decode(&shared.push);
        assert_eq!((map.version, map.peers.len()), (11, 1));
        assert_eq!(map.relays, x.relays);
    }

    #[test]
    fn peers_the_caller_added_stay_and_what_does_not_fit_is_reported() {
        let (x, y) = two_networks();
        let mut view = view(&x, &y);
        let mut own = x
            .context()
            .build(id(S), x.credentials(id(S), &[y.network.id]))
            .unwrap();
        // Peers the caller adds after the build, large enough together to leave
        // too little room for the foreign one.
        let mut edge = own.peers[0].clone();
        edge.key = id(500);
        edge.name = name("a-edge");
        edge.ip6 = node_ip6(&x.network.id, &edge.key);
        own.peers.push(edge.clone());
        let pushed = push_with_shared(own.clone(), &view, 11).unwrap();
        let names: Vec<String> = decode(&pushed.push)
            .peers
            .iter()
            .map(|peer| peer.name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["a-edge", "app-lab-2", "web"]);
        assert!(pushed.receivers[0].left_out.is_empty());

        let ports: Vec<_> = (0..latchet_proto::limits::MAX_ALLOW_ENTRIES)
            .map(|index| format!("tcp:{}", 10_001 + 2 * index))
            .collect();
        let long: AllowList = serde_json::from_value(ports.into()).unwrap();
        // Large entries first, then small ones into what they leave.
        let mut seed = 10_000;
        for allow in [long.clone(), edge.allow_in.clone()] {
            edge.allow_in = allow;
            let entry = serde_json::to_vec(&edge).unwrap().len() + 1;
            let used = encode_map_event(&own).unwrap().len();
            for _ in 0..(MAX_NETMAP_REASSEMBLY - used) / entry {
                seed += 1;
                edge.key = id(seed);
                edge.name = name(&format!("e{seed}"));
                edge.ip6 = node_ip6(&x.network.id, &edge.key);
                own.peers.push(edge.clone());
            }
        }
        view.peers[0].allow_in = long;
        let pushed = push_with_shared(own.clone(), &view, 11).unwrap();
        assert_eq!(
            pushed.push.bytes / 1_000_000,
            MAX_NETMAP_REASSEMBLY / 1_000_000
        );
        assert_eq!(pushed.receivers[0].left_out, BTreeSet::from([id(R)]));
        assert!(pushed.receivers[0].active);
    }

    #[test]
    fn the_earliest_registered_nodes_keep_their_place() {
        let relays = [relay("x", 1)];
        let mut late = sources(10, 2);
        late[0].registered_at = 200;
        late[1].registered_at = 100;
        let view = SharedView::new(
            &SharedNode {
                network: &NetworkId::from_slice(&[1; 16]).unwrap(),
                relays: &relays,
                home_relay: None,
                own_peers: MAX_NETMAP_PEERS - 1,
            },
            |_| false,
            vec![ActiveShare {
                label: "lab",
                relays: ReceiverRelays {
                    relays: &relays,
                    dedicated: &|_| false,
                    supports: &|_| true,
                },
                sources: late,
            }],
        );
        assert_eq!(view.peers[0].key, id(11));
        assert_eq!(view.receivers[0].left_out, BTreeSet::from([id(10)]));

        let (_, y) = two_networks();
        let sources = y.context().shared_sources(id(S), |node| {
            assert_eq!(node, id(R));
            7
        });
        assert_eq!(sources[0].registered_at, 7);
    }

    #[test]
    fn a_thousand_names_that_collide_are_numbered_in_a_few_tries_each() {
        let relays = [relay("x", 1)];
        // The label leaves room for 42 bytes of the name, 40 with a number:
        // the last two differ so that the first tries do not collide.
        let mut same = sources(10, 1_000);
        for (index, source) in same.iter_mut().enumerate() {
            let tail = format!("{:02x}", index % 256);
            source.name = name(&format!("{}{tail}{index:04}", "a".repeat(40)));
        }
        let tries = Cell::new(0);
        let view = SharedView::new(
            &SharedNode {
                network: &NetworkId::from_slice(&[1; 16]).unwrap(),
                relays: &relays,
                home_relay: None,
                own_peers: 0,
            },
            |_| {
                tries.set(tries.get() + 1);
                false
            },
            vec![ActiveShare {
                label: "abcdefghijklmnopqrst",
                relays: ReceiverRelays {
                    relays: &relays,
                    dedicated: &|_| false,
                    supports: &|_| true,
                },
                sources: same,
            }],
        );
        let names: BTreeSet<&NodeName> = view.peers.iter().map(|peer| &peer.name).collect();
        assert_eq!(names.len(), 1_000);
        assert!(tries.get() <= 2_000, "{} tries", tries.get());
    }

    #[test]
    fn a_node_ahead_of_its_network_never_gets_a_delta() {
        let request = |last_version| NetmapRequest {
            first_map: false,
            force_full: false,
            last_version,
            route_standby: false,
            shared_peers: true,
        };
        // Version 10 of the network with a lead of 5 was sent as 15; the
        // network's own version 15 is another map.
        assert_eq!(delivery(20, 5, &request(15)).unwrap().delta_base, None);
        assert_eq!(delivery(20, 0, &request(15)).unwrap().delta_base, Some(15));
        assert!(delivery(10, 5, &request(15)).is_none());
        assert!(delivery(11, 5, &request(15)).is_some());
    }
}

mod shared_names {
    use super::*;
    use latchet_policy::{compile, NodeInfo};
    use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
    use latchet_proto::names::{NameDef, NameSource, NameTarget, MAX_NAME_TARGETS};
    use latchet_proto::netmap::RelayTicketPayload;
    use latchet_proto::policy::PolicyDocument;

    const NOW: u64 = 1_760_000_000;

    #[derive(Clone, PartialEq, Eq)]
    struct TestNode {
        id: NodeId,
        name: NodeName,
        tags: Vec<Tag>,
        offers: Offers,
    }

    impl NodeSource for TestNode {
        fn netmap_node(&self) -> NodeRecord<'_> {
            NodeRecord {
                id: self.id,
                name: &self.name,
                tags: &self.tags,
                expires_at: None,
                endpoints: &[],
                home_relay: None,
                services: &[],
                online: true,
                paused: false,
                offers: &self.offers,
            }
        }
    }

    fn key(byte: u8) -> NodeId {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        bytes[31] = byte;
        NodeId::from_bytes(bytes)
    }

    fn make_node(byte: u8, name: &str, tags: &[&str]) -> TestNode {
        TestNode {
            id: key(byte),
            name: NodeName::parse(name).unwrap(),
            tags: tags.iter().map(|t| Tag::parse(t).unwrap()).collect(),
            offers: Offers::default(),
        }
    }

    fn credentials(network: NetworkId, node: NodeId) -> MapCredentials {
        let payload = RelayTicketPayload::new(node, network, NOW + 3600);
        MapCredentials {
            relay_ticket: RelayTicket::from_raw(&serde_json::to_vec(&payload).unwrap(), &[0u8; 64]),
            server_key_next: None,
            route_standby: false,
        }
    }

    fn decode_push(push: &NetmapPush) -> Netmap {
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        for frame in &push.frames {
            decoder.push(frame).unwrap();
        }
        let bytes = decoder.next_frame().unwrap().unwrap();
        match PushEvent::decode(&bytes).unwrap() {
            PushEvent::Netmap(map) => {
                map.validate().unwrap();
                *map
            }
            other => panic!("expected netmap, got {other:?}"),
        }
    }

    fn assert_full_parity(
        ctx: &NetmapContext<'_, TestNode>,
        shared: &SharedPeers,
        network: NetworkId,
        receivers: &[NodeId],
    ) {
        for &receiver in receivers {
            let expected = ctx
                .push_full(receiver, credentials(network, receiver))
                .unwrap();
            let actual = ctx
                .push_full_shared(shared, receiver, credentials(network, receiver))
                .unwrap();
            assert_eq!(
                actual.frames, expected.frames,
                "wire frames diverged for receiver {receiver}"
            );
            assert_eq!(actual.bytes, expected.bytes);
            assert_eq!(actual.version, expected.version);
            let decoded = decode_push(&actual);
            let expected_map = decode_push(&expected);
            assert_eq!(decoded, expected_map);
        }
    }

    #[test]
    fn shared_names_match_push_full_across_classes_tags_and_target_caps() {
        let network = NetworkId::from_slice(&[0x42; 16]).unwrap();
        let net = Network {
            id: network,
            suffix: "latchet.internal".to_owned(),
        };

        // Build 3 classes:
        // - `client`: outbound to `db` only (no intra-class outbound).
        //   Includes keys sorting before (0x01), between (0x55), and after (0xff)
        //   the 10 `db` nodes (0x20..=0x29) to exercise MAX_NAME_TARGETS truncation.
        // - `db`: 10 nodes with `allow_in` from `client` and `app`, no `allow_out`
        //   to `client`, and no intra-class outbound.
        // - `app`: intra-class outbound (`app -> app`) and outbound to `db`.
        // - `isolated`: no policy rules at all (sees only self).
        let mut nodes = vec![
            make_node(0x01, "client-low", &["client", "pool", "client-self"]),
            make_node(0x25, "client-mid", &["client", "pool"]),
            make_node(0xff, "client-high", &["client", "pool"]),
            make_node(0x10, "app-1", &["app", "pool"]),
            make_node(0x11, "app-2", &["app", "pool"]),
            make_node(0x12, "app-3", &["app"]),
            make_node(0xfe, "isolated", &["alone"]),
        ];
        for i in 0..10u8 {
            nodes.push(make_node(
                0x20 + i * 2,
                &format!("db-{i:02}"),
                &["db", "pool"],
            ));
        }

        let policy_doc: PolicyDocument = serde_json::from_value(serde_json::json!({
            "rules": [
                {"src": ["tag:client"], "dst": ["tag:db"], "ports": ["tcp:5432"]},
                {"src": ["tag:app"], "dst": ["tag:app"], "ports": ["tcp:8080"]},
                {"src": ["tag:app"], "dst": ["tag:db"], "ports": ["tcp:5432"]}
            ],
            "tests": [],
            "endpoints": [],
            "routes": []
        }))
        .unwrap();
        let infos: Vec<NodeInfo> = nodes
            .iter()
            .map(|n| NodeInfo::new(n.id, n.name.clone(), n.tags.clone()))
            .collect();
        let compiled = compile(&policy_doc, &infos, NOW).unwrap();
        let index: HashMap<NodeId, usize> = nodes
            .iter()
            .enumerate()
            .map(|(pos, n)| (n.id, pos))
            .collect();

        // Unsorted definitions covering tag-based, node-based, mixed, self-only,
        // unreachable (omitted), and >MAX_NAME_TARGETS sets.
        let names = vec![
            NameDef {
                name: "z-pool.example.com".to_owned(),
                targets: vec![NameSource::Tag {
                    tag: Tag::parse("pool").unwrap(),
                }],
            },
            NameDef {
                name: "a-db.example.com".to_owned(),
                targets: vec![NameSource::Tag {
                    tag: Tag::parse("db").unwrap(),
                }],
            },
            NameDef {
                name: "only-client-low.example.com".to_owned(),
                targets: vec![NameSource::Node { key: key(0x01) }],
            },
            NameDef {
                name: "only-client-tag.example.com".to_owned(),
                targets: vec![NameSource::Tag {
                    tag: Tag::parse("client-self").unwrap(),
                }],
            },
            NameDef {
                name: "mixed.example.com".to_owned(),
                targets: vec![
                    NameSource::Node { key: key(0x10) },
                    NameSource::Node { key: key(0x20) },
                    NameSource::Tag {
                        tag: Tag::parse("alone").unwrap(),
                    },
                ],
            },
            NameDef {
                name: "ghost.example.com".to_owned(),
                targets: vec![NameSource::Tag {
                    tag: Tag::parse("missing").unwrap(),
                }],
            },
        ];

        let ctx = NetmapContext::new(
            &nodes,
            &index,
            MapInputs {
                relays: &[],
                network: &net,
                compiled: &compiled,
                version: 5,
                now: NOW,
                lock: None,
                names: &names,
            },
        );

        let all_ids: Vec<NodeId> = nodes.iter().map(|n| n.id).collect();
        let shared = SharedPeers::new();
        assert_full_parity(&ctx, &shared, network, &all_ids);
        assert!(
            shared.cached_bytes() > 0,
            "push_full_shared must populate SharedPeers when names are present"
        );

        // Run again in reverse order so a different node founds each class.
        let reversed: Vec<NodeId> = all_ids.iter().copied().rev().collect();
        let shared_rev = SharedPeers::new();
        assert_full_parity(&ctx, &shared_rev, network, &reversed);
        assert!(shared_rev.cached_bytes() > 0);

        // Verify key edge-case semantics directly on decoded maps:
        // 1. client-low (0x01) merges itself at index 0 of z-pool and stays capped at 8.
        let low_map = decode_push(
            &ctx.push_full_shared(&shared, key(0x01), credentials(network, key(0x01)))
                .unwrap(),
        );
        let low_pool = low_map
            .names
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.name == "z-pool.example.com")
            .unwrap();
        assert_eq!(low_pool.targets.len(), MAX_NAME_TARGETS);
        assert_eq!(low_pool.targets[0], NameTarget::Node { key: key(0x01) });
        assert!(low_map
            .names
            .as_ref()
            .unwrap()
            .iter()
            .any(|e| e.name == "only-client-low.example.com"
                && e.targets == [NameTarget::Node { key: key(0x01) }]));
        assert!(low_map
            .names
            .as_ref()
            .unwrap()
            .iter()
            .any(|e| e.name == "only-client-tag.example.com"
                && e.targets == [NameTarget::Node { key: key(0x01) }]));

        // 2. client-high (0xff) sorts after the 8th db target, so it is truncated out.
        let high_map = decode_push(
            &ctx.push_full_shared(&shared, key(0xff), credentials(network, key(0xff)))
                .unwrap(),
        );
        let high_pool = high_map
            .names
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.name == "z-pool.example.com")
            .unwrap();
        assert_eq!(high_pool.targets.len(), MAX_NAME_TARGETS);
        assert!(!high_pool
            .targets
            .contains(&NameTarget::Node { key: key(0xff) }));

        // 3. db-00 has only inbound allow_in from clients/apps and no allow_out,
        //    so z-pool resolves solely to db-00 itself.
        let db_map = decode_push(
            &ctx.push_full_shared(&shared, key(0x20), credentials(network, key(0x20)))
                .unwrap(),
        );
        let db_pool = db_map
            .names
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.name == "z-pool.example.com")
            .unwrap();
        assert_eq!(db_pool.targets, [NameTarget::Node { key: key(0x20) }]);

        // 4. When no custom name matches any visible node, `names` is omitted on the wire.
        let empty_names = [NameDef {
            name: "ghost.example.com".to_owned(),
            targets: vec![NameSource::Tag {
                tag: Tag::parse("missing").unwrap(),
            }],
        }];
        let empty_ctx = NetmapContext::new(
            &nodes,
            &index,
            MapInputs {
                relays: &[],
                network: &net,
                compiled: &compiled,
                version: 6,
                now: NOW,
                lock: None,
                names: &empty_names,
            },
        );
        let empty_shared = SharedPeers::new();
        assert_full_parity(&empty_ctx, &empty_shared, network, &all_ids);
        let map = decode_push(
            &empty_ctx
                .push_full_shared(&empty_shared, key(0x01), credentials(network, key(0x01)))
                .unwrap(),
        );
        assert_eq!(map.names, None);
    }

    #[test]
    fn continue_from_reuses_peer_slots_without_stale_custom_names() {
        let network = NetworkId::from_slice(&[0x43; 16]).unwrap();
        let net = Network {
            id: network,
            suffix: "latchet.internal".to_owned(),
        };
        let nodes = vec![
            make_node(0x01, "alpha", &["web"]),
            make_node(0x02, "beta", &["web", "canary"]),
            make_node(0x03, "gamma", &["db"]),
        ];
        let policy_doc: PolicyDocument = serde_json::from_value(serde_json::json!({
            "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}],
            "tests": [],
            "endpoints": [],
            "routes": []
        }))
        .unwrap();
        let infos: Vec<NodeInfo> = nodes
            .iter()
            .map(|n| NodeInfo::new(n.id, n.name.clone(), n.tags.clone()))
            .collect();
        let compiled = compile(&policy_doc, &infos, NOW).unwrap();
        let index: HashMap<NodeId, usize> = nodes
            .iter()
            .enumerate()
            .map(|(pos, n)| (n.id, pos))
            .collect();
        let all_ids: Vec<NodeId> = nodes.iter().map(|n| n.id).collect();

        let names_v1 = vec![NameDef {
            name: "app.example.com".to_owned(),
            targets: vec![NameSource::Tag {
                tag: Tag::parse("web").unwrap(),
            }],
        }];
        let ctx_v1 = NetmapContext::new(
            &nodes,
            &index,
            MapInputs {
                relays: &[],
                network: &net,
                compiled: &compiled,
                version: 1,
                now: NOW,
                lock: None,
                names: &names_v1,
            },
        );
        let shared_v1 = SharedPeers::new();
        assert_full_parity(&ctx_v1, &shared_v1, network, &all_ids);
        assert!(shared_v1.cached_bytes() > 0);

        // Snapshot 2 updates custom names while compiled policy, relays, lock,
        // and node records stay unchanged.
        let names_v2 = vec![
            NameDef {
                name: "app.example.com".to_owned(),
                targets: vec![NameSource::Tag {
                    tag: Tag::parse("canary").unwrap(),
                }],
            },
            NameDef {
                name: "db.example.com".to_owned(),
                targets: vec![NameSource::Node { key: key(0x03) }],
            },
        ];
        let ctx_v2 = NetmapContext::new(
            &nodes,
            &index,
            MapInputs {
                relays: &[],
                network: &net,
                compiled: &compiled,
                version: 2,
                now: NOW,
                lock: None,
                names: &names_v2,
            },
        );
        let shared_v2 = SharedPeers::new();
        shared_v2.continue_from(&shared_v1, &ctx_v1, &ctx_v2, |a, b| a == b);
        assert!(shared_v2.continues());
        assert_full_parity(&ctx_v2, &shared_v2, network, &all_ids);
        // Every peer slot was carried from snapshot 1, so snapshot 2 encoded
        // zero new peer bytes while serving the updated custom names.
        assert_eq!(shared_v2.cached_bytes(), 0);

        let v2_map = decode_push(
            &ctx_v2
                .push_full_shared(&shared_v2, key(0x01), credentials(network, key(0x01)))
                .unwrap(),
        );
        let resolved: Vec<(&str, Vec<NodeId>)> = v2_map
            .names
            .as_ref()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e.name.as_str(),
                    e.targets.iter().map(|t| t.node()).collect(),
                )
            })
            .collect();
        assert_eq!(
            resolved,
            vec![
                ("app.example.com", vec![key(0x02)]),
                ("db.example.com", vec![key(0x03)]),
            ]
        );

        // Snapshot 3 removes all custom names: peer slots still carry forward
        // and the wire map omits `names`.
        let ctx_v3 = NetmapContext::new(
            &nodes,
            &index,
            MapInputs {
                relays: &[],
                network: &net,
                compiled: &compiled,
                version: 3,
                now: NOW,
                lock: None,
                names: &[],
            },
        );
        let shared_v3 = SharedPeers::new();
        shared_v3.continue_from(&shared_v2, &ctx_v2, &ctx_v3, |a, b| a == b);
        assert!(shared_v3.continues());
        assert_full_parity(&ctx_v3, &shared_v3, network, &all_ids);
        assert_eq!(shared_v3.cached_bytes(), 0);
        let v3_map = decode_push(
            &ctx_v3
                .push_full_shared(&shared_v3, key(0x01), credentials(network, key(0x01)))
                .unwrap(),
        );
        assert_eq!(v3_map.names, None);
    }

    #[test]
    fn shared_names_rejects_invalid_names_like_push_full() {
        let network = NetworkId::from_slice(&[0x44; 16]).unwrap();
        let net = Network {
            id: network,
            suffix: "latchet.internal".to_owned(),
        };
        let nodes = vec![
            make_node(0x01, "alpha", &["web"]),
            make_node(0x02, "beta", &["web"]),
        ];
        let policy_doc: PolicyDocument = serde_json::from_value(serde_json::json!({
            "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}],
            "tests": [],
            "endpoints": [],
            "routes": []
        }))
        .unwrap();
        let infos: Vec<NodeInfo> = nodes
            .iter()
            .map(|n| NodeInfo::new(n.id, n.name.clone(), n.tags.clone()))
            .collect();
        let compiled = compile(&policy_doc, &infos, NOW).unwrap();
        let index: HashMap<NodeId, usize> = nodes
            .iter()
            .enumerate()
            .map(|(pos, n)| (n.id, pos))
            .collect();
        let dup_names = vec![
            NameDef {
                name: "dup.example.com".to_owned(),
                targets: vec![NameSource::Node { key: key(0x01) }],
            },
            NameDef {
                name: "dup.example.com".to_owned(),
                targets: vec![NameSource::Node { key: key(0x02) }],
            },
        ];
        let ctx = NetmapContext::new(
            &nodes,
            &index,
            MapInputs {
                relays: &[],
                network: &net,
                compiled: &compiled,
                version: 1,
                now: NOW,
                lock: None,
                names: &dup_names,
            },
        );
        let shared = SharedPeers::new();
        let expected_err = ctx
            .push_full(key(0x01), credentials(network, key(0x01)))
            .unwrap_err();
        let actual_err = ctx
            .push_full_shared(&shared, key(0x01), credentials(network, key(0x01)))
            .unwrap_err();
        assert_eq!(actual_err.code, expected_err.code);
        assert_eq!(actual_err.message, expected_err.message);
    }
}

mod lock_index {
    use super::*;
    use latchet_policy::{compile, NodeInfo};
    use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
    use latchet_proto::netmap::RelayTicketPayload;
    use latchet_proto::policy::PolicyDocument;
    use std::time::Instant;

    const NOW: u64 = 1_760_000_000;

    #[derive(Clone, PartialEq, Eq)]
    struct TestNode {
        id: NodeId,
        name: NodeName,
        tags: Vec<Tag>,
        online: bool,
        offers: Offers,
    }

    impl NodeSource for TestNode {
        fn netmap_node(&self) -> NodeRecord<'_> {
            NodeRecord {
                id: self.id,
                name: &self.name,
                tags: &self.tags,
                expires_at: None,
                endpoints: &[],
                home_relay: None,
                services: &[],
                online: self.online,
                paused: false,
                offers: &self.offers,
            }
        }
    }

    fn node_id(index: usize) -> NodeId {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        bytes[24..].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        NodeId::from_bytes(bytes)
    }

    fn credentials(network: NetworkId, node: NodeId) -> MapCredentials {
        let payload = RelayTicketPayload::new(node, network, NOW + 3600);
        MapCredentials {
            relay_ticket: RelayTicket::from_raw(&serde_json::to_vec(&payload).unwrap(), &[0u8; 64]),
            server_key_next: None,
            route_standby: false,
        }
    }

    fn decode_push(push: &NetmapPush) -> Netmap {
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        for frame in &push.frames {
            decoder.push(frame).unwrap();
        }
        let bytes = decoder.next_frame().unwrap().unwrap();
        match PushEvent::decode(&bytes).unwrap() {
            PushEvent::Netmap(map) => {
                map.validate().unwrap();
                *map
            }
            other => panic!("expected netmap, got {other:?}"),
        }
    }

    fn make_proof(id: NodeId, name: &NodeName, tags: &[Tag], seed: u32) -> MemberProof {
        let mut grant_id = [0u8; latchet_proto::lock::GRANT_ID_LEN];
        grant_id[..4].copy_from_slice(&seed.to_be_bytes());
        let grant = latchet_proto::lock::Grant {
            id: grant_id,
            tags: tags.to_vec(),
            ephemeral: false,
            admit_until: None,
            max_members: 1,
            grant_pub: node_id(900_000),
            policy_version: 1,
            name: Some(name.clone()),
        };
        let member = latchet_proto::lock::MemberDeclaration {
            node_key: id,
            grant_id,
            name: name.clone(),
            issued_at: NOW - 1,
            member_until: None,
        };
        MemberProof {
            node: id,
            grant: latchet_proto::b64::encode(&grant.encode_signed(&[0u8; 64])),
            member: latchet_proto::b64::encode(&member.encode_signed(&[0u8; 64])),
        }
    }

    fn build_lock_index(members: &[MemberProof]) -> HashMap<NodeId, usize> {
        let mut index = HashMap::with_capacity(members.len());
        for (pos, proof) in members.iter().enumerate() {
            index.entry(proof.node).or_insert(pos);
        }
        index
    }

    fn make_mesh(
        count: usize,
    ) -> (
        Network,
        Vec<Arc<TestNode>>,
        HashMap<NodeId, usize>,
        CompiledPolicy,
    ) {
        let network_id = NetworkId::from_slice(&[0x55; 16]).unwrap();
        let net = Network {
            id: network_id,
            suffix: "latchet.internal".to_owned(),
        };
        let mesh_tag = Tag::parse("mesh").unwrap();
        let mut nodes = Vec::with_capacity(count);
        for i in 0..count {
            nodes.push(Arc::new(TestNode {
                id: node_id(i),
                name: NodeName::parse(&format!("node-{i:04}")).unwrap(),
                tags: vec![mesh_tag.clone()],
                online: true,
                offers: Offers::default(),
            }));
        }
        let policy_doc: PolicyDocument = serde_json::from_value(serde_json::json!({
            "rules": [{"src": ["tag:mesh"], "dst": ["tag:mesh"], "ports": ["tcp:443"]}],
            "tests": [],
            "endpoints": [],
            "routes": []
        }))
        .unwrap();
        let infos: Vec<NodeInfo> = nodes
            .iter()
            .map(|n| NodeInfo::new(n.id, n.name.clone(), n.tags.clone()))
            .collect();
        let compiled = compile(&policy_doc, &infos, NOW).unwrap();
        let index = nodes
            .iter()
            .enumerate()
            .map(|(pos, n)| (n.id, pos))
            .collect();
        (net, nodes, index, compiled)
    }

    #[test]
    fn indexed_and_lazy_lock_lookups_match_across_all_netmap_paths() {
        let (net, nodes, index, compiled) = make_mesh(4);
        let policy = latchet_proto::b64::encode(b"policy");

        // Node 0: single proof
        // Node 1: duplicate proofs (first must win, matching iter().find)
        // Node 2: missing proof (must produce PeerLock = None)
        // Node 3: single proof
        let p0 = make_proof(nodes[0].id, &nodes[0].name, &nodes[0].tags, 10);
        let p1_first = make_proof(nodes[1].id, &nodes[1].name, &nodes[1].tags, 20);
        let p1_second = make_proof(nodes[1].id, &nodes[1].name, &nodes[1].tags, 21);
        let p3 = make_proof(nodes[3].id, &nodes[3].name, &nodes[3].tags, 30);
        assert_ne!(p1_first.grant, p1_second.grant);

        let members = vec![p0.clone(), p1_first.clone(), p1_second, p3.clone()];
        let precomputed = build_lock_index(&members);

        let expected_lock = |id: NodeId| -> Option<PeerLock> {
            members
                .iter()
                .find(|proof| proof.node == id)
                .map(|proof| PeerLock {
                    grant: proof.grant.clone(),
                    member: proof.member.clone(),
                })
        };

        // 1. Unlocked network: all peers have lock = None across build, push_full_shared, delta_from, check_map_sizes.
        let unlocked_inputs = || MapInputs {
            relays: &[],
            network: &net,
            compiled: &compiled,
            version: 1,
            now: NOW,
            lock: None,
            names: &[],
        };
        let unlocked_ctx = NetmapContext::new(&nodes, &index, unlocked_inputs());
        let unlocked_shared = SharedPeers::new();
        for node in &nodes {
            let built = unlocked_ctx
                .build(node.id, credentials(net.id, node.id))
                .unwrap();
            assert!(built.peers.iter().all(|peer| peer.lock.is_none()));
            let pushed = decode_push(
                &unlocked_ctx
                    .push_full_shared(&unlocked_shared, node.id, credentials(net.id, node.id))
                    .unwrap(),
            );
            assert_eq!(pushed, built);
        }
        assert!(
            unlocked_ctx.lock_lookup.get().is_none(),
            "unlocked networks must not allocate lock_lookup"
        );
        check_map_sizes(&nodes, unlocked_inputs(), |r| Ok(credentials(net.id, r.id))).unwrap();

        // 2. Locked network: compare lazy OnceLock context vs precomputed with_lock_index context.
        let locked_inputs = |version: u64| MapInputs {
            relays: &[],
            network: &net,
            compiled: &compiled,
            version,
            now: NOW,
            lock: Some(LockMaterial {
                network_key: node_id(999_999),
                signed_policy: &policy,
                members: &members,
                revoked_grants: &[],
                revoked_nodes: &[],
            }),
            names: &[],
        };

        let lazy_ctx = NetmapContext::new(&nodes, &index, locked_inputs(1));
        let indexed_ctx =
            NetmapContext::new(&nodes, &index, locked_inputs(1)).with_lock_index(&precomputed);
        assert!(lazy_ctx.lock_lookup.get().is_none());

        let lazy_shared = SharedPeers::new();
        let indexed_shared = SharedPeers::new();
        for node in &nodes {
            let lazy_map = lazy_ctx
                .build(node.id, credentials(net.id, node.id))
                .unwrap();
            let indexed_map = indexed_ctx
                .build(node.id, credentials(net.id, node.id))
                .unwrap();
            assert_eq!(lazy_map, indexed_map);

            for peer in &lazy_map.peers {
                assert_eq!(peer.lock, expected_lock(peer.key));
            }
            // Confirm duplicate node 1 got the first proof and missing node 2 got None.
            if let Some(peer1) = lazy_map.peers.iter().find(|p| p.key == nodes[1].id) {
                assert_eq!(
                    peer1.lock,
                    Some(PeerLock {
                        grant: p1_first.grant.clone(),
                        member: p1_first.member.clone(),
                    })
                );
            }
            if let Some(peer2) = lazy_map.peers.iter().find(|p| p.key == nodes[2].id) {
                assert_eq!(peer2.lock, None);
            }

            let lazy_push = lazy_ctx
                .push_full_shared(&lazy_shared, node.id, credentials(net.id, node.id))
                .unwrap();
            let indexed_push = indexed_ctx
                .push_full_shared(&indexed_shared, node.id, credentials(net.id, node.id))
                .unwrap();
            assert_eq!(lazy_push.frames, indexed_push.frames);
            assert_eq!(decode_push(&lazy_push), lazy_map);
        }
        assert!(
            lazy_ctx.lock_lookup.get().is_some(),
            "lazy fallback populates OnceLock on first peer lookup"
        );
        assert!(
            indexed_ctx.lock_lookup.get().is_none(),
            "precomputed lock_index must bypass OnceLock allocation"
        );

        // 3. Delta path: flip nodes 1 and 2 offline so delta_from emits upserts for both
        //    (duplicate proof + missing proof).
        let mut nodes_v2 = nodes.clone();
        let mut n1 = (*nodes_v2[1]).clone();
        n1.online = false;
        nodes_v2[1] = Arc::new(n1);
        let mut n2 = (*nodes_v2[2]).clone();
        n2.online = false;
        nodes_v2[2] = Arc::new(n2);
        let lazy_v2 = NetmapContext::new(&nodes_v2, &index, locked_inputs(2));
        let indexed_v2 =
            NetmapContext::new(&nodes_v2, &index, locked_inputs(2)).with_lock_index(&precomputed);

        let rev = SnapshotVersion {
            valid_second: None,
            policy_generation: 1,
            key_switch: None,
        };
        let change = change_between(Some((&lazy_ctx, rev)), &lazy_v2, rev, 0);
        assert!(!change.full);
        assert!(
            lazy_v2.lock_lookup.get().is_none(),
            "change_between must not trigger lazy lock indexing"
        );
        let mut history = ChangeLog::new();
        history.record(change_between(None, &lazy_ctx, rev, 0));
        history.record(change);
        let steps = ChainSteps::of(nodes[0].id, 1, 2, &history).expect("delta chain");
        let lazy_delta = lazy_v2
            .delta_from(nodes[0].id, &steps, TICKET_LIFETIME_SECS)
            .expect("lazy delta");
        let indexed_delta = indexed_v2
            .delta_from(nodes[0].id, &steps, TICKET_LIFETIME_SECS)
            .expect("indexed delta");
        assert_eq!(lazy_delta, indexed_delta);
        assert_eq!(lazy_delta.upsert.len(), 2);
        for peer in &lazy_delta.upsert {
            assert_eq!(peer.lock, expected_lock(peer.key));
        }

        // 4. continue_from and cache-hit push_full_shared do not trigger lazy indexing.
        let continued_ctx = NetmapContext::new(&nodes, &index, locked_inputs(3));
        let continued_shared = SharedPeers::new();
        continued_shared.continue_from(&lazy_shared, &lazy_ctx, &continued_ctx, |a, b| a == b);
        assert!(continued_shared.continues());
        let cached_push = continued_ctx
            .push_full_shared(
                &continued_shared,
                nodes[0].id,
                credentials(net.id, nodes[0].id),
            )
            .unwrap();
        assert_eq!(decode_push(&cached_push).peers.len(), 3);
        assert!(
            continued_ctx.lock_lookup.get().is_none(),
            "continue_from and cache-hit push_full_shared must not allocate lock_lookup"
        );

        // 5. check_map_sizes succeeds with duplicate and missing proofs.
        check_map_sizes(&nodes, locked_inputs(1), |r| Ok(credentials(net.id, r.id))).unwrap();
    }

    #[test]
    fn peer_lock_lookup_scales_sublinearly_with_member_count() {
        let (net, nodes, index, compiled) = make_mesh(2);
        let policy = latchet_proto::b64::encode(b"policy");

        let measure = |member_count: usize| {
            let mut members = Vec::with_capacity(member_count);
            for i in 0..member_count {
                let id = node_id(i);
                let name = NodeName::parse(&format!("m-{i:05}")).unwrap();
                members.push(make_proof(id, &name, &nodes[0].tags, i as u32 + 1));
            }
            let target = node_id(member_count - 1);
            let precomputed = build_lock_index(&members);
            let ctx = NetmapContext::new(
                &nodes,
                &index,
                MapInputs {
                    relays: &[],
                    network: &net,
                    compiled: &compiled,
                    version: 1,
                    now: NOW,
                    lock: Some(LockMaterial {
                        network_key: node_id(999_999),
                        signed_policy: &policy,
                        members: &members,
                        revoked_grants: &[],
                        revoked_nodes: &[],
                    }),
                    names: &[],
                },
            )
            .with_lock_index(&precomputed);

            // Warm lookup and verify the last member is found.
            assert!(ctx.peer_lock_of(target).is_some());
            assert!(ctx.lock_lookup.get().is_none());

            let start = Instant::now();
            for _ in 0..2_000 {
                let lock = ctx.peer_lock_of(target);
                std::hint::black_box(lock);
            }
            start.elapsed()
        };

        let small = measure(200);
        let large = measure(4_000);
        // 20x more member proofs; O(1) lookup stays near 1x while an O(M) scan
        // would regress by ~20x. Allow generous headroom for CI scheduling noise.
        assert!(
            large <= small.saturating_mul(8) + std::time::Duration::from_millis(25),
            "peer_lock_of scaled unexpectedly with member count: small(200)={small:?}, large(4000)={large:?}"
        );
    }
}
