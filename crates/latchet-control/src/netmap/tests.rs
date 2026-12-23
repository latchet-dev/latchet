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
    use std::collections::HashSet;

    use latchet_policy::{compile, NodeInfo};
    use latchet_proto::limits::{MAX_NETMAP_PEERS, MAX_SHARED_PEERS, MAX_SHARED_RELAYS};
    use latchet_proto::netmap::RelayTicketPayload;
    use latchet_proto::policy::{AllowList, PolicyDocument};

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
            &x.network.id,
            &x.relays,
            2,
            |name| x.rows.iter().any(|row| row.netmap_node().name == name),
            vec![ActiveShare {
                label: network_label(&y.network.suffix),
                relays: ReceiverRelays {
                    relays: &y.relays,
                    dedicated: &|_| false,
                },
                sources: y.context().shared_sources(id(S)),
            }],
        )
    }

    #[test]
    fn both_sides_of_a_share_see_exactly_each_other() {
        let (x, y) = two_networks();
        let view = view(&x, &y);
        assert!(view.left_out.is_empty());
        let push = x
            .context()
            .push_with_shared(
                id(S),
                x.credentials(id(S), &[y.network.id]),
                &view,
                x.version + 4,
            )
            .unwrap();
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
        let empty = x
            .context()
            .push_with_shared(
                id(S),
                x.credentials(id(S), &[]),
                &SharedView::default(),
                x.version,
            )
            .unwrap();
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
        let map = decode(
            &x.context()
                .push_with_shared(id(S), x.credentials(id(S), &[y.network.id]), &view, 11)
                .unwrap(),
        );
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
                    relays: ReceiverRelays { relays, dedicated },
                    sources: sources(10, 1),
                })
                .collect();
            SharedView::new(&network, &own, 0, |_| false, shares)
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
                },
                sources: sources(first, count),
            };
            SharedView::new(
                &network,
                &relays,
                own_peers,
                |_| false,
                vec![share(1_000, 3_000), share(9_000, 10)],
            )
        };
        let view = build(0);
        assert_eq!(view.peers.len(), MAX_SHARED_PEERS);
        assert_eq!(view.left_out.len(), 3_010 - MAX_SHARED_PEERS);
        assert!(!view.left_out.iter().any(|left| *left == id(9_009)));
        // Building again keeps the same nodes.
        assert_eq!(build(0), view);
        let crowded = build(MAX_NETMAP_PEERS - 5);
        assert_eq!(crowded.peers.len(), 5);
        assert!(build(MAX_NETMAP_PEERS).peers.is_empty());
    }

    #[test]
    fn a_node_left_out_does_not_see_the_shared_node() {
        let (_, y) = two_networks();
        let left_out = LeftOut::from([(id(S), HashSet::from([id(R)]))]);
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
        let left_out = LeftOut::from([(id(S), HashSet::from([id(R)]))]);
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
}
