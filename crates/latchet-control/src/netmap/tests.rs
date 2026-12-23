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
