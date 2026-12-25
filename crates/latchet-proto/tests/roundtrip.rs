//! Property based round-trip tests for every codec in the crate.
//!
//! A decoder that accepts a message an encoder produced must reproduce the same
//! value, and a rejected message must not panic. The adversarial cases
//! (truncation, oversized length fields, unknown type bytes, non-canonical
//! encodings) live next to each decoder; these tests cover the wide value space.

use std::net::Ipv4Addr;

use latchet_proto::b64;
use latchet_proto::control::{
    self, ConnectionEvent, EmptyParams, EmptyResult, EventResult, Method, RegisterParams,
    RegisterResult, ReportEventsParams, Request, Response, SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinSecret, JoinToken, NetworkId, NodeId, NodeName, Tag};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::json;
use latchet_proto::names::node_ip6;
use latchet_proto::netmap::{
    Endpoint, EndpointKind, IngressEndpoint, MultihopOffer, Netmap, Network, PathKind, Peer, Relay,
    RelayId, RelayTicket, RelayTicketPayload, SelfNode, Service,
};
use latchet_proto::path::{Callme, Candidate, PathMessage, Ping, Pong};
use latchet_proto::policy::{
    AllowList, Expect, PolicyDocument, PolicyTest, PortSpec, Proto, Rule, Selector,
};
use latchet_proto::relay::{
    multihop_eligible, Auth, AuthErr, AuthErrCode, AuthOk, Challenge, Hello, KeepaliveAck,
    LinkAuth, LinkAuthOk, LinkChallenge, LinkHello, LinkProbe, LinkProbeAck, MultihopMessage,
    PeerGone, Recv, RelayLinkMessage, RelayMessage, Send,
};
use latchet_proto::relay_stats::{
    MultihopDropStats, MultihopStats, NetworkStats, RelayDemandStats, RelayLinkStats,
    RelayPairStats, RelayServiceClass, RelayStatsSnapshot, RELAY_STATS_VERSION,
};
use latchet_proto::routing_table::{
    ForwardFlowQuery, ForwardPath, ForwardRule, ForwardTarget, NeighborLink, RoutingTable,
    TransitRule,
};
use latchet_proto::session::{StreamHeader, StreamStatus, UdpAssocReply, UdpDatagram};
use latchet_proto::varint::{self, MAX_VARINT};
use proptest::prelude::*;

fn arb_key() -> impl Strategy<Value = NodeId> {
    any::<[u8; 32]>().prop_map(NodeId::from_bytes)
}

fn arb_addr() -> impl Strategy<Value = EndpointAddr> {
    (any::<[u8; 4]>(), 1u16..=u16::MAX)
        .prop_map(|(octets, port)| EndpointAddr::new(Ipv4Addr::from(octets), port))
}

fn arb_name() -> impl Strategy<Value = NodeName> {
    "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?"
        .prop_map(|text| NodeName::parse(&text).expect("strategy only produces valid names"))
}

fn arb_tag() -> impl Strategy<Value = Tag> {
    "[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?"
        .prop_map(|text| Tag::parse(&text).expect("strategy only produces valid tags"))
}

fn arb_tags() -> impl Strategy<Value = Vec<Tag>> {
    prop::collection::vec(arb_tag(), 0..=4).prop_map(|tags| {
        let mut tags = tags;
        tags.sort();
        tags.dedup();
        tags
    })
}

fn arb_port_spec() -> impl Strategy<Value = PortSpec> {
    prop_oneof![
        Just(PortSpec::Any),
        (1u16..=u16::MAX).prop_map(PortSpec::tcp),
        (1u16..=u16::MAX).prop_map(PortSpec::udp),
        (1u16..=u16::MAX, 1u16..=u16::MAX).prop_map(|(a, b)| {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            PortSpec::Tcp { lo, hi }
        }),
        (1u16..=u16::MAX, 1u16..=u16::MAX).prop_map(|(a, b)| {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            PortSpec::Udp { lo, hi }
        }),
    ]
}

fn arb_selector() -> impl Strategy<Value = Selector> {
    prop_oneof![
        Just(Selector::Any),
        arb_tag().prop_map(Selector::Tag),
        arb_name().prop_map(Selector::Node),
    ]
}

fn arb_allow() -> impl Strategy<Value = AllowList> {
    prop::collection::vec(arb_port_spec(), 0..=4).prop_map(AllowList::canonicalise)
}

fn arb_secret() -> impl Strategy<Value = JoinSecret> {
    prop::collection::vec(any::<u8>(), 12..=96)
        .prop_map(|bytes| JoinSecret::parse(&b64::encode(&bytes)).expect("canonical secret"))
}

fn arb_network_id() -> impl Strategy<Value = NetworkId> {
    any::<[u8; 16]>().prop_map(NetworkId::from_bytes)
}

fn arb_safe_int() -> impl Strategy<Value = u64> {
    0u64..=((1u64 << 53) - 1)
}

/// A minimal valid map around randomized values.
fn arb_netmap() -> impl Strategy<Value = Netmap> {
    (
        arb_safe_int().prop_map(|v| v.max(1)),
        arb_safe_int(),
        arb_key(),
        arb_name(),
        any::<[u8; 4]>(),
        arb_tags(),
        arb_network_id(),
        arb_allow(),
        arb_allow(),
        arb_safe_int(),
        any::<(bool, bool)>(),
    )
        .prop_map(
            |(
                version,
                server_time,
                self_key,
                peer_name,
                peer_octets,
                tags,
                network_id,
                allow_in,
                allow_out,
                ticket_exp,
                (shared_peer, shared_relay),
            )| {
                let ticket = RelayTicketPayload::new(self_key, network_id, ticket_exp);
                let payload = serde_json::to_vec(&ticket).expect("ticket serialises");
                Netmap {
                    version,
                    network: std::sync::Arc::new(Network {
                        id: network_id,
                        suffix: "latchet.internal".to_owned(),
                    }),
                    self_node: std::sync::Arc::new(SelfNode {
                        key: self_key,
                        name: NodeName::parse("self").expect("valid"),
                        tags,
                        expires_at: None,
                        routes_out: None,
                        routes_in: None,
                        ip6: node_ip6(&network_id, &self_key),
                    }),
                    peers: vec![std::sync::Arc::new(Peer {
                        ip6: node_ip6(&network_id, &NodeId::from_bytes([0x22; 32])),
                        key: NodeId::from_bytes([0x22; 32]),
                        name: peer_name,
                        tags: vec![],
                        online: true,
                        endpoints: vec![Endpoint {
                            addr: EndpointAddr::new(Ipv4Addr::from(peer_octets), 41000),
                            kind: EndpointKind::Reflexive,
                        }],
                        home_relay: Some(RelayId::parse("r1").expect("valid")),
                        services: vec![Service {
                            proto: Proto::Tcp,
                            port: 5432,
                            available: None,
                        }],
                        allow_in,
                        allow_out,
                        lock: None,
                        offers: Default::default(),
                        paused: false,
                        shared: shared_peer,
                    })],
                    relays: std::sync::Arc::new(vec![Relay {
                        id: RelayId::parse("r1").expect("valid"),
                        key: NodeId::from_bytes([0x33; 32]),
                        udp: vec![EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 1), 7301)],
                        tcp: vec![EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 1), 7301)],
                        region: "default".to_owned(),
                        shared: shared_relay,
                    }]),
                    relay_ticket: std::sync::Arc::new(RelayTicket::from_raw(&payload, &[0x44; 64])),
                    endpoints: std::sync::Arc::new(vec![]),
                    server_time,
                    server_key_next: None,
                    lock_policy: None,
                    names: None,
                    multihop_offers: None,
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn node_id_hex_round_trip(id in arb_key()) {
        prop_assert_eq!(NodeId::from_hex(&id.to_hex()).unwrap(), id);
        prop_assert_eq!(id.short().len(), 10);
    }

    #[test]
    fn network_id_round_trip(id in arb_network_id()) {
        prop_assert_eq!(NetworkId::parse(&id.to_text()).unwrap(), id);
    }

    #[test]
    fn join_token_round_trip(server_key in arb_key(), port in 1u16..=u16::MAX, secret in arb_secret()) {
        let endpoint = latchet_proto::identity::ControlEndpoint::parse(&format!("control.example.net:{port}")).unwrap();
        let token = JoinToken::new(endpoint, server_key, secret);
        let text = token.encode();
        prop_assert!(text.len() <= 1024);
        prop_assert_eq!(JoinToken::parse(&text).unwrap(), token);
    }

    #[test]
    fn varint_round_trip(value in 0u64..=MAX_VARINT) {
        let encoded = varint::encode_to_vec(value).unwrap();
        prop_assert_eq!(varint::decode(&encoded).unwrap(), (value, encoded.len()));
    }

    #[test]
    fn control_frame_round_trip(payload in prop::collection::vec(any::<u8>(), 2..=5000), split in 0usize..=5000) {
        let framed = control::encode_frame(&payload).unwrap();
        let mut decoder = control::FrameDecoder::new();
        let split = split.min(framed.len());
        decoder.push(&framed[..split]).unwrap();
        let mut frames: Vec<Vec<u8>> = Vec::new();
        while let Some(frame) = decoder.next_frame().unwrap() {
            frames.push(frame);
        }
        decoder.push(&framed[split..]).unwrap();
        while let Some(frame) = decoder.next_frame().unwrap() {
            frames.push(frame);
        }
        prop_assert_eq!(frames, vec![payload]);
    }

    #[test]
    fn request_envelope_round_trip(
        id in 1u64..=((1u64 << 53) - 1),
        hostname in "[A-Za-z0-9.-]{1,128}",
        version in "[0-9A-Za-z.]{1,20}",
        secret in proptest::option::of(arb_secret()),
        name in proptest::option::of(arb_name()),
    ) {
        let params = RegisterParams {
            join_secret: secret,
            name,
            hostname,
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version,
            ephemeral: Some(false),
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            lock: None,
        };
        params.validate().unwrap();
        let request = Request::new(id, Method::Register, &params).unwrap();
        let encoded = request.encode().unwrap();
        if let Some(secret) = params.join_secret.as_ref() {
            let debug_text = format!("{:?}", request);
            let leaks_secret = debug_text.contains(secret.as_str());
            prop_assert!(!leaks_secret);
            prop_assert!(String::from_utf8_lossy(&encoded).contains(secret.as_str()));
        }
        let decoded = Request::decode(&encoded).unwrap();
        prop_assert_eq!(decoded.id, id);
        prop_assert_eq!(decoded.method, Method::Register);
        prop_assert_eq!(decoded.decode_params::<RegisterParams>().unwrap(), params);
    }

    #[test]
    fn empty_request_round_trip(id in 1u64..=((1u64 << 53) - 1)) {
        for method in [Method::Ping, Method::Pause, Method::Logout, Method::WatchNetmap, Method::AcceptSharedPeers] {
            let request = Request::empty(id, method).unwrap();
            let encoded = request.encode().unwrap();
            let decoded = Request::decode(&encoded).unwrap();
            prop_assert_eq!(decoded.decode_params::<EmptyParams>().unwrap(), EmptyParams {});
            prop_assert_eq!(decoded, request);
        }
    }

    #[test]
    fn response_round_trip(id in 1u64..=((1u64 << 53) - 1), n in arb_safe_int()) {
        let ok = Response::ok_with(id, &serde_json::json!({"n": n})).unwrap();
        let encoded = ok.encode().unwrap();
        let decoded = Response::decode(&encoded).unwrap();
        prop_assert_eq!(
            decoded.clone().into_result::<serde_json::Value>().unwrap(),
            serde_json::json!({"n": n})
        );
        prop_assert_eq!(decoded, ok);
    }

    #[test]
    fn error_response_round_trip(id in 1u64..=((1u64 << 53) - 1), code_index in 0usize..50, message in "[a-z ]{1,40}") {
        let code = ErrorCode::ALL[code_index % ErrorCode::ALL.len()];
        let error = ErrorObject::new(code, message);
        let response = Response::err(id, error.clone());
        let encoded = response.encode().unwrap();
        let decoded = Response::decode(&encoded).unwrap();
        prop_assert_eq!(decoded.clone(), response);
        prop_assert_eq!(decoded.into_result::<EmptyResult>().unwrap_err(), error);
    }

    #[test]
    fn netmap_round_trip(map in arb_netmap()) {
        map.validate().unwrap();
        let bytes = map.encode();
        let decoded = Netmap::decode(&bytes).unwrap();
        prop_assert!(decoded.is_newer_than(decoded.version - 1));
        prop_assert_eq!(decoded, map);
    }

    #[test]
    fn policy_document_round_trip(
        rule_count in 0usize..=4,
        src in prop::collection::vec(arb_selector(), 0..=4),
        dst in prop::collection::vec(
            prop_oneof![arb_selector(), arb_name().prop_map(Selector::Shared)],
            0..=4,
        ),
        ports in prop::collection::vec(arb_port_spec(), 0..=4),
        test_port in 1u16..=u16::MAX,
        test_proto in any::<bool>(),
    ) {
        let mut src = src;
        src.sort();
        src.dedup();
        let mut dst = dst;
        dst.sort();
        dst.dedup();
        let mut ports = ports;
        ports.sort();
        ports.dedup();
        let mut rules = Vec::new();
        for _ in 0..rule_count {
            if src.is_empty() || dst.is_empty() || ports.is_empty() {
                continue;
            }
            rules.push(Rule {
                src: src.clone(),
                dst: dst.clone(),
                ports: ports.clone(),
            });
        }
        let doc = PolicyDocument {
            rules,
            tests: vec![PolicyTest {
                src: Selector::Any,
                dst: Selector::Any,
                port: if test_proto {
                    PortSpec::tcp(test_port)
                } else {
                    PortSpec::udp(test_port)
                },
                expect: Expect::Deny,
            }],
            endpoints: vec![],
            routes: vec![],
        };
        doc.validate().unwrap();
        let bytes = serde_json::to_vec(&doc).unwrap();
        let decoded = PolicyDocument::parse_json(&bytes).unwrap();
        prop_assert_eq!(decoded, doc);
    }

    #[test]
    fn stream_header_round_trip(
        kind in 0u8..3,
        port in 1u16..=u16::MAX,
        nonce in any::<[u8; 8]>(),
    ) {
        let header = match kind {
            0 => StreamHeader::TcpConnect { port },
            1 => StreamHeader::Ping { nonce },
            _ => StreamHeader::UdpAssoc { port },
        };
        let encoded = header.encode();
        prop_assert_eq!(header.wire_len(), encoded.len());
        prop_assert_eq!(StreamHeader::decode_exact(&encoded).unwrap(), header);
    }

    #[test]
    fn status_bytes_round_trip(raw in 0u8..=255) {
        let status = StreamStatus::from_byte(raw);
        if raw <= 4 {
            prop_assert_eq!(status.as_byte(), raw);
            prop_assert_eq!(StreamStatus::from_known_byte(raw), Some(status));
        } else {
            prop_assert_eq!(status, StreamStatus::Unsupported);
            prop_assert_eq!(status.as_byte(), 4);
        }
    }

    #[test]
    fn udp_assoc_reply_round_trip(flow_id in 0u64..=MAX_VARINT) {
        let reply = UdpAssocReply::Accepted { flow_id };
        let encoded = reply.encode().unwrap();
        prop_assert_eq!(UdpAssocReply::decode(&encoded).unwrap(), reply);
    }

    #[test]
    fn udp_datagram_round_trip(flow_id in 0u64..=MAX_VARINT, payload in prop::collection::vec(any::<u8>(), 0..=1200)) {
        let datagram = UdpDatagram::new(flow_id, true, None, &payload).unwrap();
        let encoded = datagram.encode().unwrap();
        prop_assert_eq!(UdpDatagram::decode(&encoded).unwrap(), datagram);
    }

    #[test]
    fn ping_round_trip(
        tx_id in any::<[u8; 12]>(),
        from in arb_key(),
        to in arb_key(),
        ts in any::<u64>(),
        target in arb_addr(),
        sig in any::<[u8; 64]>(),
    ) {
        let mut ping = Ping::new(tx_id, from, to, ts, target);
        ping.sig = sig;
        let encoded = ping.encode();
        prop_assert_eq!(Ping::decode(&encoded).unwrap(), ping.clone());
        prop_assert_eq!(
            PathMessage::decode(&encoded).unwrap(),
            PathMessage::Ping(ping)
        );
    }

    #[test]
    fn pong_round_trip(
        tx_id in any::<[u8; 12]>(),
        from in arb_key(),
        to in arb_key(),
        observed in arb_addr(),
        sig in any::<[u8; 64]>(),
    ) {
        let mut pong = Pong::new(tx_id, from, to, observed);
        pong.sig = sig;
        let encoded = pong.encode();
        prop_assert_eq!(Pong::decode(&encoded).unwrap(), pong.clone());
        prop_assert_eq!(
            PathMessage::decode(&encoded).unwrap(),
            PathMessage::Pong(pong)
        );
    }

    #[test]
    fn callme_round_trip(
        from in arb_key(),
        to in arb_key(),
        ts in any::<u64>(),
        base in any::<[u8; 4]>(),
        count in 1usize..=16,
        sig in any::<[u8; 64]>(),
    ) {
        let ip = Ipv4Addr::from(base);
        let candidates = (0..count)
            .map(|index| Candidate {
                kind: match index % 3 {
                    0 => EndpointKind::Host,
                    1 => EndpointKind::Reflexive,
                    _ => EndpointKind::Manual,
                },
                addr: EndpointAddr::new(ip, 1000 + index as u16),
            })
            .collect();
        let mut callme = Callme::new(from, to, ts, candidates);
        callme.sig = sig;
        let encoded = callme.encode().unwrap();
        prop_assert_eq!(Callme::decode(&encoded).unwrap(), callme.clone());
        prop_assert_eq!(
            PathMessage::decode(&encoded).unwrap(),
            PathMessage::Callme(callme)
        );
    }

    #[test]
    fn relay_control_messages_round_trip(
        node in arb_key(),
        nonce in any::<[u8; 16]>(),
        cookie in any::<[u8; 16]>(),
        observed in arb_addr(),
        keepalive in 1u16..=60,
        code_byte in 0u8..=255,
    ) {
        let messages = vec![
            RelayMessage::Hello(Hello { nonce, node }),
            RelayMessage::Challenge(Challenge { nonce, cookie, observed_addr: observed }),
            RelayMessage::AuthOk(AuthOk { nonce, signature: [0x77; 64], keepalive_secs: keepalive, observed_addr: observed }),
            RelayMessage::AuthErr(AuthErr { nonce, code: AuthErrCode::from_byte(code_byte) }),
            RelayMessage::PeerGone(PeerGone { nonce, dst: node }),
            RelayMessage::Keepalive(nonce),
            RelayMessage::KeepaliveAck(KeepaliveAck { nonce, observed_addr: observed }),
        ];
        for message in messages {
            let encoded = message.encode().unwrap();
            prop_assert_eq!(RelayMessage::decode(&encoded).unwrap(), message);
        }
    }

    #[test]
    fn relay_auth_and_forwarding_round_trip(
        node in arb_key(),
        nonce in any::<[u8; 16]>(),
        cookie in any::<[u8; 16]>(),
        ticket_payload in prop::collection::vec(any::<u8>(), 1..=512),
        ticket_sig in any::<[u8; 64]>(),
        node_sig in any::<[u8; 64]>(),
        payload in prop::collection::vec(any::<u8>(), 1..=1350),
    ) {
        let auth = RelayMessage::Auth(Auth {
            nonce,
            node,
            cookie,
            ticket_payload,
            ticket_sig,
            node_sig,
        });
        let encoded = auth.encode().unwrap();
        prop_assert!((196..=707).contains(&encoded.len()));
        prop_assert_eq!(RelayMessage::decode(&encoded).unwrap(), auth);

        for message in [
            RelayMessage::Send(Send { nonce, dst: node, payload: payload.clone() }),
            RelayMessage::Recv(Recv { src: node, payload }),
        ] {
            let encoded = message.encode().unwrap();
            prop_assert_eq!(RelayMessage::decode(&encoded).unwrap(), message);
        }
    }

    #[test]
    fn relay_tcp_framing_round_trip(message in prop::collection::vec(any::<u8>(), 1..=1400)) {
        let framed = latchet_proto::relay::encode_tcp_frame(&message).unwrap();
        let mut decoder = latchet_proto::relay::TcpFrameDecoder::new();
        decoder.push(&framed).unwrap();
        prop_assert_eq!(decoder.next_message().unwrap(), Some(message));
    }

    #[test]
    fn netmap_ingress_round_trip(
        mut map in arb_netmap(),
        name in "[a-z][a-z0-9-]{0,20}",
        listen in 1024u16..=u16::MAX,
        port in 1u16..=u16::MAX,
        expires in proptest::option::of(arb_safe_int()),
    ) {
        // Ingress never targets a node of another network.
        std::sync::Arc::make_mut(&mut map.peers[0]).shared = false;
        map.endpoints = std::sync::Arc::new(vec![IngressEndpoint {
            name,
            listen: PortSpec::tcp(listen),
            target: NodeId::from_bytes([0x22; 32]),
            port: PortSpec::tcp(port),
            allow_cidrs: vec![latchet_proto::ip::Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
            expires_at: expires,
        }]);
        map.validate().unwrap();
        let bytes = map.encode();
        prop_assert_eq!(Netmap::decode(&bytes).unwrap(), map);
    }

    #[test]
    fn set_endpoints_and_services_params_round_trip(
        candidates in prop::collection::vec(arb_addr(), 0..=4),
        proto in any::<bool>(),
        port in 1u16..=u16::MAX,
    ) {
        let fallback_ip = Ipv4Addr::new(203, 0, 113, 9);
        let mut seen = Vec::new();
        let mut endpoints = Vec::new();
        for addr in candidates {
            let addr = if addr.ip().is_unspecified()
                || addr.ip().is_multicast()
                || addr.ip() == Ipv4Addr::BROADCAST
            {
                EndpointAddr::new(fallback_ip, addr.port())
            } else {
                addr
            };
            if seen.contains(&addr) {
                continue;
            }
            seen.push(addr);
            endpoints.push(Endpoint { addr, kind: EndpointKind::Host });
        }
        let params = SetEndpointsParams {
            candidates: endpoints,
            home_relay: Some(RelayId::parse("r1").unwrap()),
        };
        params.validate().unwrap();
        let bytes = serde_json::to_vec(&params).unwrap();
        prop_assert_eq!(json::from_slice::<SetEndpointsParams>(&bytes).unwrap(), params);

        let events = ReportEventsParams {
            events: vec![ConnectionEvent {
                peer: NodeId::from_bytes([0x22; 32]),
                dir: Default::default(),
                proto: if proto { Proto::Tcp } else { Proto::Udp },
                port,
                result: EventResult::Allowed,
                ts: 1_760_000_000,
            }],
        };
        events.validate().unwrap();
        let bytes = serde_json::to_vec(&events).unwrap();
        prop_assert_eq!(json::from_slice::<ReportEventsParams>(&bytes).unwrap(), events);

        let services = SetServicesParams {
            services: vec![Service {
                proto: Proto::Tcp,
                port,
                available: None,
            }], offers: Default::default(),
        };
        services.validate().unwrap();
        let bytes = serde_json::to_vec(&services).unwrap();
        prop_assert_eq!(json::from_slice::<SetServicesParams>(&bytes).unwrap(), services);

        let result = RegisterResult {
            name: NodeName::parse("api").unwrap(),
            tags: vec![Tag::parse("svc").unwrap()],
            network: Network {
                id: NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
                suffix: "latchet.internal".to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        };
        let bytes = serde_json::to_vec(&result).unwrap();
        prop_assert_eq!(serde_json::from_slice::<RegisterResult>(&bytes).unwrap(), result);
    }

    #[test]
    fn path_kind_text_round_trip(id in "[a-z0-9][a-z0-9-]{0,10}") {
        let relay = RelayId::parse(&id).unwrap();
        for kind in [
            PathKind::Direct,
            PathKind::Relay(relay.clone()),
            PathKind::RelayTcp(relay),
        ] {
            let text = kind.to_string();
            prop_assert_eq!(text.parse::<PathKind>().unwrap(), kind);
        }
    }

    #[test]
    fn relay_link_messages_round_trip(
        src_byte in any::<u8>(),
        dst_byte in any::<u8>(),
        nonce in any::<[u8; 16]>(),
        cookie in any::<[u8; 16]>(),
        observed in arb_addr(),
        sig in any::<[u8; 64]>(),
        seq in any::<u64>(),
        ts1 in any::<u64>(),
        ts2 in any::<u64>(),
        probe_len in 64usize..=1452,
    ) {
        let src_relay = NodeId::from_bytes([src_byte; 32]);
        let dst_relay = NodeId::from_bytes([src_byte ^ dst_byte.max(1); 32]);
        let probe = LinkProbe { seq, sent_at_us: ts1, total_len: probe_len };
        let ack = LinkProbeAck::reply_to(&probe, ts2);
        for msg in [
            RelayLinkMessage::Hello(LinkHello { nonce, src_relay, dst_relay }),
            RelayLinkMessage::Challenge(LinkChallenge { nonce, cookie, observed_addr: observed }),
            RelayLinkMessage::Auth(LinkAuth { nonce, src_relay, dst_relay, cookie, signature: sig }),
            RelayLinkMessage::AuthOk(LinkAuthOk { nonce, observed_addr: observed, signature: sig }),
            RelayLinkMessage::Probe(probe),
            RelayLinkMessage::ProbeAck(ack),
        ] {
            let encoded = msg.encode().unwrap();
            prop_assert_eq!(RelayLinkMessage::decode(&encoded).unwrap(), msg);
        }
    }

    #[test]
    fn multihop_envelopes_and_eligibility_round_trip(
        net in arb_network_id(),
        entry_id in any::<[u8; 8]>(),
        exit_id in any::<[u8; 8]>(),
        tag in any::<u32>(),
        hops in 1u8..=2,
        src in arb_key(),
        dst in arb_key(),
        payload in prop::collection::vec(any::<u8>(), 1..=1350),
        share in 0u16..=1000,
    ) {
        let sender_net = latchet_proto::relay::relay_network_id(net);
        let send_msg = MultihopMessage::Send {
            destination: exit_id,
            dst,
            payload: &payload,
        };
        let send_wire = send_msg.encode().unwrap();
        prop_assert_eq!(MultihopMessage::decode(&send_wire).unwrap(), send_msg);

        let transit_msg = MultihopMessage::Transit {
            path_tag: tag,
            remaining_hops: hops,
            sender_network: sender_net,
            destination: exit_id,
            src,
            dst,
            payload: &payload,
        };
        let transit_wire = transit_msg.encode().unwrap();
        prop_assert_eq!(MultihopMessage::decode(&transit_wire).unwrap(), transit_msg);

        let eligible = multihop_eligible(sender_net, entry_id, exit_id, share);
        if share == 0 {
            prop_assert!(!eligible);
        } else if share == 1000 {
            prop_assert!(eligible);
        } else {
            prop_assert_eq!(eligible, multihop_eligible(sender_net, entry_id, exit_id, share));
        }
    }

    #[test]
    fn routing_table_extended_round_trip_and_hrw_stability(
        version in 1u64..=((1u64 << 53) - 1),
        exp in 1000u64..=((1u64 << 53) - 1),
        share in 0u16..=1000,
        weight_a in 1u16..=10_000,
        weight_b in 1u16..=10_000,
        src in arb_key(),
        dst in arb_key(),
        net in arb_network_id(),
        link_port in 1u16..=u16::MAX,
    ) {
        let relay = NodeId::from_bytes([0x01; 32]);
        let mid_a = NodeId::from_bytes([0x02; 32]);
        let mid_b = NodeId::from_bytes([0x03; 32]);
        let exit = NodeId::from_bytes([0x04; 32]);
        let addr_a = EndpointAddr::new(Ipv4Addr::new(10, 8, 0, 2), link_port);
        let mut table = RoutingTable {
            relay,
            version,
            exp,
            neighbors: vec![mid_a, mid_b, exit],
            neighbor_links: vec![NeighborLink {
                peer: mid_a,
                addrs: vec![addr_a],
            }],
            forward: vec![ForwardRule {
                exit,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                share,
                paths: vec![
                    ForwardPath {
                        tag: 1,
                        next_hop: mid_a,
                        next_hop_addr: Some(addr_a),
                        hops: 2,
                        weight: weight_a,
                    },
                    ForwardPath {
                        tag: 2,
                        next_hop: mid_b,
                        next_hop_addr: None,
                        hops: 2,
                        weight: weight_b,
                    },
                ],
                backup: Some(ForwardTarget {
                    tag: 0,
                    next_hop: exit,
                    next_hop_addr: None,
                    hops: 1,
                }),
            }],
            transit: vec![TransitRule {
                tag: 1,
                exit,
                next_hop: exit,
                next_hop_addr: None,
                backup_next_hop: None,
                backup_next_hop_addr: None,
            }],
        };
        table.canonicalize();
        let encoded = table.encode_payload().unwrap();
        let decoded = RoutingTable::decode_payload(&encoded).unwrap();
        prop_assert_eq!(decoded, table.clone());

        let exit_wire = latchet_proto::relay::relay_wire_id(exit);
        let sender_net = latchet_proto::relay::relay_network_id(net);
        let query = ForwardFlowQuery {
            exit: exit_wire,
            cp: 0,
            service_class: RelayServiceClass::Interactive,
            sender_network: sender_net,
            src,
            dst,
        };
        let selected = table.select_forward_path(&query, |_, _| true);
        if multihop_eligible(sender_net, latchet_proto::relay::relay_wire_id(relay), exit_wire, share) {
            let pick = selected.unwrap();
            prop_assert!(pick.remaining_hops == 2);
            // Subset monotonicity: removing the unchosen hop must keep the chosen path.
            let kept = table.select_forward_path(
                &query,
                |hop, _| hop == pick.next_hop,
            ).unwrap();
            prop_assert_eq!(kept.path_tag, pick.path_tag);
        } else {
            prop_assert_eq!(selected, Err(latchet_proto::routing_table::ForwardReject::NotOffered));
        }
    }

    #[test]
    fn relay_stats_snapshot_with_multihop_round_trips(
        ts in arb_safe_int(),
        bytes in arb_safe_int(),
        packets in arb_safe_int(),
        include_mh in any::<bool>(),
    ) {
        let relay = NodeId::from_bytes([0x04; 32]);
        let peer = NodeId::from_bytes([0x05; 32]);
        let exit = NodeId::from_bytes([0x06; 32]);
        let net = NetworkId::from_bytes([0x11; 16]);
        let snapshot = RelayStatsSnapshot {
            version: RELAY_STATS_VERSION,
            relay,
            timestamp_unix: ts,
            networks: vec![NetworkStats {
                network: net,
                rx_bytes: bytes,
                tx_bytes: bytes,
                rx_packets: packets,
                tx_packets: packets,
            }],
            links: vec![RelayLinkStats {
                peer,
                rtt_p50_us: Some(1000),
                rtt_p95_us: Some(2000),
                jitter_us: Some(100),
                probes_sent: 10,
                probes_lost: 1,
                bytes,
                packets,
            }],
            demand: vec![RelayDemandStats {
                peer: exit,
                service_class: RelayServiceClass::Bulk,
                bytes,
            }],
            multihop: include_mh.then(|| MultihopStats {
                entry_bytes: bytes,
                entry_packets: packets,
                transit_bytes: bytes / 2,
                transit_packets: packets / 2,
                exit_bytes: bytes / 3,
                exit_packets: packets / 3,
                drops: MultihopDropStats {
                    network_mismatch: 1,
                    ..MultihopDropStats::default()
                },
                pairs: vec![RelayPairStats {
                    src_relay: relay,
                    dst_relay: exit,
                    bytes,
                    packets,
                    rate_limited: 0,
                }],
            }),
        };
        let encoded = snapshot.encode().unwrap();
        prop_assert_eq!(RelayStatsSnapshot::decode(&encoded).unwrap(), snapshot);
    }

    #[test]
    fn netmap_with_multihop_offers_round_trips(
        predicted_ms in any::<u16>(),
        share in 0u16..=latchet_proto::limits::MAX_MULTIHOP_SHARE,
        mut netmap in arb_netmap(),
    ) {
        let r2 = Relay {
            id: RelayId::parse("r2").expect("valid"),
            key: NodeId::from_bytes([0x55; 32]),
            udp: vec![EndpointAddr::new(Ipv4Addr::new(198, 51, 100, 2), 7301)],
            tcp: Vec::new(),
            region: "east".to_owned(),
            shared: false,
        };
        let entry = latchet_proto::relay::relay_wire_id(netmap.relays[0].key);
        let exit = latchet_proto::relay::relay_wire_id(r2.key);
        std::sync::Arc::make_mut(&mut netmap.relays).push(r2);
        netmap.multihop_offers = Some(std::sync::Arc::new(vec![MultihopOffer {
            entry,
            exit,
            predicted_ms,
            share,
        }]));
        let encoded = netmap.encode();
        let decoded = Netmap::decode(&encoded).expect("multihop netmap decodes");
        prop_assert_eq!(decoded, netmap);
    }
}
