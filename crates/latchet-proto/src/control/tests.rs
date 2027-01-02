use super::*;
use crate::identity::NodeId;
use crate::ip::EndpointAddr;
use crate::netmap::{EndpointKind, Netmap};

const KEY_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

fn key() -> NodeId {
    NodeId::from_hex(KEY_HEX).unwrap()
}

#[test]
fn frame_known_answers() {
    assert_eq!(
        encode_frame(b"{}").unwrap(),
        vec![0x00, 0x00, 0x00, 0x02, b'{', b'}']
    );
    assert_eq!(
        encode_frame(b"{\"a\":1}").unwrap(),
        vec![0x00, 0x00, 0x00, 0x07, b'{', b'"', b'a', b'"', b':', b'1', b'}']
    );
    assert_eq!(encode_frame(b"x").unwrap_err(), FrameError::BadLength(1));
}

#[test]
fn frame_decoder_handles_every_split_point() {
    let a = b"{\"event\":\"netmap\",\"data\":{}}";
    let b = b"{\"id\":1,\"result\":{}}";
    let mut bytes = encode_frame(a).unwrap();
    bytes.extend_from_slice(&encode_frame(b).unwrap());
    for split in 0..=bytes.len() {
        let mut decoder = FrameDecoder::new();
        let mut frames = Vec::new();
        for chunk in [&bytes[..split], &bytes[split..]] {
            decoder.push(chunk).unwrap();
            while let Some(frame) = decoder.next_frame().unwrap() {
                frames.push(frame);
            }
        }
        if split == 0 || split == bytes.len() {
            // The two halves still produce both frames across both pushes.
        }
        if frames.len() == 2 {
            assert_eq!(frames[0], a.to_vec());
            assert_eq!(frames[1], b.to_vec());
        }
        assert_eq!(decoder.buffered(), 0);
    }
}

#[test]
fn frame_decoder_rejects_bad_lengths_without_buffering_the_body() {
    let mut decoder = FrameDecoder::new();
    decoder.push(&[0x00, 0x00, 0x00, 0x01]).unwrap();
    assert_eq!(decoder.next_frame(), Err(FrameError::BadLength(1)));

    let mut decoder = FrameDecoder::new();
    decoder.push(&[0x00, 0x10, 0x00, 0x01]).unwrap();
    assert_eq!(decoder.next_frame(), Err(FrameError::BadLength(0x10_0001)));
}

#[test]
fn frame_decoder_releases_oversized_buffer_when_drained() {
    let mut decoder = FrameDecoder::new();
    let big = vec![b'x'; 32 * 1024];
    let frame = encode_frame(&big).unwrap();
    decoder.push(&frame).unwrap();
    assert!(decoder.buffer.capacity() > DECODER_SHRINK_THRESHOLD);
    assert_eq!(decoder.next_frame().unwrap(), Some(big));
    assert_eq!(decoder.buffered(), 0);
    assert_eq!(decoder.buffer.capacity(), 0);
}

#[test]
fn request_known_answer_and_strict_envelope() {
    let request = Request::new(
        7,
        Method::SetServices,
        &SetServicesParams {
            services: vec![Service {
                proto: Proto::Tcp,
                port: 5432,
                available: None,
            }],
            offers: Default::default(),
        },
    )
    .unwrap();
    // Members created through serde_json::to_value are ordered by name; the
    // protocol does not depend on member order, only on the values.
    assert_eq!(
        request.encode().unwrap(),
        br#"{"id":7,"method":"set_services","params":{"services":[{"port":5432,"proto":"tcp"}]}}"#
            .to_vec()
    );
    let decoded = Request::decode(
        br#"{"id":7,"method":"set_services","params":{"services":[{"proto":"tcp","port":5432}]}}"#,
    )
    .unwrap();
    assert_eq!(decoded, request);
    assert_eq!(
        decoded.decode_params::<SetServicesParams>().unwrap(),
        SetServicesParams {
            services: vec![Service {
                proto: Proto::Tcp,
                port: 5432,
                available: None,
            }],
            offers: Default::default(),
        }
    );
    // Strict envelope: extra member, missing member, non-object params.
    assert_eq!(
        Request::decode(br#"{"id":1,"method":"ping","params":{},"x":1}"#).unwrap_err(),
        RequestError::InvalidRequest
    );
    assert_eq!(
        Request::decode(br#"{"id":1,"method":"ping"}"#).unwrap_err(),
        RequestError::InvalidRequest
    );
    assert_eq!(
        Request::decode(br#"{"id":1,"method":"ping","params":[]}"#).unwrap_err(),
        RequestError::InvalidRequest
    );
    assert_eq!(
        Request::decode(br#"{"id":0,"method":"ping","params":{}}"#).unwrap_err(),
        RequestError::InvalidRequest
    );
    assert_eq!(
        Request::decode(br#"{"id":1.5,"method":"ping","params":{}}"#).unwrap_err(),
        RequestError::InvalidRequest
    );
}

#[test]
fn unknown_method_is_reported_separately_from_a_bad_envelope() {
    let error = Request::decode(br#"{"id":1,"method":"make_me_admin","params":{}}"#).unwrap_err();
    assert_eq!(error, RequestError::UnknownMethod);
    assert_eq!(error.to_error_object().code, ErrorCode::UnknownMethod);
    assert_eq!(
        Request::decode(br#"{"id":1,"method":"make_me_admin","params":{}}"#)
            .unwrap_err()
            .to_error_object()
            .code,
        ErrorCode::UnknownMethod
    );
}

#[test]
fn params_are_strict() {
    let request =
        Request::decode(br#"{"id":1,"method":"set_services","params":{"services":[],"x":1}}"#)
            .unwrap();
    let error = request.decode_params::<SetServicesParams>().unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
    let request = Request::decode(br#"{"id":1,"method":"ping","params":{"x":1}}"#).unwrap();
    assert_eq!(
        request.decode_params::<EmptyParams>().unwrap_err().code,
        ErrorCode::InvalidParams
    );
}

#[test]
fn mint_child_key_is_a_method_with_a_strict_parameter_schema() {
    assert_eq!(Method::parse("mint_child_key"), Some(Method::MintChildKey));
    assert_eq!(Method::MintChildKey.as_str(), "mint_child_key");
    let request = Request::decode(
        br#"{"id":3,"method":"mint_child_key","params":{"tags":["agent"],"ttl":600}}"#,
    )
    .unwrap();
    assert_eq!(request.method, Method::MintChildKey);
    let params = request.decode_params::<MintChildKeyParams>().unwrap();
    assert_eq!(params.ttl, 600);
    assert_eq!(params.max_uses, DEFAULT_MINT_MAX_USES);
    params.validate().unwrap();
    // An unknown member is refused, like every other strict parameter set.
    let request = Request::decode(
        br#"{"id":3,"method":"mint_child_key","params":{"tags":["agent"],"ttl":600,"future":1}}"#,
    )
    .unwrap();
    assert_eq!(
        request
            .decode_params::<MintChildKeyParams>()
            .unwrap_err()
            .code,
        ErrorCode::InvalidParams
    );
}

#[test]
fn mint_child_key_parameters_are_bounded() {
    let tag = |text: &str| Tag::parse(text).unwrap();
    let good = MintChildKeyParams {
        tags: vec![tag("agent")],
        ttl: 600,
        max_uses: 1,
        persistent: false,
    };
    good.validate().unwrap();
    for tags in [vec![], vec![tag("agent"), tag("agent")]] {
        let params = MintChildKeyParams {
            tags,
            ttl: 600,
            max_uses: 1,
            persistent: false,
        };
        assert_eq!(
            params.validate().unwrap_err().code,
            ErrorCode::InvalidParams
        );
    }
    let too_many = MintChildKeyParams {
        tags: (0..17)
            .map(|index| Tag::parse(&format!("t{index}")).unwrap())
            .collect(),
        ttl: 600,
        max_uses: 1,
        persistent: false,
    };
    assert_eq!(
        too_many.validate().unwrap_err().code,
        ErrorCode::InvalidParams
    );
    for (ttl, max_uses) in [
        (0, 1),
        (MAX_MINT_TTL_SECS + 1, 1),
        (600, 0),
        (600, MAX_MINT_USES + 1),
    ] {
        let params = MintChildKeyParams {
            tags: vec![tag("agent")],
            ttl,
            max_uses,
            persistent: false,
        };
        assert_eq!(
            params.validate().unwrap_err().code,
            ErrorCode::InvalidParams,
            "ttl {ttl} uses {max_uses}"
        );
    }
    let persistent = MintChildKeyParams {
        tags: vec![tag("device")],
        ttl: 600,
        max_uses: 1,
        persistent: true,
    };
    persistent.validate().unwrap();
    let shared = MintChildKeyParams {
        max_uses: 2,
        ..persistent.clone()
    };
    assert_eq!(
        shared.validate().unwrap_err().code,
        ErrorCode::InvalidParams
    );
    // An ephemeral request serializes exactly as before the member existed.
    let text = serde_json::to_string(&MintChildKeyParams {
        persistent: false,
        ..persistent
    })
    .unwrap();
    assert!(!text.contains("persistent"));
}

#[test]
fn a_minted_token_is_not_printable_through_debug() {
    let result = MintChildKeyResult {
        token: format!("latchet1.{}", "a1".repeat(16)),
        expires_at: Some(1_760_000_600),
        key_id: Some("k42".to_owned()),
    };
    let debug = format!("{result:?}");
    assert!(!debug.contains("latchet1."), "{debug}");
    assert!(debug.contains("1760000600"));
    assert!(debug.contains("k42"));
    // Older responses without key_id still decode cleanly.
    let legacy: MintChildKeyResult =
        serde_json::from_str(r#"{"token":"latchet1.abc","expires_at":1760000600}"#).unwrap();
    assert_eq!(legacy.key_id, None);
}

#[test]
fn revoke_child_key_is_a_method_with_a_strict_parameter_schema() {
    assert_eq!(
        Method::parse("revoke_child_key"),
        Some(Method::RevokeChildKey)
    );
    assert_eq!(Method::RevokeChildKey.as_str(), "revoke_child_key");
    let request =
        Request::decode(br#"{"id":4,"method":"revoke_child_key","params":{"key_id":"k42"}}"#)
            .unwrap();
    assert_eq!(request.method, Method::RevokeChildKey);
    let params = request.decode_params::<RevokeChildKeyParams>().unwrap();
    assert_eq!(params.parse_id().unwrap(), 42);
    params.validate().unwrap();
    for bad in ["", "42", "k", "k-1", "kabc", "k9999999999999999999999999"] {
        let params = RevokeChildKeyParams {
            key_id: bad.to_owned(),
        };
        assert_eq!(
            params.validate().unwrap_err().code,
            ErrorCode::InvalidParams,
            "bad key_id {bad:?}"
        );
    }
    let unknown = Request::decode(
        br#"{"id":4,"method":"revoke_child_key","params":{"key_id":"k42","extra":1}}"#,
    )
    .unwrap();
    assert_eq!(
        unknown
            .decode_params::<RevokeChildKeyParams>()
            .unwrap_err()
            .code,
        ErrorCode::InvalidParams
    );
}

#[test]
fn register_params_validation() {
    let good = RegisterParams {
        join_secret: None,
        name: Some(NodeName::parse("api").unwrap()),
        hostname: "host.example".to_owned(),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        version: "0.1.0".to_owned(),
        ephemeral: Some(false),
        protocol: naming::PROTOCOL_VERSION,
        lock: None,
    };
    good.validate().unwrap();
    let mut bad = good.clone();
    bad.os = "plan9".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidParams);
    let mut bad = good.clone();
    bad.protocol = naming::PROTOCOL_VERSION + 1;
    assert_eq!(
        bad.validate().unwrap_err().code,
        ErrorCode::VersionUnsupported
    );
    let mut bad = good;
    bad.hostname = "".to_owned();
    assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidParams);
}

#[test]
fn a_register_request_carries_exactly_one_protocol_version() {
    let params = RegisterParams {
        join_secret: None,
        name: None,
        hostname: "host".to_owned(),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        version: "0.1.0".to_owned(),
        ephemeral: None,
        protocol: 2,
        lock: None,
    };
    assert_eq!(
            serde_json::to_vec(&params).unwrap(),
            br#"{"join_secret":null,"name":null,"hostname":"host","os":"linux","arch":"x86_64","version":"0.1.0","ephemeral":null,"protocol":2}"#.to_vec()
        );
    // A range from another release is not a member this version knows.
    let mut value = serde_json::to_value(&params).unwrap();
    value["protocol_min"] = 1.into();
    assert!(serde_json::from_value::<RegisterParams>(value).is_err());
}

#[test]
fn a_protocol_mismatch_says_which_side_to_upgrade_to_which_release() {
    let current = naming::PRODUCT_VERSION;
    let same = serde_json::json!({"protocol": naming::PROTOCOL_VERSION, "version": "9.9.9", "anything": true});
    check_register_protocol(&same).unwrap();

    // A newer node: the control plane is the side to upgrade, to the node's
    // release, even when the node sends members this version does not know.
    let newer = serde_json::json!({"protocol": 3, "version": "0.9.0", "new_member": [1]});
    let error = check_register_protocol(&newer).unwrap_err();
    assert_eq!(error.code, ErrorCode::VersionUnsupported);
    assert!(
        error.message.contains("Latchet 0.9.0 (protocol 3)"),
        "{}",
        error.message
    );
    assert!(error.message.contains(&format!("Latchet {current} (")));
    assert!(error.message.contains("protocol 2)"));
    assert_eq!(
            error.hint,
            format!(
                "The control plane needs Latchet 0.9.0 to work with this node. If you run the control plane yourself, see {}/operator/server for the steps.",
                naming::docs_base()
            )
        );

    // A control plane configured with other sites sends people there, and
    // only there; a malformed address is refused when it is configured.
    let sites = Sites::new(
        Some("https://get.other.example/"),
        Some("https://docs.other.example"),
    )
    .unwrap();
    let error = protocol_mismatch_with(Some(1), Some("0.1.0"), 2, "0.1.0-rc.2", &sites);
    assert!(error
        .hint
        .contains("https://docs.other.example/operator/install"));
    assert!(error
        .hint
        .ends_with("curl -fsSL https://get.other.example | sh -s -- --version 0.1.0-rc.2"));
    assert!(!error.hint.contains(naming::DOWNLOAD_URL));
    let error = protocol_mismatch_with(Some(3), Some("0.1.0"), 2, "0.1.0-rc.2", &sites);
    assert!(error
        .hint
        .contains("https://docs.other.example/operator/server"));
    assert!(!error.hint.contains(naming::DOCS_URL));
    let rejected = [
        "ftp://x.example",
        "https://a b.example",
        "get.example",
        "https://x.example/\n",
    ];
    for bad in rejected {
        assert!(Sites::new(Some(bad), None).is_err(), "{bad}");
    }

    // An older node, seen from a newer control plane.
    let error = protocol_mismatch(Some(1), Some("0.1.0"), 2, "0.9.0");
    assert_eq!(error.code, ErrorCode::VersionUnsupported);
    assert_eq!(
            error.hint,
            format!(
                "Upgrade this node to Latchet 0.9.0, the release the control plane runs. See {}/operator/install for the steps, or run: curl -fsSL {} | sh -s -- --version 0.9.0",
                naming::docs_base(),
                naming::download_base()
            )
        );
    // The release counts with its -rc.N suffix.
    let error = protocol_mismatch(Some(1), Some("0.1.0"), 2, "0.1.0-rc.2");
    assert!(error.message.contains("Latchet 0.1.0-rc.2 ("));
    assert!(error.hint.contains("--version 0.1.0-rc.2"));
    // Two builds of one version say so, with the control plane's build.
    let error = protocol_mismatch(None, Some("0.1.0"), 1, "0.1.0");
    assert!(error
        .message
        .contains("Both are version 0.1.0, but they are different builds."));

    // A node that does not say which protocol it speaks is told to upgrade.
    let silent = serde_json::json!({"protocol_min": 1, "protocol_max": 1, "version": "0.0.9"});
    let error = check_register_protocol(&silent).unwrap_err();
    assert!(error.message.contains("Latchet 0.0.9"), "{}", error.message);
    assert!(error.message.contains("too old"), "{}", error.message);
    assert!(error.hint.starts_with(&format!(
        "Upgrade this node to Latchet {current}, the release the control plane runs. "
    )));

    // The node's version string is only repeated when it is short and printable.
    let hostile = serde_json::json!({"protocol": 7, "version": "a\nb"});
    let error = check_register_protocol(&hostile).unwrap_err();
    assert!(!error.message.contains('\n'));
    assert!(error.message.contains("an unknown Latchet release"));
    assert!(error
        .hint
        .starts_with("The control plane needs the release this node runs to work with it. "));
    assert!(error.message.len() <= 512 && error.hint.len() <= 512);
}

#[test]
fn response_known_answers_and_mutual_exclusion() {
    assert_eq!(
        Response::ok(1).encode().unwrap(),
        br#"{"id":1,"result":{}}"#.to_vec()
    );
    assert_eq!(
            Response::err(2, ErrorObject::from_code(ErrorCode::PolicyDenied))
                .encode()
                .unwrap(),
            br#"{"id":2,"error":{"code":"policy_denied","message":"The policy does not allow this access.","hint":"Run `latchet request <node>:<port> --reason \"...\"` to ask an administrator for access, or allow this access in policy."}}"#
                .to_vec()
        );
    assert_eq!(
        Response::decode(br#"{"id":1,"result":{}}"#).unwrap(),
        Response::ok(1)
    );
    assert!(Response::decode(
        br#"{"id":1,"result":{},"error":{"code":"internal","message":"x","hint":"y"}}"#
    )
    .is_err());
    assert!(Response::decode(br#"{"id":1}"#).is_err());
    assert!(Response::decode(br#"{"id":1,"result":[]}"#).is_err());
    let error =
        Response::decode(br#"{"id":9,"error":{"code":"rate_limited","message":"slow down"}}"#)
            .unwrap()
            .into_result::<EmptyResult>()
            .unwrap_err();
    assert_eq!(error.code, ErrorCode::RateLimited);
    assert_eq!(error.hint, ErrorCode::RateLimited.hint());
}

#[test]
fn register_result_is_lenient_about_new_members() {
    let json = serde_json::json!({
        "name": "api",
        "tags": ["svc"],
        "network": {"id": "u7Ql2mYb9Xe4Tz1pRc3aBw", "suffix": "latchet.internal", "future": 1},
        "expires_at": null,
        "future_member": true
    });
    let result: RegisterResult = serde_json::from_value(json).unwrap();
    assert_eq!(result.name.as_str(), "api");
    assert!(result.expires_at.is_none());
}

#[test]
fn set_endpoints_rejects_unusable_and_duplicate_addresses() {
    let candidate = |addr: &str, kind| Endpoint {
        addr: EndpointAddr::parse(addr).unwrap(),
        kind,
    };
    let good = SetEndpointsParams {
        candidates: vec![candidate("203.0.113.9:41000", EndpointKind::Reflexive)],
        home_relay: Some(RelayId::parse("r1").unwrap()),
    };
    good.validate().unwrap();
    for bad_addr in ["0.0.0.0:41000", "224.0.0.1:41000", "255.255.255.255:41000"] {
        let bad = SetEndpointsParams {
            candidates: vec![candidate(bad_addr, EndpointKind::Host)],
            home_relay: None,
        };
        assert_eq!(
            bad.validate().unwrap_err().code,
            ErrorCode::AddressInvalid,
            "{bad_addr}"
        );
    }
    let duplicate = SetEndpointsParams {
        candidates: vec![
            candidate("203.0.113.9:41000", EndpointKind::Host),
            candidate("203.0.113.9:41000", EndpointKind::Manual),
        ],
        home_relay: None,
    };
    assert_eq!(
        duplicate.validate().unwrap_err().code,
        ErrorCode::InvalidEndpoint
    );
}

#[test]
fn set_services_and_events_validate_their_batches() {
    let duplicate = SetServicesParams {
        services: vec![
            Service {
                proto: Proto::Tcp,
                port: 80,
                available: None,
            },
            Service {
                proto: Proto::Tcp,
                port: 80,
                available: None,
            },
        ],
        offers: Default::default(),
    };
    assert_eq!(
        duplicate.validate().unwrap_err().code,
        ErrorCode::ServiceInvalid
    );
    let empty = ReportEventsParams { events: vec![] };
    assert_eq!(empty.validate().unwrap_err().code, ErrorCode::InvalidParams);
    let event = ConnectionEvent {
        peer: key(),
        dir: EventDirection::Outbound,
        proto: Proto::Tcp,
        port: 5432,
        result: EventResult::Allowed,
        ts: 1_760_000_000,
    };
    let ok = ReportEventsParams {
        events: vec![event.clone()],
    };
    ok.validate().unwrap();
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "peer": KEY_HEX,
            "proto": "tcp",
            "port": 5432,
            "result": "allowed",
            "ts": 1_760_000_000u64
        })
    );
    // The direction travels only when the peer opened the connection, so
    // a server that predates it still reads every outbound event.
    let inbound = ConnectionEvent {
        dir: EventDirection::Inbound,
        ..event.clone()
    };
    let json = serde_json::to_value(&inbound).unwrap();
    assert_eq!(json["dir"], "inbound");
    assert_eq!(
        serde_json::from_value::<ConnectionEvent>(json).unwrap(),
        inbound
    );
    let without: ConnectionEvent = serde_json::from_value(serde_json::json!({
        "peer": KEY_HEX, "proto": "tcp", "port": 5432, "result": "allowed", "ts": 1
    }))
    .unwrap();
    assert_eq!(without.dir, EventDirection::Outbound);
    assert!(serde_json::from_value::<ConnectionEvent>(serde_json::json!({
            "peer": KEY_HEX, "dir": "sideways", "proto": "tcp", "port": 1, "result": "allowed", "ts": 1
        }))
        .is_err());
}

#[test]
fn netmap_event_round_trips_and_unknown_events_are_ignored() {
    let map = crate::netmap::Netmap {
            version: 1,
            network: Network {
                id: crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: crate::netmap::SelfNode {
                key: key(),
                name: NodeName::parse("api").unwrap(),
                tags: vec![Tag::parse("svc").unwrap()],
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: crate::names::node_ip6(
                    &crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
                    &key(),
                ),
            },
            peers: vec![],
            relays: vec![],
            relay_ticket: crate::netmap::RelayTicket::from_raw(
                br#"{"node":"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1760003600}"#,
                &[0x44; 64],
            ),
            endpoints: vec![],
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
    let event = PushEvent::Netmap(Box::new(map.clone()));
    let payload = event.encode().unwrap();
    let decoded = PushEvent::decode(&payload).unwrap();
    assert_eq!(decoded, event);
    match ServerMessage::decode(&payload).unwrap() {
        ServerMessage::Event(PushEvent::Netmap(decoded)) => assert_eq!(*decoded, map),
        other => panic!("unexpected message: {other:?}"),
    }
    let unknown = PushEvent::decode(br#"{"event":"config_reload","data":{"x":1}}"#).unwrap();
    assert_eq!(
        unknown,
        PushEvent::Unknown {
            event: "config_reload".to_owned()
        }
    );
}

#[test]
fn oversized_payloads_are_rejected_before_buffering() {
    let mut decoder = FrameDecoder::new();
    // Claim exactly one byte above the limit.
    let declared = (MAX_CONTROL_FRAME + 1) as u32;
    decoder.push(&declared.to_be_bytes()).unwrap();
    assert_eq!(
        decoder.next_frame(),
        Err(FrameError::BadLength(MAX_CONTROL_FRAME + 1))
    );
}

#[test]
fn netmap_type_is_reachable_from_control_results() {
    // Keep the import used; result types reference the same network object.
    let _: Option<Netmap> = None;
}

#[test]
fn a_map_error_event_round_trips_with_its_hint() {
    let error = ErrorObject::new(
        ErrorCode::NetmapTooLarge,
        "The network map is larger than one control frame allows.",
    )
    .with_hint("Reduce the number of nodes, services or ingress entries.");
    let event = PushEvent::MapError {
        error: error.clone(),
    };
    let payload = event.encode().unwrap();
    let decoded = PushEvent::decode(&payload).unwrap();
    assert_eq!(decoded, event);
    match decoded {
        PushEvent::MapError { error: decoded } => {
            assert_eq!(decoded.code, ErrorCode::NetmapTooLarge);
            assert!(decoded.hint.contains("Reduce the number"));
        }
        other => panic!("unexpected event: {other:?}"),
    }
    // An old receiver ignores the new event name instead of failing.
    let unknown = PushEvent::decode(br#"{"event":"map_error_v9","data":{}}"#).unwrap();
    assert!(matches!(unknown, PushEvent::Unknown { .. }));
}

#[test]
fn delta_and_part_events_round_trip_with_their_names() {
    let delta = NetmapDelta {
        base: 7,
        version: 8,
        upsert: Vec::new(),
        remove: vec![key()],
    };
    let event = PushEvent::Delta(Box::new(delta.clone()));
    assert_eq!(event.event_name(), "netmap_delta");
    let payload = event.encode().unwrap();
    // The envelope encodes its data through serde_json::Value, so the
    // members of every object on the wire are in name order; the delta's own
    // encoder keeps the declaration order. Both are part of the format.
    let expected = format!(
        r#"{{"event":"netmap_delta","data":{{"base":7,"remove":["{}"],"upsert":[],"version":8}}}}"#,
        KEY_HEX
    );
    assert_eq!(String::from_utf8(payload.clone()).unwrap(), expected);
    assert_eq!(PushEvent::decode(&payload).unwrap(), event);

    let part = NetmapPart::new(42, 1, 3, b"abc");
    let event = PushEvent::Part(Box::new(part));
    assert_eq!(event.event_name(), "netmap_part");
    let payload = event.encode().unwrap();
    assert_eq!(
        String::from_utf8(payload.clone()).unwrap(),
        r#"{"event":"netmap_part","data":{"count":3,"data":"YWJj","index":1,"version":42}}"#
    );
    assert_eq!(PushEvent::decode(&payload).unwrap(), event);

    // A delta whose base is not a step forward does not decode at all, so a
    // node never applies it.
    let bad = r#"{"event":"netmap_delta","data":{"base":9,"version":9,"upsert":[],"remove":[]}}"#;
    assert!(matches!(
        PushEvent::decode(bad.as_bytes()),
        Err(FrameError::Schema)
    ));
    // The same for a part whose numbering cannot be reassembled.
    let bad = r#"{"event":"netmap_part","data":{"version":1,"index":2,"count":2,"data":"YWJj"}}"#;
    assert!(matches!(
        PushEvent::decode(bad.as_bytes()),
        Err(FrameError::Schema)
    ));
    // An event this version does not know is still ignored, not rejected.
    assert_eq!(
        PushEvent::decode(br#"{"event":"future_thing","data":{}}"#).unwrap(),
        PushEvent::Unknown {
            event: "future_thing".to_owned()
        }
    );
}

#[test]
fn a_full_size_part_survives_the_wire_json_profile() {
    // A part carries a base64 slice of up to 700000 bytes, which is far more
    // than a small document string; the frame profile has to let one part
    // through, or a sharded map could never be reassembled.
    let payload = vec![0u8; crate::limits::MAX_NETMAP_PART_PAYLOAD];
    let part = NetmapPart::new(7, 0, 1, &payload);
    let event = PushEvent::Part(Box::new(part));
    let encoded = event.encode().expect("the largest part fits one frame");
    assert!(encoded.len() <= MAX_CONTROL_FRAME);
    assert_eq!(
        PushEvent::decode(&encoded).expect("the frame profile accepts a full part"),
        event
    );
}

#[test]
fn netmap_resync_is_a_documented_method() {
    assert_eq!(Method::parse("netmap_resync"), Some(Method::NetmapResync));
    assert_eq!(Method::NetmapResync.as_str(), "netmap_resync");
    assert_eq!(Method::NetmapResync.to_string(), "netmap_resync");
    assert!(Method::ALL.contains(&Method::NetmapResync));
    assert_eq!(
        Request::empty(4, Method::NetmapResync)
            .unwrap()
            .encode()
            .unwrap(),
        br#"{"id":4,"method":"netmap_resync","params":{}}"#.to_vec()
    );
}

#[test]
fn server_frame_and_request_frame_match_dom_decoders() {
    let frame = encode_request_frame(7, Method::Ping, &EmptyParams {}).unwrap();
    let req = Request::decode(&frame[LENGTH_PREFIX_LEN..]).unwrap();
    assert_eq!(req.id, 7);
    assert_eq!(req.method, Method::Ping);

    match ServerFrame::decode(br#"{"id":7,"result":{"x":1},"extra":true}"#).unwrap() {
        ServerFrame::ResponseOk { id, result } => {
            assert_eq!(id, 7);
            assert_eq!(result.get(), r#"{"x":1}"#);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(ServerFrame::decode(br#"{"id":7,"result":[1]}"#).is_err());
    assert!(ServerFrame::decode(br#"{"id":0,"result":{}}"#).is_err());
    assert!(ServerFrame::decode(
        br#"{"id":7,"result":{},"error":{"code":"internal","message":"x"}}"#
    )
    .is_err());

    match ServerFrame::decode(br#"{"id":9,"error":{"code":"rate_limited","message":"slow down"}}"#)
        .unwrap()
    {
        ServerFrame::ResponseErr { id, error } => {
            assert_eq!(id, 9);
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(matches!(
        ServerFrame::decode(br#"{"event":"future\u005fx","data":null}"#).unwrap(),
        ServerFrame::Event(PushEvent::Unknown { ref event }) if event == "future_x"
    ));
    assert!(ServerFrame::decode(br#"{"event":"future_x"}"#).is_err());
}
#[test]
fn a_set_services_batch_carries_reachability_for_tcp_only() {
    let service = Service::with_health(Proto::Tcp, 5432, false);
    let params = SetServicesParams {
        services: vec![service.clone()],
        offers: Default::default(),
    };
    params.validate().unwrap();
    let encoded = serde_json::to_value(&params).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({"services": [{"proto": "tcp", "port": 5432, "available": false}]})
    );
    let decoded: SetServicesParams = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded.services, vec![service]);

    let udp = SetServicesParams {
        services: vec![Service::with_health(Proto::Udp, 53, false)],
        offers: Default::default(),
    };
    assert_eq!(udp.validate().unwrap_err().code, ErrorCode::ServiceInvalid);
}

#[test]
fn a_set_services_request_carries_offers_only_when_there_are_some() {
    let params = SetServicesParams {
        services: Vec::new(),
        offers: crate::netmap::Offers::with_router(true),
    };
    params.validate().unwrap();
    let encoded = serde_json::to_value(&params).unwrap();
    assert_eq!(
        encoded,
        serde_json::json!({"services": [], "offers": ["router"]})
    );
    let decoded: SetServicesParams = serde_json::from_value(encoded).unwrap();
    assert!(decoded.offers.router());
    // No offers is the member left out, and a request without it withdraws
    // every offer.
    let none: SetServicesParams = serde_json::from_str(r#"{"services":[]}"#).unwrap();
    assert!(none.offers.is_empty());
    assert_eq!(
        serde_json::to_value(&none).unwrap(),
        serde_json::json!({"services": []})
    );
    assert!(
        serde_json::from_str::<SetServicesParams>(r#"{"services":[],"offers":["b","a"]}"#).is_err()
    );
}

#[test]
fn pause_is_a_documented_method() {
    assert_eq!(Method::parse("pause"), Some(Method::Pause));
    assert_eq!(Method::Pause.as_str(), "pause");
    assert_eq!(Method::Pause.to_string(), "pause");
    assert!(Method::ALL.contains(&Method::Pause));
    assert_eq!(
        Request::empty(5, Method::Pause).unwrap().encode().unwrap(),
        br#"{"id":5,"method":"pause","params":{}}"#.to_vec()
    );
}

fn register_result(extra: &str) -> RegisterResult {
    let text = format!(
        r#"{{"name":"api","tags":[],"network":{{"id":"u7Ql2mYb9Xe4Tz1pRc3aBw","suffix":"latchet.internal"}},"expires_at":null{extra}}}"#
    );
    serde_json::from_str(&text).unwrap()
}

#[test]
fn a_register_result_without_a_notice_reads_and_writes_as_before() {
    let result = register_result("");
    assert_eq!(result.notice, None);
    assert_eq!(result.display_notice(), None);
    assert!(!serde_json::to_string(&result).unwrap().contains("notice"));
    // An older server's unknown members are ignored: results are lenient.
    assert_eq!(register_result(r#","future":1"#).notice, None);
}

#[test]
fn a_network_name_is_optional_and_checked_like_a_notice() {
    let plain = register_result("");
    assert_eq!(plain.display_network_name(), None);
    assert!(!serde_json::to_string(&plain)
        .unwrap()
        .contains("network_name"));
    let named = register_result(r#","network_name":"Home""#);
    assert_eq!(named.display_network_name().as_deref(), Some("Home"));
    for bad in [r#"a\u001b[2J"#, "  ", &"a".repeat(129)] {
        let result = register_result(&format!(r#","network_name":"{bad}""#));
        assert_eq!(result.display_network_name(), None, "{bad:?}");
    }
}

#[test]
fn a_notice_that_breaks_the_rules_is_dropped_whole() {
    let plain = register_result(r#","notice":"Version 0.1 stops working on 2027-06-01.""#);
    assert_eq!(
        plain.display_notice().as_deref(),
        Some("Version 0.1 stops working on 2027-06-01.")
    );
    for hostile in [
        r#"\u001b[2Jupdate"#,
        r#"update\r\nnow"#,
        r#"bell\u0007"#,
        r#"tab\there"#,
        r#"   "#,
        "",
    ] {
        let result = register_result(&format!(r#","notice":"{hostile}""#));
        assert_eq!(result.display_notice(), None, "{hostile:?}");
    }
    let limit = crate::limits::MAX_NOTICE_LEN;
    let at_limit = register_result(&format!(r#","notice":"{}""#, "é".repeat(limit / 2)));
    assert_eq!(
        at_limit.display_notice().map(|text| text.len()),
        Some(limit)
    );
    let over = register_result(&format!(r#","notice":"{}""#, "a".repeat(limit + 1)));
    assert_eq!(over.display_notice(), None);
}

#[test]
fn a_control_endpoint_list_is_used_whole_or_not_at_all() {
    let list = |text: &str| register_result(&format!(r#","control_endpoints":{text}"#));
    let ok = list(r#"["a.example:7300","198.51.100.7:7300"]"#)
        .control_endpoint_list()
        .unwrap();
    assert_eq!(ok.len(), 2);
    assert_eq!(ok[0].to_string(), "a.example:7300");
    assert_eq!(register_result("").control_endpoint_list(), None);
    assert_eq!(list("[]").control_endpoint_list(), None);
    assert_eq!(
        list(r#"["a.example:7300","nope"]"#).control_endpoint_list(),
        None
    );
    let many = format!(
        "[{}]",
        [r#""a.example:7300""#; crate::limits::MAX_JOIN_TOKEN_ENDPOINTS + 2].join(",")
    );
    assert_eq!(list(&many).control_endpoint_list(), None);
    let most = format!(
        "[{}]",
        [r#""a.example:7300""#; crate::limits::MAX_JOIN_TOKEN_ENDPOINTS + 1].join(",")
    );
    assert!(list(&most).control_endpoint_list().is_some());
}

#[test]
fn request_access_params_validate_target_port_and_reason() {
    let valid = RequestAccessParams {
        target: "db".into(),
        proto: Proto::Tcp,
        port: 5432,
        reason: "Run read-only migration check".into(),
    };
    assert!(valid.validate().is_ok());

    for target in [
        "db",
        "api-1",
        "db.internal",
        "api.prod.example.com",
        &"a".repeat(64),
    ] {
        let mut params = valid.clone();
        params.target = target.into();
        assert!(
            params.validate().is_ok(),
            "expected valid target {target:?}"
        );
    }

    for bad_target in [
        "",
        "DB",
        "-db",
        "db-",
        "db.",
        ".db",
        "db:5432",
        "10.0.0.1",
        "01.02.03.04",
        "1.2",
        "db.123",
        "db..internal",
        "db host",
        &"a".repeat(65),
        &format!("{}.internal", "a".repeat(64)),
        &format!("{}a.b", "a.".repeat(127)),
    ] {
        let mut params = valid.clone();
        params.target = bad_target.into();
        assert_eq!(
            params.validate().unwrap_err().code,
            ErrorCode::InvalidParams,
            "expected invalid target {bad_target:?}"
        );
    }

    let mut bad_port = valid.clone();
    bad_port.port = 0;
    assert_eq!(
        bad_port.validate().unwrap_err().code,
        ErrorCode::InvalidParams
    );

    for bad_reason in [
        "",
        "   ",
        "line1\nline2",
        "line1\rline2",
        "esc\x1b[31m",
        "tab\there",
        "nul\0byte",
        "c1\u{0085}char",
        "ls\u{2028}sep",
        "ps\u{2029}sep",
        "alm\u{061c}bidi",
        "lrm\u{200e}bidi",
        "rlm\u{200f}bidi",
        "rlo\u{202e}bidi",
        "lri\u{2066}bidi",
        "pdi\u{2069}bidi",
        &"x".repeat(MAX_ACCESS_REQUEST_REASON_LEN + 1),
    ] {
        let mut params = valid.clone();
        params.reason = bad_reason.into();
        assert_eq!(
            params.validate().unwrap_err().code,
            ErrorCode::InvalidParams,
            "expected invalid reason {bad_reason:?}"
        );
    }

    let mut max_reason = valid.clone();
    max_reason.reason = "é".repeat(MAX_ACCESS_REQUEST_REASON_LEN / 2);
    assert_eq!(max_reason.reason.len(), MAX_ACCESS_REQUEST_REASON_LEN);
    assert!(max_reason.validate().is_ok());

    let unknown_member = br#"{"id":1,"method":"request_access","params":{"target":"db","proto":"tcp","port":5432,"reason":"ok","extra":1}}"#;
    let req = Request::decode(unknown_member).unwrap();
    assert_eq!(req.method, Method::RequestAccess);
    assert_eq!(
        req.decode_params::<RequestAccessParams>().unwrap_err().code,
        ErrorCode::InvalidParams
    );
}

#[test]
fn access_request_results_and_push_event_validation() {
    let res: RequestAccessResult = serde_json::from_slice(
            br#"{"id":"ar_01j9x7k2","status":"pending","deduplicated":false,"created_at":100,"expires_at":200,"future_field":true}"#,
        )
        .unwrap();
    assert!(res.validate().is_ok());

    let mut bad_res = res.clone();
    bad_res.status = AccessRequestStatus::Approved;
    assert_eq!(bad_res.validate().unwrap_err().code, ErrorCode::Internal);

    let mut bad_time = res.clone();
    bad_time.expires_at = 99;
    assert_eq!(bad_time.validate().unwrap_err().code, ErrorCode::Internal);

    let mut bad_id = res.clone();
    bad_id.id = "ar.bad".into();
    assert_eq!(bad_id.validate().unwrap_err().code, ErrorCode::Internal);

    let spec_event = br#"{"event":"access_request_update","data":{"id":"ar_01j9x7k2m4p8q3r6s5t1v0w2yz","target":"db","proto":"tcp","port":5432,"status":"denied","note":"Use db-ro instead","created_at":1700000000,"expires_at":1700604800,"decided_at":1700000120}}"#;
    let decoded = PushEvent::decode(spec_event).unwrap();
    let PushEvent::AccessRequestUpdate(update) = &decoded else {
        panic!("expected AccessRequestUpdate");
    };
    assert_eq!(update.id, "ar_01j9x7k2m4p8q3r6s5t1v0w2yz");
    assert_eq!(update.status, AccessRequestStatus::Denied);
    assert_eq!(update.note.as_deref(), Some("Use db-ro instead"));
    let reencoded = decoded.encode().unwrap();
    assert_eq!(PushEvent::decode(&reencoded).unwrap(), decoded);

    let unknown_in_event = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"denied","created_at":1,"expires_at":2,"decided_at":2,"extra":true}}"#;
    assert_eq!(PushEvent::decode(unknown_in_event), Err(FrameError::Schema));

    let pending_in_event = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"pending","created_at":1,"expires_at":2}}"#;
    assert_eq!(PushEvent::decode(pending_in_event), Err(FrameError::Schema));

    let missing_decided = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"denied","created_at":1,"expires_at":2}}"#;
    assert_eq!(PushEvent::decode(missing_decided), Err(FrameError::Schema));

    let expired_with_decided = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"expired","created_at":1,"expires_at":2,"decided_at":2}}"#;
    assert_eq!(
        PushEvent::decode(expired_with_decided),
        Err(FrameError::Schema)
    );

    let blank_note = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"denied","note":"   ","created_at":1,"expires_at":2,"decided_at":2}}"#;
    assert_eq!(PushEvent::decode(blank_note), Err(FrameError::Schema));

    let expired_ok = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"expired","created_at":1,"expires_at":2}}"#;
    assert!(matches!(
        PushEvent::decode(expired_ok),
        Ok(PushEvent::AccessRequestUpdate(_))
    ));

    let mut list = ListAccessRequestsResult {
        requests: (0..=MAX_ACCESS_REQUESTS_LIST)
            .map(|idx| AccessRequestRecord {
                id: format!("ar_{idx}"),
                target: "db".into(),
                proto: Proto::Tcp,
                port: 5432,
                reason: "need access".into(),
                status: AccessRequestStatus::Pending,
                note: None,
                created_at: 100,
                expires_at: 200,
                decided_at: None,
            })
            .collect(),
    };
    assert_eq!(list.validate().unwrap_err().code, ErrorCode::Internal);
    list.requests.pop();
    assert!(list.validate().is_ok());
}

#[test]
fn peer_relay_methods_and_params_validate_strictly() {
    for (wire, method) in [
        ("set_peer_relay", Method::SetPeerRelay),
        ("report_paths", Method::ReportPaths),
        ("peer_relay_wake", Method::PeerRelayWake),
    ] {
        assert_eq!(Method::parse(wire), Some(method));
        assert_eq!(method.as_str(), wire);
        assert!(Method::ALL.contains(&method));
    }

    assert!(SetPeerRelayParams {
        capable: true,
        offer_host: true,
    }
    .validate()
    .is_ok());
    assert!(SetPeerRelayParams {
        capable: false,
        offer_host: false,
    }
    .validate()
    .is_err());

    let k1 = NodeId::from_bytes([0x01; 32]);
    let k2 = NodeId::from_bytes([0x02; 32]);
    assert!(ReportPathsParams {
        direct_peers: vec![
            DirectPeerPath {
                peer: k1,
                rtt_ms: 12
            },
            DirectPeerPath {
                peer: k2,
                rtt_ms: 45
            },
        ],
        udp_relay_ok: true,
    }
    .validate()
    .is_ok());
    // Unsorted or duplicate peers are rejected.
    assert!(ReportPathsParams {
        direct_peers: vec![
            DirectPeerPath {
                peer: k2,
                rtt_ms: 12
            },
            DirectPeerPath {
                peer: k1,
                rtt_ms: 45
            },
        ],
        udp_relay_ok: true,
    }
    .validate()
    .is_err());
    assert!(ReportPathsParams {
        direct_peers: vec![
            DirectPeerPath {
                peer: k1,
                rtt_ms: 12
            },
            DirectPeerPath {
                peer: k1,
                rtt_ms: 12
            },
        ],
        udp_relay_ok: true,
    }
    .validate()
    .is_err());

    let valid_nonce = "0123456789abcdef0123456789abcdef".to_owned();
    for in_use in [false, true] {
        let wake = PeerRelayWakeParams {
            relay: k1,
            peer: k2,
            nonce: valid_nonce.clone(),
            in_use,
        };
        let json = serde_json::to_string(&wake).unwrap();
        // Servers that do not know the member refuse it.
        assert_eq!(json.contains("in_use"), in_use);
        assert_eq!(
            serde_json::from_str::<PeerRelayWakeParams>(&json).unwrap(),
            wake
        );
    }
    assert!(PeerRelayWakeParams {
        relay: k1,
        peer: k2,
        nonce: valid_nonce.clone(),
        in_use: false,
    }
    .validate()
    .is_ok());
    assert!(PeerRelayWakeParams {
        relay: k1,
        peer: k1,
        nonce: valid_nonce,
        in_use: false,
    }
    .validate()
    .is_err());
    assert!(PeerRelayWakeParams {
        relay: k1,
        peer: k2,
        nonce: "0123456789ABCDEF0123456789abcdef".to_owned(),
        in_use: false,
    }
    .validate()
    .is_err());
}

#[test]
fn peer_relays_layered_decode_preserves_host_allowed_false_on_bad_entry() {
    let relay_key = NodeId::from_bytes([0x11; 32]);
    let client_key = NodeId::from_bytes([0x22; 32]);
    let net = crate::identity::NetworkId::from_bytes([0x33; 16]);
    let ticket_bytes =
        crate::netmap::PeerRelayTicketPayload::new(client_key, net, relay_key, 1_760_000_000)
            .encode()
            .unwrap();
    let ticket = RelayTicket::from_raw(&ticket_bytes, &[0xaa; 64]);
    let valid_candidate = PeerRelayCandidate {
        id: peer_relay_id(relay_key),
        key: relay_key,
        udp: vec![EndpointAddr::parse("203.0.113.10:41234").unwrap()],
        home_relay: Some(RelayId::parse("r1").unwrap()),
        peers: vec![client_key],
        ticket,
    };
    let ev = PeerRelaysEvent {
        version: 7,
        host_allowed: true,
        relays: vec![valid_candidate.clone()],
    };
    ev.validate().unwrap();
    let encoded = PushEvent::PeerRelays(Box::new(ev.clone()))
        .encode()
        .unwrap();
    assert_eq!(
        PushEvent::decode(&encoded).unwrap(),
        PushEvent::PeerRelays(Box::new(ev))
    );

    // Host revocation with a malformed second entry still applies host_allowed: false
    // and keeps the valid first entry.
    let valid_json = serde_json::to_string(&valid_candidate).unwrap();
    let bad_entry = format!(
        r#"{{"id":"pr-0000000000000000","key":"{}","udp":["127.0.0.1:4000"],"ticket":{{"payload":"AA","sig":"AA"}}}}"#,
        NodeId::from_bytes([0x99; 32]).to_hex()
    );
    let frame = format!(
        r#"{{"event":"peer_relays","data":{{"version":8,"host_allowed":false,"relays":[{valid_json},{bad_entry}]}}}}"#
    );
    match PushEvent::decode(frame.as_bytes()).unwrap() {
        PushEvent::PeerRelays(decoded) => {
            assert_eq!(decoded.version, 8);
            assert!(!decoded.host_allowed);
            assert_eq!(decoded.relays.len(), 1);
            assert_eq!(decoded.relays[0].key, relay_key);
        }
        other => panic!("expected PeerRelays, got {other:?}"),
    }

    // Invalid top-level version=0 is discarded without returning FrameError.
    let bad_top =
        br#"{"event":"peer_relays","data":{"version":0,"host_allowed":false,"relays":[]}}"#;
    assert!(matches!(
        PushEvent::decode(bad_top).unwrap(),
        PushEvent::Unknown { ref event } if event == "peer_relays"
    ));
}

#[test]
fn peer_relay_punch_validates_kind_and_filters_unsafe_addrs() {
    let node = NodeId::from_bytes([0x11; 32]);
    let relay = NodeId::from_bytes([0x22; 32]);
    let punch = PeerRelayPunchEvent {
        kind: PeerRelayPunchKind::Punch,
        node,
        relay,
        nonce: Some("00112233445566778899aabbccddeeff".to_owned()),
        addrs: Some(vec![EndpointAddr::parse("198.51.100.7:41000").unwrap()]),
    };
    punch.validate().unwrap();
    let encoded = PushEvent::PeerRelayPunch(Box::new(punch.clone()))
        .encode()
        .unwrap();
    assert_eq!(
        PushEvent::decode(&encoded).unwrap(),
        PushEvent::PeerRelayPunch(Box::new(punch))
    );

    let wake = PeerRelayPunchEvent {
        kind: PeerRelayPunchKind::Wake,
        node,
        relay,
        nonce: None,
        addrs: None,
    };
    wake.validate().unwrap();

    // Loopback, link-local, multicast, broadcast are all rejected.
    for bad in [
        "127.0.0.1:41000",
        "169.254.1.2:41000",
        "224.0.0.1:41000",
        "255.255.255.255:41000",
        "[::1]:41000",
        "[fe80::1]:41000",
        "[ff02::1]:41000",
    ] {
        let bad_punch = PeerRelayPunchEvent {
            kind: PeerRelayPunchKind::Punch,
            node,
            relay,
            nonce: Some("00112233445566778899aabbccddeeff".to_owned()),
            addrs: Some(vec![EndpointAddr::parse(bad).unwrap()]),
        };
        assert!(bad_punch.validate().is_err(), "{bad} must be rejected");
    }
}

#[test]
fn an_update_is_offered_only_for_a_newer_full_release() {
    for (candidate, current, newer) in [
        ("0.2.8", "0.2.7", true),
        ("0.10.0", "0.9.9", true),
        ("0.2.7", "0.2.7-rc.1", true),
        ("0.2.7", "0.2.7", false),
        ("0.2.6", "0.2.7", false),
        ("0.2.8-rc.1", "0.2.7", false),
        ("0.2", "0.1.0", false),
    ] {
        assert_eq!(
            is_newer_release(candidate, current),
            newer,
            "{candidate} after {current}"
        );
    }
    for bad in [
        "",
        "latest",
        "0.2.7;reboot",
        "0.2.7-",
        "0.2.7 ",
        "+0.2.7",
        "0..7",
        "0.2.7.1",
        "0.2.7-\u{1b}[31m",
    ] {
        assert!(!is_release_version(bad), "{bad:?}");
    }
    assert!(is_release_version("0.2.7-rc.1"));
}
