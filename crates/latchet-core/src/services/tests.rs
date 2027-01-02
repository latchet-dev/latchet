use super::*;
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(feature = "daemon")]
use latchet_proto::identity::{NodeName, Tag};
use std::sync::Mutex;

fn basic(user: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{user}:{password}")))
}

#[test]
fn an_authority_needs_a_host_and_a_usable_port() {
    assert_eq!(split_authority("api:80"), Some(("api".to_owned(), 80)));
    assert_eq!(
        split_authority("100.64.0.7:5432"),
        Some(("100.64.0.7".to_owned(), 5432))
    );
    for bad in ["", "api", "api:", ":80", "api:0", "api:70000", "[::1]:80"] {
        assert!(split_authority(bad).is_none(), "{bad}");
    }
    let long = format!("{}:80", "a".repeat(254));
    assert!(split_authority(&long).is_none());
}

#[test]
fn the_head_ends_after_the_first_empty_line() {
    assert_eq!(find_head_end(b"a\r\n\r\nb"), Some(5));
    assert_eq!(find_head_end(b"a\r\nb"), None);
    assert_eq!(find_head_end(b"\r\n\r\n"), Some(4));
}

#[test]
fn the_token_is_accepted_alone_or_as_credentials() {
    let test_token = hex::encode([0x4c; 16]);
    let token = test_token.as_str();
    assert!(secret_matches(token.as_bytes(), token));
    assert!(secret_matches(format!("{token}:").as_bytes(), token));
    assert!(secret_matches(format!("{token}:{token}").as_bytes(), token));
    assert!(!secret_matches(b"wrong", token));
    assert!(!secret_matches(format!("wrong:{token}").as_bytes(), token));
    assert!(!secret_matches(format!("{token}:wrong").as_bytes(), token));
    assert!(!secret_matches(token.as_bytes(), "a-different-token"));
}

#[test]
fn basic_authorization_carries_the_token() {
    let test_token = hex::encode([0x4c; 16]);
    let token = test_token.as_str();
    assert!(basic_token_matches(&basic(token, token), token));
    assert!(basic_token_matches(&basic(token, ""), token));
    assert!(!basic_token_matches(&basic("other", "other"), token));
    assert!(!basic_token_matches("Bearer abc", token));
    assert!(!basic_token_matches("Basic not-base64!", token));
}

#[test]
fn the_denied_page_names_a_command_only_where_there_is_one() {
    let target = ProxyTarget {
        host: "api".to_owned(),
        port: 80,
    };
    let error = ErrorObject::from_code(ErrorCode::PolicyDenied);
    let reject = http_target_error(&target, &error);
    let page = std::str::from_utf8(reject.reply()).expect("text");
    assert_eq!(page.contains("latchet request"), cfg!(feature = "daemon"));
    assert!(page.contains("administrator"));
}

#[test]
fn proxy_failures_map_to_the_protocol_status() {
    let denied = ErrorObject::new(ErrorCode::PolicyDenied, "denied");
    assert_eq!(http_status_for(&denied), (403, "Forbidden"));
    assert_eq!(socks5_status_for(&denied), 0x02);
    let missing = ErrorObject::new(ErrorCode::PortNotPublished, "missing");
    assert_eq!(http_status_for(&missing), (502, "Port Not Published"));
    assert_eq!(socks5_status_for(&missing), 0x05);
    // Clients see only the status, so an offline peer and a closed port
    // must not look alike.
    let offline = ErrorObject::new(ErrorCode::PeerUnreachable, "offline");
    assert_eq!(socks5_status_for(&offline), 0x04);
    assert_eq!(http_status_for(&offline), (502, "Peer Unreachable"));
    let timeout_error = ErrorObject::new(ErrorCode::Timeout, "slow");
    assert_eq!(http_status_for(&timeout_error), (504, "Gateway Timeout"));
    assert_eq!(socks5_status_for(&timeout_error), 0x06);
}

#[test]
fn a_proxy_failure_says_why_in_the_body() {
    let target = ProxyTarget {
        host: "api".to_owned(),
        port: 8000,
    };
    let error = ErrorObject::new(ErrorCode::PortNotPublished, "The port is not published.");
    let reject = http_target_error(&target, &error);
    let reply = std::str::from_utf8(reject.reply()).expect("text");
    let (head, body) = reply.split_once("\r\n\r\n").expect("a head and a body");
    assert!(head.starts_with("HTTP/1.1 502 Port Not Published\r\n"));
    assert!(head.contains(&format!("Content-Length: {}\r\n", body.len())));
    assert!(body.starts_with("Latchet could not open api:8000.\nThe port is not published.\n"));
    assert!(body.contains(&error.hint));
}

fn http_head(request: &str) -> Vec<u8> {
    format!("{request}\r\n\r\n").into_bytes()
}

#[test]
fn a_connect_head_is_parsed_with_the_token() {
    let test_token = hex::encode([0x4c; 16]);
    let token = test_token.as_str();
    let credentials = BASE64.encode(format!("{token}:{token}"));
    let head = http_head(&format!(
        "CONNECT api:8000 HTTP/1.1\r\nHost: api:8000\r\nProxy-Authorization: Basic {credentials}"
    ));
    let target = parse_http_connect(&head, token).expect("connect");
    assert_eq!(target.host, "api");
    assert_eq!(target.port, 8000);
}

#[test]
fn a_connect_head_without_the_token_needs_authentication() {
    let head = http_head("CONNECT api:8000 HTTP/1.1\r\nHost: api:8000");
    let reject = parse_http_connect(&head, "0123456789abcdef").expect_err("refused");
    assert!(reject.reply().starts_with(b"HTTP/1.1 407"));
    assert!(reject.reply().ends_with(b"\r\n\r\n"));
}

#[test]
fn a_connect_head_that_is_not_a_request_is_refused() {
    let test_token = hex::encode([0x4c; 16]);
    let token = test_token.as_str();
    assert!(parse_http_connect(&http_head("GET / HTTP/1.1"), token).is_err());
    assert!(parse_http_connect(&http_head("CONNECT api HTTP/1.1"), token).is_err());
    assert!(parse_http_connect(b"", token).is_err());
    assert!(parse_http_connect(&http_head("CONNECT api:0 HTTP/1.1"), token).is_err());
}

#[test]
fn a_connect_head_longer_than_the_limit_is_refused() {
    let mut head = b"CONNECT ".to_vec();
    head.extend(std::iter::repeat_n(b'a', PROXY_HEADER_LIMIT));
    let reject = parse_http_connect(&head, "token").expect_err("too large");
    assert!(reject.reply().starts_with(b"HTTP/1.1 431"));
}

#[test]
fn a_socks5_greeting_offers_user_pass_authentication() {
    assert_eq!(parse_socks5_greeting(&[5, 1, 2]).expect("method"), 2);
    assert_eq!(parse_socks5_greeting(&[5, 2, 0, 2]).expect("method"), 2);
    let refused = parse_socks5_greeting(&[5, 1, 0]).expect_err("no method");
    assert_eq!(refused.reply(), &[5, 0xff]);
    assert!(parse_socks5_greeting(&[5]).is_err());
    assert!(parse_socks5_greeting(&[]).is_err());
    assert!(parse_socks5_greeting(&[4, 1, 2]).is_err());
}

#[test]
fn a_socks5_auth_requires_the_token() {
    let test_token = hex::encode([0x4c; 16]);
    let token = test_token.as_str();
    let mut accepted = vec![1, token.len() as u8];
    accepted.extend_from_slice(token.as_bytes());
    accepted.push(token.len() as u8);
    accepted.extend_from_slice(token.as_bytes());
    parse_socks5_auth(&accepted, token).expect("accepted");

    let mut wrong = vec![1, token.len() as u8];
    wrong.extend_from_slice(token.as_bytes());
    wrong.push(token.len() as u8);
    wrong.extend_from_slice(b"wrong");
    let refused = parse_socks5_auth(&wrong, token).expect_err("wrong password");
    assert_eq!(refused.reply(), &[1, 1]);
    assert!(parse_socks5_auth(&[1, 200], token).is_err());
    assert!(parse_socks5_auth(&[2, 0, 0], token).is_err());
    assert!(parse_socks5_auth(&[], token).is_err());
}

#[test]
fn a_socks5_connect_request_accepts_ipv4_and_names() {
    let ipv4 = [5u8, 1, 0, 1, 100, 64, 0, 7, 0x1f, 0x90];
    let target = parse_socks5_request(&ipv4).expect("ipv4");
    assert_eq!(target.host, "100.64.0.7");
    assert_eq!(target.port, 8080);

    let mut domain = vec![5u8, 1, 0, 3, 3];
    domain.extend_from_slice(b"api");
    domain.extend_from_slice(&8000u16.to_be_bytes());
    let target = parse_socks5_request(&domain).expect("domain");
    assert_eq!(target.host, "api");
    assert_eq!(target.port, 8000);

    // IPv6, other commands and truncated requests are refused.
    assert_eq!(
        parse_socks5_request(&[5, 1, 0, 4, 0, 1])
            .expect_err("ipv6")
            .reply()[1],
        0x08
    );
    assert_eq!(
        parse_socks5_request(&[5, 2, 0, 1])
            .expect_err("bind")
            .reply()[1],
        0x07
    );
    assert!(parse_socks5_request(&[5, 1, 0, 1, 1]).is_err());
    assert!(parse_socks5_request(&[]).is_err());
    // A zero length domain is malformed, never an empty host.
    assert!(parse_socks5_request(&[5, 1, 0, 3, 0, 0, 80]).is_err());
    // The whole request is refused when the name is not UTF-8.
    let mut bad = vec![5u8, 1, 0, 3, 1, 0xff];
    bad.extend_from_slice(&8000u16.to_be_bytes());
    assert!(parse_socks5_request(&bad).is_err());
}

#[cfg(feature = "daemon")]
fn peer(name: &str, tags: &[&str], ip6: Ipv6Addr) -> PeerInfo {
    PeerInfo {
        key: NodeId::from_bytes([7u8; 32]),
        name: NodeName::parse(name).expect("name"),
        tags: tags
            .iter()
            .map(|tag| Tag::parse(tag).expect("tag"))
            .collect(),
        ip6,
        shared: false,
    }
}

/// What a minimal PROXY v2 reader finds in a header.
#[cfg(feature = "daemon")]
struct ParsedProxy {
    family: u8,
    source: Ipv6Addr,
    destination: Ipv6Addr,
    source_port: u16,
    destination_port: u16,
    tlvs: Vec<(u8, Vec<u8>)>,
}

/// An independent reader written from the PROXY protocol text, not from
/// the builder: it checks the signature, the version and command, the
/// length field against the buffer, and walks the TLVs to the end.
#[cfg(feature = "daemon")]
fn parse_proxy_v2(header: &[u8]) -> ParsedProxy {
    assert_eq!(&header[..12], b"\r\n\r\n\x00\r\nQUIT\n");
    assert_eq!(header[12], 0x21, "version 2, PROXY command");
    let family = header[13];
    let length = usize::from(u16::from_be_bytes([header[14], header[15]]));
    assert_eq!(header.len(), 16 + length, "the length covers the rest");
    assert!(length >= 36);
    let body = &header[16..];
    let address = |at: usize| {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&body[at..at + 16]);
        Ipv6Addr::from(bytes)
    };
    let port = |at: usize| u16::from_be_bytes([body[at], body[at + 1]]);
    let mut tlvs = Vec::new();
    let mut rest = &body[36..];
    while !rest.is_empty() {
        let size = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        tlvs.push((rest[0], rest[3..3 + size].to_vec()));
        rest = &rest[3 + size..];
    }
    ParsedProxy {
        family,
        source: address(0),
        destination: address(16),
        source_port: port(32),
        destination_port: port(34),
        tlvs,
    }
}

#[cfg(feature = "daemon")]
fn v6(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfdaa, 0xb2e9, 0x7684, 0x358e, 0, 0, 0, last)
}

#[cfg(feature = "daemon")]
#[test]
fn the_proxy_header_carries_both_ip6_addresses() {
    let peer = peer("api", &["db", "prod"], v6(7));
    let header = proxy_v2_header(&peer, v6(5), 8000);
    let parsed = parse_proxy_v2(&header);
    assert_eq!(parsed.family, 0x21, "TCP over IPv6");
    assert_eq!(parsed.source, v6(7));
    assert_eq!(parsed.destination, v6(5));
    assert_eq!(parsed.source_port, 0);
    assert_eq!(parsed.destination_port, 8000);
    assert_eq!(
        parsed.tlvs,
        vec![
            (0xe0, b"api".to_vec()),
            (0xe1, b"db".to_vec()),
            (0xe1, b"prod".to_vec()),
        ]
    );
}

#[cfg(feature = "daemon")]
#[test]
fn a_peer_without_tags_carries_only_its_name() {
    let peer = peer("edge", &[], v6(9));
    let header = proxy_v2_header(&peer, v6(5), 443);
    assert_eq!(
        &header[header.len() - 7..],
        &[0xe0, 0, 4, b'e', b'd', b'g', b'e']
    );
    assert_eq!(parse_proxy_v2(&header).tlvs.len(), 1);
}

#[cfg(feature = "daemon")]
#[test]
fn a_peer_of_another_network_is_marked() {
    let mut peer = peer("app-lab", &[], v6(9));
    peer.shared = true;
    assert_eq!(
        parse_proxy_v2(&proxy_v2_header(&peer, v6(5), 443)).tlvs,
        vec![(0xe0, b"app-lab".to_vec()), (0xe2, vec![1])]
    );
}

#[cfg(feature = "daemon")]
#[test]
fn an_unregistered_node_is_written_as_the_unspecified_destination() {
    let peer = peer("api", &[], v6(7));
    let parsed = parse_proxy_v2(&proxy_v2_header(&peer, Ipv6Addr::UNSPECIFIED, 80));
    assert_eq!(parsed.destination, Ipv6Addr::UNSPECIFIED);
    assert_eq!(parsed.source, v6(7));
}

#[cfg(feature = "daemon")]
#[test]
fn a_tlv_value_never_reports_a_length_it_does_not_have() {
    let mut out = Vec::new();
    push_tlv(&mut out, PROXY_TLV_TAG, &[b'x'; PROXY_TLV_VALUE_MAX + 10]);
    assert_eq!(out[0], PROXY_TLV_TAG);
    assert_eq!(
        u16::from_be_bytes([out[1], out[2]]) as usize,
        PROXY_TLV_VALUE_MAX
    );
    assert_eq!(out.len(), PROXY_TLV_VALUE_MAX + 3);
}

#[test]
fn a_bad_endpoint_is_an_invalid_argument() {
    let error = parse_endpoint("staging:80", "The local service address").expect_err("bad");
    assert_eq!(error.code, ErrorCode::InvalidArgument);
    assert!(!error.hint.is_empty());
}
/// A host that records the reachability reports a probe produces.
#[derive(Debug, Default)]
struct ProbeHost {
    reports: Mutex<Vec<(Proto, u16, bool)>>,
    pause: Option<watch::Receiver<bool>>,
}

impl ServiceHost for ProbeHost {
    fn pause_watch(&self) -> Option<watch::Receiver<bool>> {
        self.pause.clone()
    }

    fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject> {
        Err(ErrorObject::new(
            ErrorCode::Internal,
            "the probe host has no session layer",
        ))
    }

    fn resolve(&self, _target: &Target) -> Result<NodeId, ErrorObject> {
        Err(ErrorObject::new(
            ErrorCode::Internal,
            "the probe host resolves nothing",
        ))
    }

    fn publish(&self, _proto: Proto, _port: u16) {}

    fn withdraw(&self, _proto: Proto, _port: u16) {}

    fn report_service_health(&self, proto: Proto, port: u16, available: bool) {
        self.reports
            .lock()
            .expect("reports")
            .push((proto, port, available));
    }
}

async fn wait_for_reports(host: &ProbeHost, wanted: usize) -> Vec<(Proto, u16, bool)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let reports = host.reports.lock().expect("reports").clone();
        if reports.len() >= wanted {
            return reports;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the probe produced {} of {wanted} reports",
            reports.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_probe_reports_reachability_only_when_it_changes() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind the local service");
    let local = listener.local_addr().expect("address");
    let host = Arc::new(ProbeHost::default());
    let (shutdown, shutdown_rx) = watch::channel(false);
    let probe = tokio::spawn(probe_loop(
        host.clone(),
        Proto::Tcp,
        8000,
        local.into(),
        Duration::from_millis(20),
        shutdown_rx,
    ));

    let reports = wait_for_reports(&host, 1).await;
    assert_eq!(reports, vec![(Proto::Tcp, 8000, true)]);
    // A steady service is not reported again on every interval.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.reports.lock().expect("reports").len(), 1);

    // The service disappears: the next probe reports it once.
    drop(listener);
    let reports = wait_for_reports(&host, 2).await;
    assert_eq!(
        reports,
        vec![(Proto::Tcp, 8000, true), (Proto::Tcp, 8000, false)]
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.reports.lock().expect("reports").len(), 2);

    shutdown.send_replace(true);
    probe.abort();
}

#[tokio::test]
async fn a_probe_ends_when_its_node_is_gone() {
    let (paused, pause) = watch::channel(false);
    drop(paused);
    let host = Arc::new(ProbeHost {
        pause: Some(pause),
        ..ProbeHost::default()
    });
    let (_shutdown, shutdown_rx) = watch::channel(false);
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let probe = probe_loop(
        host,
        Proto::Tcp,
        8000,
        local.into(),
        Duration::from_secs(60),
        shutdown_rx,
    );
    tokio::time::timeout(Duration::from_secs(10), probe)
        .await
        .expect("the probe kept running");
}

#[test]
fn decide_proxy_host_routers_honors_pinned_exit_and_narrower_routes() {
    use latchet_proto::identity::{NetworkId, NodeName};
    use latchet_proto::netmap::{Network, Offers, Peer, RelayTicket, SelfNode};
    use latchet_proto::policy::{AllowList, PortSpec};
    use std::net::Ipv6Addr;

    let gw_a = NodeId::from_bytes([0x11; 32]);
    let gw_b = NodeId::from_bytes([0x22; 32]);
    let corp_gw = NodeId::from_bytes([0x33; 32]);

    let make_peer = |key: NodeId, name: &str, online: bool| Peer {
        key,
        name: NodeName::parse(name).unwrap(),
        ip6: Ipv6Addr::LOCALHOST,
        tags: Vec::new(),
        shared: false,
        endpoints: Vec::new(),
        home_relay: None,
        online,
        paused: false,
        offers: Offers::with_router(true),
        allow_in: AllowList::default(),
        allow_out: AllowList::default(),
        services: Vec::new(),
        lock: None,
    };

    let map = Netmap {
        version: 1,
        network: Network {
            id: NetworkId::from_bytes([0x01; 16]),
            suffix: String::from("example.internal"),
        },
        self_node: SelfNode {
            key: NodeId::from_bytes([0x01; 32]),
            name: NodeName::parse("client").unwrap(),
            ip6: Ipv6Addr::LOCALHOST,
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
        },
        peers: vec![
            make_peer(gw_a, "us-gw", true),
            make_peer(gw_b, "eu-gw", true),
            make_peer(corp_gw, "corp-gw", true),
        ],
        relays: Vec::new(),
        relay_ticket: RelayTicket {
            payload: String::from("e30"),
            sig: String::from("AA"),
        },
        endpoints: Vec::new(),
        server_time: 1,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    };

    let routes = vec![
        RouteOut {
            name: String::from("exit-a"),
            via: gw_a,
            standby: vec![],
            targets: vec![RouteTarget::parse("0.0.0.0/0").unwrap()],
            ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
        },
        RouteOut {
            name: String::from("exit-b"),
            via: gw_b,
            standby: vec![],
            targets: vec![RouteTarget::parse("0.0.0.0/0").unwrap()],
            ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
        },
        RouteOut {
            name: String::from("corp"),
            via: corp_gw,
            standby: vec![],
            targets: vec![RouteTarget::parse("*.corp.internal").unwrap()],
            ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
        },
    ];

    let public_host = HostPattern::parse("example.com").unwrap();
    let corp_host = HostPattern::parse("api.corp.internal").unwrap();

    // Pinning gw_b routes public hostnames ONLY through gw_b, not the first route (gw_a).
    assert_eq!(
        decide_proxy_host_routers(Some(&map), &routes, &public_host, 443, gw_b),
        Some(vec![gw_b])
    );
    // Narrower hostname route still goes through corp_gw even when gw_b is pinned.
    assert_eq!(
        decide_proxy_host_routers(Some(&map), &routes, &corp_host, 443, gw_b),
        Some(vec![corp_gw])
    );
    // When pinned gw_b goes offline, public hostnames fail closed (no failover to gw_a).
    let mut offline_map = map.clone();
    offline_map.peers[1].online = false;
    assert_eq!(
        decide_proxy_host_routers(Some(&offline_map), &routes, &public_host, 443, gw_b),
        None
    );
}
