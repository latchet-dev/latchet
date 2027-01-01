#![cfg(feature = "daemon")]

use std::net::Ipv4Addr;

use latchet_proto::codec::CodecError;
use latchet_proto::identity::NodeId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::limits::{MAX_DNS_QUERY_LEN, MAX_DNS_RESPONSE_LEN};
use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routes::{
    allows_host_non_exit, allows_private_or_special_ip_non_exit, check_dns_exit, HostPattern,
    RouteIn, RouteRefusal, RouteTarget,
};
use latchet_proto::session::{
    DnsQueryReply, DnsQueryRequest, StreamHeader, StreamStatus, StreamType, STREAM_DNS_QUERY_VIA,
};

fn node(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

#[test]
fn dns_query_via_header_request_and_reply_roundtrip_and_bounds() {
    let header = StreamHeader::DnsQueryVia;
    assert_eq!(header.stream_type(), StreamType::DnsQueryVia);
    let encoded_hdr = header.encode();
    assert_eq!(encoded_hdr, vec![STREAM_DNS_QUERY_VIA]);
    assert_eq!(StreamHeader::decode_exact(&encoded_hdr).unwrap(), header);

    let query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    let req = DnsQueryRequest {
        query: query.clone(),
    };
    let encoded_req = req.encode().unwrap();
    assert_eq!(DnsQueryRequest::decode(&encoded_req).unwrap(), req);

    // Undersized query (< 12 bytes) is rejected on encode and decode.
    assert!(matches!(
        DnsQueryRequest { query: vec![0; 11] }.encode(),
        Err(CodecError::Invalid(_))
    ));
    let mut short_wire = 11u16.to_be_bytes().to_vec();
    short_wire.extend_from_slice(&[0u8; 11]);
    assert!(matches!(
        DnsQueryRequest::decode(&short_wire),
        Err(CodecError::Invalid(_))
    ));

    // Oversized query (> MAX_DNS_QUERY_LEN) is rejected.
    assert!(matches!(
        DnsQueryRequest {
            query: vec![0; MAX_DNS_QUERY_LEN + 1]
        }
        .encode(),
        Err(CodecError::LimitExceeded { .. })
    ));

    // Trailing bytes on request are rejected.
    let mut trailing = encoded_req;
    trailing.push(0);
    assert_eq!(
        DnsQueryRequest::decode(&trailing),
        Err(CodecError::TrailingBytes(1))
    );

    // Answer reply roundtrip.
    let reply = DnsQueryReply::Answer { response: query };
    let encoded_reply = reply.encode().unwrap();
    assert_eq!(DnsQueryReply::decode(&encoded_reply).unwrap(), reply);

    // Refused reply roundtrip.
    let refused = DnsQueryReply::Refused {
        status: StreamStatus::PolicyDenied,
    };
    let encoded_refused = refused.encode().unwrap();
    assert_eq!(encoded_refused, vec![StreamStatus::PolicyDenied.as_byte()]);
    assert_eq!(DnsQueryReply::decode(&encoded_refused).unwrap(), refused);

    // Refused cannot use Success status.
    assert!(matches!(
        DnsQueryReply::Refused {
            status: StreamStatus::Success
        }
        .encode(),
        Err(CodecError::Invalid(_))
    ));

    // Oversized response is rejected.
    assert!(matches!(
        DnsQueryReply::Answer {
            response: vec![0; MAX_DNS_RESPONSE_LEN + 1]
        }
        .encode(),
        Err(CodecError::LimitExceeded { .. })
    ));
}

#[test]
fn check_dns_exit_authorizes_tcp_80_443_only_exit_routes() {
    let client = node(1);
    let other = node(2);
    let http_only_exit = RouteIn {
        name: "web-exit".into(),
        src: vec![client],
        targets: vec![RouteTarget::Cidr(Ipv4Cidr::new(
            Ipv4Addr::new(0, 0, 0, 0),
            0,
        ))],
        ports: AllowList::parse(vec![
            PortSpec::parse("tcp:80").unwrap(),
            PortSpec::parse("tcp:443").unwrap(),
        ])
        .unwrap(),
    };
    assert_eq!(
        check_dns_exit(std::slice::from_ref(&http_only_exit), client),
        Ok(())
    );
    assert_eq!(
        check_dns_exit(&[http_only_exit], other),
        Err(RouteRefusal::NoRoute)
    );

    // A narrow subnet route is not an exit route and does not authorize exit DNS.
    let subnet_route = RouteIn {
        name: "corp".into(),
        src: vec![client],
        targets: vec![RouteTarget::Cidr(Ipv4Cidr::new(
            Ipv4Addr::new(10, 20, 0, 0),
            16,
        ))],
        ports: AllowList::parse(vec![PortSpec::parse("udp:53").unwrap()]).unwrap(),
    };
    assert_eq!(
        check_dns_exit(&[subnet_route], client),
        Err(RouteRefusal::NoRoute)
    );
}

#[test]
fn non_exit_routes_allow_explicit_private_special_or_host_overrides() {
    let client = node(1);
    let exit_route = RouteIn {
        name: "exit".into(),
        src: vec![client],
        targets: vec![RouteTarget::Cidr(Ipv4Cidr::new(
            Ipv4Addr::new(0, 0, 0, 0),
            0,
        ))],
        ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
    };
    let corp_route = RouteIn {
        name: "corp".into(),
        src: vec![client],
        targets: vec![
            RouteTarget::Cidr(Ipv4Cidr::new(Ipv4Addr::new(10, 50, 0, 0), 16)),
            RouteTarget::Host(HostPattern::parse("*.corp.lan").unwrap()),
        ],
        ports: AllowList::parse(vec![PortSpec::parse("tcp:443").unwrap()]).unwrap(),
    };
    let routes = vec![exit_route, corp_route];

    assert!(allows_private_or_special_ip_non_exit(
        &routes,
        client,
        Ipv4Addr::new(10, 50, 1, 2)
    ));
    assert!(!allows_private_or_special_ip_non_exit(
        &routes,
        client,
        Ipv4Addr::new(10, 60, 1, 2)
    ));
    assert!(!allows_private_or_special_ip_non_exit(
        &routes,
        client,
        Ipv4Addr::new(127, 0, 0, 1)
    ));
    assert!(allows_host_non_exit(&routes, client, "db.corp.lan"));
    assert!(!allows_host_non_exit(&routes, client, "router.lan"));
}
