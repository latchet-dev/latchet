use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use latchet_proto::identity::NodeId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routes::{RouteIn, RouteTarget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::*;

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in name.split('.').filter(|s| !s.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

fn build_response(query: &[u8], answers: &[(u16, u32, &[u8])], truncated: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&query[..2]);
    let flags_hi = 0x81 | if truncated { 0x02 } else { 0x00 }; // QR=1, RD=1, optional TC
    out.extend_from_slice(&[flags_hi, 0x80]); // RA=1, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..]);
    for (rtype, ttl, rdata) in answers {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to question name
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

fn exit_route(peer: NodeId) -> RouteIn {
    RouteIn {
        name: "exit".into(),
        src: vec![peer],
        targets: vec![RouteTarget::Cidr(Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0))],
        ports: AllowList::parse(vec![PortSpec::tcp(80), PortSpec::tcp(443)]).expect("ports"),
    }
}

#[test]
fn parses_valid_questions_and_rejects_malformed() {
    let q = build_query(0x1234, "Example.COM", 16);
    let parsed = parse_dns_question(&q).expect("valid query");
    assert_eq!(parsed.name, "example.com");
    assert_eq!(parsed.qtype, 16);
    assert_eq!(parsed.qclass, 1);
    assert_eq!(parsed.question_end, q.len());

    // Too short
    assert!(parse_dns_question(&[0u8; 11]).is_none());
    // QR=1 (response, not query)
    let mut resp = q.clone();
    resp[2] |= 0x80;
    assert!(parse_dns_question(&resp).is_none());
    // QDCOUNT=0
    let mut zero_qd = q.clone();
    zero_qd[5] = 0;
    assert!(parse_dns_question(&zero_qd).is_none());
    // Self-referential compression pointer loop
    let mut loop_q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    loop_q.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    assert!(parse_dns_question(&loop_q).is_none());
}

#[test]
fn local_only_suffix_detection() {
    assert!(is_local_only_name("router.lan"));
    assert!(is_local_only_name("PRINTER.LAN"));
    assert!(is_local_only_name("nas.local"));
    assert!(is_local_only_name("gateway.home.arpa"));
    assert!(is_local_only_name("home.arpa"));
    assert!(is_local_only_name("printer"));
    assert!(!is_local_only_name("example.com"));
    assert!(!is_local_only_name("api.example.org"));
    assert!(!is_local_only_name("lan.example.com"));
}

#[test]
fn synthesize_nxdomain_preserves_id_and_question() {
    let q = build_query(0xabcd, "router.lan", 1);
    let reply = synthesize_nxdomain(&q).expect("nxdomain");
    assert_eq!(&reply[..2], &[0xab, 0xcd]);
    assert_eq!(reply[2] & 0x81, 0x81); // QR=1, RD=1
    assert_eq!(reply[3] & 0x0f, 3); // NXDOMAIN
    assert_eq!(u16::from_be_bytes([reply[4], reply[5]]), 1);
    assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0);
    assert_eq!(&reply[12..], &q[12..]);
}

#[test]
fn filter_response_blocks_private_and_special_unless_non_exit_route_allows() {
    let peer = NodeId::from_bytes([7; 32]);
    let routes_exit_only = vec![exit_route(peer)];
    let q = build_query(0x2222, "internal.example.com", 1);

    // Public IP passes untouched with TTL preserved
    let public_ip = Ipv4Addr::new(93, 184, 216, 34).octets();
    let pub_resp = build_response(&q, &[(1, 300, &public_ip)], false);
    let filtered = filter_response_addresses(&routes_exit_only, peer, &q, pub_resp.clone());
    assert_eq!(filtered, pub_resp);

    // Private IP returns deterministic NXDOMAIN under exit-only policy
    let private_ip = Ipv4Addr::new(10, 20, 30, 40).octets();
    let priv_resp = build_response(&q, &[(1, 60, &private_ip)], false);
    let filtered = filter_response_addresses(&routes_exit_only, peer, &q, priv_resp.clone());
    assert_eq!(filtered[3] & 0x0f, 3); // NXDOMAIN
    assert_eq!(u16::from_be_bytes([filtered[6], filtered[7]]), 0);

    // Special IP (metadata) returns NXDOMAIN under exit-only policy
    let meta_ip = Ipv4Addr::new(169, 254, 169, 254).octets();
    let meta_resp = build_response(&q, &[(1, 60, &meta_ip)], false);
    let filtered = filter_response_addresses(&routes_exit_only, peer, &q, meta_resp);
    assert_eq!(filtered[3] & 0x0f, 3);

    // Non-exit route covering 10.20.30.0/24 allows the private answer through
    let mut routes_with_lan = routes_exit_only.clone();
    routes_with_lan.push(RouteIn {
        name: "lan".into(),
        src: vec![peer],
        targets: vec![RouteTarget::Cidr(Ipv4Cidr::new(
            Ipv4Addr::new(10, 20, 30, 0),
            24,
        ))],
        ports: AllowList::parse(vec![PortSpec::tcp(443)]).expect("ports"),
    });
    let allowed = filter_response_addresses(&routes_with_lan, peer, &q, priv_resp.clone());
    assert_eq!(allowed, priv_resp);

    // Mixed private + public IP is not exclusively private, so it passes
    let mixed_resp = build_response(&q, &[(1, 60, &private_ip), (1, 60, &public_ip)], false);
    let mixed_filtered = filter_response_addresses(&routes_exit_only, peer, &q, mixed_resp.clone());
    assert_eq!(mixed_filtered, mixed_resp);

    // Non-address records (TXT, SRV, AAAA public) pass untouched with TTL preserved
    let txt_q = build_query(0x3333, "example.com", 16);
    let txt_rdata = b"\x0bv=spf1 -all";
    let txt_resp = build_response(&txt_q, &[(16, 1800, txt_rdata)], false);
    assert_eq!(
        filter_response_addresses(&routes_exit_only, peer, &txt_q, txt_resp.clone()),
        txt_resp
    );

    // Link-local IPv6 returns NXDOMAIN under exit-only policy
    let aaaa_q = build_query(0x4444, "v6.example.com", 28);
    let link_local_v6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets();
    let v6_resp = build_response(&aaaa_q, &[(28, 120, &link_local_v6)], false);
    let v6_filtered = filter_response_addresses(&routes_exit_only, peer, &aaaa_q, v6_resp);
    assert_eq!(v6_filtered[3] & 0x0f, 3);
}

#[test]
fn filter_upstreams_drops_unspecified_and_keeps_local_stub_and_public() {
    let filtered = filter_upstreams(vec![
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
    ]);
    assert_eq!(
        filtered,
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 53),
        ]
    );
}

#[tokio::test]
async fn resolve_raw_preserves_txt_and_retries_tcp_on_tc_bit() {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("udp");
    let addr = udp.local_addr().expect("local addr");
    let tcp = TcpListener::bind(addr).await.expect("tcp on same port");

    let server = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        // 1st query: normal TXT response over UDP
        let (n, peer) = udp.recv_from(&mut buf).await.expect("recv1");
        let q1 = &buf[..n];
        let txt_rdata = b"\x0chello-latchet";
        let resp1 = build_response(q1, &[(16, 777, txt_rdata)], false);
        udp.send_to(&resp1, peer).await.expect("send1");

        // 2nd query: truncated UDP response (TC=1), followed by full TCP response
        let (n, peer) = udp.recv_from(&mut buf).await.expect("recv2");
        let q2 = &buf[..n];
        let truncated = build_response(q2, &[], true);
        udp.send_to(&truncated, peer).await.expect("send2");

        let (mut stream, _) = tcp.accept().await.expect("accept tcp");
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.expect("tcp len");
        let qlen = u16::from_be_bytes(len_buf) as usize;
        let mut qbuf = vec![0u8; qlen];
        stream.read_exact(&mut qbuf).await.expect("tcp q");
        let full = build_response(
            &qbuf,
            &[(1, 4242, &Ipv4Addr::new(93, 184, 216, 34).octets())],
            false,
        );
        stream
            .write_all(&(full.len() as u16).to_be_bytes())
            .await
            .expect("tcp resp len");
        stream.write_all(&full).await.expect("tcp resp");
    });

    set_test_upstreams(Some(vec![addr]));

    let q1 = build_query(0x5555, "txt.example.com", 16);
    let r1 = resolve_raw(&q1).await.expect("txt reply");
    assert_eq!(u16::from_be_bytes([r1[6], r1[7]]), 1); // ANCOUNT=1
                                                       // Verify TTL 777 is preserved in the answer RR
    let ttl_offset = q1.len() + 2 + 2 + 2;
    assert_eq!(
        u32::from_be_bytes(r1[ttl_offset..ttl_offset + 4].try_into().unwrap()),
        777
    );

    let q2 = build_query(0x6666, "big.example.com", 1);
    let r2 = resolve_raw(&q2).await.expect("tcp fallback reply");
    assert_eq!(r2[2] & 0x02, 0); // TC bit cleared in TCP answer
    assert_eq!(u16::from_be_bytes([r2[6], r2[7]]), 1);
    let ttl_offset2 = q2.len() + 2 + 2 + 2;
    assert_eq!(
        u32::from_be_bytes(r2[ttl_offset2..ttl_offset2 + 4].try_into().unwrap()),
        4242
    );

    set_test_upstreams(None);
    server.await.expect("server task");
}
