use super::*;
use crate::mapping::HOST_MAPPING_CIDR;
use crate::ownership::Claims;

const RESOLVER: Ipv4Addr = latchet_proto::naming::DNS_OVERLAY_ADDR;

pub(crate) fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&id.to_be_bytes());
    message.extend_from_slice(&0x0100u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    message
}

fn responder() -> Responder {
    let table = Arc::new(MappingTable::new(HOST_MAPPING_CIDR, 8, 60_000));
    let mut responder = Responder::new(RESOLVER, table);
    responder.set_records(fixture_records());
    responder
}

fn rcode(message: &[u8]) -> u8 {
    message[3] & 0x0f
}

fn answer_count(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[6], message[7]])
}

fn answer_address(message: &[u8]) -> Option<Ipv4Addr> {
    if answer_count(message) != 1 {
        return None;
    }
    let length = message.len();
    if length < 4 {
        return None;
    }
    let octets = &message[length - 4..];
    Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

fn answer_address_v6(message: &[u8]) -> Option<Ipv6Addr> {
    if answer_count(message) != 1 {
        return None;
    }
    let length = message.len();
    if length < 16 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&message[length - 16..]);
    Some(Ipv6Addr::from(octets))
}

fn reverse_name_v6(address: Ipv6Addr) -> String {
    let mut labels = Vec::with_capacity(34);
    for &byte in address.octets().iter().rev() {
        labels.push(format!("{:x}", byte & 0x0f));
        labels.push(format!("{:x}", byte >> 4));
    }
    labels.push(String::from("ip6"));
    labels.push(String::from("arpa"));
    labels.join(".")
}

/// A question for a node of the network is answered with the node's overlay
/// address, echoing the transaction and the recursion-desired bit.
#[test]
fn a_node_name_is_answered() {
    let request = query(0x1234, "node.latchet.internal", TYPE_A);
    let reply = responder().answer(&request, 0).expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NOERROR);
    assert_eq!(answer_count(&reply), 1);
    assert_eq!(answer_address(&reply), Some(Ipv4Addr::new(100, 64, 0, 1)));
    assert_eq!(&reply[..2], &request[..2], "the transaction id is echoed");
    assert_ne!(reply[2] & 0x80, 0, "the answer is a response");
    assert_ne!(reply[2] & 0x01, 0, "the recursion-desired bit is echoed");
    assert!(reply.len() <= MAX_MESSAGE);
    // The TTL is inside the answer record.
    assert!(reply
        .windows(4)
        .any(|window| window == TTL_SECS.to_be_bytes().as_slice()));
}

/// A resolver that asked for recursion sees the recursion-available bit on
/// an answer, as it does from a local stub, or nslookup gives up on this
/// server. A refusal and a query without the bit keep their flags.
#[test]
fn an_answer_to_a_recursive_query_says_recursion_is_available() {
    let responder = responder();
    let ra = |reply: &[u8]| reply[3] & 0x80 != 0;
    let found = responder
        .answer(&query(1, "node.latchet.internal", TYPE_A), 0)
        .expect("answer");
    assert!(ra(&found), "a found name");
    let empty = responder
        .answer(&query(1, "node.latchet.internal", 15), 0)
        .expect("answer");
    assert!(ra(&empty), "an empty answer");
    let refused = responder
        .answer(&query(1, "example.com", TYPE_A), 0)
        .expect("answer");
    assert_eq!(rcode(&refused), RCODE_REFUSED);
    assert!(!ra(&refused), "a refusal does not claim recursion");
    let mut plain = query(1, "node.latchet.internal", TYPE_A);
    plain[2] &= !0x01;
    let reply = responder.answer(&plain, 0).expect("answer");
    assert!(!ra(&reply), "recursion was not asked for");
    assert_eq!(reply[2] & 0x01, 0);
    assert_ne!(reply[2] & 0x04, 0, "still authoritative");
}

/// Without a TUN device every private name gets the one placeholder
/// address, nothing is bound, and no other record type leads around it.
#[test]
fn the_placeholder_answerer_gives_one_address_for_every_private_name() {
    let placeholder = latchet_proto::naming::LOCAL_PROXY_PLACEHOLDER_ADDR;
    let mut responder = Responder::placeholder(placeholder);
    responder.set_records(fixture_records());
    for name in [
        "node.latchet.internal",
        "http.corp.internal",
        "x.app.example.org",
    ] {
        let reply = responder
            .answer(&query(1, name, TYPE_A), 0)
            .expect("answer");
        assert_eq!(rcode(&reply), RCODE_NOERROR, "{name}");
        assert_eq!(answer_address(&reply), Some(placeholder), "{name}");
        let reply = responder
            .answer(&query(1, name, TYPE_AAAA), 0)
            .expect("answer");
        assert_eq!(rcode(&reply), RCODE_NOERROR, "{name}");
        assert_eq!(answer_count(&reply), 0, "{name} has no AAAA record");
    }
    assert_eq!(responder.mapping().lookup(placeholder, 0), None);
    let unknown = responder
        .answer(&query(2, "nobody.latchet.internal", TYPE_A), 0)
        .expect("answer");
    assert_eq!(rcode(&unknown), RCODE_NXDOMAIN);
    let outside = responder
        .answer(&query(3, "example.com", TYPE_A), 0)
        .expect("answer");
    assert_eq!(rcode(&outside), RCODE_REFUSED);
    let reverse = responder
        .answer(&query(4, "1.0.64.100.in-addr.arpa", 12), 0)
        .expect("answer");
    assert_eq!(rcode(&reverse), RCODE_REFUSED);
}

fn with_class(mut message: Vec<u8>, class: u16) -> Vec<u8> {
    let end = message.len();
    message[end - 2..].copy_from_slice(&class.to_be_bytes());
    message
}

/// A name of the network is never refused, whatever the class: a
/// forwarder reads a refusal as permission to ask other servers.
#[test]
fn a_name_of_the_network_is_not_refused_in_another_class() {
    let responder = responder();
    let owned = [
        "node.latchet.internal",
        "nobody.latchet.internal",
        "latchet.internal",
    ];
    for name in owned {
        for class in [3u16, 4, 255] {
            let reply = responder
                .answer(&with_class(query(1, name, TYPE_A), class), 0)
                .expect("answer");
            assert_eq!(rcode(&reply), RCODE_NOTIMP, "{name} class {class}");
            assert!(responder.owns(name), "{name}");
        }
    }
    for name in [
        "1.0.64.100.in-addr.arpa",
        "64.100.in-addr.arpa",
        "100.in-addr.arpa",
    ] {
        let reply = responder
            .answer(&with_class(query(2, name, 12), 3), 0)
            .expect("answer");
        assert_eq!(rcode(&reply), RCODE_NOTIMP, "{name}");
        assert!(responder.owns(name), "{name}");
    }
    assert!(!responder.owns("1.1.1.1.in-addr.arpa"));
    assert!(!responder.owns("1.8.8.8.in-addr.arpa"));
    let outside = with_class(query(3, "example.com", TYPE_A), 3);
    let reply = responder.answer(&outside, 0).expect("answer");
    assert_eq!(rcode(&reply), RCODE_REFUSED);
    assert!(!responder.owns("example.com"));
}

/// A name outside the network is refused, not answered with something
/// else.
#[test]
fn a_wrong_name_is_refused() {
    let request = query(7, "example.com", TYPE_A);
    let reply = responder().answer(&request, 0).expect("an answer");
    assert_eq!(rcode(&reply), RCODE_REFUSED);
    assert_eq!(answer_count(&reply), 0);
}

/// A bare name sharing its suffix with a wildcard custom/route name, and
/// a subdomain of an exact one, are still public names: the answerer must
/// refuse them (so a forwarder sends them elsewhere) rather than treat
/// them as owned just because `owns` used to reuse the routed-domain list.
#[test]
fn a_relative_of_a_custom_or_route_name_is_not_owned() {
    let mut records = fixture_records();
    records.custom.push(NameEntry {
        name: String::from("api.example.com"),
        targets: vec![latchet_proto::names::NameTarget::Node {
            key: latchet_proto::identity::NodeId::from_bytes([2; 32]),
        }],
    });
    let table = Arc::new(MappingTable::new(HOST_MAPPING_CIDR, 8, 60_000));
    let mut responder = Responder::new(RESOLVER, table);
    responder.set_records(records);

    // "*.app.example.org" is a wildcard custom name: its own apex is not
    // covered. "*.corp.internal" is a wildcard route host: likewise.
    // "api.example.com" is an exact custom name: a subdomain of it is a
    // different, public name.
    let outside = ["app.example.org", "corp.internal", "v2.api.example.com"];
    for name in outside {
        assert!(!responder.owns(name), "{name}");
        let reply = responder
            .answer(&query(1, name, TYPE_A), 0)
            .expect("answer");
        assert_eq!(rcode(&reply), RCODE_REFUSED, "{name}");
        // A non-IN class must not be reported as unsupported for a name
        // the answerer does not own either: that too would tell a
        // forwarder to stop at this server.
        let other_class = responder
            .answer(&with_class(query(2, name, TYPE_A), 3), 0)
            .expect("answer");
        assert_eq!(rcode(&other_class), RCODE_REFUSED, "{name} other class");
    }

    // The names actually covered are unaffected.
    for name in ["x.app.example.org", "db.corp.internal", "api.example.com"] {
        assert!(responder.owns(name), "{name}");
    }
}

/// A question type the answerer does not carry is not answered with an A
/// record: a known name gets an empty successful answer and an unknown one is
/// refused.
#[test]
fn an_unsupported_type_is_not_answered() {
    let responder = responder();
    let name = query(9, "node.latchet.internal", 15);
    let reply = responder.answer(&name, 0).expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NOERROR);
    assert_eq!(answer_count(&reply), 0);

    let unknown = query(9, "example.com", TYPE_AAAA);
    let reply = responder.answer(&unknown, 0).expect("an answer");
    assert_eq!(rcode(&reply), RCODE_REFUSED);
    assert_eq!(answer_count(&reply), 0);

    let route = query(9, "http.corp.internal", 15);
    let reply = responder.answer(&route, 0).expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NOERROR);
    assert_eq!(answer_count(&reply), 0);
}

/// Truncated and malformed messages get a format error when there is a
/// transaction to match, and are dropped when there is not enough of a header
/// to answer at all.
#[test]
fn a_malformed_message_does_not_crash() {
    let responder = responder();
    assert!(responder.answer(&[], 0).is_none());
    assert!(responder.answer(&[0x12], 0).is_none());
    // A format error is a whole header, so a query shorter than that is
    // dropped instead of being answered with more bytes than it brought.
    for length in 4..HEADER_LEN {
        let short = &query(1, "node.latchet.internal", TYPE_A)[..length];
        assert!(responder.answer(short, 0).is_none(), "{length} bytes");
    }
    let truncated = responder
        .answer(
            &query(1, "node.latchet.internal", TYPE_A)[..HEADER_LEN + 2],
            0,
        )
        .expect("a format error");
    assert_eq!(rcode(&truncated), RCODE_FORMERR);
    assert!(truncated.len() <= HEADER_LEN + 2);

    // A header that announces one question but carries none.
    let mut header = vec![0u8; HEADER_LEN];
    header[0] = 0xab;
    header[1] = 0xcd;
    header[5] = 1;
    let reply = responder.answer(&header, 0).expect("a format error");
    assert_eq!(rcode(&reply), RCODE_FORMERR);
    assert_eq!(&reply[..2], &[0xab, 0xcd]);

    // A label with a character a name cannot carry.
    let mut bad = query(2, "node.latchet.internal", TYPE_A);
    bad[13] = b'!';
    let reply = responder.answer(&bad, 0).expect("a format error");
    assert_eq!(rcode(&reply), RCODE_FORMERR);
}

/// A message larger than the classic UDP limit is dropped instead of being
/// answered, so a query cannot make the answerer amplify a large reply.
#[test]
fn an_oversized_message_is_dropped() {
    let mut request = query(3, "node.latchet.internal", TYPE_A);
    request.resize(MAX_MESSAGE + 1, 0);
    assert!(responder().answer(&request, 0).is_none());
}

/// A compression pointer loop is rejected after a bounded walk, and a
/// backwards pointer to the name is accepted.
#[test]
fn a_compressed_name_loop_terminates() {
    let responder = responder();
    // A question whose name is a pointer to itself.
    let mut looped = vec![0u8; HEADER_LEN];
    looped[1] = 1;
    looped[5] = 1;
    looped.extend_from_slice(&[0xc0, HEADER_LEN as u8]);
    looped.extend_from_slice(&TYPE_A.to_be_bytes());
    looped.extend_from_slice(&CLASS_IN.to_be_bytes());
    let reply = responder.answer(&looped, 0).expect("a format error");
    assert_eq!(rcode(&reply), RCODE_FORMERR);

    // A compressed question: the name follows the question as a pointer, so
    // the first question is a name that does not exist and the parser still
    // terminates.
    let mut forward = vec![0u8; HEADER_LEN];
    forward[5] = 1;
    forward.extend_from_slice(&[0xc0, 0xff]);
    forward.extend_from_slice(&TYPE_A.to_be_bytes());
    forward.extend_from_slice(&CLASS_IN.to_be_bytes());
    assert_eq!(parse_query(&forward).unwrap_err(), DnsError::BadName);
}

/// A routed host name is answered from the reserved mapping range, and a
/// repeated question reuses the address.
#[test]
fn a_routed_host_name_gets_a_mapping_address() {
    let responder = responder();
    let request = query(4, "http.corp.internal", TYPE_A);
    let first = responder.answer(&request, 0).expect("an answer");
    assert_eq!(rcode(&first), RCODE_NOERROR);
    let address = answer_address(&first).expect("an address");
    assert!(HOST_MAPPING_CIDR.contains(address));
    let second = responder.answer(&request, 10).expect("an answer");
    assert_eq!(answer_address(&second), Some(address));
    assert_eq!(responder.mapping().len(), 1);
}

/// The parser keeps the question name and the type it was asked with.
#[test]
fn a_parsed_query_carries_the_question() {
    let parsed = parse_query(&query(9, "Node.Latchet.Internal", TYPE_A)).expect("a query");
    assert_eq!(parsed.id, 9);
    assert_eq!(parsed.name, "node.latchet.internal");
    assert_eq!(parsed.qtype, TYPE_A);
    assert_eq!(parsed.qclass, CLASS_IN);
    assert!(parsed.rd);
}

fn custom_responder() -> Responder {
    use latchet_proto::identity::NodeId;
    use latchet_proto::names::{NameEntry, NameTarget};
    let table = Arc::new(MappingTable::new(HOST_MAPPING_CIDR, 8, 60_000));
    let mut responder = Responder::new(RESOLVER, table);
    let mut records = fixture_records();
    let target = |byte: u8| NameTarget::Node {
        key: NodeId::from_bytes([byte; 32]),
    };
    records.custom = vec![
        NameEntry {
            name: String::from("*.dev.example.com"),
            targets: vec![target(1)],
        },
        NameEntry {
            name: String::from("api.example.com"),
            targets: vec![target(2), target(3)],
        },
        NameEntry {
            name: String::from("postgres.latchet.internal"),
            targets: vec![target(2)],
        },
    ];
    records.reverse = [(
        Ipv4Addr::new(100, 64, 0, 1),
        String::from("node.latchet.internal"),
    )]
    .into_iter()
    .collect();
    records.overlay = Ipv4Cidr::parse("100.64.0.0/10").ok();
    responder.set_records(records);
    responder
}

fn reverse_name(address: Ipv4Addr) -> String {
    let [a, b, c, d] = address.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// A name under the suffix that nobody owns does not exist, so the system
/// tries its next search domain instead of asking the public DNS.
#[test]
fn an_unknown_name_under_the_suffix_does_not_exist() {
    let responder = responder();
    for name in [
        "typo.latchet.internal",
        "latchet.internal",
        "a.b.latchet.internal",
    ] {
        let reply = responder
            .answer(&query(5, name, TYPE_A), 0)
            .expect("an answer");
        assert_eq!(rcode(&reply), RCODE_NXDOMAIN, "{name}");
        assert_eq!(answer_count(&reply), 0);
        // The other types get the same answer: the name does not exist.
        let reply = responder.answer(&query(5, name, 28), 0).expect("an answer");
        assert_eq!(rcode(&reply), RCODE_NXDOMAIN, "{name}");
    }
    // A suffix lookalike is somebody else's name.
    let reply = responder
        .answer(&query(5, "notlatchet.internal", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&reply), RCODE_REFUSED);
    let reply = responder
        .answer(&query(5, "example.com", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&reply), RCODE_REFUSED);
}

/// A custom name gets a mapped address, a wildcard covers the names below it,
/// the exact name wins, and the answerer never invents an AAAA record.
#[test]
fn a_custom_name_gets_a_mapped_address() {
    let responder = custom_responder();
    let exact = responder
        .answer(&query(1, "api.example.com", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&exact), RCODE_NOERROR);
    let address = answer_address(&exact).expect("an address");
    assert!(HOST_MAPPING_CIDR.contains(address));
    let wildcard = responder
        .answer(&query(2, "Web.Dev.example.com", TYPE_A), 0)
        .expect("an answer");
    let wildcard_address = answer_address(&wildcard).expect("an address");
    assert_ne!(wildcard_address, address, "one address per name");
    assert_eq!(
        responder.mapping().lookup(wildcard_address, 1).as_deref(),
        Some("web.dev.example.com")
    );
    // The service name under the suffix is a custom name too.
    let service = responder
        .answer(&query(3, "postgres.latchet.internal", TYPE_A), 0)
        .expect("an answer");
    assert!(answer_address(&service).is_some());
    let short = responder.answer(&query(7, "postgres", TYPE_A), 0).unwrap();
    assert_eq!(answer_address(&short), answer_address(&service));
    // A name the wildcard does not cover is not ours.
    let other = responder
        .answer(&query(4, "www.example.com", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&other), RCODE_REFUSED);
    // A custom name answers AAAA from the local IPv6 mapping range when IPv6
    // overlay is active, and shares the same table entry as its IPv4 address.
    let aaaa = responder
        .answer(&query(5, "api.example.com", TYPE_AAAA), 0)
        .expect("an answer");
    assert_eq!(rcode(&aaaa), RCODE_NOERROR);
    assert_eq!(answer_count(&aaaa), 1);
    let v6_addr = answer_address_v6(&aaaa).expect("an ipv6 address");
    assert!(mapping::is_host_mapping_v6(v6_addr));
    assert_eq!(
        responder.mapping().lookup_v6(v6_addr, 1).as_deref(),
        Some("api.example.com")
    );
}

#[test]
fn aaaa_and_ip6_reverse_cover_overlay_and_mapped_ranges() {
    let responder = custom_responder();
    let network = latchet_proto::identity::NetworkId::from_bytes([7u8; 16]);
    let node = latchet_proto::identity::NodeId::from_bytes([1u8; 32]);
    let expected_v6 = latchet_proto::names::node_ip6(&network, &node);

    // Node name answers AAAA with its derived IPv6 overlay address.
    let reply = responder
        .answer(&query(10, "node.latchet.internal", TYPE_AAAA), 0)
        .expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NOERROR);
    assert_eq!(answer_address_v6(&reply), Some(expected_v6));

    // Reverse PTR for the node's IPv6 overlay address returns its FQDN.
    let rev = responder
        .answer(&query(11, &reverse_name_v6(expected_v6), TYPE_PTR), 0)
        .expect("an answer");
    assert_eq!(rcode(&rev), RCODE_NOERROR);
    assert_eq!(answer_count(&rev), 1);
    assert!(String::from_utf8_lossy(&rev).contains("node"));

    // Unused address inside the overlay /48 gets NXDOMAIN.
    let unused_v6 = latchet_proto::names::node_ip6(
        &network,
        &latchet_proto::identity::NodeId::from_bytes([9u8; 32]),
    );
    let unused = responder
        .answer(&query(12, &reverse_name_v6(unused_v6), TYPE_PTR), 0)
        .expect("an answer");
    assert_eq!(rcode(&unused), RCODE_NXDOMAIN);

    // Address outside our /48 and mapping /64 is REFUSED.
    let foreign = responder
        .answer(
            &query(
                13,
                &reverse_name_v6("2001:db8::1".parse().unwrap()),
                TYPE_PTR,
            ),
            0,
        )
        .expect("an answer");
    assert_eq!(rcode(&foreign), RCODE_REFUSED);

    // Mapped IPv6 address resolves back via PTR.
    let mapped_reply = responder
        .answer(&query(14, "http.corp.internal", TYPE_AAAA), 0)
        .expect("an answer");
    let mapped_v6 = answer_address_v6(&mapped_reply).expect("mapped v6");
    assert!(mapping::is_host_mapping_v6(mapped_v6));
    let rev_mapped = responder
        .answer(&query(15, &reverse_name_v6(mapped_v6), TYPE_PTR), 1)
        .expect("an answer");
    assert_eq!(rcode(&rev_mapped), RCODE_NOERROR);
    assert!(String::from_utf8_lossy(&rev_mapped).contains("corp"));

    // Reverse zones include both the overlay /48 and the local mapping /64.
    let domains = responder.records().domains();
    assert!(domains
        .route
        .contains(&reverse_domain_v6_48(network_prefix(&network))));
    assert!(domains
        .route
        .contains(&reverse_domain_v6_64(mapping::HOST_MAPPING_IPV6_NET)));

    // Without an IPv6 overlay address, AAAA returns empty NOERROR.
    let table = Arc::new(MappingTable::new(HOST_MAPPING_CIDR, 8, 60_000));
    let mut v4_only = Responder::new(RESOLVER, table);
    v4_only.set_records(Records::from_parts(
        "latchet.internal",
        &[(String::from("node"), Ipv4Addr::new(100, 64, 0, 1))],
        &[],
    ));
    let v4_only_aaaa = v4_only
        .answer(&query(16, "node.latchet.internal", TYPE_AAAA), 0)
        .expect("an answer");
    assert_eq!(rcode(&v4_only_aaaa), RCODE_NOERROR);
    assert_eq!(answer_count(&v4_only_aaaa), 0);
}

/// The reverse lookup of an overlay address returns the node's full name; an
/// unused address in the overlay does not exist; a mapped address returns the
/// name it stands for; every other address is refused.
#[test]
fn a_reverse_lookup_is_answered_only_inside_the_owned_ranges() {
    let responder = custom_responder();
    let known = responder
        .answer(
            &query(1, &reverse_name(Ipv4Addr::new(100, 64, 0, 1)), TYPE_PTR),
            0,
        )
        .expect("an answer");
    assert_eq!(rcode(&known), RCODE_NOERROR);
    assert_eq!(answer_count(&known), 1);
    let text = String::from_utf8_lossy(&known);
    assert!(text.contains("node"), "the name is in the rdata");
    assert!(known.ends_with(&[0]), "the rdata ends the name");
    let unused = responder
        .answer(
            &query(2, &reverse_name(Ipv4Addr::new(100, 64, 9, 9)), TYPE_PTR),
            0,
        )
        .expect("an answer");
    assert_eq!(rcode(&unused), RCODE_NXDOMAIN);
    let outside = responder
        .answer(
            &query(3, &reverse_name(Ipv4Addr::new(100, 200, 0, 1)), TYPE_PTR),
            0,
        )
        .expect("an answer");
    assert_eq!(rcode(&outside), RCODE_REFUSED);
    let public = responder
        .answer(
            &query(3, &reverse_name(Ipv4Addr::new(8, 8, 8, 8)), TYPE_PTR),
            0,
        )
        .expect("an answer");
    assert_eq!(rcode(&public), RCODE_REFUSED);
    let partial = responder
        .answer(&query(3, "64.100.in-addr.arpa", TYPE_PTR), 0)
        .expect("an answer");
    assert_eq!(rcode(&partial), RCODE_REFUSED);
    let local = responder
        .packet_answer(&query(3, "64.100.in-addr.arpa", TYPE_PTR), 0)
        .expect("an answer");
    assert_eq!(rcode(&local), RCODE_NXDOMAIN);
    // A mapped address answers with its name.
    let mapped = responder
        .answer(&query(4, "api.example.com", TYPE_A), 0)
        .expect("an answer");
    let address = answer_address(&mapped).expect("an address");
    let reverse = responder
        .answer(&query(5, &reverse_name(address), TYPE_PTR), 1)
        .expect("an answer");
    assert_eq!(rcode(&reverse), RCODE_NOERROR);
    assert_eq!(answer_count(&reverse), 1);
    assert!(String::from_utf8_lossy(&reverse).contains("example"));
    let unmapped = responder
        .answer(
            &query(6, &reverse_name(Ipv4Addr::new(100, 127, 130, 7)), TYPE_PTR),
            1,
        )
        .expect("an answer");
    assert_eq!(rcode(&unmapped), RCODE_NXDOMAIN);
    // The range proxy tools use for fake addresses is not ours to answer.
    let fake_ip = responder
        .answer(
            &query(7, &reverse_name(Ipv4Addr::new(198, 18, 7, 7)), TYPE_PTR),
            1,
        )
        .expect("an answer");
    assert_eq!(rcode(&fake_ip), RCODE_REFUSED);
}

#[test]
fn reverse_zones_cover_the_overlay_and_the_mapped_range() {
    let overlay = reverse_domains(Ipv4Cidr::parse("100.64.0.0/10").unwrap());
    assert_eq!(overlay.len(), 64);
    assert_eq!(overlay[0], "64.100.in-addr.arpa");
    assert_eq!(overlay[63], "127.100.in-addr.arpa");
    assert_eq!(
        reverse_domains(mapping::MAPPED_RANGES_CIDR),
        vec![String::from("127.100.in-addr.arpa")]
    );
    assert_eq!(
        reverse_domains(Ipv4Cidr::parse("10.0.0.0/8").unwrap()),
        vec![String::from("10.in-addr.arpa")]
    );
    assert_eq!(
        reverse_domains(Ipv4Cidr::parse("203.0.112.0/22").unwrap()),
        vec![
            String::from("112.0.203.in-addr.arpa"),
            String::from("113.0.203.in-addr.arpa"),
            String::from("114.0.203.in-addr.arpa"),
            String::from("115.0.203.in-addr.arpa"),
        ]
    );
    // A range that needs too many zones falls back to the larger zone.
    assert_eq!(
        reverse_domains(Ipv4Cidr::parse("10.0.0.0/9").unwrap()),
        vec![String::from("10.in-addr.arpa")]
    );
    assert_eq!(
        parse_reverse("1.0.64.100.in-addr.arpa"),
        Some(Ipv4Addr::new(100, 64, 0, 1))
    );
    assert_eq!(parse_reverse("0.64.100.in-addr.arpa"), None);
    assert_eq!(parse_reverse("x.0.64.100.in-addr.arpa"), None);
    assert_eq!(parse_reverse("1.1.0.64.100.in-addr.arpa"), None);
}

/// The system resolver is told to route the suffix, every custom name, the
/// routed host suffixes and the reverse zones, and to search only the suffix.
#[test]
fn the_domains_to_route_follow_the_records() {
    let responder = custom_responder();
    let domains = responder.records().domains();
    assert_eq!(domains.search, vec![String::from("latchet.internal")]);
    for wanted in [
        "latchet.internal",
        "dev.example.com",
        "api.example.com",
        "postgres.latchet.internal",
        "corp.internal",
        "64.100.in-addr.arpa",
        "127.100.in-addr.arpa",
    ] {
        assert!(domains.route.iter().any(|d| d == wanted), "{wanted}");
    }
    assert!(!domains
        .route
        .iter()
        .any(|d| d.ends_with("198.in-addr.arpa")));
    // A name the map does not carry adds no domain: a node that cannot see
    // it sends the name to the public DNS.
    assert!(!domains.route.iter().any(|d| d == "www.example.com"));
    assert_eq!(Records::empty().domains(), Domains::default());
}

/// Records built from parts only answer names under the suffix.
#[test]
fn records_only_contain_suffixed_names() {
    let records = Records::from_parts(
        "latchet.internal",
        &[(String::from("db"), Ipv4Addr::new(100, 64, 0, 5))],
        &[],
    );
    assert_eq!(records.len(), 1);
    assert!(records.names.contains_key("db.latchet.internal"));
    assert!(!records.names.contains_key("db"));
}

#[test]
fn proxy_discovery_names_never_resolve() {
    let mut responder = responder();
    // Even a record that names one of them is not served.
    responder.set_records(Records::from_parts(
        "latchet.internal",
        &[(String::from("wpad"), Ipv4Addr::new(100, 64, 0, 9))],
        &[],
    ));
    for name in [
        "wpad.latchet.internal",
        "WPAD.latchet.internal",
        "isatap.latchet.internal",
    ] {
        for qtype in [TYPE_A, 28] {
            let reply = responder
                .answer(&query(5, name, qtype), 0)
                .expect("an answer");
            assert_eq!(rcode(&reply), RCODE_NXDOMAIN, "{name}");
            assert_eq!(answer_count(&reply), 0, "{name}");
        }
    }
}

/// A real proxy discovery host of another network must stay reachable
/// through the next resolver, so a name the answerer does not own is
/// refused rather than declared missing.
#[test]
fn proxy_discovery_names_of_other_networks_are_refused() {
    let responder = responder();
    for name in ["wpad", "wpad.corp.example", "isatap.example.com"] {
        let reply = responder
            .answer(&query(5, name, TYPE_A), 0)
            .expect("an answer");
        assert_eq!(rcode(&reply), RCODE_REFUSED, "{name}");
    }
}

fn block_responder() -> (Responder, LocalBlock, PinnedNames, Netmap) {
    let (block, pinned, map) = block_fixture();
    let mut responder = Responder::for_block(block, 8, 60_000);
    responder.set_records(Records::from_block(&map, block, &pinned));
    (responder, block, pinned, map)
}

fn answer_ptr(message: &[u8]) -> Option<String> {
    if answer_count(message) != 1 {
        return None;
    }
    // The answer follows the question; its data is the encoded name.
    let question_end = {
        let (_, next) = read_name(message, HEADER_LEN).ok()?;
        next + 4
    };
    let data = question_end + 2 + 2 + 2 + 4 + 2;
    let (name, _) = read_name(message, data).ok()?;
    Some(name)
}

#[test]
fn a_node_name_answers_a_with_the_pinned_address_and_aaaa_with_ip6() {
    let (responder, block, pinned, map) = block_responder();
    assert_eq!(responder.address(), block.dns());
    let db = pinned.address_of("db.latchet.internal").expect("pinned");
    let reply = responder
        .answer(&query(1, "DB.latchet.internal", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NOERROR);
    assert_eq!(answer_address(&reply), Some(db));
    assert!(block.pinned().contains(db));
    let reply = responder
        .answer(&query(2, "db.latchet.internal", TYPE_AAAA), 0)
        .expect("an answer");
    assert_eq!(answer_address_v6(&reply), Some(map.peers[0].ip6));
    // This node's own name is the adapter address.
    let reply = responder
        .answer(&query(4, "me.latchet.internal", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(answer_address(&reply), Some(block.self_addr()));
    // A peer the pinned table does not hold yet still exists, without an A
    // record, instead of falling through to "no such name".
    let mut map = map;
    map.peers[1].name = latchet_proto::identity::NodeName::parse("new").expect("name");
    let mut responder = Responder::for_block(block, 8, 60_000);
    responder.set_records(Records::from_block(&map, block, &pinned));
    let reply = responder
        .answer(&query(5, "new.latchet.internal", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NOERROR);
    assert_eq!(answer_count(&reply), 0);
    // A pinned name that left the map is not answered.
    let reply = responder
        .answer(&query(6, "web.latchet.internal", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&reply), RCODE_NXDOMAIN);
}

#[test]
fn names_from_another_network_are_not_answered() {
    let (block, pinned, mut map) = block_fixture();
    map.peers[0].shared = true;
    let exists = |map: &Netmap, name: &str| {
        [
            Records::from_block(map, block, &pinned),
            Records::from_netmap_names(map),
        ]
        .map(|records| records.names.contains_key(name))
    };
    assert_eq!(exists(&map, "db.latchet.internal"), [false; 2]);
    assert_eq!(exists(&map, "web.latchet.internal"), [true; 2]);
    // This node may connect to it as well.
    map.peers[0].allow_out =
        latchet_proto::policy::AllowList::canonicalise(vec![latchet_proto::policy::PortSpec::tcp(
            22,
        )]);
    assert_eq!(exists(&map, "db.latchet.internal"), [true; 2]);
}

#[test]
fn an_exact_custom_name_still_answers_from_the_dynamic_table() {
    let (responder, block, pinned, _) = block_responder();
    assert_eq!(responder.mapping().range(), block.dynamic());
    for name in ["api.example.com", "x.dev.example.com", "crm.corp.internal"] {
        let reply = responder
            .answer(&query(1, name, TYPE_A), 0)
            .expect("an answer");
        assert_eq!(rcode(&reply), RCODE_NOERROR, "{name}");
        let address = answer_address(&reply).expect("an address");
        assert!(block.dynamic().contains(address), "{name} {address}");
        assert_eq!(pinned.name_of(address), None);
        assert_eq!(
            responder.mapping().lookup(address, 1).as_deref(),
            Some(name)
        );
        // IPv6 is on in this network, so AAAA comes from the paired range.
        let reply = responder
            .answer(&query(2, name, TYPE_AAAA), 0)
            .expect("an answer");
        let v6 = answer_address_v6(&reply).expect("an ipv6 address");
        assert!(mapping::is_host_mapping_v6(v6));
    }
}

#[test]
fn the_reverse_zone_covers_the_whole_block_and_ptr_returns_full_names() {
    let (responder, block, pinned, _) = block_responder();
    let records = responder.records();
    let [first, second, _, _] = block.network().octets();
    let zone = format!("{second}.{first}.in-addr.arpa");
    let domains = records.domains();
    assert!(domains.route.contains(&zone), "{:?}", domains.route);
    for partial in [
        zone.clone(),
        format!("42.{zone}"),
        format!("wpad.{zone}"),
        format!("isatap.{zone}"),
    ] {
        let reply = responder.answer(&query(8, &partial, TYPE_PTR), 0).unwrap();
        assert_eq!(rcode(&reply), RCODE_NXDOMAIN);
    }
    let v4_zones: Vec<&String> = domains
        .route
        .iter()
        .filter(|domain| domain.ends_with(".in-addr.arpa"))
        .collect();
    assert_eq!(
        v4_zones,
        vec![&zone],
        "one zone for the block and nothing else"
    );
    let ptr = |address: Ipv4Addr| {
        let reply = responder
            .answer(&query(9, &reverse_name(address), TYPE_PTR), 0)
            .expect("an answer");
        (rcode(&reply), answer_ptr(&reply))
    };
    let db = pinned.address_of("db.latchet.internal").expect("pinned");
    assert_eq!(
        ptr(db),
        (RCODE_NOERROR, Some(String::from("db.latchet.internal")))
    );
    assert_eq!(
        ptr(block.self_addr()),
        (RCODE_NOERROR, Some(String::from("me.latchet.internal")))
    );
    let mapped = responder
        .mapping()
        .bind("api.example.com", 0)
        .expect("an address");
    assert_eq!(
        ptr(mapped),
        (RCODE_NOERROR, Some(String::from("api.example.com")))
    );
    // Any other address in the block does not exist; outside it, not ours.
    let free = Ipv4Addr::from(u32::from(block.pinned().network()) + 9_999);
    assert_eq!(pinned.name_of(free), None);
    assert_eq!(ptr(free), (RCODE_NXDOMAIN, None));
    assert_eq!(ptr(block.dns()), (RCODE_NXDOMAIN, None));
    assert_eq!(ptr(Ipv4Addr::new(100, 64, 0, 2)), (RCODE_REFUSED, None));
    assert_eq!(
        ptr(latchet_proto::naming::DNS_OVERLAY_ADDR),
        (RCODE_REFUSED, None)
    );
}

#[test]
fn placeholder_responder_answers_short_node_names_and_refuses_unknown() {
    let (_block, _pinned, map) = block_fixture();
    let placeholder = Ipv4Addr::new(100, 127, 255, 254);
    let mut responder = Responder::placeholder(placeholder);
    responder.set_records(Records::from_netmap_names(&map));

    // Both FQDN and short node name answer with the placeholder address.
    for name in ["db.latchet.internal", "db", "me.latchet.internal", "me"] {
        let reply = responder
            .answer(&query(1, name, TYPE_A), 0)
            .expect("an answer");
        assert_eq!(rcode(&reply), RCODE_NOERROR, "{name}");
        assert_eq!(answer_address(&reply), Some(placeholder), "{name}");
    }
    // Unknown single-label names outside the network stay REFUSED.
    let unknown = responder
        .answer(&query(2, "notanode", TYPE_A), 0)
        .expect("an answer");
    assert_eq!(rcode(&unknown), RCODE_REFUSED);
}

#[test]
fn the_block_fixture_answers_within_the_message_limit() {
    for (name, qtype) in [
        ("db.latchet.internal", TYPE_A),
        ("me.latchet.internal", TYPE_AAAA),
        ("api.example.com", TYPE_A),
        ("nobody.latchet.internal", TYPE_A),
    ] {
        let reply = answer_with_block_fixture(&query(1, name, qtype), 0).expect("an answer");
        assert!(reply.len() <= MAX_MESSAGE);
    }
}

/// The answer to one A or AAAA question: its code and its address bytes.
fn asked(responder: &Responder, name: &str, qtype: u16) -> (u8, Vec<u8>) {
    let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    encode_name(&mut query, name).unwrap();
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    let reply = responder.answer(&query, 0).unwrap();
    let answer = if reply[7] == 0 {
        Vec::new()
    } else {
        reply[query.len() + 12..].to_vec()
    };
    (reply[3] & 15, answer)
}

#[test]
fn joining_one_network_changes_nothing() {
    let (block, pinned, map) = block_fixture();
    let alone = Records::from_block(&map, block, &pinned);
    let claims = Claims::from_map(&map, "control.example.net", false);
    let joined = Records::join(vec![(0, alone.clone())], &Ownership::resolve(&[claims]));
    assert_eq!(joined.domains(), alone.domains());
    assert_eq!(joined.names, alone.names);
    assert_eq!(joined.names_v6, alone.names_v6);
    assert_eq!(joined.reverse, alone.reverse);
    assert_eq!(joined.reverse_v6, alone.reverse_v6);
    assert_eq!(joined.custom, alone.custom);
    assert_eq!(joined.hosts, alone.hosts);
    assert_eq!(joined.suffix(), alone.suffix());
}

#[test]
fn two_networks_answer_their_own_names_from_one_block() {
    let (block, _, first) = block_fixture();
    let mut second = first.clone();
    second.network.id = latchet_proto::identity::NetworkId::from_bytes([8; 16]);
    second.network.suffix = String::from("beta-owl");
    for peer in &mut second.peers {
        peer.ip6 = latchet_proto::names::node_ip6(&second.network.id, &peer.key);
    }
    let mut pinned = PinnedNames::new(block, [3; 16]);
    let full = |map: &Netmap| -> Vec<String> {
        map.peers
            .iter()
            .map(|peer| format!("{}.{}", peer.name.as_str(), map.network.suffix))
            .collect()
    };
    let (names_a, names_b) = (full(&first), full(&second));
    pinned.sync(names_a.iter().chain(&names_b).map(String::as_str));
    let ownership = Ownership::resolve(&[
        Claims::from_map(&first, "control.example.net", true),
        Claims::from_map(&second, "api.corp.internal", true),
    ]);
    let mut responder = Responder::for_block(block, 8, 60_000);
    responder.set_records(Records::join(
        vec![
            (0, Records::from_block(&first, block, &pinned)),
            (1, Records::from_block(&second, block, &pinned)),
        ],
        &ownership,
    ));
    for (map, names) in [(&first, &names_a), (&second, &names_b)] {
        for (peer, name) in map.peers.iter().zip(names) {
            let address = pinned.address_of(name).unwrap().octets().to_vec();
            assert_eq!(asked(&responder, name, TYPE_A), (0, address), "{name}");
            assert_eq!(
                asked(&responder, name, TYPE_AAAA),
                (0, peer.ip6.octets().to_vec()),
                "{name}"
            );
        }
        let missing = format!("missing.{}", map.network.suffix);
        assert_eq!(asked(&responder, &missing, TYPE_A).0, RCODE_NXDOMAIN);
    }
    // Both claim the same route pattern; the host of the second network's
    // control plane is under it and is left to the system.
    assert_eq!(ownership.network_of_name("crm.corp.internal"), Some(0));
    assert_eq!(asked(&responder, "crm.corp.internal", TYPE_A).0, 0);
    assert_eq!(
        asked(&responder, "api.corp.internal", TYPE_A).0,
        RCODE_REFUSED
    );
    let domains = responder.records().domains();
    assert_eq!(domains.search, std::slice::from_ref(&first.network.suffix));
    assert!(domains.route.contains(&second.network.suffix));
    // The server of the network with the pattern has a name here.
    let alone = Ownership::resolve(&[Claims::from_map(&first, "api.corp.internal", true)]);
    let part = Records::from_block(&first, block, &pinned);
    responder.set_records(Records::join(vec![(0, part)], &alone));
    let (code, address) = asked(&responder, "api.corp.internal", TYPE_A);
    assert_eq!((code, address.len()), (0, 4));
}

#[test]
fn a_network_with_many_names_leaves_room_for_the_domains_of_the_others() {
    let name = |text: String| NameEntry {
        name: text,
        targets: Vec::new(),
    };
    let part = |suffix: &str, custom: Vec<NameEntry>, hosts: &[RouteOut]| {
        let mut records = Records::from_parts(suffix, &[], hosts);
        records.custom = custom;
        records
    };
    let many: Vec<NameEntry> = (0..1000)
        .map(|index| name(format!("n{index}.noise.example")))
        .collect();
    let route = RouteOut {
        name: String::from("corp"),
        via: latchet_proto::identity::NodeId::from_bytes([1; 32]),
        targets: vec![RouteTarget::parse("*.corp.internal").unwrap()],
        ports: Default::default(),
        standby: Vec::new(),
    };
    let claims = |suffix: &str, names: Vec<String>| Claims {
        suffix: suffix.to_owned(),
        names,
        ..Claims::default()
    };
    let ownership = Ownership::resolve(&[
        claims("beta-owl", vec![String::from("*.corp.internal")]),
        claims("alpha-fox", many.iter().map(|it| it.name.clone()).collect()),
    ]);
    let joined = Records::join(
        vec![
            (0, part("beta-owl", Vec::new(), &[route])),
            (1, part("alpha-fox", many, &[])),
        ],
        &ownership,
    );
    let place = |records: &Records, domain: &str| {
        let route = records.domains().route;
        route.iter().position(|it| it == domain).unwrap()
    };
    assert!(place(&joined, "corp.internal") < 5);
    // Also while the network with the many names is the only one connected.
    let away = joined
        .clone()
        .with_away(vec![vec![String::from("*.gamma.example")]]);
    assert!(place(&away, "gamma.example") < 10 && place(&away, "corp.internal") < 10);
}
