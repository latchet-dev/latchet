// Tests for the head parser, the Host check and the SOCKS5 greeting of the
// local proxy. The listener itself is covered by the lab scenario.

use std::net::SocketAddr;

use super::*;

fn bound() -> SocketAddr {
    "127.0.0.1:7378".parse().expect("address")
}

fn parse(text: &str) -> Result<LocalRequest, ProxyReject> {
    parse_local_request(text.as_bytes(), bound())
}

fn status(reject: &ProxyReject) -> String {
    String::from_utf8_lossy(reject.reply())
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn connect_names_a_target_and_needs_no_credential() {
    let request =
        parse("CONNECT db.acme.latchet:443 HTTP/1.1\r\nHost: db.acme.latchet:443\r\n\r\n")
            .expect("connect");
    assert_eq!(
        request,
        LocalRequest::Connect(ProxyTarget {
            host: "db.acme.latchet".into(),
            port: 443
        })
    );
    assert_eq!(
        status(&parse("CONNECT [::1]:443 HTTP/1.1\r\n\r\n").unwrap_err()),
        "HTTP/1.1 400 Bad Request"
    );
    assert!(parse("CONNECT nohost HTTP/1.1\r\n\r\n").is_err());
    assert!(parse("CONNECT a:0 HTTP/1.1\r\n\r\n").is_err());
}

#[test]
fn a_plain_request_for_another_host_is_rewritten_for_that_host() {
    let request = parse(
        "GET http://wiki.acme.latchet:8080/a/b?x=1 HTTP/1.1\r\nHost: ignored\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic eA==\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n",
    )
    .expect("forward");
    let LocalRequest::Forward { target, head } = request else {
        panic!("not a forward");
    };
    assert_eq!(target.host, "wiki.acme.latchet");
    assert_eq!(target.port, 8080);
    assert_eq!(
        String::from_utf8(head).expect("utf8"),
        "GET /a/b?x=1 HTTP/1.1\r\nHost: wiki.acme.latchet:8080\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn a_forward_defaults_to_port_80_and_an_empty_path_is_a_slash() {
    let LocalRequest::Forward { target, head } =
        parse("GET http://wiki HTTP/1.1\r\n\r\n").expect("forward")
    else {
        panic!("not a forward");
    };
    assert_eq!((target.host.as_str(), target.port), ("wiki", 80));
    assert!(head.starts_with(b"GET / HTTP/1.1\r\n"));
    let LocalRequest::Forward { head, .. } =
        parse("GET http://wiki?q=1 HTTP/1.1\r\n\r\n").expect("forward")
    else {
        panic!("not a forward");
    };
    assert!(head.starts_with(b"GET /?q=1 HTTP/1.1\r\n"));
}

#[test]
fn an_upgrade_keeps_its_connection_header() {
    let LocalRequest::Forward { head, .. } =
        parse("GET http://wiki/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
            .expect("forward")
    else {
        panic!("not a forward");
    };
    let text = String::from_utf8(head).expect("utf8");
    assert!(text.contains("Connection: Upgrade\r\n"));
    assert!(!text.contains("Connection: close"));
}

#[test]
fn an_upgrade_header_alone_does_not_keep_the_connection_open() {
    let LocalRequest::Forward { head, .. } =
        parse("GET http://wiki/ HTTP/1.1\r\nUpgrade: websocket\r\nConnection: keep-alive\r\n\r\n")
            .expect("forward")
    else {
        panic!("not a forward");
    };
    let text = String::from_utf8(head).expect("utf8");
    assert!(text.contains("Connection: close\r\n"));
    assert!(!text.contains("keep-alive"));
}

#[test]
fn header_lines_that_could_hide_another_header_are_refused() {
    for text in [
        "GET http://wiki/ HTTP/1.1\r\nA: b\rX-Hidden: 1\r\n\r\n",
        "GET http://wiki/ HTTP/1.1\r\nA: b\x00c\r\n\r\n",
        "POST http://wiki/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "POST http://wiki/ HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 2\r\n\r\n",
    ] {
        assert!(parse(text).is_err(), "{text:?} must be refused");
    }
}

#[test]
fn an_ipv6_listener_is_matched_by_its_bracketed_host() {
    let bound: SocketAddr = "[::1]:7378".parse().expect("address");
    assert!(host_header_allowed("[::1]:7378", bound));
    assert!(host_header_allowed("localhost:7378", bound));
    assert!(!host_header_allowed("[::1]:80", bound));
    assert!(!host_header_allowed("[::2]:7378", bound));
}

#[test]
fn requests_that_cannot_be_forwarded_safely_are_refused() {
    for text in [
        // https is a CONNECT, never an absolute URI here.
        "GET https://wiki/ HTTP/1.1\r\n\r\n",
        "GET ftp://wiki/ HTTP/1.1\r\n\r\n",
        "GET * HTTP/1.1\r\n\r\n",
        // user information would hide the real authority from a reader.
        "GET http://user@wiki/ HTTP/1.1\r\n\r\n",
        "GET http://[::1]/ HTTP/1.1\r\n\r\n",
        "GET http://wiki:/ HTTP/1.1\r\n\r\n",
        "GET http:///x HTTP/1.1\r\n\r\n",
        // two body lengths are how a request is smuggled.
        "POST http://wiki/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        // folded header, header without a colon, bare line feed, control byte.
        "GET http://wiki/ HTTP/1.1\r\nA: b\r\n c\r\n\r\n",
        "GET http://wiki/ HTTP/1.1\r\nnocolon\r\n\r\n",
        "GET http://wiki/ HTTP/1.1\nHost: x\r\n\r\n",
        "GET http://wi\rki/ HTTP/1.1\r\n\r\n",
        "GET http://wiki/ HTTP/2.0\r\n\r\n",
        "GET http://wiki/ HTTP/1.1 extra\r\n\r\n",
        "",
    ] {
        assert!(parse(text).is_err(), "{text:?} must be refused");
    }
}

#[test]
fn an_oversized_head_is_refused_with_431() {
    let mut text = String::from("GET http://wiki/ HTTP/1.1\r\n");
    text.push_str(&format!("X: {}\r\n\r\n", "a".repeat(PROXY_HEADER_LIMIT)));
    assert_eq!(
        status(&parse(&text).unwrap_err()),
        "HTTP/1.1 431 Request Header Fields Too Large"
    );
    let mut many = String::from("GET http://wiki/ HTTP/1.1\r\n");
    for index in 0..=MAX_HEADER_LINES {
        many.push_str(&format!("H{index}: v\r\n"));
    }
    many.push_str("\r\n");
    assert!(parse(&many).is_err());
}

#[test]
fn an_endpoint_request_needs_a_host_that_names_the_listener() {
    for host in [
        "127.0.0.1:7378",
        "localhost:7378",
        "LOCALHOST:7378",
        " 127.0.0.1:7378 ",
    ] {
        let text = format!("GET /latchet/proxy.pac?v=1 HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            parse(&text).expect("endpoint"),
            LocalRequest::Endpoint {
                path: "/latchet/proxy.pac".into()
            },
            "{host}"
        );
    }
}

#[test]
fn an_endpoint_request_with_another_host_is_refused() {
    for host in [
        // a rebound name, with and without the port
        "evil.example:7378",
        "evil.example",
        "127.0.0.1",
        "127.0.0.1:80",
        "127.0.0.1.evil.example:7378",
        "localhost.:7378",
        "[::1]:7378",
        "",
    ] {
        let text = format!("GET /latchet/proxy.pac HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            status(&parse(&text).unwrap_err()),
            "HTTP/1.1 403 Forbidden",
            "{host}"
        );
    }
    // no Host at all, and two of them
    assert!(parse("GET /latchet/proxy.pac HTTP/1.0\r\n\r\n").is_err());
    assert!(
        parse("GET /x HTTP/1.1\r\nHost: 127.0.0.1:7378\r\nHost: evil.example:7378\r\n\r\n")
            .is_err()
    );
}

#[test]
fn only_get_reads_an_endpoint() {
    assert_eq!(
        status(
            &parse("POST /latchet/proxy.pac HTTP/1.1\r\nHost: 127.0.0.1:7378\r\n\r\n").unwrap_err()
        ),
        "HTTP/1.1 405 Method Not Allowed"
    );
}

#[test]
fn the_host_check_also_accepts_the_listen_address() {
    let other: SocketAddr = "127.0.0.2:9000".parse().expect("address");
    assert!(host_header_allowed("127.0.0.2:9000", other));
    assert!(host_header_allowed("localhost:9000", other));
    assert!(!host_header_allowed("127.0.0.2:7378", other));
}

#[test]
fn the_socks5_greeting_must_offer_no_authentication() {
    assert_eq!(parse_socks5_greeting_open(&[5, 1, 0]).expect("method"), 0);
    assert_eq!(
        parse_socks5_greeting_open(&[5, 2, 2, 0]).expect("method"),
        0
    );
    for bytes in [&[5u8, 1, 2][..], &[5, 0], &[4, 1, 0], &[5], &[], &[5, 3, 0]] {
        assert_eq!(
            parse_socks5_greeting_open(bytes).unwrap_err().reply(),
            &[5, 0xff],
            "{bytes:?}"
        );
    }
}

#[test]
fn an_endpoint_reply_carries_its_length_and_no_sniffing() {
    let reply = endpoint_reply(&Endpoint {
        content_type: "text/plain",
        body: b"abc".to_vec(),
    });
    let text = String::from_utf8(reply.reply().to_vec()).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("Content-Length: 3\r\n"));
    assert!(text.contains("X-Content-Type-Options: nosniff\r\n"));
    assert!(text.ends_with("\r\n\r\nabc"));
}

#[test]
fn a_multibyte_character_inside_the_scheme_length_is_refused_not_a_panic() {
    // Found by the fuzz target: the target was sliced at the scheme length.
    for text in [
        "GET abcd\u{e5f7d}KKK HTTP/1.1\r\n\r\n",
        "GET h\u{e5f7d}tp://x/ HTTP/1.1\r\n\r\n",
        "GET \u{e5f7d}\u{e5f7d} HTTP/1.1\r\n\r\n",
    ] {
        assert!(parse(text).is_err(), "{text:?}");
    }
}
