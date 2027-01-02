// Tests for the proxy handshakes and the configuration resolution.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

/// A proxy that answers one connection with `reply` and then echoes.
async fn fake_proxy(reply: Vec<u8>) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let request = read_until(&mut stream, b"\r\n\r\n").await;
        stream.write_all(&reply).await.expect("reply");
        // A test that only checks the handshake closes the tunnel at once; the
        // echo is only read when the client actually sends something.
        let mut echo = vec![0u8; 4];
        if stream.read_exact(&mut echo).await.is_ok() {
            let _ = stream.write_all(&echo).await;
        }
        request
    });
    (address, task)
}

/// A SOCKS5 proxy that answers one connection and then echoes.
async fn fake_socks5(
    reply_for_request: Vec<u8>,
    expect_auth: bool,
) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await.expect("greeting");
        let mut methods = vec![0u8; greeting[1] as usize];
        stream.read_exact(&mut methods).await.expect("methods");
        let mut transcript = Vec::new();
        transcript.extend_from_slice(&greeting);
        transcript.extend_from_slice(&methods);
        if expect_auth {
            stream.write_all(&[0x05, 0x02]).await.expect("method");
            let mut head = [0u8; 2];
            stream.read_exact(&mut head).await.expect("auth head");
            let mut user = vec![0u8; head[1] as usize];
            stream.read_exact(&mut user).await.expect("user");
            let mut length = [0u8; 1];
            stream
                .read_exact(&mut length)
                .await
                .expect("password length");
            let mut password = vec![0u8; length[0] as usize];
            stream.read_exact(&mut password).await.expect("password");
            transcript.extend_from_slice(&head);
            transcript.extend_from_slice(&user);
            transcript.extend_from_slice(&length);
            transcript.extend_from_slice(&password);
            stream.write_all(&[0x01, 0x00]).await.expect("auth ok");
        } else {
            stream.write_all(&[0x05, 0x00]).await.expect("method");
        }
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).await.expect("request");
        let mut rest = Vec::new();
        let mut domain_length: Option<u8> = None;
        match request[3] {
            0x01 => rest.resize(4 + 2, 0),
            0x04 => rest.resize(16 + 2, 0),
            0x03 => {
                let mut length = [0u8; 1];
                stream.read_exact(&mut length).await.expect("domain length");
                domain_length = Some(length[0]);
                rest.resize(length[0] as usize + 2, 0);
            }
            _ => panic!("unexpected address type"),
        }
        stream.read_exact(&mut rest).await.expect("request address");
        transcript.extend_from_slice(&request);
        if let Some(length) = domain_length {
            transcript.push(length);
        }
        transcript.extend_from_slice(&rest);
        stream.write_all(&reply_for_request).await.expect("reply");
        let mut echo = vec![0u8; 4];
        if stream.read_exact(&mut echo).await.is_ok() {
            let _ = stream.write_all(&echo).await;
        }
        transcript
    });
    (address, task)
}

/// Reads from a stream one byte at a time until the marker ends the data.
async fn read_until(stream: &mut TcpStream, marker: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.expect("read");
        bytes.push(byte[0]);
        if bytes.ends_with(marker) {
            return bytes;
        }
        if bytes.len() > 8192 {
            panic!("the request did not end with the marker");
        }
    }
}

/// A successful CONNECT answer with one header.
fn connect_ok() -> Vec<u8> {
    b"HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n".to_vec()
}

fn target(text: &str) -> TargetAddr {
    let (host, port) = text.rsplit_once(':').expect("host:port");
    TargetAddr::new(host, port.parse().expect("port")).expect("target")
}

fn settings(url: &str, no_proxy: Option<&str>) -> ProxySettings {
    ProxySettings::parse(url, no_proxy).expect("settings")
}

#[test]
fn proxy_urls_are_parsed_strictly() {
    let http = ProxyUrl::parse("http://proxy.example:8080").expect("http");
    assert_eq!(http.scheme(), ProxyScheme::Http);
    assert_eq!(http.host(), "proxy.example");
    assert_eq!(http.port(), 8080);
    assert_eq!(http.to_string(), "http://proxy.example:8080");

    let socks = ProxyUrl::parse("socks5://127.0.0.1:1080").expect("socks5");
    assert_eq!(socks.scheme(), ProxyScheme::Socks5);
    let socksh = ProxyUrl::parse("socks5h://127.0.0.1:1080").expect("socks5h");
    assert_eq!(socksh.scheme(), ProxyScheme::Socks5);

    let v6 = ProxyUrl::parse("http://[::1]:3128").expect("ipv6");
    assert_eq!(v6.host(), "::1");
    assert_eq!(v6.to_string(), "http://[::1]:3128");

    for bad in [
        "",
        "proxy.example:8080",
        "ftp://proxy.example:8080",
        "https://proxy.example:8443",
        "http://proxy.example",
        "http://proxy.example:0",
        "http://proxy.example:not-a-port",
        "http://proxy.example:8080/",
        "http://user name:pass@proxy.example:8080",
    ] {
        assert!(ProxyUrl::parse(bad).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn credentials_are_never_shown_in_debug_output() {
    let settings = settings("http://alice:s3cret@proxy.example:8080", None);
    let shown = format!("{settings:?}");
    assert!(!shown.contains("alice"), "{shown}");
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(shown.contains("proxy.example"), "{shown}");
    let error = format!("{}", ProxyError::Authentication);
    assert!(!error.contains("s3cret"));
}

#[test]
fn escaped_credentials_are_decoded() {
    let auth = |user: &str| {
        let url = format!("http://{user}@proxy.example:8080");
        ProxyUrl::parse(&url).expect(&url).auth.expect(&url)
    };
    let escaped = auth("CORP%5Cuser:p%40ss");
    assert_eq!(escaped.user, b"CORP\\user");
    assert_eq!(escaped.password, b"p@ss");
    // A '%' that starts no escape is part of the password.
    assert_eq!(auth("u:100%%4z@").password, b"100%%4z@");
    assert_eq!(auth("u%3Aa:%ff").user, b"u:a");
    // The limit counts what is sent, not how it was written.
    assert_eq!(auth(&"%41".repeat(255)).user.len(), 255);
}

#[test]
fn a_bare_ipv6_exemption_has_no_port() {
    let settings = settings("http://proxy.example:8080", Some("::1,fd00::10,fd00::0"));
    for exempt in ["[::1]:443", "[fd00::10]:443", "[fd00::0]:443"] {
        assert!(!settings.uses_proxy_for(&target(exempt)), "{exempt}");
    }
    assert!(settings.uses_proxy_for(&target("[fd00::11]:443")));
}

#[test]
fn no_proxy_entries_match_hosts_ports_and_ranges() {
    let wildcard = settings(
        "http://proxy.example:8080",
        Some("localhost, .corp.example, 10.0.0.0/8, db.internal:5432, *"),
    );
    // The wildcard appears in the list, so every target bypasses the proxy.
    assert!(!wildcard.uses_proxy_for(&target("example.com:443")));

    let settings = settings(
        "http://proxy.example:8080",
        Some("localhost,.corp.example,10.0.0.0/8,db.internal:5432,[::1]"),
    );
    assert!(!settings.uses_proxy_for(&target("localhost:7300")));
    assert!(!settings.uses_proxy_for(&target("api.corp.example:7300")));
    assert!(!settings.uses_proxy_for(&target("corp.example:7300")));
    assert!(!settings.uses_proxy_for(&target("10.1.2.3:7300")));
    assert!(!settings.uses_proxy_for(&target("db.internal:5432")));
    assert!(settings.uses_proxy_for(&target("db.internal:5433")));
    assert!(settings.uses_proxy_for(&target("example.com:443")));
    // The suffix matches on a label boundary only.
    assert!(settings.uses_proxy_for(&target("notcorp.example:7300")));
    // An IPv6 literal entry matches only that literal.
    assert!(!settings.uses_proxy_for(&target("[::1]:7300")));
    assert!(settings.uses_proxy_for(&target("[::2]:7300")));
}

#[test]
fn no_proxy_rejects_unusable_entries() {
    for bad in ["10.0.0.0/33", "10.0.0.0/", "host:0", "]", "10.0.0.0/8:7300"] {
        assert!(
            ProxySettings::parse("http://proxy.example:8080", Some(bad)).is_err(),
            "accepted {bad:?}"
        );
    }
    // The list itself is bounded.
    let many: Vec<String> = (0..100).map(|index| format!("h{index}")).collect();
    assert!(ProxySettings::parse("http://proxy.example:8080", Some(&many.join(","))).is_err());
}

#[test]
fn environment_sources_are_tried_in_order() {
    let resolve = |values: &[(&str, &str)]| {
        let values: Vec<(String, String)> = values
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        ProxySettings::resolve(None, None, |name: &str| {
            values
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        })
    };
    let none = resolve(&[]).expect("none");
    assert!(none.is_none());

    let latchet = resolve(&[
        (LATCHET_PROXY_ENV, "http://latchet.example:1"),
        (HTTPS_PROXY_ENV, "http://https.example:2"),
        (ALL_PROXY_ENV, "socks5://all.example:3"),
    ])
    .expect("latchet");
    assert_eq!(latchet.expect("set").proxy().host(), "latchet.example");

    let https = resolve(&[
        (HTTPS_PROXY_ENV, "http://https.example:2"),
        (ALL_PROXY_ENV, "socks5://all.example:3"),
    ])
    .expect("https");
    assert_eq!(https.expect("set").proxy().host(), "https.example");

    let all = resolve(&[(ALL_PROXY_ENV, "socks5://all.example:3")]).expect("all");
    assert_eq!(all.expect("set").proxy().host(), "all.example");

    // An empty value is not a configuration.
    let empty = resolve(&[(HTTPS_PROXY_ENV, "  ")]).expect("empty");
    assert!(empty.is_none());

    // A malformed value is an error, not a silent direct connection.
    assert!(resolve(&[(HTTPS_PROXY_ENV, "not a url")]).is_err());

    // An explicit value wins over the environment.
    let explicit = ProxySettings::resolve(
        Some("http://explicit.example:9"),
        Some("localhost"),
        |name: &str| (name == HTTPS_PROXY_ENV).then(|| String::from("http://https.example:2")),
    )
    .expect("explicit");
    assert_eq!(explicit.expect("set").proxy().host(), "explicit.example");
}

#[tokio::test]
async fn http_connect_tunnels_to_the_target() {
    let (address, proxy) = fake_proxy(connect_ok()).await;
    let settings = settings(&format!("http://{address}"), None);
    let target = target("db.example:5432");
    assert!(settings.uses_proxy_for(&target));
    let mut stream = settings
        .connect(&target, Duration::from_secs(5))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut echo = [0u8; 4];
    stream.read_exact(&mut echo).await.expect("read echo");
    assert_eq!(&echo, b"ping");
    let request = proxy.await.expect("proxy task");
    let request = String::from_utf8(request).expect("utf8");
    assert!(
        request.starts_with("CONNECT db.example:5432 HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.contains("Host: db.example:5432\r\n"), "{request}");
    assert!(!request.contains("Proxy-Authorization"), "{request}");
}

#[tokio::test]
async fn http_connect_sends_basic_credentials() {
    let (address, proxy) = fake_proxy(connect_ok()).await;
    let settings = settings(&format!("http://alice:s3cret@{address}"), None);
    let stream = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect("connect");
    drop(stream);
    let request = String::from_utf8(proxy.await.expect("proxy task")).expect("utf8");
    // base64("alice:s3cret")
    assert!(
        request.contains("Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n"),
        "{request}"
    );
}

#[tokio::test]
async fn http_connect_reports_a_refused_tunnel() {
    let (address, _proxy) = fake_proxy(b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec()).await;
    let settings = settings(&format!("http://{address}"), None);
    let error = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect_err("refused");
    let shown = error.to_string();
    assert!(shown.contains("403"), "{shown}");
    assert!(shown.contains("db.example:5432"), "{shown}");
}

#[tokio::test]
async fn http_connect_asks_for_credentials_when_the_proxy_does() {
    let (address, _proxy) =
        fake_proxy(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".to_vec()).await;
    let settings = settings(&format!("http://{address}"), None);
    let error = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect_err("auth");
    assert!(matches!(error, ProxyError::Authentication), "{error:?}");
}

#[tokio::test]
async fn http_connect_bounds_the_answer() {
    // A proxy that sends a header block larger than the limit is refused
    // instead of being read until memory runs out.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let _ = read_until(&mut stream, b"\r\n\r\n").await;
        let mut reply = String::from("HTTP/1.1 200 Connection established\r\n");
        for index in 0..64 {
            reply.push_str(&format!("X-Filler-{index}: {}\r\n", "a".repeat(1024)));
        }
        reply.push_str("\r\n");
        let _ = stream.write_all(reply.as_bytes()).await;
        // Keep the connection open so a reader keeps reading.
        let _ = tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let settings = settings(&format!("http://{address}"), None);
    let error = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect_err("bounded");
    let shown = error.to_string();
    assert!(shown.contains("too large"), "{shown}");
}

#[tokio::test]
async fn socks5_connects_without_credentials() {
    let (address, proxy) = fake_socks5(
        vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x14, 0x38],
        false,
    )
    .await;
    let settings = settings(&format!("socks5://{address}"), None);
    let mut stream = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect("connect");
    stream.write_all(b"ping").await.expect("write");
    let mut echo = [0u8; 4];
    stream.read_exact(&mut echo).await.expect("read echo");
    assert_eq!(&echo, b"ping");
    let transcript = proxy.await.expect("proxy task");
    // greeting: version, one method, no-auth
    assert_eq!(&transcript[..3], &[0x05, 0x01, 0x00]);
    // request: version, CONNECT, reserved, domain, length, name, port
    assert_eq!(&transcript[3..7], &[0x05, 0x01, 0x00, 0x03]);
    assert_eq!(transcript[7] as usize, "db.example".len());
    assert_eq!(&transcript[8..8 + "db.example".len()], b"db.example");
    assert_eq!(&transcript[8 + "db.example".len()..], &[0x15, 0x38]);
}

#[tokio::test]
async fn socks5_connects_with_a_user_name_and_password() {
    let (address, proxy) = fake_socks5(
        vec![
            0x05, 0x00, 0x00, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01,
        ],
        true,
    )
    .await;
    let settings = settings(&format!("socks5://alice:s3cret@{address}"), None);
    let stream = settings
        .connect(&target("10.0.0.5:7300"), Duration::from_secs(5))
        .await
        .expect("connect");
    drop(stream);
    let transcript = proxy.await.expect("proxy task");
    // The greeting offers only the user name and password method.
    assert_eq!(&transcript[..3], &[0x05, 0x01, 0x02]);
    assert_eq!(&transcript[3..6], &[0x01, 5, b'a']);
    // greeting (3) + auth head (2) + user (5) + password length (1) + password (6)
    let request_at = 3 + 2 + 5 + 1 + 6;
    // The request addresses the IPv4 target directly.
    assert_eq!(
        &transcript[request_at..request_at + 4],
        &[0x05, 0x01, 0x00, 0x01]
    );
    assert_eq!(&transcript[request_at + 4..request_at + 8], &[10, 0, 0, 5]);
}

#[tokio::test]
async fn socks5_reports_a_refused_connection_with_its_reason() {
    let (address, _proxy) =
        fake_socks5(vec![0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x01], false).await;
    let settings = settings(&format!("socks5://{address}"), None);
    let error = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect_err("refused");
    let shown = error.to_string();
    assert!(shown.contains("refused the connection"), "{shown}");
}

#[tokio::test]
async fn socks5_reports_that_credentials_are_missing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut greeting = [0u8; 3];
        let _ = stream.read_exact(&mut greeting).await;
        let _ = stream.write_all(&[0x05, 0x02]).await;
        let _ = tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let settings = settings(&format!("socks5://{address}"), None);
    let error = settings
        .connect(&target("db.example:5432"), Duration::from_secs(5))
        .await
        .expect_err("auth");
    assert!(matches!(error, ProxyError::Authentication), "{error:?}");
}

#[tokio::test]
async fn an_exempted_target_is_dialled_directly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let accepted = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buffer = [0u8; 1];
        let _ = stream.read_exact(&mut buffer).await;
    });
    // The proxy address is unreachable on purpose: a direct connection proves
    // that it was not used.
    let settings = settings("http://127.0.0.1:1", Some("127.0.0.1"));
    let target = TargetAddr::from_socket_addr(address).expect("target");
    assert!(!settings.uses_proxy_for(&target));
    let mut stream = settings
        .connect(&target, Duration::from_secs(5))
        .await
        .expect("direct");
    stream.write_all(b"x").await.expect("write");
    accepted.await.expect("accepted");
}

#[tokio::test]
async fn a_silent_proxy_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.expect("accept");
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let settings = settings(&format!("http://{address}"), None);
    let error = settings
        .connect(&target("db.example:5432"), Duration::from_millis(100))
        .await
        .expect_err("timeout");
    assert!(matches!(error, ProxyError::Timeout), "{error:?}");
}

#[test]
fn targets_are_bounded() {
    assert!(TargetAddr::new("db", 5432).is_ok());
    assert!(TargetAddr::new("[::1]", 5432).is_ok());
    assert!(TargetAddr::new("", 5432).is_err());
    assert!(TargetAddr::new("db", 0).is_err());
    assert!(TargetAddr::new("a:b", 5432).is_err());
    assert!(TargetAddr::new("x".repeat(MAX_NO_PROXY_ENTRY_LEN + 1), 5432).is_err());
    // A host name ends up in a CONNECT request line and a SOCKS5 request, so
    // spaces and control characters must not survive parsing.
    assert!(TargetAddr::new(
        "db.example
X: 1",
        5432
    )
    .is_err());
    assert!(TargetAddr::new("db example", 5432).is_err());
    assert!(TargetAddr::new("db\u{7f}", 5432).is_err());
    assert!(TargetAddr::new("db\u{1}", 5432).is_err());
    let v6 = TargetAddr::new("2001:db8::1", 7300).expect("v6");
    assert_eq!(v6.to_string(), "[2001:db8::1]:7300");
}

#[test]
fn an_exempt_control_server_is_reached_without_the_proxy() {
    let settings = ProxySettings::parse("http://proxy.example:3128", Some("near.example")).unwrap();
    let at = |text: &str| ControlEndpoint::parse(text).unwrap();
    assert!(!settings.leads_to(&at("near.example:7300")));
    assert!(settings.leads_to(&at("far.example:7300")));
}
