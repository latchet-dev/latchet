//! A small HTTP/1.1 client for the sign-in calls.
//!
//! Two JSON POSTs per login do not justify an HTTP library. The client sends
//! one request per connection, reads at most `MAX_RESPONSE_BYTES`, follows no
//! redirects and sends nothing but what the caller gives it. HTTPS trusts the
//! public web roots; plain HTTP is accepted for loopback addresses only, so a
//! join key never crosses a network unencrypted.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

/// The largest response body or header block read for login calls.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// The largest response body read for remote policy API calls (accommodates 1 MiB policy documents plus metadata/diffs).
pub const MAX_REMOTE_POLICY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum HTTP response header block size allowed alongside a response body.
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
/// How long one request may take, connecting included.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The longest server address accepted.
const MAX_URL_BYTES: usize = 256;

/// HTTP methods supported by the small JSON client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP GET without a request body.
    Get,
    /// HTTP POST with a JSON request body.
    Post,
    /// HTTP PUT with a JSON request body.
    Put,
}

impl HttpMethod {
    /// Wire method token.
    pub const fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
        }
    }
}

/// Where the sign-in server is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    tls: bool,
    host: String,
    port: u16,
    /// Path prefix without a trailing slash, empty for the site root.
    prefix: String,
}

/// Why a request produced no response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The server could not be reached.
    Connect(String),
    /// The server's certificate or TLS handshake was refused.
    Tls(String),
    /// The server did not answer in time.
    Timeout,
    /// The answer was not an HTTP response this client understands.
    Malformed,
}

/// One HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// `Retry-After` in seconds, when the server sent a number.
    pub retry_after: Option<u64>,
    /// Body bytes, at most `MAX_RESPONSE_BYTES`.
    pub body: Vec<u8>,
}

impl Server {
    /// Reads a server address such as `https://app.latchet.dev`.
    ///
    /// Accepts `https`, and `http` only for `localhost` and loopback
    /// addresses. Refuses credentials, queries and fragments.
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim();
        if url.is_empty() || url.len() > MAX_URL_BYTES {
            return Err("the address is empty or too long".to_owned());
        }
        if !url
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
        {
            return Err("the address has characters a web address cannot have".to_owned());
        }
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err("the address must start with https://".to_owned());
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if authority.contains('@') || path.contains('?') || path.contains('#') {
            return Err("the address must not carry a password, a query or a fragment".to_owned());
        }
        let (host, port) = split_authority(authority, tls)?;
        if !tls && !is_loopback(&host) {
            return Err(
                "plain http:// is only allowed for localhost; use https:// for a real server"
                    .to_owned(),
            );
        }
        Ok(Self {
            tls,
            host,
            port,
            prefix: path.trim_end_matches('/').to_owned(),
        })
    }

    /// Host and port as shown to people, without the scheme.
    pub fn origin(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn split_authority(authority: &str, tls: bool) -> Result<(String, u16), String> {
    let default = if tls { 443 } else { 80 };
    let (host, port_text) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "the address has an unclosed [".to_owned())?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port_text {
        Some(text) => text
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| "the port in the address is not a number from 1 to 65535".to_owned())?,
        None => default,
    };
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && (host.parse::<IpAddr>().is_ok()
            || host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')));
    if !valid_host {
        return Err("the host name in the address is not valid".to_owned());
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl Server {
    /// Sends one JSON POST and returns the response (capped at `MAX_RESPONSE_BYTES`).
    pub async fn post_json(&self, path: &str, body: &str) -> Result<Response, HttpError> {
        self.request_json(HttpMethod::Post, path, None, Some(body), MAX_RESPONSE_BYTES)
            .await
    }

    /// Sends one JSON HTTP/1.1 request (`GET`, `POST`, or `PUT`) with an optional
    /// `Authorization: Bearer` header and a caller-chosen response body cap
    /// (clamped to `MAX_REMOTE_POLICY_RESPONSE_BYTES`).
    pub async fn request_json(
        &self,
        method: HttpMethod,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&str>,
        max_response_bytes: usize,
    ) -> Result<Response, HttpError> {
        let cap = max_response_bytes.clamp(1, MAX_REMOTE_POLICY_RESPONSE_BYTES);
        match tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.exchange(method, path, bearer_token, body, cap),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(HttpError::Timeout),
        }
    }

    /// Probes whether this host:port speaks the Latchet control plane protocol
    /// (TLS 1.3 with ALPN `CONTROL_ALPN` and a pinned Ed25519 peer certificate),
    /// indicating a self-hosted `latchet-server` rather than a web sign-in API.
    pub async fn looks_like_control_plane(&self) -> bool {
        let probe = async {
            let stream = latchet_core::egress::connect_tcp((self.host.as_str(), self.port))
                .await
                .ok()?;
            let (connector, seen_cert) =
                crate::tls_probe::control_probe_connector(latchet_core::tls::crypto_provider())
                    .ok()?;
            let server_name = ServerName::try_from(String::from("node")).ok()?;
            let alpn_matched = match connector.connect(server_name, stream).await {
                Ok(tls) => {
                    tls.get_ref().1.alpn_protocol() == Some(latchet_proto::naming::CONTROL_ALPN)
                }
                Err(_) => false,
            };
            let cert_is_latchet = seen_cert
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
                .is_some_and(|cert| latchet_core::tls::peer_key_from_certificate(&cert).is_ok());
            Some(alpn_matched && cert_is_latchet)
        };
        tokio::time::timeout(Duration::from_secs(3), probe)
            .await
            .ok()
            .flatten()
            .unwrap_or(false)
    }

    async fn exchange(
        &self,
        method: HttpMethod,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&str>,
        max_response_bytes: usize,
    ) -> Result<Response, HttpError> {
        if let Some(token) = bearer_token {
            if token.is_empty()
                || token
                    .bytes()
                    .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
            {
                return Err(HttpError::Malformed);
            }
        }
        let stream = latchet_core::egress::connect_tcp((self.host.as_str(), self.port))
            .await
            .map_err(|error| HttpError::Connect(error.to_string()))?;
        let mut request = format!(
            "{} {}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: latchet/{}\r\nAccept: application/json\r\n",
            method.as_str(),
            self.prefix,
            path,
            self.origin(),
            latchet_proto::naming::PRODUCT_VERSION,
        );
        if let Some(token) = bearer_token {
            request.push_str("Authorization: Bearer ");
            request.push_str(token);
            request.push_str("\r\n");
        }
        if let Some(body) = body {
            request.push_str("Content-Type: application/json\r\nContent-Length: ");
            request.push_str(&body.len().to_string());
            request.push_str("\r\nConnection: close\r\n\r\n");
            request.push_str(body);
        } else {
            request.push_str("Connection: close\r\n\r\n");
        }
        let raw = if self.tls {
            let name = ServerName::try_from(self.host.clone())
                .map_err(|error| HttpError::Tls(error.to_string()))?;
            let mut stream = tls_connector()?
                .connect(name, stream)
                .await
                .map_err(|error| HttpError::Tls(error.to_string()))?;
            send_and_read(&mut stream, request.as_bytes(), max_response_bytes).await?
        } else {
            let mut stream = stream;
            send_and_read(&mut stream, request.as_bytes(), max_response_bytes).await?
        };
        parse_response_with_limit(&raw, max_response_bytes)
    }
}

fn tls_connector() -> Result<TlsConnector, HttpError> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| HttpError::Tls(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn send_and_read<S>(
    stream: &mut S,
    request: &[u8],
    max_response_bytes: usize,
) -> Result<Vec<u8>, HttpError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    stream
        .write_all(request)
        .await
        .map_err(|error| HttpError::Connect(error.to_string()))?;
    let mut raw = Vec::new();
    // Allow header block plus body (and chunk framing overhead) up to the limit;
    // one extra byte distinguishes an oversized answer from one that fits.
    let wire_limit = max_response_bytes
        .saturating_add(MAX_RESPONSE_HEADER_BYTES)
        .saturating_add(max_response_bytes / 16);
    let mut limited = stream.take((wire_limit + 1) as u64);
    match limited.read_to_end(&mut raw).await {
        Ok(_) => {}
        // A server that closes without a TLS close-notify has still answered.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(error) => return Err(HttpError::Connect(error.to_string())),
    }
    if raw.len() > wire_limit {
        return Err(HttpError::Malformed);
    }
    Ok(raw)
}

/// Reads the status line, `Retry-After` and the body of one response using the
/// default 64 KiB login cap.
pub fn parse_response(raw: &[u8]) -> Result<Response, HttpError> {
    parse_response_with_limit(raw, MAX_RESPONSE_BYTES)
}

/// Reads the status line, `Retry-After` and the body of one response with a
/// caller-specified maximum body size.
pub fn parse_response_with_limit(
    raw: &[u8],
    max_response_bytes: usize,
) -> Result<Response, HttpError> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(HttpError::Malformed)?;
    if split > MAX_RESPONSE_HEADER_BYTES {
        return Err(HttpError::Malformed);
    }
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| HttpError::Malformed)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::Malformed)?;
    let mut parts = status_line.split(' ');
    if !parts
        .next()
        .is_some_and(|version| version.starts_with("HTTP/1."))
    {
        return Err(HttpError::Malformed);
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or(HttpError::Malformed)?;
    let mut retry_after = None;
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::Malformed);
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "retry-after" => retry_after = value.parse::<u64>().ok(),
            "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
            "content-length" => length = value.parse::<usize>().ok(),
            _ => {}
        }
    }
    let payload = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(payload, max_response_bytes)?
    } else if let Some(length) = length {
        if length > max_response_bytes {
            return Err(HttpError::Malformed);
        }
        payload[..length.min(payload.len())].to_vec()
    } else {
        payload.to_vec()
    };
    if body.len() > max_response_bytes {
        return Err(HttpError::Malformed);
    }
    Ok(Response {
        status,
        retry_after,
        body,
    })
}

fn decode_chunked(mut payload: &[u8], max_response_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    loop {
        let end = payload
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or(HttpError::Malformed)?;
        let size_text = std::str::from_utf8(&payload[..end]).map_err(|_| HttpError::Malformed)?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| HttpError::Malformed)?;
        payload = &payload[end + 2..];
        if size == 0 {
            return Ok(body);
        }
        if size > max_response_bytes || payload.len() < size + 2 {
            return Err(HttpError::Malformed);
        }
        body.extend_from_slice(&payload[..size]);
        if body.len() > max_response_bytes {
            return Err(HttpError::Malformed);
        }
        payload = &payload[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_addresses_are_read() {
        let server = Server::parse("https://app.example.org").expect("parse");
        assert_eq!(server.origin(), "app.example.org");
        let server = Server::parse("https://example.com:8443/base/").expect("parse");
        assert_eq!(server.origin(), "example.com:8443");
        assert_eq!(server.prefix, "/base");
    }

    #[test]
    fn plain_http_is_for_loopback_only() {
        assert!(Server::parse("http://127.0.0.1:8080").is_ok());
        assert!(Server::parse("http://localhost:8080").is_ok());
        assert!(Server::parse("http://[::1]:8080").is_ok());
        assert!(Server::parse("http://app.latchet.dev").is_err());
        assert!(Server::parse("http://10.0.0.1").is_err());
    }

    #[test]
    fn odd_addresses_are_refused() {
        for url in [
            "",
            "app.latchet.dev",
            "ftp://app.latchet.dev",
            "https://user:pass\x40app.latchet.dev",
            "https://app.latchet.dev/?a=b",
            "https://app.latchet.dev/#x",
            "https://app.latchet.dev:0",
            "https://app.latchet.dev:99999",
            "https://app latchet.dev",
            "https://app.latchet.dev\\evil",
            "https://",
        ] {
            assert!(Server::parse(url).is_err(), "{url}");
        }
    }

    #[test]
    fn responses_with_length_and_retry_after_are_read() {
        let raw =
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 2\r\n\r\n{}extra";
        let response = parse_response(raw).expect("parse");
        assert_eq!(response.status, 429);
        assert_eq!(response.retry_after, Some(7));
        assert_eq!(response.body, b"{}");
    }

    #[test]
    fn chunked_responses_are_decoded() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n";
        assert_eq!(parse_response(raw).expect("parse").body, b"abcdef");
    }

    #[test]
    fn garbage_responses_are_refused() {
        assert!(parse_response(b"not http").is_err());
        assert!(parse_response(b"HTTP/1.1 abc\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n").is_err());
        let huge = format!(
            "HTTP/1.1 200 OK\r\n\r\n{}",
            "x".repeat(MAX_RESPONSE_BYTES + 1)
        );
        assert!(parse_response(huge.as_bytes()).is_err());
        assert!(
            parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err()
        );
    }

    async fn spawn_tls_probe_listener(
        cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
        alpn: Vec<u8>,
    ) -> (Server, tokio::task::JoinHandle<()>) {
        let mut server_cfg =
            rustls::ServerConfig::builder_with_provider(latchet_core::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_no_client_auth()
                .with_single_cert(cert_chain, key_der)
                .expect("server config");
        server_cfg.alpn_protocols = vec![alpn];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });
        let server = Server::parse(&format!("https://127.0.0.1:{}", addr.port())).expect("server");
        (server, task)
    }

    #[tokio::test]
    async fn looks_like_control_plane_matches_single_ed25519_cert_with_control_alpn() {
        let identity = latchet_core::tls::Identity::generate().expect("identity");
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.to_pkcs8().to_vec()),
        );
        let (server, task) = spawn_tls_probe_listener(
            vec![identity.certificate().clone()],
            key_der,
            latchet_proto::naming::CONTROL_ALPN.to_vec(),
        )
        .await;

        assert!(server.looks_like_control_plane().await);
        task.await.expect("listener finished");
    }

    #[tokio::test]
    async fn looks_like_control_plane_rejects_non_control_alpn() {
        let identity = latchet_core::tls::Identity::generate().expect("identity");
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.to_pkcs8().to_vec()),
        );
        let (server, task) = spawn_tls_probe_listener(
            vec![identity.certificate().clone()],
            key_der,
            b"http/1.1".to_vec(),
        )
        .await;

        assert!(!server.looks_like_control_plane().await);
        task.await.expect("listener finished");
    }

    #[tokio::test]
    async fn looks_like_control_plane_rejects_intermediate_certificates() {
        let leaf = latchet_core::tls::Identity::generate().expect("leaf identity");
        let intermediate = latchet_core::tls::Identity::generate().expect("intermediate identity");
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.to_pkcs8().to_vec()),
        );
        let (server, task) = spawn_tls_probe_listener(
            vec![
                leaf.certificate().clone(),
                intermediate.certificate().clone(),
            ],
            key_der,
            latchet_proto::naming::CONTROL_ALPN.to_vec(),
        )
        .await;

        assert!(!server.looks_like_control_plane().await);
        task.await.expect("listener finished");
    }

    #[tokio::test]
    async fn request_json_supports_get_put_bearer_and_large_cap() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let large_body = format!("{{\"data\":\"{}\"}}", "a".repeat(128 * 1024));
        let large_body_clone = large_body.clone();
        let server_task = tokio::spawn(async move {
            // 1. GET with Bearer token returning a >64 KiB body
            let (mut stream, _) = listener.accept().await.expect("accept 1");
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.expect("read 1");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /api/v1/test HTTP/1.1\r\n"), "{req}");
            assert!(
                req.contains("Authorization: Bearer secret-tok-123\r\n"),
                "{req}"
            );
            assert!(!req.contains("Content-Length:"), "{req}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                large_body_clone.len(),
                large_body_clone
            );
            stream.write_all(resp.as_bytes()).await.expect("write 1");
            drop(stream);

            // 2. PUT with Bearer token and JSON body
            let (mut stream, _) = listener.accept().await.expect("accept 2");
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.expect("read 2");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /api/v1/test HTTP/1.1\r\n"), "{req}");
            assert!(
                req.contains("Authorization: Bearer write-tok-456\r\n"),
                "{req}"
            );
            assert!(req.ends_with("{\"ok\":true}"), "{req}");
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"put\":true}";
            stream.write_all(resp.as_bytes()).await.expect("write 2");
        });

        let server = Server::parse(&format!("http://127.0.0.1:{}", addr.port())).expect("server");
        let resp = server
            .request_json(
                HttpMethod::Get,
                "/api/v1/test",
                Some("secret-tok-123"),
                None,
                MAX_REMOTE_POLICY_RESPONSE_BYTES,
            )
            .await
            .expect("get large");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, large_body.as_bytes());

        let resp2 = server
            .request_json(
                HttpMethod::Put,
                "/api/v1/test",
                Some("write-tok-456"),
                Some("{\"ok\":true}"),
                MAX_REMOTE_POLICY_RESPONSE_BYTES,
            )
            .await
            .expect("put");
        assert_eq!(resp2.status, 200);
        assert_eq!(resp2.body, b"{\"put\":true}");

        // Header injection in bearer token is rejected without connecting.
        assert_eq!(
            server
                .request_json(
                    HttpMethod::Get,
                    "/api/v1/test",
                    Some("bad\r\nX-Injected: 1"),
                    None,
                    MAX_RESPONSE_BYTES,
                )
                .await,
            Err(HttpError::Malformed)
        );

        server_task.await.expect("server finished");
    }

    #[test]
    fn login_cap_stays_64_kib_while_remote_cap_allows_over_1_mib() {
        let big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            1024 * 1024 + 512,
            "x".repeat(1024 * 1024 + 512)
        );
        assert!(parse_response(big.as_bytes()).is_err());
        let parsed = parse_response_with_limit(big.as_bytes(), MAX_REMOTE_POLICY_RESPONSE_BYTES)
            .expect("remote cap accepts >1 MiB");
        assert_eq!(parsed.body.len(), 1024 * 1024 + 512);
    }
}
