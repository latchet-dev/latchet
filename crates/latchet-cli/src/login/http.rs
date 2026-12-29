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

/// The largest response body or header block read.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// How long one request may take, connecting included.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The longest server address accepted.
const MAX_URL_BYTES: usize = 256;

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
    /// Sends one JSON POST and returns the response.
    pub async fn post_json(&self, path: &str, body: &str) -> Result<Response, HttpError> {
        match tokio::time::timeout(REQUEST_TIMEOUT, self.exchange(path, body)).await {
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

    async fn exchange(&self, path: &str, body: &str) -> Result<Response, HttpError> {
        let stream = latchet_core::egress::connect_tcp((self.host.as_str(), self.port))
            .await
            .map_err(|error| HttpError::Connect(error.to_string()))?;
        let request = format!(
            "POST {}{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: latchet/{}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.prefix,
            path,
            self.origin(),
            latchet_proto::naming::PRODUCT_VERSION,
            body.len(),
            body
        );
        let raw = if self.tls {
            let name = ServerName::try_from(self.host.clone())
                .map_err(|error| HttpError::Tls(error.to_string()))?;
            let mut stream = tls_connector()?
                .connect(name, stream)
                .await
                .map_err(|error| HttpError::Tls(error.to_string()))?;
            send_and_read(&mut stream, request.as_bytes()).await?
        } else {
            let mut stream = stream;
            send_and_read(&mut stream, request.as_bytes()).await?
        };
        parse_response(&raw)
    }
}

fn tls_connector_with_roots(roots: RootCertStore) -> Result<TlsConnector, HttpError> {
    let config = ClientConfig::builder_with_provider(crate::tls_probe::web_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| HttpError::Tls(error.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn tls_connector() -> Result<TlsConnector, HttpError> {
    let native = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        let detail = native
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| String::from("no system CA certificates found"));
        return Err(HttpError::Tls(format!(
            "could not load host OS root certificates: {detail}"
        )));
    }
    tls_connector_with_roots(roots)
}

async fn send_and_read<S>(stream: &mut S, request: &[u8]) -> Result<Vec<u8>, HttpError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    stream
        .write_all(request)
        .await
        .map_err(|error| HttpError::Connect(error.to_string()))?;
    let mut raw = Vec::new();
    // One byte over the limit tells an oversized answer from one that fits.
    let mut limited = stream.take((2 * MAX_RESPONSE_BYTES + 1) as u64);
    match limited.read_to_end(&mut raw).await {
        Ok(_) => {}
        // A server that closes without a TLS close-notify has still answered.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(error) => return Err(HttpError::Connect(error.to_string())),
    }
    if raw.len() > 2 * MAX_RESPONSE_BYTES {
        return Err(HttpError::Malformed);
    }
    Ok(raw)
}

/// Reads the status line, `Retry-After` and the body of one response.
pub fn parse_response(raw: &[u8]) -> Result<Response, HttpError> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or(HttpError::Malformed)?;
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
        decode_chunked(payload)?
    } else if let Some(length) = length {
        payload[..length.min(payload.len())].to_vec()
    } else {
        payload.to_vec()
    };
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(HttpError::Malformed);
    }
    Ok(Response {
        status,
        retry_after,
        body,
    })
}

fn decode_chunked(mut payload: &[u8]) -> Result<Vec<u8>, HttpError> {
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
        if size > MAX_RESPONSE_BYTES || payload.len() < size + 2 {
            return Err(HttpError::Malformed);
        }
        body.extend_from_slice(&payload[..size]);
        if body.len() > MAX_RESPONSE_BYTES {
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
    async fn web_tls_accepts_trusted_ca_and_rejects_untrusted_self_signed() {
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

        let leaf_params =
            rcgen::CertificateParams::new(vec![String::from("localhost")]).expect("leaf params");
        let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .expect("signed leaf");

        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                leaf_key.serialize_der(),
            )),
        )
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept().await {
                    let _ = acceptor.accept(stream).await;
                }
            }
        });

        // Trusted root succeeds.
        let mut trusted = RootCertStore::empty();
        trusted.add(ca_cert.der().clone()).expect("add ca");
        let ok_connector = tls_connector_with_roots(trusted).expect("connector");
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let name = ServerName::try_from("localhost").expect("server name");
        ok_connector
            .connect(name.clone(), tcp)
            .await
            .expect("trusted CA certificate must verify");

        // Untrusted self-signed / unknown CA fails closed against OS roots.
        let native_connector = tls_connector().expect("native connector");
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let err = native_connector
            .connect(name, tcp)
            .await
            .expect_err("untrusted certificate must be rejected");
        assert!(
            err.kind() == std::io::ErrorKind::InvalidData || !err.to_string().is_empty(),
            "unexpected TLS error: {err}"
        );

        server_task.await.expect("server task");
    }
}
