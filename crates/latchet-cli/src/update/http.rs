//! Minimal HTTPS-only HTTP/1.1 download client for `latchet update`.
//!
//! Reuses the `rustls` + `webpki-roots` + `tokio-rustls` pattern from
//! `crate::login::http` without invoking `curl` or pulling in an HTTP crate.
//! Plaintext `http://` is accepted only for loopback hosts (local tests), and
//! HTTPS-to-HTTP redirects are always rejected.

use std::fs::File;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::Path;
#[cfg(test)]
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
#[cfg(test)]
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

/// Maximum bytes for metadata files (`VERSION`, `SHA256SUMS`, `SHA256SUMS.sig`).
pub const MAX_METADATA_BYTES: usize = 256 * 1024;
/// Maximum bytes for a downloaded release archive.
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum HTTP response header block size.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum number of HTTP redirects followed per request.
const MAX_REDIRECTS: usize = 5;
/// Maximum URL length accepted.
const MAX_URL_BYTES: usize = 512;
/// Timeout for metadata requests.
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for archive downloads.
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(300);

/// Parsed download URL with transport security invariants enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Path starting with `/` (or `/` when empty), without trailing slash when used as a base.
    pub path: String,
}

impl DownloadUrl {
    /// Parses a download base URL such as `https://get.latchet.dev`.
    ///
    /// Accepts `https://` for any valid host, and `http://` only for loopback
    /// addresses (`localhost`, `127.0.0.1`, `::1`). Refuses credentials,
    /// queries, fragments, and non-graphic characters.
    pub fn parse_base(url: &str) -> Result<Self, String> {
        let mut parsed = Self::parse_inner(url, false)?;
        parsed.path = parsed.path.trim_end_matches('/').to_owned();
        Ok(parsed)
    }

    /// Parses a full request or redirect target URL.
    fn parse_target(url: &str) -> Result<Self, String> {
        Self::parse_inner(url, true)
    }

    fn parse_inner(url: &str, allow_query: bool) -> Result<Self, String> {
        let url = url.trim();
        if url.is_empty() || url.len() > MAX_URL_BYTES {
            return Err("the download address is empty or too long".to_owned());
        }
        if !url
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
        {
            return Err("the download address has invalid characters".to_owned());
        }
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err("the download address must start with https://".to_owned());
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.contains('@') || path.contains('#') || (!allow_query && path.contains('?')) {
            return Err(
                "the download address must not carry credentials, a query, or a fragment"
                    .to_owned(),
            );
        }
        let (host, port) = split_authority(authority, tls)?;
        if !tls && !is_loopback(&host) {
            return Err(
                "plain http:// is only allowed for localhost; use https:// for a download server"
                    .to_owned(),
            );
        }
        Ok(Self {
            tls,
            host,
            port,
            path: path.to_owned(),
        })
    }

    /// Returns a new URL with `segment` appended to this base URL's path.
    pub fn join_path(&self, suffix: &str) -> Self {
        let suffix = suffix.trim_start_matches('/');
        let path = if self.path.is_empty() || self.path == "/" {
            format!("/{suffix}")
        } else {
            format!("{}/{suffix}", self.path.trim_end_matches('/'))
        };
        Self {
            tls: self.tls,
            host: self.host.clone(),
            port: self.port,
            path,
        }
    }

    /// Resolves an HTTP `Location` header against `self`, strictly forbidding
    /// HTTPS-to-HTTP protocol downgrades.
    pub fn resolve_redirect(&self, location: &str) -> Result<Self, String> {
        let location = location.trim();
        if location.is_empty() {
            return Err("redirect response has an empty Location header".to_owned());
        }
        let next = if location.starts_with("https://") || location.starts_with("http://") {
            Self::parse_target(location)?
        } else if let Some(rest) = location.strip_prefix("//") {
            let scheme = if self.tls { "https://" } else { "http://" };
            Self::parse_target(&format!("{scheme}{rest}"))?
        } else if location.starts_with('/') {
            if !location
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
                || location.contains('#')
            {
                return Err("redirect Location contains invalid characters".to_owned());
            }
            Self {
                tls: self.tls,
                host: self.host.clone(),
                port: self.port,
                path: location.to_owned(),
            }
        } else {
            // Relative path against current directory.
            if !location
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
                || location.contains('#')
            {
                return Err("redirect Location contains invalid characters".to_owned());
            }
            let dir = match self.path.rfind('/') {
                Some(idx) => &self.path[..=idx],
                None => "/",
            };
            Self {
                tls: self.tls,
                host: self.host.clone(),
                port: self.port,
                path: format!("{dir}{location}"),
            }
        };

        // Never downgrade from HTTPS to HTTP, even to a loopback address.
        if self.tls && !next.tls {
            return Err("refused redirect from https:// to plain http://".to_owned());
        }
        Ok(next)
    }

    /// Host header value (host, plus `:port` when non-default).
    pub fn host_header(&self) -> String {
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
            .ok_or_else(|| "the download address has an unclosed [".to_owned())?;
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
            .ok_or_else(|| "the port in the download address is invalid".to_owned())?,
        None => default,
    };
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && (host.parse::<IpAddr>().is_ok()
            || host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')));
    if !valid_host {
        return Err("the host name in the download address is not valid".to_owned());
    }
    Ok((host.to_ascii_lowercase(), port))
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// HTTPS download client backed by `rustls` and `webpki-roots`.
pub struct DownloadClient {
    connector: TlsConnector,
}

impl DownloadClient {
    /// Creates a client trusting the bundled `webpki-roots` public web roots.
    pub fn new() -> Result<Self, String> {
        let connector = crate::login::http::tls_connector().map_err(|error| match error {
            crate::login::http::HttpError::Tls(msg) => format!("TLS configuration error: {msg}"),
            other => format!("TLS configuration error: {other:?}"),
        })?;
        Ok(Self { connector })
    }

    /// Creates a client with explicit root certificates (used by TLS tests).
    #[cfg(test)]
    pub fn with_roots(roots: RootCertStore) -> Result<Self, String> {
        let config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|error| format!("TLS configuration error: {error}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    /// Fetches a small UTF-8 text resource (such as `VERSION`, `SHA256SUMS`, or `SHA256SUMS.sig`).
    pub async fn get_text(&self, url: &DownloadUrl) -> Result<String, String> {
        let mut buf = Vec::new();
        tokio::time::timeout(
            METADATA_TIMEOUT,
            self.download_to_sink(url, MAX_METADATA_BYTES as u64, &mut buf),
        )
        .await
        .map_err(|_| "timed out waiting for the download server".to_owned())??;
        String::from_utf8(buf).map_err(|_| "the server response is not valid UTF-8".to_owned())
    }

    /// Streams a release archive directly to `dest_path`, enforcing `MAX_ARCHIVE_BYTES`.
    pub async fn download_file(&self, url: &DownloadUrl, dest_path: &Path) -> Result<(), String> {
        let mut file =
            File::create(dest_path).map_err(|error| format!("{}: {error}", dest_path.display()))?;
        let result = tokio::time::timeout(
            ARCHIVE_TIMEOUT,
            self.download_to_sink(url, MAX_ARCHIVE_BYTES, &mut file),
        )
        .await
        .map_err(|_| "timed out downloading the release archive".to_owned())?;
        if result.is_err() {
            let _ = std::fs::remove_file(dest_path);
        }
        result?;
        file.flush()
            .map_err(|error| format!("{}: {error}", dest_path.display()))
    }

    async fn download_to_sink(
        &self,
        start_url: &DownloadUrl,
        max_bytes: u64,
        sink: &mut dyn std::io::Write,
    ) -> Result<(), String> {
        let mut current = start_url.clone();
        for hop in 0..=MAX_REDIRECTS {
            let outcome = self.fetch_once(&current, max_bytes, sink).await?;
            match outcome {
                FetchOutcome::Done => return Ok(()),
                FetchOutcome::Redirect(location) => {
                    if hop == MAX_REDIRECTS {
                        return Err("too many redirects from the download server".to_owned());
                    }
                    current = current.resolve_redirect(&location)?;
                }
            }
        }
        Err("too many redirects from the download server".to_owned())
    }

    async fn fetch_once(
        &self,
        url: &DownloadUrl,
        max_bytes: u64,
        sink: &mut dyn std::io::Write,
    ) -> Result<FetchOutcome, String> {
        let tcp = latchet_core::egress::connect_tcp((url.host.as_str(), url.port))
            .await
            .map_err(|error| format!("connect failed: {error}"))?;
        let path = if url.path.is_empty() { "/" } else { &url.path };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: latchet/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            url.host_header(),
            latchet_proto::naming::PRODUCT_VERSION,
        );
        let mut conn = if url.tls {
            let name = ServerName::try_from(url.host.clone())
                .map_err(|error| format!("invalid TLS server name: {error}"))?;
            let tls = self
                .connector
                .connect(name, tcp)
                .await
                .map_err(|error| format!("TLS handshake failed: {error}"))?;
            HttpConn::Tls(Box::new(tls))
        } else {
            HttpConn::Plain(tcp)
        };
        send_and_stream(&mut conn, request.as_bytes(), max_bytes, sink).await
    }
}

enum HttpConn {
    Plain(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl HttpConn {
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }
}

enum FetchOutcome {
    Done,
    Redirect(String),
}

struct ResponseHead {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

async fn send_and_stream(
    stream: &mut HttpConn,
    request: &[u8],
    max_bytes: u64,
    sink: &mut dyn std::io::Write,
) -> Result<FetchOutcome, String> {
    stream
        .write_all(request)
        .await
        .map_err(|error| format!("failed to send request: {error}"))?;

    // Read until we have the complete HTTP header block.
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP response headers are too large".to_owned());
        }
        let n = read_allowing_eof(stream, &mut tmp, !buf.is_empty()).await?;
        if n == 0 {
            return Err("the download server closed the connection unexpectedly".to_owned());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = parse_head(&buf[..header_end])?;
    let leftover = &buf[header_end + 4..];

    if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
        let location = head
            .location
            .ok_or_else(|| format!("HTTP {} redirect is missing a Location header", head.status))?;
        return Ok(FetchOutcome::Redirect(location));
    }
    if head.status == 404 {
        return Err("HTTP 404 Not Found".to_owned());
    }
    if head.status != 200 {
        return Err(format!("HTTP status {}", head.status));
    }

    if let Some(expected_len) = head.content_length {
        if expected_len > max_bytes {
            return Err("the download exceeds the maximum allowed size".to_owned());
        }
    }

    if head.chunked {
        stream_chunked(stream, leftover, max_bytes, sink).await?;
    } else if let Some(expected_len) = head.content_length {
        stream_fixed_length(stream, leftover, expected_len, sink).await?;
    } else {
        stream_until_eof(stream, leftover, max_bytes, sink).await?;
    }

    Ok(FetchOutcome::Done)
}

fn parse_head(raw: &[u8]) -> Result<ResponseHead, String> {
    let text =
        std::str::from_utf8(raw).map_err(|_| "malformed HTTP response headers".to_owned())?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    let mut parts = status_line.split(' ');
    if !parts
        .next()
        .is_some_and(|version| version.starts_with("HTTP/1."))
    {
        return Err("unsupported HTTP response version".to_owned());
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| "invalid HTTP status code".to_owned())?;

    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed HTTP header line".to_owned());
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => location = Some(value.to_owned()),
            "content-length" => {
                content_length = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "invalid Content-Length header".to_owned())?,
                );
            }
            "transfer-encoding" => {
                if value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
                {
                    chunked = true;
                }
            }
            _ => {}
        }
    }
    Ok(ResponseHead {
        status,
        location,
        content_length,
        chunked,
    })
}

async fn stream_fixed_length(
    stream: &mut HttpConn,
    leftover: &[u8],
    expected_len: u64,
    sink: &mut dyn std::io::Write,
) -> Result<(), String> {
    let mut written: u64 = 0;
    if !leftover.is_empty() {
        let take = (expected_len - written).min(leftover.len() as u64) as usize;
        sink.write_all(&leftover[..take])
            .map_err(|error| format!("write error: {error}"))?;
        written += take as u64;
    }
    let mut buf = [0u8; 32 * 1024];
    while written < expected_len {
        let want = (expected_len - written).min(buf.len() as u64) as usize;
        let n = read_allowing_eof(stream, &mut buf[..want], false).await?;
        if n == 0 {
            return Err("the download was truncated before completion".to_owned());
        }
        sink.write_all(&buf[..n])
            .map_err(|error| format!("write error: {error}"))?;
        written += n as u64;
    }
    Ok(())
}

async fn stream_until_eof(
    stream: &mut HttpConn,
    leftover: &[u8],
    max_bytes: u64,
    sink: &mut dyn std::io::Write,
) -> Result<(), String> {
    let mut written: u64 = 0;
    if !leftover.is_empty() {
        written = written
            .checked_add(leftover.len() as u64)
            .ok_or_else(|| "the download exceeds the maximum allowed size".to_owned())?;
        if written > max_bytes {
            return Err("the download exceeds the maximum allowed size".to_owned());
        }
        sink.write_all(leftover)
            .map_err(|error| format!("write error: {error}"))?;
    }
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = read_allowing_eof(stream, &mut buf, true).await?;
        if n == 0 {
            break;
        }
        written = written
            .checked_add(n as u64)
            .ok_or_else(|| "the download exceeds the maximum allowed size".to_owned())?;
        if written > max_bytes {
            return Err("the download exceeds the maximum allowed size".to_owned());
        }
        sink.write_all(&buf[..n])
            .map_err(|error| format!("write error: {error}"))?;
    }
    Ok(())
}

async fn stream_chunked(
    stream: &mut HttpConn,
    leftover: &[u8],
    max_bytes: u64,
    sink: &mut dyn std::io::Write,
) -> Result<(), String> {
    let mut buf = leftover.to_vec();
    let mut total: u64 = 0;
    let mut tmp = [0u8; 16 * 1024];

    loop {
        // Read chunk size line terminated by \r\n.
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 256 {
                return Err("malformed chunked response".to_owned());
            }
            let n = read_allowing_eof(stream, &mut tmp, false).await?;
            if n == 0 {
                return Err("truncated chunked response".to_owned());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| "malformed chunked response".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| "malformed chunk size in response".to_owned())?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            return Ok(());
        }
        total = total
            .checked_add(chunk_size)
            .ok_or_else(|| "the download exceeds the maximum allowed size".to_owned())?;
        if total > max_bytes {
            return Err("the download exceeds the maximum allowed size".to_owned());
        }

        let mut remaining = chunk_size;
        while remaining > 0 {
            if !buf.is_empty() {
                let take = remaining.min(buf.len() as u64) as usize;
                sink.write_all(&buf[..take])
                    .map_err(|error| format!("write error: {error}"))?;
                buf.drain(..take);
                remaining -= take as u64;
            } else {
                let n = read_allowing_eof(stream, &mut tmp, false).await?;
                if n == 0 {
                    return Err("truncated chunked response".to_owned());
                }
                let take = remaining.min(n as u64) as usize;
                sink.write_all(&tmp[..take])
                    .map_err(|error| format!("write error: {error}"))?;
                remaining -= take as u64;
                if take < n {
                    buf.extend_from_slice(&tmp[take..n]);
                }
            }
        }

        // Consume trailing \r\n after chunk data.
        while buf.len() < 2 {
            let n = read_allowing_eof(stream, &mut tmp, false).await?;
            if n == 0 {
                return Err("truncated chunked response".to_owned());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err("malformed chunk terminator in response".to_owned());
        }
        buf.drain(..2);
    }
}

async fn read_allowing_eof(
    stream: &mut HttpConn,
    buf: &mut [u8],
    allow_unexpected_eof: bool,
) -> Result<usize, String> {
    match stream.read(buf).await {
        Ok(n) => Ok(n),
        // Some TLS servers close the TCP connection without a close_notify alert.
        Err(error) if allow_unexpected_eof && error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(0)
        }
        Err(error) => Err(format!("read error: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn enforces_https_except_for_loopback() {
        assert!(DownloadUrl::parse_base("https://get.latchet.dev").is_ok());
        assert!(DownloadUrl::parse_base("https://get.latchet.dev:8443/releases/").is_ok());
        assert!(DownloadUrl::parse_base("http://127.0.0.1:8088/real").is_ok());
        assert!(DownloadUrl::parse_base("http://localhost:8088").is_ok());
        assert!(DownloadUrl::parse_base("http://[::1]:8088").is_ok());

        // Plaintext non-loopback HTTP must be rejected.
        assert!(DownloadUrl::parse_base("http://get.latchet.dev").is_err());
        assert!(DownloadUrl::parse_base("http://198.51.100.1:8088/real").is_err());
        assert!(DownloadUrl::parse_base("http://203.0.113.5").is_err());

        for bad in [
            "",
            "https://",
            "file:///etc/passwd",
            "-o/x",
            "https://a/'; calc; '",
            "https://a b",
            "https://user:pass\x40get.latchet.dev",
            "https://get.latchet.dev?a=b",
            "https://get.latchet.dev#frag",
        ] {
            assert!(DownloadUrl::parse_base(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_https_to_http_redirect_even_to_loopback() {
        let https = DownloadUrl::parse_base("https://get.latchet.dev").expect("parse");
        assert!(https.resolve_redirect("http://get.latchet.dev/v2").is_err());
        assert!(https.resolve_redirect("http://127.0.0.1:8080/v2").is_err());
        assert!(https.resolve_redirect("https://cdn.latchet.dev/v2").is_ok());
        assert!(https.resolve_redirect("/v2/SHA256SUMS").is_ok());
    }

    #[tokio::test]
    async fn rejects_live_https_to_http_redirect() {
        // Stand up an in-process TLS server with rcgen that responds with 302 -> http://127.0.0.1
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).expect("key");

        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let mut req_buf = [0u8; 1024];
            let _ = tls.read(&mut req_buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:80/downgraded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = tls.write_all(resp.as_bytes()).await;
            let _ = tls.shutdown().await;
        });

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).expect("add root");
        let client = DownloadClient::with_roots(roots).expect("client");
        let url = DownloadUrl::parse_base(&format!("https://localhost:{port}"))
            .expect("parse")
            .join_path("VERSION");
        let err = client
            .get_text(&url)
            .await
            .expect_err("must reject downgrade");
        assert!(err.contains("https:// to plain http://"), "{err}");
        server.await.expect("server");
    }

    #[tokio::test]
    async fn decodes_chunked_and_content_length_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            for i in 0..2 {
                let (mut tcp, _) = listener.accept().await.expect("accept");
                let mut req_buf = [0u8; 1024];
                let _ = tcp.read(&mut req_buf).await;
                let resp = if i == 0 {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nfixed bytes"
                };
                let _ = tcp.write_all(resp.as_bytes()).await;
            }
        });

        let client = DownloadClient::new().expect("client");
        let base = DownloadUrl::parse_base(&format!("http://127.0.0.1:{port}")).expect("base");
        assert_eq!(
            client
                .get_text(&base.join_path("a"))
                .await
                .expect("chunked"),
            "hello world"
        );
        assert_eq!(
            client.get_text(&base.join_path("b")).await.expect("fixed"),
            "fixed bytes"
        );
        server.await.expect("server");
    }
}
