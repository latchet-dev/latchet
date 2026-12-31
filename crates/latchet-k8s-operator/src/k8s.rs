//! Zero-dependency in-cluster Kubernetes API client over HTTPS (HTTP/1.1).
//!
//! Uses `tokio-rustls` (safe default TLS 1.2/1.3) pinned to the cluster
//! ServiceAccount CA certificate and reloads the projected ServiceAccount
//! bearer token on every request so token rotations succeed without restarting
//! the operator.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::credentials::BoxFuture;

const DEFAULT_SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const WATCH_IDLE_TIMEOUT: Duration = Duration::from_secs(270);
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_WATCH_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 128;

/// HTTP response from the Kubernetes API server.
#[derive(Debug, Clone)]
pub struct ApiResponse {
    /// HTTP status code.
    pub status: u16,
    /// Decoded JSON body (or `Value::Null` when the body is empty).
    pub body: Value,
}

/// Abstract Kubernetes REST operations used by the reconciler (mockable in tests).
pub trait K8sApi: Send + Sync {
    /// Sends a REST request (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`) to `path`.
    fn request<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        content_type: Option<&'a str>,
        body: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<ApiResponse, String>>;
}

/// In-cluster Kubernetes API client.
#[derive(Clone)]
pub struct K8sClient {
    api_addr: String,
    host_header: String,
    server_name: ServerName<'static>,
    token_path: PathBuf,
    tls: TlsConnector,
}

impl K8sClient {
    /// Builds a client from the in-cluster ServiceAccount environment.
    ///
    /// Tests may override `LATCHET_K8S_API_ADDR`, `LATCHET_K8S_CA_FILE`, and
    /// `LATCHET_K8S_TOKEN_FILE`.
    pub fn from_env() -> Result<Self, String> {
        let (api_addr, host) = resolve_api_endpoint()?;
        let server_name = server_name_for_host(&host)?;
        let ca_path = std::env::var_os("LATCHET_K8S_CA_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_SA_DIR).join("ca.crt"));
        let ca_pem = std::fs::read_to_string(&ca_path).map_err(|e| {
            format!(
                "could not read Kubernetes CA certificate from {}: {e}",
                ca_path.display()
            )
        })?;
        let roots = parse_pem_roots(&ca_pem, &ca_path)?;
        let client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("could not configure TLS for Kubernetes API: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let token_path = std::env::var_os("LATCHET_K8S_TOKEN_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_SA_DIR).join("token"));
        Ok(Self {
            host_header: api_addr.clone(),
            api_addr,
            server_name,
            token_path,
            tls: TlsConnector::from(Arc::new(client_config)),
        })
    }

    /// Reads the pod's current namespace from the ServiceAccount mount.
    pub fn in_cluster_namespace() -> Result<String, String> {
        let path = Path::new(DEFAULT_SA_DIR).join("namespace");
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            format!(
                "could not read Kubernetes namespace from {}: {e}",
                path.display()
            )
        })?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            return Err("in-cluster namespace file is empty".to_owned());
        }
        Ok(trimmed)
    }

    fn read_token(&self) -> Result<Zeroizing<String>, String> {
        let raw = std::fs::read_to_string(&self.token_path).map_err(|e| {
            format!(
                "could not read ServiceAccount token from {}: {e}",
                self.token_path.display()
            )
        })?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err("ServiceAccount token file is empty or malformed".to_owned());
        }
        Ok(Zeroizing::new(trimmed))
    }

    /// Opens a streaming Kubernetes watch and invokes `on_event` for each JSON event line.
    ///
    /// Returns cleanly when the server closes the watch stream (normal timeout)
    /// or when `shutdown` becomes `true`.
    pub async fn watch_lines<F>(
        &self,
        path: &str,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        mut on_event: F,
    ) -> Result<(), String>
    where
        F: FnMut(Value),
    {
        let token = self.read_token()?;
        let tcp = tokio::time::timeout(REQUEST_TIMEOUT, TcpStream::connect(&self.api_addr))
            .await
            .map_err(|_| "Kubernetes API watch connect timed out".to_owned())?
            .map_err(|e| format!("Kubernetes API watch connect failed: {e}"))?;
        let mut tls = tokio::time::timeout(
            REQUEST_TIMEOUT,
            self.tls.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| "Kubernetes API watch TLS handshake timed out".to_owned())?
        .map_err(|e| format!("Kubernetes API watch TLS failed: {e}"))?;

        let head = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            self.host_header,
            token.as_str()
        );
        tls.write_all(head.as_bytes())
            .await
            .map_err(|e| format!("Kubernetes API watch write failed: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("Kubernetes API watch flush failed: {e}"))?;

        let mut reader = BufReader::new(tls);
        let status_line = tokio::time::timeout(
            REQUEST_TIMEOUT,
            read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES),
        )
        .await
        .map_err(|_| "Kubernetes API watch status timed out".to_owned())??
        .ok_or_else(|| "Kubernetes API watch closed before status line".to_owned())?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "unreadable Kubernetes API watch status line".to_owned())?;

        let mut chunked = false;
        let mut header_count = 0usize;
        loop {
            let line = tokio::time::timeout(
                REQUEST_TIMEOUT,
                read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES),
            )
            .await
            .map_err(|_| "Kubernetes API watch headers timed out".to_owned())??;
            let Some(line) = line else {
                break;
            };
            if line == "\r\n" || line == "\n" {
                break;
            }
            header_count += 1;
            if header_count > MAX_HTTP_HEADERS {
                return Err("Kubernetes API watch returned too many HTTP headers".to_owned());
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
        }
        if status != 200 {
            return Err(format!("Kubernetes API watch returned HTTP {status}"));
        }

        let mut line_buf = Vec::new();
        loop {
            let chunk_bytes = if chunked {
                let size_line = tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                        continue;
                    }
                    res = tokio::time::timeout(
                        WATCH_IDLE_TIMEOUT,
                        read_line_bounded(&mut reader, MAX_HTTP_HEADER_LINE_BYTES),
                    ) => {
                        res.map_err(|_| "Kubernetes API watch timed out".to_owned())??
                    }
                };
                let Some(size_line) = size_line else {
                    return Ok(());
                };
                let hex_size = size_line.split(';').next().unwrap_or_default().trim();
                let size = usize::from_str_radix(hex_size, 16)
                    .map_err(|_| "invalid chunk size in Kubernetes watch stream".to_owned())?;
                if size == 0 {
                    return Ok(());
                }
                if size > MAX_WATCH_LINE_BYTES {
                    return Err("Kubernetes watch chunk exceeded size limit".to_owned());
                }
                let mut chunk = vec![0u8; size];
                tokio::time::timeout(REQUEST_TIMEOUT, reader.read_exact(&mut chunk))
                    .await
                    .map_err(|_| "Kubernetes watch chunk body timed out".to_owned())?
                    .map_err(|e| format!("Kubernetes watch chunk read failed: {e}"))?;
                let mut crlf = [0u8; 2];
                tokio::time::timeout(REQUEST_TIMEOUT, reader.read_exact(&mut crlf))
                    .await
                    .map_err(|_| "Kubernetes watch chunk trailer timed out".to_owned())?
                    .map_err(|e| format!("Kubernetes watch chunk trailer failed: {e}"))?;
                if crlf != *b"\r\n" {
                    return Err("Kubernetes watch chunk missing CRLF trailer".to_owned());
                }
                chunk
            } else {
                let mut tmp = vec![0u8; 8192];
                let n = tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return Ok(());
                        }
                        continue;
                    }
                    res = tokio::time::timeout(WATCH_IDLE_TIMEOUT, reader.read(&mut tmp)) => {
                        res.map_err(|_| "Kubernetes API watch timed out".to_owned())?
                            .map_err(|e| format!("Kubernetes API watch read failed: {e}"))?
                    }
                };
                if n == 0 {
                    return Ok(());
                }
                tmp.truncate(n);
                tmp
            };

            if line_buf.len() + chunk_bytes.len() > MAX_WATCH_LINE_BYTES {
                return Err("Kubernetes watch event exceeded 2 MiB line limit".to_owned());
            }
            line_buf.extend_from_slice(&chunk_bytes);
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw_line: Vec<u8> = line_buf.drain(..=pos).collect();
                let trimmed = std::str::from_utf8(&raw_line)
                    .map_err(|_| "non-UTF-8 watch line".to_owned())?
                    .trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    on_event(val);
                }
            }
        }
    }

    async fn send_request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Option<&Value>,
    ) -> Result<ApiResponse, String> {
        let token = self.read_token()?;
        let encoded = match body {
            Some(v) => Some(serde_json::to_vec(v).map_err(|e| format!("encode JSON body: {e}"))?),
            None => None,
        };
        let fut = async {
            let tcp = TcpStream::connect(&self.api_addr)
                .await
                .map_err(|e| format!("Kubernetes API connect to {} failed: {e}", self.api_addr))?;
            let mut stream = self
                .tls
                .connect(self.server_name.clone(), tcp)
                .await
                .map_err(|e| format!("Kubernetes API TLS handshake failed: {e}"))?;

            let mut head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n",
                self.host_header,
                token.as_str()
            );
            if let Some(ct) = content_type {
                head.push_str(&format!("Content-Type: {ct}\r\n"));
            }
            if let Some(payload) = &encoded {
                head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
            }
            head.push_str("\r\n");

            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| format!("Kubernetes API write failed: {e}"))?;
            if let Some(payload) = &encoded {
                stream
                    .write_all(payload)
                    .await
                    .map_err(|e| format!("Kubernetes API body write failed: {e}"))?;
            }
            stream
                .flush()
                .await
                .map_err(|e| format!("Kubernetes API flush failed: {e}"))?;

            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("Kubernetes API read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                if raw.len() + n > MAX_RESPONSE_BYTES {
                    return Err(format!(
                        "Kubernetes API response exceeded {MAX_RESPONSE_BYTES} bytes"
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let (status, body_bytes) = parse_http_response(&raw)?;
            let body = if body_bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&body_bytes)
                    .map_err(|e| format!("invalid JSON from Kubernetes API (HTTP {status}): {e}"))?
            };
            Ok(ApiResponse { status, body })
        };
        tokio::time::timeout(REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| format!("Kubernetes API {method} {path} timed out"))?
    }
}

impl K8sApi for K8sClient {
    fn request<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        content_type: Option<&'a str>,
        body: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<ApiResponse, String>> {
        Box::pin(self.send_request(method, path, content_type, body))
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Kubernetes API returned an incomplete HTTP response".to_owned())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Kubernetes API returned non-UTF-8 HTTP headers".to_owned())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "Kubernetes API returned an unreadable HTTP status line".to_owned())?;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body_slice = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked_bounded(body_slice, MAX_RESPONSE_BYTES)?
    } else {
        body_slice.to_vec()
    };
    Ok((status, body))
}

/// Reads one `\n`-terminated UTF-8 line from `reader` without exceeding `max_bytes`.
async fn read_line_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut out = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("HTTP line read failed: {e}"))?;
        if available.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() + take > max_bytes {
                return Err(format!("HTTP line exceeded {max_bytes}-byte limit"));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if out.len() + take > max_bytes {
            return Err(format!("HTTP line exceeded {max_bytes}-byte limit"));
        }
        out.extend_from_slice(available);
        reader.consume(take);
    }
    String::from_utf8(out)
        .map(Some)
        .map_err(|_| "non-UTF-8 HTTP header or chunk size line".to_owned())
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` payload bounded by `max_bytes`.
pub(crate) fn decode_chunked_bounded(
    mut input: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked HTTP response".to_owned());
        };
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid chunk size in HTTP response".to_owned())?;
        let hex_size = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| "unreadable chunk size in HTTP response".to_owned())?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if size > max_bytes - out.len() {
            return Err(format!("HTTP response exceeded {max_bytes} bytes"));
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            return Err("malformed chunk body in HTTP response".to_owned());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn resolve_api_endpoint() -> Result<(String, String), String> {
    if let Ok(override_addr) = std::env::var("LATCHET_K8S_API_ADDR") {
        let trimmed = override_addr.trim();
        if !trimmed.is_empty() {
            let host = extract_host(trimmed)?;
            return Ok((trimmed.to_owned(), host));
        }
    }
    let host = std::env::var("KUBERNETES_SERVICE_HOST")
        .map_err(|_| "KUBERNETES_SERVICE_HOST is not set".to_owned())?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT")
        .map_err(|_| "KUBERNETES_SERVICE_PORT is not set".to_owned())?;
    let host = host.trim().to_owned();
    let port = port.trim();
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((addr, host))
}

fn extract_host(addr: &str) -> Result<String, String> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((host, _)) = rest.split_once("]:") else {
            return Err(format!("invalid Kubernetes API address `{addr}`"));
        };
        return Ok(host.to_owned());
    }
    let Some((host, _)) = addr.rsplit_once(':') else {
        return Err(format!("invalid Kubernetes API address `{addr}`"));
    };
    Ok(host.to_owned())
}

fn server_name_for_host(host: &str) -> Result<ServerName<'static>, String> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }
    ServerName::try_from(bare.to_owned())
        .map_err(|_| format!("Kubernetes API host `{host}` is not a valid DNS name or IP"))
}

pub(crate) fn parse_pem_roots(pem: &str, path: &Path) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    let mut in_cert = false;
    let mut b64 = String::new();
    let mut count = 0usize;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
        } else if trimmed == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = BASE64
                .decode(&b64)
                .map_err(|e| format!("invalid PEM base64 in {}: {e}", path.display()))?;
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| format!("invalid CA certificate in {}: {e}", path.display()))?;
            count += 1;
        } else if in_cert {
            b64.push_str(trimmed);
        }
    }
    if count == 0 {
        return Err(format!("no CA certificates found in {}", path.display()));
    }
    Ok(roots)
}

/// Percent-encodes a single Kubernetes URL query value (such as a label selector).
pub fn encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_decoder_rejects_oversized_and_overflow_chunks() {
        for size in ["ffffffffffffffff", "fffffffffffffffe", "900000"] {
            let body = format!("{size}\r\nab\r\n0\r\n\r\n");
            assert!(
                decode_chunked_bounded(body.as_bytes(), MAX_RESPONSE_BYTES).is_err(),
                "{size}"
            );
        }
        assert_eq!(
            decode_chunked_bounded(b"4\r\n{}\r\n\r\n0\r\n\r\n", MAX_RESPONSE_BYTES).unwrap(),
            b"{}\r\n"
        );
    }

    #[tokio::test]
    async fn bounded_line_reader_enforces_byte_limit() {
        let mut ok_reader = BufReader::new(&b"HTTP/1.1 200 OK\r\n"[..]);
        assert_eq!(
            read_line_bounded(&mut ok_reader, 32)
                .await
                .unwrap()
                .as_deref(),
            Some("HTTP/1.1 200 OK\r\n")
        );
        assert_eq!(read_line_bounded(&mut ok_reader, 32).await.unwrap(), None);

        let long = [b'a'; 64];
        let mut bad_reader = BufReader::new(&long[..]);
        assert!(read_line_bounded(&mut bad_reader, 32).await.is_err());
    }

    #[test]
    fn query_encoder_escapes_label_selector_characters() {
        assert_eq!(
            encode_query_value("app.kubernetes.io/managed-by=latchet-operator"),
            "app.kubernetes.io%2Fmanaged-by%3Dlatchet-operator"
        );
    }
}
