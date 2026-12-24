//! Zero-dependency in-cluster Kubernetes API client over HTTPS (HTTP/1.1).
//!
//! Uses `tokio-rustls` (safe default TLS 1.2/1.3) pinned to the cluster
//! ServiceAccount CA certificate, reuses a bounded HTTP/1.1 keep-alive
//! connection pool for REST requests, and caches the projected ServiceAccount
//! bearer token with short-TTL async reloads and immediate HTTP 401 refresh.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::credentials::BoxFuture;

const DEFAULT_SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const WATCH_IDLE_TIMEOUT: Duration = Duration::from_secs(270);
pub(crate) const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_WATCH_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_POOL_CONNS: usize = 4;
const IDLE_CONN_TTL: Duration = Duration::from_secs(60);
const DEFAULT_TOKEN_CACHE_TTL: Duration = Duration::from_secs(30);

/// Default page size for adaptive paginated Kubernetes list calls.
pub const DEFAULT_LIST_LIMIT: usize = 100;
/// Floor page size when halving after an oversized list page.
pub const MIN_LIST_LIMIT: usize = 2;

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

struct PooledConn {
    reader: BufReader<TlsStream<TcpStream>>,
    last_used: Instant,
}

struct ConnectionPool {
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<PooledConn>>,
    max_conns: usize,
}

impl ConnectionPool {
    fn new(max_conns: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_conns)),
            idle: Mutex::new(Vec::with_capacity(max_conns)),
            max_conns,
        }
    }

    async fn pop_idle(&self) -> Option<BufReader<TlsStream<TcpStream>>> {
        let mut guard = self.idle.lock().await;
        while let Some(conn) = guard.pop() {
            if conn.last_used.elapsed() < IDLE_CONN_TTL {
                return Some(conn.reader);
            }
        }
        None
    }

    async fn put_idle(&self, reader: BufReader<TlsStream<TcpStream>>) {
        let mut guard = self.idle.lock().await;
        guard.retain(|c| c.last_used.elapsed() < IDLE_CONN_TTL);
        if guard.len() < self.max_conns {
            guard.push(PooledConn {
                reader,
                last_used: Instant::now(),
            });
        }
    }
}

struct CachedToken {
    value: Zeroizing<String>,
    loaded_at: Instant,
}

/// In-cluster Kubernetes API client.
#[derive(Clone)]
pub struct K8sClient {
    api_addr: String,
    host_header: String,
    server_name: ServerName<'static>,
    token_path: PathBuf,
    token_ttl: Duration,
    token_cache: Arc<RwLock<Option<CachedToken>>>,
    tls: TlsConnector,
    pool: Arc<ConnectionPool>,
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
        let token_path = std::env::var_os("LATCHET_K8S_TOKEN_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_SA_DIR).join("token"));
        Self::from_parts(
            api_addr,
            server_name,
            token_path,
            roots,
            DEFAULT_TOKEN_CACHE_TTL,
        )
    }

    fn from_parts(
        api_addr: String,
        server_name: ServerName<'static>,
        token_path: PathBuf,
        roots: RootCertStore,
        token_ttl: Duration,
    ) -> Result<Self, String> {
        let client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("could not configure TLS for Kubernetes API: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            host_header: api_addr.clone(),
            api_addr,
            server_name,
            token_path,
            token_ttl,
            token_cache: Arc::new(RwLock::new(None)),
            tls: TlsConnector::from(Arc::new(client_config)),
            pool: Arc::new(ConnectionPool::new(MAX_POOL_CONNS)),
        })
    }

    /// Test helper to construct a `K8sClient` pointing at a local TLS server with custom roots and token TTL.
    #[cfg(test)]
    pub(crate) fn for_test(
        api_addr: String,
        token_path: PathBuf,
        roots: RootCertStore,
        token_ttl: Duration,
    ) -> Result<Self, String> {
        let host = extract_host(&api_addr)?;
        let server_name = server_name_for_host(&host)?;
        Self::from_parts(api_addr, server_name, token_path, roots, token_ttl)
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

    async fn load_token(&self, force_refresh: bool) -> Result<Zeroizing<String>, String> {
        if !force_refresh {
            let guard = self.token_cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.loaded_at.elapsed() < self.token_ttl {
                    return Ok(cached.value.clone());
                }
            }
        }
        let path = self.token_path.clone();
        let token = tokio::task::spawn_blocking(move || read_token_file(&path))
            .await
            .map_err(|e| format!("ServiceAccount token reader task failed: {e}"))??;
        let mut guard = self.token_cache.write().await;
        *guard = Some(CachedToken {
            value: token.clone(),
            loaded_at: Instant::now(),
        });
        Ok(token)
    }

    async fn invalidate_token(&self) {
        let mut guard = self.token_cache.write().await;
        *guard = None;
    }

    async fn open_tls(&self) -> Result<BufReader<TlsStream<TcpStream>>, String> {
        let tcp = TcpStream::connect(&self.api_addr)
            .await
            .map_err(|e| format!("Kubernetes API connect to {} failed: {e}", self.api_addr))?;
        let _ = tcp.set_nodelay(true);
        let stream = self
            .tls
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|e| format!("Kubernetes API TLS handshake failed: {e}"))?;
        Ok(BufReader::new(stream))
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
        let token = self.load_token(false).await?;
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
        if status == 401 {
            self.invalidate_token().await;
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
        let encoded = match body {
            Some(v) => Some(serde_json::to_vec(v).map_err(|e| format!("encode JSON body: {e}"))?),
            None => None,
        };
        let token = self.load_token(false).await?;
        let resp = self
            .send_request_with_token(method, path, content_type, encoded.as_deref(), &token)
            .await?;
        if resp.status == 401 {
            self.invalidate_token().await;
            let refreshed = self.load_token(true).await?;
            return self
                .send_request_with_token(method, path, content_type, encoded.as_deref(), &refreshed)
                .await;
        }
        Ok(resp)
    }

    async fn send_request_with_token(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        encoded: Option<&[u8]>,
        token: &Zeroizing<String>,
    ) -> Result<ApiResponse, String> {
        let fut = async {
            let _permit = self
                .pool
                .permits
                .acquire()
                .await
                .map_err(|_| "Kubernetes API connection pool closed".to_owned())?;

            let mut head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: keep-alive\r\n",
                self.host_header,
                token.as_str()
            );
            if let Some(ct) = content_type {
                head.push_str(&format!("Content-Type: {ct}\r\n"));
            }
            if let Some(payload) = encoded {
                head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
            }
            head.push_str("\r\n");

            let is_get = method.eq_ignore_ascii_case("GET");
            let mut allow_stale_retry = is_get;

            loop {
                let (mut reader, reused) = match self.pool.pop_idle().await {
                    Some(conn) => (conn, true),
                    None => (self.open_tls().await?, false),
                };

                let write_res = async {
                    reader
                        .get_mut()
                        .write_all(head.as_bytes())
                        .await
                        .map_err(|e| format!("Kubernetes API write failed: {e}"))?;
                    if let Some(payload) = encoded {
                        reader
                            .get_mut()
                            .write_all(payload)
                            .await
                            .map_err(|e| format!("Kubernetes API body write failed: {e}"))?;
                    }
                    reader
                        .get_mut()
                        .flush()
                        .await
                        .map_err(|e| format!("Kubernetes API flush failed: {e}"))
                }
                .await;

                if let Err(err) = write_res {
                    if reused && allow_stale_retry {
                        allow_stale_retry = false;
                        continue;
                    }
                    return Err(err);
                }

                match read_http_response(&mut reader, method).await {
                    Ok((status, body_bytes, keep_alive)) => {
                        if keep_alive {
                            self.pool.put_idle(reader).await;
                        }
                        let body = if body_bytes.is_empty() {
                            Value::Null
                        } else {
                            serde_json::from_slice(&body_bytes).map_err(|e| {
                                format!("invalid JSON from Kubernetes API (HTTP {status}): {e}")
                            })?
                        };
                        return Ok(ApiResponse { status, body });
                    }
                    Err(ReadResponseError::ClosedBeforeStatus(err)) => {
                        if reused && allow_stale_retry {
                            allow_stale_retry = false;
                            continue;
                        }
                        return Err(err);
                    }
                    Err(ReadResponseError::Fatal(err)) => {
                        return Err(err);
                    }
                }
            }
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

fn read_token_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "could not read ServiceAccount token from {}: {e}",
            path.display()
        )
    })?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
        return Err("ServiceAccount token file is empty or malformed".to_owned());
    }
    Ok(Zeroizing::new(trimmed))
}

enum ReadResponseError {
    /// Pooled socket closed or errored before the first byte of the status line arrived.
    ClosedBeforeStatus(String),
    /// Non-retryable framing, size limit, or mid-response I/O error.
    Fatal(String),
}

fn response_too_large_error() -> String {
    format!("Kubernetes API response exceeded {MAX_RESPONSE_BYTES} bytes")
}

/// Returns true when an API error indicates the response exceeded `MAX_RESPONSE_BYTES`.
pub(crate) fn is_response_too_large(err: &str) -> bool {
    err.contains("response exceeded") && err.contains("bytes")
}

async fn read_http_response<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    method: &str,
) -> Result<(u16, Vec<u8>, bool), ReadResponseError> {
    let status_line = match read_line_bounded(reader, MAX_HTTP_HEADER_LINE_BYTES).await {
        Ok(Some(line)) => line,
        Ok(None) => {
            return Err(ReadResponseError::ClosedBeforeStatus(
                "Kubernetes API closed connection before response status line".to_owned(),
            ));
        }
        Err(err) => {
            return Err(ReadResponseError::ClosedBeforeStatus(err));
        }
    };

    let mut total_bytes = status_line.len();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            ReadResponseError::Fatal(
                "Kubernetes API returned an unreadable HTTP status line".to_owned(),
            )
        })?;
    let is_http_10 = version.eq_ignore_ascii_case("HTTP/1.0");

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    let mut header_count = 0usize;

    loop {
        let line = read_line_bounded(reader, MAX_HTTP_HEADER_LINE_BYTES)
            .await
            .map_err(ReadResponseError::Fatal)?;
        let Some(line) = line else {
            return Err(ReadResponseError::Fatal(
                "Kubernetes API closed connection while reading HTTP headers".to_owned(),
            ));
        };
        total_bytes += line.len();
        if total_bytes > MAX_RESPONSE_BYTES {
            return Err(ReadResponseError::Fatal(response_too_large_error()));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(ReadResponseError::Fatal(
                "Kubernetes API returned too many HTTP headers".to_owned(),
            ));
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                let parsed = value.parse::<usize>().map_err(|_| {
                    ReadResponseError::Fatal(
                        "Kubernetes API returned an unreadable Content-Length".to_owned(),
                    )
                })?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(ReadResponseError::Fatal(
                            "Kubernetes API returned conflicting Content-Length headers".to_owned(),
                        ));
                    }
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("connection") {
                for token in value.split(',').map(str::trim) {
                    if token.eq_ignore_ascii_case("close") {
                        saw_close = true;
                    } else if token.eq_ignore_ascii_case("keep-alive") {
                        saw_keep_alive = true;
                    }
                }
            }
        }
    }

    if chunked && content_length.is_some() {
        return Err(ReadResponseError::Fatal(
            "Kubernetes API returned both Transfer-Encoding: chunked and Content-Length".to_owned(),
        ));
    }

    let mut keep_alive = !saw_close && (!is_http_10 || saw_keep_alive);
    let no_body = matches!(status, 100..=199 | 204 | 304) || method.eq_ignore_ascii_case("HEAD");
    let max_body = MAX_RESPONSE_BYTES.saturating_sub(total_bytes);

    let body = if no_body {
        Vec::new()
    } else if chunked {
        read_chunked_body_bounded(reader, max_body)
            .await
            .map_err(ReadResponseError::Fatal)?
    } else if let Some(len) = content_length {
        if len > max_body {
            return Err(ReadResponseError::Fatal(response_too_large_error()));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| ReadResponseError::Fatal(format!("Kubernetes API read failed: {e}")))?;
        buf
    } else {
        // Close-delimited response without Content-Length or chunked framing.
        keep_alive = false;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = reader.read(&mut buf).await.map_err(|e| {
                ReadResponseError::Fatal(format!("Kubernetes API read failed: {e}"))
            })?;
            if n == 0 {
                break;
            }
            if raw.len() + n > max_body {
                return Err(ReadResponseError::Fatal(response_too_large_error()));
            }
            raw.extend_from_slice(&buf[..n]);
        }
        raw
    };

    Ok((status, body, keep_alive))
}

async fn read_chunked_body_bounded<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line_bounded(reader, MAX_HTTP_HEADER_LINE_BYTES)
            .await?
            .ok_or_else(|| "truncated chunked HTTP response".to_owned())?;
        let hex_size = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| "unreadable chunk size in HTTP response".to_owned())?;
        if size == 0 {
            // Drain any trailer headers terminated by an empty line.
            let mut trailers = 0usize;
            loop {
                let line = read_line_bounded(reader, MAX_HTTP_HEADER_LINE_BYTES)
                    .await?
                    .ok_or_else(|| "truncated chunked HTTP trailer".to_owned())?;
                if line == "\r\n" || line == "\n" {
                    break;
                }
                trailers += 1;
                if trailers > MAX_HTTP_HEADERS {
                    return Err("too many HTTP chunk trailers".to_owned());
                }
            }
            break;
        }
        if size > max_bytes - out.len() {
            return Err(response_too_large_error());
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .map_err(|e| format!("Kubernetes API chunk read failed: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|e| format!("Kubernetes API chunk trailer failed: {e}"))?;
        if crlf != *b"\r\n" {
            return Err("malformed chunk body in HTTP response".to_owned());
        }
    }
    Ok(out)
}

/// One page returned by [`list_page_adaptive`].
#[derive(Debug)]
pub struct ListPage {
    /// Items returned in this page.
    pub items: Vec<Value>,
    /// Next continuation cursor, if more pages remain.
    pub continue_token: Option<String>,
    /// List `resourceVersion` from the page metadata.
    pub resource_version: Option<String>,
}

/// Fetches a single Kubernetes list page, halving `limit` down to [`MIN_LIST_LIMIT`]
/// whenever a page exceeds `MAX_RESPONSE_BYTES`.
pub async fn list_page_adaptive<A: K8sApi + ?Sized>(
    api: &A,
    path: &str,
    cursor: &str,
    limit: &mut usize,
) -> Result<ListPage, String> {
    let sep = if path.contains('?') { '&' } else { '?' };
    *limit = (*limit).max(MIN_LIST_LIMIT);
    loop {
        let page = format!(
            "{path}{sep}limit={}&continue={}",
            *limit,
            encode_query_value(cursor)
        );
        match api.request("GET", &page, None, None).await {
            Ok(mut resp) => {
                if !(200..300).contains(&resp.status) {
                    let msg = resp
                        .body
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    return Err(format!("GET {path} returned HTTP {} {msg}", resp.status));
                }
                let items = resp.body["items"]
                    .as_array_mut()
                    .map(std::mem::take)
                    .ok_or_else(|| format!("Missing items in {path}"))?;
                let meta = &resp.body["metadata"];
                let resource_version = meta["resourceVersion"].as_str().map(str::to_owned);
                let next = meta["continue"].as_str().unwrap_or_default();
                if next.is_empty() {
                    return Ok(ListPage {
                        items,
                        continue_token: None,
                        resource_version,
                    });
                }
                if next == cursor || next.len() > 4096 {
                    return Err(format!("Invalid continuation token for {path}"));
                }
                return Ok(ListPage {
                    items,
                    continue_token: Some(next.to_owned()),
                    resource_version,
                });
            }
            Err(err) if is_response_too_large(&err) && *limit > MIN_LIST_LIMIT => {
                *limit = (*limit / 2).max(MIN_LIST_LIMIT);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Fetches all pages of a Kubernetes list endpoint starting at [`DEFAULT_LIST_LIMIT`],
/// adaptively halving the page limit if a response exceeds `MAX_RESPONSE_BYTES`.
pub async fn list_paginated<A: K8sApi + ?Sized>(
    api: &A,
    path: &str,
) -> Result<(Vec<Value>, Option<String>), String> {
    list_paginated_with_limit(api, path, DEFAULT_LIST_LIMIT).await
}

/// Fetches all pages of a Kubernetes list endpoint starting at `initial_limit`.
pub async fn list_paginated_with_limit<A: K8sApi + ?Sized>(
    api: &A,
    path: &str,
    initial_limit: usize,
) -> Result<(Vec<Value>, Option<String>), String> {
    let mut cursor = String::new();
    let mut limit = initial_limit.max(MIN_LIST_LIMIT);
    let mut items = Vec::new();
    loop {
        let mut page = list_page_adaptive(api, path, &cursor, &mut limit).await?;
        items.append(&mut page.items);
        match page.continue_token {
            Some(next) => cursor = next,
            None => return Ok((items, page.resource_version)),
        }
    }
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

fn parse_pem_roots(pem: &str, path: &Path) -> Result<RootCertStore, String> {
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

    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_self_signed_tls() -> (TlsAcceptor, RootCertStore) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        (TlsAcceptor::from(Arc::new(srv_cfg)), roots)
    }

    async fn read_mock_http_request<R: tokio::io::AsyncBufRead + Unpin>(
        reader: &mut R,
    ) -> Option<(String, String, Option<String>)> {
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line).await.ok()?;
        if n == 0 {
            return None;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_owned();
        let path = parts.next()?.to_owned();
        let mut auth = None;
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.ok()?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("authorization") {
                    auth = Some(v.trim().to_owned());
                } else if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if content_len > 0 {
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).await.ok()?;
        }
        Some((method, path, auth))
    }

    #[tokio::test]
    async fn pool_reuses_connections_across_sequential_and_concurrent_requests() {
        let (acceptor, roots) = make_self_signed_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));

        let hs = Arc::clone(&handshakes);
        let rq = Arc::clone(&requests);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let hs = Arc::clone(&hs);
                let rq = Arc::clone(&rq);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    hs.fetch_add(1, Ordering::SeqCst);
                    let mut reader = BufReader::new(tls);
                    while let Some((_method, _path, _auth)) =
                        read_mock_http_request(&mut reader).await
                    {
                        rq.fetch_add(1, Ordering::SeqCst);
                        // Small delay during concurrent burst so multiple pool slots are exercised.
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let body = b"{\"ok\":true}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        if reader.get_mut().write_all(resp.as_bytes()).await.is_err()
                            || reader.get_mut().write_all(body).await.is_err()
                            || reader.get_mut().flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let token_file = std::env::temp_dir().join(format!(
            "latchet-k8s-pool-test-{}-{}.tok",
            std::process::id(),
            addr.port()
        ));
        std::fs::write(&token_file, "test-token-1\n").unwrap();
        let client = K8sClient::for_test(
            addr.to_string(),
            token_file.clone(),
            roots,
            Duration::from_secs(30),
        )
        .unwrap();

        // Sequential pass: 8 requests must reuse a single TLS connection.
        for i in 0..8 {
            let resp = client
                .request("GET", &format!("/api/v1/seq/{i}"), None, None)
                .await
                .unwrap();
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body["ok"], true);
        }
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            1,
            "sequential requests should open at most 1 TLS connection"
        );

        // Concurrent burst: 12 parallel requests must open at most MAX_POOL_CONNS (4) connections.
        let mut set = tokio::task::JoinSet::new();
        for i in 0..12 {
            let c = client.clone();
            set.spawn(async move {
                c.request("GET", &format!("/api/v1/par/{i}"), None, None)
                    .await
                    .unwrap()
            });
        }
        while let Some(res) = set.join_next().await {
            assert_eq!(res.unwrap().status, 200);
        }
        let after_first_burst = handshakes.load(Ordering::SeqCst);
        assert!(
            after_first_burst <= MAX_POOL_CONNS,
            "expected at most {MAX_POOL_CONNS} TLS connections, got {after_first_burst}"
        );

        // Second concurrent burst should reuse already-pooled connections with zero new handshakes.
        let mut set2 = tokio::task::JoinSet::new();
        for i in 0..12 {
            let c = client.clone();
            set2.spawn(async move {
                c.request("GET", &format!("/api/v1/par2/{i}"), None, None)
                    .await
                    .unwrap()
            });
        }
        while let Some(res) = set2.join_next().await {
            assert_eq!(res.unwrap().status, 200);
        }
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            after_first_burst,
            "steady-state concurrent burst should open 0 new TLS connections"
        );
        assert_eq!(requests.load(Ordering::SeqCst), 32);

        server.abort();
        let _ = std::fs::remove_file(&token_file);
    }

    #[tokio::test]
    async fn handles_framing_connection_close_and_idle_eof_retry_semantics() {
        let (acceptor, roots) = make_self_signed_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let post_attempts = Arc::new(AtomicUsize::new(0));

        let hs = Arc::clone(&handshakes);
        let pa = Arc::clone(&post_attempts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let hs = Arc::clone(&hs);
                let pa = Arc::clone(&pa);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let conn_id = hs.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut reader = BufReader::new(tls);
                    while let Some((method, path, _auth)) =
                        read_mock_http_request(&mut reader).await
                    {
                        if path == "/chunked" {
                            let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n7\r\n{\"a\":1,\r\n6\r\n\"b\":2}\r\n0\r\nX-Trailer: ok\r\n\r\n";
                            reader.get_mut().write_all(resp).await.unwrap();
                            reader.get_mut().flush().await.unwrap();
                        } else if path == "/close" {
                            let body = b"{\"closed\":true}";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                            reader.get_mut().write_all(body).await.unwrap();
                            reader.get_mut().flush().await.unwrap();
                            let _ = reader.get_mut().shutdown().await;
                            break;
                        } else if path == "/drop-next" {
                            // Answer this request with keep-alive, then immediately close the socket
                            // so the next pooled request hits EOF before status line.
                            let body = b"{\"arm\":true}";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                            reader.get_mut().write_all(body).await.unwrap();
                            reader.get_mut().flush().await.unwrap();
                            let _ = reader.get_mut().shutdown().await;
                            break;
                        } else if path == "/mutate" {
                            pa.fetch_add(1, Ordering::SeqCst);
                            // Drop without writing any response bytes.
                            let _ = reader.get_mut().shutdown().await;
                            break;
                        } else {
                            let body = format!("{{\"conn\":{conn_id},\"method\":\"{method}\"}}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                            reader.get_mut().write_all(body.as_bytes()).await.unwrap();
                            reader.get_mut().flush().await.unwrap();
                        }
                    }
                });
            }
        });

        let token_file = std::env::temp_dir().join(format!(
            "latchet-k8s-framing-test-{}-{}.tok",
            std::process::id(),
            addr.port()
        ));
        std::fs::write(&token_file, "tok-framing\n").unwrap();
        let client = K8sClient::for_test(
            addr.to_string(),
            token_file.clone(),
            roots,
            Duration::from_secs(30),
        )
        .unwrap();

        // 1. Content-Length over keep-alive.
        let r1 = client.request("GET", "/cl", None, None).await.unwrap();
        assert_eq!(r1.body["conn"], 1);
        // 2. Chunked + trailer over the SAME pooled connection.
        let r2 = client.request("GET", "/chunked", None, None).await.unwrap();
        assert_eq!(r2.body["a"], 1);
        assert_eq!(r2.body["b"], 2);
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        // 3. Server sends Connection: close -> still same connection, then discarded.
        let r3 = client.request("GET", "/close", None, None).await.unwrap();
        assert_eq!(r3.body["closed"], true);
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        // 4. Next request opens connection #2 and arms idle-socket close.
        let r4 = client
            .request("GET", "/drop-next", None, None)
            .await
            .unwrap();
        assert_eq!(r4.body["arm"], true);
        assert_eq!(handshakes.load(Ordering::SeqCst), 2);
        tokio::time::sleep(Duration::from_millis(20)).await;
        // 5. Idempotent GET on dead pooled socket retries once on fresh connection #3 and succeeds.
        let r5 = client
            .request("GET", "/after-drop", None, None)
            .await
            .unwrap();
        assert_eq!(r5.body["conn"], 3);
        assert_eq!(handshakes.load(Ordering::SeqCst), 3);

        // 6. Non-idempotent POST/PATCH must NEVER retry after writing to socket.
        let payload = serde_json::json!({"x": 1});
        let post_err = client
            .request("POST", "/mutate", Some("application/json"), Some(&payload))
            .await;
        assert!(post_err.is_err());
        assert_eq!(post_attempts.load(Ordering::SeqCst), 1);

        let patch_err = client
            .request(
                "PATCH",
                "/mutate",
                Some("application/merge-patch+json"),
                Some(&payload),
            )
            .await;
        assert!(patch_err.is_err());
        assert_eq!(post_attempts.load(Ordering::SeqCst), 2);

        server.abort();
        let _ = std::fs::remove_file(&token_file);
    }

    #[tokio::test]
    async fn token_cache_reloads_after_ttl_and_immediately_on_401() {
        let (acceptor, roots) = make_self_signed_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reject_v2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen_tokens = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let rv2 = Arc::clone(&reject_v2);
        let st = Arc::clone(&seen_tokens);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let rv2 = Arc::clone(&rv2);
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut reader = BufReader::new(tls);
                    while let Some((_m, _p, auth)) = read_mock_http_request(&mut reader).await {
                        let tok = auth
                            .as_deref()
                            .and_then(|a| a.strip_prefix("Bearer "))
                            .unwrap_or("")
                            .to_owned();
                        st.lock().unwrap().push(tok.clone());
                        let (status, body) = if rv2.load(Ordering::SeqCst) && tok == "token-v2" {
                            ("401 Unauthorized", b"{\"message\":\"expired\"}".as_slice())
                        } else {
                            ("200 OK", b"{\"ok\":true}".as_slice())
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        if reader.get_mut().write_all(resp.as_bytes()).await.is_err()
                            || reader.get_mut().write_all(body).await.is_err()
                            || reader.get_mut().flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let token_file = std::env::temp_dir().join(format!(
            "latchet-k8s-token-test-{}-{}.tok",
            std::process::id(),
            addr.port()
        ));
        std::fs::write(&token_file, "token-v1\n").unwrap();
        let client = K8sClient::for_test(
            addr.to_string(),
            token_file.clone(),
            roots,
            Duration::from_millis(80),
        )
        .unwrap();

        // Request 1 loads token-v1.
        assert_eq!(
            client
                .request("GET", "/a", None, None)
                .await
                .unwrap()
                .status,
            200
        );
        // Rotate file on disk; within TTL the cached token-v1 is reused.
        std::fs::write(&token_file, "token-v2\n").unwrap();
        assert_eq!(
            client
                .request("GET", "/b", None, None)
                .await
                .unwrap()
                .status,
            200
        );
        // After TTL expires, async reload picks up token-v2.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            client
                .request("GET", "/c", None, None)
                .await
                .unwrap()
                .status,
            200
        );
        // Rotate to token-v3 and make server reject token-v2 with 401 -> immediate refresh & retry.
        std::fs::write(&token_file, "token-v3\n").unwrap();
        reject_v2.store(true, Ordering::SeqCst);
        let r4 = client.request("GET", "/d", None, None).await.unwrap();
        assert_eq!(r4.status, 200);

        let observed = seen_tokens.lock().unwrap().clone();
        assert_eq!(
            observed,
            vec!["token-v1", "token-v1", "token-v2", "token-v2", "token-v3"]
        );

        server.abort();
        let _ = std::fs::remove_file(&token_file);
    }

    #[tokio::test]
    async fn adaptive_list_halves_limit_on_oversized_pages_down_to_floor() {
        struct OversizedListApi {
            max_ok_limit: usize,
            total_items: usize,
            limits_seen: std::sync::Mutex<Vec<usize>>,
        }

        impl K8sApi for OversizedListApi {
            fn request<'a>(
                &'a self,
                _method: &'a str,
                path: &'a str,
                _content_type: Option<&'a str>,
                _body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<ApiResponse, String>> {
                let path = path.to_owned();
                Box::pin(async move {
                    let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
                    let mut limit = 100usize;
                    let mut offset = 0usize;
                    for pair in query.split('&') {
                        if let Some(v) = pair.strip_prefix("limit=") {
                            limit = v.parse().unwrap_or(100);
                        } else if let Some(v) = pair.strip_prefix("continue=") {
                            if !v.is_empty() {
                                offset = v.parse().unwrap_or(0);
                            }
                        }
                    }
                    self.limits_seen.lock().unwrap().push(limit);
                    if limit > self.max_ok_limit {
                        return Err(response_too_large_error());
                    }
                    let end = (offset + limit).min(self.total_items);
                    let items: Vec<Value> = (offset..end)
                        .map(|i| serde_json::json!({"metadata": {"name": format!("svc-{i}")}}))
                        .collect();
                    let next = if end < self.total_items {
                        end.to_string()
                    } else {
                        String::new()
                    };
                    Ok(ApiResponse {
                        status: 200,
                        body: serde_json::json!({
                            "metadata": {"resourceVersion": "99", "continue": next},
                            "items": items
                        }),
                    })
                })
            }
        }

        let api = OversizedListApi {
            max_ok_limit: 8,
            total_items: 20,
            limits_seen: std::sync::Mutex::new(Vec::new()),
        };
        let (items, rv) = list_paginated(&api, "/api/v1/services").await.unwrap();
        assert_eq!(items.len(), 20);
        assert_eq!(rv.as_deref(), Some("99"));
        let limits = api.limits_seen.lock().unwrap().clone();
        // 100 -> 50 -> 25 -> 12 -> 6 (succeeds for 4 pages of 6, 6, 6, 2)
        assert_eq!(limits, vec![100, 50, 25, 12, 6, 6, 6, 6]);

        // When even the floor of 2 exceeds MAX_RESPONSE_BYTES, it stops at 2 and returns Err.
        let too_big = OversizedListApi {
            max_ok_limit: 0,
            total_items: 5,
            limits_seen: std::sync::Mutex::new(Vec::new()),
        };
        let err = list_paginated(&too_big, "/api/v1/pods").await.unwrap_err();
        assert!(is_response_too_large(&err));
        assert_eq!(
            *too_big.limits_seen.lock().unwrap(),
            vec![100, 50, 25, 12, 6, 3, 2]
        );
    }
}
