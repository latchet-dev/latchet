//! Optional Kubernetes Secret backend for node identity and state.
//!
//! A pod running as an ordinary Deployment without a PersistentVolumeClaim can
//! persist its four state files (`node.key`, `state.json`, `node-config.json`,
//! `server-key-next.json`) in a single pre-created Secret. The pod mounts an
//! in-memory `emptyDir` for its local state directory; this store pulls the
//! Secret into that directory before startup and patches the Secret whenever
//! any managed file changes.
//!
//! The Kubernetes API calls use `tokio-rustls` pinned to the cluster's
//! ServiceAccount CA certificate and authenticate with the mounted projected
//! ServiceAccount token, requiring zero external HTTP client crates.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use ring::digest::{Context as DigestContext, SHA256};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

const DEFAULT_SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_STATE_FILE_BYTES: usize = 128 * 1024;

/// State files mirrored between the local state directory and the Secret.
pub const MANAGED_FILES: &[&str] = &[
    "node.key",
    "state.json",
    "node-config.json",
    "server-key-next.json",
];

/// Content digest of the four managed state files on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateDigest([u8; 32]);

/// Kubernetes Secret client scoped to one Secret in one namespace.
#[derive(Clone)]
pub struct K8sSecretStore {
    api_addr: String,
    server_name: ServerName<'static>,
    namespace: String,
    secret_name: String,
    token_path: PathBuf,
    tls: TlsConnector,
}

impl K8sSecretStore {
    /// Builds a Secret store from the in-cluster ServiceAccount environment.
    ///
    /// Tests may override the API address, CA bundle, and token file via
    /// `LATCHET_K8S_API_ADDR`, `LATCHET_K8S_CA_FILE`, and `LATCHET_K8S_TOKEN_FILE`.
    pub fn from_env(
        secret_name: String,
        namespace_override: Option<String>,
    ) -> Result<Self, ErrorObject> {
        Self::from_env_for(
            secret_name,
            namespace_override,
            "Secret name",
            "--state-secret",
            "--state-secret-namespace",
        )
    }

    fn from_env_for(
        resource_name: String,
        namespace_override: Option<String>,
        name_label: &str,
        flag_name: &str,
        ns_flag_name: &str,
    ) -> Result<Self, ErrorObject> {
        validate_k8s_name(&resource_name, name_label, 253, true)?;
        let namespace = match namespace_override {
            Some(ns) if !ns.trim().is_empty() => ns.trim().to_owned(),
            _ => {
                let ns_path = Path::new(DEFAULT_SA_DIR).join("namespace");
                std::fs::read_to_string(&ns_path)
                    .map_err(|error| {
                        ErrorObject::new(
                            ErrorCode::IoError,
                            format!(
                                "Could not read Kubernetes namespace from {}: {error}.",
                                ns_path.display()
                            ),
                        )
                        .with_hint(format!(
                            "Mount the ServiceAccount token (automountServiceAccountToken: true) or set {ns_flag_name}."
                        ))
                    })?
                    .trim()
                    .to_owned()
            }
        };
        validate_k8s_name(&namespace, "namespace", 63, false)?;

        let (api_addr, host) = resolve_api_endpoint(flag_name)?;
        let server_name = server_name_for_host(&host)?;

        let ca_path = std::env::var_os("LATCHET_K8S_CA_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_SA_DIR).join("ca.crt"));
        let ca_pem = std::fs::read_to_string(&ca_path).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "Could not read Kubernetes CA certificate from {}: {error}.",
                    ca_path.display()
                ),
            )
            .with_hint("Ensure automountServiceAccountToken is enabled on the pod.")
        })?;
        let roots = parse_pem_roots(&ca_pem, &ca_path)?;
        let client_config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::Internal,
                        format!("Could not configure TLS for Kubernetes API: {error}."),
                    )
                })?
                .with_root_certificates(roots)
                .with_no_client_auth();

        let token_path = std::env::var_os("LATCHET_K8S_TOKEN_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(DEFAULT_SA_DIR).join("token"));

        Ok(Self {
            api_addr,
            server_name,
            namespace,
            secret_name: resource_name,
            token_path,
            tls: TlsConnector::from(Arc::new(client_config)),
        })
    }

    /// Reads any existing managed files from the Secret into `state_dir`.
    pub async fn pull(&self, state_dir: &Path) -> Result<StateDigest, ErrorObject> {
        let path = self.secret_path();
        let response = self.request("GET", &path, None, None).await?;
        match response.status {
            200 => {}
            403 => {
                return Err(ErrorObject::new(
                    ErrorCode::PermissionDenied,
                    format!(
                        "Kubernetes denied reading Secret {}/{}.",
                        self.namespace, self.secret_name
                    ),
                )
                .with_hint(format!(
                    "Grant a Role with verbs [get, patch] and resourceNames [{}] on secrets in namespace {}.",
                    self.secret_name, self.namespace
                )));
            }
            404 => {
                return Err(ErrorObject::new(
                    ErrorCode::NotFound,
                    format!(
                        "Kubernetes Secret {}/{} does not exist.",
                        self.namespace, self.secret_name
                    ),
                )
                .with_hint(format!(
                    "Pre-create Secret {} in namespace {} before starting the pod.",
                    self.secret_name, self.namespace
                )));
            }
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "Kubernetes API returned HTTP {other} while reading Secret {}/{}.",
                        self.namespace, self.secret_name
                    ),
                )
                .with_hint("Check Kubernetes API connectivity and ServiceAccount permissions."));
            }
        }

        let body: Value = serde_json::from_slice(&response.body).map_err(|error| {
            ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!("Kubernetes Secret response was not valid JSON: {error}."),
            )
        })?;
        let mut restored = BTreeMap::new();
        if let Some(data) = body.get("data").and_then(Value::as_object) {
            for &file in MANAGED_FILES {
                let Some(encoded) = data.get(file).and_then(Value::as_str) else {
                    continue;
                };
                if encoded.is_empty() {
                    continue;
                }
                let decoded = BASE64.decode(encoded).map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::StateCorrupt,
                        format!("Secret entry `{file}` is not valid base64: {error}."),
                    )
                })?;
                if decoded.len() > MAX_STATE_FILE_BYTES {
                    return Err(ErrorObject::new(
                        ErrorCode::StateCorrupt,
                        format!("Secret entry `{file}` exceeds {MAX_STATE_FILE_BYTES} bytes."),
                    ));
                }
                let target = state_dir.join(file);
                latchet_core::sys::write_atomic_private(&target, &decoded).map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!(
                            "Could not restore `{file}` into {}: {error}.",
                            state_dir.display()
                        ),
                    )
                })?;
                restored.insert(file, decoded);
            }
        }
        // Of what the Secret holds, not of the directory: a container that
        // restarts finds files there that never reached the Secret.
        Ok(digest_of(&restored))
    }

    /// Patches the Secret if any managed file in `state_dir` changed since `last`.
    pub async fn push_if_changed(
        &self,
        state_dir: &Path,
        last: &mut StateDigest,
    ) -> Result<bool, ErrorObject> {
        let (digest, files) = read_managed_files(state_dir)?;
        if digest == *last {
            return Ok(false);
        }
        let mut data = Map::new();
        for &file in MANAGED_FILES {
            match files.get(file) {
                Some(bytes) => {
                    data.insert(file.to_owned(), Value::String(BASE64.encode(bytes)));
                }
                None => {
                    data.insert(file.to_owned(), Value::Null);
                }
            }
        }
        let payload = serde_json::to_vec(&json!({ "data": data }))
            .map_err(|_| ErrorObject::new(ErrorCode::Internal, "Could not encode Secret patch."))?;
        let path = self.secret_path();
        let response = self
            .request(
                "PATCH",
                &path,
                Some("application/merge-patch+json"),
                Some(&payload),
            )
            .await?;
        match response.status {
            200 | 201 => {
                *last = digest;
                Ok(true)
            }
            403 => Err(ErrorObject::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Kubernetes denied updating Secret {}/{}.",
                    self.namespace, self.secret_name
                ),
            )
            .with_hint(format!(
                "Grant a Role with verbs [get, patch] and resourceNames [{}] on secrets in namespace {}.",
                self.secret_name, self.namespace
            ))),
            other => Err(ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "Kubernetes API returned HTTP {other} while saving Secret {}/{}.",
                    self.namespace, self.secret_name
                ),
            )
            .with_hint("Check Kubernetes API connectivity and ServiceAccount permissions.")),
        }
    }

    fn secret_path(&self) -> String {
        format!(
            "/api/v1/namespaces/{}/secrets/{}",
            self.namespace, self.secret_name
        )
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, ErrorObject> {
        // Re-read the ServiceAccount token on each call so projected token
        // rotations succeed without restarting the pod.
        let token = std::fs::read_to_string(&self.token_path)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "Could not read ServiceAccount token from {}: {error}.",
                        self.token_path.display()
                    ),
                )
                .with_hint("Ensure automountServiceAccountToken is enabled on the pod.")
            })?
            .trim()
            .to_owned();
        if token.is_empty() || token.contains('\r') || token.contains('\n') {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The ServiceAccount token file is empty or malformed.",
            ));
        }

        let fut = async {
            let tcp = latchet_core::egress::connect_tcp(&self.api_addr)
                .await
                .map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!(
                            "Could not connect to Kubernetes API at {}: {error}.",
                            self.api_addr
                        ),
                    )
                    .with_hint("Check KUBERNETES_SERVICE_HOST and cluster network policy.")
                })?;
            let mut stream = self
                .tls
                .connect(self.server_name.clone(), tcp)
                .await
                .map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("TLS handshake with Kubernetes API failed: {error}."),
                    )
                    .with_hint("Verify the cluster CA certificate in the ServiceAccount volume.")
                })?;

            let mut head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n",
                self.api_addr
            );
            if let Some(ct) = content_type {
                head.push_str(&format!("Content-Type: {ct}\r\n"));
            }
            if let Some(payload) = body {
                head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
            }
            head.push_str("\r\n");

            stream.write_all(head.as_bytes()).await.map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Failed sending request to Kubernetes API: {error}."),
                )
            })?;
            if let Some(payload) = body {
                stream.write_all(payload).await.map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("Failed sending body to Kubernetes API: {error}."),
                    )
                })?;
            }
            stream.flush().await.map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Failed flushing request to Kubernetes API: {error}."),
                )
            })?;

            let mut raw = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = stream.read(&mut buf).await.map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("Failed reading Kubernetes API response: {error}."),
                    )
                })?;
                if n == 0 {
                    break;
                }
                if raw.len() + n > MAX_RESPONSE_BYTES {
                    return Err(ErrorObject::new(
                        ErrorCode::ResourceLimit,
                        format!("Kubernetes API response exceeded {MAX_RESPONSE_BYTES} bytes."),
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            parse_http_response(&raw)
        };

        tokio::time::timeout(REQUEST_TIMEOUT, fut)
            .await
            .map_err(|_| {
                ErrorObject::new(
                    ErrorCode::Timeout,
                    "Timed out talking to the Kubernetes API.",
                )
                .with_hint("Check cluster API availability and pod egress policy.")
            })?
    }
}

/// Public node status mirrored to a Kubernetes ConfigMap for operator status
/// writeback (no secrets or keys are ever included).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatusSnapshot {
    /// Assigned short node name in the network.
    pub name: String,
    /// Network DNS suffix.
    pub suffix: String,
    /// Full private DNS name (`<name>.<suffix>`).
    pub fqdn: String,
    /// Derived IPv6 Latchet IP.
    pub ip6: String,
    /// Public 64-hex NodeId.
    pub node_id: String,
    /// True when the node has an active control connection and network map.
    pub online: bool,
}

/// Kubernetes ConfigMap client scoped to one status ConfigMap in one namespace.
#[derive(Clone)]
pub struct K8sStatusPublisher {
    store: K8sSecretStore,
}

impl K8sStatusPublisher {
    /// Builds a status publisher from the in-cluster ServiceAccount environment.
    pub fn from_env(
        configmap_name: String,
        namespace_override: Option<String>,
    ) -> Result<Self, ErrorObject> {
        // Reuse the same in-cluster TLS, CA, token, and name-validation setup.
        let store = K8sSecretStore::from_env_for(
            configmap_name,
            namespace_override,
            "ConfigMap name",
            "--status-configmap",
            "--status-configmap-namespace",
        )?;
        Ok(Self { store })
    }

    /// Patches the status ConfigMap when `snapshot` differs from `last`.
    pub async fn publish_if_changed(
        &self,
        snapshot: &NodeStatusSnapshot,
        last: &mut Option<NodeStatusSnapshot>,
    ) -> Result<bool, ErrorObject> {
        if last.as_ref() == Some(snapshot) {
            return Ok(false);
        }
        let payload = serde_json::to_vec(&json!({
            "data": {
                "name": snapshot.name,
                "suffix": snapshot.suffix,
                "fqdn": snapshot.fqdn,
                "ip6": snapshot.ip6,
                "node_id": snapshot.node_id,
                "online": if snapshot.online { "true" } else { "false" },
            }
        }))
        .map_err(|_| ErrorObject::new(ErrorCode::Internal, "Could not encode ConfigMap patch."))?;
        let path = format!(
            "/api/v1/namespaces/{}/configmaps/{}",
            self.store.namespace, self.store.secret_name
        );
        let response = self
            .store
            .request(
                "PATCH",
                &path,
                Some("application/merge-patch+json"),
                Some(&payload),
            )
            .await?;
        match response.status {
            200 | 201 => {
                *last = Some(snapshot.clone());
                Ok(true)
            }
            403 => Err(ErrorObject::new(
                ErrorCode::PermissionDenied,
                format!(
                    "Kubernetes denied updating ConfigMap {}/{}.",
                    self.store.namespace, self.store.secret_name
                ),
            )
            .with_hint(format!(
                "Grant a Role with verbs [get, patch] and resourceNames [{}] on configmaps in namespace {}.",
                self.store.secret_name, self.store.namespace
            ))),
            404 => Err(ErrorObject::new(
                ErrorCode::NotFound,
                format!(
                    "Kubernetes ConfigMap {}/{} does not exist.",
                    self.store.namespace, self.store.secret_name
                ),
            )
            .with_hint(format!(
                "Pre-create ConfigMap {} in namespace {} before starting the pod.",
                self.store.secret_name, self.store.namespace
            ))),
            other => Err(ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "Kubernetes API returned HTTP {other} while updating ConfigMap {}/{}.",
                    self.store.namespace, self.store.secret_name
                ),
            )
            .with_hint("Check Kubernetes API connectivity and ServiceAccount permissions.")),
        }
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, ErrorObject> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::IoError,
                "Kubernetes API returned an incomplete HTTP response.",
            )
        })?;
    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
        ErrorObject::new(
            ErrorCode::IoError,
            "Kubernetes API returned non-UTF-8 HTTP headers.",
        )
    })?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::IoError,
                "Kubernetes API returned an unreadable HTTP status line.",
            )
        })?;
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
        decode_chunked(body_slice)?
    } else {
        body_slice.to_vec()
    };
    Ok(HttpResponse { status, body })
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, ErrorObject> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                "Kubernetes API returned a truncated chunked response.",
            ));
        };
        let size_line = std::str::from_utf8(&input[..crlf]).map_err(|_| {
            ErrorObject::new(
                ErrorCode::IoError,
                "Kubernetes API returned an invalid chunk size.",
            )
        })?;
        let hex_size = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex_size, 16).map_err(|_| {
            ErrorObject::new(
                ErrorCode::IoError,
                "Kubernetes API returned an unreadable chunk size.",
            )
        })?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        // The limit comes first: a chunk size near usize::MAX would wrap the
        // `size + 2` below and pass the length check.
        if size > MAX_RESPONSE_BYTES - out.len() {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("Kubernetes API response exceeded {MAX_RESPONSE_BYTES} bytes."),
            ));
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                "Kubernetes API returned a malformed chunk body.",
            ));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn validate_k8s_name(
    value: &str,
    label: &str,
    max_len: usize,
    allow_dot: bool,
) -> Result<(), ErrorObject> {
    let valid_chars = |c: char| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || (allow_dot && c == '.')
    };
    let ok = !value.is_empty()
        && value.len() <= max_len
        && value.chars().all(valid_chars)
        && value
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && value
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && !value.contains("..");
    if !ok {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("`{value}` is not a valid Kubernetes {label}."),
        )
        .with_hint("Use lowercase letters, digits, and hyphens (RFC 1123)."));
    }
    Ok(())
}

fn resolve_api_endpoint(flag_name: &str) -> Result<(String, String), ErrorObject> {
    if let Ok(override_addr) = std::env::var("LATCHET_K8S_API_ADDR") {
        let trimmed = override_addr.trim();
        if !trimmed.is_empty() {
            let host = extract_host(trimmed)?;
            return Ok((trimmed.to_owned(), host));
        }
    }
    let host = std::env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("KUBERNETES_SERVICE_HOST is not set; {flag_name} requires a Kubernetes pod environment."),
        )
        .with_hint(format!("Run inside Kubernetes or omit {flag_name}."))
    })?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT").map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("KUBERNETES_SERVICE_PORT is not set; {flag_name} requires a Kubernetes pod environment."),
        )
        .with_hint(format!("Run inside Kubernetes or omit {flag_name}."))
    })?;
    let host = host.trim().to_owned();
    let port = port.trim();
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((addr, host))
}

fn extract_host(addr: &str) -> Result<String, ErrorObject> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((host, _)) = rest.split_once("]:") else {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Invalid Kubernetes API address `{addr}`."),
            ));
        };
        return Ok(host.to_owned());
    }
    let Some((host, _)) = addr.rsplit_once(':') else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Invalid Kubernetes API address `{addr}`."),
        ));
    };
    Ok(host.to_owned())
}

fn server_name_for_host(host: &str) -> Result<ServerName<'static>, ErrorObject> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ServerName::from(ip));
    }
    ServerName::try_from(bare.to_owned()).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Kubernetes API host `{host}` is not a valid DNS name or IP address."),
        )
    })
}

fn parse_pem_roots(pem: &str, path: &Path) -> Result<RootCertStore, ErrorObject> {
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
            let der = BASE64.decode(&b64).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    format!(
                        "Could not decode PEM certificate in {}: {error}.",
                        path.display()
                    ),
                )
            })?;
            roots.add(CertificateDer::from(der)).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    format!("Invalid CA certificate in {}: {error}.", path.display()),
                )
            })?;
            count += 1;
        } else if in_cert {
            b64.push_str(trimmed);
        }
    }
    if count == 0 {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!("No CA certificates found in {}.", path.display()),
        ));
    }
    Ok(roots)
}

fn digest_of(files: &BTreeMap<&'static str, Vec<u8>>) -> StateDigest {
    let mut ctx = DigestContext::new(&SHA256);
    for &file in MANAGED_FILES {
        ctx.update(file.as_bytes());
        match files.get(file) {
            Some(bytes) => {
                ctx.update(&[1]);
                ctx.update(&(bytes.len() as u64).to_be_bytes());
                ctx.update(bytes);
            }
            None => ctx.update(&[0]),
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    StateDigest(out)
}

fn read_managed_files(
    state_dir: &Path,
) -> Result<(StateDigest, BTreeMap<&'static str, Vec<u8>>), ErrorObject> {
    let mut files = BTreeMap::new();
    for &file in MANAGED_FILES {
        let path = state_dir.join(file);
        match std::fs::read(&path) {
            Ok(bytes) => {
                if bytes.len() > MAX_STATE_FILE_BYTES {
                    return Err(ErrorObject::new(
                        ErrorCode::StateCorrupt,
                        format!(
                            "State file {} exceeds {MAX_STATE_FILE_BYTES} bytes.",
                            path.display()
                        ),
                    ));
                }
                files.insert(file, bytes);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read {}: {error}.", path.display()),
                ));
            }
        }
    }
    Ok((digest_of(&files), files))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn a_chunk_size_near_the_address_limit_is_refused_without_a_panic() {
        for size in ["ffffffffffffffff", "fffffffffffffffe", "100001"] {
            let body = format!("{size}\r\nab\r\n0\r\n\r\n");
            let error = decode_chunked(body.as_bytes()).expect_err("oversized chunk");
            assert_eq!(error.code, ErrorCode::ResourceLimit, "{size}");
        }
        let body = b"2\r\nab\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(body).expect("decode"), b"ab");
    }

    fn test_tls_server() -> (String, TlsAcceptor) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .expect("self signed cert");
        let ca_pem = cert.cert.pem();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).expect("key der");
        let server_cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("tls versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .expect("server cert");
        (ca_pem, TlsAcceptor::from(Arc::new(server_cfg)))
    }

    #[test]
    fn rejects_invalid_secret_names_and_path_traversal() {
        assert!(validate_k8s_name("latchet-state", "Secret name", 253, true).is_ok());
        assert!(validate_k8s_name("../other", "Secret name", 253, true).is_err());
        assert!(validate_k8s_name("a/b", "Secret name", 253, true).is_err());
        assert!(validate_k8s_name("UPPER", "Secret name", 253, true).is_err());
        assert!(validate_k8s_name("", "Secret name", 253, true).is_err());
    }

    #[tokio::test]
    async fn pulls_and_patches_state_files_over_tls_with_chunked_responses() {
        let (ca_pem, acceptor) = test_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let stored: Arc<Mutex<Map<String, Value>>> = Arc::new(Mutex::new(Map::new()));
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stored_srv = Arc::clone(&stored);
        let requests_srv = Arc::clone(&requests);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let stored = Arc::clone(&stored_srv);
                let requests = Arc::clone(&requests_srv);
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(tcp).await.expect("tls accept");
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let n = tls.read(&mut chunk).await.expect("read");
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end])
                        .expect("utf8")
                        .to_owned();
                    let mut content_len = 0usize;
                    for line in head.split("\r\n").skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    while buf.len() < header_end + 4 + content_len {
                        let n = tls.read(&mut chunk).await.expect("read body");
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req_line = head.split("\r\n").next().unwrap_or_default().to_owned();
                    assert!(head.contains("Authorization: Bearer test-sa-token"));
                    requests.lock().expect("reqs").push(req_line.clone());

                    let resp_body = if req_line.starts_with("GET ") {
                        let data = stored.lock().expect("stored").clone();
                        serde_json::to_vec(
                            &json!({ "apiVersion": "v1", "kind": "Secret", "data": data }),
                        )
                        .unwrap()
                    } else {
                        let patch: Value = serde_json::from_slice(
                            &buf[header_end + 4..header_end + 4 + content_len],
                        )
                        .expect("patch json");
                        let mut guard = stored.lock().expect("stored");
                        if let Some(obj) = patch.get("data").and_then(Value::as_object) {
                            for (k, v) in obj {
                                if v.is_null() {
                                    guard.remove(k);
                                } else {
                                    guard.insert(k.clone(), v.clone());
                                }
                            }
                        }
                        serde_json::to_vec(
                            &json!({ "apiVersion": "v1", "kind": "Secret", "data": *guard }),
                        )
                        .unwrap()
                    };
                    // Reply using chunked transfer encoding, matching real kube-apiserver.
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                        resp_body.len()
                    );
                    tls.write_all(resp.as_bytes()).await.expect("write head");
                    tls.write_all(&resp_body).await.expect("write chunk");
                    tls.write_all(b"\r\n0\r\n\r\n").await.expect("write tail");
                    let _ = tls.shutdown().await;
                });
            }
        });

        let dir =
            std::env::temp_dir().join(format!("latchet-k8s-secret-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_a = dir.join("state-a");
        let state_b = dir.join("state-b");
        std::fs::create_dir_all(&state_a).expect("mkdir a");
        std::fs::create_dir_all(&state_b).expect("mkdir b");
        let ca_file = dir.join("ca.crt");
        let token_file = dir.join("token");
        std::fs::write(&ca_file, ca_pem).expect("write ca");
        std::fs::write(&token_file, "test-sa-token\n").expect("write token");

        let roots =
            parse_pem_roots(&std::fs::read_to_string(&ca_file).unwrap(), &ca_file).expect("roots");
        let client_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let store = K8sSecretStore {
            api_addr: addr.to_string(),
            server_name: server_name_for_host("127.0.0.1").unwrap(),
            namespace: "latchet".to_owned(),
            secret_name: "latchet-state".to_owned(),
            token_path: token_file,
            tls: TlsConnector::from(Arc::new(client_cfg)),
        };

        let mut digest = store.pull(&state_a).await.expect("initial empty pull");
        assert!(!store
            .push_if_changed(&state_a, &mut digest)
            .await
            .expect("no-op push"));

        std::fs::write(state_a.join("node.key"), b"secret-key-bytes").expect("write key");
        std::fs::write(state_a.join("state.json"), br#"{"version":1}"#).expect("write state");
        assert!(store
            .push_if_changed(&state_a, &mut digest)
            .await
            .expect("first push"));
        assert!(!store
            .push_if_changed(&state_a, &mut digest)
            .await
            .expect("second push skipped"));

        // Second pod with a fresh state directory pulls the exact same files.
        let _ = store.pull(&state_b).await.expect("second pull");
        assert_eq!(
            std::fs::read(state_b.join("node.key")).expect("read key"),
            b"secret-key-bytes"
        );
        assert_eq!(
            std::fs::read(state_b.join("state.json")).expect("read state"),
            br#"{"version":1}"#
        );

        let reqs = requests.lock().expect("reqs").clone();
        assert_eq!(reqs.len(), 3);

        // A restarted container whose first upload failed has the files and
        // an empty Secret.
        stored.lock().expect("stored").clear();
        let mut digest = store.pull(&state_a).await.expect("pull of an empty Secret");
        assert!(store
            .push_if_changed(&state_a, &mut digest)
            .await
            .expect("uploads what only the directory has"));
        assert!(reqs[0].starts_with("GET /api/v1/namespaces/latchet/secrets/latchet-state"));
        assert!(reqs[1].starts_with("PATCH /api/v1/namespaces/latchet/secrets/latchet-state"));
        assert!(reqs[2].starts_with("GET /api/v1/namespaces/latchet/secrets/latchet-state"));

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn status_publisher_patches_configmap_and_deduplicates() {
        let (ca_pem, acceptor) = test_tls_server();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let stored: Arc<Mutex<Map<String, Value>>> = Arc::new(Mutex::new(Map::new()));
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stored_srv = Arc::clone(&stored);
        let requests_srv = Arc::clone(&requests);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let stored = Arc::clone(&stored_srv);
                let requests = Arc::clone(&requests_srv);
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(tcp).await.expect("tls accept");
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let n = tls.read(&mut chunk).await.expect("read");
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = std::str::from_utf8(&buf[..header_end])
                        .expect("utf8")
                        .to_owned();
                    let mut content_len = 0usize;
                    for line in head.split("\r\n").skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    while buf.len() < header_end + 4 + content_len {
                        let n = tls.read(&mut chunk).await.expect("read body");
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req_line = head.split("\r\n").next().unwrap_or_default().to_owned();
                    requests.lock().expect("reqs").push(req_line);
                    let patch: Value =
                        serde_json::from_slice(&buf[header_end + 4..header_end + 4 + content_len])
                            .expect("patch json");
                    let resp_body = {
                        let mut guard = stored.lock().expect("stored");
                        if let Some(obj) = patch.get("data").and_then(Value::as_object) {
                            for (k, v) in obj {
                                guard.insert(k.clone(), v.clone());
                            }
                        }
                        serde_json::to_vec(
                            &json!({ "apiVersion": "v1", "kind": "ConfigMap", "data": *guard }),
                        )
                        .unwrap()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    tls.write_all(resp.as_bytes()).await.expect("write head");
                    tls.write_all(&resp_body).await.expect("write body");
                    let _ = tls.shutdown().await;
                });
            }
        });

        let dir =
            std::env::temp_dir().join(format!("latchet-k8s-status-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ca_file = dir.join("ca.crt");
        let token_file = dir.join("token");
        std::fs::write(&ca_file, ca_pem).expect("write ca");
        std::fs::write(&token_file, "test-sa-token\n").expect("write token");

        let roots =
            parse_pem_roots(&std::fs::read_to_string(&ca_file).unwrap(), &ca_file).expect("roots");
        let client_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let publisher = K8sStatusPublisher {
            store: K8sSecretStore {
                api_addr: addr.to_string(),
                server_name: server_name_for_host("127.0.0.1").unwrap(),
                namespace: "latchet-system".to_owned(),
                secret_name: "proxy-web-status".to_owned(),
                token_path: token_file,
                tls: TlsConnector::from(Arc::new(client_cfg)),
            },
        };

        let snap = NodeStatusSnapshot {
            name: "web-default".to_owned(),
            suffix: "latchet.internal".to_owned(),
            fqdn: "web-default.latchet.internal".to_owned(),
            ip6: "fd00::1".to_owned(),
            node_id: "aa".repeat(32),
            online: true,
        };
        let mut last = None;
        assert!(publisher
            .publish_if_changed(&snap, &mut last)
            .await
            .expect("first publish"));
        assert!(!publisher
            .publish_if_changed(&snap, &mut last)
            .await
            .expect("second publish deduplicated"));

        let reqs = requests.lock().expect("reqs").clone();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0]
            .starts_with("PATCH /api/v1/namespaces/latchet-system/configmaps/proxy-web-status"));
        let data = stored.lock().expect("stored").clone();
        assert_eq!(data["fqdn"], "web-default.latchet.internal");
        assert_eq!(data["ip6"], "fd00::1");
        assert_eq!(data["online"], "true");

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
