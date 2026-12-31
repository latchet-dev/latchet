//! Credential providers for operator-managed proxy nodes.
//!
//! Two credential models are defined:
//!
//! 1. **Self-hosted control server (`StaticJoinKeyProvider`):** mounts a
//!    pre-created Kubernetes Secret in the operator namespace carrying a
//!    reusable ephemeral join key (`latchet-server admin key create --reusable
//!    --ephemeral --tags ...`). Join-key minting stays strictly on the server's
//!    local admin socket.
//! 2. **Hosted cloud (`HostedCloudTokenProvider`):** interface and HTTP JSON
//!    contract for a scoped operator API token restricted to one network and an
//!    allowed tag set, with zero policy-mutation authority. The cloud backend
//!    endpoint is implemented separately.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::identity::Tag;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::config::{ProxyMode, ServicePlan};

const CLOUD_API_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLOUD_RESPONSE_BYTES: usize = 64 * 1024;

/// Default renewal lead time (5 minutes) when a Secret only records expiry.
pub const FALLBACK_RENEW_LEAD_SECS: u64 = 300;

/// Computes the Unix timestamp at which a newly minted key should be renewed.
///
/// Renews once two-thirds of the key's lifetime has elapsed (one-third
/// remaining), with a floor of `min(FALLBACK_RENEW_LEAD_SECS, lifetime / 2)`
/// so both short-lived (60s) and long-lived (hours/days) keys renew well
/// before expiry without thrashing.
pub fn renewal_deadline(now: u64, expires_at: u64) -> u64 {
    let lifetime = expires_at.saturating_sub(now);
    let lead = (lifetime / 3)
        .max(FALLBACK_RENEW_LEAD_SECS)
        .min(lifetime / 2);
    expires_at.saturating_sub(lead)
}

/// Reads the renewal deadline from Secret annotations, falling back to
/// `FALLBACK_RENEW_LEAD_SECS` before `latchet.dev/join-expiry`.
pub fn secret_renew_at(annotations: &serde_json::Value) -> Option<u64> {
    if let Some(renew_at) = annotations["latchet.dev/join-renew-at"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
    {
        return Some(renew_at);
    }
    annotations["latchet.dev/join-expiry"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|expiry| expiry.saturating_sub(FALLBACK_RENEW_LEAD_SECS))
}

/// Kind of Kubernetes workload requesting a join key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadKind {
    /// Managed Kubernetes Service proxy (`expose`, `loadbalancer`, or `egress`).
    Service(ProxyMode),
    /// Cluster-level Connector router (`k8s_connector` / `connector`).
    Connector,
    /// Shared per-namespace Pod sidecar key (`k8s_sidecar` / `sidecar`).
    Sidecar,
}

impl WorkloadKind {
    /// Wire `node_kind` sent to the hosted cloud operator mint endpoint.
    pub fn node_kind(self) -> &'static str {
        match self {
            Self::Service(_) => "k8s_service",
            Self::Connector => "k8s_connector",
            Self::Sidecar => "k8s_sidecar",
        }
    }

    /// Wire `mode` sent to the hosted cloud operator mint endpoint.
    pub fn mode_str(self) -> &'static str {
        match self {
            Self::Service(mode) => mode.as_str(),
            Self::Connector => "connector",
            Self::Sidecar => "sidecar",
        }
    }
}

/// Metadata describing the Kubernetes workload a join key represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyIdentityRequest {
    /// Logical cluster name configured on the operator.
    pub cluster: String,
    /// Kubernetes namespace of the workload.
    pub namespace: String,
    /// Kubernetes Service, Connector, or sidecar Secret name.
    pub service: String,
    /// Kubernetes UID (or stable workload identifier) distinguishing recreation from rotation.
    pub service_uid: String,
    /// Requested Latchet node name.
    pub node_name: String,
    /// Shared label requested only from the scoped credential issuer.
    pub service_group: Option<String>,
    /// Workload kind and workflow (`Service(ProxyMode)`, `Connector`, or `Sidecar`).
    pub workload: WorkloadKind,
    /// Optional tags requested via `latchet.dev/tags`.
    pub requested_tags: Vec<Tag>,
}

impl ProxyIdentityRequest {
    /// Extracts a credential request from a validated [`ServicePlan`].
    pub fn from_plan(cluster: &str, plan: &ServicePlan) -> Self {
        Self {
            cluster: cluster.to_owned(),
            namespace: plan.namespace.clone(),
            service: plan.name.clone(),
            service_uid: plan.uid.clone(),
            node_name: plan.node_name.as_str().to_owned(),
            service_group: plan.service_group.as_ref().map(|n| n.as_str().to_owned()),
            workload: WorkloadKind::Service(plan.mode),
            requested_tags: plan.requested_tags.clone(),
        }
    }

    /// Builds a credential request for a Kubernetes `Connector` router.
    pub fn for_connector(cluster: &str, namespace: &str, name: &str, uid: &str) -> Self {
        Self {
            cluster: cluster.to_owned(),
            namespace: namespace.to_owned(),
            service: name.to_owned(),
            service_uid: uid.to_owned(),
            node_name: name.to_owned(),
            service_group: None,
            workload: WorkloadKind::Connector,
            requested_tags: Vec::new(),
        }
    }

    /// Builds a credential request for the auto-rotated namespace sidecar Secret.
    pub fn for_sidecar(cluster: &str, namespace: &str, requested_tags: Vec<Tag>) -> Self {
        Self {
            cluster: cluster.to_owned(),
            namespace: namespace.to_owned(),
            service: "latchet-sidecar-join".to_owned(),
            service_uid: format!("sidecar-{namespace}"),
            node_name: "latchet-sidecar".to_owned(),
            service_group: None,
            workload: WorkloadKind::Sidecar,
            requested_tags,
        }
    }
}

/// How a managed proxy Deployment receives its join key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyJoinSource {
    /// Mount an existing pre-created Secret in the proxy namespace.
    SharedSecret {
        /// Secret name in the proxy namespace.
        secret_name: String,
        /// Key inside the Secret holding the join token.
        key: String,
    },
    /// A per-service ephemeral join key minted by the hosted cloud API.
    MintedKey {
        /// Join token string (zeroized on drop).
        token: Zeroizing<String>,
        /// Opaque cloud key identifier used for revocation on teardown.
        key_id: Option<String>,
        /// Unix deadline for reusing this join key.
        expires_at: Option<u64>,
        /// Tags granted by the hosted control plane.
        granted_tags: Vec<String>,
    },
}

/// Boxed future alias for async trait methods without adding `async-trait`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Provisioning contract for proxy join keys.
///
/// Implementations never mutate network policy or approve access; they only
/// supply a join key whose tags are enforced by the control plane.
pub trait CredentialProvider: Send + Sync {
    /// Short provider name for startup logs.
    fn kind(&self) -> &'static str;

    /// Non-secret identifier for deciding when a proxy must rejoin.
    fn scope_id(&self) -> Result<String, String> {
        Ok(self.kind().to_owned())
    }

    /// Returns how the proxy for `req` receives its join key.
    fn provision<'a>(
        &'a self,
        req: &'a ProxyIdentityRequest,
    ) -> BoxFuture<'a, Result<ProxyJoinSource, String>>;

    /// Revokes a previously minted per-service key when a Service is deleted.
    fn revoke<'a>(
        &'a self,
        key_id: &'a str,
        previous_account: bool,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// Open-source credential provider backed by a pre-created reusable Secret.
#[derive(Debug, Clone)]
pub struct StaticJoinKeyProvider {
    secret_name: String,
    secret_key: String,
}

impl StaticJoinKeyProvider {
    /// Creates a provider referencing `secret_name[secret_key]` in the proxy namespace.
    pub fn new(secret_name: String, secret_key: String) -> Result<Self, String> {
        if secret_name.trim().is_empty() {
            return Err("join Secret name must not be empty".to_owned());
        }
        if secret_key.trim().is_empty() {
            return Err("join Secret key must not be empty".to_owned());
        }
        Ok(Self {
            secret_name,
            secret_key,
        })
    }
}

impl CredentialProvider for StaticJoinKeyProvider {
    fn kind(&self) -> &'static str {
        "static-join-secret"
    }

    fn provision<'a>(
        &'a self,
        _req: &'a ProxyIdentityRequest,
    ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
        Box::pin(async move {
            Ok(ProxyJoinSource::SharedSecret {
                secret_name: self.secret_name.clone(),
                key: self.secret_key.clone(),
            })
        })
    }

    fn revoke<'a>(
        &'a self,
        _key_id: &'a str,
        _previous_account: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// Hosted cloud scoped-token provider interface & HTTP JSON contract
// (cloud server endpoint is implemented separately in the hosted control plane)
// ---------------------------------------------------------------------------

/// Wire JSON request sent to `POST <api>/v1/operator/join-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintJoinKeyRequest {
    /// Logical Kubernetes cluster identifier.
    pub cluster: String,
    /// Kubernetes namespace of the Service.
    pub namespace: String,
    /// Kubernetes Service name.
    pub service: String,
    /// Kubernetes UID distinguishes a recreated Service from a key rotation.
    pub service_uid: String,
    /// Requested Latchet node name.
    pub node_name: String,
    /// Shared label requested only from the scoped credential issuer.
    pub service_group: Option<String>,
    /// Node classification for panel display (`k8s_service`).
    pub node_kind: String,
    /// Proxy workflow (`expose`, `loadbalancer`, or `egress`).
    pub mode: String,
    /// Ephemeral membership is always required for operator-managed proxies.
    pub ephemeral: bool,
    /// Optional requested tags; the server verifies every tag is inside the token scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Wire JSON response returned by `POST <api>/v1/operator/join-keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintJoinKeyResponse {
    /// Opaque key identifier for revocation on Service deletion.
    pub key_id: String,
    /// Join token (`latchet1....` or `latchet1_...`).
    pub token: String,
    /// Effective tags granted by the server (subset of token scope).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional UNIX expiry timestamp of the minted join key.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Hosted-cloud credential provider using a scoped operator API token.
///
/// The scoped token is read from a mounted file (`token_path`) on each request
/// so Secret rotations apply without restarting the operator. It is never
/// logged or printed.
#[derive(Clone)]
pub struct HostedCloudTokenProvider {
    host: String,
    port: u16,
    base_path: String,
    server_name: ServerName<'static>,
    token_path: PathBuf,
    tls: TlsConnector,
}

impl HostedCloudTokenProvider {
    /// Builds a hosted-cloud provider targeting an `https://` API base URL.
    pub fn new(api_url: &str, token_path: PathBuf) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(api_url, token_path, roots)
    }

    /// Builds a hosted-cloud provider with an explicit TLS root store (used by tests).
    pub fn with_roots(
        api_url: &str,
        token_path: PathBuf,
        roots: RootCertStore,
    ) -> Result<Self, String> {
        let (host, port, base_path) = parse_https_url(api_url)?;
        let server_name = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            ServerName::from(ip)
        } else {
            ServerName::try_from(host.clone())
                .map_err(|_| format!("invalid cloud API host `{host}`"))?
        };
        let cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("could not build TLS config for cloud API: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        Ok(Self {
            host,
            port,
            base_path,
            server_name,
            token_path,
            tls: TlsConnector::from(Arc::new(cfg)),
        })
    }

    fn read_token(&self) -> Result<Zeroizing<String>, String> {
        let raw = std::fs::read_to_string(&self.token_path).map_err(|e| {
            format!(
                "could not read hosted operator token from {}: {e}",
                self.token_path.display()
            )
        })?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err("hosted operator token file is empty or malformed".to_owned());
        }
        Ok(Zeroizing::new(trimmed))
    }

    async fn request(
        &self,
        method: &str,
        suffix: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let token = self.read_token()?;
        let path = format!("{}{}", self.base_path.trim_end_matches('/'), suffix);
        let addr = format_connect_addr(&self.host, self.port);
        let host_header = format_host_header(&self.host, self.port);
        let fut = async {
            let tcp = TcpStream::connect(&addr)
                .await
                .map_err(|e| format!("cloud API connect failed: {e}"))?;
            let mut tls = self
                .tls
                .connect(self.server_name.clone(), tcp)
                .await
                .map_err(|e| format!("cloud API TLS handshake failed: {e}"))?;
            let mut head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n",
                token.as_str()
            );
            if let Some(payload) = body {
                head.push_str("Content-Type: application/json\r\n");
                head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
            }
            head.push_str("\r\n");
            tls.write_all(head.as_bytes())
                .await
                .map_err(|e| format!("cloud API write failed: {e}"))?;
            if let Some(payload) = body {
                tls.write_all(payload)
                    .await
                    .map_err(|e| format!("cloud API body write failed: {e}"))?;
            }
            tls.flush()
                .await
                .map_err(|e| format!("cloud API flush failed: {e}"))?;
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = tls
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("cloud API read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                if raw.len() + n > MAX_CLOUD_RESPONSE_BYTES {
                    return Err("cloud API response exceeded 64 KiB limit".to_owned());
                }
                raw.extend_from_slice(&buf[..n]);
            }
            parse_simple_http(&raw)
        };
        tokio::time::timeout(CLOUD_API_TIMEOUT, fut)
            .await
            .map_err(|_| "cloud API request timed out".to_owned())?
    }
}

impl CredentialProvider for HostedCloudTokenProvider {
    fn kind(&self) -> &'static str {
        "hosted-cloud-scoped-token"
    }

    fn scope_id(&self) -> Result<String, String> {
        let token = self.read_token()?;
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest
            .update(format!("https://{}:{}{}\0", self.host, self.port, self.base_path).as_bytes());
        digest.update(token.as_bytes());
        Ok(hex::encode(digest.finish()))
    }

    fn provision<'a>(
        &'a self,
        req: &'a ProxyIdentityRequest,
    ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
        Box::pin(async move {
            let payload = MintJoinKeyRequest {
                cluster: req.cluster.clone(),
                namespace: req.namespace.clone(),
                service: req.service.clone(),
                service_uid: req.service_uid.clone(),
                node_name: req.node_name.clone(),
                service_group: req.service_group.clone(),
                node_kind: req.workload.node_kind().to_owned(),
                mode: req.workload.mode_str().to_owned(),
                ephemeral: true,
                tags: req
                    .requested_tags
                    .iter()
                    .map(|t| t.as_str().to_owned())
                    .collect(),
            };
            let bytes =
                serde_json::to_vec(&payload).map_err(|e| format!("encode mint request: {e}"))?;
            let (status, resp_body) = self
                .request("POST", "/v1/operator/join-keys", Some(&bytes))
                .await?;
            if status != 200 && status != 201 {
                return Err(format_cloud_error(status, &resp_body));
            }
            let parsed: MintJoinKeyResponse = serde_json::from_slice(&resp_body)
                .map_err(|e| format!("decode mint response: {e}"))?;
            if parsed.token.trim().is_empty() {
                return Err("cloud API returned an empty join token".to_owned());
            }
            Ok(ProxyJoinSource::MintedKey {
                token: Zeroizing::new(parsed.token),
                key_id: Some(parsed.key_id),
                expires_at: parsed.expires_at,
                granted_tags: parsed.tags,
            })
        })
    }

    fn revoke<'a>(
        &'a self,
        key_id: &'a str,
        previous_account: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if key_id.is_empty()
                || !key_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err("invalid cloud join key id".to_owned());
            }
            let suffix = format!("/v1/operator/join-keys/{key_id}");
            let (status, _) = self.request("DELETE", &suffix, None).await?;
            if status == 403 && previous_account {
                tracing::warn!(
                    key_id,
                    "revoke the old proxy key with its original operator account"
                );
                Ok(())
            } else if matches!(status, 200 | 204 | 404) {
                Ok(())
            } else {
                Err(format!(
                    "cloud API returned HTTP {status} revoking join key"
                ))
            }
        })
    }
}

fn format_cloud_error(status: u16, body: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) {
        let err = &parsed["error"];
        let code = err["code"].as_str().unwrap_or_default();
        let message = err["message"].as_str().unwrap_or_default();
        let hint = err["hint"].as_str().unwrap_or_default();
        if !code.is_empty() || !message.is_empty() {
            let mut out = format!("cloud API returned HTTP {status}");
            if !code.is_empty() {
                out.push_str(&format!(" ({code})"));
            }
            if !message.is_empty() {
                out.push_str(&format!(": {message}"));
            }
            if !hint.is_empty() {
                out.push_str(&format!(" {hint}"));
            }
            return out;
        }
    }
    format!("cloud API returned HTTP {status} minting join key")
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "cloud API URL must start with https://".to_owned())?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err("cloud API URL missing host".to_owned());
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return Err("invalid bracketed IPv6 host in cloud API URL".to_owned());
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| "invalid port in cloud API URL".to_owned())?
        } else if after.is_empty() {
            443
        } else {
            return Err("invalid authority in cloud API URL".to_owned());
        };
        return Ok((host.to_owned(), port, path));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let parsed = p
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| "invalid port in cloud API URL".to_owned())?;
            (h, parsed)
        }
        None => (authority, 443),
    };
    if host.is_empty() {
        return Err("cloud API URL missing host".to_owned());
    }
    Ok((host.to_owned(), port, path))
}

fn format_connect_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn format_host_header(host: &str, port: u16) -> String {
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

fn parse_simple_http(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "incomplete HTTP response from cloud API".to_owned())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "non-UTF-8 HTTP headers from cloud API".to_owned())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "unreadable HTTP status from cloud API".to_owned())?;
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
        crate::k8s::decode_chunked_bounded(body_slice, MAX_CLOUD_RESPONSE_BYTES)?
    } else {
        body_slice.to_vec()
    };
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::ServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn static_provider_returns_shared_secret() {
        let provider = StaticJoinKeyProvider::new(
            "latchet-operator-join".to_owned(),
            "LATCHET_JOIN".to_owned(),
        )
        .unwrap();
        let req = ProxyIdentityRequest {
            service_group: None,
            cluster: "prod".to_owned(),
            namespace: "shop".to_owned(),
            service: "web".to_owned(),
            service_uid: "uid-1".to_owned(),
            node_name: "web-shop".to_owned(),
            workload: WorkloadKind::Service(ProxyMode::Expose),
            requested_tags: vec![],
        };
        let got = provider.provision(&req).await.unwrap();
        assert_eq!(
            got,
            ProxyJoinSource::SharedSecret {
                secret_name: "latchet-operator-join".to_owned(),
                key: "LATCHET_JOIN".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn hosted_cloud_provider_mints_and_revokes_over_tls() {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let srv_cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap();
                let req_text = std::str::from_utf8(&buf[..n]).unwrap();
                assert!(req_text.contains("Authorization: Bearer scoped-op-token"));
                let (status, body) = if req_text.starts_with("POST /v1/operator/join-keys ") {
                    let body = serde_json::to_vec(&MintJoinKeyResponse {
                        key_id: "jk_test_1".to_owned(),
                        token: "latchet1.example".to_owned(),
                        tags: vec!["k8s-web".to_owned()],
                        expires_at: Some(1_800_000_000),
                    })
                    .unwrap();
                    ("201 Created", body)
                } else {
                    assert!(req_text.starts_with("DELETE /v1/operator/join-keys/jk_test_1 "));
                    ("204 No Content", Vec::new())
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                tls.write_all(head.as_bytes()).await.unwrap();
                tls.write_all(&body).await.unwrap();
                let _ = tls.shutdown().await;
            }
        });

        let token_file =
            std::env::temp_dir().join(format!("latchet-op-cloud-token-{}.txt", std::process::id()));
        std::fs::write(&token_file, "scoped-op-token\n").unwrap();

        let provider = HostedCloudTokenProvider::with_roots(
            &format!("https://{addr}"),
            token_file.clone(),
            roots,
        )
        .unwrap();
        let req = ProxyIdentityRequest {
            service_group: None,
            cluster: "prod".to_owned(),
            namespace: "shop".to_owned(),
            service: "web".to_owned(),
            service_uid: "uid-1".to_owned(),
            node_name: "web-shop".to_owned(),
            workload: WorkloadKind::Service(ProxyMode::LoadBalancer),
            requested_tags: vec![Tag::parse("k8s-web").unwrap()],
        };
        let minted = provider.provision(&req).await.unwrap();
        match minted {
            ProxyJoinSource::MintedKey {
                token,
                key_id,
                granted_tags,
                expires_at,
            } => {
                assert_eq!(expires_at, Some(1_800_000_000));
                assert_eq!(token.as_str(), "latchet1.example");
                assert_eq!(key_id.as_deref(), Some("jk_test_1"));
                assert_eq!(granted_tags, vec!["k8s-web".to_owned()]);
            }
            other => panic!("unexpected {other:?}"),
        }
        provider.revoke("jk_test_1", false).await.unwrap();

        server.await.unwrap();
        let _ = std::fs::remove_file(&token_file);
    }

    #[test]
    fn cloud_http_supports_chunked_responses_and_ipv6_authorities() {
        let raw = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{\"key_id\":\"jk1\"}\r\n0\r\n\r\n";
        let (status, body) = parse_simple_http(raw).unwrap();
        assert_eq!(status, 201);
        assert_eq!(body, br#"{"key_id":"jk1"}"#);

        let (host, port, path) = parse_https_url("https://[::1]:8443/api").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 8443);
        assert_eq!(path, "/api");
        assert_eq!(format_connect_addr(&host, port), "[::1]:8443");
        assert_eq!(format_host_header(&host, port), "[::1]:8443");
        assert_eq!(format_host_header(&host, 443), "[::1]");
        assert_eq!(
            format_host_header("app.latchet.dev", 443),
            "app.latchet.dev"
        );
        assert_eq!(
            format_host_header("app.latchet.dev", 8443),
            "app.latchet.dev:8443"
        );
    }

    #[test]
    fn connector_and_sidecar_requests_use_expected_kinds_and_modes() {
        let connector = ProxyIdentityRequest::for_connector(
            "prod",
            "latchet-system",
            "cluster-router",
            "550e8400-e29b-41d4-a716-446655440000",
        );
        assert_eq!(connector.workload.node_kind(), "k8s_connector");
        assert_eq!(connector.workload.mode_str(), "connector");
        assert_eq!(connector.service_group, None);

        let sidecar = ProxyIdentityRequest::for_sidecar(
            "prod",
            "apps",
            vec![Tag::parse("k8s-sidecar").unwrap()],
        );
        assert_eq!(sidecar.workload.node_kind(), "k8s_sidecar");
        assert_eq!(sidecar.workload.mode_str(), "sidecar");
        assert_eq!(sidecar.namespace, "apps");
        assert_eq!(sidecar.service_group, None);
        assert_eq!(
            sidecar.requested_tags,
            vec![Tag::parse("k8s-sidecar").unwrap()]
        );

        // Renewal deadline renews well before expiry across short and long TTLs.
        assert_eq!(renewal_deadline(1_000, 1_060), 1_030);
        assert_eq!(renewal_deadline(1_000, 1_600), 1_300);
        assert_eq!(renewal_deadline(1_000, 4_600), 3_400);
        assert_eq!(renewal_deadline(1_000, 87_400), 58_600);
        assert_eq!(
            secret_renew_at(&serde_json::json!({"latchet.dev/join-expiry": "4600"})),
            Some(4_300)
        );
        assert_eq!(
            secret_renew_at(&serde_json::json!({
                "latchet.dev/join-expiry": "4600",
                "latchet.dev/join-renew-at": "3400"
            })),
            Some(3_400)
        );

        let err = format_cloud_error(
            403,
            br#"{"error":{"code":"operator_scope","message":"The operator token does not allow Connector join keys.","hint":"Enable operator_allow_connectors on the operator token."}}"#,
        );
        assert!(err.contains("HTTP 403"));
        assert!(err.contains("operator_scope"));
        assert!(err.contains("operator_allow_connectors"));
    }
}
