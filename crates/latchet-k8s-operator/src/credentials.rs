//! Credential providers for operator-managed proxy nodes.
//!
//! Three credential models are defined:
//!
//! 1. **Self-hosted delegated control key (`DelegatedControlKeyProvider`):**
//!    joins the control server from the operator pod using one delegable parent
//!    join key mounted only into the operator pod, and mints an isolated
//!    ephemeral child join key per proxy replica and Connector via the
//!    `mint_child_key` / `revoke_child_key` control RPCs.
//! 2. **Self-hosted static join Secret (`StaticJoinKeyProvider`):** opt-in
//!    fallback that mounts a pre-created Kubernetes Secret in the operator
//!    namespace carrying a reusable ephemeral join key.
//! 3. **Hosted cloud (`HostedCloudTokenProvider`):** interface and HTTP JSON
//!    contract for a scoped operator API token restricted to one network and an
//!    allowed tag set, with zero policy-mutation authority.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use latchet_core::control::{
    ControlClient, ControlConfig, ControlEvent, ControlHandle, ControlState,
};
use latchet_core::tls::Identity;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinToken, NodeName, Tag};
use latchet_proto::limits::{MAX_MINT_TTL_SECS, MAX_TAGS_PER_NODE};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, Mutex};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::config::{ProxyMode, ServicePlan};

const CLOUD_API_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLOUD_RESPONSE_BYTES: usize = 64 * 1024;
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_LOGOUT_TIMEOUT: Duration = Duration::from_secs(3);

/// Default lifetime in seconds for delegated child join keys (1 hour).
pub const DEFAULT_DELEGATED_CHILD_TTL_SECS: u64 = 3600;

/// Structured prefix for tag-scope rejection errors so reconcilers emit `DelegationTagDenied`.
pub const PREFIX_TAG_SCOPE_DENIED: &str = "delegation_tag_denied: ";
/// Structured prefix for locked-network rejection errors so reconcilers emit `DelegationUnsupported`.
pub const PREFIX_LOCKED_NETWORK: &str = "delegation_locked_network: ";
/// Structured prefix for other delegation errors so reconcilers emit `DelegationFailed`.
pub const PREFIX_DELEGATION_FAILED: &str = "delegation_failed: ";

/// Classifies a credential provisioning error into a Kubernetes Event reason and user message.
pub fn classify_credential_error(error: &str) -> (&'static str, &str) {
    if let Some(msg) = error.strip_prefix(PREFIX_TAG_SCOPE_DENIED) {
        ("DelegationTagDenied", msg)
    } else if let Some(msg) = error.strip_prefix(PREFIX_LOCKED_NETWORK) {
        ("DelegationUnsupported", msg)
    } else if let Some(msg) = error.strip_prefix(PREFIX_DELEGATION_FAILED) {
        ("DelegationFailed", msg)
    } else {
        ("ProvisionFailed", error)
    }
}

/// Clear guidance surfaced when delegated minting is attempted on a locked network.
pub fn locked_network_error_message() -> String {
    format!(
        "{PREFIX_LOCKED_NETWORK}Delegated child key minting is not supported on locked networks because locked networks require offline network-key signatures on every admission grant. Use --join-secret (static join Secret) or per-Service Secrets instead."
    )
}

/// Metadata describing the Kubernetes Service a proxy node represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyIdentityRequest {
    /// Logical cluster name configured on the operator.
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
    /// Proxy workflow (`expose`, `loadbalancer`, or `egress`).
    pub mode: ProxyMode,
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
            mode: plan.mode,
            requested_tags: plan.requested_tags.clone(),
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
// Self-hosted delegated control-channel provider
// ---------------------------------------------------------------------------

struct DelegatedSession {
    parent_digest: String,
    handle: ControlHandle,
    failed: watch::Receiver<Option<ErrorObject>>,
    events_task: tokio::task::JoinHandle<()>,
}

impl Drop for DelegatedSession {
    fn drop(&mut self) {
        self.handle.shutdown();
        self.events_task.abort();
    }
}

/// Self-hosted credential provider that joins the control server using a single
/// delegable parent join key mounted only in the operator pod and mints isolated
/// ephemeral child join keys per proxy replica and Connector.
#[derive(Clone)]
pub struct DelegatedControlKeyProvider {
    parent_key_path: PathBuf,
    cluster_name: String,
    child_ttl_secs: u64,
    default_tags: Vec<Tag>,
    session: Arc<Mutex<Option<DelegatedSession>>>,
}

impl DelegatedControlKeyProvider {
    /// Builds a delegated self-hosted provider backed by `parent_key_path`.
    pub fn new(
        parent_key_path: PathBuf,
        cluster_name: String,
        child_ttl_secs: u64,
        default_tags: Vec<Tag>,
    ) -> Result<Self, String> {
        if child_ttl_secs == 0 || child_ttl_secs > MAX_MINT_TTL_SECS {
            return Err(format!(
                "--delegated-child-ttl-secs must be between 1 and {MAX_MINT_TTL_SECS} seconds"
            ));
        }
        if default_tags.len() > MAX_TAGS_PER_NODE {
            return Err(format!(
                "--delegated-default-tags must contain at most {MAX_TAGS_PER_NODE} tags"
            ));
        }
        let mut seen = Vec::with_capacity(default_tags.len());
        for tag in &default_tags {
            if seen.contains(tag) {
                return Err(format!(
                    "--delegated-default-tags contains duplicate tag `{}`",
                    tag.as_str()
                ));
            }
            seen.push(tag.clone());
        }
        Ok(Self {
            parent_key_path,
            cluster_name,
            child_ttl_secs,
            default_tags,
            session: Arc::new(Mutex::new(None)),
        })
    }

    /// Parses comma-separated default tags from CLI/env configuration.
    pub fn parse_default_tags(raw: Option<&str>) -> Result<Vec<Tag>, String> {
        let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Vec::new());
        };
        let mut tags = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let tag = Tag::parse(trimmed)
                .map_err(|e| format!("invalid tag `{trimmed}` in --delegated-default-tags: {e}"))?;
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        Ok(tags)
    }

    fn read_parent_key(&self) -> Result<(Zeroizing<String>, String), String> {
        let raw = std::fs::read_to_string(&self.parent_key_path).map_err(|e| {
            format!(
                "could not read delegated parent join key from {}: {e}",
                self.parent_key_path.display()
            )
        })?;
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
            return Err("delegated parent join key file is empty or malformed".to_owned());
        }
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest.update(b"delegated-control-key\0");
        digest.update(trimmed.as_bytes());
        let parent_digest = hex::encode(digest.finish());
        Ok((Zeroizing::new(trimmed), parent_digest))
    }

    /// Verifies the parent key file and control-plane session at operator startup.
    ///
    /// Fails fast on missing/malformed parent keys, locked networks, or rejected
    /// parent credentials before the reconcile loop begins.
    pub async fn verify_startup(&self) -> Result<(), String> {
        let _ = self.ensure_session().await?;
        Ok(())
    }

    /// Logs out and shuts down the active operator control session, if any.
    pub async fn shutdown(&self) {
        let old = self.session.lock().await.take();
        if let Some(session) = old {
            let _ = tokio::time::timeout(CONTROL_LOGOUT_TIMEOUT, session.handle.logout()).await;
            drop(session);
        }
    }

    async fn clear_session(&self) {
        let old = self.session.lock().await.take();
        if let Some(session) = old {
            drop(session);
        }
    }

    async fn ensure_session(&self) -> Result<ControlHandle, String> {
        let mut guard = self.session.lock().await;
        let (raw_token, parent_digest) = self.read_parent_key()?;

        if let Some(active) = guard.as_ref() {
            if active.parent_digest == parent_digest && active.failed.borrow().is_none() {
                return Ok(active.handle.clone());
            }
        }

        if let Some(old) = guard.take() {
            let _ = tokio::time::timeout(CONTROL_LOGOUT_TIMEOUT, old.handle.logout()).await;
            drop(old);
        }

        let token = JoinToken::parse(raw_token.as_str()).map_err(|_| {
            "delegated parent join key file does not contain a valid Latchet join key".to_owned()
        })?;
        if token.lock().is_some() {
            return Err(locked_network_error_message());
        }

        let identity = Arc::new(
            Identity::generate()
                .map_err(|e| format!("could not generate operator identity: {e}"))?,
        );
        let mut config = ControlConfig::from_token(&token, identity);
        config.ephemeral = true;
        config.requested_name = Some(operator_node_name(&self.cluster_name));
        config.hostname = format!("k8s-operator:{}", self.cluster_name);

        let (events_tx, mut events_rx) = mpsc::channel::<ControlEvent>(64);
        let handle = ControlClient::new(config).spawn(events_tx);

        let mut last_reconnect_code: Option<ErrorCode> = None;
        let connect_result = tokio::time::timeout(CONTROL_CONNECT_TIMEOUT, async {
            while let Some(event) = events_rx.recv().await {
                match event {
                    ControlEvent::Identity(_) => return Ok(()),
                    ControlEvent::State(ControlState::Failed(err)) => return Err(err),
                    ControlEvent::State(ControlState::Reconnecting { code, .. }) => {
                        last_reconnect_code = code;
                    }
                    ControlEvent::State(ControlState::Stopped) => {
                        return Err(ErrorObject::new(
                            ErrorCode::ControlUnavailable,
                            "control connection stopped before registration completed",
                        ));
                    }
                    _ => {}
                }
            }
            Err(ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "control event stream closed before registration completed",
            ))
        })
        .await;

        match connect_result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                handle.shutdown();
                return Err(format_control_connect_error(&err));
            }
            Err(_) => {
                handle.shutdown();
                let detail = match last_reconnect_code {
                    Some(code) => format!(" (last error: {})", code.as_str()),
                    None => String::new(),
                };
                return Err(format!(
                    "{PREFIX_DELEGATION_FAILED}timed out connecting to control server with delegated parent key{detail}"
                ));
            }
        }

        let (failed_tx, failed_rx) = watch::channel::<Option<ErrorObject>>(None);
        let events_task = tokio::spawn(async move {
            while let Some(event) = events_rx.recv().await {
                if let ControlEvent::State(ControlState::Failed(err)) = event {
                    let _ = failed_tx.send(Some(err));
                    break;
                }
            }
        });

        *guard = Some(DelegatedSession {
            parent_digest,
            handle: handle.clone(),
            failed: failed_rx,
            events_task,
        });
        Ok(handle)
    }
}

fn operator_node_name(cluster_name: &str) -> NodeName {
    let sanitized: String = cluster_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    let candidate = if trimmed.is_empty() {
        "k8s-operator".to_owned()
    } else {
        let mut name = format!("k8s-operator-{trimmed}");
        if name.len() > 63 {
            name.truncate(63);
            name = name.trim_end_matches('-').to_owned();
        }
        name
    };
    NodeName::parse(&candidate).unwrap_or_else(|_| {
        NodeName::parse("k8s-operator").expect("fallback operator node name is valid")
    })
}

fn format_control_connect_error(err: &ErrorObject) -> String {
    if err.code == ErrorCode::Unsupported || err.message.to_ascii_lowercase().contains("locked") {
        return locked_network_error_message();
    }
    format!(
        "{PREFIX_DELEGATION_FAILED}operator failed to register with delegated parent key ({}): {}",
        err.code.as_str(),
        err.message
    )
}

impl CredentialProvider for DelegatedControlKeyProvider {
    fn kind(&self) -> &'static str {
        "delegated-control-key"
    }

    fn scope_id(&self) -> Result<String, String> {
        let (_, digest) = self.read_parent_key()?;
        Ok(digest)
    }

    fn provision<'a>(
        &'a self,
        req: &'a ProxyIdentityRequest,
    ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
        Box::pin(async move {
            let tags = if !req.requested_tags.is_empty() {
                req.requested_tags.clone()
            } else if !self.default_tags.is_empty() {
                self.default_tags.clone()
            } else {
                return Err(format!(
                    "{PREFIX_TAG_SCOPE_DENIED}workload {}/{} did not set latchet.dev/tags and no --delegated-default-tags are configured. Set latchet.dev/tags within the operator parent key's delegable scope.",
                    req.namespace, req.service
                ));
            };

            let handle = self.ensure_session().await?;
            match handle
                .mint_child_key(tags.clone(), self.child_ttl_secs, 1)
                .await
            {
                Ok(minted) => {
                    if minted.token.trim().is_empty() {
                        return Err(format!(
                            "{PREFIX_DELEGATION_FAILED}control server returned an empty child join token"
                        ));
                    }
                    Ok(ProxyJoinSource::MintedKey {
                        token: Zeroizing::new(minted.token),
                        key_id: minted.key_id,
                        expires_at: minted.expires_at,
                        granted_tags: tags.into_iter().map(|t| t.as_str().to_owned()).collect(),
                    })
                }
                Err(err) => {
                    if matches!(
                        err.code,
                        ErrorCode::Unauthorized
                            | ErrorCode::NodeExpired
                            | ErrorCode::NodeRemoved
                            | ErrorCode::ControlUnavailable
                    ) {
                        self.clear_session().await;
                    }
                    match err.code {
                        ErrorCode::DelegationTagDenied => {
                            let tag_list: Vec<&str> = tags.iter().map(Tag::as_str).collect();
                            Err(format!(
                                "{PREFIX_TAG_SCOPE_DENIED}requested tags [{}] for {}/{} are outside the operator parent key's delegable scope. Use tags permitted by the parent key or recreate the delegable parent key.",
                                tag_list.join(", "),
                                req.namespace,
                                req.service
                            ))
                        }
                        ErrorCode::Unsupported => Err(locked_network_error_message()),
                        ErrorCode::DelegationDenied
                        | ErrorCode::DelegationTtlDenied
                        | ErrorCode::DelegationLimit => Err(format!(
                            "{PREFIX_DELEGATION_FAILED}{}",
                            err.message
                        )),
                        _ => Err(format!(
                            "{PREFIX_DELEGATION_FAILED}control server rejected mint_child_key ({}): {}",
                            err.code.as_str(),
                            err.message
                        )),
                    }
                }
            }
        })
    }

    fn revoke<'a>(
        &'a self,
        key_id: &'a str,
        previous_account: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if key_id.is_empty()
                || !key_id.starts_with('k')
                || !key_id[1..].bytes().all(|b| b.is_ascii_digit())
            {
                return Err("invalid delegated child key id".to_owned());
            }
            let handle = self.ensure_session().await?;
            match handle.revoke_child_key(key_id.to_owned()).await {
                Ok(()) => Ok(()),
                Err(err) if err.code == ErrorCode::NotFound => {
                    if previous_account {
                        tracing::debug!(
                            key_id,
                            "previous parent key's child key is no longer owned by the rotated operator session"
                        );
                    }
                    Ok(())
                }
                Err(err) if err.code == ErrorCode::Unsupported => {
                    Err(locked_network_error_message())
                }
                Err(err) => {
                    if matches!(
                        err.code,
                        ErrorCode::Unauthorized
                            | ErrorCode::NodeExpired
                            | ErrorCode::NodeRemoved
                            | ErrorCode::ControlUnavailable
                    ) {
                        self.clear_session().await;
                    }
                    Err(format!(
                        "{PREFIX_DELEGATION_FAILED}control server rejected revoke_child_key ({}): {}",
                        err.code.as_str(),
                        err.message
                    ))
                }
            }
        })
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
                node_kind: "k8s_service".to_owned(),
                mode: req.mode.as_str().to_owned(),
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
                return Err(format!("cloud API returned HTTP {status} minting join key"));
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
            mode: ProxyMode::Expose,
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
            mode: ProxyMode::LoadBalancer,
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
    fn delegated_provider_validates_ttl_default_tags_and_error_classification() {
        let dummy = PathBuf::from("/tmp/nonexistent-delegated-key");
        assert!(DelegatedControlKeyProvider::new(dummy.clone(), "prod".into(), 0, vec![]).is_err());
        assert!(DelegatedControlKeyProvider::new(
            dummy.clone(),
            "prod".into(),
            MAX_MINT_TTL_SECS + 1,
            vec![],
        )
        .is_err());
        let dup = Tag::parse("svc-web").unwrap();
        assert!(DelegatedControlKeyProvider::new(
            dummy.clone(),
            "prod".into(),
            3600,
            vec![dup.clone(), dup],
        )
        .is_err());

        let parsed =
            DelegatedControlKeyProvider::parse_default_tags(Some("svc-web, k8s-router, svc-web"))
                .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].as_str(), "svc-web");
        assert_eq!(parsed[1].as_str(), "k8s-router");

        assert_eq!(
            classify_credential_error(&format!("{PREFIX_TAG_SCOPE_DENIED}outside scope")),
            ("DelegationTagDenied", "outside scope")
        );
        let locked = locked_network_error_message();
        let (reason, msg) = classify_credential_error(&locked);
        assert_eq!(reason, "DelegationUnsupported");
        assert!(msg.contains("--join-secret"), "{msg}");
        assert_eq!(
            classify_credential_error(&format!("{PREFIX_DELEGATION_FAILED}limit reached")),
            ("DelegationFailed", "limit reached")
        );
    }

    #[tokio::test]
    async fn delegated_provider_rejects_locked_parent_token_at_startup() {
        use latchet_proto::identity::{ControlEndpoint, JoinSecret, LockMaterial, NodeId};
        use latchet_proto::lock::{Grant, GRANT_ID_LEN, SIGNATURE_LEN};

        let locked_token = JoinToken::new(
            ControlEndpoint::parse("127.0.0.1:7300").unwrap(),
            NodeId::from_bytes([7u8; 32]),
            JoinSecret::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        )
        .with_lock_material(LockMaterial {
            network_key: NodeId::from_bytes([3u8; 32]),
            grant: Grant {
                id: [1u8; GRANT_ID_LEN],
                tags: vec![],
                ephemeral: true,
                admit_until: None,
                max_members: 1,
                grant_pub: NodeId::from_bytes([4u8; 32]),
                policy_version: 1,
                name: None,
            },
            grant_signature: [2u8; SIGNATURE_LEN],
            admission_key: vec![5, 6, 7, 8],
        });
        let key_file = std::env::temp_dir().join(format!(
            "latchet-op-locked-parent-{}.txt",
            std::process::id()
        ));
        std::fs::write(&key_file, format!("{}\n", locked_token.encode())).unwrap();

        let provider =
            DelegatedControlKeyProvider::new(key_file.clone(), "prod".into(), 3600, vec![])
                .unwrap();
        let err = provider.verify_startup().await.unwrap_err();
        let (reason, msg) = classify_credential_error(&err);
        assert_eq!(reason, "DelegationUnsupported");
        assert!(msg.contains("locked networks"), "{msg}");
        assert!(msg.contains("--join-secret"), "{msg}");
        let _ = std::fs::remove_file(&key_file);
    }
}
