//! Credential providers for operator-managed proxy nodes.
//!
//! Three credential models are defined:
//!
//! 1. **Self-hosted static Secret (`StaticJoinKeyProvider`):** mounts a
//!    pre-created Kubernetes Secret in the operator namespace carrying a
//!    reusable ephemeral join key (`latchet-server admin key create --reusable
//!    --ephemeral --tags ...`).
//! 2. **Self-hosted delegated key (`SelfHostedDelegatedKeyProvider`):** reads a
//!    delegable join key from a Kubernetes Secret, persists a non-ephemeral
//!    Ed25519 parent identity Secret in `proxy_namespace`, and mints/revokes
//!    isolated per-proxy child keys over the `latchet-ctl/1` mTLS 1.3 control
//!    channel.
//! 3. **Hosted cloud (`HostedCloudTokenProvider`):** interface and HTTP JSON
//!    contract for a scoped operator API token restricted to one network and an
//!    allowed tag set, with zero policy-mutation authority.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinToken, NodeId, Tag};
use latchet_proto::limits::{MAX_MINT_TTL_SECS, MAX_MINT_USES, MAX_TAGS_PER_NODE};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::config::{ProxyMode, ServicePlan, LABEL_MANAGED_BY, LABEL_ROLE, MANAGED_BY_VALUE};
use crate::control::{ControlClientConfig, DelegatedControlClient, ParentIdentity};
use crate::k8s::K8sApi;

const CLOUD_API_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLOUD_RESPONSE_BYTES: usize = 64 * 1024;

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
// Self-hosted delegated key provider over mTLS 1.3 (ALPN `latchet-ctl/1`)
// ---------------------------------------------------------------------------

const IDENTITY_SECRET_DATA_KEY: &str = "ed25519.pkcs8";

/// Configuration for [`SelfHostedDelegatedKeyProvider`].
#[derive(Debug, Clone)]
pub struct SelfHostedDelegatedKeyConfig {
    /// Logical Kubernetes cluster name reported in the parent node name.
    pub cluster_name: String,
    /// Namespace containing both the delegable join Secret and the parent identity Secret.
    pub proxy_namespace: String,
    /// Name of the pre-created Secret holding the parent delegable join key.
    pub delegated_join_secret: String,
    /// Key inside `delegated_join_secret` holding the delegable join token.
    pub delegated_join_secret_key: String,
    /// Name of the dedicated Secret persisting the operator's Ed25519 parent keypair.
    pub identity_secret: String,
    /// Default tags requested when a Service does not set `latchet.dev/tags`.
    pub default_tags: Vec<Tag>,
    /// Requested lifetime in seconds for each minted child join key.
    pub child_key_ttl: u64,
    /// Maximum uses requested per minted child join key (default `1`).
    pub child_key_max_uses: u32,
}

impl SelfHostedDelegatedKeyConfig {
    /// Validates static delegated-provider settings before contacting Kubernetes or the server.
    pub fn validate(&self) -> Result<(), String> {
        if self.delegated_join_secret.trim().is_empty() {
            return Err("delegated join Secret name must not be empty".to_owned());
        }
        if self.delegated_join_secret_key.trim().is_empty() {
            return Err("delegated join Secret key must not be empty".to_owned());
        }
        if self.identity_secret.trim().is_empty() {
            return Err("delegated identity Secret name must not be empty".to_owned());
        }
        if self.identity_secret == self.delegated_join_secret {
            return Err(
                "delegated identity Secret must be separate from the delegable join Secret"
                    .to_owned(),
            );
        }
        if self.default_tags.len() > MAX_TAGS_PER_NODE {
            return Err(format!(
                "--default-tags may contain at most {MAX_TAGS_PER_NODE} tags"
            ));
        }
        if self.child_key_ttl == 0 || self.child_key_ttl > MAX_MINT_TTL_SECS {
            return Err(format!(
                "--child-key-ttl must be between 1 and {MAX_MINT_TTL_SECS} seconds"
            ));
        }
        if self.child_key_max_uses == 0 || self.child_key_max_uses > MAX_MINT_USES {
            return Err(format!(
                "--child-key-max-uses must be between 1 and {MAX_MINT_USES}"
            ));
        }
        Ok(())
    }
}

/// Self-hosted credential provider that mints and revokes isolated child join keys
/// directly over `latchet-ctl/1` mTLS 1.3 using a delegable parent join key.
#[derive(Clone)]
pub struct SelfHostedDelegatedKeyProvider {
    control: DelegatedControlClient,
    default_tags: Vec<Tag>,
    child_key_ttl: u64,
    child_key_max_uses: u32,
    scope_id: String,
}

impl SelfHostedDelegatedKeyProvider {
    /// Initializes the delegated provider: reads the parent delegable join Secret,
    /// loads or persists the Ed25519 parent identity Secret in `proxy_namespace`,
    /// and registers as a non-ephemeral parent node on the control server.
    pub async fn init<A: K8sApi>(
        api: &A,
        cfg: SelfHostedDelegatedKeyConfig,
    ) -> Result<Self, String> {
        cfg.validate()?;

        let join_token = read_delegable_join_token(
            api,
            &cfg.proxy_namespace,
            &cfg.delegated_join_secret,
            &cfg.delegated_join_secret_key,
        )
        .await?;

        let (identity, identity_existed) =
            load_or_create_parent_identity(api, &cfg.proxy_namespace, &cfg.identity_secret).await?;
        let parent_node_id = identity.node_id();
        info!(
            parent_node_id = %parent_node_id.short(),
            identity_secret = %cfg.identity_secret,
            persisted = identity_existed,
            "loaded operator parent identity"
        );

        let control = DelegatedControlClient::connect(ControlClientConfig {
            join_token,
            identity,
            identity_existed,
            cluster_name: cfg.cluster_name.clone(),
        })
        .await
        .map_err(|e| {
            format!(
                "could not register delegated operator parent node ({}): {}",
                e.code.as_str(),
                e.message
            )
        })?;

        let scope_id = compute_delegated_scope_id(
            control.server_key(),
            control.parent_node_id(),
            &cfg.default_tags,
            cfg.child_key_ttl,
            cfg.child_key_max_uses,
        );

        Ok(Self {
            control,
            default_tags: cfg.default_tags,
            child_key_ttl: cfg.child_key_ttl,
            child_key_max_uses: cfg.child_key_max_uses,
            scope_id,
        })
    }

    /// Returns the persisted Ed25519 `NodeId` of this operator parent node.
    pub fn parent_node_id(&self) -> NodeId {
        self.control.parent_node_id()
    }

    /// Sends a liveness `ping` on the control channel.
    pub async fn ping(&self) -> Result<(), String> {
        self.control
            .ping()
            .await
            .map_err(|e| format!("control ping failed ({}): {}", e.code.as_str(), e.message))
    }
}

impl CredentialProvider for SelfHostedDelegatedKeyProvider {
    fn kind(&self) -> &'static str {
        "self-hosted-delegated"
    }

    fn scope_id(&self) -> Result<String, String> {
        Ok(self.scope_id.clone())
    }

    fn provision<'a>(
        &'a self,
        req: &'a ProxyIdentityRequest,
    ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
        Box::pin(async move {
            let tags: Vec<Tag> = if !req.requested_tags.is_empty() {
                req.requested_tags.clone()
            } else if !self.default_tags.is_empty() {
                self.default_tags.clone()
            } else {
                return Err(format!(
                    "Service {}/{}: no tags requested and --default-tags is not set (delegation_tags_required). Set latchet.dev/tags on the Service or configure --default-tags on the operator.",
                    req.namespace, req.service
                ));
            };

            let res = self
                .control
                .mint_child_key(tags.clone(), self.child_key_ttl, self.child_key_max_uses)
                .await
                .map_err(|err| format_delegation_error(req, &err))?;

            if res.token.trim().is_empty() {
                return Err("control server returned an empty child join token".to_owned());
            }

            Ok(ProxyJoinSource::MintedKey {
                token: Zeroizing::new(res.token),
                key_id: res.key_id,
                expires_at: res.expires_at,
                granted_tags: tags.iter().map(|t| t.as_str().to_owned()).collect(),
            })
        })
    }

    fn revoke<'a>(
        &'a self,
        key_id: &'a str,
        previous_account: bool,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            match self.control.revoke_child_key(key_id.to_owned()).await {
                Ok(()) => Ok(()),
                Err(err) if err.code == ErrorCode::NotFound => {
                    if previous_account {
                        warn!(
                            key_id,
                            "child key was not found under current operator parent identity"
                        );
                    } else {
                        debug!(key_id, "child key already absent on control server");
                    }
                    Ok(())
                }
                Err(err) if err.code == ErrorCode::UnknownMethod => {
                    warn!(
                        key_id,
                        "control server does not support revoke_child_key; skipping revocation"
                    );
                    Ok(())
                }
                Err(err) => Err(format!(
                    "control server failed to revoke child key {key_id} ({}): {}",
                    err.code.as_str(),
                    err.message
                )),
            }
        })
    }
}

/// Maps a delegated-provider provisioning error string to a Kubernetes Warning Event reason.
pub fn delegation_event_reason(err: &str) -> Option<&'static str> {
    if err.contains("(delegation_tag_denied)") {
        Some("DelegationTagDenied")
    } else if err.contains("(delegation_limit)") {
        Some("DelegationLimit")
    } else if err.contains("(delegation_ttl_denied)") {
        Some("DelegationTtlDenied")
    } else if err.contains("(delegation_denied)") {
        Some("DelegationDenied")
    } else if err.contains("(unsupported)") {
        Some("DelegationUnsupported")
    } else if err.contains("(delegation_tags_required)") {
        Some("DelegationTagsRequired")
    } else {
        None
    }
}

fn format_delegation_error(req: &ProxyIdentityRequest, err: &ErrorObject) -> String {
    let ns = &req.namespace;
    let svc = &req.service;
    let code = err.code.as_str();
    match err.code {
        ErrorCode::DelegationTagDenied => format!(
            "Service {ns}/{svc}: requested tags are outside the operator's delegation scope ({code}): {}. Request tags allowed by the delegable join key.",
            err.message
        ),
        ErrorCode::DelegationLimit => format!(
            "Service {ns}/{svc}: operator reached its delegated child limit ({code}): {}. Remove unused Services or raise --delegable-max-children.",
            err.message
        ),
        ErrorCode::DelegationTtlDenied => format!(
            "Service {ns}/{svc}: requested child key TTL exceeds the operator's delegation scope ({code}): {}. Lower --child-key-ttl or raise --delegable-max-ttl.",
            err.message
        ),
        ErrorCode::DelegationDenied => format!(
            "Service {ns}/{svc}: operator parent key cannot delegate ({code}): {}. Provision a delegable join key on latchet-server.",
            err.message
        ),
        ErrorCode::Unsupported => format!(
            "Service {ns}/{svc}: delegated key minting is not supported on this network ({code}): {}. Locked networks require static join keys.",
            err.message
        ),
        _ => format!(
            "Service {ns}/{svc}: failed to mint child join key ({code}): {}",
            err.message
        ),
    }
}

fn compute_delegated_scope_id(
    server_key: NodeId,
    parent_node_id: NodeId,
    default_tags: &[Tag],
    child_key_ttl: u64,
    child_key_max_uses: u32,
) -> String {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"self-hosted-delegated\0");
    digest.update(server_key.as_bytes());
    digest.update(parent_node_id.as_bytes());
    for tag in default_tags {
        digest.update(tag.as_str().as_bytes());
        digest.update(b"\0");
    }
    digest.update(&child_key_ttl.to_be_bytes());
    digest.update(&child_key_max_uses.to_be_bytes());
    hex::encode(digest.finish())
}

async fn read_delegable_join_token<A: K8sApi>(
    api: &A,
    namespace: &str,
    secret_name: &str,
    secret_key: &str,
) -> Result<JoinToken, String> {
    let path = format!("/api/v1/namespaces/{namespace}/secrets/{secret_name}");
    let resp = api.request("GET", &path, None, None).await?;
    if resp.status != 200 {
        return Err(format!(
            "could not read delegable join Secret {namespace}/{secret_name} (HTTP {})",
            resp.status
        ));
    }
    let encoded = resp.body["data"][secret_key].as_str().ok_or_else(|| {
        format!("delegable join Secret {namespace}/{secret_name} is missing key `{secret_key}`")
    })?;
    let decoded = Zeroizing::new(BASE64.decode(encoded.trim()).map_err(|_| {
        format!(
            "delegable join Secret {namespace}/{secret_name} key `{secret_key}` is not valid base64"
        )
    })?);
    let raw = Zeroizing::new(String::from_utf8(decoded.to_vec()).map_err(|_| {
        format!(
            "delegable join Secret {namespace}/{secret_name} key `{secret_key}` is not valid UTF-8"
        )
    })?);
    JoinToken::parse(raw.as_str()).map_err(|e| {
        format!(
            "delegable join Secret {namespace}/{secret_name} key `{secret_key}` is not a valid Latchet join key: {e}"
        )
    })
}

async fn load_or_create_parent_identity<A: K8sApi>(
    api: &A,
    namespace: &str,
    secret_name: &str,
) -> Result<(ParentIdentity, bool), String> {
    let item_path = format!("/api/v1/namespaces/{namespace}/secrets/{secret_name}");
    let existing = api.request("GET", &item_path, None, None).await?;
    if existing.status == 200 {
        let identity = decode_parent_identity_secret(&existing.body, namespace, secret_name)?;
        return Ok((identity, true));
    }
    if existing.status != 404 {
        return Err(format!(
            "could not read operator identity Secret {namespace}/{secret_name} (HTTP {})",
            existing.status
        ));
    }

    let generated = ParentIdentity::generate()?;
    let encoded_key = Zeroizing::new(BASE64.encode(generated.pkcs8_der()));
    // Explicitly omit `latchet.dev/proxy` so orphan proxy GC never deletes the parent identity Secret.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": secret_name,
            "namespace": namespace,
            "labels": {
                LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                LABEL_ROLE: "operator-identity",
            },
        },
        "data": {
            IDENTITY_SECRET_DATA_KEY: encoded_key.as_str(),
        },
    });
    let collection_path = format!("/api/v1/namespaces/{namespace}/secrets");
    let created = api
        .request(
            "POST",
            &collection_path,
            Some("application/json"),
            Some(&secret),
        )
        .await?;
    if (200..300).contains(&created.status) {
        return Ok((generated, false));
    }
    if created.status == 409 {
        let raced = api.request("GET", &item_path, None, None).await?;
        if raced.status == 200 {
            let identity = decode_parent_identity_secret(&raced.body, namespace, secret_name)?;
            return Ok((identity, true));
        }
    }
    Err(format!(
        "could not persist operator identity Secret {namespace}/{secret_name} (HTTP {})",
        created.status
    ))
}

fn decode_parent_identity_secret(
    body: &Value,
    namespace: &str,
    secret_name: &str,
) -> Result<ParentIdentity, String> {
    let encoded = body["data"][IDENTITY_SECRET_DATA_KEY]
        .as_str()
        .ok_or_else(|| {
            format!(
                "operator identity Secret {namespace}/{secret_name} is missing key `{IDENTITY_SECRET_DATA_KEY}`"
            )
        })?;
    let pkcs8 = Zeroizing::new(BASE64.decode(encoded.trim()).map_err(|_| {
        format!(
            "operator identity Secret {namespace}/{secret_name} key `{IDENTITY_SECRET_DATA_KEY}` is not valid base64"
        )
    })?);
    ParentIdentity::from_pkcs8(pkcs8)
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
    fn delegated_config_validation_and_event_reason_mapping() {
        let base = SelfHostedDelegatedKeyConfig {
            cluster_name: "prod".to_owned(),
            proxy_namespace: "latchet-system".to_owned(),
            delegated_join_secret: "latchet-delegable-join".to_owned(),
            delegated_join_secret_key: "LATCHET_JOIN".to_owned(),
            identity_secret: "latchet-operator-identity".to_owned(),
            default_tags: vec![Tag::parse("k8s-svc").unwrap()],
            child_key_ttl: 3600,
            child_key_max_uses: 1,
        };
        assert!(base.validate().is_ok());

        let mut same_secret = base.clone();
        same_secret.identity_secret = base.delegated_join_secret.clone();
        assert!(same_secret.validate().is_err());

        let mut zero_ttl = base.clone();
        zero_ttl.child_key_ttl = 0;
        assert!(zero_ttl.validate().is_err());

        let mut zero_uses = base.clone();
        zero_uses.child_key_max_uses = 0;
        assert!(zero_uses.validate().is_err());

        assert_eq!(
            delegation_event_reason("failed (delegation_tag_denied): denied"),
            Some("DelegationTagDenied")
        );
        assert_eq!(
            delegation_event_reason("failed (delegation_limit): full"),
            Some("DelegationLimit")
        );
        assert_eq!(
            delegation_event_reason("failed (delegation_ttl_denied): too long"),
            Some("DelegationTtlDenied")
        );
        assert_eq!(
            delegation_event_reason("failed (delegation_denied): no scope"),
            Some("DelegationDenied")
        );
        assert_eq!(
            delegation_event_reason("failed (unsupported): locked"),
            Some("DelegationUnsupported")
        );
        assert_eq!(
            delegation_event_reason("failed (delegation_tags_required): empty"),
            Some("DelegationTagsRequired")
        );
        assert_eq!(delegation_event_reason("network timeout"), None);
    }
}
