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

use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use latchet_proto::identity::Tag;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::config::{ProxyMode, ServicePlan};
use crate::k8s::K8sApi;

const CLOUD_API_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLOUD_RESPONSE_BYTES: usize = 64 * 1024;

/// Default renewal lead time (5 minutes) when a Secret only records expiry.
pub const FALLBACK_RENEW_LEAD_SECS: u64 = 300;

/// Delay before another try when a stored key stays in use after a failed call.
const RETRY_SECS: u64 = 30;

const MAX_TRACKED_REVOKED_KEYS: usize = 1024;
static REVOKED_KEYS: OnceLock<Mutex<VecDeque<(String, String)>>> = OnceLock::new();

fn record_revoked_key(secret_path: &str, key_id: &str) {
    let tracked = REVOKED_KEYS.get_or_init(|| Mutex::new(VecDeque::new()));
    let mut guard = tracked.lock().unwrap_or_else(|e| e.into_inner());
    if guard
        .iter()
        .any(|(path, existing)| path == secret_path && existing == key_id)
    {
        return;
    }
    if guard.len() >= MAX_TRACKED_REVOKED_KEYS {
        guard.pop_front();
    }
    guard.push_back((secret_path.to_owned(), key_id.to_owned()));
}

fn is_recently_revoked(secret_path: &str, key_id: &str) -> bool {
    REVOKED_KEYS.get().is_some_and(|tracked| {
        tracked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(path, existing)| path == secret_path && existing == key_id)
    })
}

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

/// Target Secret metadata and behavior for [`ensure_join_secret`].
pub struct JoinSecretTarget<'a> {
    /// Kubernetes namespace storing the join Secret.
    pub namespace: &'a str,
    /// Kubernetes Secret name.
    pub secret_name: &'a str,
    /// Labels applied to the minted Secret.
    pub labels: Value,
    /// Serialized scope string used to detect issuer, workload, or tag changes.
    pub scope: &'a str,
    /// Optional validator for the existing base64-encoded `LATCHET_JOIN` value.
    pub validate_encoded_token: Option<fn(&str) -> bool>,
    /// Optional Server-Side Apply field manager used if collection `POST` returns
    /// HTTP 403 (for example under `resourceNames`-scoped RBAC).
    pub ssa_field_manager: Option<&'a str>,
    /// Optional fallback Kubernetes object path (such as a Connector Deployment)
    /// queried only when the Secret is missing (HTTP 404) so a hand-deleted
    /// Secret still revokes its superseded cloud key immediately.
    pub fallback_previous_path: Option<&'a str>,
}

/// Result of [`ensure_join_secret`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsuredJoinSecret {
    /// Static join-key mode: mount an existing pre-created Secret.
    Shared {
        /// Secret name in the proxy namespace.
        secret_name: String,
        /// Key inside the Secret holding the join token.
        key: String,
    },
    /// Hosted Cloud mode: a minted Secret was reused or freshly written.
    Minted {
        /// Secret name in the target namespace.
        secret_name: String,
        /// Key inside the Secret holding the join token (`LATCHET_JOIN`).
        key: String,
        /// Cloud join key ID currently stored in the Secret, if any.
        key_id: Option<String>,
        /// Issuer scope identifier recorded on the Secret.
        issuer: String,
        /// Unix timestamp when this key should be renewed.
        renew_at: Option<u64>,
        /// Why a renewal or revocation has to be retried. The stored key is
        /// still good to use.
        error: Option<String>,
    },
}

/// Ensures a workload's join-key Secret exists and is up to date.
///
/// Shared across Service proxies, Connectors, and Pod sidecars so all three use
/// the same renewal rule, read-back verification before revoking a freshly
/// minted key on Secret write failure, and superseded-key revocation.
pub async fn ensure_join_secret(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    req: &ProxyIdentityRequest,
    target: JoinSecretTarget<'_>,
) -> Result<EnsuredJoinSecret, String> {
    if creds.kind() == "static-join-secret" {
        return match creds.provision(req).await? {
            ProxyJoinSource::SharedSecret { secret_name, key } => {
                Ok(EnsuredJoinSecret::Shared { secret_name, key })
            }
            ProxyJoinSource::MintedKey { .. } => {
                Err("static credential provider unexpectedly returned a minted key".to_owned())
            }
        };
    }

    let issuer = creds.scope_id()?;
    let collection_path = format!("/api/v1/namespaces/{}/secrets", target.namespace);
    let secret_path = format!("{collection_path}/{}", target.secret_name);
    let mut previous = None;
    let mut existed = false;
    // The stored key, while it can keep a workload running.
    let mut stored = None;
    let carry_on = |key_id: Option<String>, error: String| -> Result<_, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        Ok(EnsuredJoinSecret::Minted {
            secret_name: target.secret_name.to_owned(),
            key: "LATCHET_JOIN".to_owned(),
            key_id,
            issuer: issuer.clone(),
            renew_at: Some(now + RETRY_SECS),
            error: Some(error),
        })
    };

    let existing = api.request("GET", &secret_path, None, None).await?;
    if existing.status == 200 {
        existed = true;
        let annotations = &existing.body["metadata"]["annotations"];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let stored_key_id = annotations["latchet.dev/cloud-key-id"].as_str();
        let key_revoked = stored_key_id.is_some_and(|id| is_recently_revoked(&secret_path, id));
        let token_valid = existing.body["data"]["LATCHET_JOIN"]
            .as_str()
            .filter(|raw| !raw.trim().is_empty())
            .is_some_and(|raw| match target.validate_encoded_token {
                Some(check) => check(raw),
                None => STANDARD
                    .decode(raw)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .is_some_and(|s| !s.trim().is_empty()),
            });
        let expiry = annotations["latchet.dev/join-expiry"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok());
        let usable = !key_revoked
            && token_valid
            && expiry.is_some_and(|e| e > now)
            && annotations["latchet.dev/join-scope"].as_str() == Some(target.scope);
        if usable {
            stored = Some(stored_key_id.map(str::to_owned));
        }
        // A new Secret has room for one superseded key, so nothing is minted
        // while an older one still waits for revocation.
        if let Err(err) = revoke_previous_secret_key(api, creds, &secret_path, annotations).await {
            return match stored {
                Some(key_id) => carry_on(key_id, err),
                None => Err(err),
            };
        }
        let renew_at = secret_renew_at(annotations);
        if usable && renew_at.is_some_and(|r| now < r) {
            return Ok(EnsuredJoinSecret::Minted {
                secret_name: target.secret_name.to_owned(),
                key: "LATCHET_JOIN".to_owned(),
                key_id: stored_key_id.map(str::to_owned),
                issuer,
                renew_at,
                error: None,
            });
        }
        if !key_revoked {
            previous =
                stored_key_id.map(|id| (id.to_owned(), annotations["latchet.dev/issuer"].clone()));
        }
    } else if existing.status == 404 {
        if let Some(fallback_path) = target.fallback_previous_path {
            let fallback = api.request("GET", fallback_path, None, None).await?;
            match fallback.status {
                200 => {
                    let annotations = &fallback.body["metadata"]["annotations"];
                    previous = annotations["latchet.dev/cloud-key-id"]
                        .as_str()
                        .filter(|id| !is_recently_revoked(&secret_path, id))
                        .map(|id| (id.to_owned(), annotations["latchet.dev/issuer"].clone()));
                }
                404 => {}
                // It may name a key that still works and blocks the new one.
                status => return Err(format!("GET {fallback_path} returned HTTP {status}")),
            }
        }
    } else {
        return Err(format!(
            "GET {secret_path} returned HTTP {}",
            existing.status
        ));
    }

    let source = match creds.provision(req).await {
        Ok(source) => source,
        Err(err) => {
            return match stored {
                Some(key_id) => carry_on(key_id, err),
                None => Err(err),
            }
        }
    };
    match source {
        ProxyJoinSource::SharedSecret { secret_name, key } => {
            Ok(EnsuredJoinSecret::Shared { secret_name, key })
        }
        ProxyJoinSource::MintedKey {
            token,
            key_id,
            expires_at,
            ..
        } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            let renew_at = expires_at.map(|exp| renewal_deadline(now, exp));
            let mut annotations = serde_json::Map::new();
            if let Some(id) = key_id.as_deref() {
                annotations.insert("latchet.dev/cloud-key-id".to_owned(), json!(id));
            }
            annotations.insert("latchet.dev/issuer".to_owned(), json!(issuer));
            if let Some((old, old_issuer)) = previous {
                annotations.insert("latchet.dev/previous-key-id".to_owned(), json!(old));
                annotations.insert("latchet.dev/previous-issuer".to_owned(), old_issuer);
            }
            annotations.insert("latchet.dev/join-scope".to_owned(), json!(target.scope));
            annotations.insert(
                "latchet.dev/join-expiry".to_owned(),
                json!(expires_at.unwrap_or(u64::MAX).to_string()),
            );
            if let Some(deadline) = renew_at {
                annotations.insert(
                    "latchet.dev/join-renew-at".to_owned(),
                    json!(deadline.to_string()),
                );
            }
            let secret = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "type": "Opaque",
                "metadata": {
                    "name": target.secret_name,
                    "namespace": target.namespace,
                    "labels": target.labels,
                    "annotations": annotations,
                },
                "data": {
                    "LATCHET_JOIN": STANDARD.encode(token.as_bytes()),
                }
            });
            if let Err(err) = write_join_secret(
                api,
                &collection_path,
                &secret_path,
                &secret,
                existed,
                target.ssa_field_manager,
            )
            .await
            {
                if let Some(id) = key_id.as_deref() {
                    revoke_if_unwritten(api, creds, &secret_path, id).await;
                }
                return Err(err);
            }
            // A replacement token may own the old key. Mint and write first so the
            // control plane can transfer the existing replica name before revocation.
            if let Err(err) = revoke_previous_secret_key(
                api,
                creds,
                &secret_path,
                &secret["metadata"]["annotations"],
            )
            .await
            {
                return carry_on(key_id, err);
            }
            Ok(EnsuredJoinSecret::Minted {
                secret_name: target.secret_name.to_owned(),
                key: "LATCHET_JOIN".to_owned(),
                key_id,
                issuer,
                renew_at,
                error: None,
            })
        }
    }
}

/// Reads the Secret back after a failed write and revokes `minted_key_id` only
/// when the read succeeds and proves the new key was not stored.
///
/// A write whose HTTP reply was lost is still stored in Kubernetes; revoking it
/// unconditionally would leave a revoked key in the Secret until the next
/// renewal deadline. One that arrives after the read-back is replaced on the
/// next pass, because the key is remembered as revoked.
async fn revoke_if_unwritten(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    secret_path: &str,
    minted_key_id: &str,
) {
    match api.request("GET", secret_path, None, None).await {
        Ok(resp) if resp.status == 200 => {
            let stored_id =
                resp.body["metadata"]["annotations"]["latchet.dev/cloud-key-id"].as_str();
            if stored_id == Some(minted_key_id) {
                tracing::warn!(
                    key_id = minted_key_id,
                    path = secret_path,
                    "Secret write reported failure, but read-back shows the new key is stored; keeping it active"
                );
                return;
            }
            record_revoked_key(secret_path, minted_key_id);
            if let Err(revoke_err) = creds.revoke(minted_key_id, false).await {
                tracing::warn!(
                    key_id = minted_key_id,
                    error = %revoke_err,
                    "failed to revoke freshly minted key after confirmed Secret write failure"
                );
            }
        }
        Ok(resp) if resp.status == 404 => {
            record_revoked_key(secret_path, minted_key_id);
            if let Err(revoke_err) = creds.revoke(minted_key_id, false).await {
                tracing::warn!(
                    key_id = minted_key_id,
                    error = %revoke_err,
                    "failed to revoke freshly minted key after Secret create failure"
                );
            }
        }
        Ok(resp) => {
            tracing::warn!(
                key_id = minted_key_id,
                path = secret_path,
                status = resp.status,
                "could not verify Secret after write failure; skipping revocation to avoid revoking a stored key"
            );
        }
        Err(read_err) => {
            tracing::warn!(
                key_id = minted_key_id,
                path = secret_path,
                error = %read_err,
                "could not read back Secret after write failure; skipping revocation to avoid revoking a stored key"
            );
        }
    }
}

async fn write_join_secret(
    api: &impl K8sApi,
    collection_path: &str,
    item_path: &str,
    body: &Value,
    existed: bool,
    ssa_field_manager: Option<&str>,
) -> Result<(), String> {
    if !existed {
        let resp = api
            .request(
                "POST",
                collection_path,
                Some("application/json"),
                Some(body),
            )
            .await?;
        if (200..300).contains(&resp.status) {
            return Ok(());
        }
        if resp.status == 403 {
            if let Some(manager) = ssa_field_manager {
                // RBAC scoped by resourceNames may reject collection POST while
                // permitting named Server-Side Apply PATCH.
                let ssa = format!("{item_path}?fieldManager={manager}");
                let resp = api
                    .request(
                        "PATCH",
                        &ssa,
                        Some("application/apply-patch+yaml"),
                        Some(body),
                    )
                    .await?;
                if (200..300).contains(&resp.status) {
                    return Ok(());
                }
                return Err(format!("PATCH {ssa} returned HTTP {}", resp.status));
            }
        }
        if resp.status != 409 {
            return Err(format!(
                "POST {collection_path} returned HTTP {}",
                resp.status
            ));
        }
    }
    // A merge patch keeps what it does not name: remove the values that belong
    // to the key being replaced.
    let mut patch = body.clone();
    if let Some(annotations) = patch["metadata"]["annotations"].as_object_mut() {
        for name in ["latchet.dev/cloud-key-id", "latchet.dev/join-renew-at"] {
            annotations.entry(name).or_insert(Value::Null);
        }
    }
    let resp = api
        .request(
            "PATCH",
            item_path,
            Some("application/merge-patch+json"),
            Some(&patch),
        )
        .await?;
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(format!("PATCH {item_path} returned HTTP {}", resp.status))
    }
}

/// Revokes a superseded cloud key recorded in `latchet.dev/previous-key-id` and
/// clears the pending annotations once revocation succeeds.
pub async fn revoke_previous_secret_key(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    path: &str,
    annotations: &Value,
) -> Result<(), String> {
    let Some(id) = annotations["latchet.dev/previous-key-id"].as_str() else {
        return Ok(());
    };
    let issuer = creds.scope_id()?;
    creds
        .revoke(
            id,
            annotations["latchet.dev/previous-issuer"].as_str() != Some(issuer.as_str()),
        )
        .await?;
    record_revoked_key(path, id);
    let patch = json!({"metadata":{"annotations":{"latchet.dev/previous-key-id":null,"latchet.dev/previous-issuer":null}}});
    let resp = api
        .request(
            "PATCH",
            path,
            Some("application/merge-patch+json"),
            Some(&patch),
        )
        .await?;
    if (200..300).contains(&resp.status) || resp.status == 404 {
        Ok(())
    } else {
        Err(format!("PATCH {path} returned HTTP {}", resp.status))
    }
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
            br#"{"error":{"code":"operator_scope","message":"The operator token does not allow Connector `cluster-router`.","hint":"Rotate the operator token in the panel or API with operator_connectors including `cluster-router`."}}"#,
        );
        assert!(err.contains("HTTP 403"));
        assert!(err.contains("operator_scope"));
        assert!(err.contains("operator_connectors"));
    }

    #[derive(Clone, Copy)]
    enum WriteFailureMode {
        None,
        /// Write fails without modifying the stored Secret.
        Reject,
        /// Write is stored in Kubernetes, but the reply is lost / reported as failed.
        StoreThenFail,
        /// Write fails AND the subsequent read-back GET also fails.
        RejectAndFailRead,
        /// Write returns a transport timeout and lands in Kubernetes right AFTER
        /// the subsequent read-back GET completes.
        StoreAfterReadBack,
    }

    struct SecretTestK8s {
        secrets: std::sync::Mutex<std::collections::BTreeMap<String, Value>>,
        mode: std::sync::Mutex<WriteFailureMode>,
        fail_next_get: std::sync::Mutex<bool>,
        delayed_write: std::sync::Mutex<Option<(String, Value)>>,
    }

    impl SecretTestK8s {
        fn new() -> Self {
            Self {
                secrets: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                mode: std::sync::Mutex::new(WriteFailureMode::None),
                fail_next_get: std::sync::Mutex::new(false),
                delayed_write: std::sync::Mutex::new(None),
            }
        }
    }

    fn merge_test_json(target: &mut Value, patch: &Value) {
        match (target, patch) {
            (Value::Object(t), Value::Object(p)) => {
                for (k, v) in p {
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        merge_test_json(t.entry(k.clone()).or_insert(Value::Null), v);
                    }
                }
            }
            (t, p) => *t = p.clone(),
        }
    }

    impl K8sApi for SecretTestK8s {
        fn request<'a>(
            &'a self,
            method: &'a str,
            path: &'a str,
            _content_type: Option<&'a str>,
            body: Option<&'a Value>,
        ) -> BoxFuture<'a, Result<crate::k8s::ApiResponse, String>> {
            Box::pin(async move {
                let base = path.split('?').next().unwrap_or(path);
                let mut secrets = self.secrets.lock().unwrap();
                match method {
                    "GET" => {
                        let mut fail_get = self.fail_next_get.lock().unwrap();
                        if *fail_get {
                            *fail_get = false;
                            return Ok(crate::k8s::ApiResponse {
                                status: 500,
                                body: json!({}),
                            });
                        }
                        let resp = match secrets.get(base) {
                            Some(v) => crate::k8s::ApiResponse {
                                status: 200,
                                body: v.clone(),
                            },
                            None => crate::k8s::ApiResponse {
                                status: 404,
                                body: json!({}),
                            },
                        };
                        // Simulate a delayed write arriving right after read-back.
                        if let Some((target_path, patch)) =
                            self.delayed_write.lock().unwrap().take()
                        {
                            let entry = secrets
                                .entry(target_path)
                                .or_insert_with(|| json!({"metadata":{"annotations":{}}}));
                            merge_test_json(entry, &patch);
                        }
                        Ok(resp)
                    }
                    "POST" => {
                        let mode = *self.mode.lock().unwrap();
                        if matches!(
                            mode,
                            WriteFailureMode::Reject | WriteFailureMode::RejectAndFailRead
                        ) {
                            if matches!(mode, WriteFailureMode::RejectAndFailRead) {
                                *self.fail_next_get.lock().unwrap() = true;
                            }
                            return Ok(crate::k8s::ApiResponse {
                                status: 500,
                                body: json!({}),
                            });
                        }
                        let obj = body.unwrap().clone();
                        let name = obj["metadata"]["name"].as_str().unwrap();
                        secrets.insert(format!("{base}/{name}"), obj);
                        if matches!(mode, WriteFailureMode::StoreThenFail) {
                            return Err("connection reset while reading POST reply".to_owned());
                        }
                        Ok(crate::k8s::ApiResponse {
                            status: 201,
                            body: json!({}),
                        })
                    }
                    "PATCH" => {
                        let mode = *self.mode.lock().unwrap();
                        if matches!(
                            mode,
                            WriteFailureMode::Reject | WriteFailureMode::RejectAndFailRead
                        ) {
                            if matches!(mode, WriteFailureMode::RejectAndFailRead) {
                                *self.fail_next_get.lock().unwrap() = true;
                            }
                            return Ok(crate::k8s::ApiResponse {
                                status: 500,
                                body: json!({}),
                            });
                        }
                        let patch = body.unwrap();
                        if matches!(mode, WriteFailureMode::StoreAfterReadBack) {
                            *self.delayed_write.lock().unwrap() =
                                Some((base.to_owned(), patch.clone()));
                            return Err("timed out waiting for PATCH reply".to_owned());
                        }
                        let entry = secrets
                            .entry(base.to_owned())
                            .or_insert_with(|| json!({"metadata":{"annotations":{}}}));
                        merge_test_json(entry, patch);
                        if matches!(mode, WriteFailureMode::StoreThenFail) {
                            return Err("connection reset while reading PATCH reply".to_owned());
                        }
                        Ok(crate::k8s::ApiResponse {
                            status: 200,
                            body: entry.clone(),
                        })
                    }
                    _ => Ok(crate::k8s::ApiResponse {
                        status: 405,
                        body: json!({}),
                    }),
                }
            })
        }
    }

    struct SecretTestCreds {
        prefix: &'static str,
        next_expiry: std::sync::Mutex<u64>,
        minted: std::sync::Mutex<Vec<String>>,
        revoked: std::sync::Mutex<Vec<String>>,
    }

    impl CredentialProvider for SecretTestCreds {
        fn kind(&self) -> &'static str {
            "hosted-cloud-scoped-token"
        }

        fn scope_id(&self) -> Result<String, String> {
            Ok("issuer-1".to_owned())
        }

        fn provision<'a>(
            &'a self,
            _req: &'a ProxyIdentityRequest,
        ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
            Box::pin(async move {
                let mut minted = self.minted.lock().unwrap();
                let idx = minted.len() + 1;
                let key_id = format!("{}-{idx}", self.prefix);
                minted.push(key_id.clone());
                let exp = *self.next_expiry.lock().unwrap();
                Ok(ProxyJoinSource::MintedKey {
                    token: Zeroizing::new(format!("latchet1_token_{idx}")),
                    key_id: Some(key_id),
                    expires_at: Some(exp),
                    granted_tags: vec![],
                })
            })
        }

        fn revoke<'a>(
            &'a self,
            key_id: &'a str,
            _previous_account: bool,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                self.revoked.lock().unwrap().push(key_id.to_owned());
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn ensure_join_secret_keeps_key_when_failed_write_was_stored() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let api = SecretTestK8s::new();
        let creds = SecretTestCreds {
            prefix: "jk",
            next_expiry: std::sync::Mutex::new(now + 3600),
            minted: std::sync::Mutex::new(vec![]),
            revoked: std::sync::Mutex::new(vec![]),
        };
        let req = ProxyIdentityRequest::for_sidecar("prod", "apps", vec![]);
        let secret_path = "/api/v1/namespaces/apps/secrets/latchet-sidecar-join";
        let target = || JoinSecretTarget {
            namespace: "apps",
            secret_name: "latchet-sidecar-join",
            labels: json!({"app.kubernetes.io/managed-by": "latchet-operator"}),
            scope: "scope-v1",
            validate_encoded_token: None,
            ssa_field_manager: Some("latchet-sidecar"),
            fallback_previous_path: None,
        };

        // Initial write succeeds: mints jk-1.
        ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap();
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-1"]);
        assert!(creds.revoked.lock().unwrap().is_empty());

        // Trigger renewal with a write that IS stored in Kubernetes, but whose
        // reply is lost. Read-back sees jk-2 stored, so jk-2 must NOT be revoked.
        api.secrets.lock().unwrap().get_mut(secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        *api.mode.lock().unwrap() = WriteFailureMode::StoreThenFail;
        let err = ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap_err();
        assert!(err.contains("connection reset"));
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-1", "jk-2"]);
        assert!(
            creds.revoked.lock().unwrap().is_empty(),
            "stored key jk-2 must not be revoked when write reply is lost"
        );

        // Next pass sees jk-2 stored with matching scope and future renewal date:
        // it revokes superseded jk-1 and reuses jk-2 without minting a third key.
        *api.mode.lock().unwrap() = WriteFailureMode::None;
        ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap();
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-1", "jk-2"]);
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-1"]);

        // Trigger another renewal where the write genuinely fails (Secret still
        // holds jk-2): read-back confirms a different key ID, so jk-3 IS revoked.
        api.secrets.lock().unwrap().get_mut(secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        *api.mode.lock().unwrap() = WriteFailureMode::Reject;
        assert!(ensure_join_secret(&api, &creds, &req, target())
            .await
            .is_err());
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-1", "jk-2", "jk-3"]
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-1", "jk-3"]);

        // If the write fails AND the read-back GET also fails, do not revoke jk-4.
        *api.mode.lock().unwrap() = WriteFailureMode::RejectAndFailRead;
        assert!(ensure_join_secret(&api, &creds, &req, target())
            .await
            .is_err());
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-1", "jk-2", "jk-3", "jk-4"]
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-1", "jk-3"]);
    }

    #[tokio::test]
    async fn ensure_join_secret_repairs_empty_token_and_late_write_after_readback() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let api = SecretTestK8s::new();
        let creds = SecretTestCreds {
            prefix: "jk-repair",
            next_expiry: std::sync::Mutex::new(now + 3600),
            minted: std::sync::Mutex::new(vec![]),
            revoked: std::sync::Mutex::new(vec![]),
        };
        let req = ProxyIdentityRequest::for_connector(
            "prod",
            "latchet-system",
            "cluster-router",
            "550e8400-e29b-41d4-a716-446655440000",
        );
        let secret_path = "/api/v1/namespaces/latchet-system/secrets/router-1-join";
        let target = || JoinSecretTarget {
            namespace: "latchet-system",
            secret_name: "router-1-join",
            labels: json!({"app.kubernetes.io/managed-by": "latchet-operator"}),
            scope: "scope-repair",
            validate_encoded_token: None,
            ssa_field_manager: None,
            fallback_previous_path: None,
        };

        // Initial mint stores jk-repair-1.
        ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap();
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-repair-1"]);

        // 1. Hand-emptying LATCHET_JOIN must mint a fresh key instead of leaving it empty.
        api.secrets.lock().unwrap().get_mut(secret_path).unwrap()["data"]["LATCHET_JOIN"] =
            json!("");
        ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap();
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-repair-1", "jk-repair-2"]
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-repair-1"]);
        assert!(
            !api.secrets.lock().unwrap()[secret_path]["data"]["LATCHET_JOIN"]
                .as_str()
                .unwrap()
                .is_empty(),
            "LATCHET_JOIN must be repopulated after being emptied by hand"
        );

        // 2. A delayed write that arrives AFTER the read-back must not leave a revoked
        // key in the Secret: the next pass detects it was revoked and replaces it.
        api.secrets.lock().unwrap().get_mut(secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        *api.mode.lock().unwrap() = WriteFailureMode::StoreAfterReadBack;
        let err = ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap_err();
        assert!(err.contains("timed out"));
        // Read-back saw jk-repair-2, so jk-repair-3 was revoked, and then the
        // delayed PATCH landed with jk-repair-3 in the Secret.
        assert_eq!(
            creds.revoked.lock().unwrap().as_slice(),
            &["jk-repair-1", "jk-repair-3"]
        );
        assert_eq!(
            api.secrets.lock().unwrap()[secret_path]["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("jk-repair-3")
        );

        // Next pass must NOT reuse the revoked jk-repair-3: it mints jk-repair-4
        // and overwrites the Secret so no revoked key remains stored.
        *api.mode.lock().unwrap() = WriteFailureMode::None;
        ensure_join_secret(&api, &creds, &req, target())
            .await
            .unwrap();
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-repair-1", "jk-repair-2", "jk-repair-3", "jk-repair-4"]
        );
        assert_eq!(
            api.secrets.lock().unwrap()[secret_path]["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("jk-repair-4")
        );
        assert!(
            creds
                .revoked
                .lock()
                .unwrap()
                .contains(&"jk-repair-2".to_owned()),
            "superseded jk-repair-2 should also be revoked"
        );
    }

    /// A cloud API whose calls can be made to fail.
    #[derive(Default)]
    struct Outage {
        /// Its own in each test: revoked keys are remembered by Secret path for
        /// the whole process.
        namespace: &'static str,
        mint_down: std::sync::atomic::AtomicBool,
        revoke_down: std::sync::atomic::AtomicBool,
        no_expiry: std::sync::atomic::AtomicBool,
        minted: std::sync::atomic::AtomicUsize,
        revoked: std::sync::Mutex<Vec<String>>,
    }

    impl CredentialProvider for Outage {
        fn kind(&self) -> &'static str {
            "hosted-cloud-scoped-token"
        }

        fn provision<'a>(
            &'a self,
            _req: &'a ProxyIdentityRequest,
        ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
            Box::pin(async move {
                use std::sync::atomic::Ordering::Relaxed;
                if self.mint_down.load(Relaxed) {
                    return Err("cloud API connect failed".to_owned());
                }
                let n = self.minted.fetch_add(1, Relaxed) + 1;
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                Ok(ProxyJoinSource::MintedKey {
                    token: Zeroizing::new(format!("latchet1_token_{n}")),
                    key_id: Some(format!("outage-{n}")),
                    expires_at: (!self.no_expiry.load(Relaxed)).then(|| now.as_secs() + 3600),
                    granted_tags: vec![],
                })
            })
        }

        fn revoke<'a>(&'a self, key_id: &'a str, _: bool) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                if self.revoke_down.load(std::sync::atomic::Ordering::Relaxed) {
                    return Err("cloud API connect failed".to_owned());
                }
                self.revoked.lock().unwrap().push(key_id.to_owned());
                Ok(())
            })
        }
    }

    async fn ensure(
        api: &SecretTestK8s,
        creds: &Outage,
        scope: &str,
    ) -> Result<EnsuredJoinSecret, String> {
        let req = ProxyIdentityRequest::for_sidecar("prod", "outage", vec![]);
        let target = JoinSecretTarget {
            namespace: creds.namespace,
            secret_name: "join",
            labels: json!({}),
            scope,
            validate_encoded_token: None,
            ssa_field_manager: None,
            fallback_previous_path: None,
        };
        ensure_join_secret(api, creds, &req, target).await
    }

    fn set_annotation(api: &SecretTestK8s, name: &str, value: &str) {
        let mut secrets = api.secrets.lock().unwrap();
        secrets.values_mut().next().unwrap()["metadata"]["annotations"][name] = json!(value);
    }

    #[tokio::test]
    async fn a_cloud_outage_keeps_the_stored_key_in_use_until_it_expires() {
        use std::sync::atomic::Ordering::Relaxed;
        let api = SecretTestK8s::new();
        let creds = Outage {
            namespace: "outage",
            ..Outage::default()
        };
        ensure(&api, &creds, "scope").await.unwrap();

        // Due for renewal while nothing can be minted.
        set_annotation(&api, "latchet.dev/join-renew-at", "1");
        creds.mint_down.store(true, Relaxed);
        ensure(&api, &creds, "scope").await.unwrap();
        // A key for another identity, or an expired one, cannot stand in.
        assert!(ensure(&api, &creds, "other").await.is_err());
        set_annotation(&api, "latchet.dev/join-expiry", "1");
        assert!(ensure(&api, &creds, "scope").await.is_err());
        assert!(creds.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_revocation_does_not_stop_a_renewed_key() {
        use std::sync::atomic::Ordering::Relaxed;
        let api = SecretTestK8s::new();
        let creds = Outage {
            namespace: "revocation",
            ..Outage::default()
        };
        ensure(&api, &creds, "scope").await.unwrap();
        set_annotation(&api, "latchet.dev/join-renew-at", "1");
        creds.revoke_down.store(true, Relaxed);
        ensure(&api, &creds, "scope").await.unwrap();

        // The superseded key is still recorded, so nothing more is minted.
        set_annotation(&api, "latchet.dev/join-renew-at", "1");
        ensure(&api, &creds, "scope").await.unwrap();
        assert_eq!(creds.minted.load(Relaxed), 2);
        creds.revoke_down.store(false, Relaxed);
        ensure(&api, &creds, "scope").await.unwrap();
        assert_eq!(
            creds.revoked.lock().unwrap().as_slice(),
            &["outage-1", "outage-2"]
        );
    }

    #[tokio::test]
    async fn a_key_without_expiry_drops_the_old_renewal_deadline() {
        use std::sync::atomic::Ordering::Relaxed;
        let api = SecretTestK8s::new();
        let creds = Outage {
            namespace: "no-expiry",
            ..Outage::default()
        };
        ensure(&api, &creds, "scope").await.unwrap();
        set_annotation(&api, "latchet.dev/join-renew-at", "1");
        creds.no_expiry.store(true, Relaxed);
        ensure(&api, &creds, "scope").await.unwrap();
        ensure(&api, &creds, "scope").await.unwrap();
        assert_eq!(creds.minted.load(Relaxed), 2);
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["outage-1"]);
    }
}
