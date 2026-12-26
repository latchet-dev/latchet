//! Isolated ephemeral workloads. Credentials are references, never secret data.
use crate::{
    config::{OperatorConfig, ProxyMode, ANN_TAGS, LABEL_MANAGED_BY, LABEL_ROLE, MANAGED_BY_VALUE},
    credentials::{
        classify_credential_error, CredentialProvider, ProxyIdentityRequest, ProxyJoinSource,
    },
    events::{Reporter, Subject},
    k8s::{encode_query_value, K8sApi, K8sClient},
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_proto::{
    identity::{NodeName, Tag},
    ip::Ipv4Cidr,
};
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

const CONNECTOR_JOIN_ROLE: &str = "connector-join";

pub fn container(cfg: &OperatorConfig, secret: &str, key: &str, args: Vec<String>) -> Value {
    json!({"name":"latchet","image":cfg.proxy_image,"imagePullPolicy":cfg.proxy_image_pull_policy,
        "args":args,
        "env":[{"name":"LATCHET_STATE_DIR","value":"/var/lib/latchet/node"},{"name":"LATCHET_JOIN","valueFrom":{"secretKeyRef":{"name":secret,"key":key}}}],
        "volumeMounts":[{"name":"latchet-state","mountPath":"/var/lib/latchet"}],
        "securityContext":{"runAsNonRoot":true,"runAsUser":10001,"runAsGroup":10001,
          "readOnlyRootFilesystem":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}})
}

pub fn state() -> Value {
    json!({"name":"latchet-state","emptyDir":{"medium":"Memory"}})
}

pub async fn connectors(
    api: Arc<K8sClient>,
    creds: Arc<dyn CredentialProvider>,
    cfg: OperatorConfig,
) {
    let events = Reporter::default();
    loop {
        reconcile_connectors_pass(&*api, &*creds, &events, &cfg).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Runs one reconciliation pass over all `Connector` objects in `cfg.proxy_namespace`.
pub async fn reconcile_connectors_pass(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    events: &Reporter,
    cfg: &OperatorConfig,
) {
    let path = format!(
        "/apis/latchet.dev/v1alpha1/namespaces/{}/connectors",
        cfg.proxy_namespace
    );
    events.begin_pass();
    let mut active_uids = BTreeSet::new();
    // Four maximum-sized Kubernetes objects fit below the client's 8 MiB cap.
    let mut cursor = String::new();
    let mut listed_ok = true;
    loop {
        let page = format!("{path}?limit=4&continue={}", encode_query_value(&cursor));
        let response = api.request("GET", &page, None, None).await;
        let Some(body) = response.ok().filter(|r| r.status == 200).map(|r| r.body) else {
            tracing::warn!("Cannot list Connectors. Check the CRD and operator permissions.");
            listed_ok = false;
            break;
        };
        let Some(items) = body["items"].as_array() else {
            break;
        };
        for item in items {
            if item["metadata"]["deletionTimestamp"].is_null() {
                if let Some(uid) = item["metadata"]["uid"].as_str() {
                    active_uids.insert(uid.to_owned());
                }
                check(api, creds, events, cfg, item).await;
            }
        }
        let Some(next) = body["metadata"]["continue"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && *s != cursor)
        else {
            break;
        };
        cursor = next.into();
    }
    if listed_ok && creds.kind() != "static-join-secret" {
        cleanup_orphaned_connector_secrets(api, creds, cfg, &active_uids).await;
    }
    events.end_pass();
}

/// The first entry of `spec.cidrs` that is not an IPv4 network.
fn invalid_cidr(item: &Value) -> Option<String> {
    item["spec"]["cidrs"]
        .as_array()?
        .iter()
        .find(|range| range.as_str().is_none_or(|s| Ipv4Cidr::parse(s).is_err()))
        .map(|range| {
            range
                .as_str()
                .map_or_else(|| range.to_string(), str::to_owned)
        })
}

fn parse_connector_tags(item: &Value) -> Result<Vec<Tag>, String> {
    let Some(raw) = item["metadata"]["annotations"][ANN_TAGS]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(Vec::new());
    };
    let mut tags = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tag = Tag::parse(trimmed)
            .map_err(|e| format!("invalid tag `{trimmed}` in {ANN_TAGS}: {e}"))?;
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    Ok(tags)
}

async fn check(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    events: &Reporter,
    cfg: &OperatorConfig,
    item: &Value,
) {
    let meta = &item["metadata"];
    let (Some(name), Some(uid)) = (meta["name"].as_str(), meta["uid"].as_str()) else {
        return;
    };
    let ns = &cfg.proxy_namespace;
    let subject = Subject {
        api_version: "latchet.dev/v1alpha1",
        kind: "Connector",
        namespace: ns,
        name,
        uid,
    };
    if let Some(bad) = invalid_cidr(item) {
        let message = format!(
            "Connector {ns}/{name}: `{bad}` in spec.cidrs is not an IPv4 network. The router stays stopped until you write a network address and prefix, such as 10.43.0.0/16."
        );
        events.warn(api, subject, "InvalidCIDR", &message).await;
    }
    match reconcile(api, creds, cfg, item).await {
        Ok(()) => {}
        Err(ReconcileError::InvalidTags(msg)) => {
            events.warn(api, subject, "InvalidTags", &msg).await;
            return;
        }
        Err(ReconcileError::Credential(err)) => {
            let (reason, message) = classify_credential_error(&err);
            events.warn(api, subject, reason, message).await;
            return;
        }
        Err(ReconcileError::ApplyFailed) => {
            let message = format!(
                "Could not apply Connector {ns}/{name}. Check that its name is a lowercase DNS label, that spec.cidrs has 1 to 32 entries and that the operator has its permissions."
            );
            events.warn(api, subject, "ReconcileFailed", &message).await;
        }
    }
    let selector = encode_query_value(&format!("latchet.dev/connector={uid}"));
    let path = format!("/api/v1/namespaces/{ns}/pods?labelSelector={selector}&limit=4");
    let pods = api.request("GET", &path, None, None).await;
    for pod in pods
        .ok()
        .iter()
        .flat_map(|r| r.body["items"].as_array().into_iter().flatten())
    {
        events.check_pod(api, subject, pod).await;
    }
}

enum ReconcileError {
    InvalidTags(String),
    Credential(String),
    ApplyFailed,
}

async fn reconcile(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    cfg: &OperatorConfig,
    item: &Value,
) -> Result<(), ReconcileError> {
    let ns = &cfg.proxy_namespace;
    let meta = &item["metadata"];
    let name = meta["name"].as_str().ok_or(ReconcileError::ApplyFailed)?;
    NodeName::parse(name).map_err(|_| ReconcileError::ApplyFailed)?;
    let uid = meta["uid"]
        .as_str()
        .filter(|v| v.len() == 36 && v.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        .ok_or(ReconcileError::ApplyFailed)?;
    let ranges = item["spec"]["cidrs"]
        .as_array()
        .filter(|a| (1..=32).contains(&a.len()))
        .ok_or(ReconcileError::ApplyFailed)?;
    let mut parsed = Vec::new();
    let mut replicas = 1;
    for range in ranges {
        let text = range
            .as_str()
            .filter(|s| s.len() <= 18)
            .ok_or(ReconcileError::ApplyFailed)?;
        // An invalid edit must withdraw the previous offer.
        if Ipv4Cidr::parse(text).is_err() {
            replicas = 0;
            break;
        }
        parsed.push(text);
    }
    let requested_tags = parse_connector_tags(item).map_err(ReconcileError::InvalidTags)?;
    // UID names keep a replacement separate while the old owner's children exit.
    let id = format!("router-{uid}");
    let labels = json!({"latchet.dev/connector":uid});
    let owner_refs = json!([{"apiVersion":"latchet.dev/v1alpha1","kind":"Connector","name":name,"uid":uid,"controller":true}]);
    let metadata = json!({"name":id,"namespace":ns,"labels":labels,"ownerReferences":owner_refs});

    let (secret_name, secret_key, join_scope) =
        ensure_connector_join_secret(api, creds, cfg, name, uid, &id, &owner_refs, requested_tags)
            .await
            .map_err(ReconcileError::Credential)?;

    let mut router = container(
        cfg,
        &secret_name,
        &secret_key,
        vec![
            "up".into(),
            "--ephemeral".into(),
            "--router".into(),
            // Older images must refuse the unknown flag instead of serving
            // every destination in an administrator's broader policy.
            format!("--router-cidrs={}", parsed.join(",")),
            "--name".into(),
            name.into(),
            "--hostname".into(),
            crate::config::registration_hostname(&cfg.cluster_name, ns, name),
        ],
    );
    router["terminationMessagePolicy"] = json!("FallbackToLogsOnError");
    router["resources"] = json!({
        "requests": {"cpu": cfg.proxy_cpu_request, "memory": cfg.proxy_memory_request},
        "limits": {"memory": cfg.proxy_memory_limit}
    });
    let policy = json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":metadata,
        "spec":{"podSelector":{"matchLabels":labels},"policyTypes":["Ingress"],"ingress":[]}});
    // Never keep an old offer alive because the ingress policy cannot be
    // reconciled. Apply the withdrawal even when the policy API is down.
    let policy_ready = apply(
        api,
        &format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{id}"),
        &policy,
    )
    .await;
    if !policy_ready {
        replicas = 0;
    }
    let mut pod_meta = json!({"labels": labels});
    if let Some(scope) = join_scope {
        pod_meta["annotations"] = json!({"latchet.dev/join-scope": scope});
    }
    let deployment = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":metadata,
        "spec":{"replicas":replicas,"strategy":{"type":"Recreate"},"selector":{"matchLabels":labels},
        "template":{"metadata":pod_meta,"spec":{"automountServiceAccountToken":false,
        "containers":[router],"volumes":[state()]}}}});
    let updated = apply(
        api,
        &format!("/apis/apps/v1/namespaces/{ns}/deployments/{id}"),
        &deployment,
    )
    .await;
    if updated && policy_ready {
        Ok(())
    } else {
        Err(ReconcileError::ApplyFailed)
    }
}

#[allow(clippy::too_many_arguments)]
async fn ensure_connector_join_secret(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    cfg: &OperatorConfig,
    name: &str,
    uid: &str,
    router_id: &str,
    owner_refs: &Value,
    requested_tags: Vec<Tag>,
) -> Result<(String, String, Option<String>), String> {
    let req = ProxyIdentityRequest {
        cluster: cfg.cluster_name.clone(),
        namespace: cfg.proxy_namespace.clone(),
        service: name.to_owned(),
        service_uid: uid.to_owned(),
        node_name: name.to_owned(),
        service_group: None,
        mode: ProxyMode::Expose,
        requested_tags,
    };
    let issuer = creds.scope_id()?;
    let scope = json!([
        issuer,
        "connector",
        req.cluster,
        req.namespace,
        req.service,
        req.service_uid,
        req.requested_tags
    ])
    .to_string();
    let secret_name = format!("{router_id}-join");
    let secret_path = format!(
        "/api/v1/namespaces/{}/secrets/{secret_name}",
        cfg.proxy_namespace
    );
    let mut previous = None;
    if creds.kind() != "static-join-secret" {
        let existing = api.request("GET", &secret_path, None, None).await?;
        if existing.status == 200 {
            let annotations = &existing.body["metadata"]["annotations"];
            revoke_previous_connector_key(api, creds, &secret_path, annotations).await?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            if let Some(_expiry) = annotations["latchet.dev/join-expiry"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&t| {
                    t > now + 30
                        && annotations["latchet.dev/join-scope"].as_str() == Some(scope.as_str())
                })
            {
                return Ok((secret_name, "LATCHET_JOIN".to_owned(), Some(scope)));
            }
            previous = annotations["latchet.dev/cloud-key-id"]
                .as_str()
                .map(|id| (id.to_owned(), annotations["latchet.dev/issuer"].clone()));
        } else if existing.status != 404 {
            return Err(format!(
                "GET {secret_path} failed with HTTP {}",
                existing.status
            ));
        }
    }

    match creds.provision(&req).await? {
        ProxyJoinSource::SharedSecret { secret_name, key } => Ok((secret_name, key, None)),
        ProxyJoinSource::MintedKey {
            token,
            key_id,
            expires_at,
            ..
        } => {
            let mut annotations = Map::new();
            if let Some(id) = key_id {
                annotations.insert("latchet.dev/cloud-key-id".to_owned(), json!(id));
            }
            annotations.insert("latchet.dev/issuer".to_owned(), json!(issuer));
            if let Some((old, old_issuer)) = previous {
                annotations.insert("latchet.dev/previous-key-id".to_owned(), json!(old));
                annotations.insert("latchet.dev/previous-issuer".to_owned(), old_issuer);
            }
            annotations.insert("latchet.dev/join-scope".to_owned(), json!(scope));
            annotations.insert(
                "latchet.dev/join-expiry".to_owned(),
                json!(expires_at.unwrap_or(u64::MAX).to_string()),
            );
            let secret = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "type": "Opaque",
                "metadata": {
                    "name": secret_name,
                    "namespace": cfg.proxy_namespace,
                    "labels": {
                        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                        LABEL_ROLE: CONNECTOR_JOIN_ROLE,
                        "latchet.dev/connector": uid,
                    },
                    "annotations": annotations,
                    "ownerReferences": owner_refs,
                },
                "data": {
                    "LATCHET_JOIN": BASE64.encode(token.as_bytes()),
                }
            });
            if !apply(api, &secret_path, &secret).await {
                return Err(format!(
                    "could not apply Connector join Secret {secret_name}"
                ));
            }
            revoke_previous_connector_key(
                api,
                creds,
                &secret_path,
                &secret["metadata"]["annotations"],
            )
            .await?;
            Ok((secret_name, "LATCHET_JOIN".to_owned(), Some(scope)))
        }
    }
}

async fn revoke_previous_connector_key(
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
        Err(format!("PATCH {path} failed with HTTP {}", resp.status))
    }
}

async fn cleanup_orphaned_connector_secrets(
    api: &impl K8sApi,
    creds: &dyn CredentialProvider,
    cfg: &OperatorConfig,
    active_uids: &BTreeSet<String>,
) {
    let selector = encode_query_value(&format!(
        "{LABEL_MANAGED_BY}={MANAGED_BY_VALUE},{LABEL_ROLE}={CONNECTOR_JOIN_ROLE}"
    ));
    let path = format!(
        "/api/v1/namespaces/{}/secrets?labelSelector={selector}",
        cfg.proxy_namespace
    );
    let Ok(resp) = api.request("GET", &path, None, None).await else {
        return;
    };
    if resp.status != 200 {
        return;
    }
    let Some(items) = resp.body["items"].as_array() else {
        return;
    };
    let issuer = creds.scope_id().ok();
    for secret in items {
        let uid = secret["metadata"]["labels"]["latchet.dev/connector"]
            .as_str()
            .unwrap_or_default();
        if active_uids.contains(uid) {
            continue;
        }
        let Some(secret_name) = secret["metadata"]["name"].as_str() else {
            continue;
        };
        let secret_path = format!(
            "/api/v1/namespaces/{}/secrets/{secret_name}",
            cfg.proxy_namespace
        );
        let annotations = &secret["metadata"]["annotations"];
        if let Some(key_id) = annotations["latchet.dev/cloud-key-id"].as_str() {
            let previous_account = annotations["latchet.dev/issuer"].as_str() != issuer.as_deref();
            if let Err(err) = creds.revoke(key_id, previous_account).await {
                tracing::warn!(connector_uid = uid, key_id, error = %err, "failed revoking orphaned Connector child key");
                continue;
            }
        }
        if let Err(err) = revoke_previous_connector_key(api, creds, &secret_path, annotations).await
        {
            tracing::warn!(connector_uid = uid, error = %err, "failed revoking previous Connector child key");
            continue;
        }
        let _ = api.request("DELETE", &secret_path, None, None).await;
    }
}

async fn apply(api: &impl K8sApi, path: &str, body: &Value) -> bool {
    let path = format!("{path}?fieldManager=latchet-connector");
    api.request(
        "PATCH",
        &path,
        Some("application/apply-patch+yaml"),
        Some(body),
    )
    .await
    .is_ok_and(|r| (200..300).contains(&r.status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_bad_connector_range() {
        let item = |range: &str| json!({"spec":{"cidrs":["10.0.0.0/8", range]}});
        assert_eq!(
            invalid_cidr(&item("10.43.0.0/33")).as_deref(),
            Some("10.43.0.0/33")
        );
        assert_eq!(
            invalid_cidr(&item("10.43.0.1/16")).as_deref(),
            Some("10.43.0.1/16")
        );
        assert_eq!(invalid_cidr(&item("10.43.0.0/16")), None);
    }

    #[tokio::test]
    async fn connector_mints_dedicated_secret_rejects_bad_tags_and_revokes_on_delete() {
        use crate::credentials::{BoxFuture, PREFIX_TAG_SCOPE_DENIED};
        use crate::k8s::ApiResponse;
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        use zeroize::Zeroizing;

        #[derive(Default)]
        struct FakeConnectorK8s {
            connectors: Mutex<Vec<Value>>,
            objects: Mutex<BTreeMap<String, Value>>,
            events: Mutex<Vec<Value>>,
        }

        impl K8sApi for FakeConnectorK8s {
            fn request<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                _content_type: Option<&'a str>,
                body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<ApiResponse, String>> {
                let method = method.to_owned();
                let path = path.to_owned();
                let body = body.cloned();
                Box::pin(async move {
                    let base = path.split('?').next().unwrap_or(&path);
                    match method.as_str() {
                        "GET" if base.ends_with("/connectors") => Ok(ApiResponse {
                            status: 200,
                            body: json!({"items": self.connectors.lock().unwrap().clone()}),
                        }),
                        "GET" if base.ends_with("/secrets") => {
                            let items: Vec<Value> = self
                                .objects
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|(k, _)| k.contains("/secrets/"))
                                .map(|(_, v)| v.clone())
                                .collect();
                            Ok(ApiResponse {
                                status: 200,
                                body: json!({"items": items}),
                            })
                        }
                        "GET" if base.ends_with("/pods") => Ok(ApiResponse {
                            status: 200,
                            body: json!({"items": []}),
                        }),
                        "GET" => match self.objects.lock().unwrap().get(base).cloned() {
                            Some(v) => Ok(ApiResponse {
                                status: 200,
                                body: v,
                            }),
                            None => Ok(ApiResponse {
                                status: 404,
                                body: Value::Null,
                            }),
                        },
                        "POST" if base.ends_with("/events") => {
                            if let Some(ev) = body {
                                self.events.lock().unwrap().push(ev);
                            }
                            Ok(ApiResponse {
                                status: 201,
                                body: Value::Null,
                            })
                        }
                        "PATCH" => {
                            if let Some(obj) = body {
                                self.objects.lock().unwrap().insert(base.to_owned(), obj);
                            }
                            Ok(ApiResponse {
                                status: 200,
                                body: Value::Null,
                            })
                        }
                        "DELETE" => {
                            self.objects.lock().unwrap().remove(base);
                            Ok(ApiResponse {
                                status: 200,
                                body: Value::Null,
                            })
                        }
                        _ => Ok(ApiResponse {
                            status: 404,
                            body: Value::Null,
                        }),
                    }
                })
            }
        }

        #[derive(Default)]
        struct FakeDelegatedCreds {
            minted: Mutex<Vec<(String, Vec<String>)>>,
            revoked: Mutex<Vec<String>>,
        }

        impl CredentialProvider for FakeDelegatedCreds {
            fn kind(&self) -> &'static str {
                "delegated-control-key"
            }

            fn provision<'a>(
                &'a self,
                req: &'a ProxyIdentityRequest,
            ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
                Box::pin(async move {
                    let tags: Vec<String> = req
                        .requested_tags
                        .iter()
                        .map(|t| t.as_str().to_owned())
                        .collect();
                    if tags.iter().any(|t| t != "k8s-router") {
                        return Err(format!("{PREFIX_TAG_SCOPE_DENIED}tag not allowed"));
                    }
                    let mut m = self.minted.lock().unwrap();
                    let id = format!("k{}", m.len() + 10);
                    m.push((id.clone(), tags.clone()));
                    Ok(ProxyJoinSource::MintedKey {
                        token: Zeroizing::new(format!("latchet1.token-{id}")),
                        key_id: Some(id),
                        expires_at: Some(u64::MAX),
                        granted_tags: tags,
                    })
                })
            }

            fn revoke<'a>(
                &'a self,
                key_id: &'a str,
                _previous_account: bool,
            ) -> BoxFuture<'a, Result<(), String>> {
                let key_id = key_id.to_owned();
                Box::pin(async move {
                    self.revoked.lock().unwrap().push(key_id);
                    Ok(())
                })
            }
        }

        let api = FakeConnectorK8s::default();
        let creds = FakeDelegatedCreds::default();
        let events = Reporter::default();
        let cfg = OperatorConfig {
            cluster_name: "prod".into(),
            proxy_namespace: "latchet-system".into(),
            watch_namespace: None,
            proxy_image: "ghcr.io/latchet-dev/latchet:0.2.7".into(),
            proxy_image_pull_policy: "IfNotPresent".into(),
            proxy_cpu_request: "25m".into(),
            proxy_memory_request: "32Mi".into(),
            proxy_memory_limit: "256Mi".into(),
            resync_seconds: 30,
            manage_network_policies: true,
        };

        let uid_ok = "11111111-1111-1111-1111-111111111111";
        let uid_bad = "22222222-2222-2222-2222-222222222222";
        *api.connectors.lock().unwrap() = vec![
            json!({
                "metadata": {
                    "name": "cluster-router",
                    "uid": uid_ok,
                    "annotations": {"latchet.dev/tags": "k8s-router"}
                },
                "spec": {"cidrs": ["10.43.0.0/16"]}
            }),
            json!({
                "metadata": {
                    "name": "rogue-router",
                    "uid": uid_bad,
                    "annotations": {"latchet.dev/tags": "unauthorized-tag"}
                },
                "spec": {"cidrs": ["10.44.0.0/16"]}
            }),
        ];

        reconcile_connectors_pass(&api, &creds, &events, &cfg).await;

        let dep_path =
            format!("/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid_ok}");
        let secret_path = format!("/api/v1/namespaces/latchet-system/secrets/router-{uid_ok}-join");
        let bad_dep_path =
            format!("/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid_bad}");
        let objects = api.objects.lock().unwrap().clone();
        assert!(
            objects.contains_key(&secret_path),
            "dedicated secret minted"
        );
        assert!(objects.contains_key(&dep_path), "router deployment created");
        assert!(
            !objects.contains_key(&bad_dep_path),
            "unauthorized Connector must fail closed"
        );
        let dep = &objects[&dep_path];
        assert_eq!(
            dep["spec"]["template"]["spec"]["containers"][0]["env"][1]["valueFrom"]["secretKeyRef"]
                ["name"],
            json!(format!("router-{uid_ok}-join"))
        );
        let evs = api.events.lock().unwrap().clone();
        assert!(
            evs.iter().any(|e| e["reason"] == "DelegationTagDenied"),
            "expected DelegationTagDenied event, got {evs:?}"
        );

        // Delete the Connector and verify its child key is revoked and Secret removed.
        api.connectors.lock().unwrap().clear();
        reconcile_connectors_pass(&api, &creds, &events, &cfg).await;
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["k10"]);
        assert!(!api.objects.lock().unwrap().contains_key(&secret_path));
    }
}
