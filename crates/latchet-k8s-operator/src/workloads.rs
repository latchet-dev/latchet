//! Isolated ephemeral workloads. Credentials are references, never secret data.
use crate::{
    config::{OperatorConfig, LABEL_MANAGED_BY, LABEL_ROLE, MANAGED_BY_VALUE},
    credentials::{
        ensure_join_secret, revoke_previous_secret_key, CredentialProvider, Join, JoinSecretTarget,
        ProxyIdentityRequest,
    },
    events::{Reporter, Subject},
    k8s::{encode_query_value, K8sApi, K8sClient},
};
use latchet_proto::{identity::NodeName, ip::Ipv4Cidr};
use serde_json::{json, Value};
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
    cfg: OperatorConfig,
    creds: Arc<dyn CredentialProvider>,
) {
    let path = format!(
        "/apis/latchet.dev/v1alpha1/namespaces/{}/connectors",
        cfg.proxy_namespace
    );
    let events = Reporter::default();
    loop {
        pass(&*api, &events, &cfg, creds.as_ref(), &path).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Reconciles every Connector listed under `path`.
async fn pass(
    api: &impl K8sApi,
    events: &Reporter,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
    path: &str,
) {
    events.begin_pass();
    // Four maximum-sized Kubernetes objects fit below the client's 8 MiB cap.
    let mut cursor = String::new();
    let mut live_uids = BTreeSet::new();
    let mut listed_all = true;
    loop {
        let page = format!("{path}?limit=4&continue={}", encode_query_value(&cursor));
        let response = api.request("GET", &page, None, None).await;
        let Some(body) = response.ok().filter(|r| r.status == 200).map(|r| r.body) else {
            tracing::warn!("Cannot list Connectors. Check the CRD and operator permissions.");
            listed_all = false;
            break;
        };
        let Some(items) = body["items"].as_array() else {
            listed_all = false;
            break;
        };
        for item in items {
            if item["metadata"]["deletionTimestamp"].is_null() {
                if let Some(uid) = item["metadata"]["uid"].as_str() {
                    live_uids.insert(uid.to_owned());
                }
                check(api, events, cfg, creds, item).await;
            }
        }
        let Some(next) = body["metadata"]["continue"]
            .as_str()
            .filter(|s| !s.is_empty())
        else {
            break;
        };
        if next.len() > 4096 || next == cursor {
            // The Connectors on the unread pages are not deleted ones.
            tracing::warn!("Cannot list Connectors. The continue token is not valid.");
            listed_all = false;
            break;
        }
        cursor = next.into();
    }
    if listed_all && creds.kind() != "static-join-secret" {
        cleanup_orphaned_connector_secrets(api, cfg, creds, &live_uids).await;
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

async fn check(
    api: &impl K8sApi,
    events: &Reporter,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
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
    let outcome = reconcile(api, cfg, creds, item).await;
    if let Some(err) = outcome.cred_error {
        let message = format!("Connector {ns}/{name}: could not provision join key: {err}");
        events.warn(api, subject, "CredentialError", &message).await;
    }
    if outcome.apply_failed {
        let message = format!(
            "Could not apply Connector {ns}/{name}. Check that its name is a lowercase DNS label, that spec.cidrs has 1 to 32 entries and that the operator has its permissions."
        );
        events.warn(api, subject, "ReconcileFailed", &message).await;
    }
    let selector = encode_query_value(&format!("latchet.dev/connector={uid}"));
    let path = format!("/api/v1/namespaces/{ns}/pods?labelSelector={selector}&limit=4");
    let pods = api.request("GET", &path, None, None).await;
    for pod in pods
        .ok()
        .iter()
        .flat_map(|r| r.body["items"].as_array().into_iter().flatten())
    {
        events
            .check_pod(api, subject, pod, creds.kind() != "static-join-secret")
            .await;
    }
}

#[derive(Default)]
struct ReconcileOutcome {
    cred_error: Option<String>,
    apply_failed: bool,
}

impl ReconcileOutcome {
    fn apply_error() -> Self {
        Self {
            cred_error: None,
            apply_failed: true,
        }
    }

    #[cfg(test)]
    fn is_ok(&self) -> bool {
        self.cred_error.is_none() && !self.apply_failed
    }
}

async fn reconcile(
    api: &impl K8sApi,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
    item: &Value,
) -> ReconcileOutcome {
    let ns = &cfg.proxy_namespace;
    let meta = &item["metadata"];
    let Some(name) = meta["name"].as_str() else {
        return ReconcileOutcome::apply_error();
    };
    if NodeName::parse(name).is_err() {
        return ReconcileOutcome::apply_error();
    }
    let Some(uid) = meta["uid"]
        .as_str()
        .filter(|v| v.len() == 36 && v.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
    else {
        return ReconcileOutcome::apply_error();
    };
    let Some(ranges) = item["spec"]["cidrs"]
        .as_array()
        .filter(|a| (1..=32).contains(&a.len()))
    else {
        return ReconcileOutcome::apply_error();
    };
    let mut parsed = Vec::new();
    let mut replicas = 1;
    for range in ranges {
        let Some(text) = range.as_str().filter(|s| s.len() <= 18) else {
            return ReconcileOutcome::apply_error();
        };
        // An invalid edit must withdraw the previous offer.
        if Ipv4Cidr::parse(text).is_err() {
            replicas = 0;
            break;
        }
        parsed.push(text);
    }
    let mut outcome = ReconcileOutcome::default();
    let join = match ensure_connector_secret(api, cfg, creds, name, uid).await {
        Ok(mut join) => {
            outcome.cred_error = join.error.take();
            join
        }
        Err(err) => {
            outcome.cred_error = Some(err);
            if creds.kind() == "static-join-secret" {
                return outcome;
            }
            // Narrowing or withdrawing access must never wait for a credential.
            let (cloud, scope) = match recorded(api, ns, uid).await {
                Some(found) => found,
                // Applying without the record would drop it and restart the router.
                None if replicas > 0 => {
                    outcome.apply_failed = true;
                    return outcome;
                }
                None => (None, None),
            };
            Join {
                secret: format!("router-{uid}-join"),
                key: "LATCHET_JOIN".to_owned(),
                cloud,
                scope,
                renew_at: None,
                error: None,
            }
        }
    };
    // UID names keep a replacement separate while the old owner's children exit.
    let id = format!("router-{uid}");
    let labels = json!({"latchet.dev/connector":uid});
    let metadata = json!({"name":id,"namespace":ns,"labels":labels,
        "ownerReferences":[{"apiVersion":"latchet.dev/v1alpha1","kind":"Connector","name":name,"uid":uid,"controller":true}]});
    let mut deploy_metadata = metadata.clone();
    if let Some((key_id, issuer)) = join.cloud {
        deploy_metadata["annotations"] = json!({
            "latchet.dev/cloud-key-id": key_id,
            "latchet.dev/issuer": issuer,
        });
    }
    let mut router = container(
        cfg,
        &join.secret,
        &join.key,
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
        CONNECTOR_MANAGER,
        &policy,
    )
    .await;
    if !policy_ready {
        replicas = 0;
    }
    let mut deployment = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":deploy_metadata,
        "spec":{"replicas":replicas,"strategy":{"type":"Recreate"},"selector":{"matchLabels":labels},
        "template":{"metadata":{"labels":labels},"spec":{"automountServiceAccountToken":false,
        "containers":[router],"volumes":[state()]}}}});
    // Secret changes alone do not restart a router that joined another network.
    if let Some(scope) = join.scope {
        deployment["spec"]["template"]["metadata"]["annotations"] =
            json!({"latchet.dev/join-scope": scope});
    }
    let updated = apply(
        api,
        &format!("/apis/apps/v1/namespaces/{ns}/deployments/{id}"),
        CONNECTOR_MANAGER,
        &deployment,
    )
    .await;
    outcome.apply_failed = !(updated && policy_ready);
    outcome
}

/// Cloud key ID with its issuer, and join scope.
type Recorded = (Option<(String, String)>, Option<String>);

/// What the Deployment says about the key its router uses. An update must keep
/// it: a new scope restarts the router, and when the Secret is gone nothing else
/// tells which key to revoke. `None` if the Deployment could not be read.
async fn recorded(api: &impl K8sApi, ns: &str, uid: &str) -> Option<Recorded> {
    let path = format!("/apis/apps/v1/namespaces/{ns}/deployments/router-{uid}");
    let found = api.request("GET", &path, None, None).await.ok()?;
    match found.status {
        200 => {}
        404 => return Some((None, None)),
        _ => return None,
    }
    let annotations = &found.body["metadata"]["annotations"];
    let key = annotations["latchet.dev/cloud-key-id"]
        .as_str()
        .zip(annotations["latchet.dev/issuer"].as_str())
        .map(|(id, issuer)| (id.to_owned(), issuer.to_owned()));
    let scope = found.body["spec"]["template"]["metadata"]["annotations"]["latchet.dev/join-scope"]
        .as_str()
        .map(str::to_owned);
    Some((key, scope))
}

async fn ensure_connector_secret(
    api: &impl K8sApi,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
    name: &str,
    uid: &str,
) -> Result<Join, String> {
    let req =
        ProxyIdentityRequest::for_connector(&cfg.cluster_name, &cfg.proxy_namespace, name, uid);
    let issuer = creds.scope_id()?;
    let scope = json!([
        issuer,
        req.cluster,
        req.namespace,
        req.service,
        req.service_uid,
        req.node_name,
        req.workload.node_kind(),
        req.workload.mode_str()
    ])
    .to_string();
    let secret_name = format!("router-{uid}-join");
    let deploy_path = format!(
        "/apis/apps/v1/namespaces/{}/deployments/router-{uid}",
        cfg.proxy_namespace
    );
    ensure_join_secret(
        api,
        creds,
        &req,
        JoinSecretTarget {
            namespace: &cfg.proxy_namespace,
            secret_name: &secret_name,
            labels: json!({
                LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                LABEL_ROLE: CONNECTOR_JOIN_ROLE,
                "latchet.dev/connector": uid,
            }),
            scope: &scope,
            validate_encoded_token: None,
            ssa_field_manager: None,
            fallback_previous_path: Some(&deploy_path),
        },
    )
    .await
}

async fn cleanup_orphaned_connector_secrets(
    api: &impl K8sApi,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
    live_uids: &BTreeSet<String>,
) {
    let ns = &cfg.proxy_namespace;
    let selector = encode_query_value(&format!(
        "{LABEL_MANAGED_BY}={MANAGED_BY_VALUE},{LABEL_ROLE}={CONNECTOR_JOIN_ROLE}"
    ));
    let path = format!("/api/v1/namespaces/{ns}/secrets?labelSelector={selector}");
    let Ok(resp) = api.request("GET", &path, None, None).await else {
        return;
    };
    if resp.status != 200 {
        return;
    }
    let Ok(issuer) = creds.scope_id() else {
        return;
    };
    for secret in resp.body["items"].as_array().into_iter().flatten() {
        let Some(name) = secret["metadata"]["name"].as_str() else {
            continue;
        };
        let Some(uid) = secret["metadata"]["labels"]["latchet.dev/connector"].as_str() else {
            continue;
        };
        if live_uids.contains(uid) {
            continue;
        }
        let secret_path = format!("/api/v1/namespaces/{ns}/secrets/{name}");
        let annotations = &secret["metadata"]["annotations"];
        if let Some(key_id) = annotations["latchet.dev/cloud-key-id"].as_str() {
            let previous_account =
                annotations["latchet.dev/issuer"].as_str() != Some(issuer.as_str());
            if let Err(err) = creds.revoke(key_id, previous_account).await {
                tracing::warn!(connector_uid = uid, error = %err, "failed to revoke deleted Connector join key");
                continue;
            }
        }
        if let Err(err) = revoke_previous_secret_key(api, creds, &secret_path, annotations).await {
            tracing::warn!(connector_uid = uid, error = %err, "failed to revoke superseded Connector join key");
            continue;
        }
        let _ = api.request("DELETE", &secret_path, None, None).await;
    }
}

/// The field manager of what a Connector owns.
const CONNECTOR_MANAGER: &str = "latchet-connector";

pub(crate) async fn apply(api: &impl K8sApi, path: &str, manager: &str, body: &Value) -> bool {
    // These objects are the operator's alone: a field someone else edited must
    // not block the update, above all one that withdraws access.
    let path = format!("{path}?fieldManager={manager}&force=true");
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
    use crate::credentials::{BoxFuture, ProxyJoinSource, StaticJoinKeyProvider};
    use crate::k8s::ApiResponse as K8sResponse;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeroize::Zeroizing;

    #[derive(Default)]
    struct MockK8s {
        secrets: Mutex<BTreeMap<String, Value>>,
        deployments: Mutex<BTreeMap<String, Value>>,
        pods: Mutex<Vec<Value>>,
        events: Mutex<Vec<Value>>,
        fail_secret_writes: Mutex<bool>,
    }

    impl K8sApi for MockK8s {
        fn request<'a>(
            &'a self,
            method: &'a str,
            path: &'a str,
            _content_type: Option<&'a str>,
            body: Option<&'a Value>,
        ) -> BoxFuture<'a, Result<K8sResponse, String>> {
            Box::pin(async move {
                let base_path = path.split('?').next().unwrap_or(path);
                if base_path.ends_with("/events") && method == "POST" {
                    if let Some(ev) = body {
                        self.events.lock().unwrap().push(ev.clone());
                    }
                    return Ok(K8sResponse {
                        status: 201,
                        body: json!({}),
                    });
                }
                if base_path.contains("/secrets") {
                    let mut secrets = self.secrets.lock().unwrap();
                    if method == "GET" && base_path.ends_with("/secrets") {
                        let items: Vec<Value> = secrets.values().cloned().collect();
                        return Ok(K8sResponse {
                            status: 200,
                            body: json!({"items": items}),
                        });
                    }
                    if method == "GET" {
                        return Ok(match secrets.get(base_path) {
                            Some(v) => K8sResponse {
                                status: 200,
                                body: v.clone(),
                            },
                            None => K8sResponse {
                                status: 404,
                                body: json!({}),
                            },
                        });
                    }
                    if method == "POST" {
                        if *self.fail_secret_writes.lock().unwrap() {
                            return Ok(K8sResponse {
                                status: 500,
                                body: json!({}),
                            });
                        }
                        let obj = body.unwrap().clone();
                        let name = obj["metadata"]["name"].as_str().unwrap();
                        let key = format!("{base_path}/{name}");
                        secrets.insert(key, obj);
                        return Ok(K8sResponse {
                            status: 201,
                            body: json!({}),
                        });
                    }
                    if method == "PATCH" {
                        if *self.fail_secret_writes.lock().unwrap() {
                            return Ok(K8sResponse {
                                status: 500,
                                body: json!({}),
                            });
                        }
                        let patch = body.unwrap();
                        let entry = secrets
                            .entry(base_path.to_owned())
                            .or_insert_with(|| json!({"metadata":{"annotations":{}}}));
                        merge_json(entry, patch);
                        return Ok(K8sResponse {
                            status: 200,
                            body: entry.clone(),
                        });
                    }
                    if method == "DELETE" {
                        secrets.remove(base_path);
                        return Ok(K8sResponse {
                            status: 200,
                            body: json!({}),
                        });
                    }
                }
                if base_path.contains("/deployments/") && method == "GET" {
                    return Ok(match self.deployments.lock().unwrap().get(base_path) {
                        Some(v) => K8sResponse {
                            status: 200,
                            body: v.clone(),
                        },
                        None => K8sResponse {
                            status: 404,
                            body: json!({}),
                        },
                    });
                }
                if base_path.contains("/deployments/") && method == "PATCH" {
                    self.deployments
                        .lock()
                        .unwrap()
                        .insert(base_path.to_owned(), body.unwrap().clone());
                    return Ok(K8sResponse {
                        status: 200,
                        body: json!({}),
                    });
                }
                if base_path.contains("/networkpolicies/") && method == "PATCH" {
                    return Ok(K8sResponse {
                        status: 200,
                        body: json!({}),
                    });
                }
                if base_path.ends_with("/pods") && method == "GET" {
                    let items = self.pods.lock().unwrap().clone();
                    return Ok(K8sResponse {
                        status: 200,
                        body: json!({"items": items}),
                    });
                }
                Ok(K8sResponse {
                    status: 200,
                    body: json!({}),
                })
            })
        }
    }

    fn merge_json(target: &mut Value, patch: &Value) {
        match (target, patch) {
            (Value::Object(t), Value::Object(p)) => {
                for (k, v) in p {
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        merge_json(t.entry(k.clone()).or_insert(Value::Null), v);
                    }
                }
            }
            (t, p) => *t = p.clone(),
        }
    }

    struct FakeCloudCreds {
        next_expiry: Mutex<u64>,
        minted: Mutex<Vec<String>>,
        revoked: Mutex<Vec<String>>,
        fail_with: Option<String>,
    }

    impl CredentialProvider for FakeCloudCreds {
        fn kind(&self) -> &'static str {
            "hosted-cloud-scoped-token"
        }

        fn scope_id(&self) -> Result<String, String> {
            Ok("scope-hash-1".to_owned())
        }

        fn provision<'a>(
            &'a self,
            req: &'a ProxyIdentityRequest,
        ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
            Box::pin(async move {
                if let Some(err) = &self.fail_with {
                    return Err(err.clone());
                }
                assert_eq!(req.workload.node_kind(), "k8s_connector");
                assert_eq!(req.workload.mode_str(), "connector");
                let mut minted = self.minted.lock().unwrap();
                let idx = minted.len() + 1;
                let key_id = format!("jk-conn-{idx}");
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

    fn test_cfg() -> OperatorConfig {
        OperatorConfig {
            cluster_name: "prod".into(),
            proxy_namespace: "latchet-system".into(),
            watch_namespace: None,
            proxy_image: "ghcr.io/latchet-dev/latchet:test".into(),
            proxy_image_pull_policy: "IfNotPresent".into(),
            proxy_cpu_request: "25m".into(),
            proxy_memory_request: "32Mi".into(),
            proxy_memory_limit: "256Mi".into(),
            resync_seconds: 30,
            manage_network_policies: true,
        }
    }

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
    async fn static_mode_uses_shared_secret_without_secret_crud() {
        let api = MockK8s::default();
        let cfg = test_cfg();
        let creds =
            StaticJoinKeyProvider::new("latchet-operator-join".into(), "LATCHET_JOIN".into())
                .unwrap();
        let uid = "550e8400-e29b-41d4-a716-446655440010";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        assert!(reconcile(&api, &cfg, &creds, &connector).await.is_ok());
        assert!(api.secrets.lock().unwrap().is_empty());
        let deploy = api
            .deployments
            .lock()
            .unwrap()
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid}"
            ))
            .unwrap()
            .clone();
        assert_eq!(
            deploy["spec"]["template"]["spec"]["containers"][0]["env"][1]["valueFrom"]
                ["secretKeyRef"]["name"],
            "latchet-operator-join"
        );
    }

    #[tokio::test]
    async fn cloud_mode_mints_renews_and_revokes_per_connector_secret() {
        let api = MockK8s::default();
        let cfg = test_cfg();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let creds = FakeCloudCreds {
            next_expiry: Mutex::new(now + 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: None,
        };
        let uid = "550e8400-e29b-41d4-a716-446655440011";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });

        // Initial reconcile mints a dedicated Secret and references it via secretKeyRef.
        assert!(reconcile(&api, &cfg, &creds, &connector).await.is_ok());
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-conn-1"]);
        let secret_path = format!("/api/v1/namespaces/latchet-system/secrets/router-{uid}-join");
        assert!(api.secrets.lock().unwrap().contains_key(&secret_path));
        let deploy = api
            .deployments
            .lock()
            .unwrap()
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid}"
            ))
            .unwrap()
            .clone();
        assert_eq!(
            deploy["spec"]["template"]["spec"]["containers"][0]["env"][1]["valueFrom"]
                ["secretKeyRef"]["name"],
            format!("router-{uid}-join")
        );

        // Second reconcile reuses valid Secret without minting again.
        assert!(reconcile(&api, &cfg, &creds, &connector).await.is_ok());
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-conn-1"]);

        // Approaching renewal deadline (well before expiry) triggers renewal and revokes the previous cloud key.
        api.secrets.lock().unwrap().get_mut(&secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        assert!(reconcile(&api, &cfg, &creds, &connector).await.is_ok());
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-conn-1", "jk-conn-2"]
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-conn-1"]);

        // Deleting the Connector triggers orphan cleanup, revoking the current key and deleting the Secret.
        cleanup_orphaned_connector_secrets(&api, &cfg, &creds, &BTreeSet::new()).await;
        assert_eq!(
            creds.revoked.lock().unwrap().as_slice(),
            &["jk-conn-1", "jk-conn-2"]
        );
        assert!(!api.secrets.lock().unwrap().contains_key(&secret_path));
    }

    #[tokio::test]
    async fn missing_capability_emits_clear_warning_event() {
        let api = MockK8s::default();
        let cfg = test_cfg();
        let events = Reporter::default();
        let creds = FakeCloudCreds {
            next_expiry: Mutex::new(0),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: Some(
                "cloud API returned HTTP 403 (operator_scope): The operator token does not allow Connector `cluster-router`. Rotate the operator token in the panel or API with operator_connectors including `cluster-router`.".into(),
            ),
        };
        let uid = "550e8400-e29b-41d4-a716-446655440012";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        check(&api, &events, &cfg, &creds, &connector).await;
        let recorded = api.events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["reason"], "CredentialError");
        assert!(recorded[0]["message"]
            .as_str()
            .unwrap()
            .contains("operator_connectors"));
    }

    #[tokio::test]
    async fn connector_edit_applies_when_credential_mint_fails_and_reports_error() {
        let api = MockK8s::default();
        let cfg = test_cfg();
        let events = Reporter::default();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let uid = "550e8400-e29b-41d4-a716-446655440013";
        let wide_connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.0.0.0/8"]}
        });
        let ok_creds = FakeCloudCreds {
            next_expiry: Mutex::new(now + 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: None,
        };
        assert!(reconcile(&api, &cfg, &ok_creds, &wide_connector)
            .await
            .is_ok());

        // Mark the Secret due for renewal and simulate a credential outage while narrowing CIDRs.
        let secret_path = format!("/api/v1/namespaces/latchet-system/secrets/router-{uid}-join");
        api.secrets.lock().unwrap().get_mut(&secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        let failing_creds = FakeCloudCreds {
            next_expiry: Mutex::new(0),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: Some("cloud API unavailable".into()),
        };
        let narrowed_connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        check(&api, &events, &cfg, &failing_creds, &narrowed_connector).await;

        let deploy = api
            .deployments
            .lock()
            .unwrap()
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid}"
            ))
            .unwrap()
            .clone();
        let args = deploy["spec"]["template"]["spec"]["containers"][0]["args"]
            .as_array()
            .unwrap();
        assert!(args.iter().any(|a| a == "--router-cidrs=10.43.0.0/16"));

        let recorded = api.events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["reason"], "CredentialError");
    }

    #[tokio::test]
    async fn secret_write_failure_revokes_freshly_minted_connector_key() {
        let api = MockK8s::default();
        *api.fail_secret_writes.lock().unwrap() = true;
        let cfg = test_cfg();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let creds = FakeCloudCreds {
            next_expiry: Mutex::new(now + 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: None,
        };
        let uid = "550e8400-e29b-41d4-a716-446655440014";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        let outcome = reconcile(&api, &cfg, &creds, &connector).await;
        assert!(outcome.cred_error.is_some());
        assert!(!outcome.apply_failed);
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-conn-1"]);
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-conn-1"]);
    }

    #[tokio::test]
    async fn deleted_connector_secret_revokes_old_key_and_recovers_immediately() {
        let api = MockK8s::default();
        let cfg = test_cfg();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let creds = FakeCloudCreds {
            next_expiry: Mutex::new(now + 7 * 24 * 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: None,
        };
        let uid = "550e8400-e29b-41d4-a716-446655440001";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        let secret_path = format!("/api/v1/namespaces/latchet-system/secrets/router-{uid}-join");
        let deploy_path =
            format!("/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid}");

        // Initial reconcile mints jk-conn-1 and records it on both Secret and Deployment.
        assert!(reconcile(&api, &cfg, &creds, &connector).await.is_ok());
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-conn-1"]);
        assert!(api.secrets.lock().unwrap().contains_key(&secret_path));
        assert_eq!(
            api.deployments.lock().unwrap()[&deploy_path]["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("jk-conn-1")
        );

        // Delete the Connector Secret by hand.
        api.secrets.lock().unwrap().remove(&secret_path);

        // A pass that gets no new key must not forget the old one.
        let failing = FakeCloudCreds {
            next_expiry: Mutex::new(0),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: Some("cloud API unavailable".into()),
        };
        let outcome = reconcile(&api, &cfg, &failing, &connector).await;
        assert!(outcome.cred_error.is_some() && !outcome.apply_failed);

        // Next reconcile recreates the Secret with jk-conn-2 and immediately revokes
        // jk-conn-1 (using the Deployment annotation) so the Connector recovers right away
        // instead of failing until jk-conn-1 expires.
        assert!(reconcile(&api, &cfg, &creds, &connector).await.is_ok());
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-conn-1", "jk-conn-2"]
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-conn-1"]);
        assert!(api.secrets.lock().unwrap().contains_key(&secret_path));
        assert_eq!(
            api.deployments.lock().unwrap()[&deploy_path]["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("jk-conn-2")
        );
    }

    #[tokio::test]
    async fn connector_pod_join_failure_advice_matches_credential_mode() {
        let cfg = test_cfg();
        let uid = "550e8400-e29b-41d4-a716-446655440002";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        let pod = |secret_name: &str| {
            json!({
                "metadata": {"namespace": "latchet-system", "name": "router-pod", "uid": "pod-1"},
                "spec": {
                    "containers": [{
                        "name": "latchet",
                        "env": [{
                            "name": "LATCHET_JOIN",
                            "valueFrom": {"secretKeyRef": {"name": secret_name, "key": "LATCHET_JOIN"}}
                        }]
                    }]
                },
                "status": {
                    "containerStatuses": [{
                        "name": "latchet",
                        "ready": false,
                        "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                        "lastState": {"terminated": {"message": "error: The join key is not valid.\ncode: invalid_join_token\n"}}
                    }]
                }
            })
        };

        let cloud_api = MockK8s::default();
        let minted_secret = format!("router-{uid}-join");
        cloud_api.pods.lock().unwrap().push(pod(&minted_secret));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cloud_creds = FakeCloudCreds {
            next_expiry: Mutex::new(now + 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: None,
        };
        let cloud_events = Reporter::default();
        check(&cloud_api, &cloud_events, &cfg, &cloud_creds, &connector).await;
        {
            let recorded = cloud_api.events.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            assert_eq!(recorded[0]["reason"], "ProxyFailed");
            let msg = recorded[0]["message"].as_str().unwrap();
            assert!(
                msg.contains("invalid_join_token")
                    && msg.contains(crate::events::CHECK_TOKEN)
                    && msg.contains(&format!("delete Secret latchet-system/{minted_secret}")),
                "{msg}"
            );
        }

        // Static mode preserves the static Secret and key advice.
        let static_api = MockK8s::default();
        static_api
            .pods
            .lock()
            .unwrap()
            .push(pod("latchet-operator-join"));
        let static_creds =
            StaticJoinKeyProvider::new("latchet-operator-join".into(), "LATCHET_JOIN".into())
                .unwrap();
        let static_events = Reporter::default();
        check(&static_api, &static_events, &cfg, &static_creds, &connector).await;
        let recorded = static_api.events.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0]["reason"], "ProxyFailed");
        let msg = recorded[0]["message"].as_str().unwrap();
        assert!(
            msg.contains("invalid_join_token")
                && msg.contains(
                    "Check that Secret latchet-system/latchet-operator-join exists and its LATCHET_JOIN is a valid join key."
                )
                && !msg.contains("latchet-operator-cloud-token"),
            "{msg}"
        );
    }

    /// The same cloud API reached with another operator token.
    struct Reissued(FakeCloudCreds, &'static str);

    impl CredentialProvider for Reissued {
        fn kind(&self) -> &'static str {
            self.0.kind()
        }

        fn scope_id(&self) -> Result<String, String> {
            Ok(self.1.to_owned())
        }

        fn provision<'a>(
            &'a self,
            req: &'a ProxyIdentityRequest,
        ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
            self.0.provision(req)
        }

        fn revoke<'a>(
            &'a self,
            key_id: &'a str,
            previous_account: bool,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.0.revoke(key_id, previous_account)
        }
    }

    #[tokio::test]
    async fn a_router_restarts_for_another_token_and_not_for_a_renewed_key() {
        let api = MockK8s::default();
        let cfg = test_cfg();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cloud = |fail_with: Option<&str>| FakeCloudCreds {
            next_expiry: Mutex::new(now + 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: fail_with.map(str::to_owned),
        };
        let uid = "550e8400-e29b-41d4-a716-446655440020";
        let connector = json!({
            "metadata": {"name": "cluster-router", "uid": uid},
            "spec": {"cidrs": ["10.43.0.0/16"]}
        });
        let template = || {
            api.deployments.lock().unwrap()
                [&format!("/apis/apps/v1/namespaces/latchet-system/deployments/router-{uid}")]
                ["spec"]["template"]
                .clone()
        };
        let first = Reissued(cloud(None), "first");
        assert!(reconcile(&api, &cfg, &first, &connector).await.is_ok());
        let joined = template();

        let secret = format!("/api/v1/namespaces/latchet-system/secrets/router-{uid}-join");
        api.secrets.lock().unwrap().get_mut(&secret).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!("1");
        assert!(reconcile(&api, &cfg, &first, &connector).await.is_ok());
        assert_eq!(template(), joined);

        // The router keeps its identity until there is a key for the new one.
        let down = Reissued(cloud(Some("cloud API unavailable")), "second");
        reconcile(&api, &cfg, &down, &connector).await;
        assert_eq!(template(), joined);

        let second = Reissued(cloud(None), "second");
        assert!(reconcile(&api, &cfg, &second, &connector).await.is_ok());
        assert_ne!(template(), joined);
    }

    #[tokio::test]
    async fn a_cut_short_connector_list_removes_no_join_secret() {
        /// Every page names itself as the next one.
        struct Looping(MockK8s);
        impl K8sApi for Looping {
            fn request<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                content_type: Option<&'a str>,
                body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<K8sResponse, String>> {
                if path.starts_with("/connectors?") {
                    return Box::pin(async {
                        Ok(K8sResponse {
                            status: 200,
                            body: json!({"items": [], "metadata": {"continue": "again"}}),
                        })
                    });
                }
                self.0.request(method, path, content_type, body)
            }
        }
        let api = Looping(MockK8s::default());
        let secret = "/api/v1/namespaces/latchet-system/secrets/router-unread-join";
        api.0.secrets.lock().unwrap().insert(
            secret.to_owned(),
            json!({"metadata": {"name": "router-unread-join",
                "labels": {"latchet.dev/connector": "unread"},
                "annotations": {"latchet.dev/cloud-key-id": "jk-unread"}}}),
        );
        let creds = FakeCloudCreds {
            next_expiry: Mutex::new(0),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            fail_with: None,
        };
        pass(
            &api,
            &Reporter::default(),
            &test_cfg(),
            &creds,
            "/connectors",
        )
        .await;
        assert!(creds.revoked.lock().unwrap().is_empty());
        assert!(api.0.secrets.lock().unwrap().contains_key(secret));
    }

    #[tokio::test]
    async fn applying_takes_back_fields_someone_else_edited() {
        struct Paths(Mutex<Vec<String>>);
        impl K8sApi for Paths {
            fn request<'a>(
                &'a self,
                _method: &'a str,
                path: &'a str,
                _content_type: Option<&'a str>,
                _body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<K8sResponse, String>> {
                self.0.lock().unwrap().push(path.to_owned());
                Box::pin(async {
                    Ok(K8sResponse {
                        status: 200,
                        body: json!({}),
                    })
                })
            }
        }
        let api = Paths(Mutex::default());
        assert!(apply(&api, "/x", "manager", &json!({})).await);
        assert!(api.0.lock().unwrap()[0].ends_with("&force=true"));
    }
}
