//! Kubernetes Service reconciler for Latchet proxy Deployments.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use tracing::{debug, info, warn};

use crate::config::{
    K8sService, OperatorConfig, ProxyMode, ServiceDisposition, ServicePlan, FINALIZER,
    LABEL_MANAGED_BY, LABEL_ROLE, MANAGED_BY_VALUE,
};

const ANN_SPEC_HASH: &str = "latchet.dev/spec-hash";
use crate::credentials::{CredentialProvider, ProxyIdentityRequest, ProxyJoinSource};
use crate::k8s::{encode_query_value, K8sApi};
use crate::resources::{
    build_config_map, build_deployment, build_egress_endpoints, build_minted_join_secret,
    build_network_policy, build_service_account, build_status_config_map, build_status_role,
    build_status_role_binding, ProxyResourceNames,
};

/// Outcome of one full reconciliation pass.
#[derive(Debug, Clone, Default)]
pub struct ReconcileSummary {
    /// Latest Service list `resourceVersion` for starting/resuming watch.
    pub resource_version: Option<String>,
    /// Number of valid active managed Services.
    pub active_services: usize,
    /// True when at least one LoadBalancer, Egress, or teardown is waiting for pod convergence.
    pub needs_fast_requeue: bool,
}

/// Reconciles Kubernetes Services to isolated per-Service Latchet proxy Deployments.
pub struct Reconciler<A: K8sApi> {
    api: Arc<A>,
    creds: Arc<dyn CredentialProvider>,
    cfg: OperatorConfig,
}

impl<A: K8sApi> Reconciler<A> {
    /// Creates a reconciler backed by `api` and `creds`.
    pub fn new(api: Arc<A>, creds: Arc<dyn CredentialProvider>, cfg: OperatorConfig) -> Self {
        Self { api, creds, cfg }
    }

    /// Returns the URL path for listing or watching Services.
    pub fn services_list_path(&self) -> String {
        match &self.cfg.watch_namespace {
            Some(ns) => format!("/api/v1/namespaces/{ns}/services"),
            None => "/api/v1/services".to_owned(),
        }
    }

    /// Runs one full idempotent reconciliation pass across all watched Services.
    pub async fn reconcile_all(&self) -> Result<ReconcileSummary, String> {
        let svc_list = self.get_json(&self.services_list_path()).await?;
        let resource_version = svc_list
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let raw_services = svc_list
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let status_maps = self.list_status_config_maps().await?;
        let proxy_pods = self.list_proxy_pods().await?;
        let existing_proxies = self.list_managed_proxy_names().await?;

        let mut active_proxies = BTreeSet::new();
        let mut cleaned_proxies = BTreeSet::new();
        let mut summary = ReconcileSummary {
            resource_version,
            active_services: 0,
            needs_fast_requeue: false,
        };

        for raw in &raw_services {
            let svc = match K8sService::from_json(raw) {
                Ok(s) => s,
                Err(error) => {
                    warn!(%error, "skipping unreadable Service item");
                    continue;
                }
            };
            match svc.classify(&self.cfg.cluster_name) {
                ServiceDisposition::Ignored => {}
                ServiceDisposition::Invalid { reason } => {
                    warn!(
                        namespace = %svc.namespace,
                        service = %svc.name,
                        %reason,
                        "refusing invalid Latchet Service configuration"
                    );
                }
                ServiceDisposition::Cleanup {
                    proxy_name,
                    has_finalizer,
                    clear_lb_status,
                } => {
                    cleaned_proxies.insert(proxy_name.clone());
                    match self
                        .teardown_proxy(&proxy_name, &proxy_pods, Some((&svc, clear_lb_status)))
                        .await
                    {
                        Ok(true) => {
                            if has_finalizer {
                                if let Err(error) = self.remove_finalizer(&svc).await {
                                    warn!(
                                        namespace = %svc.namespace,
                                        service = %svc.name,
                                        proxy = %proxy_name,
                                        %error,
                                        "failed removing Service finalizer; will retry"
                                    );
                                    summary.needs_fast_requeue = true;
                                }
                            }
                        }
                        Ok(false) => {
                            summary.needs_fast_requeue = true;
                        }
                        Err(error) => {
                            warn!(
                                namespace = %svc.namespace,
                                service = %svc.name,
                                proxy = %proxy_name,
                                %error,
                                "failed tearing down proxy for Service; will retry"
                            );
                            summary.needs_fast_requeue = true;
                        }
                    }
                }
                ServiceDisposition::Manage(plan) => {
                    summary.active_services += 1;
                    active_proxies.insert(plan.proxy_name.clone());
                    match self
                        .reconcile_service(&svc, &plan, &status_maps, &proxy_pods)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            summary.needs_fast_requeue = true;
                        }
                        Err(error) => {
                            warn!(
                                namespace = %svc.namespace,
                                service = %svc.name,
                                proxy = %plan.proxy_name,
                                %error,
                                "failed reconciling Service; continuing with remaining Services"
                            );
                            summary.needs_fast_requeue = true;
                        }
                    }
                }
            }
        }

        // Garbage-collect any managed proxy resources whose owner Service vanished.
        for orphan in existing_proxies {
            if !active_proxies.contains(&orphan) && !cleaned_proxies.contains(&orphan) {
                info!(proxy = %orphan, "cleaning up orphaned Latchet proxy resources");
                match self.teardown_proxy(&orphan, &proxy_pods, None).await {
                    Ok(true) => {}
                    Ok(false) => {
                        summary.needs_fast_requeue = true;
                    }
                    Err(error) => {
                        warn!(
                            proxy = %orphan,
                            %error,
                            "failed cleaning up orphaned proxy; will retry"
                        );
                        summary.needs_fast_requeue = true;
                    }
                }
            }
        }

        Ok(summary)
    }

    async fn reconcile_service(
        &self,
        svc: &K8sService,
        plan: &ServicePlan,
        status_maps: &BTreeMap<String, ProxyStatusData>,
        proxy_pods: &BTreeMap<String, Vec<PodInfo>>,
    ) -> Result<bool, String> {
        if !svc.has_finalizer() {
            self.add_finalizer(svc).await?;
        }

        let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
        let ns = &self.cfg.proxy_namespace;

        let (join_secret_name, join_secret_key) = self.ensure_join_secret(plan, &names).await?;

        self.apply_object(
            &format!("/api/v1/namespaces/{ns}/serviceaccounts"),
            &format!(
                "/api/v1/namespaces/{ns}/serviceaccounts/{}",
                names.deployment
            ),
            &build_service_account(&self.cfg, plan),
        )
        .await?;

        self.create_if_missing(
            &format!("/api/v1/namespaces/{ns}/configmaps"),
            &format!("/api/v1/namespaces/{ns}/configmaps/{}", names.status_map),
            &build_status_config_map(&self.cfg, plan),
        )
        .await?;

        self.apply_object(
            &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles"),
            &format!(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles/{}",
                names.rbac
            ),
            &build_status_role(&self.cfg, plan),
        )
        .await?;

        self.apply_object(
            &format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings"),
            &format!(
                "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/{}",
                names.rbac
            ),
            &build_status_role_binding(&self.cfg, plan),
        )
        .await?;

        self.apply_object(
            &format!("/api/v1/namespaces/{ns}/configmaps"),
            &format!("/api/v1/namespaces/{ns}/configmaps/{}", names.config_map),
            &build_config_map(&self.cfg, plan),
        )
        .await?;

        if self.cfg.manage_network_policies {
            self.apply_object(
                &format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies"),
                &format!(
                    "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{}",
                    names.netpol
                ),
                &build_network_policy(&self.cfg, plan),
            )
            .await?;
        }

        let dep = build_deployment(&self.cfg, plan, &join_secret_name, &join_secret_key);
        self.apply_object(
            &format!("/apis/apps/v1/namespaces/{ns}/deployments"),
            &format!(
                "/apis/apps/v1/namespaces/{ns}/deployments/{}",
                names.deployment
            ),
            &dep,
        )
        .await?;

        let mut converged = true;

        if plan.mode == ProxyMode::LoadBalancer {
            match status_maps.get(&plan.proxy_name) {
                Some(status)
                    if status.online && !status.fqdn.is_empty() && !status.ip6.is_empty() =>
                {
                    let desired = vec![(Some(status.fqdn.clone()), Some(status.ip6.clone()))];
                    if svc.lb_ingress != desired {
                        self.patch_lb_status(svc, Some((&status.fqdn, &status.ip6)))
                            .await?;
                        info!(
                            namespace = %svc.namespace,
                            service = %svc.name,
                            fqdn = %status.fqdn,
                            ip6 = %status.ip6,
                            "updated LoadBalancer status"
                        );
                    }
                }
                _ => {
                    converged = false;
                }
            }
        }

        if plan.mode == ProxyMode::Egress {
            let ready_ip = proxy_pods
                .get(&plan.proxy_name)
                .and_then(|pods| pods.iter().find(|p| p.ready && !p.deleting))
                .and_then(|p| p.ip.as_deref());
            let ep = build_egress_endpoints(plan, ready_ip);
            self.apply_object(
                &format!("/api/v1/namespaces/{}/endpoints", plan.namespace),
                &format!(
                    "/api/v1/namespaces/{}/endpoints/{}",
                    plan.namespace, plan.name
                ),
                &ep,
            )
            .await?;
            if ready_ip.is_none() {
                converged = false;
            }
        } else {
            // If a Service switched from Egress to Expose/LoadBalancer in place,
            // clean up any previously operator-managed Endpoints object.
            let ep_path = format!(
                "/api/v1/namespaces/{}/endpoints/{}",
                plan.namespace, plan.name
            );
            let ep = self.api.request("GET", &ep_path, None, None).await?;
            if ep.status == 200
                && ep
                    .body
                    .pointer("/metadata/labels/app.kubernetes.io~1managed-by")
                    .and_then(Value::as_str)
                    == Some(MANAGED_BY_VALUE)
            {
                self.delete_if_present(&ep_path).await?;
            }
        }

        Ok(converged)
    }

    async fn ensure_join_secret(
        &self,
        plan: &ServicePlan,
        names: &ProxyResourceNames,
    ) -> Result<(String, String), String> {
        // If a per-proxy minted Secret already exists, reuse it without re-minting.
        let minted_path = format!(
            "/api/v1/namespaces/{}/secrets/{}",
            self.cfg.proxy_namespace, names.minted_join_secret
        );
        if self.creds.kind() != "static-join-secret" {
            let existing = self.api.request("GET", &minted_path, None, None).await?;
            if existing.status == 200 {
                return Ok((names.minted_join_secret.clone(), "LATCHET_JOIN".to_owned()));
            }
        }

        let req = ProxyIdentityRequest::from_plan(&self.cfg.cluster_name, plan);
        match self.creds.provision(&req).await? {
            ProxyJoinSource::SharedSecret { secret_name, key } => Ok((secret_name, key)),
            ProxyJoinSource::MintedKey { token, key_id, .. } => {
                let secret =
                    build_minted_join_secret(&self.cfg, plan, token.as_str(), key_id.as_deref());
                self.create_if_missing(
                    &format!("/api/v1/namespaces/{}/secrets", self.cfg.proxy_namespace),
                    &minted_path,
                    &secret,
                )
                .await?;
                Ok((names.minted_join_secret.clone(), "LATCHET_JOIN".to_owned()))
            }
        }
    }

    /// Tears down one proxy Deployment and its child objects.
    ///
    /// Returns `Ok(false)` while proxy Pods are still terminating so the
    /// Service finalizer stays in place until the ephemeral proxy has sent
    /// `logout` and exited cleanly.
    async fn teardown_proxy(
        &self,
        proxy_name: &str,
        proxy_pods: &BTreeMap<String, Vec<PodInfo>>,
        owner: Option<(&K8sService, bool)>,
    ) -> Result<bool, String> {
        let names = ProxyResourceNames::for_proxy(proxy_name);
        let ns = &self.cfg.proxy_namespace;

        // Step 1: delete the Deployment first so kubelet sends SIGTERM to the proxy pod.
        self.delete_if_present(&format!(
            "/apis/apps/v1/namespaces/{ns}/deployments/{}",
            names.deployment
        ))
        .await?;

        // Step 2: wait until all proxy pods have exited (ensuring ephemeral logout completed).
        if let Some(pods) = proxy_pods.get(proxy_name) {
            if !pods.is_empty() {
                debug!(
                    proxy = %proxy_name,
                    remaining_pods = pods.len(),
                    "waiting for proxy pods to finish graceful logout before removing finalizer"
                );
                return Ok(false);
            }
        }

        // Step 3: clean up minted join secret (if any) and revoke cloud key.
        if self.creds.kind() != "static-join-secret" {
            let minted_path = format!(
                "/api/v1/namespaces/{ns}/secrets/{}",
                names.minted_join_secret
            );
            let resp = self.api.request("GET", &minted_path, None, None).await?;
            if resp.status == 200 {
                if let Some(key_id) = resp
                    .body
                    .pointer("/metadata/annotations/latchet.dev~1cloud-key-id")
                    .and_then(Value::as_str)
                {
                    if let Err(error) = self.creds.revoke(key_id).await {
                        warn!(proxy = %proxy_name, %error, "could not revoke minted cloud join key");
                    }
                }
                self.delete_if_present(&minted_path).await?;
            }
        }

        // Step 4: delete all remaining proxy child resources in proxy_namespace.
        self.delete_if_present(&format!(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{}",
            names.netpol
        ))
        .await?;
        self.delete_if_present(&format!(
            "/api/v1/namespaces/{ns}/configmaps/{}",
            names.config_map
        ))
        .await?;
        self.delete_if_present(&format!(
            "/api/v1/namespaces/{ns}/configmaps/{}",
            names.status_map
        ))
        .await?;
        self.delete_if_present(&format!(
            "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/{}",
            names.rbac
        ))
        .await?;
        self.delete_if_present(&format!(
            "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles/{}",
            names.rbac
        ))
        .await?;
        self.delete_if_present(&format!(
            "/api/v1/namespaces/{ns}/serviceaccounts/{}",
            names.deployment
        ))
        .await?;

        // Step 5: clean up managed Endpoints (both on Service deletion and annotation removal)
        // and clear LoadBalancer status when a live Service opted out.
        if let Some((svc, clear_lb_status)) = owner {
            let ep_path = format!(
                "/api/v1/namespaces/{}/endpoints/{}",
                svc.namespace, svc.name
            );
            let ep = self.api.request("GET", &ep_path, None, None).await?;
            if ep.status == 200
                && ep
                    .body
                    .pointer("/metadata/labels/app.kubernetes.io~1managed-by")
                    .and_then(Value::as_str)
                    == Some(MANAGED_BY_VALUE)
            {
                self.delete_if_present(&ep_path).await?;
            }
            if !svc.deleting && clear_lb_status {
                self.patch_lb_status(svc, None).await?;
            }
        }

        info!(proxy = %proxy_name, "removed Latchet proxy resources");
        Ok(true)
    }

    async fn add_finalizer(&self, svc: &K8sService) -> Result<(), String> {
        let mut finalizers = svc.finalizers.clone();
        if !finalizers.iter().any(|f| f == FINALIZER) {
            finalizers.push(FINALIZER.to_owned());
        }
        let path = format!("/api/v1/namespaces/{}/services/{}", svc.namespace, svc.name);
        let mut meta = serde_json::Map::new();
        meta.insert("finalizers".to_owned(), json!(finalizers));
        if let Some(rv) = &svc.resource_version {
            meta.insert("resourceVersion".to_owned(), Value::String(rv.clone()));
        }
        let patch = json!({ "metadata": Value::Object(meta) });
        let resp = self
            .api
            .request(
                "PATCH",
                &path,
                Some("application/merge-patch+json"),
                Some(&patch),
            )
            .await?;
        expect_ok(&resp, "PATCH", &path)?;
        Ok(())
    }

    async fn remove_finalizer(&self, svc: &K8sService) -> Result<(), String> {
        let remaining: Vec<String> = svc
            .finalizers
            .iter()
            .filter(|f| f.as_str() != FINALIZER)
            .cloned()
            .collect();
        let path = format!("/api/v1/namespaces/{}/services/{}", svc.namespace, svc.name);
        let mut meta = serde_json::Map::new();
        meta.insert("finalizers".to_owned(), json!(remaining));
        if let Some(rv) = &svc.resource_version {
            meta.insert("resourceVersion".to_owned(), Value::String(rv.clone()));
        }
        let patch = json!({ "metadata": Value::Object(meta) });
        let resp = self
            .api
            .request(
                "PATCH",
                &path,
                Some("application/merge-patch+json"),
                Some(&patch),
            )
            .await?;
        if resp.status == 404 {
            return Ok(());
        }
        expect_ok(&resp, "PATCH", &path)?;
        Ok(())
    }

    async fn patch_lb_status(
        &self,
        svc: &K8sService,
        ingress: Option<(&str, &str)>,
    ) -> Result<(), String> {
        let path = format!(
            "/api/v1/namespaces/{}/services/{}/status",
            svc.namespace, svc.name
        );
        let lb = match ingress {
            Some((fqdn, ip6)) => json!({
                "ingress": [{ "hostname": fqdn, "ip": ip6 }]
            }),
            None => json!({ "ingress": Value::Null }),
        };
        let patch = json!({ "status": { "loadBalancer": lb } });
        let resp = self
            .api
            .request(
                "PATCH",
                &path,
                Some("application/merge-patch+json"),
                Some(&patch),
            )
            .await?;
        expect_ok(&resp, "PATCH", &path)?;
        Ok(())
    }

    async fn list_status_config_maps(&self) -> Result<BTreeMap<String, ProxyStatusData>, String> {
        let selector = encode_query_value(&format!(
            "{LABEL_MANAGED_BY}={MANAGED_BY_VALUE},{LABEL_ROLE}=status"
        ));
        let path = format!(
            "/api/v1/namespaces/{}/configmaps?labelSelector={selector}",
            self.cfg.proxy_namespace
        );
        let list = self.get_json(&path).await?;
        let mut out = BTreeMap::new();
        for item in list
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(proxy) = item
                .pointer("/metadata/labels/latchet.dev~1proxy")
                .and_then(Value::as_str)
            else {
                continue;
            };
            let data = item.get("data").and_then(Value::as_object);
            let field = |k: &str| {
                data.and_then(|d| d.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim()
                    .to_owned()
            };
            out.insert(
                proxy.to_owned(),
                ProxyStatusData {
                    fqdn: field("fqdn"),
                    ip6: field("ip6"),
                    online: field("online").eq_ignore_ascii_case("true"),
                },
            );
        }
        Ok(out)
    }

    async fn list_proxy_pods(&self) -> Result<BTreeMap<String, Vec<PodInfo>>, String> {
        let selector = encode_query_value(&format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}"));
        let path = format!(
            "/api/v1/namespaces/{}/pods?labelSelector={selector}",
            self.cfg.proxy_namespace
        );
        let list = self.get_json(&path).await?;
        let mut out: BTreeMap<String, Vec<PodInfo>> = BTreeMap::new();
        for item in list
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(proxy) = item
                .pointer("/metadata/labels/latchet.dev~1proxy")
                .and_then(Value::as_str)
            else {
                continue;
            };
            let deleting = item
                .pointer("/metadata/deletionTimestamp")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let ip = item
                .pointer("/status/podIP")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let ready = item
                .pointer("/status/conditions")
                .and_then(Value::as_array)
                .is_some_and(|conds| {
                    conds.iter().any(|c| {
                        c.get("type").and_then(Value::as_str) == Some("Ready")
                            && c.get("status").and_then(Value::as_str) == Some("True")
                    })
                });
            out.entry(proxy.to_owned()).or_default().push(PodInfo {
                ip,
                ready,
                deleting,
            });
        }
        Ok(out)
    }

    async fn list_managed_proxy_names(&self) -> Result<BTreeSet<String>, String> {
        let selector = encode_query_value(&format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}"));
        let ns = &self.cfg.proxy_namespace;
        let mut names = BTreeSet::new();
        for path in [
            format!("/apis/apps/v1/namespaces/{ns}/deployments?labelSelector={selector}"),
            format!("/api/v1/namespaces/{ns}/configmaps?labelSelector={selector}"),
            format!("/api/v1/namespaces/{ns}/serviceaccounts?labelSelector={selector}"),
        ] {
            let list = self.get_json(&path).await?;
            for item in list
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(proxy) = item
                    .pointer("/metadata/labels/latchet.dev~1proxy")
                    .and_then(Value::as_str)
                {
                    names.insert(proxy.to_owned());
                }
            }
        }
        Ok(names)
    }

    async fn get_json(&self, path: &str) -> Result<Value, String> {
        let resp = self.api.request("GET", path, None, None).await?;
        expect_ok(&resp, "GET", path)?;
        Ok(resp.body)
    }

    async fn create_if_missing(
        &self,
        collection_path: &str,
        item_path: &str,
        body: &Value,
    ) -> Result<(), String> {
        let existing = self.api.request("GET", item_path, None, None).await?;
        if existing.status == 200 {
            return Ok(());
        }
        if existing.status != 404 {
            return Err(format!("GET {item_path} returned HTTP {}", existing.status));
        }
        let created = self
            .api
            .request(
                "POST",
                collection_path,
                Some("application/json"),
                Some(body),
            )
            .await?;
        if created.status == 409 {
            return Ok(());
        }
        expect_ok(&created, "POST", collection_path)?;
        Ok(())
    }

    async fn apply_object(
        &self,
        collection_path: &str,
        item_path: &str,
        body: &Value,
    ) -> Result<(), String> {
        let mut stamped = body.clone();
        let desired_hash = hash_json(&stamped);
        stamp_spec_hash(&mut stamped, &desired_hash);

        let existing = self.api.request("GET", item_path, None, None).await?;
        match existing.status {
            404 => {
                let created = self
                    .api
                    .request(
                        "POST",
                        collection_path,
                        Some("application/json"),
                        Some(&stamped),
                    )
                    .await?;
                if created.status == 409 {
                    let patched = self
                        .api
                        .request(
                            "PATCH",
                            item_path,
                            Some("application/merge-patch+json"),
                            Some(&stamped),
                        )
                        .await?;
                    expect_ok(&patched, "PATCH", item_path)?;
                    return Ok(());
                }
                expect_ok(&created, "POST", collection_path)?;
                Ok(())
            }
            200 => {
                let current_hash = existing
                    .body
                    .pointer("/metadata/annotations/latchet.dev~1spec-hash")
                    .and_then(Value::as_str);
                if current_hash == Some(desired_hash.as_str()) {
                    return Ok(());
                }
                let patched = self
                    .api
                    .request(
                        "PATCH",
                        item_path,
                        Some("application/merge-patch+json"),
                        Some(&stamped),
                    )
                    .await?;
                expect_ok(&patched, "PATCH", item_path)?;
                Ok(())
            }
            other => Err(format!("GET {item_path} returned HTTP {other}")),
        }
    }

    async fn delete_if_present(&self, path: &str) -> Result<(), String> {
        let resp = self.api.request("DELETE", path, None, None).await?;
        if matches!(resp.status, 200 | 202 | 204 | 404) {
            return Ok(());
        }
        Err(format!("DELETE {path} returned HTTP {}", resp.status))
    }
}

fn hash_json(value: &Value) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    hex::encode(digest(&SHA256, &bytes).as_ref())
}

fn stamp_spec_hash(value: &mut Value, hash: &str) {
    if let Some(meta) = value.get_mut("metadata").and_then(Value::as_object_mut) {
        let annotations = meta
            .entry("annotations")
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(map) = annotations.as_object_mut() {
            map.insert(ANN_SPEC_HASH.to_owned(), Value::String(hash.to_owned()));
        }
    }
}

fn expect_ok(resp: &crate::k8s::ApiResponse, method: &str, path: &str) -> Result<(), String> {
    if (200..300).contains(&resp.status) {
        return Ok(());
    }
    let msg = resp
        .body
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("");
    Err(format!(
        "{method} {path} returned HTTP {} {msg}",
        resp.status
    ))
}

#[derive(Debug, Clone)]
struct ProxyStatusData {
    fqdn: String,
    ip6: String,
    online: bool,
}

#[derive(Debug, Clone)]
struct PodInfo {
    ip: Option<String>,
    ready: bool,
    deleting: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::config::{proxy_resource_name, LABEL_PROXY};
    use crate::credentials::{BoxFuture, StaticJoinKeyProvider};
    use crate::k8s::ApiResponse;

    #[derive(Default)]
    struct FakeK8s {
        objects: Mutex<BTreeMap<String, Value>>,
        writes: Mutex<Vec<String>>,
        fail_paths: Mutex<BTreeSet<String>>,
    }

    impl FakeK8s {
        fn insert(&self, path: &str, val: Value) {
            self.objects.lock().unwrap().insert(path.to_owned(), val);
        }

        fn get(&self, path: &str) -> Option<Value> {
            self.objects.lock().unwrap().get(path).cloned()
        }
    }

    fn merge_json(dst: &mut Value, src: &Value) {
        match (dst, src) {
            (Value::Object(d), Value::Object(s)) => {
                for (k, v) in s {
                    if v.is_null() {
                        d.remove(k);
                    } else {
                        merge_json(d.entry(k.clone()).or_insert(Value::Null), v);
                    }
                }
            }
            (d, s) => *d = s.clone(),
        }
    }

    impl K8sApi for FakeK8s {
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
                let mut store = self.objects.lock().unwrap();
                let (base_path, query) = match path.split_once('?') {
                    Some((p, q)) => (p, Some(q)),
                    None => (path.as_str(), None),
                };
                if self.fail_paths.lock().unwrap().contains(base_path) {
                    return Ok(ApiResponse {
                        status: 409,
                        body: json!({"message": "injected conflict"}),
                    });
                }

                if method == "GET" {
                    if let Some(obj) = store.get(base_path) {
                        return Ok(ApiResponse {
                            status: 200,
                            body: obj.clone(),
                        });
                    }
                    // Collection list paths end with resource plural name.
                    let is_collection = matches!(
                        base_path.rsplit('/').next(),
                        Some(
                            "services"
                                | "deployments"
                                | "configmaps"
                                | "pods"
                                | "serviceaccounts"
                                | "roles"
                                | "rolebindings"
                                | "networkpolicies"
                                | "endpoints"
                        )
                    );
                    if is_collection {
                        let prefix = format!("{base_path}/");
                        let want_status_only = query.is_some_and(|q| q.contains("status"));
                        let items: Vec<Value> = store
                            .iter()
                            .filter(|(k, v)| {
                                let matches_prefix = if base_path == "/api/v1/services" {
                                    k.contains("/services/")
                                } else {
                                    k.starts_with(&prefix)
                                };
                                if !matches_prefix {
                                    return false;
                                }
                                if want_status_only {
                                    return v
                                        .pointer("/metadata/labels/latchet.dev~1role")
                                        .and_then(Value::as_str)
                                        == Some("status");
                                }
                                true
                            })
                            .map(|(_, v)| v.clone())
                            .collect();
                        return Ok(ApiResponse {
                            status: 200,
                            body: json!({
                                "metadata": { "resourceVersion": "42" },
                                "items": items
                            }),
                        });
                    }
                    return Ok(ApiResponse {
                        status: 404,
                        body: json!({}),
                    });
                }

                if method == "POST" {
                    self.writes
                        .lock()
                        .unwrap()
                        .push(format!("POST {base_path}"));
                    let obj = body.unwrap();
                    let name = obj
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap()
                        .to_owned();
                    let item_path = format!("{base_path}/{name}");
                    if store.contains_key(&item_path) {
                        return Ok(ApiResponse {
                            status: 409,
                            body: json!({}),
                        });
                    }
                    store.insert(item_path, obj.clone());
                    return Ok(ApiResponse {
                        status: 201,
                        body: obj,
                    });
                }

                if method == "PATCH" {
                    self.writes
                        .lock()
                        .unwrap()
                        .push(format!("PATCH {base_path}"));
                    let target_path = base_path.strip_suffix("/status").unwrap_or(base_path);
                    let Some(existing) = store.get_mut(target_path) else {
                        return Ok(ApiResponse {
                            status: 404,
                            body: json!({}),
                        });
                    };
                    merge_json(existing, &body.unwrap());
                    return Ok(ApiResponse {
                        status: 200,
                        body: existing.clone(),
                    });
                }

                if method == "DELETE" {
                    if store.remove(base_path).is_some() {
                        return Ok(ApiResponse {
                            status: 200,
                            body: json!({}),
                        });
                    }
                    return Ok(ApiResponse {
                        status: 404,
                        body: json!({}),
                    });
                }

                Err(format!("unsupported test method {method}"))
            })
        }
    }

    fn test_cfg() -> OperatorConfig {
        OperatorConfig {
            cluster_name: "lab".to_owned(),
            proxy_namespace: "latchet-system".to_owned(),
            watch_namespace: None,
            proxy_image: "ghcr.io/latchet-dev/latchet:0.2.0".to_owned(),
            proxy_image_pull_policy: "IfNotPresent".to_owned(),
            proxy_cpu_request: "25m".to_owned(),
            proxy_memory_request: "32Mi".to_owned(),
            proxy_memory_limit: "256Mi".to_owned(),
            resync_seconds: 30,
            manage_network_policies: true,
        }
    }

    #[tokio::test]
    async fn reconciles_lb_status_writeback_and_waits_for_pod_logout_before_finalizer_removal() {
        let api = Arc::new(FakeK8s::default());
        let creds = Arc::new(
            StaticJoinKeyProvider::new(
                "latchet-operator-join".to_owned(),
                "LATCHET_JOIN".to_owned(),
            )
            .unwrap(),
        );
        let rec = Reconciler::new(Arc::clone(&api), creds, test_cfg());

        let svc_path = "/api/v1/namespaces/shop/services/web";
        api.insert(
            svc_path,
            json!({
                "metadata": {
                    "namespace": "shop",
                    "name": "web",
                    "uid": "uid-lb-1"
                },
                "spec": {
                    "type": "LoadBalancer",
                    "loadBalancerClass": "latchet.dev/lb",
                    "clusterIP": "10.43.0.22",
                    "ports": [{"name": "http", "port": 80, "protocol": "TCP"}]
                }
            }),
        );

        let proxy = proxy_resource_name("shop", "web");
        let names = ProxyResourceNames::for_proxy(&proxy);

        // First reconcile creates proxy resources and adds finalizer, waiting for status.
        let s1 = rec.reconcile_all().await.unwrap();
        assert_eq!(s1.active_services, 1);
        assert!(s1.needs_fast_requeue);
        assert!(api
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                names.deployment
            ))
            .is_some());
        assert_eq!(
            api.get(svc_path).unwrap()["metadata"]["finalizers"],
            json!([FINALIZER])
        );

        // Simulate proxy pod joining and patching its status ConfigMap.
        api.insert(
            &format!(
                "/api/v1/namespaces/latchet-system/configmaps/{}",
                names.status_map
            ),
            json!({
                "metadata": {
                    "name": names.status_map,
                    "namespace": "latchet-system",
                    "labels": {
                        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                        LABEL_PROXY: proxy,
                        LABEL_ROLE: "status"
                    }
                },
                "data": {
                    "name": "web-shop",
                    "suffix": "latchet.internal",
                    "fqdn": "web-shop.latchet.internal",
                    "ip6": "fd00::abcd",
                    "online": "true"
                }
            }),
        );
        api.insert(
            &format!(
                "/api/v1/namespaces/latchet-system/pods/{}-pod-1",
                names.deployment
            ),
            json!({
                "metadata": {
                    "name": format!("{}-pod-1", names.deployment),
                    "namespace": "latchet-system",
                    "labels": {
                        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                        LABEL_PROXY: proxy
                    }
                },
                "status": {
                    "podIP": "10.42.0.55",
                    "conditions": [{"type": "Ready", "status": "True"}]
                }
            }),
        );

        // Second reconcile writes status.loadBalancer.ingress back to the Service.
        let s2 = rec.reconcile_all().await.unwrap();
        assert!(!s2.needs_fast_requeue);
        let svc_after = api.get(svc_path).unwrap();
        assert_eq!(
            svc_after["status"]["loadBalancer"]["ingress"],
            json!([{"hostname": "web-shop.latchet.internal", "ip": "fd00::abcd"}])
        );

        // Mark Service for deletion while pod is still alive: Deployment is deleted,
        // finalizer MUST remain until pod exits.
        let mut deleting = svc_after;
        deleting["metadata"]["deletionTimestamp"] = json!("2026-12-16T00:00:00Z");
        api.insert(svc_path, deleting);

        let s3 = rec.reconcile_all().await.unwrap();
        assert!(s3.needs_fast_requeue);
        assert!(api
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                names.deployment
            ))
            .is_none());
        assert_eq!(
            api.get(svc_path).unwrap()["metadata"]["finalizers"],
            json!([FINALIZER])
        );

        // Once the pod finishes logout and exits, child resources and finalizer are removed.
        api.objects.lock().unwrap().remove(&format!(
            "/api/v1/namespaces/latchet-system/pods/{}-pod-1",
            names.deployment
        ));

        let s4 = rec.reconcile_all().await.unwrap();
        assert!(!s4.needs_fast_requeue);
        assert_eq!(
            api.get(svc_path).unwrap()["metadata"]["finalizers"],
            json!([])
        );
        assert!(api
            .get(&format!(
                "/api/v1/namespaces/latchet-system/configmaps/{}",
                names.config_map
            ))
            .is_none());
        assert!(api
            .get(&format!(
                "/api/v1/namespaces/latchet-system/configmaps/{}",
                names.status_map
            ))
            .is_none());
        assert!(api
            .get(&format!(
                "/apis/networking.k8s.io/v1/namespaces/latchet-system/networkpolicies/{}",
                names.netpol
            ))
            .is_none());
    }

    #[tokio::test]
    async fn reconciles_egress_endpoints_and_network_policy() {
        let api = Arc::new(FakeK8s::default());
        let creds = Arc::new(
            StaticJoinKeyProvider::new(
                "latchet-operator-join".to_owned(),
                "LATCHET_JOIN".to_owned(),
            )
            .unwrap(),
        );
        let rec = Reconciler::new(Arc::clone(&api), creds, test_cfg());

        api.insert(
            "/api/v1/namespaces/app/services/private-db",
            json!({
                "metadata": {
                    "namespace": "app",
                    "name": "private-db",
                    "uid": "uid-eg-1",
                    "annotations": {
                        "latchet.dev/target": "db:5432",
                        "latchet.dev/allow-from": "app=backend"
                    }
                },
                "spec": {
                    "type": "ClusterIP",
                    "ports": [{"name": "pg", "port": 5432, "protocol": "TCP"}]
                }
            }),
        );
        let proxy = proxy_resource_name("app", "private-db");
        let names = ProxyResourceNames::for_proxy(&proxy);

        // Before proxy pod is Ready, Endpoints has empty subsets and requeues fast.
        let s1 = rec.reconcile_all().await.unwrap();
        assert!(s1.needs_fast_requeue);
        assert_eq!(
            api.get("/api/v1/namespaces/app/endpoints/private-db")
                .unwrap()["subsets"],
            json!([])
        );

        // Once proxy pod is Ready with podIP, Endpoints points to it.
        api.insert(
            &format!(
                "/api/v1/namespaces/latchet-system/pods/{}-pod-1",
                names.deployment
            ),
            json!({
                "metadata": {
                    "name": format!("{}-pod-1", names.deployment),
                    "namespace": "latchet-system",
                    "labels": {
                        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                        LABEL_PROXY: proxy
                    }
                },
                "status": {
                    "podIP": "10.42.0.77",
                    "conditions": [{"type": "Ready", "status": "True"}]
                }
            }),
        );
        let s2 = rec.reconcile_all().await.unwrap();
        assert!(!s2.needs_fast_requeue);
        let ep = api
            .get("/api/v1/namespaces/app/endpoints/private-db")
            .unwrap();
        assert_eq!(ep["subsets"][0]["addresses"][0]["ip"], "10.42.0.77");
        assert_eq!(ep["subsets"][0]["ports"][0]["port"], 5432);

        // Steady-state reconcile must issue zero writes (spec-hash idempotency).
        api.writes.lock().unwrap().clear();
        let s3 = rec.reconcile_all().await.unwrap();
        assert!(!s3.needs_fast_requeue);
        assert!(
            api.writes.lock().unwrap().is_empty(),
            "unexpected writes: {:?}",
            api.writes.lock().unwrap()
        );

        // Deleting the egress Service removes Deployment, waits for pod exit, then
        // removes managed Endpoints, NetworkPolicy, and finalizer.
        let mut svc = api
            .get("/api/v1/namespaces/app/services/private-db")
            .unwrap();
        svc["metadata"]["deletionTimestamp"] = json!("2026-12-16T00:00:00Z");
        api.insert("/api/v1/namespaces/app/services/private-db", svc);
        let s4 = rec.reconcile_all().await.unwrap();
        assert!(s4.needs_fast_requeue);
        api.objects.lock().unwrap().remove(&format!(
            "/api/v1/namespaces/latchet-system/pods/{}-pod-1",
            names.deployment
        ));
        let s5 = rec.reconcile_all().await.unwrap();
        assert!(!s5.needs_fast_requeue);
        assert!(api
            .get("/api/v1/namespaces/app/endpoints/private-db")
            .is_none());
        assert_eq!(
            api.get("/api/v1/namespaces/app/services/private-db")
                .unwrap()["metadata"]["finalizers"],
            json!([])
        );
    }

    #[tokio::test]
    async fn removing_expose_annotation_tears_down_proxy_and_keeps_service() {
        let api = Arc::new(FakeK8s::default());
        let creds = Arc::new(
            StaticJoinKeyProvider::new(
                "latchet-operator-join".to_owned(),
                "LATCHET_JOIN".to_owned(),
            )
            .unwrap(),
        );
        let rec = Reconciler::new(Arc::clone(&api), creds, test_cfg());
        let svc_path = "/api/v1/namespaces/default/services/web";
        api.insert(
            svc_path,
            json!({
                "metadata": {
                    "namespace": "default",
                    "name": "web",
                    "uid": "uid-exp-1",
                    "annotations": { "latchet.dev/expose": "true" }
                },
                "spec": {
                    "clusterIP": "10.43.0.15",
                    "ports": [{"port": 80, "protocol": "TCP"}]
                }
            }),
        );
        let proxy = proxy_resource_name("default", "web");
        let names = ProxyResourceNames::for_proxy(&proxy);

        rec.reconcile_all().await.unwrap();
        assert!(api
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                names.deployment
            ))
            .is_some());

        // Remove latchet.dev/expose annotation from the live Service.
        let mut svc = api.get(svc_path).unwrap();
        svc["metadata"]["annotations"] = json!({});
        api.insert(svc_path, svc);

        rec.reconcile_all().await.unwrap();
        assert!(api
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                names.deployment
            ))
            .is_none());
        assert_eq!(
            api.get(svc_path).unwrap()["metadata"]["finalizers"],
            json!([])
        );
    }

    #[tokio::test]
    async fn single_service_failure_does_not_block_other_services() {
        let api = Arc::new(FakeK8s::default());
        let creds = Arc::new(
            StaticJoinKeyProvider::new(
                "latchet-operator-join".to_owned(),
                "LATCHET_JOIN".to_owned(),
            )
            .unwrap(),
        );
        let rec = Reconciler::new(Arc::clone(&api), creds, test_cfg());

        // First service (alphabetically `aaa`) will hit an injected 409 on finalizer PATCH.
        api.insert(
            "/api/v1/namespaces/default/services/aaa-broken",
            json!({
                "metadata": {
                    "namespace": "default",
                    "name": "aaa-broken",
                    "uid": "uid-broken",
                    "resourceVersion": "10",
                    "annotations": { "latchet.dev/expose": "true" }
                },
                "spec": {
                    "clusterIP": "10.43.0.30",
                    "ports": [{"port": 80, "protocol": "TCP"}]
                }
            }),
        );
        api.insert(
            "/api/v1/namespaces/default/services/zzz-healthy",
            json!({
                "metadata": {
                    "namespace": "default",
                    "name": "zzz-healthy",
                    "uid": "uid-healthy",
                    "resourceVersion": "11",
                    "annotations": { "latchet.dev/expose": "true" }
                },
                "spec": {
                    "clusterIP": "10.43.0.31",
                    "ports": [{"port": 80, "protocol": "TCP"}]
                }
            }),
        );
        api.fail_paths
            .lock()
            .unwrap()
            .insert("/api/v1/namespaces/default/services/aaa-broken".to_owned());

        let summary = rec.reconcile_all().await.unwrap();
        assert_eq!(summary.active_services, 2);
        assert!(summary.needs_fast_requeue);

        let healthy_proxy = proxy_resource_name("default", "zzz-healthy");
        let healthy_names = ProxyResourceNames::for_proxy(&healthy_proxy);
        assert!(api
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                healthy_names.deployment
            ))
            .is_some());
    }
}
