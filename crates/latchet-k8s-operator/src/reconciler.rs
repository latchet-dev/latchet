//! Kubernetes Service reconciler for Latchet proxy Deployments.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use tracing::{debug, info, warn};

use crate::config::{
    K8sService, OperatorConfig, ProxyMode, ServiceDisposition, ServicePlan, FINALIZER,
    LABEL_MANAGED_BY, LABEL_ROLE, LABEL_SVC_NAME, LABEL_SVC_NAMESPACE, MANAGED_BY_VALUE,
};

const ANN_SPEC_HASH: &str = "latchet.dev/spec-hash";
use crate::credentials::{
    classify_credential_error, CredentialProvider, ProxyIdentityRequest, ProxyJoinSource,
};
use crate::events::{Reporter, Subject};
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
    /// Earliest renewal deadline across all issued credentials.
    pub renew_at: Option<std::time::SystemTime>,
}

impl ReconcileSummary {
    fn schedule_renewal(&mut self, expiry: u64) {
        use std::time::{Duration, UNIX_EPOCH};
        if let Some(deadline) =
            UNIX_EPOCH.checked_add(Duration::from_secs(expiry.saturating_sub(30)))
        {
            self.renew_at = Some(self.renew_at.map_or(deadline, |old| old.min(deadline)));
        }
    }
}

/// Reconciles Kubernetes Services to isolated per-Service Latchet proxy Deployments.
pub struct Reconciler<A: K8sApi> {
    api: Arc<A>,
    creds: Arc<dyn CredentialProvider>,
    cfg: OperatorConfig,
    events: Reporter,
}

impl<A: K8sApi> Reconciler<A> {
    /// Creates a reconciler backed by `api` and `creds`.
    pub fn new(api: Arc<A>, creds: Arc<dyn CredentialProvider>, cfg: OperatorConfig) -> Self {
        Self {
            api,
            creds,
            cfg,
            events: Reporter::default(),
        }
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
        let (raw_services, resource_version) = self.list(&self.services_list_path()).await?;
        let mut status_maps = self.list_status_config_maps().await?;
        let mut proxy_pods = self.list_proxy_pods().await?;
        let mut existing_proxies = self.list_managed_proxies().await?;

        let mut active_proxies = BTreeSet::new();
        let mut cleaned_proxies = BTreeSet::new();
        let mut summary = ReconcileSummary {
            resource_version,
            active_services: 0,
            needs_fast_requeue: false,
            renew_at: None,
        };
        self.events.begin_pass();
        // A second node with a taken name silently joins under a suffix.
        let mut owners: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for raw in &raw_services {
            if let Ok(svc) = K8sService::from_json(raw) {
                if let ServiceDisposition::Manage(plan) = svc.classify(&self.cfg.cluster_name) {
                    owners
                        .entry(plan.node_name.as_str().to_owned())
                        .or_default()
                        .push(format!("{}/{}", svc.namespace, svc.name));
                }
            }
        }

        for raw in &raw_services {
            let svc = match K8sService::from_json(raw) {
                Ok(s) => s,
                Err(error) => {
                    warn!(%error, "skipping unreadable Service item");
                    continue;
                }
            };
            let disposition = svc.classify(&self.cfg.cluster_name);
            // Resource names carry a short hash, so a Service can be named to
            // collide with another one. It must not change or remove the
            // proxy that belongs to the other.
            if !matches!(disposition, ServiceDisposition::Ignored) {
                let me = (svc.namespace.clone(), svc.name.clone());
                let base = crate::config::proxy_resource_name(&svc.namespace, &svc.name);
                let taken = numbered_proxies(&svc)
                    .chain([base])
                    .find_map(|name| existing_proxies.get(&name).filter(|owner| **owner != me));
                if let Some((namespace, name)) = taken {
                    let message = format!(
                        "Service {}/{} gets the same proxy name as Service {namespace}/{name}. Rename one of them.",
                        svc.namespace, svc.name
                    );
                    self.report(&svc, "ProxyNameInUse", &message).await;
                    // Only one of the names has to collide. What this Service
                    // already runs under the others stays.
                    if !matches!(disposition, ServiceDisposition::Cleanup { .. }) {
                        active_proxies.extend(
                            existing_proxies
                                .iter()
                                .filter(|(_, owner)| **owner == me)
                                .map(|(proxy, _)| proxy.clone()),
                        );
                    }
                    if svc.deleting && svc.has_finalizer() {
                        if let Err(error) = self.remove_finalizer(&svc).await {
                            warn!(service=%svc.name,%error,"failed removing Service finalizer; will retry");
                            summary.needs_fast_requeue = true;
                        }
                    }
                    continue;
                }
            }
            match disposition {
                ServiceDisposition::Ignored => {}
                ServiceDisposition::Invalid { reason } => {
                    // A bad edit is not a request to remove the last working proxies.
                    active_proxies.insert(crate::config::proxy_resource_name(
                        &svc.namespace,
                        &svc.name,
                    ));
                    active_proxies.extend(numbered_proxies(&svc));
                    self.report(&svc, "InvalidConfiguration", &reason).await;
                }
                ServiceDisposition::Cleanup {
                    proxy_name,
                    has_finalizer,
                    clear_lb_status,
                    refused,
                } => {
                    if let Some(reason) = refused {
                        self.report(&svc, "InvalidConfiguration", &reason).await;
                        let running = numbered_proxies(&svc).chain([proxy_name.clone()]).any(|p| {
                            existing_proxies.contains_key(&p) || proxy_pods.contains_key(&p)
                        });
                        if !has_finalizer && !running {
                            continue;
                        }
                    }
                    let mut waiting = false;
                    for replica in numbered_proxies(&svc) {
                        if existing_proxies.contains_key(&replica)
                            || proxy_pods.contains_key(&replica)
                        {
                            cleaned_proxies.insert(replica.clone());
                            match self.teardown_proxy(&replica, &proxy_pods, None).await {
                                Ok(done) => waiting |= !done,
                                Err(error) => {
                                    warn!(proxy=%replica,%error,"failed cleaning up replica");
                                    waiting = true;
                                }
                            }
                        }
                    }
                    if waiting {
                        summary.needs_fast_requeue = true;
                        continue;
                    }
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
                    let node = plan.node_name.as_str();
                    if let Some(all) = owners.get(node).filter(|all| all.len() > 1) {
                        let message = format!(
                            "Node name `{node}` is used by Services {}. Only one of them gets it, and rules that name `{node}` do not match the others. Set a different latchet.dev/node-name on each.",
                            all.join(" and ")
                        );
                        self.report(&svc, "DuplicateNodeName", &message).await;
                    }
                    if !plan.requested_tags.is_empty() && self.creds.kind() == "static-join-secret"
                    {
                        let message = format!(
                            "Service {}/{}: latchet.dev/tags is ignored with a join Secret. Tags come from the join key.",
                            svc.namespace, svc.name
                        );
                        self.report(&svc, "TagsIgnored", &message).await;
                    }
                    let mut plans = Vec::new();
                    for i in 0..plan.replicas {
                        let mut replica = (*plan).clone();
                        if plan.service_group.is_some() {
                            replica.proxy_name = crate::config::proxy_resource_name(
                                &plan.namespace,
                                &format!("{}#{i}", plan.name),
                            );
                            replica.node_name = latchet_proto::identity::NodeName::parse(&format!(
                                "{}-{i}",
                                plan.node_name.as_str()
                            ))
                            .map_err(|e| e.to_string())?;
                        }
                        plans.push(replica);
                    }
                    active_proxies.extend(plans.iter().map(|p| p.proxy_name.clone()));
                    for replica in &plans {
                        existing_proxies
                            .entry(replica.proxy_name.clone())
                            .or_insert_with(|| (svc.namespace.clone(), svc.name.clone()));
                    }
                    // Explicit replicas use numbered resources, including replicas=1.
                    // Keep the other layout until the replacement can serve traffic.
                    let previous: Vec<_> = if plan.service_group.is_some() {
                        vec![plan.proxy_name.clone()]
                    } else {
                        numbered_proxies(&svc).collect()
                    };
                    let migrating = previous
                        .iter()
                        .any(|name| existing_proxies.contains_key(name));
                    // A node and a service cannot own the same DNS label.
                    // Never retire the only owner to make a reservation succeed.
                    if migrating
                        && plan.service_group.is_some()
                        && status_maps
                            .get(&plan.proxy_name)
                            .and_then(|s| s.fqdn.split_once('.'))
                            .is_none_or(|(label, _)| label == plan.node_name.as_str())
                    {
                        active_proxies.extend(previous);
                        let message = format!(
                            "Service {}/{}: keeping the standalone proxy, which holds node name `{}`. Choose a different node name, or stop publishing, wait for the name to be released, then reserve it and publish replicas.",
                            svc.namespace, svc.name, plan.node_name.as_str()
                        );
                        self.report(&svc, "NodeNameInUse", &message).await;
                        continue;
                    }
                    if !svc.has_finalizer() {
                        if let Err(error) = self.add_finalizer(&svc).await {
                            active_proxies.extend(previous);
                            warn!(service=%svc.name,%error,"failed adding Service finalizer");
                            summary.needs_fast_requeue = true;
                            continue;
                        }
                    }
                    for pod in plans
                        .iter()
                        .filter_map(|p| proxy_pods.get(&p.proxy_name))
                        .flatten()
                    {
                        self.events
                            .check_pod(&*self.api, service_subject(&svc), &pod.object)
                            .await;
                    }
                    for replica in &plans {
                        let remint_trigger = proxy_pods
                            .get(&replica.proxy_name)
                            .and_then(|pods| exhausted_pod_termination_key(pods));
                        let result = self
                            .reconcile_proxy(replica, remint_trigger.as_deref(), &mut summary)
                            .await;
                        if replica.mode == ProxyMode::Egress {
                            if let Some(pods) = proxy_pods.get_mut(&replica.proxy_name) {
                                for pod in pods {
                                    pod.ready &= result.is_ok()
                                        && pod.service_uid.as_deref() == Some(replica.uid.as_str())
                                        && pod.group.as_deref()
                                            == replica.service_group.as_ref().map(|g| g.as_str())
                                        && pod.egress_revision.as_ref() == result.as_ref().ok();
                                }
                            }
                        }
                        if let Err(error) = result {
                            status_maps.remove(&replica.proxy_name);
                            let (reason, message) = classify_credential_error(&error);
                            if reason != "ProvisionFailed" {
                                self.report(&svc, reason, message).await;
                            }
                            warn!(service=%svc.name,proxy=%replica.proxy_name,%error,"failed reconciling proxy");
                            summary.needs_fast_requeue = true;
                        }
                    }
                    if migrating
                        && !plans.iter().any(|p| {
                            status_maps.get(&p.proxy_name).is_some_and(|s| s.online)
                                && proxy_pods.get(&p.proxy_name).is_some_and(|pods| {
                                    pods.iter().any(|pod| {
                                        pod.ready
                                            && !pod.deleting
                                            && pod.service_uid.as_deref() == Some(p.uid.as_str())
                                            && pod.group.as_deref()
                                                == p.service_group.as_ref().map(|g| g.as_str())
                                    })
                                })
                        })
                    {
                        active_proxies.extend(previous);
                        summary.needs_fast_requeue = true;
                        continue;
                    }
                    match self
                        .reconcile_status(&svc, &status_maps, &proxy_pods, &plans)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            active_proxies.extend(previous);
                            summary.needs_fast_requeue = true;
                        }
                        Err(error) => {
                            active_proxies.extend(previous);
                            warn!(service=%svc.name,%error,"failed updating Service status");
                            summary.needs_fast_requeue = true;
                        }
                    }
                }
            }
        }
        // Garbage-collect any managed proxy resources whose owner Service vanished.
        for orphan in existing_proxies.into_keys() {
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

        self.events.end_pass();
        Ok(summary)
    }

    async fn report(&self, svc: &K8sService, reason: &str, message: &str) {
        self.events
            .warn(&*self.api, service_subject(svc), reason, message)
            .await;
    }

    async fn reconcile_proxy(
        &self,
        plan: &ServicePlan,
        remint_trigger: Option<&str>,
        summary: &mut ReconcileSummary,
    ) -> Result<String, String> {
        let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
        let ns = &self.cfg.proxy_namespace;

        let (join_secret_name, join_secret_key, join_scope) = self
            .ensure_join_secret(plan, &names, remint_trigger, summary)
            .await?;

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

        let mut dep = build_deployment(&self.cfg, plan, &join_secret_name, &join_secret_key);
        if let Some(group) = &plan.service_group {
            dep["spec"]["template"]["metadata"]["labels"]["latchet.dev/service-group"] =
                json!(group.as_str());
        }
        // Secret changes alone do not restart pods that joined with older grants.
        if let Some(scope) = join_scope {
            dep["spec"]["template"]["metadata"]["annotations"]["latchet.dev/join-scope"] =
                json!(scope);
        }
        let mut revision = String::new();
        if plan.mode == ProxyMode::Egress {
            let template = &mut dep["spec"]["template"];
            revision = hash_json(&json!([
                template,
                build_config_map(&self.cfg, plan)["data"]
            ]));
            template["metadata"]["annotations"]["latchet.dev/egress-revision"] = json!(revision);
        }
        let created = self
            .apply_object(
                &format!("/apis/apps/v1/namespaces/{ns}/deployments"),
                &format!(
                    "/apis/apps/v1/namespaces/{ns}/deployments/{}",
                    names.deployment
                ),
                &dep,
            )
            .await?;
        if created {
            info!(
                "creating node {} for Service {}/{}",
                plan.node_name.as_str(),
                plan.namespace,
                plan.name
            );
        }

        Ok(revision)
    }

    async fn reconcile_status(
        &self,
        svc: &K8sService,
        status_maps: &BTreeMap<String, ProxyStatusData>,
        proxy_pods: &BTreeMap<String, Vec<PodInfo>>,
        plans: &[ServicePlan],
    ) -> Result<bool, String> {
        let plan = &plans[0];
        let mut converged = true;

        if plan.mode == ProxyMode::LoadBalancer {
            match plans
                .iter()
                .filter(|p| {
                    p.service_group.as_ref().is_none_or(|group| {
                        proxy_pods.get(&p.proxy_name).is_some_and(|pods| {
                            pods.iter().any(|pod| {
                                pod.ready
                                    && !pod.deleting
                                    && pod.group.as_deref() == Some(group.as_str())
                                    && pod.service_uid.as_deref() == Some(p.uid.as_str())
                            })
                        })
                    })
                })
                .filter_map(|p| status_maps.get(&p.proxy_name))
                .find(|s| s.online && !s.fqdn.is_empty() && !s.ip6.is_empty())
            {
                Some(status) => {
                    let (fqdn, ip) = match &plan.service_group {
                        Some(group) => {
                            let (_, suffix) = status
                                .fqdn
                                .split_once('.')
                                .ok_or("Missing network suffix")?;
                            (group.with_suffix(suffix), None)
                        }
                        None => (status.fqdn.clone(), Some(status.ip6.clone())),
                    };
                    let desired = vec![(Some(fqdn.clone()), ip.clone())];
                    if svc.lb_ingress != desired {
                        self.patch_lb_status(svc, Some((&fqdn, ip.as_deref().unwrap_or_default())))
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
            let ips: Vec<_> = plans
                .iter()
                .filter_map(|p| proxy_pods.get(&p.proxy_name))
                .flatten()
                .filter(|p| p.ready && !p.deleting)
                .filter_map(|p| p.ip.as_deref())
                .collect();
            let ready_ip = ips.first().copied();
            let mut ep = build_egress_endpoints(plan, ready_ip);
            if ready_ip.is_some() {
                ep["subsets"][0]["addresses"] =
                    json!(ips.iter().map(|ip| json!({"ip":ip})).collect::<Vec<_>>());
            }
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
            if ep.status != 404 {
                expect_ok(&ep, "GET", &ep_path)?;
            }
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
        remint_trigger: Option<&str>,
        summary: &mut ReconcileSummary,
    ) -> Result<(String, String, Option<String>), String> {
        let req = ProxyIdentityRequest::from_plan(&self.cfg.cluster_name, plan);
        let issuer = self.creds.scope_id()?;
        let scope = json!([
            issuer,
            req.cluster,
            req.namespace,
            req.service,
            req.service_uid,
            req.node_name,
            req.service_group,
            req.mode.as_str(),
            req.requested_tags
        ])
        .to_string();
        let minted_path = format!(
            "/api/v1/namespaces/{}/secrets/{}",
            self.cfg.proxy_namespace, names.minted_join_secret
        );
        let mut previous = None;
        let mut reminted_for = None;
        if self.creds.kind() != "static-join-secret" {
            let existing = self.api.request("GET", &minted_path, None, None).await?;
            if existing.status == 200 {
                let annotations = &existing.body["metadata"]["annotations"];
                self.revoke_previous(&minted_path, annotations).await?;
                let needs_remint_for_pod = remint_trigger.is_some_and(|trigger| {
                    annotations["latchet.dev/reminted-for"].as_str() != Some(trigger)
                });
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|e| e.to_string())?
                    .as_secs();
                if !needs_remint_for_pod {
                    if let Some(expiry) = annotations["latchet.dev/join-expiry"]
                        .as_str()
                        .and_then(|s| s.parse::<u64>().ok())
                        .filter(|&t| {
                            t > now + 30
                                && annotations["latchet.dev/join-scope"].as_str()
                                    == Some(scope.as_str())
                        })
                    {
                        summary.schedule_renewal(expiry);
                        return Ok((
                            names.minted_join_secret.clone(),
                            "LATCHET_JOIN".to_owned(),
                            Some(scope),
                        ));
                    }
                } else {
                    reminted_for = remint_trigger.map(str::to_owned);
                }
                previous = annotations["latchet.dev/cloud-key-id"]
                    .as_str()
                    .map(|id| (id.to_owned(), annotations["latchet.dev/issuer"].clone()));
            } else if existing.status != 404 {
                expect_ok(&existing, "GET", &minted_path)?;
            }
        }
        match self.creds.provision(&req).await? {
            ProxyJoinSource::SharedSecret { secret_name, key } => Ok((secret_name, key, None)),
            ProxyJoinSource::MintedKey {
                token,
                key_id,
                expires_at,
                ..
            } => {
                if let Some(t) = expires_at {
                    summary.schedule_renewal(t);
                }
                let mut secret =
                    build_minted_join_secret(&self.cfg, plan, token.as_str(), key_id.as_deref());
                let annotations = &mut secret["metadata"]["annotations"];
                annotations["latchet.dev/issuer"] = json!(issuer);
                if let Some((old, old_issuer)) = previous {
                    annotations["latchet.dev/previous-key-id"] = json!(old);
                    annotations["latchet.dev/previous-issuer"] = old_issuer;
                }
                if let Some(trigger) = reminted_for {
                    annotations["latchet.dev/reminted-for"] = json!(trigger);
                }
                annotations["latchet.dev/join-scope"] = json!(scope);
                annotations["latchet.dev/join-expiry"] =
                    json!(expires_at.unwrap_or(u64::MAX).to_string());
                self.apply_object(
                    &format!("/api/v1/namespaces/{}/secrets", self.cfg.proxy_namespace),
                    &minted_path,
                    &secret,
                )
                .await?;
                // A replacement token may own the old key. Mint first so the
                // control plane can transfer the existing replica name.
                self.revoke_previous(&minted_path, &secret["metadata"]["annotations"])
                    .await?;
                Ok((
                    names.minted_join_secret.clone(),
                    "LATCHET_JOIN".to_owned(),
                    Some(scope),
                ))
            }
        }
    }

    // Keep the old ID until revocation succeeds, including across restarts.
    async fn revoke_previous(&self, path: &str, annotations: &Value) -> Result<(), String> {
        let Some(id) = annotations["latchet.dev/previous-key-id"].as_str() else {
            return Ok(());
        };
        let issuer = self.creds.scope_id()?;
        self.creds
            .revoke(
                id,
                annotations["latchet.dev/previous-issuer"].as_str() != Some(issuer.as_str()),
            )
            .await?;
        let patch = json!({"metadata":{"annotations":{"latchet.dev/previous-key-id":null,"latchet.dev/previous-issuer":null}}});
        let resp = self
            .api
            .request(
                "PATCH",
                path,
                Some("application/merge-patch+json"),
                Some(&patch),
            )
            .await?;
        expect_ok(&resp, "PATCH", path)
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
                    let issuer = self.creds.scope_id()?;
                    let previous_account =
                        resp.body["metadata"]["annotations"]["latchet.dev/issuer"].as_str()
                            != Some(issuer.as_str());
                    self.creds.revoke(key_id, previous_account).await?;
                }
                self.revoke_previous(&minted_path, &resp.body["metadata"]["annotations"])
                    .await?;
                self.delete_if_present(&minted_path).await?;
            } else if resp.status != 404 {
                expect_ok(&resp, "GET", &minted_path)?;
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
            if ep.status != 404 {
                expect_ok(&ep, "GET", &ep_path)?;
            }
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
            Some((fqdn, "")) => json!({"ingress":[{"hostname":fqdn}]}),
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
        let (list, _) = self.list(&path).await?;
        let mut out = BTreeMap::new();
        for item in &list {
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
        let (list, _) = self.list(&path).await?;
        let mut out: BTreeMap<String, Vec<PodInfo>> = BTreeMap::new();
        for item in &list {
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
                object: item.clone(),
                egress_revision: item
                    .pointer("/metadata/annotations/latchet.dev~1egress-revision")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                group: item
                    .pointer("/metadata/labels/latchet.dev~1service-group")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                service_uid: item
                    .pointer("/metadata/labels/latchet.dev~1service-uid")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                ip,
                ready,
                deleting,
            });
        }
        Ok(out)
    }

    /// Every proxy this operator made, with the namespace and name of the
    /// Service it belongs to.
    async fn list_managed_proxies(&self) -> Result<BTreeMap<String, (String, String)>, String> {
        let mut labels = format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}");
        if let Some(ns) = &self.cfg.watch_namespace {
            labels.push_str(&format!(",{LABEL_SVC_NAMESPACE}={ns}"));
        }
        let selector = encode_query_value(&labels);
        let ns = &self.cfg.proxy_namespace;
        let mut proxies = BTreeMap::new();
        let mut paths = vec![
            format!("/apis/apps/v1/namespaces/{ns}/deployments?labelSelector={selector}"),
            format!("/api/v1/namespaces/{ns}/configmaps?labelSelector={selector}"),
            format!("/api/v1/namespaces/{ns}/serviceaccounts?labelSelector={selector}"),
        ];
        if self.creds.kind() != "static-join-secret" {
            paths.push(format!(
                "/api/v1/namespaces/{ns}/secrets?labelSelector={selector}"
            ));
        }
        for path in paths {
            let (list, _) = self.list(&path).await?;
            for item in &list {
                if let Some(proxy) = item
                    .pointer("/metadata/labels/latchet.dev~1proxy")
                    .and_then(Value::as_str)
                {
                    let label = |key: &str| {
                        item["metadata"]["labels"][key]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned()
                    };
                    proxies
                        .entry(proxy.to_owned())
                        .or_insert_with(|| (label(LABEL_SVC_NAMESPACE), label(LABEL_SVC_NAME)));
                }
            }
        }
        Ok(proxies)
    }

    // Complete the snapshot before deciding which proxies are orphaned.
    async fn list(&self, path: &str) -> Result<(Vec<Value>, Option<String>), String> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut cursor = String::new();
        let mut items = Vec::new();
        loop {
            let page = format!(
                "{path}{sep}limit=4&continue={}",
                encode_query_value(&cursor)
            );
            let mut resp = self.api.request("GET", &page, None, None).await?;
            expect_ok(&resp, "GET", path)?;
            items.append(
                resp.body["items"]
                    .as_array_mut()
                    .ok_or_else(|| format!("Missing items in {path}"))?,
            );
            let meta = &resp.body["metadata"];
            let next = meta["continue"].as_str().unwrap_or_default();
            if next.is_empty() {
                return Ok((items, meta["resourceVersion"].as_str().map(str::to_owned)));
            }
            if next == cursor || next.len() > 4096 {
                return Err(format!("Invalid continuation token for {path}"));
            }
            cursor = next.to_owned();
        }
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
    ) -> Result<bool, String> {
        let endpoints = body["kind"] == "Endpoints";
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
                if created.status == 409 && !endpoints {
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
                    return Ok(false);
                }
                expect_ok(&created, "POST", collection_path)?;
                Ok(true)
            }
            200 => {
                if endpoints
                    && existing.body["metadata"]["labels"][LABEL_MANAGED_BY] != MANAGED_BY_VALUE
                {
                    return Err(format!(
                        "Unmanaged Endpoints already exist at {item_path}. Remove them to hand the Service over to Latchet."
                    ));
                }
                let current_hash = existing
                    .body
                    .pointer("/metadata/annotations/latchet.dev~1spec-hash")
                    .and_then(Value::as_str);
                if current_hash == Some(desired_hash.as_str()) {
                    return Ok(false);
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
                Ok(false)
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

fn service_subject(svc: &K8sService) -> Subject<'_> {
    Subject {
        api_version: "v1",
        kind: "Service",
        namespace: &svc.namespace,
        name: &svc.name,
        uid: &svc.uid,
    }
}

fn numbered_proxies(svc: &K8sService) -> impl Iterator<Item = String> + '_ {
    (0..8).map(|i| crate::config::proxy_resource_name(&svc.namespace, &format!("{}#{i}", svc.name)))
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
    object: Value,
    egress_revision: Option<String>,
    group: Option<String>,
    service_uid: Option<String>,
    ip: Option<String>,
    ready: bool,
    deleting: bool,
}

/// Returns a stable `(pod_uid/finished_at)` marker when an unready, non-deleting
/// proxy pod terminated because its join key was exhausted, expired, or revoked.
/// Recording this marker on the minted Secret ensures a restarted pod receives a
/// fresh single-use key at most once per termination event.
fn exhausted_pod_termination_key(pods: &[PodInfo]) -> Option<String> {
    for pod in pods {
        if pod.ready || pod.deleting {
            continue;
        }
        let Some(status) = pod.object["status"]["containerStatuses"]
            .as_array()
            .and_then(|all| all.iter().find(|c| c["name"] == "latchet"))
            .filter(|c| c["ready"] != true)
        else {
            continue;
        };
        let pod_uid = pod.object["metadata"]["uid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| pod.object["metadata"]["name"].as_str())
            .unwrap_or("pod");
        for field in ["state", "lastState"] {
            let term = &status[field]["terminated"];
            let Some(msg) = term["message"].as_str() else {
                continue;
            };
            let code = msg
                .lines()
                .rev()
                .find_map(|l| l.strip_prefix("code: "))
                .unwrap_or_default();
            if matches!(
                code,
                "join_secret_exhausted" | "join_secret_expired" | "join_secret_revoked"
            ) {
                let finished_at = term["finishedAt"].as_str().unwrap_or("terminated");
                return Some(format!("{pod_uid}/{finished_at}"));
            }
        }
    }
    None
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

        fn events(&self) -> Vec<Value> {
            self.objects
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| k.contains("/events/"))
                .map(|(_, v)| v.clone())
                .collect()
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
                                | "secrets"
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
                        let mut items: Vec<Value> = store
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
                        // Put the second Service on a separate page.
                        let mut cursor = "";
                        if base_path == "/api/v1/services" && items.len() == 2 {
                            if query.is_some_and(|q| q.contains("continue=next%3D")) {
                                items.remove(0);
                            } else {
                                cursor = "next=";
                                items.truncate(1);
                            }
                        }
                        return Ok(ApiResponse {
                            status: 200,
                            body: json!({
                                "metadata": { "resourceVersion": "42", "continue": cursor },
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
    async fn a_restarted_pod_gets_fresh_credentials_after_expiry_or_rename() {
        struct Issuer(
            std::sync::atomic::AtomicUsize,
            Mutex<String>,
            std::sync::atomic::AtomicBool,
        );
        impl CredentialProvider for Issuer {
            fn scope_id(&self) -> Result<String, String> {
                Ok(self.1.lock().unwrap().clone())
            }
            fn kind(&self) -> &'static str {
                "hosted"
            }
            fn provision<'a>(
                &'a self,
                req: &'a ProxyIdentityRequest,
            ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
                Box::pin(async move {
                    let id = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(ProxyJoinSource::MintedKey {
                        key_id: Some(format!("{id}")),
                        token: zeroize::Zeroizing::new(format!("key-{}-{id}", req.node_name)),
                        granted_tags: vec![],
                        expires_at: Some(if id == 0 { 1 } else { 4_000_000_000 }),
                    })
                })
            }
            fn revoke<'a>(&'a self, _: &'a str, _: bool) -> BoxFuture<'a, Result<(), String>> {
                Box::pin(async move {
                    if self.2.load(std::sync::atomic::Ordering::Relaxed) {
                        Err("offline".to_owned())
                    } else {
                        Ok(())
                    }
                })
            }
        }
        let api = Arc::new(FakeK8s::default());
        let issuer = Arc::new(Issuer(
            Default::default(),
            Mutex::new("first".to_owned()),
            Default::default(),
        ));
        let rec = Reconciler::new(api.clone(), issuer.clone(), test_cfg());
        let path = "/api/v1/namespaces/shop/services/web";
        let mut svc = json!({
            "metadata":{"namespace":"shop","name":"web","uid":"service-id",
               "annotations":{"latchet.dev/expose":"true","latchet.dev/node-name":"store"}},
            "spec":{"type":"ClusterIP","clusterIP":"10.43.0.22","ports":[{"port":80,"protocol":"TCP"}]}
        });
        api.insert(path, svc.clone());
        rec.reconcile_all().await.unwrap();
        let secret = format!(
            "/api/v1/namespaces/latchet-system/secrets/{}-join",
            proxy_resource_name("shop", "web")
        );
        let expired = api.get(&secret).unwrap();
        let renewed = rec.reconcile_all().await.unwrap();
        assert_eq!(
            renewed.renew_at,
            Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(3_999_999_970))
        );
        assert_eq!(
            rec.reconcile_all().await.unwrap().renew_at,
            renewed.renew_at
        );
        let fresh = api.get(&secret).unwrap();
        assert_ne!(
            fresh["data"]["LATCHET_JOIN"],
            expired["data"]["LATCHET_JOIN"]
        );
        let deployment = format!(
            "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
            proxy_resource_name("shop", "web")
        );
        svc["metadata"]["annotations"]["latchet.dev/tags"] = json!("k8s-web");
        api.insert(path, svc.clone());
        rec.reconcile_all().await.unwrap();
        let tagged = api.get(&deployment).unwrap();
        svc["metadata"]["annotations"]
            .as_object_mut()
            .unwrap()
            .remove("latchet.dev/tags");
        api.insert(path, svc.clone());
        rec.reconcile_all().await.unwrap();
        assert_ne!(
            tagged["spec"]["template"],
            api.get(&deployment).unwrap()["spec"]["template"]
        );
        let fresh = api.get(&secret).unwrap();
        svc["metadata"]["annotations"]["latchet.dev/node-name"] = json!("catalog");
        api.insert(path, svc);
        rec.reconcile_all().await.unwrap();
        assert_ne!(
            api.get(&secret).unwrap()["data"]["LATCHET_JOIN"],
            fresh["data"]["LATCHET_JOIN"]
        );
        let previous = api.get(&deployment).unwrap();
        *issuer.1.lock().unwrap() = "second".to_owned();
        rec.reconcile_all().await.unwrap();
        assert_ne!(
            previous["spec"]["template"],
            api.get(&deployment).unwrap()["spec"]["template"]
        );
        // A failed first reconcile can leave only the Secret behind.
        api.objects
            .lock()
            .unwrap()
            .retain(|name, _| name == &secret);
        issuer.2.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(rec.reconcile_all().await.unwrap().needs_fast_requeue);
        assert!(api.get(&secret).is_some());
        issuer.2.store(false, std::sync::atomic::Ordering::Relaxed);
        rec.reconcile_all().await.unwrap();
        assert!(api.get(&secret).is_none());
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
        let deployment = api
            .get(&format!(
                "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                names.deployment
            ))
            .unwrap();
        api.insert(
            &format!(
                "/api/v1/namespaces/latchet-system/pods/{}-pod-1",
                names.deployment
            ),
            json!({
                "metadata": deployment["spec"]["template"]["metadata"],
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

        let path = "/api/v1/namespaces/app/services/private-db";
        let mut changed = api.get(path).unwrap();
        changed["metadata"]["annotations"]["latchet.dev/target"] = json!("other:5432");
        api.insert(path, changed);
        assert!(rec.reconcile_all().await.unwrap().needs_fast_requeue);
        assert_eq!(
            api.get("/api/v1/namespaces/app/endpoints/private-db")
                .unwrap()["subsets"],
            json!([])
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
        let ep = "/api/v1/namespaces/app/endpoints/private-db";
        api.fail_paths.lock().unwrap().insert(ep.into());
        rec.reconcile_all().await.unwrap();
        assert_eq!(
            api.get("/api/v1/namespaces/app/services/private-db")
                .unwrap()["metadata"]["finalizers"],
            json!([FINALIZER])
        );
        api.fail_paths.lock().unwrap().remove(ep);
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

        let mut upgrading = api.get(svc_path).unwrap();
        upgrading["metadata"]["annotations"]["latchet.dev/replicas"] = json!("1");
        let status_path = format!(
            "/api/v1/namespaces/latchet-system/configmaps/{}",
            names.status_map
        );
        let mut status = api.get(&status_path).unwrap();
        status["data"] = json!({"online":"true","fqdn":"web-default.latchet.internal"});
        api.insert(&status_path, status);
        for name in ["x".repeat(62), "web-default".to_owned()] {
            upgrading["metadata"]["annotations"]["latchet.dev/node-name"] = json!(name);
            api.insert(svc_path, upgrading.clone());
            rec.reconcile_all().await.unwrap();
            assert!(api
                .get(&format!(
                    "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
                    names.deployment
                ))
                .is_some());
        }

        let numbered = proxy_resource_name("default", "web#0");
        let deployment = format!("/apis/apps/v1/namespaces/latchet-system/deployments/{numbered}");
        assert!(api.get(&deployment).is_none());
        upgrading["metadata"]["annotations"]["latchet.dev/node-name"] = json!("store");
        api.insert(svc_path, upgrading);
        assert!(rec.reconcile_all().await.unwrap().needs_fast_requeue);
        assert!(api.get(&deployment).is_some());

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

    #[tokio::test]
    async fn bad_configuration_is_reported_once_on_the_service() {
        let api = Arc::new(FakeK8s::default());
        for (name, annotations) in [
            (
                "bad",
                json!({"latchet.dev/expose":"true","latchet.dev/replicas":"9"}),
            ),
            (
                "one",
                json!({"latchet.dev/expose":"true","latchet.dev/node-name":"web"}),
            ),
            (
                "two",
                json!({"latchet.dev/expose":"true","latchet.dev/node-name":"web"}),
            ),
        ] {
            api.insert(
                &format!("/api/v1/namespaces/default/services/{name}"),
                json!({
                    "metadata": {"namespace":"default","name":name,"uid":format!("uid-{name}"),"annotations":annotations},
                    "spec": {"clusterIP":"10.43.0.9","ports":[{"port":80}]}
                }),
            );
        }
        let creds = StaticJoinKeyProvider::new("join".into(), "LATCHET_JOIN".into()).unwrap();
        let rec = Reconciler::new(api.clone(), Arc::new(creds), test_cfg());
        rec.reconcile_all().await.unwrap();
        rec.reconcile_all().await.unwrap();

        let events: Vec<Value> = api
            .objects
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.contains("/events/"))
            .map(|(_, event)| event.clone())
            .collect();
        assert_eq!(events.len(), 3, "{events:?}");
        let message = |name: &str| {
            events
                .iter()
                .find(|e| e["involvedObject"]["name"] == name)
                .and_then(|e| e["message"].as_str())
                .unwrap()
                .to_owned()
        };
        assert!(message("bad").contains("default/bad") && message("bad").contains("`9`"));
        assert!(message("two").contains("default/one and default/two"));
    }

    #[tokio::test]
    async fn a_service_whose_proxy_name_collides_cannot_touch_the_other_proxy() {
        // Two real names whose short hashes are equal.
        let owner = ("team-a", "a-service-name-that-is-long-enough-4801");
        let other = ("team-b", "a-service-name-that-is-long-enough-f939");
        let proxy = proxy_resource_name(owner.0, owner.1);
        assert_eq!(proxy, proxy_resource_name(other.0, other.1));
        let deployment = format!("/apis/apps/v1/namespaces/latchet-system/deployments/{proxy}");
        let path = |(ns, name): (&str, &str)| format!("/api/v1/namespaces/{ns}/services/{name}");
        let service = |(ns, name): (&str, &str)| {
            json!({
                "metadata":{"namespace":ns,"name":name,"uid":format!("uid-{ns}"),
                   "annotations":{"latchet.dev/expose":"true"},
                   "finalizers":[crate::config::FINALIZER]},
                "spec":{"type":"ClusterIP","clusterIP":"10.43.0.9","ports":[{"port":80}]}
            })
        };
        for together in [false, true] {
            let api = Arc::new(FakeK8s::default());
            let creds = StaticJoinKeyProvider::new("join".into(), "LATCHET_JOIN".into()).unwrap();
            let rec = Reconciler::new(api.clone(), Arc::new(creds), test_cfg());
            let owned_by = || {
                api.get(&deployment)
                    .map(|d| d["metadata"]["labels"][LABEL_SVC_NAMESPACE].clone())
            };
            api.insert(&path(owner), service(owner));
            if !together {
                rec.reconcile_all().await.unwrap();
            }
            api.insert(&path(other), service(other));
            rec.reconcile_all().await.unwrap();
            assert_eq!(owned_by(), Some(json!("team-a")), "together: {together}");

            let mut deleted = service(other);
            deleted["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
            api.insert(&path(other), deleted);
            rec.reconcile_all().await.unwrap();
            assert_eq!(owned_by(), Some(json!("team-a")), "together: {together}");
            assert_eq!(
                api.get(&path(other)).unwrap()["metadata"]["finalizers"],
                json!([]),
                "the colliding Service can still be deleted"
            );
        }
    }

    #[tokio::test]
    async fn a_published_service_that_becomes_an_external_name_loses_its_proxy() {
        let api = Arc::new(FakeK8s::default());
        let creds = StaticJoinKeyProvider::new("join".into(), "LATCHET_JOIN".into()).unwrap();
        let rec = Reconciler::new(api.clone(), Arc::new(creds), test_cfg());
        let proxy = proxy_resource_name("shop", "web");
        let deployment = format!("/apis/apps/v1/namespaces/latchet-system/deployments/{proxy}");
        let path = "/api/v1/namespaces/shop/services/web";
        let service = |spec: Value| {
            json!({
                "metadata":{"namespace":"shop","name":"web","uid":"u1",
                   // A second mistake must not turn this into a kept proxy.
                   "annotations":{"latchet.dev/expose":"true","latchet.dev/replicas":"1"},
                   "finalizers":[crate::config::FINALIZER]},
                "spec":spec
            })
        };
        let mut plain =
            service(json!({"type":"ClusterIP","clusterIP":"10.43.0.9","ports":[{"port":80}]}));
        plain["metadata"]["annotations"] = json!({"latchet.dev/expose":"true"});
        api.insert(path, plain);
        rec.reconcile_all().await.unwrap();
        assert!(api.get(&deployment).is_some());

        let mut external = service(json!({"type":"ExternalName",
            "externalName":"db.other-team.svc.cluster.local","ports":[{"port":80}]}));
        external["metadata"]["annotations"]["latchet.dev/replicas"] = json!("99");
        api.insert(path, external);
        for _ in 0..3 {
            rec.reconcile_all().await.unwrap();
        }
        assert!(api.get(&deployment).is_none());
        assert_eq!(api.get(path).unwrap()["metadata"]["finalizers"], json!([]));
    }

    #[tokio::test]
    async fn a_collision_on_an_unused_name_leaves_the_running_proxy_alone() {
        let api = Arc::new(FakeK8s::default());
        let creds = StaticJoinKeyProvider::new("join".into(), "LATCHET_JOIN".into()).unwrap();
        let rec = Reconciler::new(api.clone(), Arc::new(creds), test_cfg());
        let at =
            |proxy: &str| format!("/apis/apps/v1/namespaces/latchet-system/deployments/{proxy}");
        let mine = at(&proxy_resource_name("shop", "web"));
        api.insert(
            "/api/v1/namespaces/shop/services/web",
            json!({
                "metadata":{"namespace":"shop","name":"web","uid":"u1",
                   "annotations":{"latchet.dev/expose":"true"},
                   "finalizers":[crate::config::FINALIZER]},
                "spec":{"type":"ClusterIP","clusterIP":"10.43.0.9","ports":[{"port":80}]}
            }),
        );
        rec.reconcile_all().await.unwrap();
        // Another Service's proxy sits under the name of a replica that this
        // Service does not run.
        let numbered = proxy_resource_name("shop", "web#3");
        let mut other = api.get(&mine).unwrap();
        other["metadata"]["name"] = json!(numbered);
        other["metadata"]["labels"]["latchet.dev/proxy"] = json!(numbered);
        other["metadata"]["labels"][LABEL_SVC_NAMESPACE] = json!("elsewhere");
        api.insert(&at(&numbered), other);
        rec.reconcile_all().await.unwrap();
        assert!(api.get(&mine).is_some());
    }

    #[tokio::test]
    async fn delegated_mode_emits_warning_events_and_remints_exhausted_pod_keys() {
        use crate::credentials::{locked_network_error_message, PREFIX_TAG_SCOPE_DENIED};
        use std::sync::atomic::{AtomicU64, Ordering};
        use zeroize::Zeroizing;

        struct FakeDelegated {
            seq: AtomicU64,
            locked: Mutex<bool>,
            revoked: Mutex<Vec<String>>,
        }

        impl CredentialProvider for FakeDelegated {
            fn kind(&self) -> &'static str {
                "delegated-control-key"
            }

            fn provision<'a>(
                &'a self,
                req: &'a ProxyIdentityRequest,
            ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
                Box::pin(async move {
                    if *self.locked.lock().unwrap() {
                        return Err(locked_network_error_message());
                    }
                    if req.requested_tags.iter().any(|t| t.as_str() == "forbidden") {
                        return Err(format!(
                            "{PREFIX_TAG_SCOPE_DENIED}requested tags [forbidden] are outside scope"
                        ));
                    }
                    let id = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
                    Ok(ProxyJoinSource::MintedKey {
                        token: Zeroizing::new(format!("latchet1.child-{id}")),
                        key_id: Some(format!("k{id}")),
                        expires_at: Some(u64::MAX),
                        granted_tags: req
                            .requested_tags
                            .iter()
                            .map(|t| t.as_str().to_owned())
                            .collect(),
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

        let api = Arc::new(FakeK8s::default());
        let creds = Arc::new(FakeDelegated {
            seq: AtomicU64::new(0),
            locked: Mutex::new(false),
            revoked: Mutex::new(Vec::new()),
        });
        let rec = Reconciler::new(api.clone(), creds.clone(), test_cfg());

        // 1. Valid tagged Service succeeds without emitting TagsIgnored.
        api.insert(
            "/api/v1/namespaces/shop/services/web",
            json!({
                "metadata": {
                    "namespace": "shop", "name": "web", "uid": "u-web",
                    "annotations": {
                        "latchet.dev/expose": "true",
                        "latchet.dev/tags": "svc-web"
                    },
                    "finalizers": [crate::config::FINALIZER]
                },
                "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.10", "ports": [{"port": 80}]}
            }),
        );
        // 2. Service requesting a tag outside DelegableScope fails closed + emits DelegationTagDenied.
        api.insert(
            "/api/v1/namespaces/shop/services/rogue",
            json!({
                "metadata": {
                    "namespace": "shop", "name": "rogue", "uid": "u-rogue",
                    "annotations": {
                        "latchet.dev/expose": "true",
                        "latchet.dev/tags": "forbidden"
                    },
                    "finalizers": [crate::config::FINALIZER]
                },
                "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.11", "ports": [{"port": 80}]}
            }),
        );
        rec.reconcile_all().await.unwrap();

        let web_proxy = proxy_resource_name("shop", "web");
        let rogue_proxy = proxy_resource_name("shop", "rogue");
        let web_secret_path = format!("/api/v1/namespaces/latchet-system/secrets/{web_proxy}-join");
        let rogue_dep_path =
            format!("/apis/apps/v1/namespaces/latchet-system/deployments/{rogue_proxy}");
        assert!(api.get(&web_secret_path).is_some());
        assert_eq!(
            api.get(&web_secret_path).unwrap()["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("k1")
        );
        assert!(api.get(&rogue_dep_path).is_none(), "rogue must fail closed");

        let events = api.events();
        assert!(
            !events.iter().any(|e| e["reason"] == "TagsIgnored"),
            "delegated mode must honor latchet.dev/tags: {events:?}"
        );
        assert!(
            events.iter().any(|e| e["reason"] == "DelegationTagDenied"),
            "expected DelegationTagDenied event: {events:?}"
        );

        // 3. Simulate pod restart hitting join_secret_exhausted -> operator re-mints once.
        api.insert(
            &format!("/api/v1/namespaces/latchet-system/pods/{web_proxy}-pod1"),
            json!({
                "metadata": {
                    "namespace": "latchet-system",
                    "name": format!("{web_proxy}-pod1"),
                    "uid": "pod-uid-1",
                    "labels": {
                        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                        LABEL_PROXY: web_proxy,
                    }
                },
                "status": {
                    "containerStatuses": [{
                        "name": "latchet",
                        "ready": false,
                        "lastState": {
                            "terminated": {
                                "finishedAt": "2026-12-26T00:00:00Z",
                                "message": "error: The join key has been used up.\ncode: join_secret_exhausted\n"
                            }
                        }
                    }]
                }
            }),
        );
        rec.reconcile_all().await.unwrap();
        assert_eq!(
            api.get(&web_secret_path).unwrap()["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("k2"),
            "exhausted single-use key should be re-minted on pod restart"
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["k1"]);

        // Reconciling again with the same pod termination does not spin-loop re-mint.
        rec.reconcile_all().await.unwrap();
        assert_eq!(
            api.get(&web_secret_path).unwrap()["metadata"]["annotations"]
                ["latchet.dev/cloud-key-id"],
            json!("k2")
        );

        // 4. Locked network rejection emits DelegationUnsupported.
        *creds.locked.lock().unwrap() = true;
        api.insert(
            "/api/v1/namespaces/shop/services/locked-svc",
            json!({
                "metadata": {
                    "namespace": "shop", "name": "locked-svc", "uid": "u-locked",
                    "annotations": {
                        "latchet.dev/expose": "true",
                        "latchet.dev/tags": "svc-web"
                    },
                    "finalizers": [crate::config::FINALIZER]
                },
                "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.12", "ports": [{"port": 80}]}
            }),
        );
        rec.reconcile_all().await.unwrap();
        assert!(
            api.events()
                .iter()
                .any(|e| e["reason"] == "DelegationUnsupported"),
            "expected DelegationUnsupported event"
        );
    }
}
