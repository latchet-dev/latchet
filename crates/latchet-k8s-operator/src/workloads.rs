//! Isolated ephemeral workloads. Credentials are references, never secret data.
use crate::{
    config::OperatorConfig,
    events::{Reporter, Subject},
    k8s::{encode_query_value, K8sApi, K8sClient},
};
use latchet_proto::{identity::NodeName, ip::Ipv4Cidr};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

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

pub async fn connectors(api: Arc<K8sClient>, cfg: OperatorConfig, secret: String, key: String) {
    let path = format!(
        "/apis/latchet.dev/v1alpha1/namespaces/{}/connectors",
        cfg.proxy_namespace
    );
    let events = Reporter::default();
    loop {
        events.begin_pass();
        // Four maximum-sized Kubernetes objects fit below the client's 8 MiB cap.
        let mut cursor = String::new();
        loop {
            let page = format!("{path}?limit=4&continue={}", encode_query_value(&cursor));
            let response = api.request("GET", &page, None, None).await;
            let Some(body) = response.ok().filter(|r| r.status == 200).map(|r| r.body) else {
                tracing::warn!("Cannot list Connectors. Check the CRD and operator permissions.");
                break;
            };
            let Some(items) = body["items"].as_array() else {
                break;
            };
            for item in items {
                if item["metadata"]["deletionTimestamp"].is_null() {
                    check(&*api, &events, &cfg, &secret, &key, item).await;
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
        events.end_pass();
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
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
    secret: &str,
    key: &str,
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
    if reconcile(api, cfg, secret, key, item).await.is_none() {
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
        events.check_pod(api, subject, pod).await;
    }
}

async fn reconcile(
    api: &impl K8sApi,
    cfg: &OperatorConfig,
    secret: &str,
    key: &str,
    item: &Value,
) -> Option<()> {
    let ns = &cfg.proxy_namespace;
    let meta = &item["metadata"];
    let name = meta["name"].as_str()?;
    NodeName::parse(name).ok()?;
    let uid = meta["uid"]
        .as_str()
        .filter(|v| v.len() == 36 && v.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))?;
    let ranges = item["spec"]["cidrs"]
        .as_array()
        .filter(|a| (1..=32).contains(&a.len()))?;
    let mut parsed = Vec::new();
    let mut replicas = 1;
    for range in ranges {
        let text = range.as_str().filter(|s| s.len() <= 18)?;
        // An invalid edit must withdraw the previous offer.
        if Ipv4Cidr::parse(text).is_err() {
            replicas = 0;
            break;
        }
        parsed.push(text);
    }
    // UID names keep a replacement separate while the old owner's children exit.
    let id = format!("router-{uid}");
    let labels = json!({"latchet.dev/connector":uid});
    let metadata = json!({"name":id,"namespace":ns,"labels":labels,
        "ownerReferences":[{"apiVersion":"latchet.dev/v1alpha1","kind":"Connector","name":name,"uid":uid,"controller":true}]});
    let mut router = container(
        cfg,
        secret,
        key,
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
    let deployment = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":metadata,
        "spec":{"replicas":replicas,"strategy":{"type":"Recreate"},"selector":{"matchLabels":labels},
        "template":{"metadata":{"labels":labels},"spec":{"automountServiceAccountToken":false,
        "containers":[router],"volumes":[state()]}}}});
    let updated = apply(
        api,
        &format!("/apis/apps/v1/namespaces/{ns}/deployments/{id}"),
        &deployment,
    )
    .await;
    (updated && policy_ready).then_some(())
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
}
