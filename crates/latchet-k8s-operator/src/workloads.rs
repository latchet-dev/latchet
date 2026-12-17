//! Isolated ephemeral workloads. Credentials are references, never secret data.
use crate::{
    config::OperatorConfig,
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
    loop {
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
                if item["metadata"]["deletionTimestamp"].is_null()
                    && reconcile(&*api, &cfg, &secret, &key, item).await.is_none()
                {
                    tracing::warn!("Could not reconcile a Connector. Check its name, ranges and operator permissions.");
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
        tokio::time::sleep(Duration::from_secs(5)).await;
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
            tracing::warn!("Invalid Connector CIDR. Correct spec.cidrs to start the router.");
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
