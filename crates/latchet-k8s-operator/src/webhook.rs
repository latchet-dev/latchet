//! Fail-open Pod admission. A separate observer reports missed injections,
//! including Pods admitted while the TLS listener or the operator was down.
//! Choose failurePolicy Ignore: losing a requested sidecar is preferable to
//! preventing workload recovery during an outage. Never rely on injection to
//! enforce isolation. Admission is limited to opted-in creates in one namespace.
use crate::{
    config::OperatorConfig,
    k8s::{encode_query_value, K8sApi, K8sClient},
    workloads,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use latchet_proto::{discovery::JoinCredential, identity::NodeName, limits::MAX_JOIN_TOKEN_LEN};
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot, Semaphore},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

type AdmissionCheck = (String, oneshot::Sender<bool>);
const LIMIT: usize = 256 * 1024;
const HEADER: usize = 8192;
const INJECT: &str = "/metadata/annotations/latchet.dev~1inject";

pub fn start(api: Arc<K8sClient>, cfg: OperatorConfig, ns: String) -> Result<(), String> {
    let service =
        std::env::var("LATCHET_WEBHOOK_SERVICE").map_err(|_| "Set the webhook Service name.")?;
    let period = std::env::var("LATCHET_ROTATE_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| (30..=604800).contains(n))
        .ok_or("Set the rotation interval to 30 through 604800 seconds.")?;
    let name = format!("{service}.{}", cfg.proxy_namespace);
    let dns = format!("{name}.svc");
    let path =
        format!("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/{name}");
    tokio::spawn(observe(api.clone(), ns.clone()));
    tokio::spawn(async move {
        let Ok(listener) = TcpListener::bind("0.0.0.0:8443").await else {
            tracing::error!("Cannot listen for Pod admission. Check port 8443.");
            return;
        };
        let slots = Arc::new(Semaphore::new(4));
        let cfg = Arc::new((cfg, ns));
        let (checks, pending) = mpsc::channel(4);
        tokio::spawn(check_namespace(api.clone(), cfg.1.clone(), pending));
        let (tx, mut rx) = tokio::sync::watch::channel(None::<TlsAcceptor>);
        tokio::spawn(async move {
            let mut previous = String::new();
            loop {
                if let Ok((tls, pem)) = issue(&dns) {
                    // Keep both trust anchors during API server cache propagation.
                    if publish(&api, &path, &format!("{previous}{pem}")).await {
                        if !previous.is_empty() {
                            sleep(Duration::from_secs(5)).await;
                        }
                        if tx.send(Some(tls)).is_err() {
                            return;
                        }
                        previous = pem;
                        sleep(Duration::from_secs(period)).await;
                        continue;
                    }
                }
                tracing::warn!(
                    "Cannot rotate the admission certificate. Check webhook permissions."
                );
                sleep(Duration::from_secs(5)).await;
            }
        });
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                sleep(Duration::from_secs(1)).await;
                continue;
            };
            let Some(tls) = rx.borrow_and_update().clone() else {
                continue;
            };
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let cfg = cfg.clone();
            let checks = checks.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let request = serve(tls, stream, &cfg.0, &cfg.1, checks);
                let _ = timeout(Duration::from_secs(2), request).await;
            });
        }
    });
    Ok(())
}

async fn serve(
    tls: TlsAcceptor,
    stream: tokio::net::TcpStream,
    cfg: &OperatorConfig,
    ns: &str,
    checks: mpsc::Sender<AdmissionCheck>,
) -> Option<()> {
    let mut conn = tls.accept(stream).await.ok()?;
    let mut raw = Vec::new();
    let mut buf = [0; 4096];
    let (offset, size) = loop {
        let n = conn.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.windows(4).any(|v| v == b"\r\n\r\n") {
            break framing(&raw)?;
        }
        if raw.len() >= HEADER {
            return None;
        }
    };
    let have = raw.len();
    if have > offset + size {
        return None;
    }
    raw.resize(offset + size, 0);
    conn.read_exact(&mut raw[have..]).await.ok()?;
    let (mut reply, account) = review(&raw[offset..], cfg, ns)?;
    if reply["response"]["patch"].is_string() {
        let (tx, rx) = oneshot::channel();
        checks.try_send((account, tx)).ok()?;
        let ready = rx.await.ok()?;
        if !ready {
            let response = reply["response"].as_object_mut()?;
            response.remove("patch");
            response.remove("patchType");
        }
    }
    let body = serde_json::to_vec(&reply).ok()?;
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(head.as_bytes()).await.ok()?;
    conn.write_all(&body).await.ok()?;
    conn.shutdown().await.ok()
}

// The listener never makes API calls. Batch validated requests at a fixed
// cadence so callers cannot amplify their connection rate into API traffic.
async fn check_namespace(
    api: Arc<K8sClient>,
    ns: String,
    mut pending: mpsc::Receiver<AdmissionCheck>,
) {
    loop {
        sleep(Duration::from_millis(500)).await;
        let mut batch = Vec::new();
        while batch.len() < 4 {
            let Ok(check) = pending.try_recv() else {
                break;
            };
            if !check.1.is_closed() {
                batch.push(check);
            }
        }
        if batch.is_empty() {
            continue;
        }
        // Only the fixed Secret in the configured namespace may be inspected.
        // No request field selects the credential or the API path.
        let path = format!("/api/v1/namespaces/{ns}/secrets/latchet-sidecar-join");
        let ready = api.request("GET", &path, None, None).await.is_ok_and(|r| {
            r.status == 200
                && r.body["metadata"]["deletionTimestamp"].is_null()
                && r.body["data"]["LATCHET_JOIN"]
                    .as_str()
                    .is_some_and(valid_join_key)
        });
        let ready = ready && permits_extra_container(&api, &ns).await;
        for (account, tx) in batch {
            let permitted = ready && account_permits_secret(&api, &ns, &account).await;
            let _ = tx.send(permitted);
        }
    }
}

async fn account_permits_secret(api: &K8sClient, ns: &str, account: &str) -> bool {
    if account.len() > 253 || !account.split('.').all(|s| NodeName::parse(s).is_ok()) {
        return false;
    }
    let path = format!("/api/v1/namespaces/{ns}/serviceaccounts/{account}");
    let Ok(resp) = api.request("GET", &path, None, None).await else {
        return false;
    };
    if resp.status != 200 {
        return false;
    }
    let sa = &resp.body;
    let restriction = &sa["metadata"]["annotations"]["kubernetes.io/enforce-mountable-secrets"];
    restriction.is_null()
        || restriction == "false"
        || sa["secrets"]
            .as_array()
            .is_some_and(|refs| refs.iter().any(|r| r["name"] == "latchet-sidecar-join"))
}

fn valid_join_key(encoded: &str) -> bool {
    // Allow the trailing newline of a file-backed Secret, as the CLI does.
    if encoded.len() > (MAX_JOIN_TOKEN_LEN + 2).div_ceil(3) * 4 {
        return false;
    }
    let Ok(bytes) = STANDARD.decode(encoded).map(Zeroizing::new) else {
        return false;
    };
    std::str::from_utf8(&bytes).is_ok_and(|s| JoinCredential::parse(s.trim()).is_ok())
}

// Quota admission runs after mutation. A read of remaining capacity cannot
// reserve it against concurrent creates, and Ignore cannot undo a later denial.
async fn permits_extra_container(api: &K8sClient, ns: &str) -> bool {
    for resource in ["resourcequotas", "limitranges"] {
        // Even a Pod count quota can change applicability when injection
        // moves the workload out of BestEffort. Only an empty list is safe.
        let path = format!("/api/v1/namespaces/{ns}/{resource}?limit=1");
        let Ok(resp) = api.request("GET", &path, None, None).await else {
            return false;
        };
        if resp.status != 200
            || !resp.body["items"].as_array().is_some_and(Vec::is_empty)
            || resp.body["metadata"]["continue"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        {
            return false;
        }
    }
    true
}

fn issue(dns: &str) -> Result<(TlsAcceptor, String), Box<dyn std::error::Error + Send + Sync>> {
    let mut params = rcgen::CertificateParams::new(vec![dns.to_owned()])?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(14);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?;
    Ok((TlsAcceptor::from(Arc::new(config)), cert.pem()))
}

async fn publish(api: &K8sClient, path: &str, pem: &str) -> bool {
    let patch = json!([{"op":"add","path":"/webhooks/0/clientConfig/caBundle","value":STANDARD.encode(pem)}]);
    api.request(
        "PATCH",
        path,
        Some("application/json-patch+json"),
        Some(&patch),
    )
    .await
    .is_ok_and(|r| r.status == 200)
}

/// One HTTP/1.1 request per connection, no chunking or pipelining.
pub fn framing(raw: &[u8]) -> Option<(usize, usize)> {
    let end = raw
        .get(..raw.len().min(HEADER))?
        .windows(4)
        .position(|v| v == b"\r\n\r\n")?;
    let mut lines = std::str::from_utf8(&raw[..end]).ok()?.split("\r\n");
    let request = lines
        .next()?
        .strip_prefix("POST ")?
        .strip_suffix(" HTTP/1.1")?;
    if request.split('?').next()? != "/inject" {
        return None;
    }
    let mut size = None;
    for line in lines {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if key.eq_ignore_ascii_case("content-length") {
            if size.is_some() {
                return None;
            }
            size = Some(value.trim().parse::<usize>().ok()?);
        }
    }
    Some((end + 4, size.filter(|n| (1..=LIMIT).contains(n))?))
}

pub fn review(raw: &[u8], cfg: &OperatorConfig, ns: &str) -> Option<(Value, String)> {
    if raw.len() > LIMIT {
        return None;
    }
    let input: Value = serde_json::from_slice(raw).ok()?;
    let request = &input["request"];
    let uid = request["uid"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 128)?;
    let mut response = json!({"uid":uid,"allowed":true});
    if input["apiVersion"] == "admission.k8s.io/v1"
        && input["kind"] == "AdmissionReview"
        && request["resource"]["resource"] == "pods"
        && request["resource"]["version"] == "v1"
        && request["namespace"] == ns
        && request["operation"] == "CREATE"
        && request["kind"]["kind"] == "Pod"
    {
        if let Some(patch) = inject(&request["object"], cfg, ns, uid) {
            response["patchType"] = json!("JSONPatch");
            response["patch"] = json!(STANDARD.encode(serde_json::to_vec(&patch).ok()?));
        }
    }
    let account = request["object"]["spec"]["serviceAccountName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    Some((
        json!({"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":response}),
        account.to_owned(),
    ))
}

fn port(s: &str) -> Option<u16> {
    s.parse().ok().filter(|p| *p > 0)
}

fn inject(pod: &Value, cfg: &OperatorConfig, ns: &str, uid: &str) -> Option<Value> {
    let spec = &pod["spec"];
    if pod.pointer(INJECT)? != "true"
        || !spec["resources"].is_null()
        || cfg.proxy_image.chars().any(char::is_whitespace)
        || spec["hostNetwork"] == true
        || spec["hostPID"] == true
        || spec["shareProcessNamespace"] == true
        || spec["os"]["name"] == "windows"
        || !matches!(spec["restartPolicy"].as_str(), None | Some("Always"))
    {
        return None;
    }
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        for c in spec[field].as_array().into_iter().flatten() {
            if c["name"] == "latchet"
                || c["volumeMounts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|v| v["name"] == "latchet-state")
            {
                return None;
            }
        }
    }
    let volume = workloads::state();
    let add = if spec["volumes"].is_null() {
        json!({"op":"add","path":"/spec/volumes","value":[volume]})
    } else {
        if spec["volumes"]
            .as_array()?
            .iter()
            .any(|v| v["name"] == "latchet-state")
        {
            return None;
        }
        json!({"op":"add","path":"/spec/volumes/-","value":volume})
    };
    let pod_name = pod["metadata"]["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(uid);
    let mut name = format!("pod-{pod_name}-{ns}");
    if NodeName::parse(&name).is_err() {
        name = format!("pod-{uid}");
        NodeName::parse(&name).ok()?;
    }
    if !pod_name.is_ascii() {
        return None;
    }
    let mut args = vec![
        "up".into(),
        "--ephemeral".into(),
        "--name".into(),
        name,
        "--hostname".into(),
        crate::config::registration_hostname(&cfg.cluster_name, ns, pod_name),
    ];
    let ann = &pod["metadata"]["annotations"];
    for key in ["publish", "forward"] {
        let mut seen = std::collections::BTreeSet::new();
        let Some(raw) = ann.get(format!("latchet.dev/{key}")) else {
            continue;
        };
        let raw = raw.as_str().filter(|s| s.len() <= 2048)?;
        for (i, entry) in raw.split(',').enumerate() {
            if i >= 16 {
                return None;
            }
            if key == "publish" {
                let p = port(entry)?;
                if !seen.insert(p) {
                    return None;
                }
                args.extend(["--expose".into(), format!("{p} --target 127.0.0.1:{p}")]);
            } else {
                let (local, remote) = entry.split_once('=')?;
                let (node, dest) = remote.split_once(':')?;
                NodeName::parse(node).ok()?;
                let local = port(local).filter(|p| *p >= 1024)?;
                if !seen.insert(local) {
                    return None;
                }
                args.extend([
                    "--forward".into(),
                    format!("{local} {node}:{}", port(dest)?),
                ]);
            }
        }
    }
    let mut sidecar = workloads::container(cfg, "latchet-sidecar-join", "LATCHET_JOIN", args);
    // Proxy Deployment overrides never enter admission patches: an invalid
    // quantity or request above the limit would reject the application Pod.
    sidecar["resources"] = json!({
        "requests": {"cpu": "25m", "memory": "32Mi"},
        "limits": {"memory": "256Mi"}
    });
    Some(json!([add,{"op":"add","path":"/spec/containers/-","value":sidecar}]))
}

async fn observe(api: Arc<K8sClient>, ns: String) {
    let base = format!("/api/v1/namespaces/{ns}");
    // Two 3 MiB Pods plus the list envelope fit the 8 MiB client limit.
    let mut cursor = String::new();
    loop {
        let path = format!(
            "{base}/pods?limit=2&continue={}",
            encode_query_value(&cursor)
        );
        cursor.clear();
        if let Ok(resp) = api.request("GET", &path, None, None).await {
            for pod in resp.body["items"].as_array().into_iter().flatten().take(2) {
                if pod.pointer(INJECT) != Some(&json!("true"))
                    || pod["spec"]["containers"].as_array().is_some_and(|cs| {
                        cs.iter().any(|c| {
                            c["name"] == "latchet"
                                && c["env"].as_array().is_some_and(|env| {
                                    env.iter().any(|e| {
                                        e["valueFrom"]["secretKeyRef"]["name"]
                                            == "latchet-sidecar-join"
                                    })
                                })
                        })
                    })
                {
                    continue;
                }
                let meta = &pod["metadata"];
                let Some(uid) = meta["uid"].as_str().filter(|s| {
                    s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                }) else {
                    continue;
                };
                let Some(name) = meta["name"].as_str().filter(|s| s.len() <= 253) else {
                    continue;
                };
                let owner = json!({"kind":"Pod","apiVersion":"v1","name":name,"uid":uid});
                let event = json!({"apiVersion":"v1","kind":"Event","metadata":{"name":format!("injection-{uid}"),"namespace":ns,"ownerReferences":[owner]},
                    "involvedObject":{"apiVersion":"v1","kind":"Pod","name":name,"uid":uid,"namespace":ns},
                    "reason":"InjectionSkipped","type":"Warning","source":{"component":"latchet-operator"},
                    "message":"Latchet sidecar missing. Check namespace resource constraints, the join Secret, annotations and webhook availability, then recreate the Pod."});
                let _ = api
                    .request(
                        "POST",
                        &format!("{base}/events"),
                        Some("application/json"),
                        Some(&event),
                    )
                    .await;
            }
            if let Some(next) = resp.body["metadata"]["continue"]
                .as_str()
                .filter(|s| s.len() <= 4096)
            {
                cursor = next.into();
            }
        }
        sleep(if cursor.is_empty() {
            Duration::from_secs(10)
        } else {
            Duration::from_millis(100)
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_api_server_timeout_but_not_ambiguous_body_lengths() {
        let headers = b"POST /inject?timeout=2s HTTP/1.1\r\nContent-Length: 2\r\n\r\n";
        assert_eq!(framing(headers), Some((headers.len(), 2)));
        assert!(framing(
            b"POST /inject HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n"
        )
        .is_none());
    }

    #[test]
    fn invalid_or_conflicting_injection_never_denies_the_pod() {
        let cfg = OperatorConfig {
            cluster_name: "lab".into(),
            proxy_namespace: "system".into(),
            watch_namespace: None,
            proxy_image: "proxy".into(),
            proxy_image_pull_policy: "Never".into(),
            proxy_cpu_request: "25m".into(),
            proxy_memory_request: "32Mi".into(),
            proxy_memory_limit: "256Mi".into(),
            resync_seconds: 30,
            manage_network_policies: true,
        };
        let mut pod = json!({"metadata":{"name":"demo","annotations":{"latchet.dev/inject":"true","latchet.dev/publish":"80"}},"spec":{"containers":[{"name":"web"}]}});
        let admit = |pod: &Value| {
            let request = json!({"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"resource":{"resource":"pods","version":"v1"},"uid":"review","operation":"CREATE","namespace":"apps","kind":{"kind":"Pod"},"object":pod}});
            let (reply, _) = review(&serde_json::to_vec(&request).unwrap(), &cfg, "apps").unwrap();
            assert_eq!(reply["response"]["allowed"], true);
            reply["response"]["patch"].is_string()
        };
        assert!(admit(&pod));
        pod["spec"]["resources"] = json!({"limits":{"memory":"32Mi"}});
        assert!(!admit(&pod));
        pod["spec"]["resources"] = Value::Null;
        pod["metadata"]["annotations"]["latchet.dev/forward"] = json!("5432=db:5432 --via other");
        assert!(!admit(&pod));
        pod["metadata"]["annotations"]["latchet.dev/forward"] = json!("5432=db:5432");
        pod["spec"]["initContainers"] = json!([{"name":"latchet"}]);
        assert!(!admit(&pod));
    }
}
