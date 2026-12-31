//! Fail-open Pod admission. A separate observer reports missed injections,
//! including Pods admitted while the TLS listener or the operator was down.
//! Choose failurePolicy Ignore: losing a requested sidecar is preferable to
//! preventing workload recovery during an outage. Never rely on injection to
//! enforce isolation. Admission is limited to opted-in creates in one namespace.
use crate::{
    config::{OperatorConfig, LABEL_MANAGED_BY, LABEL_ROLE, MANAGED_BY_VALUE},
    credentials::{
        renewal_deadline, secret_renew_at, CredentialProvider, ProxyIdentityRequest,
        ProxyJoinSource,
    },
    events::timestamp,
    k8s::{encode_query_value, K8sApi, K8sClient},
    workloads,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use latchet_proto::{
    discovery::JoinCredential,
    identity::{NodeName, Tag},
    limits::MAX_JOIN_TOKEN_LEN,
};
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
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
const SIDECAR_SECRET_NAME: &str = "latchet-sidecar-join";

fn parse_sidecar_tags(raw: Option<&str>) -> Result<Vec<Tag>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut tags = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tag = Tag::parse(trimmed)
            .map_err(|_| format!("invalid tag `{trimmed}` in `LATCHET_INJECT_TAGS`"))?;
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    if tags.len() > 16 {
        return Err("`LATCHET_INJECT_TAGS` may list at most 16 tags".to_owned());
    }
    Ok(tags)
}

pub fn start(
    api: Arc<K8sClient>,
    cfg: OperatorConfig,
    creds: Arc<dyn CredentialProvider>,
    ns: String,
) -> Result<(), String> {
    let service =
        std::env::var("LATCHET_WEBHOOK_SERVICE").map_err(|_| "Set the webhook Service name.")?;
    let period = std::env::var("LATCHET_ROTATE_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| (30..=604800).contains(n))
        .ok_or("Set the rotation interval to 30 through 604800 seconds.")?;
    let tags = parse_sidecar_tags(std::env::var("LATCHET_INJECT_TAGS").ok().as_deref())?;
    let name = format!("{service}.{}", cfg.proxy_namespace);
    let dns = format!("{name}.svc");
    let path =
        format!("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/{name}");
    let cred_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    if creds.kind() != "static-join-secret" {
        tokio::spawn(maintain_sidecar_secret(
            api.clone(),
            cfg.clone(),
            creds,
            ns.clone(),
            tags,
            cred_error.clone(),
        ));
    }
    tokio::spawn(observe(api.clone(), cfg.clone(), ns.clone(), cred_error));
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
        let ready = namespace_blocker(&api, &ns).await.is_none();
        for (account, tx) in batch {
            let permitted = ready && account_permits_secret(&api, &ns, &account).await;
            let _ = tx.send(permitted);
        }
    }
}

// Why no Pod in the namespace can get the sidecar, if none can.
async fn namespace_blocker(api: &K8sClient, ns: &str) -> Option<String> {
    // Only the fixed Secret in the configured namespace may be inspected.
    // No request field selects the credential or the API path.
    let path = format!("/api/v1/namespaces/{ns}/secrets/latchet-sidecar-join");
    let key_ready = api.request("GET", &path, None, None).await.is_ok_and(|r| {
        r.status == 200
            && r.body["metadata"]["deletionTimestamp"].is_null()
            && r.body["data"]["LATCHET_JOIN"]
                .as_str()
                .is_some_and(valid_join_key)
    });
    if !key_ready {
        return Some(format!(
            "Secret {ns}/latchet-sidecar-join is missing or its LATCHET_JOIN is not a join key."
        ));
    }
    if !permits_extra_container(api, ns).await {
        return Some(format!(
            "Namespace {ns} has a ResourceQuota or LimitRange, or they could not be read."
        ));
    }
    None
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
        if let Ok(patch) = inject(&request["object"], cfg, ns, uid) {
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

fn inject(pod: &Value, cfg: &OperatorConfig, ns: &str, uid: &str) -> Result<Value, String> {
    let spec = &pod["spec"];
    let refused = |why: &str| Err(why.to_owned());
    if pod.pointer(INJECT) != Some(&json!("true")) {
        return refused("The Pod does not set latchet.dev/inject to \"true\".");
    }
    if cfg.proxy_image.chars().any(char::is_whitespace) {
        return refused("The operator's proxy image setting contains a space.");
    }
    for (set, field) in [
        (!spec["resources"].is_null(), "Pod-level resources"),
        (spec["hostNetwork"] == true, "hostNetwork"),
        (spec["hostPID"] == true, "hostPID"),
        (
            spec["shareProcessNamespace"] == true,
            "shareProcessNamespace",
        ),
        (
            spec["os"]["name"] == "windows",
            "a Windows operating system",
        ),
        (
            !matches!(spec["restartPolicy"].as_str(), None | Some("Always")),
            "a restartPolicy other than Always",
        ),
    ] {
        if set {
            return Err(format!(
                "The Pod sets {field}, which the sidecar does not support."
            ));
        }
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
                return refused("The Pod already uses the name latchet or latchet-state.");
            }
        }
    }
    let volume = workloads::state();
    let add = if spec["volumes"].is_null() {
        json!({"op":"add","path":"/spec/volumes","value":[volume]})
    } else {
        if spec["volumes"]
            .as_array()
            .is_none_or(|all| all.iter().any(|v| v["name"] == "latchet-state"))
        {
            return refused("The Pod already has a volume named latchet-state.");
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
    }
    if NodeName::parse(&name).is_err() || !pod_name.is_ascii() {
        return refused("No node name can be made from the Pod name.");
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
        let invalid = || {
            let text = raw.as_str().unwrap_or_default();
            let text: String = text.chars().take(100).collect();
            let form = if key == "publish" {
                "port numbers"
            } else {
                "<local port from 1024>=<node>:<port>"
            };
            format!("The latchet.dev/{key} value `{text}` is not valid. Use up to 16 distinct {form}, separated by commas.")
        };
        let raw = raw
            .as_str()
            .filter(|s| s.len() <= 2048)
            .ok_or_else(invalid)?;
        for (i, entry) in raw.split(',').enumerate() {
            if i >= 16 {
                return Err(invalid());
            }
            if key == "publish" {
                let p = port(entry)
                    .filter(|p| seen.insert(*p))
                    .ok_or_else(invalid)?;
                args.extend(["--expose".into(), format!("{p} --target 127.0.0.1:{p}")]);
            } else {
                let (local, remote) = entry.split_once('=').ok_or_else(invalid)?;
                let (node, dest) = remote.split_once(':').ok_or_else(invalid)?;
                NodeName::parse(node).map_err(|_| invalid())?;
                let local = port(local)
                    .filter(|p| *p >= 1024 && seen.insert(*p))
                    .ok_or_else(invalid)?;
                let dest = port(dest).ok_or_else(invalid)?;
                args.extend(["--forward".into(), format!("{local} {node}:{dest}")]);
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
    Ok(json!([add,{"op":"add","path":"/spec/containers/-","value":sidecar}]))
}

async fn maintain_sidecar_secret(
    api: Arc<K8sClient>,
    cfg: OperatorConfig,
    creds: Arc<dyn CredentialProvider>,
    ns: String,
    tags: Vec<Tag>,
    cred_error: Arc<Mutex<Option<String>>>,
) {
    loop {
        match sync_sidecar_secret(&*api, &cfg, creds.as_ref(), &ns, &tags).await {
            Ok(wait) => {
                if let Ok(mut guard) = cred_error.lock() {
                    *guard = None;
                }
                sleep(wait).await;
            }
            Err(err) => {
                tracing::warn!(namespace = %ns, error = %err, "Cannot rotate sidecar join Secret.");
                if let Ok(mut guard) = cred_error.lock() {
                    *guard = Some(err);
                }
                sleep(Duration::from_secs(10)).await;
            }
        }
    }
}

async fn sync_sidecar_secret(
    api: &impl K8sApi,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
    ns: &str,
    tags: &[Tag],
) -> Result<Duration, String> {
    let req = ProxyIdentityRequest::for_sidecar(&cfg.cluster_name, ns, tags.to_vec());
    let issuer = creds.scope_id()?;
    let scope = json!([
        issuer,
        req.cluster,
        req.namespace,
        req.workload.node_kind(),
        req.workload.mode_str(),
        req.requested_tags
    ])
    .to_string();
    let secret_path = format!("/api/v1/namespaces/{ns}/secrets/{SIDECAR_SECRET_NAME}");
    let mut previous = None;
    let mut existed = false;

    let existing = api.request("GET", &secret_path, None, None).await?;
    if existing.status == 200 {
        existed = true;
        let annotations = &existing.body["metadata"]["annotations"];
        revoke_previous_sidecar_key(api, creds, &secret_path, annotations).await?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let has_valid_key = existing.body["data"]["LATCHET_JOIN"]
            .as_str()
            .is_some_and(valid_join_key);
        if has_valid_key {
            let expiry = annotations["latchet.dev/join-expiry"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok());
            let renew_at = secret_renew_at(annotations);
            if expiry.is_some_and(|e| e > now)
                && annotations["latchet.dev/join-scope"].as_str() == Some(scope.as_str())
            {
                if let Some(deadline) = renew_at.filter(|&r| now < r) {
                    let remaining = deadline.saturating_sub(now);
                    return Ok(Duration::from_secs(remaining.clamp(5, 60)));
                }
            }
        }
        previous = annotations["latchet.dev/cloud-key-id"]
            .as_str()
            .map(|id| (id.to_owned(), annotations["latchet.dev/issuer"].clone()));
    } else if existing.status != 404 {
        return Err(format!(
            "GET {secret_path} returned HTTP {}",
            existing.status
        ));
    }

    match creds.provision(&req).await? {
        ProxyJoinSource::SharedSecret { .. } => Ok(Duration::from_secs(60)),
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
            annotations.insert("latchet.dev/join-scope".to_owned(), json!(scope));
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
                    "name": SIDECAR_SECRET_NAME,
                    "namespace": ns,
                    "labels": {
                        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                        LABEL_ROLE: "sidecar-join",
                    },
                    "annotations": annotations,
                },
                "data": {
                    "LATCHET_JOIN": STANDARD.encode(token.as_bytes()),
                }
            });
            if let Err(err) = write_sidecar_secret(
                api,
                &format!("/api/v1/namespaces/{ns}/secrets"),
                &secret_path,
                &secret,
                existed,
            )
            .await
            {
                if let Some(id) = key_id.as_deref() {
                    if let Err(revoke_err) = creds.revoke(id, false).await {
                        tracing::warn!(
                            key_id = id,
                            error = %revoke_err,
                            "failed to revoke freshly minted sidecar key after Secret write failure"
                        );
                    }
                }
                return Err(err);
            }
            revoke_previous_sidecar_key(
                api,
                creds,
                &secret_path,
                &secret["metadata"]["annotations"],
            )
            .await?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            let wait = renew_at
                .map(|r| r.saturating_sub(now).clamp(5, 60))
                .unwrap_or(60);
            Ok(Duration::from_secs(wait))
        }
    }
}

async fn write_sidecar_secret(
    api: &impl K8sApi,
    collection_path: &str,
    item_path: &str,
    body: &Value,
    existed: bool,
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
            // RBAC scoped by resourceNames may reject collection POST while permitting named SSA PATCH.
            let ssa = format!("{item_path}?fieldManager=latchet-sidecar");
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
        if resp.status != 409 {
            return Err(format!(
                "POST {collection_path} returned HTTP {}",
                resp.status
            ));
        }
    }
    let resp = api
        .request(
            "PATCH",
            item_path,
            Some("application/merge-patch+json"),
            Some(body),
        )
        .await?;
    if (200..300).contains(&resp.status) {
        Ok(())
    } else {
        Err(format!("PATCH {item_path} returned HTTP {}", resp.status))
    }
}

async fn revoke_previous_sidecar_key(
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
        Err(format!("PATCH {path} returned HTTP {}", resp.status))
    }
}

async fn skip_reason(
    api: &K8sClient,
    cfg: &OperatorConfig,
    ns: &str,
    pod: &Value,
    uid: &str,
    cred_error: &Mutex<Option<String>>,
) -> String {
    if let Err(why) = inject(pod, cfg, ns, uid) {
        return why;
    }
    if let Some(why) = namespace_blocker(api, ns).await {
        if let Some(err) = cred_error.lock().ok().and_then(|g| g.clone()) {
            return format!("{why} Operator could not mint the sidecar key: {err}");
        }
        return why;
    }
    let account = pod["spec"]["serviceAccountName"]
        .as_str()
        .unwrap_or("default");
    if !account_permits_secret(api, ns, account).await {
        return format!(
            "ServiceAccount {ns}/{account} could not be read or does not permit Secret latchet-sidecar-join."
        );
    }
    "The admission webhook was not called or did not answer when the Pod was created, for example while the operator was starting.".into()
}

/// How long a Pod without its sidecar counts as reported.
const REPORT_AGAIN: Duration = Duration::from_secs(30 * 60);

async fn observe(
    api: Arc<K8sClient>,
    cfg: OperatorConfig,
    ns: String,
    cred_error: Arc<Mutex<Option<String>>>,
) {
    let base = format!("/api/v1/namespaces/{ns}");
    // Two 3 MiB Pods plus the list envelope fit the 8 MiB client limit.
    let mut cursor = String::new();
    // The reason is worked out once per Pod, then again now and then: the
    // cluster drops an Event after a while, one hour by default.
    let mut reported = std::collections::BTreeMap::<String, Instant>::new();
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
                if reported
                    .get(uid)
                    .is_some_and(|at| at.elapsed() < REPORT_AGAIN)
                {
                    continue;
                }
                let why = skip_reason(&api, &cfg, &ns, pod, uid, &cred_error).await;
                let now = timestamp(std::time::SystemTime::now());
                let owner = json!({"kind":"Pod","apiVersion":"v1","name":name,"uid":uid});
                let event = json!({"apiVersion":"v1","kind":"Event","metadata":{"name":format!("injection-{uid}"),"namespace":ns,"ownerReferences":[owner]},
                    "involvedObject":{"apiVersion":"v1","kind":"Pod","name":name,"uid":uid,"namespace":ns},
                    "reason":"InjectionSkipped","type":"Warning","source":{"component":"latchet-operator"},
                    "firstTimestamp":now,"lastTimestamp":now,"count":1,
                    "message":format!("Latchet sidecar missing. {why} Fix that if needed, then recreate the Pod.")});
                let posted = api
                    .request(
                        "POST",
                        &format!("{base}/events"),
                        Some("application/json"),
                        Some(&event),
                    )
                    .await;
                if posted.is_ok_and(|r| r.status == 201 || r.status == 409) {
                    if reported.len() >= 1024 {
                        reported.clear();
                    }
                    reported.insert(uid.to_owned(), Instant::now());
                }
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
        let why = |pod: &Value| inject(pod, &cfg, "apps", "uid").unwrap_err();
        pod["spec"]["resources"] = json!({"limits":{"memory":"32Mi"}});
        assert!(why(&pod).contains("Pod-level resources"));
        assert!(!admit(&pod));
        pod["spec"]["resources"] = Value::Null;
        pod["metadata"]["annotations"]["latchet.dev/forward"] = json!("5432=db:5432 --via other");
        assert!(!admit(&pod));
        assert!(why(&pod).contains("`5432=db:5432 --via other`"));
        pod["metadata"]["annotations"]["latchet.dev/forward"] = json!("5432=db:5432");
        pod["spec"]["initContainers"] = json!([{"name":"latchet"}]);
        assert!(!admit(&pod));
    }

    #[tokio::test]
    async fn sync_sidecar_secret_creates_renews_and_revokes_previous_key() {
        use crate::credentials::BoxFuture;
        use crate::k8s::ApiResponse as K8sResponse;
        use std::collections::BTreeMap;

        struct MockSecretK8s {
            secrets: Mutex<BTreeMap<String, Value>>,
            deny_post: bool,
            fail_writes: Mutex<bool>,
        }

        fn merge_val(target: &mut Value, patch: &Value) {
            match (target, patch) {
                (Value::Object(t), Value::Object(p)) => {
                    for (k, v) in p {
                        if v.is_null() {
                            t.remove(k);
                        } else {
                            merge_val(t.entry(k.clone()).or_insert(Value::Null), v);
                        }
                    }
                }
                (t, p) => *t = p.clone(),
            }
        }

        impl K8sApi for MockSecretK8s {
            fn request<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                _content_type: Option<&'a str>,
                body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<K8sResponse, String>> {
                Box::pin(async move {
                    let base = path.split('?').next().unwrap_or(path);
                    let mut secrets = self.secrets.lock().unwrap();
                    match method {
                        "GET" => Ok(match secrets.get(base) {
                            Some(v) => K8sResponse {
                                status: 200,
                                body: v.clone(),
                            },
                            None => K8sResponse {
                                status: 404,
                                body: json!({}),
                            },
                        }),
                        "POST" => {
                            if *self.fail_writes.lock().unwrap() {
                                return Ok(K8sResponse {
                                    status: 500,
                                    body: json!({}),
                                });
                            }
                            if self.deny_post {
                                return Ok(K8sResponse {
                                    status: 403,
                                    body: json!({}),
                                });
                            }
                            let obj = body.unwrap().clone();
                            let name = obj["metadata"]["name"].as_str().unwrap();
                            secrets.insert(format!("{base}/{name}"), obj);
                            Ok(K8sResponse {
                                status: 201,
                                body: json!({}),
                            })
                        }
                        "PATCH" => {
                            if *self.fail_writes.lock().unwrap() {
                                return Ok(K8sResponse {
                                    status: 500,
                                    body: json!({}),
                                });
                            }
                            let patch = body.unwrap();
                            let entry = secrets
                                .entry(base.to_owned())
                                .or_insert_with(|| json!({"metadata":{"annotations":{}}}));
                            merge_val(entry, patch);
                            Ok(K8sResponse {
                                status: 200,
                                body: entry.clone(),
                            })
                        }
                        _ => Ok(K8sResponse {
                            status: 405,
                            body: json!({}),
                        }),
                    }
                })
            }
        }

        struct FakeSidecarCreds {
            next_expiry: Mutex<u64>,
            minted: Mutex<Vec<String>>,
            revoked: Mutex<Vec<String>>,
            seen_tags: Mutex<Vec<Vec<String>>>,
        }

        impl CredentialProvider for FakeSidecarCreds {
            fn kind(&self) -> &'static str {
                "hosted-cloud-scoped-token"
            }

            fn scope_id(&self) -> Result<String, String> {
                Ok("scope-sidecar".to_owned())
            }

            fn provision<'a>(
                &'a self,
                req: &'a ProxyIdentityRequest,
            ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
                Box::pin(async move {
                    assert_eq!(req.workload.node_kind(), "k8s_sidecar");
                    assert_eq!(req.workload.mode_str(), "sidecar");
                    assert_eq!(req.namespace, "apps");
                    self.seen_tags.lock().unwrap().push(
                        req.requested_tags
                            .iter()
                            .map(|t| t.as_str().to_owned())
                            .collect(),
                    );
                    let mut minted = self.minted.lock().unwrap();
                    let idx = minted.len() + 1;
                    let key_id = format!("jk-sidecar-{idx}");
                    minted.push(key_id.clone());
                    let secret_body = latchet_proto::discovery::ShortJoinKey::new(
                        [idx as u8; 16],
                        &latchet_proto::identity::NodeId::from_bytes([0x9f; 32]),
                        latchet_proto::discovery::DiscoveryDomain::parse("join.example.com")
                            .expect("domain"),
                    )
                    .encode();
                    let exp = *self.next_expiry.lock().unwrap();
                    Ok(ProxyJoinSource::MintedKey {
                        token: Zeroizing::new(secret_body),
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

        assert_eq!(
            parse_sidecar_tags(Some("k8s-sidecar, apps, k8s-sidecar")).unwrap(),
            vec![
                Tag::parse("k8s-sidecar").unwrap(),
                Tag::parse("apps").unwrap()
            ]
        );
        assert!(parse_sidecar_tags(Some("bad tag!")).is_err());

        let cfg = OperatorConfig {
            cluster_name: "prod".into(),
            proxy_namespace: "latchet-system".into(),
            watch_namespace: None,
            proxy_image: "proxy".into(),
            proxy_image_pull_policy: "IfNotPresent".into(),
            proxy_cpu_request: "25m".into(),
            proxy_memory_request: "32Mi".into(),
            proxy_memory_limit: "256Mi".into(),
            resync_seconds: 30,
            manage_network_policies: true,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let api = MockSecretK8s {
            secrets: Mutex::new(BTreeMap::new()),
            deny_post: true,
            fail_writes: Mutex::new(false),
        };
        let creds = FakeSidecarCreds {
            next_expiry: Mutex::new(now + 3600),
            minted: Mutex::new(vec![]),
            revoked: Mutex::new(vec![]),
            seen_tags: Mutex::new(vec![]),
        };
        let secret_path = "/api/v1/namespaces/apps/secrets/latchet-sidecar-join";
        let tags = vec![Tag::parse("k8s-sidecar").unwrap()];

        // First sync creates latchet-sidecar-join with requested tags (falling back to named SSA PATCH when collection POST is 403).
        sync_sidecar_secret(&api, &cfg, &creds, "apps", &tags)
            .await
            .unwrap();
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-sidecar-1"]);
        assert_eq!(
            creds.seen_tags.lock().unwrap().as_slice(),
            &[vec!["k8s-sidecar".to_owned()]]
        );
        assert!(api.secrets.lock().unwrap().contains_key(secret_path));

        // Second sync reuses valid key without re-minting.
        sync_sidecar_secret(&api, &cfg, &creds, "apps", &tags)
            .await
            .unwrap();
        assert_eq!(creds.minted.lock().unwrap().as_slice(), &["jk-sidecar-1"]);

        // Reaching renewal deadline (well before expiry) triggers rotation and revokes previous cloud key.
        api.secrets.lock().unwrap().get_mut(secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        sync_sidecar_secret(&api, &cfg, &creds, "apps", &tags)
            .await
            .unwrap();
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-sidecar-1", "jk-sidecar-2"]
        );
        assert_eq!(creds.revoked.lock().unwrap().as_slice(), &["jk-sidecar-1"]);

        // Updating configured sidecar tags changes scope, rotating and revoking the old key.
        let updated_tags = vec![
            Tag::parse("k8s-sidecar").unwrap(),
            Tag::parse("apps").unwrap(),
        ];
        sync_sidecar_secret(&api, &cfg, &creds, "apps", &updated_tags)
            .await
            .unwrap();
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &["jk-sidecar-1", "jk-sidecar-2", "jk-sidecar-3"]
        );
        assert_eq!(
            creds.revoked.lock().unwrap().as_slice(),
            &["jk-sidecar-1", "jk-sidecar-2"]
        );

        // Failing to write the Secret immediately revokes the freshly minted key.
        *api.fail_writes.lock().unwrap() = true;
        api.secrets.lock().unwrap().get_mut(secret_path).unwrap()["metadata"]["annotations"]
            ["latchet.dev/join-renew-at"] = json!(now.to_string());
        assert!(
            sync_sidecar_secret(&api, &cfg, &creds, "apps", &updated_tags)
                .await
                .is_err()
        );
        assert_eq!(
            creds.minted.lock().unwrap().as_slice(),
            &[
                "jk-sidecar-1",
                "jk-sidecar-2",
                "jk-sidecar-3",
                "jk-sidecar-4"
            ]
        );
        assert_eq!(
            creds.revoked.lock().unwrap().as_slice(),
            &["jk-sidecar-1", "jk-sidecar-2", "jk-sidecar-4"]
        );
    }
}
