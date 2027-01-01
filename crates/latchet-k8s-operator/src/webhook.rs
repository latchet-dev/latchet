//! Fail-open Pod admission. A separate observer reports missed injections,
//! including Pods admitted while the TLS listener or the operator was down.
//! Choose failurePolicy Ignore: losing a requested sidecar is preferable to
//! preventing workload recovery during an outage. Never rely on injection to
//! enforce isolation. Admission is limited to opted-in creates in one namespace.
use crate::{
    config::{OperatorConfig, LABEL_MANAGED_BY, LABEL_ROLE, MANAGED_BY_VALUE},
    credentials::{
        ensure_join_secret, CredentialProvider, EnsuredJoinSecret, JoinSecretTarget,
        ProxyIdentityRequest,
    },
    events::{timestamp, Reporter, Subject},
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
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

type AdmissionCheck = (String, oneshot::Sender<bool>);
const LIMIT: usize = 256 * 1024;
const HEADER: usize = 8192;
const INJECT: &str = "/metadata/annotations/latchet.dev~1inject";
const SIDECAR_SECRET_NAME: &str = "latchet-sidecar-join";
const MAX_CONNECTIONS: usize = 64;
// Any Pod can reach the port: one address must leave room for the API server.
const MAX_PER_ADDRESS: usize = 32;
const HEADER_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct Connections {
    free: Arc<Semaphore>,
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

struct Slot {
    open: Arc<Mutex<HashMap<IpAddr, usize>>>,
    address: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Connections {
    fn new() -> Self {
        Self {
            free: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            open: Arc::default(),
        }
    }

    fn take(&self, address: IpAddr) -> Option<Slot> {
        let permit = self.free.clone().try_acquire_owned().ok()?;
        let mut open = self.open.lock().ok()?;
        let count = open.entry(address).or_default();
        if *count == MAX_PER_ADDRESS {
            return None;
        }
        *count += 1;
        Some(Slot {
            open: self.open.clone(),
            address,
            _permit: permit,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Ok(mut open) = self.open.lock() else {
            return;
        };
        if let Some(count) = open.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.address);
            }
        }
    }
}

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
    let cloud_mode = creds.kind() != "static-join-secret";
    if cloud_mode {
        tokio::spawn(maintain_sidecar_secret(
            api.clone(),
            cfg.clone(),
            creds,
            ns.clone(),
            tags,
            cred_error.clone(),
        ));
    }
    tokio::spawn(observe(
        api.clone(),
        cfg.clone(),
        ns.clone(),
        cloud_mode,
        cred_error,
    ));
    tokio::spawn(async move {
        let Ok(listener) = TcpListener::bind("0.0.0.0:8443").await else {
            tracing::error!("Cannot listen for Pod admission. Check port 8443.");
            return;
        };
        let connections = Connections::new();
        let cfg = Arc::new((cfg, ns));
        let (checks, pending) = mpsc::channel(MAX_CONNECTIONS);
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
            let Ok((stream, peer)) = listener.accept().await else {
                sleep(Duration::from_secs(1)).await;
                continue;
            };
            let Some(tls) = rx.borrow_and_update().clone() else {
                continue;
            };
            let Some(slot) = connections.take(peer.ip()) else {
                continue;
            };
            let cfg = cfg.clone();
            let checks = checks.clone();
            tokio::spawn(async move {
                let _slot = slot;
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
    let head = async {
        let mut conn = tls.accept(stream).await.ok()?;
        let mut raw = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = conn.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.windows(4).any(|v| v == b"\r\n\r\n") {
                let (offset, size) = framing(&raw)?;
                return Some((conn, raw, offset, size));
            }
            if raw.len() >= HEADER {
                return None;
            }
        }
    };
    let (mut conn, mut raw, offset, size) = timeout(HEADER_TIMEOUT, head).await.ok()??;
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
        while batch.len() < MAX_CONNECTIONS {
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
        // The Pods of one workload share an account: ask about it once.
        let mut known = HashMap::new();
        for (account, tx) in batch {
            let permitted = match known.get(&account) {
                Some(permitted) => *permitted,
                None => ready && account_permits_secret(&api, &ns, &account).await,
            };
            known.insert(account, permitted);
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
    // Puts a failed sidecar's last error in the Pod status so observe() can
    // report refused join keys without needing log access.
    sidecar["terminationMessagePolicy"] = json!("FallbackToLogsOnError");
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
    let events = Reporter::default();
    loop {
        events.begin_pass();
        match sync_sidecar_secret(&*api, &cfg, creds.as_ref(), &ns, &tags).await {
            Ok((wait, error)) => {
                if let Ok(mut guard) = cred_error.lock() {
                    (*guard).clone_from(&error);
                }
                if let Some(err) = error {
                    report_sidecar_cred_error(&*api, &events, &ns, &err).await;
                }
                events.end_pass();
                sleep(wait).await;
            }
            Err(err) => {
                tracing::warn!(namespace = %ns, error = %err, "Cannot rotate sidecar join Secret.");
                if let Ok(mut guard) = cred_error.lock() {
                    *guard = Some(err.clone());
                }
                report_sidecar_cred_error(&*api, &events, &ns, &err).await;
                events.end_pass();
                sleep(Duration::from_secs(10)).await;
            }
        }
    }
}

async fn report_sidecar_cred_error(api: &impl K8sApi, events: &Reporter, ns: &str, err: &str) {
    let subject = Subject {
        api_version: "v1",
        kind: "Namespace",
        namespace: ns,
        name: ns,
        uid: "",
    };
    let message = format!(
        "Cannot mint or rotate Secret {ns}/{SIDECAR_SECRET_NAME}: {err} Update the operator token in latchet-operator-cloud-token (with operator_allow_sidecars enabled), then recreate affected Pods."
    );
    events.warn(api, subject, "SidecarKeyError", &message).await;
}

async fn sync_sidecar_secret(
    api: &impl K8sApi,
    cfg: &OperatorConfig,
    creds: &dyn CredentialProvider,
    ns: &str,
    tags: &[Tag],
) -> Result<(Duration, Option<String>), String> {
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
    // The operator may not write other objects in the application namespace, so
    // the record of the current key sits beside the operator.
    let record = format!("latchet-sidecar-key-{ns}");
    let records = format!("/api/v1/namespaces/{}/configmaps", cfg.proxy_namespace);
    let record_path = format!("{records}/{record}");
    match ensure_join_secret(
        api,
        creds,
        &req,
        JoinSecretTarget {
            namespace: ns,
            secret_name: SIDECAR_SECRET_NAME,
            labels: json!({
                LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                LABEL_ROLE: "sidecar-join",
            }),
            scope: &scope,
            validate_encoded_token: Some(valid_join_key),
            ssa_field_manager: Some("latchet-sidecar"),
            fallback_previous_path: Some(&record_path),
        },
    )
    .await?
    {
        EnsuredJoinSecret::Shared { .. } => Ok((Duration::from_secs(60), None)),
        EnsuredJoinSecret::Minted {
            key_id,
            issuer,
            renew_at,
            error,
            ..
        } => {
            if let Some(id) = key_id {
                let body = json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{
                    "name": record,
                    "namespace": cfg.proxy_namespace,
                    "labels": {LABEL_MANAGED_BY: MANAGED_BY_VALUE, LABEL_ROLE: "sidecar-key"},
                    "annotations": {"latchet.dev/cloud-key-id": id, "latchet.dev/issuer": issuer},
                }});
                if !record_key(api, &records, &record_path, &body).await {
                    tracing::warn!(
                        namespace = %ns,
                        "Cannot record the sidecar key ID. Deleting the Secret would leave that key valid."
                    );
                }
            }
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            let wait = renew_at
                .map(|r| r.saturating_sub(now).clamp(5, 60))
                .unwrap_or(60);
            Ok((Duration::from_secs(wait), error))
        }
    }
}

async fn record_key(api: &impl K8sApi, collection: &str, path: &str, body: &Value) -> bool {
    let Ok(found) = api.request("GET", path, None, None).await else {
        return false;
    };
    let wanted = &body["metadata"]["annotations"];
    let (method, url, kind) = match found.status {
        200 if &found.body["metadata"]["annotations"] == wanted => return true,
        200 => ("PATCH", path, "application/merge-patch+json"),
        404 => ("POST", collection, "application/json"),
        _ => return false,
    };
    api.request(method, url, Some(kind), Some(body))
        .await
        .is_ok_and(|r| (200..300).contains(&r.status))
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

/// Reports when an injected `latchet` sidecar container fails to join or start
/// (for example because the join key in `latchet-sidecar-join` was revoked or
/// its operator token was replaced).
async fn check_injected_pod(
    api: &impl K8sApi,
    events: &Reporter,
    ns: &str,
    pod: &Value,
    cloud_mode: bool,
    cred_error: &Mutex<Option<String>>,
) {
    let meta = &pod["metadata"];
    if !meta["deletionTimestamp"].is_null() {
        return;
    }
    let Some(uid) = meta["uid"]
        .as_str()
        .filter(|s| s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
    else {
        return;
    };
    let Some(name) = meta["name"].as_str().filter(|s| s.len() <= 253) else {
        return;
    };
    let Some(status) = pod["status"]["containerStatuses"]
        .as_array()
        .and_then(|all| all.iter().find(|c| c["name"] == "latchet"))
        .filter(|c| c["ready"] != true)
    else {
        return;
    };
    let subject = Subject {
        api_version: "v1",
        kind: "Pod",
        namespace: ns,
        name,
        uid,
    };
    let action = if cloud_mode {
        format!(
            "Check the operator token in latchet-operator-cloud-token (or delete Secret {ns}/{SIDECAR_SECRET_NAME} so the operator mints a fresh key), then recreate the Pod."
        )
    } else {
        format!(
            "Replace LATCHET_JOIN in Secret {ns}/{SIDECAR_SECRET_NAME} with a valid join key, then recreate the Pod."
        )
    };
    let failure = ["state", "lastState"]
        .iter()
        .filter_map(|s| status[s]["terminated"]["message"].as_str())
        .find_map(|log| {
            let line = |prefix| log.lines().rev().find_map(|l| l.strip_prefix(prefix));
            Some((line("error: ")?, line("code: ")?))
        });
    if let Some((error, code)) = failure {
        let key_refused = code.contains("join")
            || code.contains("token")
            || code.contains("revoked")
            || code.contains("expired");
        if key_refused {
            let extra = cred_error
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .map(|err| {
                    format!(" Operator also could not rotate {ns}/{SIDECAR_SECRET_NAME}: {err}")
                })
                .unwrap_or_default();
            let message = format!(
                "The Latchet sidecar in Pod {ns}/{name} could not join: {error} ({code}). The join key in Secret {ns}/{SIDECAR_SECRET_NAME} was refused.{extra} {action}"
            );
            events
                .warn(api, subject, "SidecarKeyRefused", &message)
                .await;
        } else {
            let message = format!(
                "The Latchet sidecar in Pod {ns}/{name} stopped: {error} ({code}). Run kubectl -n {ns} logs {name} -c latchet --previous for details."
            );
            events.warn(api, subject, "SidecarFailed", &message).await;
        }
        return;
    }
    let waiting = &status["state"]["waiting"];
    if waiting["reason"].as_str() == Some("CreateContainerConfigError") {
        let why = waiting["message"].as_str().unwrap_or("configuration error");
        let message =
            format!("The Latchet sidecar in Pod {ns}/{name} cannot start: {why}. {action}");
        events
            .warn(api, subject, "SidecarNotStarting", &message)
            .await;
    }
}

/// How long a Pod without its sidecar counts as reported.
const REPORT_AGAIN: Duration = Duration::from_secs(30 * 60);

async fn observe(
    api: Arc<K8sClient>,
    cfg: OperatorConfig,
    ns: String,
    cloud_mode: bool,
    cred_error: Arc<Mutex<Option<String>>>,
) {
    let base = format!("/api/v1/namespaces/{ns}");
    // Two 3 MiB Pods plus the list envelope fit the 8 MiB client limit.
    let mut cursor = String::new();
    // The reason is worked out once per Pod, then again now and then: the
    // cluster drops an Event after a while, one hour by default.
    let mut reported = std::collections::BTreeMap::<String, Instant>::new();
    let sidecar_events = Reporter::default();
    let mut pass_open = false;
    loop {
        if cursor.is_empty() && !pass_open {
            sidecar_events.begin_pass();
            pass_open = true;
        }
        let path = format!(
            "{base}/pods?limit=2&continue={}",
            encode_query_value(&cursor)
        );
        cursor.clear();
        if let Ok(resp) = api.request("GET", &path, None, None).await {
            for pod in resp.body["items"].as_array().into_iter().flatten().take(2) {
                if pod.pointer(INJECT) != Some(&json!("true")) {
                    continue;
                }
                let has_sidecar = pod["spec"]["containers"].as_array().is_some_and(|cs| {
                    cs.iter().any(|c| {
                        c["name"] == "latchet"
                            && c["env"].as_array().is_some_and(|env| {
                                env.iter().any(|e| {
                                    e["valueFrom"]["secretKeyRef"]["name"] == SIDECAR_SECRET_NAME
                                })
                            })
                    })
                });
                if has_sidecar {
                    check_injected_pod(&*api, &sidecar_events, &ns, pod, cloud_mode, &cred_error)
                        .await;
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
            } else if pass_open {
                sidecar_events.end_pass();
                pass_open = false;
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
    use crate::credentials::ProxyJoinSource;

    #[test]
    fn one_address_cannot_take_every_connection() {
        let connections = Connections::new();
        let (pod, api_server) = ([10, 0, 0, 7].into(), [10, 0, 0, 1].into());
        let mut held: Vec<_> = (0..MAX_PER_ADDRESS)
            .map(|_| connections.take(pod).expect("a free slot"))
            .collect();
        assert!(connections.take(pod).is_none());
        held.extend((MAX_PER_ADDRESS..MAX_CONNECTIONS).map(|_| {
            connections
                .take(api_server)
                .expect("room for the API server")
        }));
        assert!(connections.take([10, 0, 0, 9].into()).is_none());
        drop(held);
        assert!(connections.open.lock().unwrap().is_empty());
        assert!(connections.take(pod).is_some());
    }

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
                    Ok(crate::credentials::ProxyJoinSource::MintedKey {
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

    #[tokio::test]
    async fn refused_sidecar_key_and_rotation_failure_record_warning_events() {
        use crate::credentials::BoxFuture;
        use crate::k8s::ApiResponse as K8sResponse;

        #[derive(Default)]
        struct EventMockK8s(Mutex<Vec<Value>>);

        impl K8sApi for EventMockK8s {
            fn request<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                _content_type: Option<&'a str>,
                body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<K8sResponse, String>> {
                Box::pin(async move {
                    if method == "POST" && path.ends_with("/events") {
                        if let Some(ev) = body {
                            self.0.lock().unwrap().push(ev.clone());
                        }
                    }
                    Ok(K8sResponse {
                        status: 201,
                        body: json!({}),
                    })
                })
            }
        }

        // Verify injected sidecar sets FallbackToLogsOnError so refused join key errors surface.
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
        let pod_in = json!({
            "metadata": {"name": "web", "annotations": {"latchet.dev/inject": "true"}},
            "spec": {"containers": [{"name": "app"}]}
        });
        let patch = inject(&pod_in, &cfg, "apps", "uid-1").unwrap();
        assert_eq!(
            patch[1]["value"]["terminationMessagePolicy"],
            json!("FallbackToLogsOnError")
        );

        // When a sidecar container terminates because its join key was refused,
        // check_injected_pod records a SidecarKeyRefused Warning Event on the Pod.
        let api = EventMockK8s::default();
        let events = Reporter::default();
        let cred_error = Mutex::new(Some(
            "cloud API returned HTTP 401: operator token revoked".to_owned(),
        ));
        let failing_pod = json!({
            "metadata": {
                "name": "web-0",
                "namespace": "apps",
                "uid": "550e8400-e29b-41d4-a716-446655440099",
                "annotations": {"latchet.dev/inject": "true"}
            },
            "status": {
                "containerStatuses": [{
                    "name": "latchet",
                    "ready": false,
                    "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                    "lastState": {"terminated": {
                        "message": "error: The join key is not valid.\nhint: create a new key\ncode: invalid_join_token\n"
                    }}
                }]
            }
        });
        check_injected_pod(&api, &events, "apps", &failing_pod, true, &cred_error).await;

        // When sidecar Secret rotation fails, report_sidecar_cred_error records a
        // SidecarKeyError Warning Event on the namespace.
        report_sidecar_cred_error(
            &api,
            &events,
            "apps",
            "cloud API returned HTTP 401: operator token revoked",
        )
        .await;

        let recorded = api.0.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0]["reason"], "SidecarKeyRefused");
        assert_eq!(recorded[0]["involvedObject"]["kind"], "Pod");
        assert_eq!(recorded[0]["involvedObject"]["name"], "web-0");
        let pod_msg = recorded[0]["message"].as_str().unwrap();
        assert!(pod_msg.contains("invalid_join_token"), "{pod_msg}");
        assert!(pod_msg.contains("apps/latchet-sidecar-join"), "{pod_msg}");
        assert!(pod_msg.contains("recreate the Pod"), "{pod_msg}");

        assert_eq!(recorded[1]["reason"], "SidecarKeyError");
        assert_eq!(recorded[1]["involvedObject"]["kind"], "Namespace");
        assert_eq!(recorded[1]["involvedObject"]["name"], "apps");
        let ns_msg = recorded[1]["message"].as_str().unwrap();
        assert!(ns_msg.contains("apps/latchet-sidecar-join"), "{ns_msg}");
        assert!(ns_msg.contains("latchet-operator-cloud-token"), "{ns_msg}");
    }

    #[tokio::test]
    async fn a_deleted_sidecar_join_secret_still_gets_its_key_revoked() {
        use crate::credentials::{BoxFuture, ProxyJoinSource};
        use crate::k8s::ApiResponse;
        use std::collections::BTreeMap;

        #[derive(Default)]
        struct Objects(Mutex<BTreeMap<String, Value>>);

        impl K8sApi for Objects {
            fn request<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                _content_type: Option<&'a str>,
                body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<ApiResponse, String>> {
                Box::pin(async move {
                    let mut objects = self.0.lock().unwrap();
                    let (status, body) = match (method, body) {
                        ("GET", _) => match objects.get(path) {
                            Some(v) => (200, v.clone()),
                            None => (404, json!({})),
                        },
                        ("POST", Some(body)) => {
                            let name = body["metadata"]["name"].as_str().unwrap();
                            objects.insert(format!("{path}/{name}"), body.clone());
                            (201, json!({}))
                        }
                        ("PATCH", Some(body)) => {
                            objects.insert(path.to_owned(), body.clone());
                            (200, json!({}))
                        }
                        _ => (405, json!({})),
                    };
                    Ok(ApiResponse { status, body })
                })
            }
        }

        #[derive(Default)]
        struct Cloud(Mutex<usize>, Mutex<Vec<String>>);

        impl CredentialProvider for Cloud {
            fn kind(&self) -> &'static str {
                "hosted-cloud-scoped-token"
            }

            fn provision<'a>(
                &'a self,
                _req: &'a ProxyIdentityRequest,
            ) -> BoxFuture<'a, Result<ProxyJoinSource, String>> {
                Box::pin(async move {
                    let mut n = self.0.lock().unwrap();
                    *n += 1;
                    Ok(ProxyJoinSource::MintedKey {
                        token: Zeroizing::new(format!("key-{n}")),
                        key_id: Some(format!("side-{n}")),
                        expires_at: Some(4_000_000_000),
                        granted_tags: vec![],
                    })
                })
            }

            fn revoke<'a>(&'a self, id: &'a str, _: bool) -> BoxFuture<'a, Result<(), String>> {
                Box::pin(async move {
                    self.1.lock().unwrap().push(id.to_owned());
                    Ok(())
                })
            }
        }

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
        let api = Objects::default();
        let cloud = Cloud::default();
        sync_sidecar_secret(&api, &cfg, &cloud, "apps", &[])
            .await
            .unwrap();
        api.0
            .lock()
            .unwrap()
            .remove("/api/v1/namespaces/apps/secrets/latchet-sidecar-join")
            .unwrap();
        sync_sidecar_secret(&api, &cfg, &cloud, "apps", &[])
            .await
            .unwrap();
        assert_eq!(cloud.1.lock().unwrap().as_slice(), &["side-1"]);
    }
}
