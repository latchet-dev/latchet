//! Fail-open Pod admission. A separate observer reports missed injections,
//! including Pods admitted while the TLS listener or the operator was down.
//! Choose failurePolicy Ignore: losing a requested sidecar is preferable to
//! preventing workload recovery during an outage. Never rely on injection to
//! enforce isolation. Admission is limited to opted-in creates in one namespace.
//!
//! Each certificate rotation also rotates a 256-bit path token patched into
//! `MutatingWebhookConfiguration`. Principals with cluster-wide read RBAC on
//! `MutatingWebhookConfiguration` can read that path when optional mTLS
//! (`LATCHET_WEBHOOK_CLIENT_CA_FILE`) is off; hardened clusters should enable
//! mTLS and restrict port 8443 ingress via `NetworkPolicy`.
use crate::{
    config::OperatorConfig,
    events::timestamp,
    k8s::{encode_query_value, parse_pem_roots, K8sApi, K8sClient},
    workloads,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use latchet_proto::{discovery::JoinCredential, identity::NodeName, limits::MAX_JOIN_TOKEN_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier, ServerConfig};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

type AdmissionCheck = (String, oneshot::Sender<bool>);
const LIMIT: usize = 256 * 1024;
const HEADER: usize = 8192;
const INJECT: &str = "/metadata/annotations/latchet.dev~1inject";
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 8;
const CONN_TIMEOUT: Duration = Duration::from_secs(2);
const HANDSHAKE_HEADER_TIMEOUT: Duration = Duration::from_millis(500);
const TOKEN_BYTES: usize = 32;

#[derive(Clone)]
struct TokenSet {
    current: Arc<Zeroizing<String>>,
    previous: Option<Arc<Zeroizing<String>>>,
}

#[derive(Clone)]
struct WebhookState {
    tls: TlsAcceptor,
    tokens: TokenSet,
}

#[derive(Clone)]
struct PeerLimiter {
    total: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

struct PeerPermit {
    _total: OwnedSemaphorePermit,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl PeerLimiter {
    fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            total: Arc::new(Semaphore::new(max_total)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip,
        }
    }

    fn try_acquire(&self, ip: IpAddr) -> Option<PeerPermit> {
        let ip = ip.to_canonical();
        let total = self.total.clone().try_acquire_owned().ok()?;
        let mut map = self.per_ip.lock().ok()?;
        let count = map.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            if *count == 0 {
                map.remove(&ip);
            }
            return None;
        }
        *count += 1;
        Some(PeerPermit {
            _total: total,
            per_ip: Arc::clone(&self.per_ip),
            ip,
        })
    }
}

impl Drop for PeerPermit {
    fn drop(&mut self) {
        if let Ok(mut map) = self.per_ip.lock() {
            if let Some(count) = map.get_mut(&self.ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.ip);
                }
            }
        }
    }
}

fn generate_token(rng: &SystemRandom) -> Result<Zeroizing<String>, ring::error::Unspecified> {
    let mut raw = Zeroizing::new([0u8; TOKEN_BYTES]);
    rng.fill(raw.as_mut())?;
    Ok(Zeroizing::new(hex::encode(raw.as_ref())))
}

pub fn start(api: Arc<K8sClient>, cfg: OperatorConfig, ns: String) -> Result<(), String> {
    let service =
        std::env::var("LATCHET_WEBHOOK_SERVICE").map_err(|_| "Set the webhook Service name.")?;
    let period = std::env::var("LATCHET_ROTATE_SECONDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| (30..=604800).contains(n))
        .ok_or("Set the rotation interval to 30 through 604800 seconds.")?;
    let client_ca_file = std::env::var_os("LATCHET_WEBHOOK_CLIENT_CA_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let name = format!("{service}.{}", cfg.proxy_namespace);
    let dns = format!("{name}.svc");
    let path =
        format!("/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/{name}");
    tokio::spawn(observe(api.clone(), cfg.clone(), ns.clone()));
    tokio::spawn(async move {
        let Ok(listener) = TcpListener::bind("0.0.0.0:8443").await else {
            tracing::error!("Cannot listen for Pod admission. Check port 8443.");
            return;
        };
        let limiter = PeerLimiter::new(MAX_CONCURRENT_CONNECTIONS, MAX_CONNECTIONS_PER_IP);
        let cfg = Arc::new((cfg, ns));
        let (checks, pending) = mpsc::channel(MAX_CONCURRENT_CONNECTIONS);
        tokio::spawn(check_namespace(api.clone(), cfg.1.clone(), pending));
        let (tx, rx) = watch::channel(None::<WebhookState>);
        tokio::spawn(async move {
            let rng = SystemRandom::new();
            let mut previous_pem = String::new();
            let mut current_state: Option<WebhookState> = None;
            loop {
                if let (Ok(new_token), Ok((new_tls, new_pem))) =
                    (generate_token(&rng), issue(&dns, client_ca_file.as_deref()))
                {
                    let new_token = Arc::new(new_token);
                    // Keep both the current and previous tokens valid while the API
                    // server propagates the updated caBundle and webhook path.
                    if let Some(prev) = current_state.as_ref() {
                        let overlap = WebhookState {
                            tls: prev.tls.clone(),
                            tokens: TokenSet {
                                current: Arc::clone(&new_token),
                                previous: Some(Arc::clone(&prev.tokens.current)),
                            },
                        };
                        if tx.send(Some(overlap)).is_err() {
                            return;
                        }
                    }
                    // Keep both trust anchors during API server cache propagation.
                    if publish(
                        api.as_ref(),
                        &path,
                        &format!("{previous_pem}{new_pem}"),
                        new_token.as_str(),
                    )
                    .await
                    {
                        if !previous_pem.is_empty() {
                            sleep(Duration::from_secs(5)).await;
                        }
                        let next_state = WebhookState {
                            tls: new_tls,
                            tokens: TokenSet {
                                current: new_token,
                                previous: None,
                            },
                        };
                        if tx.send(Some(next_state.clone())).is_err() {
                            return;
                        }
                        current_state = Some(next_state);
                        previous_pem = new_pem;
                        sleep(Duration::from_secs(period)).await;
                        continue;
                    }
                    if let Some(prev) = current_state.as_ref() {
                        if tx.send(Some(prev.clone())).is_err() {
                            return;
                        }
                    }
                }
                tracing::warn!(
                    "Cannot rotate the admission certificate. Check webhook permissions and client CA."
                );
                sleep(Duration::from_secs(5)).await;
            }
        });
        run_listener(listener, rx, cfg, checks, limiter).await;
    });
    Ok(())
}

async fn run_listener(
    listener: TcpListener,
    mut rx: watch::Receiver<Option<WebhookState>>,
    cfg: Arc<(OperatorConfig, String)>,
    checks: mpsc::Sender<AdmissionCheck>,
    limiter: PeerLimiter,
) {
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            sleep(Duration::from_secs(1)).await;
            continue;
        };
        let Some(state) = rx.borrow_and_update().clone() else {
            continue;
        };
        let Some(permit) = limiter.try_acquire(peer.ip()) else {
            continue;
        };
        let cfg = cfg.clone();
        let checks = checks.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let request = serve(state, stream, &cfg.0, &cfg.1, checks);
            let _ = timeout(CONN_TIMEOUT, request).await;
        });
    }
}

async fn serve(
    state: WebhookState,
    stream: tokio::net::TcpStream,
    cfg: &OperatorConfig,
    ns: &str,
    checks: mpsc::Sender<AdmissionCheck>,
) -> Option<()> {
    let (mut conn, mut raw, offset, size) = timeout(HANDSHAKE_HEADER_TIMEOUT, async {
        let mut conn = state.tls.accept(stream).await.ok()?;
        let mut raw = Vec::new();
        let mut buf = [0; 4096];
        let (offset, size) = loop {
            let n = conn.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.windows(4).any(|v| v == b"\r\n\r\n") {
                let tokens: [&str; 2] = match state.tokens.previous.as_deref() {
                    Some(prev) => [state.tokens.current.as_str(), prev.as_str()],
                    None => [state.tokens.current.as_str(), ""],
                };
                let slice = if state.tokens.previous.is_some() {
                    &tokens[..]
                } else {
                    &tokens[..1]
                };
                break framing(&raw, slice)?;
            }
            if raw.len() >= HEADER {
                return None;
            }
        };
        Some((conn, raw, offset, size))
    })
    .await
    .ok()??;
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
        while batch.len() < MAX_CONCURRENT_CONNECTIONS {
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
        let mut account_cache = HashMap::<String, bool>::new();
        for (account, tx) in batch {
            let permitted = if ready {
                if let Some(&cached) = account_cache.get(&account) {
                    cached
                } else {
                    let allowed = account_permits_secret(&api, &ns, &account).await;
                    account_cache.insert(account, allowed);
                    allowed
                }
            } else {
                false
            };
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

fn issue(
    dns: &str,
    client_ca_file: Option<&Path>,
) -> Result<(TlsAcceptor, String), Box<dyn std::error::Error + Send + Sync>> {
    let mut params = rcgen::CertificateParams::new(vec![dns.to_owned()])?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(14);
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match client_ca_file {
        Some(ca_path) => {
            let ca_pem = std::fs::read_to_string(ca_path)?;
            let roots = parse_pem_roots(&ca_pem, ca_path)?;
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let config = builder.with_single_cert(
        vec![cert.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )?;
    Ok((TlsAcceptor::from(Arc::new(config)), cert.pem()))
}

async fn publish<A: K8sApi + ?Sized>(api: &A, path: &str, pem: &str, token: &str) -> bool {
    let patch = json!([
        {"op": "add", "path": "/webhooks/0/clientConfig/caBundle", "value": STANDARD.encode(pem)},
        {"op": "add", "path": "/webhooks/0/clientConfig/service/path", "value": format!("/inject/{token}")}
    ]);
    api.request(
        "PATCH",
        path,
        Some("application/json-patch+json"),
        Some(&patch),
    )
    .await
    .is_ok_and(|r| r.status == 200)
}

#[allow(deprecated)]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    ring::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// One HTTP/1.1 request per connection, no chunking or pipelining.
/// Requires a valid rotating path token in `/inject/<token>`.
pub fn framing(raw: &[u8], tokens: &[&str]) -> Option<(usize, usize)> {
    let end = raw
        .get(..raw.len().min(HEADER))?
        .windows(4)
        .position(|v| v == b"\r\n\r\n")?;
    let mut lines = std::str::from_utf8(&raw[..end]).ok()?.split("\r\n");
    let request = lines
        .next()?
        .strip_prefix("POST ")?
        .strip_suffix(" HTTP/1.1")?;
    let path = request.split('?').next()?;
    let token = path.strip_prefix("/inject/")?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    let valid = tokens.iter().fold(false, |acc, expected| {
        let matched =
            !expected.is_empty() && constant_time_eq(token.as_bytes(), expected.as_bytes());
        acc | matched
    });
    if !valid {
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

async fn skip_reason(
    api: &K8sClient,
    cfg: &OperatorConfig,
    ns: &str,
    pod: &Value,
    uid: &str,
) -> String {
    if let Err(why) = inject(pod, cfg, ns, uid) {
        return why;
    }
    if let Some(why) = namespace_blocker(api, ns).await {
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

async fn observe(api: Arc<K8sClient>, cfg: OperatorConfig, ns: String) {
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
                let why = skip_reason(&api, &cfg, &ns, pod, uid).await;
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
    use crate::{credentials::BoxFuture, k8s::ApiResponse};
    use rustls::{
        pki_types::{CertificateDer, ServerName},
        ClientConfig,
    };
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::net::{TcpSocket, TcpStream};
    use tokio_rustls::TlsConnector;

    fn test_cfg() -> OperatorConfig {
        OperatorConfig {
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
        }
    }

    fn tls_connector_for_pem(
        server_pem: &str,
        client_auth: Option<(Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>)>,
    ) -> TlsConnector {
        let roots = parse_pem_roots(server_pem, Path::new("test-server-ca.pem")).unwrap();
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots);
        let config = match client_auth {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key.into()).unwrap(),
            None => builder.with_no_client_auth(),
        };
        TlsConnector::from(Arc::new(config))
    }

    fn sample_admission_review() -> Vec<u8> {
        let pod = json!({
            "metadata": {
                "name": "demo",
                "annotations": {
                    "latchet.dev/inject": "true",
                    "latchet.dev/publish": "80"
                }
            },
            "spec": {
                "containers": [{"name": "web"}]
            }
        });
        let request = json!({
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "resource": {"resource": "pods", "version": "v1"},
                "uid": "review-1",
                "operation": "CREATE",
                "namespace": "apps",
                "kind": {"kind": "Pod"},
                "object": pod
            }
        });
        serde_json::to_vec(&request).unwrap()
    }

    #[test]
    fn accepts_api_server_timeout_and_rotation_tokens_but_rejects_invalid() {
        let active = "a".repeat(64);
        let previous = "b".repeat(64);
        let wrong = "c".repeat(64);

        let with_query =
            format!("POST /inject/{active}?timeout=2s HTTP/1.1\r\nContent-Length: 2\r\n\r\n");
        assert_eq!(
            framing(with_query.as_bytes(), &[active.as_str(), previous.as_str()]),
            Some((with_query.len(), 2))
        );

        let with_prev = format!("POST /inject/{previous} HTTP/1.1\r\nContent-Length: 2\r\n\r\n");
        assert_eq!(
            framing(with_prev.as_bytes(), &[active.as_str(), previous.as_str()]),
            Some((with_prev.len(), 2))
        );

        // Bare /inject, empty token, wrong token, extra path segment, ambiguous lengths, oversized headers.
        assert!(framing(
            b"POST /inject?timeout=2s HTTP/1.1\r\nContent-Length: 2\r\n\r\n",
            &[active.as_str()]
        )
        .is_none());
        assert!(framing(
            b"POST /inject/ HTTP/1.1\r\nContent-Length: 2\r\n\r\n",
            &[active.as_str()]
        )
        .is_none());
        let bad_token = format!("POST /inject/{wrong} HTTP/1.1\r\nContent-Length: 2\r\n\r\n");
        assert!(framing(bad_token.as_bytes(), &[active.as_str(), previous.as_str()]).is_none());
        let extra_segment =
            format!("POST /inject/{active}/extra HTTP/1.1\r\nContent-Length: 2\r\n\r\n");
        assert!(framing(extra_segment.as_bytes(), &[active.as_str()]).is_none());
        let dup_len = format!(
            "POST /inject/{active} HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n"
        );
        assert!(framing(dup_len.as_bytes(), &[active.as_str()]).is_none());
        let oversized = format!(
            "POST /inject/{active} HTTP/1.1\r\nX-Pad: {}\r\nContent-Length: 2\r\n\r\n",
            "x".repeat(HEADER)
        );
        assert!(framing(oversized.as_bytes(), &[active.as_str()]).is_none());
    }

    #[test]
    fn generated_tokens_are_256_bit_hex() {
        let rng = SystemRandom::new();
        let t1 = generate_token(&rng).unwrap();
        let t2 = generate_token(&rng).unwrap();
        assert_eq!(t1.len(), 64);
        assert!(t1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(t1.as_str(), t2.as_str());
    }

    #[tokio::test]
    async fn publish_patches_ca_bundle_and_webhook_path_atomically() {
        struct CapturedRequest {
            method: String,
            path: String,
            content_type: Option<String>,
            body: Option<Value>,
        }
        struct CaptureApi {
            captured: Mutex<Option<CapturedRequest>>,
        }
        impl K8sApi for CaptureApi {
            fn request<'a>(
                &'a self,
                method: &'a str,
                path: &'a str,
                content_type: Option<&'a str>,
                body: Option<&'a Value>,
            ) -> BoxFuture<'a, Result<ApiResponse, String>> {
                *self.captured.lock().unwrap() = Some(CapturedRequest {
                    method: method.to_owned(),
                    path: path.to_owned(),
                    content_type: content_type.map(str::to_owned),
                    body: body.cloned(),
                });
                Box::pin(async {
                    Ok(ApiResponse {
                        status: 200,
                        body: json!({}),
                    })
                })
            }
        }

        let api = CaptureApi {
            captured: Mutex::new(None),
        };
        let token = "0123456789abcdef".repeat(4);
        assert!(publish(&api, "/apis/admission/test", "PEMDATA", &token).await);
        let req = api.captured.lock().unwrap().take().unwrap();
        assert_eq!(req.method, "PATCH");
        assert_eq!(req.path, "/apis/admission/test");
        assert_eq!(
            req.content_type.as_deref(),
            Some("application/json-patch+json")
        );
        let ops = req.body.unwrap();
        assert_eq!(ops[0]["op"], "add");
        assert_eq!(ops[0]["path"], "/webhooks/0/clientConfig/caBundle");
        assert_eq!(ops[0]["value"], STANDARD.encode("PEMDATA"));
        assert_eq!(ops[1]["op"], "add");
        assert_eq!(ops[1]["path"], "/webhooks/0/clientConfig/service/path");
        assert_eq!(ops[1]["value"], format!("/inject/{token}"));
    }

    #[tokio::test]
    async fn unauthenticated_requests_never_enqueue_namespace_checks() {
        let (tls, pem) = issue("webhook.test.svc", None).unwrap();
        let active = Arc::new(Zeroizing::new("a".repeat(64)));
        let previous = Arc::new(Zeroizing::new("b".repeat(64)));
        let state = WebhookState {
            tls,
            tokens: TokenSet {
                current: active,
                previous: Some(Arc::clone(&previous)),
            },
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (checks_tx, mut checks_rx) = mpsc::channel(4);
        let cfg = test_cfg();

        for bad_path in ["/inject", "/inject/deadbeef"] {
            let accept_fut = listener.accept();
            let connector = tls_connector_for_pem(&pem, None);
            let client_task = tokio::spawn(async move {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let mut client = connector
                    .connect(ServerName::try_from("webhook.test.svc").unwrap(), tcp)
                    .await
                    .unwrap();
                let body = sample_admission_review();
                let req = format!(
                    "POST {bad_path}?timeout=2s HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = client.write_all(req.as_bytes()).await;
                let _ = client.write_all(&body).await;
                let _ = client.flush().await;
                let mut resp = Vec::new();
                let _ = client.read_to_end(&mut resp).await;
                resp
            });

            let (stream, _) = accept_fut.await.unwrap();
            let res = serve(state.clone(), stream, &cfg, "apps", checks_tx.clone()).await;
            let resp = client_task.await.unwrap();
            assert!(res.is_none());
            assert!(resp.is_empty());
            assert!(
                checks_rx.try_recv().is_err(),
                "unauthenticated request must never enqueue namespace/SA checks"
            );
        }

        // Previous token during rotation overlap is accepted and triggers admission.
        let accept_fut = listener.accept();
        let connector = tls_connector_for_pem(&pem, None);
        let prev_token = previous.as_str().to_owned();
        let client_task = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut client = connector
                .connect(ServerName::try_from("webhook.test.svc").unwrap(), tcp)
                .await
                .unwrap();
            let body = sample_admission_review();
            let req = format!(
                "POST /inject/{prev_token}?timeout=2s HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            client.write_all(req.as_bytes()).await.unwrap();
            client.write_all(&body).await.unwrap();
            client.flush().await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            String::from_utf8(resp).unwrap()
        });
        let (stream, _) = accept_fut.await.unwrap();
        let server_task =
            tokio::spawn(async move { serve(state, stream, &cfg, "apps", checks_tx).await });
        let (_account, reply) = checks_rx.recv().await.unwrap();
        let _ = reply.send(true);
        assert!(server_task.await.unwrap().is_some());
        let resp = client_task.await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("\"patchType\":\"JSONPatch\""));
    }

    #[tokio::test]
    async fn idle_connections_from_one_peer_do_not_block_valid_admission_from_another() {
        let (tls, pem) = issue("webhook.test.svc", None).unwrap();
        let active = Arc::new(Zeroizing::new("f".repeat(64)));
        let state = WebhookState {
            tls,
            tokens: TokenSet {
                current: Arc::clone(&active),
                previous: None,
            },
        };
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = watch::channel(Some(state));
        let (checks_tx, mut checks_rx) = mpsc::channel(MAX_CONCURRENT_CONNECTIONS);
        let cfg = Arc::new((test_cfg(), "apps".to_owned()));
        let limiter = PeerLimiter::new(MAX_CONCURRENT_CONNECTIONS, MAX_CONNECTIONS_PER_IP);

        let listener_task = tokio::spawn(run_listener(listener, rx, cfg, checks_tx, limiter));
        let checker_task = tokio::spawn(async move {
            while let Some((_account, reply)) = checks_rx.recv().await {
                let _ = reply.send(true);
            }
        });

        // Hold 10 idle TCP connections from 127.0.0.1 (exceeding the per-IP cap of 8).
        let mut idle_sockets = Vec::new();
        for _ in 0..10 {
            let sock = TcpSocket::new_v4().unwrap();
            sock.bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 0)))
                .unwrap();
            let stream = sock
                .connect(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), port)))
                .await
                .unwrap();
            idle_sockets.push(stream);
        }

        // Concurrently send a valid TLS admission request from 127.0.0.2.
        let sock = TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), 0)))
            .unwrap();
        let tcp = sock
            .connect(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), port)))
            .await
            .unwrap();
        let connector = tls_connector_for_pem(&pem, None);
        let mut client = connector
            .connect(ServerName::try_from("webhook.test.svc").unwrap(), tcp)
            .await
            .unwrap();
        let body = sample_admission_review();
        let req = format!(
            "POST /inject/{}?timeout=2s HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            active.as_str(),
            body.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.write_all(&body).await.unwrap();
        client.flush().await.unwrap();

        let mut resp = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("valid peer must not be starved by idle connections from another IP")
            .unwrap();
        let resp_text = String::from_utf8(resp).unwrap();
        assert!(resp_text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_text.contains("\"patchType\":\"JSONPatch\""));

        drop(idle_sockets);
        drop(tx);
        listener_task.abort();
        checker_task.abort();
    }

    #[tokio::test]
    async fn issue_with_client_ca_enforces_mtls() {
        // Generate a trusted client CA and a client cert signed by it.
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut client_params =
            rcgen::CertificateParams::new(vec!["kube-apiserver".into()]).unwrap();
        client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_cert = client_params
            .signed_by(&client_key, &ca_cert, &ca_key)
            .unwrap();

        // Generate an untrusted client cert signed by a separate CA.
        let mut other_ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        other_ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let other_ca_key = rcgen::KeyPair::generate().unwrap();
        let other_ca_cert = other_ca_params.self_signed(&other_ca_key).unwrap();
        let mut bad_client_params =
            rcgen::CertificateParams::new(vec!["untrusted".into()]).unwrap();
        bad_client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let bad_client_key = rcgen::KeyPair::generate().unwrap();
        let bad_client_cert = bad_client_params
            .signed_by(&bad_client_key, &other_ca_cert, &other_ca_key)
            .unwrap();

        let ca_path = std::env::temp_dir().join(format!(
            "latchet-webhook-test-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();

        let (tls, server_pem) = issue("webhook.test.svc", Some(&ca_path)).unwrap();
        let _ = std::fs::remove_file(&ca_path);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Client without a certificate must be rejected.
        let no_cert = tls_connector_for_pem(&server_pem, None);
        let c1 = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut stream = match no_cert
                .connect(ServerName::try_from("webhook.test.svc").unwrap(), tcp)
                .await
            {
                Ok(s) => s,
                Err(_) => return false,
            };
            // TLS 1.3 delivers certificate alerts post-handshake on first read.
            let mut buf = [0u8; 16];
            stream.read(&mut buf).await.is_ok_and(|n| n > 0)
        });
        let (s1, _) = listener.accept().await.unwrap();
        assert!(tls.accept(s1).await.is_err());
        assert!(!c1.await.unwrap());

        // 2. Client with an untrusted certificate must be rejected.
        let bad_cert = tls_connector_for_pem(
            &server_pem,
            Some((
                vec![bad_client_cert.der().clone()],
                PrivatePkcs8KeyDer::from(bad_client_key.serialize_der()),
            )),
        );
        let c2 = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut stream = match bad_cert
                .connect(ServerName::try_from("webhook.test.svc").unwrap(), tcp)
                .await
            {
                Ok(s) => s,
                Err(_) => return false,
            };
            let mut buf = [0u8; 16];
            stream.read(&mut buf).await.is_ok_and(|n| n > 0)
        });
        let (s2, _) = listener.accept().await.unwrap();
        assert!(tls.accept(s2).await.is_err());
        assert!(!c2.await.unwrap());

        // 3. Client with a certificate signed by the configured CA must succeed.
        let good_cert = tls_connector_for_pem(
            &server_pem,
            Some((
                vec![client_cert.der().clone()],
                PrivatePkcs8KeyDer::from(client_key.serialize_der()),
            )),
        );
        let c3 = tokio::spawn(async move {
            let tcp = TcpStream::connect(addr).await.unwrap();
            good_cert
                .connect(ServerName::try_from("webhook.test.svc").unwrap(), tcp)
                .await
                .is_ok()
        });
        let (s3, _) = listener.accept().await.unwrap();
        assert!(tls.accept(s3).await.is_ok());
        assert!(c3.await.unwrap());
    }

    #[test]
    fn invalid_or_conflicting_injection_never_denies_the_pod() {
        let cfg = test_cfg();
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
}
