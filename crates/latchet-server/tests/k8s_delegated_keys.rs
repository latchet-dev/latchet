// SPDX-License-Identifier: AGPL-3.0-only

//! End-to-end integration tests for self-hosted delegated key minting in
//! `latchet-k8s-operator` against a real `latchet-server` and `ControlServer`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_control::{Config as ControlServerConfig, ControlServer};
use latchet_k8s_operator::config::{
    proxy_resource_name, OperatorConfig, FINALIZER, LABEL_MANAGED_BY, LABEL_PROXY, MANAGED_BY_VALUE,
};
use latchet_k8s_operator::credentials::{
    classify_credential_error, BoxFuture, DelegatedControlKeyProvider,
};
use latchet_k8s_operator::events::Reporter;
use latchet_k8s_operator::k8s::{ApiResponse, K8sApi};
use latchet_k8s_operator::reconciler::Reconciler;
use latchet_k8s_operator::workloads::reconcile_connectors_pass;
use latchet_proto::control::RegisterParams;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{JoinToken, NodeId, NodeName, Tag};
use latchet_server::keys::{DelegableScope, JoinKeyRequest};
use latchet_server::state::{unix_now, InitOptions, Server};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

struct TestServer {
    dir: PathBuf,
    server: Arc<Server>,
    shutdown: watch::Sender<bool>,
    control_task: JoinHandle<()>,
    persistence: JoinHandle<()>,
}

impl TestServer {
    async fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "latchet-k8s-delegated-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let options = InitOptions::new(dir.clone(), addr.to_string(), addr.to_string());
        Server::init(&options).expect("init");
        let server = Server::open(&dir).expect("open");
        let persistence = server.start_persistence();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let keys = server.keys_handle();
        let control = Arc::new(ControlServer::new(
            move || keys.identity(unix_now()),
            Arc::clone(&server),
            ControlServerConfig::default(),
        ));
        let control_task = tokio::spawn(async move {
            let _ = control.serve(listener, shutdown_rx).await;
        });
        Self {
            dir,
            server,
            shutdown,
            control_task,
            persistence,
        }
    }

    fn create_delegable_parent_token(
        &self,
        tags: &[&str],
        max_ttl: u64,
        max_children: u32,
    ) -> String {
        let tags: Vec<Tag> = tags.iter().map(|t| Tag::parse(t).unwrap()).collect();
        let (_, secret) = self
            .server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: true,
                reusable: true,
                ttl_secs: Some(3600),
                max_uses: Some(10),
                delegable: Some(DelegableScope {
                    tags,
                    max_ttl,
                    max_children,
                }),
            })
            .expect("create delegable key");
        let config = self.server.config();
        let endpoint =
            latchet_proto::identity::ControlEndpoint::parse(&config.advertise).expect("endpoint");
        let token = latchet_server::keys::join_token(
            &[endpoint],
            self.server.keys().node_id(unix_now()),
            &secret,
        );
        token.encode()
    }

    async fn stop(self) {
        self.server.stop_registrations();
        self.persistence.abort();
        let _ = self.shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.control_task).await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct InMemoryK8s {
    objects: Mutex<BTreeMap<String, Value>>,
    connectors: Mutex<Vec<Value>>,
    events: Mutex<Vec<Value>>,
}

impl InMemoryK8s {
    fn insert(&self, path: &str, value: Value) {
        self.objects.lock().unwrap().insert(path.to_owned(), value);
    }

    fn get(&self, path: &str) -> Option<Value> {
        self.objects.lock().unwrap().get(path).cloned()
    }

    fn events(&self) -> Vec<Value> {
        self.events.lock().unwrap().clone()
    }

    fn decode_secret_token(&self, secret_path: &str) -> String {
        let secret = self.get(secret_path).expect("secret exists");
        let b64 = secret["data"]["LATCHET_JOIN"]
            .as_str()
            .expect("LATCHET_JOIN data");
        String::from_utf8(BASE64.decode(b64).expect("valid base64")).expect("utf8 token")
    }
}

impl K8sApi for InMemoryK8s {
    fn request<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        content_type: Option<&'a str>,
        body: Option<&'a Value>,
    ) -> BoxFuture<'a, Result<ApiResponse, String>> {
        let method = method.to_owned();
        let path = path.to_owned();
        let content_type = content_type.map(str::to_owned);
        let body = body.cloned();
        Box::pin(async move {
            let base = path.split('?').next().unwrap_or(&path);
            let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
            match method.as_str() {
                "GET" if base.ends_with("/connectors") => Ok(ApiResponse {
                    status: 200,
                    body: json!({"items": self.connectors.lock().unwrap().clone()}),
                }),
                "GET"
                    if base.ends_with("/services")
                        || base.ends_with("/configmaps")
                        || base.ends_with("/deployments")
                        || base.ends_with("/serviceaccounts")
                        || base.ends_with("/secrets")
                        || base.ends_with("/pods") =>
                {
                    let prefix = format!("{base}/");
                    let items: Vec<Value> = self
                        .objects
                        .lock()
                        .unwrap()
                        .iter()
                        .filter(|(k, v)| {
                            let in_collection = if base == "/api/v1/services" {
                                k.contains("/services/")
                            } else {
                                k.starts_with(&prefix)
                            };
                            if !in_collection {
                                return false;
                            }
                            if query.contains("latchet.dev%2Frole%3Dstatus") {
                                return v["metadata"]["labels"]["latchet.dev/role"] == "status";
                            }
                            if query.contains("latchet.dev%2Frole%3Dconnector-join") {
                                return v["metadata"]["labels"]["latchet.dev/role"]
                                    == "connector-join";
                            }
                            true
                        })
                        .map(|(_, v)| v.clone())
                        .collect();
                    Ok(ApiResponse {
                        status: 200,
                        body: json!({"metadata": {"resourceVersion": "1"}, "items": items}),
                    })
                }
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
                "POST" => {
                    if let Some(obj) = body {
                        let name = obj["metadata"]["name"].as_str().unwrap_or_default();
                        self.objects
                            .lock()
                            .unwrap()
                            .insert(format!("{base}/{name}"), obj);
                    }
                    Ok(ApiResponse {
                        status: 201,
                        body: Value::Null,
                    })
                }
                "PATCH" => {
                    let mut guard = self.objects.lock().unwrap();
                    if content_type.as_deref() == Some("application/merge-patch+json") {
                        if let Some(existing) = guard.get_mut(base) {
                            if let Some(patch) = body {
                                merge_json(existing, &patch);
                            }
                        }
                    } else if let Some(obj) = body {
                        guard.insert(base.to_owned(), obj);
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

fn test_operator_cfg() -> OperatorConfig {
    OperatorConfig {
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
    }
}

fn register_with_token(
    server: &Server,
    node_key: [u8; 32],
    token_str: &str,
    name: &str,
    hostname: &str,
) -> Result<latchet_proto::control::RegisterResult, latchet_proto::errors::ErrorObject> {
    let token = JoinToken::parse(token_str).expect("valid minted token");
    server.register(
        node_key,
        RegisterParams {
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            join_secret: Some(token.secret().clone()),
            name: Some(NodeName::parse(name).unwrap()),
            hostname: hostname.to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: latchet_proto::naming::PRODUCT_VERSION.to_owned(),
            ephemeral: Some(true),
            lock: None,
        },
        "127.0.0.1:40000".parse().unwrap(),
    )
}

#[tokio::test]
async fn delegated_operator_isolates_services_connectors_dns_restarts_rotation_and_teardown() {
    let ts = TestServer::start("e2e").await;
    let parent_token_1 =
        ts.create_delegable_parent_token(&["svc-web", "svc-api", "k8s-router"], 3600, 16);
    let parent_file = ts.dir.join("operator-parent-key.txt");
    std::fs::write(&parent_file, format!("{parent_token_1}\n")).unwrap();

    let provider = Arc::new(
        DelegatedControlKeyProvider::new(parent_file.clone(), "prod".into(), 600, vec![])
            .expect("provider"),
    );
    provider.verify_startup().await.expect("startup connect");

    let api = Arc::new(InMemoryK8s::default());
    let cfg = test_operator_cfg();
    let reconciler = Reconciler::new(api.clone(), provider.clone(), cfg.clone());

    // Bind web.latchet.internal to tag svc-web once via admin API.
    ts.server
        .name_add(
            "web.latchet.internal",
            &[],
            &[Tag::parse("svc-web").unwrap()],
        )
        .expect("name_add tag");

    // 1. Create a 2-replica Service `web` (svc-web), a 1-replica Service `api` (svc-api),
    //    and a rogue Service requesting unauthorized tag `admin-secret`.
    api.insert(
        "/api/v1/namespaces/shop/services/web",
        json!({
            "metadata": {
                "namespace": "shop", "name": "web", "uid": "uid-web",
                "annotations": {
                    "latchet.dev/expose": "true",
                    "latchet.dev/node-name": "web",
                    "latchet.dev/replicas": "2",
                    "latchet.dev/tags": "svc-web"
                },
                "finalizers": [FINALIZER]
            },
            "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.10", "ports": [{"port": 80}]}
        }),
    );
    api.insert(
        "/api/v1/namespaces/shop/services/api",
        json!({
            "metadata": {
                "namespace": "shop", "name": "api", "uid": "uid-api",
                "annotations": {
                    "latchet.dev/expose": "true",
                    "latchet.dev/node-name": "api",
                    "latchet.dev/tags": "svc-api"
                },
                "finalizers": [FINALIZER]
            },
            "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.11", "ports": [{"port": 8080}]}
        }),
    );
    api.insert(
        "/api/v1/namespaces/shop/services/rogue",
        json!({
            "metadata": {
                "namespace": "shop", "name": "rogue", "uid": "uid-rogue",
                "annotations": {
                    "latchet.dev/expose": "true",
                    "latchet.dev/tags": "admin-secret"
                },
                "finalizers": [FINALIZER]
            },
            "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.12", "ports": [{"port": 80}]}
        }),
    );
    reconciler
        .reconcile_all()
        .await
        .expect("reconcile services");

    // 2. Also reconcile a Connector with its scoped router tag.
    let conn_uid = "33333333-3333-3333-3333-333333333333";
    *api.connectors.lock().unwrap() = vec![json!({
        "metadata": {
            "name": "cluster-router",
            "uid": conn_uid,
            "annotations": {"latchet.dev/tags": "k8s-router"}
        },
        "spec": {"cidrs": ["10.43.0.0/16"]}
    })];
    let conn_events = Reporter::default();
    reconcile_connectors_pass(&*api, &*provider, &conn_events, &cfg).await;

    // Verify every managed Service replica and Connector received a distinct Secret & key_id.
    let web0_proxy = proxy_resource_name("shop", "web#0");
    let web1_proxy = proxy_resource_name("shop", "web#1");
    let api_proxy = proxy_resource_name("shop", "api");
    let rogue_proxy = proxy_resource_name("shop", "rogue");

    let web0_secret = format!("/api/v1/namespaces/latchet-system/secrets/{web0_proxy}-join");
    let web1_secret = format!("/api/v1/namespaces/latchet-system/secrets/{web1_proxy}-join");
    let api_secret = format!("/api/v1/namespaces/latchet-system/secrets/{api_proxy}-join");
    let conn_secret = format!("/api/v1/namespaces/latchet-system/secrets/router-{conn_uid}-join");

    let mut key_ids = BTreeSet::new();
    for path in [&web0_secret, &web1_secret, &api_secret, &conn_secret] {
        let obj = api.get(path).expect("minted secret present");
        let kid = obj["metadata"]["annotations"]["latchet.dev/cloud-key-id"]
            .as_str()
            .expect("key_id annotation")
            .to_owned();
        assert!(key_ids.insert(kid), "duplicate key_id across workloads");
    }
    assert_eq!(key_ids.len(), 4);

    // Verify rogue Service failed closed and emitted DelegationTagDenied Warning Event.
    assert!(api
        .get(&format!(
            "/apis/apps/v1/namespaces/latchet-system/deployments/{rogue_proxy}"
        ))
        .is_none());
    assert!(api
        .events()
        .iter()
        .any(|e| e["reason"] == "DelegationTagDenied"));
    assert!(!api.events().iter().any(|e| e["reason"] == "TagsIgnored"));

    // 3. Register web-0, web-1, and api nodes with their distinct minted tokens.
    let web0_tok = api.decode_secret_token(&web0_secret);
    let web1_tok = api.decode_secret_token(&web1_secret);
    let api_tok = api.decode_secret_token(&api_secret);
    let conn_tok = api.decode_secret_token(&conn_secret);

    assert_ne!(web0_tok, parent_token_1);
    assert_ne!(conn_tok, parent_token_1);

    let r_web0 = register_with_token(
        &ts.server,
        [10u8; 32],
        &web0_tok,
        "web-0",
        "k8s-svc:prod/shop/web",
    )
    .expect("register web-0");
    let r_web1 = register_with_token(
        &ts.server,
        [11u8; 32],
        &web1_tok,
        "web-1",
        "k8s-svc:prod/shop/web",
    )
    .expect("register web-1");
    let r_api = register_with_token(
        &ts.server,
        [12u8; 32],
        &api_tok,
        "api",
        "k8s-svc:prod/shop/api",
    )
    .expect("register api");
    assert_eq!(r_web0.tags, vec![Tag::parse("svc-web").unwrap()]);
    assert_eq!(r_web1.tags, vec![Tag::parse("svc-web").unwrap()]);
    assert_eq!(r_api.tags, vec![Tag::parse("svc-api").unwrap()]);

    // 4. Cross-Service non-eviction: compromised Connector key tries to claim `api`'s exact name & hostname.
    let r_attack = register_with_token(
        &ts.server,
        [13u8; 32],
        &conn_tok,
        "api",
        "k8s-svc:prod/shop/api",
    )
    .expect("attacker joins under suffix, never evicts api");
    assert_ne!(r_attack.name.as_str(), "api");
    let snap = ts.server.snapshot();
    assert_eq!(
        snap.nodes
            .iter()
            .find(|n| n.id == NodeId::from_bytes([12u8; 32]))
            .expect("api still live")
            .name
            .as_str(),
        "api"
    );

    // 5. Multi-replica pod restart: web-0 logs out, restarted pod hits JoinSecretExhausted,
    //    operator re-mints fresh child key, restarted web-0 rejoins with tag svc-web.
    ts.server.logout([10u8; 32]).expect("web-0 logout");
    let exhausted = register_with_token(
        &ts.server,
        [14u8; 32],
        &web0_tok,
        "web-0",
        "k8s-svc:prod/shop/web",
    )
    .expect_err("single-use key exhausted");
    assert_eq!(exhausted.code, ErrorCode::JoinSecretExhausted);

    api.insert(
        &format!("/api/v1/namespaces/latchet-system/pods/{web0_proxy}-restarted"),
        json!({
            "metadata": {
                "namespace": "latchet-system",
                "name": format!("{web0_proxy}-restarted"),
                "uid": "pod-web0-restart",
                "labels": {
                    LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                    LABEL_PROXY: web0_proxy,
                }
            },
            "status": {
                "containerStatuses": [{
                    "name": "latchet",
                    "ready": false,
                    "lastState": {
                        "terminated": {
                            "finishedAt": "2026-12-26T01:00:00Z",
                            "message": "error: The join key has been used up.\ncode: join_secret_exhausted\n"
                        }
                    }
                }]
            }
        }),
    );
    reconciler.reconcile_all().await.expect("reconcile remint");
    let web0_tok_restarted = api.decode_secret_token(&web0_secret);
    assert_ne!(web0_tok_restarted, web0_tok);
    let r_web0_new = register_with_token(
        &ts.server,
        [14u8; 32],
        &web0_tok_restarted,
        "web-0",
        "k8s-svc:prod/shop/web",
    )
    .expect("restarted web-0 rejoins with fresh key");
    assert_eq!(r_web0_new.tags, vec![Tag::parse("svc-web").unwrap()]);
    // Both web-0 (restarted) and web-1 carry svc-web, keeping web.latchet.internal bound without admin commands.
    let svc_web_nodes: Vec<String> = ts
        .server
        .snapshot()
        .nodes
        .iter()
        .filter(|n| n.tags.contains(&Tag::parse("svc-web").unwrap()))
        .map(|n| n.name.as_str().to_owned())
        .collect();
    assert!(svc_web_nodes.contains(&"web-0".to_owned()));
    assert!(svc_web_nodes.contains(&"web-1".to_owned()));

    // 6. Parent key rotation on disk triggers clean re-minting on next reconcile.
    let old_web1_kid = api.get(&web1_secret).unwrap()["metadata"]["annotations"]
        ["latchet.dev/cloud-key-id"]
        .as_str()
        .unwrap()
        .to_owned();
    let parent_token_2 =
        ts.create_delegable_parent_token(&["svc-web", "svc-api", "k8s-router"], 3600, 16);
    std::fs::write(&parent_file, format!("{parent_token_2}\n")).unwrap();
    reconciler
        .reconcile_all()
        .await
        .expect("reconcile after parent rotation");
    let new_web1_kid = api.get(&web1_secret).unwrap()["metadata"]["annotations"]
        ["latchet.dev/cloud-key-id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(new_web1_kid, old_web1_kid);

    // 7. Service deletion tears down Deployment, waits for pod exit, deletes Secret, and revokes child key.
    let api_kid_before_delete = api.get(&api_secret).unwrap()["metadata"]["annotations"]
        ["latchet.dev/cloud-key-id"]
        .as_str()
        .unwrap()
        .to_owned();
    let api_numeric_id: u64 = api_kid_before_delete[1..].parse().unwrap();
    let mut deleting_api = api.get("/api/v1/namespaces/shop/services/api").unwrap();
    deleting_api["metadata"]["deletionTimestamp"] = json!("2026-12-26T02:00:00Z");
    api.insert("/api/v1/namespaces/shop/services/api", deleting_api);
    reconciler.reconcile_all().await.expect("teardown api");
    assert!(api.get(&api_secret).is_none(), "minted secret deleted");
    assert_eq!(
        api.get("/api/v1/namespaces/shop/services/api").unwrap()["metadata"]["finalizers"],
        json!([])
    );
    let revoked_record = ts
        .server
        .list_join_keys()
        .into_iter()
        .find(|k| k.id == api_numeric_id)
        .expect("api child key record");
    assert!(
        revoked_record.revoked,
        "deleted Service's child key must be revoked on latchet-server"
    );

    // 8. Deleting Connector revokes its child key on latchet-server.
    // First reconcile Connector under parent_token_2 so it is owned by current operator session.
    reconcile_connectors_pass(&*api, &*provider, &conn_events, &cfg).await;
    let conn_kid = api.get(&conn_secret).unwrap()["metadata"]["annotations"]
        ["latchet.dev/cloud-key-id"]
        .as_str()
        .unwrap()
        .to_owned();
    let conn_numeric_id: u64 = conn_kid[1..].parse().unwrap();
    api.connectors.lock().unwrap().clear();
    reconcile_connectors_pass(&*api, &*provider, &conn_events, &cfg).await;
    assert!(api.get(&conn_secret).is_none());
    let conn_record = ts
        .server
        .list_join_keys()
        .into_iter()
        .find(|k| k.id == conn_numeric_id)
        .expect("connector child key record");
    assert!(
        conn_record.revoked,
        "deleted Connector's child key must be revoked on latchet-server"
    );

    // Clean shutdown.
    provider.shutdown().await;
    ts.stop().await;
    // Also verify locked network error classification helper for completeness.
    let (reason, _) = classify_credential_error(
        &latchet_k8s_operator::credentials::locked_network_error_message(),
    );
    assert_eq!(reason, "DelegationUnsupported");
}
