// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! End-to-end integration tests for `SelfHostedDelegatedKeyProvider` against a
//! real `latchet-server` control listener and in-memory Kubernetes API store.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_core::control::{ControlClient, ControlConfig, ControlEnd, ControlEvent};
use latchet_core::tls::Identity;
use latchet_k8s_operator::config::{proxy_resource_name, OperatorConfig};
use latchet_k8s_operator::credentials::{
    BoxFuture, CredentialProvider, SelfHostedDelegatedKeyConfig, SelfHostedDelegatedKeyProvider,
};
use latchet_k8s_operator::k8s::{ApiResponse, K8sApi};
use latchet_k8s_operator::reconciler::Reconciler;
use latchet_k8s_operator::resources::ProxyResourceNames;
use latchet_proto::identity::{JoinToken, Tag};
use latchet_server::admin;
use latchet_server::control::{Config, ControlServer};
use latchet_server::state::{InitOptions, Server};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

struct ServerHarness {
    directory: std::path::PathBuf,
    server: Arc<Server>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    persistence: JoinHandle<()>,
}

impl ServerHarness {
    async fn start(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "latchet-op-del-{name}-{}-{}",
            std::process::id(),
            latchet_server::state::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let options = InitOptions::new(
            directory.clone(),
            address.to_string(),
            "127.0.0.1".to_owned(),
        );
        Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        let persistence = server.start_persistence();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let keys = server.keys_handle();
        let control = Arc::new(ControlServer::new(
            move || keys.identity(latchet_server::state::unix_now()),
            Arc::clone(&server),
            Config::default(),
        ));
        let control_shutdown = shutdown_rx.clone();
        let control_task = tokio::spawn(async move {
            let _ = control.serve(listener, control_shutdown).await;
        });
        let admin_server = Arc::clone(&server);
        let admin_shutdown = shutdown_rx.clone();
        let admin_task = tokio::spawn(async move {
            let _ = admin::serve(admin_server, admin_shutdown).await;
        });
        let reaper_server = Arc::clone(&server);
        let mut reaper_shutdown = shutdown_rx;
        let reaper_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let _ = reaper_server.reap();
                    }
                    _ = reaper_shutdown.changed() => break,
                }
            }
        });
        let socket = admin::socket_path(&directory);
        for _ in 0..50 {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self {
            directory,
            server,
            shutdown,
            tasks: vec![control_task, admin_task, reaper_task],
            persistence,
        }
    }

    fn admin(&self, method: &str, params: Value) -> Value {
        admin::request_blocking(&self.directory, method, params).expect("admin command")
    }

    async fn stop(self) {
        self.server.stop_registrations();
        self.persistence.abort();
        let _ = self.shutdown.send(true);
        for task in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[derive(Default)]
struct MemoryK8s {
    objects: Mutex<BTreeMap<String, Value>>,
    events: Mutex<Vec<Value>>,
}

impl MemoryK8s {
    fn insert(&self, path: &str, obj: Value) {
        self.objects.lock().unwrap().insert(path.to_owned(), obj);
    }

    fn get(&self, path: &str) -> Option<Value> {
        self.objects.lock().unwrap().get(path).cloned()
    }

    fn events(&self) -> Vec<Value> {
        self.events.lock().unwrap().clone()
    }

    fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }
}

fn merge_patch(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(t), Value::Object(p)) => {
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        (slot, v) => *slot = v.clone(),
    }
}

impl K8sApi for MemoryK8s {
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
            let (base, query) = path.split_once('?').unwrap_or((&path, ""));
            let mut objects = self.objects.lock().unwrap();
            match method.as_str() {
                "GET" => {
                    if let Some(obj) = objects.get(base) {
                        return Ok(ApiResponse {
                            status: 200,
                            body: obj.clone(),
                        });
                    }
                    let is_collection = base.ends_with("/services")
                        || base.ends_with("/deployments")
                        || base.ends_with("/configmaps")
                        || base.ends_with("/serviceaccounts")
                        || base.ends_with("/secrets")
                        || base.ends_with("/pods");
                    if is_collection {
                        let prefix = format!("{base}/");
                        let selector: Vec<(String, String)> = query
                            .split('&')
                            .find_map(|p| p.strip_prefix("labelSelector="))
                            .map(|raw| {
                                raw.replace("%3D", "=")
                                    .replace("%2C", ",")
                                    .replace("%2F", "/")
                                    .split(',')
                                    .filter_map(|kv| {
                                        kv.split_once('=')
                                            .map(|(k, v)| (k.to_owned(), v.to_owned()))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let items: Vec<Value> = objects
                            .iter()
                            .filter(|(k, _)| {
                                if base == "/api/v1/services" {
                                    k.contains("/services/")
                                } else {
                                    k.starts_with(&prefix)
                                }
                            })
                            .filter(|(_, v)| {
                                selector.iter().all(|(sk, sv)| {
                                    v["metadata"]["labels"][sk].as_str() == Some(sv.as_str())
                                })
                            })
                            .map(|(_, v)| v.clone())
                            .collect();
                        return Ok(ApiResponse {
                            status: 200,
                            body: json!({
                                "metadata": { "resourceVersion": "1" },
                                "items": items,
                            }),
                        });
                    }
                    Ok(ApiResponse {
                        status: 404,
                        body: Value::Null,
                    })
                }
                "POST" => {
                    let obj = body.unwrap_or(Value::Null);
                    if base.ends_with("/events") {
                        self.events.lock().unwrap().push(obj.clone());
                        return Ok(ApiResponse {
                            status: 201,
                            body: obj,
                        });
                    }
                    let name = obj["metadata"]["name"].as_str().unwrap_or_default();
                    let item_path = format!("{base}/{name}");
                    if objects.contains_key(&item_path) {
                        return Ok(ApiResponse {
                            status: 409,
                            body: Value::Null,
                        });
                    }
                    objects.insert(item_path, obj.clone());
                    Ok(ApiResponse {
                        status: 201,
                        body: obj,
                    })
                }
                "PUT" => {
                    let obj = body.unwrap_or(Value::Null);
                    objects.insert(base.to_owned(), obj.clone());
                    Ok(ApiResponse {
                        status: 200,
                        body: obj,
                    })
                }
                "PATCH" => {
                    let patch = body.unwrap_or(Value::Null);
                    let target_path = base.strip_suffix("/status").unwrap_or(base);
                    if let Some(existing) = objects.get_mut(target_path) {
                        merge_patch(existing, &patch);
                        Ok(ApiResponse {
                            status: 200,
                            body: existing.clone(),
                        })
                    } else {
                        Ok(ApiResponse {
                            status: 404,
                            body: Value::Null,
                        })
                    }
                }
                "DELETE" => {
                    if objects.remove(base).is_some() {
                        Ok(ApiResponse {
                            status: 200,
                            body: Value::Null,
                        })
                    } else {
                        Ok(ApiResponse {
                            status: 404,
                            body: Value::Null,
                        })
                    }
                }
                _ => Err(format!("unsupported method {method}")),
            }
        })
    }
}

fn operator_cfg() -> OperatorConfig {
    OperatorConfig {
        cluster_name: "prod".to_owned(),
        proxy_namespace: "latchet-system".to_owned(),
        watch_namespace: None,
        proxy_image: "ghcr.io/latchet-dev/latchet:0.2.7".to_owned(),
        proxy_image_pull_policy: "IfNotPresent".to_owned(),
        proxy_cpu_request: "25m".to_owned(),
        proxy_memory_request: "32Mi".to_owned(),
        proxy_memory_limit: "256Mi".to_owned(),
        resync_seconds: 30,
        manage_network_policies: true,
    }
}

fn seed_delegable_secret(api: &MemoryK8s, token: &str) {
    api.insert(
        "/api/v1/namespaces/latchet-system/secrets/latchet-delegable-join",
        json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {
                "name": "latchet-delegable-join",
                "namespace": "latchet-system"
            },
            "data": {
                "LATCHET_JOIN": BASE64.encode(token.as_bytes())
            }
        }),
    );
}

fn make_service(namespace: &str, name: &str, uid: &str, tags: Option<&str>) -> Value {
    let mut annotations = serde_json::Map::new();
    annotations.insert("latchet.dev/expose".to_owned(), json!("true"));
    if let Some(t) = tags {
        annotations.insert("latchet.dev/tags".to_owned(), json!(t));
    }
    json!({
        "metadata": {
            "namespace": namespace,
            "name": name,
            "uid": uid,
            "annotations": Value::Object(annotations)
        },
        "spec": {
            "type": "ClusterIP",
            "clusterIP": "10.43.0.10",
            "ports": [{"port": 80, "protocol": "TCP"}]
        }
    })
}

fn deployment_join_secret_name(dep: &Value) -> &str {
    dep["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "join")
        .unwrap()["secret"]["secretName"]
        .as_str()
        .unwrap()
}

fn decode_minted_token(secret: &Value) -> String {
    let b64 = secret["data"]["LATCHET_JOIN"].as_str().unwrap();
    String::from_utf8(BASE64.decode(b64).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_hosted_delegated_provider_end_to_end_lifecycle_and_restart() {
    let harness = ServerHarness::start("lifecycle").await;
    let created = harness.admin(
        "key.create",
        json!({
            "tags": ["k8s-operator"],
            "reusable": true,
            "delegable": {
                "tags": ["web", "api", "default-svc"],
                "max_ttl": 600,
                "max_children": 2
            }
        }),
    );
    let parent_token = created["token"].as_str().expect("parent token");

    let api = Arc::new(MemoryK8s::default());
    seed_delegable_secret(&api, parent_token);

    let del_cfg = SelfHostedDelegatedKeyConfig {
        cluster_name: "prod".to_owned(),
        proxy_namespace: "latchet-system".to_owned(),
        delegated_join_secret: "latchet-delegable-join".to_owned(),
        delegated_join_secret_key: "LATCHET_JOIN".to_owned(),
        identity_secret: "latchet-operator-identity".to_owned(),
        default_tags: vec![Tag::parse("default-svc").unwrap()],
        child_key_ttl: 300,
        child_key_max_uses: 1,
    };

    // 1. Operator registers as a non-ephemeral parent node and persists its Ed25519 identity Secret.
    let provider = Arc::new(
        SelfHostedDelegatedKeyProvider::init(api.as_ref(), del_cfg.clone())
            .await
            .expect("init delegated provider"),
    );
    assert_eq!(provider.kind(), "self-hosted-delegated");
    let first_parent_id = provider.parent_node_id();
    provider.ping().await.expect("control ping");

    let id_secret = api
        .get("/api/v1/namespaces/latchet-system/secrets/latchet-operator-identity")
        .expect("identity secret persisted");
    assert!(id_secret["data"]["ed25519.pkcs8"].as_str().is_some());
    assert!(id_secret["metadata"]["labels"]["latchet.dev/proxy"].is_null());

    // Confirm parent node is registered as non-ephemeral on latchet-server.
    let nodes = harness.admin("node.list", json!({}))["nodes"]
        .as_array()
        .unwrap()
        .clone();
    let parent_row = nodes
        .iter()
        .find(|n| n["key"].as_str() == Some(&first_parent_id.to_hex()))
        .expect("parent node listed on server");
    assert_eq!(parent_row["ephemeral"], json!(false));
    assert!(parent_row["delegable"].is_object());

    // 2. Reconcile two Services with different latchet.dev/tags -> distinct per-proxy Secrets.
    let rec = Reconciler::new(Arc::clone(&api), provider.clone(), operator_cfg());
    api.insert(
        "/api/v1/namespaces/app/services/web",
        make_service("app", "web", "uid-web", Some("web")),
    );
    api.insert(
        "/api/v1/namespaces/app/services/api",
        make_service("app", "api", "uid-api", Some("api")),
    );
    rec.reconcile_all().await.expect("reconcile two services");

    let web_names = ProxyResourceNames::for_proxy(&proxy_resource_name("app", "web"));
    let api_names = ProxyResourceNames::for_proxy(&proxy_resource_name("app", "api"));

    let web_dep = api
        .get(&format!(
            "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
            web_names.deployment
        ))
        .expect("web deployment");
    let api_dep = api
        .get(&format!(
            "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
            api_names.deployment
        ))
        .expect("api deployment");

    assert_eq!(
        deployment_join_secret_name(&web_dep),
        web_names.minted_join_secret
    );
    assert_eq!(
        deployment_join_secret_name(&api_dep),
        api_names.minted_join_secret
    );
    assert_ne!(web_names.minted_join_secret, api_names.minted_join_secret);
    for dep in [&web_dep, &api_dep] {
        let mounted = deployment_join_secret_name(dep);
        assert_ne!(mounted, "latchet-delegable-join");
        assert_ne!(mounted, "latchet-operator-identity");
    }

    let web_secret = api
        .get(&format!(
            "/api/v1/namespaces/latchet-system/secrets/{}",
            web_names.minted_join_secret
        ))
        .expect("web minted secret");
    let api_secret = api
        .get(&format!(
            "/api/v1/namespaces/latchet-system/secrets/{}",
            api_names.minted_join_secret
        ))
        .expect("api minted secret");
    let web_child_token = decode_minted_token(&web_secret);
    let api_child_token = decode_minted_token(&api_secret);
    assert_ne!(web_child_token, api_child_token);
    assert_ne!(web_child_token, parent_token);
    assert!(
        web_secret["metadata"]["annotations"]["latchet.dev/cloud-key-id"]
            .as_str()
            .unwrap()
            .starts_with('k')
    );
    assert!(api.events().iter().all(|e| e["reason"] != "TagsIgnored"));

    // Join a real child node using web_child_token to verify it works and stays online across operator restart.
    let parsed_child = JoinToken::parse(&web_child_token).expect("valid child token");
    let child_id = Arc::new(Identity::generate().expect("child identity"));
    let (child_events_tx, mut child_events_rx) = mpsc::channel(32);
    let child_cfg = ControlConfig::from_token(&parsed_child, Arc::clone(&child_id));
    let (child_handle, child_fut) = ControlClient::new(child_cfg).start(child_events_tx);
    let child_task = tokio::spawn(child_fut);
    let mut child_registered = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), child_events_rx.recv())
        .await
        .expect("child event")
    {
        if let ControlEvent::Identity(reg) = ev {
            assert_eq!(reg.tags, vec![Tag::parse("web").unwrap()]);
            child_registered = true;
            break;
        }
    }
    assert!(child_registered, "child proxy node did not register");

    // 3. Reconciling a third Service hits delegation_limit (max_children=2) and records DelegationLimit Warning Event
    //    without deleting existing working proxies.
    api.clear_events();
    api.insert(
        "/api/v1/namespaces/app/services/third",
        make_service("app", "third", "uid-third", Some("web")),
    );
    rec.reconcile_all().await.expect("reconcile at limit");
    assert!(
        api.events()
            .iter()
            .any(|e| e["reason"] == "DelegationLimit"),
        "expected DelegationLimit event, got: {:?}",
        api.events()
    );
    assert!(api
        .get(&format!(
            "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
            web_names.deployment
        ))
        .is_some());

    // Remove the third service; test disallowed tag -> DelegationTagDenied without deleting working proxy.
    api.objects
        .lock()
        .unwrap()
        .remove("/api/v1/namespaces/app/services/third");
    api.clear_events();
    api.insert(
        "/api/v1/namespaces/app/services/bad-tag",
        make_service("app", "bad-tag", "uid-bad", Some("not-allowed")),
    );
    rec.reconcile_all().await.expect("reconcile bad tag");
    assert!(
        api.events()
            .iter()
            .any(|e| e["reason"] == "DelegationTagDenied"),
        "expected DelegationTagDenied event, got: {:?}",
        api.events()
    );
    assert!(api
        .get(&format!(
            "/apis/apps/v1/namespaces/latchet-system/deployments/{}",
            api_names.deployment
        ))
        .is_some());
    api.objects
        .lock()
        .unwrap()
        .remove("/api/v1/namespaces/app/services/bad-tag");

    // 4. Restart the operator: drop old provider/reconciler and initialize a brand new provider
    //    against the same K8s Secret store and same latchet-server.
    drop(rec);
    drop(provider);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let restarted_provider = Arc::new(
        SelfHostedDelegatedKeyProvider::init(api.as_ref(), del_cfg)
            .await
            .expect("restart delegated provider"),
    );
    assert_eq!(restarted_provider.parent_node_id(), first_parent_id);

    // The running child proxy node must still be registered and online on latchet-server!
    let nodes_after_restart = harness.admin("node.list", json!({}))["nodes"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        nodes_after_restart.iter().any(|n| n["key"].as_str()
            == Some(&latchet_proto::identity::NodeId::from_bytes(child_id.node_key()).to_hex())),
        "child proxy node disappeared across operator restart"
    );

    // 5. Delete `api` Service using the restarted operator -> calls revoke_child_key with the key_id
    //    minted BEFORE the restart, removes the per-proxy Secret, and frees the child slot!
    let restarted_rec = Reconciler::new(Arc::clone(&api), restarted_provider, operator_cfg());
    let mut deleting_api = api.get("/api/v1/namespaces/app/services/api").unwrap();
    deleting_api["metadata"]["deletionTimestamp"] = json!("2026-12-27T00:00:00Z");
    api.insert("/api/v1/namespaces/app/services/api", deleting_api);
    restarted_rec
        .reconcile_all()
        .await
        .expect("teardown api service after restart");
    assert!(api
        .get(&format!(
            "/api/v1/namespaces/latchet-system/secrets/{}",
            api_names.minted_join_secret
        ))
        .is_none());

    // Now that the slot was freed by revoke_child_key, a new Service without latchet.dev/tags
    // succeeds using --default-tags (`default-svc`).
    api.objects
        .lock()
        .unwrap()
        .remove("/api/v1/namespaces/app/services/api");
    api.insert(
        "/api/v1/namespaces/app/services/defaulted",
        make_service("app", "defaulted", "uid-def", None),
    );
    restarted_rec
        .reconcile_all()
        .await
        .expect("reconcile service using default tags after slot freed");
    let def_names = ProxyResourceNames::for_proxy(&proxy_resource_name("app", "defaulted"));
    let def_secret_path = format!(
        "/api/v1/namespaces/latchet-system/secrets/{}",
        def_names.minted_join_secret
    );
    let def_secret_before = api.get(&def_secret_path).expect("defaulted minted secret");
    let old_key_id = def_secret_before["metadata"]["annotations"]["latchet.dev/cloud-key-id"]
        .as_str()
        .expect("old key id")
        .to_owned();

    // Log out the web child node (simulating proxy pod exit) to free a slot for
    // zero-downtime tag-change rotation (which mints the replacement key before revoking the old key).
    let _ = child_handle.logout().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), child_task).await;

    // Changing latchet.dev/tags on `defaulted` mints a new child key and revokes the old key_id.
    let mut updated_def = api
        .get("/api/v1/namespaces/app/services/defaulted")
        .unwrap();
    updated_def["metadata"]["annotations"]["latchet.dev/tags"] = json!("api");
    api.insert("/api/v1/namespaces/app/services/defaulted", updated_def);
    restarted_rec
        .reconcile_all()
        .await
        .expect("reconcile tag change");
    let def_secret_after = api.get(&def_secret_path).expect("rotated minted secret");
    let new_key_id = def_secret_after["metadata"]["annotations"]["latchet.dev/cloud-key-id"]
        .as_str()
        .expect("new key id");
    assert_ne!(new_key_id, old_key_id);
    assert!(
        def_secret_after["metadata"]["annotations"]["latchet.dev/previous-key-id"].is_null(),
        "previous key_id should be cleared after revoke_child_key succeeded"
    );

    drop(restarted_rec);
    let _ = ControlEnd::Stopped;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_hosted_delegated_provider_surfaces_ttl_denied_event() {
    let harness = ServerHarness::start("ttl-denied").await;
    let created = harness.admin(
        "key.create",
        json!({
            "tags": ["k8s-operator"],
            "reusable": true,
            "delegable": {
                "tags": ["web"],
                "max_ttl": 120,
                "max_children": 2
            }
        }),
    );
    let parent_token = created["token"].as_str().expect("parent token");

    let api = Arc::new(MemoryK8s::default());
    seed_delegable_secret(&api, parent_token);

    let provider = Arc::new(
        SelfHostedDelegatedKeyProvider::init(
            api.as_ref(),
            SelfHostedDelegatedKeyConfig {
                cluster_name: "prod".to_owned(),
                proxy_namespace: "latchet-system".to_owned(),
                delegated_join_secret: "latchet-delegable-join".to_owned(),
                delegated_join_secret_key: "LATCHET_JOIN".to_owned(),
                identity_secret: "latchet-operator-identity".to_owned(),
                default_tags: vec![Tag::parse("web").unwrap()],
                child_key_ttl: 600, // exceeds max_ttl=120
                child_key_max_uses: 1,
            },
        )
        .await
        .expect("init delegated provider"),
    );

    let rec = Reconciler::new(Arc::clone(&api), provider, operator_cfg());
    api.insert(
        "/api/v1/namespaces/app/services/web",
        make_service("app", "web", "uid-ttl", Some("web")),
    );
    rec.reconcile_all().await.expect("reconcile ttl denied");
    assert!(
        api.events()
            .iter()
            .any(|e| e["reason"] == "DelegationTtlDenied"),
        "expected DelegationTtlDenied event, got: {:?}",
        api.events()
    );

    harness.stop().await;
}
