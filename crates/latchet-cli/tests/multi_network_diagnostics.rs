// SPDX-License-Identifier: Apache-2.0
//! End-to-end CLI integration tests for multi-network `admin stats`, `policy`,
//! `events`, and `request` against a local mock daemon socket.

mod support;

use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use latchet_cli::daemon::protocol::Method;
use latchet_cli::daemon::server::{serve, Handler, HandlerFuture};
use latchet_cli::sys::socket::Listener;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use serde_json::{json, Value};
use tokio::sync::watch;

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_latchet"));
    for var in [
        "LATCHET_STATE_DIR",
        "LATCHET_JOIN_KEY",
        "LATCHET_NO_UPDATE_CHECK",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("LATCHET_NO_UPDATE_CHECK", "1");
    cmd
}

struct MockDaemon {
    multi_network: bool,
    seen: Mutex<Vec<(Method, Value)>>,
}

impl MockDaemon {
    fn new(multi_network: bool) -> Arc<Self> {
        Arc::new(Self {
            multi_network,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn resolve_network(
        &self,
        named: Option<&str>,
    ) -> Result<(&'static str, &'static str), ErrorObject> {
        match named {
            None | Some("net-1") | Some("alpha-fox") => Ok(("net-1", "alpha-fox")),
            Some("net-2") | Some("beta-owl") if self.multi_network => Ok(("net-2", "beta-owl")),
            Some(other) => Err(ErrorObject::new(
                ErrorCode::NotFound,
                format!("This device is in no network {other}."),
            )),
        }
    }
}

impl Handler for MockDaemon {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        self.seen
            .lock()
            .expect("seen")
            .push((method, params.clone()));
        let named = params.get("network").and_then(Value::as_str);
        let result = match method {
            Method::Networks => {
                if self.multi_network {
                    Ok(json!([
                        { "id": "net-1", "suffix": "alpha-fox", "running": true },
                        { "id": "net-2", "suffix": "beta-owl", "running": true }
                    ]))
                } else {
                    Ok(json!([
                        { "id": "net-1", "suffix": "alpha-fox", "running": true }
                    ]))
                }
            }
            Method::Stats => self.resolve_network(named).map(|(id, _)| {
                if id == "net-1" {
                    json!({
                        "udp_reassembly_timeout": 1,
                        "udp_reassembly_limit": 0,
                        "udp_invalid_fragment": 0,
                        "udp_send_dropped": 2,
                        "udp_receive_dropped": 0
                    })
                } else {
                    json!({
                        "udp_reassembly_timeout": 7,
                        "udp_reassembly_limit": 3,
                        "udp_invalid_fragment": 0,
                        "udp_send_dropped": 4,
                        "udp_receive_dropped": 1
                    })
                }
            }),
            Method::PolicyExplain => self.resolve_network(named).map(|(id, suffix)| {
                let mut view = json!({
                    "src": params["src"],
                    "dst": params["dst"],
                    "port": params["port"],
                    "allowed": id == "net-2",
                    "direction": "out",
                    "published": true,
                    "reason": format!("evaluated on {suffix}"),
                    "map_version": 5
                });
                if self.multi_network {
                    view["network"] = json!({ "id": id, "suffix": suffix });
                }
                view
            }),
            Method::PolicyDraftCheck => self.resolve_network(named).map(|(id, suffix)| {
                let mut view = json!({
                    "valid": true,
                    "errors": [],
                    "tests": [],
                    "diff": {
                        "scope": "this node's network map",
                        "added": [],
                        "removed": [],
                        "truncated": false
                    },
                    "widening": false,
                    "routes": [],
                    "endpoints": [],
                    "notes": []
                });
                if self.multi_network {
                    view["network"] = json!({ "id": id, "suffix": suffix });
                }
                view
            }),
            Method::Events => self.resolve_network(named).map(|(id, _)| {
                let all = vec![
                    json!({
                        "seq": 1,
                        "ts": 1_760_000_000u64,
                        "kind": "connection",
                        "node": "1111111111111111",
                        "name": "prod-db",
                        "proto": "tcp",
                        "port": 5432,
                        "result": "allowed",
                        "direction": "outbound",
                        "network": if self.multi_network { json!("net-1") } else { Value::Null }
                    }),
                    json!({
                        "seq": 2,
                        "ts": 1_760_000_001u64,
                        "kind": "connection",
                        "node": "2222222222222222",
                        "name": "staging-db",
                        "proto": "tcp",
                        "port": 5432,
                        "result": "denied",
                        "direction": "outbound",
                        "network": if self.multi_network { json!("net-2") } else { Value::Null }
                    }),
                ];
                let mut events: Vec<Value> = if !self.multi_network {
                    vec![all[0].clone()]
                } else if named.is_some() {
                    all.into_iter()
                        .filter(|ev| ev["network"].as_str() == Some(id))
                        .collect()
                } else {
                    all
                };
                if !self.multi_network {
                    for ev in &mut events {
                        ev.as_object_mut().expect("obj").remove("network");
                    }
                }
                json!({
                    "events": events,
                    "last_seq": 2
                })
            }),
            Method::RequestAccess => self.resolve_network(named).map(|(id, _)| {
                json!({
                    "id": if id == "net-2" { "ar_staging_1" } else { "ar_prod_1" },
                    "target": params["target"],
                    "proto": params["proto"],
                    "port": params["port"],
                    "reason": params["reason"],
                    "status": "pending",
                    "deduplicated": false,
                    "created_at": 100,
                    "expires_at": 200
                })
            }),
            Method::ListAccessRequests => self.resolve_network(named).map(|(id, _)| {
                if id == "net-1" {
                    json!({
                        "requests": [{
                            "id": "ar_prod_1",
                            "target": "prod-db",
                            "proto": "tcp",
                            "port": 5432,
                            "reason": "prod check",
                            "status": "pending",
                            "created_at": 100,
                            "expires_at": 200
                        }]
                    })
                } else {
                    json!({
                        "requests": [{
                            "id": "ar_staging_1",
                            "target": "staging-db",
                            "proto": "tcp",
                            "port": 5432,
                            "reason": "staging check",
                            "status": "approved",
                            "created_at": 101,
                            "expires_at": 201
                        }]
                    })
                }
            }),
            other => Err(ErrorObject::new(
                ErrorCode::UnknownMethod,
                format!("unexpected method {other:?}"),
            )),
        };
        Box::pin(async move { result })
    }
}

async fn start_mock_daemon(
    directory: &std::path::Path,
    handler: Arc<dyn Handler>,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = Listener::bind(directory).expect("bind daemon socket");
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(serve(listener, handler, receiver));
    (shutdown, task)
}

async fn run_cli(state_dir: &std::path::Path, args: &[&str]) -> Output {
    let state_dir = state_dir.to_path_buf();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        bin()
            .arg("--state-dir")
            .arg(&state_dir)
            .args(&args)
            .output()
            .expect("run latchet")
    })
    .await
    .expect("join cli")
}

#[tokio::test]
async fn multi_network_admin_stats_policy_events_and_request_scoping() {
    let dir = support::TempDir::new("multi-net-diag");
    let daemon = MockDaemon::new(true);
    let (shutdown, task) = start_mock_daemon(dir.path(), daemon.clone()).await;

    // 1. admin stats without --network prints labeled sections in text and networks array in JSON.
    let out = run_cli(dir.path(), &["admin", "stats"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("network alpha-fox\n"), "{stdout}");
    assert!(stdout.contains("network beta-owl\n"), "{stdout}");
    assert!(stdout.contains("Reassembly timed out: 7"), "{stdout}");

    let out = run_cli(dir.path(), &["admin", "stats", "--json"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stats_json: Value = serde_json::from_slice(&out.stdout).expect("stats json");
    assert_eq!(stats_json["udp_reassembly_timeout"], json!(1));
    assert_eq!(stats_json["networks"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        stats_json["networks"][1]["network"]["suffix"],
        json!("beta-owl")
    );
    assert_eq!(
        stats_json["networks"][1]["udp_reassembly_timeout"],
        json!(7)
    );

    // admin stats --network beta-owl returns only beta-owl counters.
    let out = run_cli(
        dir.path(),
        &["admin", "stats", "--network", "beta-owl", "--json"],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let beta_stats: Value = serde_json::from_slice(&out.stdout).expect("beta stats json");
    assert_eq!(beta_stats["udp_reassembly_timeout"], json!(7));
    assert!(beta_stats.get("networks").is_none());

    // 2. policy explain & draft-check forward --network and render network: beta-owl.
    let out = run_cli(
        dir.path(),
        &[
            "policy",
            "explain",
            "self",
            "db",
            "tcp:5432",
            "--network",
            "beta-owl",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let explain_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        explain_out.starts_with("network: beta-owl\n"),
        "{explain_out}"
    );
    assert!(
        explain_out.contains("verdict: allowed (out)"),
        "{explain_out}"
    );

    let draft_path = dir.path().join("draft.json");
    std::fs::write(&draft_path, r#"{"rules":[]}"#).expect("write draft");
    let draft_str = draft_path.to_str().expect("draft path");
    let out = run_cli(
        dir.path(),
        &["policy", "draft-check", draft_str, "--network", "beta-owl"],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let draft_out = String::from_utf8_lossy(&out.stdout);
    assert!(draft_out.starts_with("network: beta-owl\n"), "{draft_out}");

    // --offline combined with --network fails cleanly with InvalidArgument.
    let out = run_cli(
        dir.path(),
        &[
            "policy",
            "draft-check",
            "--offline",
            draft_str,
            "--network",
            "beta-owl",
        ],
    )
    .await;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Cannot combine --network with --offline")
    );

    // 3. events prefixes network suffix in multi-network mode and forwards --network.
    let out = run_cli(dir.path(), &["events"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let events_out = String::from_utf8_lossy(&out.stdout);
    assert!(events_out.contains("[alpha-fox] "), "{events_out}");
    assert!(events_out.contains("[beta-owl] "), "{events_out}");

    let out = run_cli(
        dir.path(),
        &["events", "--network", "beta-owl", "--count", "5"],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let filtered_out = String::from_utf8_lossy(&out.stdout);
    assert!(filtered_out.contains("[beta-owl] "), "{filtered_out}");
    assert!(!filtered_out.contains("[alpha-fox] "), "{filtered_out}");

    // 4. request submit forwards --network; --list prints labeled sections; --id labels match.
    let out = run_cli(
        dir.path(),
        &[
            "request",
            "db:5432",
            "--network",
            "beta-owl",
            "--reason",
            "migration",
            "--json",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let submit_json: Value = serde_json::from_slice(&out.stdout).expect("submit json");
    assert_eq!(submit_json["id"], json!("ar_staging_1"));

    let out = run_cli(dir.path(), &["request", "--list"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list_out = String::from_utf8_lossy(&out.stdout);
    assert!(list_out.contains("network alpha-fox\n"), "{list_out}");
    assert!(list_out.contains("network beta-owl\n"), "{list_out}");
    assert!(list_out.contains("ar_staging_1"), "{list_out}");

    let out = run_cli(dir.path(), &["request", "--list", "--json"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&out.stdout).expect("list json");
    assert_eq!(list_json["requests"][0]["id"], json!("ar_prod_1"));
    assert_eq!(list_json["networks"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        list_json["networks"][1]["network"]["suffix"],
        json!("beta-owl")
    );
    assert_eq!(
        list_json["networks"][1]["requests"][0]["id"],
        json!("ar_staging_1")
    );

    let out = run_cli(dir.path(), &["request", "--id", "ar_staging_1"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let id_out = String::from_utf8_lossy(&out.stdout);
    assert!(id_out.starts_with("network beta-owl\n"), "{id_out}");
    assert!(id_out.contains("ar_staging_1"), "{id_out}");

    let out = run_cli(dir.path(), &["request", "--id", "ar_staging_1", "--json"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let id_json: Value = serde_json::from_slice(&out.stdout).expect("id json");
    assert_eq!(id_json["id"], json!("ar_staging_1"));
    assert_eq!(id_json["network"]["suffix"], json!("beta-owl"));

    let _ = shutdown.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn single_network_outputs_stay_backward_compatible() {
    let dir = support::TempDir::new("single-net-diag");
    let daemon = MockDaemon::new(false);
    let (shutdown, task) = start_mock_daemon(dir.path(), daemon.clone()).await;

    let out = run_cli(dir.path(), &["admin", "stats"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stats_text = String::from_utf8_lossy(&out.stdout);
    assert!(!stats_text.contains("network "), "{stats_text}");

    let out = run_cli(dir.path(), &["admin", "stats", "--json"]).await;
    assert!(out.status.success());
    let stats_json: Value = serde_json::from_slice(&out.stdout).expect("stats json");
    assert!(stats_json.get("networks").is_none());

    let out = run_cli(dir.path(), &["events"]).await;
    assert!(out.status.success());
    let events_text = String::from_utf8_lossy(&out.stdout);
    assert!(!events_text.contains("[alpha-fox]"), "{events_text}");

    let out = run_cli(dir.path(), &["policy", "explain", "self", "db", "tcp:5432"]).await;
    assert!(out.status.success());
    let explain_text = String::from_utf8_lossy(&out.stdout);
    assert!(!explain_text.contains("network:"), "{explain_text}");

    let out = run_cli(dir.path(), &["request", "--list"]).await;
    assert!(out.status.success());
    let list_text = String::from_utf8_lossy(&out.stdout);
    assert!(!list_text.contains("network "), "{list_text}");

    let out = run_cli(dir.path(), &["request", "--list", "--json"]).await;
    assert!(out.status.success());
    let list_json: Value = serde_json::from_slice(&out.stdout).expect("list json");
    assert!(list_json.get("networks").is_none());

    let _ = shutdown.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn multi_network_exit_node_list_and_pinned_empty_state() {
    struct ExitNodeDaemon {
        fail_first: bool,
        empty_pinned_second: bool,
    }

    impl Handler for ExitNodeDaemon {
        fn handle(&self, method: Method, params: Value) -> HandlerFuture {
            let named = params.get("network").and_then(Value::as_str);
            let result = match method {
                Method::Networks => Ok(json!([
                    { "id": "net-1", "suffix": "alpha-fox", "running": true },
                    { "id": "net-2", "suffix": "beta-owl", "running": true, "exit": true }
                ])),
                Method::ExitNodes => match named {
                    Some("net-1" | "alpha-fox") if self.fail_first => Err(ErrorObject::new(
                        ErrorCode::ControlUnavailable,
                        "alpha-fox is not connected.",
                    )),
                    Some("net-1" | "alpha-fox") => Ok(json!({
                        "mode": "off",
                        "exit_nodes": []
                    })),
                    Some("net-2" | "beta-owl") if self.empty_pinned_second => Ok(json!({
                        "mode": "pinned",
                        "pinned": "missing-gw",
                        "exit_nodes": [],
                        "routing_installed": true
                    })),
                    Some("net-2" | "beta-owl") => Ok(json!({
                        "mode": "pinned",
                        "pinned": "11".repeat(32),
                        "exit_nodes": [{
                            "name": "eu-gw",
                            "key": "11".repeat(32),
                            "online": true,
                            "paused": false,
                            "router_enabled": true,
                            "active": true,
                            "pinned": true,
                            "path": "direct",
                            "rtt_ms": 14
                        }]
                    })),
                    other => Err(ErrorObject::new(
                        ErrorCode::NotFound,
                        format!("unknown network {other:?}"),
                    )),
                },
                other => Err(ErrorObject::new(
                    ErrorCode::UnknownMethod,
                    format!("unexpected method {other:?}"),
                )),
            };
            Box::pin(async move { result })
        }
    }

    let dir = support::TempDir::new("multi-exit");
    let (shutdown, task) = start_mock_daemon(
        dir.path(),
        Arc::new(ExitNodeDaemon {
            fail_first: false,
            empty_pinned_second: false,
        }),
    )
    .await;

    let out = run_cli(dir.path(), &["exit-node", "list"]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let alpha_pos = text.find("network alpha-fox\n").expect("alpha header");
    let beta_pos = text.find("network beta-owl\n").expect("beta header");
    assert!(alpha_pos < beta_pos, "{text}");
    assert!(text.contains("selection off\n"), "{text}");
    assert!(text.contains("selection pinned (eu-gw)\n"), "{text}");
    assert!(text.contains("yes*"), "{text}");

    let out = run_cli(dir.path(), &["exit-node", "list", "--json"]).await;
    assert!(out.status.success());
    let body: Value = serde_json::from_slice(&out.stdout).expect("multi json");
    assert_eq!(body["mode"], json!("off"));
    assert_eq!(body["exit_nodes"], json!([]));
    assert_eq!(body["networks"].as_array().map(Vec::len), Some(2));
    assert_eq!(body["networks"][0]["network"]["suffix"], json!("alpha-fox"));
    assert_eq!(body["networks"][1]["network"]["suffix"], json!("beta-owl"));
    assert_eq!(body["networks"][1]["mode"], json!("pinned"));
    assert_eq!(body["networks"][1]["exit_nodes"][0]["name"], json!("eu-gw"));

    let out = run_cli(dir.path(), &["exit-node", "list", "--network", "beta-owl"]).await;
    assert!(out.status.success());
    let scoped = String::from_utf8_lossy(&out.stdout);
    assert!(!scoped.contains("network "), "{scoped}");
    assert!(scoped.starts_with("selection pinned (eu-gw)\n"), "{scoped}");

    let out = run_cli(
        dir.path(),
        &["exit-node", "list", "--network", "beta-owl", "--json"],
    )
    .await;
    assert!(out.status.success());
    let scoped_json: Value = serde_json::from_slice(&out.stdout).expect("scoped json");
    assert!(scoped_json.get("networks").is_none());
    assert_eq!(scoped_json["mode"], json!("pinned"));

    let _ = shutdown.send(true);
    let _ = task.await;

    let dir_err = support::TempDir::new("multi-exit-err");
    let (shutdown, task) = start_mock_daemon(
        dir_err.path(),
        Arc::new(ExitNodeDaemon {
            fail_first: true,
            empty_pinned_second: true,
        }),
    )
    .await;

    let out = run_cli(dir_err.path(), &["exit-node", "list"]).await;
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("alpha-fox is not connected."), "{stderr}");
    assert!(!stdout.contains("alpha-fox is not connected."), "{stdout}");
    assert!(stdout.contains("network alpha-fox\n"), "{stdout}");
    assert!(stdout.contains("network beta-owl\n"), "{stdout}");
    assert!(
        stdout.contains("selection pinned (missing-gw)\n"),
        "{stdout}"
    );
    assert!(stdout.contains("public traffic stays blocked"), "{stdout}");
    assert!(stdout.contains("latchet set exit-node off"), "{stdout}");
    assert!(
        stdout.contains("latchet set exit-node auto --network beta-owl"),
        "{stdout}"
    );

    let out = run_cli(dir_err.path(), &["exit-node", "list", "--json"]).await;
    assert!(out.status.success());
    let err_json: Value = serde_json::from_slice(&out.stdout).expect("err json");
    assert_eq!(err_json["mode"], json!("off"));
    assert_eq!(err_json["exit_nodes"], json!([]));
    assert!(err_json.get("pinned").is_none());
    assert_eq!(
        err_json["networks"][0]["error"]["code"],
        json!("control_unavailable")
    );
    assert_eq!(err_json["networks"][1]["mode"], json!("pinned"));
    assert_eq!(err_json["networks"][1]["pinned"], json!("missing-gw"));

    let _ = shutdown.send(true);
    let _ = task.await;
}
