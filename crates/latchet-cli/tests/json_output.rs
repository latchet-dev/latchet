//! Records the current `--json` output shape of CLI commands so accidental
//! breaking changes fail CI.

mod support;

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::Arc;

use clap::CommandFactory as _;
use serde_json::{json, Value};
use tokio::sync::watch;

use latchet_cli::cli::Cli;
use latchet_cli::daemon::protocol::Method;
use latchet_cli::daemon::server::{serve, Handler, HandlerFuture};
use latchet_cli::sys::socket::Listener;
use latchet_proto::errors::{ErrorCode, ErrorObject};

fn run_bin(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(args)
        .env_remove("LATCHET_JOIN")
        .env_remove("LATCHET_STATE_DIR")
        .output()
        .expect("run latchet binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Parses stdout and asserts it contains exactly one JSON value.
fn parse_single_json(label: &str, stdout: &str) -> Value {
    let values: Vec<Value> = serde_json::Deserializer::from_str(stdout)
        .into_iter::<Value>()
        .map(|item| item.unwrap_or_else(|err| panic!("{label}: invalid JSON ({err}):\n{stdout}")))
        .collect();
    assert_eq!(
        values.len(),
        1,
        "{label}: expected 1 JSON document on stdout, got {}:\n{stdout}",
        values.len()
    );
    values.into_iter().next().expect("one value")
}

fn assert_error_object(label: &str, code: i32, stdout: &str) -> Value {
    assert_ne!(
        code, 0,
        "{label}: expected non-zero exit code, stdout:\n{stdout}"
    );
    let value = parse_single_json(label, stdout);
    assert!(value.is_object(), "{label}: expected JSON object: {value}");
    let error_code = value["code"]
        .as_str()
        .unwrap_or_else(|| panic!("{label}: missing string `code` in {value}"));
    assert!(!error_code.is_empty(), "{label}: empty `code` in {value}");
    let message = value["message"]
        .as_str()
        .unwrap_or_else(|| panic!("{label}: missing string `message` in {value}"));
    assert!(!message.is_empty(), "{label}: empty `message` in {value}");
    assert!(
        value["hint"].is_string(),
        "{label}: missing string `hint` in {value}"
    );
    let docs_url = value["docs_url"]
        .as_str()
        .unwrap_or_else(|| panic!("{label}: missing string `docs_url` in {value}"));
    assert!(
        docs_url.starts_with(latchet_proto::naming::docs_base())
            && docs_url.ends_with(&format!("#{error_code}")),
        "{label}: unexpected `docs_url` {docs_url} for code {error_code}"
    );
    value
}

struct FakeDaemonHandler;

impl Handler for FakeDaemonHandler {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        Box::pin(async move {
            match method {
                Method::Status => Ok(json!({
                    "version": "0.2.6",
                    "node": "node-box",
                    "name": "box",
                    "control": { "state": "registered" },
                    "ready": true,
                    "map_version": 3,
                    "peers": 1,
                    "published": 1,
                    "state_dir": "/tmp/fake",
                    "socket": "/tmp/fake/daemon.sock",
                    "started_unix": 1760000000,
                    "router": false
                })),
                Method::Peers => Ok(json!([
                    {
                        "key": "peer-db",
                        "name": "db",
                        "ip6": "fd00::1",
                        "tags": [],
                        "online": true,
                        "paused": false,
                        "path": "direct",
                        "allow_in": [],
                        "allow_out": ["tcp:5432"],
                        "services": [{ "proto": "tcp", "port": 5432 }]
                    }
                ])),
                Method::Services => Ok(json!({
                    "published": [{ "proto": "tcp", "port": 8000 }],
                    "expose": [{ "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" }],
                    "all_tcp": true,
                    "forward": [{ "local": "127.0.0.1:18000", "node": "db", "port": 5432 }],
                    "peers": []
                })),
                Method::Expose => Ok(json!({
                    "proto": "tcp",
                    "overlay_port": 8000,
                    "local": "127.0.0.1:8000"
                })),
                Method::ExposePorts => Ok(json!([
                    { "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" },
                    { "proto": "tcp", "overlay_port": 8001, "local": "127.0.0.1:8001" }
                ])),
                Method::ExposeAll => {
                    let on = params["on"].as_bool().unwrap_or(true);
                    Ok(json!({ "all_tcp": on, "changed": true }))
                }
                Method::Unexpose => Ok(json!([
                    { "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" }
                ])),
                Method::Forward => Ok(json!({
                    "local": "127.0.0.1:18000",
                    "node": "db",
                    "port": 5432
                })),
                Method::ForwardPorts => Ok(json!([
                    { "local": "127.0.0.1:18000", "node": "db", "port": 18000 },
                    { "local": "127.0.0.1:18001", "node": "db", "port": 18001 }
                ])),
                Method::Unforward => Ok(json!([
                    { "local": "127.0.0.1:18000", "node": "db", "port": 5432 }
                ])),
                Method::Routes => Ok(json!([
                    {
                        "name": "corp",
                        "via": "gw",
                        "targets": ["10.0.0.0/24"],
                        "ports": ["tcp:443"],
                        "router_enabled": true
                    }
                ])),
                Method::Events => Ok(json!({
                    "events": [],
                    "last_seq": 0
                })),
                Method::ListAccessRequests => Ok(json!({
                    "requests": []
                })),
                Method::Stats => Ok(json!({
                    "udp_reassembly_timeout": 0,
                    "udp_reassembly_limit": 0,
                    "udp_invalid_fragment": 0,
                    "udp_send_dropped": 0,
                    "udp_receive_dropped": 0
                })),
                Method::Proxy => Ok(json!({
                    "http_url": "http://127.0.0.1:41001",
                    "socks5_url": "socks5h://127.0.0.1:41001",
                    "port": 41001
                })),
                Method::Ping => Ok(json!({
                    "node": "peer-db",
                    "name": "db",
                    "path": "direct",
                    "rtt_ms": 2,
                    "elapsed_ms": 3
                })),
                Method::PolicyExplain => Ok(json!({
                    "src": "self",
                    "dst": "db",
                    "port": "tcp:5432",
                    "allowed": true,
                    "published": true,
                    "reason": "allowed by rule",
                    "map_version": 3
                })),
                other => Err(ErrorObject::new(
                    ErrorCode::Unsupported,
                    format!("fake handler does not implement {other:?}"),
                )),
            }
        })
    }
}

async fn start_fake_daemon(
    directory: &std::path::Path,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = Listener::bind(directory).expect("bind fake daemon socket");
    let (shutdown, receiver) = watch::channel(false);
    let handle = tokio::spawn(serve(listener, Arc::new(FakeDaemonHandler), receiver));
    (shutdown, handle)
}

async fn run_cli(label: &str, args: Vec<&str>) -> Value {
    let args_owned: Vec<String> = args.into_iter().map(str::to_owned).collect();
    let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args_owned.iter().map(String::as_str).collect();
        run_bin(&refs)
    })
    .await
    .expect("join blocking");
    assert_eq!(
        code, 0,
        "{label} failed; stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    parse_single_json(label, &stdout)
}

#[tokio::test]
async fn daemon_commands_keep_their_current_json_shapes() {
    let dir = support::TempDir::new("json-output-daemon");
    let (_shutdown, handle) = start_fake_daemon(dir.path()).await;
    let state = dir.path().to_str().expect("state path").to_owned();

    // `expose` and `expose list` return a bare JSON array with an `all: true`
    // sentinel entry appended when `all_tcp` is active.
    for (label, args) in [
        ("expose", vec!["expose", "--json", "--state-dir", &state]),
        (
            "expose list",
            vec!["expose", "list", "--json", "--state-dir", &state],
        ),
    ] {
        let value = run_cli(label, args).await;
        assert_eq!(
            value,
            json!([
                { "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" },
                { "proto": "tcp", "all": true, "local": "127.0.0.1" }
            ]),
            "{label}"
        );
    }

    // Single-port `expose add` returns one object; multi-port and `del` return
    // bare arrays; `add all` / `del all` return an `all_tcp` status object.
    assert_eq!(
        run_cli(
            "expose add single",
            vec!["expose", "add", "8000", "--json", "--state-dir", &state]
        )
        .await,
        json!({ "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" })
    );
    assert_eq!(
        run_cli(
            "expose add many",
            vec![
                "expose",
                "add",
                "8000,8001",
                "--json",
                "--state-dir",
                &state
            ]
        )
        .await,
        json!([
            { "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" },
            { "proto": "tcp", "overlay_port": 8001, "local": "127.0.0.1:8001" }
        ])
    );
    assert_eq!(
        run_cli(
            "expose add all",
            vec!["expose", "add", "all", "--json", "--state-dir", &state]
        )
        .await,
        json!({ "all_tcp": true, "changed": true })
    );
    assert_eq!(
        run_cli(
            "expose del",
            vec!["expose", "del", "8000", "--json", "--state-dir", &state]
        )
        .await,
        json!([{ "proto": "tcp", "overlay_port": 8000, "local": "127.0.0.1:8000" }])
    );
    assert_eq!(
        run_cli(
            "expose del all",
            vec!["expose", "del", "all", "--json", "--state-dir", &state]
        )
        .await,
        json!({ "all_tcp": false, "changed": true })
    );

    // `forward`, `forward list`, multi-port `forward add`, and `forward del`
    // return bare JSON arrays; single-port `forward add` returns one object.
    for (label, args) in [
        ("forward", vec!["forward", "--json", "--state-dir", &state]),
        (
            "forward list",
            vec!["forward", "list", "--json", "--state-dir", &state],
        ),
    ] {
        let value = run_cli(label, args).await;
        assert_eq!(
            value,
            json!([{ "local": "127.0.0.1:18000", "node": "db", "port": 5432 }]),
            "{label}"
        );
    }
    assert_eq!(
        run_cli(
            "forward add single",
            vec![
                "forward",
                "add",
                "18000",
                "db:5432",
                "--json",
                "--state-dir",
                &state
            ]
        )
        .await,
        json!({ "local": "127.0.0.1:18000", "node": "db", "port": 5432 })
    );
    assert_eq!(
        run_cli(
            "forward add many",
            vec![
                "forward",
                "add",
                "18000,18001",
                "db",
                "--json",
                "--state-dir",
                &state
            ]
        )
        .await,
        json!([
            { "local": "127.0.0.1:18000", "node": "db", "port": 18000 },
            { "local": "127.0.0.1:18001", "node": "db", "port": 18001 }
        ])
    );
    assert_eq!(
        run_cli(
            "forward del",
            vec!["forward", "del", "18000", "--json", "--state-dir", &state]
        )
        .await,
        json!([{ "local": "127.0.0.1:18000", "node": "db", "port": 5432 }])
    );

    // Object-returning daemon commands.
    let status = run_cli("status", vec!["status", "--json", "--state-dir", &state]).await;
    assert_eq!(status["node"], "node-box");
    assert_eq!(status["ready"], true);

    let peers = run_cli("peers", vec!["peers", "--json", "--state-dir", &state]).await;
    assert_eq!(peers["peers"][0]["name"], "db");
    assert_eq!(peers["peers"][0]["key"], "peer-db");

    let services = run_cli(
        "services",
        vec!["services", "--json", "--state-dir", &state],
    )
    .await;
    assert_eq!(services["all_tcp"], true);
    assert_eq!(services["expose"][0]["overlay_port"], 8000);
    assert_eq!(services["forward"][0]["port"], 5432);

    let routes = run_cli("routes", vec!["routes", "--json", "--state-dir", &state]).await;
    assert_eq!(routes["routes"][0]["name"], "corp");

    let proxy = run_cli("proxy", vec!["proxy", "--json", "--state-dir", &state]).await;
    assert_eq!(proxy["port"], 41001);

    let ping = run_cli("ping", vec!["ping", "db", "--json", "--state-dir", &state]).await;
    assert_eq!(ping["name"], "db");
    assert_eq!(ping["rtt_ms"], 2);

    let events = run_cli("events", vec!["events", "--json", "--state-dir", &state]).await;
    assert_eq!(events, json!({ "events": [], "last_seq": 0 }));

    let requests = run_cli(
        "request --list",
        vec!["request", "--list", "--json", "--state-dir", &state],
    )
    .await;
    assert_eq!(requests, json!({ "requests": [] }));

    let stats = run_cli(
        "admin stats",
        vec!["admin", "stats", "--json", "--state-dir", &state],
    )
    .await;
    assert_eq!(stats["udp_reassembly_timeout"], 0);

    let explain = run_cli(
        "policy explain",
        vec![
            "policy",
            "explain",
            "self",
            "db",
            "tcp:5432",
            "--json",
            "--state-dir",
            &state,
        ],
    )
    .await;
    assert_eq!(explain["allowed"], true);
    assert_eq!(explain["reason"], "allowed by rule");

    handle.abort();
}

#[test]
fn offline_commands_keep_their_current_json_shapes() {
    let dir = support::TempDir::new("json-output-offline");
    let state = dir.path().to_str().expect("empty path").to_owned();
    let key_out = dir.path().join("cross-org.key");
    let key_out_str = key_out.to_str().expect("key path").to_owned();

    let run_ok = |label: &str, args: &[&str]| -> Value {
        let (code, stdout, stderr) = run_bin(args);
        assert_eq!(
            code, 0,
            "{label} failed; stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        parse_single_json(label, &stdout)
    };

    let version = run_ok("version", &["version", "--json"]);
    assert_eq!(version["version"], latchet_proto::naming::PRODUCT_VERSION);
    assert_eq!(version["commit"], latchet_proto::naming::BUILD_COMMIT);

    assert_eq!(
        run_ok("down (stopped)", &["down", "--json", "--state-dir", &state]),
        json!({ "stopped": true, "already_stopped": true })
    );
    assert_eq!(
        run_ok(
            "logout (no registration)",
            &["logout", "--json", "--state-dir", &state]
        ),
        json!({ "stopped": true, "logged_out": false })
    );
    assert_eq!(
        run_ok(
            "local-proxy --restore-system-proxy",
            &[
                "local-proxy",
                "--restore-system-proxy",
                "--json",
                "--state-dir",
                &state
            ]
        ),
        json!({ "restored": false })
    );

    let uninstall = run_ok(
        "uninstall",
        &[
            "uninstall",
            "--user",
            "--yes",
            "--json",
            "--state-dir",
            &state,
        ],
    );
    assert!(uninstall.is_object(), "uninstall: {uninstall}");
    assert_eq!(uninstall["scope"], "user");

    let keygen = run_ok(
        "cross-org keygen",
        &["cross-org", "keygen", "--out", &key_out_str, "--json"],
    );
    assert_eq!(keygen["ok"], true, "keygen: {keygen}");
    assert_eq!(keygen["out"], key_out_str, "keygen: {keygen}");
    assert!(keygen["public_key"].is_string(), "keygen: {keygen}");
}

#[test]
fn every_subcommand_emits_standard_error_json_on_failure() {
    let dir = support::TempDir::new("json-output-errors");
    let state = dir.path().to_str().expect("state path").to_owned();
    let missing_file = dir.path().join("missing.json");
    let missing_str = missing_file.to_str().expect("missing path").to_owned();

    let error_cases: Vec<(&str, Vec<&str>)> = vec![
        ("up", vec!["up", "--json", "--state-dir", &state]),
        (
            "login",
            vec![
                "login",
                "--no-browser",
                "--server",
                "http://app.latchet.dev",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        ("status", vec!["status", "--json", "--state-dir", &state]),
        ("peers", vec!["peers", "--json", "--state-dir", &state]),
        (
            "services",
            vec!["services", "--json", "--state-dir", &state],
        ),
        ("expose", vec!["expose", "--json", "--state-dir", &state]),
        ("forward", vec!["forward", "--json", "--state-dir", &state]),
        ("routes", vec!["routes", "--json", "--state-dir", &state]),
        (
            "policy",
            vec![
                "policy",
                "explain",
                "self",
                "db",
                "tcp:5432",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        (
            "set",
            vec![
                "set",
                "unknown-setting",
                "on",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        (
            "local-proxy",
            vec!["local-proxy", "--json", "--state-dir", &state],
        ),
        ("ping", vec!["ping", "db", "--json", "--state-dir", &state]),
        (
            "request",
            vec!["request", "--list", "--json", "--state-dir", &state],
        ),
        ("proxy", vec!["proxy", "--json", "--state-dir", &state]),
        ("update", vec!["update", "--json"]),
        (
            "uninstall",
            vec![
                "uninstall",
                "--user",
                "--purge",
                "--yes",
                "--json",
                "--state-dir",
                "/",
            ],
        ),
        (
            "admin",
            vec!["admin", "stats", "--json", "--state-dir", &state],
        ),
        ("events", vec!["events", "--json", "--state-dir", &state]),
        (
            "doctor",
            vec![
                "doctor",
                "--connect",
                "not-a-target",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        (
            "audit",
            vec![
                "audit",
                "verify",
                "--dir",
                &missing_str,
                "--log-key",
                "bad",
                "--json",
            ],
        ),
        (
            "cross-org",
            vec![
                "cross-org",
                "sign",
                "--key",
                &missing_str,
                "--input",
                &missing_str,
                "--out",
                &missing_str,
                "--role",
                "vendor",
                "--json",
            ],
        ),
        ("version", vec!["version", "--not-a-flag", "--json"]),
        ("down", vec!["down", "--not-a-flag", "--json"]),
        ("logout", vec!["logout", "--not-a-flag", "--json"]),
    ];

    let cmd = Cli::command();
    let declared: BTreeSet<String> = cmd
        .get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect();
    let covered: BTreeSet<String> = error_cases
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(
        declared, covered,
        "every CLI subcommand must be covered by json_output.rs"
    );

    for (name, args) in error_cases {
        let (code, stdout, _stderr) = run_bin(&args);
        assert_error_object(name, code, &stdout);
    }
}
