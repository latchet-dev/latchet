//! Automated CLI `--json` contract tests.
//!
//! Enforces:
//! - Every non-streaming `--json` command prints exactly one pretty-printed
//!   top-level JSON object on stdout (never a bare array, never multiple NDJSON
//!   objects, never mixed compact/pretty formatting).
//! - Every failed `--json` command exits non-zero and prints exactly one
//!   pretty-printed `ErrorObject` JSON object with `code`, `message`, `hint`,
//!   and `docs_url`.
//! - Every top-level CLI subcommand is registered in the contract test matrix so
//!   newly added subcommands cannot silently bypass the contract.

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

/// Parses stdout and asserts it contains exactly one top-level JSON object,
/// formatted with the shared pretty-printed serializer.
fn assert_single_pretty_json_object(label: &str, stdout: &str) -> Value {
    let values: Vec<Value> = serde_json::Deserializer::from_str(stdout)
        .into_iter::<Value>()
        .map(|item| item.unwrap_or_else(|err| panic!("{label}: invalid JSON ({err}):\n{stdout}")))
        .collect();
    assert_eq!(
        values.len(),
        1,
        "{label}: expected exactly 1 JSON document on stdout, got {}:\n{stdout}",
        values.len()
    );
    let value = values.into_iter().next().expect("one value");
    let map = value.as_object().unwrap_or_else(|| {
        panic!("{label}: expected top-level JSON object (not array/primitive), got:\n{stdout}")
    });
    let trimmed = stdout.trim();
    if map.is_empty() {
        assert_eq!(trimmed, "{}", "{label}: unexpected empty object formatting");
    } else {
        assert!(
            trimmed.starts_with("{\n  \"") && trimmed.ends_with("\n}"),
            "{label}: JSON output is not formatted with shared pretty-printed 2-space style:\n{stdout}"
        );
    }
    value
}

/// Asserts a failed `--json` command exited non-zero and emitted one standard
/// `ErrorObject` with `code`, `message`, `hint`, and `docs_url`.
fn assert_standard_error_object(label: &str, code: i32, stdout: &str) -> Value {
    assert_ne!(
        code, 0,
        "{label}: expected non-zero exit code, stdout:\n{stdout}"
    );
    let value = assert_single_pretty_json_object(label, stdout);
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

struct ContractFakeHandler;

impl Handler for ContractFakeHandler {
    fn handle(&self, method: Method, _params: Value) -> HandlerFuture {
        Box::pin(async move {
            match method {
                Method::Status => Ok(json!({
                    "version": "0.2.6",
                    "node": "0123456789abcdef",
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
                        "key": "fedcba9876543210",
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
                Method::ExposeAll => Ok(json!({ "all_tcp": true, "changed": true })),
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
                    "http_url": "http://tok:tok@127.0.0.1:41001",
                    "socks5_url": "socks5h://tok:tok@127.0.0.1:41001",
                    "port": 41001
                })),
                Method::Ping => Ok(json!({
                    "node": "fedcba9876543210",
                    "name": "db",
                    "path": "direct",
                    "rtt_ms": 2,
                    "elapsed_ms": 3
                })),
                Method::Settings => Ok(json!({
                    "router": false,
                    "relay": true,
                    "tun": false,
                    "exit_node": false,
                    "gateway": false,
                    "local_proxy": "off"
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
    let handle = tokio::spawn(serve(listener, Arc::new(ContractFakeHandler), receiver));
    (shutdown, handle)
}

#[tokio::test]
async fn non_streaming_success_commands_emit_one_pretty_json_object() {
    let dir = support::TempDir::new("json-contract-ok");
    let (_shutdown, handle) = start_fake_daemon(dir.path()).await;
    let state = dir.path().to_str().expect("state path").to_owned();

    // Daemon-backed commands.
    let daemon_cases: Vec<(&str, Vec<&str>)> = vec![
        ("status", vec!["status", "--json", "--state-dir", &state]),
        ("peers", vec!["peers", "--json", "--state-dir", &state]),
        (
            "services",
            vec!["services", "--json", "--state-dir", &state],
        ),
        ("expose", vec!["expose", "--json", "--state-dir", &state]),
        (
            "expose list",
            vec!["expose", "list", "--json", "--state-dir", &state],
        ),
        (
            "expose add single",
            vec!["expose", "add", "8000", "--json", "--state-dir", &state],
        ),
        (
            "expose add many",
            vec![
                "expose",
                "add",
                "8000,8001",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        (
            "expose add all",
            vec!["expose", "add", "all", "--json", "--state-dir", &state],
        ),
        (
            "expose del",
            vec!["expose", "del", "8000", "--json", "--state-dir", &state],
        ),
        (
            "expose del all",
            vec!["expose", "del", "all", "--json", "--state-dir", &state],
        ),
        ("forward", vec!["forward", "--json", "--state-dir", &state]),
        (
            "forward list",
            vec!["forward", "list", "--json", "--state-dir", &state],
        ),
        (
            "forward add single",
            vec![
                "forward",
                "add",
                "18000",
                "db:5432",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        (
            "forward add many",
            vec![
                "forward",
                "add",
                "18000,18001",
                "db",
                "--json",
                "--state-dir",
                &state,
            ],
        ),
        (
            "forward del",
            vec!["forward", "del", "18000", "--json", "--state-dir", &state],
        ),
        ("routes", vec!["routes", "--json", "--state-dir", &state]),
        ("proxy", vec!["proxy", "--json", "--state-dir", &state]),
        ("ping", vec!["ping", "db", "--json", "--state-dir", &state]),
        ("events", vec!["events", "--json", "--state-dir", &state]),
        (
            "request --list",
            vec!["request", "--list", "--json", "--state-dir", &state],
        ),
        (
            "admin stats",
            vec!["admin", "stats", "--json", "--state-dir", &state],
        ),
        (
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
        ),
    ];

    for (label, args) in daemon_cases {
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
        let value = assert_single_pretty_json_object(label, &stdout);

        // Verify wrapped envelopes for expose and forward collection commands.
        match label {
            "expose" | "expose list" => {
                let items = value["expose"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{label}: expected `expose` array in {value}"));
                assert_eq!(items.len(), 2, "{label}: {value}");
                assert_eq!(items[0]["overlay_port"], 8000);
                assert_eq!(items[0]["proto"], "tcp");
                assert_eq!(items[0]["local"], "127.0.0.1:8000");
                assert_eq!(items[1]["all"], true);
            }
            "expose add many" => {
                let items = value["expose"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{label}: expected `expose` array in {value}"));
                assert_eq!(items.len(), 2, "{label}: {value}");
                assert_eq!(items[0]["overlay_port"], 8000);
                assert_eq!(items[1]["overlay_port"], 8001);
            }
            "expose del" => {
                let items = value["expose"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{label}: expected `expose` array in {value}"));
                assert_eq!(items.len(), 1, "{label}: {value}");
                assert_eq!(items[0]["overlay_port"], 8000);
            }
            "forward" | "forward list" => {
                let items = value["forward"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{label}: expected `forward` array in {value}"));
                assert_eq!(items.len(), 1, "{label}: {value}");
                assert_eq!(items[0]["local"], "127.0.0.1:18000");
                assert_eq!(items[0]["node"], "db");
                assert_eq!(items[0]["port"], 5432);
            }
            "forward add many" => {
                let items = value["forward"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{label}: expected `forward` array in {value}"));
                assert_eq!(items.len(), 2, "{label}: {value}");
                assert_eq!(items[0]["port"], 18000);
                assert_eq!(items[1]["port"], 18001);
            }
            "forward del" => {
                let items = value["forward"]
                    .as_array()
                    .unwrap_or_else(|| panic!("{label}: expected `forward` array in {value}"));
                assert_eq!(items.len(), 1, "{label}: {value}");
                assert_eq!(items[0]["local"], "127.0.0.1:18000");
            }
            _ => {}
        }
    }

    handle.abort();

    // Offline / stopped-daemon success commands.
    let empty_dir = support::TempDir::new("json-contract-offline");
    let empty_state = empty_dir.path().to_str().expect("empty path").to_owned();
    let key_out = empty_dir.path().join("cross-org.key");
    let key_out_str = key_out.to_str().expect("key path").to_owned();

    let offline_cases: Vec<(&str, Vec<&str>)> = vec![
        ("version", vec!["version", "--json"]),
        ("--version", vec!["--version", "--json"]),
        (
            "down (stopped)",
            vec!["down", "--json", "--state-dir", &empty_state],
        ),
        (
            "logout (no registration)",
            vec!["logout", "--json", "--state-dir", &empty_state],
        ),
        (
            "local-proxy --restore-system-proxy",
            vec![
                "local-proxy",
                "--restore-system-proxy",
                "--json",
                "--state-dir",
                &empty_state,
            ],
        ),
        (
            "uninstall",
            vec![
                "uninstall",
                "--user",
                "--yes",
                "--json",
                "--state-dir",
                &empty_state,
            ],
        ),
        (
            "cross-org keygen",
            vec!["cross-org", "keygen", "--out", &key_out_str, "--json"],
        ),
    ];

    for (label, args) in offline_cases {
        let (code, stdout, stderr) = run_bin(&args);
        assert_eq!(
            code, 0,
            "{label} failed; stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_single_pretty_json_object(label, &stdout);
    }
}

#[test]
fn every_cli_subcommand_is_covered_and_emits_standard_error_json_on_failure() {
    let dir = support::TempDir::new("json-contract-errors");
    let state = dir.path().to_str().expect("state path").to_owned();
    let missing_file = dir.path().join("missing.json");
    let missing_str = missing_file.to_str().expect("missing path").to_owned();

    // Every top-level subcommand in `Cli::command()` must be listed here (either
    // in `error_cases` or in `always_succeeds_without_error_case`). If a new
    // subcommand is added to `Command`, this test fails until its JSON contract
    // is verified.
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
        // `version`, `down`, and `logout` succeed cleanly offline; test parse
        // errors with `--json` to verify they still emit standard ErrorObject.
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
        "every CLI subcommand must be covered by json_contract.rs"
    );

    for (name, args) in error_cases {
        let (code, stdout, _stderr) = run_bin(&args);
        assert_standard_error_object(name, code, &stdout);
    }
}
