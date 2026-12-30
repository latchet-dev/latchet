// SPDX-License-Identifier: Apache-2.0
//! End-to-end integration tests for `latchet ping` and `-c` / `--count`
//! against a local mock daemon socket.

mod support;

use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

struct MockPingDaemon {
    calls: AtomicUsize,
    responses: Vec<Result<Value, ErrorObject>>,
}

impl MockPingDaemon {
    fn new(responses: Vec<Result<Value, ErrorObject>>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            responses,
        })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Handler for MockPingDaemon {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        assert_eq!(method, Method::Ping);
        let obj = params.as_object().expect("ping params object");
        assert_eq!(
            obj.len(),
            1,
            "existing ping params only carry node: {obj:?}"
        );
        assert!(obj.contains_key("node"), "missing node param: {obj:?}");

        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let response = self.responses.get(idx).cloned().unwrap_or_else(|| {
            self.responses
                .last()
                .cloned()
                .expect("at least one response")
        });
        Box::pin(async move { response })
    }
}

fn ping_view(name: &str, path: &str, elapsed_ms: u64) -> Result<Value, ErrorObject> {
    Ok(json!({
        "node": "nd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "name": name,
        "path": path,
        "rtt_ms": elapsed_ms,
        "elapsed_ms": elapsed_ms,
    }))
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
async fn default_ping_sends_one_request_and_json_prints_single_document() {
    let dir = support::TempDir::new("ping-default");
    let handler = MockPingDaemon::new(vec![ping_view("db", "relay:r1", 21)]);
    let (shutdown, task) = start_mock_daemon(dir.path(), handler.clone()).await;

    let out = run_cli(dir.path(), &["ping", "db", "--json"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert_eq!(handler.call_count(), 1);

    let doc: Value = serde_json::from_slice(&out.stdout).expect("single JSON document");
    assert_eq!(doc["name"], "db");
    assert_eq!(doc["path"], "relay:r1");
    assert_eq!(doc["elapsed_ms"], 21);
}

#[tokio::test]
async fn count_flag_repeats_existing_request_in_human_and_json_modes() {
    let dir = support::TempDir::new("ping-count");
    let handler = MockPingDaemon::new(vec![
        ping_view("db", "relay:r1", 20),
        ping_view("db", "direct", 5),
        ping_view("db", "direct", 4),
    ]);
    let (shutdown, task) = start_mock_daemon(dir.path(), handler.clone()).await;

    let out = run_cli(dir.path(), &["ping", "db", "-c", "3"]).await;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert_eq!(handler.call_count(), 3);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "stdout: {stdout}");
    assert!(lines[0].contains("pong from db") && lines[0].contains("via relay:r1 in 20 ms"));
    assert!(lines[1].contains("pong from db") && lines[1].contains("via direct in 5 ms"));
    assert!(lines[2].contains("pong from db") && lines[2].contains("via direct in 4 ms"));
    assert_eq!(lines[3], "3 replies, rtt min/avg/max = 4/9/20 ms");

    let out_json = run_cli(dir.path(), &["ping", "db", "--count", "2", "--json"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert!(
        out_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    assert!(out_json.stderr.is_empty());
    let json_stdout = String::from_utf8_lossy(&out_json.stdout);
    let json_lines: Vec<Value> = json_stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid JSON line"))
        .collect();
    assert_eq!(json_lines.len(), 2, "stdout: {json_stdout}");
    assert_eq!(json_lines[0]["name"], "db");
    assert_eq!(json_lines[1]["name"], "db");
}

#[tokio::test]
async fn count_zero_fails_with_invalid_argument_on_stderr_before_daemon() {
    let dir = support::TempDir::new("ping-zero");

    let out = run_cli(dir.path(), &["ping", "db", "-c", "0"]).await;
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_argument"), "stderr: {stderr}");

    let out_json = run_cli(dir.path(), &["ping", "db", "-c", "0", "--json"]).await;
    assert!(!out_json.status.success());
    let doc: Value = serde_json::from_slice(&out_json.stdout).expect("standard JSON error");
    assert_eq!(doc["code"], "invalid_argument");
}

#[tokio::test]
async fn error_during_multi_ping_uses_standard_stderr_and_exits_nonzero() {
    let dir = support::TempDir::new("ping-error");
    let handler = MockPingDaemon::new(vec![
        ping_view("db", "direct", 4),
        Err(
            ErrorObject::new(ErrorCode::PeerUnreachable, "db is offline.")
                .with_hint("Start db, then try again."),
        ),
        ping_view("db", "direct", 5),
    ]);
    let (shutdown, task) = start_mock_daemon(dir.path(), handler.clone()).await;

    let out = run_cli(dir.path(), &["ping", "db", "-c", "3"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert!(!out.status.success());
    assert_eq!(handler.call_count(), 2);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
    assert!(stdout.contains("pong from db"), "stdout: {stdout}");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("db is offline."), "stderr: {stderr}");
    assert!(
        stderr.contains("code: peer_unreachable"),
        "stderr: {stderr}"
    );
}

#[tokio::test]
async fn until_direct_stops_early_and_prints_summary() {
    let dir = support::TempDir::new("ping-until-direct");
    let handler = MockPingDaemon::new(vec![
        ping_view("db", "relay:r1", 20),
        ping_view("db", "direct", 6),
        ping_view("db", "direct", 4),
    ]);
    let (shutdown, task) = start_mock_daemon(dir.path(), handler.clone()).await;

    let out = run_cli(dir.path(), &["ping", "db", "--until-direct"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert_eq!(handler.call_count(), 2);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "stdout: {stdout}");
    assert!(lines[0].contains("via relay:r1 in 20 ms"));
    assert!(lines[1].contains("via direct in 6 ms"));
    assert_eq!(lines[2], "2 replies, rtt min/avg/max = 6/13/20 ms");
}

#[tokio::test]
async fn until_direct_exits_nonzero_with_hint_when_pings_run_out() {
    let dir = support::TempDir::new("ping-until-direct-exhausted");
    let handler = MockPingDaemon::new(vec![
        ping_view("db", "relay:r1", 20),
        ping_view("db", "relay:r1", 18),
    ]);
    let (shutdown, task) = start_mock_daemon(dir.path(), handler.clone()).await;

    let out = run_cli(dir.path(), &["ping", "db", "--until-direct", "-c", "2"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(handler.call_count(), 2);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "stdout: {stdout}");
    assert!(lines[0].contains("via relay:r1 in 20 ms"));
    assert!(lines[1].contains("via relay:r1 in 18 ms"));
    assert_eq!(lines[2], "2 replies, rtt min/avg/max = 18/19/20 ms");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("No direct path to db after 2 pings."),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("hint:"), "stderr: {stderr}");
    assert!(stderr.contains("code: timeout"), "stderr: {stderr}");

    let out_single = run_cli(dir.path(), &["ping", "db", "--until-direct", "-c", "1"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert_eq!(out_single.status.code(), Some(1));
    let single_stderr = String::from_utf8_lossy(&out_single.stderr);
    assert!(
        single_stderr.contains("No direct path to db after 1 ping."),
        "stderr: {single_stderr}"
    );
    assert!(single_stderr.contains("hint:"), "stderr: {single_stderr}");
    assert!(
        single_stderr.contains("code: timeout"),
        "stderr: {single_stderr}"
    );
}

struct TimeoutEchoDaemon {
    expected_timeout_ms: u64,
}

impl Handler for TimeoutEchoDaemon {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        assert_eq!(method, Method::Ping);
        let obj = params.as_object().expect("ping params object");
        assert_eq!(obj.get("node").and_then(Value::as_str), Some("db"));
        assert_eq!(
            obj.get("timeout_ms").and_then(Value::as_u64),
            Some(self.expected_timeout_ms),
            "unexpected params: {obj:?}"
        );
        Box::pin(async move { ping_view("db", "direct", 7) })
    }
}

#[tokio::test]
async fn timeout_flag_propagates_timeout_ms_and_rejects_invalid_values() {
    let dir = support::TempDir::new("ping-timeout");

    let bad = run_cli(dir.path(), &["ping", "db", "--timeout", "0s"]).await;
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("invalid_argument"), "stderr: {stderr}");

    let handler = Arc::new(TimeoutEchoDaemon {
        expected_timeout_ms: 500,
    });
    let (shutdown, task) = start_mock_daemon(dir.path(), handler).await;

    let out = run_cli(dir.path(), &["ping", "db", "--timeout", "500ms"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pong from db") && stdout.contains("via direct in 7 ms"));
}

struct NetworkEchoDaemon {
    expected_network: &'static str,
}

impl Handler for NetworkEchoDaemon {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        assert_eq!(method, Method::Ping);
        let obj = params.as_object().expect("ping params object");
        assert_eq!(obj.get("node").and_then(Value::as_str), Some("db"));
        assert_eq!(
            obj.get("network").and_then(Value::as_str),
            Some(self.expected_network),
            "unexpected params: {obj:?}"
        );
        Box::pin(async move { ping_view("db", "direct", 5) })
    }
}

#[tokio::test]
async fn network_flag_propagates_network_param() {
    let dir = support::TempDir::new("ping-network");
    let handler = Arc::new(NetworkEchoDaemon {
        expected_network: "beta-owl",
    });
    let (shutdown, task) = start_mock_daemon(dir.path(), handler).await;

    let out = run_cli(dir.path(), &["ping", "db", "--network", "beta-owl"]).await;
    let _ = shutdown.send(true);
    let _ = task.await;

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pong from db") && stdout.contains("via direct in 5 ms"));
}
