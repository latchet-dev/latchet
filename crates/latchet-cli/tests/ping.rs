//! End-to-end CLI tests for iterative `latchet ping` against a mock daemon socket.

mod support;

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tokio::sync::{watch, Notify};

use latchet_cli::daemon::protocol::Method;
use latchet_cli::daemon::server::{serve, Handler, HandlerFuture};
use latchet_cli::sys::socket::Listener;
use latchet_proto::errors::{ErrorCode, ErrorObject};

type ScriptedResponse = Result<Value, ErrorObject>;

struct ScriptedPingHandler {
    responses: Mutex<Vec<ScriptedResponse>>,
    fallback: ScriptedResponse,
    calls: AtomicUsize,
    seen_params: Mutex<Vec<Value>>,
    notify_after: Option<(usize, Arc<Notify>)>,
}

impl ScriptedPingHandler {
    fn new(responses: Vec<ScriptedResponse>, fallback: ScriptedResponse) -> Self {
        Self {
            responses: Mutex::new(responses),
            fallback,
            calls: AtomicUsize::new(0),
            seen_params: Mutex::new(Vec::new()),
            notify_after: None,
        }
    }

    fn with_notify_after(mut self, count: usize, notify: Arc<Notify>) -> Self {
        self.notify_after = Some((count, notify));
        self
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn params(&self) -> Vec<Value> {
        self.seen_params.lock().expect("seen_params").clone()
    }
}

impl Handler for ScriptedPingHandler {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        let count = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen_params.lock().expect("seen_params").push(params);
        let response = if method == Method::Ping {
            let mut queue = self.responses.lock().expect("responses");
            if queue.is_empty() {
                self.fallback.clone()
            } else {
                queue.remove(0)
            }
        } else {
            Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!("unexpected method {method:?}"),
            ))
        };
        if let Some((threshold, notify)) = &self.notify_after {
            if count >= *threshold {
                notify.notify_one();
            }
        }
        Box::pin(async move { response })
    }
}

fn ping_view(path: &str, elapsed_ms: u64, rtt_ms: u32) -> ScriptedResponse {
    Ok(json!({
        "node": "0123456789abcdef",
        "name": "db",
        "path": path,
        "rtt_ms": rtt_ms,
        "elapsed_ms": elapsed_ms,
    }))
}

fn timeout_err(ms: u64) -> ScriptedResponse {
    Err(ErrorObject::new(
        ErrorCode::Timeout,
        format!("Ping to db timed out after {ms} ms."),
    )
    .with_hint("Increase --timeout or run latchet doctor to check connectivity."))
}

async fn start_mock_daemon(
    directory: &std::path::Path,
    handler: Arc<ScriptedPingHandler>,
) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let listener = Listener::bind(directory).expect("bind mock daemon socket");
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(serve(listener, handler, receiver));
    (shutdown, task)
}

async fn run_cli(args: &[&str]) -> (i32, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args(&owned)
            .output()
            .expect("run latchet binary")
    })
    .await
    .expect("join cli task");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[tokio::test]
async fn ping_stops_early_when_path_upgrades_to_direct() {
    let directory = support::TempDir::new("ping-until-direct");
    let handler = Arc::new(ScriptedPingHandler::new(
        vec![
            ping_view("relay:r1", 34, 21),
            ping_view("relay:r1", 28, 20),
            ping_view("direct", 12, 11),
            ping_view("direct", 10, 10),
        ],
        ping_view("direct", 10, 10),
    ));
    let (_shutdown, task) = start_mock_daemon(directory.path(), Arc::clone(&handler)).await;
    let state = directory.path().to_str().expect("state path");

    let (code, stdout, stderr) =
        run_cli(&["ping", "db", "--interval", "10ms", "--state-dir", state]).await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(handler.call_count(), 3, "must stop on first direct probe");

    let params = handler.params();
    assert_eq!(params[0]["node"], "db");
    assert_eq!(params[0]["timeout_ms"], 5000);
    assert_eq!(params[0]["single_probe"], true);

    assert!(stdout.contains("seq=1 via relay:r1 in 34 ms"), "{stdout}");
    assert!(stdout.contains("seq=2 via relay:r1 in 28 ms"), "{stdout}");
    assert!(stdout.contains("seq=3 via direct in 12 ms"), "{stdout}");
    assert!(
        stdout
            .contains("summary (db): 3 sent, 3 received, 0% loss, rtt min/avg/max = 12/24.7/34 ms"),
        "{stdout}"
    );
    task.abort();
}

#[tokio::test]
async fn ping_runs_all_probes_when_until_direct_is_false() {
    let directory = support::TempDir::new("ping-fixed-count");
    let handler = Arc::new(ScriptedPingHandler::new(
        vec![
            ping_view("direct", 10, 10),
            ping_view("direct", 20, 20),
            ping_view("direct", 30, 30),
            ping_view("direct", 40, 40),
            ping_view("direct", 50, 50),
        ],
        ping_view("direct", 50, 50),
    ));
    let (_shutdown, task) = start_mock_daemon(directory.path(), Arc::clone(&handler)).await;
    let state = directory.path().to_str().expect("state path");

    let (code, stdout, stderr) = run_cli(&[
        "ping",
        "db",
        "-c",
        "5",
        "--until-direct=false",
        "--interval",
        "10ms",
        "--state-dir",
        state,
    ])
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(handler.call_count(), 5);
    assert!(
        stdout
            .contains("summary (db): 5 sent, 5 received, 0% loss, rtt min/avg/max = 10/30.0/50 ms"),
        "{stdout}"
    );
    task.abort();
}

#[tokio::test]
async fn ping_reports_per_probe_timeouts_and_fails_only_if_all_probes_fail() {
    let directory = support::TempDir::new("ping-partial-timeout");
    let handler = Arc::new(ScriptedPingHandler::new(
        vec![
            ping_view("direct", 15, 14),
            timeout_err(100),
            ping_view("direct", 25, 24),
        ],
        timeout_err(100),
    ));
    let (_shutdown, task) = start_mock_daemon(directory.path(), Arc::clone(&handler)).await;
    let state = directory.path().to_str().expect("state path");

    let (code, stdout, stderr) = run_cli(&[
        "ping",
        "db",
        "-c",
        "3",
        "--until-direct=false",
        "--interval",
        "10ms",
        "--timeout",
        "100ms",
        "--state-dir",
        state,
    ])
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    assert_eq!(handler.call_count(), 3);
    assert_eq!(handler.params()[0]["timeout_ms"], 100);
    assert!(
        stdout.contains("probe to db seq=2 failed: Ping to db timed out after 100 ms. (timeout)"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "summary (db): 3 sent, 2 received, 33.3% loss, rtt min/avg/max = 15/20.0/25 ms"
        ),
        "{stdout}"
    );
    task.abort();

    let directory_all_fail = support::TempDir::new("ping-all-timeout");
    let all_fail_handler = Arc::new(ScriptedPingHandler::new(
        vec![timeout_err(100), timeout_err(100)],
        timeout_err(100),
    ));
    let (_shutdown2, task2) =
        start_mock_daemon(directory_all_fail.path(), Arc::clone(&all_fail_handler)).await;
    let state2 = directory_all_fail.path().to_str().expect("state path");

    let (code2, stdout2, _stderr2) = run_cli(&[
        "ping",
        "db",
        "-c",
        "2",
        "--until-direct=false",
        "--interval",
        "10ms",
        "--timeout",
        "100ms",
        "--state-dir",
        state2,
    ])
    .await;
    assert_eq!(code2, 1, "all-failed ping must return non-zero");
    assert!(
        stdout2.contains("summary (db): 2 sent, 0 received, 100% loss"),
        "{stdout2}"
    );
    task2.abort();
}

#[tokio::test]
async fn ping_json_preserves_single_object_for_count_one_and_ndjson_for_multiple() {
    let directory = support::TempDir::new("ping-json");
    let handler = Arc::new(ScriptedPingHandler::new(
        vec![
            ping_view("relay:r1", 34, 21),
            ping_view("relay:r1", 30, 20),
            timeout_err(100),
            ping_view("direct", 12, 11),
        ],
        ping_view("direct", 12, 11),
    ));
    let (_shutdown, task) = start_mock_daemon(directory.path(), Arc::clone(&handler)).await;
    let state = directory.path().to_str().expect("state path");

    // -c 1 --json must produce a single valid PingView JSON object.
    let (code, stdout, stderr) =
        run_cli(&["ping", "db", "-c", "1", "--json", "--state-dir", state]).await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let one: Value = serde_json::from_str(stdout.trim()).expect("single PingView JSON object");
    assert_eq!(one["node"], "0123456789abcdef");
    assert_eq!(one["name"], "db");
    assert_eq!(one["path"], "relay:r1");
    assert_eq!(one["rtt_ms"], 21);
    assert_eq!(one["elapsed_ms"], 34);

    // Multi-probe --json produces newline-delimited JSON objects.
    let (code, stdout, stderr) = run_cli(&[
        "ping",
        "db",
        "-c",
        "3",
        "--until-direct=false",
        "--interval",
        "10ms",
        "--timeout",
        "100ms",
        "--json",
        "--state-dir",
        state,
    ])
    .await;
    assert_eq!(code, 0, "stderr: {stderr}");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid NDJSON line"))
        .collect();
    assert_eq!(lines.len(), 3, "expected 3 NDJSON lines: {stdout}");
    assert_eq!(lines[0]["path"], "relay:r1");
    assert_eq!(lines[1]["seq"], 2);
    assert_eq!(lines[1]["error"]["code"], "timeout");
    assert_eq!(lines[2]["path"], "direct");
    task.abort();
}

#[tokio::test]
async fn ping_rejects_invalid_flags_before_connecting_to_daemon() {
    let directory = support::TempDir::new("ping-invalid-flags");
    let state = directory.path().to_str().expect("state path");

    for extra in [
        ["--timeout", "0s"],
        ["--interval", "-1s"],
        ["--timeout", "bad"],
    ] {
        let mut args = vec!["ping", "db", "--json", "--state-dir", state];
        args.extend_from_slice(&extra);
        let (code, stdout, _stderr) = run_cli(&args).await;
        assert_eq!(code, 1, "{extra:?} must fail");
        let err: Value = serde_json::from_str(stdout.trim()).expect("JSON error");
        assert_eq!(
            err["code"], "invalid_argument",
            "{extra:?} must fail with invalid_argument before daemon connect, got {err}"
        );
    }
}

#[tokio::test]
async fn ping_fatal_errors_abort_immediately() {
    let directory = support::TempDir::new("ping-fatal");
    let handler = Arc::new(ScriptedPingHandler::new(
        vec![],
        Err(
            ErrorObject::new(ErrorCode::InvalidArgument, "self is this node itself.")
                .with_hint("Ping another node. latchet peers lists them."),
        ),
    ));
    let (_shutdown, task) = start_mock_daemon(directory.path(), Arc::clone(&handler)).await;
    let state = directory.path().to_str().expect("state path");

    let (code, _stdout, stderr) =
        run_cli(&["ping", "self", "--interval", "10ms", "--state-dir", state]).await;
    assert_eq!(code, 1);
    assert_eq!(handler.call_count(), 1, "fatal error must not retry");
    assert!(stderr.contains("self is this node itself."), "{stderr}");
    task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn ping_continuous_exits_cleanly_on_sigint_with_summary() {
    let directory = support::TempDir::new("ping-sigint");
    let reached = Arc::new(Notify::new());
    let handler = Arc::new(
        ScriptedPingHandler::new(vec![], ping_view("relay:r1", 15, 12))
            .with_notify_after(2, Arc::clone(&reached)),
    );
    let (_shutdown, task) = start_mock_daemon(directory.path(), Arc::clone(&handler)).await;
    let state = directory.path().to_str().expect("state path");

    let child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args([
            "ping",
            "db",
            "-c",
            "0",
            "--until-direct=false",
            "--interval",
            "20ms",
            "--state-dir",
            state,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn continuous ping");

    let pid = child.id();
    tokio::time::timeout(std::time::Duration::from_secs(5), reached.notified())
        .await
        .expect("at least 2 probes must complete");

    let status = tokio::task::spawn_blocking(move || {
        Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .expect("send SIGINT")
    })
    .await
    .expect("join kill task");
    assert!(status.success(), "kill -INT must succeed");

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait_with_output().expect("wait_with_output")),
    )
    .await
    .expect("ping must exit promptly on SIGINT")
    .expect("join wait task");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "expected clean exit 0 on SIGINT; stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("summary (db):"),
        "missing summary: {stdout}"
    );
    task.abort();
}
