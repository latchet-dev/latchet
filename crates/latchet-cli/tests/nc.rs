// SPDX-License-Identifier: Apache-2.0
//! End-to-end integration tests for `latchet nc` and daemon IPC stream upgrade.

mod support;

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latchet_cli::daemon::protocol::{read_frame, write_frame, Method, LOCAL_PROTOCOL_VERSION};
use latchet_cli::daemon::server::{
    serve, BoxedStream, Handler, HandlerFuture, StreamHandlerFuture,
};
use latchet_cli::sys::socket::Listener;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};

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

struct MockNcDaemon {
    backend_addr: std::net::SocketAddr,
    status_calls: AtomicUsize,
    dial_calls: AtomicUsize,
    error_for_host: Option<(String, ErrorObject)>,
}

impl MockNcDaemon {
    fn new(backend_addr: std::net::SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            backend_addr,
            status_calls: AtomicUsize::new(0),
            dial_calls: AtomicUsize::new(0),
            error_for_host: None,
        })
    }

    fn with_error(
        backend_addr: std::net::SocketAddr,
        host: impl Into<String>,
        error: ErrorObject,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend_addr,
            status_calls: AtomicUsize::new(0),
            dial_calls: AtomicUsize::new(0),
            error_for_host: Some((host.into(), error)),
        })
    }
}

impl Handler for MockNcDaemon {
    fn handle(&self, method: Method, _params: Value) -> HandlerFuture {
        if method == Method::Networks {
            return Box::pin(async { Ok(json!([])) });
        }
        if method == Method::Status {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
            return Box::pin(async {
                Ok(json!({
                    "version": "0.2.7",
                    "node": "nd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "name": "client",
                    "control": { "state": "registered" },
                    "ready": true,
                    "map_version": 1,
                    "peers": 1,
                    "published": 0,
                    "state_dir": "/tmp/mock",
                    "socket": "/tmp/mock/daemon.sock",
                    "started_unix": 1700000000,
                    "router": false,
                }))
            });
        }
        Box::pin(async move {
            Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!("unexpected method {method:?}"),
            ))
        })
    }

    fn handle_stream(&self, method: Method, params: Value) -> StreamHandlerFuture {
        assert_eq!(method, Method::Dial);
        self.dial_calls.fetch_add(1, Ordering::SeqCst);
        let node = params["node"].as_str().unwrap_or_default().to_owned();
        let port = params["port"].as_u64().unwrap_or(0) as u16;
        if let Some((ref err_host, ref err)) = self.error_for_host {
            if err_host == &node {
                let err = err.clone();
                return Box::pin(async move { Err(err) });
            }
        }
        let backend_addr = self.backend_addr;
        Box::pin(async move {
            let stream = TcpStream::connect(backend_addr).await.map_err(|error| {
                ErrorObject::new(
                    ErrorCode::ServiceUnavailable,
                    format!("backend connect failed: {error}"),
                )
            })?;
            let boxed: BoxedStream = Box::new(stream);
            Ok((
                json!({
                    "connected": true,
                    "peer": "nd_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "port": port,
                }),
                boxed,
            ))
        })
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

/// Half-close & large payload test:
/// - Client writes > 64 KiB payload to stdin and closes stdin (EOF).
/// - Backend reads ALL bytes until TCP FIN (EOF), then writes a response back
///   after observing client EOF and closes its write half.
/// - CLI must deliver the full response to stdout, write nothing to stderr,
///   exit 0, and leave no proxy/state files behind.
#[tokio::test]
async fn nc_propagates_stdin_eof_and_delivers_remaining_peer_bytes() {
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("addr");

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = backend.accept().await.expect("accept");
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.expect("read eof");
        let mut response = b"ACK:".to_vec();
        response.extend_from_slice(&received);
        socket.write_all(&response).await.expect("write response");
        socket.shutdown().await.expect("shutdown write");
    });

    let dir = support::TempDir::new("nc-eof");
    let handler = MockNcDaemon::new(backend_addr);
    let (shutdown, daemon_task) = start_mock_daemon(dir.path(), handler.clone()).await;

    // 100 KiB payload exercises multiple 64 KiB stream chunks and binary bytes.
    let payload: Vec<u8> = (0..100_000usize).map(|i| (i % 251) as u8).collect();
    let payload_for_child = payload.clone();
    let state_dir = dir.path().to_path_buf();

    let output = tokio::task::spawn_blocking(move || {
        let mut child = bin()
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["nc", "db-node", "5432"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn latchet nc");
        {
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(&payload_for_child).expect("write stdin");
            // Dropping stdin closes the pipe and signals local EOF.
        }
        child.wait_with_output().expect("wait latchet nc")
    })
    .await
    .expect("join cli");

    server_task.await.expect("server task");
    let _ = shutdown.send(true);
    let _ = daemon_task.await;

    assert!(
        output.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut expected = b"ACK:".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(output.stdout.len(), expected.len());
    assert_eq!(output.stdout, expected);
    assert_eq!(handler.dial_calls.load(Ordering::SeqCst), 1);

    // No saved proxy or forward files were written to the state directory.
    let leftover_files: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read state dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .collect();
    assert!(
        leftover_files.is_empty(),
        "expected clean state dir after shutdown, found: {leftover_files:?}"
    );
}

/// Concurrency isolation test:
/// Opening 20 concurrent `latchet nc` streams (exceeding `MAX_CONNECTIONS` = 16)
/// must not block or delay `latchet status` on the daemon control socket.
#[tokio::test]
async fn twenty_concurrent_nc_streams_do_not_block_status() {
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("addr");

    let connected_count = Arc::new(AtomicUsize::new(0));
    let all_connected = Arc::new(Notify::new());
    let release_all = Arc::new(Notify::new());

    let cc = Arc::clone(&connected_count);
    let ac = Arc::clone(&all_connected);
    let ra = Arc::clone(&release_all);
    let backend_task = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let (mut socket, _) = backend.accept().await.expect("accept");
            let cc = Arc::clone(&cc);
            let ac = Arc::clone(&ac);
            let ra = Arc::clone(&ra);
            tasks.push(tokio::spawn(async move {
                if cc.fetch_add(1, Ordering::SeqCst) + 1 == 20 {
                    ac.notify_one();
                }
                ra.notified().await;
                socket.write_all(b"pong\n").await.expect("write");
                socket.shutdown().await.expect("shutdown");
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
    });

    let dir = support::TempDir::new("nc-concurrent");
    let handler = MockNcDaemon::new(backend_addr);
    let (shutdown, daemon_task) = start_mock_daemon(dir.path(), handler.clone()).await;

    // Spawn 20 concurrent `latchet nc` processes with stdin held open.
    let mut children = Vec::with_capacity(20);
    for idx in 0..20 {
        let child = bin()
            .arg("--state-dir")
            .arg(dir.path())
            .args(["nc", &format!("peer-{idx}"), "22"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn latchet nc");
        children.push(child);
    }

    // Wait until all 20 backend TCP connections are established and active.
    tokio::time::timeout(Duration::from_secs(10), all_connected.notified())
        .await
        .expect("all 20 nc streams should connect");

    // While all 20 streams are open, `latchet status --json` must succeed promptly.
    let state_dir = dir.path().to_path_buf();
    let status_out = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            bin()
                .arg("--state-dir")
                .arg(&state_dir)
                .args(["status", "--json"])
                .output()
                .expect("run latchet status")
        }),
    )
    .await
    .expect("latchet status must not block behind 20 nc streams")
    .expect("join status");

    assert!(
        status_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&status_out.stdout).expect("status json");
    assert_eq!(status_json["name"], "client");
    assert_eq!(handler.status_calls.load(Ordering::SeqCst), 1);

    // Release all 20 backend connections; each CLI must receive "pong\n" and exit 0
    // even while stdin is still open (remote EOF closes cleanly).
    release_all.notify_waiters();

    for child in children {
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || child.wait_with_output().expect("wait nc")),
        )
        .await
        .expect("nc should exit promptly on remote EOF")
        .expect("join nc");

        assert!(
            out.status.success(),
            "nc stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stderr.is_empty());
        assert_eq!(out.stdout, b"pong\n");
    }

    backend_task.await.expect("backend task");
    let _ = shutdown.send(true);
    let _ = daemon_task.await;
}

/// Structured error reporting test:
/// Policy denials, unpublished ports, offline peers, invalid port 0, and
/// missing daemon must write clear messages and hints to stderr, write ZERO
/// bytes to stdout (even when `--json` is passed), and exit non-zero.
#[tokio::test]
async fn nc_errors_go_only_to_stderr_with_hints_and_nonzero_exit() {
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("addr");

    for (host, code, message, hint) in [
        (
            "denied-peer",
            ErrorCode::PolicyDenied,
            "Access to denied-peer:5432 is denied by network policy.",
            "Ask an administrator to allow tcp:5432, or run latchet request denied-peer:5432.",
        ),
        (
            "unpub-peer",
            ErrorCode::PortNotPublished,
            "Port 5432 is not published on unpub-peer.",
            "Run latchet expose add 5432 on unpub-peer.",
        ),
        (
            "offline-peer",
            ErrorCode::PeerUnreachable,
            "The peer could not be reached.",
            "Check that the peer is online and that a relay is configured, then retry.",
        ),
    ] {
        let dir = support::TempDir::new(&format!("nc-err-{host}"));
        let handler = MockNcDaemon::with_error(
            backend_addr,
            host,
            ErrorObject::new(code, message).with_hint(hint),
        );
        let (shutdown, daemon_task) = start_mock_daemon(dir.path(), handler).await;

        for extra_args in [vec![], vec!["--json"]] {
            let state_dir = dir.path().to_path_buf();
            let host_owned = host.to_owned();
            let extra_owned: Vec<String> = extra_args.iter().map(|s| (*s).to_owned()).collect();
            let out = tokio::task::spawn_blocking(move || {
                bin()
                    .arg("--state-dir")
                    .arg(&state_dir)
                    .args(&extra_owned)
                    .args(["nc", &host_owned, "5432"])
                    .output()
                    .expect("run latchet nc")
            })
            .await
            .expect("join cli");

            assert!(!out.status.success(), "{host} should exit non-zero");
            assert!(
                out.stdout.is_empty(),
                "stdout must remain strictly empty on nc error ({host}, {extra_args:?}), got: {:?}",
                String::from_utf8_lossy(&out.stdout)
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains(message), "stderr: {stderr}");
            assert!(stderr.contains(hint), "stderr: {stderr}");
            assert!(stderr.contains(code.as_str()), "stderr: {stderr}");
        }

        let _ = shutdown.send(true);
        let _ = daemon_task.await;
    }

    // Port 0 fails locally before touching any daemon, with empty stdout.
    let empty_dir = support::TempDir::new("nc-port-zero");
    let out = bin()
        .arg("--state-dir")
        .arg(empty_dir.path())
        .args(["nc", "db-node", "0"])
        .output()
        .expect("run latchet nc");
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("Port 0"), "stderr: {stderr}");
    assert!(stderr.contains("1 to 65535"), "stderr: {stderr}");
}

/// Older v2 daemon compatibility test:
/// Because protocol version remains 2, existing commands such as `status` still
/// work against a running older daemon, while `latchet nc` (whose `dial` method
/// the older daemon refuses with `unknown_method`) prints a clear restart/update
/// message to stderr, writes 0 bytes to stdout, and exits non-zero.
#[tokio::test]
async fn nc_refuses_older_v2_daemon_while_status_still_works() {
    let dir = support::TempDir::new("nc-older-v2-daemon");
    let mut listener = Listener::bind(dir.path()).expect("bind");

    let old_daemon = tokio::spawn(async move {
        for _ in 0..3 {
            let mut stream = listener.accept().await.expect("accept");
            let body = read_frame(&mut stream).await.expect("read request");
            let req: Value = serde_json::from_slice(&body).expect("parse request");
            assert_eq!(req["v"], LOCAL_PROTOCOL_VERSION);
            let id = req["id"].as_u64().expect("id");
            let reply = match req["method"].as_str() {
                Some("networks") => json!({
                    "v": LOCAL_PROTOCOL_VERSION,
                    "id": id,
                    "result": []
                }),
                Some("status") => json!({
                    "v": LOCAL_PROTOCOL_VERSION,
                    "id": id,
                    "result": {
                        "version": "0.2.7",
                        "node": "nd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "name": "old-node",
                        "control": { "state": "registered" },
                        "ready": true,
                        "map_version": 1,
                        "peers": 0,
                        "published": 0,
                        "state_dir": "/tmp/mock",
                        "socket": "/tmp/mock/daemon.sock",
                        "started_unix": 1700000000,
                        "router": false
                    }
                }),
                Some(method) => json!({
                    "v": LOCAL_PROTOCOL_VERSION,
                    "id": id,
                    "error": {
                        "code": "unknown_method",
                        "message": format!("The daemon has no method named {method}."),
                        "hint": "Administration commands are only available on the control server's local admin socket."
                    }
                }),
                None => unreachable!("request must include method"),
            };
            let payload = serde_json::to_vec(&reply).expect("encode");
            write_frame(&mut stream, &payload).await.expect("write");
        }
    });

    // 1. `latchet status --json` continues to work against the older v2 daemon.
    let state_dir = dir.path().to_path_buf();
    let status_out = tokio::task::spawn_blocking(move || {
        bin()
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["status", "--json"])
            .output()
            .expect("run latchet status")
    })
    .await
    .expect("join status");
    assert!(
        status_out.status.success(),
        "status should still succeed against older v2 daemon: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );

    // 2. `latchet nc` is refused with a clear restart/update message on stderr.
    let state_dir = dir.path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        bin()
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["nc", "db-node", "22"])
            .output()
            .expect("run latchet nc")
    })
    .await
    .expect("join cli");

    old_daemon.await.expect("old daemon task");
    assert!(!out.status.success());
    assert!(
        out.stdout.is_empty(),
        "stdout must be empty on older-daemon error, got: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("version_unsupported"), "stderr: {stderr}");
    assert!(
        stderr.contains("Restart or update the daemon"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("Restart the daemon"), "stderr: {stderr}");
}

/// Upload-only half-close test:
/// When the peer closes its write half immediately (before the client finishes
/// sending stdin), `latchet nc` must keep sending until stdin reaches EOF so
/// the upload is not cut short.
#[tokio::test]
async fn nc_finishes_upload_after_peer_closes_write_half_early() {
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("local_addr");

    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 73 + 19) & 0xff) as u8)
        .collect();
    let expected_len = payload.len();

    let (received_tx, received_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let backend_task = tokio::spawn(async move {
        let (mut sock, _) = backend.accept().await.expect("accept");
        // Immediately close the peer's write half while continuing to read
        // every byte the client uploads.
        let (mut reader, mut writer) = sock.split();
        writer.shutdown().await.expect("peer shutdown write");
        let mut received = Vec::with_capacity(expected_len);
        reader.read_to_end(&mut received).await.expect("peer read");
        let _ = received_tx.send(received);
    });

    let dir = support::TempDir::new("nc-early-peer-eof");
    let (shutdown, daemon_task) =
        start_mock_daemon(dir.path(), MockNcDaemon::new(backend_addr)).await;

    let state_dir = dir.path().to_path_buf();
    let upload = payload.clone();
    let out = tokio::task::spawn_blocking(move || {
        let mut child = bin()
            .arg("--state-dir")
            .arg(&state_dir)
            .args(["nc", "upload-peer", "9000"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn latchet nc");

        let mut stdin = child.stdin.take().expect("stdin");
        // Pause briefly so the peer's early FIN arrives at the client before
        // stdin is written, exercising the race directly.
        std::thread::sleep(Duration::from_millis(80));
        stdin.write_all(&upload).expect("write stdin");
        drop(stdin);

        child.wait_with_output().expect("wait latchet nc")
    })
    .await
    .expect("join cli");

    assert!(
        out.status.success(),
        "latchet nc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());

    let received = tokio::time::timeout(Duration::from_secs(5), received_rx)
        .await
        .expect("peer received timeout")
        .expect("peer received channel");
    assert_eq!(
        received.len(),
        payload.len(),
        "upload must not be cut short when peer closes its write half early"
    );
    assert_eq!(received, payload);

    let _ = shutdown.send(true);
    let _ = daemon_task.await;
    let _ = backend_task.await;
}

struct NetworkCaptureNcDaemon {
    backend_addr: std::net::SocketAddr,
    captured: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl Handler for NetworkCaptureNcDaemon {
    fn handle(&self, method: Method, _params: Value) -> HandlerFuture {
        Box::pin(async move {
            Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!("unexpected method {method:?}"),
            ))
        })
    }

    fn handle_stream(&self, method: Method, params: Value) -> StreamHandlerFuture {
        assert_eq!(method, Method::Dial);
        self.captured.lock().expect("lock").push(params.clone());
        let port = params["port"].as_u64().unwrap_or(0) as u16;
        let backend_addr = self.backend_addr;
        Box::pin(async move {
            let stream = TcpStream::connect(backend_addr).await.map_err(|error| {
                ErrorObject::new(
                    ErrorCode::ServiceUnavailable,
                    format!("backend connect failed: {error}"),
                )
            })?;
            let boxed: BoxedStream = Box::new(stream);
            Ok((
                json!({
                    "connected": true,
                    "peer": "nd_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "port": port,
                }),
                boxed,
            ))
        })
    }
}

#[tokio::test]
async fn nc_network_flag_forwards_network_and_omits_when_unset() {
    let backend = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let backend_addr = backend.local_addr().expect("addr");
    let backend_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = backend.accept().await.expect("accept");
            let _ = sock.shutdown().await;
        }
    });

    let dir = support::TempDir::new("nc-network");
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let handler = Arc::new(NetworkCaptureNcDaemon {
        backend_addr,
        captured: captured.clone(),
    });
    let (shutdown, daemon_task) = start_mock_daemon(dir.path(), handler).await;

    for args in [
        vec!["nc", "db", "5432"],
        vec!["nc", "db", "5432", "--network", "beta-owl"],
    ] {
        let state_dir = dir.path().to_path_buf();
        let out = tokio::task::spawn_blocking(move || {
            bin()
                .arg("--state-dir")
                .arg(&state_dir)
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .expect("run latchet nc")
        })
        .await
        .expect("join cli");
        assert!(
            out.status.success(),
            "latchet nc failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let _ = shutdown.send(true);
    let _ = daemon_task.await;
    let _ = backend_task.await;

    let params = captured.lock().expect("lock");
    assert_eq!(params.len(), 2);
    assert_eq!(params[0], json!({ "node": "db", "port": 5432 }));
    assert_eq!(
        params[1],
        json!({ "node": "db", "port": 5432, "network": "beta-owl" })
    );
}
