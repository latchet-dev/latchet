//! Reinstall & node-removal lifecycle tests against the real `latchet` binary.
//!
//! Covers:
//! - A running daemon receiving `MapError(NodeRemoved)` (panel removal or
//!   same-machine replacement) prints a one-sentence explanation, clears its
//!   own dead identity (preserving `node-config.json`), and exits cleanly (0).
//! - A running daemon receiving `NodeRemoved` does NOT delete a newer identity
//!   written to the same state directory by a concurrent reinstall.
//! - A daemon starting with a stale saved identity that the server rejects with
//!   `NodeRemoved` exits with `78` (`EXIT_WILL_NOT_RETRY`) and clears the stale
//!   identity so a subsequent `latchet login` or `get.sh` can rejoin.
//! - `latchet login` recovers instead of refusing `"already a node"` when a
//!   running daemon reports `control.state == "failed"` with `node_removed`.

mod support;

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet_cli::cli::EXIT_WILL_NOT_RETRY;
use latchet_cli::daemon::protocol::Method as LocalMethod;
use latchet_cli::daemon::server::{serve, Handler as LocalHandler, HandlerFuture};
use latchet_cli::daemon::view::StatusView;
use latchet_cli::sys::socket::Listener as LocalListener;
use latchet_core::state::{NodePreferences, NodeState, StateLocation};
use latchet_core::tls::{self, Identity, NodeKey, PeerFilter};
use latchet_proto::control::{
    encode_frame, FrameDecoder, Method, PushEvent, RegisterParams, RegisterResult, Request,
    Response,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId, NodeName,
};
use latchet_proto::netmap::{Netmap, Network, RelayTicket, RelayTicketPayload, SelfNode};
use ring::signature::KeyPair;
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsAcceptor;

const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
const SERVER_SEED: [u8; 32] = [19u8; 32];
const JOIN_SECRET: &str = "Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s";

#[derive(Debug)]
struct AcceptAny;

impl PeerFilter for AcceptAny {
    fn allows(&self, _key: &NodeKey) -> bool {
        true
    }
}

fn server_keypair() -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&SERVER_SEED).expect("server keypair")
}

fn server_key() -> NodeId {
    let key = server_keypair();
    NodeId::from_slice(key.public_key().as_ref()).expect("server node id")
}

fn signed_ticket(node: NodeId) -> RelayTicket {
    let payload = serde_json::to_vec(&RelayTicketPayload::new(
        node,
        NetworkId::parse(NETWORK_ID).expect("network id"),
        4_102_444_800,
    ))
    .expect("ticket json");
    let key = server_keypair();
    let signature = key.sign(&latchet_proto::sign::relay_ticket_signing_input(&payload));
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(signature.as_ref());
    RelayTicket::from_raw(&payload, &bytes)
}

fn sample_map(self_id: NodeId, name: &str) -> Netmap {
    let net_id = NetworkId::parse(NETWORK_ID).expect("network id");
    Netmap {
        version: 1,
        network: Network {
            id: net_id,
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: self_id,
            name: NodeName::parse(name).expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&net_id, &self_id),
        },
        peers: Vec::new(),
        relays: Vec::new(),
        relay_ticket: signed_ticket(self_id),
        endpoints: Vec::new(),
        server_time: 1_790_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

struct FrameReader<R> {
    read: R,
    decoder: FrameDecoder,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(read: R) -> Self {
        Self {
            read,
            decoder: FrameDecoder::new(),
        }
    }

    async fn next_payload(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.decoder.next_frame() {
                Ok(Some(payload)) => return Ok(Some(payload)),
                Ok(None) => {}
                Err(_) => return Ok(None),
            }
            let mut buffer = [0u8; 8192];
            let read = self.read.read(&mut buffer).await?;
            if read == 0 {
                return Ok(None);
            }
            self.decoder
                .push(&buffer[..read])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad frame"))?;
        }
    }
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: Response,
) -> io::Result<()> {
    let payload = response
        .encode()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let frame = encode_frame(&payload).map_err(|error| io::Error::other(error.to_string()))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn write_event<W: AsyncWrite + Unpin>(writer: &mut W, event: PushEvent) -> io::Result<()> {
    let payload = event
        .encode()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let frame = encode_frame(&payload).map_err(|error| io::Error::other(error.to_string()))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

enum ControlMode {
    /// Register succeeds, pushes an initial netmap, then pushes `MapError` once
    /// the trigger fires.
    PushRemovalOnSignal {
        name: String,
        removal: ErrorObject,
        trigger: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
    },
    /// Every `register` attempt is rejected immediately with this error.
    RejectRegister(ErrorObject),
}

async fn spawn_control_mock(mode: Arc<ControlMode>) -> SocketAddr {
    let identity = Identity::from_seed(&SERVER_SEED).expect("server identity");
    let config = tls::server_config_control(&identity, Arc::new(AcceptAny)).expect("tls config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let mode = Arc::clone(&mode);
            tokio::spawn(async move {
                let _ = handle_conn(acceptor, stream, mode).await;
            });
        }
    });
    addr
}

async fn handle_conn(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    mode: Arc<ControlMode>,
) -> io::Result<()> {
    let tls = acceptor
        .accept(stream)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    let peer_key = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|list| list.first())
        .and_then(|cert| tls::peer_key_from_certificate(cert.as_ref()).ok())
        .map(NodeId::from_bytes)
        .ok_or_else(|| io::Error::other("no client cert"))?;
    let (read_half, mut write_half) = tokio::io::split(tls);
    let mut reader = FrameReader::new(read_half);
    let mut watched = false;
    let mut pending_rx: Option<oneshot::Receiver<()>> = None;
    loop {
        if watched {
            if pending_rx.is_none() {
                if let ControlMode::PushRemovalOnSignal { trigger, .. } = mode.as_ref() {
                    pending_rx = trigger.lock().await.take();
                }
            }
            if let Some(rx) = pending_rx.as_mut() {
                if let ControlMode::PushRemovalOnSignal { removal, .. } = mode.as_ref() {
                    tokio::select! {
                        _ = rx => {
                            let _ = write_event(&mut write_half, PushEvent::MapError { error: removal.clone() }).await;
                            // Closing with a request still unread resets the
                            // connection, and the daemon may then lose the event.
                            while let Ok(Some(_)) = reader.next_payload().await {}
                            return Ok(());
                        }
                        payload = reader.next_payload() => {
                            let Some(payload) = payload? else { return Ok(()); };
                            let Ok(req) = Request::decode(&payload) else { return Ok(()); };
                            write_response(&mut write_half, Response::ok(req.id)).await?;
                            continue;
                        }
                    }
                }
            }
        }
        let Some(payload) = reader.next_payload().await? else {
            return Ok(());
        };
        let Ok(req) = Request::decode(&payload) else {
            return Ok(());
        };
        match req.method {
            Method::Register => {
                let _params: RegisterParams =
                    serde_json::from_value(req.params).map_err(io::Error::other)?;
                match mode.as_ref() {
                    ControlMode::RejectRegister(err) => {
                        write_response(&mut write_half, Response::err(req.id, err.clone())).await?;
                        return Ok(());
                    }
                    ControlMode::PushRemovalOnSignal { name, .. } => {
                        let result = RegisterResult {
                            name: NodeName::parse(name).expect("name"),
                            tags: Vec::new(),
                            network: Network {
                                id: NetworkId::parse(NETWORK_ID).expect("network"),
                                suffix: "latchet.internal".to_owned(),
                            },
                            expires_at: None,
                            notice: None,
                            control_endpoints: None,
                            network_name: None,
                            latest_version: None,
                        };
                        write_response(
                            &mut write_half,
                            Response::ok_with(req.id, &result).expect("encode"),
                        )
                        .await?;
                    }
                }
            }
            Method::WatchNetmap => {
                write_response(&mut write_half, Response::ok(req.id)).await?;
                if let ControlMode::PushRemovalOnSignal { name, .. } = mode.as_ref() {
                    write_event(
                        &mut write_half,
                        PushEvent::Netmap(Box::new(sample_map(peer_key, name))),
                    )
                    .await?;
                    watched = true;
                }
            }
            _ => {
                write_response(&mut write_half, Response::ok(req.id)).await?;
            }
        }
    }
}

fn join_token_for(addr: SocketAddr) -> String {
    let endpoint = ControlEndpoint::parse(&format!("127.0.0.1:{}", addr.port())).expect("endpoint");
    let token = JoinToken::new(
        endpoint,
        server_key(),
        JoinSecret::parse(JOIN_SECRET).expect("secret"),
    );
    token.encode()
}

fn wait_for_registered(state_dir: &Path, timeout: Duration) -> Value {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let out = Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args(["--json", "--state-dir"])
            .arg(state_dir)
            .arg("status")
            .output()
            .expect("status command");
        if out.status.success() {
            if let Ok(value) = serde_json::from_slice::<Value>(&out.stdout) {
                if value["control"]["state"] == "registered" {
                    return value;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("daemon did not become registered within {timeout:?}");
}

fn wait_for_exit(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_daemon_exits_cleanly_on_panel_removal_and_clears_matching_state() {
    let (tx, rx) = oneshot::channel();
    let addr = spawn_control_mock(Arc::new(ControlMode::PushRemovalOnSignal {
        name: "box-removed".to_owned(),
        removal: ErrorObject::from_code(ErrorCode::NodeRemoved),
        trigger: tokio::sync::Mutex::new(Some(rx)),
    }))
    .await;

    let dir = support::TempDir::new("reinstall-panel-remove");
    let state_dir = dir.path().join("state");
    let loc = StateLocation::directory(state_dir.clone());
    latchet_core::state::save_preferences(
        &loc,
        &NodePreferences {
            router: true,
            ..NodePreferences::default()
        },
    )
    .expect("save preferences");

    let mut child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["up", "--state-dir"])
        .arg(&state_dir)
        .env("LATCHET_JOIN", join_token_for(addr))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn latchet up");

    wait_for_registered(&state_dir, Duration::from_secs(15));
    assert!(state_dir.join("state.json").exists());
    assert!(state_dir.join("node.key").exists());

    // The same add twice is one publication, not an error.
    for repeated in [false, true] {
        let added = cli_json(&state_dir, &["expose", "add", "8000"]);
        assert_eq!(added["overlay_port"], 8000, "{added}");
        assert_eq!(added["already_exists"] == true, repeated, "{added}");
    }
    let listed = cli_json(&state_dir, &["expose"]);
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "{listed}");

    // Simulate admin removing the node in the panel.
    let _ = tx.send(());

    let status = wait_for_exit(&mut child, Duration::from_secs(10));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("daemon stayed alive in half-dead state after receiving NodeRemoved");
    }
    let output = child.wait_with_output().expect("wait output");
    assert!(
        output.status.success(),
        "expected clean exit 0 on runtime removal, got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.to_lowercase().contains("removed") && combined.contains("latchet login"),
        "expected one-sentence explanation pointing to `latchet login`, got:\n{combined}"
    );
    assert!(
        !state_dir.join("state.json").exists(),
        "stale state.json must be cleared on removal"
    );
    assert!(
        !state_dir.join("node.key").exists(),
        "stale node.key must be cleared on removal"
    );
    assert!(
        state_dir.join("node-config.json").exists(),
        "saved node-config.json preferences should be preserved"
    );
    // The daemon is gone; status still says who ended the membership.
    let status = cli_json(&state_dir, &["status"]);
    assert!(
        status["message"].as_str().is_some_and(
            |text| text.starts_with("An administrator removed this node from the network.")
        ),
        "{status}"
    );
}

/// The one JSON object a command prints, whatever its exit status.
fn cli_json(state_dir: &Path, args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["--json", "--state-dir"])
        .arg(state_dir)
        .args(args)
        .output()
        .expect("run latchet");
    serde_json::from_slice(&out.stdout).expect("JSON output")
}

/// The exit node setting is off until someone turns it on. Without TUN mode a
/// running node refuses it and keeps the old setting. A saved one is in force
/// after a start with the unchanged command, and `off` takes effect on the
/// running node.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exit_node_setting_is_explicit_saved_and_reported() {
    let addr = spawn_control_mock(Arc::new(ControlMode::PushRemovalOnSignal {
        name: "exit-setting".to_owned(),
        removal: ErrorObject::from_code(ErrorCode::NodeRemoved),
        trigger: tokio::sync::Mutex::new(None),
    }))
    .await;
    let dir = support::TempDir::new("exit-setting");
    let state_dir = dir.path().join("state");
    let location = StateLocation::directory(state_dir.clone());
    let saved = || latchet_core::state::load_preferences(&location).expect("preferences");
    let start = || {
        let child = Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args(["up", "--state-dir"])
            .arg(&state_dir)
            .env("LATCHET_JOIN", join_token_for(addr))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn latchet up");
        let status = wait_for_registered(&state_dir, Duration::from_secs(15));
        (child, status)
    };
    let stop = |mut child: std::process::Child| {
        cli_json(&state_dir, &["down"]);
        assert!(wait_for_exit(&mut child, Duration::from_secs(10)).is_some());
    };

    let (child, status) = start();
    assert_eq!(status["exit_node"]["enabled"], false, "{status}");
    assert_eq!(status["exit_node"]["state"], "off", "{status}");
    let refused = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["set", "exit-node", "on", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("set");
    assert!(!refused.status.success());
    let text = String::from_utf8_lossy(&refused.stderr);
    assert!(text.contains("latchet set tun on"), "{text}");
    assert!(!saved().exit_node);
    stop(child);

    let settings = cli_json(&state_dir, &["set", "exit-node", "on"]);
    assert_eq!(settings["exit_node"], true, "{settings}");
    assert!(saved().exit_node);
    let (child, status) = start();
    assert_eq!(status["settings"]["exit_node"], true, "{status}");
    assert_eq!(status["exit_node"]["state"], "not_working", "{status}");
    let reason = status["exit_node"]["reason"].as_str().expect("a reason");
    assert!(reason.contains("TUN mode is off"), "{reason}");

    let started = status["started_unix"].clone();
    let settings = cli_json(&state_dir, &["set", "exit-node", "off"]);
    assert_eq!(settings["exit_node"], false, "{settings}");
    assert!(!saved().exit_node);
    let status = cli_json(&state_dir, &["status"]);
    assert_eq!(status["exit_node"]["state"], "off", "{status}");
    assert_eq!(status["started_unix"], started, "the node kept running");
    stop(child);

    let flag = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["up", "--exit-node", "--state-dir"])
        .arg(&state_dir)
        .output()
        .expect("up");
    assert!(!flag.status.success());
    let text = String::from_utf8_lossy(&flag.stderr);
    assert!(text.contains("--exit-node needs --tun"), "{text}");
    assert!(!saved().exit_node);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_daemon_exits_cleanly_with_rejoined_message_when_replaced() {
    let (tx, rx) = oneshot::channel();
    let addr = spawn_control_mock(Arc::new(ControlMode::PushRemovalOnSignal {
        name: "box-replaced".to_owned(),
        removal: ErrorObject::new(
            ErrorCode::NodeRemoved,
            "This node was replaced by a newer registration.",
        )
        .with_hint("This machine rejoined with a new identity; the old process is exiting."),
        trigger: tokio::sync::Mutex::new(Some(rx)),
    }))
    .await;

    let dir = support::TempDir::new("reinstall-replaced");
    let state_dir = dir.path().join("state");

    let mut child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["--json", "up", "--state-dir"])
        .arg(&state_dir)
        .env("LATCHET_JOIN", join_token_for(addr))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn latchet up");

    wait_for_registered(&state_dir, Duration::from_secs(15));
    let _ = tx.send(());

    let status = wait_for_exit(&mut child, Duration::from_secs(10));
    if status.is_none() {
        let _ = child.kill();
        let output = child.wait_with_output().expect("wait output");
        panic!(
            "old daemon stayed alive after being replaced by a newer registration\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let output = child.wait_with_output().expect("wait output");
    assert!(output.status.success(), "expected clean exit 0");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"event\":\"removed\"") && stdout.contains("\"reason\":\"replaced\""),
        "expected JSON removed/replaced event, got:\n{stdout}"
    );
    assert!(stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .any(|event| event["event"] == "removed"
            && event["hint"].as_str().is_some_and(|hint| !hint.is_empty())));
    assert!(!state_dir.join("state.json").exists());
    assert!(!state_dir.join("node.key").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_daemon_does_not_delete_newer_identity_on_removal() {
    let (tx, rx) = oneshot::channel();
    let addr = spawn_control_mock(Arc::new(ControlMode::PushRemovalOnSignal {
        name: "box-race".to_owned(),
        removal: ErrorObject::new(
            ErrorCode::NodeRemoved,
            "This node was replaced by a newer registration.",
        ),
        trigger: tokio::sync::Mutex::new(Some(rx)),
    }))
    .await;

    let dir = support::TempDir::new("reinstall-race");
    let state_dir = dir.path().join("state");

    let mut child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["up", "--state-dir"])
        .arg(&state_dir)
        .env("LATCHET_JOIN", join_token_for(addr))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn latchet up");

    wait_for_registered(&state_dir, Duration::from_secs(15));

    // Overwrite state.json with a newer identity's NodeId (simulating a
    // concurrent reinstall that already wrote its own state.json).
    let newer_id = NodeId::from_bytes([0xAB; 32]);
    let endpoint = ControlEndpoint::parse(&format!("127.0.0.1:{}", addr.port())).expect("endpoint");
    let newer_state = NodeState::from_registration(
        newer_id,
        server_key(),
        &RegisterResult {
            name: NodeName::parse("box-race").expect("name"),
            tags: Vec::new(),
            network: Network {
                id: NetworkId::parse(NETWORK_ID).expect("network"),
                suffix: "latchet.internal".to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        },
        &[endpoint],
    );
    latchet_core::state::save(&StateLocation::directory(state_dir.clone()), &newer_state)
        .expect("write newer state");

    let _ = tx.send(());
    let status = wait_for_exit(&mut child, Duration::from_secs(10));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("old daemon did not exit");
    }
    let output = child.wait_with_output().expect("wait output");
    assert!(output.status.success());
    let on_disk = latchet_core::state::load(&StateLocation::directory(state_dir.clone()))
        .expect("load")
        .expect("newer state.json must still exist");
    assert_eq!(
        on_disk.node_id, newer_id,
        "old daemon must not clobber newer identity's state.json"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_node_removed_exits_78_and_clears_stale_identity() {
    let addr = spawn_control_mock(Arc::new(ControlMode::RejectRegister(
        ErrorObject::from_code(ErrorCode::NodeRemoved),
    )))
    .await;

    let dir = support::TempDir::new("reinstall-startup-removed");
    let state_dir = dir.path().join("state");
    let loc = StateLocation::directory(state_dir.clone());
    let identity = latchet_core::state::load_or_create_identity(&loc).expect("identity");
    let endpoint = ControlEndpoint::parse(&format!("127.0.0.1:{}", addr.port())).expect("endpoint");
    let saved = NodeState::from_registration(
        NodeId::from_bytes(identity.node_key()),
        server_key(),
        &RegisterResult {
            name: NodeName::parse("box-stale").expect("name"),
            tags: Vec::new(),
            network: Network {
                id: NetworkId::parse(NETWORK_ID).expect("network"),
                suffix: "latchet.internal".to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        },
        &[endpoint],
    );
    latchet_core::state::save(&loc, &saved).expect("save stale state");

    let output = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["--json", "up", "--state-dir"])
        .arg(&state_dir)
        .env_remove("LATCHET_JOIN")
        .output()
        .expect("run latchet up");

    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_WILL_NOT_RETRY)),
        "startup NodeRemoved must exit 78 (EX_CONFIG) so systemd does not crash-loop; got {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        !state_dir.join("state.json").exists(),
        "stale state.json must be cleared on startup NodeRemoved"
    );
    assert!(
        !state_dir.join("node.key").exists(),
        "stale node.key must be cleared on startup NodeRemoved"
    );
}

struct DeadDaemonHandler {
    down_called: Arc<AtomicBool>,
    node_hex: String,
    state_dir: std::path::PathBuf,
    shutdown: watch::Sender<bool>,
}

impl LocalHandler for DeadDaemonHandler {
    fn handle(&self, method: LocalMethod, _params: Value) -> HandlerFuture {
        let down_called = Arc::clone(&self.down_called);
        let node_hex = self.node_hex.clone();
        let state_dir = self.state_dir.clone();
        let shutdown = self.shutdown.clone();
        Box::pin(async move {
            match method {
                LocalMethod::Status => {
                    let view = json!({
                        "node": node_hex,
                        "name": "box-dead",
                        "network": { "id": NETWORK_ID, "suffix": "latchet.internal" },
                        "ip6": "fd00::1",
                        "control": {
                            "state": "failed",
                            "code": "node_removed",
                            "error": ErrorObject::from_code(ErrorCode::NodeRemoved)
                        },
                        "map_version": 1,
                        "ready": false,
                        "peers": 0,
                        "published": 0,
                        "router": false,
                        "state_dir": state_dir.display().to_string(),
                        "socket": state_dir.join("daemon.sock").display().to_string(),
                        "started_unix": 1_790_000_000u64,
                        "version": "0.2.0",
                        "commit": "test"
                    });
                    // Ensure our mock JSON parses cleanly as StatusView.
                    let _: StatusView = serde_json::from_value(view.clone()).expect("StatusView");
                    Ok(view)
                }
                LocalMethod::Down => {
                    down_called.store(true, Ordering::SeqCst);
                    let _ = shutdown.send(true);
                    Ok(json!({ "stopped": true }))
                }
                other => Err(ErrorObject::new(
                    ErrorCode::Unsupported,
                    format!("unexpected method {other:?}"),
                )),
            }
        })
    }
}

fn start_login_http_mock() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind http");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(4) {
            let Ok(mut stream) = stream else { return };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("POST /api/v1/device/authorize ") {
                format!(
                    r#"{{"device_code":"dev123","user_code":"BCDF-GHJK","verification_uri":"http://127.0.0.1:{port}/device","verification_uri_complete":"http://127.0.0.1:{port}/device?code=BCDF-GHJK","interval":1,"expires_in":600}}"#
                )
            } else {
                r#"{"join_key":"latchet1_mockkeymockkeymockkey","network":"acme","node_name":"box-dead"}"#.to_owned()
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_recovers_when_running_daemon_reports_node_removed() {
    let dir = support::TempDir::new("reinstall-login-recover");
    let state_dir = dir.path().join("state");
    let loc = StateLocation::directory(state_dir.clone());
    let identity = latchet_core::state::load_or_create_identity(&loc).expect("id");
    let node_id = NodeId::from_bytes(identity.node_key());
    let saved = NodeState::from_registration(
        node_id,
        server_key(),
        &RegisterResult {
            name: NodeName::parse("box-dead").expect("name"),
            tags: Vec::new(),
            network: Network {
                id: NetworkId::parse(NETWORK_ID).expect("network"),
                suffix: "latchet.internal".to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        },
        &[ControlEndpoint::parse("127.0.0.1:7300").expect("endpoint")],
    );
    latchet_core::state::save(&loc, &saved).expect("save state");

    let listener = LocalListener::bind(&state_dir).expect("bind socket");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let down_called = Arc::new(AtomicBool::new(false));
    let handler: Arc<dyn LocalHandler> = Arc::new(DeadDaemonHandler {
        down_called: Arc::clone(&down_called),
        node_hex: node_id.to_hex(),
        state_dir: state_dir.clone(),
        shutdown: shutdown_tx,
    });
    let serve_task = tokio::spawn(serve(listener, handler, shutdown_rx));

    let http_port = start_login_http_mock();
    let env_file = dir.path().join("login.env");
    let state_dir_clone = state_dir.clone();
    let env_file_clone = env_file.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args([
                "login",
                "--no-browser",
                "--json",
                "--server",
                &format!("http://127.0.0.1:{http_port}"),
                "--state-dir",
            ])
            .arg(&state_dir_clone)
            .arg("--env-file")
            .arg(&env_file_clone)
            .env_remove("LATCHET_JOIN")
            .output()
            .expect("run latchet login")
    })
    .await
    .expect("join");

    serve_task.abort();
    assert!(
        output.status.success(),
        "latchet login must recover from a dead node_removed daemon; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        down_called.load(Ordering::SeqCst),
        "latchet login should ask the dead daemon to stop"
    );
    assert!(
        !state_dir.join("state.json").exists(),
        "stale state.json should be cleared before re-login"
    );
    assert!(env_file.exists(), "login.env should be written");
}

struct HealthyDaemonHandler {
    node_hex: String,
    name: String,
    state_dir: std::path::PathBuf,
}

impl LocalHandler for HealthyDaemonHandler {
    fn handle(&self, method: LocalMethod, _params: Value) -> HandlerFuture {
        let node_hex = self.node_hex.clone();
        let name = self.name.clone();
        let state_dir = self.state_dir.clone();
        Box::pin(async move {
            match method {
                LocalMethod::Status => Ok(json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "node": node_hex,
                    "name": name,
                    "network": { "id": NETWORK_ID, "suffix": "latchet.internal" },
                    "ip6": "fd00::1",
                    "control": { "state": "registered" },
                    "ready": true,
                    "map_version": 5,
                    "peers": 0,
                    "published": 0,
                    "router": false,
                    "settings": { "router": false, "tun": false, "gateway": false },
                    "access": { "mode": "none", "wanted": "none" },
                    "state_dir": state_dir.display().to_string(),
                    "socket": state_dir.join("daemon.sock").display().to_string(),
                    "started_unix": 1_790_000_000u64
                })),
                LocalMethod::Networks => Ok(json!([])),
                _ => Ok(json!({})),
            }
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bare_up_and_login_refuse_when_another_standard_daemon_is_running_and_status_warns() {
    // Keep the temp root short so Unix socket paths (especially on macOS with
    // `Library/Application Support/latchet/daemon.sock`) stay under the 103-byte
    // `sun_path` limit.
    struct ShortDir(std::path::PathBuf);
    impl Drop for ShortDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let root = {
        let base = support::sys::short_temp_root();
        let path = base.join(format!("lch-dd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("short temp root");
        ShortDir(path)
    };

    let fake_home = root.0.join("h");
    let xdg_state = root.0.join("x");
    let (installer_dir, default_dir) = support::sys::state_dirs(&fake_home, &xdg_state);
    std::fs::create_dir_all(&installer_dir).expect("installer dir");
    std::fs::create_dir_all(&default_dir).expect("default dir");

    // Start a live healthy daemon socket in the per-user installer dir.
    let listener1 = LocalListener::bind(&installer_dir).expect("bind installer sock");
    let (_tx1, rx1) = watch::channel(false);
    let h1: Arc<dyn LocalHandler> = Arc::new(HealthyDaemonHandler {
        node_hex: "11".repeat(32),
        name: "box-installer".to_owned(),
        state_dir: installer_dir.clone(),
    });
    let task1 = tokio::spawn(serve(listener1, h1, rx1));

    // Bare `latchet up` (no --state-dir -> uses platform default state dir)
    // must refuse with AlreadyRunning naming the other running daemon.
    let home_c = fake_home.clone();
    let xdg_c = xdg_state.clone();
    let up_out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args(["up", "--json"])
            .env("HOME", &home_c)
            .env("XDG_STATE_HOME", &xdg_c)
            .env("LOCALAPPDATA", &xdg_c)
            .env_remove("LATCHET_STATE_DIR")
            .env_remove("LATCHET_JOIN")
            .output()
            .expect("run bare latchet up")
    })
    .await
    .expect("join");
    assert!(
        !up_out.status.success(),
        "bare latchet up must refuse when another standard daemon is running"
    );
    let up_stdout = String::from_utf8_lossy(&up_out.stdout);
    let up_json: Value = serde_json::from_str(up_stdout.trim()).expect("json error");
    assert_eq!(up_json["code"].as_str(), Some("already_running"));
    assert!(
        up_json["message"]
            .as_str()
            .unwrap_or("")
            .contains(&installer_dir.display().to_string()),
        "error message must name the other running daemon dir: {up_json}"
    );

    // Bare `latchet login` (no --state-dir) must also refuse with AlreadyRunning.
    let home_c2 = fake_home.clone();
    let xdg_c2 = xdg_state.clone();
    let login_out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args(["login", "--no-browser", "--json"])
            .env("HOME", &home_c2)
            .env("XDG_STATE_HOME", &xdg_c2)
            .env("LOCALAPPDATA", &xdg_c2)
            .env_remove("LATCHET_STATE_DIR")
            .env_remove("LATCHET_JOIN")
            .output()
            .expect("run bare latchet login")
    })
    .await
    .expect("join");
    assert!(!login_out.status.success());
    let login_stdout = String::from_utf8_lossy(&login_out.stdout);
    let login_json: Value = serde_json::from_str(login_stdout.trim()).expect("json error");
    assert_eq!(login_json["code"].as_str(), Some("already_running"));

    // Now simulate a pre-existing dual-daemon host where BOTH default_dir and
    // installer_dir are running simultaneously: bare `latchet status` must warn
    // on stderr that another daemon is also running.
    let listener2 = LocalListener::bind(&default_dir).expect("bind default sock");
    let (_tx2, rx2) = watch::channel(false);
    let h2: Arc<dyn LocalHandler> = Arc::new(HealthyDaemonHandler {
        node_hex: "11".repeat(32),
        name: "box-default".to_owned(),
        state_dir: default_dir.clone(),
    });
    let task2 = tokio::spawn(serve(listener2, h2, rx2));

    let home_c3 = fake_home.clone();
    let xdg_c3 = xdg_state.clone();
    let status_out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_latchet"))
            .args(["status"])
            .env("HOME", &home_c3)
            .env("XDG_STATE_HOME", &xdg_c3)
            .env("LOCALAPPDATA", &xdg_c3)
            .env_remove("LATCHET_STATE_DIR")
            .output()
            .expect("run bare latchet status")
    })
    .await
    .expect("join");
    assert!(status_out.status.success());
    let status_stderr = String::from_utf8_lossy(&status_out.stderr);
    assert!(
        status_stderr.contains(&installer_dir.display().to_string())
            && status_stderr.to_ascii_lowercase().contains("warning"),
        "bare latchet status must warn when a second daemon is running; stderr: {status_stderr}"
    );
    assert!(
        status_stderr.to_ascii_lowercase().contains("same node key"),
        "bare latchet status should also note when both daemons share the same node key; stderr: {status_stderr}"
    );

    task2.abort();
    task1.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_deleted_hint_reports_deleted_network_instead_of_panel_removal() {
    let (tx, rx) = oneshot::channel();
    let addr = spawn_control_mock(Arc::new(ControlMode::PushRemovalOnSignal {
        name: "box-net-del".to_owned(),
        removal: ErrorObject::from_code(ErrorCode::NodeRemoved).with_hint(
            "This network was deleted. Ask an administrator for a join key for an active network.",
        ),
        trigger: tokio::sync::Mutex::new(Some(rx)),
    }))
    .await;

    let dir = support::TempDir::new("reinstall-net-deleted");
    let state_dir = dir.path().join("state");

    let mut child = Command::new(env!("CARGO_BIN_EXE_latchet"))
        .args(["up", "--state-dir"])
        .arg(&state_dir)
        .env("LATCHET_JOIN", join_token_for(addr))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn latchet up");

    wait_for_registered(&state_dir, Duration::from_secs(15));
    let _ = tx.send(());

    let status = wait_for_exit(&mut child, Duration::from_secs(10));
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("daemon stayed alive after network deletion");
    }
    let output = child.wait_with_output().expect("wait_with_output");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("network was deleted"),
        "expected deleted-network message from hint, got stderr: {stderr}"
    );
}
