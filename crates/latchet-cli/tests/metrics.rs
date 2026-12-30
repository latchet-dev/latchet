//! End-to-end CLI tests for `latchet metrics print`, `latchet metrics write`,
//! and `latchet admin stats --prometheus` against a local daemon socket.

mod support;

use std::process::Command;
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::sync::watch;

use latchet_cli::daemon::protocol::Method;
use latchet_cli::daemon::server::{serve, Handler, HandlerFuture};
use latchet_cli::daemon::view::{
    ControlView, MetricsSnapshot, NetworkStateView, NetworkView, PeerRelayView, PeerView,
    StatusView,
};
use latchet_cli::sys::socket::Listener;
use latchet_core::node::NodeStats;
use latchet_proto::errors::{ErrorCode, ErrorObject};

struct MetricsHandler {
    snapshots: Vec<MetricsSnapshot>,
}

impl MetricsHandler {
    fn find(&self, network: Option<&str>) -> Result<&MetricsSnapshot, ErrorObject> {
        match network {
            None => self
                .snapshots
                .first()
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound)),
            Some(wanted) => self
                .snapshots
                .iter()
                .find(|snap| {
                    snap.status
                        .network
                        .as_ref()
                        .is_some_and(|n| n.id == wanted || n.suffix == wanted)
                })
                .ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::NotFound,
                        format!("No network named {wanted} was found."),
                    )
                }),
        }
    }
}

impl Handler for MetricsHandler {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        let network = params
            .get("network")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let result = match method {
            Method::Networks => {
                let list: Vec<NetworkStateView> = self
                    .snapshots
                    .iter()
                    .filter_map(|snap| snap.status.network.clone())
                    .map(|net| NetworkStateView {
                        network: net,
                        running: true,
                        exit: false,
                        error: None,
                    })
                    .collect();
                Ok(json!(list))
            }
            Method::Metrics => self.find(network.as_deref()).map(|snap| json!(snap)),
            Method::Stats => self.find(network.as_deref()).map(|snap| json!(snap.stats)),
            other => Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!("fake handler does not implement {other:?}"),
            )),
        };
        Box::pin(async move { result })
    }
}

fn make_snapshot(
    network_id: &str,
    suffix: &str,
    map_version: u64,
    peers: Vec<PeerView>,
    stats: NodeStats,
    peer_relay: Option<PeerRelayView>,
) -> MetricsSnapshot {
    MetricsSnapshot {
        status: StatusView {
            replicas: Vec::new(),
            version: String::from("0.2.7"),
            commit: None,
            node: String::from("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            name: Some(String::from("node-1")),
            ip6: Some(String::from("fd00::1")),
            network: Some(NetworkView {
                id: network_id.to_owned(),
                suffix: suffix.to_owned(),
            }),
            control: ControlView {
                state: String::from("registered"),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
            control_kx: None,
            notice: None,
            update_available: None,
            ready: true,
            map_version,
            peers: peers.len(),
            shared_peers: 0,
            published: 0,
            all_tcp: false,
            state_dir: String::from("/tmp/latchet"),
            socket: String::from("/tmp/latchet/daemon.sock"),
            started_unix: 1_700_000_000,
            router: false,
            routes_waiting: Vec::new(),
            tun: None,
            access: Default::default(),
            saved: Default::default(),
            settings: None,
            peer_relay,
            exit_node: None,
            inactive: Vec::new(),
        },
        peers,
        stats,
    }
}

fn make_peer(name: &str, online: bool, path: Option<&str>, rtt_ms: Option<u32>) -> PeerView {
    PeerView {
        key: String::from("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        name: name.to_owned(),
        ip6: String::from("fd00::2"),
        tun_addr: None,
        tags: Vec::new(),
        shared: false,
        online,
        paused: false,
        path: path.map(str::to_owned),
        rtt_ms,
        fallback_reason: None,
        kx: None,
        allow_in: Vec::new(),
        allow_out: Vec::new(),
        services: Vec::new(),
    }
}

async fn run_cli(state_dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    let state_dir = state_dir.to_path_buf();
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_latchet"))
            .arg("--state-dir")
            .arg(&state_dir)
            .args(&args)
            .output()
            .expect("run latchet binary")
    })
    .await
    .expect("join cli task")
}

#[tokio::test]
async fn metrics_print_write_and_admin_stats_prometheus_end_to_end() {
    let dir = support::TempDir::new("metrics");
    let listener = Listener::bind(dir.path()).expect("bind daemon socket");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let handler = Arc::new(MetricsHandler {
        snapshots: vec![
            make_snapshot(
                "net-alpha",
                "alpha",
                12,
                vec![
                    make_peer("db-1", true, Some("direct"), Some(10)),
                    make_peer("api-1", true, Some("relay:us-east"), Some(50)),
                ],
                NodeStats {
                    udp_reassembly_timeout: 1,
                    udp_reassembly_limit: 2,
                    udp_invalid_fragment: 3,
                    udp_send_dropped: 4,
                    udp_receive_dropped: 5,
                },
                Some(PeerRelayView {
                    state: String::from("forwarding"),
                    local_enabled: true,
                    admin_allowed: true,
                    active_sessions: 2,
                    max_sessions: 64,
                    rate_bps: 4096,
                    forwarded_bytes_in: 1024,
                    forwarded_bytes_out: 2048,
                    forwarded_packets: 16,
                    dropped_congestion: 0,
                }),
            ),
            make_snapshot(
                "net-beta",
                "beta",
                7,
                vec![make_peer("worker-1", false, None, None)],
                NodeStats {
                    udp_send_dropped: 9,
                    ..NodeStats::default()
                },
                None,
            ),
        ],
    });
    let server = tokio::spawn(serve(listener, handler, shutdown_rx));

    // 1. `latchet metrics print` across multiple networks (bounded cardinality by default).
    let out = run_cli(dir.path(), &["metrics", "print"]).await;
    assert!(
        out.status.success(),
        "metrics print failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(stdout.contains("# HELP latchet_control_connected "));
    assert!(stdout.contains("# TYPE latchet_control_connected gauge"));
    assert!(stdout.contains("latchet_control_connected{network=\"net-alpha\"} 1\n"));
    assert!(stdout.contains("latchet_control_connected{network=\"net-beta\"} 1\n"));
    assert!(stdout.contains("latchet_map_version{network=\"net-alpha\"} 12\n"));
    assert!(stdout.contains("latchet_map_version{network=\"net-beta\"} 7\n"));
    assert!(stdout.contains("latchet_peers_direct{network=\"net-alpha\"} 1\n"));
    assert!(stdout.contains("latchet_peers_relayed{network=\"net-alpha\"} 1\n"));
    assert!(stdout.contains("latchet_peer_rtt_avg_seconds{network=\"net-alpha\"} 0.03\n"));
    assert!(stdout.contains("latchet_peer_relay_active_sessions{network=\"net-alpha\"} 2\n"));
    assert!(stdout.contains("latchet_udp_reassembly_timeout_total{network=\"net-alpha\"} 1\n"));
    assert!(stdout.contains("latchet_udp_send_dropped_total{network=\"net-beta\"} 9\n"));
    assert!(!stdout.contains("latchet_peer_rtt_seconds{"));

    // 2. `latchet metrics print --network alpha --per-peer` filters to one network and includes per-peer RTT.
    let out = run_cli(
        dir.path(),
        &["metrics", "print", "--network", "alpha", "--per-peer"],
    )
    .await;
    assert!(
        out.status.success(),
        "metrics print --network --per-peer failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(stdout.contains("network=\"net-alpha\""));
    assert!(!stdout.contains("network=\"net-beta\""));
    assert!(stdout.contains(
        "latchet_peer_rtt_seconds{network=\"net-alpha\",peer=\"db-1\",path=\"direct\"} 0.01\n"
    ));
    assert!(stdout.contains(
        "latchet_peer_rtt_seconds{network=\"net-alpha\",peer=\"api-1\",path=\"relay\"} 0.05\n"
    ));

    // 3. `latchet metrics write <PATH>` writes atomically and leaves no temp files behind.
    let prom_dir = support::TempDir::new("prom");
    let prom_file = prom_dir.path().join("latchet.prom");
    let prom_file_str = prom_file.to_string_lossy().into_owned();
    let out = run_cli(dir.path(), &["metrics", "write", &prom_file_str]).await;
    assert!(
        out.status.success(),
        "metrics write failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let written = std::fs::read_to_string(&prom_file).expect("read written prom file");
    assert!(written.contains("latchet_control_connected{network=\"net-alpha\"} 1\n"));
    assert!(written.contains("latchet_udp_receive_dropped_total{network=\"net-alpha\"} 5\n"));
    let entries: Vec<_> = std::fs::read_dir(prom_dir.path())
        .expect("read prom dir")
        .collect();
    assert_eq!(entries.len(), 1, "no temporary files should remain");

    // 4. `latchet metrics write <missing>/latchet.prom` fails with non-zero exit and clear error.
    let missing = prom_dir.path().join("does-not-exist").join("latchet.prom");
    let missing_str = missing.to_string_lossy().into_owned();
    let out = run_cli(dir.path(), &["metrics", "write", &missing_str]).await;
    assert!(!out.status.success(), "missing parent dir must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Could not create metrics file"),
        "expected clear error message, got: {stderr}"
    );

    // 5. `latchet admin stats --prometheus` (both multi-network and single-network filtered).
    let out = run_cli(dir.path(), &["admin", "stats", "--prometheus"]).await;
    assert!(
        out.status.success(),
        "admin stats --prometheus failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(stdout.contains("# HELP latchet_udp_send_dropped_total "));
    assert!(stdout.contains("# TYPE latchet_udp_send_dropped_total counter"));
    assert!(stdout.contains("latchet_udp_send_dropped_total{network=\"net-alpha\"} 4\n"));
    assert!(stdout.contains("latchet_udp_send_dropped_total{network=\"net-beta\"} 9\n"));

    let out = run_cli(
        dir.path(),
        &["admin", "stats", "--prometheus", "--network", "alpha"],
    )
    .await;
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(stdout.contains("latchet_udp_reassembly_timeout_total 1\n"));
    assert!(stdout.contains("latchet_udp_receive_dropped_total 5\n"));

    let _ = shutdown_tx.send(true);
    let _ = server.await;
}
