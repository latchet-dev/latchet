// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Integration tests for the relay's read-only owner-only statistics Unix socket.

mod support;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latchet_core::tls::Identity;
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::relay::RelayMessage;
use latchet_proto::relay_stats::{NetworkStats, RelayLinkStats, RelayStatsSnapshot};
use latchet_proto::routing_table::RoutingTable;
use latchet_proto::sign::routing_table_signing_input;
use latchet_relay::config::{RelayConfig, RelayLimits};
use latchet_relay::{Relay, RelayError};
use support::{keypair, node_id, TestClock, TestNode, RELAY_SEED, SERVER_SEED, START_UNIX_SECS};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!(
        "latchet-relay-stats-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

async fn read_snapshot(path: &Path, send_garbage: bool) -> (Vec<u8>, RelayStatsSnapshot) {
    let mut stream = UnixStream::connect(path)
        .await
        .expect("connect stats socket");
    if send_garbage {
        let _ = stream.write_all(b"MUTATE /reset HTTP/1.1\r\n\r\n").await;
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read snapshot");
    let snapshot = RelayStatsSnapshot::decode(&raw).expect("decode snapshot");
    (raw, snapshot)
}

async fn start_relay_with_stats(
    stats_path: PathBuf,
    routing_table: Option<PathBuf>,
) -> (
    Relay,
    ring::signature::Ed25519KeyPair,
    NodeId,
    NodeId,
    Arc<TestClock>,
) {
    let server = keypair(&SERVER_SEED);
    let server_key = node_id(&server);
    let identity = Arc::new(Identity::from_seed(&RELAY_SEED).expect("relay identity"));
    let clock = TestClock::new(START_UNIX_SECS);
    let mut config = RelayConfig::new(
        identity,
        vec![server_key],
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .with_tcp_listen(None)
    .with_limits(RelayLimits::default())
    .with_clock(clock.clone())
    .with_stats_socket(Some(stats_path));
    config.routing_table = routing_table;
    let relay = Relay::bind(config).await.expect("relay bind");
    let relay_key = relay.key();
    (relay, server, server_key, relay_key, clock)
}

#[tokio::test]
async fn stats_socket_exports_exact_per_network_counts_with_owner_only_permissions() {
    let dir = unique_dir("counts");
    let sock = dir.join("stats.sock");
    let (relay, server, _server_key, relay_key, clock) =
        start_relay_with_stats(sock.clone(), None).await;

    let mode = fs::metadata(&sock)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "stats socket must be owner-only (0600)");

    let net_a = NetworkId::from_bytes([0x11; 16]);
    let net_b = NetworkId::from_bytes([0x22; 16]);
    let a1 = TestNode::new(0x01, net_a).await;
    let a2 = TestNode::new(0x02, net_a).await;
    let b1 = TestNode::new(0x03, net_b).await;
    let b2 = TestNode::new(0x04, net_b).await;

    let cluster = support::Cluster {
        relay,
        server,
        server_key: node_id(&keypair(&SERVER_SEED)),
        relay_key,
        clock,
    };
    for node in [&a1, &a2, &b1, &b2] {
        node.authenticate(&cluster, 3600).await.expect("auth");
    }

    // Forward known payload sizes across two isolated networks.
    let secret_payload_a1 = vec![b'A'; 1000];
    let secret_payload_a2 = b"payload-marker-never-in-stats-234".to_vec();
    let secret_payload_b1 = vec![b'B'; 555];

    a1.send_payload(cluster.udp(), a2.id, &secret_payload_a1)
        .await;
    assert!(matches!(
        a2.recv_message().await,
        Some(RelayMessage::Recv(_))
    ));
    a2.send_payload(cluster.udp(), a1.id, &secret_payload_a2)
        .await;
    assert!(matches!(
        a1.recv_message().await,
        Some(RelayMessage::Recv(_))
    ));
    b1.send_payload(cluster.udp(), b2.id, &secret_payload_b1)
        .await;
    assert!(matches!(
        b2.recv_message().await,
        Some(RelayMessage::Recv(_))
    ));

    // Read snapshot while also sending garbage bytes to prove the socket is
    // strictly read-only.
    let (raw, snapshot) = read_snapshot(&sock, true).await;
    assert_eq!(snapshot.version, 1);
    assert_eq!(snapshot.relay, relay_key);
    assert_eq!(snapshot.timestamp_unix, START_UNIX_SECS);
    assert_eq!(
        snapshot.networks,
        vec![
            NetworkStats {
                network: net_a,
                rx_bytes: 1000 + secret_payload_a2.len() as u64,
                tx_bytes: 1000 + secret_payload_a2.len() as u64,
                rx_packets: 2,
                tx_packets: 2,
            },
            NetworkStats {
                network: net_b,
                rx_bytes: 555,
                tx_bytes: 555,
                rx_packets: 1,
                tx_packets: 1,
            },
        ]
    );
    assert!(snapshot.links.is_empty());
    assert!(snapshot.demand.is_empty());

    // Privacy boundary: no client node IDs or payload markers may appear.
    let raw_text = std::str::from_utf8(&raw).expect("utf8");
    for node in [&a1, &a2, &b1, &b2] {
        assert!(
            !raw_text.contains(&node.id.to_hex()),
            "stats output must never expose client node ids"
        );
    }
    assert!(!raw_text.contains("payload-marker-never-in-stats"));

    cluster.relay.shutdown().await;
    assert!(
        !sock.exists(),
        "relay shutdown must remove its statistics socket file"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stats_socket_replaces_stale_socket_and_cleans_staging_dir_in_shared_parent() {
    let dir = unique_dir("stale-shared");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("shared parent mode");
    let sock = dir.join("stats.sock");

    // Create a stale socket file left behind by a crashed process.
    let stale = std::os::unix::net::UnixListener::bind(&sock).expect("bind stale");
    drop(stale);
    assert!(sock.exists());

    let (relay, _server, _server_key, _relay_key, _clock) =
        start_relay_with_stats(sock.clone(), None).await;

    let mode = fs::metadata(&sock).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("stats.sock")]);

    let (_raw, _snap) = read_snapshot(&sock, false).await;
    relay.shutdown().await;
    assert!(!sock.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stats_socket_refuses_non_socket_or_live_socket_and_exports_route_neighbors() {
    let dir = unique_dir("guard");
    let regular = dir.join("not-a-socket");
    fs::write(&regular, b"keep me").expect("write regular file");

    let server = keypair(&SERVER_SEED);
    let server_key = node_id(&server);
    let identity = Arc::new(Identity::from_seed(&RELAY_SEED).expect("relay identity"));
    let config = RelayConfig::new(
        identity.clone(),
        vec![server_key],
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .with_tcp_listen(None)
    .with_stats_socket(Some(regular.clone()));
    assert!(matches!(
        Relay::bind(config).await,
        Err(RelayError::StatsSocket { .. })
    ));
    assert_eq!(
        fs::read(&regular).expect("regular file intact"),
        b"keep me",
        "relay must never unlink a non-socket file"
    );

    // Prepare a signed local routing table with one neighbor relay.
    let neighbor = NodeId::from_bytes([0x77; 32]);
    let relay_key = NodeId::from_bytes(identity.node_key());
    let table = RoutingTable::new(relay_key, 1, START_UNIX_SECS + 3600, vec![neighbor]);
    let mut table_bytes = serde_json::to_vec(&table).expect("encode table");
    let sig = server.sign(&routing_table_signing_input(&table_bytes));
    table_bytes.extend_from_slice(sig.as_ref());
    let table_path = dir.join("routing-table.bin");
    fs::write(&table_path, &table_bytes).expect("write routing table");

    let sock = dir.join("live.sock");
    let (relay, _server, _server_key, _relay_key, _clock) =
        start_relay_with_stats(sock.clone(), Some(table_path)).await;

    // A second relay trying to bind the same live statistics socket must fail.
    let conflict_config = RelayConfig::new(
        identity,
        vec![server_key],
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .with_tcp_listen(None)
    .with_stats_socket(Some(sock.clone()));
    assert!(matches!(
        Relay::bind(conflict_config).await,
        Err(RelayError::StatsSocket { .. })
    ));

    // Wait briefly for the initial routing table poll to load the neighbor.
    let mut loaded = false;
    for _ in 0..20 {
        let (_, snap) = read_snapshot(&sock, false).await;
        if snap.links
            == vec![RelayLinkStats {
                peer: neighbor,
                rtt_p50_us: None,
                rtt_p95_us: None,
                jitter_us: None,
                probes_sent: 0,
                probes_lost: 0,
                bytes: 0,
                packets: 0,
            }]
        {
            loaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(loaded, "signed routing table neighbor must appear in links");

    relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
