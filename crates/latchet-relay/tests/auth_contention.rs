// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Regression tests and reproducible benchmark for concurrent UDP forwarding
//! under `RELAY_AUTH` bursts.
//!
//! Run the benchmark with:
//! `cargo test --release -p latchet-relay --test auth_contention bench_udp_forwarding_under_concurrent_auth_burst -- --ignored --nocapture`

mod support;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet_proto::identity::NodeId;
use latchet_proto::relay::{
    encode_tcp_frame, AuthErrCode, Hello, RelayMessage, Send as RelaySend, RELAY_AUTH, RELAY_HELLO,
};
use latchet_relay::RelayLimits;
use support::{expect_auth_err, expect_recv, network, Cluster, TcpNode, TestNode};

fn high_capacity_limits() -> RelayLimits {
    RelayLimits {
        max_sessions: 4_096,
        network_max_sessions: 4_096,
        session_packets_per_sec: 1_000_000,
        session_packets_burst: 1_000_000,
        session_bytes_per_sec: 1_000_000_000,
        session_bytes_burst: 1_000_000_000,
        network_bytes_per_sec: 1_000_000_000,
        network_bytes_burst: 1_000_000_000,
        total_bytes_per_sec: 0,
        total_bytes_burst: 0,
        preauth_packets_per_sec: 1_000_000,
        preauth_packets_burst: 1_000_000,
        hellos_per_sec: 1_000_000,
        hellos_burst: 1_000_000,
        auth_failures_per_minute: 1_000_000,
        source_table_capacity: 4_096,
        ..RelayLimits::default()
    }
}

struct PreparedAuthClient {
    node: TestNode,
    auth_bytes: Vec<u8>,
}

async fn prepare_auth_clients(cluster: &Cluster, count: usize) -> Vec<PreparedAuthClient> {
    let mut clients = Vec::with_capacity(count);
    let exp = cluster.clock.unix_secs() + 3600;
    for index in 0..count {
        let seed_byte = 0x80u8.wrapping_add((index % 120) as u8);
        let node = cluster.node(seed_byte, network()).await;
        let challenge = node.challenge(cluster.udp()).await;
        let auth_bytes = node.auth(
            &cluster.server,
            cluster.relay_key,
            &challenge.cookie,
            network(),
            exp,
        );
        clients.push(PreparedAuthClient { node, auth_bytes });
    }
    clients
}

struct ForwardStats {
    sent: usize,
    received: usize,
    dropped: usize,
    elapsed: Duration,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
}

impl ForwardStats {
    fn pps(&self) -> f64 {
        self.received as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

async fn measure_forwarding(
    relay_addr: std::net::SocketAddr,
    sender: &TestNode,
    receiver: &TestNode,
    total_packets: usize,
    payload_len: usize,
) -> ForwardStats {
    let mut latencies_us = Vec::with_capacity(total_packets);
    let mut payload = vec![0x5au8; payload_len.max(8)];
    let mut recv_buf = [0u8; 2048];
    let mut received = 0usize;
    let mut dropped = 0usize;

    let start_all = Instant::now();
    for seq in 0..total_packets {
        payload[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let wire = RelaySend::encode_parts([0x11; 16], &receiver.id, &payload).expect("encode");
        let t0 = Instant::now();
        sender.send_raw(relay_addr, &wire).await;
        match tokio::time::timeout(
            Duration::from_millis(200),
            receiver.socket.recv_from(&mut recv_buf),
        )
        .await
        {
            Ok(Ok((len, _))) => {
                let elapsed_us = t0.elapsed().as_micros() as u64;
                if let Ok(RelayMessage::Recv(recv)) = RelayMessage::decode(&recv_buf[..len]) {
                    if recv.src == sender.id && recv.payload.len() == payload.len() {
                        received += 1;
                        latencies_us.push(elapsed_us);
                        continue;
                    }
                }
                dropped += 1;
            }
            _ => {
                dropped += 1;
            }
        }
    }
    let elapsed = start_all.elapsed();
    latencies_us.sort_unstable();
    let percentile = |pct: usize| -> u64 {
        if latencies_us.is_empty() {
            return 0;
        }
        let idx = ((latencies_us.len() - 1) * pct) / 100;
        latencies_us[idx]
    };
    ForwardStats {
        sent: total_packets,
        received,
        dropped,
        elapsed,
        p50_us: percentile(50),
        p95_us: percentile(95),
        p99_us: percentile(99),
        max_us: latencies_us.last().copied().unwrap_or(0),
    }
}

#[tokio::test]
async fn undecodable_hello_and_auth_charge_packet_budgets() {
    // 1. Existing-session packet budget: undecodable HELLO and AUTH must still
    // charge `allow_packet`, matching `main`.
    let session_limits = RelayLimits {
        session_packets_per_sec: 1,
        session_packets_burst: 2,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(session_limits).await;

    let hello_node = cluster.node(0x61, network()).await;
    hello_node
        .authenticate(&cluster, 3600)
        .await
        .expect("hello_node auth");
    for _ in 0..2 {
        hello_node
            .send_raw(cluster.udp(), &[RELAY_HELLO, 0x00])
            .await;
    }
    hello_node.keepalive(cluster.udp()).await;
    assert!(
        hello_node.recv_message().await.is_none(),
        "undecodable HELLO must spend the session packet burst"
    );
    cluster.clock.advance(1);
    hello_node.keepalive(cluster.udp()).await;
    assert!(
        matches!(
            hello_node.recv_message().await,
            Some(RelayMessage::KeepaliveAck(_))
        ),
        "session packet budget should refill after advancing the clock"
    );

    let auth_node = cluster.node(0x62, network()).await;
    auth_node
        .authenticate(&cluster, 3600)
        .await
        .expect("auth_node auth");
    for _ in 0..2 {
        auth_node.send_raw(cluster.udp(), &[RELAY_AUTH, 0x00]).await;
    }
    auth_node.keepalive(cluster.udp()).await;
    assert!(
        auth_node.recv_message().await.is_none(),
        "undecodable AUTH must spend the session packet burst"
    );
    cluster.clock.advance(1);
    auth_node.keepalive(cluster.udp()).await;
    assert!(
        matches!(
            auth_node.recv_message().await,
            Some(RelayMessage::KeepaliveAck(_))
        ),
        "session packet budget should refill after advancing the clock"
    );

    // 2. Pre-auth unproven packet budget: undecodable HELLO and AUTH must still
    // charge `preauth.allow_unproven`. With `source_table_capacity = 1` and
    // `preauth_packets_per_sec = 1`, `unproven_packets_burst` is 10_000.
    let preauth_limits = RelayLimits {
        source_table_capacity: 1,
        preauth_packets_per_sec: 1,
        preauth_packets_burst: 1,
        ..RelayLimits::default()
    };
    let preauth_cluster = Cluster::start_with(preauth_limits).await;
    let mut tcp = TcpNode::connect(&preauth_cluster, 0x63, network()).await;

    let bad_hello = encode_tcp_frame(&[RELAY_HELLO, 0x00]).expect("frame");
    let bad_auth = encode_tcp_frame(&[RELAY_AUTH, 0x00]).expect("frame");
    let mut burst = Vec::with_capacity((bad_hello.len() + bad_auth.len()) * 5_000);
    for _ in 0..5_000 {
        burst.extend_from_slice(&bad_hello);
        burst.extend_from_slice(&bad_auth);
    }
    tcp.send_raw_frame(&burst).await;

    // Send a valid HELLO on the same TCP connection so ordering guarantees all
    // 10_000 undecodable frames are processed first.
    let valid_hello = RelayMessage::Hello(Hello {
        nonce: [0x77; 16],
        node: tcp.id,
    });
    tcp.send_message(&valid_hello).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), tcp.recv_message())
            .await
            .is_err(),
        "undecodable pre-auth HELLO and AUTH must exhaust the unproven packet budget"
    );

    preauth_cluster.clock.advance(1);
    tcp.send_message(&valid_hello).await;
    assert!(
        matches!(tcp.recv_message().await, Some(RelayMessage::Challenge(_))),
        "valid HELLO should succeed after the unproven packet budget refills"
    );
}

#[tokio::test]
async fn spoofed_bad_cookie_does_not_spend_preauth_or_session_auth_budgets() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x55, network()).await;
    let (payload, ticket_sig) =
        cluster.ticket(node.id, network(), cluster.clock.unix_secs() + 3600);

    // 1. Pre-auth: 20 BadCookie packets must not exhaust the per-source failure budget (10/min).
    for _ in 0..20 {
        let bad_cookie =
            node.auth_with(&[0xaa; 16], payload.clone(), ticket_sig, cluster.relay_key);
        node.send_raw(cluster.udp(), &bad_cookie).await;
        let reply = node.recv_message().await.expect("bad cookie reply");
        assert_eq!(expect_auth_err(reply), AuthErrCode::BadCookie);
    }
    node.authenticate(&cluster, 3600)
        .await
        .expect("pre-auth BadCookie must not lock out the real client");

    // 2. Existing session: 10 BadCookie packets must not spend the session's allow_auth burst (5).
    for _ in 0..10 {
        let bad_cookie =
            node.auth_with(&[0xbb; 16], payload.clone(), ticket_sig, cluster.relay_key);
        node.send_raw(cluster.udp(), &bad_cookie).await;
        let reply = node.recv_message().await.expect("session bad cookie reply");
        assert_eq!(expect_auth_err(reply), AuthErrCode::BadCookie);
    }
    // All 5 re-auth burst tokens should still be available.
    let challenge = node.challenge(cluster.udp()).await;
    let valid_reauth = node.auth(
        &cluster.server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        cluster.clock.unix_secs() + 3600,
    );
    for attempt in 0..5 {
        node.send_raw(cluster.udp(), &valid_reauth).await;
        assert!(
            matches!(node.recv_message().await, Some(RelayMessage::AuthOk(_))),
            "re-auth {attempt} should succeed because BadCookie must not spend allow_auth"
        );
    }

    // Confirm forwarding still works on the refreshed session.
    let peer = cluster.node(0x56, network()).await;
    peer.authenticate(&cluster, 3600).await.expect("peer auth");
    node.send_payload(cluster.udp(), peer.id, b"after-bad-cookies")
        .await;
    let recv = expect_recv(peer.recv_message().await.expect("recv"));
    assert_eq!(recv.src, NodeId::from_bytes(*node.id.as_bytes()));
    assert_eq!(recv.payload, b"after-bad-cookies");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance benchmark; run explicitly in --release with --ignored --nocapture"]
async fn bench_udp_forwarding_under_concurrent_auth_burst() {
    const TOTAL_PACKETS: usize = 4_000;
    const PAYLOAD_LEN: usize = 256;
    const AUTH_CLIENTS: usize = 512;
    // 1 initial pre-auth + 5 session re-auth burst tokens per client = 6 full
    // Ed25519 verifications + signings per client (3,072 total).
    const AUTHS_PER_CLIENT: usize = 6;

    let cluster = Cluster::start_with(high_capacity_limits()).await;
    let sender = cluster.node(0x41, network()).await;
    let receiver = cluster.node(0x42, network()).await;
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender auth");
    receiver
        .authenticate(&cluster, 3600)
        .await
        .expect("receiver auth");
    let relay_addr = cluster.udp();

    // Warm up sockets and worker tasks.
    let _ = measure_forwarding(relay_addr, &sender, &receiver, 200, PAYLOAD_LEN).await;

    // 1. Uncontended forwarding baseline.
    let uncontended =
        measure_forwarding(relay_addr, &sender, &receiver, TOTAL_PACKETS, PAYLOAD_LEN).await;

    // 2. Forwarding under concurrent multi-client RELAY_AUTH burst.
    let auth_clients = prepare_auth_clients(&cluster, AUTH_CLIENTS).await;
    let stop = Arc::new(AtomicBool::new(false));
    let auth_sent = Arc::new(AtomicUsize::new(0));
    let auth_ok = Arc::new(AtomicUsize::new(0));

    let mut auth_tasks = Vec::new();
    let chunk_size = (auth_clients.len() / 4).max(1);
    let mut iter = auth_clients.into_iter();
    for _ in 0..4 {
        let chunk: Vec<PreparedAuthClient> = iter.by_ref().take(chunk_size).collect();
        if chunk.is_empty() {
            continue;
        }
        let stop_flag = Arc::clone(&stop);
        let sent_ctr = Arc::clone(&auth_sent);
        let ok_ctr = Arc::clone(&auth_ok);
        auth_tasks.push(tokio::spawn(async move {
            let mut recv_buf = [0u8; 512];
            for _round in 0..AUTHS_PER_CLIENT {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                for client in &chunk {
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    client.node.send_raw(relay_addr, &client.auth_bytes).await;
                    sent_ctr.fetch_add(1, Ordering::Relaxed);
                    // Non-blocking drain to count AuthOk replies without stalling the burst.
                    while let Ok((len, _)) = client.node.socket.try_recv_from(&mut recv_buf) {
                        if matches!(
                            RelayMessage::decode(&recv_buf[..len]),
                            Ok(RelayMessage::AuthOk(_))
                        ) {
                            ok_ctr.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
            // Drain any remaining AuthOk replies briefly after the burst finishes.
            let drain_deadline = Instant::now() + Duration::from_millis(20);
            while Instant::now() < drain_deadline {
                let mut got_any = false;
                for client in &chunk {
                    while let Ok((len, _)) = client.node.socket.try_recv_from(&mut recv_buf) {
                        got_any = true;
                        if matches!(
                            RelayMessage::decode(&recv_buf[..len]),
                            Ok(RelayMessage::AuthOk(_))
                        ) {
                            ok_ctr.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if !got_any {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        }));
    }

    // Let the auth burst ramp up briefly before measuring.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let contended =
        measure_forwarding(relay_addr, &sender, &receiver, TOTAL_PACKETS, PAYLOAD_LEN).await;

    stop.store(true, Ordering::Relaxed);
    for task in auth_tasks {
        task.await.expect("auth task");
    }

    println!("=== UDP RELAY_SEND Uncontended ===");
    println!(
        "sent={} received={} dropped={} elapsed_ms={:.1} throughput_pps={:.0} p50_us={} p95_us={} p99_us={} max_us={}",
        uncontended.sent,
        uncontended.received,
        uncontended.dropped,
        uncontended.elapsed.as_secs_f64() * 1000.0,
        uncontended.pps(),
        uncontended.p50_us,
        uncontended.p95_us,
        uncontended.p99_us,
        uncontended.max_us,
    );
    println!("=== UDP RELAY_SEND Under Concurrent RELAY_AUTH Burst ===");
    println!(
        "sent={} received={} dropped={} elapsed_ms={:.1} throughput_pps={:.0} p50_us={} p95_us={} p99_us={} max_us={} auth_sent={} auth_ok={}",
        contended.sent,
        contended.received,
        contended.dropped,
        contended.elapsed.as_secs_f64() * 1000.0,
        contended.pps(),
        contended.p50_us,
        contended.p95_us,
        contended.p99_us,
        contended.max_us,
        auth_sent.load(Ordering::Relaxed),
        auth_ok.load(Ordering::Relaxed),
    );
}
