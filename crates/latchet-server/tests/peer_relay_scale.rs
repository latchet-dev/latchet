// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Scale benchmark harness for peer-relay control plane (`latchet-server`).
//!
//! Run with:
//! `cargo test --release -p latchet-server --test peer_relay_scale -- --ignored --nocapture`

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use latchet_control::peer_relay::{compute_network_assignments, NodeSnapshot, RuntimeNodeState};
use latchet_proto::control::DirectPeerPath;
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{Endpoint, EndpointKind, RelayId};

fn read_rss_kb() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb) = rest.split_whitespace().next() {
                if let Ok(v) = kb.parse::<u64>() {
                    return v;
                }
            }
        }
    }
    0
}

fn read_cpu_secs() -> f64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let Some(after_comm) = stat.rsplit_once(')') else {
        return 0.0;
    };
    let fields: Vec<&str> = after_comm.1.split_whitespace().collect();
    if fields.len() < 13 {
        return 0.0;
    }
    let utime: u64 = fields[11].parse().unwrap_or(0);
    let stime: u64 = fields[12].parse().unwrap_or(0);
    (utime + stime) as f64 / 100.0
}

fn node_key(i: usize) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
    k[8] = 0xA5;
    k
}

fn make_endpoint(i: usize) -> Endpoint {
    let a = ((i >> 16) & 0xff) as u8;
    let b = ((i >> 8) & 0xff) as u8;
    let c = (i & 0xff) as u8;
    Endpoint {
        addr: EndpointAddr::new(
            Ipv4Addr::new(198, 51 ^ a, b, c.max(1)),
            40000 + (i % 10000) as u16,
        ),
        kind: EndpointKind::Host,
    }
}

#[test]
#[ignore]
fn bench_compute_network_assignments() {
    let net = NetworkId::from_bytes([0x42; 16]);
    let relay_id = RelayId::parse("r1").unwrap();

    for &(n, r, deg, label) in &[
        (200usize, 60usize, 199usize, "200n/60r allow-all"),
        (500, 150, 499, "500n/150r allow-all"),
        (1000, 300, 16, "1000n/300r deg=16"),
        (1000, 300, 999, "1000n/300r allow-all"),
        (5000, 1000, 16, "5000n/1000r deg=16"),
    ] {
        let ids: Vec<NodeId> = (0..n).map(|i| NodeId::from_bytes(node_key(i))).collect();
        let mut nodes = Vec::with_capacity(n);
        let mut runtimes = std::collections::HashMap::with_capacity(n);
        for i in 0..n {
            let mut visible = Vec::with_capacity(deg.min(n - 1));
            if deg >= n - 1 {
                for (j, id) in ids.iter().enumerate() {
                    if j != i {
                        visible.push(*id);
                    }
                }
            } else {
                for step in 1..=deg {
                    visible.push(ids[(i + step) % n]);
                }
            }
            nodes.push(NodeSnapshot {
                id: ids[i],
                online: true,
                paused: false,
                admin_excluded: false,
                endpoints: vec![make_endpoint(i)],
                home_relay: Some(relay_id.clone()),
                visible_peers: visible,
            });
            let mut direct_peers = Vec::new();
            for step in 1..=4usize {
                direct_peers.push(DirectPeerPath {
                    peer: ids[(i + step) % n],
                    rtt_ms: (10 + (step as u16) * 2),
                });
            }
            direct_peers.sort_by_key(|p| *p.peer.as_bytes());
            runtimes.insert(
                ids[i],
                RuntimeNodeState {
                    capable: true,
                    offer_host: i < r,
                    direct_peers,
                    udp_relay_ok: true,
                    control_ip: Some(IpAddr::V4(Ipv4Addr::new(
                        198,
                        51,
                        ((i >> 8) & 0xff) as u8,
                        ((i & 0xff) as u8).max(1),
                    ))),
                    ..Default::default()
                },
            );
        }

        let rss_before = read_rss_kb();
        let cpu_before = read_cpu_secs();
        let t0 = Instant::now();
        let assignments = compute_network_assignments(net, true, &nodes, &runtimes, Instant::now());
        let elapsed = t0.elapsed();
        let cpu_after = read_cpu_secs();
        let rss_after = read_rss_kb();
        println!(
            "[compute_network_assignments] {label}: wall={:.2}ms cpu={:.2}ms rss={}KiB (delta={}KiB) assignments={}",
            elapsed.as_secs_f64() * 1000.0,
            (cpu_after - cpu_before) * 1000.0,
            rss_after,
            rss_after as i64 - rss_before as i64,
            assignments.len(),
        );
    }
}
