// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! One simulated minute per phase. Use a fresh process per network size.
use super::*;
use latchet_proto::control::DirectPeerPath;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{EndpointKind, RelayId};
use std::net::Ipv4Addr;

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

fn key(i: usize) -> [u8; 32] {
    node_key(i as u32 + 1)
}
#[test]
#[ignore]
fn relay_workload() {
    let (n, r) = size();
    let enabled = std::env::var_os("DISABLED").is_none();
    let (dir, server) = loaded_server("relay-load", n as u32);
    let mut rxs = Vec::new();
    let net = server.lock().network.id;
    {
        let mut state = server.lock();
        state.config.peer_relay_enabled = enabled;
        for (i, node) in state.nodes.iter_mut().enumerate() {
            node.online = true;
            node.endpoints = vec![Endpoint {
                kind: EndpointKind::Host,
                addr: EndpointAddr::new(
                    Ipv4Addr::new(198, 51, (i >> 8) as u8, i as u8),
                    40000 + i as u16,
                ),
            }];
            node.home_relay = Some(RelayId::parse("r1").unwrap());
        }
    }
    for i in 0..n {
        rxs.push(server.subscribe_peer_relay(&net, key(i)).unwrap());
        server.peer_relay.lock().unwrap().runtimes.insert(
            NodeId::from_bytes(key(i)),
            RuntimeNodeState {
                capable: true,
                offer_host: i < r,
                ..Default::default()
            },
        );
    }
    let start = Instant::now();
    let cpu = read_cpu_secs();
    server.reconcile_peer_relays(false);

    let mut hosts = 0;
    let mut initial = 0;
    let mut bytes = 0;
    for rx in &mut rxs {
        let PushEvent::PeerRelays(ev) = rx.try_recv().expect("initial snapshot") else {
            panic!("expected peer_relays")
        };
        hosts += usize::from(ev.host_allowed);
        initial += ev.relays.len();
        bytes += serde_json::to_vec(&ev).unwrap().len();
    }
    println!("initial n={n} r={r} enabled={enabled} hosts={hosts} signatures={initial} bytes={bytes} wall={:?} cpu={} rss={}",start.elapsed(),read_cpu_secs()-cpu,read_rss_kb());
    assert_eq!(hosts, if enabled { r } else { 0 });
    assert_eq!(initial, if enabled { 4 * n } else { 0 });
    for churn in [false, true] {
        let mut latency = Vec::new();
        let mut pushes = 0;
        let mut bytes = 0;
        let mut sigs = 0;
        let mut reports = 0;
        let start = Instant::now();
        let cpu = read_cpu_secs();
        let mut events = 0;
        for i in 0..n {
            // Announce a live UDP session with a changing RTT to a non-host.
            let peer = if i == n - 1 { n - 2 } else { n - 1 };
            let params = ReportPathsParams {
                udp_relay_ok: true,
                direct_peers: vec![DirectPeerPath {
                    peer: NodeId::from_bytes(key(peer)),
                    rtt_ms: 10 + u16::from(churn),
                }],
            };
            server.report_paths(key(i), params).unwrap();
            reports += 1;
            if churn && i < r / 10 {
                for offer_host in [false, true] {
                    let params = SetPeerRelayParams {
                        capable: true,
                        offer_host,
                    };
                    let t = Instant::now();
                    server
                        .set_peer_relay(key(i), params, "198.51.0.1:40000".parse().unwrap())
                        .unwrap();
                    events += 1;
                    for rx in &mut rxs {
                        while let Ok(PushEvent::PeerRelays(ev)) = rx.try_recv() {
                            latency.push(t.elapsed().as_micros());
                            pushes += 1;
                            bytes += serde_json::to_vec(&ev).unwrap().len();
                            sigs += ev.relays.len();
                        }
                    }
                }
            }
            if start.elapsed().as_secs() >= 60 {
                break;
            }
        }
        for rx in &mut rxs {
            while let Ok(PushEvent::PeerRelays(ev)) = rx.try_recv() {
                pushes += 1;
                bytes += serde_json::to_vec(&ev).unwrap().len();
                sigs += ev.relays.len();
            }
        }
        latency.sort_unstable();
        let p99 = latency.get(latency.len() * 99 / 100);
        println!("phase n={n} r={r} enabled={enabled} churn={churn} reports={reports} events={events} elapsed={:?} cpu_s={} rss_kib={} pushes={pushes} sigs={sigs} bytes={bytes} p99us={p99:?}",start.elapsed(),read_cpu_secs()-cpu,read_rss_kb());
    }
    drop(server);
    std::fs::remove_dir_all(dir).unwrap();
}
fn size() -> (usize, usize) {
    if std::env::var_os("SCALE_LARGE").is_some() {
        (5000, 1000)
    } else {
        (1000, 300)
    }
}
