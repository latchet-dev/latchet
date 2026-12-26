// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Scale regression tests for `SessionTable::count_in_net` and `NetworkTable::prune`
//! at default platform-relay limits (10,000 sessions and 10,000 networks).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_relay_core::limit::NETWORK_IDLE_MS;
use latchet_relay_core::{ForwardLimits, NetworkTable, Session, SessionTable, SourceKey};

fn net_id(i: u32) -> NetworkId {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(&i.to_be_bytes());
    NetworkId::from_bytes(bytes)
}

fn node_id(i: u32) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&i.to_be_bytes());
    NodeId::from_bytes(bytes)
}

fn source_key(i: u32) -> SourceKey {
    let ip = Ipv4Addr::new(
        10,
        ((i >> 16) & 0xff) as u8,
        ((i >> 8) & 0xff) as u8,
        (i & 0xff) as u8,
    );
    SourceKey::Udp(SocketAddr::from((ip, 10_000 + (i % 50_000) as u16)))
}

#[test]
fn ten_thousand_sessions_and_networks_stay_linear_and_constant_time() {
    const SESSIONS: u32 = 10_000;
    const NETWORKS: u32 = 10_000;

    let limits = ForwardLimits {
        max_sessions: SESSIONS as usize,
        network_max_sessions: 1_000,
        network_table_capacity: NETWORKS as usize,
        ..ForwardLimits::default()
    };

    let mut sessions = SessionTable::new(limits.max_sessions);
    let mut networks = NetworkTable::new(limits);

    for i in 0..NETWORKS {
        assert!(networks.allow_session(net_id(i), 0, 0));
    }
    for i in 0..SESSIONS {
        let net = net_id(i % (NETWORKS / 2));
        let session = Session::new(node_id(i), net, 0, u64::MAX, (), &limits);
        sessions.insert(source_key(i), session);
    }

    assert_eq!(sessions.len(), SESSIONS as usize);
    assert_eq!(sessions.networks_in_use().count(), (NETWORKS / 2) as usize);

    // 10,000 count_in_net lookups (simulating a full-capacity reconnect storm).
    let t_count = Instant::now();
    let mut total_count = 0usize;
    for i in 0..SESSIONS {
        total_count += sessions.count_in_net(net_id(i % NETWORKS));
    }
    let count_elapsed = t_count.elapsed();
    assert_eq!(total_count, SESSIONS as usize);

    // Housekeeping prune at 10,000 idle networks with 5,000 live and 5,000 dead.
    let now_ms = NETWORK_IDLE_MS + 1;
    let mut predicate_calls = 0usize;
    let t_prune = Instant::now();
    networks.prune(now_ms, |net| {
        predicate_calls += 1;
        sessions.count_in_net(net) > 0
    });
    let prune_elapsed = t_prune.elapsed();

    assert_eq!(predicate_calls, NETWORKS as usize);
    assert_eq!(networks.len(), (NETWORKS / 2) as usize);

    println!(
        "[OPTIMIZED 10k] count_in_net x10k = {:.3}ms (sum={total_count}), prune(10k nets, 10k sessions) = {:.3}ms (remaining={})",
        count_elapsed.as_secs_f64() * 1000.0,
        prune_elapsed.as_secs_f64() * 1000.0,
        networks.len(),
    );

    // O(1) count_in_net and O(N) predicate prune finish in a few milliseconds even in
    // unoptimized debug builds; O(S^2) / O(N*S) linear scans exceed this bound by orders
    // of magnitude.
    let max_budget = Duration::from_millis(250);
    assert!(
        count_elapsed < max_budget,
        "10k count_in_net lookups took {:?}, exceeding {:?} (linear scan regression?)",
        count_elapsed,
        max_budget
    );
    assert!(
        prune_elapsed < max_budget,
        "10k NetworkTable::prune took {:?}, exceeding {:?} (linear scan regression?)",
        prune_elapsed,
        max_budget
    );
}
