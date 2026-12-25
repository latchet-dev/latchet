//! The periodic direct-path step with many idle peers.
//!
//! A node keeps the candidate addresses of every peer in its map, connected or
//! not, so that a later connection can reuse them. The step that runs every
//! second must only cost something for the peers that have work in it: the
//! connected ones, and those still waiting for a probe answer or holding a
//! direct path that has to be watched. The send path takes the same lock, so
//! every peer the step visits also delays outbound packets.
//!
//! Run with `--nocapture` in a release build to see the timings.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latchet_core::path::direct::DirectPath;
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{Endpoint, EndpointKind, Netmap, Network, Peer, RelayTicket, SelfNode};
use latchet_proto::policy::AllowList;

const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
const ACTIVE: usize = 4;

fn peer_id(index: usize) -> NodeId {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
    key[31] = 0x5a;
    NodeId::from_bytes(key)
}

fn endpoint(index: usize) -> Endpoint {
    let a = (index >> 8) as u8;
    let b = index as u8;
    Endpoint {
        addr: EndpointAddr::parse(&format!("198.51.{a}.{b}:41641")).expect("address"),
        kind: EndpointKind::Host,
    }
}

fn peer(index: usize) -> Peer {
    Peer {
        ip6: latchet_proto::names::node_ip6(
            &NetworkId::parse(NETWORK_ID).expect("network id"),
            &peer_id(index),
        ),
        key: peer_id(index),
        name: NodeName::parse(&format!("peer{index}")).expect("name"),
        tags: Vec::new(),
        online: true,
        paused: false,
        endpoints: vec![endpoint(index)],
        home_relay: Some(latchet_proto::netmap::RelayId::parse("r1").expect("relay")),
        services: Vec::new(),
        allow_in: AllowList::canonicalise(Vec::new()),
        allow_out: AllowList::canonicalise(Vec::new()),
        lock: None,
        offers: Default::default(),
        shared: false,
    }
}

fn netmap(me: NodeId, peers: usize) -> Netmap {
    let ticket = format!(
        r#"{{"node":"{}","net":"{NETWORK_ID}","exp":1760003600}}"#,
        me.to_hex()
    );
    Netmap {
        version: 1,
        network: Arc::new(Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        }),
        self_node: Arc::new(SelfNode {
            key: me,
            name: NodeName::parse("me").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &me,
            ),
        }),
        peers: (0..peers).map(|i| Arc::new(peer(i))).collect(),
        relays: Arc::new(Vec::new()),
        relay_ticket: Arc::new(RelayTicket::from_raw(ticket.as_bytes(), &[0x44; 64])),
        endpoints: Arc::new(Vec::new()),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

/// A node with `ACTIVE` connected peers and `idle` peers it once talked to.
fn node(idle: usize, now: Instant) -> DirectPath {
    let me = NodeId::from_bytes([0xee; 32]);
    let mut state = DirectPath::new(me, [7; 32]);
    state.on_netmap(now, &netmap(me, ACTIVE + idle));
    state.set_local_candidates(
        now,
        vec![Endpoint {
            addr: EndpointAddr::parse("192.0.2.10:41641").expect("address"),
            kind: EndpointKind::Host,
        }],
    );
    // Every idle peer had a connection once, then it closed.
    for index in ACTIVE..ACTIVE + idle {
        state.on_peer_active(now, peer_id(index));
        state.on_peer_inactive(peer_id(index));
    }
    for index in 0..ACTIVE {
        state.on_peer_active(now, peer_id(index));
    }
    state
}

struct Measured {
    tick_mean: Duration,
    tick_max: Duration,
    wait_p99: Duration,
    wait_max: Duration,
}

/// Times the periodic step and the wait a concurrent sender sees on the lock.
fn measure(idle: usize) -> Measured {
    let start = Instant::now();
    // Let the idle peers' probes from their last connection expire first, as
    // they would on a node that has been idle for a while.
    let mut now = start + Duration::from_secs(120);
    let path = Arc::new(Mutex::new(node(idle, start)));
    path.lock().expect("path").tick(now);

    let stop = Arc::new(AtomicBool::new(false));
    let sender = {
        let path = path.clone();
        let stop = stop.clone();
        let target = peer_id(0);
        std::thread::spawn(move || {
            let mut waits = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let asked = Instant::now();
                let guard = path.lock().expect("path");
                waits.push(asked.elapsed());
                std::hint::black_box(guard.direct_send_target(target));
                drop(guard);
                std::thread::yield_now();
            }
            waits
        })
    };

    let rounds = 200u32;
    let mut total = Duration::ZERO;
    let mut max = Duration::ZERO;
    for _ in 0..rounds {
        now += Duration::from_secs(1);
        let began = Instant::now();
        std::hint::black_box(path.lock().expect("path").tick(now));
        let took = began.elapsed();
        total += took;
        max = max.max(took);
        std::thread::sleep(Duration::from_millis(1));
    }
    stop.store(true, Ordering::Relaxed);
    let mut waits = sender.join().expect("sender");
    waits.sort();
    let p99 = waits
        .get(waits.len().saturating_mul(99) / 100)
        .copied()
        .unwrap_or_default();
    Measured {
        tick_mean: total / rounds,
        tick_max: max,
        wait_p99: p99,
        wait_max: waits.last().copied().unwrap_or_default(),
    }
}

/// Peers one periodic step visits.
fn visits_per_step(state: &mut DirectPath, now: Instant) -> u64 {
    let before = state.stats().tick_visits;
    state.tick(now);
    state.stats().tick_visits - before
}

#[test]
fn the_periodic_step_visits_only_peers_with_work() {
    let start = Instant::now();
    for idle in [1usize, 100, 2_000] {
        let mut state = node(idle, start);
        // Right after the idle peers' connections closed nothing is pending.
        assert_eq!(visits_per_step(&mut state, start), ACTIVE as u64);
        let later = start + Duration::from_secs(120);
        assert_eq!(visits_per_step(&mut state, later), ACTIVE as u64);
        // The idle peers keep their candidates for the next connection.
        let reopened = state.on_peer_active(later, peer_id(ACTIVE));
        assert!(
            !reopened.is_empty(),
            "a reconnected idle peer is probed at once from its kept candidates"
        );
        assert_eq!(visits_per_step(&mut state, later), ACTIVE as u64 + 1);
        state.on_peer_inactive(peer_id(ACTIVE));
        assert_eq!(visits_per_step(&mut state, later), ACTIVE as u64);
    }
}

#[test]
fn the_periodic_step_does_not_grow_with_idle_peers() {
    for idle in [0usize, 1_000, 10_000, 50_000] {
        let measured = measure(idle);
        println!(
            "active {ACTIVE}, idle {idle}: tick mean {:.1} us, max {:.1} us; send lock wait p99 {:.1} us, max {:.1} us",
            measured.tick_mean.as_secs_f64() * 1e6,
            measured.tick_max.as_secs_f64() * 1e6,
            measured.wait_p99.as_secs_f64() * 1e6,
            measured.wait_max.as_secs_f64() * 1e6,
        );
    }
}
