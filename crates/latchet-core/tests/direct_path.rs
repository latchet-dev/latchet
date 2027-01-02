//! Tests for the direct path state machine.
//!
//! No real network is involved. The state machines are driven by hand: every
//! datagram they want to send is captured and delivered to the other side, so a
//! whole probing handshake can be stepped deterministically. Time is injected as
//! Instants; the only wall clock value used is the UNIX timestamp that the path
//! messages carry.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_core::path::direct::{
    DatagramTarget, DirectPath, Outbound, DIRECT_BLACKHOLE_COOLDOWN, DIRECT_DEAD_AFTER,
    DIRECT_QUIC_BLACKHOLE_AFTER, DUAL_SEND_WINDOW, FLOW_GRACE, MAX_CANDIDATES, PROBE_INTERVAL,
    SUSPECT_WINDOW, TIMESTAMP_WINDOW_SECS,
};
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{
    Endpoint, EndpointKind, Netmap, Network, PathKind, Peer, RelayTicket, SelfNode,
};
use latchet_proto::path::{Callme, Candidate, Ping, Pong};
use latchet_proto::policy::AllowList;
use ring::signature::{Ed25519KeyPair, KeyPair};

const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
const RELAY: &str = "203.0.113.250:7301";

/// One node with the key material its state machine signs with.
struct Node {
    id: NodeId,
    seed: [u8; 32],
    addr: EndpointAddr,
    state: DirectPath,
}

impl Node {
    fn new(seed_byte: u8, addr: &str) -> Self {
        let seed = [seed_byte; 32];
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).expect("key");
        let id = NodeId::from_slice(key_pair.public_key().as_ref()).expect("node id");
        Self {
            id,
            seed,
            addr: address(addr),
            state: DirectPath::new(id, seed),
        }
    }

    fn sign(&self, bytes: &[u8]) -> [u8; 64] {
        let key_pair = Ed25519KeyPair::from_seed_unchecked(self.seed.as_slice()).expect("key");
        let mut signature = [0u8; 64];
        signature.copy_from_slice(key_pair.sign(bytes).as_ref());
        signature
    }
}

/// A QUIC datagram from `source` that the QUIC engine then authenticated, the
/// way the path layer sees it: a mark before decryption, then a read of the
/// engine's progress showing new frames and nothing relayed to explain them.
fn authenticated_quic(state: &mut DirectPath, at: Instant, source: EndpointAddr, len: usize) {
    static FRAMES: AtomicU64 = AtomicU64::new(1);
    let Some(peer) = state.peer_for_direct_addr(source) else {
        return;
    };
    let frames = FRAMES.fetch_add(2, Ordering::Relaxed);
    let micros = Duration::from_micros;
    state.on_quic_authenticated(at - micros(2), peer, Some((frames, 0)));
    state.on_quic_authenticated(at - micros(1), peer, Some((frames, 0)));
    state.on_direct_quic(at, source, len);
    state.on_quic_authenticated(at, peer, Some((frames + 1, 0)));
}

fn address(text: &str) -> EndpointAddr {
    EndpointAddr::parse(text).expect("address")
}

fn relay_addr() -> EndpointAddr {
    address(RELAY)
}

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn host(text: &str) -> Endpoint {
    Endpoint {
        addr: address(text),
        kind: EndpointKind::Host,
    }
}

fn reflexive(text: &str) -> Endpoint {
    Endpoint {
        addr: address(text),
        kind: EndpointKind::Reflexive,
    }
}

fn manual(text: &str) -> Endpoint {
    Endpoint {
        addr: address(text),
        kind: EndpointKind::Manual,
    }
}

fn peer_entry(index: usize, node: &Node, endpoints: &[Endpoint], home_relay: Option<&str>) -> Peer {
    Peer {
        ip6: latchet_proto::names::node_ip6(
            &NetworkId::parse(NETWORK_ID).expect("network id"),
            &node.id,
        ),
        key: node.id,
        name: NodeName::parse(&format!("peer{index}")).expect("name"),
        tags: Vec::new(),
        online: true,
        paused: false,
        endpoints: endpoints.to_vec(),
        home_relay: home_relay.map(|id| latchet_proto::netmap::RelayId::parse(id).expect("relay")),
        services: Vec::new(),
        allow_in: AllowList::canonicalise(Vec::new()),
        allow_out: AllowList::canonicalise(Vec::new()),
        lock: None,
        offers: Default::default(),
        shared: false,
    }
}

fn netmap(me: &Node, peers: Vec<Peer>) -> Netmap {
    let ticket = format!(
        r#"{{"node":"{}","net":"{NETWORK_ID}","exp":1760003600}}"#,
        me.id.to_hex()
    );
    Netmap {
        version: 1,
        network: Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: me.id,
            name: NodeName::parse("me").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &me.id,
            ),
        },
        peers,
        relays: Vec::new(),
        relay_ticket: RelayTicket::from_raw(ticket.as_bytes(), &[0x44; 64]),
        endpoints: Vec::new(),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

fn map_with(me: &Node, peer: &Node, endpoints: &[Endpoint]) -> Netmap {
    netmap(me, vec![peer_entry(0, peer, endpoints, Some("r1"))])
}

/// Builds a signed PING from one node to another.
fn ping(node: &Node, to: NodeId, tx_id: [u8; 12], ts: u64, target: EndpointAddr) -> Vec<u8> {
    let mut message = Ping::new(tx_id, node.id, to, ts, target);
    message.sig = node.sign(&message.signing_bytes());
    message.encode()
}

/// Builds the PONG that answers a PING, carrying the address it was seen from.
fn answer_ping(ponger: &Node, ping_bytes: &[u8], observed: EndpointAddr) -> Vec<u8> {
    let ping = Ping::decode(ping_bytes).expect("ping");
    let mut pong = Pong::new(ping.tx_id, ponger.id, ping.from, observed);
    pong.sig = ponger.sign(&pong.signing_bytes());
    pong.encode()
}

/// Builds a signed CALLME from one node to another.
fn callme(node: &Node, to: NodeId, ts: u64, candidates: Vec<Endpoint>) -> Vec<u8> {
    let candidates: Vec<Candidate> = candidates
        .into_iter()
        .map(|endpoint| Candidate {
            kind: endpoint.kind,
            addr: endpoint.addr,
        })
        .collect();
    let mut message = Callme::new(node.id, to, ts, candidates);
    message.sig = node.sign(&message.signing_bytes().expect("candidates"));
    message.encode().expect("callme")
}

/// The PING datagram that was sent to one candidate address.
fn ping_to(outbounds: &[Outbound], addr: EndpointAddr) -> Vec<u8> {
    outbounds
        .iter()
        .find_map(|outbound| match outbound {
            Outbound::Direct { to, datagram } if *to == addr => Some(datagram.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no direct datagram to {addr}"))
}

/// Every direct destination in one batch of outbounds.
fn direct_targets(outbounds: &[Outbound]) -> Vec<EndpointAddr> {
    outbounds
        .iter()
        .filter_map(|outbound| match outbound {
            Outbound::Direct { to, .. } => Some(*to),
            _ => None,
        })
        .collect()
}

/// PONGs among the outbound messages. A peer in the map is also probed back
/// on its first PING, so the PONG count is what says a PING was answered.
fn pongs(outbounds: &[Outbound]) -> usize {
    outbounds
        .iter()
        .filter(|out| match out {
            Outbound::Direct { datagram, .. } | Outbound::Relay { datagram, .. } => {
                Pong::decode(datagram).is_ok()
            }
        })
        .count()
}

fn has_relay_callme(outbounds: &[Outbound]) -> bool {
    outbounds.iter().any(|outbound| match outbound {
        Outbound::Relay { datagram, .. } => {
            matches!(
                latchet_proto::path::PathMessage::decode(datagram),
                Ok(latchet_proto::path::PathMessage::Callme(_))
            )
        }
        _ => false,
    })
}

/// The label a path is reported under.
fn path_label(state: &DirectPath, peer: NodeId) -> String {
    match state.path_to(peer) {
        Some(PathKind::Direct) => "direct".to_owned(),
        Some(other) => other.to_string(),
        None => "none".to_owned(),
    }
}

/// Delivers one batch of outbounds from one node to its only peer.
fn deliver(
    sender: &Node,
    receiver: &mut Node,
    outbounds: Vec<Outbound>,
    now: Instant,
) -> Vec<Outbound> {
    let mut replies = Vec::new();
    for outbound in outbounds {
        match outbound {
            Outbound::Direct { datagram, .. } => {
                replies.extend(receiver.state.on_path_datagram(now, sender.addr, &datagram));
            }
            Outbound::Relay { to, datagram } => {
                assert_eq!(to, receiver.id, "relayed message for the wrong node");
                replies.extend(receiver.state.on_relay_datagram(
                    now,
                    relay_addr(),
                    sender.id,
                    &datagram,
                ));
            }
        }
    }
    replies
}

#[test]
fn local_candidates_are_filtered_ordered_and_capped() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    assert_eq!(me.state.take_local_change(), None);

    me.state.set_local_candidates(
        now,
        vec![
            host("127.0.0.1:4000"),
            host("169.254.1.1:4000"),
            host("0.0.0.0:4000"),
            host("224.0.0.1:4000"),
            host("255.255.255.255:4000"),
            host("198.51.100.1:4000"),
            manual("198.51.100.3:4000"),
            reflexive("198.51.100.4:4000"),
            reflexive("198.51.100.2:4000"),
        ],
    );
    let published = me.state.local_candidates();
    assert_eq!(
        published,
        vec![
            reflexive("198.51.100.2:4000"),
            reflexive("198.51.100.4:4000"),
            manual("198.51.100.3:4000"),
            host("198.51.100.1:4000"),
        ]
    );
    // Unusable addresses never reach the published set.
    assert!(published.iter().all(|endpoint| match endpoint.addr.ip() {
        std::net::IpAddr::V4(v4) =>
            v4.octets()[0] != 0 && !v4.is_loopback() && !v4.is_link_local() && !v4.is_multicast(),
        std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_multicast(),
    }));
    let change = me.state.take_local_change().expect("local change");
    assert_eq!(change, published);
    assert_eq!(me.state.take_local_change(), None);

    // The published set is capped at the protocol limit.
    let many: Vec<Endpoint> = (0..24)
        .map(|index| host(&format!("198.51.100.{}:4000", index + 1)))
        .collect();
    me.state.set_local_candidates(now, many);
    assert_eq!(me.state.local_candidates().len(), MAX_CANDIDATES);
}

#[test]
fn peer_candidates_are_filtered_and_capped() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let mut peer = Node::new(2, "198.51.100.20:5000");
    peer.addr = address("198.51.100.20:5000");
    let now = Instant::now();
    let mut endpoints = vec![
        host("127.0.0.1:5000"),
        host("169.254.1.1:5000"),
        host("0.0.0.0:5000"),
        host("224.0.0.1:5000"),
    ];
    for index in 0..20 {
        endpoints.push(host(&format!("203.0.113.{}:5000", index + 1)));
    }
    me.state.on_netmap(now, &map_with(&me, &peer, &endpoints));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(now, peer.id);
    let targets = direct_targets(&outbounds);
    assert!(
        targets.len() <= MAX_CANDIDATES,
        "probed {} candidates",
        targets.len()
    );
    for target in &targets {
        assert!(!target.ip().is_loopback());
        assert!(!target.ip().is_unspecified());
        assert!(!target.ip().is_multicast());
        match target.ip() {
            std::net::IpAddr::V4(v4) => {
                assert!(!v4.is_link_local());
                assert_ne!(v4.octets(), [255, 255, 255, 255]);
            }
            std::net::IpAddr::V6(v6) => assert!(!v6.is_unicast_link_local()),
        }
    }
}

#[test]
fn ping_is_answered_only_when_valid() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let stranger = Node::new(3, "198.51.100.30:6000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));
    let tx = [7u8; 12];

    // Unknown sender: dropped before any signature work.
    let unknown = ping(&stranger, me.id, tx, unix_now(), me.addr);
    assert!(me
        .state
        .on_path_datagram(now, stranger.addr, &unknown)
        .is_empty());
    assert!(me.state.stats().dropped_not_in_map >= 1);

    // Addressed to another node.
    let misaddressed = ping(&peer, stranger.id, tx, unix_now(), me.addr);
    assert!(me
        .state
        .on_path_datagram(now, peer.addr, &misaddressed)
        .is_empty());
    assert!(me.state.stats().dropped_not_for_us >= 1);

    // Outside the timestamp window, in both directions. The clock can move on
    // before the ping is checked, so the later one keeps some distance.
    for ts in [
        unix_now() - TIMESTAMP_WINDOW_SECS - 1,
        unix_now() + TIMESTAMP_WINDOW_SECS + 60,
    ] {
        let stale = ping(&peer, me.id, tx, ts, me.addr);
        assert!(me.state.on_path_datagram(now, peer.addr, &stale).is_empty());
    }
    assert!(me.state.stats().dropped_stale_timestamp >= 2);

    // A tampered signature.
    let mut tampered = ping(&peer, me.id, tx, unix_now(), me.addr);
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(me
        .state
        .on_path_datagram(now, peer.addr, &tampered)
        .is_empty());
    assert!(me.state.stats().dropped_bad_signature >= 1);

    // A valid PING is answered straight back to its source.
    let valid = ping(&peer, me.id, tx, unix_now(), me.addr);
    let replies = me.state.on_path_datagram(now, peer.addr, &valid);
    assert_eq!(pongs(&replies), 1);
    assert_eq!(
        direct_targets(&replies),
        vec![peer.addr, peer.addr],
        "the PONG and the probe back both go to the source"
    );
    match &replies[0] {
        Outbound::Direct { to, datagram } => {
            assert_eq!(*to, peer.addr);
            assert_eq!(datagram.len(), Pong::WIRE_LEN);
            let pong = Pong::decode(datagram).expect("pong");
            assert_eq!(pong.tx_id, tx);
            assert_eq!(pong.from, me.id);
            assert_eq!(pong.to, peer.id);
            assert_eq!(pong.observed_addr, peer.addr);
        }
        other => panic!("expected a direct PONG, got {other:?}"),
    }
}

#[test]
fn pong_verifies_a_candidate_and_upgrades_from_the_relay() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);

    // Before a direct path exists the relay carries the traffic.
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Relay(
            latchet_proto::netmap::RelayId::parse("r1").expect("relay")
        ))
    );
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");

    let outbounds = me.state.on_peer_active(now, peer.id);
    assert!(
        has_relay_callme(&outbounds),
        "a CALLME is sent on establishment"
    );
    let probe = ping_to(&outbounds, peer.addr);
    assert_eq!(probe.len(), Ping::WIRE_LEN);
    assert_eq!(Ping::decode(&probe).unwrap().target_addr, peer.addr);

    let pong = answer_ping(&peer, &probe, me.addr);
    let replies = me.state.on_path_datagram(now + ms(20), peer.addr, &pong);
    assert!(replies.is_empty(), "a PONG is never answered");

    assert_eq!(me.state.path_to(peer.id), Some(PathKind::Direct));
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );
    assert_eq!(me.state.rtt_ms(peer.id), Some(20));
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), Some(peer.id));
    assert_eq!(me.state.stats().pongs_accepted, 1);
}

#[test]
fn pong_is_single_use_and_must_come_from_the_candidate() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);

    let outbounds = me.state.on_peer_active(now, peer.id);
    let probe = ping_to(&outbounds, peer.addr);
    let pong = answer_ping(&peer, &probe, me.addr);
    me.state.on_path_datagram(now + ms(10), peer.addr, &pong);
    assert_eq!(me.state.stats().pongs_accepted, 1);
    let rtt = me.state.rtt_ms(peer.id);

    // The same transaction cannot validate a second time.
    let before = me.state.stats().dropped_unexpected;
    me.state.on_path_datagram(now + ms(20), peer.addr, &pong);
    assert_eq!(me.state.stats().pongs_accepted, 1);
    assert_eq!(me.state.stats().dropped_unexpected, before + 1);
    assert_eq!(me.state.rtt_ms(peer.id), rtt);

    // A PONG for a probe sent to one address must arrive from that address.
    let later = now + PROBE_INTERVAL;
    let outbounds = me.state.tick(later);
    let probe = ping_to(&outbounds, peer.addr);
    let pong = answer_ping(&peer, &probe, me.addr);
    let before = me.state.stats().dropped_unexpected;
    me.state
        .on_path_datagram(later + ms(5), address("198.51.100.77:5000"), &pong);
    assert_eq!(me.state.stats().dropped_unexpected, before + 1);
    assert_eq!(me.state.stats().pongs_accepted, 1);
}

#[test]
fn direct_path_falls_back_to_the_relay_after_silence() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(now, peer.id);
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(now + ms(5), peer.addr, &pong);
    assert_eq!(me.state.path_to(peer.id), Some(PathKind::Direct));

    // The selected path keeps working while packets arrive on it.
    authenticated_quic(&mut me.state, now + ms(1000), peer.addr, 1200);
    me.state.tick(now + ms(1500));
    assert_eq!(me.state.path_to(peer.id), Some(PathKind::Direct));

    // Silence for the dead-path window sends the traffic back to the relay.
    // Two probes that go unanswered confirm it.
    let mut at = now + ms(1500);
    while at < now + ms(1000) + DIRECT_DEAD_AFTER {
        at += ms(250);
        let _ = me.state.tick(at);
    }
    assert_ne!(me.state.path_to(peer.id), Some(PathKind::Direct));
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
}

/// Feeds forged QUIC datagrams from the selected address every 100 ms between
/// `from` and `until`, reading the engine's progress the way the path layer
/// does. `progress` gives the (frames, indirect bytes) read at each step.
fn forged_quic(
    me: &mut Node,
    peer: &Node,
    from: Instant,
    until: Instant,
    mut progress: impl FnMut(u64) -> (u64, u64),
) {
    let mut step = 0u64;
    let mut at = from;
    while at < until {
        if me.state.on_direct_quic(at, peer.addr, 1200).is_some() {
            me.state
                .on_quic_authenticated(at, peer.id, Some(progress(step)));
        }
        if step % 10 == 9 {
            me.state.on_direct_send(peer.id);
            let _ = me.state.tick(at);
        }
        step += 1;
        at += ms(100);
    }
}

#[test]
fn forged_direct_quic_does_not_keep_a_dead_path_alive() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    // The link died right after the PONG. Garbage with the peer's address
    // keeps arriving, and the engine authenticates none of it.
    let until = t0 + ms(20) + DIRECT_DEAD_AFTER + ms(200);
    forged_quic(&mut me, &peer, t0 + ms(100), until, |_| (40, 0));
    let _ = me.state.tick(until);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
}

#[test]
fn direct_quic_is_not_credited_while_relayed_traffic_explains_the_progress() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    // The peer fell back to the relay: the engine authenticates its relayed
    // packets (a 60-byte one carrying three frames every 100 ms) while forged
    // ones arrive on the old direct address.
    let until = t0 + ms(20) + DIRECT_DEAD_AFTER + ms(200);
    forged_quic(&mut me, &peer, t0 + ms(100), until, |step| {
        (40 + step * 3, step * 60)
    });
    let _ = me.state.tick(until);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
}

#[test]
fn a_few_relayed_packets_do_not_hide_bulk_direct_progress() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    // A bulk transfer arrives directly (hundreds of frames every 100 ms) while
    // the peer also sends one small packet through the relay every 100 ms,
    // more than its bytes could explain: the direct path stays.
    let until = t0 + ms(20) + DIRECT_DEAD_AFTER + ms(200);
    forged_quic(&mut me, &peer, t0 + ms(100), until, |step| {
        (40 + step * 500, step * 41)
    });
    let _ = me.state.tick(until);
    assert_eq!(path_label(&me.state, peer.id), "direct");
}

#[test]
fn authenticated_direct_quic_keeps_the_path() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    // The same arrivals, but the engine authenticates them and nothing was
    // relayed: the path stays.
    let until = t0 + ms(20) + DIRECT_DEAD_AFTER + ms(200);
    forged_quic(&mut me, &peer, t0 + ms(100), until, |step| (40 + step, 0));
    let _ = me.state.tick(until);
    assert_eq!(path_label(&me.state, peer.id), "direct");
}

#[test]
fn the_last_packets_before_an_idle_period_keep_the_path() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    // Reads of the engine's progress the way the path layer takes them on its
    // periodic step; the count never moves again after the answer.
    let read = |me: &mut Node, at: Instant| {
        for key in me.state.peers_to_authenticate(at) {
            me.state.on_quic_authenticated(at, key, Some((77, 0)));
        }
    };
    // We send, the peer answers once and we acknowledge it; then the
    // connection idles. The first read of the engine already includes the
    // answer, so no later window shows the count rising.
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(100));
    let _ = me.state.on_direct_quic(t0 + ms(110), peer.addr, 60);
    read(&mut me, t0 + ms(350));
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(350));
    for step in 1..=4 {
        let at = t0 + ms(350 + step * 1000);
        read(&mut me, at);
        let _ = me.state.tick(at);
        assert_eq!(
            path_label(&me.state, peer.id),
            "direct",
            "an answered send followed by silence must not look like a stall ({step} s)"
        );
    }
}

#[test]
fn hysteresis_requires_a_clearly_faster_path() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let slow = address("203.0.113.1:5000");
    let fast = address("203.0.113.2:5000");
    let t0 = Instant::now();
    me.state.on_netmap(
        t0,
        &map_with(
            &me,
            &peer,
            &[host("203.0.113.1:5000"), host("203.0.113.2:5000")],
        ),
    );
    me.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);

    let outbounds = me.state.on_peer_active(t0, peer.id);
    let slow_pong = answer_ping(&peer, &ping_to(&outbounds, slow), me.addr);
    let fast_pong = answer_ping(&peer, &ping_to(&outbounds, fast), me.addr);
    // The faster candidate is verified first, so it becomes the selected path.
    me.state.on_path_datagram(t0 + ms(90), fast, &fast_pong);
    me.state.on_path_datagram(t0 + ms(110), slow, &slow_pong);
    assert_eq!(me.state.rtt_ms(peer.id), Some(90));
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(fast))
    );

    // Better samples on the other path only switch it once it is clearly better:
    // 110, 96, 84 and 73 milliseconds are not below 80 % of 90, 64 is.
    let mut now = t0 + ms(120);
    let mut rtts = Vec::new();
    for _ in 0..4 {
        now += PROBE_INTERVAL;
        let outbounds = me.state.tick(now);
        // Keep the selected path alive while only the other one answers.
        authenticated_quic(&mut me.state, now, fast, 1200);
        let pong = answer_ping(&peer, &ping_to(&outbounds, slow), me.addr);
        me.state.on_path_datagram(now + ms(1), slow, &pong);
        rtts.push(me.state.rtt_ms(peer.id));
        if let Some(rtt) = rtts.last().copied().flatten() {
            // The published RTT is the selected path's, so it is either the old
            // one or the improved one.
            assert!(rtt <= 90);
        }
    }
    assert_eq!(rtts, vec![Some(90), Some(90), Some(90), Some(64)]);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(slow))
    );
    assert_eq!(me.state.rtt_ms(peer.id), Some(64));
}

#[test]
fn callme_is_only_accepted_through_the_relay() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let other = Node::new(3, "198.51.100.30:6000");
    let now = Instant::now();
    me.state.on_netmap(
        now,
        &map_with(
            &me,
            &peer,
            &[host("203.0.113.1:5000"), host("203.0.113.2:5000")],
        ),
    );
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let offered = vec![host("203.0.113.1:5000"), host("203.0.113.2:5000")];
    let message = callme(&peer, me.id, unix_now(), offered);

    // Directly received CALLMEs are dropped.
    let before = me.state.stats().pings_sent;
    assert!(me
        .state
        .on_path_datagram(now, peer.addr, &message)
        .is_empty());
    assert_eq!(me.state.stats().pings_sent, before);

    // A relayed CALLME whose sender differs from the relay session is dropped.
    let wrong_peer = callme(&peer, me.id, unix_now(), vec![host("203.0.113.1:5000")]);
    assert!(me
        .state
        .on_relay_datagram(now, relay_addr(), other.id, &wrong_peer)
        .is_empty());

    // The relayed one asks for probes to every offered candidate.
    let outbounds = me
        .state
        .on_relay_datagram(now, relay_addr(), peer.id, &message);
    let targets = direct_targets(&outbounds);
    assert_eq!(targets.len(), 2);
    assert!(targets.contains(&address("203.0.113.1:5000")));
    assert!(targets.contains(&address("203.0.113.2:5000")));
    assert_eq!(me.state.stats().callmes_accepted, 1);
}

#[test]
fn another_local_address_is_no_network_change() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    me.state.set_local_candidates(
        t0 + ms(100),
        vec![host("192.0.2.10:4000"), host("172.17.0.1:4000")],
    );
    assert_eq!(path_label(&me.state, peer.id), "direct");
}

/// Connects `me` to `count` peers on direct paths and returns them.
fn many_direct_peers(me: &mut Node, now: Instant, count: u8) -> Vec<Node> {
    let peers: Vec<Node> = (0..count)
        .map(|n| Node::new(n + 10, &format!("198.51.100.{}:5000", n + 10)))
        .collect();
    let entries = peers
        .iter()
        .enumerate()
        .map(|(n, peer)| {
            let own = Endpoint {
                addr: peer.addr,
                kind: EndpointKind::Host,
            };
            peer_entry(n, peer, &[own], Some("r1"))
        })
        .collect();
    let map = netmap(me, entries);
    me.state.on_netmap(now, &map);
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    for (n, peer) in peers.iter().enumerate() {
        // Slowly enough for the limits on probes.
        let at = now + ms(100 * n as u64);
        let out = me.state.on_peer_active(at, peer.id);
        let pong = answer_ping(peer, &ping_to(&out, peer.addr), me.addr);
        me.state.on_path_datagram(at + ms(1), peer.addr, &pong);
        assert_eq!(path_label(&me.state, peer.id), "direct", "peer {n}");
    }
    peers
}

#[test]
fn a_nat_with_a_port_for_each_peer_does_not_disturb_the_direct_paths() {
    let t0 = Instant::now();
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peers = many_direct_peers(&mut me, t0, 12);
    me.state
        .set_observed_ips(t0 + ms(1_300), ["203.0.113.9".parse().expect("address")]);
    let (mut probes, mut changes) = (0, 0);
    for second in 2..32 {
        let at = t0 + ms(1000 * second);
        let out = me.state.tick(at);
        for (n, peer) in peers.iter().enumerate() {
            let Some(probe) = out.iter().find_map(|out| match out {
                Outbound::Direct { to, datagram } if *to == peer.addr => Some(datagram),
                _ => None,
            }) else {
                continue;
            };
            probes += 1;
            let seen = address(&format!("203.0.113.9:{}", 20_000 + n));
            let pong = answer_ping(peer, probe, seen);
            me.state.on_path_datagram(at + ms(1), peer.addr, &pong);
        }
        changes += usize::from(me.state.take_local_change().is_some());
        for peer in &peers {
            assert_eq!(path_label(&me.state, peer.id), "direct", "{second} s");
        }
    }
    assert!(probes <= 12 * 7, "{probes} probes in 30 s");
    // Each address is new once; later ones do not take turns.
    assert!(changes <= 8, "published {changes} times");
}

#[test]
fn idle_direct_paths_to_many_peers_stay() {
    let t0 = Instant::now();
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peers = many_direct_peers(&mut me, t0, 200);
    for second in 20..60 {
        let at = t0 + ms(1000 * second);
        let out = me.state.tick(at);
        for peer in &peers {
            for out in &out {
                if let Outbound::Direct { to, datagram } = out {
                    if *to == peer.addr {
                        let pong = answer_ping(peer, datagram, me.addr);
                        me.state.on_path_datagram(at + ms(1), peer.addr, &pong);
                    }
                }
            }
        }
    }
    let direct = peers
        .iter()
        .filter(|peer| path_label(&me.state, peer.id) == "direct")
        .count();
    assert_eq!(direct, peers.len());
}

#[test]
fn roaming_resets_probes_and_asks_peers_to_probe_again() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    me.state
        .on_netmap(t0, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);
    let _ = me.state.take_local_change();
    let outbounds = me.state.on_peer_active(t0, peer.id);
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(t0 + ms(5), peer.addr, &pong);
    assert_eq!(me.state.path_to(peer.id), Some(PathKind::Direct));
    assert_eq!(me.state.take_local_change(), None);

    // An unanswered probe is pending when the address changes.
    let later = t0 + PROBE_INTERVAL;
    let outbounds = me.state.tick(later);
    let stale_probe = ping_to(&outbounds, peer.addr);
    let stale_pong = answer_ping(&peer, &stale_probe, address("203.0.113.9:4000"));

    let at = later + ms(10);
    let outbounds = me
        .state
        .network_changed(at, vec![host("192.0.2.99:4000")], &[]);
    assert_eq!(
        direct_targets(&outbounds),
        vec![peer.addr],
        "probes restart immediately"
    );
    me.state.set_local_candidates(
        at,
        vec![host("192.0.2.99:4000"), reflexive("203.0.113.9:4000")],
    );
    let change = me.state.take_local_change().expect("local change");
    assert_eq!(
        change,
        vec![reflexive("203.0.113.9:4000"), host("192.0.2.99:4000")]
    );

    // Every active peer is asked again.
    let outbounds = me.state.tick(later + ms(10));
    assert!(
        has_relay_callme(&outbounds),
        "a CALLME follows a roaming change"
    );

    // Probes from the previous address can no longer be answered.
    let before = me.state.stats().dropped_unexpected;
    me.state
        .on_path_datagram(later + ms(20), peer.addr, &stale_pong);
    assert_eq!(me.state.stats().dropped_unexpected, before + 1);
}

#[test]
fn reflexive_address_from_pong_is_published() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(now, peer.id);
    let seen_as = address("203.0.113.7:4000");
    // The relay observed this node from the same address family, which is what
    // makes the PONG-reported address publishable.
    me.state.set_observed_ips(now, vec![seen_as.ip()]);
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), seen_as);
    me.state.on_path_datagram(now + ms(5), peer.addr, &pong);

    let change = me.state.take_local_change().expect("reflexive learned");
    assert!(change.contains(&reflexive("203.0.113.7:4000")));
    assert!(change.contains(&host("192.0.2.10:4000")));
    // Learned reflexives are usable candidates, published before host ones.
    assert_eq!(change[0].kind, EndpointKind::Reflexive);
}

#[test]
fn reflexive_address_without_relay_confirmation_is_not_published() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let _ = me.state.take_local_change();
    let outbounds = me.state.on_peer_active(now, peer.id);
    let seen_as = address("203.0.113.7:4000");
    // No relay observation at all: the PONG still verifies the candidate it
    // answers, but the address it reports must not become our reflexive one.
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), seen_as);
    me.state.on_path_datagram(now + ms(5), peer.addr, &pong);

    assert_eq!(me.state.path_to(peer.id), Some(PathKind::Direct));
    assert_eq!(me.state.take_local_change(), None);
    assert_eq!(me.state.stats().dropped_unconfirmed_reflexive, 1);
}

#[test]
fn reflexive_address_from_wrong_family_is_not_published() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state
        .set_observed_ips(now, vec!["2001:db8::1".parse().unwrap()]);
    let _ = me.state.take_local_change();
    let outbounds = me.state.on_peer_active(now, peer.id);
    let seen_as = address("203.0.113.8:4000");
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), seen_as);
    me.state.on_path_datagram(now + ms(5), peer.addr, &pong);

    assert_eq!(me.state.take_local_change(), None);
    assert_eq!(me.state.stats().dropped_unconfirmed_reflexive, 1);
}

#[test]
fn inbound_probes_are_rate_limited_per_source() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));

    // The reply bucket for one peer allows 50 answers per second.
    for index in 0..250u16 {
        let mut tx = [0u8; 12];
        tx[0] = (index >> 8) as u8;
        tx[1] = index as u8;
        let message = ping(&peer, me.id, tx, unix_now(), me.addr);
        let _ = me.state.on_path_datagram(now, peer.addr, &message);
    }
    assert_eq!(me.state.stats().pongs_sent, 50);
    assert!(me.state.stats().dropped_rate_limited >= 150);

    // After a second the buckets refill.
    let later = now + Duration::from_secs(1);
    for index in 0..10u16 {
        let mut tx = [1u8; 12];
        tx[2] = index as u8;
        let message = ping(&peer, me.id, tx, unix_now(), me.addr);
        let _ = me.state.on_path_datagram(later, peer.addr, &message);
    }
    assert_eq!(me.state.stats().pongs_sent, 60);
}

#[test]
fn a_new_source_port_does_not_buy_more_signature_checks() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));

    let mut forged = ping(&peer, me.id, [7; 12], unix_now(), me.addr);
    let last = forged.len() - 1;
    forged[last] ^= 0xff;
    for port in 1..=1000u16 {
        let source = address(&format!("198.51.100.66:{port}"));
        let _ = me.state.on_path_datagram(now, source, &forged);
    }
    assert_eq!(me.state.stats().dropped_bad_signature, 200);
}

#[test]
fn many_peers_behind_one_address_do_not_use_up_each_others_allowance() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    let peers: Vec<Node> = (0..250u16)
        .map(|index| Node::new(2 + index as u8, &format!("198.51.100.20:{}", 5000 + index)))
        .collect();
    let entries = peers
        .iter()
        .enumerate()
        .map(|(index, peer)| peer_entry(index, peer, &[], None))
        .collect();
    me.state.on_netmap(now, &netmap(&me, entries));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    for peer in &peers {
        let message = ping(peer, me.id, [5; 12], unix_now(), me.addr);
        let _ = me.state.on_path_datagram(now, peer.addr, &message);
    }
    // The probes sent back have a limit of their own, so only answers count.
    assert_eq!(me.state.stats().pongs_sent, 250);
}

#[test]
fn an_answer_to_no_probe_costs_no_signature_check() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));

    let mut forged = Pong::new([9; 12], peer.id, me.id, me.addr);
    forged.sig = [0; 64];
    let _ = me.state.on_path_datagram(now, peer.addr, &forged.encode());
    assert_eq!(me.state.stats().dropped_unexpected, 1);
    assert_eq!(me.state.stats().dropped_bad_signature, 0);
}

#[test]
fn one_node_behind_a_relay_does_not_use_up_the_allowance_of_the_others() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let noisy = Node::new(3, "198.51.100.30:5000");
    let now = Instant::now();
    me.state.on_netmap(
        now,
        &netmap(
            &me,
            vec![
                peer_entry(0, &peer, &[], Some("r1")),
                peer_entry(1, &noisy, &[], Some("r1")),
            ],
        ),
    );
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);

    let message = ping(&noisy, me.id, [3; 12], unix_now(), me.addr);
    for _ in 0..300 {
        let _ = me
            .state
            .on_relay_datagram(now, relay_addr(), noisy.id, &message);
    }
    let wanted = callme(&peer, me.id, unix_now(), vec![host("203.0.113.1:5000")]);
    let _ = me
        .state
        .on_relay_datagram(now, relay_addr(), peer.id, &wanted);
    assert_eq!(me.state.stats().callmes_accepted, 1);
}

#[test]
fn outbound_pings_are_globally_rate_limited() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    let mut peers = Vec::new();
    for index in 0..6u8 {
        let peer = Node::new(index + 2, &format!("198.51.100.{}:5000", index + 20));
        let endpoints: Vec<Endpoint> = (0..16)
            .map(|slot| host(&format!("203.0.113.{}:5000", index * 16 + slot + 1)))
            .collect();
        peers.push(peer_entry(index as usize, &peer, &endpoints, Some("r1")));
    }
    me.state.on_netmap(now, &netmap(&me, peers));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);

    let mut sent = 0usize;
    for index in 0..6u8 {
        let peer = Node::new(index + 2, &format!("198.51.100.{}:5000", index + 20));
        let outbounds = me.state.on_peer_active(now, peer.id);
        sent += direct_targets(&outbounds).len();
    }
    // 6 peers with 16 candidates each would be 96 probes; the global burst is 40.
    assert_eq!(sent, 40);
    assert_eq!(me.state.stats().pings_sent, 40);
    assert!(me.state.stats().dropped_rate_limited > 0);
}

#[test]
fn malformed_and_oversized_datagrams_are_dropped() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));

    let datagrams: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x01],
        vec![0x01; Ping::WIRE_LEN - 1],
        vec![0x01; Ping::WIRE_LEN + 1],
        vec![0x02; Pong::WIRE_LEN - 1],
        vec![0x02; Pong::WIRE_LEN + 1],
        vec![0x03; 3],
        vec![0x03; 137],
        vec![0x03; Callme::BASE_LEN],
        vec![0x04; 10],
        vec![0x0f; 10],
        vec![0x40; 1500],
        vec![0xff; 1500],
        vec![0x01; 4096],
    ];
    for datagram in &datagrams {
        assert!(me
            .state
            .on_path_datagram(now, peer.addr, datagram)
            .is_empty());
        assert!(me
            .state
            .on_relay_datagram(now, relay_addr(), peer.id, datagram)
            .is_empty());
    }
    assert!(me.state.stats().dropped_framing > 0);

    // Pseudo random datagrams across every first-byte class never panic.
    let mut seed = 0x1234_5678u32;
    for index in 0..2000u32 {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let length = (seed as usize) % 200;
        let mut datagram = vec![0u8; length];
        for byte in &mut datagram {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *byte = (seed >> 16) as u8;
        }
        if let Some(first) = datagram.first_mut() {
            *first = match index % 5 {
                0 => 0x01,
                1 => 0x02,
                2 => 0x03,
                3 => 0x04 + (index % 12) as u8,
                _ => 0x20 + (index % 16) as u8,
            };
        }
        let _ = me.state.on_path_datagram(now, peer.addr, &datagram);
        let _ = me
            .state
            .on_relay_datagram(now, relay_addr(), peer.id, &datagram);
    }
}

#[test]
fn relayed_ping_is_answered_through_the_relay_only() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));
    me.state.on_peer_active(now, peer.id);
    let message = ping(&peer, me.id, [3u8; 12], unix_now(), me.addr);
    let replies = me
        .state
        .on_relay_datagram(now, relay_addr(), peer.id, &message);
    assert_eq!(replies.len(), 1);
    assert_eq!(me.state.stats().learned_candidates, 0);
    assert!(direct_targets(&me.state.tick(now + PROBE_INTERVAL)).is_empty());
    match &replies[0] {
        Outbound::Relay { to, datagram } => {
            assert_eq!(*to, peer.id);
            let pong = Pong::decode(datagram).expect("pong");
            assert_eq!(pong.observed_addr, relay_addr());
        }
        other => panic!("expected a relayed PONG, got {other:?}"),
    }

    // A relayed PONG cannot verify a candidate: its source is the relay.
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(now, peer.id);
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), me.addr);
    assert!(me
        .state
        .on_relay_datagram(now, relay_addr(), peer.id, &pong)
        .is_empty());
    assert_eq!(me.state.stats().pongs_accepted, 0);
    assert_ne!(me.state.path_to(peer.id), Some(PathKind::Direct));
}

#[test]
fn two_state_machines_complete_the_handshake_over_a_loopback_link() {
    let mut a = Node::new(1, "192.0.2.10:4000");
    let mut b = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    a.state
        .on_netmap(t0, &map_with(&a, &b, &[host("198.51.100.20:5000")]));
    b.state
        .on_netmap(t0, &map_with(&b, &a, &[host("192.0.2.10:4000")]));
    a.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);
    b.state
        .set_local_candidates(t0, vec![host("198.51.100.20:5000")]);

    let to_b = a.state.on_peer_active(t0, b.id);
    assert!(has_relay_callme(&to_b));
    let to_a = deliver(&a, &mut b, to_b, t0);
    let to_b = deliver(&b, &mut a, to_a, t0 + ms(10));
    let to_a = deliver(&a, &mut b, to_b, t0 + ms(20));
    assert!(to_a.is_empty(), "the handshake needs no further messages");

    for (local, remote, remote_addr) in [
        (&a, &b, address("198.51.100.20:5000")),
        (&b, &a, address("192.0.2.10:4000")),
    ] {
        assert_eq!(local.state.path_to(remote.id), Some(PathKind::Direct));
        assert_eq!(
            local.state.datagram_target(remote.id),
            Some(DatagramTarget::Direct(remote_addr))
        );
        assert_eq!(
            local.state.peer_for_direct_addr(remote_addr),
            Some(remote.id)
        );
        assert_eq!(local.state.stats().pongs_accepted, 1);
    }

    // With a working direct path the maintenance tick only refreshes it: no
    // CALLME is needed.
    let later = t0 + PROBE_INTERVAL;
    let refresh = a.state.tick(later);
    assert!(!has_relay_callme(&refresh));
    assert_eq!(
        direct_targets(&refresh),
        vec![address("198.51.100.20:5000")]
    );
    authenticated_quic(&mut a.state, later, address("198.51.100.20:5000"), 1200);
    assert_eq!(a.state.stats().direct_packets, 1);
    assert_eq!(
        a.state.datagram_target(b.id),
        Some(DatagramTarget::Direct(address("198.51.100.20:5000")))
    );
}

#[test]
fn peer_leaving_the_map_forgets_its_path() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(now, peer.id);
    let pong = answer_ping(&peer, &ping_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(now + ms(5), peer.addr, &pong);
    assert_eq!(me.state.path_to(peer.id), Some(PathKind::Direct));

    me.state.on_netmap(now + ms(100), &netmap(&me, Vec::new()));
    assert_eq!(me.state.path_to(peer.id), None);
    assert_eq!(me.state.datagram_target(peer.id), None);
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), None);
    assert_eq!(me.state.rtt_ms(peer.id), None);
}

#[test]
fn callme_rate_is_limited_per_peer() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("203.0.113.1:5000")]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    // Only two CALLMEs are accepted per second.
    for _ in 0..5 {
        let message = callme(&peer, me.id, unix_now(), vec![host("203.0.113.1:5000")]);
        let _ = me
            .state
            .on_relay_datagram(now, relay_addr(), peer.id, &message);
    }
    assert_eq!(me.state.stats().callmes_accepted, 2);
    assert!(me.state.stats().dropped_rate_limited >= 3);
}

#[test]
fn a_peer_probing_every_address_we_have_is_always_answered() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);

    // One PING for each of 16 addresses every probe interval, for longer than
    // a transaction is remembered.
    let mut transaction = 0u16;
    for round in 0..15 {
        let at = now + PROBE_INTERVAL * round;
        for _ in 0..MAX_CANDIDATES {
            transaction += 1;
            let mut tx_id = [0u8; 12];
            tx_id[..2].copy_from_slice(&transaction.to_be_bytes());
            let datagram = ping(&peer, me.id, tx_id, unix_now(), me.addr);
            let out = me.state.on_path_datagram(at, peer.addr, &datagram);
            assert_eq!(pongs(&out), 1, "PING {transaction} got no answer");
        }
    }
}

#[test]
fn a_replayed_ping_is_answered_only_once() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));
    let message = ping(&peer, me.id, [9u8; 12], unix_now(), me.addr);
    // A replay inside the timestamp window does not answer or probe again.
    let first = me.state.on_path_datagram(now, peer.addr, &message);
    let second = me.state.on_path_datagram(now + ms(5), peer.addr, &message);
    assert_eq!(pongs(&first), 1);
    assert!(second.is_empty());
    assert_eq!(me.state.stats().pongs_sent, 1);
    assert_eq!(me.state.stats().dropped_replayed_ping, 1);

    // A different transaction from the same peer is a new PING.
    let other = ping(&peer, me.id, [8u8; 12], unix_now(), me.addr);
    assert_eq!(
        pongs(&me.state.on_path_datagram(now + ms(10), peer.addr, &other)),
        1
    );
    assert_eq!(me.state.stats().pongs_sent, 2);
}

#[test]
fn inactive_peer_is_not_probed() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    me.state
        .on_netmap(t0, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(t0, peer.id);
    assert!(!direct_targets(&outbounds).is_empty());
    me.state.on_peer_inactive(peer.id);
    // No probes and no CALLMEs while the peer has no connection.
    for step in 1..=10 {
        let outbounds = me.state.tick(t0 + PROBE_INTERVAL * step);
        assert!(outbounds.is_empty(), "unexpected traffic in step {step}");
    }
    // Reconnecting probes again.
    let outbounds = me.state.on_peer_active(t0 + PROBE_INTERVAL * 11, peer.id);
    assert!(!direct_targets(&outbounds).is_empty());
}

/// One connected peer that answered our probe: the direct path is selected.
fn connected_with_direct_path(economy: bool) -> (Node, Node, Instant) {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    me.state.set_economy(economy);
    me.state
        .on_netmap(t0, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);
    let outbounds = me.state.on_peer_active(t0, peer.id);
    let probe = ping_to(&outbounds, peer.addr);
    let pong = answer_ping(&peer, &probe, me.addr);
    me.state.on_path_datagram(t0 + ms(20), peer.addr, &pong);
    assert_eq!(path_label(&me.state, peer.id), "direct");
    (me, peer, t0)
}

/// Direct PINGs and relayed CALLMEs the node sent over `seconds` of ticks.
fn traffic_over(me: &mut Node, from: Instant, seconds: u64) -> (usize, usize) {
    let (mut pings, mut callmes) = (0, 0);
    for step in 1..=seconds {
        let outbounds = me.state.tick(from + Duration::from_secs(step));
        pings += direct_targets(&outbounds).len();
        if has_relay_callme(&outbounds) {
            callmes += 1;
        }
    }
    (pings, callmes)
}

#[test]
fn the_default_mode_keeps_probing_a_connected_peer_without_a_flow() {
    let (mut me, peer, t0) = connected_with_direct_path(false);
    // The flow ends; without the economy mode nothing changes.
    me.state.set_flowing(t0 + FLOW_GRACE, peer.id, false);
    let (pings, _) = traffic_over(&mut me, t0 + FLOW_GRACE, 60);
    assert!(pings >= 8, "only {pings} PINGs in a minute");
}

#[test]
fn the_economy_mode_sends_nothing_for_a_connected_peer_without_a_flow() {
    let (mut me, peer, t0) = connected_with_direct_path(true);
    // Inside the grace period a new connection is probed as usual.
    assert!(me.state.economy());
    let early = me.state.set_flowing(t0 + ms(500), peer.id, false);
    assert!(early.is_empty());
    let after_grace = t0 + FLOW_GRACE;
    me.state.set_flowing(after_grace, peer.id, false);
    let (pings, callmes) = traffic_over(&mut me, after_grace, 120);
    assert_eq!((pings, callmes), (0, 0));
    // The silent direct path is given up rather than trusted for the next
    // flow: the NAT may have forgotten it.
    assert!(path_label(&me.state, peer.id).starts_with("relay"));

    // A CALLME from the idle peer is not answered with probes.
    let now = after_grace + Duration::from_secs(121);
    let request = callme(&peer, me.id, unix_now(), vec![host("198.51.100.20:5000")]);
    let answers = me
        .state
        .on_relay_datagram(now, relay_addr(), peer.id, &request);
    assert!(direct_targets(&answers).is_empty());

    // A flow starting probes at once, and the steady probing resumes.
    let started = me.state.set_flowing(now + ms(100), peer.id, true);
    assert!(direct_targets(&started).contains(&peer.addr));
    assert!(has_relay_callme(&started));
    let (pings, _) = traffic_over(&mut me, now + ms(100), 30);
    assert!(pings >= 5, "only {pings} PINGs while the flow runs");
}

#[test]
fn callme_cadence_relaxes_after_the_fast_period() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    me.state
        .on_netmap(t0, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);
    // The candidate never answers, so the direct path never comes up.
    let outbounds = me.state.on_peer_active(t0, peer.id);
    assert!(has_relay_callme(&outbounds));

    let mut now = t0;
    let mut fast = 0;
    for _ in 0..60 {
        now += Duration::from_secs(1);
        if has_relay_callme(&me.state.tick(now)) {
            fast += 1;
        }
    }
    // One CALLME every five seconds during the first minute.
    assert!((10..=13).contains(&fast), "fast period sent {fast} CALLMEs");

    let mut slow = 0;
    for _ in 0..90 {
        now += Duration::from_secs(1);
        if has_relay_callme(&me.state.tick(now)) {
            slow += 1;
        }
    }
    // Then one every thirty seconds.
    assert!((2..=4).contains(&slow), "slow period sent {slow} CALLMEs");
}

#[test]
fn competing_pings_cannot_claim_or_overwrite_a_pong_binding() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let other = Node::new(3, "198.51.100.30:6000");
    let now = Instant::now();
    me.state.on_netmap(
        now,
        &netmap(
            &me,
            vec![
                peer_entry(0, &peer, &[host("198.51.100.20:5000")], Some("r1")),
                peer_entry(1, &other, &[], Some("r1")),
            ],
        ),
    );
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    me.state.on_peer_active(now, peer.id);
    me.state.on_peer_active(now, other.id);

    let first = ping(&other, me.id, [1; 12], unix_now(), me.addr);
    let second = ping(&peer, me.id, [2; 12], unix_now(), me.addr);
    let competing = me.state.on_path_datagram(now + ms(1), peer.addr, &first);
    let legitimate = me.state.on_path_datagram(now + ms(2), peer.addr, &second);
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), None);
    assert_eq!(me.state.stats().pongs_sent, 2);

    let probe = |batch: &[Outbound]| {
        batch
            .iter()
            .find_map(|item| match item {
                Outbound::Direct { datagram, .. } => {
                    Ping::decode(datagram).ok().map(|_| datagram.clone())
                }
                _ => None,
            })
            .unwrap()
    };
    let pong = answer_ping(&peer, &probe(&legitimate), me.addr);
    me.state.on_path_datagram(now + ms(3), peer.addr, &pong);
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), Some(peer.id));

    let later = ping(&other, me.id, [3; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(now + ms(4), peer.addr, &later);
    assert!(!replies.is_empty());
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), Some(peer.id));

    // Even a second verified claimant cannot displace the first verified owner.
    assert!(!competing.is_empty());
    let pong = answer_ping(&other, &probe(&replies), me.addr);
    me.state.on_path_datagram(now + ms(5), peer.addr, &pong);
    assert_eq!(me.state.stats().pongs_accepted, 2);
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), Some(peer.id));
}

#[test]
fn unsolicited_pong_cannot_bind_and_valid_pong_needs_no_inbound_ping() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state
        .on_netmap(now, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    let mut unsolicited = Pong::new([0; 12], peer.id, me.id, me.addr);
    unsolicited.sig = peer.sign(&unsolicited.signing_bytes());
    me.state
        .on_path_datagram(now, peer.addr, &unsolicited.encode());
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), None);

    let probe = ping_to(&me.state.on_peer_active(now, peer.id), peer.addr);
    let pong = answer_ping(&peer, &probe, me.addr);
    me.state.on_path_datagram(now + ms(1), peer.addr, &pong);
    assert_eq!(me.state.peer_for_direct_addr(peer.addr), Some(peer.id));
}

#[test]
fn ping_target_must_be_signed_and_match_a_local_or_reflexive_address() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    let reflected = address("203.0.113.10:5000");
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));
    me.state.set_local_candidates(
        now,
        vec![
            host("192.0.2.10:4000"),
            reflexive("203.0.113.10:5000"),
            manual("203.0.113.1:4000"),
        ],
    );
    for target in [address("192.0.2.10:4001"), address("203.0.113.1:4000")] {
        let message = ping(&peer, me.id, [1; 12], unix_now(), target);
        assert!(me
            .state
            .on_path_datagram(now, peer.addr, &message)
            .is_empty());
    }

    // Both targets belong to the receiver, so rejection here requires the
    // signature to cover the address instead of just the receiver's key.
    let message = ping(&peer, me.id, [1; 12], unix_now(), me.addr);
    let mut tampered = Ping::decode(&message).unwrap();
    tampered.target_addr = reflected;
    assert!(me
        .state
        .on_path_datagram(now, peer.addr, &tampered.encode())
        .is_empty());
    assert_eq!(me.state.stats().dropped_bad_signature, 1);
    assert_eq!(
        pongs(&me.state.on_path_datagram(now, peer.addr, &message)),
        1
    );

    let message = ping(&peer, me.id, [2; 12], unix_now(), reflected);
    assert_eq!(
        pongs(&me.state.on_path_datagram(now, peer.addr, &message)),
        1
    );
}

#[test]
fn a_reflexive_target_may_move_port_but_a_host_target_may_not() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let now = Instant::now();
    me.state.on_netmap(now, &map_with(&me, &peer, &[]));
    me.state.set_local_candidates(
        now,
        vec![host("192.0.2.10:4000"), reflexive("203.0.113.10:5000")],
    );
    // The NAT port may differ from the relay-observed one.
    let moved = address("203.0.113.10:5001");
    let message = ping(&peer, me.id, [1; 12], unix_now(), moved);
    assert_eq!(
        pongs(&me.state.on_path_datagram(now, peer.addr, &message)),
        1
    );
    // A local interface address does not get the same latitude.
    let wrong_port = address("192.0.2.10:4001");
    let message = ping(&peer, me.id, [2; 12], unix_now(), wrong_port);
    assert!(me
        .state
        .on_path_datagram(now, peer.addr, &message)
        .is_empty());
}

#[test]
fn a_ping_probes_an_unverified_candidate_back_even_when_its_bucket_is_drained() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    me.state
        .on_netmap(t0, &map_with(&me, &peer, &[host("198.51.100.20:5000")]));
    me.state
        .set_local_candidates(t0, vec![host("192.0.2.10:4000")]);

    // The startup probe and a CALLME-triggered probe drain the candidate's
    // steady-state bucket: probe burst is two per five seconds.
    let started = me.state.on_peer_active(t0, peer.id);
    assert!(direct_targets(&started).contains(&peer.addr));
    let offered = callme(&peer, me.id, unix_now(), vec![host("198.51.100.20:5000")]);
    let from_callme = me
        .state
        .on_relay_datagram(t0 + ms(5), relay_addr(), peer.id, &offered);
    assert!(direct_targets(&from_callme).contains(&peer.addr));

    // The peer now proves it reaches us from the candidate address. A probe back
    // must still go out at once: waiting for the bucket to refill would add a
    // whole second to the dial.
    let valid = ping(&peer, me.id, [5u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(t0 + ms(10), peer.addr, &valid);
    let probes: Vec<&Outbound> = replies
        .iter()
        .filter(|outbound| {
            matches!(outbound, Outbound::Direct { to, datagram }
                if *to == peer.addr && datagram.len() == Ping::WIRE_LEN)
        })
        .collect();
    assert_eq!(probes.len(), 1, "the reactive probe is sent");

    // Answering the reactive probe verifies the candidate, which is the only
    // thing that may move outbound traffic onto the direct path.
    let Outbound::Direct { datagram, .. } = probes[0] else {
        panic!("expected a direct probe");
    };
    let pong = answer_ping(&peer, datagram, me.addr);
    me.state.on_path_datagram(t0 + ms(20), peer.addr, &pong);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );

    // Once verified, a further PING is only answered; it does not cause another
    // probe.
    let again = ping(&peer, me.id, [6u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(t0 + ms(30), peer.addr, &again);
    assert_eq!(
        direct_targets(&replies)
            .iter()
            .filter(|target| **target == peer.addr)
            .count(),
        1,
        "only the PONG is sent once the path is verified"
    );
}

#[test]
fn local_change_before_any_peer_is_reported_once() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    assert!(me.state.take_local_change().is_some());
    assert!(me.state.take_local_change().is_none());
    // An identical set is not a change.
    me.state
        .set_local_candidates(now + ms(1), vec![host("192.0.2.10:4000")]);
    assert!(me.state.take_local_change().is_none());
    // The relay carrying the peer without a home relay leaves no target.
    let peer = Node::new(2, "198.51.100.20:5000");
    me.state
        .on_netmap(now, &netmap(&me, vec![peer_entry(0, &peer, &[], None)]));
    assert_eq!(me.state.datagram_target(peer.id), None);
    assert_eq!(me.state.path_to(peer.id), None);
}

/// A node with many peers spends its background probe budget on them; the
/// probe back that answers a newcomer's PING must still go out at once, or
/// the newcomer's direct path stays one-sided and its first dial times out.
#[test]
fn a_newcomer_is_probed_back_even_when_background_probing_is_busy() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let quiet: Vec<Node> = (0..200)
        .map(|index| {
            Node::new(
                10 + (index % 200) as u8,
                &format!("198.51.{}.{}:5000", 100 + index / 200, index % 200 + 1),
            )
        })
        .collect();
    let newcomer = Node::new(250, "203.0.113.77:41000");
    let mut peers: Vec<Peer> = quiet
        .iter()
        .enumerate()
        .map(|(index, node)| {
            peer_entry(
                index,
                node,
                &[
                    host(&format!("198.51.100.{}:5000", index % 200 + 1)),
                    reflexive(&format!("198.51.101.{}:5000", index % 200 + 1)),
                ],
                Some("r1"),
            )
        })
        .collect();
    peers.push(peer_entry(201, &newcomer, &[], Some("r1")));
    let map = netmap(&me, peers);
    me.state.on_netmap(now, &map);
    let mut background = Vec::new();
    for node in &quiet {
        background.extend(me.state.on_peer_active(now, node.id));
    }
    background.extend(me.state.on_peer_active(now, newcomer.id));
    assert!(
        background.len() >= 40,
        "the background round should already have used the global probe budget"
    );

    let hello = ping(&newcomer, me.id, [9u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(now, newcomer.addr, &hello);
    assert!(
        direct_targets(&replies)
            .iter()
            .filter(|target| **target == newcomer.addr)
            .count()
            >= 2,
        "expected a PONG and a probe back to {}, got {:?}",
        newcomer.addr,
        direct_targets(&replies)
    );
}

/// The same holds for a CALLME: the hole punch needs this side to probe now.
#[test]
fn a_newcomer_callme_is_answered_even_when_background_probing_is_busy() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let quiet: Vec<Node> = (0..200)
        .map(|index| {
            Node::new(
                10 + (index % 200) as u8,
                &format!("198.51.100.{}:5000", index % 200 + 1),
            )
        })
        .collect();
    let newcomer = Node::new(250, "203.0.113.77:41000");
    let mut peers: Vec<Peer> = quiet
        .iter()
        .enumerate()
        .map(|(index, node)| {
            peer_entry(
                index,
                node,
                &[
                    host(&format!("198.51.100.{}:5000", index % 200 + 1)),
                    reflexive(&format!("198.51.101.{}:5000", index % 200 + 1)),
                ],
                Some("r1"),
            )
        })
        .collect();
    peers.push(peer_entry(201, &newcomer, &[], Some("r1")));
    me.state.on_netmap(now, &map(&me, peers));
    for node in &quiet {
        me.state.on_peer_active(now, node.id);
    }
    me.state.on_peer_active(now, newcomer.id);

    let offer = callme(
        &newcomer,
        me.id,
        unix_now(),
        vec![reflexive("203.0.113.77:41000")],
    );
    let replies = me
        .state
        .on_relay_datagram(now, relay_addr(), newcomer.id, &offer);
    assert!(
        direct_targets(&replies).contains(&newcomer.addr),
        "expected a probe to the offered candidate, got {:?}",
        direct_targets(&replies)
    );
}

/// Probing follows connections, not the map: with 200 peers in the map and one
/// connection, a tick probes only the connected peer, and a peer without a
/// connection still gets its PING answered and probed back.
#[test]
fn only_connected_peers_are_probed_but_every_peer_is_answered() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let now = Instant::now();
    me.state
        .set_local_candidates(now, vec![host("192.0.2.10:4000")]);
    let others: Vec<Node> = (0..200)
        .map(|index| {
            Node::new(
                10 + (index % 200) as u8,
                &format!("198.51.100.{}:5000", index % 200 + 1),
            )
        })
        .collect();
    let peers: Vec<Peer> = others
        .iter()
        .enumerate()
        .map(|(index, node)| {
            peer_entry(
                index,
                node,
                &[host(&format!("198.51.100.{}:5000", index % 200 + 1))],
                Some("r1"),
            )
        })
        .collect();
    me.state.on_netmap(now, &map(&me, peers));
    assert!(me.state.tick(now).is_empty(), "a map alone probes nobody");

    let connected = &others[7];
    assert!(!direct_targets(&me.state.on_peer_active(now, connected.id)).is_empty());
    let probed = direct_targets(&me.state.tick(now + PROBE_INTERVAL));
    assert!(!probed.is_empty());
    assert!(
        probed.iter().all(|to| *to == connected.addr),
        "only the connected peer may be probed, got {probed:?}"
    );

    let stranger = &others[150];
    let hello = ping(stranger, me.id, [3u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(now, stranger.addr, &hello);
    assert_eq!(
        direct_targets(&replies)
            .iter()
            .filter(|target| **target == stranger.addr)
            .count(),
        2,
        "expected a PONG and a probe back to a peer without a connection"
    );
}

fn map(me: &Node, peers: Vec<Peer>) -> Netmap {
    netmap(me, peers)
}

/// The PING (not a PONG) sent to one address.
fn probe_to(outbounds: &[Outbound], addr: EndpointAddr) -> Vec<u8> {
    outbounds
        .iter()
        .find_map(|outbound| match outbound {
            Outbound::Direct { to, datagram } if *to == addr && Ping::decode(datagram).is_ok() => {
                Some(datagram.clone())
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("no PING to {addr}"))
}

/// A node with a verified, selected direct path to its peer.
fn direct_pair(me_addr: &str, peer_addr: &str, t0: Instant) -> (Node, Node) {
    let mut me = Node::new(1, me_addr);
    let peer = Node::new(2, peer_addr);
    me.state
        .on_netmap(t0, &map_with(&me, &peer, &[host(&peer.addr.to_string())]));
    me.state
        .set_local_candidates(t0, vec![host(&me.addr.to_string())]);
    let _ = me.state.take_local_change();
    let outbounds = me.state.on_peer_active(t0, peer.id);
    let pong = answer_ping(&peer, &probe_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(t0 + ms(5), peer.addr, &pong);
    assert_eq!(path_label(&me.state, peer.id), "direct");
    (me, peer)
}

#[test]
fn a_network_change_drops_a_path_whose_local_address_is_gone_at_once() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);

    let change = t0 + ms(100);
    let outbounds = me
        .state
        .network_changed(change, vec![host("192.0.2.99:4000")], &[]);
    // No six-second wait: the relay carries the traffic right away.
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
    assert!(me.state.take_local_change().is_some());
    // The address that worked is probed again at once, from the new address.
    assert_eq!(direct_targets(&outbounds), vec![peer.addr]);
    assert!(
        !has_relay_callme(&outbounds),
        "the CALLME waits until the relay session is back"
    );
    assert!(has_relay_callme(
        &me.state.announce_change(change + ms(200))
    ));

    // The answer to that probe brings the direct path back, and small packets
    // keep going through the relay as well until the window closes.
    let pong = answer_ping(&peer, &probe_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(change + ms(60), peer.addr, &pong);
    assert_eq!(
        me.state.direct_send_target(peer.id),
        Some((peer.addr, Some(change + DUAL_SEND_WINDOW)))
    );
}

#[test]
fn a_path_kept_through_a_network_change_must_answer_within_the_suspect_window() {
    let t0 = Instant::now();
    let change = t0 + ms(100);

    // Unanswered: abandoned after the suspect window, not the dead-path window.
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);
    let outbounds = me.state.network_changed(
        change,
        vec![host("192.0.2.10:4000"), host("192.0.2.11:4000")],
        &[peer.addr],
    );
    assert_eq!(path_label(&me.state, peer.id), "direct");
    assert_eq!(direct_targets(&outbounds), vec![peer.addr]);
    me.state.tick(change + SUSPECT_WINDOW - ms(1));
    assert_eq!(path_label(&me.state, peer.id), "direct");
    me.state.tick(change + SUSPECT_WINDOW);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
    assert!(SUSPECT_WINDOW < DIRECT_DEAD_AFTER);

    // Answered: the path stays.
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);
    let outbounds = me
        .state
        .network_changed(change, vec![host("192.0.2.10:4000")], &[peer.addr]);
    let pong = answer_ping(&peer, &probe_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(change + ms(40), peer.addr, &pong);
    me.state.tick(change + SUSPECT_WINDOW + ms(100));
    assert_eq!(path_label(&me.state, peer.id), "direct");
}

#[test]
fn the_relay_reporting_a_new_address_after_a_network_change_keeps_paths_verified_since() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);
    let change = t0 + ms(100);
    let outbounds = me
        .state
        .network_changed(change, vec![host("192.0.2.99:4000")], &[]);
    let pong = answer_ping(&peer, &probe_to(&outbounds, peer.addr), me.addr);
    me.state.on_path_datagram(change + ms(60), peer.addr, &pong);
    assert_eq!(path_label(&me.state, peer.id), "direct");

    // The relay session comes back and reports this node's new public address.
    me.state.set_local_candidates(
        change + ms(300),
        vec![host("192.0.2.99:4000"), reflexive("203.0.113.9:4000")],
    );
    assert_eq!(path_label(&me.state, peer.id), "direct");
}

#[test]
fn a_ping_from_a_new_address_doubts_the_old_path_and_switches_once_the_new_one_answers() {
    let t0 = Instant::now();
    let (mut me, roamer) = direct_pair("198.51.100.20:5000", "192.0.2.10:4000", t0);
    let old = roamer.addr;
    let moved = address("203.0.113.7:6000");

    let t1 = t0 + ms(500);
    let hello = ping(&roamer, me.id, [7u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(t1, moved, &hello);
    assert_eq!(pongs(&replies), 1);
    // The new address is probed back, and the old path is probed to see
    // whether it still works.
    let probe = probe_to(&replies, moved);
    let _ = probe_to(&replies, old);
    assert_eq!(
        me.state.direct_send_target(roamer.id),
        Some((old, Some(t1 + DUAL_SEND_WINDOW)))
    );

    // Nothing arrived on the old path since: the verified new one wins at
    // once, regardless of the hysteresis.
    let pong = answer_ping(&roamer, &probe, me.addr);
    me.state.on_path_datagram(t1 + ms(80), moved, &pong);
    assert_eq!(
        me.state.datagram_target(roamer.id),
        Some(DatagramTarget::Direct(moved))
    );
    // And the old path is not switched back to.
    me.state.tick(t1 + ms(900));
    assert_eq!(
        me.state.datagram_target(roamer.id),
        Some(DatagramTarget::Direct(moved))
    );
}

#[test]
fn a_new_address_does_not_replace_a_path_that_is_still_delivering() {
    let t0 = Instant::now();
    let (mut me, roamer) = direct_pair("198.51.100.20:5000", "192.0.2.10:4000", t0);
    let old = roamer.addr;
    let second = address("203.0.113.7:6000");

    let t1 = t0 + ms(500);
    let hello = ping(&roamer, me.id, [8u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(t1, second, &hello);
    let probe = probe_to(&replies, second);
    // The old path keeps carrying packets after the probe went out.
    authenticated_quic(&mut me.state, t1 + ms(20), old, 1200);
    let pong = answer_ping(&roamer, &probe, me.addr);
    me.state.on_path_datagram(t1 + ms(80), second, &pong);
    assert_eq!(
        me.state.datagram_target(roamer.id),
        Some(DatagramTarget::Direct(old))
    );
    me.state.tick(t1 + SUSPECT_WINDOW + ms(100));
    assert_eq!(
        me.state.datagram_target(roamer.id),
        Some(DatagramTarget::Direct(old))
    );
}

#[test]
fn a_ping_from_a_new_address_without_an_answer_on_the_old_path_falls_back_within_a_second() {
    let t0 = Instant::now();
    let (mut me, roamer) = direct_pair("198.51.100.20:5000", "192.0.2.10:4000", t0);
    let t1 = t0 + ms(500);
    let hello = ping(&roamer, me.id, [9u8; 12], unix_now(), me.addr);
    me.state
        .on_path_datagram(t1, address("203.0.113.7:6000"), &hello);
    me.state.tick(t1 + SUSPECT_WINDOW);
    assert_eq!(path_label(&me.state, roamer.id), "relay:r1");
}

#[test]
fn a_callme_doubts_the_selected_path_and_opens_the_dual_send_window() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);
    let t1 = t0 + ms(2000);
    let message = callme(&peer, me.id, unix_now(), vec![host("198.51.100.20:5000")]);
    let replies = me
        .state
        .on_relay_datagram(t1, relay_addr(), peer.id, &message);
    let _ = probe_to(&replies, peer.addr);
    assert_eq!(
        me.state.direct_send_target(peer.id),
        Some((peer.addr, Some(t1 + DUAL_SEND_WINDOW)))
    );
    me.state.tick(t1 + SUSPECT_WINDOW);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
}

#[test]
fn ipv6_paths_are_preferred_over_faster_ipv4_ones() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let v4 = peer.addr;
    let v6 = address("[2001:db8::20]:5000");
    let t0 = Instant::now();
    me.state.on_netmap(
        t0,
        &map_with(
            &me,
            &peer,
            &[host("198.51.100.20:5000"), host("[2001:db8::20]:5000")],
        ),
    );
    me.state.set_local_candidates(
        t0,
        vec![host("192.0.2.10:4000"), host("[2001:db8::10]:4000")],
    );
    let outbounds = me.state.on_peer_active(t0, peer.id);
    // IPv4 answers first and much faster; it is used until IPv6 works.
    let pong4 = answer_ping(&peer, &probe_to(&outbounds, v4), me.addr);
    me.state.on_path_datagram(t0 + ms(5), v4, &pong4);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4))
    );
    // Asymmetric one-way IPv6 PONG alone stays on working IPv4 until the peer
    // proves it also recognizes our IPv6 path.
    let pong6 = answer_ping(
        &peer,
        &probe_to(&outbounds, v6),
        address("[2001:db8::10]:4000"),
    );
    me.state.on_path_datagram(t0 + ms(75), v6, &pong6);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4))
    );
    let reverse_ping6 = ping(
        &peer,
        me.id,
        [77u8; 12],
        unix_now(),
        address("[2001:db8::10]:4000"),
    );
    me.state.on_path_datagram(t0 + ms(80), v6, &reverse_ping6);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v6))
    );
    // A later, faster IPv4 answer does not take it back.
    let outbounds = me.state.tick(t0 + PROBE_INTERVAL);
    let pong4 = answer_ping(&peer, &probe_to(&outbounds, v4), me.addr);
    me.state
        .on_path_datagram(t0 + PROBE_INTERVAL + ms(1), v4, &pong4);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v6))
    );
}

#[test]
fn reverse_ping_for_peer_observed_ipv6_nat_address_is_accepted_without_publishing() {
    let mut client = Node::new(1, "10.0.2.15:4000");
    let server = Node::new(2, "[2001:db8::20]:5000");
    let bystander = Node::new(3, "[2001:db8::30]:6000");
    let t0 = Instant::now();
    // Relay only observed the client over IPv4, never IPv6.
    client
        .state
        .set_observed_ips(t0, vec!["203.0.113.9".parse().unwrap()]);
    client.state.set_local_candidates(
        t0,
        vec![
            host("10.0.2.15:4000"),
            host("[fd00::10]:4000"),
            reflexive("203.0.113.9:4000"),
        ],
    );
    client.state.on_netmap(
        t0,
        &map(
            &client,
            vec![
                peer_entry(0, &server, &[host("[2001:db8::20]:5000")], Some("r1")),
                peer_entry(1, &bystander, &[host("[2001:db8::30]:6000")], Some("r1")),
            ],
        ),
    );
    let outbounds = client.state.on_peer_active(t0, server.id);
    let probe = probe_to(&outbounds, server.addr);

    // The server saw the client behind an IPv6 NAT address that no relay knows.
    let nat66_seen = address("[2001:db8::99]:51234");
    let pong = answer_ping(&server, &probe, nat66_seen);
    client
        .state
        .on_path_datagram(t0 + ms(20), server.addr, &pong);

    // Still must not publish an unconfirmed reflexive candidate to the map.
    assert_eq!(client.state.stats().dropped_unconfirmed_reflexive, 1);
    assert!(
        !client
            .state
            .local_candidates()
            .iter()
            .any(|c| c.addr == nat66_seen),
        "unconfirmed peer observation must not be published"
    );

    // A direct reverse PING from the same peer naming that address is answered.
    let reverse = ping(&server, client.id, [7; 12], unix_now(), nat66_seen);
    let replies = client
        .state
        .on_path_datagram(t0 + ms(25), server.addr, &reverse);
    assert_eq!(
        pongs(&replies),
        1,
        "reverse direct PING naming peer-observed NAT address must be answered"
    );

    // A different peer cannot use that observation.
    let spoofed = ping(&bystander, client.id, [8; 12], unix_now(), nat66_seen);
    let dropped_before = client.state.stats().dropped_not_for_us;
    let replies = client
        .state
        .on_path_datagram(t0 + ms(30), bystander.addr, &spoofed);
    assert_eq!(pongs(&replies), 0);
    assert_eq!(client.state.stats().dropped_not_for_us, dropped_before + 1);

    // A relayed PING cannot use the direct per-peer observation either.
    let relayed = ping(&server, client.id, [9; 12], unix_now(), nat66_seen);
    let dropped_before = client.state.stats().dropped_not_for_us;
    let replies = client
        .state
        .on_relay_datagram(t0 + ms(35), relay_addr(), server.id, &relayed);
    assert_eq!(pongs(&replies), 0);
    assert_eq!(client.state.stats().dropped_not_for_us, dropped_before + 1);

    // After a network change, the old per-peer observation is cleared.
    let _ = client.state.network_changed(
        t0 + ms(500),
        vec![host("10.0.2.16:4000"), host("[fd00::11]:4000")],
        &[],
    );
    let stale_reverse = ping(&server, client.id, [10; 12], unix_now(), nat66_seen);
    let dropped_before = client.state.stats().dropped_not_for_us;
    let replies = client
        .state
        .on_path_datagram(t0 + ms(510), server.addr, &stale_reverse);
    assert_eq!(pongs(&replies), 0);
    assert_eq!(client.state.stats().dropped_not_for_us, dropped_before + 1);
}

#[test]
fn direct_path_blackholing_quic_while_answering_pongs_falls_back_and_cools_down() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );

    // Outbound QUIC keeps leaving across multiple ticks while zero QUIC
    // packets arrive on the direct path.
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(1000));
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(2000));
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr)),
        "must not fall back before the black-hole window elapses"
    );
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(3000));
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );

    // At first_tx + DIRECT_QUIC_BLACKHOLE_AFTER (t0 + 4s) it falls back to relay.
    let fall_at = t0 + ms(1000) + DIRECT_QUIC_BLACKHOLE_AFTER;
    let out = me.state.tick(fall_at);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
    assert!(
        has_relay_callme(&out),
        "fallback should resume CALLME probing"
    );

    // Even when small PING/PONG probes keep answering during the cooldown,
    // selection must not jump back to the black-holed direct path.
    let probe_at = fall_at + PROBE_INTERVAL;
    let out = me.state.tick(probe_at);
    let pong = answer_ping(&peer, &probe_to(&out, peer.addr), me.addr);
    me.state
        .on_path_datagram(probe_at + ms(10), peer.addr, &pong);
    assert_eq!(
        path_label(&me.state, peer.id),
        "relay:r1",
        "PONG during black-hole cooldown must not reselect the broken path"
    );

    // A real QUIC packet arriving on the path clears the cooldown immediately.
    authenticated_quic(&mut me.state, probe_at + ms(20), peer.addr, 1200);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );

    // Also verify natural cooldown expiry: trigger black hole again, wait past
    // DIRECT_BLACKHOLE_COOLDOWN, then a PONG reselects it.
    let t2 = probe_at + ms(1000);
    // Keep last_pong_rx fresh during the stall so cooldown applies even though
    // a QUIC packet arrived earlier.
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t2);
    me.state.on_direct_send(peer.id);
    let out = me.state.tick(t2 + PROBE_INTERVAL);
    let pong = answer_ping(&peer, &probe_to(&out, peer.addr), me.addr);
    me.state
        .on_path_datagram(t2 + PROBE_INTERVAL + ms(5), peer.addr, &pong);
    // Wait one more tick after the PONG; stall triggers with cooldown.
    let fall2 = t2 + PROBE_INTERVAL + ms(1000);
    let _ = me.state.tick(fall2);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");

    let after_cooldown = fall2 + DIRECT_BLACKHOLE_COOLDOWN + ms(100);
    let out = me.state.tick(after_cooldown);
    let pong = answer_ping(&peer, &probe_to(&out, peer.addr), me.addr);
    me.state
        .on_path_datagram(after_cooldown + ms(10), peer.addr, &pong);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr)),
        "after cooldown expires, a fresh PONG may try the direct path again"
    );
}

#[test]
fn blackholed_ipv6_path_falls_back_to_working_ipv4_direct_path() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let v4 = peer.addr;
    let v6 = address("[2001:db8::20]:5000");
    let t0 = Instant::now();
    me.state.on_netmap(
        t0,
        &map_with(
            &me,
            &peer,
            &[host("198.51.100.20:5000"), host("[2001:db8::20]:5000")],
        ),
    );
    me.state.set_local_candidates(
        t0,
        vec![host("192.0.2.10:4000"), host("[2001:db8::10]:4000")],
    );
    let out = me.state.on_peer_active(t0, peer.id);
    let pong4 = answer_ping(&peer, &probe_to(&out, v4), me.addr);
    let pong6 = answer_ping(&peer, &probe_to(&out, v6), address("[2001:db8::10]:4000"));
    let reverse_ping6 = ping(
        &peer,
        me.id,
        [78u8; 12],
        unix_now(),
        address("[2001:db8::10]:4000"),
    );
    me.state.on_path_datagram(t0 + ms(10), v4, &pong4);
    me.state.on_path_datagram(t0 + ms(14), v6, &reverse_ping6);
    me.state.on_path_datagram(t0 + ms(15), v6, &pong6);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v6)),
        "IPv6 is selected initially"
    );

    // QUIC traffic leaves on IPv6 with zero QUIC replies on IPv6 (even if IPv4
    // receives packets), so IPv6 is marked black-holed and selection switches
    // straight to the working IPv4 path.
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(1000));
    authenticated_quic(&mut me.state, t0 + ms(1100), v4, 1200);
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(2000));
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(1000) + DIRECT_QUIC_BLACKHOLE_AFTER);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4)),
        "black-holed IPv6 should fall back to working IPv4"
    );
}

#[test]
fn lone_trailing_quic_send_before_idle_does_not_trigger_blackhole() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);

    // Receive data, send one delayed ACK, then stay idle while keepalive PONGs
    // continue.
    authenticated_quic(&mut me.state, t0 + ms(100), peer.addr, 1200);
    me.state.on_direct_send(peer.id);
    for sec in 1..=4 {
        let _ = me.state.tick(t0 + ms(sec * 1000));
        assert_eq!(
            me.state.datagram_target(peer.id),
            Some(DatagramTarget::Direct(peer.addr)),
            "a single trailing packet followed by silence must not trigger fallback"
        );
    }

    // A brand-new request sent right before tick 4 must still get at least a
    // full second for its reply before a stall can fire.
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(4100));
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr)),
        "a fresh send must not immediately pair with an old trailing packet"
    );
    authenticated_quic(&mut me.state, t0 + ms(4200), peer.addr, 1200);
    let _ = me.state.tick(t0 + ms(5100));
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );
}

#[test]
fn complete_link_silence_falls_back_without_blackhole_cooldown() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);
    // Real QUIC traffic flowed on the direct path before the outage.
    authenticated_quic(&mut me.state, t0 + ms(100), peer.addr, 1200);

    // Peer's link goes completely down: QUIC sends get no replies and no PONGs
    // arrive either.
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(1000));
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(2000));
    let fall_at = t0 + ms(1000) + DIRECT_QUIC_BLACKHOLE_AFTER;
    let _ = me.state.tick(fall_at);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");

    // 2 seconds later the link comes back and answers a probe: because this was
    // total silence (not PONG-alive / QUIC-dead), direct recovers immediately.
    let back_at = fall_at + PROBE_INTERVAL;
    let out = me.state.tick(back_at);
    let pong = answer_ping(&peer, &probe_to(&out, peer.addr), me.addr);
    me.state
        .on_path_datagram(back_at + ms(10), peer.addr, &pong);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr)),
        "a link that went completely silent must recover on the first PONG"
    );
}

#[test]
fn blackholed_path_after_initial_small_quic_packet_probes_during_stall_and_cools_down() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);

    // An initial small QUIC packet (such as an early 0.5-RTT packet or ACK)
    // passes the MTU black hole right after verification, making last_quic_rx
    // newer than verified_at even though large QUIC packets are dropped.
    authenticated_quic(&mut me.state, t0 + ms(2), peer.addr, 138);

    // Outbound QUIC packets cross two ticks before the 5 s keepalive interval.
    me.state.on_direct_send(peer.id);
    let out1 = me.state.tick(t0 + ms(1000));
    assert!(direct_targets(&out1).is_empty());
    me.state.on_direct_send(peer.id);
    let out2 = me.state.tick(t0 + ms(2000));

    // The second send tick probes the path so probe liveness is confirmed
    // before the black-hole timeout fires.
    let pong = answer_ping(&peer, &probe_to(&out2, peer.addr), me.addr);
    me.state.on_path_datagram(t0 + ms(2005), peer.addr, &pong);

    let fall_at = t0 + ms(1000) + DIRECT_QUIC_BLACKHOLE_AFTER;
    let out = me.state.tick(fall_at);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
    assert!(has_relay_callme(&out));

    // Even if a reactive probe exchanges PONGs immediately after fallback,
    // cooldown keeps the node on the relay instead of bouncing back to direct.
    let callme_back = callme(&peer, me.id, unix_now(), vec![host("198.51.100.20:5000")]);
    let replies = me
        .state
        .on_relay_datagram(fall_at + ms(2), relay_addr(), peer.id, &callme_back);
    let pong = answer_ping(&peer, &probe_to(&replies, peer.addr), me.addr);
    me.state.on_path_datagram(fall_at + ms(4), peer.addr, &pong);
    assert_eq!(
        path_label(&me.state, peer.id),
        "relay:r1",
        "cooldown must prevent immediate reselection of the black-holed path"
    );
}

#[test]
fn small_direct_quic_packet_during_blackhole_cooldown_does_not_clear_cooldown() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);

    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(1000));
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(2000));
    let fall_at = t0 + ms(1000) + DIRECT_QUIC_BLACKHOLE_AFTER;
    let _ = me.state.tick(fall_at);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");

    // A small QUIC ACK or control packet (< 1200 B) passes an MTU black hole
    // while the peer is still on direct; it must not clear the cooldown.
    authenticated_quic(&mut me.state, fall_at + ms(100), peer.addr, 138);
    assert_eq!(
        path_label(&me.state, peer.id),
        "relay:r1",
        "small direct QUIC packet must not clear black-hole cooldown"
    );

    // A full-MTU direct QUIC packet (>= 1200 B) clears the cooldown and
    // restores the direct path.
    authenticated_quic(&mut me.state, fall_at + ms(200), peer.addr, 1200);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );
}

#[test]
fn mid_connection_blackhole_between_periodic_probes_cools_down() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);

    // Normal full-MTU QUIC traffic succeeds after verification, then an MTU
    // black hole starts before the next 5 s periodic keepalive probe.
    authenticated_quic(&mut me.state, t0 + ms(100), peer.addr, 1200);
    me.state.on_direct_send(peer.id);
    let _ = me.state.tick(t0 + ms(1000));
    me.state.on_direct_send(peer.id);
    let out = me.state.tick(t0 + ms(2000));

    let pong = answer_ping(&peer, &probe_to(&out, peer.addr), me.addr);
    me.state.on_path_datagram(t0 + ms(2010), peer.addr, &pong);

    let fall_at = t0 + ms(1000) + DIRECT_QUIC_BLACKHOLE_AFTER;
    let _ = me.state.tick(fall_at);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");

    // Subsequent PONGs during the cooldown window must not restore direct.
    let probe_at = fall_at + PROBE_INTERVAL;
    let out = me.state.tick(probe_at);
    let pong = answer_ping(&peer, &probe_to(&out, peer.addr), me.addr);
    me.state
        .on_path_datagram(probe_at + ms(10), peer.addr, &pong);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
}

#[test]
fn relayed_bulk_quic_after_unproductive_direct_path_falls_back_to_relay() {
    let t0 = Instant::now();
    let (mut me, peer) = direct_pair("192.0.2.10:4000", "198.51.100.20:5000", t0);

    // Within the initial settle window (< SUSPECT_WINDOW), a relayed Initial
    // must not tear down a freshly verified direct path.
    let out = me.state.on_relay_quic(t0 + ms(100), peer.id);
    assert!(out.is_empty());
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );

    // Once settled, if direct QUIC traffic actually arrived recently, a relayed
    // packet does not trigger fallback either.
    authenticated_quic(&mut me.state, t0 + ms(900), peer.addr, 1200);
    let out = me.state.on_relay_quic(t0 + ms(1200), peer.id);
    assert!(out.is_empty());
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(peer.addr))
    );

    // After SUSPECT_WINDOW with no direct QUIC arrival, a bulk relayed QUIC
    // packet from the peer proves the peer is sending over the relay, so this
    // side falls back immediately instead of sending its reply into a black hole.
    let out = me
        .state
        .on_relay_quic(t0 + ms(900) + SUSPECT_WINDOW, peer.id);
    assert_eq!(path_label(&me.state, peer.id), "relay:r1");
    assert!(has_relay_callme(&out));
}

#[test]
fn asymmetric_ipv6_pong_and_reprobe_do_not_disrupt_working_ipv4() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let v4 = peer.addr;
    let v6 = address("[2001:db8::20]:5000");
    let my_v6 = address("[2001:db8::10]:4000");
    let t0 = Instant::now();
    me.state.on_netmap(
        t0,
        &map_with(&me, &peer, &[host(&v4.to_string()), host(&v6.to_string())]),
    );
    me.state.set_local_candidates(
        t0,
        vec![host(&me.addr.to_string()), host(&my_v6.to_string())],
    );
    let out = me.state.on_peer_active(t0, peer.id);
    let pong4 = answer_ping(&peer, &probe_to(&out, v4), me.addr);
    me.state.on_path_datagram(t0 + ms(20), v4, &pong4);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4))
    );

    // Peer sends CALLME 5 ms later; we reprobe IPv6 and get a one-way PONG(v6)
    // 25 ms later with zero IPv6 PING/QUIC from the peer.
    let callme_msg = callme(
        &peer,
        me.id,
        unix_now(),
        vec![host(&v4.to_string()), host(&v6.to_string())],
    );
    let reprobes = me
        .state
        .on_relay_datagram(t0 + ms(25), relay_addr(), peer.id, &callme_msg);
    let pong6 = answer_ping(&peer, &probe_to(&reprobes, v6), my_v6);
    me.state.on_path_datagram(t0 + ms(50), v6, &pong6);
    // Must stay on working IPv4 rather than marking IPv4 stale or switching to
    // unconfirmed IPv6.
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4))
    );

    // Direct traffic continues cleanly on IPv4; once the peer proves it
    // recognizes IPv6 with a signed PING from v6, the upgrade happens.
    authenticated_quic(&mut me.state, t0 + ms(60), v4, 1200);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4))
    );
    let ping6 = ping(&peer, me.id, [61u8; 12], unix_now(), my_v6);
    me.state.on_path_datagram(t0 + ms(80), v6, &ping6);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v6))
    );
}

#[test]
fn unauthenticated_bytes_from_ipv6_candidate_do_not_confirm_it() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let v4 = peer.addr;
    let v6 = address("[2001:db8::20]:5000");
    let my_v6 = address("[2001:db8::10]:4000");
    let t0 = Instant::now();
    me.state.on_netmap(
        t0,
        &map_with(&me, &peer, &[host(&v4.to_string()), host(&v6.to_string())]),
    );
    me.state.set_local_candidates(
        t0,
        vec![host(&me.addr.to_string()), host(&my_v6.to_string())],
    );
    let out = me.state.on_peer_active(t0, peer.id);
    let pong4 = answer_ping(&peer, &probe_to(&out, v4), me.addr);
    me.state.on_path_datagram(t0 + ms(20), v4, &pong4);
    let callme_msg = callme(
        &peer,
        me.id,
        unix_now(),
        vec![host(&v4.to_string()), host(&v6.to_string())],
    );
    let reprobes = me
        .state
        .on_relay_datagram(t0 + ms(25), relay_addr(), peer.id, &callme_msg);
    let pong6 = answer_ping(&peer, &probe_to(&reprobes, v6), my_v6);
    me.state.on_path_datagram(t0 + ms(50), v6, &pong6);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(v4))
    );

    // The path layer reports every QUIC-looking datagram from a bound address
    // before QUIC decrypts it, so anyone able to spoof the IPv6 source can
    // produce these. Neither full-size nor small ones may count as the peer
    // confirming our IPv6 address.
    for i in 0..8u64 {
        let len = if i % 2 == 0 { 1200 } else { 40 };
        authenticated_quic(&mut me.state, t0 + ms(60 + i * 10), v6, len);
        assert_eq!(
            me.state.datagram_target(peer.id),
            Some(DatagramTarget::Direct(v4)),
            "unauthenticated bytes from the IPv6 candidate reopened the one-way switch"
        );
    }
}

#[test]
fn netmap_update_prunes_dead_endpoints_and_probing_full_evicts_for_live_ping() {
    let mut me = Node::new(1, "192.0.2.10:4000");
    let peer = Node::new(2, "198.51.100.20:5000");
    let t0 = Instant::now();
    me.state
        .set_local_candidates(t0, vec![host(&me.addr.to_string())]);

    // Peer initially publishes 16 host endpoints including ULA addresses.
    let mut first_eps: Vec<Endpoint> = (1..=16)
        .map(|i| host(&format!("[fd00::{}]:5000", i)))
        .collect();
    me.state.on_netmap(t0, &map_with(&me, &peer, &first_eps));
    let out = me.state.on_peer_active(t0, peer.id);
    assert_eq!(direct_targets(&out).len(), MAX_CANDIDATES);

    // Now all 16 slots are `Probing`. A live direct PING arrives from a brand
    // new public address of `peer`: eviction must admit it instead of dropping.
    let live_src = address("203.0.113.88:5555");
    let live_ping = ping(&peer, me.id, [91u8; 12], unix_now(), me.addr);
    let replies = me.state.on_path_datagram(t0 + ms(10), live_src, &live_ping);
    assert_eq!(pongs(&replies), 1);
    let reverse_probe = probe_to(&replies, live_src);
    let pong = answer_ping(&peer, &reverse_probe, me.addr);
    me.state.on_path_datagram(t0 + ms(20), live_src, &pong);
    assert_eq!(
        me.state.datagram_target(peer.id),
        Some(DatagramTarget::Direct(live_src)),
        "live PING source must evict a Probing slot and verify immediately"
    );

    // Next, the peer restarts on a new port and drops old `[fd00::1..15]` from
    // the map: `on_netmap` prunes disappeared unverified map endpoints while
    // keeping working `live_src`, then probes the new address immediately.
    first_eps.truncate(1);
    first_eps.push(host("198.51.100.99:6000"));
    me.state
        .on_netmap(t0 + ms(50), &map_with(&me, &peer, &first_eps));
    let out = me.state.tick(t0 + PROBE_INTERVAL + ms(50));
    assert!(
        direct_targets(&out).contains(&address("198.51.100.99:6000")),
        "new rotated endpoint must be probed after pruning disappeared map entries"
    );
}
