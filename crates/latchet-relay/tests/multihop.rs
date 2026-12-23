// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! End-to-end integration tests for multihop inter-relay links, opaque forwarding,
//! security isolation, MTU & probe failover, per-pair limits, hot reload, and
//! read-only statistics export over real loopback sockets.

mod support;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latchet_core::tls::Identity;
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::{LINK_MTU_PROBE_LEN, MAX_RELAY_DATAGRAM, MAX_RELAY_PAYLOAD};
use latchet_proto::netmap::RelayTicketPayload;
use latchet_proto::relay::{
    auth_signing_input, encode_tcp_frame, link_auth_ok_signing_input, link_auth_signing_input,
    multihop_eligible, relay_network_id, relay_wire_id, Auth, Hello, LinkAuth, LinkHello,
    LinkProbe, MultihopMessage, RelayLinkMessage, RelayMessage, Send,
};
use latchet_proto::relay_stats::{
    MultihopDropStats, RelayDemandStats, RelayPairStats, RelayServiceClass, RelayStatsSnapshot,
};
use latchet_proto::routing_table::{
    ForwardPath, ForwardRule, ForwardTarget, NeighborLink, RoutingTable, TransitRule,
};
use latchet_proto::sign::routing_table_signing_input;
use latchet_relay::clock::Clock;
use latchet_relay::config::{RelayConfig, RelayLimits};
use latchet_relay::Relay;
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use support::{expect_recv, keypair, network, node_id, TestClock, TestNode, START_UNIX_SECS};
use tokio::io::AsyncReadExt;
use tokio::net::{UdpSocket, UnixStream};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let dir =
        std::env::temp_dir().join(format!("latchet-mh-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

struct TestRelay {
    relay: Relay,
    key: NodeId,
    table_path: PathBuf,
    stats_path: PathBuf,
}

impl TestRelay {
    async fn start(
        seed: u8,
        server_key: NodeId,
        clock: Arc<dyn Clock>,
        limits: RelayLimits,
        table_path: PathBuf,
        stats_path: PathBuf,
    ) -> Self {
        let identity = Arc::new(Identity::from_seed(&[seed; 32]).expect("identity"));
        let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let config = RelayConfig::new(identity, vec![server_key], listen)
            .with_tcp_listen(Some(listen))
            .with_routing_table(Some(table_path.clone()))
            .with_routing_table_poll_interval(Duration::from_millis(25))
            .with_stats_socket(Some(stats_path.clone()))
            .with_limits(limits)
            .with_clock(clock);
        let relay = Relay::bind(config).await.expect("relay bind");
        let key = relay.key();
        Self {
            relay,
            key,
            table_path,
            stats_path,
        }
    }

    fn udp(&self) -> SocketAddr {
        self.relay.local_addr()
    }

    fn tcp(&self) -> SocketAddr {
        self.relay.tcp_local_addr().expect("tcp")
    }

    fn ep(&self) -> EndpointAddr {
        EndpointAddr::from_socket_addr(self.udp()).expect("ep")
    }

    fn write_table(&self, server: &Ed25519KeyPair, table: &RoutingTable) {
        let bytes = sign_table(server, table);
        write_atomic(&self.table_path, &bytes);
        self.relay.trigger_routing_table_reload();
    }

    async fn wait_link_healthy(&self, peer: NodeId, min_probes: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let snap = self.relay.stats_snapshot();
            if let Some(link) = snap.links.iter().find(|l| l.peer == peer) {
                if link.probes_sent > link.probes_lost
                    && link.probes_sent >= min_probes
                    && link.rtt_p50_us.is_some()
                {
                    return;
                }
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for link {} on relay {}: links={:?}",
                peer.short(),
                self.key.short(),
                snap.links
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_table_version(&self, version: u64) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if self
                .relay
                .routing_table()
                .is_some_and(|t| t.version >= version)
            {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for routing table version {version}"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    async fn read_stats_socket(&self) -> (Vec<u8>, RelayStatsSnapshot) {
        let mut stream = UnixStream::connect(&self.stats_path)
            .await
            .expect("connect stats socket");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read stats");
        let snap = RelayStatsSnapshot::decode(&raw).expect("decode snapshot");
        (raw, snap)
    }
}

fn sign_table(server: &Ed25519KeyPair, table: &RoutingTable) -> Vec<u8> {
    let mut bytes = table.encode_payload().expect("encode table");
    let sig = server.sign(&routing_table_signing_input(&bytes));
    bytes.extend_from_slice(sig.as_ref());
    bytes
}

fn write_atomic(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).expect("write tmp");
    fs::rename(&tmp, path).expect("rename routing table");
}

async fn auth_udp(
    node: &TestNode,
    relay_addr: SocketAddr,
    relay_key: NodeId,
    server: &Ed25519KeyPair,
    exp: u64,
    mh: Option<bool>,
    cp: Option<u8>,
) {
    let mut ticket = RelayTicketPayload::new(node.id, node.net, exp);
    ticket.mh = mh;
    ticket.cp = cp;
    auth_udp_with(node, relay_addr, relay_key, server, ticket).await;
}

async fn auth_udp_with(
    node: &TestNode,
    relay_addr: SocketAddr,
    relay_key: NodeId,
    server: &Ed25519KeyPair,
    ticket: RelayTicketPayload,
) {
    let challenge = node.challenge(relay_addr).await;
    let payload = serde_json::to_vec(&ticket).expect("ticket");
    let mut sig = [0u8; 64];
    sig.copy_from_slice(
        server
            .sign(&latchet_proto::sign::relay_ticket_signing_input(&payload))
            .as_ref(),
    );
    let msg = node.auth_with(&challenge.cookie, payload, sig, relay_key);
    node.send_raw(relay_addr, &msg).await;
    assert!(matches!(
        node.recv_message().await,
        Some(RelayMessage::AuthOk(_))
    ));
}

async fn auth_tcp(
    seed: u8,
    net: NetworkId,
    tcp_addr: SocketAddr,
    relay_key: NodeId,
    server: &Ed25519KeyPair,
    exp: u64,
    mh: Option<bool>,
) -> support::TcpNode {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        latchet_core::tls::client_config_relay_fallback(*relay_key.as_bytes()).expect("tls"),
    ));
    let tcp_stream = tokio::net::TcpStream::connect(tcp_addr)
        .await
        .expect("tcp connect");
    let stream = connector
        .connect(
            rustls::pki_types::ServerName::try_from("relay").expect("name"),
            tcp_stream,
        )
        .await
        .expect("tls connect");
    let key = keypair(&[seed; 32]);
    let id = node_id(&key);
    let mut tcp = support::TcpNode {
        stream,
        key,
        id,
        net,
    };
    tcp.send_message(&RelayMessage::Hello(Hello {
        nonce: [0x66; 16],
        node: tcp.id,
    }))
    .await;
    let Some(RelayMessage::Challenge(ch)) = tcp.recv_message().await else {
        panic!("expected TCP challenge");
    };
    let mut ticket = RelayTicketPayload::new(tcp.id, net, exp);
    ticket.mh = mh;
    let payload = serde_json::to_vec(&ticket).expect("ticket");
    let mut tsig = [0u8; 64];
    tsig.copy_from_slice(
        server
            .sign(&latchet_proto::sign::relay_ticket_signing_input(&payload))
            .as_ref(),
    );
    let mut nsig = [0u8; 64];
    nsig.copy_from_slice(
        tcp.key
            .sign(&auth_signing_input(&ch.cookie, relay_key, [0x66; 16]))
            .as_ref(),
    );
    tcp.send_message(&RelayMessage::Auth(Auth {
        nonce: [0x66; 16],
        node: tcp.id,
        cookie: ch.cookie,
        ticket_payload: payload,
        ticket_sig: tsig,
        node_sig: nsig,
    }))
    .await;
    assert!(matches!(
        tcp.recv_message().await,
        Some(RelayMessage::AuthOk(_))
    ));
    tcp
}

async fn send_mh(node: &TestNode, relay: SocketAddr, exit: NodeId, dst: NodeId, payload: &[u8]) {
    let msg = MultihopMessage::Send {
        destination: relay_wire_id(exit),
        dst,
        payload,
    }
    .encode()
    .expect("encode 0x2b");
    node.send_raw(relay, &msg).await;
}

#[tokio::test]
async fn three_relay_multihop_forwards_opaque_payloads_with_stats_and_zero_single_hop_overhead() {
    let dir = temp_dir("3hop");
    let server = keypair(&[0x51; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp = START_UNIX_SECS + 3600;

    let relay_a = TestRelay::start(
        0x11,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("a.bin"),
        dir.join("a.sock"),
    )
    .await;
    let relay_b = TestRelay::start(
        0x12,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("b.bin"),
        dir.join("b.sock"),
    )
    .await;
    let relay_c = TestRelay::start(
        0x13,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("c.bin"),
        dir.join("c.sock"),
    )
    .await;

    let mut t_a = RoutingTable::new(relay_a.key, 1, exp, vec![relay_b.key]);
    t_a.neighbor_links = vec![NeighborLink {
        peer: relay_b.key,
        addrs: vec![relay_b.ep()],
    }];
    t_a.forward = vec![ForwardRule {
        exit: relay_c.key,
        cp: 0,
        service_class: RelayServiceClass::Interactive,
        share: 1000,
        paths: vec![ForwardPath {
            tag: 1,
            next_hop: relay_b.key,
            next_hop_addr: None,
            hops: 2,
            weight: 100,
        }],
        backup: None,
    }];

    let mut t_b = RoutingTable::new(relay_b.key, 1, exp, vec![relay_a.key, relay_c.key]);
    t_b.neighbor_links = vec![
        NeighborLink {
            peer: relay_a.key,
            addrs: vec![relay_a.ep()],
        },
        NeighborLink {
            peer: relay_c.key,
            addrs: vec![relay_c.ep()],
        },
    ];
    t_b.transit = vec![TransitRule {
        tag: 1,
        exit: relay_c.key,
        next_hop: relay_c.key,
        next_hop_addr: None,
        backup_next_hop: None,
        backup_next_hop_addr: None,
    }];

    let mut t_c = RoutingTable::new(relay_c.key, 1, exp, vec![relay_b.key]);
    t_c.neighbor_links = vec![NeighborLink {
        peer: relay_b.key,
        addrs: vec![relay_b.ep()],
    }];

    relay_c.write_table(&server, &t_c);
    relay_b.write_table(&server, &t_b);
    relay_a.write_table(&server, &t_a);

    relay_a.wait_link_healthy(relay_b.key, 1).await;
    relay_b.wait_link_healthy(relay_c.key, 1).await;
    relay_b.wait_link_healthy(relay_a.key, 1).await;
    relay_c.wait_link_healthy(relay_b.key, 1).await;

    let net = network();
    let u_src = TestNode::new(0x41, net).await;
    let u_dst = TestNode::new(0x42, net).await;
    let s1 = TestNode::new(0x43, net).await;
    let s2 = TestNode::new(0x44, net).await;
    auth_udp(
        &u_src,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    auth_udp(
        &u_dst,
        relay_c.udp(),
        relay_c.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    auth_udp(&s1, relay_a.udp(), relay_a.key, &server, exp, None, None).await;
    auth_udp(&s2, relay_a.udp(), relay_a.key, &server, exp, None, None).await;

    let mut tcp_src = auth_tcp(
        0x45,
        net,
        relay_a.tcp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
    )
    .await;
    let mut tcp_dst = auth_tcp(
        0x46,
        net,
        relay_c.tcp(),
        relay_c.key,
        &server,
        exp,
        Some(true),
    )
    .await;

    let marker = b"opaque-plaintext-never-touched-by-relay";
    let mut max_payload = vec![0x5c; MAX_RELAY_PAYLOAD];
    max_payload[..marker.len()].copy_from_slice(marker);

    // UDP max-payload 0x2B through A -> B -> C.
    send_mh(&u_src, relay_a.udp(), relay_c.key, u_dst.id, &max_payload).await;
    let got_udp = expect_recv(u_dst.recv_message().await.expect("udp exit recv"));
    assert_eq!(got_udp.src, u_src.id);
    assert_eq!(got_udp.payload, max_payload);

    // TCP fallback 0x2B through A -> B -> C delivering over TLS to tcp_dst.
    let mut tcp_payload = vec![0x3a; 1024];
    tcp_payload[..marker.len()].copy_from_slice(marker);
    let tcp_mh = MultihopMessage::Send {
        destination: relay_wire_id(relay_c.key),
        dst: tcp_dst.id,
        payload: &tcp_payload,
    }
    .encode()
    .unwrap();
    tcp_src
        .send_raw_frame(&encode_tcp_frame(&tcp_mh).unwrap())
        .await;
    let got_tcp = expect_recv(tcp_dst.recv_message().await.expect("tcp exit recv"));
    assert_eq!(got_tcp.src, tcp_src.id);
    assert_eq!(got_tcp.payload, tcp_payload);

    // Single-hop nodes on entry relay pay zero overhead and preserve exact SEND/RECV sizes.
    s1.send_message(
        relay_a.udp(),
        &RelayMessage::Send(Send {
            nonce: [0x77; 16],
            dst: s2.id,
            payload: max_payload.clone(),
        }),
    )
    .await;
    let (raw_recv, _) = s2.recv_raw().await.expect("single hop recv");
    assert_eq!(raw_recv.len(), 1 + 32 + MAX_RELAY_PAYLOAD);
    let decoded_sh = expect_recv(RelayMessage::decode(&raw_recv).unwrap());
    assert_eq!(decoded_sh.src, s1.id);
    assert_eq!(decoded_sh.payload, max_payload);

    let mh_total = (MAX_RELAY_PAYLOAD + 1024) as u64;
    verify_three_relay_stats(
        &relay_a,
        &relay_b,
        &relay_c,
        mh_total,
        &[
            &u_src.id,
            &u_dst.id,
            &s1.id,
            &s2.id,
            &tcp_src.id,
            &tcp_dst.id,
        ],
    )
    .await;

    relay_a.relay.shutdown().await;
    relay_b.relay.shutdown().await;
    relay_c.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

async fn verify_three_relay_stats(
    relay_a: &TestRelay,
    relay_b: &TestRelay,
    relay_c: &TestRelay,
    mh_total: u64,
    client_ids: &[&NodeId],
) {
    let (raw_a, snap_a) = relay_a.read_stats_socket().await;
    let (raw_b, snap_b) = relay_b.read_stats_socket().await;
    let (raw_c, snap_c) = relay_c.read_stats_socket().await;

    let mh_a = snap_a.multihop.expect("a multihop stats");
    assert_eq!(mh_a.entry_bytes, mh_total);
    assert_eq!(mh_a.entry_packets, 2);
    assert_eq!(mh_a.drops, MultihopDropStats::default());
    assert_eq!(
        mh_a.pairs,
        vec![RelayPairStats {
            src_relay: relay_a.key,
            dst_relay: relay_c.key,
            bytes: mh_total,
            packets: 2,
            rate_limited: 0,
        }]
    );
    assert_eq!(
        snap_a.demand,
        vec![RelayDemandStats {
            peer: relay_c.key,
            service_class: RelayServiceClass::Interactive,
            bytes: mh_total,
        }]
    );
    assert_eq!(snap_a.links.len(), 1);
    assert_eq!(snap_a.links[0].peer, relay_b.key);
    assert_eq!(snap_a.links[0].bytes, mh_total);
    assert_eq!(snap_a.links[0].packets, 2);
    assert!(snap_a.links[0].rtt_p50_us.is_some());
    assert!(snap_a.links[0].rtt_p95_us >= snap_a.links[0].rtt_p50_us);

    let mh_b = snap_b.multihop.expect("b multihop stats");
    assert_eq!(mh_b.transit_bytes, mh_total);
    assert_eq!(mh_b.transit_packets, 2);
    assert_eq!(
        mh_b.pairs,
        vec![RelayPairStats {
            src_relay: relay_a.key,
            dst_relay: relay_c.key,
            bytes: mh_total,
            packets: 2,
            rate_limited: 0,
        }]
    );

    let mh_c = snap_c.multihop.expect("c multihop stats");
    assert_eq!(mh_c.exit_bytes, mh_total);
    assert_eq!(mh_c.exit_packets, 2);
    assert_eq!(
        mh_c.pairs,
        vec![RelayPairStats {
            src_relay: relay_b.key,
            dst_relay: relay_c.key,
            bytes: mh_total,
            packets: 2,
            rate_limited: 0,
        }]
    );

    // Privacy invariant: stats snapshots never leak client node IDs or payload markers.
    for raw in [&raw_a, &raw_b, &raw_c] {
        let text = std::str::from_utf8(raw).unwrap();
        assert!(!text.contains("opaque-plaintext-never-touched-by-relay"));
        for node_id in client_ids {
            assert!(!text.contains(&node_id.to_hex()));
        }
    }
}

#[tokio::test]
async fn exit_enforces_sender_network_and_never_leaks_peer_gone_across_relays() {
    let dir = temp_dir("netiso");
    let server = keypair(&[0x52; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp = START_UNIX_SECS + 3600;

    let relay_a = TestRelay::start(
        0x21,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("a.bin"),
        dir.join("a.sock"),
    )
    .await;
    let relay_c = TestRelay::start(
        0x22,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("c.bin"),
        dir.join("c.sock"),
    )
    .await;

    let mut t_a = RoutingTable::new(relay_a.key, 1, exp, vec![relay_c.key]);
    t_a.neighbor_links = vec![NeighborLink {
        peer: relay_c.key,
        addrs: vec![relay_c.ep()],
    }];
    t_a.forward = vec![ForwardRule {
        exit: relay_c.key,
        cp: 0,
        service_class: RelayServiceClass::Interactive,
        share: 1000,
        paths: vec![ForwardPath {
            tag: 0,
            next_hop: relay_c.key,
            next_hop_addr: None,
            hops: 1,
            weight: 100,
        }],
        backup: None,
    }];
    let mut t_c = RoutingTable::new(relay_c.key, 1, exp, vec![relay_a.key]);
    t_c.neighbor_links = vec![NeighborLink {
        peer: relay_a.key,
        addrs: vec![relay_a.ep()],
    }];
    relay_c.write_table(&server, &t_c);
    relay_a.write_table(&server, &t_a);
    relay_a.wait_link_healthy(relay_c.key, 1).await;

    let net_a = NetworkId::from_bytes([0xaa; 16]);
    let net_b = NetworkId::from_bytes([0xbb; 16]);
    let sender = TestNode::new(0x31, net_a).await;
    let victim = TestNode::new(0x32, net_b).await;
    auth_udp(
        &sender,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    auth_udp(
        &victim,
        relay_c.udp(),
        relay_c.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;

    // Cross-network multihop send must drop silently at exit without PEER_GONE oracle.
    send_mh(&sender, relay_a.udp(), relay_c.key, victim.id, b"cross-net").await;
    let absent = NodeId::from_bytes([0xee; 32]);
    send_mh(&sender, relay_a.udp(), relay_c.key, absent, b"missing").await;
    victim.expect_silence().await;
    sender.expect_silence().await;
    assert_eq!(relay_c.relay.multihop_drops().network_mismatch, 2);

    // A node shared into the sender's network is reached by the claim in its
    // own ticket, and by nobody else's.
    let shared = TestNode::new(0x33, net_b).await;
    let mut ticket = RelayTicketPayload::new(shared.id, net_b, exp).shared_into(vec![sender.net]);
    ticket.mh = Some(true);
    auth_udp_with(&shared, relay_c.udp(), relay_c.key, &server, ticket).await;
    send_mh(
        &sender,
        relay_a.udp(),
        relay_c.key,
        shared.id,
        b"to the share",
    )
    .await;
    let recv = expect_recv(shared.recv_message().await.expect("recv"));
    assert_eq!(
        (recv.src, recv.payload.as_slice()),
        (sender.id, &b"to the share"[..])
    );
    let stranger = TestNode::new(0x34, NetworkId::from_bytes([0xcc; 16])).await;
    auth_udp(
        &stranger,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    send_mh(&stranger, relay_a.udp(), relay_c.key, shared.id, b"third").await;
    shared.expect_silence().await;
    assert_eq!(relay_c.relay.multihop_drops().network_mismatch, 3);

    // Unauthenticated raw 0x2C forging net_b directly against relay_c is dropped silently.
    let rogue = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("rogue socket");
    let forged = MultihopMessage::Transit {
        path_tag: 0,
        remaining_hops: 1,
        sender_network: relay_network_id(net_b),
        destination: relay_wire_id(relay_c.key),
        src: sender.id,
        dst: victim.id,
        payload: b"forged-network",
    }
    .encode()
    .unwrap();
    rogue.send_to(&forged, relay_c.udp()).await.unwrap();
    victim.expect_silence().await;
    assert_eq!(relay_c.relay.multihop_drops().network_mismatch, 3);

    relay_a.relay.shutdown().await;
    relay_c.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn preauth_inter_relay_handshake_never_amplifies_and_unpinned_fails_closed() {
    let dir = temp_dir("preauth");
    let server = keypair(&[0x53; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp = START_UNIX_SECS + 3600;

    let pinned_kp = keypair(&[0x61; 32]);
    let pinned_key = node_id(&pinned_kp);
    let rogue_kp = keypair(&[0x62; 32]);
    let rogue_key = node_id(&rogue_kp);

    let relay = TestRelay::start(
        0x23,
        server_key,
        clock,
        RelayLimits::default(),
        dir.join("r.bin"),
        dir.join("r.sock"),
    )
    .await;
    let t = RoutingTable::new(relay.key, 1, exp, vec![pinned_key]);
    relay.write_table(&server, &t);
    relay.wait_table_version(1).await;

    let sock = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("peer sock");

    // 1. Unpinned relay fails closed with no reply.
    let unpinned = RelayLinkMessage::Hello(LinkHello {
        nonce: [1; 16],
        src_relay: rogue_key,
        dst_relay: relay.key,
    })
    .encode()
    .unwrap();
    sock.send_to(&unpinned, relay.udp()).await.unwrap();
    let mut buf = [0u8; MAX_RELAY_DATAGRAM + 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(150), sock.recv_from(&mut buf))
            .await
            .is_err()
    );

    // 2. Pre-auth LINK_PROBE fails closed.
    let early_probe = RelayLinkMessage::Probe(LinkProbe::new(1, 100))
        .encode()
        .unwrap();
    sock.send_to(&early_probe, relay.udp()).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), sock.recv_from(&mut buf))
            .await
            .is_err()
    );

    // 3. Valid pinned LINK_HELLO yields LINK_CHALLENGE with reply <= request.
    let hello_bytes = RelayLinkMessage::Hello(LinkHello {
        nonce: [2; 16],
        src_relay: pinned_key,
        dst_relay: relay.key,
    })
    .encode()
    .unwrap();
    sock.send_to(&hello_bytes, relay.udp()).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf))
        .await
        .expect("challenge")
        .unwrap();
    assert!(n <= hello_bytes.len());
    let RelayLinkMessage::Challenge(ch) = RelayLinkMessage::decode(&buf[..n]).unwrap() else {
        panic!("expected LINK_CHALLENGE");
    };

    // 4. Bad cookie in LINK_AUTH yields silence and keeps no state.
    let bad_auth = RelayLinkMessage::Auth(LinkAuth {
        nonce: [3; 16],
        src_relay: pinned_key,
        dst_relay: relay.key,
        cookie: [0xff; 16],
        signature: [0xaa; 64],
    })
    .encode()
    .unwrap();
    sock.send_to(&bad_auth, relay.udp()).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), sock.recv_from(&mut buf))
            .await
            .is_err()
    );

    // 5. Valid LINK_AUTH yields signed LINK_AUTH_OK with reply <= request.
    let auth_nonce = [4; 16];
    let mut sig = [0u8; 64];
    sig.copy_from_slice(
        pinned_kp
            .sign(&link_auth_signing_input(
                &ch.cookie, pinned_key, relay.key, auth_nonce,
            ))
            .as_ref(),
    );
    let auth_bytes = RelayLinkMessage::Auth(LinkAuth {
        nonce: auth_nonce,
        src_relay: pinned_key,
        dst_relay: relay.key,
        cookie: ch.cookie,
        signature: sig,
    })
    .encode()
    .unwrap();
    sock.send_to(&auth_bytes, relay.udp()).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf))
        .await
        .expect("auth ok")
        .unwrap();
    assert!(n <= auth_bytes.len());
    let RelayLinkMessage::AuthOk(ok) = RelayLinkMessage::decode(&buf[..n]).unwrap() else {
        panic!("expected LINK_AUTH_OK");
    };
    assert_eq!(ok.nonce, auth_nonce);
    UnparsedPublicKey::new(&ED25519, relay.key.as_bytes())
        .verify(
            &link_auth_ok_signing_input(ok.nonce, pinned_key, relay.key, ok.observed_addr),
            &ok.signature,
        )
        .expect("valid LINK_AUTH_OK sig");

    // 6. Authenticated LINK_PROBE replies maintain exact length (no amplification).
    for probe in [LinkProbe::new(7, 1000), LinkProbe::mtu(8, 2000)] {
        let p_bytes = RelayLinkMessage::Probe(probe).encode().unwrap();
        sock.send_to(&p_bytes, relay.udp()).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_millis(500), sock.recv_from(&mut buf))
            .await
            .expect("probe ack")
            .unwrap();
        assert_eq!(n, p_bytes.len());
        let RelayLinkMessage::ProbeAck(ack) = RelayLinkMessage::decode(&buf[..n]).unwrap() else {
            panic!("expected LINK_PROBE_ACK");
        };
        assert_eq!(ack.seq, probe.seq);
    }

    relay.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mh_cp_and_share_gating_reject_ineligible_traffic() {
    let dir = temp_dir("gating");
    let server = keypair(&[0x54; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp = START_UNIX_SECS + 3600;

    let relay_a = TestRelay::start(
        0x31,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("a.bin"),
        dir.join("a.sock"),
    )
    .await;
    let relay_c = TestRelay::start(
        0x32,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("c.bin"),
        dir.join("c.sock"),
    )
    .await;

    let share = 500u16;
    let mut t_a = RoutingTable::new(relay_a.key, 1, exp, vec![relay_c.key]);
    t_a.neighbor_links = vec![NeighborLink {
        peer: relay_c.key,
        addrs: vec![relay_c.ep()],
    }];
    t_a.forward = vec![ForwardRule {
        exit: relay_c.key,
        cp: 0,
        service_class: RelayServiceClass::Interactive,
        share,
        paths: vec![ForwardPath {
            tag: 0,
            next_hop: relay_c.key,
            next_hop_addr: None,
            hops: 1,
            weight: 100,
        }],
        backup: None,
    }];
    let t_c = RoutingTable::new(relay_c.key, 1, exp, vec![relay_a.key]);
    relay_c.write_table(&server, &t_c);
    relay_a.write_table(&server, &t_a);
    relay_a.wait_link_healthy(relay_c.key, 1).await;

    // Pick one eligible network and one ineligible network under share=500.
    let entry_w = relay_wire_id(relay_a.key);
    let exit_w = relay_wire_id(relay_c.key);
    let eligible_net = (1u8..=255)
        .map(|b| NetworkId::from_bytes([b; 16]))
        .find(|n| multihop_eligible(relay_network_id(*n), entry_w, exit_w, share))
        .expect("eligible network");
    let excluded_net = (1u8..=255)
        .map(|b| NetworkId::from_bytes([b; 16]))
        .find(|n| !multihop_eligible(relay_network_id(*n), entry_w, exit_w, share))
        .expect("excluded network");

    let n_no_mh = TestNode::new(0x71, eligible_net).await;
    let n_bad_cp = TestNode::new(0x72, eligible_net).await;
    let n_excl = TestNode::new(0x73, excluded_net).await;
    let n_ok = TestNode::new(0x74, eligible_net).await;
    let dst = TestNode::new(0x75, eligible_net).await;

    auth_udp(
        &n_no_mh,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(false),
        None,
    )
    .await;
    auth_udp(
        &n_bad_cp,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        Some(9),
    )
    .await;
    auth_udp(
        &n_excl,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    auth_udp(
        &n_ok,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        Some(0),
    )
    .await;
    auth_udp(
        &dst,
        relay_c.udp(),
        relay_c.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;

    send_mh(&n_no_mh, relay_a.udp(), relay_c.key, dst.id, b"blocked-mh").await;
    send_mh(&n_bad_cp, relay_a.udp(), relay_c.key, dst.id, b"blocked-cp").await;
    send_mh(
        &n_excl,
        relay_a.udp(),
        relay_c.key,
        dst.id,
        b"blocked-share",
    )
    .await;
    dst.expect_silence().await;
    assert_eq!(relay_a.relay.multihop_drops().multihop_not_offered, 3);

    send_mh(&n_ok, relay_a.udp(), relay_c.key, dst.id, b"eligible").await;
    let got = expect_recv(dst.recv_message().await.expect("eligible delivery"));
    assert_eq!(got.payload, b"eligible");

    relay_a.relay.shutdown().await;
    relay_c.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mtu_drop_and_missed_probes_fail_over_to_backup_and_direct_exit() {
    let dir = temp_dir("failover");
    let server = keypair(&[0x55; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp = START_UNIX_SECS + 3600;

    let relay_a = TestRelay::start(
        0x41,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("a.bin"),
        dir.join("a.sock"),
    )
    .await;
    let relay_b1 = TestRelay::start(
        0x42,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("b1.bin"),
        dir.join("b1.sock"),
    )
    .await;
    let relay_b2 = TestRelay::start(
        0x43,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("b2.bin"),
        dir.join("b2.sock"),
    )
    .await;
    let relay_c = TestRelay::start(
        0x44,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("c.bin"),
        dir.join("c.sock"),
    )
    .await;

    // Loopback UDP proxy to relay_b1 that drops datagrams >= 1200 bytes (simulating narrow path MTU).
    let proxy_in = Arc::new(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap(),
    );
    let proxy_addr = proxy_in.local_addr().unwrap();
    let stop_proxy = Arc::new(AtomicBool::new(false));
    let proxy_task = {
        let proxy = Arc::clone(&proxy_in);
        let b1_udp = relay_b1.udp();
        let a_udp = relay_a.udp();
        let stop = Arc::clone(&stop_proxy);
        tokio::spawn(async move {
            let mut buf = [0u8; LINK_MTU_PROBE_LEN + 64];
            while !stop.load(Ordering::Relaxed) {
                if let Ok(Ok((len, from))) =
                    tokio::time::timeout(Duration::from_millis(50), proxy.recv_from(&mut buf)).await
                {
                    if len >= 1200 {
                        continue;
                    }
                    let dst = if from == b1_udp { a_udp } else { b1_udp };
                    let _ = proxy.send_to(&buf[..len], dst).await;
                }
            }
        })
    };

    let mut t_a = RoutingTable::new(
        relay_a.key,
        1,
        exp,
        vec![relay_b1.key, relay_b2.key, relay_c.key],
    );
    t_a.neighbor_links = vec![
        NeighborLink {
            peer: relay_b1.key,
            addrs: vec![EndpointAddr::from_socket_addr(proxy_addr).unwrap()],
        },
        NeighborLink {
            peer: relay_b2.key,
            addrs: vec![relay_b2.ep()],
        },
        NeighborLink {
            peer: relay_c.key,
            addrs: vec![relay_c.ep()],
        },
    ];
    t_a.forward = vec![ForwardRule {
        exit: relay_c.key,
        cp: 0,
        service_class: RelayServiceClass::Interactive,
        share: 1000,
        paths: vec![ForwardPath {
            tag: 1,
            next_hop: relay_b1.key,
            next_hop_addr: None,
            hops: 2,
            weight: 100,
        }],
        backup: Some(ForwardTarget {
            tag: 2,
            next_hop: relay_b2.key,
            next_hop_addr: None,
            hops: 2,
        }),
    }];
    let t_b1 = RoutingTable::new(relay_b1.key, 1, exp, vec![relay_a.key, relay_c.key]);
    let mut t_b2 = RoutingTable::new(relay_b2.key, 1, exp, vec![relay_a.key, relay_c.key]);
    t_b2.neighbor_links = vec![NeighborLink {
        peer: relay_c.key,
        addrs: vec![relay_c.ep()],
    }];
    t_b2.transit = vec![TransitRule {
        tag: 2,
        exit: relay_c.key,
        next_hop: relay_c.key,
        next_hop_addr: None,
        backup_next_hop: None,
        backup_next_hop_addr: None,
    }];
    let t_c = RoutingTable::new(relay_c.key, 1, exp, vec![relay_a.key, relay_b2.key]);

    relay_c.write_table(&server, &t_c);
    relay_b1.write_table(&server, &t_b1);
    relay_b2.write_table(&server, &t_b2);
    relay_a.write_table(&server, &t_a);

    relay_a.wait_link_healthy(relay_b2.key, 1).await;
    relay_a.wait_link_healthy(relay_c.key, 1).await;
    relay_b2.wait_link_healthy(relay_c.key, 1).await;

    // Advance clock past MTU probe timeout so relay_b1 is excluded with mtu_insufficient.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while relay_a.relay.multihop_drops().mtu_insufficient < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected mtu_insufficient drop"
        );
        clock.advance(1);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    let net = network();
    let src = TestNode::new(0x81, net).await;
    let dst = TestNode::new(0x82, net).await;
    auth_udp(
        &src,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    auth_udp(
        &dst,
        relay_c.udp(),
        relay_c.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;

    // Primary path excluded -> traffic flows cleanly through backup relay_b2.
    send_mh(&src, relay_a.udp(), relay_c.key, dst.id, b"via-backup-b2").await;
    assert_eq!(
        expect_recv(dst.recv_message().await.expect("backup recv")).payload,
        b"via-backup-b2"
    );
    assert_eq!(
        relay_b2
            .relay
            .stats_snapshot()
            .multihop
            .unwrap()
            .transit_packets,
        1
    );

    // Shut down backup relay_b2 and advance 3+ seconds step by step so 3 missed probes trigger direct fallback.
    relay_b2.relay.shutdown().await;
    for _ in 0..4 {
        clock.advance(1);
        tokio::time::sleep(Duration::from_millis(130)).await;
    }
    send_mh(
        &src,
        relay_a.udp(),
        relay_c.key,
        dst.id,
        b"direct-fallback-c",
    )
    .await;
    assert_eq!(
        expect_recv(dst.recv_message().await.expect("direct fallback recv")).payload,
        b"direct-fallback-c"
    );
    assert_eq!(relay_a.relay.routing_table().unwrap().version, 1);

    stop_proxy.store(true, Ordering::Relaxed);
    let _ = proxy_task.await;
    relay_a.relay.shutdown().await;
    relay_b1.relay.shutdown().await;
    relay_c.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn pair_rate_limit_drops_excess_and_recovers_after_refill() {
    let dir = temp_dir("pairlimit");
    let server = keypair(&[0x56; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp = START_UNIX_SECS + 3600;

    let limits = RelayLimits {
        pair_packets_per_sec: 10,
        pair_packets_burst: 2,
        pair_bytes_per_sec: 10_000,
        pair_bytes_burst: 4_000,
        ..RelayLimits::default()
    };
    let relay_a = TestRelay::start(
        0x51,
        server_key,
        clock.clone(),
        limits,
        dir.join("a.bin"),
        dir.join("a.sock"),
    )
    .await;
    let relay_c = TestRelay::start(
        0x52,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("c.bin"),
        dir.join("c.sock"),
    )
    .await;

    let mut t_a = RoutingTable::new(relay_a.key, 1, exp, vec![relay_c.key]);
    t_a.neighbor_links = vec![NeighborLink {
        peer: relay_c.key,
        addrs: vec![relay_c.ep()],
    }];
    t_a.forward = vec![ForwardRule {
        exit: relay_c.key,
        cp: 0,
        service_class: RelayServiceClass::Interactive,
        share: 1000,
        paths: vec![ForwardPath {
            tag: 0,
            next_hop: relay_c.key,
            next_hop_addr: None,
            hops: 1,
            weight: 100,
        }],
        backup: None,
    }];
    let t_c = RoutingTable::new(relay_c.key, 1, exp, vec![relay_a.key]);
    relay_c.write_table(&server, &t_c);
    relay_a.write_table(&server, &t_a);
    relay_a.wait_link_healthy(relay_c.key, 1).await;

    let net = network();
    let src = TestNode::new(0x83, net).await;
    let dst = TestNode::new(0x84, net).await;
    auth_udp(
        &src,
        relay_a.udp(),
        relay_a.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;
    auth_udp(
        &dst,
        relay_c.udp(),
        relay_c.key,
        &server,
        exp,
        Some(true),
        None,
    )
    .await;

    for i in 0..5u8 {
        send_mh(&src, relay_a.udp(), relay_c.key, dst.id, &[i; 600]).await;
    }
    let mut delivered = 0;
    while dst.recv_raw().await.is_some() {
        delivered += 1;
    }
    assert_eq!(delivered, 2);
    let snap = relay_a.relay.stats_snapshot();
    let mh = snap.multihop.unwrap();
    assert_eq!(mh.drops.pair_rate_limited, 3);
    assert_eq!(mh.pairs[0].rate_limited, 3);

    clock.advance(1);
    send_mh(&src, relay_a.udp(), relay_c.key, dst.id, b"after-refill").await;
    assert_eq!(
        expect_recv(dst.recv_message().await.expect("post-refill")).payload,
        b"after-refill"
    );

    relay_a.relay.shutdown().await;
    relay_c.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hot_reload_grace_window_tamper_rejection_and_expiry_preserve_single_hop() {
    let dir = temp_dir("reload");
    let server = keypair(&[0x57; 32]);
    let other_server = keypair(&[0x58; 32]);
    let server_key = node_id(&server);
    let clock = TestClock::new(START_UNIX_SECS);
    let exp_v1 = START_UNIX_SECS + 60;
    let exp_v2 = START_UNIX_SECS + 180;
    let exp_long = START_UNIX_SECS + 3600;

    let relay_a = TestRelay::start(
        0x61,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("a.bin"),
        dir.join("a.sock"),
    )
    .await;
    let relay_b = TestRelay::start(
        0x62,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("b.bin"),
        dir.join("b.sock"),
    )
    .await;
    let relay_c = TestRelay::start(
        0x63,
        server_key,
        clock.clone(),
        RelayLimits::default(),
        dir.join("c.bin"),
        dir.join("c.sock"),
    )
    .await;

    let mut t_a = RoutingTable::new(relay_a.key, 1, exp_long, vec![relay_b.key]);
    t_a.neighbor_links = vec![NeighborLink {
        peer: relay_b.key,
        addrs: vec![relay_b.ep()],
    }];
    let mut t_b_v1 = RoutingTable::new(relay_b.key, 1, exp_v1, vec![relay_a.key, relay_c.key]);
    t_b_v1.neighbor_links = vec![NeighborLink {
        peer: relay_c.key,
        addrs: vec![relay_c.ep()],
    }];
    t_b_v1.transit = vec![TransitRule {
        tag: 10,
        exit: relay_c.key,
        next_hop: relay_c.key,
        next_hop_addr: None,
        backup_next_hop: None,
        backup_next_hop_addr: None,
    }];
    let mut t_c = RoutingTable::new(relay_c.key, 1, exp_long, vec![relay_b.key]);
    t_c.neighbor_links = vec![NeighborLink {
        peer: relay_b.key,
        addrs: vec![relay_b.ep()],
    }];

    relay_c.write_table(&server, &t_c);
    relay_b.write_table(&server, &t_b_v1);
    relay_a.write_table(&server, &t_a);

    relay_a.wait_link_healthy(relay_b.key, 1).await;
    relay_b.wait_link_healthy(relay_c.key, 1).await;

    // Single-hop nodes authenticated on relay_b must survive all table reloads & expiry.
    let net = network();
    let sh1 = TestNode::new(0x91, net).await;
    let sh2 = TestNode::new(0x92, net).await;
    auth_udp(
        &sh1,
        relay_b.udp(),
        relay_b.key,
        &server,
        START_UNIX_SECS + 5000,
        None,
        None,
    )
    .await;
    auth_udp(
        &sh2,
        relay_b.udp(),
        relay_b.key,
        &server,
        START_UNIX_SECS + 5000,
        None,
        None,
    )
    .await;

    // Establish an authenticated neighbor UDP link socket acting as relay_a sending 0x2C frames.
    // Reuse relay_a's authenticated session by having a neighbor-pinned test relay_a send via transit:
    let mut mh_dst = auth_tcp(
        0x93,
        net,
        relay_c.tcp(),
        relay_c.key,
        &server,
        START_UNIX_SECS + 5000,
        Some(true),
    )
    .await;

    // Let relay_a authenticate a node and verify tag 10 via v1 rule, then swap tag 10 -> 20 on B.
    t_a.forward = vec![ForwardRule {
        exit: relay_c.key,
        cp: 0,
        service_class: RelayServiceClass::Interactive,
        share: 1000,
        paths: vec![ForwardPath {
            tag: 10,
            next_hop: relay_b.key,
            next_hop_addr: None,
            hops: 2,
            weight: 100,
        }],
        backup: None,
    }];
    t_a.version = 2;
    relay_a.write_table(&server, &t_a);
    relay_a.wait_table_version(2).await;

    let mh_src = TestNode::new(0x94, net).await;
    auth_udp(
        &mh_src,
        relay_a.udp(),
        relay_a.key,
        &server,
        START_UNIX_SECS + 5000,
        Some(true),
        None,
    )
    .await;

    send_mh(&mh_src, relay_a.udp(), relay_c.key, mh_dst.id, b"v1-tag10").await;
    assert_eq!(
        expect_recv(mh_dst.recv_message().await.expect("v1")).payload,
        b"v1-tag10"
    );

    // 1. Tampered table on B is rejected; prior v1 keeps running cleanly.
    let mut tampered = sign_table(&other_server, &t_b_v1);
    tampered[0] ^= 0x01;
    write_atomic(&relay_b.table_path, &tampered);
    relay_b.relay.trigger_routing_table_reload();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(relay_b.relay.routing_table_rejections() >= 1);
    assert_eq!(relay_b.relay.routing_table().unwrap().version, 1);

    // 2. Expired signed table is rejected while valid v1 stays active.
    let expired_tbl = RoutingTable::new(
        relay_b.key,
        2,
        START_UNIX_SECS - 1,
        vec![relay_a.key, relay_c.key],
    );
    write_atomic(&relay_b.table_path, &sign_table(&server, &expired_tbl));
    relay_b.relay.trigger_routing_table_reload();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(relay_b.relay.routing_table_rejections() >= 2);
    assert_eq!(relay_b.relay.routing_table().unwrap().version, 1);

    // 3. Hot reload v2 on B swaps tag 10 -> tag 20; old tag 10 stays valid in 120s grace capped at exp_v1.
    let mut t_b_v2 = RoutingTable::new(relay_b.key, 2, exp_v2, vec![relay_a.key, relay_c.key]);
    t_b_v2.neighbor_links = t_b_v1.neighbor_links.clone();
    t_b_v2.transit = vec![TransitRule {
        tag: 20,
        exit: relay_c.key,
        next_hop: relay_c.key,
        next_hop_addr: None,
        backup_next_hop: None,
        backup_next_hop_addr: None,
    }];
    relay_b.write_table(&server, &t_b_v2);
    relay_b.wait_table_version(2).await;

    // In-flight tag 10 still succeeds within grace window!
    send_mh(
        &mh_src,
        relay_a.udp(),
        relay_c.key,
        mh_dst.id,
        b"grace-tag10",
    )
    .await;
    assert_eq!(
        expect_recv(mh_dst.recv_message().await.expect("grace tag10")).payload,
        b"grace-tag10"
    );

    // Single-hop session on B stayed completely uninterrupted across reloads.
    sh1.send_payload(relay_b.udp(), sh2.id, b"single-hop-alive")
        .await;
    assert_eq!(
        expect_recv(sh2.recv_message().await.expect("sh recv")).payload,
        b"single-hop-alive"
    );

    // Advance past old exp_v1 (60s) in <= 40s slices with keepalives -> grace tag 10 stops cleanly; v2 tag 20 works.
    for step in [35u64, 26u64] {
        clock.advance(step);
        for (node, udp) in [
            (&mh_src, relay_a.udp()),
            (&sh1, relay_b.udp()),
            (&sh2, relay_b.udp()),
        ] {
            node.keepalive(udp).await;
            assert!(matches!(
                node.recv_message().await,
                Some(RelayMessage::KeepaliveAck(_))
            ));
        }
        mh_dst
            .send_message(&RelayMessage::Keepalive([0x66; 16]))
            .await;
        assert!(matches!(
            mh_dst.recv_message().await,
            Some(RelayMessage::KeepaliveAck(_))
        ));
    }
    send_mh(
        &mh_src,
        relay_a.udp(),
        relay_c.key,
        mh_dst.id,
        b"expired-tag10",
    )
    .await;
    assert!(mh_dst.recv_message().await.is_none());
    assert!(relay_b.relay.multihop_drops().multihop_no_route >= 1);

    // Switch entry A to tag 20 and confirm active v2 traffic flows.
    t_a.forward[0].paths[0].tag = 20;
    t_a.version = 3;
    relay_a.write_table(&server, &t_a);
    relay_a.wait_table_version(3).await;
    send_mh(&mh_src, relay_a.udp(), relay_c.key, mh_dst.id, b"v2-tag20").await;
    assert_eq!(
        expect_recv(mh_dst.recv_message().await.expect("v2 tag20")).payload,
        b"v2-tag20"
    );

    // Advance past exp_v2 (180s) in <= 40s slices while kept-alive sessions refresh -> B drops table,
    // increments expirations, refuses 0x2B/0x2C, and preserves single-hop sessions!
    for _ in 0..3 {
        clock.advance(40);
        for (node, udp) in [
            (&mh_src, relay_a.udp()),
            (&sh1, relay_b.udp()),
            (&sh2, relay_b.udp()),
        ] {
            node.keepalive(udp).await;
            assert!(matches!(
                node.recv_message().await,
                Some(RelayMessage::KeepaliveAck(_))
            ));
        }
        mh_dst
            .send_message(&RelayMessage::Keepalive([0x66; 16]))
            .await;
        assert!(matches!(
            mh_dst.recv_message().await,
            Some(RelayMessage::KeepaliveAck(_))
        ));
    }
    relay_b.relay.trigger_routing_table_reload();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(relay_b.relay.routing_table().is_none());
    assert!(relay_b.relay.routing_table_expirations() >= 1);

    send_mh(
        &mh_src,
        relay_a.udp(),
        relay_c.key,
        mh_dst.id,
        b"after-b-expiry",
    )
    .await;
    assert!(mh_dst.recv_message().await.is_none());

    sh1.send_payload(relay_b.udp(), sh2.id, b"single-hop-post-expiry")
        .await;
    assert_eq!(
        expect_recv(sh2.recv_message().await.expect("sh post expiry")).payload,
        b"single-hop-post-expiry"
    );

    relay_a.relay.shutdown().await;
    relay_b.relay.shutdown().await;
    relay_c.relay.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
