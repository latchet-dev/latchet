//! Integration tests for node-side multihop selection and bounded failover.
//!
//! Uses real `PathLayer` + `SessionLayer` instances backed by real QUIC
//! streams over local UDP sockets, paired with lightweight in-process UDP
//! relay forwarders so Apache-2.0 crates never depend on the AGPL relay crate.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use latchet_core::path::multihop::PeerQuicStats;
use latchet_core::path::{Config as PathConfig, PathLayer};
use latchet_core::server_key::ServerKeyTrust;
use latchet_core::session::SessionLayer;
use latchet_core::tls::Identity;
use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{
    MultihopOffer, Netmap, Network, Peer, Relay, RelayId, RelayTicket, RelayTicketPayload,
    SelfNode, Service,
};
use latchet_proto::policy::{AllowList, PortSpec, Proto};
use latchet_proto::relay::{
    auth_ok_signing_input, auth_signing_input, relay_network_id, relay_wire_id, AuthOk, Challenge,
    MultihopMessage, Recv, RelayMessage, RelayWireId, DEFAULT_KEEPALIVE_SECS,
};
use latchet_proto::sign::relay_ticket_signing_input;
use ring::digest::{Context, SHA256};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;

const TEST_PORT: u16 = 9100;
const NETWORK_TEXT: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";

#[derive(Default)]
struct RelayStats {
    send_0x26: AtomicU64,
    multihop_0x2b: AtomicU64,
    transit_0x2c: AtomicU64,
}

#[derive(Clone)]
struct MockRelay {
    id: RelayId,
    node_id: NodeId,
    wire_id: RelayWireId,
    addr: SocketAddr,
    observed_ip: Ipv4Addr,
    stats: Arc<RelayStats>,
    alive: Arc<AtomicBool>,
    extra_delay_ms: Arc<AtomicU64>,
    client_delays_ms: Arc<Mutex<HashMap<NodeId, u64>>>,
    routes: Arc<Mutex<HashMap<RelayWireId, SocketAddr>>>,
    sessions: Arc<Mutex<HashMap<NodeId, SocketAddr>>>,
}

impl MockRelay {
    async fn spawn(id: &str, seed_byte: u8, server_key: NodeId) -> Arc<Self> {
        let key_pair =
            Arc::new(Ed25519KeyPair::from_seed_unchecked(&[seed_byte; 32]).expect("relay key"));
        let node_id = NodeId::from_slice(key_pair.public_key().as_ref()).expect("relay id");
        let wire_id = relay_wire_id(node_id);
        let socket = Arc::new(
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind mock relay"),
        );
        let addr = socket.local_addr().expect("relay local addr");
        let relay = Arc::new(Self {
            id: RelayId::parse(id).expect("relay id"),
            node_id,
            wire_id,
            addr,
            observed_ip: Ipv4Addr::new(203, 0, 113, seed_byte.max(1)),
            stats: Arc::new(RelayStats::default()),
            alive: Arc::new(AtomicBool::new(true)),
            extra_delay_ms: Arc::new(AtomicU64::new(0)),
            client_delays_ms: Arc::new(Mutex::new(HashMap::new())),
            routes: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        });

        let state = Arc::clone(&relay);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if !state.alive.load(Ordering::Relaxed) {
                    continue;
                }
                let pkt = buf[..len].to_vec();
                let state = Arc::clone(&state);
                let socket = Arc::clone(&socket);
                let key_pair = Arc::clone(&key_pair);
                tokio::spawn(async move {
                    state
                        .handle_packet(&socket, &key_pair, server_key, &pkt, from)
                        .await;
                });
            }
        });
        relay
    }

    fn set_client_delay(&self, node: NodeId, delay_ms: u64) {
        self.client_delays_ms
            .lock()
            .expect("client delays")
            .insert(node, delay_ms);
    }

    fn set_route(&self, dst_relay: RelayWireId, next_hop: SocketAddr) {
        self.routes
            .lock()
            .expect("routes")
            .insert(dst_relay, next_hop);
    }

    fn set_extra_delay_ms(&self, ms: u64) {
        self.extra_delay_ms.store(ms, Ordering::Relaxed);
    }

    fn kill(&self) {
        self.alive.store(false, Ordering::Relaxed);
    }

    fn to_netmap_relay(&self) -> Relay {
        Relay {
            id: self.id.clone(),
            key: self.node_id,
            udp: vec![EndpointAddr::parse(&self.addr.to_string()).expect("addr")],
            tcp: Vec::new(),
            region: "region".to_owned(),
        }
    }

    async fn handle_packet(
        &self,
        socket: &UdpSocket,
        key_pair: &Ed25519KeyPair,
        server_key: NodeId,
        bytes: &[u8],
        from: SocketAddr,
    ) {
        if let Ok(mh) = MultihopMessage::decode(bytes) {
            match mh {
                MultihopMessage::Send {
                    destination,
                    dst,
                    payload,
                } => {
                    self.stats.multihop_0x2b.fetch_add(1, Ordering::Relaxed);
                    let src = {
                        let sessions = self.sessions.lock().expect("sessions");
                        sessions
                            .iter()
                            .find_map(|(k, addr)| (*addr == from).then_some(*k))
                    };
                    let Some(src) = src else {
                        return;
                    };
                    let net = NetworkId::parse(NETWORK_TEXT).expect("net");
                    let transit = MultihopMessage::Transit {
                        path_tag: 1,
                        remaining_hops: 2,
                        sender_network: relay_network_id(net),
                        destination,
                        src,
                        dst,
                        payload,
                    }
                    .encode()
                    .expect("encode transit");
                    let next = self
                        .routes
                        .lock()
                        .expect("routes")
                        .get(&destination)
                        .copied();
                    if let Some(target) = next {
                        let delay = self.extra_delay_ms.load(Ordering::Relaxed);
                        if delay > 0 {
                            tokio::time::sleep(Duration::from_millis(delay)).await;
                        }
                        if self.alive.load(Ordering::Relaxed) {
                            let _ = socket.send_to(&transit, target).await;
                        }
                    }
                }
                MultihopMessage::Transit {
                    path_tag,
                    remaining_hops,
                    sender_network,
                    destination,
                    src,
                    dst,
                    payload,
                } => {
                    self.stats.transit_0x2c.fetch_add(1, Ordering::Relaxed);
                    let delay = self.extra_delay_ms.load(Ordering::Relaxed);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    if !self.alive.load(Ordering::Relaxed) {
                        return;
                    }
                    if destination == self.wire_id {
                        let dst_addr = self.sessions.lock().expect("sessions").get(&dst).copied();
                        if let Some(addr) = dst_addr {
                            if let Ok(recv_msg) = RelayMessage::Recv(Recv {
                                src,
                                payload: payload.to_vec(),
                            })
                            .encode()
                            {
                                let _ = socket.send_to(&recv_msg, addr).await;
                            }
                        }
                    } else if remaining_hops > 1 {
                        let next = self
                            .routes
                            .lock()
                            .expect("routes")
                            .get(&destination)
                            .copied();
                        if let Some(target) = next {
                            if let Ok(fwd) = (MultihopMessage::Transit {
                                path_tag,
                                remaining_hops: remaining_hops - 1,
                                sender_network,
                                destination,
                                src,
                                dst,
                                payload,
                            })
                            .encode()
                            {
                                let _ = socket.send_to(&fwd, target).await;
                            }
                        }
                    }
                }
            }
            return;
        }

        let Ok(msg) = RelayMessage::decode(bytes) else {
            return;
        };
        match msg {
            RelayMessage::Hello(hello) => {
                let delay = self
                    .client_delays_ms
                    .lock()
                    .expect("client delays")
                    .get(&hello.node)
                    .copied()
                    .unwrap_or(0);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                let observed_addr = EndpointAddr::new(self.observed_ip, from.port());
                let reply = RelayMessage::Challenge(Challenge {
                    nonce: hello.nonce,
                    cookie: [0x55; 16],
                    observed_addr,
                })
                .encode()
                .expect("challenge");
                let _ = socket.send_to(&reply, from).await;
            }
            RelayMessage::Auth(auth) => {
                let input = relay_ticket_signing_input(&auth.ticket_payload);
                if UnparsedPublicKey::new(&ED25519, server_key.as_bytes())
                    .verify(&input, &auth.ticket_sig)
                    .is_err()
                {
                    return;
                }
                let sig_input = auth_signing_input(&auth.cookie, self.node_id, auth.nonce);
                if UnparsedPublicKey::new(&ED25519, auth.node.as_bytes())
                    .verify(&sig_input, &auth.node_sig)
                    .is_err()
                {
                    return;
                }
                self.sessions
                    .lock()
                    .expect("sessions")
                    .insert(auth.node, from);
                let observed_addr = EndpointAddr::new(self.observed_ip, from.port());
                let ok_input = auth_ok_signing_input(
                    auth.nonce,
                    auth.node,
                    self.node_id,
                    observed_addr,
                    DEFAULT_KEEPALIVE_SECS,
                );
                let mut sig = [0u8; 64];
                sig.copy_from_slice(key_pair.sign(&ok_input).as_ref());
                let reply = RelayMessage::AuthOk(AuthOk {
                    nonce: auth.nonce,
                    keepalive_secs: DEFAULT_KEEPALIVE_SECS,
                    observed_addr,
                    signature: sig,
                })
                .encode()
                .expect("auth ok");
                let _ = socket.send_to(&reply, from).await;
            }
            RelayMessage::Send(send) => {
                self.stats.send_0x26.fetch_add(1, Ordering::Relaxed);
                let src = {
                    let sessions = self.sessions.lock().expect("sessions");
                    sessions
                        .iter()
                        .find_map(|(k, addr)| (*addr == from).then_some(*k))
                };
                let dst_addr = self
                    .sessions
                    .lock()
                    .expect("sessions")
                    .get(&send.dst)
                    .copied();
                let src_delay = src
                    .and_then(|s| {
                        self.client_delays_ms
                            .lock()
                            .expect("client delays")
                            .get(&s)
                            .copied()
                    })
                    .unwrap_or(0);
                if src_delay > 0 {
                    tokio::time::sleep(Duration::from_millis(src_delay)).await;
                }
                if !self.alive.load(Ordering::Relaxed) {
                    return;
                }
                if let (Some(src), Some(dst_addr)) = (src, dst_addr) {
                    if let Ok(recv_msg) = RelayMessage::Recv(Recv {
                        src,
                        payload: send.payload,
                    })
                    .encode()
                    {
                        let _ = socket.send_to(&recv_msg, dst_addr).await;
                    }
                }
            }
            RelayMessage::Keepalive(nonce) => {
                let observed_addr = EndpointAddr::new(self.observed_ip, from.port());
                if let Ok(ack) = RelayMessage::KeepaliveAck(latchet_proto::relay::KeepaliveAck {
                    nonce,
                    observed_addr,
                })
                .encode()
                {
                    let _ = socket.send_to(&ack, from).await;
                }
            }
            _ => {}
        }
    }
}

struct PeerRuntime {
    id: NodeId,
    path: Arc<PathLayer>,
    session: Arc<SessionLayer>,
    _netmap_tx: watch::Sender<Arc<Netmap>>,
    shutdown_tx: watch::Sender<bool>,
}

impl PeerRuntime {
    fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        self.session.close();
    }
}

fn peer_id_for_seed(seed_byte: u8) -> NodeId {
    let identity = Identity::from_seed(&[seed_byte; 32]).expect("identity");
    NodeId::from_bytes(identity.node_key())
}

fn spawn_peer(seed_byte: u8, server_key: NodeId, initial_map: Netmap) -> PeerRuntime {
    let identity = Arc::new(Identity::from_seed(&[seed_byte; 32]).expect("identity"));
    let id = NodeId::from_bytes(identity.node_key());
    let trust = ServerKeyTrust::new(server_key, None);
    let path_cfg = PathConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ..PathConfig::default()
    };
    let path = PathLayer::bind(identity.clone(), trust, path_cfg).expect("path");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    path.clone().start(shutdown_rx);

    let (netmap_tx, netmap_rx) = watch::channel(Arc::new(initial_map.clone()));
    initial_map.validate().expect("initial netmap validates");
    let session = SessionLayer::new(identity, path.socket(), netmap_rx).expect("session");
    path.update_netmap(initial_map);
    let session_weak = Arc::downgrade(&session);
    path.set_quic_stats_query(Arc::new(move |peer| {
        let s = session_weak.upgrade()?;
        let (rtt, lost_packets, acks_rx) = s.peer_quic_stats(peer)?;
        Some(PeerQuicStats {
            rtt_us: u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX),
            lost_packets,
            acks_rx,
        })
    }));
    PeerRuntime {
        id,
        path,
        session,
        _netmap_tx: netmap_tx,
        shutdown_tx,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_netmap(
    version: u64,
    server: &Ed25519KeyPair,
    self_id: NodeId,
    self_name: &str,
    self_ip: Ipv4Addr,
    peer_id: NodeId,
    peer_name: &str,
    peer_ip: Ipv4Addr,
    peer_home: &str,
    relays: &[Relay],
    offers: Option<Vec<MultihopOffer>>,
    mh_claim: bool,
) -> Netmap {
    let net_id = NetworkId::parse(NETWORK_TEXT).expect("network");
    let mut ticket = RelayTicketPayload::new(self_id, net_id, 4_000_000_000);
    if mh_claim {
        ticket.mh = Some(true);
    }
    let ticket_bytes = serde_json::to_vec(&ticket).expect("ticket json");
    let sig_input = relay_ticket_signing_input(&ticket_bytes);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(server.sign(&sig_input).as_ref());

    let allow = AllowList::canonicalise(vec![PortSpec::tcp(TEST_PORT)]);
    let mut relays_sorted = relays.to_vec();
    relays_sorted.sort_by(|a, b| a.id.cmp(&b.id));

    Netmap {
        version,
        network: Network {
            id: net_id,
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: self_id,
            name: NodeName::parse(self_name).expect("self name"),
            ip: self_ip,
            ip6: None,
            tags: vec![Tag::parse("app").expect("tag")],
            expires_at: None,
            routes_out: None,
            routes_in: None,
        },
        peers: vec![Peer {
            key: peer_id,
            name: NodeName::parse(peer_name).expect("peer name"),
            ip: peer_ip,
            ip6: None,
            tags: vec![Tag::parse("app").expect("tag")],
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: Some(RelayId::parse(peer_home).expect("home relay")),
            services: vec![Service::new(Proto::Tcp, TEST_PORT)],
            allow_in: allow.clone(),
            allow_out: allow,
            lock: None,
            offers: Default::default(),
        }],
        relays: relays_sorted,
        relay_ticket: RelayTicket::from_raw(&ticket_bytes, &sig),
        endpoints: Vec::new(),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: offers,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_pair_maps(
    version: u64,
    server: &Ed25519KeyPair,
    a_id: NodeId,
    b_id: NodeId,
    relays: &[Relay],
    offers: Option<Vec<MultihopOffer>>,
    mh_claim: bool,
    home_a: &str,
    home_b: &str,
) -> (Netmap, Netmap) {
    let map_a = build_netmap(
        version,
        server,
        a_id,
        "alpha",
        Ipv4Addr::new(100, 64, 0, 1),
        b_id,
        "beta",
        Ipv4Addr::new(100, 64, 0, 2),
        home_b,
        relays,
        offers.clone(),
        mh_claim,
    );
    let map_b = build_netmap(
        version,
        server,
        b_id,
        "beta",
        Ipv4Addr::new(100, 64, 0, 2),
        a_id,
        "alpha",
        Ipv4Addr::new(100, 64, 0, 1),
        home_a,
        relays,
        offers,
        mh_claim,
    );
    (map_a, map_b)
}

async fn wait_home(node: &PeerRuntime, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if node
            .path
            .home_relay()
            .as_ref()
            .is_some_and(|id| id.as_str() == expected)
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for home relay {expected}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn single_hop_without_offers_uses_only_ordinary_send() {
    let server = Ed25519KeyPair::from_seed_unchecked(&[0x99; 32]).expect("server");
    let server_id = NodeId::from_slice(server.public_key().as_ref()).expect("server id");
    let r1 = MockRelay::spawn("r1", 0x61, server_id).await;
    let r3 = MockRelay::spawn("r3", 0x63, server_id).await;
    let id_a = peer_id_for_seed(0x11);
    let id_b = peer_id_for_seed(0x22);
    r1.set_client_delay(id_b, 150);
    r3.set_client_delay(id_a, 150);

    let (map_a, map_b) = build_pair_maps(
        1,
        &server,
        id_a,
        id_b,
        &[r1.to_netmap_relay(), r3.to_netmap_relay()],
        None,
        false,
        "r1",
        "r3",
    );
    let a = spawn_peer(0x11, server_id, map_a);
    let b = spawn_peer(0x22, server_id, map_b);
    wait_home(&a, "r1").await;
    wait_home(&b, "r3").await;

    let mut listener = b.session.listen_tcp(TEST_PORT).expect("listen");
    let accept_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.expect("echo");
        }
        let _ = stream.shutdown().await;
    });

    let mut client = a.session.dial_tcp(b.id, TEST_PORT).await.expect("dial");
    client
        .write_all(b"single-hop-payload")
        .await
        .expect("write");
    client.shutdown().await.expect("shutdown");
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"single-hop-payload");
    accept_task.await.expect("accept join");

    assert_eq!(r1.stats.multihop_0x2b.load(Ordering::Relaxed), 0);
    assert_eq!(r3.stats.multihop_0x2b.load(Ordering::Relaxed), 0);
    assert!(
        r1.stats.send_0x26.load(Ordering::Relaxed) > 0
            || r3.stats.send_0x26.load(Ordering::Relaxed) > 0
    );
    assert_eq!(a.path.multihop_stats().entries, 0);

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn multihop_selects_relay_chain_and_recovers_from_mid_stream_relay_death() {
    let server = Ed25519KeyPair::from_seed_unchecked(&[0x98; 32]).expect("server");
    let server_id = NodeId::from_slice(server.public_key().as_ref()).expect("server id");
    let r1 = MockRelay::spawn("r1", 0x71, server_id).await;
    let r2 = MockRelay::spawn("r2", 0x72, server_id).await;
    let r3 = MockRelay::spawn("r3", 0x73, server_id).await;

    let id_a = peer_id_for_seed(0x31);
    let id_b = peer_id_for_seed(0x32);

    // Direct access across regions (node_a <-> r3 and node_b <-> r1) incurs +160 ms,
    // while each node sits ~0 ms from its own regional relay and A->B->C stays fast.
    r1.set_client_delay(id_b, 160);
    r3.set_client_delay(id_a, 160);
    r2.set_client_delay(id_a, 40);
    r2.set_client_delay(id_b, 40);
    r1.set_route(r3.wire_id, r2.addr);
    r2.set_route(r3.wire_id, r3.addr);
    r2.set_route(r1.wire_id, r1.addr);
    r3.set_route(r1.wire_id, r2.addr);

    let mut offers = vec![
        MultihopOffer {
            entry: r1.wire_id,
            exit: r3.wire_id,
            predicted_ms: 4,
            share: 1000,
        },
        MultihopOffer {
            entry: r3.wire_id,
            exit: r1.wire_id,
            predicted_ms: 4,
            share: 1000,
        },
    ];
    offers.sort_by_key(|o| (o.entry, o.exit));

    let (map_a, map_b) = build_pair_maps(
        1,
        &server,
        id_a,
        id_b,
        &[
            r1.to_netmap_relay(),
            r2.to_netmap_relay(),
            r3.to_netmap_relay(),
        ],
        Some(offers),
        true,
        "r1",
        "r3",
    );
    let a = spawn_peer(0x31, server_id, map_a);
    let b = spawn_peer(0x32, server_id, map_b);
    wait_home(&a, "r1").await;
    wait_home(&b, "r3").await;

    // Wait for node A's MultihopRouter to measure r3 (~160ms) and engage A -> r1 -> r3.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !a.path.is_multihop_peer(b.id.as_bytes()) {
        assert!(Instant::now() < deadline, "node A did not enter multihop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut listener = b.session.listen_tcp(TEST_PORT).expect("listen");
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.expect("echo");
        }
        let _ = stream.shutdown().await;
    });

    let mut client = a.session.dial_tcp(b.id, TEST_PORT).await.expect("dial");
    let chunk = vec![0xABu8; 8192];
    let mut tx_hash = Context::new(&SHA256);
    let mut rx_hash = Context::new(&SHA256);

    // Send first half while r2 is alive.
    for _ in 0..8 {
        client.write_all(&chunk).await.expect("write pre-kill");
        tx_hash.update(&chunk);
    }
    let mut read_buf = vec![0u8; 8192];
    let mut pre_read = 0usize;
    while pre_read < 8 * chunk.len() {
        let n = client.read(&mut read_buf).await.expect("read pre-kill");
        assert!(n > 0);
        rx_hash.update(&read_buf[..n]);
        pre_read += n;
    }
    assert!(r1.stats.multihop_0x2b.load(Ordering::Relaxed) > 0);
    assert!(r2.stats.transit_0x2c.load(Ordering::Relaxed) > 0);

    // Kill middle relay r2 mid-stream and keep writing/reading on the open stream.
    let kill_at = Instant::now();
    r2.kill();

    let (mut reader, mut writer) = tokio::io::split(client);
    let tx_task = tokio::spawn(async move {
        for _ in 0..16 {
            writer.write_all(&chunk).await.expect("write post-kill");
            tx_hash.update(&chunk);
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        writer.shutdown().await.expect("shutdown writer");
        tx_hash.finish()
    });

    let a_path = Arc::clone(&a.path);
    let b_key = *b.id.as_bytes();
    let failover_watch = tokio::spawn(async move {
        let deadline = kill_at + Duration::from_secs(5);
        while a_path.is_multihop_peer(&b_key) {
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        Some(kill_at.elapsed())
    });

    let mut post_read = 0usize;
    let expect_post = 16 * 8192;
    while post_read < expect_post {
        let n = tokio::time::timeout(Duration::from_secs(10), reader.read(&mut read_buf))
            .await
            .expect("post-kill read did not time out")
            .expect("read post-kill ok");
        assert!(n > 0, "unexpected early EOF after r2 death");
        rx_hash.update(&read_buf[..n]);
        post_read += n;
    }
    let expected_digest = tx_task.await.expect("tx task");
    let got_digest = rx_hash.finish();
    assert_eq!(expected_digest.as_ref(), got_digest.as_ref());
    server_task.await.expect("server join");

    // Verify failover stayed well inside the <= 5 s bound and reverted cleanly.
    let failover_elapsed = failover_watch
        .await
        .expect("failover join")
        .expect("node A failed over within 5 s");
    assert!(
        failover_elapsed <= Duration::from_secs(5),
        "failover took {failover_elapsed:?}, expected <= 5 s"
    );
    assert!(
        !a.path.is_multihop_peer(b.id.as_bytes()),
        "node A should stay off suppressed multihop pair"
    );
    let stats = a.path.multihop_stats();
    assert!(
        stats.exits_stall >= 1,
        "expected stall exit, stats={stats:?}"
    );

    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn quic_srtt_degradation_triggers_fallback_and_suppression() {
    let server = Ed25519KeyPair::from_seed_unchecked(&[0x97; 32]).expect("server");
    let server_id = NodeId::from_slice(server.public_key().as_ref()).expect("server id");
    let r1 = MockRelay::spawn("r1", 0x81, server_id).await;
    let r2 = MockRelay::spawn("r2", 0x82, server_id).await;
    let r3 = MockRelay::spawn("r3", 0x83, server_id).await;

    let id_a = peer_id_for_seed(0x41);
    let id_b = peer_id_for_seed(0x42);

    r1.set_client_delay(id_b, 120);
    r3.set_client_delay(id_a, 120);
    r2.set_client_delay(id_a, 40);
    r2.set_client_delay(id_b, 40);
    r1.set_route(r3.wire_id, r2.addr);
    r2.set_route(r3.wire_id, r3.addr);
    r2.set_route(r1.wire_id, r1.addr);
    r3.set_route(r1.wire_id, r2.addr);

    let mut offers = vec![
        MultihopOffer {
            entry: r1.wire_id,
            exit: r3.wire_id,
            predicted_ms: 4,
            share: 1000,
        },
        MultihopOffer {
            entry: r3.wire_id,
            exit: r1.wire_id,
            predicted_ms: 4,
            share: 1000,
        },
    ];
    offers.sort_by_key(|o| (o.entry, o.exit));

    let (map_a, map_b) = build_pair_maps(
        1,
        &server,
        id_a,
        id_b,
        &[
            r1.to_netmap_relay(),
            r2.to_netmap_relay(),
            r3.to_netmap_relay(),
        ],
        Some(offers),
        true,
        "r1",
        "r3",
    );
    let a = spawn_peer(0x41, server_id, map_a);
    let b = spawn_peer(0x42, server_id, map_b);
    wait_home(&a, "r1").await;
    wait_home(&b, "r3").await;

    let deadline = Instant::now() + Duration::from_secs(5);
    while !a.path.is_multihop_peer(b.id.as_bytes()) {
        assert!(Instant::now() < deadline, "node A did not enter multihop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let mut listener = b.session.listen_tcp(TEST_PORT).expect("listen");
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.expect("echo");
        }
        let _ = stream.shutdown().await;
    });

    let mut client = a.session.dial_tcp(b.id, TEST_PORT).await.expect("dial");
    // Prime fast ACKs on A->r2->r3 so min_mh_rtt_us is tiny (<10ms).
    for _ in 0..8 {
        client.write_all(b"warmup").await.expect("write");
        let mut buf = [0u8; 6];
        client.read_exact(&mut buf).await.expect("read");
    }

    // Now inject 240 ms delay on transit r2 so multihop QUIC SRTT climbs worse than 120 ms direct!
    r2.set_extra_delay_ms(240);
    let degrade_deadline = Instant::now() + Duration::from_secs(8);
    let mut small = [0u8; 4];
    while Instant::now() < degrade_deadline {
        if !a.path.is_multihop_peer(b.id.as_bytes()) {
            break;
        }
        let _ = client.write_all(b"ping").await;
        let _ =
            tokio::time::timeout(Duration::from_millis(500), client.read_exact(&mut small)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    client.shutdown().await.expect("close");
    let _ = server_task.await;

    assert!(!a.path.is_multihop_peer(b.id.as_bytes()));
    let stats = a.path.multihop_stats();
    assert!(stats.exits_srtt >= 1, "expected srtt exit, stats={stats:?}");

    a.shutdown();
    b.shutdown();
}
