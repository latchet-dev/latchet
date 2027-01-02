//! End to end tests of the session layer.
//!
//! Two nodes run in one process on real loopback UDP sockets. The sockets are
//! wired through a plain sender that hands each datagram to the peer's socket
//! under the peer's node key, which is exactly what the path layer does once it
//! has authenticated a peer; nothing else about QUIC or TLS is faked.
//!
//! The negative cases use a raw QUIC peer instead of a second session layer, so
//! the tests can write arbitrary stream headers and read the status byte the
//! protocol defines.

#[cfg(feature = "router")]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latchet_core::dataplane::DataPlane;
use latchet_core::session::{ConnectionEventKind, SessionError, SessionLayer};
use latchet_core::tls::{Identity, OnlyKey, PeerFilter};
use latchet_core::transport::udp::{Config, PeerKey, PeerSocket, Sender};
use latchet_core::transport::{PeerConn, Transport};
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::netmap::{Netmap, Network, Peer, RelayTicket, SelfNode, Service};
use latchet_proto::policy::{AllowList, PortSpec, Proto};
#[cfg(feature = "router")]
use latchet_proto::routes::{HostPattern, RouteIn, RouteTarget, ViaTarget};
#[cfg(feature = "router")]
use latchet_proto::session::{StreamHeader, StreamStatus, UdpDatagram};
use latchet_proto::session::{CLOSE_DUPLICATE_CONNECTION, STREAM_RESERVED_L3, STREAM_TCP_CONNECT};
use quinn::{RecvStream, SendStream};
use ring::digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Longest any single network step may take before a test calls it stuck.
const STEP: Duration = Duration::from_secs(30);
/// The protocol's budget for enforcing a network map change.
const ENFORCEMENT: Duration = Duration::from_secs(5);
/// Network id used by every test map.
const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";

fn tcp(port: u16) -> PortSpec {
    PortSpec::tcp(port)
}

fn udp(port: u16) -> PortSpec {
    PortSpec::udp(port)
}

fn service(proto: Proto, port: u16) -> Service {
    Service::new(proto, port)
}

/// What one node looks like in the other node's network map.
#[derive(Clone)]
struct NodePlan {
    name: &'static str,
    /// Ports the peer may reach on this node.
    allow_in: Vec<PortSpec>,
    /// Ports this node may reach on the peer.
    allow_out: Vec<PortSpec>,
    /// Services the peer publishes, as seen from this node.
    peer_services: Vec<Service>,
}

impl NodePlan {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            allow_in: Vec::new(),
            allow_out: Vec::new(),
            peer_services: Vec::new(),
        }
    }

    fn allow_in(mut self, ports: Vec<PortSpec>) -> Self {
        self.allow_in = ports;
        self
    }

    fn allow_out(mut self, ports: Vec<PortSpec>) -> Self {
        self.allow_out = ports;
        self
    }

    fn peer_services(mut self, services: Vec<Service>) -> Self {
        self.peer_services = services;
        self
    }
}

fn build_map(
    version: u64,
    self_key: PeerKey,
    plan: &NodePlan,
    peer_key: PeerKey,
    peer_plan: &NodePlan,
) -> Netmap {
    let ticket = format!(
        r#"{{"node":"{}","net":"{NETWORK_ID}","exp":1760003600}}"#,
        NodeId::from_bytes(peer_key).to_hex()
    );
    Netmap {
        version,
        network: Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: NodeId::from_bytes(self_key),
            name: NodeName::parse(plan.name).expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &NodeId::from_bytes(self_key),
            ),
        },
        peers: vec![Peer {
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &NodeId::from_bytes(peer_key),
            ),
            key: NodeId::from_bytes(peer_key),
            name: NodeName::parse(peer_plan.name).expect("peer name"),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: plan.peer_services.clone(),
            allow_in: AllowList::canonicalise(plan.allow_in.clone()),
            allow_out: AllowList::canonicalise(plan.allow_out.clone()),
            lock: None,
            offers: Default::default(),
            shared: false,
        }],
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

/// A map that lists no peers at all, so the peer must disappear entirely.
fn build_empty_map(version: u64, self_key: PeerKey, plan: &NodePlan) -> Netmap {
    let ticket = format!(
        r#"{{"node":"{}","net":"{NETWORK_ID}","exp":1760003600}}"#,
        NodeId::from_bytes(self_key).to_hex()
    );
    Netmap {
        version,
        network: Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: NodeId::from_bytes(self_key),
            name: NodeName::parse(plan.name).expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &NodeId::from_bytes(self_key),
            ),
        },
        peers: Vec::new(),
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

/// The path layer's sender: one datagram to one peer's real address.
#[derive(Debug)]
struct UdpSender {
    local: Arc<tokio::net::UdpSocket>,
    destination: SocketAddr,
}

impl Sender for UdpSender {
    fn send(&self, _peer: PeerKey, datagram: &[u8]) {
        // A full kernel buffer or a closed socket drops the datagram here; QUIC
        // treats that as loss and recovers.
        let _ = self.local.try_send_to(datagram, self.destination);
    }
}

async fn bind_udp() -> (Arc<tokio::net::UdpSocket>, SocketAddr) {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp"),
    );
    let address = socket.local_addr().expect("local address");
    (socket, address)
}

/// Give a QUIC engine its socket view of one peer over a real UDP socket.
fn wire(
    local: Arc<tokio::net::UdpSocket>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    remote_key: PeerKey,
) -> (Arc<PeerSocket>, JoinHandle<()>) {
    let socket = PeerSocket::new(
        local_addr,
        Arc::new(UdpSender {
            local: local.clone(),
            destination: remote_addr,
        }),
        Config::default(),
    );
    socket.register_peer(remote_key).expect("register peer");
    let peer_socket = socket.clone();
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let Ok((len, from)) = local.recv_from(&mut buffer).await else {
                return;
            };
            if from == remote_addr {
                peer_socket.deliver(remote_key, &buffer[..len]);
            }
        }
    });
    (socket, reader)
}

struct Node {
    identity: Arc<Identity>,
    layer: Arc<SessionLayer>,
    netmap: watch::Sender<Arc<Netmap>>,
    _readers: Vec<JoinHandle<()>>,
}

impl Node {
    fn key(&self) -> PeerKey {
        self.identity.node_key()
    }

    fn id(&self) -> NodeId {
        NodeId::from_bytes(self.key())
    }
}

struct Pair {
    a: Node,
    b: Node,
}

/// Two session layers talking to each other over loopback UDP.
async fn start_pair(plan_a: NodePlan, plan_b: NodePlan) -> Pair {
    let a_identity = Arc::new(Identity::generate().expect("identity a"));
    let b_identity = Arc::new(Identity::generate().expect("identity b"));
    let (a_key, b_key) = (a_identity.node_key(), b_identity.node_key());
    let map_a = build_map(1, a_key, &plan_a, b_key, &plan_b);
    let map_b = build_map(1, b_key, &plan_b, a_key, &plan_a);
    map_a.validate().expect("map a validates");
    map_b.validate().expect("map b validates");

    let (a_udp, a_addr) = bind_udp().await;
    let (b_udp, b_addr) = bind_udp().await;
    let (a_socket, a_reader) = wire(a_udp, a_addr, b_addr, b_key);
    let (b_socket, b_reader) = wire(b_udp, b_addr, a_addr, a_key);

    let (a_tx, a_rx) = watch::channel(Arc::new(map_a));
    let (b_tx, b_rx) = watch::channel(Arc::new(map_b));
    let a_layer = SessionLayer::new(a_identity.clone(), a_socket, a_rx).expect("layer a");
    let b_layer = SessionLayer::new(b_identity.clone(), b_socket, b_rx).expect("layer b");
    Pair {
        a: Node {
            identity: a_identity,
            layer: a_layer,
            netmap: a_tx,
            _readers: vec![a_reader],
        },
        b: Node {
            identity: b_identity,
            layer: b_layer,
            netmap: b_tx,
            _readers: vec![b_reader],
        },
    }
}

/// Two session layers on data-plane threads, driven by the caller's runtime.
///
/// This is the wiring a Rust SDK user gets by default: their own multi-threaded
/// runtime keeps the application, and each node moves its per-packet path onto
/// one dedicated thread.
async fn start_pair_on_planes(plan_a: NodePlan, plan_b: NodePlan) -> Pair {
    let a_identity = Arc::new(Identity::generate().expect("identity a"));
    let b_identity = Arc::new(Identity::generate().expect("identity b"));
    let (a_key, b_key) = (a_identity.node_key(), b_identity.node_key());
    let map_a = build_map(1, a_key, &plan_a, b_key, &plan_b);
    let map_b = build_map(1, b_key, &plan_b, a_key, &plan_a);
    map_a.validate().expect("map a validates");
    map_b.validate().expect("map b validates");

    let (a_udp, a_addr) = bind_udp().await;
    let (b_udp, b_addr) = bind_udp().await;
    let (a_socket, a_reader) = wire(a_udp, a_addr, b_addr, b_key);
    let (b_socket, b_reader) = wire(b_udp, b_addr, a_addr, a_key);

    let (a_tx, a_rx) = watch::channel(Arc::new(map_a));
    let (b_tx, b_rx) = watch::channel(Arc::new(map_b));
    let a_plane = DataPlane::spawn().expect("data plane a");
    let a_layer = SessionLayer::new_on(a_identity.clone(), a_socket, a_rx, Some(a_plane.clone()))
        .expect("layer a");
    let b_plane = DataPlane::spawn().expect("data plane b");
    let b_layer = SessionLayer::new_on(b_identity.clone(), b_socket, b_rx, Some(b_plane.clone()))
        .expect("layer b");
    Pair {
        a: Node {
            identity: a_identity,
            layer: a_layer,
            netmap: a_tx,
            _readers: vec![a_reader],
        },
        b: Node {
            identity: b_identity,
            layer: b_layer,
            netmap: b_tx,
            _readers: vec![b_reader],
        },
    }
}

/// A peer that speaks raw QUIC, so tests can write headers the session layer
/// would never write.
struct RawPeer {
    identity: Arc<Identity>,
    transport: Arc<Transport>,
    _readers: Vec<JoinHandle<()>>,
}

impl RawPeer {
    fn key(&self) -> PeerKey {
        self.identity.node_key()
    }

    async fn connect(&self, peer: NodeId) -> PeerConn {
        timeout(STEP, self.transport.connect(*peer.as_bytes()))
            .await
            .expect("connect timed out")
            .expect("connect")
    }
}

struct AcceptorAndRaw {
    acceptor: Node,
    raw: RawPeer,
}

/// One session layer and one raw QUIC peer that it accepts.
async fn acceptor_and_raw(plan: NodePlan) -> AcceptorAndRaw {
    acceptor_and_raw_listed(plan, true).await
}

/// The same wiring, optionally with a map that does not list the raw peer.
async fn acceptor_and_raw_listed(plan: NodePlan, listed: bool) -> AcceptorAndRaw {
    let acceptor_identity = Arc::new(Identity::generate().expect("identity acceptor"));
    let raw_identity = Arc::new(Identity::generate().expect("identity raw"));
    let (acceptor_key, raw_key) = (acceptor_identity.node_key(), raw_identity.node_key());
    let raw_plan = NodePlan::new("raw");
    let map = if listed {
        build_map(1, acceptor_key, &plan, raw_key, &raw_plan)
    } else {
        build_empty_map(1, acceptor_key, &plan)
    };
    map.validate().expect("map validates");

    let (acceptor_udp, acceptor_addr) = bind_udp().await;
    let (raw_udp, raw_addr) = bind_udp().await;
    let (acceptor_socket, acceptor_reader) = wire(acceptor_udp, acceptor_addr, raw_addr, raw_key);
    let (raw_socket, raw_reader) = wire(raw_udp, raw_addr, acceptor_addr, acceptor_key);

    let (tx, rx) = watch::channel(Arc::new(map));
    let layer =
        SessionLayer::new(acceptor_identity.clone(), acceptor_socket, rx).expect("session layer");
    let allowed: Arc<dyn PeerFilter> = Arc::new(OnlyKey::new(acceptor_key));
    let transport =
        Arc::new(Transport::new(raw_identity.clone(), raw_socket, allowed).expect("raw transport"));
    AcceptorAndRaw {
        acceptor: Node {
            identity: acceptor_identity,
            layer,
            netmap: tx,
            _readers: vec![acceptor_reader],
        },
        raw: RawPeer {
            identity: raw_identity,
            transport,
            _readers: vec![raw_reader],
        },
    }
}

/// One session layer that serves many raw peers on one UDP socket.
async fn acceptor_and_many_raw(plan: NodePlan, count: usize) -> (Node, Vec<RawPeer>) {
    let identity = Arc::new(Identity::generate().expect("identity acceptor"));
    let key = identity.node_key();
    let raw_plan = NodePlan::new("raw");
    let mut map = build_empty_map(1, key, &plan);
    let (udp, address) = bind_udp().await;
    let mut addresses = std::collections::HashMap::new();
    let mut raws = Vec::new();
    for number in 0..count {
        let raw_identity = Arc::new(Identity::generate().expect("identity raw"));
        let raw_key = raw_identity.node_key();
        let mut peer = build_map(1, key, &plan, raw_key, &raw_plan).peers.remove(0);
        peer.name = NodeName::parse(&format!("raw-{number:04}")).expect("name");
        map.peers.push(peer);
        let (raw_udp, raw_address) = bind_udp().await;
        addresses.insert(raw_address, raw_key);
        let (socket, reader) = wire(raw_udp, raw_address, address, key);
        let allowed: Arc<dyn PeerFilter> = Arc::new(OnlyKey::new(key));
        let transport = Transport::new(raw_identity.clone(), socket, allowed).expect("transport");
        raws.push(RawPeer {
            identity: raw_identity,
            transport: Arc::new(transport),
            _readers: vec![reader],
        });
    }
    map.validate().expect("map validates");

    #[derive(Debug)]
    struct ToMany(
        Arc<tokio::net::UdpSocket>,
        std::collections::HashMap<PeerKey, SocketAddr>,
    );
    impl Sender for ToMany {
        fn send(&self, peer: PeerKey, datagram: &[u8]) {
            let _ = self.0.try_send_to(datagram, self.1[&peer]);
        }
    }
    let by_key = addresses.iter().map(|(at, key)| (*key, *at)).collect();
    let socket = PeerSocket::new(
        address,
        Arc::new(ToMany(udp.clone(), by_key)),
        Config::default(),
    );
    for key in addresses.values() {
        socket.register_peer(*key).expect("register peer");
    }
    let to_layer = socket.clone();
    let reader = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
            to_layer.deliver(addresses[&from], &buffer[..len]);
        }
    });
    let (netmap, rx) = watch::channel(Arc::new(map));
    let layer = SessionLayer::new(identity.clone(), socket, rx).expect("session layer");
    let node = Node {
        identity,
        layer,
        netmap,
        _readers: vec![reader],
    };
    (node, raws)
}

/// Writes until the other side gives no more room, and says how much went in.
async fn fill(sends: &mut [SendStream]) -> usize {
    let block = vec![0u8; 16 * 1024];
    let total = AtomicUsize::new(0);
    let writers = futures_join(sends.iter_mut().map(async |send| {
        while let Ok(written) = send.write(&block).await {
            total.fetch_add(written, Ordering::Relaxed);
        }
    }));
    // The end is when no stream gets on: on a slow machine one of them can
    // wait for the others. Long enough for a busy machine, or a pause would
    // count as the end.
    let quiet = async {
        let mut before = usize::MAX;
        while before != total.load(Ordering::Relaxed) {
            before = total.load(Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    };
    tokio::select! {
        _ = writers => {}
        () = quiet => {}
    }
    total.load(Ordering::Relaxed)
}

/// A peer can open streams and never finish a header. They must not hold their
/// places for ever, or take more than a little memory meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unfinished_streams_end_and_free_their_places() {
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9400)]), 2).await;
    let echo = spawn_echo(node.layer.clone(), 9400);
    let hostile = raws[0].connect(node.id()).await;
    let mut held = Vec::new();
    for _ in 0..1024 {
        let (mut send, recv) = hostile.connection().open_bi().await.expect("open");
        send.write_all(&[STREAM_TCP_CONNECT]).await.expect("write");
        held.push((send, recv));
    }
    // More peers than places: a stream of another peer waits, but gets through.
    let (mut send, mut recv) = raws[1]
        .connect(node.id())
        .await
        .connection()
        .open_bi()
        .await
        .expect("open");
    let header = [STREAM_TCP_CONNECT, 0x24, 0xb8];
    send.write_all(&header).await.expect("write");
    assert_eq!(
        timeout(STEP, read_status(&mut recv))
            .await
            .expect("in time"),
        0
    );
    let (_, first) = &mut held[0];
    let mut byte = [0u8; 1];
    let ended = timeout(STEP, first.read(&mut byte)).await.expect("in time");
    assert!(
        matches!(ended, Err(quinn::ReadError::Reset(_))),
        "{ended:?}"
    );
    echo.abort();
}

/// What peers send and nobody reads stays in memory, so together they must not
/// get the full window each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unread_data_of_many_peers_has_one_bound() {
    const PEERS: usize = 32;
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9401)]), PEERS).await;
    let mut listener = node.layer.listen_tcp(9401).expect("listen");
    let mut accepted = async |conn: &PeerConn| {
        let (mut send, mut recv) = conn.connection().open_bi().await.expect("open");
        let header = [STREAM_TCP_CONNECT, 0x24, 0xb9];
        send.write_all(&header).await.expect("write");
        assert_eq!(read_status(&mut recv).await, 0);
        let (stream, _) = listener.accept().await.expect("accept");
        (send, recv, stream)
    };
    // Each has a stream that ends before the next peer comes. The room it got
    // for that one stays with it.
    let mut conns = Vec::new();
    for raw in &raws {
        let conn = raw.connect(node.id()).await;
        let (mut send, _recv, stream) = accepted(&conn).await;
        let _ = send.finish();
        drop(stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        conns.push(conn);
    }
    let mut open = Vec::new();
    let mut streams = Vec::new();
    for conn in &conns {
        let (send, recv, stream) = accepted(conn).await;
        open.push((recv, stream));
        streams.push(send);
    }
    let total = fill(&mut streams).await;
    // Every one got room, all of them far less than 16 MiB each.
    assert!(total >= PEERS * 1024 * 1024, "{total}");
    assert!(total <= 64 * 1024 * 1024 * 5 / 2, "{total}");
}

/// A peer that no rule allows anything cannot keep the others waiting, whatever
/// it opens and leaves unanswered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_peer_does_not_take_all_places_for_new_streams() {
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9402)]), 2).await;
    let echo = spawn_echo(node.layer.clone(), 9402);
    let hostile = raws[0].connect(node.id()).await;
    let mut held = Vec::new();
    for _ in 0..1024 {
        let (mut send, recv) = hostile.connection().open_bi().await.expect("open");
        send.write_all(&[STREAM_TCP_CONNECT]).await.expect("write");
        held.push((send, recv));
    }
    // More would have been taken by now if they could be.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let other = raws[1].connect(node.id()).await;
    let (mut send, mut recv) = other.connection().open_bi().await.expect("open");
    let header = [STREAM_TCP_CONNECT, 0x24, 0xba];
    send.write_all(&header).await.expect("write");
    let answered = timeout(Duration::from_secs(2), read_status(&mut recv)).await;
    assert_eq!(answered.expect("in time"), 0);
    echo.abort();
}

/// A stream that nobody reads must leave room for the other streams of its
/// peer, however many peers there are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unread_stream_does_not_block_the_others() {
    const PEERS: usize = 17;
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9403)]), PEERS).await;
    let mut listener = node.layer.listen_tcp(9403).expect("listen");
    let mut kept = Vec::new();
    for (place, raw) in raws.iter().enumerate() {
        let conn = raw.connect(node.id()).await;
        let mut accepted = async || {
            let (mut send, mut recv) = conn.connection().open_bi().await.expect("open");
            let answered = timeout(STEP, async {
                let header = [STREAM_TCP_CONNECT, 0x24, 0xbb];
                send.write_all(&header).await.expect("write");
                read_status(&mut recv).await
            })
            .await;
            assert_eq!(answered.ok(), Some(0), "peer {place}");
            let (stream, _) = listener.accept().await.expect("accept");
            (send, recv, stream)
        };
        let (mut paused, recv, mut stream) = accepted().await;
        // Read for a while first, so that it has all the room it can get.
        let block = vec![0u8; 16 * 1024];
        let mut buffer = vec![0u8; 16 * 1024];
        for _ in 0..512 {
            paused.write_all(&block).await.expect("write");
            stream.read_exact(&mut buffer).await.expect("read");
        }
        let unread = fill(std::slice::from_mut(&mut paused)).await;
        // A stream is told of new room once an eighth of its window was read, so
        // up to that much of the 1 MiB is missing.
        assert!(unread >= 896 * 1024, "peer {place}: {unread}");
        let (mut send, other_recv, mut other) = accepted().await;
        timeout(STEP, async {
            send.write_all(&block).await.expect("write");
            other.read_exact(&mut buffer).await.expect("read");
        })
        .await
        .unwrap_or_else(|_| panic!("peer {place} is blocked after {unread}"));
        kept.push((conn, paused, recv, stream, send, other_recv, other));
    }
}

/// A local application that does not read keeps what a peer sent also after the
/// connection ended. Connecting again must not give the peer all the room again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_gets_no_new_room_by_connecting_again() {
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9404)]), 1).await;
    let mut listener = node.layer.listen_tcp(9404).expect("listen");
    let block = vec![0u8; 64 * 1024];
    let mut buffer = vec![0u8; 64 * 1024];
    let mut kept = Vec::new();
    let mut round = async |kept: &mut Vec<_>| {
        let conn = raws[0].connect(node.id()).await;
        let mut sends = Vec::new();
        for _ in 0..2 {
            let (mut send, mut recv) = conn.connection().open_bi().await.expect("open");
            let header = [STREAM_TCP_CONNECT, 0x24, 0xbc];
            send.write_all(&header).await.expect("write");
            assert_eq!(read_status(&mut recv).await, 0);
            let (mut stream, _) = listener.accept().await.expect("accept");
            // A stream gets more room only once it is read.
            for _ in 0..128 {
                let (write, read) =
                    tokio::join!(send.write_all(&block), stream.read_exact(&mut buffer));
                write.expect("write");
                read.expect("read");
            }
            sends.push(send);
            kept.push(stream);
        }
        let unread = fill(&mut sends).await;
        conn.close(0, b"");
        unread
    };
    let mut total = 0;
    for _ in 0..10 {
        total += round(&mut kept).await;
    }
    assert!(total <= 36 * 1024 * 1024, "{total}");
    // Once the application let go of it, all the room is there again. The
    // streams end some time after they were dropped, on a busy machine later.
    let mut after = 0;
    for _ in 0..4 {
        kept.clear();
        tokio::time::sleep(Duration::from_secs(1)).await;
        after = round(&mut kept).await;
        if after >= 12 * 1024 * 1024 {
            break;
        }
    }
    assert!(after >= 12 * 1024 * 1024, "{after}");
}

/// A peer that only stops reading has not gone away: what it sent can still be
/// read. A withdrawn permission and a closed connection look different.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_stops_reading_is_told_apart_from_a_lost_one() {
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9407)]), 1).await;
    let mut listener = node.layer.listen_tcp(9407).expect("listen");
    let conn = raws[0].connect(node.id()).await;
    let mut ends = Vec::new();
    for code in [
        Some(0),
        Some(latchet_proto::session::STREAM_ERROR_NOT_ALLOWED),
        None,
    ] {
        let (mut send, mut recv) = conn.connection().open_bi().await.expect("open");
        let header = [STREAM_TCP_CONNECT, 0x24, 0xbf];
        send.write_all(&header).await.expect("write");
        assert_eq!(read_status(&mut recv).await, 0);
        let (mut stream, _) = listener.accept().await.expect("accept");
        match code {
            Some(code) => recv.stop(code.into()).expect("stop"),
            None => conn.close(0, b""),
        }
        let end = timeout(STEP, async {
            loop {
                if let Err(error) = stream.write_all(b"data").await {
                    break error.kind();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        ends.push(end.await.expect("the write ends"));
    }
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted};
    assert_eq!(ends, [BrokenPipe, ConnectionAborted, ConnectionAborted]);
}

/// A peer that wants no more of a request can say why, and one that breaks off
/// is a connection that was lost, not a violation of the protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_write_leaves_the_answer_readable_and_a_break_is_no_violation() {
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9407)]), 1).await;
    let mut listener = node.layer.listen_tcp(9407).expect("listen");
    let conn = raws[0].connect(node.id()).await;
    for breaks in [false, true] {
        let (mut send, mut recv) = conn.connection().open_bi().await.expect("open");
        send.write_all(&[STREAM_TCP_CONNECT, 0x24, 0xbf])
            .await
            .expect("write");
        assert_eq!(read_status(&mut recv).await, 0);
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut got = Vec::new();
        if breaks {
            send.reset(0u32.into()).expect("reset");
            let error = timeout(STEP, stream.read_to_end(&mut got)).await.unwrap();
            error.expect_err("the peer broke off");
        } else {
            recv.stop(0u32.into()).expect("stop");
            let refused = async { while stream.write_all(b"data").await.is_ok() {} };
            timeout(STEP, refused).await.expect("the write ends");
            send.write_all(b"denied").await.expect("answer");
            send.finish().expect("finish");
            let end = timeout(STEP, stream.read_to_end(&mut got)).await.unwrap();
            end.expect("the answer");
            assert_eq!(got, b"denied");
        }
        assert_eq!(stream.error_code(), Some(ErrorCode::PeerUnreachable));
    }
}

/// What limited the sending of a connection can end without a new stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_sends_with_the_full_window_again() {
    let (node, raws) =
        acceptor_and_many_raw(NodePlan::new("acceptor").allow_in(vec![tcp(9406)]), 1).await;
    let mut listener = node.layer.listen_tcp(9406).expect("listen");
    let mut accepted = async || {
        let conn = raws[0].connect(node.id()).await;
        let window = 16u32 * 1024 * 1024;
        conn.connection().set_receive_window(window.into());
        let (mut send, mut recv) = conn.connection().open_bi().await.expect("open");
        let header = [STREAM_TCP_CONNECT, 0x24, 0xbe];
        send.write_all(&header).await.expect("write");
        assert_eq!(read_status(&mut recv).await, 0);
        let (stream, _) = listener.accept().await.expect("accept");
        (conn, send, recv, stream)
    };
    let mut kept = Vec::new();
    for _ in 0..3 {
        let (conn, _send, _recv, stream) = accepted().await;
        conn.close(0, b"");
        kept.push(stream);
    }
    let (_conn, _send, mut recv, mut stream) = accepted().await;
    drop(kept);
    tokio::time::sleep(latchet_core::session::KEEPALIVE_INTERVAL + Duration::from_secs(2)).await;

    let block = vec![0u8; 64 * 1024];
    let mut buffer = vec![0u8; 64 * 1024];
    // The peer's stream gets more room only once it is read.
    for _ in 0..256 {
        let (write, read) = tokio::join!(stream.write_all(&block), recv.read_exact(&mut buffer));
        write.expect("write");
        read.expect("read");
    }
    // Without the peer's acknowledgements only the send window counts.
    for reader in &raws[0]._readers {
        reader.abort();
    }
    let mut unacknowledged = 0;
    while let Ok(Ok(written)) = timeout(Duration::from_secs(1), stream.write(&block)).await {
        unacknowledged += written;
    }
    assert!(unacknowledged >= 6 * 1024 * 1024, "{unacknowledged}");
}

async fn futures_join<F: std::future::Future>(all: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut all: Vec<_> = all.map(Box::pin).map(Some).collect();
    let mut done: Vec<Option<F::Output>> = all.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (future, done) in all.iter_mut().zip(&mut done) {
            if let Some(running) = future {
                if let std::task::Poll::Ready(output) = running.as_mut().poll(cx) {
                    *done = Some(output);
                    *future = None;
                }
            }
        }
        match all.iter().all(Option::is_none) {
            true => std::task::Poll::Ready(()),
            false => std::task::Poll::Pending,
        }
    })
    .await;
    done.into_iter().flatten().collect()
}

/// Publish a port and echo every accepted connection until both directions end.
fn spawn_echo(layer: Arc<SessionLayer>, port: u16) -> JoinHandle<()> {
    let mut listener = layer.listen_tcp(port).expect("listen");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    })
}

/// A dial must not use the local map to decide whether the peer publishes a
/// port: the map reaches this node a step behind the target, so a port exposed
/// moments ago is still missing from it. The target is the authority.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_does_not_use_a_stale_map_to_refuse_an_exposed_port() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8100)]),
        NodePlan::new("client").allow_out(vec![tcp(8100)]),
    )
    .await;
    // The listener starts after the client's map was built; the client's peer
    // entry still has no published service.
    let echo = spawn_echo(pair.a.layer.clone(), 8100);
    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8100))
        .await
        .expect("dial timed out")
        .expect("the target accepted the stream even though the local map is stale");
    stream.write_all(b"hello").await.expect("write");
    let mut echoed = [0u8; 5];
    timeout(STEP, stream.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&echoed, b"hello");
    echo.abort();
}

/// The relaxed local check must not turn into a local allow: a target that is
/// not listening answers from its own listener table and the caller still sees
/// port_not_published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_to_a_port_the_target_does_not_listen_on_is_still_refused() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8100)]),
        NodePlan::new("client").allow_out(vec![tcp(8100)]),
    )
    .await;
    let error = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8100))
        .await
        .expect("dial timed out")
        .expect_err("a port nobody listens on is still refused");
    assert!(
        matches!(error, SessionError::NotPublished),
        "unexpected error: {error:?}"
    );
}

async fn write_header(send: &mut SendStream, bytes: &[u8]) {
    timeout(STEP, send.write_all(bytes))
        .await
        .expect("header write timed out")
        .expect("header write");
}

async fn read_status(recv: &mut RecvStream) -> u8 {
    let mut status = [0u8; 1];
    timeout(STEP, recv.read_exact(&mut status))
        .await
        .expect("status timed out")
        .expect("status");
    status[0]
}

#[cfg(feature = "router")]
struct RoutedUdp {
    pair: AcceptorAndRaw,
    backend: tokio::net::UdpSocket,
    conn: PeerConn,
    send: SendStream,
    recv: RecvStream,
}

#[cfg(feature = "router")]
async fn routed_udp_status(cross_org: bool, switched_off: bool) -> (u8, AcceptorAndRaw) {
    let mut routed = open_routed_udp(cross_org, switched_off).await;
    (read_status(&mut routed.recv).await, routed.pair)
}

#[cfg(feature = "router")]
async fn open_routed_udp(cross_org: bool, switched_off: bool) -> RoutedUdp {
    let pair = acceptor_and_raw(NodePlan::new("router")).await;
    let source = NodeId::from_bytes(pair.raw.key());
    let backend = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("UDP backend");
    let port = backend.local_addr().expect("UDP address").port();
    let mut map = Netmap::clone(&pair.acceptor.netmap.borrow());
    map.version += 1;
    map.self_node.routes_in = Some(vec![RouteIn {
        name: "customer-service".into(),
        src: vec![source],
        targets: vec![RouteTarget::parse("127.0.0.1").expect("target")],
        ports: AllowList::canonicalise(vec![tcp(port), udp(port)]),
    }]);
    pair.acceptor
        .layer
        .update_netmap(&map)
        .expect("apply route");

    if cross_org {
        #[cfg(feature = "cross-org")]
        {
            use latchet_core::cross_org::CrossOrgGate;
            use latchet_proto::naming::{CROSS_ORG_CUSTOMER_KEY_FILE, CROSS_ORG_VENDOR_KEY_FILE};

            let dir = std::env::temp_dir()
                .join(format!("latchet-udp-gate-{}", pair.acceptor.id().to_hex()));
            std::fs::create_dir(&dir).expect("gate directory");
            let key = NodeId::from_bytes(pair.raw.key()).to_hex();
            for name in [CROSS_ORG_CUSTOMER_KEY_FILE, CROSS_ORG_VENDOR_KEY_FILE] {
                std::fs::write(dir.join(name), &key).expect("approval key");
            }
            let gate = CrossOrgGate::load(
                &dir,
                pair.acceptor.id(),
                NetworkId::from_bytes([1; 16]),
                NetworkId::parse(NETWORK_ID).expect("vendor network"),
            )
            .expect("load gate");
            std::fs::remove_dir_all(dir).expect("clean up gate directory");
            pair.acceptor.layer.enable_cross_org(gate);
        }
        #[cfg(not(feature = "cross-org"))]
        unreachable!("cross_org test requires the cross-org feature");
    }
    pair.acceptor.layer.set_router(true);
    if switched_off {
        pair.acceptor.layer.set_router(false);
    }
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, recv) = conn.open_bi().await.expect("open routed stream");
    let header = StreamHeader::UdpAssocVia {
        port,
        target: ViaTarget::Ip(Ipv4Addr::LOCALHOST),
    }
    .encode();
    write_header(&mut send, &header).await;
    RoutedUdp {
        pair,
        backend,
        conn,
        send,
        recv,
    }
}

#[cfg(feature = "router")]
#[tokio::test]
async fn targets_that_do_not_answer_keep_no_other_request_waiting() {
    let pair = acceptor_and_raw(NodePlan::new("router")).await;
    let backend = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("backend");
    let port = backend.local_addr().expect("address").port();
    let dead = Ipv4Addr::new(192, 0, 2, 1);
    let mut map = Netmap::clone(&pair.acceptor.netmap.borrow());
    map.version += 1;
    map.self_node.routes_in = Some(vec![RouteIn {
        name: "targets".into(),
        src: vec![NodeId::from_bytes(pair.raw.key())],
        targets: ["127.0.0.1", "192.0.2.1"]
            .map(|target| RouteTarget::parse(target).expect("target"))
            .into(),
        ports: AllowList::canonicalise(vec![tcp(port)]),
    }]);
    pair.acceptor
        .layer
        .update_netmap(&map)
        .expect("apply route");
    pair.acceptor.layer.set_router(true);
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let open = async |target| {
        let (mut send, recv) = conn.open_bi().await.expect("open routed stream");
        let header = StreamHeader::TcpConnectVia {
            port,
            target: ViaTarget::Ip(target),
        };
        write_header(&mut send, &header.encode()).await;
        (send, recv)
    };
    // More than the streams one connection may be opening at a time.
    let mut waiting = Vec::new();
    for _ in 0..200 {
        waiting.push(open(dead).await);
    }
    let (_send, mut recv) = open(Ipv4Addr::LOCALHOST).await;
    // Well before a dead target is given up.
    let status = timeout(Duration::from_secs(3), read_status(&mut recv))
        .await
        .expect("the request waited behind the dead targets");
    assert_eq!(status, StreamStatus::Success.as_byte());
}

#[cfg(feature = "router")]
#[tokio::test]
async fn routed_udp_passes_on_an_ordinary_router() {
    let (status, _) = routed_udp_status(false, false).await;
    assert_eq!(status, StreamStatus::Success.as_byte());
}

#[cfg(feature = "router")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_router_forwards_a_datagram_sent_right_before_the_association_ends() {
    // Which task the end wakes first is up to the scheduler, so one pass
    // proves little.
    for _ in 0..20 {
        let mut routed = open_routed_udp(false, false).await;
        assert_eq!(
            read_status(&mut routed.recv).await,
            StreamStatus::Success.as_byte()
        );
        // The first association of a connection has flow id 0.
        assert_eq!(read_status(&mut routed.recv).await, 0);
        let frame = UdpDatagram::new(0, false, None, b"one-shot")
            .and_then(|frame| frame.encode())
            .expect("frame");
        routed.conn.send_datagram(&frame).expect("send");
        routed
            .send
            .reset(quinn::VarInt::from_u32(0))
            .expect("reset");
        let mut buffer = [0u8; 16];
        let read = timeout(Duration::from_secs(5), routed.backend.recv(&mut buffer))
            .await
            .expect("the datagram was lost")
            .expect("receive");
        assert_eq!(&buffer[..read], b"one-shot");
    }
}

#[cfg(feature = "router")]
#[tokio::test]
async fn a_router_switched_off_refuses_the_next_routed_request() {
    let (status, _) = routed_udp_status(false, true).await;
    assert_eq!(status, StreamStatus::PortNotPublished.as_byte());
}

/// A target whose full accept queue leaves the next connection attempt without
/// an answer.
#[cfg(all(feature = "router", target_os = "linux"))]
async fn silent_target() -> (tokio::net::TcpListener, Vec<tokio::net::TcpStream>) {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("bind");
    let target = socket.listen(1).expect("listen");
    let address = target.local_addr().expect("address");
    let mut waiting = Vec::new();
    while let Ok(stream) = timeout(
        Duration::from_millis(300),
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        waiting.push(stream.expect("fill the accept queue"));
    }
    (target, waiting)
}

/// Opens a route of the router for the raw peer.
#[cfg(feature = "router")]
fn open_route(pair: &AcceptorAndRaw, version: u64, target: &str, port: u16) {
    let (router, raw) = (NodePlan::new("router"), NodePlan::new("raw"));
    let mut map = build_map(version, pair.acceptor.key(), &router, pair.raw.key(), &raw);
    map.self_node.routes_in = Some(vec![RouteIn {
        name: "local".to_owned(),
        src: vec![NodeId::from_bytes(pair.raw.key())],
        targets: vec![RouteTarget::parse(target).expect("target")],
        ports: AllowList::canonicalise(vec![tcp(port)]),
    }]);
    pair.acceptor.layer.update_netmap(&map).expect("route");
    pair.acceptor.layer.set_router(true);
}

/// Nodes drop a session that does not answer within five seconds, and with it
/// every other connection through the router.
#[cfg(all(feature = "router", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_router_answers_for_a_silent_target_before_the_source_gives_up() {
    let (target, _waiting) = silent_target().await;
    let port = target.local_addr().expect("address").port();
    let pair = acceptor_and_raw(NodePlan::new("router")).await;
    open_route(&pair, 2, "127.0.0.0/8", port);

    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open routed stream");
    let header = StreamHeader::TcpConnectVia {
        port,
        target: ViaTarget::Ip(Ipv4Addr::LOCALHOST),
    }
    .encode();
    write_header(&mut send, &header).await;
    let status = timeout(Duration::from_millis(4_700), read_status(&mut recv))
        .await
        .expect("the answer came too late");
    assert_eq!(status, StreamStatus::TargetUnreachable.as_byte());
}

/// A name that only an address range admits is allowed for the address it led
/// to, so the stream ends with that range.
#[cfg(feature = "router")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_target_ends_with_the_range_that_allowed_its_address() {
    let target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("target");
    let port = target.local_addr().expect("address").port();
    let pair = acceptor_and_raw(NodePlan::new("router")).await;
    open_route(&pair, 2, "127.0.0.0/8", port);

    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open routed stream");
    let header = StreamHeader::TcpConnectVia {
        port,
        target: ViaTarget::Host(HostPattern::parse("localhost").expect("name")),
    }
    .encode();
    write_header(&mut send, &header).await;
    assert_eq!(
        read_status(&mut recv).await,
        StreamStatus::Success.as_byte()
    );

    open_route(&pair, 3, "127.0.0.1/32", port);
    send.write_all(b"still open").await.expect("write");
    open_route(&pair, 4, "127.0.0.2/32", port);
    let end = timeout(STEP, recv.read(&mut [0u8; 1]))
        .await
        .expect("the stream outlived its route");
    assert!(end.is_err(), "{end:?}");
}

/// Connecting to a routed target can take seconds. A map that takes the route
/// away in the meantime has to stop the request, although no stream existed yet
/// when the map was enforced.
#[cfg(all(feature = "router", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_removed_while_its_target_connects_opens_nothing() {
    let (target, _waiting) = silent_target().await;
    let address = target.local_addr().expect("address");

    let plan = NodePlan::new("router");
    let pair = acceptor_and_raw(plan.clone()).await;
    let map = |version, open: bool| {
        let mut map = build_map(
            version,
            pair.acceptor.key(),
            &plan,
            pair.raw.key(),
            &NodePlan::new("raw"),
        );
        map.self_node.routes_in = Some(if open {
            vec![RouteIn {
                name: "local".to_owned(),
                src: vec![NodeId::from_bytes(pair.raw.key())],
                targets: vec![RouteTarget::parse("127.0.0.0/8").expect("target")],
                ports: AllowList::canonicalise(vec![tcp(address.port())]),
            }]
        } else {
            Vec::new()
        });
        map
    };
    pair.acceptor
        .layer
        .update_netmap(&map(2, true))
        .expect("open the route");
    pair.acceptor.layer.set_router(true);

    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open routed stream");
    let header = StreamHeader::TcpConnectVia {
        port: address.port(),
        target: ViaTarget::Ip(Ipv4Addr::LOCALHOST),
    }
    .encode();
    write_header(&mut send, &header).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    pair.acceptor
        .layer
        .update_netmap(&map(3, false))
        .expect("remove the route");
    let accepting = tokio::spawn(async move {
        let mut accepted = Vec::new();
        while let Ok((stream, _)) = target.accept().await {
            accepted.push(stream);
        }
    });
    assert_eq!(
        read_status(&mut recv).await,
        StreamStatus::PolicyDenied.as_byte()
    );
    accepting.abort();
}

#[cfg(all(feature = "router", feature = "cross-org"))]
#[tokio::test]
async fn routed_udp_is_denied_and_counted_by_a_cross_org_connector() {
    let (status, pair) = routed_udp_status(true, false).await;
    assert_eq!(status, StreamStatus::PolicyDenied.as_byte());
    let mut events = pair.acceptor.layer.connection_events();
    let event = timeout(STEP, events.recv())
        .await
        .expect("denial event timed out")
        .expect("denial event");
    assert_eq!(event.kind, ConnectionEventKind::Denied);
    assert_eq!(event.proto, Proto::Udp);
    assert_eq!(event.peer, pair.raw.key());
}

async fn read_reset(recv: &mut RecvStream, expected_code: u64) {
    let mut buffer = [0u8; 8];
    let error = timeout(STEP, recv.read_exact(&mut buffer))
        .await
        .expect("read timed out")
        .expect_err("the stream should have been reset");
    let text = error.to_string();
    assert!(text.contains("reset"), "unexpected error: {text}");
    assert!(
        text.contains(&format!("error {expected_code}")),
        "expected reset code {expected_code}, got: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_echo_carries_bytes_both_ways() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8000)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8000)])
            .peer_services(vec![service(Proto::Tcp, 8000)]),
    )
    .await;
    let echo = spawn_echo(pair.a.layer.clone(), 8000);

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8000))
        .await
        .expect("dial timed out")
        .expect("dial");
    assert_eq!(stream.peer(), pair.a.id());
    assert_eq!(stream.port(), 8000);
    stream.write_all(b"hello world").await.expect("write");
    let mut echoed = [0u8; 11];
    timeout(STEP, stream.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&echoed, b"hello world");
    echo.abort();
}

/// The whole per-packet path on the node's own threads, while the test's own
/// multi-threaded runtime only runs the application: a transfer must still
/// work end to end, in both directions, at the same volumes the other echo
/// tests use. This pins the contract that the data plane never touches the
/// caller's runtime configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pair_on_data_planes_transfers_while_the_caller_runtime_stays_outside() {
    let pair = start_pair_on_planes(
        NodePlan::new("server").allow_in(vec![tcp(8000)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8000)])
            .peer_services(vec![service(Proto::Tcp, 8000)]),
    )
    .await;
    let echo = spawn_echo(pair.a.layer.clone(), 8000);

    let stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8000))
        .await
        .expect("dial timed out")
        .expect("dial");
    // One window of payload each way, checked byte for byte.
    let payload = Arc::new(vec![0xA5u8; 512 * 1024]);
    let echoed = {
        let (mut read, mut write) = tokio::io::split(stream);
        let writer = {
            let payload = payload.clone();
            tokio::spawn(async move {
                write.write_all(payload.as_slice()).await.expect("write");
                write.shutdown().await.expect("shutdown");
            })
        };
        let mut read_back = Vec::new();
        timeout(STEP, read.read_to_end(&mut read_back))
            .await
            .expect("echo read timed out")
            .expect("echo read");
        writer.await.expect("writer");
        read_back
    };
    assert_eq!(echoed.len(), payload.len());
    assert!(echoed == payload.as_slice(), "echoed bytes must match");
    echo.abort();
}

/// The default wiring runs the whole packet path on the caller's runtime: no
/// data plane thread is spawned and the layer reports the plain mode, while a
/// transfer still works end to end exactly as it did before the option
/// existed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_pair_runs_without_a_data_plane() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8000)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8000)])
            .peer_services(vec![service(Proto::Tcp, 8000)]),
    )
    .await;
    assert!(!pair.a.layer.on_data_plane());
    assert!(!pair.b.layer.on_data_plane());

    let echo = spawn_echo(pair.a.layer.clone(), 8000);
    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8000))
        .await
        .expect("dial timed out")
        .expect("dial");
    stream.write_all(b"hello world").await.expect("write");
    let mut echoed = [0u8; 11];
    timeout(STEP, stream.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&echoed, b"hello world");
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepted_stream_reports_the_peer_identity() {
    let pair = start_pair(
        NodePlan::new("server")
            .allow_in(vec![tcp(8001)])
            .peer_services(vec![service(Proto::Tcp, 8001)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8001)])
            .peer_services(vec![service(Proto::Tcp, 8001)]),
    )
    .await;
    let mut listener = pair.a.layer.listen_tcp(8001).expect("listen");
    let dial = tokio::spawn({
        let layer = pair.b.layer.clone();
        let peer = pair.a.id();
        async move { layer.dial_tcp(peer, 8001).await }
    });
    let (mut accepted, peer) = timeout(STEP, listener.accept())
        .await
        .expect("accept timed out")
        .expect("accept");
    assert_eq!(peer.key, pair.b.id());
    assert_eq!(peer.name.as_str(), "client");
    let mut stream = timeout(STEP, dial)
        .await
        .expect("dial timed out")
        .expect("dial task")
        .expect("dial");
    accepted.write_all(b"hi").await.expect("write");
    let mut received = [0u8; 2];
    stream.read_exact(&mut received).await.expect("read");
    assert_eq!(&received, b"hi");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_close_is_propagated_and_the_other_direction_keeps_flowing() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8002)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8002)])
            .peer_services(vec![service(Proto::Tcp, 8002)]),
    )
    .await;
    let mut listener = pair.a.layer.listen_tcp(8002).expect("listen");
    let server = tokio::spawn(async move {
        let (mut stream, _peer) = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .await
            .expect("read to end");
        assert_eq!(&received[..], b"ping");
        // The peer half-closed; this direction still carries bytes.
        stream.write_all(b"done").await.expect("write");
        stream.shutdown().await.expect("shutdown");
    });

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8002))
        .await
        .expect("dial timed out")
        .expect("dial");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("half close");
    let mut reply = Vec::new();
    timeout(STEP, stream.read_to_end(&mut reply))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&reply[..], b"done");
    server.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_denied_is_reported_with_status_one() {
    // The peer's allow_in list does not cover the port, so the accepting side
    // refuses before it looks at publication.
    let pair = acceptor_and_raw(NodePlan::new("server")).await;
    let mut events = pair.acceptor.layer.connection_events();
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    write_header(&mut send, &[STREAM_TCP_CONNECT, 0x1f, 0x40]).await;
    assert_eq!(read_status(&mut recv).await, 1);

    let event = timeout(STEP, events.recv())
        .await
        .expect("event timed out")
        .expect("event");
    assert_eq!(event.kind, ConnectionEventKind::Denied);
    assert_eq!(event.proto, Proto::Tcp);
    assert_eq!(event.port, 8000);
    assert_eq!(event.peer, pair.raw.key());
    assert_eq!(pair.acceptor.layer.dropped_events(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unpublished_port_is_reported_with_status_two() {
    let pair = acceptor_and_raw(NodePlan::new("server").allow_in(vec![tcp(9000)])).await;
    let mut events = pair.acceptor.layer.connection_events();
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    write_header(&mut send, &[STREAM_TCP_CONNECT, 0x23, 0x28]).await; // port 9000
    assert_eq!(read_status(&mut recv).await, 2);
    let event = timeout(STEP, events.recv())
        .await
        .expect("event timed out")
        .expect("event");
    assert_eq!(event.kind, ConnectionEventKind::NotPublished);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_l3_is_answered_with_unsupported() {
    let pair = acceptor_and_raw(NodePlan::new("server")).await;
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    write_header(&mut send, &[STREAM_RESERVED_L3]).await;
    assert_eq!(read_status(&mut recv).await, 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_stream_type_is_reset_without_panicking() {
    let pair = acceptor_and_raw(NodePlan::new("server")).await;
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    write_header(&mut send, &[0x7f, 0x00, 0x00]).await;
    read_reset(&mut recv, 1).await;

    // The connection itself is still usable.
    let (mut send, mut recv) = conn.open_bi().await.expect("second stream");
    write_header(&mut send, &[STREAM_TCP_CONNECT, 0x1f, 0x40]).await;
    assert_eq!(read_status(&mut recv).await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_ping_header_is_reset() {
    let pair = acceptor_and_raw(NodePlan::new("server")).await;
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    // A PING carries exactly eight nonce bytes; this one carries nine.
    let mut header = vec![0x02u8];
    header.extend_from_slice(&[0x11u8; 9]);
    write_header(&mut send, &header).await;
    read_reset(&mut recv, 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ping_stream_echoes_the_nonce() {
    let pair = acceptor_and_raw(NodePlan::new("server")).await;
    let conn = pair.raw.connect(pair.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    let nonce = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let mut header = vec![0x02u8];
    header.extend_from_slice(&nonce);
    write_header(&mut send, &header).await;
    let mut echoed = [0u8; 8];
    timeout(STEP, recv.read_exact(&mut echoed))
        .await
        .expect("echo timed out")
        .expect("echo");
    assert_eq!(echoed, nonce);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_ping_round_trips_between_layers() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8003)]),
        NodePlan::new("client").allow_out(vec![tcp(8003)]),
    )
    .await;
    timeout(STEP, pair.b.layer.ping(pair.a.id()))
        .await
        .expect("ping timed out")
        .expect("ping");
    let path = pair
        .b
        .layer
        .path_info(pair.a.id())
        .expect("the layer knows the connection");
    assert!(path.rtt_ms.is_some());
    // Both layers are this build, so the session uses the hybrid group when the
    // CPU supports it and X25519 otherwise.
    let expected = if latchet_core::tls::hybrid_offered() {
        "X25519MLKEM768"
    } else {
        "X25519"
    };
    assert_eq!(path.kx.as_deref(), Some(expected));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hundred_megabyte_transfer_hashes_identically() {
    const TRANSFER: usize = 100 * 1024 * 1024;
    const CHUNK: usize = 64 * 1024;

    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8004)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8004)])
            .peer_services(vec![service(Proto::Tcp, 8004)]),
    )
    .await;
    let mut listener = pair.a.layer.listen_tcp(8004).expect("listen");

    let server = tokio::spawn(async move {
        let (mut stream, _peer) = listener.accept().await.expect("accept");
        let mut block = vec![0u8; CHUNK];
        let mut hasher = digest::Context::new(&digest::SHA256);
        let mut sent = 0usize;
        while sent < TRANSFER {
            let len = CHUNK.min(TRANSFER - sent);
            for (index, byte) in block[..len].iter_mut().enumerate() {
                *byte = ((sent + index) % 251) as u8;
            }
            hasher.update(&block[..len]);
            stream.write_all(&block[..len]).await.expect("write");
            sent += len;
        }
        let hash = hasher.finish();
        stream.write_all(hash.as_ref()).await.expect("write hash");
        stream.shutdown().await.expect("shutdown");
        hash
    });

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8004))
        .await
        .expect("dial timed out")
        .expect("dial");
    let mut hasher = digest::Context::new(&digest::SHA256);
    let mut buffer = vec![0u8; CHUNK];
    let mut received = 0usize;
    while received < TRANSFER {
        // Never read past the payload; the hash follows it on the same stream.
        let want = CHUNK.min(TRANSFER - received);
        let read = timeout(STEP, stream.read(&mut buffer[..want]))
            .await
            .expect("read timed out")
            .expect("read");
        assert_ne!(read, 0, "stream ended after {received} of {TRANSFER} bytes");
        hasher.update(&buffer[..read]);
        received += read;
    }
    let mut sent_hash = [0u8; 32];
    timeout(STEP, stream.read_exact(&mut sent_hash))
        .await
        .expect("hash read timed out")
        .expect("hash read");
    assert_eq!(received, TRANSFER);
    let server_hash = server.await.expect("server task");
    assert_eq!(
        hasher.finish().as_ref(),
        &sent_hash[..],
        "the received stream hashes differently from the sent stream"
    );
    assert_eq!(&sent_hash[..], server_hash.as_ref(), "sender hash mismatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_is_reused_across_dials() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8005)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8005)])
            .peer_services(vec![service(Proto::Tcp, 8005)]),
    )
    .await;
    let echo = spawn_echo(pair.a.layer.clone(), 8005);

    for round in 0..2 {
        let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8005))
            .await
            .expect("dial timed out")
            .expect("dial");
        stream.write_all(b"round").await.expect("write");
        let mut echoed = [0u8; 5];
        timeout(STEP, stream.read_exact(&mut echoed))
            .await
            .expect("read timed out")
            .expect("read");
        assert_eq!(&echoed, b"round", "round {round}");
    }
    // One QUIC connection was opened by the dialling side and one accepted by
    // the listening side, no matter how many streams ran over it.
    assert_eq!(pair.b.layer.stats().opened_connections, 1);
    assert_eq!(pair.a.layer.stats().opened_connections, 1);
    assert_eq!(pair.a.layer.stats().connections, 1);
    assert_eq!(pair.b.layer.stats().connections, 1);
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netmap_change_ends_streams_that_are_no_longer_allowed() {
    let plan_a = NodePlan::new("server").allow_in(vec![tcp(8006)]);
    let plan_b = NodePlan::new("client")
        .allow_out(vec![tcp(8006)])
        .peer_services(vec![service(Proto::Tcp, 8006)]);
    let pair = start_pair(plan_a.clone(), plan_b.clone()).await;

    let mut listener = pair.a.layer.listen_tcp(8006).expect("listen");
    let (report_tx, report_rx) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut stream, _peer) = listener.accept().await.expect("accept");
        let mut buffer = [0u8; 64];
        let outcome = loop {
            match stream.read(&mut buffer).await {
                Ok(0) => break None,
                Ok(_) => continue,
                Err(error) => break Some(error.to_string()),
            }
        };
        let _ = report_tx.send(outcome);
    });

    let mut client = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8006))
        .await
        .expect("dial timed out")
        .expect("dial");
    client.write_all(b"hello").await.expect("write");

    // The policy stops allowing the port while the stream is open.
    let revoked = build_map(
        2,
        pair.a.key(),
        &plan_a.clone().allow_in(Vec::new()),
        pair.b.key(),
        &plan_b,
    );
    pair.a.layer.update_netmap(&revoked).expect("apply map");
    assert_eq!(pair.a.layer.applied_version(), 2);

    let read = timeout(ENFORCEMENT, async {
        let mut buffer = [0u8; 64];
        client.read(&mut buffer).await
    })
    .await
    .expect("the dialling stream was not ended within the budget");
    assert!(read.is_err(), "the revoked stream still carried bytes");
    assert_eq!(client.error_code(), Some(ErrorCode::PolicyDenied));

    let side = timeout(ENFORCEMENT, report_rx)
        .await
        .expect("the accepting side was not ended within the budget")
        .expect("report");
    let message = side.expect("the accepting side must see an error");
    assert!(
        message.contains("policy"),
        "unexpected error on the accepting side: {message}"
    );
    server.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netmap_removing_a_peer_closes_the_connection() {
    let plan_a = NodePlan::new("server").allow_in(vec![tcp(8007)]);
    let plan_b = NodePlan::new("client")
        .allow_out(vec![tcp(8007)])
        .peer_services(vec![service(Proto::Tcp, 8007)]);
    let pair = start_pair(plan_a.clone(), plan_b.clone()).await;
    let echo = spawn_echo(pair.a.layer.clone(), 8007);
    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8007))
        .await
        .expect("dial timed out")
        .expect("dial");
    stream.write_all(b"x").await.expect("write");
    assert_eq!(pair.a.layer.stats().connections, 1);

    let empty = build_empty_map(2, pair.a.key(), &plan_a);
    pair.a.layer.update_netmap(&empty).expect("apply map");
    timeout(ENFORCEMENT, async {
        loop {
            if pair.a.layer.stats().connections == 0 && pair.b.layer.stats().connections == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the connection to the removed peer was not closed in time");
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_channel_updates_are_applied() {
    let plan_a = NodePlan::new("server").allow_in(vec![tcp(8008)]);
    let plan_b = NodePlan::new("client")
        .allow_out(vec![tcp(8008)])
        .peer_services(vec![service(Proto::Tcp, 8008)]);
    let pair = start_pair(plan_a.clone(), plan_b.clone()).await;
    assert_eq!(pair.a.layer.applied_version(), 1);

    // The node runtime feeds maps through the watch channel it handed over.
    pair.a
        .netmap
        .send(Arc::new(build_map(
            2,
            pair.a.key(),
            &plan_a,
            pair.b.key(),
            &plan_b,
        )))
        .expect("send map");
    timeout(ENFORCEMENT, async {
        while pair.a.layer.applied_version() != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the map from the watch channel was not applied");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_association_carries_datagrams_both_ways() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![udp(5000)]),
        NodePlan::new("client")
            .allow_out(vec![udp(5000)])
            .peer_services(vec![service(Proto::Udp, 5000)]),
    )
    .await;
    let mut listener = pair.a.layer.listen_udp(5000).expect("listen udp");
    let server = tokio::spawn(async move {
        let (association, peer) = listener.accept().await.expect("accept");
        assert_eq!(association.flow_id(), 0);
        assert_eq!(peer.name.as_str(), "client");
        let payload = timeout(STEP, association.recv())
            .await
            .expect("datagram timed out")
            .expect("datagram");
        assert_eq!(&payload[..], b"ping");
        association.send(b"pong").expect("send");
        // Keep the association alive until the client is done.
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let association = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), 5000))
        .await
        .expect("associate timed out")
        .expect("associate");
    assert_eq!(association.flow_id(), 0);
    association.send(b"ping").expect("send");
    let reply = timeout(STEP, association.recv())
        .await
        .expect("reply timed out")
        .expect("reply");
    assert_eq!(&reply[..], b"pong");
    server.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_datagram_sent_right_before_a_close_is_delivered() {
    let server = || NodePlan::new("server").allow_in(vec![udp(5002)]);
    let client = || {
        NodePlan::new("client")
            .allow_out(vec![udp(5002)])
            .peer_services(vec![service(Proto::Udp, 5002)])
    };
    // The end of the association and the datagram wake different tasks, and
    // each runtime layout orders them differently.
    for pair in [
        start_pair(server(), client()).await,
        start_pair_on_planes(server(), client()).await,
    ] {
        let mut listener = pair.a.layer.listen_udp(5002).expect("listen udp");
        let (tx, mut received) = tokio::sync::mpsc::unbounded_channel();
        let accepting = tokio::spawn(async move {
            while let Ok((association, _peer)) = listener.accept().await {
                let first = association.recv().await;
                tx.send(first.map(|data| data.len())).expect("report");
            }
        });
        // The larger one needs several QUIC packets.
        for size in [8, 10_000] {
            for round in 0..50 {
                let association = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), 5002))
                    .await
                    .expect("associate timed out")
                    .expect("associate");
                association.send(&vec![7; size]).expect("send");
                drop(association);
                let length = timeout(STEP, received.recv())
                    .await
                    .expect("receive timed out")
                    .expect("server task");
                assert_eq!(length, Some(size), "round {round}");
            }
        }
        accepting.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_association_sends_while_a_receive_is_pending() {
    // Receiving must not hold a mutable borrow that blocks sending on the same
    // association: a datagram client waits for the reply and sends the next
    // request from another task.
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![udp(5001)]),
        NodePlan::new("client")
            .allow_out(vec![udp(5001)])
            .peer_services(vec![service(Proto::Udp, 5001)]),
    )
    .await;
    let mut listener = pair.a.layer.listen_udp(5001).expect("listen udp");
    let server = tokio::spawn(async move {
        let (association, _peer) = listener.accept().await.expect("accept");
        let payload = timeout(STEP, association.recv())
            .await
            .expect("server receive timed out")
            .expect("datagram");
        association.send(&payload).expect("echo");
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let association = Arc::new(
        timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), 5001))
            .await
            .expect("associate timed out")
            .expect("associate"),
    );
    let waiting = association.clone();
    let pending = tokio::spawn(async move { waiting.recv().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    association
        .send(b"ping")
        .expect("send while a receive is pending");
    let reply = timeout(STEP, pending)
        .await
        .expect("the pending receive did not complete")
        .expect("the receive task panicked");
    assert_eq!(reply.as_deref(), Some(&b"ping"[..]));
    server.await.expect("server task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_reports_the_status_byte_of_the_destination() {
    // The dialling side believes the peer publishes the port and its own policy
    // allows the access, but the destination publishes nothing.
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8009)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8009)])
            .peer_services(vec![service(Proto::Tcp, 8009)]),
    )
    .await;
    let error = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8009))
        .await
        .expect("dial timed out")
        .expect_err("the destination does not publish the port");
    assert!(matches!(error, SessionError::NotPublished), "{error:?}");
    assert_eq!(error.code(), ErrorCode::PortNotPublished);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_fails_fast_when_the_local_policy_denies() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8010)]),
        NodePlan::new("client").peer_services(vec![service(Proto::Tcp, 8010)]),
    )
    .await;
    let error = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8010))
        .await
        .expect("dial timed out")
        .expect_err("the local policy denies the access");
    assert!(matches!(error, SessionError::Denied), "{error:?}");
    // No connection was needed, so the peer never saw anything.
    assert_eq!(pair.a.layer.stats().opened_connections, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_and_stale_maps_are_rejected_or_ignored() {
    let plan_a = NodePlan::new("server").allow_in(vec![tcp(8011)]);
    let plan_b = NodePlan::new("client");
    let pair = start_pair(plan_a.clone(), plan_b.clone()).await;

    let mut invalid = build_map(3, pair.a.key(), &plan_a, pair.b.key(), &plan_b);
    invalid.version = 0;
    let error = pair
        .a
        .layer
        .update_netmap(&invalid)
        .expect_err("an invalid map must be rejected");
    assert!(matches!(error, SessionError::Netmap(_)), "{error:?}");
    assert_eq!(error.code(), ErrorCode::NetmapInvalid);

    let stale = build_map(
        1,
        pair.a.key(),
        &plan_a.clone().allow_in(Vec::new()),
        pair.b.key(),
        &plan_b,
    );
    pair.a
        .layer
        .update_netmap(&stale)
        .expect("a stale map is ignored, not an error");
    assert_eq!(pair.a.layer.applied_version(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listening_twice_on_one_port_is_refused() {
    let pair = start_pair(NodePlan::new("server"), NodePlan::new("client")).await;
    let _first = pair.a.layer.listen_tcp(8012).expect("first listen");
    let error = pair
        .a
        .layer
        .listen_tcp(8012)
        .expect_err("a second listener on the same port must be refused");
    assert!(matches!(error, SessionError::PortInUse(8012)), "{error:?}");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_outside_the_network_map_is_refused_at_the_handshake() {
    let pair = acceptor_and_raw_listed(NodePlan::new("server"), false).await;
    let connected = timeout(
        STEP,
        pair.raw.transport.connect(*pair.acceptor.id().as_bytes()),
    )
    .await
    .expect("handshake timed out");
    match connected {
        Err(error) => println!("handshake refused: {error}"),
        Ok(conn) => {
            // TLS 1.3 lets the dialler finish its side before the acceptor has
            // verified the client certificate, so the refusal arrives as a
            // connection close instead of a failed handshake.
            let closed = timeout(STEP, conn.connection().closed())
                .await
                .expect("a peer outside the network map kept the connection open");
            println!("connection refused: {closed}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_dials_share_one_connection() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8013)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8013)])
            .peer_services(vec![service(Proto::Tcp, 8013)]),
    )
    .await;
    let echo = spawn_echo(pair.a.layer.clone(), 8013);

    let dial = || {
        let layer = pair.b.layer.clone();
        let peer = pair.a.id();
        tokio::spawn(async move { layer.dial_tcp(peer, 8013).await })
    };
    let (first, second) = tokio::join!(dial(), dial());
    let mut first = first.expect("first dial task").expect("first dial");
    let mut second = second.expect("second dial task").expect("second dial");
    first.write_all(b"one").await.expect("write");
    second.write_all(b"two").await.expect("write");
    let mut echoed = [0u8; 3];
    first.read_exact(&mut echoed).await.expect("read");
    second.read_exact(&mut echoed).await.expect("read");
    // Both streams ran over the single shared connection.
    assert_eq!(pair.b.layer.stats().opened_connections, 1);
    assert_eq!(pair.a.layer.stats().opened_connections, 1);
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_stream_survives_the_keepalive() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(8014)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(8014)])
            .peer_services(vec![service(Proto::Tcp, 8014)]),
    )
    .await;
    let echo = spawn_echo(pair.a.layer.clone(), 8014);
    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 8014))
        .await
        .expect("dial timed out")
        .expect("dial");
    stream.write_all(b"before").await.expect("write");
    let mut received = [0u8; 6];
    stream.read_exact(&mut received).await.expect("read");
    assert_eq!(&received, b"before");

    // Both sides keep an open stream alive with a session PING every 15 seconds.
    // Sitting through two intervals catches a keepalive that blocks the task
    // accepting the peer's streams: the peers would then deadlock on each
    // other's PING and tear the connection down.
    tokio::time::sleep(Duration::from_secs(32)).await;

    stream
        .write_all(b"after")
        .await
        .expect("write after the keepalive");
    let mut received = [0u8; 5];
    timeout(STEP, stream.read_exact(&mut received))
        .await
        .expect("read timed out")
        .expect("read after the keepalive");
    assert_eq!(&received, b"after");
    assert_eq!(pair.a.layer.stats().connections, 1);
    assert_eq!(pair.b.layer.stats().connections, 1);
    echo.abort();
}

/// Writing a reply, closing the write side and shutting the node down at once
/// must still deliver every byte: the shutdown waits for the peer to
/// acknowledge what is in flight instead of closing the connection under it.
///
/// The size is far larger than the round trip that can complete between the
/// last write returning and the shutdown starting, so the tail is still
/// unacknowledged when the shutdown begins.
#[tokio::test]
async fn shutdown_waits_for_the_peer_to_acknowledge_written_data() {
    let payload: Vec<u8> = (0..(1024 * 1024))
        .map(|index| (index % 251) as u8)
        .collect();
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(9000)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(9000)])
            .peer_services(vec![service(Proto::Tcp, 9000)]),
    )
    .await;

    let mut listener = pair.a.layer.listen_tcp(9000).expect("listen");
    let server = pair.a.layer.clone();
    let reply = payload.clone();
    let served = tokio::spawn(async move {
        let (mut stream, _peer) = listener.accept().await.expect("accept");
        timeout(STEP, stream.write_all(&reply))
            .await
            .expect("write timed out")
            .expect("write");
        // "write the reply, close the write end, exit": no pause between the
        // half close and the shutdown.
        timeout(STEP, stream.shutdown())
            .await
            .expect("half close timed out")
            .expect("half close");
        drop(stream);
        server.shutdown(Duration::from_secs(2)).await;
    });

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9000))
        .await
        .expect("dial timed out")
        .expect("dial");
    let mut received = Vec::new();
    let read = timeout(STEP, stream.read_to_end(&mut received)).await;
    served.await.expect("the server task");
    let read = read.expect("read timed out");
    assert!(
        read.is_ok(),
        "the reply ended before the peer closed it: {read:?}"
    );
    assert_eq!(
        received.len(),
        payload.len(),
        "the shutdown dropped {} of {} bytes",
        payload.len() - received.len(),
        payload.len()
    );
    assert_eq!(received, payload);
}

/// A peer may open a stream while the last data of a node that shuts down is
/// still on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_stream_does_not_cut_off_the_last_data_of_a_shutdown() {
    let setup = acceptor_and_raw(NodePlan::new("server").allow_in(vec![tcp(9001)])).await;
    let mut listener = setup.acceptor.layer.listen_tcp(9001).expect("listen");
    let conn = setup.raw.connect(setup.acceptor.id()).await;
    let (mut send, mut recv) = conn.open_bi().await.expect("open");
    write_header(&mut send, &[STREAM_TCP_CONNECT, 0x23, 0x29]).await;
    assert_eq!(read_status(&mut recv).await, 0);
    let (mut stream, _peer) = listener.accept().await.expect("accept");
    // Nothing reaches the peer from here on, so the last data stays on its way.
    for reader in &setup.raw._readers {
        reader.abort();
    }
    stream.write_all(b"last").await.expect("write");
    stream.shutdown().await.expect("half close");
    let server = setup.acceptor.layer.clone();
    let started = std::time::Instant::now();
    let patience = Duration::from_millis(600);
    let stopping = tokio::spawn(async move { server.shutdown(patience).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (mut send, _late) = conn.open_bi().await.expect("open while stopping");
    write_header(&mut send, &[STREAM_TCP_CONNECT, 0x23, 0x29]).await;
    let report = stopping.await.expect("shutdown");
    assert_eq!(report.unacknowledged_streams, 1);
    assert!(
        started.elapsed() >= patience,
        "gave up after {:?}",
        started.elapsed()
    );
}

/// One request that gets no answer says nothing about a peer that answers the
/// others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_an_answer_does_not_end_the_other_streams() {
    let port = tcp(9002);
    let setup = acceptor_and_raw(NodePlan::new("client").allow_out(vec![port])).await;
    let transport = setup.raw.transport.clone();
    let peer = tokio::spawn(async move {
        let conn = transport.accept().await.expect("accept");
        let (mut send, mut recv) = conn.accept_bi().await.expect("first stream");
        let mut header = [0; 3];
        recv.read_exact(&mut header).await.expect("header");
        send.write_all(&[0]).await.expect("status");
        let _silent = conn.accept_bi().await.expect("second stream");
        let mut byte = [0];
        recv.read_exact(&mut byte)
            .await
            .expect("the first stream was cut");
        send.write_all(&byte).await.expect("echo");
        conn.connection().closed().await;
    });
    let (layer, raw) = (&setup.acceptor.layer, NodeId::from_bytes(setup.raw.key()));
    let mut first = timeout(STEP, layer.dial_tcp(raw, 9002))
        .await
        .expect("dial timed out")
        .expect("dial");
    let second = layer.dial_tcp(raw, 9002).await;
    assert!(matches!(second, Err(SessionError::Timeout)), "{second:?}");
    first.write_all(b"x").await.expect("write");
    let mut echoed = [0];
    timeout(STEP, first.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&echoed, b"x");
    peer.abort();
}

/// A session that no longer answers is replaced even when a new request starts
/// before the last one gave up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_that_overlap_do_not_keep_a_session_without_answers() {
    let port = tcp(9002);
    let setup = acceptor_and_raw(NodePlan::new("client").allow_out(vec![port])).await;
    let transport = setup.raw.transport.clone();
    let peer = tokio::spawn(async move {
        let conn = transport.accept().await.expect("accept");
        let (mut send, mut recv) = conn.accept_bi().await.expect("first stream");
        recv.read_exact(&mut [0; 3]).await.expect("header");
        send.write_all(&[0]).await.expect("status");
        send.finish().expect("finish");
        let silent = tokio::spawn(async move {
            let mut streams = Vec::new();
            while let Ok(stream) = conn.accept_bi().await {
                streams.push(stream);
            }
        });
        let second = transport.accept().await.expect("accept again");
        let mut streams = Vec::new();
        while let Ok((mut send, recv)) = second.accept_bi().await {
            send.write_all(&[0]).await.expect("status");
            streams.push((send, recv));
        }
        silent.abort();
    });
    let (layer, raw) = (&setup.acceptor.layer, NodeId::from_bytes(setup.raw.key()));
    drop(layer.dial_tcp(raw, 9002).await.expect("the first answer"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut dials = tokio::task::JoinSet::new();
    let found = timeout(Duration::from_secs(16), async {
        let mut every = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = every.tick() => {
                    let layer = Arc::clone(layer);
                    dials.spawn(async move { layer.dial_tcp(raw, 9002).await });
                }
                Some(dialled) = dials.join_next() => {
                    if dialled.expect("dial task").is_ok() {
                        break;
                    }
                }
            }
        }
    })
    .await;
    assert!(found.is_ok(), "no request got a new session");
    peer.abort();
}

/// A peer that stops acknowledging packets cannot confirm everything in flight,
/// so the shutdown must give up at its deadline and report the data it could
/// not deliver.
#[tokio::test]
async fn shutdown_reports_undelivered_bytes_when_the_deadline_expires() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(9001)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(9001)])
            .peer_services(vec![service(Proto::Tcp, 9001)]),
    )
    .await;

    let mut listener = pair.a.layer.listen_tcp(9001).expect("listen");
    let server = pair.a.layer.clone();
    let (blackholed_tx, blackholed_rx) = tokio::sync::oneshot::channel();
    let served = tokio::spawn(async move {
        let (mut stream, _peer) = listener.accept().await.expect("accept");
        blackholed_rx.await.expect("blackhole signal");
        // Write into the transport's send buffer while the peer cannot
        // acknowledge any packets, then half-close and shut down.
        let payload = vec![7u8; 256 * 1024];
        timeout(STEP, stream.write_all(&payload))
            .await
            .expect("write timed out")
            .expect("write");
        timeout(STEP, stream.shutdown())
            .await
            .expect("half close timed out")
            .expect("half close");
        let started = std::time::Instant::now();
        let report = server.shutdown(Duration::from_millis(300)).await;
        (report, started.elapsed())
    });

    let stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9001))
        .await
        .expect("dial timed out")
        .expect("dial");
    // Cut the peer's receive path so the transport never sees acknowledgements
    // for the data written next.
    for reader in &pair.b._readers {
        reader.abort();
    }
    let _ = blackholed_tx.send(());
    let (report, elapsed) = served.await.expect("the server task");
    drop(stream);
    assert!(
        report.unacknowledged_streams >= 1,
        "the shutdown did not report the unacknowledged stream: {report:?}"
    );
    assert!(
        report.undelivered_bytes > 0,
        "the shutdown reported no undelivered bytes: {report:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "the shutdown ignored its deadline: {elapsed:?}"
    );
}

/// A peer that leaves the network map may already have sent its reply and its
/// FIN. The application must be able to read the buffered bytes and the end of
/// file before the stream is revoked, which is the ordinary "write the reply,
/// close, exit" shutdown.
#[tokio::test]
async fn a_departed_peer_still_delivers_buffered_data_and_eof() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(9003)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(9003)])
            .peer_services(vec![service(Proto::Tcp, 9003)]),
    )
    .await;
    let pair = Arc::new(pair);

    let mut listener = pair.a.layer.listen_tcp(9003).expect("listen");
    let echo = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9003))
        .await
        .expect("dial timed out")
        .expect("dial");
    let payload: Vec<u8> = (0..(512 * 1024)).map(|index| (index % 251) as u8).collect();
    timeout(STEP, stream.write_all(&payload))
        .await
        .expect("write timed out")
        .expect("write");
    timeout(STEP, stream.shutdown())
        .await
        .expect("half close timed out")
        .expect("half close");

    // Let the echo arrive and be acknowledged without reading it: the bytes are
    // then buffered locally when the map update below removes the peer.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let removed = build_empty_map(2, pair.b.key(), &NodePlan::new("client"));
    pair.b.layer.update_netmap(&removed).expect("map update");

    let mut received = Vec::new();
    let read = timeout(STEP, stream.read_to_end(&mut received))
        .await
        .expect("read timed out");
    assert!(
        read.is_ok(),
        "the reader lost the buffered tail instead of ending at EOF: {read:?}"
    );
    assert_eq!(
        received.len(),
        payload.len(),
        "the stream ended after {} of {} bytes",
        received.len(),
        payload.len()
    );
    assert_eq!(received, payload);
    echo.abort();
}

/// A policy revocation while the peer is still in the map keeps its immediate
/// meaning: the stream fails at once instead of draining.
#[tokio::test]
async fn a_policy_revocation_while_the_peer_is_online_fails_at_once() {
    let plan_a = NodePlan::new("server").allow_in(vec![tcp(9004)]);
    let plan_b = NodePlan::new("client")
        .allow_out(vec![tcp(9004)])
        .peer_services(vec![service(Proto::Tcp, 9004)]);
    let pair = start_pair(plan_a.clone(), plan_b).await;
    let mut listener = pair.a.layer.listen_tcp(9004).expect("listen");
    let echo = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9004))
        .await
        .expect("dial timed out")
        .expect("dial");

    // The peer stays in the map but the client may no longer reach the port, so
    // the policy change is enforced immediately.
    let restricted = NodePlan::new("client")
        .allow_out(Vec::new())
        .peer_services(vec![service(Proto::Tcp, 9004)]);
    let map = build_map(2, pair.b.key(), &restricted, pair.a.key(), &plan_a);
    pair.b.layer.update_netmap(&map).expect("map update");

    let mut buffer = [0u8; 16];
    let read = timeout(STEP, stream.read(&mut buffer)).await.expect("read");
    let error = read.expect_err("the stream must report the policy revocation");
    assert!(
        error.to_string().contains("policy"),
        "unexpected error: {error}"
    );
    echo.abort();
}

/// A destination that withdraws a published port must not cut a stream that is
/// already open: only new dials to that port are refused. This is the second
/// way data was cut in flight (a service closes its listener right after writing
/// the reply, before the peer has read it).
#[tokio::test]
async fn withdrawing_a_port_does_not_cut_an_established_stream() {
    let plan_a = NodePlan::new("server").allow_in(vec![tcp(9005)]);
    let plan_b = NodePlan::new("client")
        .allow_out(vec![tcp(9005)])
        .peer_services(vec![service(Proto::Tcp, 9005)]);
    let pair = start_pair(plan_a.clone(), plan_b).await;

    let mut listener = pair.a.layer.listen_tcp(9005).expect("listen");
    let echo = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9005))
        .await
        .expect("dial timed out")
        .expect("dial");
    let payload: Vec<u8> = (0..(512 * 1024)).map(|index| (index % 251) as u8).collect();
    timeout(STEP, stream.write_all(&payload))
        .await
        .expect("write timed out")
        .expect("write");
    timeout(STEP, stream.shutdown())
        .await
        .expect("half close timed out")
        .expect("half close");

    // The echo arrives and is acknowledged without being read, then the
    // destination withdraws the port from its network map entry.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let withdrawn = NodePlan::new("client")
        .allow_out(vec![tcp(9005)])
        .peer_services(Vec::new());
    let map = build_map(2, pair.b.key(), &withdrawn, pair.a.key(), &plan_a);
    pair.b.layer.update_netmap(&map).expect("map update");

    let mut received = Vec::new();
    let read = timeout(STEP, stream.read_to_end(&mut received))
        .await
        .expect("read timed out");
    assert!(
        read.is_ok(),
        "the reader was cut off when the port was withdrawn: {read:?}"
    );
    assert_eq!(
        received.len(),
        payload.len(),
        "the stream ended after {} of {} bytes",
        received.len(),
        payload.len()
    );
    assert_eq!(received, payload);
    echo.abort();
}

#[tokio::test]
async fn closing_an_idle_connection_drops_it_and_the_next_dial_reopens_cleanly() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(9006)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(9006)])
            .peer_services(vec![service(Proto::Tcp, 9006)]),
    )
    .await;

    let mut listener = pair.a.layer.listen_tcp(9006).expect("listen");
    let echo = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });

    {
        let mut first = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9006))
            .await
            .expect("dial timed out")
            .expect("dial");
        first.write_all(b"ping").await.expect("write");
        first.shutdown().await.expect("half close");
        let mut buf = Vec::new();
        first.read_to_end(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");
        assert_eq!(pair.b.layer.stats().connections, 1);
    }

    // Wait for wait_for_send_ack to finish so active_streams returns to 0.
    timeout(STEP, async {
        let key = pair.a.key();
        while pair.b.layer.has_active_flow(&key) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("active flow did not clear");

    pair.b.layer.set_close_idle(true);
    assert_eq!(pair.b.layer.stats().connections, 0);

    pair.b.layer.set_close_idle(false);
    let mut second = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9006))
        .await
        .expect("redial timed out")
        .expect("redial");
    second.write_all(b"pong").await.expect("write second");
    second.shutdown().await.expect("half close second");
    let mut buf = Vec::new();
    second.read_to_end(&mut buf).await.expect("read second");
    assert_eq!(&buf, b"pong");
    assert_eq!(pair.b.layer.stats().connections, 1);
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_inbound_connection_replaces_stale_accepted_connection() {
    let setup = acceptor_and_raw(NodePlan::new("server").allow_in(vec![tcp(9010)])).await;
    let echo = spawn_echo(setup.acceptor.layer.clone(), 9010);

    let first = setup.raw.connect(setup.acceptor.id()).await;
    timeout(STEP, async {
        while setup.acceptor.layer.stats().connections != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first accepted connection registered");

    let second = setup.raw.connect(setup.acceptor.id()).await;
    let closed = timeout(STEP, first.connection().closed())
        .await
        .expect("stale accepted connection was not closed on replacement");
    assert!(
        matches!(
            closed,
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose { error_code, .. })
                if error_code.into_inner() == u64::from(CLOSE_DUPLICATE_CONNECTION)
        ),
        "expected duplicate connection close on stale session, got {closed}"
    );

    let (mut send, mut recv) = second.open_bi().await.expect("open stream on replacement");
    write_header(&mut send, &[STREAM_TCP_CONNECT, 0x23, 0x32]).await;
    assert_eq!(read_status(&mut recv).await, 0);
    send.write_all(b"reconnected").await.expect("write");
    send.finish().expect("finish");
    let mut echoed = Vec::new();
    recv.read_to_end(64)
        .await
        .map(|bytes| echoed = bytes)
        .expect("read");
    assert_eq!(&echoed, b"reconnected");
    assert_eq!(setup.acceptor.layer.stats().connections, 1);
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_listener_with_queued_stream_outside_tokio_runtime_does_not_panic() {
    let pair = start_pair(
        NodePlan::new("server").allow_in(vec![tcp(9011)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(9011)])
            .peer_services(vec![service(Proto::Tcp, 9011)]),
    )
    .await;

    let listener = pair.a.layer.listen_tcp(9011).expect("listen");
    let client = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 9011))
        .await
        .expect("dial timed out")
        .expect("dial");
    // Give the server side a moment to enqueue the accepted stream without calling accept().
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Dropping both the listener (holding the queued stream) and the client
    // stream on a plain OS thread with no Tokio runtime must never panic.
    let drop_listener = std::thread::spawn(move || drop(listener));
    drop_listener
        .join()
        .expect("dropping TcpListener with queued stream outside Tokio runtime must not panic");
    let drop_client = std::thread::spawn(move || drop(client));
    drop_client
        .join()
        .expect("dropping TcpStream outside Tokio runtime must not panic");
}

#[path = "support/udp_small_bench.rs"]
mod udp_small_bench;
