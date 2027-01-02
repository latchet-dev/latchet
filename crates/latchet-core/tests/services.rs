//! End to end tests of the local service helpers.
//!
//! Two session layers run in one process on real loopback UDP sockets, exactly
//! as in the session layer tests, so exposure, forwarding, the proxy and the
//! whois table are exercised through a real encrypted connection. The control
//! plane is replaced by a small host implementation that answers target
//! resolution from the network map in force and records published ports.

use std::collections::BTreeSet;
#[cfg(feature = "daemon")]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(feature = "daemon")]
use std::path::PathBuf;
#[cfg(feature = "daemon")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
#[cfg(feature = "daemon")]
use latchet_core::local_proxy::{Destination, Endpoint, LocalProxyHost};
use latchet_core::node::Target;
#[cfg(feature = "daemon")]
use latchet_core::services::ExposeOptions;
use latchet_core::services::{parse_endpoint, parse_target, LocalTarget, ServiceHost, Services};
use latchet_core::session::{PeerInfo, SessionLayer};
#[cfg(feature = "daemon")]
use latchet_core::sys::{connect_local_forward, file_mode};
use latchet_core::tls::Identity;
use latchet_core::transport::udp::{Config, PeerKey, PeerSocket, Sender};
use latchet_core::udp::{self, UdpListener};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
use latchet_proto::names::node_ip6;
use latchet_proto::netmap::{Netmap, Network, Peer, RelayTicket, SelfNode, Service};
use latchet_proto::policy::{AllowList, PortSpec, Proto};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// Longest any single network step may take before a test calls it stuck.
const STEP: Duration = Duration::from_secs(30);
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

/// What one node looks like to the map builder.
#[derive(Clone)]
struct NodePlan {
    name: &'static str,
    tags: Vec<Tag>,
    allow_in: Vec<PortSpec>,
    allow_out: Vec<PortSpec>,
    peer_services: Vec<Service>,
}

impl NodePlan {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            tags: Vec::new(),
            allow_in: Vec::new(),
            allow_out: Vec::new(),
            peer_services: Vec::new(),
        }
    }

    #[cfg(feature = "daemon")]
    fn tags(mut self, tags: Vec<Tag>) -> Self {
        self.tags = tags;
        self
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
    _peer_plan: &NodePlan,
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
            tags: plan.tags.clone(),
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
            name: NodeName::parse(_peer_plan.name).expect("peer name"),
            tags: _peer_plan.tags.clone(),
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

/// The path layer's sender: one datagram to one peer's real address.
#[derive(Debug)]
struct UdpSender {
    local: Arc<tokio::net::UdpSocket>,
    destination: SocketAddr,
}

impl Sender for UdpSender {
    fn send(&self, _peer: PeerKey, datagram: &[u8]) {
        let _ = self.local.try_send_to(datagram, self.destination);
    }
}

async fn bind_udp_socket() -> (Arc<tokio::net::UdpSocket>, SocketAddr) {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind udp"),
    );
    let address = socket.local_addr().expect("local address");
    (socket, address)
}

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

struct TestNode {
    identity: Arc<Identity>,
    layer: Arc<SessionLayer>,
    netmap: watch::Sender<Arc<Netmap>>,
    _readers: Vec<JoinHandle<()>>,
}

impl TestNode {
    fn key(&self) -> PeerKey {
        self.identity.node_key()
    }

    fn id(&self) -> NodeId {
        NodeId::from_bytes(self.key())
    }

    fn shutdown(&self) {
        self.layer.close();
        for reader in &self._readers {
            reader.abort();
        }
    }
}

struct Pair {
    a: TestNode,
    b: TestNode,
}

async fn start_pair(plan_a: NodePlan, plan_b: NodePlan) -> Pair {
    let a_identity = Arc::new(Identity::generate().expect("identity a"));
    let b_identity = Arc::new(Identity::generate().expect("identity b"));
    let (a_key, b_key) = (a_identity.node_key(), b_identity.node_key());
    let map_a = build_map(1, a_key, &plan_a, b_key, &plan_b);
    let map_b = build_map(1, b_key, &plan_b, a_key, &plan_a);
    map_a.validate().expect("map a validates");
    map_b.validate().expect("map b validates");

    let (a_udp, a_addr) = bind_udp_socket().await;
    let (b_udp, b_addr) = bind_udp_socket().await;
    let (a_socket, a_reader) = wire(a_udp, a_addr, b_addr, b_key);
    let (b_socket, b_reader) = wire(b_udp, b_addr, a_addr, a_key);

    let (a_tx, a_rx) = watch::channel(Arc::new(map_a));
    let (b_tx, b_rx) = watch::channel(Arc::new(map_b));
    let a_layer = SessionLayer::new(a_identity.clone(), a_socket, a_rx).expect("layer a");
    let b_layer = SessionLayer::new(b_identity.clone(), b_socket, b_rx).expect("layer b");
    Pair {
        a: TestNode {
            identity: a_identity,
            layer: a_layer,
            netmap: a_tx,
            _readers: vec![a_reader],
        },
        b: TestNode {
            identity: b_identity,
            layer: b_layer,
            netmap: b_tx,
            _readers: vec![b_reader],
        },
    }
}

/// The node behind the service helpers, with the control plane's duties faked.
#[derive(Debug)]
struct FakeHost {
    layer: Arc<SessionLayer>,
    #[cfg(feature = "daemon")]
    ip6: Ipv6Addr,
    netmap: watch::Sender<Arc<Netmap>>,
    published: Mutex<BTreeSet<(Proto, u16)>>,
}

impl FakeHost {
    fn new(node: &TestNode) -> Arc<Self> {
        Arc::new(Self {
            layer: node.layer.clone(),
            #[cfg(feature = "daemon")]
            ip6: node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &node.id(),
            ),
            netmap: node.netmap.clone(),
            published: Mutex::new(BTreeSet::new()),
        })
    }

    fn services(self: &Arc<Self>) -> Arc<Services> {
        Arc::new(Services::new(self.clone()))
    }

    fn is_published(&self, proto: Proto, port: u16) -> bool {
        self.published
            .lock()
            .expect("published set")
            .contains(&(proto, port))
    }
}

impl ServiceHost for FakeHost {
    fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject> {
        Ok(self.layer.clone())
    }

    fn resolve(&self, target: &Target) -> Result<NodeId, ErrorObject> {
        let map = self.netmap.borrow().clone();
        target.resolve(&map)
    }

    fn publish(&self, proto: Proto, port: u16) {
        self.published
            .lock()
            .expect("published set")
            .insert((proto, port));
    }

    fn withdraw(&self, proto: Proto, port: u16) {
        self.published
            .lock()
            .expect("published set")
            .remove(&(proto, port));
    }

    #[cfg(feature = "daemon")]
    fn overlay_ip6(&self) -> Option<Ipv6Addr> {
        Some(self.ip6)
    }

    fn report_service_health(&self, _proto: Proto, _port: u16, _available: bool) {}
}

/// Publishes a port and echoes every accepted connection until both directions
/// end.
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

/// True when the accepted connection is the helper's reachability probe.
///
/// The helper connects to its local service once per interval and closes the
/// connection without writing anything; a test local service must not treat
/// that connection as a forwarded one. A probe yields end-of-file immediately,
/// so peeking with a short timeout tells the two apart without consuming data.
async fn is_probe_connection(stream: &mut tokio::net::TcpStream) -> bool {
    let mut buffer = [0u8; 1];
    match tokio::time::timeout(Duration::from_millis(250), stream.peek(&mut buffer)).await {
        Ok(Ok(0)) | Ok(Err(_)) => true,
        // Data is waiting, or the connection is idle: a forwarded connection.
        Ok(Ok(_)) | Err(_) => false,
    }
}

/// A TCP echo server on the loopback interface, for the expose tests.
async fn local_echo() -> (SocketAddr, oneshot::Receiver<SocketAddr>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind local echo");
    let address = listener.local_addr().expect("local address");
    let (sender, receiver) = oneshot::channel();
    tokio::spawn(async move {
        let sender = Arc::new(Mutex::new(Some(sender)));
        loop {
            let Ok((mut stream, peer)) = listener.accept().await else {
                return;
            };
            let sender = sender.clone();
            tokio::spawn(async move {
                if is_probe_connection(&mut stream).await {
                    return;
                }
                if let Some(sender) = sender.lock().expect("sender").take() {
                    let _ = sender.send(peer);
                }
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    (address, receiver)
}

async fn wait_for_whois(services: &Services, addr: SocketAddr) -> PeerInfo {
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        if let Ok(peer) = services.whois(addr, None) {
            return peer;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("whois never learned the local address {addr}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn read_until_blank_line(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await.expect("read reply");
        head.push(byte[0]);
        if head.len() > 2048 {
            panic!("the proxy reply never ended");
        }
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}

fn status_of(head: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(head);
    let line = text.lines().next().unwrap_or_default();
    line.split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0)
}

fn token_from_url(url: &str) -> String {
    let rest = url.strip_prefix("http://").expect("http url");
    let (credentials, _authority) = rest.split_once('@').expect("credentials");
    credentials
        .split_once(':')
        .map(|(user, _password)| user.to_owned())
        .expect("user and password")
}

// ---------------------------------------------------------------- expose

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_resolves_a_name_for_every_connection() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![tcp(80)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(80)])
            .peer_services(vec![service(Proto::Tcp, 80)]),
    )
    .await;
    // Reserve a port, release it, and publish a name that points at it while
    // nothing listens: a published name keeps no address from publish time.
    let reserved = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("reserve a port");
    let port = reserved.local_addr().expect("address").port();
    drop(reserved);
    let target = parse_target(&format!("localhost:{port}"), "The local service address")
        .expect("a name is a valid target");
    assert_eq!(target, LocalTarget::Name("localhost".to_owned(), port));
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let listener = pair.a.layer.listen_tcp(80).expect("listen");
    let _handle = services.expose_tcp(listener, 80, target);

    let service = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("start the service after publishing");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = service.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 5];
                if stream.read_exact(&mut buffer).await.is_ok() {
                    let _ = stream.write_all(&buffer).await;
                }
            });
        }
    });
    for _ in 0..2 {
        let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 80))
            .await
            .expect("dial timed out")
            .expect("dial");
        stream.write_all(b"hello").await.expect("write");
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).await.expect("read the echo");
        assert_eq!(&echoed, b"hello");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expose_forwards_to_a_local_service_and_whois_names_the_peer() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![tcp(80)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(80)])
            .peer_services(vec![service(Proto::Tcp, 80)]),
    )
    .await;
    let (local, seen) = local_echo().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let listener = pair.a.layer.listen_tcp(80).expect("listen");
    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 80))
        .await
        .expect("dial timed out")
        .expect("dial");
    // Transfer a listener with an already accepted stream in its backlog.
    let handle = services.expose_tcp(listener, 80, local);
    stream.write_all(b"hello").await.expect("write");
    let mut echoed = [0u8; 5];
    stream.read_exact(&mut echoed).await.expect("read the echo");
    assert_eq!(&echoed, b"hello");

    let source = timeout(STEP, seen)
        .await
        .expect("the local service never saw the connection")
        .expect("source address");
    let peer = wait_for_whois(&services, source).await;
    assert_eq!(peer.key, pair.b.id());
    assert_eq!(peer.name.as_str(), "client");
    assert_eq!(
        peer.ip6,
        node_ip6(
            &NetworkId::parse(NETWORK_ID).expect("network id"),
            &pair.b.id()
        )
    );
    assert_eq!(handle.port(), 80);
    assert_eq!(handle.local(), LocalTarget::Addr(local));

    let both = services.whois(source, Some(local)).expect("both ends");
    assert_eq!(both.key, pair.b.id());
    // What a dual stack listener sees.
    let IpAddr::V4(plain) = source.ip() else {
        panic!("the local service is reached over IPv4");
    };
    let mapped = SocketAddr::new(plain.to_ipv6_mapped().into(), source.port());
    let both = services.whois(mapped, None).expect("a mapped source");
    assert_eq!(both.key, pair.b.id());
    let other = SocketAddr::new(local.ip(), local.port() ^ 1);
    let error = services
        .whois(source, Some(other))
        .expect_err("another local address");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_local_address_is_reported_as_not_found() {
    let pair = start_pair(NodePlan::new("api"), NodePlan::new("client")).await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let unknown: SocketAddr = "127.0.0.1:9".parse().expect("address");
    let error = services.whois(unknown, None).expect_err("unknown address");
    assert_eq!(error.code, ErrorCode::NotFound);
    assert!(!error.hint.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_an_expose_handle_unpublishes_the_port() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![tcp(81)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(81)])
            .peer_services(vec![service(Proto::Tcp, 81)]),
    )
    .await;
    let (local, _seen) = local_echo().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    host.publish(Proto::Tcp, 81);
    assert!(host.is_published(Proto::Tcp, 81));

    let listener = pair.a.layer.listen_tcp(81).expect("listen");
    let handle = services.expose_tcp(listener, 81, local);
    assert_eq!(handle.port(), 81);
    drop(handle);
    assert!(!host.is_published(Proto::Tcp, 81));
}

#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_an_expose_handle_ends_open_connections_only_when_asked() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![tcp(81)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(81)])
            .peer_services(vec![service(Proto::Tcp, 81)]),
    )
    .await;
    let services = FakeHost::new(&pair.a).services();
    for cut_on_close in [false, true] {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let options = ExposeOptions {
            cut_on_close,
            ..ExposeOptions::default()
        };
        let listener = pair.a.layer.listen_tcp(81).expect("listen");
        let local = backend.local_addr().unwrap();
        let handle = services.expose_tcp_options(listener, 81, local, options);
        let dial = pair.b.layer.dial_tcp(pair.a.id(), 81);
        let mut stream = timeout(STEP, dial).await.unwrap().expect("dial");
        stream.write_all(b"before").await.unwrap();
        // The first connection may be the reachability probe.
        let mut buffer = [0u8; 6];
        let mut machine = loop {
            let (mut machine, _) = timeout(STEP, backend.accept()).await.unwrap().unwrap();
            if machine.read_exact(&mut buffer).await.is_ok() {
                break machine;
            }
        };
        timeout(STEP, handle.closed()).await.unwrap();
        if cut_on_close {
            let end = timeout(STEP, stream.read(&mut buffer)).await.unwrap();
            assert!(end.is_err(), "the peer sees a cut, not a clean end");
            let end = timeout(STEP, machine.read(&mut buffer)).await.unwrap();
            assert!(end.is_err(), "the service sees a cut, not a clean end");
        } else {
            machine.write_all(b"after!").await.unwrap();
            let read = timeout(STEP, stream.read_exact(&mut buffer)).await.unwrap();
            read.unwrap();
            assert_eq!(&buffer, b"after!");
        }
    }
}

/// Reads one PROXY protocol version 2 header from a local connection.
#[cfg(feature = "daemon")]
async fn read_proxy_header(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut fixed = [0u8; 16];
    stream
        .read_exact(&mut fixed)
        .await
        .expect("read the header");
    let length = u16::from_be_bytes([fixed[14], fixed[15]]) as usize;
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .await
        .expect("read the address block");
    let mut header = fixed.to_vec();
    header.extend_from_slice(&body);
    header
}

/// The TLVs of one header as (type, text) pairs.
#[cfg(feature = "daemon")]
fn header_tlvs(header: &[u8]) -> Vec<(u8, String)> {
    let mut tlvs = Vec::new();
    let mut at = 52;
    while at + 3 <= header.len() {
        let kind = header[at];
        let size = u16::from_be_bytes([header[at + 1], header[at + 2]]) as usize;
        let value = String::from_utf8(header[at + 3..at + 3 + size].to_vec()).expect("utf8 value");
        tlvs.push((kind, value));
        at += 3 + size;
    }
    assert_eq!(at, header.len(), "the TLVs end at the header length");
    tlvs
}

#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exposed_service_receives_the_proxy_header_before_the_first_byte() {
    let tags = vec![
        Tag::parse("db").expect("tag"),
        Tag::parse("prod").expect("tag"),
    ];
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![tcp(80)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(80)])
            .peer_services(vec![service(Proto::Tcp, 80)])
            .tags(tags),
    )
    .await;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind the local service");
    let local = listener.local_addr().expect("local address");
    let (header_tx, header_rx) = oneshot::channel();
    tokio::spawn(async move {
        // The helper probes the local service before the first forwarded
        // connection, and the probe connection closes without a byte.
        let mut stream = loop {
            let (mut candidate, _) = listener.accept().await.expect("accept");
            if !is_probe_connection(&mut candidate).await {
                break candidate;
            }
        };
        let header = read_proxy_header(&mut stream).await;
        let _ = header_tx.send(header);
        let mut application = [0u8; 5];
        stream
            .read_exact(&mut application)
            .await
            .expect("read the application bytes after the header");
        stream.write_all(&application).await.expect("echo");
    });

    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let listener = pair.a.layer.listen_tcp(80).expect("listen");
    let handle = services.expose_tcp_options(
        listener,
        80,
        local,
        ExposeOptions {
            proxy_protocol: true,
            ..ExposeOptions::default()
        },
    );
    assert!(handle.options().proxy_protocol);

    let mut stream = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 80))
        .await
        .expect("dial timed out")
        .expect("dial");
    stream.write_all(b"hello").await.expect("write");
    let mut echoed = [0u8; 5];
    stream.read_exact(&mut echoed).await.expect("read the echo");
    assert_eq!(&echoed, b"hello");

    let header = timeout(STEP, header_rx)
        .await
        .expect("the local service never saw the header")
        .expect("header");
    assert_eq!(&header[..12], b"\r\n\r\n\x00\r\nQUIT\n");
    assert_eq!(header[12], 0x21);
    assert_eq!(header[13], 0x21);
    let length = u16::from_be_bytes([header[14], header[15]]) as usize;
    assert_eq!(header.len(), 16 + length);
    let network = NetworkId::parse(NETWORK_ID).expect("network id");
    assert_eq!(&header[16..32], &node_ip6(&network, &pair.b.id()).octets());
    assert_eq!(&header[32..48], &node_ip6(&network, &pair.a.id()).octets());
    assert_eq!(&header[48..50], &[0, 0]);
    assert_eq!(&header[50..52], &80u16.to_be_bytes());
    assert_eq!(
        header_tlvs(&header),
        vec![
            (0xe0, String::from("client")),
            (0xe1, String::from("db")),
            (0xe1, String::from("prod")),
        ]
    );
}

// --------------------------------------------------------------- forward

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_carries_a_local_connection_into_the_network() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(8000)])
            .peer_services(vec![service(Proto::Tcp, 8000)]),
        NodePlan::new("api").allow_in(vec![tcp(8000)]),
    )
    .await;
    let echo = spawn_echo(pair.b.layer.clone(), 8000);
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let handle = services
        .forward_tcp("127.0.0.1:0".parse().expect("address"), pair.b.id(), 8000)
        .await
        .expect("forward");
    let local = handle.local_addr();
    assert_ne!(local.port(), 0);

    let mut client = timeout(STEP, tokio::net::TcpStream::connect(local))
        .await
        .expect("connect timed out")
        .expect("connect");
    client
        .write_all(b"through the network")
        .await
        .expect("write");
    let mut echoed = vec![0u8; "through the network".len()];
    client.read_exact(&mut echoed).await.expect("read the echo");
    assert_eq!(echoed, b"through the network");
    echo.abort();
}

/// An end of file says that everything was sent. A side that broke off did not
/// say that, so the other one gets an error, after what was sent before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_broke_off_does_not_look_finished() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(8003)])
            .peer_services(vec![service(Proto::Tcp, 8003)]),
        NodePlan::new("api").allow_in(vec![tcp(8003)]),
    )
    .await;
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = pair.b.layer.listen_tcp(8003).expect("listen");
    let api = FakeHost::new(&pair.b).services();
    let _published = api.expose_tcp(listener, 8003, backend.local_addr().unwrap());
    let local = FakeHost::new(&pair.a).services();
    let any = "127.0.0.1:0".parse().unwrap();
    let forward = local.forward_tcp(any, pair.b.id(), 8003).await.unwrap();
    let proxy = local.proxy().await.expect("proxy");
    let token = token_from_url(proxy.http_url());

    for through_proxy in [false, true] {
        let connect = async || {
            if !through_proxy {
                return tokio::net::TcpStream::connect(forward.local_addr())
                    .await
                    .unwrap();
            }
            let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
                .await
                .unwrap();
            assert_eq!(socks5_authenticate(&mut client, &token, &token).await, 0);
            assert_eq!(socks5_connect(&mut client, "api", 8003).await, 0);
            client
        };
        // The first connection may be the reachability probe.
        let accept = async || loop {
            let (mut service, _) = timeout(STEP, backend.accept()).await.unwrap().unwrap();
            let mut request = [0u8; 7];
            if service.read_exact(&mut request).await.is_ok() {
                break service;
            }
        };
        for (service_breaks, orderly) in [(true, false), (false, false), (true, true)] {
            let mut client = connect().await;
            client.write_all(b"request").await.unwrap();
            let mut service = accept().await;
            let (mut breaks, mut stays) = if service_breaks {
                (service, client)
            } else {
                service.write_all(b"ready").await.unwrap();
                client.read_exact(&mut [0u8; 5]).await.unwrap();
                (client, service)
            };
            breaks.write_all(b"half").await.unwrap();
            if !orderly {
                if std::env::consts::OS == "windows" {
                    // There a reset takes what was not read yet with it.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                breaks.set_zero_linger().unwrap();
            }
            drop(breaks);
            let mut got = Vec::new();
            let end = timeout(STEP, stays.read_to_end(&mut got)).await.unwrap();
            let case = (through_proxy, service_breaks, orderly);
            assert_eq!(got, b"half", "{case:?}");
            assert_eq!(end.is_ok(), orderly, "{case:?}: {end:?}");
        }
    }
}

/// What one side wrote before it ended arrives: the last words of a client that
/// takes no more of an answer, and an answer that is still on its way to a slow
/// reader when the service breaks off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_was_written_before_the_end_arrives() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(8004)])
            .peer_services(vec![service(Proto::Tcp, 8004)]),
        NodePlan::new("api").allow_in(vec![tcp(8004)]),
    )
    .await;
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = pair.b.layer.listen_tcp(8004).expect("listen");
    let api = FakeHost::new(&pair.b).services();
    let _published = api.expose_tcp(listener, 8004, backend.local_addr().unwrap());
    let connect = async || {
        let dialed = pair.a.layer.dial_tcp(pair.b.id(), 8004).await;
        let mut client = dialed.expect("dial");
        client.write_all(b"request").await.unwrap();
        // The first connection may be the reachability probe.
        loop {
            let (mut service, _) = timeout(STEP, backend.accept()).await.unwrap().unwrap();
            let mut request = [0u8; 7];
            if service.read_exact(&mut request).await.is_ok() {
                break (client, service);
            }
        }
    };

    for _ in 0..5 {
        let (mut client, service) = connect().await;
        let (mut read, mut write) = service.into_split();
        let answer =
            tokio::spawn(async move { while write.write_all(&[7; 4096]).await.is_ok() {} });
        client.read_exact(&mut [0; 65536]).await.unwrap();
        client.write_all(b"last words").await.unwrap();
        drop(client);
        let mut got = [0; 10];
        let read = timeout(STEP, read.read_exact(&mut got)).await.unwrap();
        read.expect("the last words");
        assert_eq!(&got, b"last words");
        answer.abort();
    }

    const SIZE: usize = 5_000_000;
    let (mut client, mut service) = connect().await;
    let answer = tokio::spawn(async move {
        service.write_all(&vec![7; SIZE]).await.unwrap();
        // A reset discards what the system has not passed on to the node yet.
        tokio::time::sleep(Duration::from_secs(1)).await;
        service.set_zero_linger().unwrap();
    });
    let (mut got, mut buffer) = (0, vec![0; 32 * 1024]);
    let end = loop {
        tokio::time::sleep(Duration::from_millis(15)).await;
        match client.read(&mut buffer).await {
            Ok(0) => break Ok(()),
            Ok(count) => got += count,
            Err(error) => break Err(error.kind()),
        }
    };
    assert_eq!(
        (got, end),
        (SIZE, Err(std::io::ErrorKind::ConnectionAborted))
    );
    answer.await.unwrap();
}

#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_that_loses_a_forward_has_its_connections_closed() {
    use latchet_core::lan::{IpNet, Sources};

    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(8002)])
            .peer_services(vec![service(Proto::Tcp, 8002)]),
        NodePlan::new("api").allow_in(vec![tcp(8002)]),
    )
    .await;
    let echo = spawn_echo(pair.b.layer.clone(), 8002);
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let loopback: IpNet = "127.0.0.0/8".parse().expect("range");
    let listen = "127.0.0.1:0".parse().expect("address");
    let sources = Sources::new(listen, vec![loopback]);
    let handle = services
        .forward_tcp_from(listen, pair.b.id(), 8002, Some(sources.clone()))
        .await
        .expect("forward");

    // A removed forward sets no range; a changed one may not hold the source.
    let elsewhere: IpNet = "192.0.2.0/24".parse().expect("range");
    for now in [Vec::new(), vec![elsewhere]] {
        sources.set(vec![loopback]);
        let mut client = timeout(STEP, tokio::net::TcpStream::connect(handle.local_addr()))
            .await
            .expect("connect timed out")
            .expect("connect");
        client.write_all(b"open").await.expect("write");
        let mut echoed = [0u8; 4];
        client.read_exact(&mut echoed).await.expect("read the echo");
        sources.set(now);
        let read = timeout(STEP, client.read(&mut echoed))
            .await
            .expect("the connection stayed open");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    }
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_a_forward_handle_stops_new_connections() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(8001)])
            .peer_services(vec![service(Proto::Tcp, 8001)]),
        NodePlan::new("api").allow_in(vec![tcp(8001)]),
    )
    .await;
    let echo = spawn_echo(pair.b.layer.clone(), 8001);
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let handle = services
        .forward_tcp("127.0.0.1:0".parse().expect("address"), pair.b.id(), 8001)
        .await
        .expect("forward");
    let local = handle.local_addr();
    drop(handle);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if tokio::net::TcpStream::connect(local).await.is_err() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the forward listener kept accepting connections after the handle was dropped"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    echo.abort();
}

/// A fresh path for one test's Unix socket.
#[cfg(feature = "daemon")]
fn scratch_socket_path() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("latchet-unix-{}-{id}.sock", std::process::id()))
}

#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unix_forward_carries_a_local_connection_into_the_network() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(8002)])
            .peer_services(vec![service(Proto::Tcp, 8002)]),
        NodePlan::new("api").allow_in(vec![tcp(8002)]),
    )
    .await;
    let echo = spawn_echo(pair.b.layer.clone(), 8002);
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let path = scratch_socket_path();
    let forward = services.forward_unix(path.clone(), pair.b.id(), 8002).await;
    if file_mode(&std::env::temp_dir())
        .expect("temporary directory permissions")
        .is_none()
    {
        let Err(error) = forward else {
            panic!("Unix stream forwarding should be unsupported here");
        };
        assert_eq!(error.code, ErrorCode::Unsupported);
        echo.abort();
        return;
    }
    let handle = forward.expect("forward");
    assert_eq!(handle.path(), path.as_path());
    assert_eq!(file_mode(&path).expect("socket permissions"), Some(0o600));

    let mut client = timeout(STEP, connect_local_forward(&path))
        .await
        .expect("connect timed out")
        .expect("connect");
    client
        .write_all(b"through the unix socket")
        .await
        .expect("write");
    let mut echoed = vec![0u8; "through the unix socket".len()];
    client.read_exact(&mut echoed).await.expect("read the echo");
    assert_eq!(echoed, b"through the unix socket");

    drop(handle);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while path.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the socket file stayed behind after the handle was dropped"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_to_a_service_the_map_marks_down_fails_before_any_stream() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(9000)])
            .peer_services(vec![Service::with_health(Proto::Tcp, 9000, false)]),
        NodePlan::new("api").allow_in(vec![tcp(9000)]),
    )
    .await;
    let error = pair
        .a
        .layer
        .dial_tcp(pair.b.id(), 9000)
        .await
        .expect_err("the dial is refused from the map alone");
    assert_eq!(error.code(), ErrorCode::ServiceUnavailable);
    let converted: ErrorObject = error.into();
    assert_eq!(converted.code, ErrorCode::ServiceUnavailable);
    assert!(!converted.hint.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_peer_with_stale_service_health_is_not_refused_as_service_unavailable() {
    let pair = start_pair(
        NodePlan::new("local")
            .allow_out(vec![tcp(9000)])
            .peer_services(vec![Service::with_health(Proto::Tcp, 9000, false)]),
        NodePlan::new("api").allow_in(vec![tcp(9000)]),
    )
    .await;

    // While the peer is online, the unhealthy service fast-fails locally.
    let online_error = pair
        .a
        .layer
        .dial_tcp(pair.b.id(), 9000)
        .await
        .expect_err("online unhealthy service is refused immediately");
    assert_eq!(online_error.code(), ErrorCode::ServiceUnavailable);

    // Once the peer disconnects, the server marks it offline without removing
    // its published service list; stale `available == Some(false)` must not turn
    // an unreachable offline peer dial into `ServiceUnavailable`.
    pair.b.shutdown();
    let mut updated = Netmap::clone(&pair.a.netmap.borrow());
    updated.version += 1;
    updated.peers[0].online = false;
    pair.a.layer.update_netmap(&updated).expect("update netmap");
    assert_eq!(pair.a.layer.applied_version(), updated.version);

    if let Ok(result) = timeout(
        Duration::from_millis(250),
        pair.a.layer.dial_tcp(pair.b.id(), 9000),
    )
    .await
    {
        let error = result.expect_err("dial to stopped peer must fail");
        assert_ne!(error.code(), ErrorCode::ServiceUnavailable);
    }
}

// ----------------------------------------------------------------- proxy

/// A pair where a is a network client and b publishes an echo service on port 80.
async fn client_and_server() -> (Pair, JoinHandle<()>) {
    let pair = start_pair(
        NodePlan::new("client")
            .allow_out(vec![tcp(80)])
            .peer_services(vec![service(Proto::Tcp, 80)]),
        NodePlan::new("api").allow_in(vec![tcp(80)]),
    )
    .await;
    let echo = spawn_echo(pair.b.layer.clone(), 80);
    (pair, echo)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_http_connect_requires_the_token_and_then_tunnels() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let proxy = services.proxy().await.expect("proxy");
    let url = proxy.http_url().to_owned();
    let token = token_from_url(&url);
    assert!(url.starts_with(&format!("http://{token}:{token}@127.0.0.1:")));
    assert!(proxy.port() != 0);

    // Without credentials the proxy answers 407 and closes.
    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
        .await
        .expect("connect proxy");
    client
        .write_all(b"CONNECT api:80 HTTP/1.1\r\nHost: api:80\r\n\r\n")
        .await
        .expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert_eq!(status_of(&head), 407, "{}", String::from_utf8_lossy(&head));

    // With the token the tunnel reaches the peer.
    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
        .await
        .expect("connect proxy");
    let credentials = BASE64.encode(format!("{token}:{token}"));
    let request = format!(
        "CONNECT api:80 HTTP/1.1\r\nHost: api:80\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert_eq!(status_of(&head), 200, "{}", String::from_utf8_lossy(&head));
    client.write_all(b"tunnelled").await.expect("write");
    let mut echoed = [0u8; 9];
    timeout(STEP, client.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read the echo");
    assert_eq!(&echoed, b"tunnelled");
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_with_brings_back_the_same_address_and_refuses_a_taken_port() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let first = services.proxy().await.expect("proxy");
    let port = first.port();
    let token = first.token().to_owned();
    assert!(latchet_core::services::is_proxy_token(&token));
    // While the first proxy holds the port, asking for it again is an error
    // that names the port instead of moving to another one.
    let busy = services
        .proxy_with(port, Some(token.clone()))
        .await
        .expect_err("a taken port is refused");
    assert!(busy.hint.contains(&port.to_string()));
    first.close();
    // A restart brings back the same port and token.
    let mut again = None;
    for _ in 0..40 {
        match services.proxy_with(port, Some(token.clone())).await {
            Ok(proxy) => {
                again = Some(proxy);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    let again = again.expect("the saved address comes back");
    assert_eq!(again.port(), port);
    assert_eq!(token_from_url(again.http_url()), token);
    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect proxy");
    assert_eq!(socks5_authenticate(&mut client, &token, &token).await, 0);
    assert_eq!(socks5_connect(&mut client, "api", 80).await, 0);
    // A token the node did not generate is refused before anything binds.
    let bad = services
        .proxy_with(0, Some("not a token".to_owned()))
        .await
        .expect_err("a malformed token");
    assert_eq!(bad.code, ErrorCode::InvalidArgument);
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_rejects_an_oversized_handshake() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let proxy = services.proxy().await.expect("proxy");
    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
        .await
        .expect("connect proxy");
    let mut request = b"CONNECT api:80 HTTP/1.1\r\n".to_vec();
    request.extend(std::iter::repeat_n(b'a', 9000));
    client.write_all(&request).await.expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert_eq!(status_of(&head), 431, "{}", String::from_utf8_lossy(&head));
    echo.abort();
}

/// Does the SOCKS5 greeting and the user name and password exchange, returning
/// the authentication status.
async fn socks5_authenticate(stream: &mut tokio::net::TcpStream, user: &str, password: &str) -> u8 {
    stream.write_all(&[5, 1, 2]).await.expect("greeting");
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 2]);
    let mut auth = vec![1u8, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(password.len() as u8);
    auth.extend_from_slice(password.as_bytes());
    stream.write_all(&auth).await.expect("auth");
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.expect("auth reply");
    assert_eq!(reply[0], 1);
    reply[1]
}

/// Sends a CONNECT request for a domain name and returns the SOCKS5 status.
async fn socks5_connect(stream: &mut tokio::net::TcpStream, host: &str, port: u16) -> u8 {
    let mut request = vec![5u8, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.expect("request");
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[0], 5);
    reply[1]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_socks5_authenticates_and_tunnels() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let proxy = services.proxy().await.expect("proxy");
    let token = token_from_url(proxy.http_url());

    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
        .await
        .expect("connect proxy");
    assert_eq!(socks5_authenticate(&mut client, &token, &token).await, 0);
    assert_eq!(socks5_connect(&mut client, "api", 80).await, 0);
    client.write_all(b"socks").await.expect("write");
    let mut echoed = [0u8; 5];
    timeout(STEP, client.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read the echo");
    assert_eq!(&echoed, b"socks");
    assert_eq!(
        proxy.socks5_url(),
        format!("socks5h://{token}:{token}@127.0.0.1:{}", proxy.port())
    );
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_socks5_rejects_a_wrong_password() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let proxy = services.proxy().await.expect("proxy");
    let token = token_from_url(proxy.http_url());

    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
        .await
        .expect("connect proxy");
    assert_eq!(
        socks5_authenticate(&mut client, &token, "not-the-token").await,
        1
    );
    // The proxy closes instead of accepting a request.
    let mut next = [0u8; 1];
    let read = timeout(STEP, client.read_exact(&mut next))
        .await
        .expect("read timed out");
    assert!(read.is_err(), "the proxy kept the unauthenticated session");
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_socks5_reports_an_unsupported_address_type() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let proxy = services.proxy().await.expect("proxy");
    let token = token_from_url(proxy.http_url());

    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port()))
        .await
        .expect("connect proxy");
    assert_eq!(socks5_authenticate(&mut client, &token, &token).await, 0);
    // IPv6 is not addressable in this protocol version.
    let mut request = vec![5u8, 1, 0, 4];
    request.extend_from_slice(&[0u8; 16]);
    request.extend_from_slice(&80u16.to_be_bytes());
    client.write_all(&request).await.expect("request");
    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[1], 0x08);
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_proxy_handle_hides_its_token_in_debug_output() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let proxy = services.proxy().await.expect("proxy");
    let token = token_from_url(proxy.http_url());
    let text = format!("{proxy:?}");
    assert!(!text.contains(&token), "the debug output leaked the token");
    echo.abort();
}

// ------------------------------------------------------------------- udp

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_listener_and_socket_carry_datagrams_both_ways() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![udp(9000)]),
        NodePlan::new("client")
            .allow_out(vec![udp(9000)])
            .peer_services(vec![service(Proto::Udp, 9000)]),
    )
    .await;
    let host = FakeHost::new(&pair.a);
    let host_dyn: Arc<dyn ServiceHost> = host.clone();
    host.publish(Proto::Udp, 9000);
    let session_listener = pair.a.layer.listen_udp(9000).expect("listen udp");
    let listener: UdpListener = udp::UdpListener::spawn(session_listener, 9000, host_dyn);

    let socket = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), 9000))
        .await
        .expect("associate timed out")
        .expect("associate");
    socket.send(b"ping").expect("send");
    let datagram = timeout(STEP, listener.recv_from())
        .await
        .expect("datagram timed out")
        .expect("datagram");
    assert_eq!(datagram.data, b"ping");
    assert_eq!(datagram.peer.key, pair.b.id());
    assert_eq!(datagram.peer.name.as_str(), "client");

    listener
        .send_to(datagram.peer.key, b"pong")
        .expect("send back");
    let reply = timeout(STEP, socket.recv())
        .await
        .expect("reply timed out")
        .expect("reply");
    assert_eq!(reply, b"pong");
    assert_eq!(listener.port(), 9000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_replies_stay_on_the_association_that_sent_the_datagram() {
    let port = 9006;
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![udp(port)]),
        NodePlan::new("client")
            .allow_out(vec![udp(port)])
            .peer_services(vec![service(Proto::Udp, port)]),
    )
    .await;
    let session_listener = pair.a.layer.listen_udp(port).expect("listen udp");
    let listener = UdpListener::spawn(session_listener, port, FakeHost::new(&pair.a));

    let first = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), port))
        .await
        .expect("first association timed out")
        .expect("first association");
    first.send(b"first").expect("send first datagram");
    let (datagram, first_reply) = timeout(STEP, listener.recv_with_reply())
        .await
        .expect("first datagram timed out")
        .expect("first datagram");
    assert_eq!(datagram.data, b"first");

    let second = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), port))
        .await
        .expect("second association timed out")
        .expect("second association");
    let large: Vec<u8> = (0..latchet_core::udp::MAX_PAYLOAD)
        .map(|index| (index % 251) as u8)
        .collect();
    second.send(&large).expect("send maximum-sized datagram");
    let (datagram, second_reply) = timeout(STEP, listener.recv_with_reply())
        .await
        .expect("second datagram timed out")
        .expect("second datagram");
    assert_eq!(datagram.data, large);
    assert_ne!(first_reply.id(), second_reply.id());

    first_reply.send(b"first reply");
    second_reply.send(&large);
    for (socket, expected) in [
        (&first, b"first reply".as_slice()),
        (&second, large.as_slice()),
    ] {
        let received = timeout(STEP, socket.recv())
            .await
            .expect("reply timed out")
            .expect("reply");
        assert_eq!(received, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_send_drops_an_oversized_payload_without_an_error() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![udp(9001)]),
        NodePlan::new("client")
            .allow_out(vec![udp(9001)])
            .peer_services(vec![service(Proto::Udp, 9001)]),
    )
    .await;
    let host = FakeHost::new(&pair.a);
    let host_dyn: Arc<dyn ServiceHost> = host.clone();
    let session_listener = pair.a.layer.listen_udp(9001).expect("listen udp");
    let listener = udp::UdpListener::spawn(session_listener, 9001, host_dyn);
    let socket = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), 9001))
        .await
        .expect("associate timed out")
        .expect("associate");
    // The protocol drops a too large payload; that is not an error.
    let oversized = vec![0u8; udp::MAX_PAYLOAD + 1];
    socket
        .send(&oversized)
        .expect("an oversized send is not an error");
    let dropped = timeout(Duration::from_millis(300), listener.recv_from()).await;
    assert!(dropped.is_err(), "the oversized datagram was delivered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_send_to_a_peer_without_an_association_is_a_clear_error() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![udp(9002)]),
        NodePlan::new("client")
            .allow_out(vec![udp(9002)])
            .peer_services(vec![service(Proto::Udp, 9002)]),
    )
    .await;
    let host = FakeHost::new(&pair.a);
    let host_dyn: Arc<dyn ServiceHost> = host.clone();
    let session_listener = pair.a.layer.listen_udp(9002).expect("listen udp");
    let listener = udp::UdpListener::spawn(session_listener, 9002, host_dyn);
    let error = listener
        .send_to(pair.b.id(), b"nobody is here")
        .expect_err("no association");
    assert_eq!(error.code, ErrorCode::NotFound);
    assert!(!error.hint.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_a_udp_listener_unpublishes_the_port() {
    let pair = start_pair(NodePlan::new("api"), NodePlan::new("client")).await;
    let host = FakeHost::new(&pair.a);
    host.publish(Proto::Udp, 9003);
    let host_dyn: Arc<dyn ServiceHost> = host.clone();
    let session_listener = pair.a.layer.listen_udp(9003).expect("listen udp");
    let listener = udp::UdpListener::spawn(session_listener, 9003, host_dyn);
    assert!(host.is_published(Proto::Udp, 9003));
    drop(listener);
    assert!(!host.is_published(Proto::Udp, 9003));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_udp_listener_replies_while_a_receive_is_pending() {
    // A reply used to need the same mutable borrow as a waiting receive, which
    // made an asyncio-style datagram server impossible: one task waited for the
    // next datagram and the reply could not run until it returned.
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![udp(9004)]),
        NodePlan::new("client")
            .allow_out(vec![udp(9004)])
            .peer_services(vec![service(Proto::Udp, 9004)]),
    )
    .await;
    let host = FakeHost::new(&pair.a);
    host.publish(Proto::Udp, 9004);
    let host_dyn: Arc<dyn ServiceHost> = host.clone();
    let session_listener = pair.a.layer.listen_udp(9004).expect("listen udp");
    let listener = Arc::new(udp::UdpListener::spawn(session_listener, 9004, host_dyn));

    let waiting = listener.clone();
    let pending = tokio::spawn(async move { waiting.recv_from().await });

    let socket = timeout(STEP, pair.b.layer.associate_udp(pair.a.id(), 9004))
        .await
        .expect("associate timed out")
        .expect("associate");
    socket.send(b"ping").expect("send");
    let deadline = tokio::time::Instant::now() + STEP;
    let mut replied = false;
    while tokio::time::Instant::now() < deadline {
        if listener.send_to(pair.b.id(), b"pong").is_ok() {
            replied = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(replied, "the reply was refused while a receive was pending");

    let datagram = timeout(STEP, pending)
        .await
        .expect("the pending receive did not complete")
        .expect("the receive task panicked")
        .expect("datagram");
    assert_eq!(datagram.data, b"ping");
    let reply = timeout(STEP, socket.recv())
        .await
        .expect("reply timed out")
        .expect("reply");
    assert_eq!(reply, b"pong");
    listener.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_a_udp_listener_wakes_a_pending_receive() {
    let pair = start_pair(NodePlan::new("api"), NodePlan::new("client")).await;
    let host = FakeHost::new(&pair.a);
    host.publish(Proto::Udp, 9005);
    let host_dyn: Arc<dyn ServiceHost> = host.clone();
    let session_listener = pair.a.layer.listen_udp(9005).expect("listen udp");
    let listener = Arc::new(udp::UdpListener::spawn(session_listener, 9005, host_dyn));

    let waiting = listener.clone();
    let pending = tokio::spawn(async move { waiting.recv_from().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    listener.close();
    let error = timeout(STEP, pending)
        .await
        .expect("the pending receive did not wake")
        .expect("the receive task panicked")
        .expect_err("a closed listener must report the cancellation");
    assert_eq!(error.code, ErrorCode::Cancelled);
    // close() stops the listener; dropping the handle is what withdraws the port.
    assert!(host.is_published(Proto::Udp, 9005));
    drop(listener);
    assert!(!host.is_published(Proto::Udp, 9005));
}

// --------------------------------------------------------------- parsing

#[test]
fn targets_accept_addresses_and_names() {
    let what = "The local service address";
    assert_eq!(
        parse_target("127.0.0.1:8000", what).expect("ipv4"),
        LocalTarget::Addr("127.0.0.1:8000".parse().expect("address"))
    );
    assert_eq!(
        parse_target("[::1]:8000", what).expect("ipv6"),
        LocalTarget::Addr("[::1]:8000".parse().expect("address"))
    );
    for (text, host) in [
        ("web.shop.svc:80", "web.shop.svc"),
        (
            " web.shop.svc.cluster.local.:80 ",
            "web.shop.svc.cluster.local.",
        ),
        ("db_1:5432", "db_1"),
    ] {
        match parse_target(text, what).expect(text) {
            LocalTarget::Name(name, _) => assert_eq!(name, host),
            other => panic!("{text} parsed as {other:?}"),
        }
    }
    let label64 = "a".repeat(64);
    let name253 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(name253.len(), 253);
    let name254 = format!("{name253}e");
    for text in [
        "",
        "web.shop.svc",
        "web.shop.svc:",
        "web.shop.svc:0",
        "web.shop.svc:99999",
        ":80",
        "web..shop:80",
        "-:80",
        "we b:80",
        "web/shop:80",
        "999.1.1.1:80",
        "1.2.3:80",
        &format!("{label64}:80"),
        &format!("{name254}:80"),
    ] {
        let error = parse_target(text, what).expect_err(text);
        assert_eq!(error.code, ErrorCode::InvalidArgument, "{text}");
        assert!(!error.hint.is_empty());
    }
    parse_target(&format!("{name253}:80"), what).expect("the longest name");
}

#[test]
fn endpoints_require_a_literal_address() {
    let address = parse_endpoint(" 127.0.0.1:8000 ", "The local service address").expect("address");
    assert_eq!(address, "127.0.0.1:8000".parse().expect("address"));

    for text in [
        "",
        "staging:8000",
        "127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:not-a-port",
    ] {
        let error = parse_endpoint(text, "The local service address").expect_err(text);
        assert_eq!(error.code, ErrorCode::InvalidArgument, "{text}");
        assert!(!error.hint.is_empty());
    }
    // A listen address may ask for a free port.
    let free = parse_endpoint("127.0.0.1:0", "The local listen address").expect("free port");
    assert_eq!(free.port(), 0);
}

/// Only the node `api` is private; everything else is public.
#[cfg(feature = "daemon")]
struct OnlyApi;

#[cfg(feature = "daemon")]
impl LocalProxyHost for OnlyApi {
    fn destination(&self, host: &str) -> Destination {
        if host == "api" {
            Destination::Private
        } else {
            Destination::Public
        }
    }

    fn endpoint(&self, _path: &str, _local: SocketAddr) -> Option<Endpoint> {
        None
    }
}

#[cfg(feature = "daemon")]
async fn start_local_proxy(
    services: &Arc<Services>,
) -> (latchet_core::local_proxy::LocalProxy, u16) {
    let free = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("free port");
    let port = free.local_addr().expect("address").port();
    drop(free);
    let proxy = services
        .local_proxy(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Arc::new(OnlyApi),
        )
        .await
        .expect("local proxy");
    (proxy, port)
}

/// A public destination used to be answered 403 (HTTP) or 0x02 (SOCKS5); now the
/// proxy connects to it directly, for CONNECT, a plain request and SOCKS5 by name.
#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_proxy_connects_public_destinations_directly() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let (_proxy, port) = start_local_proxy(&services).await;
    let (public, _peer) = local_echo().await;

    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect proxy");
    let request = format!(
        "CONNECT 127.0.0.1:{0} HTTP/1.1\r\nHost: 127.0.0.1:{0}\r\n\r\n",
        public.port()
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert_eq!(status_of(&head), 200, "{}", String::from_utf8_lossy(&head));
    client.write_all(b"direct").await.expect("write");
    let mut echoed = [0u8; 6];
    timeout(STEP, client.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read the echo");
    assert_eq!(&echoed, b"direct");

    // A plain request is rewritten to origin-form and sent to that host.
    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect proxy");
    let request = format!(
        "GET http://127.0.0.1:{}/x HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        public.port()
    );
    client.write_all(request.as_bytes()).await.expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert!(
        head.starts_with(b"GET /x HTTP/1.1\r\n"),
        "{}",
        String::from_utf8_lossy(&head)
    );

    // SOCKS5 with a name: the system resolver answers it.
    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect proxy");
    client.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    client.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);
    assert_eq!(
        socks5_connect(&mut client, "localhost", public.port()).await,
        0
    );
    client.write_all(b"socks").await.expect("write");
    let mut echoed = [0u8; 5];
    timeout(STEP, client.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read the echo");
    assert_eq!(&echoed, b"socks");
    echo.abort();
}

#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_proxy_still_sends_private_destinations_through_the_network() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let (_proxy, port) = start_local_proxy(&services).await;

    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect proxy");
    client
        .write_all(b"CONNECT api:80 HTTP/1.1\r\nHost: api:80\r\n\r\n")
        .await
        .expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert_eq!(status_of(&head), 200, "{}", String::from_utf8_lossy(&head));
    client.write_all(b"private").await.expect("write");
    let mut echoed = [0u8; 7];
    timeout(STEP, client.read_exact(&mut echoed))
        .await
        .expect("read timed out")
        .expect("read the echo");
    assert_eq!(&echoed, b"private");
    echo.abort();
}

#[cfg(feature = "daemon")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_proxy_reports_a_public_destination_that_does_not_answer() {
    let (pair, echo) = client_and_server().await;
    let host = FakeHost::new(&pair.a);
    let services = host.services();
    let (_proxy, port) = start_local_proxy(&services).await;
    let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("port");
    let closed_port = closed.local_addr().expect("address").port();
    drop(closed);

    let mut client = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("connect proxy");
    let request = format!("CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n\r\n");
    client.write_all(request.as_bytes()).await.expect("write");
    let head = read_until_blank_line(&mut client).await;
    assert_eq!(status_of(&head), 502, "{}", String::from_utf8_lossy(&head));
    echo.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_backend_fails_the_open_before_the_client_can_write() {
    let pair = start_pair(
        NodePlan::new("api").allow_in(vec![tcp(80)]),
        NodePlan::new("client")
            .allow_out(vec![tcp(80)])
            .peer_services(vec![service(Proto::Tcp, 80)]),
    )
    .await;
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = unused.local_addr().unwrap();
    drop(unused);
    let host = FakeHost::new(&pair.a);
    let _handle = host
        .services()
        .expose_tcp(pair.a.layer.listen_tcp(80).unwrap(), 80, addr);
    let err = timeout(STEP, pair.b.layer.dial_tcp(pair.a.id(), 80))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PeerUnreachable);
}
