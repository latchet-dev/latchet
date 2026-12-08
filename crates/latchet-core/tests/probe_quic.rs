//! End to end probe of the transport foundation.
//!
//! Two QUIC endpoints in one process talk through the virtual socket
//! abstraction with mutual ed25519 authentication. The probe checks what the
//! path layer above it will depend on:
//!
//! * the peer's node key is recovered from the certificate that TLS verified,
//!   on both sides;
//! * a bidirectional stream and a QUIC datagram both work;
//! * every QUIC packet that leaves an endpoint starts with a byte of at least
//!   0x40, so the "first byte >= 0x40 means QUIC" demultiplexing rule holds;
//! * pinning actually rejects a wrong key, in both directions.
//!
//! Two wirings are used. The first hands datagrams directly to the other
//! endpoint's socket, which keeps the probe independent of the operating
//! system. The second runs the same exchange over two real UDP sockets with a
//! reader task per endpoint, which is the shape the path layer has.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use latchet_core::tls::{Identity, OnlyKey, PeerFilter};
use latchet_core::transport::udp::{Config, PeerKey, PeerSocket, Sender};
use latchet_core::transport::{PeerConn, Transport, TransportError};
use latchet_proto::limits::MAX_RELAY_PAYLOAD;

/// Longest any single network step may take before the probe calls it stuck.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Records what actually left the QUIC engine.
#[derive(Debug, Default)]
struct Capture {
    first_bytes: Mutex<Vec<u8>>,
    datagrams: AtomicUsize,
    /// Connections the transport reported open and not yet closed; the path
    /// layer probes a peer only while this is above zero.
    open_connections: AtomicUsize,
}

impl Capture {
    fn record(&self, datagram: &[u8]) {
        let first = datagram.first().copied().unwrap_or(0);
        self.first_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(first);
        self.datagrams.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (Vec<u8>, usize) {
        let bytes = self
            .first_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        (bytes, self.datagrams.load(Ordering::Relaxed))
    }

    fn count(&self) -> usize {
        self.datagrams.load(Ordering::Relaxed)
    }

    /// Every first byte must have the QUIC fixed bit set.
    fn assert_quic_fixed_bit(&self, side: &str) {
        let (bytes, count) = self.snapshot();
        assert!(count > 0, "{side} sent no packets at all");
        let smallest = bytes.iter().copied().min().expect("packets");
        let largest = bytes.iter().copied().max().expect("packets");
        for byte in &bytes {
            assert!(
                *byte >= 0x40,
                "{side} sent a packet whose first byte is {byte:#04x}, below 0x40"
            );
            // Long headers have both top bits set, short headers have the
            // second one; anything else would fail a QUIC header parse.
            let long = *byte & 0xc0 == 0xc0;
            let short = *byte & 0xc0 == 0x40;
            assert!(
                long || short,
                "{side} sent a packet with impossible header bits {byte:#04x}"
            );
        }
        println!("{side}: {count} packets, first byte {smallest:#04x}..={largest:#04x}");
    }
}

/// A sender that hands the datagram straight to the other endpoint's socket.
///
/// `local_key` is who this endpoint is, which is how the receiving socket must
/// label the datagram; `remote_key` is who the QUIC engine believes it is
/// talking to.
#[derive(Debug)]
struct LoopbackSender {
    local_key: PeerKey,
    remote_key: PeerKey,
    capture: Arc<Capture>,
    link: Arc<OnceLock<Arc<PeerSocket>>>,
    wrong_peer: Arc<AtomicUsize>,
    ceiling: Arc<AtomicUsize>,
}

impl Sender for LoopbackSender {
    fn udp_payload_ceiling(&self, _peer: PeerKey) -> Option<usize> {
        match self.ceiling.load(Ordering::Relaxed) {
            0 => None,
            ceiling => Some(ceiling),
        }
    }

    fn send(&self, peer: PeerKey, datagram: &[u8]) {
        if self
            .udp_payload_ceiling(peer)
            .is_some_and(|cap| datagram.len() > cap)
        {
            return;
        }
        self.capture.record(datagram);
        if peer != self.remote_key {
            self.wrong_peer.fetch_add(1, Ordering::Relaxed);
        }
        let link = self.link.get().expect("wire is linked before connecting");
        // A datagram the receiver's queue cannot take is lost, which is exactly
        // what a congested path looks like; QUIC recovers on its own.
        let _ = link.deliver(self.local_key, datagram);
    }

    fn connection_opened(&self, _peer: PeerKey) {
        self.capture
            .open_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    fn connection_closed(&self, _peer: PeerKey) {
        self.capture
            .open_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// A sender that writes to the real UDP socket of the other endpoint.
#[derive(Debug)]
struct UdpSender {
    local: Arc<tokio::net::UdpSocket>,
    destination: SocketAddr,
    capture: Arc<Capture>,
}

impl Sender for UdpSender {
    fn send(&self, _peer: PeerKey, datagram: &[u8]) {
        self.capture.record(datagram);
        // A full kernel send buffer or an unreachable peer drops the datagram
        // here; QUIC treats it as loss.
        let _ = self.local.try_send_to(datagram, self.destination);
    }
}

struct Node {
    identity: Arc<Identity>,
    socket: Arc<PeerSocket>,
    transport: Arc<Transport>,
    capture: Arc<Capture>,
    wrong_peer: Arc<AtomicUsize>,
}

impl Node {
    fn new(
        identity: Arc<Identity>,
        socket: Arc<PeerSocket>,
        allowed: Arc<dyn PeerFilter>,
        capture: Arc<Capture>,
        wrong_peer: Arc<AtomicUsize>,
    ) -> Self {
        let transport =
            Arc::new(Transport::new(identity.clone(), socket.clone(), allowed).expect("transport"));
        Self {
            identity,
            socket,
            transport,
            capture,
            wrong_peer,
        }
    }

    fn key(&self) -> PeerKey {
        self.identity.node_key()
    }
}

/// How to bend a pair of nodes for a negative test.
#[derive(Default)]
struct PairConfig {
    /// Keys the accepting side allows; defaults to the real client key.
    server_allows: Option<Arc<dyn PeerFilter>>,
    /// When set, the path layer labels the client's datagrams with this key
    /// instead of the client's real key, as if a different peer were answering
    /// at the address the client dials.
    client_label: Option<PeerKey>,
    ceiling: Arc<AtomicUsize>,
}

/// Build two nodes wired directly to each other.
///
/// The sockets below only supply a local address; no datagram uses them.
async fn loopback_pair(config: PairConfig) -> (Node, Node) {
    let a_local = bound_local_addr().await;
    let b_local = bound_local_addr().await;

    let a_identity = Arc::new(Identity::generate().expect("identity a"));
    let b_identity = Arc::new(Identity::generate().expect("identity b"));
    let a_key = a_identity.node_key();
    let b_key = b_identity.node_key();

    // Which key the path layer believes it is talking to on each side. They
    // differ from the real keys only in the negative test that pretends another
    // peer is answering.
    let dial_key = config.client_label.unwrap_or(b_key);
    let client_label = config.client_label.unwrap_or(a_key);

    let a_capture = Arc::new(Capture::default());
    let b_capture = Arc::new(Capture::default());
    let a_wrong = Arc::new(AtomicUsize::new(0));
    let b_wrong = Arc::new(AtomicUsize::new(0));

    let a_link: Arc<OnceLock<Arc<PeerSocket>>> = Arc::new(OnceLock::new());
    let b_link: Arc<OnceLock<Arc<PeerSocket>>> = Arc::new(OnceLock::new());

    let a_socket = PeerSocket::new(
        a_local,
        Arc::new(LoopbackSender {
            local_key: client_label,
            remote_key: dial_key,
            capture: a_capture.clone(),
            link: a_link.clone(),
            wrong_peer: a_wrong.clone(),
            ceiling: Arc::clone(&config.ceiling),
        }),
        Config::default(),
    );
    let b_socket = PeerSocket::new(
        b_local,
        Arc::new(LoopbackSender {
            // How the other endpoint knows this one.
            local_key: dial_key,
            remote_key: client_label,
            capture: b_capture.clone(),
            link: b_link.clone(),
            wrong_peer: b_wrong.clone(),
            ceiling: Arc::clone(&config.ceiling),
        }),
        Config::default(),
    );
    a_link.set(b_socket.clone()).expect("link client");
    b_link.set(a_socket.clone()).expect("link server");

    // The path layer registers a peer as soon as it knows the peer's identity
    // and before any datagram for it can arrive.
    a_socket.register_peer(dial_key).expect("register server");
    b_socket
        .register_peer(client_label)
        .expect("register client");

    let server_allows = config
        .server_allows
        .unwrap_or_else(|| Arc::new(OnlyKey::new(a_key)));

    let a = Node::new(
        a_identity,
        a_socket,
        Arc::new(OnlyKey::new(b_key)),
        a_capture,
        a_wrong,
    );
    let b = Node::new(b_identity, b_socket, server_allows, b_capture, b_wrong);
    (a, b)
}

/// Build two nodes talking over real loopback UDP sockets.
async fn udp_pair() -> (Node, Node, Vec<tokio::task::JoinHandle<()>>) {
    let a_udp = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind client"),
    );
    let b_udp = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind server"),
    );
    let a_local = a_udp.local_addr().expect("client address");
    let b_local = b_udp.local_addr().expect("server address");

    let a_identity = Arc::new(Identity::generate().expect("identity a"));
    let b_identity = Arc::new(Identity::generate().expect("identity b"));
    let a_key = a_identity.node_key();
    let b_key = b_identity.node_key();

    let a_capture = Arc::new(Capture::default());
    let b_capture = Arc::new(Capture::default());

    let a_socket = PeerSocket::new(
        a_local,
        Arc::new(UdpSender {
            local: a_udp.clone(),
            destination: b_local,
            capture: a_capture.clone(),
        }),
        Config::default(),
    );
    let b_socket = PeerSocket::new(
        b_local,
        Arc::new(UdpSender {
            local: b_udp.clone(),
            destination: a_local,
            capture: b_capture.clone(),
        }),
        Config::default(),
    );
    a_socket.register_peer(b_key).expect("register server");
    b_socket.register_peer(a_key).expect("register client");

    // The path layer maps a verified source address back to a peer and then
    // hands the payload to the socket. That mapping is the only thing this
    // wiring adds compared with the loopback one.
    let a_sources = Arc::new(Mutex::new(HashMap::from([(b_local, b_key)])));
    let b_sources = Arc::new(Mutex::new(HashMap::from([(a_local, a_key)])));

    let a_reader = spawn_reader(a_udp.clone(), a_socket.clone(), a_sources);
    let b_reader = spawn_reader(b_udp.clone(), b_socket.clone(), b_sources);

    let a = Node::new(
        a_identity,
        a_socket,
        Arc::new(OnlyKey::new(b_key)),
        a_capture,
        Arc::new(AtomicUsize::new(0)),
    );
    let b = Node::new(
        b_identity,
        b_socket,
        Arc::new(OnlyKey::new(a_key)),
        b_capture,
        Arc::new(AtomicUsize::new(0)),
    );
    (a, b, vec![a_reader, b_reader])
}

async fn bound_local_addr() -> SocketAddr {
    tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind")
        .local_addr()
        .expect("address")
}

fn spawn_reader(
    socket: Arc<tokio::net::UdpSocket>,
    peer_socket: Arc<PeerSocket>,
    sources: Arc<Mutex<HashMap<SocketAddr, PeerKey>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_535];
        loop {
            let (len, from) = match socket.recv_from(&mut buffer).await {
                Ok(received) => received,
                Err(_) => return,
            };
            let peer = {
                sources
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&from)
                    .copied()
            };
            if let Some(peer) = peer {
                peer_socket.deliver(peer, &buffer[..len]);
            }
        }
    })
}

async fn try_connect(node: &Node, peer: PeerKey) -> Result<PeerConn, TransportError> {
    tokio::time::timeout(STEP_TIMEOUT, node.transport.connect(peer))
        .await
        .expect("connect timed out")
}

/// Run the traffic both wirings have to carry.
async fn exchange(client: &PeerConn, server: &PeerConn) {
    // Bidirectional stream: the client opens one, writes a stream header and a
    // payload, and the server answers on the same stream.
    let (mut client_send, mut client_recv) = tokio::time::timeout(STEP_TIMEOUT, client.open_bi())
        .await
        .expect("open_bi timed out")
        .expect("open_bi");
    // QUIC does not tell the peer that a stream exists until the first byte
    // arrives, so write before waiting on accept_bi.
    client_send
        .write_all(b"\x02ping-probe")
        .await
        .expect("write");
    let (mut server_send, mut server_recv) = tokio::time::timeout(STEP_TIMEOUT, server.accept_bi())
        .await
        .expect("accept_bi timed out")
        .expect("accept_bi");
    let mut received = [0u8; 11];
    tokio::time::timeout(STEP_TIMEOUT, server_recv.read_exact(&mut received))
        .await
        .expect("read timed out")
        .expect("read");
    assert_eq!(&received, b"\x02ping-probe");

    server_send.write_all(b"pong").await.expect("write back");
    let mut answered = [0u8; 4];
    tokio::time::timeout(STEP_TIMEOUT, client_recv.read_exact(&mut answered))
        .await
        .expect("read back timed out")
        .expect("read back");
    assert_eq!(&answered, b"pong");
    server_send.finish().expect("finish");

    // QUIC DATAGRAM in both directions.
    client.send_datagram(b"client-datagram").expect("datagram");
    let datagram = tokio::time::timeout(STEP_TIMEOUT, server.read_datagram())
        .await
        .expect("datagram timed out")
        .expect("datagram");
    assert_eq!(&datagram[..], b"client-datagram");

    server.send_datagram(b"server-datagram").expect("datagram");
    let datagram = tokio::time::timeout(STEP_TIMEOUT, client.read_datagram())
        .await
        .expect("datagram timed out")
        .expect("datagram");
    assert_eq!(&datagram[..], b"server-datagram");
}

/// Every packet counted so far must be shaped like a QUIC packet.
async fn assert_wire(capture_a: &Capture, capture_b: &Capture) {
    tokio::time::sleep(Duration::from_millis(200)).await;
    capture_a.assert_quic_fixed_bit("client");
    capture_b.assert_quic_fixed_bit("server");
}

#[tokio::test]
async fn mutual_tls_stream_and_datagram_over_the_loopback_wire() {
    let (a, b) = loopback_pair(PairConfig::default()).await;
    let (a_key, b_key) = (a.key(), b.key());

    let accept = tokio::spawn({
        let transport = b.transport.clone();
        async move { try_accept_node(transport).await }
    });

    let client = try_connect(&a, b_key).await.expect("client handshake");
    let server = accept
        .await
        .expect("accept task")
        .expect("server handshake");

    // Both sides learn the other's node key from the certificate, not from the
    // address the datagrams arrived on.
    assert_eq!(client.peer(), b_key);
    assert_eq!(server.peer(), a_key);

    // The virtual address is stable and uniquely identifies the peer inside one
    // socket. Two sockets allocate ports independently, so the two addresses
    // need not differ.
    assert_eq!(a.socket.peer_addr(&b_key), Some(client.remote_addr()));
    assert_eq!(b.socket.peer_addr(&a_key), Some(server.remote_addr()));
    assert_eq!(
        client.remote_addr().ip(),
        std::net::IpAddr::from([127, 0, 0, 1])
    );
    // A second peer on the same socket gets a different address.
    let other = a.socket.register_peer([0x77; 32]).expect("register other");
    assert_ne!(other, client.remote_addr());

    exchange(&client, &server).await;
    assert_wire(&a.capture, &b.capture).await;

    assert_eq!(a.wrong_peer.load(Ordering::Relaxed), 0);
    assert_eq!(b.wrong_peer.load(Ordering::Relaxed), 0);
    assert!(
        a.socket.stats().delivered > 0,
        "client received no datagrams"
    );
    assert!(
        b.socket.stats().delivered > 0,
        "server received no datagrams"
    );
}

#[tokio::test]
async fn live_quic_connection_recovers_when_the_route_ceiling_changes() {
    let config = PairConfig::default();
    let ceiling = Arc::clone(&config.ceiling);
    let (a, b) = loopback_pair(config).await;
    let (client, server) = tokio::join!(try_connect(&a, b.key()), try_accept_node(b.transport));
    let client = client.expect("client handshake");
    let server = server.expect("server handshake");

    async fn wait_for_direct_datagrams(conn: &PeerConn, peer: &PeerConn, phase: &str) {
        let result = tokio::time::timeout(Duration::from_secs(15), async {
            while conn.max_datagram_size().unwrap() <= MAX_RELAY_PAYLOAD {
                conn.send_datagram(b"ping").unwrap();
                assert_eq!(peer.read_datagram().await.unwrap().as_ref(), b"ping");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(
            result.is_ok(),
            "discover the direct MTU {phase}: {:?}",
            conn.connection().stats().path
        );
    }

    wait_for_direct_datagrams(&client, &server, "on the initial path").await;
    let direct = vec![7; MAX_RELAY_PAYLOAD + 1];
    client.send_datagram(&direct).expect("send direct datagram");
    let received = tokio::time::timeout(STEP_TIMEOUT, server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_ref(), direct);

    // Keep the same QUIC connection and silently drop wire packets that the
    // smaller route cannot carry, as the relay sender does at a handoff.
    ceiling.store(MAX_RELAY_PAYLOAD, Ordering::Relaxed);
    assert!(matches!(
        client.send_datagram(&direct),
        Err(TransportError::DatagramTooLargeForPeer(_))
    ));
    let relayed = vec![8; client.max_datagram_size().unwrap()];
    client
        .send_datagram(&relayed)
        .expect("send relayed datagram");
    let received = tokio::time::timeout(STEP_TIMEOUT, server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_ref(), relayed);

    let stream = vec![9; 24 * 1024];
    tokio::time::timeout(STEP_TIMEOUT, async {
        let send = async {
            let (mut tx, _rx) = client.open_bi().await.unwrap();
            tx.write_all(&stream).await.unwrap();
            tx.finish().unwrap();
            tx.stopped().await.unwrap();
        };
        let recv = async {
            let (_tx, mut rx) = server.accept_bi().await.unwrap();
            assert_eq!(rx.read_to_end(stream.len()).await.unwrap(), stream);
        };
        tokio::join!(send, recv);
    })
    .await
    .expect("stream recovers after the path shrinks");

    ceiling.store(0, Ordering::Relaxed);
    wait_for_direct_datagrams(&client, &server, "after upgrading from relay").await;
    client
        .send_datagram(&direct)
        .expect("send direct datagram again");
    let received = tokio::time::timeout(STEP_TIMEOUT, server.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_ref(), direct);
}

/// The path layer is told about a connection from the start of the dial and
/// on accept, and about its end only when the last handle is gone.
#[tokio::test]
async fn the_path_layer_is_told_when_a_dial_starts_and_the_last_connection_closes() {
    let (a, b) = loopback_pair(PairConfig::default()).await;
    let b_key = b.key();
    let open = |node: &Node| node.capture.open_connections.load(Ordering::Relaxed);

    // The server does not accept yet, so the handshake stays in flight.
    let dial = tokio::spawn({
        let transport = a.transport.clone();
        async move { transport.connect(b_key).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(open(&a), 1, "a dial in progress marks the peer");
    assert_eq!(open(&b), 0, "a handshake not yet accepted marks nothing");

    let server = try_accept_node(b.transport.clone())
        .await
        .expect("server handshake");
    let client = tokio::time::timeout(STEP_TIMEOUT, dial)
        .await
        .expect("connect timed out")
        .expect("dial task")
        .expect("client handshake");
    assert_eq!(open(&a), 1, "the dial and its connection count once");
    assert_eq!(open(&b), 1, "an accepted connection marks the peer");

    let client_clone = client.clone();
    drop(client);
    assert_eq!(open(&a), 1, "a remaining handle keeps the connection open");
    drop(client_clone);
    assert_eq!(open(&a), 0, "the last handle closes the connection");
    drop(server);
    assert_eq!(open(&b), 0);
}

/// A dial that fails releases its mark.
#[tokio::test]
async fn a_failed_dial_releases_its_mark() {
    let claimed = [0x5a; 32];
    let (a, b) = loopback_pair(PairConfig {
        client_label: Some(claimed),
        ..PairConfig::default()
    })
    .await;
    let accept = tokio::spawn({
        let transport = b.transport.clone();
        async move { try_accept_node(transport).await }
    });
    assert!(try_connect(&a, claimed).await.is_err());
    let _ = accept.await;
    assert_eq!(a.capture.open_connections.load(Ordering::Relaxed), 0);
    assert_eq!(b.capture.open_connections.load(Ordering::Relaxed), 0);
}

async fn try_accept_node(transport: Arc<Transport>) -> Result<PeerConn, TransportError> {
    tokio::time::timeout(STEP_TIMEOUT, transport.accept())
        .await
        .expect("accept timed out")
}

#[tokio::test]
async fn mutual_tls_stream_and_datagram_over_real_udp() {
    let (a, b, readers) = udp_pair().await;
    let b_key = b.key();

    let accept = tokio::spawn({
        let transport = b.transport.clone();
        async move { try_accept_node(transport).await }
    });

    let client = try_connect(&a, b_key).await.expect("client handshake");
    let server = accept
        .await
        .expect("accept task")
        .expect("server handshake");

    assert_eq!(client.peer(), b_key);
    assert_eq!(server.peer(), a.key());

    exchange(&client, &server).await;
    assert_wire(&a.capture, &b.capture).await;

    assert!(
        a.capture.count() >= 4 && b.capture.count() >= 4,
        "too few packets for a real handshake: {} and {}",
        a.capture.count(),
        b.capture.count()
    );

    for reader in readers {
        reader.abort();
    }
}

#[tokio::test]
async fn a_client_refuses_a_server_with_an_unexpected_key() {
    // The path layer was told this key lives at the address it dials, but the
    // certificate presented there belongs to a different key.
    let claimed = [0x5a; 32];
    let (a, b) = loopback_pair(PairConfig {
        client_label: Some(claimed),
        ..PairConfig::default()
    })
    .await;

    let accept = tokio::spawn({
        let transport = b.transport.clone();
        async move { try_accept_node(transport).await }
    });

    let error = try_connect(&a, claimed)
        .await
        .expect_err("client accepted a server certificate with the wrong key");
    println!("client rejected the server: {error}");
    assert!(
        accept.await.expect("accept task").is_err(),
        "server ended up with a connection the client aborted"
    );
}

#[tokio::test]
async fn a_server_refuses_a_client_with_an_unexpected_key() {
    let (a, b) = loopback_pair(PairConfig {
        server_allows: Some(Arc::new(OnlyKey::new([0x33; 32]))),
        ..PairConfig::default()
    })
    .await;
    let b_key = b.key();

    let accept = tokio::spawn({
        let transport = b.transport.clone();
        async move { try_accept_node(transport).await }
    });

    let client = try_connect(&a, b_key).await;
    let reject = accept.await.expect("accept task");
    match reject {
        Ok(connection) => panic!("server accepted a client it does not allow: {connection:?}"),
        Err(error) => println!("server rejected the client: {error}"),
    }

    // TLS 1.3 mutual authentication lets the client finish its side before the
    // server has verified the client certificate, so connect() may succeed and
    // the rejection arrives as a connection close. Either way the connection
    // must never become usable.
    match client {
        Err(error) => println!("client connection failed immediately: {error}"),
        Ok(connection) => {
            let reason = tokio::time::timeout(STEP_TIMEOUT, connection.connection().closed())
                .await
                .expect("connection stayed open although the server rejected the certificate");
            println!("client connection closed with: {reason}");
            assert!(
                connection.open_bi().await.is_err(),
                "rejected connection still accepted a new stream"
            );
        }
    }
}

/// Server-side `Transport::accept()` decouples receiving an Initial from
/// finishing TLS so one peer stalling mid-handshake never blocks another peer.
#[tokio::test]
async fn stalled_inbound_handshake_does_not_block_honest_peer() {
    #[derive(Debug)]
    struct AllowBoth([PeerKey; 2]);
    impl PeerFilter for AllowBoth {
        fn allows(&self, key: &PeerKey) -> bool {
            self.0.contains(key)
        }
    }

    #[derive(Debug)]
    struct ServerRouter {
        server_key: PeerKey,
        peers: Mutex<HashMap<PeerKey, Arc<PeerSocket>>>,
    }
    impl Sender for ServerRouter {
        fn send(&self, peer: PeerKey, datagram: &[u8]) {
            let target = self
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer)
                .cloned();
            if let Some(target) = target {
                let _ = target.deliver(self.server_key, datagram);
            }
        }
    }

    #[derive(Debug)]
    struct OneShotInitialSender {
        local_key: PeerKey,
        server_sock: Arc<PeerSocket>,
        budget: AtomicUsize,
    }
    impl Sender for OneShotInitialSender {
        fn send(&self, _peer: PeerKey, datagram: &[u8]) {
            let mut cur = self.budget.load(Ordering::Acquire);
            let allow = loop {
                if cur == 0 {
                    break false;
                }
                match self.budget.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break true,
                    Err(next) => cur = next,
                }
            };
            if allow {
                let _ = self.server_sock.deliver(self.local_key, datagram);
            }
        }
    }

    let server_id = Arc::new(Identity::generate().expect("server identity"));
    let stalled_id = Arc::new(Identity::generate().expect("stalled identity"));
    let honest_id = Arc::new(Identity::generate().expect("honest identity"));
    let server_key = server_id.node_key();
    let stalled_key = stalled_id.node_key();
    let honest_key = honest_id.node_key();

    let server_router = Arc::new(ServerRouter {
        server_key,
        peers: Mutex::new(HashMap::new()),
    });
    let server_sock = PeerSocket::new(
        bound_local_addr().await,
        server_router.clone(),
        Config::default(),
    );
    let stalled_sock = PeerSocket::new(
        bound_local_addr().await,
        Arc::new(OneShotInitialSender {
            local_key: stalled_key,
            server_sock: Arc::clone(&server_sock),
            // Let only the very first Initial reach the server so the inbound
            // handshake stays mid-flight without finishing TLS.
            budget: AtomicUsize::new(1),
        }),
        Config::default(),
    );
    let honest_link = Arc::new(OnceLock::new());
    honest_link.set(Arc::clone(&server_sock)).unwrap();
    let honest_sock = PeerSocket::new(
        bound_local_addr().await,
        Arc::new(LoopbackSender {
            local_key: honest_key,
            remote_key: server_key,
            capture: Arc::new(Capture::default()),
            link: honest_link,
            wrong_peer: Arc::new(AtomicUsize::new(0)),
            ceiling: Arc::new(AtomicUsize::new(0)),
        }),
        Config::default(),
    );

    server_router.peers.lock().unwrap().extend([
        (stalled_key, stalled_sock.clone()),
        (honest_key, honest_sock.clone()),
    ]);
    server_sock.register_peer(stalled_key).unwrap();
    server_sock.register_peer(honest_key).unwrap();
    stalled_sock.register_peer(server_key).unwrap();
    honest_sock.register_peer(server_key).unwrap();

    let server = Transport::new(
        server_id,
        server_sock,
        Arc::new(AllowBoth([stalled_key, honest_key])),
    )
    .expect("server transport");
    let stalled = Transport::new(stalled_id, stalled_sock, Arc::new(OnlyKey::new(server_key)))
        .expect("stalled transport");
    let honest = Transport::new(honest_id, honest_sock, Arc::new(OnlyKey::new(server_key)))
        .expect("honest transport");

    let stalled_dial = tokio::spawn(async move { stalled.connect(server_key).await });
    // Let the server accept() pull the stalled Incoming first before the honest peer dials.
    let accept_task = tokio::spawn(async move { server.accept().await });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (client_conn, server_conn) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(honest.connect(server_key), accept_task)
    })
    .await
    .expect("stalled peer head-of-line blocked honest accept past 2s");
    let client_conn = client_conn.expect("honest client connect");
    let server_conn = server_conn
        .expect("accept task")
        .expect("honest server accept");
    assert_eq!(server_conn.peer(), honest_key);
    exchange(&client_conn, &server_conn).await;

    stalled_dial.abort();
}

/// A continuous stream of stalled handshakes from one source cannot fill all
/// 64 server handshake slots; an honest peer still connects promptly.
#[tokio::test]
async fn continuous_stalled_handshakes_from_one_peer_do_not_exhaust_accept_slots() {
    #[derive(Debug)]
    struct AllowBoth([PeerKey; 2]);
    impl PeerFilter for AllowBoth {
        fn allows(&self, key: &PeerKey) -> bool {
            self.0.contains(key)
        }
    }

    #[derive(Debug)]
    struct ServerRouter {
        server_key: PeerKey,
        peers: Mutex<HashMap<PeerKey, Arc<PeerSocket>>>,
    }
    impl Sender for ServerRouter {
        fn send(&self, peer: PeerKey, datagram: &[u8]) {
            let target = self
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&peer)
                .cloned();
            if let Some(target) = target {
                let _ = target.deliver(self.server_key, datagram);
            }
        }
    }

    #[derive(Debug)]
    struct InitialOnlySender {
        local_key: PeerKey,
        server_sock: Arc<PeerSocket>,
        forwarded_initials: AtomicUsize,
    }
    impl Sender for InitialOnlySender {
        fn send(&self, _peer: PeerKey, datagram: &[u8]) {
            // Only forward Initial long-header packets, dropping subsequent TLS turns
            // so every handshake attempt stalls instead of completing.
            if datagram.first().is_some_and(|b| (b & 0xf0) == 0xc0) {
                self.forwarded_initials.fetch_add(1, Ordering::Relaxed);
                let _ = self.server_sock.deliver(self.local_key, datagram);
            }
        }
    }

    let server_id = Arc::new(Identity::generate().expect("server identity"));
    let attacker_id = Arc::new(Identity::generate().expect("attacker identity"));
    let honest_id = Arc::new(Identity::generate().expect("honest identity"));
    let server_key = server_id.node_key();
    let attacker_key = attacker_id.node_key();
    let honest_key = honest_id.node_key();

    let server_router = Arc::new(ServerRouter {
        server_key,
        peers: Mutex::new(HashMap::new()),
    });
    let server_sock = PeerSocket::new(
        bound_local_addr().await,
        server_router.clone(),
        Config::default(),
    );
    let attacker_sender = Arc::new(InitialOnlySender {
        local_key: attacker_key,
        server_sock: Arc::clone(&server_sock),
        forwarded_initials: AtomicUsize::new(0),
    });
    let attacker_sock = PeerSocket::new(
        bound_local_addr().await,
        Arc::clone(&attacker_sender) as Arc<dyn Sender>,
        Config::default(),
    );
    let honest_link = Arc::new(OnceLock::new());
    honest_link.set(Arc::clone(&server_sock)).unwrap();
    let honest_sock = PeerSocket::new(
        bound_local_addr().await,
        Arc::new(LoopbackSender {
            local_key: honest_key,
            remote_key: server_key,
            capture: Arc::new(Capture::default()),
            link: honest_link,
            wrong_peer: Arc::new(AtomicUsize::new(0)),
            ceiling: Arc::new(AtomicUsize::new(0)),
        }),
        Config::default(),
    );

    // Only forward server replies to `honest_key`; dropping replies to `attacker_key`
    // guarantees every attacker handshake stays stalled in Initial rather than completing TLS.
    server_router
        .peers
        .lock()
        .unwrap()
        .insert(honest_key, honest_sock.clone());
    server_sock.register_peer(attacker_key).unwrap();
    server_sock.register_peer(honest_key).unwrap();
    attacker_sock.register_peer(server_key).unwrap();
    honest_sock.register_peer(server_key).unwrap();
    let _stalled_keepalive = Arc::clone(&attacker_sock);

    let server = Arc::new(
        Transport::new(
            server_id,
            server_sock,
            Arc::new(AllowBoth([attacker_key, honest_key])),
        )
        .expect("server transport"),
    );
    let attacker = Arc::new(
        Transport::new(
            attacker_id,
            attacker_sock,
            Arc::new(OnlyKey::new(server_key)),
        )
        .expect("attacker transport"),
    );
    let honest = Arc::new(
        Transport::new(honest_id, honest_sock, Arc::new(OnlyKey::new(server_key)))
            .expect("honest transport"),
    );

    let accept_task = tokio::spawn({
        let server = Arc::clone(&server);
        async move { server.accept().await }
    });

    // Launch >64 stalled dials continuously from one source (exceeding the total 64-slot pool).
    let mut attacker_tasks = Vec::new();
    for _ in 0..80 {
        let attacker = Arc::clone(&attacker);
        attacker_tasks.push(tokio::spawn(
            async move { attacker.connect(server_key).await },
        ));
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        attacker_sender.forwarded_initials.load(Ordering::Relaxed) >= 80,
        "expected >= 80 stalled Initials sent toward server"
    );

    let (client_conn, server_conn) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(honest.connect(server_key), accept_task)
    })
    .await
    .expect("continuous stalled handshake flood exhausted accept slots");
    let client_conn = client_conn.expect("honest client connect");
    let server_conn = server_conn
        .expect("accept task")
        .expect("honest server accept");
    assert_eq!(server_conn.peer(), honest_key);
    exchange(&client_conn, &server_conn).await;

    for task in attacker_tasks {
        task.abort();
    }
}
