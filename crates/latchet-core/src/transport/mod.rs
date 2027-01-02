//! QUIC sessions on top of the path layer.
//!
//! The path layer owns the network; this module owns the QUIC engine. The two
//! meet at `PeerSocket` (see the `udp` module), which gives QUIC one stable
//! virtual address per peer while the path layer decides which real path a
//! datagram leaves on.
//!
//! Configuration here is deliberately small and matches the protocol baseline:
//! TLS 1.3 only with mutual ed25519 certificate pinning, the ALPN from
//! `latchet_proto::naming`, QUIC bit greasing off so that every QUIC packet
//! starts with a byte of at least 0x40, an initial MTU of 1200 with path MTU
//! discovery capped at 1400 on direct paths, and QUIC DATAGRAM support enabled.
//!
//! `Transport` is the shape the rest of the node runtime depends on: the
//! session layer above it only ever sees `PeerConn` and never the path layer,
//! so the path layer can change without touching stream handling.

pub(crate) mod bbr;
pub mod udp;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::{AbortHandle, JoinSet};
use tracing::{debug, warn};

pub use udp::{Config as SocketConfig, Delivered, PeerHold, PeerKey, PeerSocket, Sender};

use crate::tls::{self, Identity, PeerFilter, TlsError};

/// QUIC acknowledgement frequency parameters requested from peers that support
/// `draft-ietf-quic-ack-frequency`.
const ACK_ELICITING_THRESHOLD: u32 = 4;
const ACK_MAX_DELAY: Duration = Duration::from_millis(2);
const ACK_REORDERING_THRESHOLD: u32 = 2;

/// Initial and minimum QUIC UDP payload size, including loss probes after a handoff.
pub const MIN_QUIC_UDP_PAYLOAD: u16 = 1200;
/// Ceiling for QUIC payload size on direct paths. Ethernet would allow 1452
/// (1500 less IPv6 and UDP headers), but QUIC discovery never notices when a
/// share of full-size packets is later dropped, and goodput then collapses;
/// 1400 leaves room for tunnels, PPPoE and similar encapsulation.
const MAX_MTU: u16 = 1400;
/// Short header with the largest CID and packet number, AEAD tag, and a
/// DATAGRAM type and length (two bytes for a payload at these MTUs).
const DATAGRAM_WIRE_OVERHEAD: usize = 1 + 20 + 4 + 16 + 1 + 2;
/// Close an idle connection after five minutes without traffic.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Close an inbound QUIC handshake that fails to finish within this window so
/// a stalled peer cannot hold one of the bounded accept slots for the full
/// idle timeout.
const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum concurrent inbound QUIC handshakes accepted across all sources.
const MAX_INFLIGHT_HANDSHAKES: usize = 64;
/// Datagram receive buffer per connection: what arrives while the task that
/// reads it waits for its turn.
const DATAGRAM_RECV_BUFFER: usize = DATAGRAM_SEND_BUFFER;
/// Datagram send buffer per connection. Eight senders of HTTP/3 that burst at
/// the same moment fill more than half of it; the session layer uses all of it
/// only where the path empties it soon.
pub(crate) const DATAGRAM_SEND_BUFFER: usize = if cfg!(feature = "packet-extension") {
    128 * 1024
} else {
    1024 * 1024
};
/// Largest datagram the session layer may send, matching the socket limit.
const MAX_DATAGRAM: usize = 2048;
/// Receive window one stream may advertise. A large window keeps a single
/// stream fast on a high-latency path; the kernel only backs it with memory
/// that the peer has actually sent.
///
/// It is also how far the peer may send past the first byte this side is
/// still missing, so on a lossy path the data held for one stream is split by
/// up to one gap per lost packet. The patched quinn-proto allows one such
/// piece per KiB held (at least 1024, at most 8192), which covers every other
/// packet lost across this window; the release closed the connection past
/// 1024 pieces.
///
/// This is what a new stream starts with. The patched quinn-proto widens it, as
/// the stream is read, to half of what the unread data of the other streams
/// leaves of the connection's window. A message of 256 KiB fits in the start
/// with what goes before it.
const STREAM_RECEIVE_WINDOW: u64 = 320 * 1024;
/// Connection-level receive window, shared by all streams of one connection.
const CONNECTION_RECEIVE_WINDOW: u64 = 16 * 1024 * 1024;
/// The memory-first windows. A transfer's peak memory is the data the windows
/// let into flight: what the peer may send before this node reads it, and what
/// this node has written but the peer has not acknowledged. The half of it that
/// one stream gets still carries about 300 Mbit/s at a 50 ms round trip, more
/// than a phone link usually gives one stream; halving it again saved little
/// more memory in the lab and would halve that rate.
const MEMORY_FIRST_CONNECTION_WINDOW: u64 = 4 * 1024 * 1024;
/// Memory-first bound on written but unacknowledged bytes per connection.
const MEMORY_FIRST_SEND_WINDOW: u64 = 4 * 1024 * 1024;

/// Both windows of a connection that carries no stream.
///
/// A few round trips of slow start fit in it, and the wider window that comes
/// with the first stream is announced before those are over.
const UNUSED_CONNECTION_WINDOW: u64 = 32 * 1024;
/// The receive windows that the connections of one node in use share. What a
/// peer has sent and nobody has read is held in memory, and a network can have
/// thousands of peers.
///
/// What was announced to a peer cannot be taken back, so a connection keeps what
/// it got, later ones get less, and each doubling of their number adds half of
/// this again, until the shares reach [`SMALLEST_SHARED_WINDOW`]. From there on
/// each connection adds that much.
const NODE_WINDOW_BUDGET: u64 = if crate::sys::MEMORY_FIRST {
    16 * 1024 * 1024
} else {
    64 * 1024 * 1024
};
/// The smallest share of a connection in use. More than a stream starts with, so
/// that one which is not read leaves room for the others.
const SMALLEST_SHARED_WINDOW: u64 = 384 * 1024;
/// The default send window of quinn.
pub(crate) const CONNECTION_SEND_WINDOW: u64 = 10_000_000;

/// The window of each connection that sends while a node has this many of them,
/// and the receive window of the last of this many. It moves in powers of two, so
/// that it seldom changes. It is halved for each earlier connection of the same
/// peer whose streams still hold data.
pub(crate) fn shared_window(connections: usize, held: usize) -> u64 {
    let largest = if crate::sys::MEMORY_FIRST {
        MEMORY_FIRST_CONNECTION_WINDOW
    } else {
        CONNECTION_RECEIVE_WINDOW
    };
    let sharers = (connections.max(1) as u64).next_power_of_two();
    let window = (NODE_WINDOW_BUDGET / sharers)
        .min(largest)
        .max(SMALLEST_SHARED_WINDOW);
    // The smallest share is halved with the rest, which keeps a peer that still
    // holds data of earlier connections at twice as much in all.
    (window >> held.min(63)).max(UNUSED_CONNECTION_WINDOW)
}

/// Where a wildcard bind lands when the socket can carry both families.
///
/// A wildcard IPv4 listen address means every address this host has. Binding
/// the IPv6 wildcard with the v6-only option cleared gives exactly that on a
/// dual-stack host, while an explicit address is bound as asked.
fn dual_stack_address(address: SocketAddr) -> Option<SocketAddr> {
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Some(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            address.port(),
        )),
        IpAddr::V6(_) => Some(address),
        _ => None,
    }
}

/// Binds a UDP socket that carries both address families when it can.
///
/// The fallback is the plain bind, so a host without IPv6 keeps working.
pub async fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    if let Some(address) = dual_stack_address(address) {
        if let Ok(socket) = dual_stack_udp(address, false) {
            return UdpSocket::from_std(socket);
        }
    }
    UdpSocket::bind(address).await
}

/// Binds up to `count` UDP sockets that all answer on the same address and port.
///
/// The sockets form a `SO_REUSEPORT` group: the kernel hashes the four tuple of
/// an incoming datagram and hands it to exactly one socket of the group, so the
/// datagrams of one peer always arrive on the same socket. A caller that runs
/// one task per socket therefore gets a stable assignment of peers to tasks
/// without a shared table on the receive path.
///
/// A platform or kernel without `SO_REUSEPORT` gets a single socket, which is
/// exactly the behaviour of `bind_udp`, so the caller does not need to know.
pub async fn bind_udp_group(address: SocketAddr, count: usize) -> io::Result<Vec<UdpSocket>> {
    if count > 1 {
        if let Some(group) = udp_group(address, count) {
            let mut sockets = Vec::with_capacity(group.len());
            for socket in group {
                sockets.push(UdpSocket::from_std(socket)?);
            }
            return Ok(sockets);
        }
    }
    Ok(vec![bind_udp(address).await?])
}

/// Creates the sockets of a reuse port group, or `None` when the host cannot.
///
/// A failure here is not fatal: the caller falls back to one socket, which is
/// the behaviour every platform had before. The partially bound group is
/// dropped on error, so the port is free again for the single socket.
fn udp_group(address: SocketAddr, count: usize) -> Option<Vec<std::net::UdpSocket>> {
    let dual = dual_stack_address(address);
    // Prefer the dual-stack group, fall back to an IPv4 group on a host
    // without IPv6, and to a single socket when reuse port groups do not work
    // at all. A partially bound group is dropped, which frees the port again.
    if let Some(group) = udp_group_for(dual, address, count) {
        return Some(group);
    }
    if address.is_ipv4() {
        if let Some(group) = udp_group_for(None, address, count) {
            return Some(group);
        }
    }
    None
}

/// Binds the sockets of one group, dual-stack when `dual` is set.
fn udp_group_for(
    dual: Option<SocketAddr>,
    plain: SocketAddr,
    count: usize,
) -> Option<Vec<std::net::UdpSocket>> {
    let mut sockets = Vec::with_capacity(count);
    let mut address = dual.unwrap_or(plain);
    for _ in 0..count {
        let socket = match dual {
            Some(_) => dual_stack_udp(address, true).ok()?,
            None => plain_udp(address, true).ok()?,
        };
        // A port of zero is chosen by the kernel for the first socket; every
        // later socket of the group must join that exact port, or the group
        // would be several independent sockets.
        if address.port() == 0 {
            address = socket.local_addr().ok()?;
        }
        sockets.push(socket);
    }
    Some(sockets)
}

/// Binds a TCP listener that accepts both address families when it can.
pub async fn bind_tcp(address: SocketAddr) -> io::Result<TcpListener> {
    if let Some(address) = dual_stack_address(address) {
        if let Ok(listener) = dual_stack_tcp(address) {
            return TcpListener::from_std(listener);
        }
    }
    TcpListener::bind(address).await
}

/// Creates a UDP socket for one address, dual-stack when it is IPv6.
fn dual_stack_udp(address: SocketAddr, reuse_port: bool) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    if reuse_port {
        crate::sys::set_reuse_port(&socket)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// Creates an IPv4 UDP socket for one address.
fn plain_udp(address: SocketAddr, reuse_port: bool) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    if reuse_port {
        crate::sys::set_reuse_port(&socket)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn a_socket_group_shares_one_address_and_port() {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let sockets = bind_udp_group(address, 4).await.expect("bind a group");
        // A host without reuse port groups gets one socket, which is the
        // fallback, so the group assertions only apply when there is a group.
        if sockets.len() < 4 {
            return;
        }
        let port = sockets[0].local_addr().expect("local address").port();
        assert_ne!(port, 0);
        for socket in &sockets {
            assert_eq!(
                socket.local_addr().expect("local address").port(),
                port,
                "every socket of the group must answer on the same port"
            );
        }
    }

    #[tokio::test]
    async fn one_source_address_reaches_one_socket_of_the_group() {
        let sockets = bind_udp_group(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 4)
            .await
            .expect("bind a group");
        if sockets.len() < 4 {
            return;
        }
        let address = sockets[0].local_addr().expect("local address");
        // A separate source socket, so the send path chooses by the four tuple
        // exactly like a node behind the network does.
        let sender = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind the sender");
        let payload = [0x5au8; 32];
        for _ in 0..8 {
            sender.send_to(&payload, address).await.expect("send");
        }
        // The delivery happens inside the kernel on loopback, so a short
        // settle and a non-blocking drain from the standard sockets is enough;
        // waiting on tokio readiness for the three empty sockets would stall.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut received = 0usize;
        let mut sockets_with_data = 0usize;
        for socket in sockets {
            let socket = socket.into_std().expect("standard socket");
            let mut buffer = [0u8; 64];
            let mut mine = 0usize;
            while let Ok((len, _)) = socket.recv_from(&mut buffer) {
                assert_eq!(len, payload.len());
                mine += 1;
                received += 1;
            }
            if mine > 0 {
                sockets_with_data += 1;
            }
        }
        assert_eq!(received, 8, "every datagram must be delivered");
        assert_eq!(
            sockets_with_data, 1,
            "one source address must always reach the same socket of the group"
        );
    }

    #[test]
    fn a_connection_in_use_has_room_beyond_one_stream() {
        assert!(shared_window(4096, 0) > STREAM_RECEIVE_WINDOW);
        assert_eq!(shared_window(4096, 1), shared_window(4096, 0) / 2);
    }

    #[test]
    fn transport_config_enables_ack_frequency_extension() {
        let config = transport_config();
        let formatted = format!("{config:?}");
        assert!(
            formatted.contains("ack_frequency_config: Some"),
            "transport config must negotiate QUIC ACK frequency: {formatted}"
        );
        assert_eq!(ACK_ELICITING_THRESHOLD, 4);
        assert_eq!(ACK_MAX_DELAY, Duration::from_millis(2));
        assert_eq!(ACK_REORDERING_THRESHOLD, 2);
    }

    #[derive(Debug)]
    struct AllowAnyOf(Vec<tls::NodeKey>);

    impl tls::PeerFilter for AllowAnyOf {
        fn allows(&self, key: &tls::NodeKey) -> bool {
            self.0.contains(key)
        }
    }

    #[derive(Debug)]
    struct CappedLoopbackSender {
        local_key: PeerKey,
        target: std::sync::OnceLock<Arc<PeerSocket>>,
        remaining_packets: std::sync::atomic::AtomicUsize,
    }

    impl Sender for CappedLoopbackSender {
        fn send(&self, _peer: PeerKey, datagram: &[u8]) {
            // Only forward QUIC Initial long-header packets up to the test
            // budget so earlier connections never advance TLS and race later dials.
            let is_initial = datagram.first().is_some_and(|b| (b & 0xf0) == 0xc0);
            if !is_initial {
                return;
            }
            let mut cur = self
                .remaining_packets
                .load(std::sync::atomic::Ordering::Acquire);
            let allow = loop {
                if cur == 0 {
                    break false;
                }
                match self.remaining_packets.compare_exchange_weak(
                    cur,
                    cur - 1,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                ) {
                    Ok(_) => break true,
                    Err(next) => cur = next,
                }
            };
            if allow {
                if let Some(target) = self.target.get() {
                    let _ = target.deliver(self.local_key, datagram);
                }
            }
        }
    }

    #[tokio::test]
    async fn accept_bounds_stalled_handshakes_to_one_per_source() {
        use std::collections::HashMap;
        use std::sync::atomic::AtomicUsize;
        use std::sync::OnceLock;

        assert_eq!(INBOUND_HANDSHAKE_TIMEOUT, Duration::from_secs(10));

        #[derive(Debug)]
        struct ServerRouter {
            server_key: PeerKey,
            peers: std::sync::Mutex<HashMap<PeerKey, Arc<PeerSocket>>>,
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

        let server_id = Arc::new(Identity::generate().expect("server id"));
        let stalled_id = Arc::new(Identity::generate().expect("stalled id"));
        let honest_id = Arc::new(Identity::generate().expect("honest id"));
        let server_key = server_id.node_key();
        let stalled_key = stalled_id.node_key();
        let honest_key = honest_id.node_key();

        let server_router = Arc::new(ServerRouter {
            server_key,
            peers: std::sync::Mutex::new(HashMap::new()),
        });
        let server_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40001)),
            server_router.clone(),
            SocketConfig::default(),
        );
        let stalled_sender = Arc::new(CappedLoopbackSender {
            local_key: stalled_key,
            target: OnceLock::new(),
            // Forward all ClientHello Initials from all concurrent dials; because
            // `server_router` omits `stalled_key`, none of the stalled dials receive
            // ServerHello and therefore cannot advance TLS beyond Initial.
            remaining_packets: AtomicUsize::new(usize::MAX),
        });
        stalled_sender
            .target
            .set(Arc::clone(&server_sock))
            .expect("link stalled");
        let stalled_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40002)),
            stalled_sender,
            SocketConfig::default(),
        );
        let honest_sender = Arc::new(CappedLoopbackSender {
            local_key: honest_key,
            target: OnceLock::new(),
            remaining_packets: AtomicUsize::new(usize::MAX),
        });
        honest_sender
            .target
            .set(Arc::clone(&server_sock))
            .expect("link honest");
        let honest_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40003)),
            honest_sender,
            SocketConfig::default(),
        );

        server_router
            .peers
            .lock()
            .unwrap()
            .insert(honest_key, honest_sock.clone());
        server_sock.register_peer(stalled_key).unwrap();
        server_sock.register_peer(honest_key).unwrap();
        stalled_sock.register_peer(server_key).unwrap();
        honest_sock.register_peer(server_key).unwrap();

        let allowed: Arc<dyn tls::PeerFilter> = Arc::new(AllowAnyOf(vec![stalled_key, honest_key]));
        let server = Arc::new(Transport::new(server_id, server_sock, allowed).expect("server"));
        let stalled = Arc::new(
            Transport::new(
                stalled_id,
                stalled_sock,
                Arc::new(tls::OnlyKey::new(server_key)),
            )
            .expect("stalled"),
        );
        let honest = Arc::new(
            Transport::new(
                honest_id,
                honest_sock,
                Arc::new(tls::OnlyKey::new(server_key)),
            )
            .expect("honest"),
        );

        let (tx, mut rx) = tokio::sync::mpsc::channel(128);
        let loop_task = tokio::spawn({
            let server = Arc::clone(&server);
            async move {
                loop {
                    match server.accept_next(Duration::from_millis(250)).await {
                        Ok(conn) => {
                            let _ = tx.send(Ok(conn.peer())).await;
                        }
                        Err(TransportError::Closed) => break,
                        Err(error) => {
                            let _ = tx.send(Err(error.to_string())).await;
                        }
                    }
                }
            }
        });

        // One source launching 6 concurrent stalled handshakes can occupy at most 1 slot.
        let mut stalled_dials = Vec::new();
        for _ in 0..6 {
            let stalled = Arc::clone(&stalled);
            stalled_dials.push(tokio::spawn(
                async move { stalled.connect(server_key).await },
            ));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            server.handshake_slots.lock().unwrap().len(),
            1,
            "same source address must occupy at most 1 in-flight handshake slot"
        );

        // Honest peer must be accepted promptly without waiting for any stalled timeout.
        let (honest_res, server_ev) = tokio::time::timeout(Duration::from_secs(2), async {
            let dial = honest.connect(server_key);
            let recv = rx.recv();
            tokio::join!(dial, recv)
        })
        .await
        .expect("honest peer must not be blocked by stalled handshakes");
        assert!(honest_res.is_ok());
        assert_eq!(server_ev, Some(Ok(honest_key)));

        // Exactly the 1 admitted stalled handshake times out and frees its slot guard.
        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("stalled handshake did not reap in time")
            .expect("channel open");
        assert!(
            ev.is_err(),
            "stalled handshake unexpectedly succeeded: {ev:?}"
        );
        assert!(
            server.handshake_slots.lock().unwrap().is_empty(),
            "all source handshake guards must be released after timeout"
        );

        server.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), loop_task).await;
        for handle in stalled_dials {
            handle.abort();
        }
    }

    /// Somebody who writes a peer's address on their packets must not keep that
    /// peer out for as long as a handshake may take.
    #[tokio::test]
    async fn a_forged_first_packet_does_not_shut_out_the_peer_with_that_address() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::OnceLock;

        #[derive(Debug)]
        struct ToHonest {
            server_key: PeerKey,
            honest: OnceLock<Arc<PeerSocket>>,
        }
        impl Sender for ToHonest {
            fn send(&self, _peer: PeerKey, datagram: &[u8]) {
                if let Some(honest) = self.honest.get() {
                    let _ = honest.deliver(self.server_key, datagram);
                }
            }
        }

        let server_id = Arc::new(Identity::generate().expect("server id"));
        let honest_id = Arc::new(Identity::generate().expect("honest id"));
        let forger_id = Arc::new(Identity::generate().expect("forger id"));
        let server_key = server_id.node_key();
        let honest_key = honest_id.node_key();
        let router = Arc::new(ToHonest {
            server_key,
            honest: OnceLock::new(),
        });
        let socket = |port, sender: Arc<dyn Sender>| {
            PeerSocket::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
                sender,
                SocketConfig::default(),
            )
        };
        let server_sock = socket(42001, router.clone());
        // Both senders arrive under the honest peer's key; the answers go to
        // the honest peer only.
        let sender = |packets| {
            let sender = CappedLoopbackSender {
                local_key: honest_key,
                target: OnceLock::new(),
                remaining_packets: AtomicUsize::new(packets),
            };
            sender.target.set(Arc::clone(&server_sock)).unwrap();
            Arc::new(sender)
        };
        let honest_sock = socket(42002, sender(usize::MAX));
        let forger_sock = socket(42003, sender(1));
        router.honest.set(honest_sock.clone()).unwrap();
        server_sock.register_peer(honest_key).unwrap();
        honest_sock.register_peer(server_key).unwrap();
        forger_sock.register_peer(server_key).unwrap();

        let server = Arc::new(
            Transport::new(
                server_id,
                server_sock,
                Arc::new(AllowAnyOf(vec![honest_key])),
            )
            .expect("server"),
        );
        let only_server = || Arc::new(tls::OnlyKey::new(server_key));
        let honest = Transport::new(honest_id, honest_sock, only_server()).expect("honest");
        let forger = Transport::new(forger_id, forger_sock, only_server()).expect("forger");

        let accepted = tokio::spawn({
            let server = Arc::clone(&server);
            async move {
                loop {
                    if let Ok(conn) = server.accept().await {
                        return conn.peer();
                    }
                }
            }
        });
        let forged = tokio::spawn(async move { forger.connect(server_key).await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while server.handshake_slots.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the forged packet must take the slot first");

        let (dialed, peer) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(honest.connect(server_key), accepted)
        })
        .await
        .expect("the honest peer had to wait for the forged handshake");
        assert!(dialed.is_ok(), "{dialed:?}");
        assert_eq!(peer.unwrap(), honest_key);
        forged.abort();
    }

    #[tokio::test]
    async fn a_panicked_handshake_task_does_not_stop_inbound_accept() {
        use std::sync::OnceLock;

        #[derive(Debug)]
        struct Loopback {
            local_key: PeerKey,
            target: OnceLock<Arc<PeerSocket>>,
        }
        impl Sender for Loopback {
            fn send(&self, _peer: PeerKey, datagram: &[u8]) {
                if let Some(target) = self.target.get() {
                    let _ = target.deliver(self.local_key, datagram);
                }
            }
        }

        let server_id = Arc::new(Identity::generate().expect("server id"));
        let honest_id = Arc::new(Identity::generate().expect("honest id"));
        let server_key = server_id.node_key();
        let honest_key = honest_id.node_key();

        let server_sender = Arc::new(Loopback {
            local_key: server_key,
            target: OnceLock::new(),
        });
        let server_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40101)),
            server_sender.clone(),
            SocketConfig::default(),
        );
        let honest_sender = Arc::new(Loopback {
            local_key: honest_key,
            target: OnceLock::new(),
        });
        honest_sender
            .target
            .set(Arc::clone(&server_sock))
            .expect("link honest");
        let honest_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40102)),
            honest_sender,
            SocketConfig::default(),
        );
        server_sender
            .target
            .set(Arc::clone(&honest_sock))
            .expect("link server");
        server_sock.register_peer(honest_key).unwrap();
        honest_sock.register_peer(server_key).unwrap();

        let server = Arc::new(
            Transport::new(
                server_id,
                server_sock,
                Arc::new(tls::OnlyKey::new(honest_key)),
            )
            .expect("server"),
        );
        let honest = Arc::new(
            Transport::new(
                honest_id,
                honest_sock,
                Arc::new(tls::OnlyKey::new(server_key)),
            )
            .expect("honest"),
        );

        // A handshake task that dies by panicking, as any bug reachable from a
        // peer's handshake would.
        server
            .accept_state
            .lock()
            .await
            .in_flight
            .spawn(async { panic!("handshake task bug") });

        let (accepted, dialed) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                server.accept_next(Duration::from_secs(2)),
                honest.connect(server_key)
            )
        })
        .await
        .expect("accept must keep running after a handshake task panics");
        let accepted = accepted.expect("an honest peer must still be accepted");
        assert_eq!(accepted.peer(), honest_key);
        assert!(dialed.is_ok());

        server.close();
    }

    #[tokio::test]
    async fn a_full_pool_of_stalled_handshakes_gives_way_to_a_peer_that_answers() {
        use std::collections::HashMap;
        use std::sync::atomic::AtomicUsize;
        use std::sync::OnceLock;

        #[derive(Debug)]
        struct ServerRouter {
            server_key: PeerKey,
            peers: std::sync::Mutex<HashMap<PeerKey, Arc<PeerSocket>>>,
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

        let server_id = Arc::new(Identity::generate().expect("server id"));
        let server_key = server_id.node_key();
        let server_router = Arc::new(ServerRouter {
            server_key,
            peers: std::sync::Mutex::new(HashMap::new()),
        });
        let server_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 41000)),
            server_router.clone(),
            SocketConfig::default(),
        );

        let mut allowed_keys = Vec::new();
        let mut flood_clients = Vec::new();
        let mut flood_sockets = Vec::new();

        // Spawn 64 distinct stalled peers to fill every slot in MAX_INFLIGHT_HANDSHAKES.
        for i in 0..MAX_INFLIGHT_HANDSHAKES {
            let id = Arc::new(Identity::generate().expect("stalled id"));
            let key = id.node_key();
            allowed_keys.push(key);
            let sender = Arc::new(CappedLoopbackSender {
                local_key: key,
                target: OnceLock::new(),
                remaining_packets: AtomicUsize::new(1),
            });
            sender.target.set(Arc::clone(&server_sock)).unwrap();
            let sock = PeerSocket::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 41001 + i as u16)),
                sender,
                SocketConfig::default(),
            );
            server_sock.register_peer(key).unwrap();
            sock.register_peer(server_key).unwrap();
            server_router
                .peers
                .lock()
                .unwrap()
                .insert(key, sock.clone());
            flood_sockets.push(sock);
            flood_clients.push(id);
        }

        // Extra peer #65 arriving while pool is full (using a two-way router so it observes
        // immediate refusal rather than queueing).
        let overflow_id = Arc::new(Identity::generate().expect("overflow id"));
        let overflow_key = overflow_id.node_key();
        allowed_keys.push(overflow_key);
        let overflow_link = Arc::new(OnceLock::new());
        overflow_link.set(Arc::clone(&server_sock)).unwrap();
        let overflow_sender = Arc::new(CappedLoopbackSender {
            local_key: overflow_key,
            target: overflow_link.as_ref().clone(),
            remaining_packets: AtomicUsize::new(usize::MAX),
        });
        let overflow_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 41100)),
            overflow_sender,
            SocketConfig::default(),
        );
        server_sock.register_peer(overflow_key).unwrap();
        overflow_sock.register_peer(server_key).unwrap();
        server_router
            .peers
            .lock()
            .unwrap()
            .insert(overflow_key, overflow_sock.clone());

        // Honest peer arriving after the full pool expires.
        let honest_id = Arc::new(Identity::generate().expect("honest id"));
        let honest_key = honest_id.node_key();
        allowed_keys.push(honest_key);
        let honest_link = Arc::new(OnceLock::new());
        honest_link.set(Arc::clone(&server_sock)).unwrap();
        let honest_sender = Arc::new(CappedLoopbackSender {
            local_key: honest_key,
            target: honest_link.as_ref().clone(),
            remaining_packets: AtomicUsize::new(usize::MAX),
        });
        let honest_sock = PeerSocket::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 41101)),
            honest_sender,
            SocketConfig::default(),
        );
        server_sock.register_peer(honest_key).unwrap();
        honest_sock.register_peer(server_key).unwrap();
        server_router
            .peers
            .lock()
            .unwrap()
            .insert(honest_key, honest_sock.clone());

        let server = Arc::new(
            Transport::new(server_id, server_sock, Arc::new(AllowAnyOf(allowed_keys)))
                .expect("server"),
        );
        let overflow = Arc::new(
            Transport::new(
                overflow_id,
                overflow_sock,
                Arc::new(tls::OnlyKey::new(server_key)),
            )
            .expect("overflow"),
        );
        let honest = Arc::new(
            Transport::new(
                honest_id,
                honest_sock,
                Arc::new(tls::OnlyKey::new(server_key)),
            )
            .expect("honest"),
        );

        let (tx, mut rx) = tokio::sync::mpsc::channel(256);
        let loop_task = tokio::spawn({
            let server = Arc::clone(&server);
            async move {
                loop {
                    match server.accept_next(Duration::from_secs(2)).await {
                        Ok(conn) => {
                            let _ = tx.send(Ok(conn.peer())).await;
                        }
                        Err(TransportError::Closed) => break,
                        Err(error) => {
                            let _ = tx.send(Err(error.to_string())).await;
                        }
                    }
                }
            }
        });

        let mut handles = Vec::new();
        for (id, sock) in flood_clients.into_iter().zip(flood_sockets.into_iter()) {
            let client =
                Transport::new(id, sock, Arc::new(tls::OnlyKey::new(server_key))).expect("client");
            handles.push(tokio::spawn(
                async move { client.connect(server_key).await },
            ));
        }

        // Wait until all 64 distinct stalled handshakes occupy the pool and
        // have started their TLS handshake in Quinn (unoptimized debug builds
        // take ~300 ms for 64 initial Ed25519 handshakes on one thread).
        let filled = tokio::time::timeout(Duration::from_secs(5), async {
            while server.handshake_slots.lock().unwrap().len() < MAX_INFLIGHT_HANDSHAKES
                || server.endpoint.stats().accepted_handshakes < MAX_INFLIGHT_HANDSHAKES as u64
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(filled.is_ok(), "pool did not reach capacity 64 in time");

        // A full pool of sources that never answered must not shut out one that
        // does: it proves its address and takes the place of the oldest.
        let (overflow_res, server_ev) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(overflow.connect(server_key), rx.recv())
        })
        .await
        .expect("the overflow peer must not wait for the stalled handshakes");
        assert!(overflow_res.is_ok(), "{overflow_res:?}");
        assert_eq!(server_ev, Some(Ok(overflow_key)));
        assert_eq!(
            server.handshake_slots.lock().unwrap().len(),
            MAX_INFLIGHT_HANDSHAKES - 1,
            "exactly one stalled handshake must have made room"
        );

        // Drain the other stalled handshake timeouts and verify the pool recovers completely.
        for _ in 1..MAX_INFLIGHT_HANDSHAKES {
            let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("stalled handshake timed out")
                .expect("channel open");
            assert!(ev.is_err());
        }
        assert!(server.handshake_slots.lock().unwrap().is_empty());

        let (honest_res, server_ev) = tokio::time::timeout(Duration::from_secs(2), async {
            let dial = honest.connect(server_key);
            let recv = rx.recv();
            tokio::join!(dial, recv)
        })
        .await
        .expect("honest peer failed to connect after pool drained");
        assert!(honest_res.is_ok());
        assert_eq!(server_ev, Some(Ok(honest_key)));

        server.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), loop_task).await;
        for h in handles {
            h.abort();
        }
    }
}

/// Creates a listening TCP socket for one address, dual-stack when it is IPv6.
fn dual_stack_tcp(address: SocketAddr) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

/// Errors from establishing a session.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("TLS setup failed: {0}")]
    Tls(#[from] TlsError),
    #[error("QUIC configuration was rejected: {0}")]
    Config(String),
    #[error(transparent)]
    Connect(#[from] quinn::ConnectError),
    #[error(transparent)]
    Connection(#[from] quinn::ConnectionError),
    #[error("peer is not registered with the path layer")]
    UnknownPeer,
    #[error("peer did not present a usable node key")]
    UnauthenticatedPeer,
    #[error("the endpoint was closed")]
    Closed,
    #[error("datagram is larger than {MAX_DATAGRAM} bytes")]
    DatagramTooLarge,
    #[error("datagram exceeds the peer's limit of {0} bytes")]
    DatagramTooLargeForPeer(usize),
    #[error(transparent)]
    SendDatagram(#[from] quinn::SendDatagramError),
    #[error("socket setup failed: {0}")]
    Io(#[from] std::io::Error),
}

struct AcceptState {
    in_flight: JoinSet<Result<PeerConn, TransportError>>,
    next_id: u64,
}

impl AcceptState {
    fn new() -> Self {
        Self {
            in_flight: JoinSet::new(),
            next_id: 0,
        }
    }
}

/// One inbound handshake in progress.
struct HandshakeSlot {
    /// Tells this handshake from a later one of the same source.
    id: u64,
    /// The source answered a Retry, so the handshake is not from somebody who
    /// only writes that address on their packets.
    validated: bool,
    /// Ends the handshake when a validated one takes its place.
    abort: Option<AbortHandle>,
}

type HandshakeSlots = Arc<std::sync::Mutex<HashMap<SocketAddr, HandshakeSlot>>>;

struct SourceHandshakeGuard {
    source: SocketAddr,
    id: u64,
    slots: HandshakeSlots,
}

impl Drop for SourceHandshakeGuard {
    fn drop(&mut self) {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if slots
            .get(&self.source)
            .is_some_and(|slot| slot.id == self.id)
        {
            slots.remove(&self.source);
        }
    }
}

/// What to do with an inbound handshake.
enum Admission {
    Admit(SourceHandshakeGuard),
    /// Ask the source to prove its address first. Nothing is stored for it.
    Validate,
    Refuse,
}

/// The QUIC transport for one node.
///
/// One instance owns one QUIC endpoint, which in turn owns one peer socket.
pub struct Transport {
    endpoint: quinn::Endpoint,
    socket: Arc<PeerSocket>,
    identity: Arc<Identity>,
    accept_state: tokio::sync::Mutex<AcceptState>,
    handshake_slots: HandshakeSlots,
}

impl Transport {
    /// Build the endpoint for `identity` on top of the path layer's socket.
    ///
    /// `allowed` decides which inbound node keys may complete a handshake. It
    /// is consulted per handshake, so a network map change takes effect for new
    /// connections without rebuilding the endpoint.
    pub fn new(
        identity: Arc<Identity>,
        socket: Arc<PeerSocket>,
        allowed: Arc<dyn PeerFilter>,
    ) -> Result<Self, TransportError> {
        Self::new_on(identity, socket, allowed, None)
    }

    /// Builds the endpoint with an explicit quinn runtime.
    ///
    /// The data plane passes its own runtime so the engine's drivers and
    /// timers are created on the data-plane thread; without it the endpoint
    /// uses tokio's ambient runtime, which is the caller's.
    pub fn new_on(
        identity: Arc<Identity>,
        socket: Arc<PeerSocket>,
        allowed: Arc<dyn PeerFilter>,
        quinn_runtime: Option<Arc<dyn quinn::Runtime>>,
    ) -> Result<Self, TransportError> {
        let server_config = tls::server_config(&identity, allowed)?;
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_config)
                .map_err(|e| TransportError::Config(e.to_string()))?,
        ));
        server_config.transport_config(transport_config());

        // The QUIC fixed bit is what the path layer demultiplexes on. Turning bit
        // greasing off here stops this endpoint from advertising the greasing
        // transport parameter, which is what would make a peer randomise the
        // bit, and makes this endpoint reject packets whose fixed bit is clear.
        let mut endpoint_config = quinn::EndpointConfig::default();
        endpoint_config.grease_quic_bit(false);

        let runtime: Arc<dyn quinn::Runtime> =
            quinn_runtime.unwrap_or_else(|| Arc::new(quinn::TokioRuntime));
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server_config),
            socket.clone(),
            runtime,
        )?;

        Ok(Self {
            endpoint,
            socket,
            identity,
            accept_state: tokio::sync::Mutex::new(AcceptState::new()),
            handshake_slots: HandshakeSlots::default(),
        })
    }

    /// The path layer socket this transport reads from.
    pub fn socket(&self) -> &Arc<PeerSocket> {
        &self.socket
    }

    /// This node's key.
    pub fn node_key(&self) -> tls::NodeKey {
        self.identity.node_key()
    }

    /// The address reported to peers' QUIC engines; not routable.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Open a mutually authenticated connection to `peer`.
    ///
    /// The peer must already be registered with the path layer, which is what
    /// gives it a virtual address. The handshake completes only if the peer
    /// presents a certificate carrying exactly `Peer`'s key, and the peer only
    /// accepts us if its own filter allows our key.
    pub async fn connect(&self, peer: PeerKey) -> Result<PeerConn, TransportError> {
        let addr = self
            .socket
            .register_peer(peer)
            .map_err(|_| TransportError::UnknownPeer)?;
        debug!(?addr, "opening a QUIC connection");

        let client_config = tls::client_config(&self.identity, peer)?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_config)
                .map_err(|e| TransportError::Config(e.to_string()))?,
        ));
        client_config.transport_config(transport_config());

        let connecting = self
            .endpoint
            .connect_with(client_config, addr, tls::SERVER_NAME)?;
        // Hold after queueing the Initial so the first flight leaves through the
        // relay before direct probing can verify a black-holed path.
        let hold = self.socket.hold(peer);
        let connection = connecting.await?;
        Ok(PeerConn::new(
            connection,
            peer,
            Arc::clone(&self.socket),
            hold,
        ))
    }

    /// Accept one inbound, mutually authenticated connection.
    ///
    /// Inbound QUIC handshakes run concurrently in a bounded task pool with a
    /// short per-handshake timeout so one stalled peer never head-of-line blocks
    /// other inbound connections for the full idle timeout. Excess or duplicate
    /// per-source handshakes are refused immediately rather than queued.
    ///
    /// The peer identity comes from the certificate that rustls verified, not
    /// from the datagram source, so a path change cannot change who we think we
    /// are talking to.
    pub async fn accept(&self) -> Result<PeerConn, TransportError> {
        self.accept_next(INBOUND_HANDSHAKE_TIMEOUT).await
    }

    async fn accept_next(&self, handshake_timeout: Duration) -> Result<PeerConn, TransportError> {
        let mut state = self.accept_state.lock().await;
        loop {
            tokio::select! {
                biased;
                joined = state.in_flight.join_next(), if !state.in_flight.is_empty() => {
                    match joined {
                        Some(Ok(result)) => return result,
                        // A failed handshake task loses only that one handshake.
                        // Reporting it as `Closed` would make the caller stop
                        // accepting for good, so log it and keep serving.
                        Some(Err(error)) => {
                            if error.is_cancelled() {
                                continue;
                            }
                            warn!(%error, "an inbound handshake task failed");
                            continue;
                        }
                        None => continue,
                    }
                }
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        state.in_flight.abort_all();
                        return Err(TransportError::Closed);
                    };
                    let remote = incoming.remote_address();
                    if self.socket.peer_for_addr(remote).is_none() {
                        incoming.refuse();
                        continue;
                    }
                    let id = state.next_id;
                    state.next_id += 1;
                    let validated = incoming.remote_address_validated();
                    let guard = match Self::admit(&self.handshake_slots, remote, validated, id) {
                        Admission::Admit(guard) => guard,
                        Admission::Validate => {
                            debug!(?remote, "asked an inbound handshake to prove its address");
                            // Only fails for a source that already did.
                            let _ = incoming.retry();
                            continue;
                        }
                        Admission::Refuse => {
                            debug!(?remote, "refused inbound handshake: no slot");
                            incoming.refuse();
                            continue;
                        }
                    };
                    let socket = Arc::clone(&self.socket);
                    let abort = state.in_flight.spawn(async move {
                        let _guard = guard;
                        let connection = match tokio::time::timeout(handshake_timeout, incoming).await {
                            Ok(result) => result?,
                            Err(_) => {
                                return Err(TransportError::Connection(
                                    quinn::ConnectionError::TimedOut,
                                ));
                            }
                        };
                        let peer = connection
                            .peer_identity()
                            .as_deref()
                            .and_then(tls::peer_key_from_identity)
                            .ok_or(TransportError::UnauthenticatedPeer)?;

                        // The path layer must already know this peer, otherwise
                        // none of its datagrams could have reached us in the
                        // first place. If the two disagree, refuse rather than
                        // run a connection the path layer cannot serve.
                        match socket.peer_for_addr(connection.remote_address()) {
                            Some(known) if known == peer => {
                                let hold = socket.hold(peer);
                                Ok(PeerConn::new(connection, peer, socket, hold))
                            }
                            _ => {
                                connection.close(quinn::VarInt::from_u32(0), b"unregistered peer");
                                Err(TransportError::UnknownPeer)
                            }
                        }
                    });
                    if let Some(slot) = self
                        .handshake_slots
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_mut(&remote)
                        .filter(|slot| slot.id == id)
                    {
                        slot.abort = Some(abort);
                    }
                }
            }
        }
    }

    /// Bounds the inbound handshakes: one per source, and a fixed number
    /// overall.
    ///
    /// The source address of a first packet can be forged, so a slot taken that
    /// way must not shut out the peer that really has the address. When there is
    /// no free slot, a source has to answer a Retry; one that did takes the
    /// place of one that did not.
    fn admit(slots: &HandshakeSlots, source: SocketAddr, validated: bool, id: u64) -> Admission {
        let mut active = slots.lock().unwrap_or_else(|e| e.into_inner());
        let displaced = if active.contains_key(&source) {
            Some(source)
        } else if active.len() >= MAX_INFLIGHT_HANDSHAKES {
            // The oldest one that proved nothing.
            active
                .iter()
                .filter(|(_, slot)| !slot.validated)
                .min_by_key(|(_, slot)| slot.id)
                .map(|(source, _)| *source)
                .or(Some(source))
        } else {
            None
        };
        if let Some(displaced) = displaced {
            if !validated {
                return Admission::Validate;
            }
            match active.get(&displaced) {
                Some(slot) if !slot.validated => {
                    if let Some(abort) = &slot.abort {
                        abort.abort();
                    }
                    active.remove(&displaced);
                }
                _ => return Admission::Refuse,
            }
        }
        active.insert(
            source,
            HandshakeSlot {
                id,
                validated,
                abort: None,
            },
        );
        Admission::Admit(SourceHandshakeGuard {
            source,
            id,
            slots: Arc::clone(slots),
        })
    }

    /// Stop accepting and connecting, and close every open connection.
    pub fn close(&self) {
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"transport closed");
    }

    /// Wait until every connection is gone.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport")
            .field("local_addr", &self.endpoint.local_addr().ok())
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

/// One established, mutually authenticated QUIC connection.
#[derive(Debug, Clone)]
pub struct PeerConn {
    connection: quinn::Connection,
    peer: PeerKey,
    socket: Arc<PeerSocket>,
    /// Keeps the peer marked as connected for as long as any handle lives.
    _hold: Arc<PeerHold>,
}

impl PeerConn {
    fn new(
        connection: quinn::Connection,
        peer: PeerKey,
        socket: Arc<PeerSocket>,
        hold: PeerHold,
    ) -> Self {
        Self {
            connection,
            peer,
            socket,
            _hold: Arc::new(hold),
        }
    }

    /// The peer's node key, as verified by TLS.
    pub fn peer(&self) -> PeerKey {
        self.peer
    }

    /// The peer's virtual address. Stable for the lifetime of the connection.
    pub fn remote_addr(&self) -> std::net::SocketAddr {
        self.connection.remote_address()
    }

    /// Open a bidirectional stream.
    pub async fn open_bi(&self) -> Result<(quinn::SendStream, quinn::RecvStream), TransportError> {
        let (send, recv) = self.connection.open_bi().await?;
        // Every stream starts interactive so its header and first bytes are not
        // queued behind a bulk stream; the pump demotes it if it keeps sending.
        let _ = send.set_priority(crate::session::INTERACTIVE_PRIORITY);
        Ok((send, recv))
    }

    /// Accept a bidirectional stream opened by the peer.
    pub async fn accept_bi(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), TransportError> {
        let (send, recv) = self.connection.accept_bi().await?;
        let _ = send.set_priority(crate::session::INTERACTIVE_PRIORITY);
        Ok((send, recv))
    }

    /// Largest DATAGRAM the current route and peer can carry, if enabled.
    pub fn max_datagram_size(&self) -> Option<usize> {
        let limit = self.connection.max_datagram_size()?;
        // Quinn sees one virtual address across a handoff. Its last direct-path
        // MTU can therefore still be larger than the relay can carry.
        Some(match self.socket.udp_payload_ceiling(self.peer) {
            Some(ceiling) => limit.min(ceiling.saturating_sub(DATAGRAM_WIRE_OVERHEAD)),
            None => limit,
        })
    }

    /// Send one unreliable datagram.
    ///
    /// Datagrams are not retransmitted, so the session layer only uses them for
    /// payloads it can lose.
    pub fn send_datagram(&self, payload: &[u8]) -> Result<(), TransportError> {
        if payload.len() > MAX_DATAGRAM {
            return Err(TransportError::DatagramTooLarge);
        }
        match self.max_datagram_size() {
            Some(limit) if payload.len() > limit => {
                Err(TransportError::DatagramTooLargeForPeer(limit))
            }
            None => Err(TransportError::DatagramTooLargeForPeer(0)),
            Some(_) => {
                self.connection.send_datagram(payload.to_vec().into())?;
                Ok(())
            }
        }
    }

    /// Receive one datagram, waiting for the next one.
    ///
    /// The returned size is bounded by the receive buffer configured on the
    /// connection, and the transport refuses anything above MAX_DATAGRAM.
    pub async fn read_datagram(&self) -> Result<bytes::Bytes, TransportError> {
        let datagram = self.connection.read_datagram().await?;
        if datagram.len() > MAX_DATAGRAM {
            return Err(TransportError::DatagramTooLarge);
        }
        Ok(datagram)
    }

    /// Close the connection with an application error code.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.connection.close(quinn::VarInt::from_u32(code), reason);
    }

    /// Access the underlying QUIC connection.
    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }

    /// Sets how much the peer may send before it is read.
    pub(crate) fn set_receive_window(&self, window: u64) {
        // The packet extension has one small window for every connection.
        if !cfg!(feature = "packet-extension") {
            let window = quinn::VarInt::from_u64(window).expect("window");
            self.connection.set_receive_window(window);
        }
    }

    /// Sets how much may be written before the peer acknowledges it: a share
    /// of what the node has, or with `None` what a connection without streams
    /// gets.
    pub(crate) fn set_send_window(&self, window: Option<u64>) {
        let largest = if crate::sys::MEMORY_FIRST {
            MEMORY_FIRST_SEND_WINDOW
        } else {
            CONNECTION_SEND_WINDOW
        };
        if !cfg!(feature = "packet-extension") {
            let window = window.unwrap_or(UNUSED_CONNECTION_WINDOW);
            self.connection.set_send_window(window.min(largest));
        }
    }
}

/// Transport parameters shared by every connection.
fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut config = quinn::TransportConfig::default();
    config.initial_mtu(MIN_QUIC_UDP_PAYLOAD);
    config.min_mtu(MIN_QUIC_UDP_PAYLOAD);
    let mut mtu_discovery = quinn::MtuDiscoveryConfig::default();
    // A path can upgrade without changing Quinn's virtual address. Reprobe
    // active connections soon after both an upgrade and a black-hole recovery.
    let reprobe = Duration::from_secs(10);
    mtu_discovery
        .upper_bound(MAX_MTU)
        .interval(reprobe)
        .black_hole_cooldown(reprobe);
    config.mtu_discovery_config(Some(mtu_discovery));
    config.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(IDLE_TIMEOUT).expect("idle timeout is in range"),
    ));
    // quinn's default initial RTT is 333 ms, which makes the first PTO about one
    // second. A freshly joined peer's map entry can lag its first datagram by
    // the map push window (tens of milliseconds), so the first flight is
    // sometimes lost; with the default PTO every first dial then waits a full
    // second before the retransmission. The first dial target is 300 ms, so a
    // 100 ms initial RTT bounds the first PTO at about 300 ms while still being
    // far above any path we support.
    config.initial_rtt(Duration::from_millis(100));
    // QUIC's built in keepalive is off on purpose: it would also keep fully
    // idle connections alive and defeat the idle timeout above. The session
    // layer sends its own keepalive while streams are active.
    config.keep_alive_interval(None);
    let extension = cfg!(feature = "packet-extension");
    config.datagram_receive_buffer_size(Some(DATAGRAM_RECV_BUFFER));
    config.datagram_send_buffer_size(DATAGRAM_SEND_BUFFER);
    // The session specification requires both endpoints to advertise room for
    // at least 1024 concurrent bidirectional streams; quinn's default of 100
    // would silently cap the peer. Unidirectional streams are never used, so
    // advertising zero avoids preallocating 100 unused stream slots per peer.
    // More where memory allows, for every UDP association holds a stream and a
    // full set of them must leave room for TCP and pings. quinn-proto keeps a
    // slot for each in a hash table that doubles past 1792 entries, so 1536 costs
    // what 1024 does. Only what the peer opens is bounded here, so a packet
    // extension can stay at the minimum.
    config.max_concurrent_bidi_streams(if extension { 1024u32 } else { 1536 }.into());
    config.max_concurrent_uni_streams(0u32.into());
    // The default windows (1.25 MiB per stream) cap a single stream on a path
    // with tens of milliseconds of round trip; the targets are measured over
    // shaped links and through the relay, so both windows are raised. QUIC
    // allocates receive memory as data arrives, not up front. The connection
    // window stays small until the session layer gives a connection in use its
    // share of what the node has.
    let (stream_window, connection_window) = if extension {
        // Many peers can be stalled simultaneously behind the same phone.
        config.send_window(128 * 1024);
        (64 * 1024, 128 * 1024)
    } else {
        config.send_window(UNUSED_CONNECTION_WINDOW);
        (STREAM_RECEIVE_WINDOW, UNUSED_CONNECTION_WINDOW)
    };
    config.stream_receive_window(quinn::VarInt::from_u64(stream_window).expect("window"));
    config.receive_window(quinn::VarInt::from_u64(connection_window).expect("window"));
    // Loss-based controllers cut the window on every loss event; BBR measures
    // bandwidth and round trip instead, so it keeps a usable rate on a lossy
    // path, close to kernel TCP. The controller is our own copy of quinn's BBR:
    // quinn's keeps a bandwidth estimate that never falls and an unbounded
    // Startup window, which queue a bulk transfer in front of small requests.
    config.congestion_controller_factory(Arc::new(bbr::BbrFactory));
    // Negotiate QUIC Acknowledgement Frequency (draft-ietf-quic-ack-frequency)
    // so bulk paths do not interrupt the sender every two packets. Keeping
    // max_ack_delay at 2 ms avoids tail stalls when a burst ends below the
    // threshold on low-RTT paths, and reordering_threshold at 2 preserves fast
    // loss recovery. Peers that do not advertise the extension fall back to
    // RFC 9000 defaults.
    let mut ack_frequency = quinn::AckFrequencyConfig::default();
    ack_frequency
        .ack_eliciting_threshold(quinn::VarInt::from_u32(ACK_ELICITING_THRESHOLD))
        .max_ack_delay(Some(ACK_MAX_DELAY))
        .reordering_threshold(quinn::VarInt::from_u32(ACK_REORDERING_THRESHOLD));
    config.ack_frequency_config(Some(ack_frequency));
    // Streams of equal priority share the connection round-robin only while
    // fairness is on. It is quinn's default; it is set here so the scheduling
    // rule does not depend on a library default. The session layer's priority
    // classes sit on top of it.
    config.send_fairness(true);
    Arc::new(config)
}
