//! System-stack termination: rewrite packets and let the kernel TCP stack
//! finish the connection.
//!
//! The userspace stack in this crate terminates TCP itself. This module is the
//! other termination mode: for a new TCP flow it binds an ordinary listening
//! socket on the node's own virtual-interface address, rewrites the captured SYN
//! so the packet looks like it came from a fake identity address, and writes it
//! back into the virtual interface. The local kernel accepts the packet on the
//! listener, runs its own TCP state machine, and the accepted socket is bridged
//! to the node's TCP stream. Every later packet is given a network-address
//! translation between the application's 4-tuple and the kernel connection's
//! 4-tuple, so this process keeps only a bounded address mapping table and no
//! TCP state machine of its own.
//!
//! UDP is handled directly: one node UDP association per local application
//! endpoint and remote target, with replies rebuilt as UDP packets instead of
//! going through the kernel.
//!
//! The device layer owns the virtual interface; this type is driven by the same
//! kind of loop as the userspace stack, so both fit one interface:
//!
//! ```text
//! ingest(packet, now_ms)
//! poll(now_ms, |packet| write_packet(packet))
//! poll_at(now_ms) -> next deadline
//! ```
//!
//! The caller owns all packet I/O and the node handle; the only thing this
//! module asks for is [RewriteHost], which resolves a virtual destination and
//! opens the corresponding node stream or UDP association.
//!
//! Only IPv4 without options and without fragmentation is handled, TCP options
//! are not carried across the rewrite (the kernel connection negotiates its own
//! and the application's MSS falls back to the protocol default), and every
//! packet is bounded by the configured MTU. All of that is deliberate: the input
//! is the local kernel's own output, and a parser with a fixed header shape is a
//! parser with no variable offsets to get wrong.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tracing::debug;

use latchet_proto::identity::NodeId;
use latchet_proto::policy::Proto;

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const ICMP_HEADER_LEN: usize = 8;
const IPV6_MIN_MTU: usize = 1280;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const ICMPV6_DEST_UNREACHABLE: u8 = 1;
const ICMPV6_CODE_PORT_UNREACHABLE: u8 = 4;
const ICMPV6_TIME_EXCEEDED: u8 = 3;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;
/// Capacity of the queue between this module and one flow task.
const FLOW_QUEUE: usize = 16;
/// Capacity of the queue from flow tasks back to the engine.
///
/// This queue carries peer-influenced events (a UDP reply per datagram the
/// remote sends). The caller may poll slowly, so it must never grow without a
/// bound; entries that do not fit are dropped and counted.
const MESSAGE_QUEUE: usize = 256;

/// Where a virtual destination really goes.
///
/// The host resolves an address in the virtual interface to one of these; the
/// engine never interprets it, it only hands it back to the host when a flow is
/// created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteTarget {
    /// A peer's overlay address (IPv4 or IPv6): dial it directly.
    Address(IpAddr),
    /// A target reached through a router: dial it with the router that the
    /// route names. The target is the host name a mapped address stood for, or
    /// an address literal; the node decides how to present it on the wire.
    Via {
        /// The router node the route runs through.
        router: NodeId,
        /// The host name or address literal the router should dial.
        target: String,
    },
    /// A custom name of the network: the node picks the target among the nodes
    /// the name points at when it connects, so the next connection follows a
    /// target that went away or a name that was moved.
    Name(String),
}

/// A bidirectional byte stream to one peer.
pub trait PeerStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> PeerStream for T {}

/// The two bounded pipes of one node UDP association.
///
/// The engine writes the local application's datagrams into `to_network` and
/// turns the payloads arriving on `from_network` into UDP packets for the
/// application. Closing either side ends the association.
pub struct UdpAssociation {
    /// Datagrams from the local application, on their way to the network.
    pub to_network: mpsc::Sender<Vec<u8>>,
    /// Payloads from the network, on their way to the local application.
    pub from_network: mpsc::Receiver<Vec<u8>>,
}

/// The path to one visible peer, as the node measured it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRoute {
    /// The relay the path goes through, when it is not direct.
    pub relay: Option<latchet_proto::netmap::RelayId>,
    /// Smoothed round trip time of the whole path, in milliseconds.
    pub rtt_ms: Option<u32>,
}

/// Maximum IPv4 TTL treated as a traceroute probe toward a routed target.
pub const MAX_TRACEROUTE_TTL: u8 = 30;

/// The Latchet-side path from this client to the exit router serving a routed ICMP target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedIcmpPath {
    /// The address the exit router answers as in traceroute (the final Latchet
    /// hop before leaving the exit node), or `None` when this machine has no
    /// IPv4 address for it; that hop then stays silent, like a router that does
    /// not answer probes.
    pub router_ip: Option<Ipv4Addr>,
    /// Relay identifier when the session to the exit router goes through a relay, or `None` when direct.
    pub relay: Option<latchet_proto::netmap::RelayId>,
}

impl RoutedIcmpPath {
    /// Number of hops inside Latchet before reaching the exit router's egress interface:
    /// 1 when direct to the exit router, 2 when relayed (relay -> exit router).
    pub const fn latchet_hops(&self) -> u8 {
        if self.relay.is_some() {
            2
        } else {
            1
        }
    }

    /// Computes the remaining TTL to send from the exit node, or `None` when the
    /// probe expires inside the Latchet segment (`ttl <= latchet_hops()`).
    pub const fn remaining_ttl(&self, ttl: u8) -> Option<u8> {
        let hops = self.latchet_hops();
        if ttl <= hops {
            None
        } else {
            Some(ttl - hops)
        }
    }
}

/// Outcome of one routed ICMP/traceroute probe through an exit node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutedProbeReply {
    /// An intermediate router after the exit node returned ICMP Time Exceeded.
    TimeExceeded {
        /// IPv4 address of the intermediate router.
        hop: Ipv4Addr,
    },
    /// The target itself answered ICMP Echo Reply.
    Reached {
        /// Echoed payload returned by the target.
        payload: Vec<u8>,
    },
}

/// A future returned by [RewriteHost].
pub type PeerFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'static>>;

/// What the engine needs from the node side.
///
/// The Linux daemon implements this over `latchet_core::Node`; the packet-mode
/// C ABI implements it over `latchet::Node`. Nothing in the engine knows which
/// one is in use.
pub trait RewriteHost: Send + Sync + 'static {
    /// Maps a virtual destination to the node target that serves it.
    ///
    /// Returning `None` refuses the flow; the local application then gets a
    /// reset or its datagram is dropped.
    fn resolve(&self, address: IpAddr, port: u16, proto: Proto) -> Option<RewriteTarget>;

    /// Opens a TCP stream to `port` on `target`.
    fn dial_tcp(&self, target: RewriteTarget, port: u16) -> PeerFuture<Box<dyn PeerStream>>;

    /// Opens one UDP association to `port` on `target`.
    fn open_udp(&self, target: RewriteTarget, port: u16) -> PeerFuture<UdpAssociation>;

    /// The measured path to the visible peer behind `address`.
    fn peer_route(&self, _address: IpAddr) -> Option<PeerRoute> {
        None
    }

    /// Sends one session ping to the node behind `address`, if the address is
    /// a visible peer. The default refuses every address, so a host that does
    /// not support ping keeps the engine's previous behaviour.
    fn ping(&self, _address: IpAddr) -> Option<PeerFuture<()>> {
        None
    }

    /// Sends one ICMPv4 echo to an off-network destination through a router node,
    /// returning the echoed payload when the destination answers.
    fn ping_routed(
        &self,
        _destination: Ipv4Addr,
        _id: u16,
        _seq: u16,
        _payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        None
    }

    /// Returns the Latchet path to the exit router covering `destination` when
    /// a route explicitly allows `icmp`.
    fn routed_icmp_path(&self, _destination: Ipv4Addr) -> Option<RoutedIcmpPath> {
        None
    }

    /// Sends one session ping to the exit router serving `destination`, used
    /// when a traceroute probe expires at the exit router hop itself.
    fn ping_exit(&self, _destination: Ipv4Addr) -> Option<PeerFuture<()>> {
        None
    }

    /// Sends one TTL-limited traceroute probe through the exit router serving
    /// `destination`, returning either an intermediate router's Time Exceeded
    /// address or the target's echo reply payload.
    fn probe_routed(
        &self,
        _destination: Ipv4Addr,
        _id: u16,
        _seq: u16,
        _ttl: u8,
        _payload: Vec<u8>,
    ) -> Option<PeerFuture<RoutedProbeReply>> {
        None
    }

    /// Answers one UDP datagram in this process, or returns `None` to send it
    /// through the node.
    ///
    /// The daemon uses this for the name answerer: a query to the reserved DNS
    /// address is answered here and never becomes a node flow. The default
    /// sends every datagram to the node.
    fn serve_udp(&self, _destination: SocketAddr, _payload: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Limits and addresses of one rewrite terminator.
#[derive(Debug, Clone)]
pub struct RewriteConfig {
    /// Address assigned to the virtual interface; it is the destination of the
    /// packets written back into the device.
    pub nic_address: Ipv4Addr,
    /// Address the local kernel listeners bind.
    ///
    /// On a real device this is the interface address. Tests point it at the
    /// loopback address, because an unassigned address cannot be bound.
    pub listen_address: Ipv4Addr,
    /// Optional IPv6 address assigned to the virtual interface for IPv6 overlay traffic.
    pub nic_address_v6: Option<Ipv6Addr>,
    /// Optional IPv6 address the local kernel listeners bind; defaults to `nic_address_v6`.
    pub listen_address_v6: Option<Ipv6Addr>,
    /// Base of the /64 range used for synthetic IPv6 flow identities.
    pub flow_identity_base_v6: Ipv6Addr,
    /// First address the fake app-side identities are allocated from.
    ///
    /// The host routes the whole identity range into the virtual interface in
    /// both directions, so the kernel's replies come back out of the device
    /// instead of being delivered locally.
    pub flow_identity_base: Ipv4Addr,
    /// Prefix length of the fake identity range.
    pub flow_identity_prefix: u8,
    /// Largest IP packet the interface carries.
    pub mtu: usize,
    /// Maximum number of TCP flows tracked at once.
    pub max_tcp_flows: usize,
    /// Maximum number of UDP flows tracked at once.
    pub max_udp_flows: usize,
    /// How long a TCP flow with no traffic is kept, in milliseconds.
    pub tcp_idle_ms: u64,
    /// How long a UDP flow with no datagrams is kept, in milliseconds.
    pub udp_idle_ms: u64,
    /// How long a finished TCP flow is kept so its FIN or RST still reaches the
    /// application, in milliseconds.
    pub done_grace_ms: u64,
    /// Largest number of packets queued for the device between two polls.
    pub max_queued_packets: usize,
    /// The local block whose relay hop range traceroute replies come from, or
    /// `None` for the fixed hop range.
    pub relay_hop_block: Option<crate::block::LocalBlock>,
}

impl RewriteConfig {
    /// Default limits for a node with the given virtual-interface address.
    pub fn new(nic_address: Ipv4Addr) -> Self {
        Self {
            nic_address,
            listen_address: nic_address,
            nic_address_v6: None,
            listen_address_v6: None,
            flow_identity_base_v6: crate::mapping::FLOW_IDENTITY_IPV6_NET,
            flow_identity_base: crate::mapping::FLOW_IDENTITY_CIDR.network(),
            flow_identity_prefix: crate::mapping::FLOW_IDENTITY_CIDR.prefix(),
            mtu: 1500,
            max_tcp_flows: 1024,
            max_udp_flows: 128,
            tcp_idle_ms: 600_000,
            udp_idle_ms: 120_000,
            done_grace_ms: 10_000,
            max_queued_packets: 1024,
            relay_hop_block: None,
        }
    }

    /// The address a relay answers traceroute probes from.
    fn relay_hop(&self, relay: &str) -> Ipv4Addr {
        match self.relay_hop_block {
            Some(block) => block.relay_hop(relay),
            None => latchet_proto::naming::relay_representative_address(relay),
        }
    }

    /// Checks the values the engine relies on.
    pub fn validate(&self) -> Result<(), RewriteConfigError> {
        if self.nic_address.is_unspecified() || self.nic_address.is_broadcast() {
            return Err(RewriteConfigError::NicAddress);
        }
        if self.listen_address.is_unspecified() || self.listen_address.is_broadcast() {
            return Err(RewriteConfigError::ListenAddress);
        }
        if let Some(v6) = self.nic_address_v6 {
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(RewriteConfigError::NicAddress);
            }
            if let Some(listen_v6) = self.listen_address_v6 {
                if listen_v6.is_unspecified() || listen_v6.is_multicast() {
                    return Err(RewriteConfigError::ListenAddress);
                }
            }
            if self.flow_identity_base_v6.is_unspecified()
                || self.flow_identity_base_v6.is_multicast()
            {
                return Err(RewriteConfigError::FlowIdentity);
            }
            if self.mtu < IPV6_MIN_MTU {
                return Err(RewriteConfigError::Mtu);
            }
        }
        if self.flow_identity_prefix > 24 {
            return Err(RewriteConfigError::FlowIdentityPrefix);
        }
        if self.flow_identity_base.is_unspecified() || self.flow_identity_base.is_broadcast() {
            return Err(RewriteConfigError::FlowIdentity);
        }
        if !(576..=9216).contains(&self.mtu) {
            return Err(RewriteConfigError::Mtu);
        }
        if self.max_tcp_flows == 0 || self.max_udp_flows == 0 || self.max_queued_packets == 0 {
            return Err(RewriteConfigError::Limits);
        }
        if self.tcp_idle_ms == 0 || self.udp_idle_ms == 0 || self.done_grace_ms == 0 {
            return Err(RewriteConfigError::Timeouts);
        }
        Ok(())
    }

    /// The largest number of addresses the identity range holds.
    fn flow_identity_slots(&self) -> u32 {
        1u32 << (32 - self.flow_identity_prefix)
    }
}

/// A rejected [RewriteConfig].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RewriteConfigError {
    #[error("the virtual interface address must not be the unspecified or broadcast address")]
    NicAddress,
    #[error("the listener address must not be the unspecified or broadcast address")]
    ListenAddress,
    #[error("the flow identity range must be /24 or longer")]
    FlowIdentityPrefix,
    #[error("the flow identity base must not be the unspecified or broadcast address")]
    FlowIdentity,
    #[error("mtu must be between 576 and 9216")]
    Mtu,
    #[error("flow and packet limits must be greater than zero")]
    Limits,
    #[error("timeouts must be greater than zero")]
    Timeouts,
}

/// State of one terminated TCP flow.
struct TcpFlow {
    /// Local application endpoint (source of its packets).
    app: SocketAddr,
    /// Original destination: the peer as the application named it.
    remote: SocketAddr,
    /// Fake identity address that makes the kernel's replies leave the device.
    fake_ip: IpAddr,
    /// Local listener port the kernel connection was sent to.
    listener_port: u16,
    /// True until the upstream dial succeeded and the kernel SYN was sent.
    connecting: bool,
    /// Stops the bridging task and closes the kernel socket with a reset.
    abort: mpsc::Sender<()>,
    last_active_ms: u64,
    done_at: Option<u64>,
}

/// State of one directly handled UDP flow.
struct UdpFlow {
    /// Datagrams on their way to the node association.
    to_network: mpsc::Sender<Vec<u8>>,
    /// Stops the association task.
    abort: mpsc::Sender<()>,
    last_active_ms: u64,
}

/// What a flow task sends back to the engine.
enum Message {
    /// The upstream connection was accepted; the rewritten SYN may now go to
    /// the kernel so the application sees a completed handshake.
    TcpSyn {
        app: SocketAddr,
        remote: SocketAddr,
        syn: Vec<u8>,
    },
    /// The upstream connection was refused; reset the application.
    TcpReject {
        app: SocketAddr,
        remote: SocketAddr,
        reset: Vec<u8>,
    },
    /// The upstream dial timed out; stay silent so the application times out.
    TcpDrop { app: SocketAddr, remote: SocketAddr },
    /// The kernel connection (or its node stream) ended.
    TcpDone { app: SocketAddr, remote: SocketAddr },
    /// One datagram arrived from the network.
    UdpReply {
        app: SocketAddr,
        remote: SocketAddr,
        payload: Vec<u8>,
    },
    /// The UDP association task ended.
    UdpDone { app: SocketAddr, remote: SocketAddr },
    /// A session ping or traceroute probe finished; the reply is written if
    /// answered inside the deadline.
    PingDone {
        slot: (IpAddr, u8),
        reply: Option<Vec<u8>>,
    },
}

/// The system-stack termination engine.
pub struct RewriteTerminator {
    config: RewriteConfig,
    host: Arc<dyn RewriteHost>,
    runtime: tokio::runtime::Handle,
    out: Vec<Vec<u8>>,
    messages: mpsc::Receiver<Message>,
    message_tx: mpsc::Sender<Message>,
    /// Messages a flow task could not queue because the queue was full.
    dropped_messages: Arc<AtomicU64>,
    /// app endpoint -> remote endpoint -> flow.
    tcp: HashMap<(SocketAddr, SocketAddr), TcpFlow>,
    /// Fake identity and app port -> flow key, for the kernel's packets.
    ///
    /// The identity address is allocated exclusively to one live flow, so this
    /// pair is unique even when two local sockets use the same source port on
    /// different local addresses.
    tcp_by_identity: HashMap<(IpAddr, u16), (SocketAddr, SocketAddr)>,
    /// Identities currently handed out, for an O(1) allocation check.
    used_identities: HashSet<IpAddr>,
    udp: HashMap<(SocketAddr, SocketAddr), UdpFlow>,
    next_identity: u32,
    next_identity_v6: u32,
    total_tcp_flows: u64,
    total_udp_flows: u64,
    /// Echo/probe requests in flight per `(destination, ttl_tag)` slot and in
    /// total, so a flood cannot occupy every session slot. Ordinary ping uses
    /// `ttl_tag == 0`; traceroute probes use their IPv4 TTL (`1..=30`).
    pings: HashMap<(IpAddr, u8), u8>,
    pings_in_flight: u32,
    dropped: u64,
    /// Earliest expiry deadline across `tcp` and `udp` (conservative lower bound).
    next_expiry_ms: Option<u64>,
}

impl RewriteTerminator {
    /// Creates a terminator. The handle must belong to a running tokio runtime:
    /// flow tasks and their kernel listeners are spawned on it.
    pub fn new(
        config: RewriteConfig,
        host: Arc<dyn RewriteHost>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self, RewriteConfigError> {
        config.validate()?;
        let (message_tx, messages) = mpsc::channel(MESSAGE_QUEUE);
        Ok(Self {
            config,
            host,
            runtime,
            out: Vec::new(),
            messages,
            message_tx,
            dropped_messages: Arc::new(AtomicU64::new(0)),
            tcp: HashMap::new(),
            tcp_by_identity: HashMap::new(),
            used_identities: HashSet::new(),
            udp: HashMap::new(),
            next_identity: 0,
            next_identity_v6: 1,
            total_tcp_flows: 0,
            total_udp_flows: 0,
            pings: HashMap::new(),
            pings_in_flight: 0,
            dropped: 0,
            next_expiry_ms: None,
        })
    }

    /// The configured packet size limit.
    pub fn mtu(&self) -> usize {
        self.config.mtu
    }

    /// Number of flows currently tracked (TCP and UDP).
    pub fn active_flows(&self) -> usize {
        self.tcp.len() + self.udp.len()
    }

    /// True while any TCP/UDP flow or ICMP ping/probe is in flight.
    pub fn has_pending_work(&self) -> bool {
        self.active_flows() > 0 || self.pings_in_flight > 0
    }

    /// Counters for the report: (TCP flows opened, UDP flows opened, dropped
    /// packets and dropped flow messages).
    pub fn counters(&self) -> (u64, u64, u64) {
        (
            self.total_tcp_flows,
            self.total_udp_flows,
            self.dropped
                .saturating_add(self.dropped_messages.load(Ordering::Relaxed)),
        )
    }

    /// Takes one captured packet from the virtual interface.
    ///
    /// Unfragmented IPv4 (20-byte header) and IPv6 (40-byte fixed header, no
    /// extension headers) packets are handled; everything else is dropped.
    pub fn ingest(&mut self, packet: &[u8], now_ms: u64) {
        if packet.is_empty() {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        match packet[0] >> 4 {
            4 => self.ingest_v4(packet, now_ms),
            6 => self.ingest_v6(packet, now_ms),
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    fn ingest_v4(&mut self, packet: &[u8], now_ms: u64) {
        let Some(header) = Ipv4Header::parse(packet) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let payload = &packet[IPV4_HEADER_LEN..usize::from(header.total_len)];
        // A traceroute probe carries a small TTL. It never becomes an
        // application flow: the node answers it from the measured path.
        if header.ttl != 64 {
            if let Some(route) = self.host.peer_route(IpAddr::V4(header.destination)) {
                let hops = if route.relay.is_some() { 2 } else { 1 };
                if u16::from(header.ttl) <= hops {
                    self.ingest_probe(&header, payload, route);
                    return;
                }
            } else if header.ttl > 0 && header.ttl <= MAX_TRACEROUTE_TTL {
                let is_probe = match header.protocol {
                    IPPROTO_ICMP | IPPROTO_UDP => true,
                    IPPROTO_TCP => TcpHeader::parse(payload).is_some_and(|tcp| {
                        (tcp.flags & TCP_SYN) != 0 && (tcp.flags & TCP_ACK) == 0
                    }),
                    _ => false,
                };
                if is_probe {
                    if let Some(routed) = self.host.routed_icmp_path(header.destination) {
                        self.ingest_routed_probe(&header, payload, routed);
                        return;
                    }
                }
            }
        }
        match header.protocol {
            IPPROTO_TCP => self.ingest_tcp(header, payload, now_ms),
            IPPROTO_UDP => self.ingest_udp(&header, payload, now_ms),
            IPPROTO_ICMP => self.ingest_icmp(&header, payload),
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    fn ingest_v6(&mut self, packet: &[u8], now_ms: u64) {
        let Some(header) = Ipv6Header::parse(packet) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        // Multicast (router solicitations, MLD) and unspecified packets are
        // generated by the host stack on a new interface; ignore them quietly.
        if header.source.is_multicast()
            || header.destination.is_multicast()
            || header.source.is_unspecified()
            || header.destination.is_unspecified()
        {
            return;
        }
        let payload = &packet[IPV6_HEADER_LEN..IPV6_HEADER_LEN + usize::from(header.payload_len)];
        if header.hop_limit != 64 {
            if let Some(route) = self.host.peer_route(IpAddr::V6(header.destination)) {
                let hops = if route.relay.is_some() { 2 } else { 1 };
                if u16::from(header.hop_limit) <= hops {
                    self.ingest_probe_v6(&header, packet, payload, route);
                    return;
                }
            }
        }
        match header.next_header {
            IPPROTO_TCP => self.ingest_tcp_v6(header, payload, now_ms),
            IPPROTO_UDP => self.ingest_udp_v6(&header, payload, now_ms),
            IPPROTO_ICMPV6 => self.ingest_icmpv6(&header, payload),
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Makes progress: drains flow messages, expires flows and hands the packets
    /// to be written into the virtual interface to `out`.
    ///
    /// `out` must be called with whole IPv4 packets only.
    pub fn poll(&mut self, now_ms: u64, out: &mut dyn FnMut(&[u8])) {
        self.drain_messages(now_ms);
        if self
            .next_expiry_ms
            .is_some_and(|deadline| now_ms >= deadline)
        {
            self.expire(now_ms);
        }
        for packet in self.out.drain(..) {
            out(&packet);
        }
    }

    /// When [poll](Self::poll) should be called again if no packet arrives.
    pub fn poll_at(&self, now_ms: u64) -> Option<u64> {
        let deadline = self.next_expiry_ms?;
        if deadline > now_ms {
            return Some(deadline);
        }
        let mut next: Option<u64> = None;
        for flow in self.tcp.values() {
            let deadline = self.tcp_deadline(flow);
            next = Some(next.map_or(deadline, |current| current.min(deadline)));
        }
        for flow in self.udp.values() {
            let deadline = self.udp_deadline(flow);
            next = Some(next.map_or(deadline, |current| current.min(deadline)));
        }
        next.filter(|deadline| *deadline > now_ms)
    }

    fn tcp_deadline(&self, flow: &TcpFlow) -> u64 {
        match flow.done_at {
            Some(done) => done.saturating_add(self.config.done_grace_ms),
            None => flow.last_active_ms.saturating_add(self.config.tcp_idle_ms),
        }
    }

    fn udp_deadline(&self, flow: &UdpFlow) -> u64 {
        flow.last_active_ms.saturating_add(self.config.udp_idle_ms)
    }

    fn note_expiry(&mut self, deadline: u64) {
        self.next_expiry_ms = Some(
            self.next_expiry_ms
                .map_or(deadline, |current| current.min(deadline)),
        );
    }

    fn clear_expiry_if_empty(&mut self) {
        if self.tcp.is_empty() && self.udp.is_empty() {
            self.next_expiry_ms = None;
        }
    }

    fn drain_messages(&mut self, now_ms: u64) {
        while let Ok(message) = self.messages.try_recv() {
            self.handle_message(message, now_ms);
        }
    }

    fn handle_message(&mut self, message: Message, now_ms: u64) {
        match message {
            Message::TcpSyn { app, remote, syn } => {
                if let Some(flow) = self.tcp.get_mut(&(app, remote)) {
                    flow.connecting = false;
                    flow.last_active_ms = now_ms;
                    self.queue(syn);
                }
            }
            Message::TcpReject { app, remote, reset } => {
                if let Some(flow) = self.tcp.remove(&(app, remote)) {
                    self.tcp_by_identity
                        .remove(&(flow.fake_ip, flow.app.port()));
                    self.used_identities.remove(&flow.fake_ip);
                    let _ = flow.abort.try_send(());
                    self.clear_expiry_if_empty();
                }
                self.queue(reset);
            }
            Message::TcpDrop { app, remote } => {
                if let Some(flow) = self.tcp.remove(&(app, remote)) {
                    self.tcp_by_identity
                        .remove(&(flow.fake_ip, flow.app.port()));
                    self.used_identities.remove(&flow.fake_ip);
                    let _ = flow.abort.try_send(());
                    self.clear_expiry_if_empty();
                }
            }
            Message::TcpDone { app, remote } => {
                if let Some(flow) = self.tcp.get_mut(&(app, remote)) {
                    let done = *flow.done_at.get_or_insert(now_ms);
                    let deadline = done.saturating_add(self.config.done_grace_ms);
                    self.note_expiry(deadline);
                }
            }
            Message::UdpReply {
                app,
                remote,
                payload,
            } => {
                if let Some(flow) = self.udp.get_mut(&(app, remote)) {
                    flow.last_active_ms = now_ms;
                    if let Some(packet) = build_udp_packet(remote, app, &payload) {
                        self.queue(packet);
                    }
                }
            }
            Message::PingDone { slot, reply } => {
                if let Some(count) = self.pings.get_mut(&slot) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.pings.remove(&slot);
                    }
                }
                self.pings_in_flight = self.pings_in_flight.saturating_sub(1);
                if let Some(reply) = reply {
                    self.queue(reply);
                }
            }
            Message::UdpDone { app, remote } => {
                if self.udp.remove(&(app, remote)).is_some() {
                    self.clear_expiry_if_empty();
                }
            }
        }
    }

    fn expire(&mut self, now_ms: u64) {
        let mut expired_tcp = Vec::new();
        let mut next: Option<u64> = None;
        for (key, flow) in &self.tcp {
            let deadline = self.tcp_deadline(flow);
            if now_ms >= deadline {
                expired_tcp.push(*key);
            } else {
                next = Some(next.map_or(deadline, |current| current.min(deadline)));
            }
        }
        for key in expired_tcp {
            if let Some(flow) = self.tcp.remove(&key) {
                self.tcp_by_identity
                    .remove(&(flow.fake_ip, flow.app.port()));
                self.used_identities.remove(&flow.fake_ip);
                let _ = flow.abort.try_send(());
            }
        }
        let mut expired_udp = Vec::new();
        for (key, flow) in &self.udp {
            let deadline = self.udp_deadline(flow);
            if now_ms >= deadline {
                expired_udp.push(*key);
            } else {
                next = Some(next.map_or(deadline, |current| current.min(deadline)));
            }
        }
        for key in expired_udp {
            if let Some(flow) = self.udp.remove(&key) {
                let _ = flow.abort.try_send(());
            }
        }
        self.next_expiry_ms = next;
    }

    fn queue(&mut self, packet: Vec<u8>) {
        if self.out.len() >= self.config.max_queued_packets {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.out.push(packet);
    }

    fn ingest_tcp(&mut self, header: Ipv4Header, payload: &[u8], now_ms: u64) {
        let Some(tcp) = TcpHeader::parse(payload) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let src = SocketAddr::from((header.source, tcp.source_port));
        let dst = SocketAddr::from((header.destination, tcp.destination_port));

        // A packet the kernel sent to a fake identity: relay it to the
        // application with the original server address.
        if header.source == self.config.nic_address {
            if let Some(key) = self
                .tcp_by_identity
                .get(&(IpAddr::V4(header.destination), tcp.destination_port))
                .copied()
            {
                if let Some(flow) = self.tcp.get_mut(&key) {
                    // Only the kernel listener of this flow may speak for it;
                    // another local process sending from the same address
                    // must not inject data into the stream.
                    if tcp.source_port != flow.listener_port {
                        self.dropped = self.dropped.saturating_add(1);
                        return;
                    }
                    flow.last_active_ms = now_ms;
                    if let Some(rewritten) =
                        rewrite_tcp(&header, &tcp, flow.remote, flow.app, tcp.payload(payload))
                    {
                        self.queue(rewritten);
                    }
                }
                return;
            }
        }

        let key = (src, dst);
        if tcp.flags & TCP_SYN != 0 && tcp.flags & TCP_ACK == 0 {
            // A new flow, or a retransmitted SYN for one that already exists:
            // both are answered by rewriting the SYN for the kernel listener.
            if let Some(flow) = self.tcp.get(&key) {
                if flow.connecting {
                    // The upstream dial is still in flight; the kernel has not
                    // seen a SYN yet, so a retransmit must not open a second one.
                    return;
                }
                let kernel_peer = SocketAddr::from((flow.fake_ip, src.port()));
                let kernel_local = SocketAddr::from((self.config.nic_address, flow.listener_port));
                if let Some(rewritten) = rewrite_tcp(
                    &header,
                    &tcp,
                    kernel_peer,
                    kernel_local,
                    tcp.payload(payload),
                ) {
                    self.queue(rewritten);
                }
                return;
            }
            self.open_tcp_flow(&header, &tcp, src, dst, payload, now_ms);
            return;
        }

        if let Some(flow) = self.tcp.get_mut(&key) {
            flow.last_active_ms = now_ms;
            let kernel_peer = SocketAddr::from((flow.fake_ip, src.port()));
            let kernel_local = SocketAddr::from((self.config.nic_address, flow.listener_port));
            if let Some(rewritten) = rewrite_tcp(
                &header,
                &tcp,
                kernel_peer,
                kernel_local,
                tcp.payload(payload),
            ) {
                self.queue(rewritten);
            }
            return;
        }

        // No flow for a packet in the middle of a connection: answer with a
        // reset so the application does not wait for a timeout.
        if let Some(reset) = tcp_reset(&header, &tcp, payload.len()) {
            self.queue(reset);
        }
    }

    fn open_tcp_flow(
        &mut self,
        header: &Ipv4Header,
        tcp: &TcpHeader,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        now_ms: u64,
    ) {
        if self.tcp.len() >= self.config.max_tcp_flows {
            self.dropped = self.dropped.saturating_add(1);
            if let Some(reset) = tcp_reset(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        }
        let Some(target) =
            self.host
                .resolve(IpAddr::V4(header.destination), dst.port(), Proto::Tcp)
        else {
            if let Some(reset) = tcp_reset(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        };
        let Some(fake_ip) = self.allocate_identity().map(IpAddr::V4) else {
            self.dropped = self.dropped.saturating_add(1);
            if let Some(reset) = tcp_reset(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        };
        let listener = match std::net::TcpListener::bind((self.config.listen_address, 0)) {
            Ok(listener) => listener,
            Err(error) => {
                debug!(%error, "the rewrite listener could not be bound");
                if let Some(reset) = tcp_reset(header, tcp, 0) {
                    self.queue(reset);
                }
                return;
            }
        };
        if let Err(error) = listener.set_nonblocking(true) {
            debug!(%error, "the rewrite listener could not be made non-blocking");
            if let Some(reset) = tcp_reset(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        }
        let Ok(listener_port) = listener.local_addr().map(|address| address.port()) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        // The kernel connection's remote side is a fake identity address with
        // the application's source port, so kernel replies are routed back into
        // the device and can be found by (identity, app port).
        let kernel_peer = SocketAddr::from((fake_ip, src.port()));
        let kernel_local = SocketAddr::from((self.config.nic_address, listener_port));
        let (abort, mut abort_rx) = mpsc::channel::<()>(1);
        let message_tx = self.message_tx.clone();
        let dropped_messages = Arc::clone(&self.dropped_messages);
        let runtime = self.runtime.clone();
        let host = Arc::clone(&self.host);
        let port = dst.port();
        let Some(syn) = rewrite_tcp(header, tcp, kernel_peer, kernel_local, payload) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let reset = tcp_reset(header, tcp, 0);
        runtime.spawn(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    debug!(%error, "the rewrite listener could not be registered");
                    send_control(
                        &message_tx,
                        &dropped_messages,
                        Message::TcpDone {
                            app: src,
                            remote: dst,
                        },
                    )
                    .await;
                    return;
                }
            };
            // Dial before the kernel completes its handshake: a refused or
            // unreachable peer then reaches the application as ECONNREFUSED or
            // a connect timeout, not as a short-lived success.
            let dialed = tokio::select! {
                dialed = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    host.dial_tcp(target, port),
                ) => dialed,
                _ = abort_rx.recv() => return,
            };
            let mut stream = match dialed {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    debug!(%error, "the rewrite flow could not reach its peer");
                    if dial_should_stay_silent(&error) {
                        send_control(
                            &message_tx,
                            &dropped_messages,
                            Message::TcpDrop {
                                app: src,
                                remote: dst,
                            },
                        )
                        .await;
                        return;
                    }
                    if let Some(reset) = reset {
                        send_control(
                            &message_tx,
                            &dropped_messages,
                            Message::TcpReject {
                                app: src,
                                remote: dst,
                                reset,
                            },
                        )
                        .await;
                    } else {
                        send_control(
                            &message_tx,
                            &dropped_messages,
                            Message::TcpDrop {
                                app: src,
                                remote: dst,
                            },
                        )
                        .await;
                    }
                    return;
                }
                Err(_) => {
                    // The session dial timed out. Staying silent makes the
                    // application's connect time out instead of pretending the
                    // peer refused it.
                    send_control(
                        &message_tx,
                        &dropped_messages,
                        Message::TcpDrop {
                            app: src,
                            remote: dst,
                        },
                    )
                    .await;
                    return;
                }
            };
            if !send_control(
                &message_tx,
                &dropped_messages,
                Message::TcpSyn {
                    app: src,
                    remote: dst,
                    syn,
                },
            )
            .await
            {
                return;
            }
            // The listener is reachable by any local process, and by any host
            // that can route to the device address, while the rewritten SYN is
            // in flight. Only the kernel connection carrying the rewritten flow
            // comes from its fake identity and the application's port; anything
            // else would borrow this node's identity, so it is closed unbridged.
            let accepted = loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    _ = abort_rx.recv() => return,
                };
                match accepted {
                    Ok((_, from)) if from != kernel_peer => {
                        debug!(%from, "a connection to a rewrite listener was not the flow's own");
                    }
                    other => break other,
                }
            };
            let Ok((mut kernel, _)) = accepted else {
                send_control(
                    &message_tx,
                    &dropped_messages,
                    Message::TcpDone {
                        app: src,
                        remote: dst,
                    },
                )
                .await;
                return;
            };
            // Either the copy finishes or the engine aborts the flow; in both
            // cases the accepted socket is dropped at the end of the task, which
            // closes the kernel side with a FIN.
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut kernel, &mut stream) => {}
                _ = abort_rx.recv() => {}
            }
            send_control(
                &message_tx,
                &dropped_messages,
                Message::TcpDone {
                    app: src,
                    remote: dst,
                },
            )
            .await;
        });
        self.tcp.insert(
            (src, dst),
            TcpFlow {
                app: src,
                remote: dst,
                fake_ip,
                listener_port,
                connecting: true,
                abort,
                last_active_ms: now_ms,
                done_at: None,
            },
        );
        self.used_identities.insert(fake_ip);
        self.tcp_by_identity
            .insert((fake_ip, src.port()), (src, dst));
        self.total_tcp_flows = self.total_tcp_flows.saturating_add(1);
        self.note_expiry(now_ms.saturating_add(self.config.tcp_idle_ms));
    }

    fn ingest_udp(&mut self, header: &Ipv4Header, payload: &[u8], now_ms: u64) {
        let Some(udp) = UdpHeader::parse(payload) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let src = SocketAddr::from((header.source, udp.source_port));
        let dst = SocketAddr::from((header.destination, udp.destination_port));
        let key = (src, dst);
        let datagram = udp.datagram(payload).to_vec();
        if let Some(reply) = self.host.serve_udp(dst, &datagram) {
            if let Some(packet) = build_udp_packet(dst, src, &reply) {
                self.queue(packet);
            }
            return;
        }
        if let Some(flow) = self.udp.get_mut(&key) {
            flow.last_active_ms = now_ms;
            if flow.to_network.try_send(datagram).is_err() {
                self.dropped = self.dropped.saturating_add(1);
            }
            return;
        }
        if self.udp.len() >= self.config.max_udp_flows {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let Some(target) =
            self.host
                .resolve(IpAddr::V4(header.destination), dst.port(), Proto::Udp)
        else {
            // Nothing stands behind the address: say so at once, as a host
            // without a listener would, instead of letting the sender wait.
            self.dropped = self.dropped.saturating_add(1);
            if let Some(error) = icmp_error(header, payload, header.destination, 3, 3) {
                self.queue(error);
            }
            return;
        };
        let (abort, mut abort_rx) = mpsc::channel::<()>(1);
        let message_tx = self.message_tx.clone();
        let dropped_messages = Arc::clone(&self.dropped_messages);
        let runtime = self.runtime.clone();
        let host = Arc::clone(&self.host);
        let port = dst.port();
        let (to_network, mut from_app) = mpsc::channel::<Vec<u8>>(FLOW_QUEUE);
        runtime.spawn(async move {
            let association = tokio::select! {
                opened = host.open_udp(target, port) => opened,
                _ = abort_rx.recv() => return,
            };
            let mut association = match association {
                Ok(association) => association,
                Err(_) => {
                    send_control(
                        &message_tx,
                        &dropped_messages,
                        Message::UdpDone {
                            app: src,
                            remote: dst,
                        },
                    )
                    .await;
                    return;
                }
            };
            loop {
                tokio::select! {
                    _ = abort_rx.recv() => break,
                    from_app = from_app.recv() => match from_app {
                        Some(payload) => {
                            if association.to_network.send(payload).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    received = association.from_network.recv() => match received {
                        Some(payload) => {
                            try_send_message(
                                &message_tx,
                                &dropped_messages,
                                Message::UdpReply {
                                    app: src,
                                    remote: dst,
                                    payload,
                                },
                            );
                        }
                        None => break,
                    },
                }
            }
            send_control(
                &message_tx,
                &dropped_messages,
                Message::UdpDone {
                    app: src,
                    remote: dst,
                },
            )
            .await;
        });
        if to_network.try_send(datagram).is_ok() {
            self.udp.insert(
                key,
                UdpFlow {
                    to_network,
                    abort,
                    last_active_ms: now_ms,
                },
            );
            self.total_udp_flows = self.total_udp_flows.saturating_add(1);
            self.note_expiry(now_ms.saturating_add(self.config.udp_idle_ms));
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    fn ingest_icmp(&mut self, header: &Ipv4Header, payload: &[u8]) {
        const PER_DESTINATION: u8 = 4;
        const TOTAL: u32 = 64;
        let Some(echo) = IcmpEcho::parse(payload) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let destination = IpAddr::V4(header.destination);
        let slot = (destination, 0u8);
        if let Some(ping) = self.host.ping(destination) {
            let in_flight = self.pings.get(&slot).copied().unwrap_or(0);
            if in_flight >= PER_DESTINATION || self.pings_in_flight >= TOTAL {
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
            let Some(reply) = build_icmp_reply(header, &echo) else {
                self.dropped = self.dropped.saturating_add(1);
                return;
            };
            self.start_ping(destination, ping, reply);
            return;
        }
        let id = u16::from_be_bytes(echo.id);
        let seq = u16::from_be_bytes(echo.sequence);
        let Some(routed) =
            self.host
                .ping_routed(header.destination, id, seq, echo.payload.to_vec())
        else {
            // Neither a visible peer nor an ICMP-enabled routed target: stay silent.
            return;
        };
        let in_flight = self.pings.get(&slot).copied().unwrap_or(0);
        if in_flight >= PER_DESTINATION || self.pings_in_flight >= TOTAL {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        *self.pings.entry(slot).or_insert(0) += 1;
        self.pings_in_flight += 1;
        let tx = self.message_tx.clone();
        let header_copy = *header;
        let id_bytes = echo.id;
        let seq_bytes = echo.sequence;
        self.runtime.spawn(async move {
            // The exit node enforces a 1 s ICMP timeout; allow extra headroom
            // for the session round trip so a late-arriving exit reply is not cut off.
            let reply = match tokio::time::timeout(std::time::Duration::from_secs(2), routed).await
            {
                Ok(Ok(reply_payload)) => {
                    let reply_echo = IcmpEcho {
                        id: id_bytes,
                        sequence: seq_bytes,
                        payload: &reply_payload,
                    };
                    build_icmp_reply(&header_copy, &reply_echo)
                }
                _ => None,
            };
            let _ = tx.send(Message::PingDone { slot, reply }).await;
        });
    }

    /// Starts one ping whose reply packet is written only if the peer answers.
    fn start_ping(&mut self, destination: IpAddr, ping: PeerFuture<()>, reply: Vec<u8>) -> bool {
        self.start_ping_slot((destination, 0), ping, reply)
    }

    fn start_ping_slot(
        &mut self,
        slot: (IpAddr, u8),
        ping: PeerFuture<()>,
        reply: Vec<u8>,
    ) -> bool {
        const PER_DESTINATION: u8 = 4;
        const TOTAL: u32 = 64;
        let in_flight = self.pings.get(&slot).copied().unwrap_or(0);
        if in_flight >= PER_DESTINATION || self.pings_in_flight >= TOTAL {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        *self.pings.entry(slot).or_insert(0) += 1;
        self.pings_in_flight += 1;
        let tx = self.message_tx.clone();
        self.runtime.spawn(async move {
            let answered = tokio::time::timeout(std::time::Duration::from_secs(1), ping)
                .await
                .is_ok_and(|result| result.is_ok());
            let _ = tx
                .send(Message::PingDone {
                    slot,
                    reply: answered.then_some(reply),
                })
                .await;
        });
        true
    }

    /// Handles a traceroute probe (ICMP, UDP, or TCP SYN) toward an off-network
    /// destination covered by an `icmp`-enabled exit route.
    fn ingest_routed_probe(&mut self, header: &Ipv4Header, payload: &[u8], routed: RoutedIcmpPath) {
        const PER_HOP: u8 = 4;
        const TOTAL: u32 = 64;
        let dest = IpAddr::V4(header.destination);
        let slot = (dest, header.ttl);
        let hops = routed.latchet_hops();

        // Validate the probe payload before spending any session work.
        let (id, seq, echo_payload, echo_ids, tcp_hdr) = match header.protocol {
            IPPROTO_ICMP => {
                let Some(echo) = IcmpEcho::parse(payload) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                (
                    u16::from_be_bytes(echo.id),
                    u16::from_be_bytes(echo.sequence),
                    echo.payload.to_vec(),
                    Some((echo.id, echo.sequence)),
                    None,
                )
            }
            IPPROTO_UDP => {
                if payload.len() < UDP_HEADER_LEN {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                }
                let src_port = u16::from_be_bytes([payload[0], payload[1]]);
                let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
                (src_port, dst_port, Vec::new(), None, None)
            }
            IPPROTO_TCP => {
                let Some(tcp) = TcpHeader::parse(payload) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                let seq = u32::from_be_bytes(tcp.seq) as u16;
                (tcp.source_port, seq, Vec::new(), None, Some(tcp))
            }
            _ => {
                self.dropped = self.dropped.saturating_add(1);
                return;
            }
        };

        // Case 1: probe expires at the relay hop before reaching the exit router.
        if header.ttl < hops {
            if let Some(relay) = routed.relay.as_ref() {
                let source = self.config.relay_hop(relay.as_str());
                if let Some(error) = icmp_error(header, payload, source, 11, 0) {
                    self.queue(error);
                }
            }
            return;
        }

        // Case 2: probe expires at the exit router itself. Measure the real
        // Latchet session RTT via session ping, then answer Time Exceeded from
        // the exit router's overlay address.
        if header.ttl == hops {
            let Some(router_ip) = routed.router_ip else {
                return;
            };
            let Some(ping) = self.host.ping_exit(header.destination) else {
                return;
            };
            if let Some(error) = icmp_error(header, payload, router_ip, 11, 0) {
                self.start_ping_slot(slot, ping, error);
            }
            return;
        }

        // Case 3: probe continues past the exit router with remaining TTL = ttl - N.
        let Some(remaining_ttl) = routed.remaining_ttl(header.ttl) else {
            return;
        };
        let Some(probe) =
            self.host
                .probe_routed(header.destination, id, seq, remaining_ttl, echo_payload)
        else {
            return;
        };
        let in_flight = self.pings.get(&slot).copied().unwrap_or(0);
        if in_flight >= PER_HOP || self.pings_in_flight >= TOTAL {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        *self.pings.entry(slot).or_insert(0) += 1;
        self.pings_in_flight += 1;
        let tx = self.message_tx.clone();
        let header_copy = *header;
        let payload_copy = payload.to_vec();
        self.runtime.spawn(async move {
            let reply = match tokio::time::timeout(std::time::Duration::from_secs(2), probe).await {
                Ok(Ok(RoutedProbeReply::TimeExceeded { hop })) => {
                    icmp_error(&header_copy, &payload_copy, hop, 11, 0)
                }
                Ok(Ok(RoutedProbeReply::Reached {
                    payload: reply_payload,
                })) => match header_copy.protocol {
                    IPPROTO_ICMP => echo_ids.and_then(|(id_bytes, seq_bytes)| {
                        let reply_echo = IcmpEcho {
                            id: id_bytes,
                            sequence: seq_bytes,
                            payload: &reply_payload,
                        };
                        build_icmp_reply(&header_copy, &reply_echo)
                    }),
                    IPPROTO_UDP => {
                        icmp_error(&header_copy, &payload_copy, header_copy.destination, 3, 3)
                    }
                    IPPROTO_TCP => tcp_hdr.and_then(|tcp| {
                        tcp_reset(
                            &header_copy,
                            &tcp,
                            payload_copy.len().saturating_sub(TCP_HEADER_LEN),
                        )
                    }),
                    _ => None,
                },
                _ => None,
            };
            let _ = tx.send(Message::PingDone { slot, reply }).await;
        });
    }

    fn ingest_probe(&mut self, header: &Ipv4Header, payload: &[u8], route: PeerRoute) {
        let hops = if route.relay.is_some() { 2 } else { 1 };
        let arrived = u16::from(header.ttl) >= hops;
        let dest = IpAddr::V4(header.destination);
        match header.protocol {
            IPPROTO_ICMP => {
                let Some(echo) = IcmpEcho::parse(payload) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                if !arrived {
                    if let Some(relay) = route.relay.as_ref() {
                        let source = self.config.relay_hop(relay.as_str());
                        if let Some(error) = icmp_error(header, payload, source, 11, 0) {
                            self.queue(error);
                        }
                    }
                    return;
                }
                let Some(ping) = self.host.ping(dest) else {
                    return;
                };
                let Some(reply) = build_icmp_reply(header, &echo) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                self.start_ping(dest, ping, reply);
            }
            IPPROTO_UDP => {
                if !arrived {
                    if let Some(relay) = route.relay.as_ref() {
                        let source = self.config.relay_hop(relay.as_str());
                        if let Some(error) = icmp_error(header, payload, source, 11, 0) {
                            self.queue(error);
                        }
                    }
                    return;
                }
                let Some(ping) = self.host.ping(dest) else {
                    return;
                };
                if let Some(reply) = icmp_error(header, payload, header.destination, 3, 3) {
                    self.start_ping(dest, ping, reply);
                }
            }
            IPPROTO_TCP => {
                if !arrived {
                    if let Some(relay) = route.relay.as_ref() {
                        let source = self.config.relay_hop(relay.as_str());
                        if let Some(error) = icmp_error(header, payload, source, 11, 0) {
                            self.queue(error);
                        }
                    }
                    return;
                }
                let Some(tcp) = TcpHeader::parse(payload) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                let Some(ping) = self.host.ping(dest) else {
                    return;
                };
                if let Some(reply) =
                    tcp_reset(header, &tcp, payload.len().saturating_sub(TCP_HEADER_LEN))
                {
                    self.start_ping(dest, ping, reply);
                }
            }
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    fn ingest_tcp_v6(&mut self, header: Ipv6Header, payload: &[u8], now_ms: u64) {
        let Some(tcp) = TcpHeader::parse(payload) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let Some(nic_v6) = self.config.nic_address_v6 else {
            if let Some(reset) = tcp_reset_v6(&header, &tcp, 0) {
                self.queue(reset);
            }
            return;
        };
        let src = SocketAddr::from((header.source, tcp.source_port));
        let dst = SocketAddr::from((header.destination, tcp.destination_port));

        if header.source == nic_v6 {
            if let Some(key) = self
                .tcp_by_identity
                .get(&(IpAddr::V6(header.destination), tcp.destination_port))
                .copied()
            {
                if let Some(flow) = self.tcp.get_mut(&key) {
                    // Only the kernel listener of this flow may speak for it;
                    // another local process sending from the same address
                    // must not inject data into the stream.
                    if tcp.source_port != flow.listener_port {
                        self.dropped = self.dropped.saturating_add(1);
                        return;
                    }
                    flow.last_active_ms = now_ms;
                    if let Some(rewritten) =
                        rewrite_tcp_v6(&header, &tcp, flow.remote, flow.app, tcp.payload(payload))
                    {
                        self.queue(rewritten);
                    }
                }
                return;
            }
        }

        let key = (src, dst);
        if tcp.flags & TCP_SYN != 0 && tcp.flags & TCP_ACK == 0 {
            if let Some(flow) = self.tcp.get(&key) {
                if flow.connecting {
                    return;
                }
                let kernel_peer = SocketAddr::from((flow.fake_ip, src.port()));
                let kernel_local = SocketAddr::from((nic_v6, flow.listener_port));
                if let Some(rewritten) = rewrite_tcp_v6(
                    &header,
                    &tcp,
                    kernel_peer,
                    kernel_local,
                    tcp.payload(payload),
                ) {
                    self.queue(rewritten);
                }
                return;
            }
            self.open_tcp_flow_v6(&header, &tcp, src, dst, payload, nic_v6, now_ms);
            return;
        }

        if let Some(flow) = self.tcp.get_mut(&key) {
            flow.last_active_ms = now_ms;
            let kernel_peer = SocketAddr::from((flow.fake_ip, src.port()));
            let kernel_local = SocketAddr::from((nic_v6, flow.listener_port));
            if let Some(rewritten) = rewrite_tcp_v6(
                &header,
                &tcp,
                kernel_peer,
                kernel_local,
                tcp.payload(payload),
            ) {
                self.queue(rewritten);
            }
            return;
        }

        if let Some(reset) =
            tcp_reset_v6(&header, &tcp, payload.len().saturating_sub(tcp.header_len))
        {
            self.queue(reset);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_tcp_flow_v6(
        &mut self,
        header: &Ipv6Header,
        tcp: &TcpHeader,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
        nic_v6: Ipv6Addr,
        now_ms: u64,
    ) {
        if self.tcp.len() >= self.config.max_tcp_flows {
            self.dropped = self.dropped.saturating_add(1);
            if let Some(reset) = tcp_reset_v6(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        }
        let Some(target) =
            self.host
                .resolve(IpAddr::V6(header.destination), dst.port(), Proto::Tcp)
        else {
            if let Some(reset) = tcp_reset_v6(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        };
        let Some(fake_ip) = self.allocate_identity_v6().map(IpAddr::V6) else {
            self.dropped = self.dropped.saturating_add(1);
            if let Some(reset) = tcp_reset_v6(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        };
        let listen_v6 = self.config.listen_address_v6.unwrap_or(nic_v6);
        let listener = match std::net::TcpListener::bind((listen_v6, 0)) {
            Ok(listener) => listener,
            Err(error) => {
                debug!(%error, "the IPv6 rewrite listener could not be bound");
                if let Some(reset) = tcp_reset_v6(header, tcp, 0) {
                    self.queue(reset);
                }
                return;
            }
        };
        if let Err(error) = listener.set_nonblocking(true) {
            debug!(%error, "the IPv6 rewrite listener could not be made non-blocking");
            if let Some(reset) = tcp_reset_v6(header, tcp, 0) {
                self.queue(reset);
            }
            return;
        }
        let Ok(listener_port) = listener.local_addr().map(|address| address.port()) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let kernel_peer = SocketAddr::from((fake_ip, src.port()));
        let kernel_local = SocketAddr::from((nic_v6, listener_port));
        let (abort, mut abort_rx) = mpsc::channel::<()>(1);
        let message_tx = self.message_tx.clone();
        let dropped_messages = Arc::clone(&self.dropped_messages);
        let runtime = self.runtime.clone();
        let host = Arc::clone(&self.host);
        let port = dst.port();
        let Some(syn) =
            rewrite_tcp_v6(header, tcp, kernel_peer, kernel_local, tcp.payload(payload))
        else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let reset = tcp_reset_v6(header, tcp, 0);
        runtime.spawn(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    debug!(%error, "the IPv6 rewrite listener could not be registered");
                    send_control(
                        &message_tx,
                        &dropped_messages,
                        Message::TcpDone {
                            app: src,
                            remote: dst,
                        },
                    ).await;
                    return;
                }
            };
            let dialed = tokio::select! {
                dialed = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    host.dial_tcp(target, port),
                ) => dialed,
                _ = abort_rx.recv() => return,
            };
            let mut stream = match dialed {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    debug!(%error, "the IPv6 rewrite flow could not reach its peer");
                    if dial_should_stay_silent(&error) {
                        send_control(
                            &message_tx,
                            &dropped_messages,
                            Message::TcpDrop {
                                app: src,
                                remote: dst,
                            },
                        ).await;
                        return;
                    }
                    if let Some(reset) = reset {
                        send_control(
                            &message_tx,
                            &dropped_messages,
                            Message::TcpReject {
                                app: src,
                                remote: dst,
                                reset,
                            },
                        ).await;
                    } else {
                        send_control(
                            &message_tx,
                            &dropped_messages,
                            Message::TcpDrop {
                                app: src,
                                remote: dst,
                            },
                        ).await;
                    }
                    return;
                }
                Err(_) => {
                    send_control(
                        &message_tx,
                        &dropped_messages,
                        Message::TcpDrop {
                            app: src,
                            remote: dst,
                        },
                    ).await;
                    return;
                }
            };
            if !send_control(
                &message_tx,
                &dropped_messages,
                Message::TcpSyn {
                    app: src,
                    remote: dst,
                    syn,
                },
            ).await {
                return;
            }
            let accepted = loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    _ = abort_rx.recv() => return,
                };
                match accepted {
                    Ok((_, from)) if from != kernel_peer => {
                        debug!(%from, "a connection to an IPv6 rewrite listener was not the flow's own");
                    }
                    other => break other,
                }
            };
            let Ok((mut kernel, _)) = accepted else {
                send_control(
                    &message_tx,
                    &dropped_messages,
                    Message::TcpDone {
                        app: src,
                        remote: dst,
                    },
                ).await;
                return;
            };
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut kernel, &mut stream) => {}
                _ = abort_rx.recv() => {}
            }
            send_control(
                &message_tx,
                &dropped_messages,
                Message::TcpDone {
                    app: src,
                    remote: dst,
                },
            ).await;
        });
        self.tcp.insert(
            (src, dst),
            TcpFlow {
                app: src,
                remote: dst,
                fake_ip,
                listener_port,
                connecting: true,
                abort,
                last_active_ms: now_ms,
                done_at: None,
            },
        );
        self.used_identities.insert(fake_ip);
        self.tcp_by_identity
            .insert((fake_ip, src.port()), (src, dst));
        self.total_tcp_flows = self.total_tcp_flows.saturating_add(1);
        self.note_expiry(now_ms.saturating_add(self.config.tcp_idle_ms));
    }

    fn ingest_udp_v6(&mut self, header: &Ipv6Header, payload: &[u8], now_ms: u64) {
        let Some(udp) = UdpHeader::parse(payload) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let src = SocketAddr::from((header.source, udp.source_port));
        let dst = SocketAddr::from((header.destination, udp.destination_port));
        let key = (src, dst);
        let datagram = udp.datagram(payload).to_vec();
        if let Some(reply) = self.host.serve_udp(dst, &datagram) {
            if let Some(packet) = build_udp_packet(dst, src, &reply) {
                self.queue(packet);
            }
            return;
        }
        if let Some(flow) = self.udp.get_mut(&key) {
            flow.last_active_ms = now_ms;
            if flow.to_network.try_send(datagram).is_err() {
                self.dropped = self.dropped.saturating_add(1);
            }
            return;
        }
        if self.udp.len() >= self.config.max_udp_flows {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let Some(target) =
            self.host
                .resolve(IpAddr::V6(header.destination), dst.port(), Proto::Udp)
        else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let (abort, mut abort_rx) = mpsc::channel::<()>(1);
        let message_tx = self.message_tx.clone();
        let dropped_messages = Arc::clone(&self.dropped_messages);
        let runtime = self.runtime.clone();
        let host = Arc::clone(&self.host);
        let port = dst.port();
        let (to_network, mut from_app) = mpsc::channel::<Vec<u8>>(FLOW_QUEUE);
        runtime.spawn(async move {
            let association = tokio::select! {
                opened = host.open_udp(target, port) => opened,
                _ = abort_rx.recv() => return,
            };
            let mut association = match association {
                Ok(association) => association,
                Err(_) => {
                    send_control(
                        &message_tx,
                        &dropped_messages,
                        Message::UdpDone {
                            app: src,
                            remote: dst,
                        },
                    )
                    .await;
                    return;
                }
            };
            loop {
                tokio::select! {
                    _ = abort_rx.recv() => break,
                    from_app = from_app.recv() => match from_app {
                        Some(payload) => {
                            if association.to_network.send(payload).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    received = association.from_network.recv() => match received {
                        Some(payload) => {
                            try_send_message(
                                &message_tx,
                                &dropped_messages,
                                Message::UdpReply {
                                    app: src,
                                    remote: dst,
                                    payload,
                                },
                            );
                        }
                        None => break,
                    },
                }
            }
            send_control(
                &message_tx,
                &dropped_messages,
                Message::UdpDone {
                    app: src,
                    remote: dst,
                },
            )
            .await;
        });
        if to_network.try_send(datagram).is_ok() {
            self.udp.insert(
                key,
                UdpFlow {
                    to_network,
                    abort,
                    last_active_ms: now_ms,
                },
            );
            self.total_udp_flows = self.total_udp_flows.saturating_add(1);
            self.note_expiry(now_ms.saturating_add(self.config.udp_idle_ms));
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    fn ingest_icmpv6(&mut self, header: &Ipv6Header, payload: &[u8]) {
        let Some(echo) = Icmpv6Echo::parse(payload) else {
            return;
        };
        let destination = IpAddr::V6(header.destination);
        let Some(ping) = self.host.ping(destination) else {
            return;
        };
        let Some(reply) = build_icmpv6_reply(header, &echo) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        self.start_ping(destination, ping, reply);
    }

    fn ingest_probe_v6(
        &mut self,
        header: &Ipv6Header,
        packet: &[u8],
        payload: &[u8],
        route: PeerRoute,
    ) {
        let hops = if route.relay.is_some() { 2 } else { 1 };
        let arrived = u16::from(header.hop_limit) >= hops;
        let dest = IpAddr::V6(header.destination);
        match header.next_header {
            IPPROTO_ICMPV6 => {
                let Some(echo) = Icmpv6Echo::parse(payload) else {
                    return;
                };
                if !arrived {
                    if let Some(relay) = route.relay.as_ref() {
                        let source = crate::mapping::relay_representative_ipv6(relay.as_str());
                        if let Some(error) =
                            icmpv6_error(header, packet, source, ICMPV6_TIME_EXCEEDED, 0)
                        {
                            self.queue(error);
                        }
                    }
                    return;
                }
                let Some(ping) = self.host.ping(dest) else {
                    return;
                };
                let Some(reply) = build_icmpv6_reply(header, &echo) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                self.start_ping(dest, ping, reply);
            }
            IPPROTO_UDP => {
                if !arrived {
                    if let Some(relay) = route.relay.as_ref() {
                        let source = crate::mapping::relay_representative_ipv6(relay.as_str());
                        if let Some(error) =
                            icmpv6_error(header, packet, source, ICMPV6_TIME_EXCEEDED, 0)
                        {
                            self.queue(error);
                        }
                    }
                    return;
                }
                let Some(ping) = self.host.ping(dest) else {
                    return;
                };
                if let Some(reply) = icmpv6_error(
                    header,
                    packet,
                    header.destination,
                    ICMPV6_DEST_UNREACHABLE,
                    ICMPV6_CODE_PORT_UNREACHABLE,
                ) {
                    self.start_ping(dest, ping, reply);
                }
            }
            IPPROTO_TCP => {
                if !arrived {
                    if let Some(relay) = route.relay.as_ref() {
                        let source = crate::mapping::relay_representative_ipv6(relay.as_str());
                        if let Some(error) =
                            icmpv6_error(header, packet, source, ICMPV6_TIME_EXCEEDED, 0)
                        {
                            self.queue(error);
                        }
                    }
                    return;
                }
                let Some(tcp) = TcpHeader::parse(payload) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return;
                };
                let Some(ping) = self.host.ping(dest) else {
                    return;
                };
                if let Some(reply) =
                    tcp_reset_v6(header, &tcp, payload.len().saturating_sub(tcp.header_len))
                {
                    self.start_ping(dest, ping, reply);
                }
            }
            _ => self.dropped = self.dropped.saturating_add(1),
        }
    }

    /// Test hook: pushes one flow message the way a task does.
    #[cfg(test)]
    fn push_message(&self, message: Message) -> bool {
        try_send_message(&self.message_tx, &self.dropped_messages, message)
    }

    #[cfg(test)]
    fn queued_messages(&self) -> usize {
        self.messages.len()
    }

    #[cfg(test)]
    fn dropped_message_count(&self) -> u64 {
        self.dropped_messages.load(Ordering::Relaxed)
    }

    /// Allocates the next free fake identity address.
    fn allocate_identity(&mut self) -> Option<Ipv4Addr> {
        let slots = self.config.flow_identity_slots();
        let base = u32::from(self.config.flow_identity_base);
        for _ in 0..slots {
            let offset = self.next_identity % slots;
            self.next_identity = self.next_identity.wrapping_add(1);
            let address = Ipv4Addr::from(base.wrapping_add(offset));
            if crate::mapping::is_identity_assignable(address)
                && !self.used_identities.contains(&IpAddr::V4(address))
            {
                return Some(address);
            }
        }
        None
    }

    /// Allocates the next free synthetic IPv6 identity address from `flow_identity_base_v6/64`.
    fn allocate_identity_v6(&mut self) -> Option<Ipv6Addr> {
        const SLOTS: u32 = 65_535;
        let base = self.config.flow_identity_base_v6.segments();
        for _ in 0..SLOTS {
            let offset = (self.next_identity_v6 % SLOTS) + 1;
            self.next_identity_v6 = self.next_identity_v6.wrapping_add(1);
            let address = Ipv6Addr::new(
                base[0],
                base[1],
                base[2],
                base[3],
                0,
                0,
                (offset >> 16) as u16,
                (offset & 0xffff) as u16,
            );
            if !self.used_identities.contains(&IpAddr::V6(address)) {
                return Some(address);
            }
        }
        None
    }
}

/// The IPv6 fixed 40-byte header fields the engine needs.
struct Ipv6Header {
    version_tc_flow: [u8; 4],
    payload_len: u16,
    next_header: u8,
    hop_limit: u8,
    source: Ipv6Addr,
    destination: Ipv6Addr,
}

impl Ipv6Header {
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < IPV6_HEADER_LEN || packet[0] >> 4 != 6 {
            return None;
        }
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]);
        if IPV6_HEADER_LEN + usize::from(payload_len) > packet.len() {
            return None;
        }
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&packet[8..24]);
        dst.copy_from_slice(&packet[24..40]);
        Some(Self {
            version_tc_flow: [packet[0], packet[1], packet[2], packet[3]],
            payload_len,
            next_header: packet[6],
            hop_limit: packet[7],
            source: Ipv6Addr::from(src),
            destination: Ipv6Addr::from(dst),
        })
    }
}

/// An ICMPv6 echo request (type 128, code 0), checked for length.
struct Icmpv6Echo<'a> {
    id: [u8; 2],
    sequence: [u8; 2],
    payload: &'a [u8],
}

impl<'a> Icmpv6Echo<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < ICMP_HEADER_LEN || packet[0] != ICMPV6_ECHO_REQUEST || packet[1] != 0 {
            return None;
        }
        Some(Self {
            id: [packet[4], packet[5]],
            sequence: [packet[6], packet[7]],
            payload: &packet[ICMP_HEADER_LEN..],
        })
    }
}

/// The IPv4 header fields the engine needs.
#[derive(Clone, Copy)]
struct Ipv4Header {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: u8,
    tos: u8,
    identification: [u8; 2],
    ttl: u8,
    total_len: u16,
}

impl Ipv4Header {
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < IPV4_HEADER_LEN || packet[0] >> 4 != 4 {
            return None;
        }
        let ihl = usize::from(packet[0] & 0x0f) * 4;
        let total_len = u16::from_be_bytes([packet[2], packet[3]]);
        if ihl != IPV4_HEADER_LEN
            || usize::from(total_len) > packet.len()
            || usize::from(total_len) < IPV4_HEADER_LEN
        {
            return None;
        }
        // The fragment mask drops anything that is not a whole datagram.
        let flags_fragment = u16::from_be_bytes([packet[6], packet[7]]);
        if flags_fragment & 0x3fff != 0 {
            return None;
        }
        Some(Self {
            source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
            destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            protocol: packet[9],
            tos: packet[1],
            identification: [packet[4], packet[5]],
            ttl: packet[8],
            total_len,
        })
    }
}

/// The TCP header fields the engine needs.
struct TcpHeader {
    source_port: u16,
    destination_port: u16,
    seq: [u8; 4],
    ack: [u8; 4],
    flags: u8,
    window: [u8; 2],
    header_len: usize,
}

impl TcpHeader {
    fn parse(segment: &[u8]) -> Option<Self> {
        if segment.len() < TCP_HEADER_LEN {
            return None;
        }
        let offset = usize::from(segment[12] >> 4) * 4;
        if offset < TCP_HEADER_LEN || offset > segment.len() {
            return None;
        }
        Some(Self {
            source_port: u16::from_be_bytes([segment[0], segment[1]]),
            destination_port: u16::from_be_bytes([segment[2], segment[3]]),
            seq: [segment[4], segment[5], segment[6], segment[7]],
            ack: [segment[8], segment[9], segment[10], segment[11]],
            flags: segment[13],
            window: [segment[14], segment[15]],
            header_len: offset,
        })
    }

    fn payload<'p>(&self, segment: &'p [u8]) -> &'p [u8] {
        &segment[self.header_len..]
    }
}

/// The UDP header fields the engine needs.
struct UdpHeader {
    source_port: u16,
    destination_port: u16,
    length: usize,
}

impl UdpHeader {
    fn parse(segment: &[u8]) -> Option<Self> {
        if segment.len() < UDP_HEADER_LEN {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
        if length < UDP_HEADER_LEN || length > segment.len() {
            return None;
        }
        Some(Self {
            source_port: u16::from_be_bytes([segment[0], segment[1]]),
            destination_port: u16::from_be_bytes([segment[2], segment[3]]),
            length,
        })
    }

    fn datagram<'d>(&self, segment: &'d [u8]) -> &'d [u8] {
        &segment[UDP_HEADER_LEN..self.length]
    }
}

/// An ICMP echo request, already checked for length.
struct IcmpEcho<'a> {
    id: [u8; 2],
    sequence: [u8; 2],
    payload: &'a [u8],
}

impl<'a> IcmpEcho<'a> {
    fn parse(packet: &'a [u8]) -> Option<Self> {
        if packet.len() < ICMP_HEADER_LEN || packet[0] != 8 || packet[1] != 0 {
            return None;
        }
        Some(Self {
            id: [packet[4], packet[5]],
            sequence: [packet[6], packet[7]],
            payload: &packet[ICMP_HEADER_LEN..],
        })
    }
}

/// Rewrites an IPv4/TCP packet to new endpoints, dropping TCP options.
fn rewrite_tcp(
    header: &Ipv4Header,
    tcp: &TcpHeader,
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) = (source.ip(), destination.ip())
    else {
        return None;
    };
    if source_ip.is_unspecified() || destination_ip.is_unspecified() {
        return None;
    }
    let total_len = IPV4_HEADER_LEN + TCP_HEADER_LEN + payload.len();
    if total_len > 65_535 {
        return None;
    }
    let mut packet = vec![0u8; total_len];
    write_ipv4_header(
        &mut packet,
        header,
        IPPROTO_TCP,
        total_len as u16,
        source_ip,
        destination_ip,
    );
    let segment = &mut packet[IPV4_HEADER_LEN..];
    segment[0..2].copy_from_slice(&source.port().to_be_bytes());
    segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
    segment[4..8].copy_from_slice(&tcp.seq);
    segment[8..12].copy_from_slice(&tcp.ack);
    segment[12] = 0x50;
    segment[13] = tcp.flags;
    segment[14..16].copy_from_slice(&tcp.window);
    segment[TCP_HEADER_LEN..].copy_from_slice(payload);
    finish_tcp_checksum(&mut packet, IPPROTO_TCP, source_ip, destination_ip);
    Some(packet)
}

/// Writes an IPv4 header for a rewritten packet.
fn write_ipv4_header(
    packet: &mut [u8],
    original: &Ipv4Header,
    protocol: u8,
    total_len: u16,
    source: Ipv4Addr,
    destination: Ipv4Addr,
) {
    packet[0] = 0x45;
    packet[1] = original.tos;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[4..6].copy_from_slice(&original.identification);
    packet[6..8].copy_from_slice(&0u16.to_be_bytes());
    packet[8] = original.ttl;
    packet[9] = protocol;
    packet[10] = 0;
    packet[11] = 0;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
}

/// Sets the TCP checksum and then the IPv4 header checksum.
fn finish_tcp_checksum(packet: &mut [u8], protocol: u8, source: Ipv4Addr, destination: Ipv4Addr) {
    let segment_len = packet.len() - IPV4_HEADER_LEN;
    let tcp_checksum =
        transport_checksum(protocol, source, destination, &packet[IPV4_HEADER_LEN..]);
    let offset = IPV4_HEADER_LEN + 16;
    packet[offset..offset + 2].copy_from_slice(&tcp_checksum.to_be_bytes());
    let _ = segment_len;
    let header_checksum = header_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
}

/// True when a failed dial means the peer could not be reached rather than
/// refusing the connection, so the application should see a connect timeout.
/// True when a failed dial must leave the application to its own connect
/// timeout: the peer may still be reachable later, so a reset would be a lie.
/// Refusals (policy, unpublished port, permission) are answered with a reset.
pub fn dial_should_stay_silent(error: &io::Error) -> bool {
    use latchet_proto::errors::ErrorCode;
    let Some(error) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<latchet_proto::errors::ErrorObject>())
    else {
        return false;
    };
    matches!(
        error.code,
        ErrorCode::Timeout | ErrorCode::PeerUnreachable | ErrorCode::RelayUnavailable
    )
}

/// Internet checksum over the given bytes.
/// Queues one message from a flow task, counting a message that does not fit.
fn try_send_message(sender: &mpsc::Sender<Message>, dropped: &AtomicU64, message: Message) -> bool {
    if sender.try_send(message).is_ok() {
        true
    } else {
        dropped.fetch_add(1, Ordering::Relaxed);
        false
    }
}

/// Queues a message that ends or settles a flow, waiting for room.
///
/// Losing one of these would leave the flow in the engine's tables until the
/// idle timeout, so they wait for the engine to make room; only a datagram
/// reply may be dropped. False means the engine is gone.
async fn send_control(
    sender: &mpsc::Sender<Message>,
    dropped: &AtomicU64,
    message: Message,
) -> bool {
    if sender.send(message).await.is_ok() {
        true
    } else {
        dropped.fetch_add(1, Ordering::Relaxed);
        false
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(byte) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([*byte, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn header_checksum(header: &[u8]) -> u16 {
    let mut copy = header.to_vec();
    copy[10] = 0;
    copy[11] = 0;
    checksum(&copy)
}

/// TCP or UDP checksum over the pseudo header and the segment.
fn transport_checksum(
    protocol: u8,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    segment: &[u8],
) -> u16 {
    let mut bytes = Vec::with_capacity(12 + segment.len());
    bytes.extend_from_slice(&source.octets());
    bytes.extend_from_slice(&destination.octets());
    bytes.push(0);
    bytes.push(protocol);
    bytes.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    bytes.extend_from_slice(segment);
    let value = checksum(&bytes);
    if value == 0 {
        0xffff
    } else {
        value
    }
}

/// TCP, UDP or ICMPv6 checksum over the IPv6 pseudo header and the upper-layer segment.
fn transport_checksum_v6(
    next_header: u8,
    source: Ipv6Addr,
    destination: Ipv6Addr,
    segment: &[u8],
) -> u16 {
    let mut bytes = Vec::with_capacity(40 + segment.len());
    bytes.extend_from_slice(&source.octets());
    bytes.extend_from_slice(&destination.octets());
    bytes.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, next_header]);
    bytes.extend_from_slice(segment);
    let value = checksum(&bytes);
    if next_header == IPPROTO_UDP && value == 0 {
        0xffff
    } else {
        value
    }
}

/// Writes a 40-byte IPv6 header.
fn write_ipv6_header(
    packet: &mut [u8],
    version_tc_flow: [u8; 4],
    next_header: u8,
    hop_limit: u8,
    payload_len: u16,
    source: Ipv6Addr,
    destination: Ipv6Addr,
) {
    packet[0..4].copy_from_slice(&version_tc_flow);
    packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
    packet[6] = next_header;
    packet[7] = hop_limit;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());
}

/// Rewrites an IPv6/TCP packet to new endpoints, dropping TCP options.
fn rewrite_tcp_v6(
    header: &Ipv6Header,
    tcp: &TcpHeader,
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let (IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) = (source.ip(), destination.ip())
    else {
        return None;
    };
    if source_ip.is_unspecified() || destination_ip.is_unspecified() {
        return None;
    }
    let payload_len = TCP_HEADER_LEN.checked_add(payload.len())?;
    let payload_len_u16 = u16::try_from(payload_len).ok()?;
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    write_ipv6_header(
        &mut packet,
        header.version_tc_flow,
        IPPROTO_TCP,
        header.hop_limit,
        payload_len_u16,
        source_ip,
        destination_ip,
    );
    let segment = &mut packet[IPV6_HEADER_LEN..];
    segment[0..2].copy_from_slice(&source.port().to_be_bytes());
    segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
    segment[4..8].copy_from_slice(&tcp.seq);
    segment[8..12].copy_from_slice(&tcp.ack);
    segment[12] = 0x50;
    segment[13] = tcp.flags;
    segment[14..16].copy_from_slice(&tcp.window);
    segment[TCP_HEADER_LEN..].copy_from_slice(payload);
    let tcp_checksum = transport_checksum_v6(IPPROTO_TCP, source_ip, destination_ip, segment);
    segment[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());
    Some(packet)
}

/// Builds an IPv6 TCP reset for a packet with no flow or a refused connect.
fn tcp_reset_v6(header: &Ipv6Header, tcp: &TcpHeader, payload_len: usize) -> Option<Vec<u8>> {
    let mut packet = vec![0u8; IPV6_HEADER_LEN + TCP_HEADER_LEN];
    write_ipv6_header(
        &mut packet,
        [0x60, 0, 0, 0],
        IPPROTO_TCP,
        64,
        TCP_HEADER_LEN as u16,
        header.destination,
        header.source,
    );
    let segment = &mut packet[IPV6_HEADER_LEN..];
    segment[0..2].copy_from_slice(&tcp.destination_port.to_be_bytes());
    segment[2..4].copy_from_slice(&tcp.source_port.to_be_bytes());
    if tcp.flags & TCP_ACK != 0 {
        segment[4..8].copy_from_slice(&tcp.ack);
        segment[13] = TCP_RST;
    } else {
        let mut acknowledge = u32::from_be_bytes(tcp.seq).wrapping_add(payload_len as u32);
        if tcp.flags & TCP_SYN != 0 {
            acknowledge = acknowledge.wrapping_add(1);
        }
        if tcp.flags & TCP_FIN != 0 {
            acknowledge = acknowledge.wrapping_add(1);
        }
        segment[8..12].copy_from_slice(&acknowledge.to_be_bytes());
        segment[13] = TCP_RST | TCP_ACK;
    }
    segment[12] = 0x50;
    let tcp_checksum =
        transport_checksum_v6(IPPROTO_TCP, header.destination, header.source, segment);
    segment[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());
    Some(packet)
}

/// Builds an ICMPv6 echo reply (type 129, code 0).
fn build_icmpv6_reply(header: &Ipv6Header, echo: &Icmpv6Echo<'_>) -> Option<Vec<u8>> {
    let payload_len = ICMP_HEADER_LEN.checked_add(echo.payload.len())?;
    let payload_len_u16 = u16::try_from(payload_len).ok()?;
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    write_ipv6_header(
        &mut packet,
        [0x60, 0, 0, 0],
        IPPROTO_ICMPV6,
        64,
        payload_len_u16,
        header.destination,
        header.source,
    );
    let icmp = &mut packet[IPV6_HEADER_LEN..];
    icmp[0] = ICMPV6_ECHO_REPLY;
    icmp[1] = 0;
    icmp[4..6].copy_from_slice(&echo.id);
    icmp[6..8].copy_from_slice(&echo.sequence);
    icmp[ICMP_HEADER_LEN..].copy_from_slice(echo.payload);
    let csum = transport_checksum_v6(IPPROTO_ICMPV6, header.destination, header.source, icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(packet)
}

/// Builds an ICMPv6 error quoting as much of the invoking packet as fits within 1280 bytes.
fn icmpv6_error(
    header: &Ipv6Header,
    invoking: &[u8],
    source: Ipv6Addr,
    kind: u8,
    code: u8,
) -> Option<Vec<u8>> {
    let max_quote = IPV6_MIN_MTU - IPV6_HEADER_LEN - ICMP_HEADER_LEN;
    let quoted_len = invoking.len().min(max_quote);
    let payload_len = ICMP_HEADER_LEN + quoted_len;
    let payload_len_u16 = u16::try_from(payload_len).ok()?;
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    write_ipv6_header(
        &mut packet,
        [0x60, 0, 0, 0],
        IPPROTO_ICMPV6,
        64,
        payload_len_u16,
        source,
        header.source,
    );
    let icmp = &mut packet[IPV6_HEADER_LEN..];
    icmp[0] = kind;
    icmp[1] = code;
    icmp[ICMP_HEADER_LEN..].copy_from_slice(&invoking[..quoted_len]);
    let csum = transport_checksum_v6(IPPROTO_ICMPV6, source, header.source, icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(packet)
}

/// Builds an IPv4/UDP or IPv6/UDP packet from `source` to `destination`.
fn build_udp_packet(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => {
            let total_len = IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len();
            if total_len > 65_535 {
                return None;
            }
            let mut packet = vec![0u8; total_len];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            packet[6..8].copy_from_slice(&0u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = IPPROTO_UDP;
            packet[12..16].copy_from_slice(&source_ip.octets());
            packet[16..20].copy_from_slice(&destination_ip.octets());
            let udp_len = UDP_HEADER_LEN + payload.len();
            let mut segment = vec![0u8; udp_len];
            segment[0..2].copy_from_slice(&source.port().to_be_bytes());
            segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
            segment[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            segment[UDP_HEADER_LEN..].copy_from_slice(payload);
            let udp_checksum = transport_checksum(IPPROTO_UDP, source_ip, destination_ip, &segment);
            segment[6..8].copy_from_slice(&udp_checksum.to_be_bytes());
            packet[IPV4_HEADER_LEN..].copy_from_slice(&segment);
            let header = header_checksum(&packet[..IPV4_HEADER_LEN]);
            packet[10..12].copy_from_slice(&header.to_be_bytes());
            Some(packet)
        }
        (IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => {
            let udp_len = UDP_HEADER_LEN.checked_add(payload.len())?;
            let udp_len_u16 = u16::try_from(udp_len).ok()?;
            let mut packet = vec![0u8; IPV6_HEADER_LEN + udp_len];
            write_ipv6_header(
                &mut packet,
                [0x60, 0, 0, 0],
                IPPROTO_UDP,
                64,
                udp_len_u16,
                source_ip,
                destination_ip,
            );
            let segment = &mut packet[IPV6_HEADER_LEN..];
            segment[0..2].copy_from_slice(&source.port().to_be_bytes());
            segment[2..4].copy_from_slice(&destination.port().to_be_bytes());
            segment[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
            segment[UDP_HEADER_LEN..].copy_from_slice(payload);
            let udp_checksum =
                transport_checksum_v6(IPPROTO_UDP, source_ip, destination_ip, segment);
            segment[6..8].copy_from_slice(&udp_checksum.to_be_bytes());
            Some(packet)
        }
        _ => None,
    }
}

/// Builds an ICMP echo reply for one echo request.
fn build_icmp_reply(header: &Ipv4Header, echo: &IcmpEcho<'_>) -> Option<Vec<u8>> {
    let total_len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + echo.payload.len();
    let mut packet = vec![0u8; total_len];
    write_ipv4_header(
        &mut packet,
        header,
        IPPROTO_ICMP,
        total_len as u16,
        header.destination,
        header.source,
    );
    let icmp = &mut packet[IPV4_HEADER_LEN..];
    icmp[0] = 0;
    icmp[1] = 0;
    icmp[4..6].copy_from_slice(&echo.id);
    icmp[6..8].copy_from_slice(&echo.sequence);
    icmp[ICMP_HEADER_LEN..].copy_from_slice(echo.payload);
    let icmp_checksum = checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());
    let header_checksum = header_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    Some(packet)
}

/// Builds an ICMP error quoting the probe that caused it.
fn icmp_error(
    header: &Ipv4Header,
    payload: &[u8],
    source: Ipv4Addr,
    kind: u8,
    code: u8,
) -> Option<Vec<u8>> {
    let quoted = payload.len().min(8);
    let body = IPV4_HEADER_LEN + quoted;
    let total_len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + body;
    let mut packet = vec![0u8; total_len];
    write_ipv4_header(
        &mut packet,
        header,
        IPPROTO_ICMP,
        total_len as u16,
        source,
        header.source,
    );
    let icmp = &mut packet[IPV4_HEADER_LEN..];
    icmp[0] = kind;
    icmp[1] = code;
    let quote = &mut icmp[ICMP_HEADER_LEN..ICMP_HEADER_LEN + body];
    quote[0] = 0x45;
    quote[2..4].copy_from_slice(&header.total_len.to_be_bytes());
    quote[4..6].copy_from_slice(&header.identification);
    quote[8] = header.ttl;
    quote[9] = header.protocol;
    quote[12..16].copy_from_slice(&header.source.octets());
    quote[16..20].copy_from_slice(&header.destination.octets());
    let quote_checksum = checksum(&quote[..IPV4_HEADER_LEN]);
    quote[10..12].copy_from_slice(&quote_checksum.to_be_bytes());
    quote[IPV4_HEADER_LEN..].copy_from_slice(&payload[..quoted]);
    let icmp_checksum = checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_checksum.to_be_bytes());
    let header_checksum = header_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    Some(packet)
}

/// Builds a reset for a TCP packet that has no flow.
fn tcp_reset(header: &Ipv4Header, tcp: &TcpHeader, payload_len: usize) -> Option<Vec<u8>> {
    let total_len = IPV4_HEADER_LEN + TCP_HEADER_LEN;
    let mut packet = vec![0u8; total_len];
    write_ipv4_header(
        &mut packet,
        header,
        IPPROTO_TCP,
        total_len as u16,
        header.destination,
        header.source,
    );
    let segment = &mut packet[IPV4_HEADER_LEN..];
    segment[0..2].copy_from_slice(&tcp.destination_port.to_be_bytes());
    segment[2..4].copy_from_slice(&tcp.source_port.to_be_bytes());
    if tcp.flags & TCP_ACK != 0 {
        // The peer sent an ACK: the reset uses that sequence number and carries
        // no ACK of its own.
        segment[4..8].copy_from_slice(&tcp.ack);
        segment[13] = TCP_RST;
    } else {
        let mut acknowledge = u32::from_be_bytes(tcp.seq).wrapping_add(payload_len as u32);
        if tcp.flags & TCP_SYN != 0 {
            acknowledge = acknowledge.wrapping_add(1);
        }
        if tcp.flags & TCP_FIN != 0 {
            acknowledge = acknowledge.wrapping_add(1);
        }
        segment[8..12].copy_from_slice(&acknowledge.to_be_bytes());
        segment[13] = TCP_RST | TCP_ACK;
    }
    segment[12] = 0x50;
    finish_tcp_checksum(&mut packet, IPPROTO_TCP, header.destination, header.source);
    Some(packet)
}

#[cfg(test)]
mod tests;
