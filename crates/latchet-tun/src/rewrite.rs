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
mod tests {
    use super::*;
    use std::sync::Mutex;

    use tokio::sync::mpsc;

    const NIC: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 7);
    const APP_PORT: u16 = 41000;
    const REMOTE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
    const REMOTE_PORT: u16 = 5432;

    fn app() -> SocketAddr {
        SocketAddr::from((NIC, APP_PORT))
    }

    fn remote() -> SocketAddr {
        SocketAddr::from((REMOTE, REMOTE_PORT))
    }

    #[derive(Default)]
    struct MockHost {
        ping_ok: bool,
        routed_ping_ok: bool,
        routed_ping_reply: Option<Vec<u8>>,
        routed_ping_calls: Arc<std::sync::atomic::AtomicUsize>,
        routed_path: Option<RoutedIcmpPath>,
        exit_ping_ok: bool,
        routed_probe_hops: Vec<Ipv4Addr>,
        routed_probe_ttls: Arc<Mutex<Vec<u8>>>,
        route: Option<PeerRoute>,
        udp_to_network: Arc<Mutex<Option<mpsc::Receiver<Vec<u8>>>>>,
        udp_from_network: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
    }

    impl MockHost {
        fn take_to_network(&self) -> mpsc::Receiver<Vec<u8>> {
            self.udp_to_network
                .lock()
                .expect("lock")
                .take()
                .expect("no UDP association")
        }

        fn reply_sender(&self) -> mpsc::Sender<Vec<u8>> {
            self.udp_from_network
                .lock()
                .expect("lock")
                .clone()
                .expect("no UDP association")
        }
    }

    impl RewriteHost for MockHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }

        fn ping(&self, _address: IpAddr) -> Option<PeerFuture<()>> {
            self.ping_ok
                .then(|| Box::pin(async { Ok(()) }) as PeerFuture<()>)
        }

        fn ping_routed(
            &self,
            _destination: Ipv4Addr,
            _id: u16,
            _seq: u16,
            payload: Vec<u8>,
        ) -> Option<PeerFuture<Vec<u8>>> {
            if !self.routed_ping_ok {
                return None;
            }
            self.routed_ping_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let reply = self.routed_ping_reply.clone().unwrap_or(payload);
            Some(Box::pin(async move { Ok(reply) }))
        }

        fn routed_icmp_path(&self, _destination: Ipv4Addr) -> Option<RoutedIcmpPath> {
            self.routed_path.clone()
        }

        fn ping_exit(&self, _destination: Ipv4Addr) -> Option<PeerFuture<()>> {
            self.exit_ping_ok
                .then(|| Box::pin(async { Ok(()) }) as PeerFuture<()>)
        }

        fn probe_routed(
            &self,
            _destination: Ipv4Addr,
            _id: u16,
            _seq: u16,
            ttl: u8,
            payload: Vec<u8>,
        ) -> Option<PeerFuture<RoutedProbeReply>> {
            self.routed_probe_ttls.lock().expect("lock").push(ttl);
            let idx = usize::from(ttl.saturating_sub(1));
            if let Some(&hop) = self.routed_probe_hops.get(idx) {
                return Some(Box::pin(async move {
                    Ok(RoutedProbeReply::TimeExceeded { hop })
                }));
            }
            Some(Box::pin(async move {
                Ok(RoutedProbeReply::Reached { payload })
            }))
        }

        fn peer_route(&self, _address: IpAddr) -> Option<PeerRoute> {
            self.route.clone()
        }

        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(async {
                let (stream, _peer) = tokio::io::duplex(1024);
                Ok(Box::new(stream) as Box<dyn PeerStream>)
            })
        }

        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            let (to_network, from_app) = mpsc::channel(FLOW_QUEUE);
            let (from_network, from_network_rx) = mpsc::channel(FLOW_QUEUE);
            *self.udp_to_network.lock().expect("lock") = Some(from_app);
            *self.udp_from_network.lock().expect("lock") = Some(from_network);
            Box::pin(async move {
                Ok(UdpAssociation {
                    to_network,
                    from_network: from_network_rx,
                })
            })
        }
    }

    fn engine(host: Arc<MockHost>, mut config: RewriteConfig) -> RewriteTerminator {
        // The unit tests run on a host where the overlay address is not
        // assigned, so the local listeners bind loopback; every packet written
        // back to the device still carries the NIC address.
        config.listen_address = Ipv4Addr::LOCALHOST;
        RewriteTerminator::new(config, host, tokio::runtime::Handle::current())
            .expect("rewrite config")
    }

    fn default_engine(host: Arc<MockHost>) -> RewriteTerminator {
        engine(host, RewriteConfig::new(NIC))
    }

    fn ipv4_tcp(
        from: SocketAddr,
        to: SocketAddr,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let (IpAddr::V4(from_ip), IpAddr::V4(to_ip)) = (from.ip(), to.ip()) else {
            panic!("IPv4");
        };
        let total_len = IPV4_HEADER_LEN + TCP_HEADER_LEN + payload.len();
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = IPPROTO_TCP;
        packet[12..16].copy_from_slice(&from_ip.octets());
        packet[16..20].copy_from_slice(&to_ip.octets());
        let segment = &mut packet[IPV4_HEADER_LEN..];
        segment[0..2].copy_from_slice(&from.port().to_be_bytes());
        segment[2..4].copy_from_slice(&to.port().to_be_bytes());
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = flags;
        segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
        segment[TCP_HEADER_LEN..].copy_from_slice(payload);
        let checksum = transport_checksum(IPPROTO_TCP, from_ip, to_ip, &packet[IPV4_HEADER_LEN..]);
        packet[IPV4_HEADER_LEN + 16..IPV4_HEADER_LEN + 18].copy_from_slice(&checksum.to_be_bytes());
        let header = header_checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        packet
    }

    fn ipv4_udp(from: SocketAddr, to: SocketAddr, payload: &[u8]) -> Vec<u8> {
        build_udp_packet(from, to, payload).expect("build UDP")
    }

    fn ipv4_echo(from: Ipv4Addr, to: Ipv4Addr, id: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
        let total_len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + payload.len();
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = IPPROTO_ICMP;
        packet[12..16].copy_from_slice(&from.octets());
        packet[16..20].copy_from_slice(&to.octets());
        let icmp = &mut packet[IPV4_HEADER_LEN..];
        icmp[0] = 8;
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
        icmp[ICMP_HEADER_LEN..].copy_from_slice(payload);
        let value = checksum(icmp);
        icmp[2..4].copy_from_slice(&value.to_be_bytes());
        let header = header_checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        packet
    }

    fn parse(packet: &[u8]) -> (Ipv4Header, Vec<u8>) {
        let header = Ipv4Header::parse(packet).expect("IPv4 header");
        let payload = packet[IPV4_HEADER_LEN..usize::from(header.total_len)].to_vec();
        (header, payload)
    }

    fn collect(engine: &mut RewriteTerminator, now_ms: u64) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        engine.poll(now_ms, &mut |packet| packets.push(packet.to_vec()));
        packets
    }

    fn assert_valid_tcp(packet: &[u8]) {
        assert_eq!(checksum(&packet[..IPV4_HEADER_LEN]), 0, "IPv4 checksum");
        let (header, payload) = parse(packet);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&header.source.octets());
        pseudo.extend_from_slice(&header.destination.octets());
        pseudo.push(0);
        pseudo.push(IPPROTO_TCP);
        pseudo.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&payload);
        assert_eq!(checksum(&pseudo), 0, "TCP checksum");
    }

    #[tokio::test]
    async fn flow_identities_never_land_in_the_dns_block() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        let range = crate::mapping::FLOW_IDENTITY_CIDR;
        // Start a few addresses before the DNS block and walk across it and the
        // wrap-around.
        engine.next_identity = engine.config.flow_identity_slots() - 256 - 3;
        for _ in 0..600 {
            let address = engine.allocate_identity().expect("a free identity");
            assert!(range.contains(address), "{address}");
            assert!(crate::mapping::is_identity_assignable(address), "{address}");
        }
    }

    #[tokio::test]
    async fn a_new_tcp_flow_is_rewritten_to_the_kernel_listener() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        let syn = ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]);
        engine.ingest(&syn, 1_000);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1, "the SYN is rewritten, not dropped");
        let (header, segment) = parse(&packets[0]);
        let tcp = TcpHeader::parse(&segment).expect("TCP header");
        assert_eq!(header.source, Ipv4Addr::new(100, 127, 192, 0));
        assert_eq!(header.destination, NIC);
        assert_eq!(tcp.source_port, APP_PORT);
        assert_ne!(tcp.destination_port, 0, "the listener port is chosen");
        assert_eq!(tcp.flags, TCP_SYN);
        assert_valid_tcp(&packets[0]);
        assert_eq!(engine.active_flows(), 1);
    }

    #[tokio::test]
    async fn the_kernel_reply_is_relayed_to_the_application() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        let injected = wait_for_echo(&mut engine).await;
        let (injected_header, injected_segment) = parse(&injected[0]);
        let injected_tcp = TcpHeader::parse(&injected_segment).expect("TCP");
        let listener_port = injected_tcp.destination_port;
        let identity = injected_header.source;

        let syn_ack = ipv4_tcp(
            SocketAddr::from((NIC, listener_port)),
            SocketAddr::from((identity, APP_PORT)),
            TCP_SYN | TCP_ACK,
            5000,
            1001,
            &[],
        );
        engine.ingest(&syn_ack, 1_001);
        let packets = collect(&mut engine, 1_001);
        assert_eq!(packets.len(), 1);
        let (header, segment) = parse(&packets[0]);
        let tcp = TcpHeader::parse(&segment).expect("TCP");
        assert_eq!(header.source, REMOTE);
        assert_eq!(tcp.source_port, REMOTE_PORT);
        assert_eq!(header.destination, NIC);
        assert_eq!(tcp.destination_port, APP_PORT);
        assert_eq!(tcp.flags, TCP_SYN | TCP_ACK);
        assert_valid_tcp(&packets[0]);
    }

    #[tokio::test]
    async fn a_packet_without_a_flow_is_reset() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        let ack = ipv4_tcp(app(), remote(), TCP_ACK, 2000, 3000, &[]);
        engine.ingest(&ack, 1_000);
        let packets = collect(&mut engine, 1_000);
        assert_eq!(packets.len(), 1);
        let (header, segment) = parse(&packets[0]);
        let tcp = TcpHeader::parse(&segment).expect("TCP");
        assert_eq!(header.source, REMOTE);
        assert_eq!(tcp.source_port, REMOTE_PORT);
        assert_eq!(tcp.flags, TCP_RST);
        assert_valid_tcp(&packets[0]);
    }

    #[tokio::test]
    async fn udp_is_handled_directly_and_replies_are_rebuilt() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        let datagram = ipv4_udp(app(), remote(), b"hello");
        engine.ingest(&datagram, 1_000);
        tokio::task::yield_now().await;
        let mut to_network = host.take_to_network();
        assert_eq!(to_network.recv().await.expect("datagram"), b"hello");

        let reply = host.reply_sender();
        reply.send(b"world".to_vec()).await.expect("reply");
        tokio::task::yield_now().await;
        let packets = collect(&mut engine, 1_001);
        assert_eq!(packets.len(), 1);
        let (header, segment) = parse(&packets[0]);
        let udp = UdpHeader::parse(&segment).expect("UDP");
        assert_eq!(header.source, REMOTE);
        assert_eq!(udp.source_port, REMOTE_PORT);
        assert_eq!(header.destination, NIC);
        assert_eq!(udp.destination_port, APP_PORT);
        assert_eq!(udp.datagram(&segment), b"world");
        assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    }

    async fn wait_for_echo(engine: &mut RewriteTerminator) -> Vec<Vec<u8>> {
        for _ in 0..100 {
            let packets = collect(engine, 1_000);
            if !packets.is_empty() {
                return packets;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        Vec::new()
    }

    #[tokio::test]
    async fn an_echo_request_is_answered_after_the_session_ping() {
        let host = Arc::new(MockHost {
            ping_ok: true,
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));
        engine.ingest(&ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1_000);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1);
        let (header, payload) = parse(&packets[0]);
        assert_eq!(header.source, REMOTE);
        assert_eq!(header.destination, NIC);
        assert_eq!(payload[0], 0, "echo reply");
        assert_eq!(u16::from_be_bytes([payload[4], payload[5]]), 7);
        assert_eq!(u16::from_be_bytes([payload[6], payload[7]]), 9);
        assert_eq!(&payload[ICMP_HEADER_LEN..], b"ping");
        assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    }

    #[tokio::test]
    async fn an_echo_request_to_an_invisible_peer_is_not_answered() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        engine.ingest(&ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1_000);
        assert!(wait_for_echo(&mut engine).await.is_empty());
    }

    #[tokio::test]
    async fn echo_requests_above_the_limit_are_dropped() {
        let host = Arc::new(MockHost {
            ping_ok: true,
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));
        for sequence in 0..5u16 {
            engine.ingest(&ipv4_echo(NIC, REMOTE, sequence, sequence, b"x"), 1_000);
        }
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 4, "four replies may be in flight per peer");
        let (_, _, dropped) = engine.counters();
        assert_eq!(dropped, 1);
    }

    fn relay_route() -> PeerRoute {
        PeerRoute {
            relay: Some(latchet_proto::netmap::RelayId::parse("relay-a").expect("relay id")),
            rtt_ms: Some(12),
        }
    }

    fn with_ttl(mut packet: Vec<u8>, ttl: u8) -> Vec<u8> {
        packet[8] = ttl;
        let checksum = header_checksum(&packet[..IPV4_HEADER_LEN]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    #[tokio::test]
    async fn a_relay_hop_replies_with_time_exceeded_from_its_representative() {
        let host = Arc::new(MockHost {
            ping_ok: true,
            route: Some(relay_route()),
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));
        engine.ingest(&with_ttl(ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1), 1_000);
        let packets = collect(&mut engine, 1_000);
        assert_eq!(packets.len(), 1, "the relay answers the first hop itself");
        let (header, payload) = parse(&packets[0]);
        assert_eq!(header.protocol, IPPROTO_ICMP);
        assert_eq!(header.ttl, 1);
        let expected = latchet_proto::naming::relay_representative_address("relay-a");
        assert_eq!(header.source, expected);
        assert_eq!(payload[0], 11, "time exceeded");
        assert_eq!(payload[1], 0);
        assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
        assert_eq!(
            &payload[ICMP_HEADER_LEN..ICMP_HEADER_LEN + IPV4_HEADER_LEN],
            &with_ttl(ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1)[..IPV4_HEADER_LEN]
        );
    }

    #[tokio::test]
    async fn a_udp_probe_at_the_peer_gets_port_unreachable_after_the_ping() {
        let host = Arc::new(MockHost {
            ping_ok: true,
            route: Some(relay_route()),
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));
        engine.ingest(&with_ttl(ipv4_udp(app(), remote(), b"probe"), 2), 1_000);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1);
        let (header, payload) = parse(&packets[0]);
        assert_eq!(header.protocol, IPPROTO_ICMP);
        assert_eq!(header.source, REMOTE);
        assert_eq!(payload[0], 3, "destination unreachable");
        assert_eq!(payload[1], 3, "port unreachable");
        assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    }

    #[tokio::test]
    async fn a_tcp_probe_at_the_peer_gets_a_reset_after_the_ping() {
        let host = Arc::new(MockHost {
            ping_ok: true,
            route: Some(PeerRoute {
                relay: None,
                rtt_ms: Some(1),
            }),
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));
        let syn = with_ttl(ipv4_tcp(app(), remote(), TCP_SYN, 4_000, 0, b""), 1);
        engine.ingest(&syn, 1_000);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1);
        let (header, payload) = parse(&packets[0]);
        assert_eq!(header.protocol, IPPROTO_TCP);
        assert_eq!(header.source, REMOTE);
        assert_eq!(header.destination, NIC);
        let tcp = TcpHeader::parse(&payload).expect("TCP reset");
        assert_eq!(tcp.flags & TCP_RST, TCP_RST);
        assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    }

    #[tokio::test]
    async fn malformed_packets_are_dropped_without_panicking() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        let mut fragment = ipv4_udp(app(), remote(), b"hello");
        fragment[6] = 0x20;
        let oversized = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        for packet in [&[][..], &[0x45u8][..], &oversized[..], &fragment[..]] {
            engine.ingest(packet, 1_000);
            assert!(collect(&mut engine, 1_000).is_empty());
        }
        let (_, _, dropped) = engine.counters();
        assert_eq!(dropped, 4);
    }

    #[tokio::test]
    async fn the_flow_and_packet_limits_are_enforced() {
        let host = Arc::new(MockHost::default());
        let mut config = RewriteConfig::new(NIC);
        config.max_tcp_flows = 1;
        config.max_queued_packets = 1;
        let mut engine = engine(Arc::clone(&host), config);
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        let other_app = SocketAddr::from((NIC, APP_PORT + 1));
        engine.ingest(&ipv4_tcp(other_app, remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        let packets = collect(&mut engine, 1_000);
        assert!(packets.len() <= 1, "the queue limit bounds the output");
        assert_eq!(engine.active_flows(), 1);
    }

    #[tokio::test]
    async fn poll_at_reports_the_next_expiry() {
        let host = Arc::new(MockHost::default());
        let mut config = RewriteConfig::new(NIC);
        config.udp_idle_ms = 5_000;
        let mut engine = engine(Arc::clone(&host), config);
        assert_eq!(engine.poll_at(1_000), None);
        engine.ingest(&ipv4_udp(app(), remote(), b"x"), 1_000);
        assert_eq!(engine.poll_at(1_000), Some(6_000));
    }

    #[tokio::test]
    async fn the_message_queue_is_bounded() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(host);
        // A peer can make the network send datagrams back at line rate while the
        // caller polls slowly; the task-to-engine queue must not grow without a
        // bound, and what cannot be queued must be counted instead of lost
        // silently.
        for _ in 0..1024 {
            engine.push_message(Message::UdpReply {
                app: app(),
                remote: remote(),
                payload: vec![0u8; 64],
            });
        }
        assert!(
            engine.queued_messages() <= 256,
            "the flow message queue must stay bounded, got {}",
            engine.queued_messages()
        );
        assert!(
            engine.dropped_message_count() > 0,
            "messages that did not fit are counted as drops"
        );
        engine.poll(1_000, &mut |_| {});
        assert_eq!(engine.queued_messages(), 0);
    }

    #[tokio::test]
    async fn a_flow_end_is_not_lost_when_the_message_queue_is_full() {
        #[derive(Default)]
        struct NoUdpHost;
        impl RewriteHost for NoUdpHost {
            fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
                Some(RewriteTarget::Address(address))
            }
            fn dial_tcp(
                &self,
                _target: RewriteTarget,
                _port: u16,
            ) -> PeerFuture<Box<dyn PeerStream>> {
                Box::pin(std::future::pending())
            }
            fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
                Box::pin(async { Err(io::Error::other("no UDP in this test")) })
            }
        }

        let mut engine = RewriteTerminator::new(
            RewriteConfig::new(NIC),
            Arc::new(NoUdpHost) as Arc<dyn RewriteHost>,
            tokio::runtime::Handle::current(),
        )
        .expect("rewrite config");
        engine.ingest(&ipv4_udp(app(), remote(), b"x"), 1_000);
        // The flow task has not run yet; fill the queue it will report to.
        for _ in 0..MESSAGE_QUEUE {
            assert!(engine.push_message(Message::UdpReply {
                app: SocketAddr::from((Ipv4Addr::new(100, 64, 9, 9), 1)),
                remote: remote(),
                payload: vec![0u8; 8],
            }));
        }
        assert_eq!(engine.udp.len(), 1);
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            engine.poll(1_000, &mut |_| {});
            if engine.udp.is_empty() {
                break;
            }
        }
        assert!(
            engine.udp.is_empty(),
            "the end of the flow must reach the engine once there is room"
        );
    }

    /// A TCP flow whose peer refused it while the message queue was full
    /// still ends in the engine once there is room: its entry and fake
    /// identity are released and the application gets its reset.
    #[tokio::test]
    async fn a_tcp_flow_end_is_not_lost_when_the_message_queue_is_full() {
        struct RefusingHost;
        impl RewriteHost for RefusingHost {
            fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
                Some(RewriteTarget::Address(address))
            }
            fn dial_tcp(
                &self,
                _target: RewriteTarget,
                _port: u16,
            ) -> PeerFuture<Box<dyn PeerStream>> {
                Box::pin(async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) })
            }
            fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
                Box::pin(async { Err(io::Error::other("no UDP in this test")) })
            }
        }

        let mut config = RewriteConfig::new(NIC);
        config.listen_address = Ipv4Addr::LOCALHOST;
        let mut engine = RewriteTerminator::new(
            config,
            Arc::new(RefusingHost) as Arc<dyn RewriteHost>,
            tokio::runtime::Handle::current(),
        )
        .expect("rewrite config");
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        // The flow task has not run yet; fill the queue it will report to.
        for _ in 0..MESSAGE_QUEUE {
            assert!(engine.push_message(Message::UdpReply {
                app: SocketAddr::from((Ipv4Addr::new(100, 64, 9, 9), 1)),
                remote: remote(),
                payload: vec![0u8; 8],
            }));
        }
        assert_eq!(engine.tcp.len(), 1);
        assert_eq!(engine.tcp_by_identity.len(), 1);
        let mut reset = false;
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            engine.poll(1_000, &mut |packet| {
                if Ipv4Header::parse(packet).is_some_and(|header| header.protocol == IPPROTO_TCP) {
                    reset |= TcpHeader::parse(&packet[IPV4_HEADER_LEN..])
                        .is_some_and(|tcp| tcp.flags & TCP_RST != 0);
                }
            });
            if engine.tcp.is_empty() {
                break;
            }
        }
        assert!(
            engine.tcp.is_empty(),
            "the end of the flow must reach the engine once there is room"
        );
        assert!(engine.tcp_by_identity.is_empty());
        assert!(engine.used_identities.is_empty());
        assert!(reset, "the application is reset");
    }

    #[tokio::test]
    async fn flows_that_share_a_source_port_on_different_addresses_stay_distinct() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        let other = Ipv4Addr::new(100, 64, 0, 9);
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        engine.ingest(
            &ipv4_tcp(
                SocketAddr::from((other, APP_PORT)),
                remote(),
                TCP_SYN,
                1000,
                0,
                &[],
            ),
            1_000,
        );
        let mut packets = Vec::new();
        for _ in 0..100 {
            packets = collect(&mut engine, 1_000);
            if packets.len() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(packets.len(), 2, "both SYNs reach the kernel");
        let (first_header, _first_segment) = parse(&packets[0]);
        let (second_header, second_segment) = parse(&packets[1]);
        assert_ne!(
            first_header.source, second_header.source,
            "each flow gets its own identity address"
        );
        // The kernel reply for the second flow must reach the second local
        // address, not the first one.
        let second_local = TcpHeader::parse(&second_segment).expect("TCP");
        let syn_ack = ipv4_tcp(
            SocketAddr::from((NIC, second_local.destination_port)),
            SocketAddr::from((second_header.source, APP_PORT)),
            TCP_SYN | TCP_ACK,
            5000,
            1001,
            &[],
        );
        engine.ingest(&syn_ack, 1_001);
        let relayed = collect(&mut engine, 1_001);
        assert_eq!(relayed.len(), 1);
        let (header, _) = parse(&relayed[0]);
        assert_eq!(header.destination, other);
    }

    #[tokio::test]
    async fn only_the_flows_kernel_listener_can_speak_for_it() {
        let host = Arc::new(MockHost::default());
        let mut engine = default_engine(Arc::clone(&host));
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        let mut packets = Vec::new();
        for _ in 0..100 {
            packets = collect(&mut engine, 1_000);
            if !packets.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(packets.len(), 1);
        let (syn_header, syn_segment) = parse(&packets[0]);
        let listener = TcpHeader::parse(&syn_segment)
            .expect("TCP")
            .destination_port;
        let forged_from = |port: u16| {
            ipv4_tcp(
                SocketAddr::from((NIC, port)),
                SocketAddr::from((syn_header.source, APP_PORT)),
                TCP_ACK,
                5000,
                1001,
                b"forged",
            )
        };
        engine.ingest(&forged_from(listener.wrapping_add(1)), 1_001);
        assert!(
            collect(&mut engine, 1_001).is_empty(),
            "another local port must not inject into the flow"
        );
        engine.ingest(&forged_from(listener), 1_002);
        assert_eq!(collect(&mut engine, 1_002).len(), 1);
    }

    #[tokio::test]
    async fn a_process_local_datagram_is_answered_without_a_flow() {
        #[derive(Default)]
        struct AnsweringHost {
            inner: MockHost,
        }

        impl RewriteHost for AnsweringHost {
            fn resolve(&self, address: IpAddr, port: u16, proto: Proto) -> Option<RewriteTarget> {
                self.inner.resolve(address, port, proto)
            }

            fn dial_tcp(
                &self,
                target: RewriteTarget,
                port: u16,
            ) -> PeerFuture<Box<dyn PeerStream>> {
                self.inner.dial_tcp(target, port)
            }

            fn open_udp(&self, target: RewriteTarget, port: u16) -> PeerFuture<UdpAssociation> {
                self.inner.open_udp(target, port)
            }

            fn serve_udp(&self, _destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
                Some(payload.iter().rev().copied().collect())
            }
        }

        let host = Arc::new(AnsweringHost::default());
        let mut config = RewriteConfig::new(NIC);
        config.listen_address = Ipv4Addr::LOCALHOST;
        let mut engine = RewriteTerminator::new(config, host, tokio::runtime::Handle::current())
            .expect("rewrite config");
        let dns: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 53);
        engine.ingest(
            &ipv4_udp(app(), SocketAddr::from((dns, 53)), b"query"),
            1_000,
        );
        let packets = collect(&mut engine, 1_000);
        assert_eq!(packets.len(), 1);
        let (header, segment) = parse(&packets[0]);
        let udp = UdpHeader::parse(&segment).expect("UDP");
        assert_eq!(header.source, dns);
        assert_eq!(udp.source_port, 53);
        assert_eq!(header.destination, NIC);
        assert_eq!(udp.destination_port, APP_PORT);
        assert_eq!(udp.datagram(&segment), b"yreuq");
        assert_eq!(engine.active_flows(), 0);
    }

    #[tokio::test]
    async fn a_connection_from_anyone_but_the_rewritten_flow_is_not_bridged() {
        #[derive(Default)]
        struct CountingHost {
            dials: std::sync::atomic::AtomicUsize,
        }
        impl RewriteHost for CountingHost {
            fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
                Some(RewriteTarget::Address(address))
            }
            fn dial_tcp(
                &self,
                _target: RewriteTarget,
                _port: u16,
            ) -> PeerFuture<Box<dyn PeerStream>> {
                self.dials.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::pending())
            }
            fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
                Box::pin(async { Err(io::Error::other("no UDP in this test")) })
            }
        }

        let host = Arc::new(CountingHost::default());
        let mut config = RewriteConfig::new(NIC);
        config.listen_address = Ipv4Addr::LOCALHOST;
        let mut engine = RewriteTerminator::new(
            config,
            Arc::clone(&host) as Arc<dyn RewriteHost>,
            tokio::runtime::Handle::current(),
        )
        .expect("rewrite config");
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        // The kernel handshake is withheld until the upstream dial succeeds, so
        // no SYN reaches the device while the dial is pending.
        assert_eq!(host.dials.load(Ordering::SeqCst), 1);
        assert!(collect(&mut engine, 1_000).is_empty());
    }

    #[tokio::test]
    async fn a_refused_dial_resets_the_application_before_the_kernel_handshake() {
        struct RefusingHost;
        impl RewriteHost for RefusingHost {
            fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
                Some(RewriteTarget::Address(address))
            }
            fn dial_tcp(
                &self,
                _target: RewriteTarget,
                _port: u16,
            ) -> PeerFuture<Box<dyn PeerStream>> {
                Box::pin(async { Err(io::Error::other("refused")) })
            }
            fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
                Box::pin(async { Err(io::Error::other("no UDP in this test")) })
            }
        }
        let mut config = RewriteConfig::new(NIC);
        config.listen_address = Ipv4Addr::LOCALHOST;
        let mut engine = RewriteTerminator::new(
            config,
            Arc::new(RefusingHost),
            tokio::runtime::Handle::current(),
        )
        .expect("rewrite config");
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1, "the refusal reaches the application");
        let (header, segment) = parse(&packets[0]);
        assert_eq!(header.source, REMOTE);
        assert_eq!(header.destination, NIC);
        let tcp = TcpHeader::parse(&segment).expect("TCP");
        assert_eq!(tcp.flags & TCP_RST, TCP_RST);
        assert_eq!(engine.active_flows(), 0);
        assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    }

    #[test]
    fn only_refusals_reset_and_unreachable_dials_stay_silent() {
        use latchet_proto::errors::{ErrorCode, ErrorObject};
        let wrap = |code| io::Error::other(ErrorObject::from_code(code));
        for code in [
            ErrorCode::Timeout,
            ErrorCode::PeerUnreachable,
            ErrorCode::RelayUnavailable,
        ] {
            assert!(dial_should_stay_silent(&wrap(code)), "{code:?}");
        }
        for code in [
            ErrorCode::PolicyDenied,
            ErrorCode::PortNotPublished,
            ErrorCode::PermissionDenied,
        ] {
            assert!(!dial_should_stay_silent(&wrap(code)), "{code:?}");
        }
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let mut config = RewriteConfig::new(Ipv4Addr::UNSPECIFIED);
        assert_eq!(config.validate(), Err(RewriteConfigError::NicAddress));
        config = RewriteConfig::new(NIC);
        config.flow_identity_prefix = 25;
        assert_eq!(
            config.validate(),
            Err(RewriteConfigError::FlowIdentityPrefix)
        );
        config = RewriteConfig::new(NIC);
        config.mtu = 100;
        assert_eq!(config.validate(), Err(RewriteConfigError::Mtu));
        config = RewriteConfig::new(NIC);
        config.nic_address_v6 = Some("fd88:833a:6602::1".parse().unwrap());
        config.mtu = 1200;
        assert_eq!(config.validate(), Err(RewriteConfigError::Mtu));
    }

    const NIC6: Ipv6Addr = Ipv6Addr::new(
        0xfd88, 0x833a, 0x6602, 0x7b4e, 0x61b8, 0x69b4, 0x05cb, 0xa128,
    );
    const REMOTE6: Ipv6Addr = Ipv6Addr::new(
        0xfd88, 0x833a, 0x6602, 0xed53, 0x8f7b, 0xd3f9, 0x387f, 0x220e,
    );

    fn app6() -> SocketAddr {
        SocketAddr::from((NIC6, APP_PORT))
    }

    fn remote6() -> SocketAddr {
        SocketAddr::from((REMOTE6, REMOTE_PORT))
    }

    fn dual_engine(host: Arc<MockHost>) -> RewriteTerminator {
        let mut config = RewriteConfig::new(NIC);
        config.listen_address = Ipv4Addr::LOCALHOST;
        config.nic_address_v6 = Some(NIC6);
        config.listen_address_v6 = Some(Ipv6Addr::LOCALHOST);
        RewriteTerminator::new(config, host, tokio::runtime::Handle::current())
            .expect("dual-stack rewrite config")
    }

    fn ipv6_tcp(
        from: SocketAddr,
        to: SocketAddr,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let (IpAddr::V6(from_ip), IpAddr::V6(to_ip)) = (from.ip(), to.ip()) else {
            panic!("IPv6");
        };
        let payload_len = TCP_HEADER_LEN + payload.len();
        let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
        write_ipv6_header(
            &mut packet,
            [0x60, 0, 0, 0],
            IPPROTO_TCP,
            64,
            payload_len as u16,
            from_ip,
            to_ip,
        );
        let segment = &mut packet[IPV6_HEADER_LEN..];
        segment[0..2].copy_from_slice(&from.port().to_be_bytes());
        segment[2..4].copy_from_slice(&to.port().to_be_bytes());
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = flags;
        segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
        segment[TCP_HEADER_LEN..].copy_from_slice(payload);
        let csum = transport_checksum_v6(IPPROTO_TCP, from_ip, to_ip, segment);
        segment[16..18].copy_from_slice(&csum.to_be_bytes());
        packet
    }

    fn ipv6_echo(
        from: Ipv6Addr,
        to: Ipv6Addr,
        hop_limit: u8,
        id: u16,
        sequence: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = ICMP_HEADER_LEN + payload.len();
        let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
        write_ipv6_header(
            &mut packet,
            [0x60, 0, 0, 0],
            IPPROTO_ICMPV6,
            hop_limit,
            payload_len as u16,
            from,
            to,
        );
        let icmp = &mut packet[IPV6_HEADER_LEN..];
        icmp[0] = ICMPV6_ECHO_REQUEST;
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
        icmp[ICMP_HEADER_LEN..].copy_from_slice(payload);
        let csum = transport_checksum_v6(IPPROTO_ICMPV6, from, to, icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        packet
    }

    fn parse_v6(packet: &[u8]) -> (Ipv6Header, Vec<u8>) {
        let header = Ipv6Header::parse(packet).expect("IPv6 header");
        let payload =
            packet[IPV6_HEADER_LEN..IPV6_HEADER_LEN + usize::from(header.payload_len)].to_vec();
        (header, payload)
    }

    fn assert_valid_v6_checksum(packet: &[u8]) {
        let (header, payload) = parse_v6(packet);
        let mut pseudo = Vec::with_capacity(40 + payload.len());
        pseudo.extend_from_slice(&header.source.octets());
        pseudo.extend_from_slice(&header.destination.octets());
        pseudo.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, header.next_header]);
        pseudo.extend_from_slice(&payload);
        assert_eq!(checksum(&pseudo), 0, "IPv6 upper-layer checksum");
    }

    #[tokio::test]
    async fn ipv6_tcp_flow_is_rewritten_and_kernel_reply_is_relayed() {
        let host = Arc::new(MockHost::default());
        let mut engine = dual_engine(Arc::clone(&host));
        engine.ingest(&ipv6_tcp(app6(), remote6(), TCP_SYN, 1000, 0, &[]), 1_000);
        let injected = wait_for_echo(&mut engine).await;
        assert_eq!(injected.len(), 1);
        assert_valid_v6_checksum(&injected[0]);
        let (header, segment) = parse_v6(&injected[0]);
        let tcp = TcpHeader::parse(&segment).expect("TCP");
        assert_eq!(header.destination, NIC6);
        assert_eq!(
            &header.source.octets()[..8],
            &crate::mapping::FLOW_IDENTITY_IPV6_NET.octets()[..8]
        );
        assert_eq!(tcp.source_port, APP_PORT);
        assert_ne!(tcp.destination_port, 0);

        let syn_ack = ipv6_tcp(
            SocketAddr::from((NIC6, tcp.destination_port)),
            SocketAddr::from((header.source, APP_PORT)),
            TCP_SYN | TCP_ACK,
            5000,
            1001,
            &[],
        );
        engine.ingest(&syn_ack, 1_001);
        let relayed = collect(&mut engine, 1_001);
        assert_eq!(relayed.len(), 1);
        assert_valid_v6_checksum(&relayed[0]);
        let (r_header, r_segment) = parse_v6(&relayed[0]);
        let r_tcp = TcpHeader::parse(&r_segment).expect("TCP");
        assert_eq!(r_header.source, REMOTE6);
        assert_eq!(r_header.destination, NIC6);
        assert_eq!(r_tcp.source_port, REMOTE_PORT);
        assert_eq!(r_tcp.destination_port, APP_PORT);
        assert_eq!(r_tcp.flags, TCP_SYN | TCP_ACK);
    }

    /// The IPv6 path checks the source port too: only the kernel listener of
    /// a flow may speak for it.
    #[tokio::test]
    async fn only_the_flows_kernel_listener_can_speak_for_it_over_ipv6() {
        let host = Arc::new(MockHost::default());
        let mut engine = dual_engine(Arc::clone(&host));
        engine.ingest(&ipv6_tcp(app6(), remote6(), TCP_SYN, 1000, 0, &[]), 1_000);
        let injected = wait_for_echo(&mut engine).await;
        assert_eq!(injected.len(), 1);
        let (syn_header, syn_segment) = parse_v6(&injected[0]);
        let listener = TcpHeader::parse(&syn_segment)
            .expect("TCP")
            .destination_port;
        let forged_from = |port: u16| {
            ipv6_tcp(
                SocketAddr::from((NIC6, port)),
                SocketAddr::from((syn_header.source, APP_PORT)),
                TCP_ACK,
                5000,
                1001,
                b"forged",
            )
        };
        let dropped = engine.dropped;
        engine.ingest(&forged_from(listener.wrapping_add(1)), 1_001);
        assert!(
            collect(&mut engine, 1_001).is_empty(),
            "another local port must not inject into the flow"
        );
        assert_eq!(engine.dropped, dropped + 1);
        engine.ingest(&forged_from(listener), 1_002);
        assert_eq!(collect(&mut engine, 1_002).len(), 1);
    }

    #[tokio::test]
    async fn ipv6_udp_and_icmpv6_echo_and_traceroute_work() {
        let host = Arc::new(MockHost {
            ping_ok: true,
            route: Some(relay_route()),
            ..MockHost::default()
        });
        let mut engine = dual_engine(Arc::clone(&host));

        // UDP roundtrip.
        let datagram = build_udp_packet(app6(), remote6(), b"v6hello").expect("udp6");
        engine.ingest(&datagram, 1_000);
        tokio::task::yield_now().await;
        let mut to_net = host.take_to_network();
        assert_eq!(to_net.recv().await.expect("payload"), b"v6hello");
        host.reply_sender()
            .send(b"v6world".to_vec())
            .await
            .expect("send");
        tokio::task::yield_now().await;
        let packets = collect(&mut engine, 1_001);
        assert_eq!(packets.len(), 1);
        assert_valid_v6_checksum(&packets[0]);
        let (uh, useg) = parse_v6(&packets[0]);
        assert_eq!(uh.source, REMOTE6);
        assert_eq!(uh.destination, NIC6);
        assert_eq!(UdpHeader::parse(&useg).unwrap().datagram(&useg), b"v6world");

        // ICMPv6 echo reply.
        engine.ingest(&ipv6_echo(NIC6, REMOTE6, 64, 11, 22, b"ping6"), 1_002);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1);
        assert_valid_v6_checksum(&packets[0]);
        let (ih, ipayload) = parse_v6(&packets[0]);
        assert_eq!(ih.source, REMOTE6);
        assert_eq!(ih.destination, NIC6);
        assert_eq!(ipayload[0], ICMPV6_ECHO_REPLY);
        assert_eq!(&ipayload[ICMP_HEADER_LEN..], b"ping6");

        // Relay hop traceroute (hop_limit = 1) -> ICMPv6 Time Exceeded from relay representative IPv6.
        engine.ingest(&ipv6_echo(NIC6, REMOTE6, 1, 11, 23, b"hop1"), 1_003);
        let packets = collect(&mut engine, 1_003);
        assert_eq!(packets.len(), 1);
        assert_valid_v6_checksum(&packets[0]);
        let (th, tpayload) = parse_v6(&packets[0]);
        assert_eq!(
            th.source,
            crate::mapping::relay_representative_ipv6("relay-a")
        );
        assert_eq!(tpayload[0], ICMPV6_TIME_EXCEEDED);
        assert_eq!(tpayload[1], 0);

        // Peer hop UDP traceroute (hop_limit = 2) -> ICMPv6 Port Unreachable.
        let mut udp_probe = build_udp_packet(app6(), remote6(), b"probe6").expect("udp6");
        udp_probe[7] = 2;
        engine.ingest(&udp_probe, 1_004);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1);
        assert_valid_v6_checksum(&packets[0]);
        let (ph, ppayload) = parse_v6(&packets[0]);
        assert_eq!(ph.source, REMOTE6);
        assert_eq!(ppayload[0], ICMPV6_DEST_UNREACHABLE);
        assert_eq!(ppayload[1], ICMPV6_CODE_PORT_UNREACHABLE);
    }

    #[tokio::test]
    async fn routed_icmp_echo_preserves_id_seq_and_returned_payload() {
        let host = Arc::new(MockHost {
            ping_ok: false,
            routed_ping_ok: true,
            routed_ping_reply: Some(b"echoed-by-exit".to_vec()),
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));
        let public = Ipv4Addr::new(203, 0, 113, 9);
        engine.ingest(&ipv4_echo(NIC, public, 0x1234, 7, b"request"), 1_000);
        let packets = wait_for_echo(&mut engine).await;
        assert_eq!(packets.len(), 1);
        assert_eq!(
            host.routed_ping_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let header = Ipv4Header::parse(&packets[0]).expect("IPv4");
        assert_eq!(header.source, public);
        assert_eq!(header.destination, NIC);
        assert_eq!(header.protocol, IPPROTO_ICMP);
        let icmp = &packets[0][IPV4_HEADER_LEN..header.total_len as usize];
        assert_eq!(icmp[0], 0);
        assert_eq!(icmp[1], 0);
        assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), 0x1234);
        assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 7);
        assert_eq!(&icmp[ICMP_HEADER_LEN..], b"echoed-by-exit");
        assert_eq!(checksum(icmp), 0);

        // When routed ping is not permitted, the engine stays silent.
        let silent_host = Arc::new(MockHost::default());
        let mut silent_engine = default_engine(silent_host);
        silent_engine.ingest(&ipv4_echo(NIC, public, 0x1234, 8, b"denied"), 2_000);
        tokio::task::yield_now().await;
        assert!(collect(&mut silent_engine, 2_010).is_empty());
    }

    #[test]
    fn routed_icmp_path_computes_remaining_ttl_for_direct_and_relayed() {
        let direct = RoutedIcmpPath {
            router_ip: Some(Ipv4Addr::new(100, 64, 0, 9)),
            relay: None,
        };
        assert_eq!(direct.latchet_hops(), 1);
        assert_eq!(direct.remaining_ttl(0), None);
        assert_eq!(direct.remaining_ttl(1), None);
        assert_eq!(direct.remaining_ttl(2), Some(1));
        assert_eq!(direct.remaining_ttl(5), Some(4));

        let relayed = RoutedIcmpPath {
            router_ip: Some(Ipv4Addr::new(100, 64, 0, 9)),
            relay: Some(latchet_proto::netmap::RelayId::parse("relay-a").unwrap()),
        };
        assert_eq!(relayed.latchet_hops(), 2);
        assert_eq!(relayed.remaining_ttl(1), None);
        assert_eq!(relayed.remaining_ttl(2), None);
        assert_eq!(relayed.remaining_ttl(3), Some(1));
        assert_eq!(relayed.remaining_ttl(6), Some(4));
    }

    #[tokio::test]
    async fn routed_traceroute_synthesizes_time_exceeded_and_all_three_target_replies() {
        let exit_ip = Ipv4Addr::new(100, 64, 0, 9);
        let hop1 = Ipv4Addr::new(198, 51, 100, 1);
        let hop2 = Ipv4Addr::new(198, 51, 100, 2);
        let public = Ipv4Addr::new(203, 0, 113, 9);
        let relay = latchet_proto::netmap::RelayId::parse("relay-a").unwrap();
        let host = Arc::new(MockHost {
            routed_path: Some(RoutedIcmpPath {
                router_ip: Some(exit_ip),
                relay: Some(relay.clone()),
            }),
            exit_ping_ok: true,
            routed_probe_hops: vec![hop1, hop2],
            ..MockHost::default()
        });
        let mut engine = default_engine(Arc::clone(&host));

        // TTL=1 (relayed): immediate Time Exceeded from relay representative address.
        let mut udp1 = build_udp_packet(
            SocketAddr::from((NIC, 40001)),
            SocketAddr::from((public, 33434)),
            b"probe",
        )
        .unwrap();
        udp1[8] = 1;
        engine.ingest(&udp1, 1_000);
        let out = collect(&mut engine, 1_000);
        assert_eq!(out.len(), 1);
        let h = Ipv4Header::parse(&out[0]).unwrap();
        assert_eq!(
            h.source,
            latchet_proto::naming::relay_representative_address(relay.as_str())
        );
        let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
        assert_eq!(icmp[0], 11);
        assert_eq!(icmp[1], 0);
        assert_eq!(checksum(icmp), 0);
        // Embedded original probe IPv4 header + 8 bytes of UDP header.
        let quoted = &icmp[ICMP_HEADER_LEN..];
        assert_eq!(quoted.len(), IPV4_HEADER_LEN + 8);
        assert_eq!(&quoted[16..20], &public.octets());
        assert_eq!(u16::from_be_bytes([quoted[20], quoted[21]]), 40001);
        assert_eq!(u16::from_be_bytes([quoted[22], quoted[23]]), 33434);

        // TTL=2 (relayed): Time Exceeded from the exit router's overlay IP after session ping.
        let mut udp2 = udp1.clone();
        udp2[8] = 2;
        engine.ingest(&udp2, 1_001);
        let out = wait_for_echo(&mut engine).await;
        assert_eq!(out.len(), 1);
        let h = Ipv4Header::parse(&out[0]).unwrap();
        assert_eq!(h.source, exit_ip);
        let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
        assert_eq!(icmp[0], 11);
        assert_eq!(checksum(icmp), 0);

        // TTL=3 (remaining_ttl=1): Time Exceeded from hop1 behind exit.
        let mut udp3 = udp1.clone();
        udp3[8] = 3;
        engine.ingest(&udp3, 1_002);
        let out = wait_for_echo(&mut engine).await;
        let h = Ipv4Header::parse(&out[0]).unwrap();
        assert_eq!(h.source, hop1);
        let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
        assert_eq!(icmp[0], 11);
        assert_eq!(icmp[1], 0);
        assert_eq!(checksum(icmp), 0);
        assert_eq!(
            &icmp[ICMP_HEADER_LEN + 16..ICMP_HEADER_LEN + 20],
            &public.octets()
        );

        // TTL=5 (remaining_ttl=3 > 2 hops): reaches target -> UDP gets Port Unreachable (3/3).
        let mut udp5 = udp1.clone();
        udp5[8] = 5;
        engine.ingest(&udp5, 1_003);
        let out = wait_for_echo(&mut engine).await;
        let h = Ipv4Header::parse(&out[0]).unwrap();
        assert_eq!(h.source, public);
        let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
        assert_eq!(icmp[0], 3);
        assert_eq!(icmp[1], 3);
        assert_eq!(checksum(icmp), 0);

        // ICMP target reply (TTL=5): Echo Reply preserving id, seq, payload.
        let mut icmp5 = ipv4_echo(NIC, public, 0x2222, 9, b"tr-icmp");
        icmp5[8] = 5;
        engine.ingest(&icmp5, 1_004);
        let out = wait_for_echo(&mut engine).await;
        let h = Ipv4Header::parse(&out[0]).unwrap();
        assert_eq!(h.source, public);
        let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
        assert_eq!(icmp[0], 0);
        assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), 0x2222);
        assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 9);
        assert_eq!(&icmp[ICMP_HEADER_LEN..], b"tr-icmp");
        assert_eq!(checksum(icmp), 0);

        // TCP SYN target reply (TTL=5): TCP RST|ACK with ack = seq + 1.
        let mut tcp5 = ipv4_tcp(
            SocketAddr::from((NIC, 41234)),
            SocketAddr::from((public, 80)),
            TCP_SYN,
            7000,
            0,
            &[],
        );
        tcp5[8] = 5;
        engine.ingest(&tcp5, 1_005);
        let out = wait_for_echo(&mut engine).await;
        let h = Ipv4Header::parse(&out[0]).unwrap();
        assert_eq!(h.source, public);
        assert_eq!(h.protocol, IPPROTO_TCP);
        let seg = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
        let tcp = TcpHeader::parse(seg).unwrap();
        assert_eq!(tcp.source_port, 80);
        assert_eq!(tcp.destination_port, 41234);
        assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
        assert_eq!(u32::from_be_bytes(tcp.ack), 7001);

        // Confirm exact remaining TTLs sent to the exit node (1 for TTL=3, 3 for each TTL=5).
        assert_eq!(*host.routed_probe_ttls.lock().unwrap(), vec![1, 3, 3, 3]);
    }

    #[tokio::test]
    async fn gated_expiry_matches_exact_deadlines_for_idle_refreshed_and_done_flows() {
        let host = Arc::new(MockHost::default());
        let mut config = RewriteConfig::new(NIC);
        config.tcp_idle_ms = 5_000;
        config.udp_idle_ms = 3_000;
        config.done_grace_ms = 500;
        let mut engine = engine(Arc::clone(&host), config);

        // Idle UDP flow: created at t=1000, expires at t=4000 (not 3999).
        let udp_idle_app = SocketAddr::from((NIC, 41_000));
        engine.ingest(&ipv4_udp(udp_idle_app, remote(), b"idle"), 1_000);
        // Active UDP flow: created at t=1000, refreshed at t=2500 -> expires at t=5500.
        let udp_active_app = SocketAddr::from((NIC, 41_001));
        engine.ingest(&ipv4_udp(udp_active_app, remote(), b"first"), 1_000);
        assert_eq!(engine.active_flows(), 2);
        assert_eq!(engine.poll_at(1_000), Some(4_000));

        // Refresh the active UDP flow at t=2500.
        engine.ingest(&ipv4_udp(udp_active_app, remote(), b"refresh"), 2_500);
        let _ = collect(&mut engine, 3_999);
        assert_eq!(engine.active_flows(), 2, "neither flow expires at 3999");

        // At t=4000, idle UDP expires; refreshed UDP survives with new deadline 5500.
        let _ = collect(&mut engine, 4_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(4_000), Some(5_500));

        let _ = collect(&mut engine, 5_499);
        assert_eq!(engine.active_flows(), 1, "refreshed flow lives until 5500");
        let _ = collect(&mut engine, 5_500);
        assert_eq!(engine.active_flows(), 0);
        assert_eq!(engine.poll_at(5_500), None);

        // TCP flow: created at t=10_000 (idle deadline 15_000), then TcpDone at t=11_000
        // shortens deadline to 11_500.
        let tcp_app = SocketAddr::from((NIC, 41_002));
        engine.ingest(&ipv4_tcp(tcp_app, remote(), TCP_SYN, 100, 0, &[]), 10_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(10_000), Some(15_000));

        engine.push_message(Message::TcpDone {
            app: tcp_app,
            remote: remote(),
        });
        let _ = collect(&mut engine, 11_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(11_000), Some(11_500));

        let _ = collect(&mut engine, 11_499);
        assert_eq!(engine.active_flows(), 1, "done flow lives through grace");
        let _ = collect(&mut engine, 11_500);
        assert_eq!(engine.active_flows(), 0, "done flow expires at done+grace");
        assert_eq!(engine.poll_at(11_500), None);
    }

    #[tokio::test]
    async fn an_ipv6_tcp_flow_expires_when_no_other_flow_exists() {
        let mut engine = dual_engine(Arc::new(MockHost::default()));
        let idle = engine.config.tcp_idle_ms;
        engine.ingest(&ipv6_tcp(app6(), remote6(), TCP_SYN, 1_000, 0, &[]), 1_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(1_000), Some(1_000 + idle));
        let _ = collect(&mut engine, 999 + idle);
        assert_eq!(engine.active_flows(), 1);
        let _ = collect(&mut engine, 1_000 + idle);
        assert_eq!(engine.active_flows(), 0);
    }

    #[tokio::test]
    async fn an_ipv6_udp_flow_expires_when_no_other_flow_exists() {
        let mut engine = dual_engine(Arc::new(MockHost::default()));
        let idle = engine.config.udp_idle_ms;
        let datagram = build_udp_packet(app6(), remote6(), b"idle").expect("udp6");
        engine.ingest(&datagram, 1_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(1_000), Some(1_000 + idle));
        let _ = collect(&mut engine, 999 + idle);
        assert_eq!(engine.active_flows(), 1);
        let _ = collect(&mut engine, 1_000 + idle);
        assert_eq!(engine.active_flows(), 0);
    }

    #[tokio::test]
    async fn poll_at_stays_accurate_after_refresh_and_removal() {
        let host = Arc::new(MockHost::default());
        let mut config = RewriteConfig::new(NIC);
        config.udp_idle_ms = 5_000;
        let mut engine = engine(Arc::clone(&host), config);

        let app1 = SocketAddr::from((NIC, 42_000));
        let app2 = SocketAddr::from((NIC, 42_001));
        engine.ingest(&ipv4_udp(app1, remote(), b"a"), 1_000);
        assert_eq!(engine.poll_at(1_000), Some(6_000));

        // Refresh app1 at t=3000 (true deadline 8000). At t=6000 next_expiry_ms is stale,
        // so poll_at(6_000) falls back to scanning and reports the refreshed deadline 8000.
        engine.ingest(&ipv4_udp(app1, remote(), b"b"), 3_000);
        assert_eq!(engine.poll_at(6_000), Some(8_000));

        // Polling at t=6000 advances next_expiry_ms without expiring app1.
        let _ = collect(&mut engine, 6_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(6_000), Some(8_000));

        // Removing the sole flow via UdpDone clears next_expiry_ms immediately.
        engine.push_message(Message::UdpDone {
            app: app1,
            remote: remote(),
        });
        let _ = collect(&mut engine, 6_100);
        assert_eq!(engine.active_flows(), 0);
        assert_eq!(engine.poll_at(6_100), None);

        // Two flows: removing the earlier one leaves the later one; once polled at the
        // conservative deadline, poll_at advances to the surviving flow's deadline.
        engine.ingest(&ipv4_udp(app1, remote(), b"c"), 10_000);
        engine.ingest(&ipv4_udp(app2, remote(), b"d"), 12_000);
        engine.push_message(Message::UdpDone {
            app: app1,
            remote: remote(),
        });
        let _ = collect(&mut engine, 12_500);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(15_000), Some(17_000));
        let _ = collect(&mut engine, 15_000);
        assert_eq!(engine.active_flows(), 1);
        assert_eq!(engine.poll_at(15_000), Some(17_000));
    }
}
