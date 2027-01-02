//! The device independent IPv4 stack.
//!
//! Inbound packets are IPv4 packets the local kernel routes into the device:
//! outbound connections of local applications, to an overlay address or to a
//! target of a route this node may use. The stack terminates them and hands the
//! application side out as async streams and datagrams.
//!
//! A listener socket in smoltcp binds one address and port, so a stack that
//! terminates arbitrary destinations needs one socket per destination. The
//! stack therefore inspects the IPv4 and TCP/UDP headers of each inbound
//! packet and creates that socket on the first packet of a new flow, before
//! handing the packet to smoltcp. That is a small, bounded packet parser, not
//! a firewall: policy decisions belong to the daemon.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    HardwareAddress, Icmpv4Packet, Icmpv4Repr, Icmpv6Packet, Icmpv6Repr, IpAddress, IpCidr,
    IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Cidr, Ipv4Packet, Ipv4Repr, Ipv6Cidr, Ipv6Packet,
    Ipv6Repr, TcpPacket, UdpPacket,
};
use tokio::sync::{mpsc, Semaphore};

use crate::dns::{self, Records, Responder};
use crate::exit_names::{ExitNames, Reply};
use crate::flow::{bridge, DirtyWake, QueuedDatagram, SocketState, TcpFlow, UdpFlow};
use crate::mapping::MappingTable;
use crate::resets::{self, Reset, Resets};
use crate::source::HostSources;
use crate::{Config, ConfigError};

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const IPV6_MIN_MTU: usize = 1280;
const HOUSEKEEPING_MS: u64 = 1_000;
const STREAM_SCRATCH_BYTES: usize = 4 * 1024;
const RX_QUEUE_MIN: usize = 4;
/// Datagrams one flow can have waiting for its stream: a QUIC sender bursts up
/// to 64, and the reader may be scheduled only after the next burst began.
const UDP_FLOW_QUEUE: usize = 128;
/// Passes over the sockets in one poll to send the replies that did not fit
/// their buffers at once; the next poll takes the rest.
const UDP_ROUNDS: usize = 64;
/// A connection without data for this long may make room for a new one. A
/// shorter pause is what a long poll or an idle shell looks like.
const TCP_EVICT_IDLE_MS: u64 = 300_000;
/// Answers of the exit node that wait for the packet loop.
const FOUND_QUEUE: usize = 16;

/// A new flow produced by the stack.
#[derive(Debug)]
pub enum Event {
    /// One terminated TCP connection.
    Tcp(TcpFlow),
    /// One UDP flow: a local application endpoint and one overlay endpoint.
    Udp(UdpFlow),
    /// A TCP SYN whose upstream connection must be dialled before the stack
    /// answers it.
    TcpConnect {
        /// Local application endpoint.
        app: SocketAddr,
        /// Overlay peer endpoint.
        remote: SocketAddr,
        /// The complete SYN, replayed once the dial succeeds.
        packet: Vec<u8>,
    },
    /// A TCP or UDP packet with a traceroute TTL/hop-limit; it never becomes a flow.
    Probe {
        /// Destination overlay address.
        destination: IpAddr,
        /// Probe TTL or hop limit.
        ttl: u8,
        /// IP protocol number (6 or 17).
        protocol: u8,
        /// The complete IPv4 or IPv6 probe packet.
        packet: Vec<u8>,
    },
    /// An ICMP or ICMPv6 echo request that must be answered through the session layer.
    Icmp {
        /// Destination overlay address.
        destination: IpAddr,
        /// The probe TTL/hop-limit, so the daemon can answer with the hop that owns it.
        ttl: u8,
        /// The complete IPv4 or IPv6 echo request, kept for the reply's id,
        /// sequence and payload.
        packet: Vec<u8>,
    },
}

struct PendingHandshake {
    handle: SocketHandle,
    created_ms: u64,
}

struct Connection {
    tuple: (SocketAddr, SocketAddr),
    from_app: mpsc::Receiver<Vec<u8>>,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    rx_pending: VecDeque<Vec<u8>>,
    tx_pending: Option<(Vec<u8>, usize)>,
    app_write_closed: bool,
    close_sent: bool,
    abort: mpsc::Receiver<()>,
    /// Shared with the [TcpFlow].
    state: Arc<SocketState>,
    /// Bytes of the flow that the socket took.
    sent: u64,
    /// Its route goes, see [Stack::reset].
    reset: bool,
    last_active_ms: u64,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if self.to_app.is_some() {
            self.state.cut.store(true, Ordering::Release);
        }
        // Nothing that was written can arrive any more.
        self.state.received.store(u64::MAX, Ordering::Relaxed);
    }
}

/// The name answerer of one stack and the replies it queued.
///
/// The answerer is shared so the daemon can answer the same names on another
/// socket (a listener the host's resolver can reach without the adapter) from
/// the very same records and mapping table.
struct DnsState {
    address: Ipv4Addr,
    responder: Arc<Mutex<Responder>>,
    out: VecDeque<Vec<u8>>,
    /// Who looks up public names, and the answers that come from there.
    exit: Option<Arc<ExitNames>>,
    found: (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>),
}

impl DnsState {
    fn responder(&self) -> MutexGuard<'_, Responder> {
        lock_responder(&self.responder)
    }
}

/// Locks a shared answerer.
///
/// Every change under the lock replaces the records or the mapping in one step,
/// so a panic elsewhere cannot leave it half updated and the poison is ignored.
pub fn lock_responder(responder: &Mutex<Responder>) -> MutexGuard<'_, Responder> {
    responder
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One smoltcp UDP socket: it is bound to the remote overlay endpoint, so the
/// local application source is taken from each datagram. Every local source
/// talking to the same remote endpoint is one flow on top of it.
struct UdpAssociation {
    handle: SocketHandle,
    flows: HashMap<SocketAddr, UdpFlowState>,
}

struct UdpFlowState {
    /// Datagrams the local application sent, on their way to the network.
    to_network: mpsc::Sender<QueuedDatagram>,
    /// Payloads the network sent back, on their way to the application.
    from_network: mpsc::Receiver<Vec<u8>>,
    /// A payload the socket had no room for.
    held: Option<Vec<u8>>,
    last_active_ms: u64,
}

/// Device independent IPv4 stack terminating overlay traffic.
///
/// The stack must be created and polled inside a tokio runtime: accepted TCP
/// connections hand out async streams.
pub struct Stack {
    config: Config,
    iface: Interface,
    sockets: SocketSet<'static>,
    rx_queue: VecDeque<Vec<u8>>,
    pending: HashMap<(SocketAddr, SocketAddr), PendingHandshake>,
    connections: HashMap<SocketHandle, Connection>,
    connections_by_tuple: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    dirty: HashSet<SocketHandle>,
    dirty_batch: Vec<SocketHandle>,
    dirty_udp: HashSet<SocketAddr>,
    dirty_udp_batch: Vec<SocketAddr>,
    stream_scratch: Box<[u8; STREAM_SCRATCH_BYTES]>,
    udp: HashMap<SocketAddr, UdpAssociation>,
    udp_flow_count: usize,
    udp_budget: Arc<Semaphore>,
    flows: VecDeque<TcpFlow>,
    udp_flows: VecDeque<UdpFlow>,
    icmp_out: VecDeque<Vec<u8>>,
    icmp_events: VecDeque<(IpAddr, u8, Vec<u8>)>,
    probe_events: VecDeque<(IpAddr, u8, u8, Vec<u8>)>,
    tcp_connect_events: VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>,
    deferred_syn: HashMap<(SocketAddr, SocketAddr), Vec<u8>>,
    admitted_syn: HashSet<(SocketAddr, SocketAddr)>,
    defer_icmp: bool,
    defer_routed_icmp: bool,
    defer_tcp: bool,
    dns: Option<DnsState>,
    sources: Option<HostSources>,
    wake: Arc<DirtyWake>,
    resets: Resets,
    reset_requests: mpsc::Receiver<Reset>,
    next_housekeeping_ms: u64,
}

impl Stack {
    /// Creates a stack for one overlay subnet.
    pub fn new(config: Config) -> Result<Self, ConfigError> {
        config.validate()?;
        let overlay = Ipv4Cidr::new(ipv4(config.overlay), config.prefix_len);
        let mut iface_config = IfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = random_seed();
        let mut probe = ProbeDevice { mtu: config.mtu };
        let mut iface = Interface::new(iface_config, &mut probe, Instant::from_millis(0));
        // The stack terminates connections to arbitrary overlay addresses, so
        // the interface must accept every destination address, not only its
        // own.
        iface.set_any_ip(true);
        let network = overlay.network().address();
        let overlay6 = config
            .overlay_v6
            .map(|(addr, prefix)| Ipv6Cidr::new(ipv6_network(addr, prefix), prefix));
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(network), config.prefix_len));
            if let Some(cidr6) = overlay6 {
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv6(cidr6.address()),
                    cidr6.prefix_len(),
                ));
            }
        });
        // AnyIP ingress additionally asks whether the destination would be
        // routed locally, so a default route through our own interface address
        // makes the whole overlay reachable.
        if iface.routes_mut().add_default_ipv4_route(network).is_err() {
            return Err(ConfigError::Routes);
        }
        if let Some(cidr6) = overlay6 {
            if iface
                .routes_mut()
                .add_default_ipv6_route(cidr6.address())
                .is_err()
            {
                return Err(ConfigError::Routes);
            }
        }

        let dns = config.dns.map(|address| {
            let range = config
                .block
                .map_or(crate::mapping::HOST_MAPPING_CIDR, |block| block.dynamic());
            let mapping = Arc::new(MappingTable::new(
                range,
                config.max_host_mappings,
                config.host_mapping_ttl_ms,
            ));
            DnsState {
                address,
                responder: Arc::new(Mutex::new(Responder::new(address, mapping))),
                out: VecDeque::new(),
                exit: None,
                found: mpsc::channel(FOUND_QUEUE),
            }
        });

        let (resets, reset_requests) = resets::channel();
        let udp_budget = Arc::new(Semaphore::new(config.udp_queue_bytes));
        Ok(Self {
            rx_queue: VecDeque::with_capacity(config.max_queued_packets.min(RX_QUEUE_MIN)),
            // Grows with the flows, so an idle stack holds no empty slots.
            sockets: SocketSet::new(Vec::new()),
            config,
            iface,
            pending: HashMap::new(),
            connections: HashMap::new(),
            connections_by_tuple: HashMap::new(),
            dirty: HashSet::new(),
            dirty_batch: Vec::new(),
            dirty_udp: HashSet::new(),
            dirty_udp_batch: Vec::new(),
            stream_scratch: Box::new([0u8; STREAM_SCRATCH_BYTES]),
            udp: HashMap::new(),
            udp_flow_count: 0,
            udp_budget,
            flows: VecDeque::new(),
            udp_flows: VecDeque::new(),
            icmp_out: VecDeque::new(),
            icmp_events: VecDeque::new(),
            probe_events: VecDeque::new(),
            tcp_connect_events: VecDeque::new(),
            deferred_syn: HashMap::new(),
            admitted_syn: HashSet::new(),
            defer_icmp: false,
            defer_routed_icmp: false,
            defer_tcp: false,
            dns,
            sources: None,
            wake: Arc::new(DirtyWake::new()),
            resets,
            reset_requests,
            next_housekeeping_ms: HOUSEKEEPING_MS,
        })
    }

    /// The configuration this stack was built with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The reserved address this stack answers DNS queries on, if any.
    pub fn dns_address(&self) -> Option<Ipv4Addr> {
        self.dns.as_ref().map(|state| state.address)
    }

    /// The table that answers for host names of routes this node may use.
    ///
    /// The daemon keeps a handle so a connection to a mapped address can be
    /// turned back into the host name that has to be requested through a route.
    pub fn mapping(&self) -> Option<Arc<MappingTable>> {
        self.dns
            .as_ref()
            .map(|state| Arc::clone(state.responder().mapping()))
    }

    /// The answerer of this stack, for answering the same names on another
    /// socket. Lock it with [lock_responder].
    pub fn responder(&self) -> Option<Arc<Mutex<Responder>>> {
        self.dns.as_ref().map(|state| Arc::clone(&state.responder))
    }

    /// Takes new flows, queries and echo requests only from these addresses.
    /// Without it the caller answers for where its packets come from.
    pub fn set_sources(&mut self, sources: HostSources) {
        self.sources = Some(sources);
    }

    fn is_from_host(&self, source: IpAddr) -> bool {
        self.sources
            .as_ref()
            .is_none_or(|sources| sources.has(source))
    }

    /// Ends connections before their route goes, while [run] drives this stack.
    pub fn resets(&self) -> Resets {
        self.resets.clone()
    }

    /// Resets the TCP connections to the addresses `gone` says yes to, also the
    /// ones still being opened. The next [poll](Self::poll) writes the resets.
    fn reset(&mut self, gone: impl Fn(IpAddr) -> bool) {
        for (handle, connection) in &mut self.connections {
            if gone(connection.tuple.1.ip()) {
                connection.reset = true;
                self.dirty.insert(*handle);
            }
        }
        for ((_, remote), pending) in &self.pending {
            if gone(remote.ip()) {
                self.sockets.get_mut::<tcp::Socket>(pending.handle).abort();
            }
        }
        for ((app, remote), syn) in self.deferred_syn.extract_if(|key, _| gone(key.1.ip())) {
            self.icmp_out.extend(tcp_refused(app, remote, &syn));
        }
    }

    /// Has the exit node look up public names whenever `names` says so.
    pub fn set_exit_names(&mut self, names: Arc<ExitNames>) {
        if let Some(state) = self.dns.as_mut() {
            state.exit = Some(names);
        }
    }

    /// Replaces the names the answerer knows.
    ///
    /// The daemon calls this whenever a network map is applied, so the answerer
    /// follows names, addresses and routes without the host having to re-resolve
    /// anything.
    pub fn set_dns_records(&mut self, records: Records) {
        if let Some(state) = self.dns.as_ref() {
            state.responder().set_records(records);
        }
    }

    /// Feeds one inbound IPv4 or IPv6 packet.
    ///
    /// Packets that are not IPv4/IPv6, are not unicast, are fragmented, are larger
    /// than the configured MTU, or carry a protocol this stack does not
    /// terminate are dropped. A destination outside the overlay is accepted
    /// because the kernel only routes a route's targets into the device: the
    /// node, not this filter, decides which external targets may be dialled,
    /// and a target no route covers is refused when the flow is opened. The
    /// parser never panics on malformed input: length and checksum checks come
    /// from smoltcp's wire layer.
    pub fn ingest(&mut self, packet: &[u8], now_ms: u64) {
        if packet.is_empty() || packet.len() > self.config.mtu {
            return;
        }
        match packet[0] >> 4 {
            4 => self.ingest_v4(packet, now_ms),
            6 => self.ingest_v6(packet, now_ms),
            _ => {}
        }
    }

    fn ingest_v4(&mut self, packet: &[u8], now_ms: u64) {
        if packet.len() < IPV4_HEADER_LEN {
            return;
        }
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return;
        };
        if ip.frag_offset() != 0 || ip.more_frags() {
            return;
        }
        let src = ip.src_addr();
        let dst = ip.dst_addr();
        if !is_unicast_address(src) || !is_unicast_address(dst) {
            return;
        }
        // A query to the reserved address is answered here instead of becoming a
        // flow: the address names this process, not a peer.
        if let Some(state) = self.dns.as_mut() {
            if dst == state.address && ip.next_header() == IpProtocol::Udp {
                if let Ok(udp) = UdpPacket::new_checked(ip.payload()) {
                    if udp.dst_port() == dns::PORT {
                        let sources = self.sources.as_ref();
                        if sources.is_some_and(|sources| !sources.has(src.into())) {
                            return;
                        }
                        let question = udp.payload();
                        let port = udp.src_port();
                        let taken = state
                            .exit
                            .as_ref()
                            .and_then(|exit| exit.reply(&state.responder(), question, now_ms));
                        let reply = match taken {
                            None => state.responder().packet_answer(question, now_ms),
                            Some(Reply::Now(reply)) => reply,
                            Some(Reply::Later(later)) => {
                                let found = state.found.0.clone();
                                tokio::spawn(async move {
                                    let reply = later.await;
                                    let packet =
                                        reply.and_then(|reply| udp_reply(dst, src, port, &reply));
                                    if let Some(packet) = packet {
                                        let _ = found.send(packet).await;
                                    }
                                });
                                return;
                            }
                        };
                        if let Some(reply) = reply {
                            if state.out.len() < self.config.max_queued_packets {
                                if let Some(packet) = udp_reply(dst, src, port, &reply) {
                                    state.out.push_back(packet);
                                }
                            }
                        }
                        return;
                    }
                }
            }
        }
        let ttl = ip.hop_limit();
        let protocol = ip.next_header();
        if self.defer_icmp && ttl != 64 && ttl > 0 {
            let routed_probe = !self.in_overlay_v4(dst) && ttl <= crate::MAX_TRACEROUTE_TTL;
            let intercept = match protocol {
                IpProtocol::Udp => ttl <= 2 || routed_probe,
                IpProtocol::Tcp => {
                    ttl <= 2
                        || (routed_probe
                            && TcpPacket::new_checked(ip.payload())
                                .is_ok_and(|tcp| tcp.syn() && !tcp.ack()))
                }
                _ => false,
            };
            if intercept {
                if !self.is_from_host(src.into()) {
                    return;
                }
                if self.probe_events.len() < self.config.max_queued_packets {
                    self.probe_events.push_back((
                        IpAddr::V4(dst),
                        ttl,
                        ipv4_protocol(protocol),
                        packet.to_vec(),
                    ));
                }
                return;
            }
        }
        if protocol == IpProtocol::Icmp {
            if !self.is_from_host(src.into()) {
                return;
            }
            if self.defer_icmp
                || (self.defer_routed_icmp
                    && !self.in_overlay_v4(dst)
                    && self.dns_address() != Some(dst))
            {
                if self.icmp_events.len() < self.config.max_queued_packets {
                    self.icmp_events
                        .push_back((IpAddr::V4(dst), ip.hop_limit(), packet.to_vec()));
                }
            } else if let Some(reply) = echo_reply(packet) {
                if self.icmp_out.len() < self.config.max_queued_packets {
                    self.icmp_out.push_back(reply);
                }
            }
            return;
        }
        self.ingest_transport(
            IpAddr::V4(src),
            IpAddr::V4(dst),
            protocol,
            ip.payload(),
            packet,
            now_ms,
        );
    }

    fn in_overlay_v4(&self, address: Ipv4Addr) -> bool {
        // On a local block only the pinned peer addresses and the adapter's own
        // address stand for nodes; everything else in it is mapped or reserved.
        if let Some(block) = self.config.block {
            return block.pinned().contains(address) || address == block.self_addr();
        }
        // Mapped addresses sit inside the overlay block but stand for routed
        // targets, so they are not peers.
        if latchet_proto::naming::is_mapped_range_address(address)
            && !latchet_proto::naming::is_dns_block_address(address)
        {
            return false;
        }
        let mask = if self.config.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - self.config.prefix_len)
        };
        (u32::from(address) & mask) == (u32::from(self.config.overlay) & mask)
    }

    fn ingest_v6(&mut self, packet: &[u8], now_ms: u64) {
        if packet.len() < IPV6_HEADER_LEN {
            return;
        }
        let Ok(ip) = Ipv6Packet::new_checked(packet) else {
            return;
        };
        let src = ip.src_addr();
        let dst = ip.dst_addr();
        if !is_unicast_ipv6(src) || !is_unicast_ipv6(dst) {
            return;
        }
        let protocol = ip.next_header();
        // Reject public/non-Latchet IPv6 packets immediately (exit-node mode
        // routes default IPv6 into the TUN device) so IPv6-only connections do
        // not wait for a timeout. Never reply to ICMPv6 errors or ND/MLD.
        if dst.octets()[0] != 0xfd {
            let replyable = match protocol {
                IpProtocol::Icmpv6 => {
                    let payload = ip.payload();
                    payload.len() >= 8 && payload[0] == 128 && payload[1] == 0
                }
                _ => true,
            };
            if replyable && self.icmp_out.len() < self.config.max_queued_packets {
                let source = self.config.overlay_v6.map(|(addr, _)| addr).unwrap_or(dst);
                if let Some(error) = icmpv6_error(packet, source, 1, 1) {
                    self.icmp_out.push_back(error);
                }
            }
            return;
        }
        if self.config.overlay_v6.is_none() {
            return;
        }
        let hop_limit = ip.hop_limit();
        if self.defer_icmp
            && hop_limit != 64
            && hop_limit <= 2
            && matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp)
        {
            if !self.is_from_host(src.into()) {
                return;
            }
            if self.probe_events.len() < self.config.max_queued_packets {
                self.probe_events.push_back((
                    IpAddr::V6(dst),
                    hop_limit,
                    ipv4_protocol(protocol),
                    packet.to_vec(),
                ));
            }
            return;
        }
        if protocol == IpProtocol::Icmpv6 {
            let payload = ip.payload();
            // Only handle Echo Request (type 128, code 0); ignore ND/MLD.
            if payload.len() < 8 || payload[0] != 128 || payload[1] != 0 {
                return;
            }
            if !self.is_from_host(src.into()) {
                return;
            }
            if self.defer_icmp {
                if self.icmp_events.len() < self.config.max_queued_packets {
                    self.icmp_events
                        .push_back((IpAddr::V6(dst), hop_limit, packet.to_vec()));
                }
            } else if let Some(reply) = echo_reply_v6(packet) {
                if self.icmp_out.len() < self.config.max_queued_packets {
                    self.icmp_out.push_back(reply);
                }
            }
            return;
        }
        self.ingest_transport(
            IpAddr::V6(src),
            IpAddr::V6(dst),
            protocol,
            ip.payload(),
            packet,
            now_ms,
        );
    }

    fn ingest_transport(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        protocol: IpProtocol,
        payload: &[u8],
        packet: &[u8],
        now_ms: u64,
    ) {
        match protocol {
            IpProtocol::Tcp => {
                let Ok(tcp) = TcpPacket::new_checked(payload) else {
                    return;
                };
                let local = SocketAddr::new(src, tcp.src_port());
                let remote = SocketAddr::new(dst, tcp.dst_port());
                let key = (local, remote);
                let connection = self.connections_by_tuple.get(&key).copied();
                // Also in the middle of a connection, which would get a reset.
                if connection.is_none() && !self.is_from_host(src) {
                    return;
                }
                if tcp.syn() && !tcp.ack() {
                    // A retransmit of a handshake already under way must not
                    // be dialled again.
                    let new = !self.pending.contains_key(&key);
                    if self.defer_tcp && new && !self.admitted_syn.contains(&key) {
                        if self.deferred_syn.contains_key(&key) {
                            return;
                        }
                        if self.deferred_syn.len() < self.config.max_pending_handshakes
                            && self.make_tcp_room(self.deferred_syn.len(), now_ms)
                        {
                            self.deferred_syn.insert(key, packet.to_vec());
                            self.tcp_connect_events
                                .push_back((local, remote, packet.to_vec()));
                        } else {
                            // Silence would keep the application waiting.
                            self.icmp_out.extend(tcp_refused(local, remote, packet));
                        }
                        return;
                    }
                    if !self.ensure_tcp_listener(local, remote, now_ms) {
                        self.icmp_out.extend(tcp_refused(local, remote, packet));
                        return;
                    }
                }
                if let Some(handle) = connection {
                    self.dirty.insert(handle);
                }
            }
            IpProtocol::Udp => {
                let Ok(udp) = UdpPacket::new_checked(payload) else {
                    return;
                };
                let local = SocketAddr::new(src, udp.src_port());
                let remote = SocketAddr::new(dst, udp.dst_port());
                if !self.ensure_udp_flow(local, remote, now_ms) {
                    return;
                }
            }
            _ => return,
        }
        if self.rx_queue.len() < self.config.max_queued_packets {
            self.rx_queue.push_back(packet.to_vec());
        }
    }

    /// Makes progress and emits outbound packets.
    ///
    /// The callback receives whole IPv4 packets; it must not block.
    pub fn poll(&mut self, now_ms: u64, out: &mut dyn FnMut(&[u8])) {
        let now = Instant::from_millis(now_ms as i64);
        self.wake.drain_into(&mut self.dirty);
        self.dirty_batch.clear();
        self.dirty_batch.extend(self.dirty.drain());
        self.service_dirty_batch(now_ms);
        {
            let mut device = QueueDevice {
                rx: &mut self.rx_queue,
                current: None,
                tx_buf: Vec::new(),
                mtu: self.config.mtu,
                out,
            };
            self.iface.poll(now, &mut device, &mut self.sockets);
        }
        self.wake.drain_into(&mut self.dirty);
        // The first batch goes round again: the interface may have moved it.
        self.dirty.extend(self.dirty_batch.drain(..));
        self.dirty_batch.extend(self.dirty.drain());
        self.service_dirty_batch(now_ms);
        self.dirty_batch.clear();
        self.promote_handshakes(now_ms);
        self.wake.drain_udp_into(&mut self.dirty_udp);
        self.drain_udp(now_ms);
        for _ in 0..UDP_ROUNDS {
            if self.dirty_udp.is_empty() {
                break;
            }
            let mut device = QueueDevice {
                rx: &mut self.rx_queue,
                current: None,
                tx_buf: Vec::new(),
                mtu: self.config.mtu,
                out,
            };
            self.iface.poll(now, &mut device, &mut self.sockets);
            self.drain_udp(now_ms);
        }
        while let Some(packet) = self.icmp_out.pop_front() {
            out(&packet);
        }
        if let Some(state) = self.dns.as_mut() {
            while let Some(packet) = state.out.pop_front() {
                out(&packet);
            }
        }
        if now_ms >= self.next_housekeeping_ms {
            self.housekeep(now_ms);
            self.next_housekeeping_ms = now_ms.saturating_add(HOUSEKEEPING_MS);
        }
    }

    /// When the caller should poll again, as an absolute millisecond timestamp.
    pub fn poll_at(&mut self, now_ms: u64) -> Option<u64> {
        if !self.dirty.is_empty() || !self.dirty_udp.is_empty() {
            return Some(now_ms);
        }
        let now = Instant::from_millis(now_ms as i64);
        let mut next = self.next_housekeeping_ms;
        if let Some(delay) = self.iface.poll_delay(now, &self.sockets) {
            let delay_ms = delay.total_millis();
            next = next.min(now_ms.saturating_add(delay_ms));
        }
        Some(next.max(now_ms))
    }

    /// Takes one newly accepted TCP connection, if any.
    pub fn take_tcp_flow(&mut self) -> Option<TcpFlow> {
        self.flows.pop_front()
    }

    /// Takes one deferred TCP/UDP traceroute probe for the daemon.
    pub fn take_probe_event(&mut self) -> Option<(IpAddr, u8, u8, Vec<u8>)> {
        self.probe_events.pop_front()
    }

    /// Takes one deferred TCP SYN for the daemon to dial.
    pub fn take_tcp_connect_event(&mut self) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
        self.tcp_connect_events.pop_front()
    }

    /// Lets a deferred SYN into the stack after its dial succeeded.
    pub fn admit_tcp(&mut self, app: SocketAddr, remote: SocketAddr, now_ms: u64) {
        let key = (app, remote);
        let Some(packet) = self.deferred_syn.remove(&key) else {
            return;
        };
        self.admitted_syn.insert(key);
        self.ingest(&packet, now_ms);
        self.admitted_syn.remove(&key);
    }

    /// Forgets a deferred SYN whose dial failed.
    pub fn reject_tcp(&mut self, app: SocketAddr, remote: SocketAddr) {
        self.deferred_syn.remove(&(app, remote));
    }

    /// Takes one deferred echo request for the session layer.
    pub fn take_icmp_event(&mut self) -> Option<(IpAddr, u8, Vec<u8>)> {
        self.icmp_events.pop_front()
    }

    /// Defers echo requests to [take_icmp_event] instead of answering locally.
    pub fn set_defer_icmp(&mut self, defer: bool) {
        self.defer_icmp = defer;
    }

    /// Defers only the echo requests that leave the network's own addresses, so
    /// a host behind a route is never reported alive by a local answer. Unlike
    /// [Self::set_defer_icmp] this leaves low TTL packets alone.
    pub fn set_defer_routed_icmp(&mut self, defer: bool) {
        self.defer_routed_icmp = defer;
    }

    /// Defers TCP SYNs to [take_tcp_connect_event] until the daemon dials.
    pub fn set_defer_tcp(&mut self, defer: bool) {
        self.defer_tcp = defer;
    }

    /// Queues one raw reply packet for the device.
    pub fn inject_packet(&mut self, packet: Vec<u8>) {
        if self.icmp_out.len() < self.config.max_queued_packets {
            self.icmp_out.push_back(packet);
        }
    }

    /// Queues the reply to a deferred echo request, when the peer answered.
    pub fn answer_icmp(&mut self, request: &[u8], answered: bool) {
        if !answered || self.icmp_out.len() >= self.config.max_queued_packets {
            return;
        }
        if let Some(reply) = echo_reply(request) {
            self.icmp_out.push_back(reply);
        }
    }

    pub fn take_udp_flow(&mut self) -> Option<UdpFlow> {
        self.udp_flows.pop_front()
    }

    /// False when the table of connections is full and none of them has been
    /// idle long enough to make room. `waiting` are the dials not counted yet.
    fn make_tcp_room(&mut self, waiting: usize, now_ms: u64) -> bool {
        if self.connections.len() + self.pending.len() + waiting < self.config.max_connections {
            return true;
        }
        let idle = self
            .connections
            .iter_mut()
            .filter(|(_, connection)| {
                !connection.reset
                    && now_ms.saturating_sub(connection.last_active_ms) >= TCP_EVICT_IDLE_MS
            })
            .min_by_key(|(_, connection)| connection.last_active_ms);
        let Some((handle, connection)) = idle else {
            return false;
        };
        connection.reset = true;
        self.dirty.insert(*handle);
        true
    }

    /// False for a SYN that has to be refused.
    fn ensure_tcp_listener(&mut self, local: SocketAddr, remote: SocketAddr, now_ms: u64) -> bool {
        let key = (local, remote);
        if self.pending.contains_key(&key) {
            return true;
        }
        if self.pending.len() >= self.config.max_pending_handshakes
            || !self.make_tcp_room(0, now_ms)
        {
            return false;
        }
        let Some(listen) = listen_endpoint(remote) else {
            return false;
        };
        let mut socket = tcp_socket(&self.config);
        if socket.listen(listen).is_err() {
            return false;
        }
        let handle = self.sockets.add(socket);
        self.pending.insert(
            key,
            PendingHandshake {
                handle,
                created_ms: now_ms,
            },
        );
        true
    }

    /// False for a datagram that must not go any further.
    fn ensure_udp_flow(&mut self, local: SocketAddr, remote: SocketAddr, now_ms: u64) -> bool {
        if let Some(association) = self.udp.get_mut(&remote) {
            self.dirty_udp.insert(remote);
            if let Some(flow) = association.flows.get_mut(&local) {
                flow.last_active_ms = now_ms;
                return true;
            }
        }
        if !self.is_from_host(local.ip()) {
            return false;
        }
        if self.udp_flow_count >= self.config.max_udp_associations {
            self.drop_idlest_udp();
        }
        if !self.udp.contains_key(&remote) {
            let Some(listen) = listen_endpoint(remote) else {
                return true;
            };
            let mut socket = udp::Socket::new(
                udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; 8],
                    vec![0u8; self.config.udp_rx_bytes],
                ),
                udp::PacketBuffer::new(
                    vec![udp::PacketMetadata::EMPTY; 8],
                    vec![0u8; self.config.udp_tx_bytes],
                ),
            );
            if socket.bind(listen).is_err() {
                return true;
            }
            let handle = self.sockets.add(socket);
            self.udp.insert(
                remote,
                UdpAssociation {
                    handle,
                    flows: HashMap::new(),
                },
            );
        }
        let (to_network, from_app) = mpsc::channel(UDP_FLOW_QUEUE);
        let (to_app, from_network) = mpsc::channel(self.config.flow_channel_len);
        let Some(association) = self.udp.get_mut(&remote) else {
            return true;
        };
        association.flows.insert(
            local,
            UdpFlowState {
                to_network,
                from_network,
                held: None,
                last_active_ms: now_ms,
            },
        );
        self.udp_flow_count += 1;
        self.dirty_udp.insert(remote);
        self.udp_flows.push_back(UdpFlow::new(
            local,
            remote,
            from_app,
            to_app,
            Arc::clone(&self.wake),
        ));
        true
    }

    /// A full table makes room as a NAT does: the flow idle longest goes.
    fn drop_idlest_udp(&mut self) {
        let idlest = self
            .udp
            .iter()
            .flat_map(|(remote, association)| {
                association
                    .flows
                    .iter()
                    .map(|(local, flow)| (flow.last_active_ms, *remote, *local))
            })
            .min_by_key(|(last_active_ms, ..)| *last_active_ms);
        let Some((_, remote, local)) = idlest else {
            return;
        };
        if let Some(association) = self.udp.get_mut(&remote) {
            association.flows.remove(&local);
            self.udp_flow_count -= 1;
            if association.flows.is_empty() {
                self.sockets.remove(association.handle);
                self.udp.remove(&remote);
            }
        }
    }

    fn service_dirty_batch(&mut self, now_ms: u64) {
        if self.dirty_batch.is_empty() {
            return;
        }
        let mut closed = Vec::new();
        for idx in 0..self.dirty_batch.len() {
            let handle = self.dirty_batch[idx];
            let Some(connection) = self.connections.get_mut(&handle) else {
                continue;
            };
            let socket = self.sockets.get_mut::<tcp::Socket>(handle);

            // The daemon rejected the flow outright: reset the connection
            // instead of closing it, so the local application sees a refusal
            // rather than an orderly end of a connection nobody served.
            if connection.abort.try_recv().is_ok() || std::mem::take(&mut connection.reset) {
                socket.abort();
                continue;
            }

            let mut progressed = false;
            loop {
                let (data, offset) = match connection.tx_pending.take() {
                    Some(pending) => pending,
                    None => match connection.from_app.try_recv() {
                        Ok(data) => (data, 0),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            connection.app_write_closed = true;
                            break;
                        }
                    },
                };
                match socket.send_slice(&data[offset..]) {
                    Ok(0) => {
                        connection.tx_pending = Some((data, offset));
                        break;
                    }
                    Ok(n) => {
                        progressed = true;
                        connection.sent += n as u64;
                        if offset + n < data.len() {
                            connection.tx_pending = Some((data, offset + n));
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            let received = connection.sent - socket.send_queue() as u64;
            connection.state.received.store(received, Ordering::Relaxed);

            if connection.app_write_closed
                && connection.tx_pending.is_none()
                && !connection.close_sent
            {
                socket.close();
                connection.close_sent = true;
            }

            let scratch = &mut *self.stream_scratch;
            let mut finished = false;
            while connection.rx_pending.len() < self.config.flow_channel_len {
                match socket.recv_slice(scratch) {
                    Err(tcp::RecvError::Finished) => {
                        finished = true;
                        break;
                    }
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        connection.rx_pending.push_back(scratch[..n].to_vec());
                        progressed = true;
                    }
                }
            }
            while !connection.rx_pending.is_empty() {
                let Some(to_app) = connection.to_app.as_ref() else {
                    break;
                };
                match to_app.try_reserve() {
                    Ok(permit) => {
                        if let Some(data) = connection.rx_pending.pop_front() {
                            permit.send(data);
                        }
                    }
                    Err(_) => break,
                }
            }

            // Only an orderly end takes the sender away here. A socket that is
            // closed without one leaves it to the drop, which marks the cut.
            if connection.to_app.is_some()
                && !socket.may_recv()
                && connection.rx_pending.is_empty()
                && (finished || socket.state() != tcp::State::Closed)
            {
                connection.to_app = None;
            }
            if connection
                .to_app
                .as_ref()
                .is_some_and(|sender| sender.is_closed())
            {
                socket.abort();
            }
            if progressed {
                connection.last_active_ms = now_ms;
            }
            if socket.state() == tcp::State::Closed {
                closed.push(handle);
            } else if (socket.can_recv()
                && connection.rx_pending.len() < self.config.flow_channel_len)
                || (connection.tx_pending.is_some()
                    && socket.can_send()
                    && socket.send_queue() < socket.send_capacity())
            {
                self.dirty.insert(handle);
            }
        }
        for handle in closed {
            if let Some(connection) = self.connections.remove(&handle) {
                if self.connections_by_tuple.get(&connection.tuple) == Some(&handle) {
                    self.connections_by_tuple.remove(&connection.tuple);
                }
            }
            self.dirty.remove(&handle);
            self.sockets.remove(handle);
        }
    }

    /// Periodic sweep of every open TCP connection so sockets closed by
    /// internal smoltcp timers without traffic or bridge events are reaped.
    fn service_all_connections(&mut self, now_ms: u64) {
        if self.connections.is_empty() {
            return;
        }
        self.dirty_batch.clear();
        self.dirty_batch.extend(self.connections.keys().copied());
        self.service_dirty_batch(now_ms);
        self.dirty_batch.clear();
    }

    fn promote_handshakes(&mut self, now_ms: u64) {
        if self.pending.is_empty() {
            return;
        }
        let established: Vec<(SocketAddr, SocketAddr)> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                self.sockets.get::<tcp::Socket>(pending.handle).state() == tcp::State::Established
            })
            .map(|(key, _)| *key)
            .collect();
        for key in established {
            let Some(pending) = self.pending.remove(&key) else {
                continue;
            };
            let (local, remote) = {
                let socket = self.sockets.get::<tcp::Socket>(pending.handle);
                (socket.local_endpoint(), socket.remote_endpoint())
            };
            // From the socket's point of view "local" is the stopped side,
            // which is the address the application dialed, and "remote" is the
            // application itself.
            let (Some(stopped), Some(application)) = (local, remote) else {
                self.sockets.remove(pending.handle);
                continue;
            };
            if self.flows.len() >= self.config.max_pending_handshakes {
                self.sockets.get_mut::<tcp::Socket>(pending.handle).abort();
                continue;
            }
            let app_addr = socket_addr(application);
            let remote_addr = socket_addr(stopped);
            let tuple = (app_addr, remote_addr);
            let (app, stack_side) = tokio::io::duplex(self.config.app_buffer_bytes);
            let (to_app_tx, to_app_rx) = mpsc::channel(self.config.flow_channel_len);
            let (from_app_tx, from_app_rx) = mpsc::channel(self.config.flow_channel_len);
            let (abort_tx, abort_rx) = mpsc::channel(1);
            let state = Arc::<SocketState>::default();
            tokio::spawn(bridge(
                stack_side,
                to_app_rx,
                from_app_tx,
                pending.handle,
                Arc::clone(&self.wake),
                self.config.app_buffer_bytes.min(16 * 1024),
            ));
            self.connections.insert(
                pending.handle,
                Connection {
                    tuple,
                    from_app: from_app_rx,
                    to_app: Some(to_app_tx),
                    rx_pending: VecDeque::new(),
                    tx_pending: None,
                    app_write_closed: false,
                    close_sent: false,
                    abort: abort_rx,
                    state: state.clone(),
                    sent: 0,
                    reset: false,
                    last_active_ms: now_ms,
                },
            );
            self.connections_by_tuple.insert(tuple, pending.handle);
            self.dirty.insert(pending.handle);
            self.flows.push_back(TcpFlow::new(
                app_addr,
                remote_addr,
                app,
                abort_tx,
                state,
                pending.handle,
                Arc::clone(&self.wake),
            ));
        }
    }

    fn drain_udp(&mut self, now_ms: u64) {
        if self.dirty_udp.is_empty() {
            return;
        }
        self.dirty_udp_batch.clear();
        self.dirty_udp_batch.extend(self.dirty_udp.drain());
        let scratch = &mut *self.stream_scratch;
        for idx in 0..self.dirty_udp_batch.len() {
            let remote = self.dirty_udp_batch[idx];
            let empty_handle = {
                let Some(association) = self.udp.get_mut(&remote) else {
                    continue;
                };
                // Network to application: payloads the daemon wrote back, one of
                // each flow in turn so that none takes the whole buffer.
                let socket = self.sockets.get_mut::<udp::Socket>(association.handle);
                let mut progressed = true;
                while progressed {
                    progressed = false;
                    for (local, flow) in association.flows.iter_mut() {
                        let Some(payload) = flow
                            .held
                            .take()
                            .or_else(|| flow.from_network.try_recv().ok())
                        else {
                            continue;
                        };
                        let Some(endpoint) = endpoint_of(*local) else {
                            continue;
                        };
                        match socket.send_slice(&payload, endpoint) {
                            Ok(()) => {
                                flow.last_active_ms = now_ms;
                                progressed = true;
                            }
                            Err(udp::SendError::BufferFull) => {
                                // One larger than the whole buffer never fits.
                                if payload.len() <= socket.payload_send_capacity() {
                                    flow.held = Some(payload);
                                    self.dirty_udp.insert(remote);
                                }
                            }
                            Err(udp::SendError::Unaddressable) => {}
                        }
                    }
                }
                // Application to network: datagrams the local application sent.
                let socket = self.sockets.get_mut::<udp::Socket>(association.handle);
                while let Ok((n, meta)) = socket.recv_slice(scratch) {
                    let local = socket_addr(meta.endpoint);
                    let Some(flow) = association.flows.get_mut(&local) else {
                        continue;
                    };
                    flow.last_active_ms = now_ms;
                    // A queue that cannot take the datagram drops it: UDP is
                    // allowed to lose packets and the stack never grows a backlog
                    // for a stalled daemon.
                    let bytes = n.max(64) as u32;
                    let Ok(room) = self.udp_budget.clone().try_acquire_many_owned(bytes) else {
                        continue;
                    };
                    if let Ok(permit) = flow.to_network.try_reserve() {
                        permit.send((scratch[..n].to_vec(), room));
                    }
                }
                // A flow the daemon stopped reading is finished.
                let before = association.flows.len();
                association
                    .flows
                    .retain(|_, flow| !flow.to_network.is_closed());
                self.udp_flow_count -= before - association.flows.len();
                association.flows.is_empty().then_some(association.handle)
            };
            if let Some(handle) = empty_handle {
                self.udp.remove(&remote);
                self.sockets.remove(handle);
            }
        }
        self.dirty_udp_batch.clear();
    }

    /// Removes UDP sockets that no flow uses any more.
    fn drop_finished_udp(&mut self) {
        let unused: Vec<SocketAddr> = self
            .udp
            .iter()
            .filter(|(_, association)| association.flows.is_empty())
            .map(|(remote, _)| *remote)
            .collect();
        for remote in unused {
            self.dirty_udp.remove(&remote);
            if let Some(association) = self.udp.remove(&remote) {
                self.sockets.remove(association.handle);
            }
        }
    }

    fn housekeep(&mut self, now_ms: u64) {
        self.service_all_connections(now_ms);
        let stale: Vec<(SocketAddr, SocketAddr)> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                now_ms.saturating_sub(pending.created_ms) >= self.config.handshake_timeout_ms
            })
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            if let Some(pending) = self.pending.remove(&key) {
                self.sockets.remove(pending.handle);
            }
        }

        let idle: Vec<(SocketAddr, SocketAddr)> = self
            .udp
            .iter()
            .flat_map(|(remote, association)| {
                association
                    .flows
                    .iter()
                    .filter(|(_, flow)| {
                        let idle =
                            crate::udp_idle_ms(remote.port(), self.config.udp_idle_timeout_ms);
                        flow.to_network.is_closed()
                            || now_ms.saturating_sub(flow.last_active_ms) >= idle
                    })
                    .map(|(local, _)| (*remote, *local))
            })
            .collect();
        for (remote, local) in idle {
            if let Some(association) = self.udp.get_mut(&remote) {
                if association.flows.remove(&local).is_some() {
                    self.udp_flow_count -= 1;
                }
            }
        }
        self.drop_finished_udp();
        if let Some(state) = self.dns.as_ref() {
            state.responder().mapping().sweep(now_ms);
        }
    }
}

/// A change the caller applies to a running stack.
#[derive(Debug)]
pub enum StackUpdate {
    /// Replace the names the DNS answerer knows.
    DnsRecords(Box<Records>),
    /// Deliver the result of a deferred echo request.
    IcmpReply {
        /// The original request packet.
        request: Vec<u8>,
        /// Whether the peer answered inside the session deadline.
        answered: bool,
    },
    /// A complete packet to write into the device (a traceroute error or a
    /// reset for a refused connect).
    Packet(Vec<u8>),
    /// The upstream dial succeeded; let the held SYN into the stack.
    TcpReady {
        /// Local application endpoint.
        app: SocketAddr,
        /// Overlay peer endpoint.
        remote: SocketAddr,
    },
    /// The upstream dial failed; forget the held SYN.
    TcpFailed {
        /// Local application endpoint.
        app: SocketAddr,
        /// Overlay peer endpoint.
        remote: SocketAddr,
    },
}

/// Runs the stack over a packet interface, reporting new flows.
///
/// Returns when the packet interface reports end of file or fails.
pub async fn run<IO: crate::IpPacketIo>(
    stack: Stack,
    io: IO,
    events: mpsc::Sender<Event>,
) -> std::io::Result<()> {
    run_from(stack, io, events, None).await
}

/// Runs the stack and applies updates from the caller while it runs.
///
/// The daemon uses this to hand over a new set of names whenever a network map
/// is applied: the stack is owned by the packet loop, so the update travels on a
/// bounded channel rather than through a lock on the data path.
pub async fn run_controlled<IO: crate::IpPacketIo>(
    stack: Stack,
    io: IO,
    events: mpsc::Sender<Event>,
    updates: mpsc::Receiver<StackUpdate>,
) -> std::io::Result<()> {
    run_from(stack, io, events, Some(updates)).await
}

async fn run_from<IO: crate::IpPacketIo>(
    mut stack: Stack,
    mut io: IO,
    events: mpsc::Sender<Event>,
    mut updates: Option<mpsc::Receiver<StackUpdate>>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buffer = vec![0u8; stack.config.mtu.max(2048)];
    let mut outbound: Vec<Vec<u8>> = Vec::with_capacity(16);
    let mut resetting = None;
    loop {
        let now_ms = crate::now_ms();
        stack.poll(now_ms, &mut |packet| outbound.push(packet.to_vec()));
        for packet in outbound.drain(..) {
            let written = io.write(&packet).await?;
            if written != packet.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "packet interface accepted a partial packet",
                ));
            }
        }
        // The resets are written, so the route may go.
        drop(resetting.take());
        while let Some(flow) = stack.take_tcp_flow() {
            // A full event queue rejects the connection instead of buffering
            // without bound: the local application must not wait for a daemon
            // that stopped taking flows.
            if let Err(mpsc::error::TrySendError::Full(Event::Tcp(flow))) =
                events.try_send(Event::Tcp(flow))
            {
                flow.abort();
            }
        }
        while let Some(flow) = stack.take_udp_flow() {
            // UDP is lossy by design; a flow the daemon cannot take is dropped
            // and its datagrams with it.
            let _ = events.try_send(Event::Udp(flow));
        }
        while let Some((destination, ttl, packet)) = stack.take_icmp_event() {
            let _ = events.try_send(Event::Icmp {
                destination,
                ttl,
                packet,
            });
        }
        while let Some((app, remote, packet)) = stack.take_tcp_connect_event() {
            let event = Event::TcpConnect {
                app,
                remote,
                packet,
            };
            if events.try_send(event).is_err() {
                // Nobody will dial it: the next retransmit is offered again.
                stack.reject_tcp(app, remote);
            }
        }
        while let Some((destination, ttl, protocol, packet)) = stack.take_probe_event() {
            let _ = events.try_send(Event::Probe {
                destination,
                ttl,
                protocol,
                packet,
            });
        }

        let delay_ms = stack
            .poll_at(now_ms)
            .map(|at| at.saturating_sub(now_ms))
            .unwrap_or(HOUSEKEEPING_MS)
            .max(1);
        let sleep = tokio::time::sleep(std::time::Duration::from_millis(delay_ms));
        tokio::pin!(sleep);
        tokio::select! {
            read = io.read(&mut buffer) => {
                let n = read?;
                if n == 0 {
                    return Ok(());
                }
                stack.ingest(&buffer[..n], now_ms);
            }
            update = next_update(&mut updates) => {
                match update {
                    Some(StackUpdate::DnsRecords(records)) => stack.set_dns_records(*records),
                    Some(StackUpdate::IcmpReply { request, answered }) => {
                        stack.answer_icmp(&request, answered)
                    }
                    Some(StackUpdate::Packet(packet)) => stack.inject_packet(packet),
                    Some(StackUpdate::TcpReady { app, remote }) => {
                        stack.admit_tcp(app, remote, crate::now_ms())
                    }
                    Some(StackUpdate::TcpFailed { app, remote }) => {
                        stack.reject_tcp(app, remote)
                    }
                    None => {}
                }
            }
            Some(request) = stack.reset_requests.recv() => {
                stack.reset(|address| request.covers(address));
                resetting = Some(request);
            }
            Some(packet) = next_found(&mut stack.dns) => stack.inject_packet(packet),
            _ = stack.wake.notified() => {}
            _ = &mut sleep => {}
        }
    }
}

/// Waits for an answer that the exit node gave, or forever without an answerer.
async fn next_found(dns: &mut Option<DnsState>) -> Option<Vec<u8>> {
    match dns {
        Some(state) => state.found.1.recv().await,
        None => std::future::pending().await,
    }
}

/// Waits for the next update, or forever when the caller sent no channel.
///
/// A closed channel disables the branch instead of reporting it once per loop
/// pass, so a caller that stops sending updates costs nothing.
async fn next_update(updates: &mut Option<mpsc::Receiver<StackUpdate>>) -> Option<StackUpdate> {
    match updates {
        Some(receiver) => match receiver.recv().await {
            Some(update) => Some(update),
            None => {
                *updates = None;
                std::future::pending().await
            }
        },
        None => std::future::pending().await,
    }
}

/// Builds one UDP reply from the reserved address to a local application.
///
/// The payload is a DNS message the answerer produced, so it is bounded by the
/// DNS limit and the result always fits the smallest allowed MTU.
fn udp_reply(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let payload_len = 8usize.checked_add(payload.len())?;
    let repr = Ipv4Repr {
        src_addr: ipv4(src),
        dst_addr: ipv4(dst),
        next_header: IpProtocol::Udp,
        payload_len,
        hop_limit: 64,
    };
    let mut buffer = vec![0u8; repr.buffer_len() + payload_len];
    {
        let checksums = ChecksumCapabilities::default();
        let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
        repr.emit(&mut packet, &checksums);
        let mut udp = UdpPacket::new_unchecked(packet.payload_mut());
        udp.set_src_port(dns::PORT);
        udp.set_dst_port(dst_port);
        udp.set_len(payload_len as u16);
        udp.payload_mut().copy_from_slice(payload);
        udp.fill_checksum(&IpAddress::Ipv4(ipv4(src)), &IpAddress::Ipv4(ipv4(dst)));
    }
    Some(buffer)
}

fn ipv4(address: Ipv4Addr) -> smoltcp::wire::Ipv4Address {
    address
}

/// True when the address is a unicast address this stack can answer.
///
/// Broadcast, multicast and the unspecified address cannot name one peer, so
/// no flow is opened for them.
fn is_unicast_address(address: smoltcp::wire::Ipv4Address) -> bool {
    let [first, second, third, fourth] = address.octets();
    let multicast = (224..=239).contains(&first);
    let broadcast = first == 255 && second == 255 && third == 255 && fourth == 255;
    let unspecified = first == 0 && second == 0 && third == 0 && fourth == 0;
    !multicast && !broadcast && !unspecified
}

fn is_unicast_ipv6(address: Ipv6Addr) -> bool {
    !address.is_unspecified() && !address.is_multicast()
}

fn listen_endpoint(remote: SocketAddr) -> Option<IpListenEndpoint> {
    let addr = match remote.ip() {
        IpAddr::V4(address) => IpAddress::Ipv4(ipv4(address)),
        IpAddr::V6(address) => IpAddress::Ipv6(address),
    };
    Some(IpListenEndpoint {
        addr: Some(addr),
        port: remote.port(),
    })
}

fn endpoint_of(address: SocketAddr) -> Option<IpEndpoint> {
    let ip = match address.ip() {
        IpAddr::V4(ip) => IpAddress::Ipv4(ipv4(ip)),
        IpAddr::V6(ip) => IpAddress::Ipv6(ip),
    };
    Some(IpEndpoint::new(ip, address.port()))
}

fn socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    match endpoint.addr {
        IpAddress::Ipv4(address) => SocketAddr::from((address, endpoint.port)),
        IpAddress::Ipv6(address) => SocketAddr::from((address, endpoint.port)),
    }
}

fn tcp_socket(config: &Config) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; config.tcp_rx_bytes]),
        tcp::SocketBuffer::new(vec![0u8; config.tcp_tx_bytes]),
    );
    socket.set_timeout(Some(Duration::from_millis(config.tcp_idle_timeout_ms)));
    // A silent connection is not a dead one. This device's own kernel answers
    // the probes, nothing goes over the network, and only an application side
    // that is gone runs into the timeout.
    let probe = (config.tcp_idle_timeout_ms / 4).max(1);
    socket.set_keep_alive(Some(Duration::from_millis(probe)));
    socket
}

fn random_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0x5eed_5eed);
    nanos ^ (u64::from(std::process::id())) ^ 0x9e37_79b9_7f4a_7c15
}

fn device_capabilities(mtu: usize) -> DeviceCapabilities {
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = mtu;
    capabilities
}

fn ipv4_protocol(protocol: IpProtocol) -> u8 {
    match protocol {
        IpProtocol::Tcp => 6,
        IpProtocol::Udp => 17,
        _ => 0,
    }
}

/// Builds the reset a refused TCP connect receives from the peer.
///
/// `syn` is the application's SYN. A kernel in SYN-SENT accepts a reset only
/// when it acknowledges that SYN (RFC 9293 3.10.7.3), so the reset carries the
/// SYN's sequence number plus one; with any other value the application keeps
/// retrying until its connect timeout instead of seeing "connection refused".
pub fn tcp_refused(app: SocketAddr, remote: SocketAddr, syn: &[u8]) -> Option<Vec<u8>> {
    match (app.ip(), remote.ip()) {
        (IpAddr::V4(app_ip), IpAddr::V4(peer_ip)) => {
            let syn_seq = {
                let ip = Ipv4Packet::new_checked(syn).ok()?;
                let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
                if !tcp.syn() || tcp.ack() {
                    return None;
                }
                tcp.seq_number()
            };
            let repr = Ipv4Repr {
                src_addr: ipv4(peer_ip),
                dst_addr: ipv4(app_ip),
                next_header: IpProtocol::Tcp,
                payload_len: 20,
                hop_limit: 64,
            };
            let mut packet = vec![0u8; repr.buffer_len() + 20];
            let checksums = ChecksumCapabilities::default();
            {
                let mut ipv4_pkt = Ipv4Packet::new_unchecked(&mut packet[..]);
                repr.emit(&mut ipv4_pkt, &checksums);
                let src_addr = ipv4_pkt.src_addr();
                let dst_addr = ipv4_pkt.dst_addr();
                let mut tcp = TcpPacket::new_unchecked(ipv4_pkt.payload_mut());
                tcp.set_src_port(remote.port());
                tcp.set_dst_port(app.port());
                tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(0));
                tcp.set_ack_number(syn_seq + 1);
                tcp.set_rst(true);
                tcp.set_ack(true);
                tcp.set_header_len(20);
                tcp.set_window_len(0);
                tcp.fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
            }
            Some(packet)
        }
        (IpAddr::V6(app_ip), IpAddr::V6(peer_ip)) => {
            let syn_seq = {
                let ip = Ipv6Packet::new_checked(syn).ok()?;
                let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
                if !tcp.syn() || tcp.ack() {
                    return None;
                }
                tcp.seq_number()
            };
            let repr = Ipv6Repr {
                src_addr: peer_ip,
                dst_addr: app_ip,
                next_header: IpProtocol::Tcp,
                payload_len: 20,
                hop_limit: 64,
            };
            let mut packet = vec![0u8; repr.buffer_len() + 20];
            {
                let mut ipv6_pkt = Ipv6Packet::new_unchecked(&mut packet[..]);
                repr.emit(&mut ipv6_pkt);
                let src_addr = ipv6_pkt.src_addr();
                let dst_addr = ipv6_pkt.dst_addr();
                let mut tcp = TcpPacket::new_unchecked(ipv6_pkt.payload_mut());
                tcp.set_src_port(remote.port());
                tcp.set_dst_port(app.port());
                tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(0));
                tcp.set_ack_number(syn_seq + 1);
                tcp.set_rst(true);
                tcp.set_ack(true);
                tcp.set_header_len(20);
                tcp.set_window_len(0);
                tcp.fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
            }
            Some(packet)
        }
        _ => None,
    }
}

/// Builds an ICMP or ICMPv6 Time Exceeded that quotes `request`.
///
/// The userspace terminator has no private rewrite helpers, so the daemon uses
/// this to answer a traceroute hop with a packet shaped like the system stack
/// terminator's.
pub fn time_exceeded(request: &[u8], source: IpAddr) -> Option<Vec<u8>> {
    match source {
        IpAddr::V4(v4) => icmp_error(request, v4, 11, 0),
        IpAddr::V6(v6) => icmpv6_error(request, v6, 3, 0),
    }
}

/// Builds an ICMP or ICMPv6 Port Unreachable that quotes `request`.
pub fn port_unreachable(request: &[u8], source: IpAddr) -> Option<Vec<u8>> {
    match source {
        IpAddr::V4(v4) => icmp_error(request, v4, 3, 3),
        IpAddr::V6(v6) => icmpv6_error(request, v6, 1, 4),
    }
}

/// Extracts a `(id, seq)` pair from a UDP or TCP IPv4 traceroute probe packet.
pub fn parse_ipv4_probe_id_seq(request: &[u8]) -> Option<(u16, u16)> {
    let ip = Ipv4Packet::new_checked(request).ok()?;
    let payload = ip.payload();
    match ip.next_header() {
        IpProtocol::Udp => {
            if payload.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            Some((src_port, dst_port))
        }
        IpProtocol::Tcp => {
            let tcp = TcpPacket::new_checked(payload).ok()?;
            Some((tcp.src_port(), tcp.seq_number().0 as u16))
        }
        _ => None,
    }
}

/// Builds the reset a TCP traceroute probe receives from the peer.
pub fn tcp_probe_reset(request: &[u8]) -> Option<Vec<u8>> {
    match request.first().map(|byte| byte >> 4) {
        Some(4) => tcp_probe_reset_v4(request),
        Some(6) => tcp_probe_reset_v6(request),
        _ => None,
    }
}

fn write_tcp_probe_reset(
    out_payload: &mut [u8],
    request_tcp: &TcpPacket<&[u8]>,
    src: &IpAddress,
    dst: &IpAddress,
) {
    let mut out_tcp = TcpPacket::new_unchecked(out_payload);
    out_tcp.set_src_port(request_tcp.dst_port());
    out_tcp.set_dst_port(request_tcp.src_port());
    out_tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(0));
    out_tcp.set_ack_number(request_tcp.seq_number() + 1);
    out_tcp.set_rst(true);
    out_tcp.set_ack(true);
    out_tcp.set_header_len(20);
    out_tcp.set_window_len(0);
    out_tcp.fill_checksum(src, dst);
}

fn tcp_probe_reset_v4(request: &[u8]) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new_checked(request).ok()?;
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let mut reply = vec![0u8; IPV4_HEADER_LEN + 20];
    let repr = Ipv4Repr {
        src_addr: ip.dst_addr(),
        dst_addr: ip.src_addr(),
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    };
    {
        let checksums = ChecksumCapabilities::default();
        let mut packet = Ipv4Packet::new_unchecked(&mut reply[..]);
        repr.emit(&mut packet, &checksums);
        let src_addr = IpAddress::Ipv4(packet.src_addr());
        let dst_addr = IpAddress::Ipv4(packet.dst_addr());
        write_tcp_probe_reset(packet.payload_mut(), &tcp, &src_addr, &dst_addr);
    }
    Some(reply)
}

fn tcp_probe_reset_v6(request: &[u8]) -> Option<Vec<u8>> {
    let ip = Ipv6Packet::new_checked(request).ok()?;
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let mut reply = vec![0u8; IPV6_HEADER_LEN + 20];
    let repr = Ipv6Repr {
        src_addr: ip.dst_addr(),
        dst_addr: ip.src_addr(),
        next_header: IpProtocol::Tcp,
        payload_len: 20,
        hop_limit: 64,
    };
    {
        let mut packet = Ipv6Packet::new_unchecked(&mut reply[..]);
        repr.emit(&mut packet);
        let src_addr = IpAddress::Ipv6(packet.src_addr());
        let dst_addr = IpAddress::Ipv6(packet.dst_addr());
        write_tcp_probe_reset(packet.payload_mut(), &tcp, &src_addr, &dst_addr);
    }
    Some(reply)
}

fn icmpv6_error(request: &[u8], source: Ipv6Addr, kind: u8, code: u8) -> Option<Vec<u8>> {
    let ip = Ipv6Packet::new_checked(request).ok()?;
    let max_quote = IPV6_MIN_MTU - IPV6_HEADER_LEN - 8;
    let quoted = request.len().min(max_quote);
    let payload_len = 8 + quoted;
    let repr = Ipv6Repr {
        src_addr: source,
        dst_addr: ip.src_addr(),
        next_header: IpProtocol::Icmpv6,
        payload_len,
        hop_limit: 64,
    };
    let mut reply = vec![0u8; IPV6_HEADER_LEN + payload_len];
    {
        let mut packet = Ipv6Packet::new_unchecked(&mut reply[..]);
        repr.emit(&mut packet);
        let src_addr = packet.src_addr();
        let dst_addr = packet.dst_addr();
        let icmp_buf = packet.payload_mut();
        icmp_buf[0] = kind;
        icmp_buf[1] = code;
        icmp_buf[2..8].fill(0);
        icmp_buf[8..8 + quoted].copy_from_slice(&request[..quoted]);
        let mut icmp = Icmpv6Packet::new_unchecked(icmp_buf);
        icmp.fill_checksum(&src_addr, &dst_addr);
    }
    Some(reply)
}

fn ipv6_network(address: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let bits = u128::from(address);
    let mask = if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - u32::from(prefix_len))
    };
    Ipv6Addr::from(bits & mask)
}

fn icmp_error(request: &[u8], source: Ipv4Addr, kind: u8, code: u8) -> Option<Vec<u8>> {
    use smoltcp::wire::{Ipv4Packet, Ipv4Repr};
    let ip = Ipv4Packet::new_checked(request).ok()?;
    let quoted = ip.payload().len().min(8);
    let body = IPV4_HEADER_LEN + quoted;
    let total_len = IPV4_HEADER_LEN + 8 + body;
    let mut reply = vec![0u8; total_len];
    let repr = Ipv4Repr {
        src_addr: ipv4(source),
        dst_addr: ip.src_addr(),
        next_header: IpProtocol::Icmp,
        payload_len: 8 + body,
        hop_limit: 64,
    };
    {
        let checksums = ChecksumCapabilities::default();
        let mut packet = Ipv4Packet::new_unchecked(&mut reply[..]);
        repr.emit(&mut packet, &checksums);
        let icmp = &mut packet.payload_mut()[..8 + body];
        icmp[0] = kind;
        icmp[1] = code;
        icmp[8..8 + IPV4_HEADER_LEN].copy_from_slice(&request[..IPV4_HEADER_LEN]);
        icmp[8 + IPV4_HEADER_LEN..].copy_from_slice(&ip.payload()[..quoted]);
        icmp[2] = 0;
        icmp[3] = 0;
        let mut sum: u32 = 0;
        for pair in icmp.chunks(2) {
            let word = if pair.len() == 2 {
                u16::from(pair[0]) << 8 | u16::from(pair[1])
            } else {
                u16::from(pair[0]) << 8
            };
            sum = sum.wrapping_add(u32::from(word));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let checksum = !(sum as u16);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    Some(reply)
}

/// Builds an ICMP or ICMPv6 echo reply for an echo request, if the packet is one.
///
/// The reply is produced here rather than through a smoltcp ICMP socket: an
/// ICMP socket binds one identifier, and this stack must answer every local
/// echo request without tracking identifiers.
fn echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => echo_reply_v4(packet),
        Some(6) => echo_reply_v6(packet),
        _ => None,
    }
}

fn build_echo_reply_v4(packet: &[u8], payload_override: Option<&[u8]>) -> Option<Vec<u8>> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Icmp {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
    let checksums = ChecksumCapabilities::default();
    let request = Icmpv4Repr::parse(&icmp, &checksums).ok()?;
    let Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = request
    else {
        return None;
    };
    let reply = Icmpv4Repr::EchoReply {
        ident,
        seq_no,
        data: payload_override.unwrap_or(data),
    };
    let ipv4 = Ipv4Repr {
        src_addr: ip.dst_addr(),
        dst_addr: ip.src_addr(),
        next_header: IpProtocol::Icmp,
        payload_len: reply.buffer_len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0u8; ipv4.buffer_len() + reply.buffer_len()];
    {
        let mut ipv4_packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
        ipv4.emit(&mut ipv4_packet, &checksums);
        let mut icmp_packet = Icmpv4Packet::new_unchecked(ipv4_packet.payload_mut());
        reply.emit(&mut icmp_packet, &checksums);
    }
    Some(buffer)
}

fn echo_reply_v4(packet: &[u8]) -> Option<Vec<u8>> {
    build_echo_reply_v4(packet, None)
}

/// The identifier, sequence number and data of an IPv4 echo request.
pub fn echo_request(packet: &[u8]) -> Option<(u16, u16, &[u8])> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Icmp {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(ip.payload()).ok()?;
    match Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).ok()? {
        Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        } => Some((ident, seq_no, data)),
        _ => None,
    }
}

/// Builds an IPv4 ICMP echo reply matching `packet`'s addresses, id and sequence,
/// carrying `payload` from the remote target.
pub fn echo_reply_with_payload(packet: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
    build_echo_reply_v4(packet, Some(payload))
}

fn echo_reply_v6(packet: &[u8]) -> Option<Vec<u8>> {
    let ip = Ipv6Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Icmpv6 {
        return None;
    }
    let icmp = Icmpv6Packet::new_checked(ip.payload()).ok()?;
    let checksums = ChecksumCapabilities::default();
    let request = Icmpv6Repr::parse(&ip.src_addr(), &ip.dst_addr(), &icmp, &checksums).ok()?;
    let Icmpv6Repr::EchoRequest {
        ident,
        seq_no,
        data,
    } = request
    else {
        return None;
    };
    let reply = Icmpv6Repr::EchoReply {
        ident,
        seq_no,
        data,
    };
    let ipv6 = Ipv6Repr {
        src_addr: ip.dst_addr(),
        dst_addr: ip.src_addr(),
        next_header: IpProtocol::Icmpv6,
        payload_len: reply.buffer_len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0u8; ipv6.buffer_len() + reply.buffer_len()];
    {
        let mut ipv6_packet = Ipv6Packet::new_unchecked(&mut buffer[..]);
        ipv6.emit(&mut ipv6_packet);
        let src_addr = ipv6_packet.src_addr();
        let dst_addr = ipv6_packet.dst_addr();
        let mut icmp_packet = Icmpv6Packet::new_unchecked(ipv6_packet.payload_mut());
        reply.emit(&src_addr, &dst_addr, &mut icmp_packet, &checksums);
    }
    Some(buffer)
}

/// Device used only to let smoltcp probe interface capabilities while the
/// stack is being created.
struct ProbeDevice {
    mtu: usize,
}

impl Device for ProbeDevice {
    type RxToken<'a> = ProbeRx;
    type TxToken<'a> = ProbeTx;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        None
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(ProbeTx)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        device_capabilities(self.mtu)
    }
}

struct ProbeRx;

impl RxToken for ProbeRx {
    fn consume<R, F>(self, _f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        unreachable!("probe device never receives")
    }
}

struct ProbeTx;

impl TxToken for ProbeTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        f(&mut buffer)
    }
}

/// Device that feeds the inbound packet queue to smoltcp and forwards outbound
/// packets to the caller's callback.
struct QueueDevice<'a> {
    rx: &'a mut VecDeque<Vec<u8>>,
    current: Option<Vec<u8>>,
    tx_buf: Vec<u8>,
    mtu: usize,
    out: &'a mut dyn FnMut(&[u8]),
}

impl Device for QueueDevice<'_> {
    type RxToken<'a>
        = SliceRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = CallbackTx<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.current = None;
        self.current = self.rx.pop_front();
        let Self {
            current,
            tx_buf,
            out,
            ..
        } = self;
        let data = current.as_deref()?;
        Some((SliceRx { data }, CallbackTx { tx_buf, out }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        let Self { tx_buf, out, .. } = self;
        Some(CallbackTx { tx_buf, out })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        device_capabilities(self.mtu)
    }
}

struct SliceRx<'a> {
    data: &'a [u8],
}

impl RxToken for SliceRx<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.data)
    }
}

struct CallbackTx<'a> {
    tx_buf: &'a mut Vec<u8>,
    out: &'a mut dyn FnMut(&[u8]),
}

impl TxToken for CallbackTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if self.tx_buf.len() < len {
            self.tx_buf.resize(len, 0);
        }
        let result = f(&mut self.tx_buf[..len]);
        (self.out)(&self.tx_buf[..len]);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{self, Records};
    use smoltcp::wire::{Ipv4Repr, UdpRepr};

    const LOCAL_APP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
    const RESOLVER: Ipv4Addr = latchet_proto::naming::DNS_OVERLAY_ADDR;

    fn dns_query(name: &str) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&0x2222u16.to_be_bytes());
        message.extend_from_slice(&0x0100u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        for _ in 0..3 {
            message.extend_from_slice(&0u16.to_be_bytes());
        }
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&1u16.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let repr = Ipv4Repr {
            src_addr: ipv4(src),
            dst_addr: ipv4(dst),
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + udp_len];
        let checksums = ChecksumCapabilities::default();
        {
            let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
            repr.emit(&mut packet, &checksums);
            let representation = UdpRepr {
                src_port,
                dst_port: dns::PORT,
            };
            let source = IpAddress::Ipv4(ipv4(src));
            let destination = IpAddress::Ipv4(ipv4(dst));
            let mut udp = UdpPacket::new_unchecked(packet.payload_mut());
            representation.emit(
                &mut udp,
                &source,
                &destination,
                payload.len(),
                |buffer| buffer.copy_from_slice(payload),
                &checksums,
            );
        }
        buffer
    }

    fn stack_with_dns() -> Stack {
        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.dns = Some(RESOLVER);
        let mut stack = Stack::new(config).expect("a stack");
        stack.set_dns_records(Records::from_parts(
            "latchet.internal",
            &[(String::from("db"), Ipv4Addr::new(100, 64, 0, 5))],
            &[],
        ));
        stack
    }

    fn echo_packet(id: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
        let repr = Ipv4Repr {
            src_addr: ipv4(LOCAL_APP),
            dst_addr: ipv4(Ipv4Addr::new(100, 64, 0, 5)),
            next_header: IpProtocol::Icmp,
            payload_len: 8 + payload.len(),
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + repr.payload_len];
        let checksums = ChecksumCapabilities::default();
        {
            let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
            repr.emit(&mut packet, &checksums);
            let request = Icmpv4Repr::EchoRequest {
                ident: id,
                seq_no: sequence,
                data: payload,
            };
            let mut icmp = Icmpv4Packet::new_unchecked(packet.payload_mut());
            request.emit(&mut icmp, &checksums);
        }
        buffer
    }

    fn syn_packet(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let repr = Ipv4Repr {
            src_addr: ipv4(src),
            dst_addr: ipv4(dst),
            next_header: IpProtocol::Tcp,
            payload_len: 20,
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + 20];
        let checksums = ChecksumCapabilities::default();
        {
            let mut packet = smoltcp::wire::Ipv4Packet::new_unchecked(&mut buffer[..]);
            repr.emit(&mut packet, &checksums);
            let src_addr = packet.src_addr();
            let dst_addr = packet.dst_addr();
            let mut tcp = smoltcp::wire::TcpPacket::new_unchecked(packet.payload_mut());
            tcp.set_src_port(src_port);
            tcp.set_dst_port(dst_port);
            tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(1_000));
            tcp.set_syn(true);
            tcp.set_window_len(65_535);
            tcp.set_header_len(20);
            tcp.fill_checksum(&IpAddress::Ipv4(src_addr), &IpAddress::Ipv4(dst_addr));
        }
        buffer
    }

    #[test]
    fn a_refusal_reset_acknowledges_the_syn() {
        let app_ip = LOCAL_APP;
        let peer_ip = Ipv4Addr::new(100, 64, 0, 5);
        let syn = syn_packet(app_ip, peer_ip, 40_000, 8000);
        let app = SocketAddr::new(app_ip.into(), 40_000);
        let remote = SocketAddr::new(peer_ip.into(), 8000);
        let reset = tcp_refused(app, remote, &syn).expect("a reset");
        let ip = smoltcp::wire::Ipv4Packet::new_checked(&reset[..]).expect("ipv4");
        assert_eq!(ip.src_addr(), ipv4(peer_ip));
        assert_eq!(ip.dst_addr(), ipv4(app_ip));
        let tcp = smoltcp::wire::TcpPacket::new_checked(ip.payload()).expect("tcp");
        assert!(tcp.rst() && tcp.ack());
        assert_eq!(tcp.src_port(), 8000);
        assert_eq!(tcp.dst_port(), 40_000);
        // The SYN carried sequence number 1000; anything else is ignored.
        assert_eq!(tcp.ack_number(), smoltcp::wire::TcpSeqNumber(1_001));
        assert!(tcp.verify_checksum(
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr())
        ));
        // Something that is not a bare SYN gets no reset.
        assert!(tcp_refused(app, remote, &reset).is_none());
    }

    #[test]
    fn a_deferred_syn_waits_for_the_daemon() {
        let mut stack = stack_with_dns();
        stack.set_defer_tcp(true);
        let syn = syn_packet(LOCAL_APP, Ipv4Addr::new(100, 64, 0, 5), 40_000, 8000);
        stack.ingest(&syn, 0);
        let (app, remote, held) = stack.take_tcp_connect_event().expect("one deferred SYN");
        assert_eq!(app.port(), 40_000);
        assert_eq!(remote.port(), 8000);
        assert_eq!(held, syn);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert!(out.is_empty(), "no SYN-ACK before the dial");
        stack.admit_tcp(app, remote, 1);
        let mut out = Vec::new();
        stack.poll(1, &mut |packet| out.push(packet.to_vec()));
        assert!(
            out.iter().any(|packet| {
                smoltcp::wire::TcpPacket::new_checked(&packet[20..])
                    .is_ok_and(|tcp| tcp.syn() && tcp.ack())
            }),
            "the held SYN is replayed after the dial"
        );
    }

    #[test]
    fn a_rejected_deferred_syn_is_forgotten() {
        let mut stack = stack_with_dns();
        stack.set_defer_tcp(true);
        let syn = syn_packet(LOCAL_APP, Ipv4Addr::new(100, 64, 0, 5), 40_000, 8000);
        stack.ingest(&syn, 0);
        let (app, remote, _) = stack.take_tcp_connect_event().expect("one deferred SYN");
        stack.reject_tcp(app, remote);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert!(out.is_empty());
    }

    #[test]
    fn a_deferred_echo_is_answered_only_after_the_session_reply() {
        let mut stack = stack_with_dns();
        stack.set_defer_icmp(true);
        let request = echo_packet(7, 9, b"ping");
        stack.ingest(&request, 0);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert!(
            out.is_empty(),
            "no local echo reply before the session answers"
        );
        let (destination, _, seen) = stack.take_icmp_event().expect("one deferred echo");
        assert_eq!(destination, IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5)));
        assert_eq!(seen, request);
        stack.answer_icmp(&seen, true);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert_eq!(out.len(), 1);
        let reply = Ipv4Packet::new_checked(&out[0]).expect("an IPv4 reply");
        assert_eq!(reply.src_addr(), ipv4(Ipv4Addr::new(100, 64, 0, 5)));
        assert_eq!(reply.dst_addr(), ipv4(LOCAL_APP));
        let icmp = Icmpv4Packet::new_checked(reply.payload()).expect("ICMP");
        let parsed = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).expect("parse");
        let Icmpv4Repr::EchoReply {
            ident,
            seq_no,
            data,
        } = parsed
        else {
            panic!("expected an echo reply");
        };
        assert_eq!((ident, seq_no, data), (7, 9, &b"ping"[..]));
    }

    #[test]
    fn a_deferred_echo_without_a_session_reply_is_dropped() {
        let mut stack = stack_with_dns();
        stack.set_defer_icmp(true);
        let request = echo_packet(1, 2, b"x");
        stack.ingest(&request, 0);
        let (_, _, seen) = stack.take_icmp_event().expect("one deferred echo");
        stack.answer_icmp(&seen, false);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert!(out.is_empty());
    }

    /// A query to the reserved address is answered inside the stack, so the
    /// local application sees a reply and no flow is opened for a peer.
    #[test]
    fn a_query_to_the_reserved_address_is_answered() {
        let mut stack = stack_with_dns();
        assert_eq!(stack.dns_address(), Some(RESOLVER));
        let request = dns_query("db.latchet.internal");
        stack.ingest(&udp_packet(LOCAL_APP, RESOLVER, 40_000, &request), 0);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert_eq!(out.len(), 1, "exactly one reply packet");
        let reply = Ipv4Packet::new_checked(&out[0]).expect("an IPv4 reply");
        assert_eq!(reply.src_addr(), ipv4(RESOLVER));
        assert_eq!(reply.dst_addr(), ipv4(LOCAL_APP));
        assert_eq!(reply.next_header(), IpProtocol::Udp);
        let udp = UdpPacket::new_checked(reply.payload()).expect("a UDP reply");
        assert_eq!(udp.src_port(), dns::PORT);
        assert_eq!(udp.dst_port(), 40_000);
        assert!(stack.take_tcp_flow().is_none());
        assert!(stack.take_udp_flow().is_none());
    }

    #[test]
    fn the_last_private_zone_is_served_after_a_burst_without_polling() {
        let mut stack = stack_with_dns();
        let resolver = stack.responder().expect("resolver");
        for i in 0..10 {
            let records = Records::from_parts(&format!("zone{i}.internal"), &[], &[]);
            lock_responder(&resolver).set_records(records);
        }
        let query = dns_query("missing.zone9.internal");
        stack.ingest(&udp_packet(LOCAL_APP, RESOLVER, 40_000, &query), 0);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        let reply = Ipv4Packet::new_checked(&out[0]).expect("IP");
        let udp = UdpPacket::new_checked(reply.payload()).expect("UDP");
        assert_eq!(
            udp.payload()[3] & 15,
            3,
            "a local name error, never a refusal"
        );
    }

    /// Only the reserved address is answered: a query to a peer address is a
    /// flow like any other and never reaches the answerer.
    #[test]
    fn a_query_to_another_address_is_not_answered() {
        let mut stack = stack_with_dns();
        let request = dns_query("db.latchet.internal");
        stack.ingest(
            &udp_packet(LOCAL_APP, Ipv4Addr::new(100, 64, 0, 9), 40_001, &request),
            0,
        );
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert!(out.is_empty(), "no packet is answered locally");
        assert!(stack.take_udp_flow().is_some(), "the query became a flow");
    }

    /// Malformed and oversized query payloads do not panic; a stack without the
    /// DNS option never answers.
    #[test]
    fn a_malformed_query_is_harmless() {
        let mut stack = stack_with_dns();
        for payload in [&b""[..], &b"x"[..], &[0xffu8; 8][..], &[0u8; 600][..]] {
            stack.ingest(&udp_packet(LOCAL_APP, RESOLVER, 40_002, payload), 0);
        }
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        // Only the messages that had enough of a header to answer get a reply.
        assert!(out.len() <= 4);
        let mut plain = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("a stack");
        assert_eq!(plain.dns_address(), None);
        plain.ingest(
            &udp_packet(
                LOCAL_APP,
                RESOLVER,
                40_003,
                &dns_query("db.latchet.internal"),
            ),
            0,
        );
        let mut out = Vec::new();
        plain.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert!(out.is_empty());
    }

    fn ipv6_syn_packet(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let repr = Ipv6Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: 20,
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + 20];
        {
            let mut packet = Ipv6Packet::new_unchecked(&mut buffer[..]);
            repr.emit(&mut packet);
            let src_addr = packet.src_addr();
            let dst_addr = packet.dst_addr();
            let mut tcp = TcpPacket::new_unchecked(packet.payload_mut());
            tcp.set_src_port(src_port);
            tcp.set_dst_port(dst_port);
            tcp.set_seq_number(smoltcp::wire::TcpSeqNumber(2_000));
            tcp.set_syn(true);
            tcp.set_window_len(65_535);
            tcp.set_header_len(20);
            tcp.fill_checksum(&IpAddress::Ipv6(src_addr), &IpAddress::Ipv6(dst_addr));
        }
        buffer
    }

    fn ipv6_echo_packet(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
        let request = Icmpv6Repr::EchoRequest {
            ident: id,
            seq_no: seq,
            data,
        };
        let repr = Ipv6Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Icmpv6,
            payload_len: request.buffer_len(),
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + request.buffer_len()];
        let checksums = ChecksumCapabilities::default();
        {
            let mut packet = Ipv6Packet::new_unchecked(&mut buffer[..]);
            repr.emit(&mut packet);
            let src_addr = packet.src_addr();
            let dst_addr = packet.dst_addr();
            let mut icmp = Icmpv6Packet::new_unchecked(packet.payload_mut());
            request.emit(&src_addr, &dst_addr, &mut icmp, &checksums);
        }
        buffer
    }

    #[test]
    fn ipv6_deferred_syn_refusal_echo_and_traceroute_work_in_userspace_stack() {
        let net6: Ipv6Addr = "fd88:833a:6602::".parse().unwrap();
        let app_ip: Ipv6Addr = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128".parse().unwrap();
        let peer_ip: Ipv6Addr = "fd88:833a:6602:ed53:8f7b:d3f9:387f:220e".parse().unwrap();
        let config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10).with_overlay_v6(net6, 48);
        let mut stack = Stack::new(config).expect("dual-stack");
        stack.set_defer_tcp(true);
        stack.set_defer_icmp(true);

        // Deferred IPv6 SYN waits for admission, then produces SYN-ACK.
        let syn = ipv6_syn_packet(app_ip, peer_ip, 41_000, 8000);
        stack.ingest(&syn, 0);
        let (app, remote, held) = stack.take_tcp_connect_event().expect("deferred v6 SYN");
        assert_eq!(app, SocketAddr::from((app_ip, 41_000)));
        assert_eq!(remote, SocketAddr::from((peer_ip, 8000)));
        // Refusal reset helper works for IPv6 SYNs too.
        let reset = tcp_refused(app, remote, &held).expect("v6 reset");
        let reset_ip = Ipv6Packet::new_checked(&reset).expect("v6 packet");
        let reset_tcp = TcpPacket::new_checked(reset_ip.payload()).expect("v6 tcp");
        assert!(reset_tcp.rst() && reset_tcp.ack());
        assert_eq!(reset_tcp.ack_number(), smoltcp::wire::TcpSeqNumber(2_001));
        assert!(reset_tcp.verify_checksum(
            &IpAddress::Ipv6(reset_ip.src_addr()),
            &IpAddress::Ipv6(reset_ip.dst_addr())
        ));

        stack.admit_tcp(app, remote, 1);
        let mut out = Vec::new();
        stack.poll(1, &mut |packet| out.push(packet.to_vec()));
        assert!(out.iter().any(|packet| {
            Ipv6Packet::new_checked(packet).is_ok_and(|ip| {
                TcpPacket::new_checked(ip.payload()).is_ok_and(|tcp| tcp.syn() && tcp.ack())
            })
        }));

        // Deferred ICMPv6 echo.
        let echo = ipv6_echo_packet(app_ip, peer_ip, 3, 4, b"v6ping");
        stack.ingest(&echo, 2);
        let (dest, _, seen) = stack.take_icmp_event().expect("deferred v6 echo");
        assert_eq!(dest, IpAddr::V6(peer_ip));
        stack.answer_icmp(&seen, true);
        let mut out = Vec::new();
        stack.poll(2, &mut |packet| out.push(packet.to_vec()));
        assert_eq!(out.len(), 1);
        let reply_ip = Ipv6Packet::new_checked(&out[0]).expect("v6 reply");
        assert_eq!(reply_ip.src_addr(), peer_ip);
        assert_eq!(reply_ip.dst_addr(), app_ip);
        let reply_icmp = Icmpv6Packet::new_checked(reply_ip.payload()).expect("icmpv6");
        assert!(matches!(
            Icmpv6Repr::parse(
                &reply_ip.src_addr(),
                &reply_ip.dst_addr(),
                &reply_icmp,
                &ChecksumCapabilities::default()
            ),
            Ok(Icmpv6Repr::EchoReply {
                ident: 3,
                seq_no: 4,
                data: b"v6ping"
            })
        ));

        // Traceroute helpers: Time Exceeded and Port Unreachable over IPv6.
        let relay6 = crate::mapping::relay_representative_ipv6("relay-a");
        let te = time_exceeded(&echo, IpAddr::V6(relay6)).expect("icmpv6 time exceeded");
        let te_ip = Ipv6Packet::new_checked(&te).expect("v6 te");
        assert_eq!(te_ip.src_addr(), relay6);
        assert_eq!(te_ip.payload()[0], 3);
        let pu = port_unreachable(&echo, IpAddr::V6(peer_ip)).expect("icmpv6 port unreachable");
        let pu_ip = Ipv6Packet::new_checked(&pu).expect("v6 pu");
        assert_eq!(pu_ip.src_addr(), peer_ip);
        assert_eq!(pu_ip.payload()[0], 1);
        assert_eq!(pu_ip.payload()[1], 4);
    }

    #[test]
    fn a_second_socket_can_answer_with_the_stack_responder() {
        let (block, pinned, map) = dns::block_fixture();
        let config = Config::for_block(block);
        assert_eq!(config.block(), Some(block));
        let mut stack = Stack::new(config).expect("a stack");
        assert_eq!(stack.dns_address(), Some(block.dns()));
        stack.set_dns_records(Records::from_block(&map, block, &pinned));
        let shared = stack.responder().expect("an answerer");
        // A custom name bound through the other socket first.
        let query = dns_query("api.example.com");
        let elsewhere = lock_responder(&shared)
            .answer(&query, 0)
            .expect("an answer");
        stack.ingest(&udp_packet(LOCAL_APP, block.dns(), 5353, &query), 0);
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        assert_eq!(out.len(), 1);
        let reply = &out[0];
        assert_eq!(
            &reply[IPV4_HEADER_LEN + 8..],
            elsewhere.as_slice(),
            "both sockets give the same mapped address"
        );
        let address = Ipv4Addr::new(
            elsewhere[elsewhere.len() - 4],
            elsewhere[elsewhere.len() - 3],
            elsewhere[elsewhere.len() - 2],
            elsewhere[elsewhere.len() - 1],
        );
        assert!(block.dynamic().contains(address));
        assert_eq!(
            stack
                .mapping()
                .expect("a table")
                .lookup(address, 1)
                .as_deref(),
            Some("api.example.com")
        );
        // Records replaced through the stack are what the other socket sees.
        stack.set_dns_records(Records::empty());
        let reply = lock_responder(&shared)
            .answer(&dns_query("db.latchet.internal"), 0)
            .expect("an answer");
        assert_eq!(reply[3] & 0x0f, 5, "no records: refused");
    }

    #[test]
    fn on_a_block_only_pinned_addresses_and_the_adapter_are_nodes() {
        let block = crate::block::LocalBlock::candidates()[2];
        let stack = Stack::new(Config::for_block(block)).expect("a stack");
        assert!(stack.in_overlay_v4(block.self_addr()));
        assert!(stack.in_overlay_v4(Ipv4Addr::from(u32::from(block.pinned().network()) + 7)));
        assert!(!stack.in_overlay_v4(block.dynamic().network()));
        assert!(!stack.in_overlay_v4(block.dns()));
        assert!(!stack.in_overlay_v4(block.relay_hop("relay")));
        assert!(!stack.in_overlay_v4(Ipv4Addr::new(100, 64, 0, 5)));
    }

    fn tcp_segment(
        src: SocketAddr,
        dst: SocketAddr,
        control: smoltcp::wire::TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_repr = smoltcp::wire::TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|n| smoltcp::wire::TcpSeqNumber(n as i32)),
            window_len: 65_535,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip_repr = smoltcp::wire::IpRepr::new(
            src.ip().into(),
            dst.ip().into(),
            IpProtocol::Tcp,
            tcp_repr.buffer_len(),
            64,
        );
        let checksums = ChecksumCapabilities::default();
        let mut buffer = vec![0u8; ip_repr.buffer_len()];
        ip_repr.emit(&mut buffer[..], &checksums);
        let mut tcp = TcpPacket::new_unchecked(&mut buffer[ip_repr.header_len()..]);
        tcp_repr.emit(&mut tcp, &src.ip().into(), &dst.ip().into(), &checksums);
        buffer
    }

    fn parse_tcp(packet: &[u8]) -> Option<smoltcp::wire::TcpRepr<'_>> {
        let (src, dst, payload): (IpAddress, IpAddress, _) = match packet.first()? >> 4 {
            4 => {
                let ip = Ipv4Packet::new_checked(packet).ok()?;
                (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
            }
            _ => {
                let ip = Ipv6Packet::new_checked(packet).ok()?;
                (ip.src_addr().into(), ip.dst_addr().into(), ip.payload())
            }
        };
        let tcp = TcpPacket::new_checked(payload).ok()?;
        smoltcp::wire::TcpRepr::parse(&tcp, &src, &dst, &ChecksumCapabilities::default()).ok()
    }

    fn establish_tcp(
        stack: &mut Stack,
        local_port: u16,
        now_ms: u64,
    ) -> (TcpFlow, SocketAddr, SocketAddr, u32, u32) {
        let local = SocketAddr::from((LOCAL_APP, local_port));
        let remote = SocketAddr::from((Ipv4Addr::new(100, 64, 0, 5), 8000));
        establish_tcp_between(stack, local, remote, now_ms)
    }

    fn establish_tcp_between(
        stack: &mut Stack,
        local: SocketAddr,
        remote: SocketAddr,
        now_ms: u64,
    ) -> (TcpFlow, SocketAddr, SocketAddr, u32, u32) {
        let local_port = local.port();
        let client_seq = 1_000 + u32::from(local_port);
        let syn = tcp_segment(
            local,
            remote,
            smoltcp::wire::TcpControl::Syn,
            client_seq,
            None,
            &[],
        );
        stack.ingest(&syn, now_ms);
        let mut out = Vec::new();
        stack.poll(now_ms, &mut |pkt| out.push(pkt.to_vec()));
        let syn_ack = out
            .iter()
            .filter_map(|pkt| parse_tcp(pkt))
            .find(|repr| {
                repr.control == smoltcp::wire::TcpControl::Syn
                    && repr.dst_port == local_port
                    && repr.src_port == remote.port()
            })
            .expect("SYN-ACK");
        let peer_next_seq = syn_ack.seq_number.0 as u32 + 1;
        let ack = tcp_segment(
            local,
            remote,
            smoltcp::wire::TcpControl::None,
            client_seq + 1,
            Some(peer_next_seq),
            &[],
        );
        stack.ingest(&ack, now_ms);
        stack.poll(now_ms, &mut |_| {});
        let flow = stack.take_tcp_flow().expect("established TcpFlow");
        (flow, local, remote, client_seq + 1, peer_next_seq)
    }

    /// An application may write without reading first. Its bytes have to leave
    /// even when everything towards it is full, or two sides that both wait for
    /// their writes to drain hang for good.
    #[tokio::test]
    async fn a_full_inbound_direction_does_not_block_outbound_bytes() {
        use tokio::io::AsyncWriteExt;

        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.app_buffer_bytes = 1024;
        let mut stack = Stack::new(config).expect("stack");
        let (mut flow, local, remote, client_seq, mut peer_seq) =
            establish_tcp(&mut stack, 44_000, 0);

        // More than the application buffer holds, and nobody reads it.
        let inbound = vec![0xcd; 1400];
        for i in 0..3 {
            let segment = tcp_segment(
                local,
                remote,
                smoltcp::wire::TcpControl::None,
                client_seq + i * 1400,
                Some(peer_seq),
                &inbound,
            );
            stack.ingest(&segment, 1);
            stack.poll(1, &mut |_| {});
            tokio::task::yield_now().await;
        }

        let writer = tokio::spawn(async move {
            flow.write_all(&[0xab; 4096]).await.expect("write");
            flow
        });
        let mut received = 0;
        for now_ms in 2..200 {
            tokio::task::yield_now().await;
            let mut out = Vec::new();
            stack.poll(now_ms, &mut |packet| out.push(packet.to_vec()));
            for sent in out.iter().filter_map(|packet| parse_tcp(packet)) {
                received += sent.payload.len();
                peer_seq = peer_seq.wrapping_add(sent.payload.len() as u32);
            }
            let ack = tcp_segment(
                local,
                remote,
                smoltcp::wire::TcpControl::None,
                client_seq + 3 * 1400,
                Some(peer_seq),
                &[],
            );
            stack.ingest(&ack, now_ms);
        }
        assert_eq!(received, 4096, "outbound bytes stuck behind inbound ones");
        drop(writer.await.expect("writer"));
    }

    #[tokio::test]
    async fn ipv6_segments_reach_the_application_without_the_periodic_sweep() {
        use tokio::io::AsyncReadExt;

        let network: Ipv6Addr = "fd00:1::".parse().unwrap();
        let config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10).with_overlay_v6(network, 64);
        let mut stack = Stack::new(config).expect("dual-stack");
        let local: SocketAddr = "[fd00:1::9]:41000".parse().unwrap();
        let remote: SocketAddr = "[fd00:1::5]:8000".parse().unwrap();
        let (mut flow, _, _, client_seq, peer_seq) =
            establish_tcp_between(&mut stack, local, remote, 0);
        stack.poll(1, &mut |_| {});

        let segment = tcp_segment(
            local,
            remote,
            smoltcp::wire::TcpControl::Psh,
            client_seq,
            Some(peer_seq),
            b"hello",
        );
        // Well before the first sweep, which would hide a missed mark.
        stack.ingest(&segment, 2);
        stack.poll(2, &mut |_| {});
        let mut got = [0u8; 5];
        tokio::time::timeout(std::time::Duration::from_secs(1), flow.read_exact(&mut got))
            .await
            .expect("the segment must be delivered by the poll that received it")
            .expect("read");
        assert_eq!(&got, b"hello");
    }

    #[tokio::test]
    async fn dirty_servicing_delivers_data_and_handles_tx_and_rx_backpressure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.tcp_tx_bytes = 2048;
        config.tcp_rx_bytes = 8192;
        config.app_buffer_bytes = 2048;
        config.flow_channel_len = 2;
        let mut stack = Stack::new(config).expect("stack");

        // Open an idle connection alongside the active one.
        let (_idle_flow, _, _, _, _) = establish_tcp(&mut stack, 41_000, 0);
        let (mut flow, local, remote, mut client_seq, mut peer_seq) =
            establish_tcp(&mut stack, 41_001, 1);

        // TX backpressure: write more than tcp_tx_bytes from TcpFlow so tx_pending holds
        // the overflow until the peer ACKs the first window.
        let outgoing = vec![0xab; 4096];
        let write_task = tokio::spawn(async move {
            flow.write_all(&outgoing).await.expect("write_all");
            flow
        });

        let mut received_from_stack = Vec::new();
        for step in 0..40u64 {
            tokio::task::yield_now().await;
            let mut out = Vec::new();
            stack.poll(2 + step, &mut |pkt| out.push(pkt.to_vec()));
            let mut ack_needed = false;
            for pkt in &out {
                if let Some(repr) = parse_tcp(pkt) {
                    if repr.dst_port == local.port() && !repr.payload.is_empty() {
                        received_from_stack.extend_from_slice(repr.payload);
                        peer_seq = peer_seq.wrapping_add(repr.payload.len() as u32);
                        ack_needed = true;
                    }
                }
            }
            if ack_needed {
                let ack = tcp_segment(
                    local,
                    remote,
                    smoltcp::wire::TcpControl::None,
                    client_seq,
                    Some(peer_seq),
                    &[],
                );
                stack.ingest(&ack, 2 + step);
            }
            if received_from_stack.len() == 4096 {
                break;
            }
        }
        assert_eq!(received_from_stack, vec![0xab; 4096]);
        let mut flow = write_task.await.expect("write task");

        // RX backpressure: push multiple segments into the stack before reading from TcpFlow
        // so rx_pending buffers chunks beyond flow_channel_len, then drain by reading.
        let chunk = vec![0xcd; 1024];
        for i in 0..5u64 {
            let seg = tcp_segment(
                local,
                remote,
                smoltcp::wire::TcpControl::None,
                client_seq,
                Some(peer_seq),
                &chunk,
            );
            client_seq = client_seq.wrapping_add(chunk.len() as u32);
            stack.ingest(&seg, 50 + i);
            stack.poll(50 + i, &mut |_| {});
        }
        let read_task = tokio::spawn(async move {
            let mut got = vec![0u8; 5 * 1024];
            flow.read_exact(&mut got).await.expect("read_exact");
            got
        });
        for step in 0..40u64 {
            tokio::task::yield_now().await;
            stack.poll(60 + step, &mut |_| {});
            if read_task.is_finished() {
                break;
            }
        }
        let got = read_task.await.expect("read task");
        assert_eq!(got, vec![0xcd; 5 * 1024]);
    }

    #[tokio::test]
    async fn abort_marks_connection_dirty_and_resets_immediately() {
        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let (flow, local, remote, _, _) = establish_tcp(&mut stack, 42_000, 0);
        // Drain initial dirty state.
        stack.poll(1, &mut |_| {});
        assert_eq!(stack.connections.len(), 1);
        assert!(stack.connections_by_tuple.contains_key(&(local, remote)));

        // Aborting marks the handle dirty via DirtyWake without any inbound packet.
        flow.abort();
        let mut out = Vec::new();
        stack.poll(2, &mut |pkt| out.push(pkt.to_vec()));
        assert!(
            out.iter().any(|pkt| {
                parse_tcp(pkt).is_some_and(|repr| repr.control == smoltcp::wire::TcpControl::Rst)
            }),
            "abort must emit a TCP RST on the next poll"
        );
        assert!(stack.connections.is_empty());
        assert!(stack.connections_by_tuple.is_empty());
    }

    /// An application whose other side has ended can still send, and one that
    /// waits for an answer to its SYN is about to.
    #[tokio::test]
    async fn half_closed_and_opening_connections_are_reset_before_the_route_goes() {
        use tokio::io::AsyncWriteExt;
        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let (mut flow, _, remote, _, _) = establish_tcp(&mut stack, 42_000, 0);
        flow.shutdown().await.expect("shutdown");
        tokio::task::yield_now().await;
        stack.poll(1, &mut |_| {});
        stack.set_defer_tcp(true);
        let syn = smoltcp::wire::TcpControl::Syn;
        let opening = SocketAddr::from((LOCAL_APP, 42_001));
        stack.ingest(&tcp_segment(opening, remote, syn, 7, None, &[]), 1);

        let resets = |stack: &mut Stack| {
            let mut ports = Vec::new();
            stack.poll(2, &mut |packet| {
                let packet = parse_tcp(packet).expect("TCP");
                if packet.control == smoltcp::wire::TcpControl::Rst {
                    ports.push(packet.dst_port);
                }
            });
            ports
        };
        stack.reset(|address| address != remote.ip());
        assert!(resets(&mut stack).is_empty());
        stack.reset(|address| address == remote.ip());
        assert_eq!(resets(&mut stack), [42_000, 42_001]);
        assert!(stack.connections.is_empty() && stack.deferred_syn.is_empty());
    }

    /// What was written counts as undelivered until the application has it.
    #[tokio::test]
    async fn a_flow_knows_what_the_application_has_received() {
        use latchet_core::cut::{Carried, Undelivered::Bytes};
        use tokio::io::AsyncWriteExt;
        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let (mut flow, local, remote, seq, ack) = establish_tcp(&mut stack, 42_103, 0);
        flow.write_all(b"data").await.expect("write");
        assert_eq!(flow.undelivered(), Bytes(4));
        let none = smoltcp::wire::TcpControl::None;
        for now in 1..100 {
            tokio::task::yield_now().await;
            stack.poll(now, &mut |_| {});
        }
        assert_eq!(flow.undelivered(), Bytes(4));
        stack.ingest(
            &tcp_segment(local, remote, none, seq, Some(ack + 4), &[]),
            100,
        );
        stack.poll(100, &mut |_| {});
        assert_eq!(flow.undelivered(), Bytes(0));
        flow.write_all(b"more").await.expect("write");
        assert_eq!(flow.undelivered(), Bytes(4));
        stack.connections.clear();
        assert_eq!(flow.undelivered(), Bytes(0));
    }

    /// The node at the other end must not take half a transfer for the whole.
    #[tokio::test]
    async fn an_application_that_broke_off_does_not_look_finished() {
        use smoltcp::wire::TcpControl::{Fin, Rst};
        use tokio::io::AsyncReadExt;
        for (port, controls) in [
            (42_100, &[Fin][..]),
            (42_101, &[Rst]),
            (42_102, &[Fin, Rst]),
        ] {
            let mut stack =
                Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
            let (mut flow, local, remote, seq, ack) = establish_tcp(&mut stack, port, 0);
            let none = smoltcp::wire::TcpControl::None;
            stack.ingest(
                &tcp_segment(local, remote, none, seq, Some(ack), b"half"),
                1,
            );
            stack.poll(1, &mut |_| {});
            let mut next = seq + 4;
            for control in controls {
                stack.ingest(
                    &tcp_segment(local, remote, *control, next, Some(ack), &[]),
                    2,
                );
                next += 1;
            }
            stack.poll(2, &mut |_| {});
            let mut got = Vec::new();
            let end = flow.read_to_end(&mut got).await;
            assert_eq!(got, b"half");
            let orderly = controls[0] == Fin;
            assert_eq!(end.is_ok(), orderly, "{controls:?}: {end:?}");
        }
    }

    #[tokio::test]
    async fn housekeep_reaps_sockets_closed_by_internal_smoltcp_timers() {
        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.tcp_idle_timeout_ms = 2_000;
        let mut stack = Stack::new(config).expect("stack");
        let (mut flow, local, remote, _, _) = establish_tcp(&mut stack, 43_000, 0);
        // Send data from the stack side so smoltcp arms its retransmission/inactivity timer.
        use tokio::io::AsyncWriteExt;
        flow.write_all(b"unacked").await.expect("write");
        tokio::task::yield_now().await;
        stack.poll(10, &mut |_| {});
        assert_eq!(stack.connections.len(), 1);

        // Advance past tcp_idle_timeout_ms without any inbound packet or bridge event.
        // smoltcp closes the socket via its internal timer, and housekeep reaps it.
        let mut reset = false;
        stack.poll(2_500, &mut |packet| {
            let packet = parse_tcp(packet).expect("TCP");
            reset |= packet.control == smoltcp::wire::TcpControl::Rst;
        });
        assert!(reset, "the application must not go on with it");
        assert!(
            stack.connections.is_empty(),
            "housekeep must reap timer-closed sockets"
        );
        assert!(!stack.connections_by_tuple.contains_key(&(local, remote)));
        drop(flow);
    }

    #[tokio::test]
    async fn a_silent_connection_lasts_as_long_as_its_application_answers() {
        let mut stack = limited(4, 4, 1);
        let flow = establish(&mut stack, 40_000, 0);
        let idle = stack.config.tcp_idle_timeout_ms;
        for now in (10_000..3 * idle).step_by(10_000) {
            for packet in polled(&mut stack, now) {
                let (_, _, rst, port, seq) = flags(&packet);
                assert!(!rst, "reset after {now} ms of silence");
                // The kernel's answer to a probe.
                let ack = tcp_segment(
                    SocketAddr::from((LOCAL_APP, port)),
                    SocketAddr::from((PEER, 80)),
                    smoltcp::wire::TcpControl::None,
                    1_001,
                    Some(seq.wrapping_add(1)),
                    &[],
                );
                stack.ingest(&ack, now);
            }
        }
        assert_eq!(stack.connections.len(), 1);

        // Nobody answers any more.
        let mut gone = Vec::new();
        for now in (3 * idle..5 * idle).step_by(10_000) {
            gone.extend(resets(&polled(&mut stack, now)));
        }
        assert_eq!(gone, [40_000]);
        assert!(stack.connections.is_empty());
        drop(flow);
    }

    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
    const PEER6: Ipv6Addr = Ipv6Addr::new(0xfd88, 0x833a, 0x6602, 0, 0, 0, 0, 5);
    const LAN: [IpAddr; 2] = [
        IpAddr::V4(LOCAL_APP),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
    ];
    const NEIGHBOUR: [IpAddr; 2] = [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x11)),
    ];

    fn stack_with_sources(own: &[IpAddr]) -> (Stack, crate::source::tests::Interfaces) {
        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)
            .with_overlay_v6("fd88:833a:6602::".parse().unwrap(), 48);
        config.dns = Some(RESOLVER);
        let mut stack = Stack::new(config).expect("a stack");
        let (sources, interfaces) = crate::source::tests::host(&[], own);
        stack.set_sources(sources);
        (stack, interfaces)
    }

    fn udp6_packet(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let repr = Ipv6Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Udp,
            payload_len: 9,
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + 9];
        let mut packet = Ipv6Packet::new_unchecked(&mut buffer[..]);
        repr.emit(&mut packet);
        let ports = UdpRepr { src_port, dst_port };
        ports.emit(
            &mut UdpPacket::new_unchecked(packet.payload_mut()),
            &src.into(),
            &dst.into(),
            1,
            |payload| payload.fill(b'x'),
            &ChecksumCapabilities::default(),
        );
        buffer
    }

    /// A SYN, a datagram and an echo request from `source`.
    fn first_packets(source: IpAddr) -> [Vec<u8>; 3] {
        match source {
            IpAddr::V4(source) => {
                let mut echo = echo_packet(7, 9, b"ping");
                let mut ip = Ipv4Packet::new_unchecked(&mut echo[..]);
                ip.set_src_addr(source);
                ip.fill_checksum();
                [
                    syn_packet(source, PEER, 40_000, 8000),
                    udp_datagram(source, 40_000, PEER, 9000, b"x"),
                    echo,
                ]
            }
            IpAddr::V6(source) => [
                ipv6_syn_packet(source, PEER6, 40_000, 8000),
                udp6_packet(source, PEER6, 40_000, 9000),
                ipv6_echo_packet(source, PEER6, 7, 9, b"ping"),
            ],
        }
    }

    fn written(stack: &mut Stack) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        stack.poll(0, &mut |packet| out.push(packet.to_vec()));
        out
    }

    #[tokio::test]
    async fn only_the_addresses_of_the_host_start_anything() {
        for deferred in [false, true] {
            let (mut stack, _) = stack_with_sources(&LAN);
            stack.set_defer_tcp(deferred);
            stack.set_defer_icmp(deferred);
            crate::source::tests::listed().await;
            // A socket for the same peer must not take the datagram either.
            for source in LAN {
                stack.ingest(&first_packets(source)[1], 0);
                assert!(stack.take_udp_flow().is_some(), "{source}");
            }
            assert!(written(&mut stack).is_empty());
            for source in NEIGHBOUR {
                for packet in first_packets(source) {
                    stack.ingest(&packet, 0);
                    let mut probe = packet;
                    match source {
                        IpAddr::V4(_) => {
                            let mut ip = Ipv4Packet::new_unchecked(&mut probe[..]);
                            ip.set_hop_limit(1);
                            ip.fill_checksum();
                        }
                        IpAddr::V6(_) => probe[7] = 1,
                    }
                    stack.ingest(&probe, 0);
                }
                let mut ack = first_packets(source)[0].clone();
                let header = ack.len() - 20;
                TcpPacket::new_unchecked(&mut ack[header..]).clear_flags();
                stack.ingest(&ack, 0);
            }
            assert!(stack.rx_queue.is_empty());
            assert!(stack.pending.is_empty());
            assert!(stack.take_udp_flow().is_none());
            assert!(stack.take_tcp_connect_event().is_none());
            assert!(stack.take_icmp_event().is_none());
            assert!(stack.take_probe_event().is_none());
            assert!(written(&mut stack).is_empty());

            for source in LAN {
                let [syn, _, echo] = first_packets(source);
                stack.ingest(&syn, 0);
                stack.ingest(&echo, 0);
                if deferred {
                    assert!(stack.take_tcp_connect_event().is_some(), "{source}");
                    assert!(stack.take_icmp_event().is_some(), "{source}");
                } else {
                    assert_eq!(written(&mut stack).len(), 2, "{source}");
                }
            }
        }
    }

    #[tokio::test]
    async fn a_query_from_another_machine_is_not_answered() {
        let (mut stack, _) = stack_with_sources(&LAN);
        crate::source::tests::listed().await;
        let query = dns_query("db.latchet.internal");
        for (source, answers) in [(Ipv4Addr::new(192, 0, 2, 11), 0), (LOCAL_APP, 1)] {
            stack.ingest(&udp_packet(source, RESOLVER, 50_000, &query), 0);
            assert_eq!(written(&mut stack).len(), answers, "{source}");
        }
    }

    /// A roaming host: the flows from the address it gave up go on, and those
    /// from its new one are taken after the packet that showed it.
    #[tokio::test]
    async fn the_addresses_of_the_host_may_change() {
        for (old, new) in LAN.into_iter().zip(NEIGHBOUR) {
            let (mut stack, interfaces) = stack_with_sources(&[old]);
            crate::source::tests::listed().await;
            let datagram = |source| first_packets(source)[1].clone();
            stack.ingest(&datagram(old), 0);
            let mut flow = stack.take_udp_flow().expect("a flow");
            *interfaces.lock().expect("interfaces") = vec![new];
            stack.ingest(&datagram(new), 0);
            assert!(stack.take_udp_flow().is_none());
            crate::source::tests::listed().await;
            stack.ingest(&datagram(new), 0);
            assert!(stack.take_udp_flow().is_some());
            stack.ingest(&datagram(old), 0);
            assert!(written(&mut stack).is_empty());
            for _ in 0..2 {
                assert_eq!(flow.recv().await.as_deref(), Some(&b"x"[..]));
            }
        }
    }

    #[tokio::test]
    async fn stack_rejects_public_ipv6_packets_immediately() {
        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        let net6: Ipv6Addr = "fd88:833a:6602::".parse().unwrap();
        let app_ip: Ipv6Addr = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128".parse().unwrap();
        let public_ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        config.overlay_v6 = Some((net6, 48));
        let mut stack = Stack::new(config).expect("stack");

        // Public IPv6 TCP SYN -> ICMPv6 Destination Unreachable (Administratively Prohibited).
        let syn = ipv6_syn_packet(app_ip, public_ip, 50_000, 443);
        stack.ingest(&syn, 10);
        let mut out = Vec::new();
        stack.poll(10, &mut |pkt| out.push(pkt.to_vec()));
        assert_eq!(out.len(), 1);
        let ip = Ipv6Packet::new_checked(&out[0]).expect("ipv6");
        assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
        assert_eq!(ip.src_addr(), net6);
        assert_eq!(ip.dst_addr(), app_ip);
        assert_eq!(ip.payload()[0], 1, "destination unreachable");
        assert_eq!(ip.payload()[1], 1, "administratively prohibited");
        assert!(stack.take_tcp_flow().is_none());
        assert!(stack.take_tcp_connect_event().is_none());

        // Public IPv6 ICMPv6 Echo Request -> ICMPv6 Administratively Prohibited.
        let echo = ipv6_echo_packet(app_ip, public_ip, 7, 1, b"ping");
        stack.ingest(&echo, 11);
        out.clear();
        stack.poll(11, &mut |pkt| out.push(pkt.to_vec()));
        assert_eq!(out.len(), 1);
        let ip = Ipv6Packet::new_checked(&out[0]).expect("ipv6");
        assert_eq!(ip.next_header(), IpProtocol::Icmpv6);
        assert_eq!(ip.payload()[0], 1);
        assert_eq!(ip.payload()[1], 1);
    }

    fn udp_datagram(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let repr = Ipv4Repr {
            src_addr: ipv4(src),
            dst_addr: ipv4(dst),
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        };
        let mut buffer = vec![0u8; repr.buffer_len() + udp_len];
        let checksums = ChecksumCapabilities::default();
        {
            let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
            repr.emit(&mut packet, &checksums);
            let representation = UdpRepr { src_port, dst_port };
            let source = IpAddress::Ipv4(ipv4(src));
            let destination = IpAddress::Ipv4(ipv4(dst));
            let mut udp = UdpPacket::new_unchecked(packet.payload_mut());
            representation.emit(
                &mut udp,
                &source,
                &destination,
                payload.len(),
                |buf| buf.copy_from_slice(payload),
                &checksums,
            );
        }
        buffer
    }

    #[tokio::test]
    async fn dirty_udp_delivers_inbound_and_outbound_datagrams_without_housekeep() {
        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let peer_ip = Ipv4Addr::new(100, 64, 0, 5);
        let remote = SocketAddr::from((peer_ip, 9000));

        // First datagram creates the flow and marks its remote dirty.
        let first = udp_datagram(LOCAL_APP, 5000, peer_ip, 9000, b"ping-1");
        stack.ingest(&first, 0);
        assert!(stack.dirty_udp.contains(&remote));
        assert_eq!(stack.poll_at(0), Some(0));
        stack.poll(0, &mut |_| {});
        assert!(stack.dirty_udp.is_empty());

        let mut flow = stack.take_udp_flow().expect("udp flow");
        assert_eq!(flow.try_recv(), Some(b"ping-1".to_vec()));

        // Second datagram on the existing flow also marks remote dirty.
        let second = udp_datagram(LOCAL_APP, 5000, peer_ip, 9000, b"ping-2");
        stack.ingest(&second, 1);
        assert!(stack.dirty_udp.contains(&remote));
        stack.poll(1, &mut |_| {});
        assert_eq!(flow.try_recv(), Some(b"ping-2".to_vec()));

        // Outbound reply via UdpFlow::send wakes the stack via DirtyWake.
        flow.send(b"pong".to_vec()).await.expect("send reply");
        let mut out = Vec::new();
        stack.poll(2, &mut |pkt| out.push(pkt.to_vec()));
        stack.poll(3, &mut |pkt| out.push(pkt.to_vec()));

        assert_eq!(out.len(), 1, "expected one outbound UDP reply");
        let ip = Ipv4Packet::new_checked(&out[0]).expect("ipv4");
        assert_eq!(ip.src_addr(), ipv4(peer_ip));
        assert_eq!(ip.dst_addr(), ipv4(LOCAL_APP));
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        let udp = UdpPacket::new_checked(ip.payload()).expect("udp");
        assert_eq!(udp.src_port(), 9000);
        assert_eq!(udp.dst_port(), 5000);
        assert_eq!(udp.payload(), b"pong");
    }

    #[tokio::test]
    async fn dropping_udp_flow_marks_dirty_and_reaps_association_immediately() {
        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let peer_ip = Ipv4Addr::new(100, 64, 0, 5);

        // Two local ports sharing one remote UDP association.
        stack.ingest(&udp_datagram(LOCAL_APP, 5000, peer_ip, 9000, b"a"), 0);
        stack.ingest(&udp_datagram(LOCAL_APP, 5001, peer_ip, 9000, b"b"), 0);
        stack.poll(0, &mut |_| {});
        let flow_a = stack.take_udp_flow().expect("flow a");
        let flow_b = stack.take_udp_flow().expect("flow b");
        assert_eq!(stack.udp.len(), 1);
        assert_eq!(stack.udp_flow_count, 2);

        // Dropping one flow reaps only that flow before housekeeping runs.
        drop(flow_a);
        stack.poll(1, &mut |_| {});
        assert_eq!(stack.udp.len(), 1);
        assert_eq!(stack.udp_flow_count, 1);

        // Dropping the last flow reaps the association and its smoltcp socket immediately.
        drop(flow_b);
        stack.poll(2, &mut |_| {});
        assert!(stack.udp.is_empty());
        assert_eq!(stack.udp_flow_count, 0);
    }

    #[tokio::test]
    async fn pure_tcp_polls_skip_udp_scanning_with_idle_udp_flows_open() {
        use tokio::io::AsyncReadExt;

        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.max_udp_associations = 128;
        let mut stack = Stack::new(config).expect("stack");
        let peer_ip = Ipv4Addr::new(100, 64, 0, 5);

        // Open 128 idle UDP associations.
        let mut udp_flows = Vec::with_capacity(128);
        for i in 0..128u16 {
            let pkt = udp_datagram(LOCAL_APP, 5000 + i, peer_ip, 9000 + i, b"idle");
            stack.ingest(&pkt, 0);
            if i % 32 == 31 {
                stack.poll(0, &mut |_| {});
                while let Some(flow) = stack.take_udp_flow() {
                    udp_flows.push(flow);
                }
            }
        }
        stack.poll(1, &mut |_| {});
        assert_eq!(udp_flows.len(), 128);
        assert_eq!(stack.udp.len(), 128);
        assert!(stack.dirty_udp.is_empty());

        // Establish a TCP flow and send data while the 128 UDP flows sit idle.
        let (mut tcp_flow, local, remote, client_seq, peer_seq) =
            establish_tcp(&mut stack, 45_000, 2);
        let seg = tcp_segment(
            local,
            remote,
            smoltcp::wire::TcpControl::Psh,
            client_seq,
            Some(peer_seq),
            b"tcp-only",
        );
        stack.ingest(&seg, 3);
        assert!(
            stack.dirty_udp.is_empty(),
            "TCP ingest must not mark any UDP associations dirty"
        );
        stack.poll(3, &mut |_| {});
        assert!(
            stack.dirty_udp.is_empty() && stack.dirty_udp_batch.is_empty(),
            "pure TCP poll must skip UDP scanning"
        );
        assert_eq!(stack.udp.len(), 128);

        let mut got = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            tcp_flow.read_exact(&mut got),
        )
        .await
        .expect("TCP segment delivered")
        .expect("read");
        assert_eq!(&got, b"tcp-only");
    }

    #[tokio::test]
    async fn stale_dirty_udp_remote_evicted_by_housekeep_is_ignored_safely() {
        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.udp_idle_timeout_ms = 100;
        let mut stack = Stack::new(config).expect("stack");
        let peer_ip = Ipv4Addr::new(100, 64, 0, 5);

        stack.ingest(&udp_datagram(LOCAL_APP, 5000, peer_ip, 9000, b"hi"), 0);
        stack.poll(0, &mut |_| {});
        let flow = stack.take_udp_flow().expect("udp flow");
        assert_eq!(stack.udp.len(), 1);

        // Housekeep evicts the idle flow and removes its association.
        stack.poll(2_000, &mut |_| {});
        assert!(stack.udp.is_empty());
        assert_eq!(stack.udp_flow_count, 0);

        // Dropping the flow afterwards marks the evicted remote dirty; poll ignores it safely.
        drop(flow);
        stack.poll(2_001, &mut |_| {});
        assert!(stack.udp.is_empty());
        assert_eq!(stack.udp_flow_count, 0);
        assert!(stack.dirty_udp.is_empty());
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_segment_with_options(
        src: SocketAddr,
        dst: SocketAddr,
        control: smoltcp::wire::TcpControl,
        seq: u32,
        ack: Option<u32>,
        window_len: u16,
        window_scale: Option<u8>,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_repr = smoltcp::wire::TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(seq as i32),
            ack_number: ack.map(|n| smoltcp::wire::TcpSeqNumber(n as i32)),
            window_len,
            window_scale,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let ip_repr = smoltcp::wire::IpRepr::new(
            src.ip().into(),
            dst.ip().into(),
            IpProtocol::Tcp,
            tcp_repr.buffer_len(),
            64,
        );
        let checksums = ChecksumCapabilities::default();
        let mut buffer = vec![0u8; ip_repr.buffer_len()];
        ip_repr.emit(&mut buffer[..], &checksums);
        let mut tcp = TcpPacket::new_unchecked(&mut buffer[ip_repr.header_len()..]);
        tcp_repr.emit(&mut tcp, &src.ip().into(), &dst.ip().into(), &checksums);
        buffer
    }

    #[tokio::test]
    async fn half_close_duplicate_ack_retransmits_lost_segment() {
        use tokio::io::AsyncWriteExt;

        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let (mut flow, local, remote, mut client_seq, peer_seq) =
            establish_tcp(&mut stack, 45_000, 0);

        // Local peer half-closes its write side so the stack socket enters CloseWait.
        let fin = tcp_segment(
            local,
            remote,
            smoltcp::wire::TcpControl::Fin,
            client_seq,
            Some(peer_seq),
            &[],
        );
        client_seq = client_seq.wrapping_add(1);
        stack.ingest(&fin, 1);
        stack.poll(1, &mut |_| {});

        // Write two segments (MTU 1500 -> MSS 1460) and drain all initial
        // transmissions so nothing unsent remains to re-arm the timer.
        let payload = vec![0x5a; 2 * 1400];
        let writer = tokio::spawn(async move {
            flow.write_all(&payload).await.expect("write_all");
            flow
        });

        let mut sent_seqs = Vec::new();
        for step in 0..20u64 {
            tokio::task::yield_now().await;
            let mut out = Vec::new();
            stack.poll(10 + step, &mut |pkt| out.push(pkt.to_vec()));
            for repr in out.iter().filter_map(|pkt| parse_tcp(pkt)) {
                if repr.dst_port == local.port() && !repr.payload.is_empty() {
                    sent_seqs.push(repr.seq_number.0 as u32);
                }
            }
            if sent_seqs.len() >= 2 && out.is_empty() {
                break;
            }
        }
        assert!(
            sent_seqs.len() >= 2,
            "expected at least 2 data segments in flight, got {}",
            sent_seqs.len()
        );
        let lost_seq = sent_seqs[0];

        // Local peer receives the second segment (dropping lost_seq) and sends
        // a duplicate ACK for lost_seq (fewer than 3, so RTO must fire).
        let mut now_ms = 50u64;
        let dup_ack = tcp_segment(
            local,
            remote,
            smoltcp::wire::TcpControl::None,
            client_seq,
            Some(lost_seq),
            &[],
        );
        stack.ingest(&dup_ack, now_ms);
        stack.poll(now_ms, &mut |_| {});
        now_ms += 1;

        // Advance time well short of the 10-minute idle timeout; the stack must
        // retransmit lost_seq instead of stalling.
        let mut retransmitted = false;
        while now_ms <= 10_000 {
            let mut out = Vec::new();
            stack.poll(now_ms, &mut |pkt| out.push(pkt.to_vec()));
            if out.iter().filter_map(|pkt| parse_tcp(pkt)).any(|repr| {
                repr.dst_port == local.port()
                    && !repr.payload.is_empty()
                    && (repr.seq_number.0 as u32) == lost_seq
            }) {
                retransmitted = true;
                break;
            }
            let next = stack.poll_at(now_ms).unwrap_or(now_ms + 50);
            now_ms = next.max(now_ms + 1);
        }
        assert!(
            retransmitted,
            "half-closed connection must retransmit lost segment after duplicate ACKs"
        );
        drop(writer.await.expect("writer"));
    }

    #[tokio::test]
    async fn lost_window_update_triggers_zero_window_probe() {
        use tokio::io::AsyncWriteExt;

        let mut stack = Stack::new(Config::new(Ipv4Addr::new(100, 64, 0, 0), 10)).expect("stack");
        let (mut flow, local, remote, client_seq, mut peer_seq) =
            establish_tcp(&mut stack, 45_001, 0);

        // Send enough data so bytes remain queued after the first segment is ACKed.
        let payload = vec![0x3c; 4 * 1400];
        let writer = tokio::spawn(async move {
            flow.write_all(&payload).await.expect("write_all");
            flow
        });

        let mut first_len = 0usize;
        for step in 0..20u64 {
            tokio::task::yield_now().await;
            let mut out = Vec::new();
            stack.poll(10 + step, &mut |pkt| out.push(pkt.to_vec()));
            for repr in out.iter().filter_map(|pkt| parse_tcp(pkt)) {
                if repr.dst_port == local.port() && !repr.payload.is_empty() {
                    first_len = repr.payload.len();
                    break;
                }
            }
            if first_len > 0 {
                break;
            }
        }
        assert!(first_len > 0, "expected initial outbound data segment");
        peer_seq = peer_seq.wrapping_add(first_len as u32);

        // Local peer ACKs the first segment with window = 0, then its later
        // window-open update is lost.
        let zero_win_ack = tcp_segment_with_options(
            local,
            remote,
            smoltcp::wire::TcpControl::None,
            client_seq,
            Some(peer_seq),
            0,
            None,
            &[],
        );
        stack.ingest(&zero_win_ack, 40);
        stack.poll(40, &mut |_| {});

        // Advance time well short of the 10-minute idle timeout; the stack must
        // emit a zero-window probe so the connection recovers without stalling.
        let mut probed = false;
        let mut now_ms = 41u64;
        while now_ms <= 15_000 {
            let mut out = Vec::new();
            stack.poll(now_ms, &mut |pkt| out.push(pkt.to_vec()));
            if out.iter().filter_map(|pkt| parse_tcp(pkt)).any(|repr| {
                repr.dst_port == local.port()
                    && repr.control != smoltcp::wire::TcpControl::Rst
                    && (!repr.payload.is_empty() || repr.ack_number.is_some())
            }) {
                probed = true;
                break;
            }
            let next = stack.poll_at(now_ms).unwrap_or(now_ms + 100);
            now_ms = next.max(now_ms + 1);
        }
        assert!(
            probed,
            "stack must send zero-window probe when a window update is lost"
        );
        drop(writer.await.expect("writer"));
    }

    #[test]
    fn tcp_probe_reset_builds_valid_ipv4_and_ipv6_resets() {
        let peer_v4 = Ipv4Addr::new(100, 64, 0, 5);
        let probe_v4 = syn_packet(LOCAL_APP, peer_v4, 41_234, 8080);
        let reset_v4 = tcp_probe_reset(&probe_v4).expect("ipv4 probe reset");
        let ip4 = Ipv4Packet::new_checked(&reset_v4).expect("ipv4");
        assert_eq!(ip4.src_addr(), peer_v4);
        assert_eq!(ip4.dst_addr(), LOCAL_APP);
        assert_eq!(ip4.next_header(), IpProtocol::Tcp);
        let tcp4 = TcpPacket::new_checked(ip4.payload()).expect("tcp4");
        assert_eq!(tcp4.src_port(), 8080);
        assert_eq!(tcp4.dst_port(), 41_234);
        assert_eq!(tcp4.seq_number(), smoltcp::wire::TcpSeqNumber(0));
        assert_eq!(tcp4.ack_number(), smoltcp::wire::TcpSeqNumber(1_001));
        assert!(tcp4.rst() && tcp4.ack());
        assert_eq!(tcp4.header_len(), 20);
        assert_eq!(tcp4.window_len(), 0);
        assert!(tcp4.verify_checksum(
            &IpAddress::Ipv4(ip4.src_addr()),
            &IpAddress::Ipv4(ip4.dst_addr())
        ));

        let app_v6: Ipv6Addr = "fd00:1::9".parse().unwrap();
        let peer_v6: Ipv6Addr = "fd00:1::5".parse().unwrap();
        let probe_v6 = ipv6_syn_packet(app_v6, peer_v6, 42_345, 9090);
        let reset_v6 = tcp_probe_reset(&probe_v6).expect("ipv6 probe reset");
        let ip6 = Ipv6Packet::new_checked(&reset_v6).expect("ipv6");
        assert_eq!(ip6.src_addr(), peer_v6);
        assert_eq!(ip6.dst_addr(), app_v6);
        assert_eq!(ip6.next_header(), IpProtocol::Tcp);
        let tcp6 = TcpPacket::new_checked(ip6.payload()).expect("tcp6");
        assert_eq!(tcp6.src_port(), 9090);
        assert_eq!(tcp6.dst_port(), 42_345);
        assert_eq!(tcp6.seq_number(), smoltcp::wire::TcpSeqNumber(0));
        assert_eq!(tcp6.ack_number(), smoltcp::wire::TcpSeqNumber(2_001));
        assert!(tcp6.rst() && tcp6.ack());
        assert_eq!(tcp6.header_len(), 20);
        assert_eq!(tcp6.window_len(), 0);
        assert!(tcp6.verify_checksum(
            &IpAddress::Ipv6(ip6.src_addr()),
            &IpAddress::Ipv6(ip6.dst_addr())
        ));
    }

    #[test]
    fn tcp_probe_reset_rejects_malformed_packets() {
        assert!(tcp_probe_reset(&[]).is_none());
        assert!(tcp_probe_reset(&[0x30, 0x00, 0x00, 0x00]).is_none());
        // Truncated IPv4 and IPv6 headers.
        assert!(tcp_probe_reset(&[0x45; 10]).is_none());
        assert!(tcp_probe_reset(&[0x60; 20]).is_none());
        // Valid outer IPv4/IPv6 headers with truncated TCP payload.
        let mut short_v4 = syn_packet(LOCAL_APP, Ipv4Addr::new(100, 64, 0, 5), 40_000, 80);
        short_v4.truncate(IPV4_HEADER_LEN + 8);
        assert!(tcp_probe_reset(&short_v4).is_none());

        let app_v6: Ipv6Addr = "fd00:1::9".parse().unwrap();
        let peer_v6: Ipv6Addr = "fd00:1::5".parse().unwrap();
        let mut short_v6 = ipv6_syn_packet(app_v6, peer_v6, 40_000, 80);
        short_v6.truncate(IPV6_HEADER_LEN + 8);
        assert!(tcp_probe_reset(&short_v6).is_none());
    }

    fn limited(connections: usize, pending: usize, udp: usize) -> Stack {
        let mut config = Config::new(Ipv4Addr::new(100, 64, 0, 0), 10);
        config.max_connections = connections;
        config.max_pending_handshakes = pending;
        config.max_udp_associations = udp;
        Stack::new(config).expect("a stack")
    }

    fn polled(stack: &mut Stack, now_ms: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        stack.poll(now_ms, &mut |packet| out.push(packet.to_vec()));
        out
    }

    fn flags(packet: &[u8]) -> (bool, bool, bool, u16, u32) {
        let tcp = TcpPacket::new_checked(&packet[20..]).expect("tcp");
        (
            tcp.syn(),
            tcp.ack(),
            tcp.rst(),
            tcp.dst_port(),
            tcp.seq_number().0 as u32,
        )
    }

    fn establish(stack: &mut Stack, port: u16, now_ms: u64) -> TcpFlow {
        stack.ingest(&syn_packet(LOCAL_APP, PEER, port, 80), now_ms);
        let out = polled(stack, now_ms);
        let (.., seq) = out
            .iter()
            .map(|packet| flags(packet))
            .find(|(syn, ack, _, dst, _)| *syn && *ack && *dst == port)
            .expect("a SYN-ACK");
        let ack = tcp_segment(
            SocketAddr::from((LOCAL_APP, port)),
            SocketAddr::from((PEER, 80)),
            smoltcp::wire::TcpControl::None,
            1_001,
            Some(seq.wrapping_add(1)),
            &[],
        );
        stack.ingest(&ack, now_ms);
        polled(stack, now_ms);
        stack.take_tcp_flow().expect("a flow")
    }

    fn resets(out: &[Vec<u8>]) -> Vec<u16> {
        out.iter()
            .map(|packet| flags(packet))
            .filter(|(_, _, rst, ..)| *rst)
            .map(|(.., port, _)| port)
            .collect()
    }

    #[tokio::test]
    async fn a_full_connection_table_refuses_and_then_drops_the_idle_one() {
        let mut stack = limited(2, 2, 1);
        let _a = establish(&mut stack, 40_000, 0);
        let _b = establish(&mut stack, 40_001, 1_000);

        stack.ingest(&syn_packet(LOCAL_APP, PEER, 40_002, 80), 2_000);
        assert_eq!(resets(&polled(&mut stack, 2_000)), [40_002]);

        let later = TCP_EVICT_IDLE_MS + 500;
        stack.ingest(&syn_packet(LOCAL_APP, PEER, 40_002, 80), later);
        let out = polled(&mut stack, later);
        assert_eq!(resets(&out), [40_000], "the longest idle one goes");
        assert!(out
            .iter()
            .map(|packet| flags(packet))
            .any(|(syn, ack, _, port, _)| syn && ack && port == 40_002));
    }

    #[test]
    fn a_syn_over_the_pending_limit_is_reset_not_ignored() {
        let mut stack = limited(8, 1, 1);
        stack.ingest(&syn_packet(LOCAL_APP, PEER, 40_000, 80), 0);
        stack.ingest(&syn_packet(LOCAL_APP, PEER, 40_001, 80), 0);
        assert_eq!(resets(&polled(&mut stack, 0)), [40_001]);

        let mut deferred = limited(8, 1, 1);
        deferred.set_defer_tcp(true);
        deferred.ingest(&syn_packet(LOCAL_APP, PEER, 40_000, 80), 0);
        deferred.ingest(&syn_packet(LOCAL_APP, PEER, 40_001, 80), 0);
        assert_eq!(resets(&polled(&mut deferred, 0)), [40_001]);
    }

    #[test]
    fn a_tuple_used_again_waits_for_its_dial_again() {
        let mut stack = limited(8, 8, 1);
        stack.set_defer_tcp(true);
        let syn = syn_packet(LOCAL_APP, PEER, 40_000, 80);
        stack.ingest(&syn, 0);
        let (app, remote, _) = stack.take_tcp_connect_event().expect("a dial");
        stack.admit_tcp(app, remote, 0);
        polled(&mut stack, 0);
        // A retransmit while the handshake runs is not a second dial.
        stack.ingest(&syn, 1);
        assert!(stack.take_tcp_connect_event().is_none());
        // The handshake is given up; the same ports then ask again.
        polled(&mut stack, 40_000);
        stack.ingest(&syn, 40_001);
        assert!(stack.take_tcp_connect_event().is_some());
    }

    #[tokio::test]
    async fn a_full_udp_table_drops_the_flow_idle_longest() {
        let mut stack = limited(8, 8, 2);
        let datagram = |port| udp_packet(LOCAL_APP, PEER, port, b"x");
        stack.ingest(&datagram(5_000), 0);
        stack.ingest(&datagram(5_001), 10);
        let mut first = stack.take_udp_flow().expect("first");
        let mut second = stack.take_udp_flow().expect("second");
        polled(&mut stack, 10);
        stack.ingest(&datagram(5_000), 20);
        stack.ingest(&datagram(5_002), 30);
        polled(&mut stack, 30);
        assert!(stack.take_udp_flow().is_some(), "the new flow is served");
        assert_eq!(second.recv().await, Some(b"x".to_vec()));
        assert_eq!(second.recv().await, None, "the idle one is gone");
        assert_eq!(first.recv().await, Some(b"x".to_vec()));
        assert_eq!(
            first.recv().await,
            Some(b"x".to_vec()),
            "the used one stays"
        );
    }

    #[tokio::test]
    async fn a_dial_nobody_takes_is_offered_again() {
        use tokio::sync::mpsc::unbounded_channel;
        struct Device(tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>);
        impl tokio::io::AsyncRead for Device {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                self.0.poll_recv(cx).map(|packet| {
                    if let Some(packet) = packet {
                        buf.put_slice(&packet);
                    }
                    Ok(())
                })
            }
        }
        impl tokio::io::AsyncWrite for Device {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        impl crate::IpPacketIo for Device {}

        let (device, inbound) = unbounded_channel();
        let (events, mut queue) = mpsc::channel(1);
        let mut stack = limited(8, 8, 1);
        stack.set_defer_tcp(true);
        tokio::spawn(run(stack, Device(inbound), events));
        let port = |event: Option<Event>| match event {
            Some(Event::TcpConnect { app, .. }) => app.port(),
            other => panic!("{other:?}"),
        };
        let syn = |port| syn_packet(LOCAL_APP, PEER, port, 80);
        device.send(syn(40_000)).expect("device");
        device.send(syn(40_001)).expect("device");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(port(queue.recv().await), 40_000);
        device.send(syn(40_001)).expect("device");
        assert_eq!(
            port(queue.recv().await),
            40_001,
            "the retransmit is offered"
        );
    }
}
