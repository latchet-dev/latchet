//! IP packets in, IP packets out.
//!
//! This crate terminates TCP and UDP connections locally and maps them onto
//! ordinary async byte streams and datagrams. It also answers ICMP echo
//! requests. It knows nothing about TUN devices, file descriptors or the
//! operating system: packets arrive and leave through `IpPacketIo`, which is
//! what lets the same logic run in a daemon, a mobile system extension or a
//! test harness.
//!
//! The stack is driven by the caller. Feed it inbound packets with
//! `Stack::ingest`, call `Stack::poll` to make progress and collect outbound
//! packets, and use `Stack::poll_at` to know when to call back. The `run`
//! adapter wraps that loop around an `IpPacketIo` implementation and reports
//! new flows through a channel.
//!
//! Every new flow is handed out once: a `TcpFlow` is an async byte stream, and
//! a `UdpFlow` carries datagrams to and from one local application endpoint.
//! The daemon maps each flow onto one network stream or UDP association. Flows
//! are bounded by `Config` and expire in the stack; a daemon that cannot serve
//! a flow aborts it instead of leaving the local application waiting.
//!
//! This layer only sees packets the local kernel routes into the overlay, so
//! everything it terminates is an outbound connection of a local application.
//! A kernel that also forwards for other machines needs [HostSources] for that.
//! Traffic arriving from peers is handled by the daemon and written back into
//! the kernel side of the tunnel, never into this stack.
#![forbid(unsafe_code)]

pub mod block;
pub mod dns;
pub mod exit_names;
pub mod facts;
mod flow;
pub mod joined;
pub mod mapping;
pub mod names;
pub mod networks;
pub mod ownership;
mod packet;
pub mod pinned;
mod probe;
pub mod resets;
pub mod rewrite;
mod source;
pub mod stack;

pub use block::{choose, Blocked, HostAddress, HostFacts, HostRoute, LocalBlock};
pub use dns::{DnsError, Query, Records, Responder};
pub use flow::{TcpFlow, UdpClosed, UdpFlow};
pub use mapping::{
    ipv4_route_targets, is_host_mapping_v6, relay_representative_ipv6, route_for_hostname,
    MappingTable, FLOW_IDENTITY_CIDR, FLOW_IDENTITY_IPV6_NET, FLOW_IDENTITY_IPV6_PREFIX,
    HOST_MAPPING_CIDR, HOST_MAPPING_IPV6_NET, HOST_MAPPING_IPV6_PREFIX, LOCAL_DEVICE_IPV6,
    LOCAL_RESERVED_IPV6_NET, LOCAL_RESERVED_IPV6_PREFIX, LOCAL_RESERVED_IPV6_PREFIX_BYTES,
    MAPPED_RANGES_CIDR, RELAY_ROUTE_IPV6_NET, RELAY_ROUTE_IPV6_PREFIX,
};
pub use ownership::Ownership;
pub use packet::IpPacketIo;
pub use pinned::PinnedNames;
pub use probe::{
    classify_peer_probe, classify_routed_probe, PeerProbeDecision, ProbeSlots, RoutedProbeDecision,
    EXIT_PING_TIMEOUT, PROBE_PER_SLOT_LIMIT, PROBE_TOTAL_LIMIT, ROUTED_PROBE_TIMEOUT,
};
pub use resets::Resets;
pub use rewrite::{
    PeerFuture, PeerRoute, RewriteConfig, RewriteConfigError, RewriteHost, RewriteTarget,
    RewriteTerminator, RoutedIcmpPath, RoutedProbeReply, UdpAssociation, MAX_TRACEROUTE_TTL,
};
pub use source::HostSources;
pub use stack::{lock_responder, run, run_controlled, Event, Stack, StackUpdate};

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// Whether a stream to a node ended because the connection or the permission is
/// gone, for example because its network was left.
///
/// The application then needs a reset. One that saw only an end of file could go
/// on sending, and in clear once the route is gone too.
pub fn is_lost(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::ConnectionAborted | ErrorKind::NotConnected
    )
}

/// How long a UDP flow to `port` is kept without datagrams. A name lookup is
/// over with its answer, and every one comes from a new port: kept as long as
/// other flows they push live ones out of the table.
pub(crate) fn udp_idle_ms(port: u16, otherwise: u64) -> u64 {
    if port == dns::PORT {
        otherwise.min(15_000)
    } else {
        otherwise
    }
}

/// Milliseconds since this process loaded the library.
///
/// Every part of one node's packet path has to share a clock: the resolver, the
/// mapping tables and the flow tasks compare expiry time against each other, so
/// they read the same monotonic counter instead of each keeping a start
/// instant.
pub fn now_ms() -> u64 {
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    START.elapsed().as_millis() as u64
}

/// Buffer sizes and hard limits for one stack instance.
///
/// The per-connection values decide the memory a connection costs: two smoltcp
/// socket buffers plus one application buffer. See `Config::per_connection_bytes`
/// for the resulting bound.
#[derive(Debug, Clone)]
pub struct Config {
    /// Largest IPv4 packet the stack accepts; also the smoltcp MTU.
    pub mtu: usize,
    /// TCP receive buffer per connection.
    ///
    /// Capped at 65535 bytes to keep the advertised receive window within an
    /// unscaled 16-bit TCP window (window scaling off).
    pub tcp_rx_bytes: usize,
    /// TCP transmit buffer per connection.
    pub tcp_tx_bytes: usize,
    /// Buffer between the stack and one application-side TCP stream.
    pub app_buffer_bytes: usize,
    /// UDP receive buffer per remote endpoint.
    pub udp_rx_bytes: usize,
    /// UDP transmit buffer per remote endpoint.
    pub udp_tx_bytes: usize,
    /// Maximum number of simultaneous TCP connections.
    pub max_connections: usize,
    /// Maximum number of half-open TCP handshakes waiting for completion.
    pub max_pending_handshakes: usize,
    /// Maximum number of UDP flows tracked at once.
    ///
    /// One flow is one local application endpoint talking to one overlay
    /// endpoint, which is also one network UDP association. Several flows can
    /// share one socket when they talk to the same overlay endpoint.
    pub max_udp_associations: usize,
    /// Maximum number of inbound packets buffered between two polls.
    pub max_queued_packets: usize,
    /// Most bytes of datagrams that wait for their flows' streams, all flows
    /// together.
    pub udp_queue_bytes: usize,
    /// Chunks a flow channel between the stack and one stream can hold.
    pub flow_channel_len: usize,
    /// How long a half-open TCP handshake may stay pending, in milliseconds.
    pub handshake_timeout_ms: u64,
    /// How long an idle UDP association is kept, in milliseconds.
    pub udp_idle_timeout_ms: u64,
    /// How long an idle TCP connection is kept, in milliseconds.
    pub tcp_idle_timeout_ms: u64,
    /// Address that answers DNS queries, or none for a stack that answers no
    /// names.
    ///
    /// The host routes this address into the virtual interface and sends queries
    /// for the network suffix there. It is never an address a node is assigned.
    pub dns: Option<Ipv4Addr>,
    /// Largest number of host names the answerer maps onto routed addresses.
    pub max_host_mappings: usize,
    /// How long one mapped host name lives, in milliseconds.
    pub host_mapping_ttl_ms: u64,
    pub(crate) overlay: Ipv4Addr,
    pub(crate) prefix_len: u8,
    pub(crate) block: Option<block::LocalBlock>,
    /// Optional IPv6 overlay subnet (network address and prefix length) for
    /// dual-stack TUN termination.
    pub overlay_v6: Option<(Ipv6Addr, u8)>,
}

impl Config {
    /// Creates a config for one overlay subnet with default limits.
    ///
    /// The all-zero address of the subnet never appears as an endpoint, so the
    /// stack can use it as the address of its own smoltcp interface without
    /// clashing with a local application address.
    pub fn new(overlay: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            mtu: 1500,
            tcp_rx_bytes: 16 * 1024,
            tcp_tx_bytes: 16 * 1024,
            app_buffer_bytes: 16 * 1024,
            udp_rx_bytes: 4 * 1024,
            udp_tx_bytes: 4 * 1024,
            max_connections: 1024,
            // A browser restoring its tabs opens hundreds at once, and each
            // waits here until its dial is answered.
            max_pending_handshakes: 512,
            // HTTP/3, calls, games and DNS make several hundred within the
            // idle time.
            max_udp_associations: 1024,
            max_queued_packets: 64,
            // Some thousand full datagrams: bursts of many flows at once.
            udp_queue_bytes: 8 * 1024 * 1024,
            flow_channel_len: 4,
            handshake_timeout_ms: 30_000,
            udp_idle_timeout_ms: 120_000,
            tcp_idle_timeout_ms: 600_000,
            dns: None,
            max_host_mappings: mapping::DEFAULT_MAPPING_CAPACITY,
            host_mapping_ttl_ms: mapping::DEFAULT_MAPPING_TTL_MS,
            overlay,
            prefix_len,
            block: None,
            overlay_v6: None,
        }
    }

    /// Creates a config for TUN mode on a local block with default limits.
    ///
    /// The stack covers the whole block, answers DNS on the block's DNS address
    /// and maps names into the block's dynamic range; only the pinned addresses
    /// and the adapter's own address count as nodes.
    pub fn for_block(block: block::LocalBlock) -> Self {
        let mut config = Self::new(block.network(), 16);
        config.block = Some(block);
        config.dns = Some(block.dns());
        config
    }

    /// The local block this stack serves, when it was built for one.
    pub fn block(&self) -> Option<block::LocalBlock> {
        self.block
    }

    /// Configures an IPv6 overlay subnet alongside the IPv4 one.
    pub fn with_overlay_v6(mut self, network: Ipv6Addr, prefix_len: u8) -> Self {
        self.overlay_v6 = Some((network, prefix_len));
        self
    }

    /// Overlay subnet this stack terminates traffic for.
    pub fn overlay(&self) -> Ipv4Addr {
        self.overlay
    }

    /// Prefix length of the overlay subnet.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Upper bound of the heap one connection can hold, in bytes.
    ///
    /// This counts the smoltcp socket buffers and the application stream
    /// buffer. Channel chunks and per-connection bookkeeping come on top and
    /// are small compared with these buffers.
    pub fn per_connection_bytes(&self) -> usize {
        self.tcp_rx_bytes + self.tcp_tx_bytes + self.app_buffer_bytes
    }

    /// Largest IPv4 packet the stack accepts, in bytes.
    pub fn max_packet_bytes(&self) -> usize {
        self.mtu
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.prefix_len > 32 {
            return Err(ConfigError::PrefixLen);
        }
        if self.overlay.is_unspecified() || self.overlay.is_broadcast() {
            return Err(ConfigError::Overlay);
        }
        if !(576..=9216).contains(&self.mtu) {
            return Err(ConfigError::Mtu);
        }
        if let Some((addr6, prefix6)) = self.overlay_v6 {
            if prefix6 > 128 {
                return Err(ConfigError::PrefixLen);
            }
            if addr6.is_unspecified() || addr6.is_multicast() {
                return Err(ConfigError::Overlay);
            }
            // RFC 8200 requires every IPv6 link to support at least a 1280-byte MTU.
            if self.mtu < 1280 {
                return Err(ConfigError::Mtu);
            }
        }
        // 65535 keeps TCP window scaling off; see the field docs.
        if !(1280..=65535).contains(&self.tcp_rx_bytes) {
            return Err(ConfigError::TcpRxBytes);
        }
        if !(1280..=1024 * 1024).contains(&self.tcp_tx_bytes) {
            return Err(ConfigError::TcpTxBytes);
        }
        if !(1024..=1024 * 1024).contains(&self.app_buffer_bytes) {
            return Err(ConfigError::AppBufferBytes);
        }
        if !(512..=65535).contains(&self.udp_rx_bytes) {
            return Err(ConfigError::UdpRxBytes);
        }
        if !(512..=65535).contains(&self.udp_tx_bytes) {
            return Err(ConfigError::UdpTxBytes);
        }
        if self.max_connections == 0 || self.max_connections > 16_384 {
            return Err(ConfigError::MaxConnections);
        }
        if self.max_pending_handshakes > self.max_connections {
            return Err(ConfigError::MaxPendingHandshakes);
        }
        if self.max_udp_associations == 0 || self.max_udp_associations > 4096 {
            return Err(ConfigError::MaxUdpAssociations);
        }
        if self.max_queued_packets == 0 || self.max_queued_packets > 1024 {
            return Err(ConfigError::MaxQueuedPackets);
        }
        if self.flow_channel_len == 0 || self.flow_channel_len > 64 {
            return Err(ConfigError::FlowChannelLen);
        }
        if self.handshake_timeout_ms == 0
            || self.udp_idle_timeout_ms == 0
            || self.tcp_idle_timeout_ms == 0
        {
            return Err(ConfigError::Timeouts);
        }
        if let Some(dns) = self.dns {
            // The answerer is addressed by the host, so the address has to be
            // one this stack can own: never the all-zero or a group address.
            let [first, second, third, fourth] = dns.octets();
            if (first == 0 && second == 0 && third == 0 && fourth == 0)
                || (224..=239).contains(&first)
                || (first, second, third, fourth) == (255, 255, 255, 255)
            {
                return Err(ConfigError::DnsAddress);
            }
        }
        if self.max_host_mappings == 0 || self.max_host_mappings > mapping::MAX_MAPPING_CAPACITY {
            return Err(ConfigError::MaxHostMappings);
        }
        if self.host_mapping_ttl_ms < 1_000 {
            return Err(ConfigError::HostMappingTtl);
        }
        Ok(())
    }
}

/// A rejected `Config` value.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("overlay prefix length must be 32 or shorter")]
    PrefixLen,
    #[error("overlay address must not be the unspecified or broadcast address")]
    Overlay,
    #[error("mtu must be between 576 and 9216")]
    Mtu,
    #[error("TCP receive buffer must be between 1280 and 65535 bytes")]
    TcpRxBytes,
    #[error("TCP transmit buffer must be between 1280 and 1048576 bytes")]
    TcpTxBytes,
    #[error("application buffer must be between 1024 and 1048576 bytes")]
    AppBufferBytes,
    #[error("UDP receive buffer must be between 512 and 65535 bytes")]
    UdpRxBytes,
    #[error("UDP transmit buffer must be between 512 and 65535 bytes")]
    UdpTxBytes,
    #[error("max_connections must be between 1 and 16384")]
    MaxConnections,
    #[error("max_pending_handshakes must not exceed max_connections")]
    MaxPendingHandshakes,
    #[error("max_udp_associations must be between 1 and 4096")]
    MaxUdpAssociations,
    #[error("max_queued_packets must be between 1 and 1024")]
    MaxQueuedPackets,
    #[error("flow_channel_len must be between 1 and 64")]
    FlowChannelLen,
    #[error("timeouts must be greater than zero")]
    Timeouts,
    #[error("the DNS address must not be the unspecified, multicast or broadcast address")]
    DnsAddress,
    #[error("max_host_mappings must be between 1 and 4096")]
    MaxHostMappings,
    #[error("host_mapping_ttl_ms must be at least 1000")]
    HostMappingTtl,
    #[error("the routing table could not hold the overlay route")]
    Routes,
}
