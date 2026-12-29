//! The values the SDK hands to an application.
//!
//! These are the SDK's own types. They are built from what the node runtime
//! and the protocol report, but they are not the wire structures: a field can
//! be added to one of them, or a variant to one of the enums, without changing
//! the protocol and without breaking a program that was compiled against an
//! older SDK. That is why every one of them is `#[non_exhaustive]`.

use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};

use latchet_core::gateway as core_gateway;
use latchet_core::node as core_node;
use latchet_core::session as core_session;
use latchet_proto::control as proto_control;
use latchet_proto::errors::ErrorObject;
use latchet_proto::identity as proto_identity;
use latchet_proto::netmap as proto_netmap;
use latchet_proto::policy::Proto;
use latchet_proto::routes::RouteOut;

pub use latchet_proto::errors::ErrorCode;

/// A failure reported by the node or the network.
///
/// `code` is the stable value to branch on, `message` says what happened and
/// `hint` says what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Error {
    /// The stable error code.
    pub code: ErrorCode,
    /// One sentence about what happened.
    pub message: String,
    /// One sentence about what to do next.
    pub hint: String,
}

impl Error {
    /// Builds an error with the code's default hint.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::from_core(ErrorObject::new(code, message))
    }

    /// Builds an error with the code's default message and hint.
    pub fn from_code(code: ErrorCode) -> Self {
        Self::from_core(ErrorObject::from_code(code))
    }

    /// Replaces the hint.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

// The conversions from the runtime's types are crate private on purpose: a
// public `From` would make the runtime crates part of this crate's interface.
impl Error {
    pub(crate) fn from_core(error: ErrorObject) -> Self {
        let mut hint = error.hint;
        // The default hints are written for the command line tool, which can
        // sign in and request access. A program using the library cannot.
        if hint == error.code.hint() {
            if let Some(own) = sdk_hint(error.code) {
                hint = own.to_owned();
            }
        }
        Self {
            code: error.code,
            message: error.message,
            hint,
        }
    }

    pub(crate) fn from_session(error: core_session::SessionError) -> Self {
        Self::from_core(ErrorObject::from(error))
    }
}

fn sdk_hint(code: ErrorCode) -> Option<&'static str> {
    match code {
        ErrorCode::JoinSecretRequired => Some(
            "Pass a join key (or set LATCHET_JOIN), or use the state directory this node joined with before.",
        ),
        ErrorCode::JoinSecretExhausted => Some(
            "If this node joined before, use the state directory it joined with; otherwise ask an administrator for a new join key.",
        ),
        ErrorCode::PolicyDenied => {
            Some("Ask an administrator to allow this access in the network policy.")
        }
        _ => None,
    }
}

/// The public key of a node, which is also its identity in the network.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// Builds a NodeId from its 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes of the key.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Reads the 64 character hexadecimal form.
    pub fn from_hex(text: &str) -> Result<Self, Error> {
        proto_identity::NodeId::from_hex(text)
            .map(Self::from_core)
            .map_err(|_| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "The text is not a node id: it must be 64 hexadecimal characters.",
                )
            })
    }

    /// The 64 character hexadecimal form.
    pub fn to_hex(&self) -> String {
        self.proto().to_hex()
    }

    /// A short prefix for logs and messages; not unique.
    pub fn short(&self) -> String {
        self.proto().short()
    }

    pub(crate) fn proto(self) -> proto_identity::NodeId {
        proto_identity::NodeId::from_bytes(self.0)
    }
}

impl NodeId {
    pub(crate) fn from_core(id: proto_identity::NodeId) -> Self {
        Self(*id.as_bytes())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.short())
    }
}

impl std::str::FromStr for NodeId {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_hex(text)
    }
}

/// What a dial accepts as a destination.
///
/// Build one from a string (`"db"`, `"db.<suffix>"` or a 64 character node id)
/// or from a [NodeId]. Every call that takes a target accepts those values
/// directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target(pub(crate) core_node::Target);

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl From<&str> for Target {
    fn from(text: &str) -> Self {
        Self(text.into())
    }
}

impl From<String> for Target {
    fn from(text: String) -> Self {
        Self(text.into())
    }
}

impl From<&String> for Target {
    fn from(text: &String) -> Self {
        Self(text.as_str().into())
    }
}

impl From<NodeId> for Target {
    fn from(id: NodeId) -> Self {
        Self(id.proto().into())
    }
}

/// The network a node joined.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkInfo {
    /// The network id.
    pub id: String,
    /// The domain suffix of names in this network.
    pub suffix: String,
    /// What people call the network, which can differ from its suffix. `None`
    /// when the control plane keeps no such name.
    pub name: Option<String>,
}

impl NetworkInfo {
    pub(crate) fn from_core(network: proto_netmap::Network, name: Option<String>) -> Self {
        Self {
            id: network.id.to_string(),
            suffix: network.suffix,
            name,
        }
    }
}

/// The identity of another node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerInfo {
    /// The peer's NodeId.
    pub key: NodeId,
    /// The peer's name in the network.
    pub name: String,
    /// The tags the network gave the peer.
    pub tags: Vec<String>,
    /// The peer's network address.
    pub ip6: Ipv6Addr,
    /// True when the peer is a node of another network that this node is
    /// shared with. Check this instead of the name.
    pub shared: bool,
}

impl PeerInfo {
    pub(crate) fn from_core(peer: core_session::PeerInfo) -> Self {
        Self {
            key: NodeId::from_core(peer.key),
            name: peer.name.as_str().to_owned(),
            tags: peer
                .tags
                .iter()
                .map(|tag| tag.as_str().to_owned())
                .collect(),
            ip6: peer.ip6,
            shared: peer.shared,
        }
    }
}

/// The state of the node's connection to the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionState {
    /// The node is establishing the connection.
    Connecting,
    /// The network accepted the registration.
    Registered,
    /// The connection was lost and is retried after a delay.
    #[non_exhaustive]
    Reconnecting {
        /// Consecutive failed attempts so far.
        attempt: u32,
        /// Delay before the next attempt, in milliseconds.
        delay_ms: u64,
        /// The error code that ended the previous attempt, when one was reported.
        code: Option<ErrorCode>,
    },
    /// The node intentionally paused its connections in silent power mode.
    Paused,
    /// A permanent failure; the node cannot register and does not retry.
    Failed(Error),
    /// The node was shut down.
    Stopped,
}

impl ConnectionState {
    /// True when the node holds a registered control connection.
    pub fn is_registered(&self) -> bool {
        matches!(self, ConnectionState::Registered)
    }

    /// The state as one stable word: `connecting`, `registered`,
    /// `reconnecting`, `paused`, `failed` or `stopped`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Registered => "registered",
            Self::Reconnecting { .. } => "reconnecting",
            Self::Paused => "paused",
            Self::Failed(_) => "failed",
            Self::Stopped => "stopped",
        }
    }
}

impl ConnectionState {
    pub(crate) fn from_core(state: core_node::ConnectionState) -> Self {
        match state {
            core_node::ConnectionState::Connecting => Self::Connecting,
            core_node::ConnectionState::Registered => Self::Registered,
            core_node::ConnectionState::Reconnecting {
                attempt,
                delay_ms,
                code,
            } => Self::Reconnecting {
                attempt,
                delay_ms,
                code,
            },
            core_node::ConnectionState::Paused => Self::Paused,
            core_node::ConnectionState::Failed(error) => Self::Failed(Error::from_core(error)),
            core_node::ConnectionState::Stopped => Self::Stopped,
        }
    }
}

/// How traffic reaches a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PathKind {
    /// A direct UDP path between the two nodes.
    Direct,
    /// Through the named relay, over UDP.
    Relay(String),
    /// Through the named relay, over TCP.
    RelayTcp(String),
    /// Directly through the named peer relay (`pr-<16 hex>`), over UDP.
    PeerRelay(String),
    /// Through the named peer relay chained over a platform relay.
    PeerRelayChained(String),
}

impl fmt::Display for PathKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathKind::Direct => f.write_str("direct"),
            PathKind::Relay(id) => write!(f, "relay:{id}"),
            PathKind::RelayTcp(id) => write!(f, "relay-tcp:{id}"),
            PathKind::PeerRelay(id) => write!(f, "peer-relay:{id}"),
            PathKind::PeerRelayChained(id) => write!(f, "peer-relay-chained:{id}"),
        }
    }
}

impl PathKind {
    pub(crate) fn from_core(kind: proto_netmap::PathKind) -> Self {
        match kind {
            proto_netmap::PathKind::Direct => Self::Direct,
            proto_netmap::PathKind::Relay(id) => Self::Relay(id.to_string()),
            proto_netmap::PathKind::RelayTcp(id) => Self::RelayTcp(id.to_string()),
            proto_netmap::PathKind::PeerRelay(id) => Self::PeerRelay(id.to_string()),
            proto_netmap::PathKind::PeerRelayChained(id) => Self::PeerRelayChained(id.to_string()),
        }
    }
}

/// Why traffic to a peer is using a relay instead of a direct UDP path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FallbackReason {
    /// Outbound UDP is blocked or forced onto TCP (relay is on TCP fallback
    /// or an outbound proxy forces TCP).
    UdpBlocked,
    /// The direct path stalled on QUIC traffic and is in blackhole cooldown.
    DirectBlackhole,
    /// The local host refused outbound direct UDP packets.
    DirectSendError,
    /// Direct UDP hole-punching timed out without verifying a candidate.
    HolePunchTimeout,
    /// The peer has no direct candidate addresses to probe.
    NoDirectCandidates,
    /// Direct path probing is still in its initial phase.
    InitialProbing,
}

impl FallbackReason {
    /// Stable snake_case identifier for logs, JSON, and FFI output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UdpBlocked => "udp_blocked",
            Self::DirectBlackhole => "direct_blackhole",
            Self::DirectSendError => "direct_send_error",
            Self::HolePunchTimeout => "hole_punch_timeout",
            Self::NoDirectCandidates => "no_direct_candidates",
            Self::InitialProbing => "initial_probing",
        }
    }

    pub(crate) fn from_core(reason: proto_netmap::FallbackReason) -> Self {
        match reason {
            proto_netmap::FallbackReason::UdpBlocked => Self::UdpBlocked,
            proto_netmap::FallbackReason::DirectBlackhole => Self::DirectBlackhole,
            proto_netmap::FallbackReason::DirectSendError => Self::DirectSendError,
            proto_netmap::FallbackReason::HolePunchTimeout => Self::HolePunchTimeout,
            proto_netmap::FallbackReason::NoDirectCandidates => Self::NoDirectCandidates,
            proto_netmap::FallbackReason::InitialProbing => Self::InitialProbing,
            _ => Self::InitialProbing,
        }
    }
}

impl fmt::Display for FallbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The selected path to a peer and its round trip time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathInfo {
    /// The selected path.
    pub kind: PathKind,
    /// Smoothed round trip time in milliseconds, when measured.
    pub rtt_ms: Option<u32>,
    /// Why traffic is using a relay instead of a direct UDP path; `None` when
    /// `kind` is [`PathKind::Direct`].
    pub fallback_reason: Option<FallbackReason>,
}

/// A port a peer published to the network.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerService {
    /// Transport protocol (`tcp` or `udp`).
    pub proto: Protocol,
    /// Published port number, 1..65535.
    pub port: u16,
    /// Whether the peer's local health probe currently reaches the service,
    /// when reported.
    pub available: Option<bool>,
}

impl PeerService {
    pub(crate) fn from_core(service: proto_netmap::Service) -> Self {
        Self {
            proto: match service.proto {
                Proto::Tcp => Protocol::Tcp,
                Proto::Udp => Protocol::Udp,
            },
            port: service.port,
            available: service.available,
        }
    }
}

/// What the node knows about one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerStatus {
    /// Identity and attributes of the peer.
    pub peer: PeerInfo,
    /// Whether the peer holds a control connection.
    pub online: bool,
    /// Whether the peer intentionally paused its connections in silent power mode.
    pub paused: bool,
    /// The selected path, when one is established.
    pub path: Option<PathInfo>,
    /// Key exchange group of the live session with the peer, such as
    /// `X25519MLKEM768`, when there is a session.
    pub kx: Option<String>,
    /// Ports the peer published to the network, in netmap order.
    ///
    /// The list can include ports the policy does not let this node reach, and
    /// leaves out the ports opened with `latchet expose add all`.
    pub services: Vec<PeerService>,
}

impl PeerStatus {
    pub(crate) fn from_core(status: core_node::PeerStatus) -> Self {
        Self {
            peer: PeerInfo::from_core(status.peer),
            online: status.online,
            paused: status.paused,
            path: status.path.map(|path| PathInfo {
                kind: PathKind::from_core(path.kind),
                rtt_ms: path.rtt_ms,
                fallback_reason: path.fallback_reason.map(FallbackReason::from_core),
            }),
            kx: status.kx,
            services: status
                .services
                .into_iter()
                .map(PeerService::from_core)
                .collect(),
        }
    }
}

/// A snapshot of the node.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Status {
    /// State of the control connection.
    pub state: ConnectionState,
    /// This node's NodeId.
    pub node_id: NodeId,
    /// The name the network assigned, once registered.
    pub name: Option<String>,
    /// The name this node asked for, when the network uses another one: the
    /// name was taken, or this node had already joined under another name.
    /// Peers reach this node under [Status::name].
    pub renamed_from: Option<String>,
    /// This node's network address, once registered.
    pub ip6: Option<Ipv6Addr>,
    /// The network this node joined, once registered.
    pub network: Option<NetworkInfo>,
    /// Version of the network map in force, zero before the first map.
    pub map_version: u64,
    /// Key exchange group of the current control connection, such as
    /// `X25519MLKEM768`.
    pub control_kx: Option<String>,
    /// Visible peers, in network map order.
    pub peers: Vec<PeerStatus>,
}

impl Status {
    pub(crate) fn from_core(status: core_node::Status) -> Self {
        Self {
            state: ConnectionState::from_core(status.state),
            node_id: NodeId::from_core(status.node_id),
            name: status.name.map(|name| name.as_str().to_owned()),
            renamed_from: status.renamed_from.map(|name| name.as_str().to_owned()),
            ip6: status.ip6,
            network: status
                .network
                .map(|network| NetworkInfo::from_core(network, status.network_name)),
            map_version: status.map_version,
            control_kx: status.control_kx,
            peers: status
                .peers
                .into_iter()
                .map(PeerStatus::from_core)
                .collect(),
        }
    }
}

/// UDP drop counters since the node started.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeStats {
    /// Datagrams dropped because reassembly timed out.
    pub udp_reassembly_timeout: u64,
    /// Datagrams dropped because of a reassembly resource limit.
    pub udp_reassembly_limit: u64,
    /// Drops due to invalid UDP fragments.
    pub udp_invalid_fragment: u64,
    /// UDP datagrams the node could not send.
    pub udp_send_dropped: u64,
    /// Incoming UDP datagrams the node could not deliver.
    pub udp_receive_dropped: u64,
}

impl NodeStats {
    pub(crate) fn from_core(stats: core_node::NodeStats) -> Self {
        Self {
            udp_reassembly_timeout: stats.udp_reassembly_timeout,
            udp_reassembly_limit: stats.udp_reassembly_limit,
            udp_invalid_fragment: stats.udp_invalid_fragment,
            udp_send_dropped: stats.udp_send_dropped,
            udp_receive_dropped: stats.udp_receive_dropped,
        }
    }
}

/// Why a UDP datagram was dropped on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UdpDropReason {
    /// The rest of the datagram did not arrive in time.
    ReassemblyTimeout,
    /// Reassembling the datagram would exceed a resource limit.
    ReassemblyLimit,
    /// A fragment failed validation.
    InvalidFragment,
    /// The node could not send the datagram.
    SendDropped,
    /// The node could not deliver an incoming datagram.
    ReceiveDropped,
}

impl UdpDropReason {
    /// The name of the counter for this reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReassemblyTimeout => "udp_reassembly_timeout",
            Self::ReassemblyLimit => "udp_reassembly_limit",
            Self::InvalidFragment => "udp_invalid_fragment",
            Self::SendDropped => "udp_send_dropped",
            Self::ReceiveDropped => "udp_receive_dropped",
        }
    }
}

impl UdpDropReason {
    pub(crate) fn from_core(reason: core_node::UdpDropReason) -> Self {
        match reason {
            core_node::UdpDropReason::ReassemblyTimeout => Self::ReassemblyTimeout,
            core_node::UdpDropReason::ReassemblyLimit => Self::ReassemblyLimit,
            core_node::UdpDropReason::InvalidFragment => Self::InvalidFragment,
            core_node::UdpDropReason::SendDropped => Self::SendDropped,
            core_node::UdpDropReason::ReceiveDropped => Self::ReceiveDropped,
        }
    }
}

/// A transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Protocol {
    /// TCP streams.
    Tcp,
    /// UDP datagrams.
    Udp,
}

impl Protocol {
    /// The lower case name, `tcp` or `udp`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Whether the application embedding a node is in front of the user.
///
/// Mobile hosts set this from their lifecycle callbacks with
/// [`Node::set_power_mode`](crate::Node::set_power_mode). A node that is never
/// told keeps the desktop and server behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PowerMode {
    /// The application is in the foreground.
    Foreground,
    /// The application is in the background.
    Background,
    /// The application is suspended cleanly with all timers and network traffic stopped.
    Silent,
}

impl PowerMode {
    /// The lower case name, `foreground`, `background` or `silent`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Foreground => "foreground",
            Self::Background => "background",
            Self::Silent => "silent",
        }
    }

    pub(crate) fn to_core(self) -> latchet_core::path::PowerMode {
        match self {
            Self::Foreground => latchet_core::path::PowerMode::Foreground,
            Self::Background => latchet_core::path::PowerMode::Background,
            Self::Silent => latchet_core::path::PowerMode::Silent,
        }
    }
}

/// The outcome of a connection attempt this node observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EventResult {
    /// The access was allowed and the connection was established.
    Allowed,
    /// The policy denied the access.
    Denied,
    /// The destination did not publish the port.
    NotPublished,
}

impl EventResult {
    /// The stable text form: `allowed`, `denied` or `not_published`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::NotPublished => "not_published",
        }
    }
}

/// One connection attempt this node observed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionEvent {
    /// The other node.
    pub peer: NodeId,
    /// Transport protocol.
    pub proto: Protocol,
    /// The port that was reached.
    pub port: u16,
    /// What the access check decided.
    pub result: EventResult,
    /// UNIX seconds when the attempt happened.
    pub ts: u64,
}

impl ConnectionEvent {
    pub(crate) fn from_core(event: proto_control::ConnectionEvent) -> Self {
        Self {
            peer: NodeId::from_core(event.peer),
            proto: match event.proto {
                Proto::Tcp => Protocol::Tcp,
                Proto::Udp => Protocol::Udp,
            },
            port: event.port,
            result: match event.result {
                proto_control::EventResult::Allowed => EventResult::Allowed,
                proto_control::EventResult::Denied => EventResult::Denied,
                proto_control::EventResult::NotPublished => EventResult::NotPublished,
            },
            ts: event.ts,
        }
    }
}

/// What happened to a public ingress connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IngressResult {
    /// The source was allowed and the target accepted the stream.
    Allowed,
    /// The source address is outside the addresses the ingress allows.
    Denied,
    /// The target node does not publish the ingress target port.
    NotPublished,
    /// The ingress had expired by the time the connection was served.
    Expired,
    /// The target node could not be reached.
    Unreachable,
}

impl IngressResult {
    /// The stable text form used by logs and JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::NotPublished => "not_published",
            Self::Expired => "expired",
            Self::Unreachable => "unreachable",
        }
    }
}

/// A public ingress connection this node served or refused as a gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IngressConnection {
    /// Ingress name from the network map.
    pub ingress: String,
    /// Public source address of the connection.
    pub source: SocketAddr,
    /// Node the ingress forwards to.
    pub target: NodeId,
    /// Port on the target node.
    pub port: u16,
    /// What happened to the connection.
    pub result: IngressResult,
    /// UNIX seconds when the connection was accepted.
    pub ts: u64,
}

impl IngressConnection {
    pub(crate) fn from_core(connection: core_gateway::IngressConnection) -> Self {
        Self {
            ingress: connection.ingress,
            source: connection.source,
            target: NodeId::from_core(connection.target),
            port: connection.port,
            result: match connection.result {
                core_gateway::IngressResult::Allowed => IngressResult::Allowed,
                core_gateway::IngressResult::Denied => IngressResult::Denied,
                core_gateway::IngressResult::NotPublished => IngressResult::NotPublished,
                core_gateway::IngressResult::Expired => IngressResult::Expired,
                core_gateway::IngressResult::Unreachable => IngressResult::Unreachable,
            },
            ts: connection.ts,
        }
    }
}

/// Something the application can observe on a running node.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum NodeEvent {
    /// A validated network map is now in force.
    #[non_exhaustive]
    NetmapApplied {
        /// Version of the applied map.
        version: u64,
    },
    /// A map arrived but was rejected; the previous map stays in force.
    NetmapRejected(Error),
    /// The control connection state changed.
    Control(ConnectionState),
    /// The path to a peer was selected or changed.
    #[non_exhaustive]
    PathChanged {
        /// The peer.
        peer: NodeId,
        /// The selected path, or none while no path is established.
        path: Option<PathKind>,
        /// Smoothed round trip time of the selected path, when measured.
        rtt_ms: Option<u32>,
        /// Why traffic is using a relay instead of a direct UDP path; `None`
        /// when `path` is direct or no path is established.
        fallback_reason: Option<FallbackReason>,
    },
    /// A connection attempt this node observed.
    Connection(ConnectionEvent),
    /// A UDP datagram was dropped on this node.
    #[non_exhaustive]
    UdpDrop {
        /// Why the datagram was dropped.
        reason: UdpDropReason,
        /// The associated peer, when known.
        peer: Option<NodeId>,
        /// The associated port, when known.
        port: Option<u16>,
        /// UNIX seconds when the drop was observed.
        ts: u64,
    },
    /// A public ingress connection this node served or refused as a gateway.
    Ingress(IngressConnection),
    /// The shutdown deadline expired while a peer had not acknowledged data.
    ///
    /// The node closes the connections at that point, so the reported bytes
    /// are the ones that may not have arrived. The number is an upper bound.
    #[non_exhaustive]
    ShutdownIncomplete {
        /// Bytes queued on streams the peer never acknowledged.
        undelivered_bytes: u64,
        /// How many streams were still unacknowledged.
        streams: usize,
    },
    /// The receiver fell behind and events were dropped.
    ///
    /// The stream is bounded so a slow receiver cannot make the node grow.
    /// After this event the receiver has missed state changes: read
    /// [`Node::status`](crate::Node::status) to catch up.
    #[non_exhaustive]
    Lagged {
        /// How many events were dropped.
        missed: u64,
    },
}

impl NodeEvent {
    pub(crate) fn from_core(event: core_node::NodeEvent) -> Option<Self> {
        Some(match event {
            core_node::NodeEvent::NetmapApplied { version } => Self::NetmapApplied { version },
            core_node::NodeEvent::NetmapRejected(error) => {
                Self::NetmapRejected(Error::from_core(error))
            }
            core_node::NodeEvent::Control(state) => {
                Self::Control(ConnectionState::from_core(state))
            }
            core_node::NodeEvent::PathChanged {
                peer,
                path,
                rtt_ms,
                fallback_reason,
            } => Self::PathChanged {
                peer: NodeId::from_core(peer),
                path: path.map(PathKind::from_core),
                rtt_ms,
                fallback_reason: fallback_reason.map(FallbackReason::from_core),
            },
            core_node::NodeEvent::Connection(event) => {
                Self::Connection(ConnectionEvent::from_core(event))
            }
            core_node::NodeEvent::UdpDrop {
                reason,
                peer,
                port,
                ts,
            } => Self::UdpDrop {
                reason: UdpDropReason::from_core(reason),
                peer: peer.map(NodeId::from_core),
                port,
                ts,
            },
            core_node::NodeEvent::Ingress(connection) => {
                Self::Ingress(IngressConnection::from_core(connection))
            }
            core_node::NodeEvent::ShutdownIncomplete {
                undelivered_bytes,
                streams,
            } => Self::ShutdownIncomplete {
                undelivered_bytes,
                streams,
            },
            core_node::NodeEvent::AccessRequestUpdate(_) => return None,
        })
    }
}

/// A route this node may use to reach a target outside the network.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouteInfo {
    /// Route name, unique in the network.
    pub name: String,
    /// The node that routes the connection.
    pub via: NodeId,
    /// The targets the route covers: addresses, address ranges or host name
    /// patterns, in their text form.
    pub targets: Vec<String>,
    /// The ports the route allows, in their text form (`443`, `8000-8100`).
    pub ports: Vec<String>,
    /// The route's other routers, in order of preference. A request moves to
    /// them when `via` cannot serve it.
    pub standby: Vec<NodeId>,
}

impl RouteInfo {
    pub(crate) fn from_core(route: RouteOut) -> Self {
        Self {
            name: route.name,
            via: NodeId::from_core(route.via),
            targets: route.targets.iter().map(ToString::to_string).collect(),
            ports: route
                .ports
                .as_slice()
                .iter()
                .map(ToString::to_string)
                .collect(),
            standby: route.standby.into_iter().map(NodeId::from_core).collect(),
        }
    }
}

/// A delegated child join key minted by a parent node.
///
/// The `token` is a credential: hand it to the child through an environment
/// variable or a secret store, never through a log or a commit. `Debug`
/// redacts `token` so it is not printed accidentally.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChildKey {
    /// The complete join key for the child node.
    pub token: String,
    /// Parent-scoped identifier for this child key (for example `"k42"`), for
    /// passing to [`crate::Node::revoke_child_key`]. `None` when connected to
    /// an older control server that omits it.
    pub key_id: Option<String>,
    /// UNIX timestamp in seconds when the child node expires, or `None` when
    /// it does not expire.
    pub expires_at: Option<u64>,
}

impl ChildKey {
    pub(crate) fn from_core(result: proto_control::MintChildKeyResult) -> Self {
        Self {
            token: result.token,
            key_id: result.key_id,
            expires_at: result.expires_at,
        }
    }
}

impl fmt::Debug for ChildKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChildKey")
            .field("token", &"<redacted>")
            .field("key_id", &self.key_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_key_debug_redacts_token() {
        let key = ChildKey::from_core(proto_control::MintChildKeyResult {
            token: String::from("latchet1.super-secret-token"),
            expires_at: Some(1_700_000_000),
            key_id: Some(String::from("k42")),
        });
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(rendered.contains("k42"), "{rendered}");
        assert!(rendered.contains("1700000000"), "{rendered}");
    }

    #[test]
    fn library_errors_do_not_send_the_caller_to_the_command_line_tool() {
        for code in [
            ErrorCode::JoinSecretRequired,
            ErrorCode::JoinSecretExhausted,
            ErrorCode::PolicyDenied,
        ] {
            let error = Error::from_code(code);
            assert!(!error.hint.contains("latchet "), "{}", error.hint);
        }
        assert!(Error::from_code(ErrorCode::JoinSecretExhausted)
            .hint
            .contains("state directory"));
        // A hint written for one particular failure is left alone.
        let own = ErrorObject::new(ErrorCode::PolicyDenied, "denied").with_hint("Look here.");
        assert_eq!(Error::from_core(own).hint, "Look here.");
    }
}
