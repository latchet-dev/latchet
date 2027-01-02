//! The running node: identity, control connection, network map and events.
//!
//! A node owns three things that outlive any single connection: its key, the
//! identity the control plane assigned to that key, and the network map currently
//! in force. This module starts the control client, keeps those three consistent,
//! hands every applied map to the layers below and exposes what the embedding
//! application may observe.
//!
//! The SDK facade in the 'latchet' crate is a thin wrapper over this type.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
#[cfg(feature = "daemon")]
use std::net::Ipv6Addr;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_proto::control::{
    AccessRequestUpdate, ConnectionEvent, EventResult, ListAccessRequestsResult,
    MintChildKeyResult, RegisterResult, RequestAccessParams, RequestAccessResult,
    RevokeChildKeyParams,
};
use latchet_proto::discovery::{JoinCredential, ShortJoinKey};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{ControlEndpoint, JoinToken, NetworkId, NodeId, NodeName, Tag};
use latchet_proto::limits::MAX_JOIN_TOKEN_ENDPOINTS;
use latchet_proto::netmap::Network;
use latchet_proto::netmap::{
    Endpoint, FallbackReason, Netmap, Offers, PathInfo, PathKind, RelayId, Service,
};
use latchet_proto::policy::Proto;
use latchet_proto::routes::{RouteOut, ViaTarget};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::control::{
    ControlClient, ControlConfig, ControlEnd, ControlEvent, ControlHandle, ControlState,
};
use crate::gateway::{Gateway, IngressConnection};
#[cfg(feature = "transport-probe")]
pub use crate::path::ProbeTransportMode;
use crate::path::{self, PathLayer};
use crate::proxy::ProxySettings;
use crate::runtime::boxed;
use crate::server_key::{NextServerKey, ServerKeyTrust};
#[cfg(feature = "daemon")]
use crate::services::ExposeOptions;
use crate::services::{ServiceHost, Services};
#[cfg(feature = "transport-probe")]
pub use crate::session::PeerTransportStats;
use crate::session::{
    ConnectionEvent as SessionConnection, ConnectionEventKind, PeerInfo, SessionError,
    SessionLayer, ShutdownReport, TcpListener, TcpStream,
};
use crate::state::{self, NodeState, StateLocation};
use crate::tls::Identity;
use crate::transport::udp::PeerSocket;
use crate::udp::{UdpListener, UdpSocket};

/// How long a publication waits for the control connection that replaces a lost one.
/// The first attempt to connect again comes within five seconds.
const REPLACED_CONNECTION_WAIT: Duration = Duration::from_secs(6);
/// How long [Node::start] waits for the first registration and network map
/// before it gives up and reports a timeout.
pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Depth of the channel between the control client and this module.
const CONTROL_QUEUE: usize = 64;
/// Depth of the queue of connection events waiting to be reported to the server.
const REPORT_QUEUE: usize = 1024;
/// Capacity of the application event channel.
///
/// A receiver that falls further behind loses the oldest events instead of
/// making the node grow without bound; the map version carried by every event
/// tells a receiver what it missed.
const EVENT_CAPACITY: usize = 256;
/// Spacing between connection event batches: a little above the server's limit of
/// one in five seconds, which network jitter would otherwise trip.
const REPORT_INTERVAL: Duration = Duration::from_millis(5500);
/// Largest batch the server accepts.
const REPORT_BATCH: usize = 500;
/// How often the secret/no-secret registration mode may be flipped before the
/// node accepts the error instead of guessing again.
const MAX_SECRET_FLIPS: u32 = 2;
/// Longest peer name accepted in a dial target.
const MAX_TARGET_NAME: usize = 253;
/// How often the node republishes its candidates and looks for path changes.
///
/// The protocol allows one endpoint update every two seconds; polling at the
/// same rate keeps the published set current without exceeding it.
const ENDPOINT_REFRESH: Duration = Duration::from_secs(2);
/// How long [Node::shutdown] waits for the peers to acknowledge data already
/// written before it closes the connections.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// The state of the control connection, as the application sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    /// The client is establishing a connection.
    Connecting,
    /// The server accepted the registration.
    Registered,
    /// The connection was lost and is retried after the given delay.
    Reconnecting {
        /// Consecutive failed attempts so far.
        attempt: u32,
        /// Delay before the next attempt, in milliseconds, after jitter.
        delay_ms: u64,
        /// Error code that ended the previous attempt, when one was reported.
        code: Option<ErrorCode>,
    },
    /// The node intentionally paused connections in silent power mode.
    Paused,
    /// A permanent failure; the node cannot register and will not retry.
    Failed(ErrorObject),
    /// The node was shut down.
    Stopped,
}

impl ConnectionState {
    /// True when the node holds a registered control connection.
    pub fn is_registered(&self) -> bool {
        matches!(self, ConnectionState::Registered)
    }
}

/// Why a UDP datagram was dropped on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// UDP drop counters since this node started.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Default)]
struct UdpDropCounters {
    reassembly_timeout: AtomicU64,
    reassembly_limit: AtomicU64,
    invalid_fragment: AtomicU64,
    send_dropped: AtomicU64,
    receive_dropped: AtomicU64,
}

impl UdpDropCounters {
    fn record(&self, reason: UdpDropReason) {
        let counter = match reason {
            UdpDropReason::ReassemblyTimeout => &self.reassembly_timeout,
            UdpDropReason::ReassemblyLimit => &self.reassembly_limit,
            UdpDropReason::InvalidFragment => &self.invalid_fragment,
            UdpDropReason::SendDropped => &self.send_dropped,
            UdpDropReason::ReceiveDropped => &self.receive_dropped,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> NodeStats {
        NodeStats {
            udp_reassembly_timeout: self.reassembly_timeout.load(Ordering::Relaxed),
            udp_reassembly_limit: self.reassembly_limit.load(Ordering::Relaxed),
            udp_invalid_fragment: self.invalid_fragment.load(Ordering::Relaxed),
            udp_send_dropped: self.send_dropped.load(Ordering::Relaxed),
            udp_receive_dropped: self.receive_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Something the embedding application can observe.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// A validated network map is now in force.
    NetmapApplied {
        /// Version of the applied map.
        version: u64,
    },
    /// A map arrived but was rejected; the previous map stays in force.
    NetmapRejected(ErrorObject),
    /// The control connection state changed.
    Control(ConnectionState),
    /// The path to a peer was selected or changed.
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
    /// A UDP drop observed by this node.
    UdpDrop {
        /// Why the datagram was dropped.
        reason: UdpDropReason,
        /// The associated peer, when known.
        peer: Option<NodeId>,
        /// The associated service port, when known.
        port: Option<u16>,
        /// UNIX seconds when the drop was observed.
        ts: u64,
    },
    /// A public ingress connection this node served or refused as a gateway.
    ///
    /// The control plane report has no field for the public source address or
    /// the ingress name, so this local event is the only place they appear.
    Ingress(IngressConnection),
    /// The shutdown deadline expired while the peer had not acknowledged data.
    ///
    /// The node closes the connections at that point, so the reported bytes are
    /// the ones that may not have arrived. A stream that was partly
    /// acknowledged cannot report the exact boundary; everything written on it
    /// is counted, so the number is an upper bound.
    ShutdownIncomplete {
        /// Bytes queued on streams the peer never acknowledged.
        undelivered_bytes: u64,
        /// How many streams were still unacknowledged.
        streams: usize,
    },
    /// A decision update pushed by the control plane for one of this node's access requests.
    AccessRequestUpdate(AccessRequestUpdate),
}

/// What the node knows about one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    /// Identity and attributes of the peer.
    pub peer: PeerInfo,
    /// Whether the peer holds a control connection.
    pub online: bool,
    /// Whether the peer is intentionally paused in silent power mode.
    pub paused: bool,
    /// The selected path and its round trip time, when one is established.
    pub path: Option<PathInfo>,
    /// Key exchange group of the live session with the peer, when there is one.
    pub kx: Option<String>,
    /// Ports the peer published, in netmap order.
    pub services: Vec<Service>,
}

/// A snapshot of the node, cheap to build and safe to hold.
#[derive(Debug, Clone)]
pub struct Status {
    /// State of the control connection.
    pub state: ConnectionState,
    /// This node's NodeId.
    pub node_id: NodeId,
    /// The name the server assigned, once registered.
    pub name: Option<NodeName>,
    /// The name that was asked for, when the server assigned another one.
    pub renamed_from: Option<NodeName>,
    /// The derived IPv6 overlay address, once a network map is applied.
    pub ip6: Option<std::net::Ipv6Addr>,
    /// The network this node joined, once registered.
    pub network: Option<Network>,
    /// What people call the network, when the control plane keeps a name for it.
    pub network_name: Option<String>,
    /// Version of the network map in force, zero before the first map.
    pub map_version: u64,
    /// Key exchange group of the current control connection.
    pub control_kx: Option<String>,
    /// A line from the control plane for the person running the node.
    pub notice: Option<String>,
    /// A release newer than this one that the control plane suggests.
    pub update_available: Option<String>,
    /// Visible peers, in network map order.
    pub peers: Vec<PeerStatus>,
}

/// What a dial accepts as a destination.
///
/// A node is addressed by its name in the network or by its NodeId. A name may
/// be written with or without the network suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A node name, with or without the network suffix.
    Name(String),
    /// A NodeId in its 64 character hexadecimal form.
    Key(NodeId),
}

impl Target {
    /// Resolves the target against a network map.
    pub fn resolve(&self, netmap: &Netmap) -> Result<NodeId, ErrorObject> {
        self.candidates(netmap)?
            .first()
            .copied()
            .ok_or_else(|| not_visible(&self.as_text()))
    }

    /// Every node the target can mean, best guess first.
    ///
    /// A node name, a key and an address mean one node. A custom name means the
    /// visible nodes behind it, in the fixed order the map carries them; the
    /// caller picks one when it connects.
    pub fn candidates(&self, netmap: &Netmap) -> Result<Vec<NodeId>, ErrorObject> {
        self.candidates_with_names(netmap, None)
            .map(|(keys, _)| keys)
    }

    fn candidates_with_names(
        &self,
        netmap: &Netmap,
        lock: Option<&crate::lock::NetworkLock>,
    ) -> Result<(Vec<NodeId>, bool), ErrorObject> {
        match self {
            Target::Key(key) => {
                if netmap.peers.iter().any(|peer| peer.key == *key) {
                    Ok((vec![*key], false))
                } else {
                    Err(not_visible(&key.short()))
                }
            }
            Target::Name(text) => {
                if text.len() > MAX_TARGET_NAME {
                    return Err(invalid_name(text));
                }
                let normalized = text.trim_end_matches('.').to_ascii_lowercase();
                let text = normalized.as_str();
                let plain = NodeName::parse(text).ok();
                let suffix = netmap.network.suffix.as_str();
                // A node name wins over a custom name: the node's own name is
                // the same on every machine and never moves.
                if plain.as_ref() == Some(&netmap.self_node.name)
                    || text == netmap.self_node.name.with_suffix(suffix)
                {
                    if lock.is_some_and(|l| l.own_name_is_ambiguous()) {
                        return Err(not_visible(text));
                    }
                    return Ok((vec![netmap.self_node.key], false));
                }
                if let Some(peer) = netmap.peers.iter().find(|peer| {
                    let signed = match lock {
                        Some(l) => l.dial_name(peer.key),
                        None => Some(&peer.name),
                    };
                    signed.is_some_and(|name| {
                        plain.as_ref() == Some(name) || text == name.with_suffix(suffix)
                    })
                }) {
                    return Ok((vec![peer.key], false));
                }
                if let Some(entry) = netmap.names.as_deref().and_then(|names| match &plain {
                    Some(label) => {
                        let fqdn = label.with_suffix(suffix);
                        names.iter().find(|n| n.name == fqdn)
                    }
                    None => latchet_proto::names::lookup_name(names, text),
                }) {
                    return Ok((
                        entry.targets.iter().map(|target| target.node()).collect(),
                        true,
                    ));
                }
                if plain.is_none() && !text.ends_with(suffix) {
                    Err(invalid_name(text))
                } else {
                    Err(not_visible(text))
                }
            }
        }
    }

    /// The text form, for error messages and logs.
    pub fn as_text(&self) -> String {
        match self {
            Target::Name(name) => name.clone(),
            Target::Key(key) => key.to_hex(),
        }
    }
}

impl From<&str> for Target {
    fn from(text: &str) -> Self {
        Target::from(text.to_owned())
    }
}

impl From<String> for Target {
    fn from(text: String) -> Self {
        if let Ok(key) = NodeId::from_hex(&text) {
            return Target::Key(key);
        }
        Target::Name(text)
    }
}

impl From<NodeId> for Target {
    fn from(key: NodeId) -> Self {
        Target::Key(key)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_text())
    }
}

/// How well a kind of path is to be reached by; lower is better. A node relay in
/// use beside a direct path that works was better than that.
fn path_rank(kind: Option<&PathKind>, direct: impl Fn() -> bool) -> u8 {
    match kind {
        Some(PathKind::Direct) => 0,
        Some(PathKind::PeerRelay(_) | PathKind::PeerRelayChained(_)) if direct() => 0,
        Some(PathKind::PeerRelay(_)) => 1,
        Some(PathKind::PeerRelayChained(_)) => 2,
        Some(_) => 3,
        None => 4,
    }
}

fn not_visible(what: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::NotFound,
        format!("No peer matching {what} is visible in the current network map."),
    )
    .with_hint("Check the name. A node this one has no access to is not visible either: run latchet request <node>:<port>, or ask an administrator to allow it.")
}

/// The error for a dial to a peer the map shows as offline, `None` otherwise.
///
/// Only nodes in this node's own map are named, so nothing the policy hides
/// shows through.
fn offline_peer(map: &Netmap, key: NodeId) -> Option<ErrorObject> {
    let peer = map.peers.iter().find(|peer| peer.key == key)?;
    if peer.online || peer.paused {
        return None;
    }
    let name = peer.name.as_str();
    // A second node that asked for a taken name is registered as `name-2`, so
    // the caller may be dialling the one that was left behind.
    let renamed = map.peers.iter().filter(|other| other.online).find(|other| {
        other
            .name
            .as_str()
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    let mut message = format!(
        "{name} is offline: the network map shows no connection from it to the control plane."
    );
    let hint = match renamed {
        Some(other) => {
            let other = other.name.as_str();
            message.push_str(&format!(" {other} is online."));
            format!("Start {name}, or dial {other} if that is the node you mean.")
        }
        None => format!("Start {name}, then dial again."),
    };
    Some(ErrorObject::new(ErrorCode::PeerUnreachable, message).with_hint(hint))
}

fn invalid_name(text: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidName,
        format!("{text} is not a node name or a NodeId."),
    )
}

/// Hook installed by callers that enable gateway mode, so binaries that never
/// enable gateway mode dead-strip `crate::gateway` under LTO.
type GatewayStarter = fn(&Node) -> Result<(), ErrorObject>;

/// Hook installed by callers that enable router mode, so binaries that never
/// enable router mode dead-strip router-serving code under LTO.
#[cfg(feature = "router")]
type RouterEnabler = fn(&SessionLayer);

/// Installs the router-serving handlers on a live session layer.
#[cfg(feature = "router")]
#[doc(hidden)]
pub fn enable_router_on_session(session: &SessionLayer) {
    session.set_router(true);
}

/// Everything [Node::start] needs.
#[derive(Clone)]
pub struct NodeConfig {
    /// Where the key and the assigned identity live.
    pub location: StateLocation,
    /// Join key supplied by the caller, if any.
    ///
    /// The token is only needed for the first registration of a key; a node with
    /// a saved identity reconnects without it.
    pub token: Option<JoinToken>,
    /// Short join key supplied by the caller, if any.
    ///
    /// [Node::start] downloads its discovery document and uses the resulting
    /// full token; [NodeConfig::token] wins when both are set.
    pub short_key: Option<ShortJoinKey>,
    /// Name to request at the first registration.
    pub name: Option<NodeName>,
    /// Serve the public ingress entries the network map assigns to this node.
    ///
    /// Only a node that joined with the `gateway` tag receives any entry, so a
    /// node without the tag runs exactly as before.
    pub gateway: bool,
    /// Lazy hook invoked when gateway mode is enabled.
    #[doc(hidden)]
    pub gateway_starter: Option<GatewayStarter>,
    /// Serve routed requests to external targets, and remember that choice.
    ///
    /// This is the node's own consent: the policy must also compile a route
    /// through this node, and neither alone opens anything. Setting it is the
    /// same as [Node::set_router] with `true` at start-up, so it is written to
    /// the state directory and stays on at the next start without the flag.
    /// Without consent every routed request is answered with status 2.
    pub router: bool,
    /// Optional local ceiling on destinations, independent of admin policy.
    #[cfg(feature = "daemon")]
    pub router_ranges: Option<Arc<[latchet_proto::ip::Ipv4Cidr]>>,
    /// Lazy hook invoked when router mode is active on the session layer.
    #[cfg(feature = "router")]
    #[doc(hidden)]
    pub router_enabler: Option<RouterEnabler>,
    /// Run the cross-organization mode with the objects in this directory.
    ///
    /// Only meaningful together with [NodeConfig::router]: the connector then
    /// judges every routed request against the signed authorizations and
    /// revocations in the directory before its policy route is consulted.
    pub cross_org_dir: Option<PathBuf>,
    /// Outbound proxy URL for the control channel and the relay TCP fallback.
    ///
    /// When this is unset the environment is consulted in the documented order,
    /// so an application on a proxy-only host needs no code change.
    pub outbound_proxy: Option<String>,
    /// Hosts that bypass [NodeConfig::outbound_proxy].
    pub no_proxy: Option<String>,
    /// How long [Node::shutdown] waits for the peers to acknowledge data that
    /// was already written before it closes the connections.
    ///
    /// A node that never carried data does not pay this deadline; it only
    /// bounds the wait for streams that are still in flight.
    pub shutdown_timeout: Duration,
    /// Runs the packet path on a per-node thread instead of the caller's
    /// runtime. Off by default; the daemon enables it with
    /// LATCHET_DATA_PLANE_THREAD=1 when the operator asks for it.
    pub data_plane_thread: bool,
    /// Optional informational hostname sent during registration instead of the
    /// operating system host name (1..=253 printable ASCII `0x21..=0x7e`).
    pub hostname: Option<String>,
    /// True when started by the CLI daemon or CLI tooling rather than an
    /// embedded SDK process. Embedded SDK nodes hold `sdk.lock` in their state
    /// directory so CLI commands can tell them apart from a stopped daemon.
    pub daemon: bool,
    /// See [NodeConfig::with_network].
    pub network: Option<NetworkId>,
}

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("location", &self.location)
            .field("token", &self.token)
            .field("short_key", &self.short_key)
            .field("name", &self.name)
            .field("gateway", &self.gateway)
            .field("router", &self.router)
            .field("cross_org_dir", &self.cross_org_dir)
            .field("outbound_proxy", &self.outbound_proxy)
            .field("no_proxy", &self.no_proxy)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("data_plane_thread", &self.data_plane_thread)
            .field("hostname", &self.hostname)
            .field("daemon", &self.daemon)
            .finish_non_exhaustive()
    }
}

impl NodeConfig {
    /// Builds a configuration for a state location.
    pub fn new(location: StateLocation) -> Self {
        Self {
            location,
            token: None,
            short_key: None,
            name: None,
            gateway: false,
            gateway_starter: None,
            router: false,
            #[cfg(feature = "daemon")]
            router_ranges: None,
            #[cfg(feature = "router")]
            router_enabler: Some(enable_router_on_session),
            cross_org_dir: None,
            outbound_proxy: None,
            no_proxy: None,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            data_plane_thread: false,
            hostname: None,
            daemon: false,
            network: None,
        }
    }

    /// Marks this node as owned by the CLI daemon rather than an embedded SDK.
    pub fn with_daemon(mut self, daemon: bool) -> Self {
        self.daemon = daemon;
        self
    }

    /// Names the network the saved identity belongs to. A server that says the
    /// node is in another one is refused, so it cannot pass itself off as a
    /// different network the device is in.
    pub fn with_network(mut self, network: NetworkId) -> Self {
        self.network = Some(network);
        self
    }

    /// Runs the cross-organization mode with the objects in this directory.
    pub fn with_cross_org_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cross_org_dir = Some(dir.into());
        self
    }

    /// Bounds how long [Node::shutdown] waits for in-flight data.
    ///
    /// Zero is refused: a shutdown that never waited would drop data again.
    pub fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = timeout;
        self
    }

    /// Dial the control channel and the relay fallback through this proxy.
    ///
    /// The value is an http:// or socks5:// URL with an optional user name and
    /// password. Pass an empty string to fall back to the environment sources.
    pub fn with_outbound_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.outbound_proxy = Some(proxy.into());
        self
    }

    /// Exempt these hosts from the outbound proxy.
    ///
    /// The list is the usual comma separated NO_PROXY form.
    pub fn with_no_proxy(mut self, no_proxy: impl Into<String>) -> Self {
        self.no_proxy = Some(no_proxy.into());
        self
    }

    /// Requests a node name at the first registration.
    pub fn with_name(mut self, name: NodeName) -> Self {
        self.name = Some(name);
        self
    }

    /// Sets the informational hostname reported during registration.
    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = Some(hostname.into());
        self
    }

    /// Adds the join key used for the first registration.
    pub fn with_token(mut self, token: JoinToken) -> Self {
        self.token = Some(token);
        self
    }

    /// Adds either form of join credential: a full token or a short key.
    pub fn with_join(mut self, credential: JoinCredential) -> Self {
        match credential {
            JoinCredential::Token(token) => self.token = Some(*token),
            JoinCredential::Short(key) => self.short_key = Some(key),
        }
        self
    }

    /// Serves the public ingress entries the network map assigns to this node.
    ///
    /// It is only effective when the node joined with the `gateway` tag: the
    /// server compiles ingress entries for tagged nodes only, so any other node
    /// receives an empty list and opens no listener.
    pub fn with_gateway(mut self, gateway: bool) -> Self {
        self.gateway = gateway;
        self.gateway_starter = gateway.then_some(Node::start_gateway);
        self
    }

    /// Serves the routed requests the policy compiles through this node.
    ///
    /// The policy must also name this node in an approved route; the flag alone
    /// enables nothing, and a node that has not consented answers every routed
    /// request with status 2. The choice is persisted, see [NodeConfig::router].
    pub fn with_router(mut self, router: bool) -> Self {
        self.router = router;
        #[cfg(feature = "router")]
        if router {
            self.router_enabler = Some(enable_router_on_session);
        }
        self
    }
}

/// A running node.
///
/// Cloning the handle is cheap; every clone refers to the same node. Dropping the
/// last clone does not stop the node, which keeps reconnecting until
/// [Node::shutdown] is called.
#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("node_id", &self.inner.node_id().short())
            .field("state", &self.inner.connection.borrow())
            .finish_non_exhaustive()
    }
}

/// A weak handle to a running node, for layers the node owns.
///
/// A layer such as the public ingress gateway is kept alive by the node, so it
/// must not keep the node alive itself: holding a strong handle there would make
/// the two reference each other and never release either.
#[derive(Clone)]
pub(crate) struct WeakNode(Weak<Inner>);

impl WeakNode {
    /// The node, when it is still running.
    pub(crate) fn upgrade(&self) -> Option<Node> {
        self.0.upgrade().map(|inner| Node { inner })
    }
}

impl fmt::Debug for WeakNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakNode")
            .field("alive", &self.0.strong_count())
            .finish_non_exhaustive()
    }
}

/// The endpoint and server key a control connection needs, plus the token that
/// may be needed for the first registration.
struct Join {
    /// Every control endpoint of the network, the one that answered last first.
    endpoints: Mutex<Vec<ControlEndpoint>>,
    /// Canonical ordered endpoints (`canonical[0]` is the primary endpoint),
    /// preserved across `promote()` calls so relative backup order does not
    /// drift when a third or later backup answers.
    canonical: Mutex<Vec<ControlEndpoint>>,
    token: Option<JoinToken>,
}

impl Join {
    /// Replaces the list with the one the control plane sent, in its order.
    ///
    /// The server's list becomes the canonical order (first entry is primary).
    /// The endpoint that answered last stays first in `endpoints` when the new
    /// list still has it, so a reconnect does not immediately stall on an
    /// address that is not answering.
    fn replace(&self, list: Vec<ControlEndpoint>) {
        let mut endpoints = lock(&self.endpoints);
        let mut canonical = lock(&self.canonical);
        let answered = endpoints.first().cloned();
        *canonical = list.clone();
        let mut list = list;
        if let Some(position) = answered.and_then(|at| list.iter().position(|e| *e == at)) {
            list[..=position].rotate_right(1);
        }
        *endpoints = list;
    }

    /// Records the endpoint a registration went through as the first to try
    /// without changing canonical order.
    fn promote(&self, endpoint: &ControlEndpoint) {
        let mut endpoints = lock(&self.endpoints);
        if let Some(position) = endpoints.iter().position(|known| known == endpoint) {
            endpoints[..=position].rotate_right(1);
        }
    }

    fn primary(&self) -> Option<ControlEndpoint> {
        lock(&self.canonical).first().cloned()
    }

    /// Returns the canonical endpoint order (`primary` first) alongside the
    /// currently preferred backup endpoint when the node last answered on a
    /// non-primary endpoint.
    fn canonical_and_preferred(&self) -> (Vec<ControlEndpoint>, Option<ControlEndpoint>) {
        let endpoints = lock(&self.endpoints);
        let canonical = lock(&self.canonical).clone();
        let active = endpoints.first().cloned();
        let preferred = active.filter(|ep| Some(ep) != canonical.first());
        (canonical, preferred)
    }
}

struct Inner {
    /// Until the node stopped: a replacement may start before this one is dropped.
    map_holder: Mutex<Option<crate::netmap_view::MapHolder>>,
    replicas: Mutex<Replicas>,
    identity: Arc<Identity>,
    location: StateLocation,
    join: Join,
    /// The server keys this node trusts, shared with the control client and the
    /// path layer so a rotation reaches all three.
    server_keys: Arc<ServerKeyTrust>,
    requested_name: Option<NodeName>,
    hostname: Option<String>,
    /// True when this node serves routed requests.
    router: AtomicBool,
    #[cfg(feature = "daemon")]
    router_ranges: Option<Arc<[latchet_proto::ip::Ipv4Cidr]>>,
    /// Hook that installs router-serving handlers on the session layer.
    #[cfg(feature = "router")]
    router_enabler: Option<RouterEnabler>,
    /// True when this node offers to host peer relays (daemon-only; SDKs default to false).
    #[cfg(feature = "daemon")]
    peer_relay_offer_host: AtomicBool,
    /// False on the current control connection if the server returned `unknown_method` on `set_peer_relay`.
    peer_relay_server_supported: AtomicBool,
    /// True when `set_services` needs to be sent by `publish_loop`.
    services_dirty: AtomicBool,
    /// True when `set_peer_relay` needs to be sent by `publish_loop`.
    peer_relay_dirty: AtomicBool,
    /// True when `report_paths` should be checked and sent by `publish_loop`.
    paths_report_dirty: AtomicBool,
    /// True when `publish_loop` should forget its last sent `report_paths` snapshot (reconnect).
    paths_report_reset: AtomicBool,
    /// Shared queue of pending `peer_relay_wake` requests from `PathLayer` (wakes `dirty_services`).
    peer_relay_wakes: path::PeerRelayWakeQueue,
    /// Optional daemon peer-relay host hook installed before or after `start_network`.
    #[cfg(feature = "daemon")]
    peer_relay_host: RwLock<Option<Arc<dyn path::peer_relay::PeerRelayHost>>>,
    /// Most recent `peer_relays` event received before `path` was ready.
    last_peer_relays: Mutex<Option<latchet_proto::control::PeerRelaysEvent>>,
    /// The power mode the host set, applied again when the peer network
    /// starts after it.
    power_mode: Mutex<Option<path::PowerMode>>,
    /// True while silent mode is active, shared with background loops so
    /// probe timers park cleanly instead of polling.
    silent: watch::Sender<bool>,
    /// The cross-organization directory of a connector, when configured.
    cross_org_dir: Option<PathBuf>,
    /// True when the first registration of this key still needs the join key.
    initial_secret: bool,
    /// The network the saved identity belongs to, when the caller named it.
    joined: Option<NetworkId>,
    connection: watch::Sender<ConnectionState>,
    /// Key exchange group of the current control connection, for status.
    control_kx: Mutex<Option<String>>,
    registered: RwLock<Option<RegisterResult>>,
    netmap: RwLock<Option<Arc<Netmap>>>,
    foreign: Arc<crate::foreign::ForeignPeers>,
    applied: AtomicU64,
    map_version: watch::Sender<u64>,
    control: Mutex<Option<ControlHandle>>,
    events: broadcast::Sender<NodeEvent>,
    udp_drops: UdpDropCounters,
    reports: mpsc::Sender<ConnectionEvent>,
    /// Published ports and whether the local service behind each is reachable.
    ///
    /// A port starts out assumed reachable; the helper's probe corrects it. UDP
    /// ports have no probe and keep the assumption.
    services: Mutex<BTreeMap<(Proto, u16), bool>>,
    dirty_services: mpsc::Sender<()>,
    sinks: RwLock<Vec<Arc<dyn NetmapSink>>>,
    network: RwLock<Option<Arc<SessionLayer>>>,
    path: RwLock<Option<Arc<PathLayer>>>,
    path_shutdown: RwLock<Option<watch::Sender<bool>>>,
    data_plane: RwLock<Option<Arc<crate::dataplane::DataPlane>>>,
    /// The local service helpers, created when the peer network starts.
    service_helpers: OnceLock<Arc<Services>>,
    /// Explicitly pinned exit router for default-route traffic (shared with
    /// the loopback proxy so `latchet proxy` honors the chosen exit).
    pinned_exit: RwLock<Option<NodeId>>,
    /// Whether the packet path runs on a dedicated thread.
    data_plane_thread: bool,
    /// Shutdown hook for the public ingress gateway, when started in gateway mode.
    /// Type-erased so binaries that never enable gateway mode dead-strip `Gateway`.
    gateway_stop: RwLock<Option<Box<dyn FnOnce() + Send + Sync>>>,
    /// Outbound proxy for the control channel and the relay fallback.
    proxy: Option<Arc<ProxySettings>>,
    /// The network lock, present only when the join key pinned a network key.
    lock: RwLock<Option<crate::lock::NetworkLock>>,
    session_admission: Option<Arc<crate::session::SessionAdmission>>,
    stopped: AtomicBool,
    /// The server ended this membership; no later map brings the peers back.
    ended: AtomicBool,
    /// The stop task. The node owns it, so a caller that stops waiting does
    /// not leave the node half stopped.
    stop_gate: crate::stop::StopGate<Result<(), ErrorObject>>,
    /// Bound of the graceful part of [Node::shutdown], in milliseconds, so a
    /// binding can adjust it after the node started.
    shutdown_timeout_ms: AtomicU64,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Advisory lock held by an embedded SDK node on its state directory until
    /// shutdown so the CLI can distinguish a running SDK process from a stopped
    /// daemon.
    sdk_lock: Mutex<Option<state::SdkProcessLock>>,
    #[cfg(feature = "transport-probe")]
    probe_transport: path::ProbeTransportMode,
    #[cfg(test)]
    persist_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Inner {
    fn abort_tasks(&self) {
        let tasks = std::mem::take(&mut *lock(&self.tasks));
        for task in tasks {
            task.abort();
        }
    }

    fn node_id(&self) -> NodeId {
        NodeId::from_bytes(self.identity.node_key())
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn is_silent(&self) -> bool {
        *self.silent.borrow()
    }

    fn set_handle(&self, handle: Option<ControlHandle>) {
        *lock(&self.control) = handle;
    }

    fn control_handle(&self) -> Option<ControlHandle> {
        lock(&self.control).clone()
    }

    fn emit(&self, event: NodeEvent) {
        // An application that is not listening is not an error; the node keeps
        // running without observers.
        let _ = self.events.send(event);
    }

    /// The roles this node announces to the control plane.
    fn offers_snapshot(&self) -> Offers {
        Offers::with_router(self.router.load(Ordering::Acquire))
    }

    /// The published ports, with reachability on TCP entries.
    fn services_snapshot(&self) -> Vec<Service> {
        lock(&self.services)
            .iter()
            .map(|((proto, port), available)| {
                if *proto == Proto::Tcp {
                    Service::with_health(*proto, *port, *available)
                } else {
                    Service::new(*proto, *port)
                }
            })
            .collect()
    }

    fn mark_services_dirty(&self) {
        self.services_dirty.store(true, Ordering::Release);
        let _ = self.dirty_services.try_send(());
    }

    fn mark_peer_relay_dirty(&self) {
        self.peer_relay_dirty.store(true, Ordering::Release);
        let _ = self.dirty_services.try_send(());
    }

    /// Queues one connection event for the server and the application.
    fn record_event(&self, event: ConnectionEvent) {
        if self.reports.try_send(event.clone()).is_err() {
            debug!(
                peer = %event.peer.short(),
                port = event.port,
                "dropping a connection event: the report queue is full"
            );
        }
        self.emit(NodeEvent::Connection(event));
    }

    /// Reports a permanent control failure to the application.
    fn publish_failure(&self, error: ErrorObject) {
        let state = ConnectionState::Failed(error);
        self.connection.send_replace(state.clone());
        self.emit(NodeEvent::Control(state));
    }
}

/// The service helpers' view of a running node.
///
/// The reference is weak on purpose: a service handle that outlives the node must
/// not keep the node's memory alive, and a handle that is used after the node
/// stopped must fail cleanly instead of acting on a dead runtime.
#[derive(Debug)]
struct ServiceNode {
    inner: Weak<Inner>,
}

impl ServiceNode {
    fn node(&self) -> Result<Node, ErrorObject> {
        let inner = self.inner.upgrade().ok_or_else(|| {
            ErrorObject::new(ErrorCode::Cancelled, "The node has already stopped.")
        })?;
        Ok(Node { inner })
    }
}

impl ServiceHost for ServiceNode {
    fn node_handle(&self) -> Option<Node> {
        self.node().ok()
    }
    fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject> {
        self.node()?.session()
    }

    fn resolve(&self, target: &Target) -> Result<NodeId, ErrorObject> {
        self.node()?.resolve(target)
    }

    fn publish(&self, proto: Proto, port: u16) {
        if let Ok(node) = self.node() {
            node.publish_service(proto, port);
        }
    }

    fn withdraw(&self, proto: Proto, port: u16) {
        if let Ok(node) = self.node() {
            node.withdraw_service(proto, port);
        }
    }

    #[cfg(feature = "daemon")]
    fn overlay_ip6(&self) -> Option<Ipv6Addr> {
        self.node().ok()?.status().ip6
    }

    fn record_udp_drop(&self, reason: UdpDropReason, peer: Option<NodeId>, port: Option<u16>) {
        if let Ok(node) = self.node() {
            node.record_udp_drop(reason, peer, port);
        }
    }

    fn report_service_health(&self, proto: Proto, port: u16, available: bool) {
        if let Ok(node) = self.node() {
            node.set_service_health(proto, port, available);
        }
    }

    fn is_paused(&self) -> bool {
        self.inner.upgrade().is_some_and(|inner| inner.is_silent())
    }

    fn pause_watch(&self) -> Option<watch::Receiver<bool>> {
        self.inner.upgrade().map(|inner| inner.silent.subscribe())
    }

    fn pinned_exit(&self) -> Option<NodeId> {
        self.node().ok().and_then(|node| node.pinned_exit())
    }
}

/// Something that must see every applied network map.
///
/// The path layer is the implementation in a running node; keeping the
/// dependency as a trait lets the node start it once the first map exists.
pub trait NetmapSink: fmt::Debug + Send + Sync {
    /// A validated, newer map is now in force. Sinks keep the shared map
    /// instead of a copy of it.
    fn apply_netmap(&self, netmap: &Arc<Netmap>);
}

/// Feeds every applied map to the session layer's own watcher.
#[derive(Debug)]
struct SessionSink {
    sender: watch::Sender<Arc<Netmap>>,
}

impl NetmapSink for SessionSink {
    fn apply_netmap(&self, netmap: &Arc<Netmap>) {
        // Only the newest map matters to the session layer, which enforces each
        // one as it arrives.
        self.sender.send_replace(Arc::clone(netmap));
    }
}

/// Feeds every applied map to the path layer.
#[derive(Debug)]
struct PathSink {
    path: Arc<PathLayer>,
}

impl NetmapSink for PathSink {
    fn apply_netmap(&self, netmap: &Arc<Netmap>) {
        self.path.update_netmap(Arc::clone(netmap));
    }
}

/// Emits an event whenever the selected path to a visible peer changes.
fn report_path_changes(
    inner: &Arc<Inner>,
    path: &Arc<PathLayer>,
    known: &mut HashMap<[u8; 32], PathInfo>,
) {
    let Some(map) = read(&inner.netmap).clone() else {
        return;
    };
    for peer in &map.peers {
        let info = path.path_info(*peer.key.as_bytes());
        let changed = match (&info, known.get(peer.key.as_bytes())) {
            (None, None) => false,
            (Some(new), Some(old)) => new != old,
            _ => true,
        };
        if !changed {
            continue;
        }
        match &info {
            Some(info) => {
                known.insert(*peer.key.as_bytes(), info.clone());
            }
            None => {
                known.remove(peer.key.as_bytes());
            }
        }
        let (kind, rtt_ms, fallback_reason) = match info {
            Some(info) => (Some(info.kind), info.rtt_ms, info.fallback_reason),
            None => (None, None, None),
        };
        inner.emit(NodeEvent::PathChanged {
            peer: peer.key,
            path: kind,
            rtt_ms,
            fallback_reason,
        });
    }
}

/// Turns the session layer's access decisions into report batches and events.
async fn forward_connection_events(
    inner: Arc<Inner>,
    mut events: mpsc::Receiver<SessionConnection>,
) {
    while let Some(event) = events.recv().await {
        let result = match event.kind {
            ConnectionEventKind::Allowed => EventResult::Allowed,
            ConnectionEventKind::Denied => EventResult::Denied,
            ConnectionEventKind::NotPublished => EventResult::NotPublished,
            // The report has no result for a delivery failure, so it stays a
            // local event only.
            ConnectionEventKind::DestinationUnreachable => continue,
        };
        inner.record_event(ConnectionEvent {
            peer: NodeId::from_bytes(event.peer),
            dir: event.dir,
            proto: event.proto,
            port: event.port,
            result,
            ts: event.ts,
        });
    }
}

/// Parses the target of a routed dial.
fn routed_target(target: &str) -> Result<ViaTarget, ErrorObject> {
    ViaTarget::parse_text(target).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{target} is not an IPv4 address or a host name."),
        )
        .with_hint(
            "Pass an IPv4 address such as 10.20.0.5, or a host name such as db.corp.internal.",
        )
    })
}

fn session_error(error: SessionError) -> ErrorObject {
    ErrorObject::new(error.code(), error.to_string())
}

/// An expired membership of one replica says nothing about the others, so it
/// counts as a replica that cannot be reached and not as a policy refusal.
fn replica_error(peer: NodeId, error: SessionError) -> ErrorObject {
    match error {
        SessionError::GrantExpired(expired) if expired == peer => {
            ErrorObject::new(ErrorCode::PeerUnreachable, error.to_string())
        }
        error => session_error(error),
    }
}

impl From<SessionError> for ErrorObject {
    fn from(error: SessionError) -> Self {
        session_error(error)
    }
}

/// The name a locked node derives from this host when the caller gave none.
///
/// The control plane never assigns a locked node's name, so the derivation is a
/// local decision: the first DNS label, lowercased, with anything outside the
/// node-name grammar collapsed to a hyphen.
fn locked_name_from_hostname(hostname: &str) -> NodeName {
    let first = hostname.split('.').next().unwrap_or(hostname);
    let mut name = String::new();
    for byte in first.bytes() {
        let byte = byte.to_ascii_lowercase();
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() {
            name.push(byte as char);
        } else if byte == b'-' || byte == b'_' {
            name.push('-');
        }
        if name.len() >= latchet_proto::limits::MAX_NODE_NAME_LEN {
            break;
        }
    }
    let trimmed = name.trim_matches('-');
    let text = if trimmed.is_empty() { "node" } else { trimmed };
    NodeName::parse(text)
        .unwrap_or_else(|_| NodeName::parse("node").expect("node is a valid node name"))
}

/// The outbound proxy the configuration and the environment name, if any.
pub(crate) fn proxy_settings(
    proxy: Option<&str>,
    no_proxy: Option<&str>,
) -> Result<Option<ProxySettings>, ErrorObject> {
    ProxySettings::from_environment(proxy, no_proxy)
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The outbound proxy setting is not usable: {error}."),
            )
            .with_hint(
                "Write the proxy as http://host:port or socks5://host:port, or unset LATCHET_PROXY, HTTPS_PROXY and ALL_PROXY.",
            )
        })
}

/// Turns a short join key into the full token it stands for.
///
/// A node that already joined the server the key pins reconnects from its
/// saved state, exactly as without a token, so a restart does not depend on
/// the discovery domain being reachable.
async fn resolve_short_key(
    config: &NodeConfig,
    key: &ShortJoinKey,
) -> Result<Option<JoinToken>, ErrorObject> {
    if let Some(saved) = state::load(&config.location)? {
        let mut known = std::iter::once(&saved.server_key).chain(&saved.former_server_keys);
        if known.any(|server| key.pins(server)) {
            return Ok(None);
        }
    }
    let proxy = proxy_settings(config.outbound_proxy.as_deref(), config.no_proxy.as_deref())?;
    if let Some(proxy) = &proxy {
        proxy.reserve(&[]);
    }
    crate::discovery::resolve(key, proxy.as_ref())
        .await
        .map(Some)
}

/// A connector that forgot its grants would route without asking for one.
fn connector_without_grants() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        "This node runs as a cross-organization connector, and its grant directory was not given.",
    )
    .with_hint("Start it with --cross-org-dir. To make it an ordinary router, run latchet logout and join again.")
}

/// Where to connect and which server key to pin.
///
/// A saved registration with the server the join key names, or with the one that
/// took over from it, is newer than the join key: its server key and endpoints
/// come first, and a replaced key is never pinned again.
fn join_for(
    token: Option<&JoinToken>,
    saved: Option<&NodeState>,
) -> Result<(Join, NodeId), ErrorObject> {
    let known = saved.filter(|saved| {
        token.is_none_or(|token| {
            let named = token.server_key();
            saved.server_key == named || saved.former_server_keys.contains(&named)
        })
    });
    let (mut endpoints, mut canonical, server_key) = match (known, token) {
        (Some(saved), _) => {
            let endpoints = saved.endpoints()?;
            let primary = saved.primary_endpoint()?;
            let mut canonical = Vec::with_capacity(endpoints.len());
            if endpoints.contains(&primary) {
                canonical.push(primary);
            }
            for ep in &endpoints {
                if !canonical.contains(ep) {
                    canonical.push(ep.clone());
                }
            }
            (endpoints, canonical, saved.server_key)
        }
        (None, Some(token)) => (Vec::new(), Vec::new(), token.server_key()),
        (None, None) => {
            return Err(ErrorObject::new(
                ErrorCode::JoinSecretRequired,
                "This node has no saved identity and no join key.",
            ))
        }
    };
    for ep in token.iter().flat_map(|token| token.endpoints()) {
        // The state file holds no more than this.
        if !endpoints.contains(&ep) && endpoints.len() <= MAX_JOIN_TOKEN_ENDPOINTS {
            endpoints.push(ep.clone());
            canonical.push(ep);
        }
    }
    Ok((
        Join {
            endpoints: Mutex::new(endpoints),
            canonical: Mutex::new(canonical),
            token: token.map(JoinToken::without_lock_material),
        },
        server_key,
    ))
}

impl Node {
    /// Starts a node and waits until it is registered and has a network map.
    ///
    /// A node that already registered under its saved key reconnects without the
    /// join key; a node started for the first time needs one. A short join key
    /// is resolved to its full token first.
    pub async fn start(config: NodeConfig) -> Result<Self, ErrorObject> {
        Self::start_inner(
            config,
            #[cfg(feature = "transport-probe")]
            path::ProbeTransportMode::Auto,
        )
        .await
    }

    /// Starts a node with an explicit transport mode override for probes.
    #[doc(hidden)]
    #[cfg(feature = "transport-probe")]
    pub async fn start_with_probe(
        config: NodeConfig,
        probe_transport: path::ProbeTransportMode,
    ) -> Result<Self, ErrorObject> {
        Self::start_inner(config, probe_transport).await
    }

    async fn start_inner(
        mut config: NodeConfig,
        #[cfg(feature = "transport-probe")] probe_transport: path::ProbeTransportMode,
    ) -> Result<Self, ErrorObject> {
        if let Some(key) = config.short_key.take() {
            if config.token.is_none() {
                config.token = resolve_short_key(&config, &key).await?;
            }
        }
        let gateway_starter = config.gateway_starter;
        #[cfg(feature = "router")]
        let router_enabler = config.router_enabler;
        // Nothing is written to the state directory before the node can join:
        // a start with neither an identity nor a join key would otherwise
        // leave a new key behind every time a service manager retries it, and
        // the directory would then look like a node that exists.
        let saved = state::load(&config.location)?;
        if config.token.is_none() && saved.is_none() {
            return Err(ErrorObject::new(
                ErrorCode::JoinSecretRequired,
                "This node has no saved identity and no join key.",
            ));
        }
        #[cfg(not(feature = "router"))]
        if config.router {
            return Err(ErrorObject::new(
                ErrorCode::Unsupported,
                "The router role is not enabled in this build.",
            ));
        }
        let sdk_lock = match (config.daemon, &config.location) {
            (false, StateLocation::Directory(dir)) => Some(state::lock_sdk_directory(dir)?),
            _ => None,
        };
        let mut preferences = state::load_preferences(&config.location)?;
        let saved_preferences = preferences;
        preferences.router |= config.router;
        preferences.cross_org |= config.cross_org_dir.is_some();
        let wants_router = {
            #[cfg(feature = "router")]
            {
                if router_enabler.is_some() {
                    preferences.router
                } else {
                    false
                }
            }
            #[cfg(not(feature = "router"))]
            {
                let _ = &preferences;
                false
            }
        };
        if wants_router && preferences.cross_org && config.cross_org_dir.is_none() {
            return Err(connector_without_grants());
        }
        if preferences != saved_preferences {
            state::save_preferences(&config.location, &preferences)?;
        }
        let verified_grant = config
            .token
            .as_ref()
            .map(crate::lock::NetworkLock::verify_join_grant)
            .transpose()?
            .flatten();
        let identity = state::load_or_create_identity(&config.location)?;
        if let Some(saved) = &saved {
            if !saved.belongs_to(&identity) {
                return Err(ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    "The saved node identity belongs to a different node key.",
                ));
            }
        }

        // A locked token pins the network key here; nothing later in the
        // node's life can replace it. This is also where the node signs its
        // member declaration with the token's admission key: only the proof
        // survives, so the admission key does not stay in memory.
        let node_id = NodeId::from_bytes(identity.node_key());
        // A locked node signs its own name. The name is the requested one, or a
        // name derived from this host when the operator gave none; the control
        // plane can never assign a different one.
        let locked_name = config.token.as_ref().and_then(|token| {
            token.lock().map(|_| {
                config
                    .name
                    .clone()
                    .unwrap_or_else(|| locked_name_from_hostname(&crate::control::hostname()))
            })
        });
        if let StateLocation::Directory(dir) = &config.location {
            if saved.as_ref().is_some_and(|state| state.lock_required)
                && !crate::lock::NetworkLock::state_pins_lock(dir)?
            {
                return Err(ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    "The saved node identity requires a network lock, but its lock file is missing.",
                ).with_hint("Restore the lock file or join with a new state directory."));
            }
        }
        // A token without lock material must not silently unlock a node whose
        // state directory is already pinned to a locked network.
        if let (Some(token), StateLocation::Directory(dir)) =
            (config.token.as_ref(), &config.location)
        {
            if token.lock().is_none() && crate::lock::NetworkLock::state_pins_lock(dir)? {
                return Err(ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    "The state directory belongs to a locked network, but the join key carries no lock material.",
                )
                .with_hint(
                    "Use the join key for this locked network, or remove the state directory and join again.",
                ));
            }
        }
        let network_lock = match (verified_grant, locked_name.as_ref()) {
            (Some(grant), Some(name)) => {
                let admitted = crate::lock::NetworkLock::from_verified_grant(
                    grant,
                    node_id,
                    name.clone(),
                    unix_now(),
                )
                .and_then(|lock| match &config.location {
                    StateLocation::Directory(dir) => lock.with_state_dir(dir),
                    StateLocation::Memory => Ok(lock),
                });
                Some(match admitted {
                    Ok(lock) => lock,
                    // A member restarts after its grant's admission window, or
                    // under a new host name, with the key it enrolled with.
                    Err(error) => match (&config.location, &config.token) {
                        (StateLocation::Directory(dir), Some(token)) if saved.is_some() => {
                            crate::lock::NetworkLock::enrolled(dir, node_id, token)
                                .filter(|lock| {
                                    config.name.as_ref().is_none_or(|name| name == lock.name())
                                })
                                .ok_or(error)?
                        }
                        _ => return Err(error),
                    },
                })
            }
            _ if config.token.is_some() => None,
            // A restart without a token reads the pinned material back from the
            // state directory; losing it would silently turn a locked node into
            // an unlocked one.
            _ => match &config.location {
                StateLocation::Directory(dir) => {
                    crate::lock::NetworkLock::from_state_dir(dir, node_id)?
                }
                StateLocation::Memory => None,
            },
        };

        let (join, pinned_server_key) = join_for(config.token.as_ref(), saved.as_ref())?;
        // A member keeps the name it signed, whatever the host is called now.
        let requested_name = locked_name
            .map(|name| {
                network_lock
                    .as_ref()
                    .map_or(name, |lock| lock.name().clone())
            })
            .or(config.name);
        // The announced next server key, if a map carried one before this
        // process started. A memory-only node keeps it in memory only.
        let next_server_key = state::server_key_next_for(
            &config.location,
            saved.as_ref().map(|state| state.server_key),
            pinned_server_key,
        )?
        .map(|record| NextServerKey {
            key: record.key,
            at: record.at,
        });
        let server_keys = ServerKeyTrust::new(pinned_server_key, next_server_key);

        // Resolved once, here, so every connection the node makes uses the
        // same proxy and a malformed setting fails the start instead of one
        // reconnect attempt.
        let proxy = proxy_settings(config.outbound_proxy.as_deref(), config.no_proxy.as_deref())?
            .map(Arc::new);
        if let Some(proxy) = &proxy {
            proxy.reserve(&lock(&join.endpoints));
        }

        if let Some(hostname) = &config.hostname {
            if hostname.is_empty()
                || hostname.len() > latchet_proto::limits::MAX_HOSTNAME_LEN
                || !hostname.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "The configured hostname must be 1 to 253 printable ASCII characters with no spaces.",
                )
                .with_hint("Use printable ASCII characters (0x21..=0x7e) up to 253 bytes."));
            }
        }

        // A node that comes back without a join key can only be in the network
        // it joined. Its server must not hand it the place of another one.
        let joined = config.network.or_else(|| {
            let saved = saved.as_ref().filter(|_| config.token.is_none())?;
            Some(saved.network.id)
        });

        let (control_events, control_rx) = mpsc::channel(CONTROL_QUEUE);
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        let (reports, report_rx) = mpsc::channel(REPORT_QUEUE);
        let (dirty_services, dirty_rx) = mpsc::channel(4);
        let (connection, _) = watch::channel(ConnectionState::Connecting);
        let (map_version, _) = watch::channel(0u64);
        let (silent, _) = watch::channel(false);

        let node = Node {
            inner: Arc::new(Inner {
                map_holder: Mutex::new(Some(crate::netmap_view::MapHolder::default())),
                replicas: Mutex::default(),
                identity,
                location: config.location,
                join,
                server_keys,
                requested_name,
                hostname: config.hostname,
                router: AtomicBool::new(wants_router),
                #[cfg(feature = "daemon")]
                router_ranges: config.router_ranges.clone(),
                #[cfg(feature = "router")]
                router_enabler,
                #[cfg(feature = "daemon")]
                peer_relay_offer_host: AtomicBool::new(false),
                peer_relay_server_supported: AtomicBool::new(true),
                services_dirty: AtomicBool::new(false),
                peer_relay_dirty: AtomicBool::new(false),
                paths_report_dirty: AtomicBool::new(false),
                paths_report_reset: AtomicBool::new(false),
                peer_relay_wakes: Arc::new(Mutex::new(Vec::new())),
                #[cfg(feature = "daemon")]
                peer_relay_host: RwLock::new(None),
                last_peer_relays: Mutex::new(None),
                power_mode: Mutex::new(None),
                silent,
                cross_org_dir: config.cross_org_dir.clone(),
                initial_secret: saved.is_none(),
                joined,
                connection,
                registered: RwLock::new(None),
                netmap: RwLock::new(None),
                foreign: Arc::default(),
                applied: AtomicU64::new(0),
                map_version,
                control: Mutex::new(None),
                events,
                control_kx: Mutex::new(None),
                udp_drops: UdpDropCounters::default(),
                reports,
                services: Mutex::new(BTreeMap::new()),
                dirty_services,
                sinks: RwLock::new(Vec::new()),
                network: RwLock::new(None),
                path: RwLock::new(None),
                path_shutdown: RwLock::new(None),
                data_plane: RwLock::new(None),
                data_plane_thread: config.data_plane_thread,
                service_helpers: OnceLock::new(),
                pinned_exit: RwLock::new(None),
                gateway_stop: RwLock::new(None),
                proxy,
                session_admission: network_lock.as_ref().map(|_| Arc::default()),
                lock: RwLock::new(network_lock),
                stopped: AtomicBool::new(false),
                ended: AtomicBool::new(false),
                stop_gate: crate::stop::StopGate::default(),
                shutdown_timeout_ms: AtomicU64::new(
                    config.shutdown_timeout.as_millis().min(u64::MAX as u128) as u64,
                ),
                tasks: Mutex::new(Vec::new()),
                sdk_lock: Mutex::new(sdk_lock),
                #[cfg(feature = "transport-probe")]
                probe_transport,
                #[cfg(test)]
                persist_hook: Mutex::new(None),
            }),
        };

        let tasks = vec![
            tokio::spawn(boxed(dispatch_loop(node.inner.clone(), control_rx))),
            tokio::spawn(boxed(report_loop(node.inner.clone(), report_rx))),
            tokio::spawn(boxed(publish_loop(node.inner.clone(), dirty_rx))),
            tokio::spawn(boxed(control_supervisor(
                node.inner.clone(),
                control_events,
            ))),
        ];
        lock(&node.inner.tasks).extend(tasks);

        let mut refused = None;
        // A caller can cancel registration before it ever receives a Node.
        // No network or gateway has started yet, only the control tasks.
        struct Registering<'a>(&'a Inner);
        impl Drop for Registering<'_> {
            fn drop(&mut self) {
                self.0.abort_tasks();
                *lock(&self.0.sdk_lock) = None;
            }
        }
        let registering = Registering(&node.inner);
        let ready = tokio::time::timeout(STARTUP_TIMEOUT, node.wait_ready(&mut refused)).await;
        std::mem::forget(registering);
        let result = match ready {
            Ok(registered) => registered
                .and_then(|()| node.start_network())
                .and_then(|()| gateway_starter.map_or(Ok(()), |start| start(&node))),
            Err(_) => {
                let endpoints = lock(&node.inner.join.endpoints).clone();
                let outbound_proxy = node.inner.proxy.as_ref().and_then(|proxy| {
                    let hits_proxy = endpoints.iter().any(|endpoint| {
                        crate::proxy::TargetAddr::new(endpoint.host().to_owned(), endpoint.port())
                            .is_ok_and(|target| proxy.uses_proxy_for(&target))
                    });
                    hits_proxy.then(|| proxy.proxy().to_string())
                });
                // A node that registered before has no use for a join key, so
                // its failure to start is a failure to reach the server.
                let server = saved.is_some().then(|| {
                    let all: Vec<String> = endpoints
                        .iter()
                        .map(|e| format!("{}:{}", e.host(), e.port()))
                        .collect();
                    all.join(", ")
                });
                Err(startup_timeout_error(
                    refused,
                    outbound_proxy.as_deref(),
                    server.as_deref(),
                ))
            }
        };
        if let Err(error) = result {
            let _ = node.shutdown().await;
            return Err(error);
        }
        Ok(node)
    }

    /// The node's own key.
    pub fn node_id(&self) -> NodeId {
        self.inner.node_id()
    }

    /// The assigned name, once registered.
    pub fn name(&self) -> Option<NodeName> {
        read(&self.inner.registered)
            .as_ref()
            .map(|result| result.name.clone())
    }

    /// The network this node joined, once registered.
    pub fn network(&self) -> Option<Network> {
        self.netmap().map(|map| map.network.clone()).or_else(|| {
            read(&self.inner.registered)
                .as_ref()
                .map(|result| result.network.clone())
        })
    }

    /// What people call the network, when the control plane keeps a name for it.
    pub fn network_name(&self) -> Option<String> {
        read(&self.inner.registered)
            .as_ref()
            .and_then(RegisterResult::display_network_name)
    }

    /// The network map in force, if one has been applied.
    pub fn netmap(&self) -> Option<Arc<Netmap>> {
        read(&self.inner.netmap).clone()
    }

    /// Version of the network map in force.
    pub fn map_version(&self) -> u64 {
        self.inner.applied.load(Ordering::Acquire)
    }

    /// The visible peers, in network map order.
    pub fn peers(&self) -> Vec<PeerInfo> {
        self.netmap()
            .map(|map| map.peers.iter().map(PeerInfo::from_peer).collect())
            .unwrap_or_default()
    }

    /// Resolves a dial target against the network map in force.
    pub fn resolve(&self, target: &Target) -> Result<NodeId, ErrorObject> {
        let lock = read(&self.inner.lock);
        let map = self.netmap().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::PeerUnreachable,
                "This node has no network map yet.",
            )
        })?;
        let (candidates, _) = target.candidates_with_names(&map, lock.as_ref())?;
        drop(lock);
        Ok(self.pick_candidate(&map, &candidates))
    }

    /// Chooses the node to connect to among the nodes a name points at: one
    /// that is online and not paused first, then unpaused over paused, then
    /// the better path, then the lower round trip.
    ///
    /// The choice is made on every call, so a target that went away or a name
    /// that was moved takes effect on the next connection.
    fn pick_candidate(&self, map: &Netmap, candidates: &[NodeId]) -> NodeId {
        if candidates.len() == 1 {
            return candidates[0];
        }
        let rank = |key: &NodeId| {
            let peer = map.peers.iter().find(|peer| peer.key == *key);
            let online = peer.is_some_and(|peer| peer.online && !peer.paused);
            let unpaused = peer.is_some_and(|peer| !peer.paused);
            let path = self.path_info(*key);
            (
                !online,
                !unpaused,
                path_rank(path.as_ref().map(|info| &info.kind), || {
                    let path = read(&self.inner.path);
                    path.as_ref().is_some_and(|path| path.has_direct_path(*key))
                }),
                path.and_then(|info| info.rtt_ms).unwrap_or(u32::MAX),
            )
        };
        candidates
            .iter()
            .copied()
            .min_by_key(rank)
            .unwrap_or(candidates[0])
    }

    /// A snapshot of the node for status output.
    pub fn status(&self) -> Status {
        let state = self.inner.connection.borrow().clone();
        let registered = read(&self.inner.registered).clone();
        let map = self.netmap();
        let ip6 = map.as_ref().map(|map| map.self_node.ip6);
        let network = map
            .as_ref()
            .map(|map| map.network.clone())
            .or_else(|| registered.as_ref().map(|result| result.network.clone()));
        let session = read(&self.inner.network).clone();
        let peers = map
            .as_ref()
            .map(|map| {
                map.peers
                    .iter()
                    .map(|peer| PeerStatus {
                        peer: PeerInfo::from_peer(peer),
                        online: peer.online,
                        paused: peer.paused,
                        path: self.path_info(peer.key),
                        kx: session
                            .as_ref()
                            .and_then(|session| session.path_info(peer.key))
                            .and_then(|path| path.kx),
                        services: peer.services.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Status {
            state,
            node_id: self.inner.node_id(),
            name: registered.as_ref().map(|result| result.name.clone()),
            renamed_from: registered.as_ref().and_then(|result| {
                let requested = self.inner.requested_name.as_ref()?;
                (*requested != result.name).then(|| requested.clone())
            }),
            ip6,
            network,
            map_version: self.map_version(),
            control_kx: lock(&self.inner.control_kx).clone(),
            network_name: registered
                .as_ref()
                .and_then(RegisterResult::display_network_name),
            notice: registered.as_ref().and_then(RegisterResult::display_notice),
            update_available: registered
                .as_ref()
                .and_then(|result| result.newer_version(latchet_proto::naming::PRODUCT_VERSION)),
            peers,
        }
    }

    /// The path the node currently uses for one peer, when it knows one.
    fn path_info(&self, peer: NodeId) -> Option<PathInfo> {
        let path = read(&self.inner.path);
        path.as_ref()?.path_info(*peer.as_bytes())
    }

    /// Reports that the host's network changed.
    ///
    /// Desktop and server hosts do not need this: the node watches the
    /// kernel's own notifications. It is for hosts that hear about a change
    /// first, such as a mobile operating system's connectivity callback. The
    /// node re-registers with its relays and probes its peers again at once.
    /// Does nothing before the node is up.
    pub fn network_changed(&self) {
        if let Some(path) = read(&self.inner.path).as_ref() {
            path.network_changed();
        }
    }

    /// Controls how the node manages background activity and radio wakeups.
    ///
    /// For mobile hosts. A node that is never told keeps the desktop and
    /// server behaviour. `Foreground` and `Background` enable flow-aware probing
    /// and NAT-measured relay keepalives; `Background` also closes idle
    /// connections. `Silent` notifies the control plane to mark this node
    /// paused, disconnects control, relays and peers cleanly, and stops all
    /// timers so zero packets are emitted until leaving `Silent`. Leaving
    /// `Silent` reconnects immediately without reconnect backoff.
    pub fn set_power_mode(&self, mode: path::PowerMode) {
        let silent = mode == path::PowerMode::Silent;
        *lock(&self.inner.power_mode) = Some(mode);
        let changed = self.inner.silent.send_if_modified(|current| {
            if *current == silent {
                false
            } else {
                *current = silent;
                true
            }
        });
        if changed && !silent {
            let _ = self.inner.dirty_services.try_send(());
        }
        self.apply_power_mode(mode);
    }

    fn apply_power_mode(&self, mode: path::PowerMode) {
        let silent = mode == path::PowerMode::Silent;
        let active_connections = read(&self.inner.network)
            .as_ref()
            .map(|session| {
                let count = session.stats().connections;
                session.set_paused(silent);
                session.set_close_idle(mode == path::PowerMode::Background);
                count
            })
            .unwrap_or(0);
        let has_control = if let Some(handle) = self.inner.control_handle() {
            handle.set_paused(silent);
            true
        } else {
            false
        };
        if let Some(path) = read(&self.inner.path).as_ref() {
            if silent && active_connections > 0 && has_control {
                // Keep direct and relay sends briefly available until ControlState::Paused
                // so QUIC close frames flush to peers before pausing the path layer.
                path.quiesce_for_pause();
            } else {
                path.set_power_mode(mode);
            }
        }
    }

    /// The power state of the path layer, for measuring it in tests. None
    /// until the node has started its path layer.
    #[doc(hidden)]
    pub fn power_status(&self) -> Option<path::PowerStatus> {
        read(&self.inner.path)
            .as_ref()
            .map(|path| path.power_status())
    }

    /// A snapshot of UDP drops since the node started.
    pub fn stats(&self) -> NodeStats {
        self.inner.udp_drops.snapshot()
    }

    /// The direct path probe counters, for measuring probe traffic in tests.
    /// None until the node has started its path layer.
    #[doc(hidden)]
    pub fn path_stats(&self) -> Option<path::direct::Stats> {
        read(&self.inner.path)
            .as_ref()
            .map(|path| path.direct_stats())
    }

    /// Multihop path selection and failover counters, for diagnostics and tests.
    #[doc(hidden)]
    pub fn multihop_stats(&self) -> Option<path::multihop::MultihopStats> {
        read(&self.inner.path)
            .as_ref()
            .map(|path| path.multihop_stats())
    }

    /// Installs the daemon-only peer-relay host hook on this node.
    #[cfg(feature = "daemon")]
    pub fn install_peer_relay_host(&self, host: Arc<dyn path::peer_relay::PeerRelayHost>) {
        *write(&self.inner.peer_relay_host) = Some(host.clone());
        if let Some(path) = read(&self.inner.path).as_ref() {
            path.install_peer_relay_host(host);
        }
    }

    /// Builds and installs a daemon-only peer-relay host using this node's Ed25519
    /// identity without exposing the raw seed outside the constructor closure.
    #[cfg(feature = "daemon")]
    pub fn install_peer_relay_host_with<F>(&self, build: F)
    where
        F: FnOnce(NodeId, &[u8; 32]) -> Arc<dyn path::peer_relay::PeerRelayHost>,
    {
        let host = build(self.inner.node_id(), &self.inner.identity.to_seed());
        self.install_peer_relay_host(host);
    }

    /// True unless the current control connection returned `unknown_method` on `set_peer_relay`.
    pub fn peer_relay_server_supported(&self) -> bool {
        self.inner
            .peer_relay_server_supported
            .load(Ordering::Acquire)
    }

    /// Sets whether this node offers to host peer relays for other nodes in the network.
    ///
    /// Defaults to `false` (SDK/client-only). The CLI daemon enables it unless opted out locally.
    /// Turning this off immediately clears all hosted peer-relay sessions (`<= 1 s`).
    #[cfg(feature = "daemon")]
    pub fn set_peer_relay_offer_host(&self, offer_host: bool) {
        self.inner
            .peer_relay_offer_host
            .store(offer_host, Ordering::Release);
        if !offer_host {
            if let Some(path) = read(&self.inner.path).as_ref() {
                path.clear_peer_relay_host_sessions();
            }
        }
        self.inner.mark_peer_relay_dirty();
    }

    /// True when local configuration allows offering to host peer relays.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_offer_host(&self) -> bool {
        self.inner.peer_relay_offer_host.load(Ordering::Acquire)
    }

    /// Latest `host_allowed` value received from the control plane.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_host_allowed(&self) -> bool {
        read(&self.inner.path)
            .as_ref()
            .is_some_and(|path| path.peer_relay_host_allowed())
    }

    /// True once at least one `peer_relays` event has been applied on the current connection.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_event_received(&self) -> bool {
        read(&self.inner.path)
            .as_ref()
            .is_some_and(|path| path.peer_relay_event_received())
    }

    /// Aggregate statistics from the installed daemon peer-relay host, or `None` for client-only nodes.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_host_stats(&self) -> Option<path::peer_relay::PeerRelayHostStats> {
        read(&self.inner.path)
            .as_ref()
            .and_then(|path| path.peer_relay_host_stats())
    }

    /// On-demand QUIC path statistics for a peer connection, enabled only in probe builds.
    #[doc(hidden)]
    #[cfg(feature = "transport-probe")]
    pub fn probe_peer_stats(&self, peer: NodeId) -> Option<crate::session::PeerTransportStats> {
        read(&self.inner.network)
            .as_ref()?
            .peer_transport_stats(peer.as_bytes())
    }

    /// Records a UDP drop and publishes it to local observers.
    #[doc(hidden)]
    pub fn record_udp_drop(&self, reason: UdpDropReason, peer: Option<NodeId>, port: Option<u16>) {
        self.inner.udp_drops.record(reason);
        self.inner.emit(NodeEvent::UdpDrop {
            reason,
            peer,
            port,
            ts: unix_now(),
        });
    }

    /// Subscribes to the node's event stream.
    pub fn events(&self) -> EventStream {
        EventStream {
            receiver: self.inner.events.subscribe(),
            connection: self.inner.connection.subscribe(),
        }
    }

    /// Records one connection event for the server and for local observers.
    ///
    /// The session layer calls this for every access decision it makes. Events
    /// are advisory: a full queue drops them instead of stalling the data path.
    pub fn record_connection_event(&self, event: ConnectionEvent) {
        self.inner.record_event(event);
    }

    /// Emits one local event on the node's event stream.
    pub(crate) fn emit_event(&self, event: NodeEvent) {
        self.inner.emit(event);
    }

    /// A weak handle for a layer the node owns.
    pub(crate) fn downgrade(&self) -> WeakNode {
        WeakNode(Arc::downgrade(&self.inner))
    }

    /// Serves the public ingress entries of the network map.
    ///
    /// The network map decides what is published; a node without the `gateway`
    /// tag receives no entry and this call opens nothing. Calling it twice is a
    /// no-op, so an embedding application can enable the mode from either the
    /// configuration or an explicit call.
    pub fn start_gateway(&self) -> Result<(), ErrorObject> {
        let mut slot = write(&self.inner.gateway_stop);
        if slot.is_some() {
            return Ok(());
        }
        let gateway = Gateway::start(self.downgrade())?;
        *slot = Some(Box::new(move || gateway.shutdown()));
        Ok(())
    }

    /// Starts the path layer and the session layer on top of it.
    ///
    /// Called once, after the first network map is in force: the path layer needs
    /// the map's relays and ticket, and the session layer needs the peer list.
    fn start_network(&self) -> Result<(), ErrorObject> {
        let server_keys = Arc::clone(&self.inner.server_keys);
        let path_config = path::Config {
            dual_stack: host_has_ipv6_address(),
            proxy: self.inner.proxy.clone(),
            ..path::Config::default()
        };
        #[cfg(feature = "transport-probe")]
        let path = PathLayer::bind_with_probe(
            self.inner.identity.clone(),
            server_keys,
            path_config,
            self.inner.probe_transport,
        );
        #[cfg(not(feature = "transport-probe"))]
        let path = PathLayer::bind(self.inner.identity.clone(), server_keys, path_config);
        let path = path.map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The peer network could not start: {error}."),
            )
        })?;
        let (shutdown, shutdown_rx) = watch::channel(false);
        // The whole per-packet path can live on one dedicated thread: path
        // receive, the QUIC engine's drivers and the session tasks. The
        // application keeps its own runtime. This is opt-in; the default path
        // runs on the caller's runtime exactly as before.
        let plane = if self.inner.data_plane_thread {
            match path.clone().start_on(shutdown_rx) {
                Ok(plane) => Some(plane),
                Err(error) => {
                    return Err(ErrorObject::new(
                        ErrorCode::IoError,
                        format!("The data plane could not start: {error}."),
                    ))
                }
            }
        } else {
            path.clone().start(shutdown_rx);
            None
        };
        *write(&self.inner.path) = Some(path.clone());
        *write(&self.inner.path_shutdown) = Some(shutdown);
        *write(&self.inner.data_plane) = plane.clone();
        path.set_peer_relay_wake_sink(
            self.inner.peer_relay_wakes.clone(),
            self.inner.dirty_services.clone(),
        );
        #[cfg(feature = "daemon")]
        if let Some(host) = read(&self.inner.peer_relay_host).clone() {
            path.install_peer_relay_host(host);
        }
        // Applying the map registers every visible peer with the QUIC facing
        // socket and loads the relay ticket, so it happens before the session
        // layer can accept anything.
        self.add_netmap_sink(Arc::new(PathSink { path: path.clone() }));
        if let Some(ev) = lock(&self.inner.last_peer_relays).take() {
            path.on_peer_relays_event(ev);
        }
        self.attach_socket(path.socket())?;
        // The cross-organization gate of a connector: load the directory once,
        // install it on the session layer, and keep re-reading it so new
        // authorizations, revocations and expiries take effect well inside the
        // specification's five second budget.
        #[cfg(feature = "cross-org")]
        if let Some(dir) = self.inner.cross_org_dir.clone() {
            let session = read(&self.inner.network).clone();
            let Some(session) = session else {
                return Err(ErrorObject::new(
                    ErrorCode::Internal,
                    "Cross-organization mode could not start because the peer network is not running.",
                ));
            };
            let (customer_network, vendor_network) = crate::cross_org::read_network_pair(&dir)?;
            let gate = crate::cross_org::CrossOrgGate::load(
                &dir,
                self.inner.node_id(),
                customer_network,
                vendor_network,
            )?;
            session.enable_cross_org(gate.clone());
            let task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(crate::cross_org::WATCH_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticker.tick().await;
                    // A transient directory error keeps the last accepted set
                    // in force; the next tick retries.
                    let _ = gate.reload();
                }
            });
            self.inner
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(task);
        }
        #[cfg(not(feature = "cross-org"))]
        if self.inner.cross_org_dir.is_some() {
            return Err(ErrorObject::new(
                ErrorCode::Unsupported,
                "The cross-organization mode is not enabled in this build.",
            ));
        }
        // The path layer asks the session layer which connected peers carry a
        // flow; the weak reference keeps the two layers from owning each other.
        if let Some(session) = read(&self.inner.network).clone() {
            let session_flows = Arc::downgrade(&session);
            path.set_flow_query(Arc::new(move |peer| {
                session_flows
                    .upgrade()
                    .is_some_and(|session| session.has_active_flow(peer))
            }));
            let session_routes = Arc::downgrade(&session);
            path.set_route_hook(Arc::new(move |peer, change| {
                if let Some(session) = session_routes.upgrade() {
                    session.route_changed(peer, change);
                }
            }));
            let session_stats = Arc::downgrade(&session);
            path.set_quic_stats_query(Arc::new(move |peer| {
                session_stats.upgrade()?.peer_quic_stats(peer)
            }));
        }
        let power_mode = *lock(&self.inner.power_mode);
        if let Some(mode) = power_mode {
            self.apply_power_mode(mode);
        }
        // A connector must start refusing requests before it serves routes.
        #[cfg(feature = "router")]
        if self.inner.router.load(Ordering::Acquire) {
            if let Some(enable) = self.inner.router_enabler {
                if let Some(session) = read(&self.inner.network).clone() {
                    #[cfg(feature = "daemon")]
                    if let Some(ranges) = &self.inner.router_ranges {
                        session.restrict_router(ranges.clone());
                    }
                    enable(&session);
                }
            }
        }
        self.spawn_endpoint_publisher(path);
        Ok(())
    }

    /// Publishes this node's candidates and home relay, and reports path changes.
    fn spawn_endpoint_publisher(&self, path: Arc<PathLayer>) {
        let inner = self.inner.clone();
        let task = tokio::spawn(boxed(async move {
            let mut relays = path.home_relay_watch();
            let mut silent = inner.silent.subscribe();
            let mut states = inner.connection.subscribe();
            let mut ticker = tokio::time::interval(ENDPOINT_REFRESH);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut published: Option<(Vec<Endpoint>, Option<RelayId>)> = None;
            let mut paths: HashMap<[u8; 32], PathInfo> = HashMap::new();
            loop {
                if *silent.borrow_and_update() {
                    published = None;
                    paths.clear();
                    if silent.changed().await.is_err() || inner.is_stopped() {
                        return;
                    }
                    continue;
                }
                tokio::select! {
                    _ = ticker.tick() => {}
                    changed = relays.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    changed = states.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        // A primary probe can replace a registered connection directly.
                        published = None;
                        inner.paths_report_reset.store(true, Ordering::Release);
                        if !states.borrow_and_update().is_registered() {
                            continue;
                        }
                    }
                    changed = silent.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        continue;
                    }
                }
                if inner.is_stopped() {
                    return;
                }
                if *silent.borrow_and_update() {
                    continue;
                }
                if let Some(lock) = write(&inner.lock).as_mut() {
                    lock.warn_if_policy_expiring(unix_now());
                }
                let candidates = path.candidates().await;
                let home = path.home_relay();
                let snapshot = (candidates.clone(), home.clone());
                report_path_changes(&inner, &path, &mut paths);
                if inner.peer_relay_server_supported.load(Ordering::Acquire) {
                    inner.paths_report_dirty.store(true, Ordering::Release);
                    let _ = inner.dirty_services.try_send(());
                }
                if published.as_ref() == Some(&snapshot) {
                    continue;
                }
                let Some(handle) = inner.control_handle() else {
                    continue;
                };
                match handle.set_endpoints(candidates, home).await {
                    Ok(()) => published = Some(snapshot),
                    Err(error) if error.code == ErrorCode::RateLimited => {
                        debug!("publishing the candidates was rate limited; retrying");
                    }
                    Err(error) => {
                        debug!(%error, "publishing the candidates failed");
                    }
                }
            }
        }));
        lock(&self.inner.tasks).push(task);
    }

    /// Publishes a port to the network map.
    pub fn publish_service(&self, proto: Proto, port: u16) {
        if lock(&self.inner.services)
            .insert((proto, port), true)
            .is_none()
        {
            self.inner.mark_services_dirty();
        }
    }

    /// Stops publishing a port.
    pub fn withdraw_service(&self, proto: Proto, port: u16) {
        if lock(&self.inner.services).remove(&(proto, port)).is_some() {
            self.inner.mark_services_dirty();
        }
    }

    /// Records whether the local service behind a published port is reachable.
    ///
    /// Called by the helper's periodic probe. Only a change is published, so a
    /// steady service costs one probe connection per interval and no control
    /// traffic.
    fn set_service_health(&self, proto: Proto, port: u16, available: bool) {
        let mut services = lock(&self.inner.services);
        let Some(current) = services.get_mut(&(proto, port)) else {
            // The port was withdrawn while the probe was in flight.
            return;
        };
        if *current == available {
            return;
        }
        *current = available;
        drop(services);
        self.inner.mark_services_dirty();
    }

    /// Registers a layer that must see every applied network map.
    pub(crate) fn add_netmap_sink(&self, sink: Arc<dyn NetmapSink>) {
        let _lock = read(&self.inner.lock);
        if let Some(map) = self.netmap() {
            sink.apply_netmap(&map);
        }
        write(&self.inner.sinks).push(sink);
    }

    /// Starts the session layer on top of the path layer's socket.
    ///
    /// The caller owns the socket: the path layer decides which real path every
    /// datagram leaves on, and the session layer only sees one stable address per
    /// peer. Called once, after the first network map is in force.
    pub fn attach_socket(&self, socket: Arc<PeerSocket>) -> Result<(), ErrorObject> {
        let map = self.netmap().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::PeerUnreachable,
                "This node has no network map yet.",
            )
        })?;
        let (sender, receiver) = watch::channel(map);
        let session = SessionLayer::new_on_with_admission(
            self.inner.identity.clone(),
            socket,
            receiver,
            read(&self.inner.data_plane).clone(),
            self.inner.session_admission.clone(),
            Some(self.inner.foreign.clone()),
        )
        .map_err(session_error)?;
        let node = self.downgrade();
        session.set_udp_drop_reporter(Arc::new(move |reason, peer, port| {
            if let Some(node) = node.upgrade() {
                node.record_udp_drop(reason, peer, port);
            }
        }));
        self.add_netmap_sink(Arc::new(SessionSink { sender }));
        let events = session.connection_events();
        let inner = self.inner.clone();
        lock(&self.inner.tasks).push(tokio::spawn(boxed(forward_connection_events(
            inner, events,
        ))));
        *write(&self.inner.network) = Some(session);
        Ok(())
    }

    /// Publishes a TCP port on this node and accepts network connections on it.
    ///
    /// The call returns once the control plane acknowledged the publication, so a
    /// peer that dials immediately afterwards does not race the network map.
    pub async fn listen_tcp(&self, port: u16) -> Result<TcpListener, ErrorObject> {
        self.publish_listener(port, None).await
    }

    async fn publish_listener(
        &self,
        port: u16,
        backend: Option<crate::services::LocalTarget>,
    ) -> Result<TcpListener, ErrorObject> {
        let session = self.session()?;
        let listener = match backend {
            Some(target) => session.listen_backend(port, target),
            None => session.listen_tcp(port),
        }
        .map_err(session_error)?;
        // The publication follows the listener; a listener that could not be
        // registered never shows up in the map.
        self.publish_service(Proto::Tcp, port);
        if let Err(error) = self.flush_services().await {
            // The port is not published, so it must not stay advertised in the
            // local set either: a peer would be told about a port this node
            // cannot serve.
            self.withdraw_service(Proto::Tcp, port);
            return Err(error);
        }
        Ok(listener)
    }

    /// Sends the current published port list and waits for the acknowledgement.
    async fn flush_services(&self) -> Result<(), ErrorObject> {
        let mut attempts = 0u32;
        // The connection is replaced when the way to the server changes, which is
        // common right after a join. What is published meanwhile waits for the next
        // one. A node that has been offline for longer says so at once.
        let replaced = match &*self.inner.connection.borrow() {
            ConnectionState::Registered => true,
            ConnectionState::Connecting => read(&self.inner.registered).is_some(),
            ConnectionState::Reconnecting { attempt, .. } => {
                *attempt <= 2 && read(&self.inner.registered).is_some()
            }
            _ => false,
        };
        let again_until = replaced.then(|| Instant::now() + REPLACED_CONNECTION_WAIT);
        loop {
            let Some(handle) = self.inner.control_handle() else {
                return Err(ErrorObject::new(
                    ErrorCode::ControlUnavailable,
                    "The node is not connected to its control plane.",
                ));
            };
            match handle
                .set_services(self.inner.services_snapshot(), self.inner.offers_snapshot())
                .await
            {
                Ok(()) => return Ok(()),
                Err(error) if error.code == ErrorCode::RateLimited && attempts < 2 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(error)
                    if error.code == ErrorCode::ControlUnavailable
                        && again_until.is_some_and(|until| Instant::now() < until) =>
                {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Opens a TCP connection to `port` on `peer`.
    pub async fn dial_tcp(&self, peer: NodeId, port: u16) -> Result<TcpStream, ErrorObject> {
        let session = self.session()?;
        session
            .dial_tcp(peer, port)
            .await
            .map_err(|error| self.dial_error(peer, error))
    }

    /// Why a dial that reached nobody failed. The map is read after the
    /// attempt, so a map that was stale when it started costs nothing: the
    /// dial is always tried.
    fn dial_error(&self, peer: NodeId, error: SessionError) -> ErrorObject {
        matches!(
            error.code(),
            ErrorCode::Timeout | ErrorCode::PeerUnreachable
        )
        .then(|| self.netmap().and_then(|map| offline_peer(&map, peer)))
        .flatten()
        .unwrap_or_else(|| session_error(error))
    }

    /// Opens a single replica stream. The caller owns the failover budget.
    pub async fn dial_replica(&self, peer: NodeId, port: u16) -> Result<TcpStream, ErrorObject> {
        self.session()?
            .dial_replica(peer, port)
            .await
            .map_err(|error| replica_error(peer, error))
    }

    /// Opens a TCP connection to an external target through a router node.
    ///
    /// The caller names the router; the target may be an address or a host name.
    /// A host name is resolved by the router exactly once, and every address the
    /// route covers is tried in order. The call fails locally, before any stream
    /// is opened, when the router does not advertise the capability or when this
    /// node's own route list does not cover the target.
    pub async fn dial_tcp_via(
        &self,
        router: impl Into<Target>,
        target: &str,
        port: u16,
    ) -> Result<TcpStream, ErrorObject> {
        self.dial_tcp_via_target(router.into(), target, port).await
    }

    #[inline(never)]
    async fn dial_tcp_via_target(
        &self,
        router: Target,
        target: &str,
        port: u16,
    ) -> Result<TcpStream, ErrorObject> {
        let router = self.resolve(&router)?;
        let target = routed_target(target)?;
        let session = self.session()?;
        session
            .dial_tcp_via(router, target, port)
            .await
            .map_err(session_error)
    }

    /// Opens a TCP connection to an external target through an explicit list of
    /// routers in order, running `via_failover` when multiple routers are given.
    pub async fn dial_tcp_via_routers(
        &self,
        routers: &[NodeId],
        target: &str,
        port: u16,
    ) -> Result<TcpStream, ErrorObject> {
        let target = routed_target(target)?;
        let session = self.session()?;
        session
            .dial_tcp_via_routers(routers, target, port)
            .await
            .map_err(session_error)
    }

    /// Opens a UDP association to an external target through a router node.
    ///
    /// The association is one flow: every datagram goes to the first address the
    /// route allows, and the router filters the addresses exactly as it does for
    /// TCP.
    pub async fn dial_udp_via(
        &self,
        router: impl Into<Target>,
        target: &str,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        self.dial_udp_via_target(router.into(), target, port).await
    }

    #[inline(never)]
    async fn dial_udp_via_target(
        &self,
        router: Target,
        target: &str,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        let router = self.resolve(&router)?;
        let target = routed_target(target)?;
        let session = self.session()?;
        session
            .associate_udp_via(router, target, port)
            .await
            .map(UdpSocket::new)
            .map_err(session_error)
    }

    /// Opens a UDP association to an external target through an explicit list of
    /// routers in order, running `via_failover` when multiple routers are given.
    pub async fn dial_udp_via_routers(
        &self,
        routers: &[NodeId],
        target: &str,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        let target = routed_target(target)?;
        let session = self.session()?;
        session
            .associate_udp_via_routers(routers, target, port)
            .await
            .map(UdpSocket::new)
            .map_err(session_error)
    }

    /// Sends one unprivileged ICMPv4 echo to an external target through a router node.
    #[cfg(feature = "routed-icmp")]
    pub async fn icmp_echo_via(
        &self,
        router: impl Into<Target>,
        target: &str,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpEchoOutcome, ErrorObject> {
        self.icmp_echo_via_target(router.into(), target, id, seq, payload)
            .await
    }

    /// Sends one unprivileged ICMPv4 echo to an external target through an
    /// explicit list of routers in order, running `via_failover` when multiple
    /// routers are given.
    #[cfg(feature = "routed-icmp")]
    pub async fn icmp_echo_via_routers(
        &self,
        routers: &[NodeId],
        target: &str,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpEchoOutcome, ErrorObject> {
        let target = routed_target(target)?;
        let session = self.session()?;
        session
            .icmp_echo_via_routers(routers, target, id, seq, payload)
            .await
            .map_err(session_error)
    }

    #[cfg(feature = "routed-icmp")]
    #[inline(never)]
    async fn icmp_echo_via_target(
        &self,
        router: Target,
        target: &str,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpEchoOutcome, ErrorObject> {
        match self
            .icmp_probe_via_target(router, target, id, seq, None, payload)
            .await?
        {
            crate::sys::IcmpProbeOutcome::Reply { rtt, payload } => {
                Ok(crate::sys::IcmpEchoOutcome { rtt, payload })
            }
            crate::sys::IcmpProbeOutcome::TimeExceeded { .. } => Err(ErrorObject::new(
                ErrorCode::PeerUnreachable,
                "ICMP echo expired in transit.",
            )),
        }
    }

    /// Sends one routed ICMP echo or TTL-limited traceroute probe through `router`.
    #[cfg(feature = "routed-icmp")]
    pub async fn icmp_probe_via(
        &self,
        router: impl Into<Target>,
        target: &str,
        id: u16,
        seq: u16,
        ttl: Option<u8>,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpProbeOutcome, ErrorObject> {
        self.icmp_probe_via_target(router.into(), target, id, seq, ttl, payload)
            .await
    }

    #[cfg(feature = "routed-icmp")]
    #[inline(never)]
    async fn icmp_probe_via_target(
        &self,
        router: Target,
        target: &str,
        id: u16,
        seq: u16,
        ttl: Option<u8>,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpProbeOutcome, ErrorObject> {
        let router = self.resolve(&router)?;
        let target = routed_target(target)?;
        let session = self.session()?;
        session
            .icmp_probe_via(router, target, id, seq, ttl, payload)
            .await
            .map_err(session_error)
    }

    /// Opens a TCP connection to an overlay peer or a routed target by address.
    ///
    /// If more than one destination matches, use [Self::dial_tcp_via] to choose
    /// a router or [Self::dial_tcp] to choose a peer by key.
    pub async fn dial_tcp_to(&self, target: Ipv4Addr, port: u16) -> Result<TcpStream, ErrorObject> {
        self.session()?
            .dial_tcp_to(target, port)
            .await
            .map_err(session_error)
    }

    /// Opens a UDP association to an overlay peer or a routed target by address.
    ///
    /// If more than one destination matches, use [Self::dial_udp_via] to choose
    /// a router or [Self::dial_udp] to choose a peer by key.
    pub async fn dial_udp_to(&self, target: Ipv4Addr, port: u16) -> Result<UdpSocket, ErrorObject> {
        self.session()?
            .associate_udp_to(target, port)
            .await
            .map(UdpSocket::new)
            .map_err(session_error)
    }

    /// Opens a TCP connection to an overlay peer by its derived IPv6 overlay address.
    pub async fn dial_tcp_to_v6(
        &self,
        target: std::net::Ipv6Addr,
        port: u16,
    ) -> Result<TcpStream, ErrorObject> {
        self.session()?
            .dial_tcp_to_v6(target, port)
            .await
            .map_err(session_error)
    }

    /// Opens a UDP association to an overlay peer by its derived IPv6 overlay address.
    pub async fn dial_udp_to_v6(
        &self,
        target: std::net::Ipv6Addr,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        self.session()?
            .associate_udp_to_v6(target, port)
            .await
            .map(UdpSocket::new)
            .map_err(session_error)
    }

    /// Opens a TCP connection to an overlay peer or routed target by IPv4 or IPv6 address.
    pub async fn dial_tcp_to_ip(
        &self,
        target: std::net::IpAddr,
        port: u16,
    ) -> Result<TcpStream, ErrorObject> {
        match target {
            std::net::IpAddr::V4(v4) => self.dial_tcp_to(v4, port).await,
            std::net::IpAddr::V6(v6) => self.dial_tcp_to_v6(v6, port).await,
        }
    }

    /// Opens a UDP association to an overlay peer or routed target by IPv4 or IPv6 address.
    pub async fn dial_udp_to_ip(
        &self,
        target: std::net::IpAddr,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        match target {
            std::net::IpAddr::V4(v4) => self.dial_udp_to(v4, port).await,
            std::net::IpAddr::V6(v6) => self.dial_udp_to_v6(v6, port).await,
        }
    }

    /// The routes this node may use, as the network map compiled them.
    ///
    /// A node that no route names sees an empty list: routes are not visible to
    /// nodes they do not apply to.
    pub fn routes(&self) -> Vec<RouteOut> {
        self.netmap()
            .and_then(|map| map.self_node.routes_out.clone())
            .unwrap_or_default()
    }

    /// The exit node that new connections to public addresses use now: the
    /// `chosen` one, or else the first that can take a request.
    #[cfg(feature = "routed-icmp")]
    pub fn exit_router(&self, chosen: Option<NodeId>) -> Option<NodeId> {
        read(&self.inner.network).as_ref()?.exit_router(chosen)
    }

    /// Asks that exit node for the addresses of a name, see
    /// [SessionLayer::exit_lookup](crate::session::SessionLayer::exit_lookup).
    #[cfg(feature = "routed-icmp")]
    pub async fn exit_lookup(
        &self,
        router: NodeId,
        name: latchet_proto::session::LookupName,
        within: Duration,
    ) -> Result<
        (
            latchet_proto::session::LookupReply,
            crate::session::AnsweredOn,
        ),
        ErrorObject,
    > {
        let session = self.session()?;
        let answer = session.exit_lookup(router, name, within).await;
        answer.map_err(session_error)
    }

    /// True while a request through this router of a route with standby
    /// routers failed recently and the router has not answered since.
    pub fn router_failed(&self, router: NodeId) -> bool {
        read(&self.inner.network)
            .as_ref()
            .is_some_and(|session| session.router_failed(router))
    }

    /// The directory this node keeps its state in, or `None` for a node that
    /// only lives in memory.
    pub fn state_dir(&self) -> Option<&std::path::Path> {
        self.inner.location.path()
    }

    /// True when this node serves routed requests.
    pub fn is_router(&self) -> bool {
        self.inner.router.load(Ordering::Acquire)
    }

    /// Switches the router role on or off while the node runs.
    ///
    /// The node stops or starts answering routed requests at once, the choice
    /// is saved in the state directory so a restart keeps it, and the control
    /// plane is told so the routes through this node can show whether it has
    /// consented. Switching on grants nothing by itself: only a route the
    /// administrator approved for this node carries traffic.
    ///
    /// The local switch and the saved choice do not depend on the control
    /// plane: when it cannot be reached the call still succeeds, and the node
    /// tells it at its next registration.
    #[cfg(feature = "router")]
    pub fn set_router(&self, enabled: bool) -> Result<(), ErrorObject> {
        // The file also holds the daemon's other settings; only this one changes.
        let mut preferences = state::load_preferences(&self.inner.location)?;
        if enabled && preferences.cross_org && self.inner.cross_org_dir.is_none() {
            return Err(connector_without_grants());
        }
        self.inner.router.store(enabled, Ordering::Release);
        if let Some(session) = read(&self.inner.network).clone() {
            session.set_router(enabled);
        }
        preferences.router = enabled;
        state::save_preferences(&self.inner.location, &preferences)?;
        self.inner.mark_services_dirty();
        Ok(())
    }

    /// The local service helpers of this node, created lazily once its peer network is running.
    pub(crate) fn services(&self) -> Result<Arc<Services>, ErrorObject> {
        if let Some(services) = self.inner.service_helpers.get() {
            return Ok(Arc::clone(services));
        }
        if read(&self.inner.network).is_none() {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "The node's peer network is not running.",
            ));
        }
        Ok(Arc::clone(self.inner.service_helpers.get_or_init(|| {
            Arc::new(Services::new(Arc::new(ServiceNode {
                inner: Arc::downgrade(&self.inner),
            })))
        })))
    }

    /// Publishes an overlay port and forwards every connection to a local service.
    ///
    /// The port is published with the control plane before the call returns, so a
    /// peer that dials right after it does not race the network map. Dropping the
    /// returned handle closes the listener and unpublishes the port.
    pub async fn expose_tcp(
        &self,
        port: u16,
        local: impl Into<String>,
    ) -> Result<crate::services::ExposeHandle, ErrorObject> {
        self.expose_tcp_inner(port, local.into()).await
    }

    #[inline(never)]
    async fn expose_tcp_inner(
        &self,
        port: u16,
        local: String,
    ) -> Result<crate::services::ExposeHandle, ErrorObject> {
        let local = crate::services::parse_target(&local, "The local service address")?;
        let services = self.services()?;
        let listener = self.publish_listener(port, Some(local.clone())).await?;
        Ok(services.expose_tcp(listener, port, local))
    }

    /// Same as [Node::expose_tcp], with explicit options.
    ///
    /// Apart from what [ExposeOptions] says, everything, including publication
    /// and whois, is identical to [Node::expose_tcp].
    #[cfg(feature = "daemon")]
    pub async fn expose_tcp_with_options(
        &self,
        port: u16,
        local: impl Into<String>,
        options: ExposeOptions,
    ) -> Result<crate::services::ExposeHandle, ErrorObject> {
        self.expose_tcp_with_options_inner(port, local.into(), options)
            .await
    }

    #[cfg(feature = "daemon")]
    #[inline(never)]
    async fn expose_tcp_with_options_inner(
        &self,
        port: u16,
        local: String,
        options: ExposeOptions,
    ) -> Result<crate::services::ExposeHandle, ErrorObject> {
        let local = crate::services::parse_target(&local, "The local service address")?;
        let services = self.services()?;
        let listener = self.publish_listener(port, Some(local.clone())).await?;
        Ok(services.expose_tcp_options(listener, port, local, options))
    }

    /// Publishes every TCP port of this machine that is not published on its own,
    /// each forwarded to the same port of 127.0.0.1.
    ///
    /// The network policy still applies. A port nothing listens on is refused
    /// like an unpublished one, and so are the ports this node's own forwards and
    /// proxies listen on. The ports do not appear in the network map: a peer has
    /// to know the port it wants.
    #[cfg(feature = "daemon")]
    pub fn expose_all_tcp(&self) -> Result<crate::services::ExposeAllHandle, ErrorObject> {
        let services = self.services()?;
        let listener = self.session()?.listen_any_tcp().map_err(session_error)?;
        Ok(services.expose_all_tcp(listener))
    }

    /// Listens on a local address and forwards every connection into the network.
    ///
    /// The target is resolved once, so a typo fails here instead of on the first
    /// connection. Dropping the handle stops new connections; established ones
    /// continue.
    pub async fn forward_tcp(
        &self,
        listen: impl Into<String>,
        target: impl Into<Target>,
        port: u16,
    ) -> Result<crate::services::ForwardHandle, ErrorObject> {
        self.forward_tcp_inner(listen.into(), target.into(), port)
            .await
    }

    #[inline(never)]
    async fn forward_tcp_inner(
        &self,
        listen: String,
        target: Target,
        port: u16,
    ) -> Result<crate::services::ForwardHandle, ErrorObject> {
        let listen = crate::services::parse_endpoint(&listen, "The local listen address")?;
        self.resolve(&target)?;
        self.services()?.forward_tcp(listen, target, port).await
    }

    /// Like [`forward_tcp`](Self::forward_tcp); with `sources`, for a listener
    /// that other machines reach: only they may use it.
    #[cfg(feature = "daemon")]
    pub async fn forward_tcp_from(
        &self,
        listen: std::net::SocketAddr,
        target: impl Into<Target>,
        port: u16,
        sources: Option<Arc<crate::lan::Sources>>,
    ) -> Result<crate::services::ForwardHandle, ErrorObject> {
        let target = target.into();
        self.resolve(&target)?;
        self.services()?
            .forward_tcp_from(listen, target, port, sources)
            .await
    }

    /// Listens on a local address and forwards every connection through a router
    /// node to an external target.
    ///
    /// The router and the target are resolved once here, so a typo fails at
    /// start-up; the router still runs its own route checks on every connection.
    #[cfg(feature = "daemon")]
    pub async fn forward_tcp_via(
        &self,
        listen: impl Into<String>,
        router: impl Into<Target>,
        target: &str,
        port: u16,
    ) -> Result<crate::services::ForwardHandle, ErrorObject> {
        self.forward_tcp_via_inner(listen.into(), router.into(), target, port, None)
            .await
    }

    /// Like [`forward_tcp_via`](Self::forward_tcp_via); with `sources`, for a
    /// listener that other machines reach: only they may use it.
    #[cfg(feature = "daemon")]
    pub async fn forward_tcp_via_from(
        &self,
        listen: std::net::SocketAddr,
        router: impl Into<Target>,
        target: &str,
        port: u16,
        sources: Option<Arc<crate::lan::Sources>>,
    ) -> Result<crate::services::ForwardHandle, ErrorObject> {
        self.forward_tcp_via_inner(listen.to_string(), router.into(), target, port, sources)
            .await
    }

    #[cfg(feature = "daemon")]
    #[inline(never)]
    async fn forward_tcp_via_inner(
        &self,
        listen: String,
        router: Target,
        target: &str,
        port: u16,
        sources: Option<Arc<crate::lan::Sources>>,
    ) -> Result<crate::services::ForwardHandle, ErrorObject> {
        let listen = crate::services::parse_endpoint(&listen, "The local listen address")?;
        let router = self.resolve(&router)?;
        let target = routed_target(target)?;
        self.services()?
            .forward_tcp_via(listen, router, target, port, sources)
            .await
    }

    /// Listens on a local Unix stream socket and forwards into the network.
    ///
    /// The socket file is created with mode 0600, so only the user that runs the
    /// node can connect to it. The target is resolved once, so a typo fails here
    /// instead of on the first connection. Dropping the handle stops the
    /// listener and removes the socket file; on a platform without Unix sockets
    /// the call fails with the unsupported error and nothing is created.
    #[cfg(feature = "daemon")]
    pub async fn forward_unix(
        &self,
        path: impl Into<std::path::PathBuf>,
        target: impl Into<Target>,
        port: u16,
    ) -> Result<crate::services::UnixForwardHandle, ErrorObject> {
        self.forward_unix_inner(path.into(), target.into(), port)
            .await
    }

    #[cfg(feature = "daemon")]
    #[inline(never)]
    async fn forward_unix_inner(
        &self,
        path: std::path::PathBuf,
        target: Target,
        port: u16,
    ) -> Result<crate::services::UnixForwardHandle, ErrorObject> {
        self.resolve(&target)?;
        self.services()?.forward_unix(path, target, port).await
    }

    /// Starts the loopback HTTP CONNECT and SOCKS5 proxy for network services.
    ///
    /// The proxy listens on the loopback interface only and needs the random
    /// token in the returned URL, so no other local process can use it by
    /// accident. Dropping the value stops the proxy.
    pub async fn proxy(&self) -> Result<crate::services::ProxyUrl, ErrorObject> {
        self.services()?.proxy().await
    }

    /// Sets or clears the explicitly pinned exit router for default-route traffic.
    pub fn set_pinned_exit(&self, router: Option<NodeId>) {
        *self
            .inner
            .pinned_exit
            .write()
            .unwrap_or_else(|e| e.into_inner()) = router;
    }

    /// Returns the explicitly pinned exit router, if one is set.
    pub fn pinned_exit(&self) -> Option<NodeId> {
        *self
            .inner
            .pinned_exit
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Starts the token protected proxy on a chosen port and token; see
    /// [`crate::services::Services::proxy_with`].
    #[cfg(feature = "daemon")]
    pub async fn proxy_with(
        &self,
        port: u16,
        token: Option<String>,
    ) -> Result<crate::services::ProxyUrl, ErrorObject> {
        self.services()?.proxy_with(port, token).await
    }

    /// Maps the local source address of an exposed connection to its peer.
    ///
    /// The address is the one the local service saw as its peer when a
    /// connection arrived through an expose_tcp handle. An address this node never
    /// used for an exposed connection is reported as not found.
    pub fn whois(&self, peer_addr: SocketAddr) -> Result<PeerInfo, ErrorObject> {
        self.services()?.whois(peer_addr, None)
    }

    /// Like [Node::whois], but answers only when `local`, the address the local
    /// service accepted the connection on, matches as well.
    pub fn whois_on(
        &self,
        peer_addr: SocketAddr,
        local: SocketAddr,
    ) -> Result<PeerInfo, ErrorObject> {
        self.services()?.whois(peer_addr, Some(local))
    }

    /// Publishes a UDP port on this node and accepts datagrams on it.
    ///
    /// The call returns once the control plane acknowledged the publication.
    /// Dropping the listener unpublishes the port.
    pub async fn bind_udp(&self, port: u16) -> Result<UdpListener, ErrorObject> {
        let session = self.session()?;
        let services = self.services()?;
        let listener = session.listen_udp(port).map_err(session_error)?;
        let host = services.host();
        self.publish_service(Proto::Udp, port);
        if let Err(error) = self.flush_services().await {
            self.withdraw_service(Proto::Udp, port);
            return Err(error);
        }
        Ok(UdpListener::spawn(listener, port, host))
    }

    /// Opens a UDP association to `port` on `peer`.
    pub async fn dial_udp(&self, peer: NodeId, port: u16) -> Result<UdpSocket, ErrorObject> {
        let session = self.session()?;
        let association = session
            .associate_udp(peer, port)
            .await
            .map_err(|error| self.dial_error(peer, error))?;
        Ok(UdpSocket::new(association))
    }

    /// Round trips a cheap session message to `peer`.
    ///
    /// This opens the peer connection when there is none, so one call checks the
    /// path, the peer identity and its liveness. It does not test the path layer
    /// itself, which has its own probes.
    pub async fn ping(&self, peer: NodeId) -> Result<(), ErrorObject> {
        let session = self.session()?;
        session.ping(peer).await.map_err(session_error)
    }

    /// Mints a narrower, shorter lived join key for a child node and returns
    /// its token, optional parent-scoped `key_id`, and optional `expires_at`.
    ///
    /// A node can mint only when it joined with a delegable key, and only inside
    /// the scope a human set on that key. The server enforces the scope and
    /// refuses the call in a locked network.
    pub async fn mint_child_key(
        &self,
        tags: &[&str],
        ttl: Duration,
        max_uses: u32,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        self.mint_child(tags, ttl, max_uses, false).await
    }

    /// Mints a single-use join key for a persistent child node.
    ///
    /// A gateway that stands in for devices holds one persistent child per
    /// device: it stays a member across restarts until an administrator
    /// removes it or its parent. `admission` bounds how long the key may wait
    /// to be used, not how long the child lives. The parent's key must carry a
    /// persistent delegation scope; the server refuses the call otherwise and
    /// in a locked network.
    pub async fn mint_persistent_child_key(
        &self,
        tags: &[&str],
        admission: Duration,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        self.mint_child(tags, admission, 1, true).await
    }

    async fn mint_child(
        &self,
        tags: &[&str],
        ttl: Duration,
        max_uses: u32,
        persistent: bool,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        if self.netmap().is_none() {
            return Err(ErrorObject::new(
                ErrorCode::PeerUnreachable,
                "This node has no network map yet.",
            ));
        }
        if tags.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "At least one tag is required for a child node.",
            )
            .with_hint("Pass a non-empty subset of the tags this node's delegation allows."));
        }
        let mut parsed = Vec::with_capacity(tags.len());
        for text in tags {
            parsed.push(Tag::parse(text).map_err(|_| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{text:?} is not a valid tag."),
                )
                .with_hint("Use lowercase letters, digits and hyphens.")
            })?);
        }
        let ttl_secs = ttl.as_secs();
        if ttl_secs == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The lifetime must be at least one second.",
            )
            .with_hint(
                "Pass the lifetime of the child node, for example Duration::from_secs(600).",
            ));
        }
        if max_uses == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "max_uses must be at least one.",
            )
            .with_hint("Pass 1 unless the join key should admit several nodes."));
        }
        let handle = self.inner.control_handle().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "The control client is not running.",
            )
        })?;
        handle
            .mint_child_key(parsed, ttl_secs, max_uses, persistent)
            .await
    }

    /// Mints a narrower, shorter lived join key for a child node.
    ///
    /// A node can mint only when it joined with a delegable key, and only inside
    /// the scope a human set on that key. The server enforces the scope and
    /// refuses the call in a locked network.
    pub async fn mint_join_token(
        &self,
        tags: &[&str],
        ttl: Duration,
        max_uses: u32,
    ) -> Result<String, ErrorObject> {
        self.mint_child_key(tags, ttl, max_uses)
            .await
            .map(|result| result.token)
    }

    /// Revokes an unused child join key previously minted by this node.
    ///
    /// Revoking a key blocks further joins with that key and frees its unused
    /// delegation slot immediately; child nodes that already joined remain
    /// connected.
    pub async fn revoke_child_key(&self, key_id: &str) -> Result<(), ErrorObject> {
        let params = RevokeChildKeyParams {
            key_id: key_id.to_owned(),
        };
        if params.validate().is_err() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Invalid child key identifier.",
            )
            .with_hint("Pass the key_id returned by mint_child_key, for example \"k42\"."));
        }
        if self.netmap().is_none() {
            return Err(ErrorObject::new(
                ErrorCode::PeerUnreachable,
                "This node has no network map yet.",
            ));
        }
        let handle = self.inner.control_handle().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "The control client is not running.",
            )
        })?;
        handle.revoke_child_key(params.key_id).await
    }

    /// Submits an access request to the control plane for administrator review.
    pub async fn request_access(
        &self,
        params: RequestAccessParams,
    ) -> Result<RequestAccessResult, ErrorObject> {
        params.validate()?;
        let handle = self.inner.control_handle().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "The control client is not running.",
            )
        })?;
        handle.request_access(params).await
    }

    /// Queries this node's own access requests from the control plane.
    pub async fn list_access_requests(&self) -> Result<ListAccessRequestsResult, ErrorObject> {
        let handle = self.inner.control_handle().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "The control client is not running.",
            )
        })?;
        handle.list_access_requests().await
    }

    /// A node that was shut down says so, instead of reporting whatever part
    /// of it the call ran into first.
    fn check_running(&self) -> Result<(), ErrorObject> {
        if !self.inner.is_stopped() {
            return Ok(());
        }
        Err(
            ErrorObject::new(ErrorCode::Cancelled, "The node is already shut down.")
                .with_hint("Start a new node to connect again."),
        )
    }

    pub(crate) fn session(&self) -> Result<Arc<SessionLayer>, ErrorObject> {
        self.check_running()?;
        read(&self.inner.network).clone().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The node's peer network is not running.",
            )
        })
    }

    /// Changes how long a later [Node::shutdown] waits for in-flight data.
    ///
    /// The default is [DEFAULT_SHUTDOWN_TIMEOUT]; a zero duration restores the
    /// default so a shutdown can never be made to skip the wait entirely.
    pub fn set_shutdown_timeout(&self, timeout: Duration) {
        let millis = if timeout.is_zero() {
            DEFAULT_SHUTDOWN_TIMEOUT.as_millis() as u64
        } else {
            timeout.as_millis().min(u64::MAX as u128) as u64
        };
        self.inner
            .shutdown_timeout_ms
            .store(millis, Ordering::Release);
    }

    /// Stops the node. A memory-only node also attempts to log out.
    ///
    /// The node runs the stop itself. A caller that stops waiting (it drops
    /// this future, or wraps it in a timeout) gives up its wait only; the stop
    /// carries on, and a later call waits for that same stop instead of
    /// reporting success early.
    pub async fn shutdown(&self) -> Result<(), ErrorObject> {
        self.stop(false).await
    }

    /// True once a stop has started and until it has finished.
    pub fn is_closing(&self) -> bool {
        self.inner.stop_gate.started() && !self.inner.stop_gate.finished()
    }

    /// True once the node has finished stopping.
    pub fn is_closed(&self) -> bool {
        self.inner.stop_gate.finished()
    }

    pub(crate) async fn stopped(&self) {
        let mut states = self.inner.connection.subscribe();
        let _ = states
            .wait_for(|s| matches!(s, ConnectionState::Stopped))
            .await;
    }

    /// Logs out of the control plane and stops the node.
    ///
    /// A node the server already removed has no session left to log out of.
    /// Its identity is void, so the local registration is cleared and the
    /// caller gets [ErrorCode::NotFound] to report that outcome.
    pub async fn logout(&self) -> Result<(), ErrorObject> {
        match self.stop(true).await {
            Ok(()) => state::clear_registration(&self.inner.location),
            Err(error)
                if error.code == ErrorCode::NodeRemoved || error.code == ErrorCode::NodeExpired =>
            {
                state::clear_registration(&self.inner.location)?;
                Err(ErrorObject::new(
                    ErrorCode::NotFound,
                    "This node was already removed on the server. The local registration has been cleared.",
                ))
            }
            // A node removed while it was connected loses its session before
            // the logout can be answered. Try once more with the saved identity:
            // the server then reports the identity as removed and the local
            // registration can be cleared instead of staying stuck.
            Err(error) if error.code == ErrorCode::ControlUnavailable => {
                let proxy = self.inner.proxy.as_deref().cloned();
                match crate::control::logout_saved_through(&self.inner.location, proxy).await {
                    Ok(crate::control::SavedLogout::Removed) => Err(ErrorObject::new(
                        ErrorCode::NotFound,
                        "This node was already removed on the server. The local registration has been cleared.",
                    )),
                    Ok(_) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    async fn stop(&self, logout: bool) -> Result<(), ErrorObject> {
        let task = self.inner.stop_gate.begin(logout, || {
            // Set before the task is spawned, so every path that checks the
            // flag sees the node as stopping as soon as this call was made.
            self.inner.stopped.store(true, Ordering::Release);
            let node = self.clone();
            async move { node.run_stop(logout).await }
        });
        let ran_logout = task.logout;
        let Some(outcome) = task.wait().await else {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "The node did not finish shutting down cleanly.",
            ));
        };
        match (logout, ran_logout) {
            // The stop that ran is the one this caller asked for.
            (true, true) => outcome,
            // A plain stop was already under way; it did not log out.
            (true, false) => Err(ErrorObject::from_code(ErrorCode::ControlUnavailable)),
            // The node is stopped, which is all a plain stop promises.
            (false, _) => Ok(()),
        }
    }

    /// The stop itself. It runs once per node, on the node's own task.
    async fn run_stop(&self, logout: bool) -> Result<(), ErrorObject> {
        // A reply that was written just before the shutdown is still in the
        // transport: closing the connections first, or aborting the pumps,
        // discards whatever the peer has not acknowledged. So the data plane
        // drains first, bounded by the configured deadline, and only then is
        // anything torn down.
        let deadline =
            Duration::from_millis(self.inner.shutdown_timeout_ms.load(Ordering::Acquire));
        // Bind the clone before the branch: a lock guard held across the awaits
        // below would make the shutdown future non-Send, and the bindings run it
        // on a worker thread.
        let session = read(&self.inner.network).clone();
        if let Some(session) = session {
            let report: ShutdownReport = session.shutdown(deadline).await;
            if report.undelivered_bytes > 0 {
                warn!(
                    undelivered_bytes = report.undelivered_bytes,
                    streams = report.unacknowledged_streams,
                    "the shutdown deadline expired before the peer acknowledged everything"
                );
                self.inner.emit(NodeEvent::ShutdownIncomplete {
                    undelivered_bytes: report.undelivered_bytes,
                    streams: report.unacknowledged_streams,
                });
            }
            // The endpoint may still hold closing connections; bound that wait
            // with the same deadline so a stuck transport cannot hang a stop.
            session.wait_idle(deadline).await;
        }
        let handle = self.inner.control_handle();
        let logout_result = match &handle {
            Some(handle) if logout || matches!(self.inner.location, StateLocation::Memory) => {
                handle.logout().await
            }
            _ if logout => Err(ErrorObject::from_code(ErrorCode::ControlUnavailable)),
            _ => Ok(()),
        };
        if let Some(handle) = handle {
            handle.shutdown();
        }
        // The node's own loops end before the path closes: the endpoint
        // publisher reads the host through the path, and a read that finished
        // after close() would look like a network change and start the relay
        // clients again. The session has drained and the control connection
        // has shut down above, so these loops have no work left that matters
        // after the stop.
        self.inner.abort_tasks();
        let path_shutdown = read(&self.inner.path_shutdown).clone();
        if let Some(shutdown) = path_shutdown.as_ref() {
            shutdown.send_replace(true);
        }
        if let Some(path) = read(&self.inner.path).clone() {
            path.close();
        }
        // Every loop and driver on the plane has been told to stop above: the
        // session closed, the path closed. Dropping the node handle is the
        // signal that ends the plane runtime; the session layer keeps its own
        // clone until the last application handle is gone, and that drop is
        // bounded the same way.
        *write(&self.inner.data_plane) = None;
        // The public listeners must not outlive the node that owns them: a
        // stopped gateway would keep forwarding into a closed session.
        let stop_gateway = write(&self.inner.gateway_stop).take();
        if let Some(stop_gateway) = stop_gateway {
            stop_gateway();
        }
        self.inner
            .emit(NodeEvent::Control(ConnectionState::Stopped));
        self.inner.connection.send_replace(ConnectionState::Stopped);
        *lock(&self.inner.sdk_lock) = None;
        *lock(&self.inner.map_holder) = None;
        if logout {
            logout_result
        } else {
            Ok(())
        }
    }

    /// Waits until the node is registered and a network map is in force.
    /// Waits until the node registered and applied its first map. `refused`
    /// keeps the code the control plane gave for the last refused attempt, so a
    /// start that runs out of time can say why.
    async fn wait_ready(&self, refused: &mut Option<ErrorCode>) -> Result<(), ErrorObject> {
        let mut states = self.inner.connection.subscribe();
        loop {
            let state = states.borrow_and_update().clone();
            match state {
                ConnectionState::Registered => break,
                ConnectionState::Failed(error) => return Err(error),
                ConnectionState::Stopped => return Err(stopped_before_ready()),
                ConnectionState::Reconnecting { code, .. } => *refused = code,
                ConnectionState::Connecting | ConnectionState::Paused => {}
            }
            if states.changed().await.is_err() {
                return Err(stopped_before_ready());
            }
        }
        let mut versions = self.inner.map_version.subscribe();
        loop {
            if let ConnectionState::Failed(error) = states.borrow_and_update().clone() {
                return Err(error);
            }
            if *versions.borrow_and_update() > 0 {
                return Ok(());
            }
            tokio::select! {
                _ = states.changed() => {}
                _ = versions.changed() => {}
            }
        }
    }
}

/// The error a start reports when the node did not register in time, given
/// the code of the last attempt that failed.
///
/// A refusal the control plane reported says more than the deadline: a
/// registration refused for the rate of its source address needs waiting, not
/// a check of the join key or the network.
///
/// `server` is set for a node that already has an identity.
fn startup_timeout_error(
    last: Option<ErrorCode>,
    outbound_proxy: Option<&str>,
    server: Option<&str>,
) -> ErrorObject {
    if last == Some(ErrorCode::RateLimited) {
        return ErrorObject::new(
            ErrorCode::RateLimited,
            format!(
                "The node did not register within {} seconds: the control plane refused it because too many registrations came from this address in the last minute.",
                STARTUP_TIMEOUT.as_secs()
            ),
        )
        .with_hint("Wait a minute and start the node again.");
    }
    if last == Some(ErrorCode::ServerKeyChanged) {
        return crate::control::server_key_changed();
    }
    let unreached = matches!(
        last,
        None | Some(ErrorCode::ControlUnavailable | ErrorCode::Timeout)
    );
    if let Some(server) = server.filter(|_| unreached) {
        let via = outbound_proxy
            .map(|proxy| format!(" through outbound proxy {proxy}"))
            .unwrap_or_default();
        return ErrorObject::new(
            ErrorCode::Timeout,
            format!(
                "Could not reach the server at {server}{via} within {} seconds.",
                STARTUP_TIMEOUT.as_secs()
            ),
        )
        .with_hint(
            "Check that the server is running and reachable from this machine, then start the node again.",
        );
    }
    if let Some(proxy) = outbound_proxy {
        return ErrorObject::new(
            ErrorCode::Timeout,
            format!(
                "The node did not register within {} seconds while using outbound proxy {proxy}.",
                STARTUP_TIMEOUT.as_secs()
            ),
        )
        .with_hint(format!(
            "Check that outbound proxy {proxy} is reachable and tunnels TLS without decrypting it (check LATCHET_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY), and that the control endpoint is reachable and the join key has not expired, then start the node again."
        ));
    }
    ErrorObject::new(
        ErrorCode::Timeout,
        format!(
            "The node did not register within {} seconds.",
            STARTUP_TIMEOUT.as_secs()
        ),
    )
    .with_hint(
        "Check that the join key's control endpoint is reachable and that the key has not expired, then start the node again.",
    )
}

fn stopped_before_ready() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Cancelled,
        "The node stopped before it registered.",
    )
}

/// A bounded stream of [NodeEvent]s.
///
/// The stream drops the oldest events when the receiver falls behind; the map
/// version in every event lets a receiver notice and resynchronise from
/// [Node::status].
pub struct EventStream {
    receiver: broadcast::Receiver<NodeEvent>,
    connection: watch::Receiver<ConnectionState>,
}

impl EventStream {
    /// Waits for the next event. Returns `None` once the node is gone.
    ///
    /// Events dropped because the receiver fell behind are skipped silently;
    /// [EventStream::recv_or_lag] reports them.
    pub async fn recv(&mut self) -> Option<NodeEvent> {
        loop {
            match self.recv_or_lag().await? {
                Ok(event) => return Some(event),
                Err(skipped) => debug!(skipped, "the event stream fell behind"),
            }
        }
    }

    /// Waits for the next event, or for the news that events were dropped.
    ///
    /// `Err(n)` says the receiver fell behind and the oldest `n` events are
    /// gone. Returns `None` once the node has stopped and all buffered events
    /// have been drained.
    pub async fn recv_or_lag(&mut self) -> Option<Result<NodeEvent, u64>> {
        match self.receiver.try_recv() {
            Ok(event) => return Some(Ok(event)),
            Err(broadcast::error::TryRecvError::Lagged(skipped)) => return Some(Err(skipped)),
            Err(broadcast::error::TryRecvError::Closed) => return None,
            Err(broadcast::error::TryRecvError::Empty) => {}
        }
        if matches!(*self.connection.borrow(), ConnectionState::Stopped) {
            return None;
        }
        tokio::select! {
            biased;
            result = self.receiver.recv() => match result {
                Ok(event) => Some(Ok(event)),
                Err(broadcast::error::RecvError::Lagged(skipped)) => Some(Err(skipped)),
                Err(broadcast::error::RecvError::Closed) => None,
            },
            _ = self.connection.wait_for(|state| matches!(state, ConnectionState::Stopped)) => {
                match self.receiver.try_recv() {
                    Ok(event) => Some(Ok(event)),
                    Err(broadcast::error::TryRecvError::Lagged(skipped)) => Some(Err(skipped)),
                    Err(broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed) => {
                        None
                    }
                }
            }
        }
    }
}

impl fmt::Debug for EventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventStream").finish_non_exhaustive()
    }
}

/// Applies what the control client produces to the node's shared state.
///
/// The node may keep running after the control client ended for good, so the
/// time of foreign peers is watched until they are gone.
async fn dispatch_loop(inner: Arc<Inner>, events: mpsc::Receiver<ControlEvent>) {
    dispatch_events(&inner, events).await;
    while let Some(wait) = inner.foreign.next_check() {
        if inner.is_stopped() {
            return;
        }
        tokio::time::sleep(wait).await;
        drop_expired_peers(&inner);
    }
}

async fn dispatch_events(inner: &Arc<Inner>, mut events: mpsc::Receiver<ControlEvent>) {
    let mut pace = crate::pace::Pace::default();
    loop {
        let check = inner.foreign.next_check();
        let event = tokio::select! {
            event = async { pace.wait().await; events.recv().await } => event,
            () = tokio::time::sleep(check.unwrap_or_default()), if check.is_some() => {
                drop_expired_peers(inner);
                continue;
            }
        };
        let Some(event) = event else {
            return;
        };
        if inner.is_stopped() {
            return;
        }
        let start = tokio::time::Instant::now();
        // Its time goes into writing the state file, and it comes once per connection.
        let registered = matches!(event, ControlEvent::Identity(_));
        match event {
            ControlEvent::State(state) => on_control_state(inner, state),
            ControlEvent::Endpoint(endpoint) => inner.join.promote(&endpoint),
            ControlEvent::Identity(result) => {
                if let Err(error) = on_registered(inner, &result) {
                    if let Some(admission) = &inner.session_admission {
                        admission.pause();
                    }
                    inner.publish_failure(error);
                    return;
                }
            }
            ControlEvent::Netmap(map) => on_netmap(inner, map),
            ControlEvent::NetmapRejected(error) => {
                on_netmap_rejected(inner, error);
            }
            ControlEvent::ServerKeyPinned(key) => on_server_key_pinned(inner, key),
            ControlEvent::KeyExchange(group) => *lock(&inner.control_kx) = group,
            ControlEvent::AccessRequestUpdate(update) => {
                inner.emit(NodeEvent::AccessRequestUpdate(*update));
            }
            ControlEvent::PeerRelays(event) => {
                if let Some(path) = read(&inner.path).as_ref() {
                    path.on_peer_relays_event(*event);
                } else {
                    *lock(&inner.last_peer_relays) = Some(*event);
                }
            }
            ControlEvent::PeerRelayPunch(event) => {
                if let Some(path) = read(&inner.path).as_ref() {
                    path.on_peer_relay_punch_event(*event);
                }
            }
        }
        if !registered {
            pace.count(start);
        }
    }
}

/// Records that the connection authenticated the announced next server key.
///
/// The control client already pinned it in the shared trust state; this persists
/// the pin so a restart trusts the new key without a new join key, and drops
/// the now superfluous announcement file.
fn on_server_key_pinned(inner: &Arc<Inner>, key: NodeId) {
    debug!(server_key = %key.short(), "pinned the announced server key");
    match state::load(&inner.location) {
        Ok(Some(mut node_state)) => {
            if node_state.server_key != key {
                node_state.replace_server_key(key);
                if let Err(error) = state::save(&inner.location, &node_state) {
                    warn!(%error, "the new server key could not be saved");
                }
            }
        }
        Ok(None) => {}
        Err(error) => {
            warn!(%error, "the node state could not be read while pinning the server key")
        }
    }
    if let Err(error) = state::clear_server_key_next(&inner.location) {
        warn!(%error, "the announced server key file could not be removed");
    }
}

fn on_control_state(inner: &Arc<Inner>, state: ControlState) {
    let mapped = match state {
        ControlState::Connecting => ConnectionState::Connecting,
        ControlState::Registered { .. } => ConnectionState::Registered,
        ControlState::Paused => {
            if !inner.is_silent() {
                return;
            }
            if let Some(path) = read(&inner.path).as_ref() {
                path.set_power_mode(path::PowerMode::Silent);
            }
            ConnectionState::Paused
        }
        ControlState::Reconnecting {
            attempt,
            delay_ms,
            code,
        } => ConnectionState::Reconnecting {
            attempt,
            delay_ms,
            code,
        },
        // The client reports these two on the way to a restart that the
        // supervisor may still decide on; only the supervisor or a shutdown
        // publishes a terminal state, so a transient one is not shown.
        ControlState::Stopped | ControlState::Failed(_) => return,
    };
    inner.connection.send_replace(mapped.clone());
    inner.emit(NodeEvent::Control(mapped));
}

fn on_registered(inner: &Arc<Inner>, result: &RegisterResult) -> Result<(), ErrorObject> {
    let known = read(&inner.registered)
        .as_ref()
        .map(|registered| registered.network.id)
        .or(inner.joined);
    if result.network.id == NetworkId::NONE {
        return Err(ErrorObject::new(
            ErrorCode::NetmapInvalid,
            "The server sent a network ID that is not valid.",
        ));
    }
    if known.is_some_and(|id| id != result.network.id) {
        return Err(ErrorObject::new(
            ErrorCode::NetmapInvalid,
            "The server put this node in another network than the one it joined.",
        ));
    }
    latchet_proto::names::parse_suffix(&result.network.suffix).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NetmapInvalid,
            format!("The server sent a network suffix that is not valid: {error}."),
        )
    })?;
    let reached = lock(&inner.join.endpoints).first().cloned();
    if let Some(list) = result.control_endpoint_list() {
        inner.join.replace(list);
    }
    let primary = inner.join.primary();
    let mut state = NodeState::from_registration_with_primary(
        inner.node_id(),
        inner.server_keys.pinned(),
        result,
        &lock(&inner.join.endpoints),
        primary.as_ref(),
    );
    state.control_address = reached
        .as_ref()
        .and_then(|endpoint| crate::egress::proven_control(inner.node_id(), endpoint.host()));
    state.control_reached = reached
        .map(|endpoint| endpoint.to_string())
        .filter(|reached| *reached != state.control);
    // Only the first registration of a new identity asks for a name, and a
    // network that is not locked may hand out another one when it is taken.
    if inner.initial_secret && read(&inner.registered).is_none() {
        if let Some(requested) = &inner.requested_name {
            if *requested != result.name {
                warn!(
                    requested = %requested,
                    assigned = %result.name,
                    "the control plane assigned a different node name than the one requested"
                );
            }
        }
    }
    // The replaced keys belong to this server's registration only.
    if let Ok(Some(saved)) = state::load(&inner.location) {
        if saved.server_key == state.server_key {
            state.former_server_keys = saved.former_server_keys;
        }
    }
    state.lock_required = inner.session_admission.is_some();
    if let Err(error) = state::save(&inner.location, &state) {
        // Later registrations have a good file on disk already.
        if state.lock_required && read(&inner.registered).is_none() {
            return Err(error);
        }
        warn!(%error, "the assigned identity could not be saved");
    }
    *write(&inner.registered) = Some(result.clone());
    // Republish the ports this node listens on: the list may have changed while
    // the control connection was down.
    inner.mark_services_dirty();
    inner
        .peer_relay_server_supported
        .store(true, Ordering::Release);
    if let Some(path) = read(&inner.path).as_ref() {
        path.on_peer_relay_control_reconnected();
    }
    inner.mark_peer_relay_dirty();
    Ok(())
}

fn on_netmap_rejected(inner: &Inner, error: ErrorObject) {
    if let Some(admission) = &inner.session_admission {
        admission.pause();
    }
    warn!(code = %error.code, %error, "the node rejected a network map");
    inner.emit(NodeEvent::NetmapRejected(error));
}

pub(crate) fn prepare_locked_netmap(
    lock: &mut crate::lock::NetworkLock,
    admission: &crate::session::SessionAdmission,
    map: &mut Netmap,
) -> Result<crate::lock::PrepareOutcome, ErrorObject> {
    // The lock cannot vouch for a node that its admission key never signed.
    if crate::foreign::has_foreign(map) {
        admission.pause();
        return Err(ErrorObject::new(
            ErrorCode::NetmapInvalid,
            "The network map of a locked network names a node of another network.",
        ));
    }
    lock.prepare_map(map, unix_now()).map_err(|reject| {
        admission.pause();
        reject.to_error()
    })
}

fn on_netmap(inner: &Arc<Inner>, mut map: Arc<Netmap>) {
    let version = map.version;
    let applied = inner.applied.load(Ordering::Acquire);
    // Foreign peers that were dropped come back with the next map, which has
    // the same version when nothing changed in the meantime.
    if version < applied || (version == applied && !inner.foreign.dropped()) {
        debug!(version, "ignoring a network map that is not newer");
        return;
    }
    // Only the suffix of a network can change. The id says which network this
    // is, so another one would take what a different network has here.
    let id = read(&inner.registered)
        .as_ref()
        .map(|registered| registered.network.id);
    if id.is_some_and(|id| id != map.network.id) {
        on_netmap_rejected(
            inner,
            ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "The network map is of another network than the one this node joined.",
            ),
        );
        return;
    }
    // A locked node verifies the signed policy and every peer proof chain and
    // replaces the control plane's compiled view with its own before anything
    // else sees the map. A map that fails verification is not applied at all.
    // Verification runs in memory under `inner.lock`; the lock is released
    // before any disk flush so outbound dials keep reading the previous map.
    let mut outcome = if let Some(admission) = inner.session_admission.as_deref() {
        let mut network_lock = write(&inner.lock);
        if let Some(lock) = network_lock.as_mut() {
            // The control view keeps the wire map as the base of the next delta, so
            // the verified view is a separate copy only in a locked network.
            match prepare_locked_netmap(lock, admission, Arc::make_mut(&mut map)) {
                Ok(outcome) => Some(outcome),
                Err(error) => {
                    drop(network_lock);
                    warn!(code = %error.code, %error, "the node rejected a network map under the network lock");
                    inner.emit(NodeEvent::NetmapRejected(error));
                    return;
                }
            }
        } else {
            None
        }
    } else {
        None
    };
    if let Some(pending_write) = outcome
        .as_mut()
        .and_then(crate::lock::PrepareOutcome::take_pending_write)
    {
        #[cfg(test)]
        if let Some(hook) = lock(&inner.persist_hook).clone() {
            hook();
        }
        if let Err(error) = pending_write.write() {
            if let Some(lock) = write(&inner.lock).as_mut() {
                lock.mark_persist_failed();
            }
            if let Some(admission) = inner.session_admission.as_deref() {
                admission.pause();
            }
            warn!(code = %error.code, %error, "the node rejected a network map under the network lock");
            inner.emit(NodeEvent::NetmapRejected(error));
            return;
        }
    }
    let prepared = match outcome {
        Some(crate::lock::PrepareOutcome::OwnMembershipRevoked(commit)) => {
            if let Some(lock) = write(&inner.lock).as_mut() {
                lock.commit_policy_prepared(commit);
            }
            if let Some(admission) = inner.session_admission.as_deref() {
                admission.pause();
            }
            let error = crate::lock::LockReject::OwnMembershipRevoked.to_error();
            warn!(code = %error.code, %error, "the node rejected a network map under the network lock");
            inner.emit(NodeEvent::NetmapRejected(error));
            return;
        }
        Some(crate::lock::PrepareOutcome::Apply(prepared)) => Some(prepared),
        None => None,
    };
    // A rotation announcement is verified with the pinned key and kept for the
    // switch. A signature the pinned key did not make is ignored: the map is
    // still applied, because the announcement is optional and a bad one must not
    // be able to stop the node's view from moving forward.
    if let Some(announcement) = &map.server_key_next {
        if inner.server_keys.verifies_announcement(announcement) {
            let next = NextServerKey {
                key: announcement.key,
                at: announcement.at,
            };
            if inner.server_keys.announce(next) {
                let record = state::ServerKeyNextRecord {
                    key: next.key,
                    at: next.at,
                };
                if let Err(error) = state::save_server_key_next(&inner.location, &record) {
                    warn!(%error, "the announced server key could not be saved");
                }
                debug!(
                    server_key = %next.key.short(),
                    at = next.at,
                    "the server announced its next key"
                );
            }
        } else {
            warn!(
                server_key = %announcement.key.short(),
                "ignoring an announced next server key that the pinned server key did not sign"
            );
        }
    } else if inner
        .server_keys
        .withdraw(&map.relay_ticket, crate::server_key::unix_now())
    {
        if let Err(error) = state::clear_server_key_next(&inner.location) {
            warn!(%error, "the announced server key file could not be removed");
        }
    }
    // Keep cached registration metadata and saved node state in sync when a
    // network-wide setting such as the domain suffix changes while online. The
    // state is saved before the version is visible, and outside the node lock.
    let updated_registration = {
        let mut guard = write(&inner.registered);
        if let Some(registered) = guard.as_mut() {
            if registered.network != map.network {
                registered.network = map.network.clone();
                Some(registered.clone())
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(registered) = updated_registration {
        if !inner.is_stopped() {
            let locked = inner.session_admission.is_some();
            save_network(&inner.location, registered.network, locked);
        }
    }
    {
        let mut network_lock = write(&inner.lock);
        // Checked under the lock that `end_membership` holds.
        if inner.ended.load(Ordering::Acquire) {
            return;
        }
        if let (Some(lock), Some(prepared)) = (network_lock.as_mut(), prepared) {
            lock.commit_prepared(prepared);
        }
        let map = inner.foreign.admit(map);
        feed_sinks(inner, &map);
        *write(&inner.netmap) = Some(map);
        inner.applied.store(version, Ordering::Release);
        if let Some((lock, admission)) = network_lock
            .as_ref()
            .zip(inner.session_admission.as_deref())
        {
            admission.resume_after(version, lock);
        }
    }
    inner.map_version.send_replace(version);
    inner.emit(NodeEvent::NetmapApplied { version });
}

/// Keeps what the server says about the network. The endpoint that proved to
/// have the server key is known from the registration alone and has to stay.
///
/// Without a saved state the node was logged out meanwhile: a file written now
/// would bring back a membership whose key is gone.
fn save_network(location: &StateLocation, network: latchet_proto::netmap::Network, locked: bool) {
    let Some(mut state) = state::load(location).ok().flatten() else {
        return;
    };
    state.network = network;
    state.lock_required = locked;
    if let Err(error) = state::save(location, &state) {
        warn!(%error, "the updated network suffix could not be saved");
    }
}

fn feed_sinks(inner: &Inner, map: &Arc<Netmap>) {
    // The sink list is cloned so that a sink cannot deadlock the node by
    // registering another sink while it is being called.
    let sinks: Vec<Arc<dyn NetmapSink>> = read(&inner.sinks).clone();
    for sink in sinks {
        sink.apply_netmap(map);
    }
}

/// Takes the peers of other networks out of the applied map when their time is
/// over. The version stays: this is not a change the control plane made.
fn drop_expired_peers(inner: &Arc<Inner>) {
    // Held as in `on_netmap`, so a sink added meanwhile sees the result.
    let _lock = write(&inner.lock);
    let Some(applied) = read(&inner.netmap).clone() else {
        return;
    };
    let Some(map) = inner.foreign.expire(&applied) else {
        return;
    };
    let version = map.version;
    warn!(
        version,
        "no network map arrived before the relay ticket expired; dropping the peers of other networks"
    );
    feed_sinks(inner, &map);
    *write(&inner.netmap) = Some(map);
    inner.map_version.send_replace(version);
    inner.emit(NodeEvent::NetmapApplied { version });
    // A clock that jumped ends the time early while the connection is up, and
    // only a whole map brings a new ticket.
    if let Some(handle) = inner.control_handle() {
        handle.resync();
    }
}

/// Closes everything towards the peers once the server says this node is no
/// longer a member: no further map will tell it.
fn end_membership(inner: &Arc<Inner>) {
    // Held as in `on_netmap`.
    let _lock = write(&inner.lock);
    inner.ended.store(true, Ordering::Release);
    let Some(applied) = read(&inner.netmap).clone() else {
        return;
    };
    let mut map = Netmap::clone(&applied);
    map.peers.clear();
    let map = Arc::new(map);
    feed_sinks(inner, &map);
    *write(&inner.netmap) = Some(map);
    inner.map_version.send_replace(applied.version);
    inner.emit(NodeEvent::NetmapApplied {
        version: applied.version,
    });
}

/// Decides whether the registration attempt should be retried with the other
/// join-secret mode, and with which mode.
///
/// A registered node must not send a join key and an unknown node must, but
/// the client cannot tell the two apart before the server answers. The two
/// answers that reveal the wrong guess are handled here, a bounded number of
/// times so that a server that keeps disagreeing cannot make the client loop.
fn secret_flip(code: ErrorCode, send_secret: bool, flips: u32) -> Option<bool> {
    if flips >= MAX_SECRET_FLIPS {
        return None;
    }
    let wanted = match code {
        ErrorCode::JoinSecretRequired | ErrorCode::NodeRemoved | ErrorCode::NodeExpired => true,
        ErrorCode::InvalidParams => false,
        _ => return None,
    };
    // The control client sends its join key once, and a server that was too busy
    // to admit the node then does not know the next attempt. So a node that
    // needs its key is started with it again even if it already had it.
    (wanted || send_secret).then_some(wanted)
}

/// Runs the control client and restarts it when the registration mode has to
/// change.
async fn control_supervisor(inner: Arc<Inner>, events: mpsc::Sender<ControlEvent>) {
    let mut send_secret = inner.initial_secret && inner.join.token.is_some();
    let mut flips = 0u32;
    let mut states = inner.connection.subscribe();
    loop {
        if inner.is_stopped() {
            return;
        }
        let mut config = match (&inner.join.token, send_secret) {
            (Some(token), true) => ControlConfig::from_token(token, inner.identity.clone()),
            (Some(token), false) => {
                let mut config = ControlConfig::from_token(token, inner.identity.clone());
                // A node that already registered must not send its secret again.
                config.join_secret = None;
                config
            }
            (None, _) => {
                let mut endpoints = lock(&inner.join.endpoints).clone();
                let first = endpoints.remove(0);
                ControlConfig::from_saved(
                    first,
                    endpoints,
                    inner.server_keys.pinned(),
                    inner.identity.clone(),
                )
            }
        };
        {
            // Canonical order puts the primary first; if the node previously
            // failed over to a backup, pass that backup as the initial sticky
            // preference so a restart does not stall on an unreachable primary
            // while still probing the primary periodically.
            let (mut canonical, preferred) = inner.join.canonical_and_preferred();
            config.endpoint = canonical.remove(0);
            config.additional_endpoints = canonical;
            config.preferred_endpoint = preferred;
        }
        // The node's trust state is shared with the client: pinning the announced
        // next key must be visible to the path layer at once.
        config = config.with_server_keys(Arc::clone(&inner.server_keys));
        config = config.with_proxy(inner.proxy.clone());
        config.ephemeral = matches!(inner.location, StateLocation::Memory);
        if send_secret {
            // The proof is signed from the token's admission key at start, so a
            // node that reconnects without a token (and therefore has no
            // admission key left) sends none and the server relies on the copy
            // it stored at admission.
            let proof = read(&inner.lock).as_ref().map(|lock| lock.proof().clone());
            config = config.with_lock_proof(proof);
        }
        if let Some(name) = &inner.requested_name {
            config = config.with_name(name.clone());
        }
        if let Some(hostname) = &inner.hostname {
            config.hostname = hostname.clone();
        }

        let (handle, task) = ControlClient::new(config).start(events.clone());
        if inner.is_silent() {
            handle.set_paused(true);
        }
        inner.set_handle(Some(handle.clone()));
        tokio::pin!(task);
        let mut restarting = false;
        let end = loop {
            tokio::select! {
                end = &mut task => break end,
                changed = states.changed() => {
                    if changed.is_err() {
                        handle.shutdown();
                        break (&mut task).await;
                    }
                    let state = states.borrow_and_update().clone();
                    if let ConnectionState::Reconnecting { code: Some(code), .. } = state {
                        if let Some(wanted) = secret_flip(code, send_secret, flips) {
                            send_secret = wanted;
                            flips += 1;
                            restarting = true;
                            handle.shutdown();
                            break (&mut task).await;
                        }
                    }
                }
            }
        };
        inner.set_handle(None);
        match end {
            ControlEnd::Stopped => {
                if restarting {
                    continue;
                }
                return;
            }
            ControlEnd::MembershipEnded(error) => {
                end_membership(&inner);
                inner.publish_failure(error);
                return;
            }
            ControlEnd::Failed(error) => {
                if let Some(wanted) = secret_flip(error.code, send_secret, flips) {
                    send_secret = wanted;
                    flips += 1;
                    continue;
                }
                inner.publish_failure(error);
                return;
            }
        }
    }
}

/// Publishes the ports this node listens on, peer-relay capability declarations,
/// verified direct-path reports, and on-demand peer-relay NAT punch / wake requests,
/// coalescing bursts of changes.
async fn publish_loop(inner: Arc<Inner>, mut dirty: mpsc::Receiver<()>) {
    use latchet_proto::control::Method;
    let mut silent = inner.silent.subscribe();
    let mut reported_paths: Option<(Vec<latchet_proto::control::DirectPeerPath>, bool)> = None;
    let mut last_paths_report = None;
    // When a publication the server could not take is sent again.
    let mut retry = Duration::MAX;
    while tokio::time::timeout(retry, dirty.recv()).await != Ok(None) {
        // A listener or capability set often changes in bursts; one request per burst
        // stays inside the protocol's rate limit. Skip the delay when a wake is queued.
        if lock(&inner.peer_relay_wakes).is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        while dirty.try_recv().is_ok() {}
        if inner.is_stopped() || *silent.borrow_and_update() {
            retry = Duration::MAX;
            continue;
        }
        let mut failed = false;
        let (batch, mut pending_paths) =
            collect_publish_batch(&inner, &mut reported_paths, last_paths_report);
        for (method, raw, wake) in batch {
            let mut attempts = 0u32;
            loop {
                if inner.is_stopped()
                    || (method != Method::SetServices
                        && !inner.peer_relay_server_supported.load(Ordering::Acquire))
                {
                    break;
                }
                let Some(handle) = inner.control_handle() else {
                    wake_refused(&inner, wake);
                    break;
                };
                match handle.request_raw(method, raw.clone()).await {
                    Ok(_) => {
                        if method == Method::ReportPaths {
                            reported_paths = pending_paths.take();
                            last_paths_report = Some(std::time::Instant::now());
                        }
                        break;
                    }
                    Err(error)
                        if method != Method::SetServices
                            && error.code == ErrorCode::UnknownMethod =>
                    {
                        inner
                            .peer_relay_server_supported
                            .store(false, Ordering::Release);
                        if let Some(path) = read(&inner.path).as_ref() {
                            path.on_peer_relay_server_unsupported();
                        }
                        break;
                    }
                    Err(error) if wake.is_some() && error.code == ErrorCode::Unsupported => {
                        if let (Some((_, peer)), Some(path)) = (wake, read(&inner.path).as_ref()) {
                            path.on_peer_relay_peer_unsupported(peer);
                        }
                        break;
                    }
                    // Only the member for a relay in use can be unknown.
                    Err(error) if wake.is_some() && error.code == ErrorCode::InvalidParams => {
                        if let Some(path) = read(&inner.path).as_ref() {
                            path.on_peer_relay_server_cannot_keep();
                        }
                        break;
                    }
                    Err(error)
                        if method == Method::ReportPaths
                            && error.code == ErrorCode::RateLimited =>
                    {
                        last_paths_report = Some(std::time::Instant::now());
                        break;
                    }
                    Err(error)
                        if error.code == ErrorCode::RateLimited
                            && wake.is_none()
                            && attempts < 2 =>
                    {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    Err(error) => {
                        debug!(%error, "publish control request failed");
                        let again = match method {
                            Method::SetServices => Some(&inner.services_dirty),
                            Method::SetPeerRelay => Some(&inner.peer_relay_dirty),
                            _ => None,
                        };
                        // Nothing else would send it again while the connection
                        // stays up.
                        if matches!(error.code, ErrorCode::Internal | ErrorCode::RateLimited) {
                            if let Some(dirty) = again {
                                dirty.store(true, Ordering::Release);
                                failed = true;
                            }
                        }
                        wake_refused(&inner, wake);
                        break;
                    }
                }
            }
        }
        retry = match retry {
            _ if !failed => Duration::MAX,
            Duration::MAX => Duration::from_secs(1),
            wait => (wait * 2).min(Duration::from_secs(60)),
        };
    }
}

/// Lets a wake request that did not reach the server be made again soon.
fn wake_refused(inner: &Inner, wake: Option<(NodeId, NodeId)>) {
    if let (Some((relay, peer)), Some(path)) = (wake, read(&inner.path).as_ref()) {
        path.on_peer_relay_wake_refused(relay, peer);
    }
}

type PathsReportSnapshot = (Vec<latchet_proto::control::DirectPeerPath>, bool);
type PublishBatch = Vec<(
    latchet_proto::control::Method,
    Box<serde_json::value::RawValue>,
    Option<(NodeId, NodeId)>,
)>;

#[inline(never)]
fn collect_publish_batch(
    inner: &Inner,
    reported_paths: &mut Option<PathsReportSnapshot>,
    last_paths_report: Option<std::time::Instant>,
) -> (PublishBatch, Option<PathsReportSnapshot>) {
    use latchet_proto::control::{Method, SetServicesParams};
    let mut batch = Vec::new();
    let mut pending_paths = None;
    if inner.services_dirty.swap(false, Ordering::AcqRel) {
        let params = SetServicesParams {
            services: inner.services_snapshot(),
            offers: inner.offers_snapshot(),
        };
        if let Ok(raw) = serde_json::value::to_raw_value(&params) {
            batch.push((Method::SetServices, raw, None));
        }
    }
    let pr_supported = inner.peer_relay_server_supported.load(Ordering::Acquire);
    if inner.peer_relay_dirty.swap(false, Ordering::AcqRel) && pr_supported {
        #[cfg(feature = "daemon")]
        let offer_host = inner.peer_relay_offer_host.load(Ordering::Acquire);
        #[cfg(not(feature = "daemon"))]
        let offer_host = false;
        if let Ok(raw) = crate::control::encode_set_peer_relay_params(true, offer_host) {
            batch.push((Method::SetPeerRelay, raw, None));
        }
    }
    if inner.paths_report_reset.swap(false, Ordering::AcqRel) {
        *reported_paths = None;
    }
    if inner.paths_report_dirty.swap(false, Ordering::AcqRel)
        && pr_supported
        && last_paths_report.is_none_or(|at| at.elapsed() >= Duration::from_secs(5))
    {
        if let Some(path) = read(&inner.path).as_ref() {
            let report = path.direct_paths_report();
            if reported_paths.as_ref() != Some(&report) {
                if let Ok(raw) = crate::control::encode_report_paths_params(&report.0, report.1) {
                    batch.push((Method::ReportPaths, raw, None));
                    pending_paths = Some(report);
                }
            }
        }
    }
    let wakes = std::mem::take(&mut *lock(&inner.peer_relay_wakes));
    if pr_supported {
        for (relay, peer, nonce, in_use) in wakes {
            if let Ok(raw) =
                crate::control::encode_peer_relay_wake_nonce_params(relay, peer, nonce, in_use)
            {
                batch.push((Method::PeerRelayWake, raw, Some((relay, peer))));
            }
        }
    }
    (batch, pending_paths)
}

/// Reports observed connection events to the server in batches.
///
/// The server keeps these for policy suggestions only; a batch that cannot be
/// delivered is dropped rather than queued without bound.
async fn report_loop(inner: Arc<Inner>, mut queue: mpsc::Receiver<ConnectionEvent>) {
    let mut silent = inner.silent.subscribe();
    let mut ticker = tokio::time::interval(REPORT_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut batch: Vec<ConnectionEvent> = Vec::new();
    loop {
        if *silent.borrow_and_update() {
            tokio::select! {
                event = queue.recv() => match event {
                    Some(event) => {
                        if batch.len() < REPORT_BATCH {
                            batch.push(event);
                        }
                    }
                    None => return,
                },
                changed = silent.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
            continue;
        }
        tokio::select! {
            event = queue.recv() => match event {
                Some(event) => {
                    if batch.len() < REPORT_BATCH {
                        batch.push(event);
                    }
                }
                None => return,
            },
            changed = silent.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            _ = ticker.tick() => {
                if batch.is_empty() {
                    continue;
                }
                let Some(handle) = inner.control_handle() else {
                    continue;
                };
                let events = std::mem::take(&mut batch);
                if let Err(error) = handle.report_events(events).await {
                    debug!(%error, "reporting the connection events failed");
                }
            }
        }
    }
}

fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|error| error.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|error| error.into_inner())
}

fn lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|error| error.into_inner())
}

/// True when a local interface has an IPv6 address that is not link-local.
///
/// Only then is a dual-stack path socket useful: on a host without IPv6 the
/// path socket stays a plain IPv4 socket.
fn host_has_ipv6_address() -> bool {
    let unusable = crate::sys::ipv6_address_flags().unusable;
    if_addrs::get_if_addrs()
        .map(|interfaces| {
            interfaces.iter().any(|interface| match &interface.addr {
                if_addrs::IfAddr::V6(v6) => {
                    !v6.ip.is_loopback()
                        && !v6.ip.is_unicast_link_local()
                        && !unusable.contains(&v6.ip)
                }
                if_addrs::IfAddr::V4(_) => false,
            })
        })
        .unwrap_or(false)
}

/// Seconds since the UNIX epoch, for event timestamps.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[derive(Default)]
struct Replicas {
    version: u64,
    failed_tcp: Vec<(NodeId, u16, std::time::Instant)>,
    cursors: Vec<(String, usize)>,
    #[cfg(feature = "daemon")]
    chosen: Vec<(String, String)>,
}

// Recheck lazily after each await. Skipping a withdrawn peer costs no dial.
fn attempts(
    keys: Vec<NodeId>,
    mut eligible: impl FnMut(NodeId) -> bool,
) -> impl Iterator<Item = NodeId> {
    keys.into_iter().filter(move |key| eligible(*key))
}

fn failed_open(replicas: &Mutex<Replicas>, peer: NodeId, port: u16, code: ErrorCode) -> bool {
    if !matches!(
        code,
        ErrorCode::Timeout
            | ErrorCode::PeerUnreachable
            | ErrorCode::PeerPaused
            | ErrorCode::ServiceUnavailable
            | ErrorCode::PortNotPublished
            | ErrorCode::IoError
            | ErrorCode::Cancelled
    ) {
        return false;
    }
    let mut state = lock(replicas);
    if state.failed_tcp.len() == 256 {
        state.failed_tcp.remove(0);
    }
    state
        .failed_tcp
        .push((peer, port, std::time::Instant::now()));
    true
}

async fn open_replica<T, F: std::future::Future<Output = Result<T, ErrorObject>>>(
    replicas: &Mutex<Replicas>,
    port: u16,
    eligible: impl Iterator<Item = NodeId>,
    dial: impl Fn(NodeId) -> F,
) -> Result<(NodeId, T), ErrorObject> {
    let mut last = ErrorObject::from_code(ErrorCode::Timeout);
    for peer in eligible.take(3) {
        match tokio::time::timeout(Duration::from_millis(1500), dial(peer))
            .await
            .unwrap_or_else(|_| Err(ErrorObject::from_code(ErrorCode::Timeout)))
        {
            Ok(stream) => return Ok((peer, stream)),
            Err(e) if failed_open(replicas, peer, port, e.code) => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

impl Replicas {
    fn order(
        &mut self,
        map: &Netmap,
        name: &str,
        mut keys: Vec<NodeId>,
        proto: Proto,
        port: u16,
    ) -> Result<Vec<NodeId>, ErrorObject> {
        let mut reason = ErrorCode::PolicyDenied;
        keys.retain(|key| {
            let Some(p) = map.peers.iter().find(|p| p.key == *key) else {
                return false;
            };
            if !p.allow_out.allows(proto, port) {
                return false;
            }
            if !p.online || p.paused {
                if reason == ErrorCode::PolicyDenied {
                    reason = if p.paused {
                        ErrorCode::PeerPaused
                    } else {
                        ErrorCode::PeerUnreachable
                    }
                }
                return false;
            }
            reason = ErrorCode::ServiceUnavailable;
            p.services.iter().any(|s| {
                s.proto == proto
                    && s.port == port
                    && (proto != Proto::Tcp || s.available != Some(false))
            })
        });
        if keys.is_empty() {
            return Err(ErrorObject::from_code(reason));
        }
        if self.version != map.version {
            self.version = map.version;
            self.failed_tcp.clear();
        }
        self.failed_tcp
            .retain(|(_, _, t)| t.elapsed() < Duration::from_secs(5));
        let healthy = |k: &NodeId| {
            proto != Proto::Tcp
                || !self
                    .failed_tcp
                    .iter()
                    .any(|(id, p, _)| id == k && *p == port)
        };
        if keys.iter().any(healthy) {
            keys.retain(healthy)
        }
        let i = self
            .cursors
            .iter()
            .position(|(n, _)| n == name)
            .unwrap_or_else(|| {
                if self.cursors.len() == 1024 {
                    self.cursors.remove(0);
                }
                self.cursors.push((name.to_owned(), 0));
                self.cursors.len() - 1
            });
        let cursor = &mut self.cursors[i].1;
        let n = keys.len();
        keys.rotate_left(*cursor % n);
        *cursor = cursor.wrapping_add(1);
        Ok(keys)
    }
}

impl Node {
    fn selection(
        &self,
        target: &Target,
        proto: Proto,
        port: u16,
    ) -> Result<(Vec<NodeId>, bool), ErrorObject> {
        if port == 0 {
            return Err(ErrorObject::from_code(ErrorCode::InvalidArgument));
        }
        self.check_running()?;
        let guard = read(&self.inner.lock);
        let map = self
            .netmap()
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::PeerUnreachable))?;
        let (keys, service) = target.candidates_with_names(&map, guard.as_ref())?;
        if !service {
            return Ok((keys, false));
        }
        let name = target.as_text().trim_end_matches('.').to_ascii_lowercase();
        lock(&self.inner.replicas)
            .order(&map, &name, keys, proto, port)
            .map(|keys| (keys, true))
    }

    #[cfg(feature = "daemon")]
    /// Successful named dials, most recent peer per destination.
    pub fn chosen_replicas(&self) -> Vec<(String, String)> {
        lock(&self.inner.replicas).chosen.clone()
    }

    fn selected(&self, _target: &Target, _port: u16, _peer: NodeId) {
        #[cfg(feature = "daemon")]
        {
            let mut state = lock(&self.inner.replicas);
            let name = format!("{_target}:{_port}");
            state.chosen.retain(|(n, _)| *n != name);
            if state.chosen.len() == 256 {
                state.chosen.remove(0);
            }
            state.chosen.push((name, _peer.to_hex()));
        }
    }

    /// Candidates for an approved ingress that accepts any publisher.
    pub fn tcp_publishers(
        &self,
        port: u16,
    ) -> Result<impl Iterator<Item = NodeId> + '_, ErrorObject> {
        let map = self
            .netmap()
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::PeerUnreachable))?;
        let keys = map.peers.iter().map(|p| p.key).collect();
        let peers = lock(&self.inner.replicas).order(
            &map,
            &format!(":tcp:{port}"),
            keys,
            Proto::Tcp,
            port,
        )?;
        Ok(attempts(peers, move |key| {
            self.netmap()
                .is_some_and(|map| Self::publishes(&map, Proto::Tcp, port, key))
        }))
    }
    /// Cool down only failed opens, never a policy rejection.
    pub fn failed_open(&self, peer: NodeId, port: u16, code: ErrorCode) -> bool {
        failed_open(&self.inner.replicas, peer, port, code)
    }
    /// Selects a replica before returning the accepted stream.
    #[inline(never)]
    pub async fn dial_tcp_target(
        &self,
        target: &Target,
        port: u16,
    ) -> Result<TcpStream, ErrorObject> {
        let (keys, service) = self.selection(target, Proto::Tcp, port)?;
        if !service {
            return self.dial_tcp(keys[0], port).await;
        }
        let eligible = attempts(keys, |key| {
            self.replica_eligible(target, Proto::Tcp, port, key)
        });
        let (peer, stream) = open_replica(&self.inner.replicas, port, eligible, |peer| {
            self.dial_replica(peer, port)
        })
        .await?;
        self.selected(target, port, peer);
        Ok(stream)
    }

    pub(crate) fn replica_eligible(
        &self,
        target: &Target,
        proto: Proto,
        port: u16,
        key: NodeId,
    ) -> bool {
        let guard = read(&self.inner.lock);
        let Some(map) = self.netmap() else {
            return false;
        };
        let keys = target.candidates_with_names(&map, guard.as_ref());
        keys.is_ok_and(|(keys, service)| service && keys.contains(&key))
            && Self::publishes(&map, proto, port, key)
    }

    fn publishes(map: &Netmap, proto: Proto, port: u16, key: NodeId) -> bool {
        map.peers.iter().any(|p| {
            p.key == key
                && p.online
                && !p.paused
                && p.allow_out.allows(proto, port)
                && p.services.iter().any(|s| {
                    s.proto == proto
                        && s.port == port
                        && (proto != Proto::Tcp || s.available != Some(false))
                })
        })
    }
    async fn associate_replica(
        &self,
        target: &Target,
        port: u16,
        key: NodeId,
    ) -> Result<UdpSocket, ErrorObject> {
        let socket = self.dial_udp(key, port).await?;
        if !self.replica_eligible(target, Proto::Udp, port, key) {
            return Err(ErrorObject::from_code(ErrorCode::ServiceUnavailable));
        }
        self.selected(target, port, key);
        Ok(socket)
    }
    pub(crate) async fn open_udp_replica(
        &self,
        target: &Target,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        let (keys, service) = self.selection(target, Proto::Udp, port)?;
        if !service {
            return Err(ErrorObject::from_code(ErrorCode::NotFound));
        }
        self.associate_replica(target, port, keys[0]).await
    }
    /// Opens a datagram association on an eligible replica.
    #[inline(never)]
    pub async fn dial_udp_target(
        &self,
        target: &Target,
        port: u16,
    ) -> Result<UdpSocket, ErrorObject> {
        let (keys, service) = self.selection(target, Proto::Udp, port)?;
        if !service {
            return self.dial_udp(keys[0], port).await;
        }
        let socket = self.associate_replica(target, port, keys[0]).await?;
        Ok(socket.follow(self.clone(), target.clone(), port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_that_beats_a_direct_path_ranks_like_one() {
        let relay = latchet_proto::netmap::peer_relay_id(NodeId::from_bytes([7; 32]));
        let relayed = PathKind::PeerRelay(relay);
        assert_eq!(path_rank(Some(&PathKind::Direct), || true), 0);
        assert_eq!(path_rank(Some(&relayed), || true), 0);
        assert_eq!(path_rank(Some(&relayed), || false), 1);
    }

    #[test]
    fn a_map_does_not_bring_back_the_state_of_a_node_that_was_logged_out() {
        let dir = std::env::temp_dir().join(format!("latchet-late-map-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let location = StateLocation::directory(&dir);
        let state: NodeState = serde_json::from_value(serde_json::json!({
            "version": state::STATE_VERSION,
            "node_id": "11".repeat(32),
            "name": "laptop",
            "network": { "id": NetworkId::from_bytes([2; 16]), "suffix": "alpha-fox" },
            "server_key": "22".repeat(32),
            "control": "control.example:443",
        }))
        .unwrap();
        state::save(&location, &state).unwrap();
        let mut network = state.network.clone();
        network.suffix = "beta-owl".to_owned();
        save_network(&location, network.clone(), false);
        let saved = state::load(&location).unwrap().unwrap();
        assert_eq!(saved.network.suffix, "beta-owl");
        state::clear_registration(&location).unwrap();
        save_network(&location, network, false);
        assert!(state::load(&location).unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn one_dial_reaches_the_next_online_replica_after_backend_refusal() {
        let first = NodeId::from_bytes([1; 32]);
        let second = NodeId::from_bytes([2; 32]);
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let refused = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = refused.local_addr().unwrap();
        drop(refused);
        let running = healthy.local_addr().unwrap();
        let replicas = Mutex::new(Replicas::default());
        let (selected, stream) = open_replica(
            &replicas,
            80,
            attempts(vec![first, second], |_| true),
            |peer| async move {
                let addr = if peer == first { closed } else { running };
                tokio::net::TcpStream::connect(addr)
                    .await
                    .map_err(|_| ErrorObject::from_code(ErrorCode::PeerUnreachable))
            },
        )
        .await
        .unwrap();
        assert_eq!(selected, second);
        assert_eq!(stream.peer_addr().unwrap(), running);
        let denied = open_replica(
            &replicas,
            80,
            [first, second].into_iter(),
            |peer| async move {
                if peer == first {
                    Err(ErrorObject::from_code(ErrorCode::PolicyDenied))
                } else {
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(denied.code, ErrorCode::PolicyDenied);
    }

    #[tokio::test]
    async fn one_dial_passes_a_replica_whose_membership_expired() {
        let expired = NodeId::from_bytes([1; 32]);
        let healthy = NodeId::from_bytes([2; 32]);
        let this = NodeId::from_bytes([3; 32]);
        let dial = |own: bool| {
            move |peer: NodeId| async move {
                match (own, peer == expired) {
                    (true, _) => Err(replica_error(peer, SessionError::GrantExpired(this))),
                    (_, true) => Err(replica_error(peer, SessionError::GrantExpired(peer))),
                    _ => Ok(()),
                }
            }
        };
        let replicas = Mutex::new(Replicas::default());
        let keys = [expired, healthy];
        let (selected, ()) = open_replica(&replicas, 80, keys.into_iter(), dial(false))
            .await
            .unwrap();
        assert_eq!(selected, healthy);
        let error = open_replica(&replicas, 80, [expired].into_iter(), dial(false))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::PeerUnreachable);
        assert!(error.message.contains("expired"), "{}", error.message);
        let error = open_replica(&replicas, 80, keys.into_iter(), dial(true))
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
    }

    #[test]
    fn a_dial_to_an_offline_peer_names_it_and_an_online_namesake() {
        use latchet_proto::identity::NetworkId;
        use latchet_proto::netmap::{Peer, RelayTicket, SelfNode};
        use latchet_proto::policy::AllowList;
        let id = NetworkId::from_bytes([1; 16]);
        let key = |i| NodeId::from_bytes([i; 32]);
        let addr = |i| latchet_proto::names::node_ip6(&id, &key(i));
        let peer = |i, name: &str, online| Peer {
            name: NodeName::parse(name).unwrap(),
            key: key(i),
            ip6: addr(i),
            tags: vec![],
            online,
            paused: false,
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            allow_in: AllowList::empty(),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            shared: false,
        };
        let mut map = Netmap {
            version: 1,
            network: Network {
                id,
                suffix: "latchet.internal".into(),
            },
            self_node: SelfNode {
                key: key(9),
                name: NodeName::parse("caller").unwrap(),
                ip6: addr(9),
                tags: vec![],
                expires_at: None,
                routes_in: None,
                routes_out: None,
            },
            peers: vec![
                peer(1, "api", false),
                peer(2, "api-2", true),
                peer(3, "api-db", true),
                peer(4, "web", true),
            ],
            relays: vec![],
            relay_ticket: RelayTicket::from_raw(b"{}", &[0; 64]),
            endpoints: vec![],
            server_time: 0,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        let error = offline_peer(&map, key(1)).expect("offline");
        assert_eq!(error.code, ErrorCode::PeerUnreachable);
        assert!(
            error.message.starts_with("api is offline"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("api-2 is online"),
            "{}",
            error.message
        );
        // Online peers and unknown keys keep the error the dial produced.
        assert!(offline_peer(&map, key(4)).is_none());
        assert!(offline_peer(&map, key(7)).is_none());
        // Without a numbered namesake that is online, only the peer is named.
        map.peers[1].online = false;
        let error = offline_peer(&map, key(1)).expect("offline");
        assert!(!error.message.contains("api-"), "{}", error.message);
    }

    #[test]
    fn rotation_filters_unusable_ports_and_skips_failed_replicas_until_a_new_map() {
        use latchet_proto::identity::NetworkId;
        use latchet_proto::netmap::{Peer, RelayTicket, SelfNode};
        use latchet_proto::policy::{AllowList, PortSpec};
        let id = NetworkId::from_bytes([1; 16]);
        let key = |i| NodeId::from_bytes([i; 32]);
        let addr = |i| latchet_proto::names::node_ip6(&id, &key(i));
        let mut map = Netmap {
            version: 1,
            network: Network {
                id,
                suffix: "latchet.internal".into(),
            },
            self_node: SelfNode {
                key: key(9),
                name: NodeName::parse("caller").unwrap(),
                ip6: addr(9),
                tags: vec![],
                expires_at: None,
                routes_in: None,
                routes_out: None,
            },
            peers: (1..=8)
                .map(|i| Peer {
                    name: NodeName::parse(&format!("web-{i}")).unwrap(),
                    key: key(i),
                    ip6: addr(i),
                    tags: vec![],
                    online: i != 1,
                    paused: i == 2,
                    endpoints: vec![],
                    home_relay: None,
                    services: vec![Service {
                        proto: Proto::Tcp,
                        port: if i == 3 { 81 } else { 80 },
                        available: (i == 4).then_some(false),
                    }],
                    allow_in: AllowList::empty(),
                    allow_out: if i == 5 {
                        AllowList::empty()
                    } else {
                        AllowList::canonicalise(vec![PortSpec::tcp(80)])
                    },
                    lock: None,
                    offers: Default::default(),
                    shared: false,
                })
                .collect(),
            relays: vec![],
            relay_ticket: RelayTicket::from_raw(b"{}", &[0; 64]),
            endpoints: vec![],
            server_time: 0,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        let mut state = Replicas::default();
        let candidates = || (1..=8).map(key).collect();
        assert_eq!(
            state
                .order(&map, "web", candidates(), Proto::Tcp, 80)
                .unwrap(),
            vec![key(6), key(7), key(8)]
        );
        assert_eq!(
            state
                .order(&map, "web", candidates(), Proto::Tcp, 80)
                .unwrap()[0],
            key(7)
        );
        state
            .failed_tcp
            .push((key(6), 80, std::time::Instant::now()));
        assert_eq!(
            state
                .order(&map, "web", candidates(), Proto::Tcp, 80)
                .unwrap(),
            vec![key(7), key(8)]
        );
        for peer in &mut map.peers[5..] {
            peer.allow_out = AllowList::canonicalise(vec![
                PortSpec::tcp(80),
                PortSpec::tcp(81),
                PortSpec::udp(80),
            ]);
            peer.services.extend([
                Service {
                    proto: Proto::Tcp,
                    port: 81,
                    available: None,
                },
                Service {
                    proto: Proto::Udp,
                    port: 80,
                    available: None,
                },
            ]);
        }
        for (proto, port) in [(Proto::Tcp, 81), (Proto::Udp, 80)] {
            assert!(state
                .order(&map, "other", candidates(), proto, port)
                .unwrap()
                .contains(&key(6)));
        }
        map.version += 1;
        assert_eq!(
            state
                .order(&map, "web", candidates(), Proto::Tcp, 80)
                .unwrap()[0],
            key(6)
        );
        map.peers[0].online = true;
        let ordered = Replicas::default()
            .order(&map, "web", candidates(), Proto::Tcp, 80)
            .unwrap();
        let withdrawn = std::cell::Cell::new(false);
        let mut remaining = attempts(ordered, |id| {
            !withdrawn.get() || (id != key(6) && id != key(7))
        });
        assert_eq!(remaining.next(), Some(key(1)));
        withdrawn.set(true);
        assert_eq!(remaining.collect::<Vec<_>>(), vec![key(8)]);
        map.peers[0].online = false;
        for (i, code) in [
            (1, ErrorCode::PeerUnreachable),
            (2, ErrorCode::PeerPaused),
            (3, ErrorCode::ServiceUnavailable),
            (4, ErrorCode::ServiceUnavailable),
            (5, ErrorCode::PolicyDenied),
        ] {
            assert_eq!(
                state
                    .order(&map, "web", vec![key(i)], Proto::Tcp, 80)
                    .unwrap_err()
                    .code,
                code
            );
        }
    }

    fn endpoint(text: &str) -> ControlEndpoint {
        ControlEndpoint::parse(text).expect("endpoint")
    }

    #[test]
    fn the_endpoint_that_answered_moves_to_the_front_and_the_rest_keep_their_order() {
        let join = Join {
            endpoints: Mutex::new(vec![
                endpoint("a.example:7300"),
                endpoint("b.example:7300"),
                endpoint("c.example:7300"),
            ]),
            canonical: Mutex::new(vec![
                endpoint("a.example:7300"),
                endpoint("b.example:7300"),
                endpoint("c.example:7300"),
            ]),
            token: None,
        };
        let order = |join: &Join| {
            lock(&join.endpoints)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };
        join.promote(&endpoint("c.example:7300"));
        assert_eq!(
            order(&join),
            ["c.example:7300", "a.example:7300", "b.example:7300"]
        );
        assert_eq!(
            join.primary().as_ref().map(ToString::to_string).as_deref(),
            Some("a.example:7300")
        );
        let (canonical, preferred) = join.canonical_and_preferred();
        assert_eq!(
            canonical
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["a.example:7300", "b.example:7300", "c.example:7300"]
        );
        assert_eq!(
            preferred.as_ref().map(ToString::to_string).as_deref(),
            Some("c.example:7300")
        );
        join.promote(&endpoint("c.example:7300"));
        assert_eq!(
            order(&join),
            ["c.example:7300", "a.example:7300", "b.example:7300"]
        );
        // An address the list does not know is not added by a registration.
        join.promote(&endpoint("z.example:7300"));
        assert_eq!(order(&join).len(), 3);
    }

    #[test]
    fn a_saved_node_that_cannot_reach_the_server_is_told_the_address() {
        for last in [None, Some(ErrorCode::ControlUnavailable)] {
            let error = startup_timeout_error(last, None, Some("s.example:7300"));
            assert_eq!(error.code, ErrorCode::Timeout);
            assert!(
                error.message.contains("s.example:7300"),
                "{}",
                error.message
            );
            assert!(!error.hint.contains("join key"), "{}", error.hint);
        }
    }

    #[test]
    fn a_start_that_met_another_server_key_says_so() {
        let error = startup_timeout_error(
            Some(ErrorCode::ServerKeyChanged),
            None,
            Some("s.example:7300"),
        );
        assert_eq!(error.code, ErrorCode::ServerKeyChanged);
        assert!(error.message.contains("key"), "{}", error.message);
    }

    #[test]
    fn a_start_refused_for_the_registration_rate_says_so() {
        let refused = startup_timeout_error(Some(ErrorCode::RateLimited), None, None);
        assert_eq!(refused.code, ErrorCode::RateLimited);
        assert!(refused.message.contains("too many registrations"));
        assert!(!refused.hint.contains("join key"));
        for other in [None, Some(ErrorCode::ControlUnavailable)] {
            assert_eq!(
                startup_timeout_error(other, None, None).code,
                ErrorCode::Timeout
            );
        }
        let proxied = startup_timeout_error(None, Some("http://127.0.0.1:9"), None);
        assert_eq!(proxied.code, ErrorCode::Timeout);
        assert!(proxied.message.contains("http://127.0.0.1:9"));
        assert!(proxied.hint.contains("HTTPS_PROXY"));
    }

    #[test]
    fn a_list_from_the_server_replaces_the_saved_one_and_keeps_the_answering_endpoint_first() {
        let join = Join {
            endpoints: Mutex::new(vec![endpoint("b.example:7300"), endpoint("a.example:7300")]),
            canonical: Mutex::new(vec![endpoint("b.example:7300"), endpoint("a.example:7300")]),
            token: None,
        };
        join.replace(vec![
            endpoint("a.example:7300"),
            endpoint("b.example:7300"),
            endpoint("c.example:7300"),
        ]);
        let order: Vec<String> = lock(&join.endpoints)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            order,
            ["b.example:7300", "a.example:7300", "c.example:7300"]
        );
        assert_eq!(
            join.primary().as_ref().map(ToString::to_string).as_deref(),
            Some("a.example:7300")
        );
        // An endpoint the server dropped is not kept.
        join.replace(vec![endpoint("c.example:7300")]);
        let order: Vec<String> = lock(&join.endpoints)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(order, ["c.example:7300"]);
        assert_eq!(
            join.primary().as_ref().map(ToString::to_string).as_deref(),
            Some("c.example:7300")
        );
    }

    async fn start_locked_test_node(dir: &std::path::Path) -> (Node, Netmap, NodeId) {
        let (lock_material, map_v1, mut map_v2, peer_key) =
            crate::lock::tests::locked_policy_update_fixture();
        let node = crate::control::tests::start_test_node(
            StateLocation::directory(dir),
            Some(lock_material),
            Some(map_v1),
        )
        .await;
        map_v2.self_node.key = node.node_id();
        map_v2.self_node.ip6 = latchet_proto::names::node_ip6(&map_v2.network.id, &node.node_id());
        (node, map_v2, peer_key)
    }

    // The first map is visible, and the node started, a moment before its event
    // is sent, so that event can still arrive here. The control connection
    // reports its own state changes on the same channel.
    async fn next_netmap_event(
        events: &mut tokio::sync::broadcast::Receiver<NodeEvent>,
    ) -> NodeEvent {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match events.recv().await.unwrap() {
                    NodeEvent::Control(_) | NodeEvent::NetmapApplied { version: 1 } => {}
                    event => return event,
                }
            }
        })
        .await
        .expect("a network map event")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_succeeds_while_on_netmap_awaits_lock_persistence() {
        let dir =
            std::env::temp_dir().join(format!("latchet-lock-flush-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (node, map_v2, peer_key) = start_locked_test_node(&dir).await;
        assert_eq!(node.map_version(), 1);
        let target = Target::Name("db".to_owned());
        assert_eq!(node.resolve(&target).unwrap(), peer_key);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let entered_tx = Mutex::new(Some(entered_tx));
        let release_rx = Mutex::new(Some(release_rx));
        *lock(&node.inner.persist_hook) = Some(Arc::new(move || {
            if let Some(tx) = lock(&entered_tx).take() {
                let _ = tx.send(());
            }
            if let Some(rx) = lock(&release_rx).take() {
                let _ = rx.recv();
            }
        }));

        let mut events = node.inner.events.subscribe();
        let inner = node.inner.clone();
        let update_task = tokio::task::spawn_blocking(move || on_netmap(&inner, Arc::new(map_v2)));

        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("on_netmap should reach lock persistence");
        })
        .await
        .unwrap();

        // While lock.json persistence is blocked, Inner::lock must be released
        // so outbound dials can resolve against the previously committed map.
        assert!(
            node.inner.lock.try_read().is_ok(),
            "Inner::lock must not be held during disk persistence"
        );
        assert_eq!(node.resolve(&target).unwrap(), peer_key);
        assert_eq!(node.map_version(), 1);

        release_tx.send(()).unwrap();
        update_task.await.unwrap();

        assert_eq!(node.map_version(), 2);
        let event = next_netmap_event(&mut events).await;
        assert!(matches!(event, NodeEvent::NetmapApplied { version: 2 }));
        let saved: crate::lock::LockStateFile =
            serde_json::from_slice(&std::fs::read(dir.join(crate::lock::LOCK_STATE_FILE)).unwrap())
                .unwrap();
        assert_eq!(saved.policy_version, 2);

        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn locked_netmap_rejects_and_pauses_admission_when_lock_persist_fails() {
        let dir =
            std::env::temp_dir().join(format!("latchet-lock-flush-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (node, map_v2, _) = start_locked_test_node(&dir).await;
        assert_eq!(node.map_version(), 1);
        assert!(
            !node.inner.session_admission.as_ref().unwrap().is_paused(),
            "admission should be open after v1"
        );

        // Point lock state path under a regular file so write_atomic_private fails.
        let blocker = dir.join("not-a-directory");
        std::fs::write(&blocker, b"x").unwrap();
        write(&node.inner.lock)
            .as_mut()
            .unwrap()
            .set_state_path(blocker.join(crate::lock::LOCK_STATE_FILE));

        let mut events = node.inner.events.subscribe();
        on_netmap(&node.inner, Arc::new(map_v2));

        assert_eq!(node.map_version(), 1);
        assert!(
            node.inner.session_admission.as_ref().unwrap().is_paused(),
            "admission must remain paused after lock persistence failure"
        );
        assert!(
            read(&node.inner.lock)
                .as_ref()
                .unwrap()
                .state_needs_commit(),
            "lock state_needs_commit must be set after persistence failure"
        );
        let event = next_netmap_event(&mut events).await;
        assert!(matches!(event, NodeEvent::NetmapRejected(_)));

        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_join_key_naming_a_replaced_server_key_keeps_the_saved_registration() {
        use latchet_proto::identity::JoinSecret;
        let key = |byte| NodeId::from_bytes([byte; 32]);
        let mut saved: NodeState = serde_json::from_value(serde_json::json!({
            "version": state::STATE_VERSION,
            "node_id": "11".repeat(32),
            "name": "laptop",
            "network": { "id": NetworkId::from_bytes([2; 16]), "suffix": "alpha-fox" },
            "server_key": "22".repeat(32),
            "control": "moved.example:443",
        }))
        .unwrap();
        saved.replace_server_key(key(0x33));
        let token = |server| {
            JoinToken::new(
                endpoint("old.example:443"),
                server,
                JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").unwrap(),
            )
        };
        for named in [key(0x22), key(0x33)] {
            let (join, pinned) = join_for(Some(&token(named)), Some(&saved)).unwrap();
            assert_eq!(pinned, key(0x33));
            assert_eq!(
                *lock(&join.canonical),
                [endpoint("moved.example:443"), endpoint("old.example:443")]
            );
        }
        // A key for another server replaces the registration.
        let (join, pinned) = join_for(Some(&token(key(0x44))), Some(&saved)).unwrap();
        assert_eq!(pinned, key(0x44));
        assert_eq!(*lock(&join.canonical), [endpoint("old.example:443")]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_restarts_with_its_join_key_under_another_host_name() {
        use latchet_proto::identity::JoinSecret;
        let dir = std::env::temp_dir().join(format!("latchet-lock-rejoin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let location = StateLocation::directory(&dir);
        let (material, map, _, _) = crate::lock::tests::locked_policy_update_fixture();
        let node = crate::control::tests::start_test_node(
            location.clone(),
            Some(material.clone()),
            Some(map),
        )
        .await;
        node.shutdown().await.unwrap();
        let saved = state::load(&location).unwrap().unwrap();
        // The grant was signed for "api"; no host is called that.
        let token = JoinToken::new(
            endpoint("127.0.0.1:1"),
            saved.server_key,
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").unwrap(),
        )
        .with_lock_material(material);
        let node = Node::start(NodeConfig::new(location).with_token(token))
            .await
            .expect("the member restarts");
        assert_eq!(node.name().unwrap().as_str(), "api");
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_announcement_the_server_dropped_is_forgotten_while_the_old_key_is_accepted() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let pair = Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
        let pinned = NodeId::from_slice(pair.public_key().as_ref()).unwrap();
        let payload = b"ticket";
        let signature = pair.sign(&latchet_proto::sign::relay_ticket_signing_input(payload));
        let ticket = latchet_proto::netmap::RelayTicket::from_raw(
            payload,
            signature.as_ref().try_into().unwrap(),
        );
        let next = NextServerKey {
            key: NodeId::from_bytes([9; 32]),
            at: 1_000_000,
        };
        let trust = ServerKeyTrust::new(pinned, Some(next));
        // The old key's time is over: its word no longer counts.
        assert!(!trust.withdraw(&ticket, next.at + 8 * 24 * 60 * 60));
        let forged = latchet_proto::netmap::RelayTicket::from_raw(payload, &[0; 64]);
        assert!(!trust.withdraw(&forged, next.at));
        assert!(trust.withdraw(&ticket, next.at));
        assert_eq!(trust.next(), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ended_membership_takes_the_peers_and_no_late_map_returns_them() {
        let dir = std::env::temp_dir().join(format!("latchet-ended-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (node, map_v2, _) = start_locked_test_node(&dir).await;
        assert!(!node.peers().is_empty());
        end_membership(&node.inner);
        assert!(node.peers().is_empty());
        on_netmap(&node.inner, Arc::new(map_v2));
        assert!(node.peers().is_empty());
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_state_write_on_reconnect_keeps_a_locked_node_running() {
        let dir = std::env::temp_dir().join(format!("latchet-resave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (node, _, _) = start_locked_test_node(&dir).await;
        let registration = read(&node.inner.registered).clone().unwrap();
        // A directory in its place cannot be replaced by the new file.
        std::fs::remove_file(dir.join(state::STATE_FILE)).unwrap();
        std::fs::create_dir_all(dir.join(state::STATE_FILE).join("x")).unwrap();
        on_registered(&node.inner, &registration).expect("the node goes on");
        let _ = node.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "router")]
    #[tokio::test]
    async fn a_connector_does_not_route_without_its_grant_directory() {
        use latchet_proto::identity::JoinSecret;
        let dir = std::env::temp_dir().join(format!("latchet-connector-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let location = StateLocation::directory(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        state::save_preferences(
            &location,
            &state::NodePreferences {
                router: true,
                cross_org: true,
                ..Default::default()
            },
        )
        .unwrap();
        let token = JoinToken::new(
            endpoint("127.0.0.1:1"),
            NodeId::from_bytes([1; 32]),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").unwrap(),
        );
        let mut config = NodeConfig::new(location).with_token(token);
        config.router_enabler = Some(enable_router_on_session);
        let error = Node::start(config).await.expect_err("refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
