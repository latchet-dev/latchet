// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Control channel listener and method dispatch.
//!
//! The control channel is TLS 1.3 over TCP with a length prefixed JSON frame
//! protocol. A peer proves possession of its node key in the TLS handshake; the
//! key alone grants nothing, because every method is authorised against the
//! state the server holds. No method here can change policy, create a join
//! secret, remove a node or create a public ingress: those exist only on the
//! admin socket.

#![forbid(unsafe_code)]

pub mod netmap;
pub mod peer_relay;
pub mod session;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet_core::tls::{
    peer_key_from_certificates, server_config_control, Identity, NodeKey, PeerFilter,
};
use latchet_proto::control::{
    AccessRequestUpdate, ListAccessRequestsResult, MintChildKeyParams, MintChildKeyResult,
    PeerRelayWakeParams, PushEvent, RegisterParams, RegisterResult, ReportEventsParams,
    ReportPathsParams, RequestAccessParams, RequestAccessResult, RevokeChildKeyParams,
    SetEndpointsParams, SetPeerRelayParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NetworkId;
use latchet_proto::ip::source_prefix;
use latchet_proto::naming;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

/// Protocol constants from the control channel specification.
pub mod limits {
    use std::time::Duration;

    /// How long the TLS handshake may take.
    pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    /// After the handshake the first request must be register.
    pub const REGISTER_DEADLINE: Duration = Duration::from_secs(10);
    /// A node that sends nothing for this long is declared offline.
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
    /// Unregistered connections the server accepts at the same time.
    pub const MAX_UNREGISTERED: usize = 256;
    /// Unregistered connections one source address (IPv6: one /64) holds once
    /// half of all places are taken, so that a single source leaves room for
    /// the others. Below that a source is not limited: a whole site behind one
    /// address reconnects at once after an outage.
    pub const MAX_UNREGISTERED_PER_SOURCE: usize = 32;
    /// Connections one node may hold while it hands over to a new one.
    pub const MAX_CONNECTIONS_PER_NODE: u32 = 2;
    /// New-node registration attempts allowed per source address per minute.
    pub const REGISTRATION_ATTEMPTS_PER_MINUTE: u32 = 10;
    /// Reconnects per minute one current node makes without touching its
    /// address's budget. Beyond it the node's attempts count like a new one's.
    pub const NODE_RECONNECTS_PER_MINUTE: u32 = 30;
    /// Registers per source address per minute that the server may be asked
    /// about and answer "not current" for. Past it the address's registers
    /// without a join key are charged without asking.
    ///
    /// Current nodes do not use it, so a site of hundreds of nodes behind one
    /// address all come back after a restart. The ones that do are removed
    /// nodes trying once and keys the server never saw; at one every two
    /// seconds an address cannot turn connections into a load on the server's
    /// store, and a few stale nodes at a shared address do not hide the
    /// current ones.
    pub const CURRENT_MISSES_PER_MINUTE: u32 = 30;
    /// Minimum spacing between two event report batches.
    pub const REPORT_INTERVAL: Duration = Duration::from_secs(5);
    /// How long map changes are collected before one push is sent.
    ///
    /// A burst of changes (nodes joining, services appearing, a policy applied)
    /// must not turn into one full map write per change on every watched
    /// connection.
    pub const NETMAP_PUSH_DELAY: Duration = Duration::from_millis(20);
    /// Ping burst per connection.
    pub const PING_BURST: u32 = 4;
    /// Ping refill period.
    pub const PING_REFILL: Duration = Duration::from_millis(500);
    /// Minimum spacing between two `netmap_resync` requests on one connection.
    pub const NETMAP_RESYNC_INTERVAL: Duration = Duration::from_secs(1);
    /// Minimum spacing between two `list_access_requests` calls on one connection.
    pub const LIST_ACCESS_REQUESTS_INTERVAL: Duration = Duration::from_secs(1);
    /// `set_endpoints` requests one connection may send at once. A node sends
    /// a few as its addresses and relay settle after start-up or a network
    /// change.
    pub const SET_ENDPOINTS_BURST: u32 = 10;
    /// `set_services` requests one connection may send at once. A node that
    /// publishes port by port sends at most two lists per port (one it waits
    /// for, one from its background publisher), up to every port it may have.
    pub const SET_SERVICES_BURST: u32 = 2 * latchet_proto::limits::MAX_SERVICES_PER_NODE as u32;
    /// Sustained spacing of `set_endpoints` and of `set_services` requests on
    /// one connection, once the burst is used.
    pub const SET_PUBLICATION_INTERVAL: Duration = Duration::from_secs(1);
    /// `mint_child_key` requests one node may send at once: as many children
    /// as a delegation scope may ever hold live, so an orchestrator can fill
    /// its whole allowance without waiting.
    pub const MINT_CHILD_KEY_BURST: u32 = latchet_proto::limits::MAX_DELEGATED_CHILDREN;
    /// Sustained spacing of `mint_child_key` and `revoke_child_key` requests
    /// per node once the burst is used.
    pub const MINT_CHILD_KEY_INTERVAL: Duration = Duration::from_secs(1);
    /// Minimum spacing between two `set_peer_relay` requests on one connection.
    pub const SET_PEER_RELAY_INTERVAL: Duration = Duration::from_secs(1);
    /// Minimum spacing between two `report_paths` requests on one connection.
    pub const REPORT_PATHS_INTERVAL: Duration = Duration::from_secs(5);
}

/// How one pushed map reaches the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetmapKind {
    /// A complete map event.
    Full,
    /// The change from the version the connection applied.
    Delta,
}

/// One complete network map push, already framed for the wire.
///
/// The map is built and encoded once, on a build thread, so the connection task
/// only writes bytes. A map that does not fit one frame is split: every frame is
/// length-prefixed and written in order, and `bytes` is the size of the encoded
/// event payload before framing.
#[derive(Debug)]
pub struct NetmapPush {
    /// The map version this push carries.
    pub version: u64,
    /// Whether this is a whole map or the change since `last_version`.
    pub kind: NetmapKind,
    /// The length-prefixed control frames, in write order.
    pub frames: Vec<Vec<u8>>,
    /// Size of the encoded event payload, before framing.
    pub bytes: usize,
}

/// What one connection asks the handler for.
#[derive(Debug, Clone, Default)]
pub struct NetmapRequest {
    /// True for the map a node receives right after it starts watching: that map
    /// is what registration waits for, so a build pool may give it priority over
    /// pushes to connections that are already live.
    pub first_map: bool,
    /// True when the node needs a whole map whatever the versions say (a node
    /// answered a resync request).
    pub force_full: bool,
    /// The newest map version the connection has written. A delta is the change
    /// since exactly this version. It counts in the node's own versions (see
    /// [`Handler::subscribe_node`]).
    pub last_version: u64,
    /// True when the node asked for the standby routers of its routes.
    pub route_standby: bool,
    /// True when the node declared `accept_shared_peers` on this connection.
    ///
    /// Without it the map must not carry a shared peer or relay, or a ticket
    /// with `xn`: a release that does not know them rejects the whole map.
    pub shared_peers: bool,
}

/// The state the control listener needs from the server.
///
/// The maps a handler returns are already limited to what the receiving node
/// may see: the map is the only description of the network a node receives.
pub trait Handler: Send + Sync + 'static {
    /// True when `key` is a node the network currently admits: registered,
    /// not removed and not expired.
    ///
    /// The listener asks before it charges a register without a join key to
    /// the source address's budget, so a node behind a shared address can
    /// reconnect after a restart without waiting for that budget. The TLS
    /// handshake has already proved the key, so the answer must come from
    /// server state alone. The listener only asks while the key has free
    /// reconnects left and the source address has not used up its "not
    /// current" answers for the minute, but it asks before the address's
    /// budget is checked, so it must be a cheap lookup. A key it reports
    /// current whose register then fails is charged and loses its free
    /// reconnects for a minute. The default treats every key as new, which
    /// charges every register.
    fn is_current_node(&self, _key: NodeKey) -> impl Future<Output = bool> + Send {
        async { false }
    }

    /// Registers or refreshes a node and returns its identity attributes.
    ///
    /// The listener has already checked that the node speaks this protocol
    /// version.
    fn register(
        &self,
        key: NodeKey,
        params: RegisterParams,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<RegisterResult, ErrorObject>> + Send;

    /// Stores the reachability candidates and the chosen home relay.
    fn set_endpoints(
        &self,
        key: NodeKey,
        params: SetEndpointsParams,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send;

    /// Stores the ports this node publishes.
    fn set_services(
        &self,
        key: NodeKey,
        params: SetServicesParams,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send;

    /// Stores connection events for the policy suggestion tool.
    fn report_events(
        &self,
        key: NodeKey,
        params: ReportEventsParams,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send;

    /// Marks the node as paused while keeping registration and membership.
    fn pause(&self, _key: NodeKey) -> impl Future<Output = Result<(), ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Advertises peer-relay capability and local hosting consent (`set_peer_relay`).
    fn set_peer_relay(
        &self,
        _key: NodeKey,
        _params: SetPeerRelayParams,
        _peer: SocketAddr,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Reports verified direct peer paths and platform UDP relay reachability (`report_paths`).
    fn report_paths(
        &self,
        _key: NodeKey,
        _params: ReportPathsParams,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Requests NAT hole punching on a peer relay and/or wakes a visible peer (`peer_relay_wake`).
    fn peer_relay_wake(
        &self,
        _key: NodeKey,
        _params: PeerRelayWakeParams,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Subscribes this registered connection to per-node `peer_relays` and
    /// `peer_relay_punch` push events.
    fn subscribe_peer_relay(
        &self,
        _network: &NetworkId,
        _key: NodeKey,
    ) -> Option<tokio::sync::mpsc::Receiver<PushEvent>> {
        None
    }

    /// Marks the node as logged out. Ephemeral nodes are removed immediately.
    fn logout(&self, key: NodeKey) -> impl Future<Output = Result<(), ErrorObject>> + Send;

    /// Mints a narrower, shorter lived join key a node may hand to a child.
    fn mint_child_key(
        &self,
        key: NodeKey,
        params: MintChildKeyParams,
    ) -> impl Future<Output = Result<MintChildKeyResult, ErrorObject>> + Send;

    /// Revokes an unused child join key minted by this node.
    fn revoke_child_key(
        &self,
        _key: NodeKey,
        _params: RevokeChildKeyParams,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Submits a node-side access request for administrator review.
    ///
    /// Never modifies policy or grants access. The default returns
    /// `unknown_method`, matching servers that do not support access requests.
    fn request_access(
        &self,
        _key: NodeKey,
        _params: RequestAccessParams,
    ) -> impl Future<Output = Result<RequestAccessResult, ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Returns this node's own access requests and their current status.
    fn list_access_requests(
        &self,
        _key: NodeKey,
    ) -> impl Future<Output = Result<ListAccessRequestsResult, ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Subscribes to decision notifications for this node's access requests.
    ///
    /// Events are sent only after `watch_netmap` has been answered and never
    /// interleaved inside a `netmap_part` sequence.
    fn subscribe_access_requests(
        &self,
        _network: &NetworkId,
        _key: NodeKey,
    ) -> Option<tokio::sync::mpsc::Receiver<AccessRequestUpdate>> {
        None
    }

    /// Notes that a registered node answered as alive.
    ///
    /// Called after an accepted `Ping` has been answered, so it never delays the
    /// reply. A server that tracks presence by its open connections can ignore
    /// it; one that tracks it by a last-seen time refreshes that time here, and
    /// must not do blocking work in this call.
    fn on_ping(&self, _key: NodeKey) {}

    /// Subscribes to map versions for the network returned by registration.
    fn subscribe(&self, network: &NetworkId) -> watch::Receiver<u64>;

    /// Records whether the node understands peers and relays of other networks
    /// (`accept_shared_peers`), which decides whether it can be shared.
    ///
    /// Called with `true` when a connection declares it, and with `false` when
    /// a connection starts watching without having declared it: that node was
    /// downgraded. Neither a register nor a disconnect says anything about it.
    /// Both must be cheap when nothing changes: every older node takes the
    /// second call on every connection and every newer one the first, which is
    /// repeated once when it fails. The default answers the method
    /// as an older server does.
    fn set_shared_peers(
        &self,
        _key: NodeKey,
        _accepts: bool,
    ) -> impl Future<Output = Result<(), ErrorObject>> + Send {
        async { Err(ErrorObject::from_code(ErrorCode::UnknownMethod)) }
    }

    /// Subscribes to how far this node's map versions are ahead of the
    /// network's.
    ///
    /// The version of every map sent to the node is the network's version plus
    /// this lead. Raising the lead wakes this one node, with a version above
    /// every earlier one, and leaves the rest of its network alone. The lead
    /// never falls, not even when a share ends or the server restarts, or the
    /// node would ignore the maps that follow. Raise it together
    /// with the change it announces or after it; [`netmap::push_with_shared`]
    /// says in which order to read them.
    ///
    /// Asked once after registration and, while the answer is `None`, again
    /// when the node declares `accept_shared_peers`. `None` means a lead of
    /// zero. It is not asked again after that, so a node that declared must get
    /// `Some` even when it is not shared, or the connection would not notice a
    /// share that begins later.
    fn subscribe_node(&self, _network: &NetworkId, _key: NodeKey) -> Option<watch::Receiver<u64>> {
        None
    }

    /// The current network map for a registered node, encoded for the wire.
    /// Returns `NodeRemoved` or `NodeExpired` if the connection must end.
    ///
    /// The handler returns `None` for a map the connection already has, but only
    /// after it has taken the snapshot, because taking it is what arms the retry
    /// for a snapshot that is currently rate-limited. Skipping the call on a
    /// stale snapshot version would latchet the connection on an old map forever.
    fn netmap_for(
        &self,
        network: &NetworkId,
        key: NodeKey,
        request: NetmapRequest,
    ) -> impl Future<Output = Result<Option<NetmapPush>, ErrorObject>> + Send;

    /// How long one full network map build takes, as measured by the handler.
    ///
    /// The push coalescing window is bounded by this: a window shorter than a
    /// full build round would make pushes chase changes they can never catch.
    /// The default is used by handlers that do not build maps themselves.
    fn netmap_build_estimate(&self) -> Duration {
        Duration::from_millis(20)
    }

    /// How many map builds run at once, which a round of full maps is shared
    /// among. The default is used by handlers that do not build maps themselves.
    fn netmap_build_workers(&self) -> usize {
        std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
    }

    /// Called when the number of accepted connections waiting for their first
    /// register request changes.
    ///
    /// The control listener owns the admission gate, so it is the only place
    /// that knows a connection is still unregistered; handlers that do not
    /// report the figure keep the default.
    fn pending_registration(&self, _delta: i32) {}

    #[cfg(feature = "lab-counters")]
    fn control_handshake_completed(&self) {}

    #[cfg(feature = "lab-counters")]
    fn netmap_push_written(&self, _bytes: u64) {}

    /// Called once per connection after it ends, for any reason.
    ///
    /// `counted` is true when this connection's registration was accepted by
    /// the handler, which is what makes the handler count it as a live control
    /// connection. The handler marks the node offline only when the last such
    /// connection ends, never because an older connection finished after its
    /// replacement registered.
    fn disconnected(&self, key: NodeKey, counted: bool) -> impl Future<Output = ()> + Send;
}

/// One connection that has been accepted but has not registered yet.
///
/// The figure rises as sockets are accepted and falls when each one registers or
/// ends, which turns a join burst into a number an operator can read. Dropping
/// the guard releases the count, so a connection that fails its handshake or
/// sends something else first cannot leave the figure stuck above zero.
///
/// It also owns the connection's [`Admission`],
/// so those limits bound sockets that have not registered yet and does not cap
/// how many nodes can stay online.
struct PendingRegistration<H: Handler> {
    handler: Arc<H>,
    counted: bool,
    admission: Option<Admission>,
}

impl<H: Handler> PendingRegistration<H> {
    fn new(handler: Arc<H>, admission: Admission) -> Self {
        handler.pending_registration(1);
        Self {
            handler,
            counted: true,
            admission: Some(admission),
        }
    }

    /// The connection registered and is no longer waiting.
    fn registered(&mut self) {
        self.admission = None;
        if self.counted {
            self.counted = false;
            self.handler.pending_registration(-1);
        }
    }
}

impl<H: Handler> Drop for PendingRegistration<H> {
    fn drop(&mut self) {
        if self.counted {
            self.handler.pending_registration(-1);
        }
    }
}

/// One connection's room among those that have not registered, given back when
/// dropped.
#[derive(Debug)]
pub struct Admission {
    _permit: tokio::sync::OwnedSemaphorePermit,
    held: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    source: IpAddr,
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap();
        if let Some(count) = held.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.source);
            }
        }
    }
}

/// Why the control listener stopped.
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    /// The TLS configuration was rejected.
    #[error("TLS configuration was rejected: {0}")]
    Tls(#[from] latchet_core::tls::TlsError),
}

/// Knobs that tests shorten. Production uses the default.
#[derive(Debug, Clone)]
pub struct Config {
    /// TLS handshake timeout.
    pub handshake_timeout: Duration,
    /// Deadline for the first register request after the handshake.
    pub register_deadline: Duration,
    /// A connection that sends nothing for this long is closed.
    pub idle_timeout: Duration,
    /// Unregistered connections accepted at the same time.
    pub max_unregistered: usize,
    /// Connections one node may hold at the same time.
    pub max_connections_per_node: u32,
    /// New-node registration attempts allowed per source address per minute.
    ///
    /// A register from a node the handler reports as current does not count,
    /// up to [`limits::NODE_RECONNECTS_PER_MINUTE`] per node; a refused one
    /// counts after the fact and takes the node's free reconnects for a
    /// minute.
    pub registration_attempts_per_minute: u32,
    /// Minimum spacing between two event report batches.
    pub report_interval: Duration,
    /// How long a burst of map changes is collected before one push.
    pub netmap_push_delay: Duration,
    /// The download and documentation addresses a version mismatch sends a node
    /// to. A staging control plane sets its own; the default is the one this
    /// build was made with.
    pub sites: latchet_proto::control::Sites,
}

impl Config {
    /// The coalescing window for a push to one connection.
    ///
    /// Every push writes the whole network map, so the cost of a change grows
    /// with the number of connected nodes. A fixed window is fine for a handful
    /// of nodes and far too short for hundreds: a thousand-node burst would
    /// spend all its time re-sending the same map. The window therefore grows
    /// with the connection count, and stays well inside the five second bound
    /// within which a change has to reach the nodes.
    /// The upper bound comes from the measured full-build time: a window that is
    /// shorter than one round of full maps would spend every change building a
    /// map that is already out of date. The estimate is the time one map build
    /// took on this server, so the bound scales with the network and the policy
    /// instead of guessing from the connection count alone.
    /// The round is shared among the workers that build maps, not among every
    /// CPU: a server whose builds run on four workers takes four workers' time.
    pub fn netmap_push_delay_for(
        &self,
        connections: usize,
        build_estimate: Duration,
        build_workers: usize,
    ) -> Duration {
        let per_map_ms = build_estimate.as_millis() as u64;
        let workers = build_workers.max(1) as u64;
        // One full round: every watched connection builds and encodes its map.
        let round_ms = (connections as u64)
            .saturating_mul(per_map_ms.max(1))
            .saturating_div(workers);
        // The window has to absorb several full rounds. At two thousand nodes a
        // round is seconds of work, and re-sending the same 550 kB map every two
        // seconds competes with the joins of the nodes that still have to join;
        // the upper bound therefore follows the measured round time, with the
        // historical two seconds as the floor and four seconds as the ceiling, so
        // a change still reaches a node, with the build and the write, inside the
        // five seconds the protocol allows.
        let upper = Duration::from_millis(
            round_ms
                .saturating_mul(8)
                .clamp(2000, 4000)
                .max(self.netmap_push_delay.as_millis() as u64),
        );
        let scaled = Duration::from_millis(
            (connections as u64)
                .saturating_mul(4)
                .min(upper.as_millis() as u64),
        );
        self.netmap_push_delay.max(scaled)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            handshake_timeout: limits::HANDSHAKE_TIMEOUT,
            register_deadline: limits::REGISTER_DEADLINE,
            idle_timeout: limits::IDLE_TIMEOUT,
            max_unregistered: limits::MAX_UNREGISTERED,
            max_connections_per_node: limits::MAX_CONNECTIONS_PER_NODE,
            registration_attempts_per_minute: limits::REGISTRATION_ATTEMPTS_PER_MINUTE,
            report_interval: limits::REPORT_INTERVAL,
            netmap_push_delay: limits::NETMAP_PUSH_DELAY,
            sites: latchet_proto::control::Sites::default(),
        }
    }
}

/// Accepts every ed25519 client key at the TLS layer.
///
/// This is safe only because the key is not an authorisation on this channel:
/// an unknown key may call register and nothing else, and every method is
/// authorised against server state. The certificate parser has already rejected
/// anything that is not an ed25519 key.
#[derive(Debug)]
struct AcceptAnyKey;

impl PeerFilter for AcceptAnyKey {
    fn allows(&self, _key: &NodeKey) -> bool {
        true
    }
}

/// How long a close waits for a peer that may never read it.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// One active registered control session tracked per node key.
#[derive(Debug, Clone)]
pub(crate) struct ActiveSession {
    pub(crate) id: u64,
    pub(crate) peer_ip: IpAddr,
    pub(crate) hostname: String,
    pub(crate) last_activity: Instant,
}

/// The control channel listener.
pub struct ControlServer<H: Handler> {
    identity: Box<dyn Fn() -> Arc<Identity> + Send + Sync>,
    handler: Arc<H>,
    config: Config,
    unregistered: Arc<Semaphore>,
    /// Unregistered connections per source prefix.
    unregistered_sources: Arc<std::sync::Mutex<HashMap<IpAddr, usize>>>,
    connections: Arc<std::sync::Mutex<HashMap<NodeKey, Vec<ActiveSession>>>>,
    next_session_id: AtomicU64,
    registration_attempts: Arc<std::sync::Mutex<HashMap<IpAddr, (u32, Instant)>>>,
    node_reconnects: Arc<std::sync::Mutex<HashMap<NodeKey, (u32, Instant)>>>,
    /// Per-node `mint_child_key` and `revoke_child_key` rate limiters.
    delegation_limits: Arc<std::sync::Mutex<session::DelegationLimitMap>>,
    /// Registers per source address the handler answered "not current" for.
    current_misses: Arc<std::sync::Mutex<HashMap<IpAddr, (u32, Instant)>>>,
    current_lookups: Arc<session::Lookups>,
}

impl<H: Handler> ControlServer<H> {
    /// Creates a listener. `identity` supplies the TLS identity for each connection.
    pub fn new(
        identity: impl Fn() -> Arc<Identity> + Send + Sync + 'static,
        handler: Arc<H>,
        config: Config,
    ) -> Self {
        let unregistered = Arc::new(Semaphore::new(config.max_unregistered));
        Self {
            identity: Box::new(identity),
            handler,
            config,
            unregistered,
            unregistered_sources: Arc::default(),
            connections: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_session_id: AtomicU64::new(0),
            registration_attempts: Arc::new(std::sync::Mutex::new(HashMap::new())),
            node_reconnects: Arc::new(std::sync::Mutex::new(HashMap::new())),
            delegation_limits: Arc::new(std::sync::Mutex::new(session::DelegationLimitMap::new(
                Instant::now(),
            ))),
            current_misses: Arc::new(std::sync::Mutex::new(HashMap::new())),
            current_lookups: Arc::default(),
        }
    }

    /// The TLS configuration the dedicated control listener uses.
    ///
    /// The single-port listener reuses it, so a control connection requires the
    /// same client certificate profile whichever port it arrived on.
    pub fn tls_config(&self) -> Result<Arc<rustls::ServerConfig>, ControlError> {
        // The identity is chosen now, not at start: the announced key takes over
        // at its switch time while the process keeps running.
        Ok(Arc::new(server_config_control(
            &(self.identity)(),
            Arc::new(AcceptAnyKey),
        )?))
    }

    /// Makes room for one more connection from `peer`, or `None` when all
    /// unregistered connections, or this source's share of them, are taken.
    ///
    /// Call it when the socket is accepted, before any handshake work.
    pub fn admit(&self, peer: IpAddr) -> Option<Admission> {
        let permit = self.unregistered.clone().try_acquire_owned().ok()?;
        let source = source_prefix(peer);
        {
            let mut held = self.unregistered_sources.lock().unwrap();
            let count = held.entry(source).or_default();
            let scarce = self.unregistered.available_permits() < self.config.max_unregistered / 2;
            if scarce && *count >= limits::MAX_UNREGISTERED_PER_SOURCE {
                return None;
            }
            *count += 1;
        }
        Some(Admission {
            _permit: permit,
            held: Arc::clone(&self.unregistered_sources),
            source,
        })
    }

    /// Accepts connections until the shutdown signal fires.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), ControlError> {
        info!("control listener ready");
        loop {
            let accepted = tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            let (stream, peer) = match accepted {
                Ok(value) => value,
                Err(error) => {
                    // Accept errors are usually transient resource exhaustion.
                    warn!(%error, "control accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Some(admission) = self.admit(peer.ip()) else {
                debug!(%peer, "rejecting control connection: too many unregistered connections");
                drop(stream);
                continue;
            };
            // The identity is read per accepted connection: a rotation switches
            // it without interrupting the listener.
            let acceptor = match self.tls_config() {
                Ok(config) => TlsAcceptor::from(config),
                Err(error) => {
                    warn!(%error, "control TLS configuration failed");
                    drop(stream);
                    continue;
                }
            };
            let server = self.clone();
            let handler = Arc::clone(&self.handler);
            tokio::spawn(async move {
                let pending = PendingRegistration::new(handler, admission);
                if let Err(error) = server.connection(stream, peer, &acceptor, pending).await {
                    debug!(%peer, %error, "control connection ended");
                }
            });
        }
        info!("control listener stopped");
        Ok(())
    }

    /// Serves one connection whose TLS handshake is already complete.
    ///
    /// A single-port server picks the control profile from the client's ALPN
    /// before the handshake and hands the finished stream here, so the
    /// connection then behaves exactly like one accepted by the dedicated
    /// control listener: same identity check, same session, same limits.
    pub async fn serve_tls(
        self: Arc<Self>,
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        peer: SocketAddr,
        admission: Admission,
    ) {
        let pending = PendingRegistration::new(Arc::clone(&self.handler), admission);
        if let Err(error) = self.serve_handshake(tls, peer, pending).await {
            debug!(%peer, %error, "control connection ended");
        }
    }

    async fn connection(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        acceptor: &TlsAcceptor,
        pending: PendingRegistration<H>,
    ) -> Result<(), session::ConnectionError> {
        stream.set_nodelay(true).ok();
        let accepted = Instant::now();
        let tls = tokio::time::timeout(self.config.handshake_timeout, acceptor.accept(stream))
            .await
            .map_err(|_| session::ConnectionError::HandshakeTimeout)?
            .map_err(session::ConnectionError::Tls)?;
        self.serve_handshake_from(tls, peer, pending, accepted)
            .await
    }

    async fn serve_handshake(
        &self,
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        peer: SocketAddr,
        pending: PendingRegistration<H>,
    ) -> Result<(), session::ConnectionError> {
        self.serve_handshake_from(tls, peer, pending, Instant::now())
            .await
    }

    async fn serve_handshake_from(
        &self,
        tls: tokio_rustls::server::TlsStream<TcpStream>,
        peer: SocketAddr,
        mut pending: PendingRegistration<H>,
        accepted: Instant,
    ) -> Result<(), session::ConnectionError> {
        let peer_key = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(peer_key_from_certificates)
            .ok_or(session::ConnectionError::NoPeerIdentity)?;
        #[cfg(feature = "lab-counters")]
        self.handler.control_handshake_completed();
        let key = peer_key;
        // A client that negotiated nothing is not a control client of this
        // protocol: the framing and the register exchange are only defined
        // under the ALPN.
        if tls.get_ref().1.alpn_protocol() != Some(naming::CONTROL_ALPN) {
            let mut tls = tls;
            let _ = tokio::time::timeout(SHUTDOWN_WAIT, tls.shutdown()).await;
            return Err(session::ConnectionError::NoAlpn);
        }
        debug!(node = %session::short_key(&key), %peer, "control connection accepted");

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1;
        let mut session = session::Session::new(session_id, key, peer, tls);
        session.idle_timeout = self.config.idle_timeout;
        session.stages.accepted = accepted;
        session.stages.handshake = Some(accepted.elapsed());
        let result = self.run_session(&mut session, &mut pending).await;
        if session.stages.first_map.is_none() {
            session
                .stages
                .log(&key, "control stages before a first map");
        }
        // Remove this session from the active table before TLS shutdown and the
        // async disconnect callback so an immediate single-node reconnect does
        // not race the old entry and trigger a false duplicate-key notice.
        {
            let mut map = self.connections.lock().unwrap();
            if let Some(sessions) = map.get_mut(&key) {
                sessions.retain(|active| active.id != session.session_id);
                if sessions.is_empty() {
                    map.remove(&key);
                }
            }
        }
        // Send close_notify so a well behaved peer sees a clean shutdown.
        let _ = tokio::time::timeout(SHUTDOWN_WAIT, session.tls.shutdown()).await;
        self.handler.disconnected(key, session.counted).await;
        result
    }
}
