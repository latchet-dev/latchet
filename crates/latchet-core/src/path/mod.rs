//! The path layer: one UDP socket that carries QUIC packets for every peer.
//!
//! QUIC sees a stable virtual address per peer and never learns which real path
//! a packet took. This layer owns the real socket, decides the outbound path
//! (direct once verified, the peer's home relay otherwise), and delivers inbound
//! packets to QUIC by authenticated peer key.

mod choice;
pub mod direct;
pub mod multihop;
pub mod nat_lifetime;
pub mod peer_relay;
pub mod relay_client;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use bytes::Bytes;
use latchet_proto::control::{
    DirectPeerPath, PeerRelayPunchEvent, PeerRelayPunchKind, PeerRelaysEvent,
};
use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_PEER_RELAY_PAYLOAD;
use latchet_proto::netmap::{
    Endpoint, EndpointKind, FallbackReason, Netmap, PathInfo, PathKind, Peer, RelayId,
};
use latchet_proto::path::{classify, DatagramClass};
use latchet_proto::relay::{
    Nonce, RelayMessage, RELAY_AUTH, RELAY_AUTH_ERR, RELAY_AUTH_OK, RELAY_CHALLENGE, RELAY_HELLO,
    RELAY_KEEPALIVE, RELAY_KEEPALIVE_ACK, RELAY_PEER_GONE, RELAY_RECV, RELAY_SEND,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Notify};
use tracing::{debug, warn};

use crate::proxy::ProxySettings;
use crate::runtime::boxed;
use crate::server_key::ServerKeyTrust;
use crate::tls::{Identity, NodeKey};
use crate::transport::udp::{
    Config as SocketConfig, PeerKey, PeerSocket, Sender, DUAL_SEND_MAX_LEN,
};

/// Largest datagram this layer sends or accepts.
const MAX_DATAGRAM: usize = 2048;
/// Delay between home relay re-evaluations.
const HOME_RELAY_TICK: Duration = Duration::from_secs(1);
/// Idle window after which fallback/batched receive buffers are released.
const RECEIVE_SCRATCH_IDLE: Duration = Duration::from_secs(3);
/// Delay between candidate address refreshes.
///
/// This is the fallback for hosts whose kernel does not announce network
/// changes; where it does, a change is handled as it happens.
const CANDIDATE_REFRESH: Duration = Duration::from_secs(10);
/// How long a burst of network change notifications is collected before the
/// addresses are read again. One change (an interface going away, a new one
/// appearing, its routes being installed) arrives as several notifications.
const NETWORK_SETTLE: Duration = Duration::from_millis(50);
/// How long after a change every further notification is handled as a
/// change too, while the new network finishes coming up.
const NETWORK_SETTLING: Duration = Duration::from_secs(3);
/// Most route lookups one network check makes, for relays and for selected
/// direct paths each. A path beyond the bound is treated as moved.
const MAX_ROUTE_CHECKS: usize = 64;
/// QUIC datagrams held for one peer whose home relay is not in the map yet.
const EARLY_DATAGRAMS_PER_PEER: usize = 8;
/// Datagrams held across all peers.
const EARLY_DATAGRAMS_TOTAL: usize = 128;
/// Bytes held across all peers.
const EARLY_BYTES_TOTAL: usize = 256 * 1024;

/// Set once the kernel has been seen coalescing datagrams, so that the log
/// shows the receive mode really working without a line per run.
static COALESCED_RUN_SEEN: AtomicBool = AtomicBool::new(false);

/// How the path socket reads datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiveMode {
    /// One read may return a run of datagrams the kernel coalesced, with the
    /// size of one datagram in it.
    Coalesced,
    /// One syscall returns a batch of datagrams into separate buffers.
    Batched,
    /// One datagram per read.
    Plain,
}
/// Path transport override used only by measurement probe builds.
#[cfg(feature = "transport-probe")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProbeTransportMode {
    /// Normal node selection (direct UDP if reachable, else relay UDP/TCP fallback).
    #[default]
    Auto,
    /// Allow direct UDP hole punching and relay UDP; skip TCP fallback.
    DirectUdp,
    /// Disable direct UDP paths and force relay UDP only.
    RelayUdp,
    /// Disable direct UDP paths and force the relay TCP/TLS fallback only.
    RelayTcp,
}

/// Path layer configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address the UDP socket binds to.
    pub bind: SocketAddr,
    /// Limits of the QUIC facing socket.
    pub socket: SocketConfig,
    /// Bind one socket that carries both address families.
    ///
    /// A host without an IPv6 address cannot use IPv6 paths, and a dual-stack
    /// socket is only created where that extra family is useful, so the default
    /// is a plain IPv4 socket.
    pub dual_stack: bool,
    /// Outbound proxy for the control channel and the relay TCP fallback.
    pub proxy: Option<Arc<ProxySettings>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            socket: SocketConfig::default(),
            dual_stack: false,
            proxy: None,
        }
    }
}

/// How a node on a mobile host spends radio wake-ups.
///
/// A node that is never given a power mode keeps the desktop and server
/// behaviour. Either mode turns on the economy: peers whose connection carries
/// no flow are not probed, and the relay keepalive follows the measured NAT
/// mapping lifetime instead of the relay's short interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerMode {
    /// The application is in front of the user.
    Foreground,
    /// The application is in the background; connections without a flow are
    /// also closed.
    Background,
    /// The application is suspended; control, relay and direct traffic stop
    /// until the host leaves silent mode.
    Silent,
}

/// The power state of the path layer, for status and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PowerStatus {
    /// The mode the host set, if any.
    pub mode: Option<PowerMode>,
    /// The relay keepalive interval the node chose, in seconds; 0 means the
    /// relay's own interval.
    pub relay_keepalive_secs: u64,
    /// The measured NAT mapping lifetime, in seconds, once measured.
    pub nat_lifetime_secs: Option<u64>,
    /// True while a measurement runs.
    pub measuring: bool,
}

/// Answers whether the connection to a peer carries a flow.
pub type FlowQuery = Arc<dyn Fn(&PeerKey) -> bool + Send + Sync>;

/// How packets travel between this node and a peer.
#[derive(Debug, Clone, PartialEq)]
struct Route {
    kind: PathKind,
    /// The address of a direct path.
    address: Option<EndpointAddr>,
    /// The relay a route through two relays enters at.
    entry: Option<RelayId>,
    /// How often this node and the peer moved to another network.
    moves: (u32, u32),
    /// The way the peer's packets arrive, and the relay they come through if
    /// that is a platform relay.
    arrival: Option<(direct::Arrival, Option<RelayId>)>,
}

/// What changed about the route to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteChange {
    /// Packets to the peer take another route.
    There,
    /// Only the packets from the peer do.
    Back,
}

/// Called when the route of a connected peer changed.
pub type RouteHook = Arc<dyn Fn(&PeerKey, RouteChange) + Send + Sync>;

/// Queries live QUIC RTT and loss/ACK counters for one peer connection.
pub type QuicStatsQuery = Arc<dyn Fn(&PeerKey) -> Option<multihop::PeerQuicStats> + Send + Sync>;

/// The NAT lifetime measurement of the current network.
#[derive(Default)]
struct NatState {
    measurement: Option<nat_lifetime::Measurement>,
    task: Option<tokio::task::JoinHandle<()>>,
}

/// How long a measurement waits for the home relay session before giving up.
const MEASUREMENT_RELAY_WAIT: Duration = Duration::from_secs(120);

/// Idle lifetime of a relay session when the relay did not report one.
const DEFAULT_RELAY_SESSION_IDLE: Duration = Duration::from_secs(60);

/// Errors raised while creating the path layer.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// The UDP socket could not be created.
    #[error("could not bind the path socket: {0}")]
    Io(#[from] std::io::Error),
    /// The QUIC facing socket was already created.
    #[error("the path layer was initialised twice")]
    AlreadyInitialised,
}

/// What the path layer knows about one peer.
#[derive(Debug, Clone, Default)]
struct PeerPath {
    /// Relay the peer chose, from the network map.
    home_relay: Option<RelayId>,
    /// True for a node of another network, which is reached directly or
    /// through its home relay only.
    shared: bool,
    /// Path currently in use, once the direct path exists.
    kind: Option<PathKind>,
    /// Measured round trip of the current path.
    rtt_ms: Option<u32>,
    /// Active multihop route via the node's entry relay, when selected.
    multihop: Option<multihop::ActivePeerRoute>,
}

/// What the host's network looked like at the last check.
#[derive(Debug, Clone, Default)]
struct NetworkSnapshot {
    /// Host candidate addresses, sorted.
    hosts: Vec<EndpointAddr>,
    /// Local address the host routes each relay address from; `None` when it
    /// has no route there.
    routes: Vec<(SocketAddr, Option<IpAddr>)>,
    /// Local addresses the host sends from by default, one per family.
    outgoing: Vec<IpAddr>,
    /// Whether the default route of IPv4 and of IPv6 goes into a TUN adapter
    /// of ours. On a host without socket marks an exit node looks like this,
    /// and `outgoing` then says nothing about the network below.
    tunnelled: [bool; 2],
}

impl NetworkSnapshot {
    /// True when the host's default outgoing address changed, a relay that
    /// both snapshots know is now routed from another local address (or not
    /// at all), or — when neither snapshot has a default route or a routed
    /// common relay — an existing host address disappeared or the first
    /// address appeared.
    ///
    /// Adding or removing an address that does not affect any relay or default
    /// route (such as a container bridge) is not a network change, so relay
    /// sessions stay up. Relays that appear or disappear with a map are also
    /// not a change.
    fn differs(&self, next: &NetworkSnapshot) -> bool {
        for (index, v4) in [true, false].into_iter().enumerate() {
            // Turning the exit node on or off is not a change of the network:
            // the relays keep their own routes, which are compared below.
            if self.tunnelled[index] || next.tunnelled[index] {
                continue;
            }
            let of = |snapshot: &NetworkSnapshot| {
                snapshot
                    .outgoing
                    .iter()
                    .find(|ip| ip.is_ipv4() == v4)
                    .copied()
            };
            if of(self) != of(next) {
                return true;
            }
        }
        let mut routed = !self.outgoing.is_empty() || self.tunnelled.contains(&true);
        for (relay, source) in &self.routes {
            if let Some((_, next_source)) = next.routes.iter().find(|(other, _)| other == relay) {
                if next_source != source {
                    return true;
                }
                if source.is_some() {
                    routed = true;
                }
            }
        }
        if routed {
            return false;
        }
        (self.hosts.is_empty() && !next.hosts.is_empty())
            || self.hosts.iter().any(|addr| !next.hosts.contains(addr))
    }
}

/// One running relay client, as seen by the path layer.
#[derive(Clone)]
struct RelayHandle {
    /// The map entry the client was started from. A client pins the key and
    /// dials the addresses it was given, so a changed entry needs a new one.
    /// Shared, because the handle is cloned for every relayed datagram.
    entry: Arc<latchet_proto::netmap::Relay>,
    wire_id: latchet_proto::relay::RelayWireId,
    actions: mpsc::Sender<relay_client::Action>,
    state: watch::Receiver<relay_client::State>,
    /// Counts inbound datagrams the path layer handed straight to QUIC.
    ///
    /// A relayed RECV does not need the session task to deliver it, so the
    /// receive loop does it and the task watches this counter to keep its
    /// liveness accounting.
    inbound: Arc<std::sync::atomic::AtomicU64>,
    /// The relay's first UDP address, where a NAT measurement sends its HELLOs.
    udp_addr: Option<SocketAddr>,
}

impl RelayHandle {
    /// True when this client still reaches the relay as the map describes it.
    fn serves(&self, relay: &latchet_proto::netmap::Relay) -> bool {
        self.entry.key == relay.key
            && self.entry.udp == relay.udp
            && self.entry.tcp == relay.tcp
            && self.entry.shared == relay.shared
    }

    /// True when the relay session is authenticated over UDP and carrying datagrams.
    fn is_ready(&self) -> bool {
        matches!(
            *self.state.borrow(),
            relay_client::State::Ready {
                transport: relay_client::RelayTransport::Udp,
                ..
            }
        )
    }

    /// Records one datagram the path layer delivered for this relay.
    fn note_inbound(&self) {
        self.inbound
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Datagrams held for peers whose home relay the current map does not name yet.
///
/// A node that just joined publishes its own home relay only after its relay
/// session authenticates; until that update reaches the server and is pushed
/// back, a peer that answers it has nowhere to send. Holding a handful of its
/// first QUIC packets bridges that window. The queue is bounded per peer and
/// globally, and anything dropped beyond the bound is ordinary QUIC loss.
#[derive(Default)]
struct EarlyDatagrams {
    per_peer: HashMap<PeerKey, VecDeque<Vec<u8>>>,
    bytes: usize,
    count: usize,
}

impl EarlyDatagrams {
    /// Holds one datagram for a peer. False means the bound was reached.
    fn push(&mut self, peer: PeerKey, datagram: &[u8]) -> bool {
        if datagram.len() > MAX_DATAGRAM
            || self.count >= EARLY_DATAGRAMS_TOTAL
            || self.bytes + datagram.len() > EARLY_BYTES_TOTAL
        {
            return false;
        }
        let queue = self.per_peer.entry(peer).or_default();
        if queue.len() >= EARLY_DATAGRAMS_PER_PEER {
            return false;
        }
        queue.push_back(datagram.to_vec());
        self.bytes += datagram.len();
        self.count += 1;
        true
    }

    /// Takes everything held for one peer.
    fn take(&mut self, peer: &PeerKey) -> Vec<Vec<u8>> {
        let Some(queue) = self.per_peer.remove(peer) else {
            return Vec::new();
        };
        self.bytes -= queue.iter().map(Vec::len).sum::<usize>();
        self.count -= queue.len();
        crate::shrink_map_if_sparse(&mut self.per_peer, 8);
        queue.into_iter().collect()
    }
}

/// One `peer_relay_wake` request: relay, peer, nonce, and whether the relay is in use.
pub type PeerRelayWake = (NodeId, NodeId, Nonce, bool);
/// Shared wake queue for `peer_relay_wake` requests.
pub type PeerRelayWakeQueue = Arc<Mutex<Vec<PeerRelayWake>>>;

fn lock_unpoison<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(feature = "daemon")]
struct OwnSend<'a>(&'a AtomicU64);

#[cfg(feature = "daemon")]
impl<'a> OwnSend<'a> {
    fn begin(count: &'a AtomicU64) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count)
    }
}

#[cfg(feature = "daemon")]
impl Drop for OwnSend<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// The path layer for one node.
pub struct PathLayer {
    local: NodeKey,
    seed: [u8; 32],
    /// The server keys relay tickets may be signed with.
    ///
    /// Shared with the control client and the node: while a rotation is in
    /// flight a ticket may be signed by either the pinned key or the announced
    /// next one.
    server_keys: Arc<ServerKeyTrust>,
    udp: Arc<UdpSocket>,
    /// The address the UDP socket bound, for choosing the outbound family.
    local_udp: SocketAddr,
    socket: OnceLock<Arc<PeerSocket>>,
    netmap: RwLock<Option<Arc<Netmap>>>,
    relays: Mutex<HashMap<RelayId, RelayHandle>>,
    peers: Mutex<HashMap<PeerKey, PeerPath>>,
    /// Datagrams waiting for a peer's home relay to appear in the map.
    early: Mutex<EarlyDatagrams>,
    /// Addresses relay messages are accepted from, refreshed with the map.
    ///
    /// Kept apart from the stored map so that a relay started by a map update
    /// can be answered before the map write itself completes.
    relay_sources: RwLock<Vec<(RelayId, SocketAddr)>>,
    /// Wakes the home relay watcher when a relay session changes state.
    relay_notify: Arc<Notify>,
    /// Outbound proxy shared with the relay clients.
    proxy: Option<Arc<ProxySettings>>,
    /// Direct path state machine and probing.
    direct: Mutex<direct::DirectPath>,
    /// Open or dialling connections per peer. Only these peers are probed;
    /// locked before `direct` whenever both are needed.
    connected: Mutex<HashMap<PeerKey, usize>>,
    /// The host's network at the last check, for roaming.
    network: Mutex<Option<NetworkSnapshot>>,
    /// Wakes the network check when the host reports a change itself.
    network_notify: Notify,
    /// Set after a network change until the CALLMEs announcing it are sent;
    /// they wait for the home relay session to be ready again.
    announce_pending: AtomicBool,
    /// When a check last saw the network change, or the host reported it.
    changed_at: Mutex<Option<std::time::Instant>>,
    ticket: watch::Sender<Option<latchet_proto::netmap::RelayTicket>>,
    home: watch::Sender<Option<RelayId>>,
    observed: Mutex<HashMap<RelayId, EndpointAddr>>,
    candidates: RwLock<Vec<Endpoint>>,
    /// How the socket reads datagrams, decided once from kernel support.
    receive: ReceiveMode,
    /// Shutdown signal, installed by start().
    shutdown: OnceLock<watch::Receiver<bool>>,
    /// The dedicated data plane running the receive loop and the QUIC engine,
    /// set by start_on(). When it is not set the loops run on the caller's
    /// runtime as before.
    data_plane: Mutex<Option<Arc<crate::dataplane::DataPlane>>>,
    /// Tasks the layer spawned onto its data plane; aborted on close().
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// What became of the QUIC packets handed to this layer.
    sends: SendCounters,
    /// The power mode the host set; None keeps the default behaviour.
    power: Mutex<Option<PowerMode>>,
    /// True while silent mode has paused all path, relay and probe activity.
    paused: AtomicBool,
    /// Set by close(); nothing may start relay clients or measurements after.
    closed: AtomicBool,
    /// Wakes loops immediately when paused or resumed.
    power_notify: Arc<Notify>,
    /// The relay keepalive interval the node chose, shared with every relay
    /// client; 0 keeps the relay's own.
    keepalive_secs: Arc<AtomicU64>,
    /// The NAT lifetime measurement, only run in a power mode.
    nat: Mutex<NatState>,
    /// Which connected peers carry a flow, installed by the node.
    flows: RwLock<Option<FlowQuery>>,
    /// Queries QUIC RTT and loss/ACK counters for active multihop monitoring.
    quic_stats: RwLock<Option<QuicStatsQuery>>,
    /// Tells the session layer that the route of a peer changed.
    route_hook: RwLock<Option<RouteHook>>,
    /// The route to each connected peer when it was last looked at.
    routes: Mutex<HashMap<PeerKey, Route>>,
    /// How often this node moved to another network.
    moves: AtomicU32,
    /// Multihop selection state machine and per-flow counters.
    multihop: multihop::MultihopRouter,
    /// True when the applied map entitles the node and lists eligible offers.
    multihop_active_map: AtomicBool,
    /// True when at least one peer currently routes packets via multihop.
    multihop_has_flows: AtomicBool,
    /// Peer-relay client state machine (Apache-2.0, zero relay-host dependency).
    peer_relay: Mutex<peer_relay::PeerRelayManager>,
    /// Optional daemon-only peer-relay forwarding host injected by `latchet-cli`.
    #[cfg(feature = "daemon")]
    peer_relay_host: RwLock<Option<Arc<dyn peer_relay::PeerRelayHost>>>,
    #[cfg(feature = "daemon")]
    own_senders: AtomicU64,
    #[cfg(feature = "daemon")]
    relay_batch: AtomicU64,
    /// Shared queue + wakeup handle for `peer_relay_wake` control requests (reuses `dirty_services` mpsc).
    peer_relay_wake: RwLock<Option<(PeerRelayWakeQueue, mpsc::Sender<()>)>>,
    /// Known platform relays (`RelayId` <-> public key `NodeId`), needed only for daemon hosting.
    #[cfg(feature = "daemon")]
    platform_relays: RwLock<Vec<(RelayId, NodeId)>>,
    /// Fast-path flag: true when any peer uses an active peer relay or failover dual-send.
    peer_relay_active: AtomicBool,
    /// True when peer-relay candidates exist (so dialing/connected peers can activate them).
    peer_relay_has_candidates: AtomicBool,
    /// True when peer-relay client work is active so `home_relay_loop` runs 250ms ticks
    /// (false at idle so idle nodes sleep at 5s `HOME_RELAY_TICK`).
    peer_relay_fast_tick: AtomicBool,
    /// Peers currently dialing (sent QUIC packets before `connection_opened`), so cold-dial
    /// peer-relay activation works even when direct and platform relays are unreachable.
    peer_relay_dialing: Mutex<Vec<(PeerKey, std::time::Instant)>>,
    /// The runtime the layer's own tasks run on, recorded by start().
    runtime: OnceLock<tokio::runtime::Handle>,
    /// The layer itself, for tasks that must not keep it alive.
    this: OnceLock<Weak<PathLayer>>,
    /// Lets one host read and its outcome finish before the next starts, so
    /// an older read can never be applied over a newer one.
    host_read: tokio::sync::Mutex<()>,
    /// Reads the host; [read_host] unless a test installs a slow one.
    host_reader: OnceLock<HostReader>,
    /// Resolves the local source address for a destination in tests.
    #[cfg(test)]
    route_source_override: OnceLock<fn(SocketAddr) -> Option<IpAddr>>,
    #[cfg(feature = "transport-probe")]
    probe_transport: ProbeTransportMode,
}

/// Outcomes of outbound QUIC packets, counted per packet.
///
/// QUIC takes every packet the path layer could not send as loss and backs
/// off, so these say whether the loss was local (a full socket buffer or relay
/// queue) or on the network.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SendStats {
    /// Packets the kernel accepted on a direct path.
    pub direct_sent: u64,
    /// Packets dropped because the socket's send buffer was full.
    pub direct_would_block: u64,
    /// Packets the kernel refused on a direct path for another reason.
    pub direct_failed: u64,
    /// Bursts that fell back to one packet per syscall because the route
    /// cannot segment.
    pub segmented_unsupported: u64,
    /// Packets dropped because the relay client's queue was full.
    pub relay_queue_full: u64,
}

#[derive(Debug, Default)]
struct SendCounters {
    direct_sent: AtomicU64,
    direct_would_block: AtomicU64,
    direct_failed: AtomicU64,
    segmented_unsupported: AtomicU64,
    relay_queue_full: AtomicU64,
}

impl SendCounters {
    fn add(counter: &AtomicU64, packets: usize) {
        counter.fetch_add(packets as u64, Ordering::Relaxed);
    }

    /// Counts one direct send of `packets` packets.
    fn direct(&self, result: &io::Result<usize>, packets: usize) {
        match result {
            Ok(_) => Self::add(&self.direct_sent, packets),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                Self::add(&self.direct_would_block, packets)
            }
            Err(_) => Self::add(&self.direct_failed, packets),
        }
    }

    fn snapshot(&self) -> SendStats {
        SendStats {
            direct_sent: self.direct_sent.load(Ordering::Relaxed),
            direct_would_block: self.direct_would_block.load(Ordering::Relaxed),
            direct_failed: self.direct_failed.load(Ordering::Relaxed),
            segmented_unsupported: self.segmented_unsupported.load(Ordering::Relaxed),
            relay_queue_full: self.relay_queue_full.load(Ordering::Relaxed),
        }
    }
}

/// What to do after a segmented send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segmented {
    /// The kernel took the whole burst.
    Sent,
    /// The route cannot segment: send the burst one packet per syscall.
    OnePerPacket,
    /// The socket cannot take more right now. Retrying each packet would only
    /// spend a syscall per packet on the same full buffer, so the burst is
    /// dropped and QUIC backs off as for any loss.
    Drop,
    /// The kernel refused the burst; the packets are lost.
    Failed,
}

/// An unreachable address or an oversized probe says nothing about load.
#[cfg(feature = "daemon")]
fn send_congested(result: &io::Result<usize>) -> bool {
    matches!(result, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
}

fn segmented_outcome(result: &Result<usize, latchet_sys::UdpError>) -> Segmented {
    match result {
        Ok(_) => Segmented::Sent,
        Err(latchet_sys::UdpError::Unsupported) => Segmented::OnePerPacket,
        Err(latchet_sys::UdpError::WouldBlock) => Segmented::Drop,
        Err(latchet_sys::UdpError::Io(_)) => Segmented::Failed,
    }
}

impl std::fmt::Debug for PathLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathLayer")
            .field(
                "local",
                &NodeId::from_slice(&self.local).map(|id| id.short()),
            )
            .field("local_addr", &self.udp.local_addr().ok())
            .finish_non_exhaustive()
    }
}

/// Resolved relayed destination for one peer, hoisted across burst segments.
enum RelayedTarget {
    /// Active UDP-ready multihop route via the node's entry relay.
    Multihop {
        actions: mpsc::Sender<relay_client::Action>,
        exit_wire: latchet_proto::relay::RelayWireId,
        counters: Arc<multihop::MultihopFlowCounters>,
    },
    /// Single-hop forwarding via the peer's home relay.
    Home {
        actions: mpsc::Sender<relay_client::Action>,
    },
    /// Peer is in the map without a home relay yet: hold in `EarlyDatagrams`.
    Early,
}

impl PathLayer {
    fn direct_datagram_addr(&self, peer: PeerKey) -> Option<SocketAddr> {
        let node = NodeId::from_slice(&peer).ok()?;
        let target = self
            .direct
            .lock()
            .expect("direct path")
            .direct_datagram_target(node)?;
        to_socket_addr(target)
    }

    /// The direct address for one peer, recording an outbound QUIC send under
    /// the same lock so the send hot path takes no extra lock or clock read.
    fn direct_datagram_addr_for_send(&self, peer: PeerKey) -> Option<SocketAddr> {
        let node = NodeId::from_slice(&peer).ok()?;
        let mut direct = self.direct.lock().expect("direct path");
        let target = direct.direct_datagram_target(node)?;
        direct.on_direct_send(node);
        to_socket_addr(target)
    }

    /// The direct address for one peer and the end of its dual-send window,
    /// recording an outbound QUIC send under the same lock.
    fn direct_send_target(
        &self,
        peer: PeerKey,
    ) -> Option<(SocketAddr, Option<std::time::Instant>)> {
        let node = NodeId::from_slice(&peer).ok()?;
        let mut direct = self.direct.lock().expect("direct path");
        let (target, dual_until) = direct.direct_send_target(node)?;
        direct.on_direct_send(node);
        Some((to_socket_addr(target)?, dual_until))
    }

    /// Resolves a peer's relayed destination once without cloning the full
    /// `RelayHandle` or holding any table lock across encoding or channel sends.
    fn resolve_relayed_target(&self, peer: PeerKey) -> Option<RelayedTarget> {
        // A peer that is in the map but has not published a home relay yet is
        // in the short window between joining and its first endpoint update.
        // Hold a few of its datagrams instead of forcing QUIC to retransmit;
        // they are flushed as soon as the map names a relay.
        let known = self
            .peers
            .lock()
            .expect("peer table")
            .get(&peer)
            .map(|path| (path.home_relay.clone(), path.multihop.clone()));
        let Some((home_relay, active_multihop)) = known else {
            debug!("dropped a datagram: the peer is not in the network map");
            return None;
        };
        if let Some(route) = active_multihop {
            let actions = self
                .relays
                .lock()
                .expect("relay table")
                .get(&route.entry_relay)
                .filter(|handle| handle.is_ready())
                .map(|handle| handle.actions.clone());
            if let Some(actions) = actions {
                return Some(RelayedTarget::Multihop {
                    actions,
                    exit_wire: route.exit_wire,
                    counters: route.counters,
                });
            }
        }
        let Some(relay) = home_relay else {
            return Some(RelayedTarget::Early);
        };
        let actions = self
            .relays
            .lock()
            .expect("relay table")
            .get(&relay)
            .map(|handle| handle.actions.clone());
        match actions {
            Some(actions) => Some(RelayedTarget::Home { actions }),
            None => {
                debug!(relay = %relay, "dropped a datagram: no relay client for the home relay");
                None
            }
        }
    }

    /// Encodes and forwards one datagram to a previously resolved relayed target.
    fn send_to_relayed_target(&self, peer: PeerKey, datagram: &[u8], target: &RelayedTarget) {
        // Quinn can still have a larger direct MTU during a handoff. Keep
        // that traffic out of the relay and let its smaller loss probes pass.
        if datagram.len() > relay_client::MAX_PAYLOAD {
            debug!(
                len = datagram.len(),
                "dropped a datagram larger than a relay payload"
            );
            return;
        }
        match target {
            RelayedTarget::Multihop {
                actions,
                exit_wire,
                counters,
            } => {
                let Some(message) = relay_client::encode_multihop_send(*exit_wire, &peer, datagram)
                else {
                    debug!(
                        len = datagram.len(),
                        "dropped a datagram the multihop relay cannot carry"
                    );
                    return;
                };
                match actions.try_send(relay_client::Action::Send { message }) {
                    Ok(()) => {
                        counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                        self.multihop.note_packet_sent();
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        SendCounters::add(&self.sends.relay_queue_full, 1);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
            RelayedTarget::Home { actions } => {
                // Encode here, where the payload is already borrowed: the relay client
                // then hands the bytes to the kernel as they are, so a forwarded
                // datagram is copied once instead of twice.
                let Some(message) = relay_client::encode_send(&peer, datagram) else {
                    debug!(
                        len = datagram.len(),
                        "dropped a datagram the relay cannot carry"
                    );
                    return;
                };
                if let Err(mpsc::error::TrySendError::Full(_)) =
                    actions.try_send(relay_client::Action::Send { message })
                {
                    SendCounters::add(&self.sends.relay_queue_full, 1);
                }
            }
            RelayedTarget::Early => {
                if self
                    .early
                    .lock()
                    .expect("early datagrams")
                    .push(peer, datagram)
                {
                    debug!(peer = %hex::encode(&peer[..5]), "holding a datagram until the peer's home relay is known");
                } else {
                    debug!("dropped a datagram: the peer has no home relay");
                }
            }
        }
    }

    /// Sends one datagram to a peer through its home relay.
    fn send_relayed(&self, peer: PeerKey, datagram: &[u8]) {
        if datagram.len() > relay_client::MAX_PAYLOAD {
            debug!(
                len = datagram.len(),
                "dropped a datagram larger than a relay payload"
            );
            return;
        }
        let Some(target) = self.resolve_relayed_target(peer) else {
            return;
        };
        self.send_to_relayed_target(peer, datagram, &target);
    }
}

/// The sending side the layer's own socket gets. The layer owns that socket, so
/// a strong reference here would keep both, and the UDP socket, open for good.
#[derive(Debug)]
struct ToLayer(Weak<PathLayer>);

impl Sender for ToLayer {
    fn udp_payload_ceiling(&self, peer: PeerKey) -> Option<usize> {
        self.0.upgrade()?.udp_payload_ceiling(peer)
    }

    fn send(&self, peer: PeerKey, datagram: &[u8]) {
        if let Some(layer) = self.0.upgrade() {
            layer.send(peer, datagram);
        }
    }

    fn send_segmented(&self, peer: PeerKey, datagram: &[u8], segment_size: usize) {
        if let Some(layer) = self.0.upgrade() {
            layer.send_segmented(peer, datagram, segment_size);
        }
    }

    fn connection_opened(&self, peer: PeerKey) {
        if let Some(layer) = self.0.upgrade() {
            layer.connection_opened(peer);
        }
    }

    fn connection_closed(&self, peer: PeerKey) {
        if let Some(layer) = self.0.upgrade() {
            layer.connection_closed(peer);
        }
    }
}

impl Sender for PathLayer {
    fn udp_payload_ceiling(&self, peer: PeerKey) -> Option<usize> {
        if self.peer_relay_active.load(Ordering::Relaxed)
            && self.lock_peer_relay().has_active_peer_relay(peer)
        {
            return Some(MAX_PEER_RELAY_PAYLOAD);
        }
        self.direct_datagram_addr(peer)
            .is_none()
            .then_some(relay_client::MAX_PAYLOAD)
    }

    fn send(&self, peer: PeerKey, datagram: &[u8]) {
        #[cfg(feature = "daemon")]
        let _sending = OwnSend::begin(&self.own_senders);
        if self.is_paused() {
            return;
        }
        if self.peer_relay_active.load(Ordering::Relaxed)
            && self.try_send_peer_relay(peer, datagram)
        {
            return;
        }
        if let Some((address, dual_until)) = self.direct_send_target(peer) {
            let address = socket_target(self.local_udp, address);
            let sent = self.udp.try_send_to(datagram, address);
            #[cfg(feature = "daemon")]
            self.note_own_udp_send(&sent);
            self.sends.direct(&sent, 1);
            if matches!(&sent, Err(error) if error.kind() != io::ErrorKind::WouldBlock) {
                self.note_direct_send_error(peer);
            }
            // Right after a network change the direct path may be the one
            // that no longer works, so small packets take the relay as well.
            let failover_dual = self.peer_relay_active.load(Ordering::Relaxed)
                && self
                    .lock_peer_relay()
                    .in_failover_dual_send(peer, std::time::Instant::now());
            if datagram.len() <= DUAL_SEND_MAX_LEN
                && (failover_dual
                    || dual_until.is_some_and(|until| std::time::Instant::now() < until))
            {
                self.send_relayed(peer, datagram);
            }
            return;
        }
        if self.peer_relay_has_candidates.load(Ordering::Relaxed) {
            self.note_peer_relay_dialing(peer);
        }
        self.send_relayed(peer, datagram);
    }

    /// Sends a burst of QUIC packets with one syscall on a direct path.
    ///
    /// Only a verified direct path can use segmentation offload: a relayed
    /// datagram has to be wrapped per message, so those keep the one-datagram
    /// path.
    fn send_segmented(&self, peer: PeerKey, datagram: &[u8], segment_size: usize) {
        #[cfg(feature = "daemon")]
        let _sending = OwnSend::begin(&self.own_senders);
        if self.is_paused() {
            return;
        }
        if self.peer_relay_active.load(Ordering::Relaxed)
            && self.lock_peer_relay().active_path_info(peer).is_some()
        {
            for chunk in datagram.chunks(segment_size.max(1)) {
                Sender::send(self, peer, chunk);
            }
            return;
        }
        if let Some(address) = self.direct_datagram_addr_for_send(peer) {
            let address = socket_target(self.local_udp, address);
            let fd = latchet_sys::socket_of(self.udp.as_ref());
            let packets = datagram.len().div_ceil(segment_size.max(1));
            let result = latchet_sys::send_segmented(fd, datagram, segment_size, address);
            match segmented_outcome(&result) {
                Segmented::Sent => {
                    SendCounters::add(&self.sends.direct_sent, packets);
                }
                Segmented::Drop => {
                    #[cfg(feature = "daemon")]
                    self.note_own_send_congested();
                    SendCounters::add(&self.sends.direct_would_block, packets);
                }
                Segmented::Failed => {
                    SendCounters::add(&self.sends.direct_failed, packets);
                    self.note_direct_send_error(peer);
                }
                Segmented::OnePerPacket => {
                    SendCounters::add(&self.sends.segmented_unsupported, 1);
                    for chunk in datagram.chunks(segment_size.max(1)) {
                        let sent = self.udp.try_send_to(chunk, address);
                        #[cfg(feature = "daemon")]
                        self.note_own_udp_send(&sent);
                        self.sends.direct(&sent, 1);
                        if matches!(&sent, Err(error) if error.kind() != io::ErrorKind::WouldBlock)
                        {
                            self.note_direct_send_error(peer);
                        }
                    }
                }
            }
            return;
        }
        if datagram.is_empty() {
            return;
        }
        if self.peer_relay_has_candidates.load(Ordering::Relaxed) {
            self.note_peer_relay_dialing(peer);
        }
        let Some(target) = self.resolve_relayed_target(peer) else {
            return;
        };
        for chunk in datagram.chunks(segment_size.max(1)) {
            self.send_to_relayed_target(peer, chunk, &target);
        }
    }

    fn connection_opened(&self, peer: PeerKey) {
        let out = {
            let mut dialing = self.peer_relay_dialing.lock().expect("peer relay dialing");
            if let Some(pos) = dialing.iter().position(|(k, _)| *k == peer) {
                dialing.swap_remove(pos);
            }
            drop(dialing);
            let mut connected = self.connected.lock().expect("connected peers");
            let count = connected.entry(peer).or_insert(0);
            *count += 1;
            if *count > 1 || self.is_paused() {
                return;
            }
            // Taken while the count is still locked, so a close racing this
            // open cannot leave the state machine disagreeing with the count.
            let mut direct = self.direct.lock().expect("direct path");
            direct.on_peer_active(std::time::Instant::now(), NodeId::from_bytes(peer))
        };
        if self.peer_relay_has_candidates.load(Ordering::Relaxed) {
            self.peer_relay_fast_tick.store(true, Ordering::Release);
            self.relay_notify.notify_one();
        }
        self.dispatch_path_messages(out);
    }

    fn connection_closed(&self, peer: PeerKey) {
        let mut connected = self.connected.lock().expect("connected peers");
        let Some(count) = connected.get_mut(&peer) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            connected.remove(&peer);
            self.direct
                .lock()
                .expect("direct path")
                .on_peer_inactive(NodeId::from_bytes(peer));
        }
    }
}

impl PathLayer {
    /// Creates the path layer and its QUIC facing socket.
    ///
    /// The server key is used to verify relay tickets and comes from the join
    /// token; it is not a secret (it is public), but it must be the key the
    /// node's control channel is pinned to.
    pub fn bind(
        identity: Arc<Identity>,
        server_keys: Arc<ServerKeyTrust>,
        config: Config,
    ) -> Result<Arc<Self>, PathError> {
        Self::bind_inner(
            identity,
            server_keys,
            config,
            #[cfg(feature = "transport-probe")]
            ProbeTransportMode::Auto,
        )
    }

    /// Creates the path layer with an explicit transport mode override for probes.
    #[cfg(feature = "transport-probe")]
    pub fn bind_with_probe(
        identity: Arc<Identity>,
        server_keys: Arc<ServerKeyTrust>,
        config: Config,
        probe_transport: ProbeTransportMode,
    ) -> Result<Arc<Self>, PathError> {
        Self::bind_inner(identity, server_keys, config, probe_transport)
    }

    fn bind_inner(
        identity: Arc<Identity>,
        server_keys: Arc<ServerKeyTrust>,
        config: Config,
        #[cfg(feature = "transport-probe")] probe_transport: ProbeTransportMode,
    ) -> Result<Arc<Self>, PathError> {
        let seed = *identity.to_seed();
        let local = identity.node_key();
        let std_socket = bind_socket(config.bind, config.dual_stack)?;
        std_socket.set_nonblocking(true)?;
        // Receive offload is a kernel socket option. When the kernel refuses it
        // the socket falls back to a batched syscall, and then to one datagram
        // per read; nothing else changes.
        let receive = if latchet_sys::enable_receive_offload(latchet_sys::socket_of(&std_socket)) {
            ReceiveMode::Coalesced
        } else if latchet_sys::batching_supported() {
            ReceiveMode::Batched
        } else {
            ReceiveMode::Plain
        };
        let local_addr = std_socket.local_addr()?;
        let udp = Arc::new(UdpSocket::from_std(std_socket)?);
        crate::egress::keep_path_socket(&udp)?;
        let local_udp = udp.local_addr()?;
        let (home, _home_rx) = watch::channel(None);
        let _ = &identity;
        let local_id = NodeId::from_slice(&local).expect("a node key is 32 bytes");
        #[allow(unused_mut)]
        let mut direct_path = direct::DirectPath::new(local_id, seed);
        #[cfg(feature = "transport-probe")]
        if matches!(
            probe_transport,
            ProbeTransportMode::RelayUdp | ProbeTransportMode::RelayTcp
        ) {
            direct_path.set_disabled(true);
        }
        let layer = Arc::new(Self {
            local,
            seed,
            server_keys: Arc::clone(&server_keys),
            udp,
            local_udp,
            socket: OnceLock::new(),
            netmap: RwLock::new(None),
            relays: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            early: Mutex::new(EarlyDatagrams::default()),
            relay_sources: RwLock::new(Vec::new()),
            relay_notify: Arc::new(Notify::new()),
            direct: Mutex::new(direct_path),
            connected: Mutex::new(HashMap::new()),
            proxy: config.proxy.clone(),
            network: Mutex::new(None),
            network_notify: Notify::new(),
            announce_pending: AtomicBool::new(false),
            changed_at: Mutex::new(None),
            ticket: watch::channel(None).0,
            home,
            observed: Mutex::new(HashMap::new()),
            candidates: RwLock::new(Vec::new()),
            receive,
            shutdown: OnceLock::new(),
            data_plane: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            sends: SendCounters::default(),
            power: Mutex::new(None),
            paused: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            power_notify: Arc::new(Notify::new()),
            keepalive_secs: Arc::new(AtomicU64::new(0)),
            nat: Mutex::new(NatState::default()),
            flows: RwLock::new(None),
            quic_stats: RwLock::new(None),
            route_hook: RwLock::new(None),
            routes: Mutex::new(HashMap::new()),
            moves: AtomicU32::new(0),
            multihop: multihop::MultihopRouter::new(),
            multihop_active_map: AtomicBool::new(false),
            multihop_has_flows: AtomicBool::new(false),
            peer_relay: Mutex::new(peer_relay::PeerRelayManager::new(
                local_id,
                &seed,
                Arc::clone(&server_keys),
            )),
            #[cfg(feature = "daemon")]
            peer_relay_host: RwLock::new(None),
            #[cfg(feature = "daemon")]
            own_senders: AtomicU64::new(0),
            #[cfg(feature = "daemon")]
            relay_batch: AtomicU64::new(0),
            peer_relay_wake: RwLock::new(None),
            #[cfg(feature = "daemon")]
            platform_relays: RwLock::new(Vec::new()),
            peer_relay_active: AtomicBool::new(false),
            peer_relay_has_candidates: AtomicBool::new(false),
            peer_relay_fast_tick: AtomicBool::new(false),
            peer_relay_dialing: Mutex::new(Vec::new()),
            runtime: OnceLock::new(),
            this: OnceLock::new(),
            host_read: tokio::sync::Mutex::new(()),
            host_reader: OnceLock::new(),
            #[cfg(test)]
            route_source_override: OnceLock::new(),
            #[cfg(feature = "transport-probe")]
            probe_transport,
        });
        let _ = layer.this.set(Arc::downgrade(&layer));
        let peer_socket = PeerSocket::new(
            local_addr,
            Arc::new(ToLayer(Arc::downgrade(&layer))),
            config.socket,
        );
        layer
            .socket
            .set(peer_socket)
            .map_err(|_| PathError::AlreadyInitialised)?;
        debug!(?local_addr, ?receive, "path layer bound");
        Ok(layer)
    }

    /// What became of the outbound QUIC packets since the layer started.
    pub fn send_stats(&self) -> SendStats {
        self.sends.snapshot()
    }

    /// The direct path counters since the layer started.
    pub fn direct_stats(&self) -> direct::Stats {
        self.direct.lock().expect("direct path").stats()
    }

    /// Installs the query that reports live QUIC RTT and loss/ACK counters per peer.
    pub fn set_quic_stats_query(&self, query: QuicStatsQuery) {
        *self.quic_stats.write().expect("quic stats query") = Some(query);
    }

    /// Installs what to call when the route of a connected peer changed.
    pub fn set_route_hook(&self, hook: RouteHook) {
        *self.route_hook.write().expect("route hook") = Some(hook);
    }

    /// Compares the routes of the connected peers with the last time. A peer
    /// whose connection carries nothing is left for later: measuring a route
    /// costs packets.
    fn notice_routes(&self) {
        let Some(hook) = self.route_hook.read().expect("route hook").clone() else {
            return;
        };
        let flows = self.flows.read().expect("flow query").clone();
        let peers: Vec<PeerKey> = lock_unpoison(&self.connected).keys().copied().collect();
        let mut changed = Vec::new();
        {
            let now = std::time::Instant::now();
            let routes: Vec<_> = peers
                .iter()
                .filter(|peer| flows.as_ref().is_none_or(|flows| flows(peer)))
                .filter_map(|peer| Some((*peer, self.peer_route(*peer, now)?)))
                .collect();
            let connected = lock_unpoison(&self.connected);
            let mut known = lock_unpoison(&self.routes);
            known.retain(|peer, _| connected.contains_key(peer));
            for (peer, mut route) in routes {
                let Some(before) = known.get(&peer) else {
                    known.insert(peer, route);
                    continue;
                };
                route.arrival = route.arrival.or_else(|| before.arrival.clone());
                let back = before.arrival.is_some() && before.arrival != route.arrival;
                let there = Route {
                    arrival: before.arrival.clone(),
                    ..route.clone()
                };
                if there != *before {
                    changed.push((peer, RouteChange::There));
                } else if back {
                    changed.push((peer, RouteChange::Back));
                }
                known.insert(peer, route);
            }
        }
        for (peer, change) in changed {
            hook(&peer, change);
        }
    }

    /// The route of a peer, or `None` while there is none that works.
    fn peer_route(&self, peer: PeerKey, now: std::time::Instant) -> Option<Route> {
        let node = NodeId::from_slice(&peer).ok()?;
        let kind = self.path_info(peer)?.kind;
        let mut entry = None;
        if let PathKind::Relay(id) | PathKind::RelayTcp(id) = &kind {
            if !self
                .relay_handle(id)
                .is_some_and(|handle| handle.is_ready())
            {
                return None;
            }
            entry = lock_unpoison(&self.peers)
                .get(&peer)
                .and_then(|path| path.multihop.as_ref())
                .map(|route| route.entry_relay.clone());
        }
        let (address, (arrival, moves)) = {
            let mut direct = lock_unpoison(&self.direct);
            let address = (kind == PathKind::Direct)
                .then(|| direct.direct_datagram_target(node))
                .flatten();
            (address, direct.arrival(now, node))
        };
        let arrival = arrival.map(|way| {
            let relay = (way == direct::Arrival::Relay).then(|| self.home_relay());
            (way, relay.flatten())
        });
        Some(Route {
            kind,
            address,
            entry,
            moves: (self.moves.load(Ordering::Relaxed), moves),
            arrival,
        })
    }

    /// Snapshot of multihop selection and failover counters.
    pub fn multihop_stats(&self) -> multihop::MultihopStats {
        self.multihop.stats()
    }

    /// True if packets to `peer` currently take `0x2B MULTIHOP_SEND`.
    pub fn is_multihop_peer(&self, peer: &PeerKey) -> bool {
        self.peers
            .lock()
            .expect("peer table")
            .get(peer)
            .is_some_and(|path| path.multihop.is_some())
    }

    /// The QUIC facing socket.
    pub fn socket(&self) -> Arc<PeerSocket> {
        self.socket.get().expect("socket is set in bind").clone()
    }

    /// The real UDP socket bound by this layer.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    /// The node this layer belongs to.
    pub fn node_key(&self) -> NodeKey {
        self.local
    }

    /// Starts the layer on the caller's runtime (the default path).
    pub fn start(self: Arc<Self>, shutdown: watch::Receiver<bool>) {
        let _ = self.shutdown.set(shutdown.clone());
        let _ = self.runtime.set(tokio::runtime::Handle::current());
        tokio::spawn(self.clone().receive_loop());
        tokio::spawn(boxed(self.home_relay_loop(shutdown)));
    }

    /// Starts the layer on a dedicated data-plane thread.
    ///
    /// The receive loop, the home relay watcher and every task spawned onto
    /// the returned plane later (the QUIC engine's drivers, the session
    /// tasks) then share one single-threaded runtime, so a packet travels the
    /// whole receive-to-engine path without crossing threads. The caller's
    /// runtime keeps everything the application touches.
    ///
    /// The plane is stored on the layer; dropping the node's copy, which is
    /// the last one, stops the thread. The shutdown watch still fires for any
    /// loop that outlives a race between the two.
    pub fn start_on(
        self: Arc<Self>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Arc<crate::dataplane::DataPlane>, PathError> {
        let _ = self.shutdown.set(shutdown.clone());
        let _ = self.runtime.set(tokio::runtime::Handle::current());
        let plane = crate::dataplane::DataPlane::spawn()?;
        // The receive loop and the home relay watcher are ordinary tasks on
        // the plane, so the direct-path state machine stays on one thread
        // with the QUIC engine.
        let receive = plane.spawn_task(self.clone().receive_loop());
        let home = plane.spawn_task(boxed(self.clone().home_relay_loop(shutdown)));
        *self.data_plane.lock().expect("data plane") = Some(plane.clone());
        {
            let mut tasks = self.tasks.lock().expect("plane tasks");
            tasks.push(receive);
            tasks.push(home);
        }
        Ok(plane)
    }

    /// The relay the node currently prefers, once measured.
    pub fn home_relay(&self) -> Option<RelayId> {
        self.home.borrow().clone()
    }

    /// Watches the preferred relay.
    pub fn home_relay_watch(&self) -> watch::Receiver<Option<RelayId>> {
        self.home.subscribe()
    }

    /// Reports that the host's network changed.
    ///
    /// For hosts that learn about network changes before the kernel shows
    /// them (a mobile operating system's connectivity callback). The node then
    /// re-registers with its relays and probes its peers again at once, even
    /// if its addresses look the same.
    pub fn network_changed(&self) {
        self.network_notify.notify_one();
    }

    /// Our own candidate addresses: host interfaces plus addresses relays saw.
    pub async fn candidates(&self) -> Vec<Endpoint> {
        self.refresh_candidates().await;
        self.candidates.read().expect("candidates").clone()
    }

    /// Records a local kernel error when sending a direct UDP datagram.
    fn note_direct_send_error(&self, peer: PeerKey) {
        if let Ok(node) = NodeId::from_slice(&peer) {
            self.direct
                .lock()
                .expect("direct path")
                .note_direct_send_error(node);
        }
    }

    /// Whether a direct path to a peer works, also while another one is in use.
    pub fn has_direct_path(&self, peer: NodeId) -> bool {
        lock_unpoison(&self.direct).path_to(peer) == Some(PathKind::Direct)
    }

    /// What path is in use for one peer.
    pub fn path_info(&self, peer: PeerKey) -> Option<PathInfo> {
        let mut direct_fallback = None;
        if self.peer_relay_active.load(Ordering::Relaxed) {
            if let Some(mut info) = self.lock_peer_relay().active_path_info(peer) {
                info.fallback_reason = if self.proxy.is_some() {
                    Some(FallbackReason::UdpBlocked)
                } else if let Ok(node) = NodeId::from_slice(&peer) {
                    self.direct
                        .lock()
                        .expect("direct path")
                        .fallback_reason(node, std::time::Instant::now())
                } else {
                    None
                };
                return Some(info);
            }
        }
        if let Ok(node) = NodeId::from_slice(&peer) {
            let direct = self.direct.lock().expect("direct path");
            if let Some(PathKind::Direct) = direct.path_to(node) {
                return Some(PathInfo {
                    kind: PathKind::Direct,
                    rtt_ms: direct.rtt_ms(node),
                    fallback_reason: None,
                });
            }
            direct_fallback = direct.fallback_reason(node, std::time::Instant::now());
        }
        let home_relay = {
            let peers = self.peers.lock().expect("peer table");
            let path = peers.get(&peer)?;
            if let Some(kind) = path.kind.clone() {
                let fallback_reason = match &kind {
                    PathKind::Direct => None,
                    PathKind::RelayTcp(_) => Some(FallbackReason::UdpBlocked),
                    _ if self.proxy.is_some() => Some(FallbackReason::UdpBlocked),
                    _ => direct_fallback,
                };
                return Some(PathInfo {
                    kind,
                    rtt_ms: path.rtt_ms,
                    fallback_reason,
                });
            }
            path.home_relay.clone()?
        };
        // The relay client knows which transport it ended up using: a relayed
        // path over TCP/TLS must be reported as such, because that is what the
        // operator needs to see when UDP is blocked.
        let state = {
            let relays = self.relays.lock().expect("relay table");
            relays.get(&home_relay).map(|handle| *handle.state.borrow())
        };
        let relay_fallback = if self.proxy.is_some() {
            Some(FallbackReason::UdpBlocked)
        } else {
            direct_fallback
        };
        match state {
            Some(relay_client::State::Ready {
                rtt,
                transport: relay_client::RelayTransport::Tcp,
                ..
            }) => Some(PathInfo {
                kind: PathKind::RelayTcp(home_relay),
                rtt_ms: rtt.map(|rtt| rtt.as_millis() as u32),
                fallback_reason: Some(FallbackReason::UdpBlocked),
            }),
            Some(relay_client::State::Ready { rtt, .. }) => Some(PathInfo {
                kind: PathKind::Relay(home_relay),
                rtt_ms: rtt.map(|rtt| rtt.as_millis() as u32),
                fallback_reason: relay_fallback,
            }),
            _ => Some(PathInfo {
                kind: PathKind::Relay(home_relay),
                rtt_ms: None,
                fallback_reason: relay_fallback,
            }),
        }
    }

    /// Applies a new network map: peers, relays and the current ticket.
    pub fn update_netmap(&self, netmap: impl Into<Arc<Netmap>>) {
        let netmap: Arc<Netmap> = netmap.into();
        debug!(
            relays = netmap.relays.len(),
            peers = netmap.peers.len(),
            "applying a network map to the path layer"
        );
        self.ticket.send_if_modified(|ticket| {
            let changed = ticket.as_ref() != Some(&netmap.relay_ticket);
            if changed {
                *ticket = Some(netmap.relay_ticket.clone());
            }
            changed
        });
        // Index the relay addresses first: a relay client spawned below may send
        // its HELLO immediately, and the CHALLENGE arrives back at this layer.
        // If the source is not known yet, the answer is dropped and the whole
        // handshake waits one retransmission.
        self.index_relay_sources(&netmap);
        let visible: HashSet<PeerKey> = netmap
            .peers
            .iter()
            .map(|peer| *peer.key.as_bytes())
            .collect();
        let socket = self.socket();
        {
            let mut peers = self.peers.lock().expect("peer table");
            for peer in &netmap.peers {
                let path = peers.entry(*peer.key.as_bytes()).or_default();
                path.home_relay = home_relay_of(&netmap, peer).cloned();
                path.shared = peer.shared;
            }
            let known: Vec<PeerKey> = peers.keys().copied().collect();
            for key in known {
                if !visible.contains(&key) {
                    peers.remove(&key);
                    socket.release_peer(&key);
                    let _ = self.early.lock().expect("early datagrams").take(&key);
                }
            }
            crate::shrink_map_if_sparse(&mut peers, 16);
        }
        // After the departed ones are released, so that a full table takes
        // their replacements.
        let refused = netmap
            .peers
            .iter()
            .filter(|peer| socket.register_peer(*peer.key.as_bytes()).is_err())
            .count();
        if refused > 0 {
            warn!(
                refused,
                "too many peers; some in the network map cannot be reached"
            );
        }
        let paused = self.is_paused();
        if !paused {
            self.ensure_relays(&netmap);
        }
        let direct_map = direct::map_peers(
            NodeId::from_slice(&self.local).expect("a node key is 32 bytes"),
            &netmap,
        );
        {
            // Every peer gets its candidates and home relay refreshed, but only
            // peers with a connection are probed: probing the whole map would
            // make the network's probe traffic grow with the square of its size.
            // A connection opened before the map named its peer starts probing
            // here.
            let now = std::time::Instant::now();
            let connected = self.connected.lock().expect("connected peers");
            let mut direct = self.direct.lock().expect("direct path");
            direct.apply_map(now, direct_map);
            let mut out = Vec::new();
            if !paused {
                for &key in connected.keys() {
                    out.extend(direct.on_peer_active(now, NodeId::from_bytes(key)));
                }
            }
            drop(direct);
            drop(connected);
            self.dispatch_path_messages(out);
        }
        if !paused {
            self.flush_early();
        }
        let (_, has_flows, cleared) = self.multihop.on_netmap(&netmap);
        let map_active = self.multihop.has_eligible_offers();
        self.multihop_active_map
            .store(map_active, Ordering::Release);
        self.multihop_has_flows.store(has_flows, Ordering::Release);
        if !cleared.is_empty() {
            let mut peers = self.peers.lock().expect("peer table");
            for key in cleared {
                if let Some(path) = peers.get_mut(&key) {
                    path.multihop = None;
                }
            }
        }
        self.store_netmap(netmap.clone());
        {
            let mut pr = self.lock_peer_relay();
            pr.on_netmap(&netmap);
            #[cfg(feature = "daemon")]
            let (allowed, local_net) = (pr.host_allowed(), pr.local_net());
            self.peer_relay_active
                .store(pr.has_active_or_dual(), Ordering::Release);
            let has_cand = pr.has_candidates();
            self.peer_relay_has_candidates
                .store(has_cand, Ordering::Release);
            if !has_cand {
                self.peer_relay_fast_tick.store(false, Ordering::Release);
            } else if pr.has_live_work() {
                self.peer_relay_fast_tick.store(true, Ordering::Release);
            }
            drop(pr);
            #[cfg(feature = "daemon")]
            if let Some(host) = self
                .peer_relay_host
                .read()
                .expect("peer relay host")
                .clone()
            {
                let keys = self.server_keys.ticket_keys(crate::server_key::unix_now());
                host.set_host_state(allowed, local_net, &keys);
            }
        }
        if !paused {
            self.evaluate_multihop(std::time::Instant::now());
        }
    }

    /// Records the addresses relay messages may arrive from.
    fn index_relay_sources(&self, netmap: &Netmap) {
        let mut sources = Vec::new();
        #[cfg(feature = "daemon")]
        let mut platform = Vec::with_capacity(netmap.relays.len());
        for relay in &netmap.relays {
            #[cfg(feature = "daemon")]
            if !relay.shared {
                platform.push((relay.id.clone(), relay.key));
            }
            for addr in &relay.udp {
                if let Some(addr) = to_socket_addr(*addr) {
                    sources.push((relay.id.clone(), addr));
                }
            }
        }
        *self.relay_sources.write().expect("relay sources") = sources;
        #[cfg(feature = "daemon")]
        {
            *self.platform_relays.write().expect("platform relays") = platform;
        }
    }

    /// Sends the datagrams held for peers whose home relay the map now names.
    fn flush_early(&self) {
        let ready: Vec<(PeerKey, Vec<Vec<u8>>)> = {
            let keys: Vec<PeerKey> = {
                let peers = self.peers.lock().expect("peer table");
                let early = self.early.lock().expect("early datagrams");
                early
                    .per_peer
                    .keys()
                    .copied()
                    .filter(|key| peers.get(key).is_some_and(|path| path.home_relay.is_some()))
                    .collect()
            };
            let mut early = self.early.lock().expect("early datagrams");
            keys.into_iter()
                .map(|key| (key, early.take(&key)))
                .filter(|(_, queue)| !queue.is_empty())
                .collect()
        };
        let waiting = self.early.lock().expect("early datagrams").per_peer.len();
        if !ready.is_empty() || waiting > 0 {
            debug!(
                flushed = ready.len(),
                still_waiting = waiting,
                "early datagrams after a map"
            );
        }
        for (peer, datagrams) in ready {
            for datagram in datagrams {
                Sender::send(self, peer, &datagram);
            }
        }
    }

    fn store_netmap(&self, netmap: Arc<Netmap>) {
        *self.netmap.write().expect("netmap") = Some(netmap);
    }

    fn ensure_relays(&self, netmap: &Netmap) {
        let mut relays = self.relays.lock().expect("relay table");
        // Checked under the table lock: pause() and close() set their flag
        // before they clear the table, so a client started here is either
        // cleared by them or never started.
        if self.is_paused() || self.closed.load(Ordering::Acquire) {
            return;
        }
        for relay in &netmap.relays {
            // The id outlives the key: a server's built-in relay takes a new
            // key on every start, and the old client would be refused forever.
            if relays
                .get(&relay.id)
                .is_some_and(|handle| handle.serves(relay))
            {
                continue;
            }
            relays.remove(&relay.id);
            let addrs: Vec<SocketAddr> = relay
                .udp
                .iter()
                .filter_map(|addr| to_socket_addr(*addr))
                .map(|address| socket_target(self.local_udp, address))
                .collect();
            let tcp_addrs: Vec<SocketAddr> = relay
                .tcp
                .iter()
                .filter_map(|addr| to_socket_addr(*addr))
                .collect();
            if addrs.is_empty() && tcp_addrs.is_empty() {
                continue;
            }
            let address_count = addrs.len();
            let udp_addr = relay.udp.iter().find_map(|addr| to_socket_addr(*addr));
            let (actions_tx, actions_rx) = mpsc::channel(relay_client::ACTION_QUEUE);
            let (state_tx, state_rx) = watch::channel(relay_client::State::Idle);
            let inbound = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let shutdown = self.shutdown_signal();
            let config = relay_client::ClientConfig {
                id: relay.id.clone(),
                relay_key: *relay.key.as_bytes(),
                addrs,
                tcp_addrs,
                local: self.local,
                seed: self.seed,
                server_keys: Arc::clone(&self.server_keys),
                udp: self.udp.clone(),
                ticket: self.ticket.subscribe(),
                socket: self.socket(),
                actions: actions_rx,
                activity: Arc::clone(&inbound),
                state: state_tx,
                shutdown: shutdown.clone(),
                fallback: relay_client::FallbackConfig::default(),
                proxy: self.proxy.clone(),
                keepalive_secs: Arc::clone(&self.keepalive_secs),
                path_layer: self.this.get().cloned(),
            };
            // The handle goes in before the task starts: the relay's CHALLENGE
            // can arrive before the map write at the end of this update, and a
            // source without a handle is dropped.
            relays.insert(
                relay.id.clone(),
                RelayHandle {
                    entry: Arc::new(relay.clone()),
                    wire_id: latchet_proto::relay::relay_wire_id(relay.key),
                    actions: actions_tx,
                    state: state_rx.clone(),
                    inbound,
                    udp_addr,
                },
            );
            let notify = self.relay_notify.clone();
            let mut watched = state_rx;
            let mut stopped = shutdown;
            tokio::spawn(boxed(async move {
                loop {
                    let _ = watched.borrow_and_update();
                    // Any state change can change which relay is preferred, so
                    // the watcher wakes the home relay loop rather than waiting
                    // for its one second tick.
                    notify.notify_one();
                    tokio::select! {
                        _ = stopped.changed() => {
                            if *stopped.borrow() {
                                return;
                            }
                        }
                        changed = watched.changed() => {
                            if changed.is_err() {
                                return;
                            }
                        }
                    }
                }
            }));
            debug!(relay = %relay.id, addrs = address_count, "starting a relay client");
            #[cfg(feature = "transport-probe")]
            {
                let mode = match self.probe_transport {
                    ProbeTransportMode::Auto => relay_client::ProbeRelayTransport::Auto,
                    ProbeTransportMode::DirectUdp | ProbeTransportMode::RelayUdp => {
                        relay_client::ProbeRelayTransport::UdpOnly
                    }
                    ProbeTransportMode::RelayTcp => relay_client::ProbeRelayTransport::TcpOnly,
                };
                tokio::spawn(relay_client::run_with_probe(config, mode));
            }
            #[cfg(not(feature = "transport-probe"))]
            tokio::spawn(relay_client::run(config));
        }
        // Relays that disappeared are dropped: closing the action channel ends
        // their task.
        let live: Vec<RelayId> = netmap.relays.iter().map(|relay| relay.id.clone()).collect();
        relays.retain(|id, _| live.contains(id));
    }

    /// The shutdown signal, whether or not start() installed one.
    fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown
            .get()
            .cloned()
            .unwrap_or_else(|| watch::channel(false).1)
    }

    /// Receives datagrams from the real socket and routes them.
    async fn receive_loop(self: Arc<Self>) {
        match self.receive {
            ReceiveMode::Coalesced => self.receive_loop_coalesced().await,
            ReceiveMode::Batched => self.receive_loop_batched().await,
            ReceiveMode::Plain => self.receive_loop_plain().await,
        }
    }

    /// Receive loop for a socket the kernel hands coalesced runs over on.
    ///
    /// One read returns every datagram of one flow that the kernel joined, which
    /// is what keeps a burst from costing one syscall and one scheduling wakeup
    /// per datagram.
    async fn receive_loop_coalesced(self: Arc<Self>) {
        let fd = latchet_sys::socket_of(self.udp.as_ref());
        let socket = self.socket();
        // Allocated lazily only when the receive pool is momentarily exhausted
        // and dropped again once traffic goes idle.
        let mut scratch = IdleBuffer::new(socket.receive_buffer_len(), RECEIVE_SCRATCH_IDLE);
        let sleep = tokio::time::sleep(RECEIVE_SCRATCH_IDLE);
        tokio::pin!(sleep);
        let mut shutdown = self.shutdown_signal();
        #[cfg(feature = "daemon")]
        let mut relay_wait_writable = false;
        #[cfg(not(feature = "daemon"))]
        let relay_wait_writable = false;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                _ = &mut sleep, if scratch.is_allocated() => {
                    scratch.maybe_release(sleep.as_mut());
                }
                ready = self.udp.writable(), if relay_wait_writable => {
                    if ready.is_ok() {
                        #[cfg(feature = "daemon")]
                        {
                            relay_wait_writable = self.drain_peer_relay_host();
                        }
                    } else {
                        #[cfg(feature = "daemon")]
                        {
                            relay_wait_writable = false;
                        }
                    }
                }
                ready = self.udp.readable() => {
                    if let Err(error) = ready {
                        debug!(%error, "path socket readiness failed");
                        continue;
                    }
                    for _ in 0..64 {
                        let mut pooled = socket.receive_buffer();
                        let read = match pooled.as_mut() {
                            Some(buffer) => self.recv_run(fd, buffer.buffer()),
                            None => self.recv_run(fd, scratch.get_or_alloc(sleep.as_mut())),
                        };
                        match read {
                            Ok(Some((len, stride, source))) => match pooled {
                                Some(buffer) => {
                                    self.route_pooled_run(buffer, len, stride, source);
                                }
                                None => self.route_run(
                                    Bytes::copy_from_slice(&scratch.slice()[..len]),
                                    stride,
                                    source,
                                ),
                            },
                            Ok(None) => break,
                            Err(error) => {
                                debug!(%error, "path socket receive failed");
                                break;
                            }
                        }
                    }
                    #[cfg(feature = "daemon")]
                    {
                        relay_wait_writable = self.drain_peer_relay_host();
                    }
                }
            }
        }
    }

    /// Receive loop for a socket with batched but not coalesced reads.
    async fn receive_loop_batched(self: Arc<Self>) {
        let fd = latchet_sys::socket_of(self.udp.as_ref());
        let count = latchet_sys::MAX_BATCH;
        let mut buffer = IdleBuffer::new(count * MAX_DATAGRAM, RECEIVE_SCRATCH_IDLE);
        let sleep = tokio::time::sleep(RECEIVE_SCRATCH_IDLE);
        tokio::pin!(sleep);
        let mut shutdown = self.shutdown_signal();
        #[cfg(feature = "daemon")]
        let mut relay_wait_writable = false;
        #[cfg(not(feature = "daemon"))]
        let relay_wait_writable = false;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                _ = &mut sleep, if buffer.is_allocated() => {
                    buffer.maybe_release(sleep.as_mut());
                }
                ready = self.udp.writable(), if relay_wait_writable => {
                    if ready.is_ok() {
                        #[cfg(feature = "daemon")]
                        {
                            relay_wait_writable = self.drain_peer_relay_host();
                        }
                    } else {
                        #[cfg(feature = "daemon")]
                        {
                            relay_wait_writable = false;
                        }
                    }
                }
                ready = self.udp.readable() => {
                    if let Err(error) = ready {
                        debug!(%error, "path socket readiness failed");
                        continue;
                    }
                    let buf = buffer.get_or_alloc(sleep.as_mut());
                    for _ in 0..8 {
                        let batch = match self.udp.try_io(Interest::READABLE, || {
                            latchet_sys::recv_batch(fd, buf, count, MAX_DATAGRAM)
                                .map_err(udp_error)
                        }) {
                            Ok(batch) => batch,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(error) => {
                                debug!(%error, "path socket receive failed");
                                break;
                            }
                        };
                        if batch.is_empty() {
                            break;
                        }
                        for datagram in batch {
                            let end = datagram.offset + datagram.len;
                            self.route(&buf[datagram.offset..end], datagram.addr);
                        }
                    }
                    #[cfg(feature = "daemon")]
                    {
                        relay_wait_writable = self.drain_peer_relay_host();
                    }
                }
            }
        }
    }

    /// Receive loop for a socket that reads one datagram at a time.
    async fn receive_loop_plain(self: Arc<Self>) {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let mut shutdown = self.shutdown_signal();
        #[cfg(feature = "daemon")]
        let mut relay_wait_writable = false;
        #[cfg(not(feature = "daemon"))]
        let relay_wait_writable = false;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                ready = self.udp.writable(), if relay_wait_writable => {
                    if ready.is_ok() {
                        #[cfg(feature = "daemon")]
                        {
                            relay_wait_writable = self.drain_peer_relay_host();
                        }
                    } else {
                        #[cfg(feature = "daemon")]
                        {
                            relay_wait_writable = false;
                        }
                    }
                }
                received = self.udp.recv_from(&mut buffer) => {
                    let (length, source) = match received {
                        Ok(value) => value,
                        Err(error) => {
                            debug!(%error, "path socket receive failed");
                            continue;
                        }
                    };
                    let datagram = &buffer[..length];
                    self.route(datagram, source);
                    #[cfg(feature = "daemon")]
                    {
                        relay_wait_writable = self.drain_peer_relay_host();
                    }
                }
            }
        }
    }

    /// One read of the path socket that may return a coalesced run.
    ///
    /// None means the socket has nothing queued right now.
    fn recv_run(
        &self,
        fd: latchet_sys::RawSocket,
        buffer: &mut [u8],
    ) -> io::Result<Option<(usize, usize, SocketAddr)>> {
        match self.udp.try_io(Interest::READABLE, || {
            latchet_sys::recv_coalesced(fd, buffer).map_err(udp_error)
        }) {
            Ok(run) => Ok(Some(run)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn route(&self, datagram: &[u8], source: SocketAddr) {
        if self.is_paused() {
            return;
        }
        let now = std::time::Instant::now();
        let Some(source_endpoint) = canonical_endpoint(source) else {
            return;
        };
        match classify(datagram.first().copied().unwrap_or(0)) {
            DatagramClass::Quic => {
                // A verified direct path is attributed by the address the path
                // layer itself learned from a PONG, never by a guess.
                let (direct_peer, read_due) = {
                    let mut direct = self.direct.lock().expect("direct path");
                    let peer = direct.peer_for_direct_addr(source_endpoint);
                    let due = match peer {
                        Some(_) => direct.on_direct_quic(now, source_endpoint, datagram.len()),
                        None => None,
                    };
                    (peer, due)
                };
                if let Some(peer) = read_due {
                    self.read_quic_authenticated(&[peer]);
                }
                if let Some(peer) = direct_peer {
                    self.socket().deliver_direct(*peer.as_bytes(), datagram);
                    return;
                }
                let socket = self.socket();
                if let Some(peer) = socket.peer_for_addr(source) {
                    socket.deliver(peer, datagram);
                }
            }
            DatagramClass::Ping | DatagramClass::Pong | DatagramClass::Callme => {
                let out = {
                    let mut direct = self.direct.lock().expect("direct path");
                    direct.on_path_datagram(now, source_endpoint, datagram)
                };
                self.dispatch_path_messages(out);
            }
            DatagramClass::Relay => {
                let first = datagram.first().copied().unwrap_or(0);
                // 1. Node-to-relay messages (0x20, 0x23, 0x26, 0x29) are served by
                //    the optional daemon peer-relay host on the same UDP socket.
                if matches!(
                    first,
                    RELAY_HELLO | RELAY_AUTH | RELAY_SEND | RELAY_KEEPALIVE
                ) {
                    #[cfg(feature = "daemon")]
                    if let Some(host) = self
                        .peer_relay_host
                        .read()
                        .expect("peer relay host")
                        .clone()
                    {
                        let mut emit_udp = |to: SocketAddr, bytes: &[u8]| {
                            let target = socket_target(self.local_udp, to);
                            let _ = self.udp.try_send_to(bytes, target);
                        };
                        let mut emit_platform =
                            |platform_key: NodeId, dst: NodeId, bytes: &[u8]| {
                                self.send_via_platform_relay_key(platform_key, dst, bytes);
                            };
                        host.on_udp_datagram(source, datagram, &mut emit_udp, &mut emit_platform);
                        if first == RELAY_SEND
                            && self.relay_batch.fetch_add(1, Ordering::Relaxed) % 8 == 7
                        {
                            self.drain_peer_relay_host();
                        }
                    }
                    return;
                }
                // 2. Relay-to-node messages from a known platform relay.
                if let Some(id) = self.relay_for_source(source) {
                    // Path control and chained peer-relay messages reach us inside a
                    // relayed RECV. A QUIC packet goes straight to the engine when the
                    // session is authenticated; every other message goes to the relay client.
                    match RelayMessage::decode(datagram) {
                        Ok(RelayMessage::Recv(recv)) => {
                            let inner_first = recv.payload.first().copied().unwrap_or(0);
                            if matches!(
                                inner_first,
                                RELAY_HELLO
                                    | RELAY_AUTH
                                    | RELAY_SEND
                                    | RELAY_KEEPALIVE
                                    | RELAY_CHALLENGE
                                    | RELAY_AUTH_OK
                                    | RELAY_AUTH_ERR
                                    | RELAY_RECV
                                    | RELAY_PEER_GONE
                                    | RELAY_KEEPALIVE_ACK
                            ) {
                                // Only accept chained frames from an authenticated UDP platform relay (§6.1).
                                let ready_handle =
                                    self.relay_handle(&id).filter(RelayHandle::is_ready);
                                #[cfg(feature = "daemon")]
                                let platform_key = self
                                    .platform_relays
                                    .read()
                                    .expect("platform relays")
                                    .iter()
                                    .find(|(rid, _)| rid == &id)
                                    .map(|(_, key)| *key);
                                #[cfg(not(feature = "daemon"))]
                                let platform_key = Some(NodeId::from_bytes([0u8; 32]));
                                if let (Some(handle), Some(platform_key)) =
                                    (ready_handle, platform_key)
                                {
                                    if self.handle_platform_recv_control(
                                        &id,
                                        platform_key,
                                        recv.src,
                                        &recv.payload,
                                    ) {
                                        handle.note_inbound();
                                        return;
                                    }
                                }
                                return;
                            }
                            if matches!(
                                classify(inner_first),
                                DatagramClass::Ping
                                    | DatagramClass::Pong
                                    | DatagramClass::Callme
                                    | DatagramClass::ReservedPathControl
                            ) {
                                let out = {
                                    let mut direct = self.direct.lock().expect("direct path");
                                    direct.on_relay_datagram(
                                        now,
                                        source_endpoint,
                                        recv.src,
                                        &recv.payload,
                                    )
                                };
                                self.dispatch_path_messages(out);
                                return;
                            }
                            let out = {
                                let mut direct = self.direct.lock().expect("direct path");
                                direct.note_relayed(now, recv.src, direct::Arrival::Relay);
                                if recv.payload.len() > DUAL_SEND_MAX_LEN {
                                    direct.on_relay_quic(now, recv.src)
                                } else {
                                    Vec::new()
                                }
                            };
                            self.dispatch_path_messages(out);
                            let src_key = *recv.src.as_bytes();
                            match self.relay_handle(&id) {
                                Some(handle) if handle.is_ready() => {
                                    if self.multihop_has_flows.load(Ordering::Relaxed) {
                                        self.multihop.note_relayed_rx(&src_key);
                                    }
                                    self.socket().deliver_owned(src_key, recv.payload);
                                    handle.note_inbound();
                                }
                                Some(handle) => {
                                    let _ = handle.actions.try_send(relay_client::Action::Inbound(
                                        RelayMessage::Recv(recv),
                                    ));
                                }
                                None => {}
                            }
                        }
                        Ok(message) => {
                            if let Some(handle) = self.relay_handle(&id) {
                                if let Err(error) = handle
                                    .actions
                                    .try_send(relay_client::Action::Inbound(message))
                                {
                                    debug!(%error, "relay inbound queue full");
                                }
                            }
                        }
                        Err(_) => {}
                    }
                    return;
                }
                // 3. Relay-to-node messages from an assigned direct peer relay.
                let pr_actions = {
                    let mut pr = self.lock_peer_relay();
                    if let Some(relay_key) = pr.candidate_for_udp_or_challenge(source, datagram) {
                        let actions = pr.on_udp_message(relay_key, source, datagram, now);
                        self.peer_relay_active
                            .store(pr.has_active_or_dual(), Ordering::Release);
                        actions
                    } else {
                        Vec::new()
                    }
                };
                self.execute_peer_relay_actions(pr_actions);
            }
            DatagramClass::ReservedPathControl | DatagramClass::Unknown => {}
        }
    }

    /// Routes a coalesced run held in a pooled receive buffer without extra
    /// heap allocations when every datagram is a QUIC packet for one peer.
    fn route_pooled_run(
        &self,
        buffer: crate::transport::udp::ReceiveBuf,
        len: usize,
        stride: usize,
        source: SocketAddr,
    ) {
        if self.is_paused() {
            return;
        }
        let stride = run_stride(stride, len);
        if stride < len && !COALESCED_RUN_SEEN.swap(true, Ordering::Relaxed) {
            debug!(
                len,
                stride,
                datagrams = len.div_ceil(stride),
                "the kernel handed over a coalesced run of datagrams"
            );
        }
        match self.quic_run_peer(buffer.as_slice(len), stride, source) {
            Some((peer, true)) => {
                self.socket()
                    .deliver_direct_pooled(peer, buffer, len, stride);
                return;
            }
            Some((peer, false)) => {
                self.socket().deliver_pooled(peer, buffer, len, stride);
                return;
            }
            None => {}
        }
        self.route_segments(buffer.as_slice(len), stride, source);
    }

    /// Routes a run of datagrams that arrived in one buffer.
    ///
    /// The run is one datagram, or several that the kernel coalesced; `stride`
    /// is the size of one datagram in it. When every datagram is a QUIC packet
    /// for the same peer the run is queued as one buffer and QUIC splits it,
    /// which costs one allocation and one copy instead of one per datagram.
    /// Anything else is routed datagram by datagram, exactly as before.
    fn route_run(&self, run: Bytes, stride: usize, source: SocketAddr) {
        if self.is_paused() {
            return;
        }
        let stride = run_stride(stride, run.len());
        if stride < run.len() && !COALESCED_RUN_SEEN.swap(true, Ordering::Relaxed) {
            // One line, not one per run: it tells an operator whether the kernel
            // is really batching, which is the whole point of the receive path.
            debug!(
                len = run.len(),
                stride,
                datagrams = run.len().div_ceil(stride),
                "the kernel handed over a coalesced run of datagrams"
            );
        }
        match self.quic_run_peer(&run, stride, source) {
            Some((peer, true)) => {
                self.socket().deliver_direct_segments(peer, run, stride);
                return;
            }
            Some((peer, false)) => {
                self.socket().deliver_segments(peer, run, stride);
                return;
            }
            None => {}
        }
        self.route_segments(&run, stride, source);
    }

    /// Routes every datagram of a run this layer does not own.
    fn route_segments(&self, run: &[u8], stride: usize, source: SocketAddr) {
        let stride = stride.max(1);
        for start in (0..run.len()).step_by(stride) {
            let end = (start + stride).min(run.len());
            self.route(&run[start..end], source);
        }
    }

    /// The peer a run belongs to when every datagram in it is a QUIC packet.
    ///
    /// A run is handed to QUIC as one buffer only when it holds nothing but
    /// QUIC packets: path control messages are this layer's business and are
    /// handled per datagram. The flag is true when the run came from the
    /// peer's verified direct address.
    fn quic_run_peer(
        &self,
        run: &[u8],
        stride: usize,
        source: SocketAddr,
    ) -> Option<(PeerKey, bool)> {
        if !matches!(
            classify(run.first().copied().unwrap_or(0)),
            DatagramClass::Quic
        ) {
            return None;
        }
        let stride = stride.max(1);
        let mut starts = (stride..run.len()).step_by(stride);
        if starts.any(|start| !matches!(classify(run[start]), DatagramClass::Quic)) {
            return None;
        }
        let endpoint = canonical_endpoint(source)?;
        let now = std::time::Instant::now();
        let (direct, read_due) = {
            let mut direct = self.direct.lock().expect("direct path");
            match direct.peer_for_direct_addr(endpoint) {
                Some(peer) => {
                    // One mark per run: the run arrived as one packet, and the
                    // window that decides a path is dead is seconds wide.
                    let due = direct.on_direct_quic(now, endpoint, stride.min(run.len()));
                    (Some(*peer.as_bytes()), due)
                }
                None => (None, None),
            }
        };
        if let Some(peer) = read_due {
            self.read_quic_authenticated(&[peer]);
        }
        match direct {
            Some(peer) => Some((peer, true)),
            None => self
                .socket()
                .peer_for_addr(source)
                .map(|peer| (peer, false)),
        }
    }

    /// Sends the path messages the direct state machine produced.
    fn dispatch_path_messages(&self, messages: Vec<direct::Outbound>) {
        if self.is_paused() {
            return;
        }
        for message in messages {
            match message {
                direct::Outbound::Direct { to, datagram } => {
                    if let Some(address) = to_socket_addr(to) {
                        #[cfg(feature = "daemon")]
                        if crate::routes::transport_enters_own_tunnel(address) {
                            continue;
                        }
                        let address = socket_target(self.local_udp, address);
                        let sent = self.udp.try_send_to(&datagram, address);
                        #[cfg(feature = "daemon")]
                        self.note_own_udp_send(&sent);
                        let _ = sent;
                    }
                }
                direct::Outbound::Relay { to, datagram } => {
                    let relay = {
                        let peers = self.peers.lock().expect("peer table");
                        peers
                            .get(to.as_bytes())
                            .and_then(|path| path.home_relay.clone())
                    };
                    let Some(relay) = relay else {
                        continue;
                    };
                    let actions = {
                        let relays = self.relays.lock().expect("relay table");
                        relays.get(&relay).map(|handle| handle.actions.clone())
                    };
                    if let Some(actions) = actions {
                        if let Some(message) = relay_client::encode_send(to.as_bytes(), &datagram) {
                            let _ = actions.try_send(relay_client::Action::Send { message });
                        }
                    }
                }
            }
        }
    }

    /// The handle of one relay client task, when the map still names it.
    fn relay_handle(&self, id: &RelayId) -> Option<RelayHandle> {
        self.relays.lock().expect("relay table").get(id).cloned()
    }

    fn relay_for_source(&self, source: SocketAddr) -> Option<RelayId> {
        let source = canonical_endpoint(source)?;
        let source = to_socket_addr(source)?;
        self.relay_sources
            .read()
            .expect("relay sources")
            .iter()
            .find(|(_, addr)| *addr == source)
            .map(|(id, _)| id.clone())
    }

    /// Re-evaluates the preferred relay and refreshes our candidates.
    async fn home_relay_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        // None is due at once. An earlier time cannot be named on Windows
        // right after boot.
        let mut last_candidates: Option<std::time::Instant> = None;
        let mut next_direct_tick = std::time::Instant::now();
        let mut last_trim = std::time::Instant::now();
        let mut restless = false;
        let mut monitor = match crate::sys::NetworkMonitor::open() {
            Ok(monitor) => Some(monitor),
            Err(error) => {
                debug!(%error, "no network change notifications; checking every few seconds");
                None
            }
        };
        loop {
            let power_changed = self.power_notify.notified();
            tokio::pin!(power_changed);
            if self.is_paused() || self.power_mode() == Some(PowerMode::Silent) {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return;
                        }
                    }
                    _ = &mut power_changed => {}
                }
                continue;
            }
            // None, or whether the host application reported the change.
            let mut network_check = None;
            let tick_wait = if self.multihop_active_map.load(Ordering::Relaxed)
                || self.multihop_has_flows.load(Ordering::Relaxed)
                || self.peer_relay_fast_tick.load(Ordering::Relaxed)
                || restless
            {
                multihop::EVAL_INTERVAL
            } else {
                HOME_RELAY_TICK
            };
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                _ = self.power_notify.notified() => continue,
                _ = tokio::time::sleep(tick_wait) => {}
                // A relay session becoming ready is the event that matters for
                // the first dial: reacting to it here means the home relay is
                // published in the first endpoint update instead of up to one
                // tick later.
                _ = self.relay_notify.notified() => {}
                changed = next_network_change(&mut monitor) => {
                    if let Err(error) = changed {
                        debug!(%error, "network change notifications stopped; checking every few seconds");
                        monitor = None;
                    }
                    network_check = Some(false);
                }
                _ = self.network_notify.notified() => network_check = Some(true),
            }
            if let Some(reported) = network_check {
                // Let the rest of the burst arrive, then look once.
                tokio::time::sleep(NETWORK_SETTLE).await;
                if let Some(monitor) = monitor.as_mut() {
                    monitor.discard_pending();
                }
                last_candidates = Some(std::time::Instant::now());
                // A new network comes up in steps: the address appears, then
                // the routes, and only then do packets get through. Whatever
                // was sent at the first step is often lost, so every further
                // notification shortly after a change counts as one too.
                let settling = self
                    .changed_at
                    .lock()
                    .expect("network change time")
                    .is_some_and(|at| at.elapsed() < NETWORK_SETTLING);
                self.check_network(reported, settling).await;
            }
            let mut best: Option<(RelayId, Duration)> = None;
            let mut observed = HashMap::new();
            {
                let relays = self.relays.lock().expect("relay table");
                // A relay that is only there for peers of another network is
                // neither a home nor a witness of this node's address.
                for (id, handle) in relays.iter().filter(|(_, handle)| !handle.entry.shared) {
                    let state = *handle.state.borrow();
                    if let relay_client::State::Ready {
                        observed: addr,
                        rtt,
                        ..
                    } = state
                    {
                        if let Some(addr) = addr {
                            observed.insert(id.clone(), addr);
                        }
                        let rtt = rtt.unwrap_or(Duration::from_secs(3600));
                        if best.as_ref().is_none_or(|(_, current)| rtt < *current) {
                            best = Some((id.clone(), rtt));
                        }
                    }
                }
            }
            // The same relay observations are the independent confirmation a
            // PONG-reported address needs before it may be published.
            let observed_ips: Vec<IpAddr> = observed.values().map(|addr| addr.ip()).collect();
            *self.observed.lock().expect("observed") = observed;
            let mut next = best.map(|(id, _)| id);
            // While the relay sessions re-authenticate after a network change
            // none is ready. Keep naming the relay we had: publishing no home
            // relay would make peers drop what they send us until the next
            // update, and the server only takes one every two seconds.
            if next.is_none() {
                let current = self.home.borrow().clone();
                if current
                    .as_ref()
                    .and_then(|id| self.relay_handle(id))
                    .is_some_and(|handle| !handle.entry.shared)
                {
                    next = current;
                }
            }
            if *self.home.borrow() != next {
                debug!(?next, "home relay changed");
                self.home.send_replace(next.clone());
            }
            // The CALLMEs announcing a network change go out once the home
            // relay can carry them, with the address it now reports for us.
            let announce = self.announce_pending.load(Ordering::Acquire)
                && next
                    .as_ref()
                    .and_then(|id| self.relay_handle(id))
                    .is_some_and(|handle| handle.is_ready());
            // Keep the direct-path state machine ticking once per second even when
            // multihop sub-ticks run every 250 ms.
            let mut now = std::time::Instant::now();
            if now >= next_direct_tick || announce {
                next_direct_tick = now + HOME_RELAY_TICK;
                let flowing = self.flowing_peers();
                let authenticate = self
                    .direct
                    .lock()
                    .expect("direct path")
                    .peers_to_authenticate(now);
                self.read_quic_authenticated(&authenticate);
                let out = {
                    let mut direct = self.direct.lock().expect("direct path");
                    direct.set_observed_ips(now, observed_ips);
                    let mut out = Vec::new();
                    for (peer, flowing) in flowing {
                        out.extend(direct.set_flowing(now, NodeId::from_bytes(peer), flowing));
                    }
                    out.extend(direct.tick(now));
                    out
                };
                self.dispatch_path_messages(out);
                if announce {
                    now = self.announce_network_change().await;
                    last_candidates = Some(now);
                }
                #[cfg(feature = "daemon")]
                if let Some(host) = self
                    .peer_relay_host
                    .read()
                    .expect("peer relay host")
                    .clone()
                {
                    host.tick();
                }
            } else if restless {
                let out = lock_unpoison(&self.direct).tick(now);
                self.dispatch_path_messages(out);
            }
            restless = lock_unpoison(&self.direct).restless();
            if self.multihop_active_map.load(Ordering::Relaxed)
                || self.multihop_has_flows.load(Ordering::Relaxed)
            {
                self.evaluate_multihop(now);
            }
            if self.peer_relay_fast_tick.load(Ordering::Relaxed)
                || self.peer_relay_active.load(Ordering::Relaxed)
            {
                self.evaluate_peer_relay(now);
            }
            self.notice_routes();
            if last_candidates.is_none_or(|at| at.elapsed() >= CANDIDATE_REFRESH) {
                last_candidates = Some(std::time::Instant::now());
                self.refresh_candidates().await;
            }
            if last_trim.elapsed() >= HOME_RELAY_TICK {
                last_trim = std::time::Instant::now();
                self.socket().trim_idle_buffers();
            }
        }
    }

    /// Refreshes the candidates and sends the CALLMEs that announce a
    /// network change. Returns the time they were sent at: the host read
    /// before them can take seconds, and the CALLME schedule and the next
    /// candidate refresh count from when they actually went out.
    async fn announce_network_change(&self) -> std::time::Instant {
        self.announce_pending.store(false, Ordering::Release);
        self.refresh_candidates().await;
        let now = std::time::Instant::now();
        if self.is_inactive() {
            return now;
        }
        let out = {
            let mut direct = self.direct.lock().expect("direct path");
            let mut out = direct.announce_change(now);
            out.extend(direct.tick(now));
            out
        };
        self.dispatch_path_messages(out);
        now
    }

    /// Evaluates active multihop flows and candidate upgrades against current relay
    /// measurements, direct path status, and QUIC stats without nesting locks.
    fn evaluate_multihop(&self, now: std::time::Instant) {
        if !self.multihop_active_map.load(Ordering::Relaxed)
            && !self.multihop_has_flows.load(Ordering::Relaxed)
        {
            return;
        }
        let self_home = self.home.borrow().clone();
        let relays_snapshot: HashMap<RelayId, multihop::RelayMeasurement> = {
            let relays = self.relays.lock().expect("relay table");
            relays
                .iter()
                .filter(|(_, handle)| !handle.entry.shared)
                .map(|(id, handle)| {
                    let (udp_ready, rtt_us) = match *handle.state.borrow() {
                        relay_client::State::Ready {
                            rtt,
                            transport: relay_client::RelayTransport::Udp,
                            ..
                        } => (
                            true,
                            rtt.map(|d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX)),
                        ),
                        _ => (false, None),
                    };
                    (
                        id.clone(),
                        multihop::RelayMeasurement {
                            wire_id: handle.wire_id,
                            udp_ready,
                            rtt_us,
                        },
                    )
                })
                .collect()
        };
        let peers_snapshot: Vec<(PeerKey, Option<RelayId>)> = {
            let peers = self.peers.lock().expect("peer table");
            peers
                .iter()
                .map(|(&peer, path)| {
                    // Without a home relay the router never picks, and leaves,
                    // a multihop path: the exit relay would refuse it.
                    let home_relay = path.home_relay.clone().filter(|_| !path.shared);
                    (peer, home_relay)
                })
                .collect()
        };
        let connected_keys: Vec<PeerKey> = self
            .connected
            .lock()
            .expect("connected peers")
            .keys()
            .copied()
            .collect();
        let direct_peers: Vec<PeerKey> = {
            let direct = self.direct.lock().expect("direct path");
            peers_snapshot
                .iter()
                .filter_map(|&(peer, _)| {
                    let node = NodeId::from_bytes(peer);
                    matches!(direct.path_to(node), Some(PathKind::Direct)).then_some(peer)
                })
                .collect()
        };
        let quic_query = self.quic_stats.read().expect("quic stats query").clone();
        let quic_map: HashMap<PeerKey, multihop::PeerQuicStats> = match quic_query {
            Some(query) => connected_keys
                .into_iter()
                .filter_map(|peer| query(&peer).map(|stats| (peer, stats)))
                .collect(),
            None => HashMap::new(),
        };
        let peer_inputs: Vec<multihop::PeerInput> = peers_snapshot
            .into_iter()
            .map(|(peer, home_relay)| multihop::PeerInput {
                peer,
                direct_active: direct_peers.contains(&peer),
                home_relay,
                quic: quic_map.get(&peer).copied(),
            })
            .collect();
        let (has_flows, updates) =
            self.multihop
                .evaluate(now, self_home.as_ref(), &relays_snapshot, &peer_inputs);
        self.multihop_has_flows.store(has_flows, Ordering::Release);
        if !updates.is_empty() {
            let mut peers = self.peers.lock().expect("peer table");
            for (peer, route) in updates {
                if let Some(path) = peers.get_mut(&peer) {
                    path.multihop = route;
                }
            }
        }
    }

    // Share the lock and poison check across send, receive and control paths.
    #[inline(never)]
    fn lock_peer_relay(&self) -> std::sync::MutexGuard<'_, peer_relay::PeerRelayManager> {
        self.peer_relay.lock().expect("peer relay")
    }

    /// Installs the daemon-only peer-relay forwarding host hook.
    #[cfg(feature = "daemon")]
    pub fn install_peer_relay_host(&self, host: Arc<dyn peer_relay::PeerRelayHost>) {
        let (allowed, local_net) = {
            let pr = self.lock_peer_relay();
            (pr.host_allowed(), pr.local_net())
        };
        let keys = self.server_keys.ticket_keys(crate::server_key::unix_now());
        host.set_host_state(allowed, local_net, &keys);
        *self.peer_relay_host.write().expect("peer relay host") = Some(host);
    }

    /// Installs the shared wake queue + notify channel used to forward `peer_relay_wake` requests.
    pub fn set_peer_relay_wake_sink(&self, queue: PeerRelayWakeQueue, notify: mpsc::Sender<()>) {
        *self.peer_relay_wake.write().expect("peer relay wake") = Some((queue, notify));
    }

    #[inline(never)]
    fn try_send_peer_relay(&self, peer: PeerKey, datagram: &[u8]) -> bool {
        let now = std::time::Instant::now();
        let pr_send = {
            let mut pr = self.lock_peer_relay();
            if pr.has_active_peer_relay(peer) {
                Some(pr.send_quic(peer, datagram, now))
            } else {
                None
            }
        };
        let Some(outcome) = pr_send else {
            return false;
        };
        if let Some((action, dual_fallback)) = outcome {
            self.execute_peer_relay_action(action);
            if dual_fallback && datagram.len() <= DUAL_SEND_MAX_LEN {
                self.send_relayed(peer, datagram);
            }
        }
        true
    }

    #[inline(never)]
    fn note_peer_relay_dialing(&self, peer: PeerKey) {
        let now = std::time::Instant::now();
        let newly_dialing = {
            let mut dialing = self.peer_relay_dialing.lock().expect("peer relay dialing");
            if let Some((_, ts)) = dialing.iter_mut().find(|(k, _)| *k == peer) {
                *ts = now;
                false
            } else {
                if dialing.len() < 128 {
                    dialing.push((peer, now));
                }
                true
            }
        };
        if newly_dialing {
            self.peer_relay_fast_tick.store(true, Ordering::Release);
            self.relay_notify.notify_one();
        }
    }

    /// Applies an authoritative `peer_relays` push event from the control plane.
    pub fn on_peer_relays_event(&self, event: PeerRelaysEvent) {
        #[cfg(feature = "daemon")]
        let (changed, local_net);
        {
            let mut pr = self.lock_peer_relay();
            let c = pr.apply_peer_relays(event);
            self.peer_relay_active
                .store(pr.has_active_or_dual(), Ordering::Release);
            let has_cand = pr.has_candidates();
            self.peer_relay_has_candidates
                .store(has_cand, Ordering::Release);
            if !has_cand {
                self.peer_relay_fast_tick.store(false, Ordering::Release);
            } else if pr.has_live_work()
                || !self.connected.lock().expect("connected peers").is_empty()
                || !self
                    .peer_relay_dialing
                    .lock()
                    .expect("peer relay dialing")
                    .is_empty()
            {
                self.peer_relay_fast_tick.store(true, Ordering::Release);
            }
            #[cfg(feature = "daemon")]
            {
                changed = c;
                local_net = pr.local_net();
            }
            #[cfg(not(feature = "daemon"))]
            let _ = c;
        }
        #[cfg(feature = "daemon")]
        if let Some(allowed) = changed {
            if let Some(host) = self
                .peer_relay_host
                .read()
                .expect("peer relay host")
                .clone()
            {
                let keys = self.server_keys.ticket_keys(crate::server_key::unix_now());
                host.set_host_state(allowed, local_net, &keys);
            }
        }
        self.relay_notify.notify_one();
    }

    /// Applies a `peer_relay_punch` push event (either host NAT punch or client wake).
    pub fn on_peer_relay_punch_event(&self, event: PeerRelayPunchEvent) {
        if self.is_paused() {
            return;
        }
        match event.kind {
            PeerRelayPunchKind::Punch => {
                // Spec §5.5: for "punch", relay MUST equal self.key.
                #[cfg(feature = "daemon")]
                if event.relay == NodeId::from_bytes(self.local) {
                    if let (Some(host), Some(nonce), Some(addrs)) = (
                        self.peer_relay_host
                            .read()
                            .expect("peer relay host")
                            .clone(),
                        event.decode_nonce(),
                        event.addrs.as_deref(),
                    ) {
                        let own_addrs: Vec<EndpointAddr> = self
                            .candidates
                            .read()
                            .expect("candidates")
                            .iter()
                            .map(|e| e.addr)
                            .collect();
                        let mut emit_udp = |to: SocketAddr, bytes: &[u8]| {
                            let target = socket_target(self.local_udp, to);
                            let _ = self.udp.try_send_to(bytes, target);
                        };
                        host.on_punch(event.node, nonce, addrs, &own_addrs, &mut emit_udp);
                    }
                }
            }
            PeerRelayPunchKind::Wake => {
                let relay_key = event.relay;
                let now = std::time::Instant::now();
                let actions = {
                    let mut pr = self.lock_peer_relay();
                    let actions = pr.on_wake_event(event.node, relay_key, now);
                    self.peer_relay_active
                        .store(pr.has_active_or_dual(), Ordering::Release);
                    if pr.has_live_work() {
                        self.peer_relay_fast_tick.store(true, Ordering::Release);
                    }
                    actions
                };
                self.execute_peer_relay_actions(actions);
                self.relay_notify.notify_one();
            }
        }
    }

    /// Resets per-connection peer-relay state after a control-plane reconnect.
    pub fn on_peer_relay_control_reconnected(&self) {
        let mut pr = self.lock_peer_relay();
        pr.on_control_reconnected();
    }

    /// Disables peer-relay features on the current connection when the server is 0.2.x.
    pub fn on_peer_relay_server_unsupported(&self) {
        {
            let mut pr = self.lock_peer_relay();
            pr.on_server_unsupported();
            self.peer_relay_active.store(false, Ordering::Release);
            self.peer_relay_has_candidates
                .store(false, Ordering::Release);
            self.peer_relay_fast_tick.store(false, Ordering::Release);
        }
        #[cfg(feature = "daemon")]
        if let Some(host) = self
            .peer_relay_host
            .read()
            .expect("peer relay host")
            .clone()
        {
            host.set_host_state(false, None, &[]);
        }
    }

    /// Marks `peer` as non-peer-relay-capable after `peer_relay_wake` returned `unsupported`.
    pub fn on_peer_relay_peer_unsupported(&self, peer: NodeId) {
        let mut pr = self.lock_peer_relay();
        pr.mark_peer_unsupported(peer);
        self.peer_relay_active
            .store(pr.has_active_or_dual(), Ordering::Release);
    }

    /// The server refused a request to keep a peer on a relay that is in use.
    pub fn on_peer_relay_server_cannot_keep(&self) {
        let mut pr = self.lock_peer_relay();
        pr.on_server_cannot_keep();
        self.peer_relay_active
            .store(pr.has_active_or_dual(), Ordering::Release);
    }

    /// The server did not wake `peer` for `relay` because of a limit.
    pub fn on_peer_relay_wake_refused(&self, relay: NodeId, peer: NodeId) {
        self.lock_peer_relay().on_wake_refused(relay, peer);
    }

    /// Immediately clears all hosted peer-relay sessions (e.g. on local `latchet set relay off`).
    #[cfg(feature = "daemon")]
    pub fn clear_peer_relay_host_sessions(&self) {
        if let Some(host) = self
            .peer_relay_host
            .read()
            .expect("peer relay host")
            .clone()
        {
            let local_net = self.lock_peer_relay().local_net();
            let keys = self.server_keys.ticket_keys(crate::server_key::unix_now());
            host.set_host_state(false, local_net, &keys);
        }
    }

    /// Latest `host_allowed` boolean from the control plane.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_host_allowed(&self) -> bool {
        self.lock_peer_relay().host_allowed()
    }

    /// True once at least one `peer_relays` event has been received on the current connection.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_event_received(&self) -> bool {
        self.lock_peer_relay().event_received()
    }

    /// Snapshot of daemon peer-relay host aggregate counters, or `None` for SDK/client-only nodes.
    #[cfg(feature = "daemon")]
    pub fn peer_relay_host_stats(&self) -> Option<peer_relay::PeerRelayHostStats> {
        self.peer_relay_host
            .read()
            .expect("peer relay host")
            .as_ref()
            .map(|h| h.stats())
    }

    /// True for a peer of another network, which never takes part in peer relays.
    fn is_foreign(&self, peer: NodeId) -> bool {
        self.peers
            .lock()
            .expect("peer table")
            .get(peer.as_bytes())
            .is_some_and(|path| path.shared)
    }

    /// Snapshot of verified direct peer paths and whether at least one platform relay uses UDP,
    /// for control-plane `report_paths`.
    pub fn direct_paths_report(&self) -> (Vec<DirectPeerPath>, bool) {
        let mut direct_peers = self
            .direct
            .lock()
            .expect("direct path")
            .verified_direct_paths();
        {
            // The report plans peer relays, which never serve another network.
            let peers = self.peers.lock().expect("peer table");
            direct_peers.retain(|path| {
                peers
                    .get(path.peer.as_bytes())
                    .is_none_or(|known| !known.shared)
            });
        }
        let udp_relay_ok = self
            .relays
            .lock()
            .expect("relay table")
            .values()
            .any(|handle| !handle.entry.shared && handle.is_ready());
        (direct_peers, udp_relay_ok)
    }

    /// Handles a control/chained payload (`first < 0x40`) arriving inside an authenticated
    /// platform relay `0x27 RECV(src, payload)`. Returns `true` if consumed (must not reach QUIC).
    pub(super) fn handle_platform_recv_control(
        &self,
        platform_relay_id: &RelayId,
        platform_relay_key: NodeId,
        src: NodeId,
        payload: &[u8],
    ) -> bool {
        let first = payload.first().copied().unwrap_or(0);
        if matches!(classify(first), DatagramClass::Relay) && self.is_foreign(src) {
            return true;
        }
        // 1. Node-to-relay frames (0x20, 0x23, 0x26, 0x29) destined for our daemon peer-relay host.
        if matches!(
            first,
            RELAY_HELLO | RELAY_AUTH | RELAY_SEND | RELAY_KEEPALIVE
        ) {
            #[cfg(feature = "daemon")]
            if let Some(host) = self
                .peer_relay_host
                .read()
                .expect("peer relay host")
                .clone()
            {
                let mut emit_udp = |to: SocketAddr, bytes: &[u8]| {
                    let target = socket_target(self.local_udp, to);
                    let _ = self.udp.try_send_to(bytes, target);
                };
                let mut emit_platform = |plat_key: NodeId, dst: NodeId, bytes: &[u8]| {
                    self.send_via_platform_relay_key(plat_key, dst, bytes);
                };
                host.on_platform_recv(
                    platform_relay_key,
                    src,
                    payload,
                    &mut emit_udp,
                    &mut emit_platform,
                );
                drop(host);
                self.drain_peer_relay_host();
            }
            #[cfg(not(feature = "daemon"))]
            let _ = platform_relay_key;
            return true;
        }
        // 2. Relay-to-node frames (0x21, 0x24, 0x25, 0x27, 0x28, 0x2A) arriving from a chained peer relay.
        if matches!(
            first,
            RELAY_CHALLENGE
                | RELAY_AUTH_OK
                | RELAY_AUTH_ERR
                | RELAY_RECV
                | RELAY_PEER_GONE
                | RELAY_KEEPALIVE_ACK
        ) {
            let now = std::time::Instant::now();
            let actions = {
                let mut pr = self.lock_peer_relay();
                if pr.has_candidate(src) {
                    let actions =
                        pr.on_chained_message(src, platform_relay_id.clone(), payload, now);
                    self.peer_relay_active
                        .store(pr.has_active_or_dual(), Ordering::Release);
                    actions
                } else {
                    Vec::new()
                }
            };
            self.execute_peer_relay_actions(actions);
            return true;
        }
        // 3. Direct path-control frames (PING/PONG/CALLME) arriving over TCP-fallback platform relay.
        if matches!(
            classify(first),
            DatagramClass::Ping
                | DatagramClass::Pong
                | DatagramClass::Callme
                | DatagramClass::ReservedPathControl
        ) {
            self.deliver_direct_relay_datagram(EndpointAddr::unspecified(), src, payload);
            return true;
        }
        false
    }

    /// Handles a validated `PEER_GONE(dst)` from a platform relay, evicting any chained
    /// peer-relay host session or failing over a chained client session.
    pub(super) fn on_platform_peer_gone(
        &self,
        platform_relay_id: &RelayId,
        platform_relay_key: NodeId,
        dst: NodeId,
    ) {
        #[cfg(feature = "daemon")]
        if let Some(host) = self
            .peer_relay_host
            .read()
            .expect("peer relay host")
            .clone()
        {
            host.on_platform_peer_gone(platform_relay_key, dst);
        }
        #[cfg(not(feature = "daemon"))]
        let _ = platform_relay_key;
        let now = std::time::Instant::now();
        let mut pr = self.lock_peer_relay();
        pr.on_platform_peer_gone(platform_relay_id, dst, now);
        self.peer_relay_active
            .store(pr.has_active_or_dual(), Ordering::Release);
    }

    /// Encapsulates `bytes` in a platform relay `0x26 SEND(dst, bytes)` on `platform_relay_id`.
    #[inline(never)]
    fn send_via_platform_relay_id(
        &self,
        platform_relay_id: &RelayId,
        dst: NodeId,
        bytes: &[u8],
        forwarding: bool,
    ) -> bool {
        let Some(message) = relay_client::encode_send(dst.as_bytes(), bytes) else {
            return false;
        };
        let actions = self
            .relays
            .lock()
            .expect("relay table")
            .get(platform_relay_id)
            .map(|handle| handle.actions.clone());
        if let Some(actions) = actions {
            // Keep at least half of the channel available for local traffic.
            if forwarding && actions.capacity() <= actions.max_capacity() / 2 {
                return false;
            }
            if actions
                .try_send(relay_client::Action::Send { message })
                .is_err()
            {
                SendCounters::add(&self.sends.relay_queue_full, 1);
                return false;
            }
            return true;
        }
        false
    }

    /// Encapsulates `bytes` in a platform relay `0x26 SEND(dst, bytes)` addressed by platform relay key.
    #[cfg(feature = "daemon")]
    fn send_via_platform_relay_key(
        &self,
        platform_relay_key: NodeId,
        dst: NodeId,
        bytes: &[u8],
    ) -> bool {
        let relay_id = self
            .platform_relays
            .read()
            .expect("platform relays")
            .iter()
            .find(|(_, key)| *key == platform_relay_key)
            .map(|(rid, _)| rid.clone());
        match relay_id {
            Some(relay_id) => self.send_via_platform_relay_id(&relay_id, dst, bytes, true),
            None => false,
        }
    }

    #[cfg(feature = "daemon")]
    fn note_own_send_congested(&self) {
        if let Some(host) = self
            .peer_relay_host
            .read()
            .expect("peer relay host")
            .as_ref()
        {
            host.on_own_congestion();
        }
    }

    #[cfg(feature = "daemon")]
    fn note_own_udp_send(&self, result: &io::Result<usize>) {
        if send_congested(result) {
            self.note_own_send_congested();
        }
    }

    #[cfg(feature = "daemon")]
    fn drain_peer_relay_host(&self) -> bool {
        let Some(host) = self
            .peer_relay_host
            .read()
            .expect("peer relay host")
            .clone()
        else {
            return false;
        };
        let mut emit_udp = |to: SocketAddr, bytes: &[u8]| -> bool {
            let target = socket_target(self.local_udp, to);
            self.own_senders.load(Ordering::Acquire) == 0
                && self.udp.try_send_to(bytes, target).is_ok()
        };
        let mut emit_platform = |plat_key: NodeId, dst: NodeId, bytes: &[u8]| -> bool {
            self.own_senders.load(Ordering::Acquire) == 0
                && self.send_via_platform_relay_key(plat_key, dst, bytes)
        };
        host.drain_queued(&mut emit_udp, &mut emit_platform)
    }

    #[inline(never)]
    fn deliver_direct_relay_datagram(
        &self,
        source_hint: EndpointAddr,
        from: NodeId,
        payload: &[u8],
    ) {
        let now = std::time::Instant::now();
        let out = {
            let mut direct = self.direct.lock().expect("direct path");
            direct.on_relay_datagram(now, source_hint, from, payload)
        };
        self.dispatch_path_messages(out);
    }

    fn execute_peer_relay_actions(&self, actions: Vec<peer_relay::ClientAction>) {
        for action in actions {
            self.execute_peer_relay_action(action);
        }
    }

    #[inline(never)]
    fn execute_peer_relay_action(&self, action: peer_relay::ClientAction) {
        match action {
            peer_relay::ClientAction::SendUdp { to, bytes } => {
                // Without an answer to its HELLO the relay is never used.
                #[cfg(feature = "daemon")]
                if bytes.first() == Some(&RELAY_HELLO)
                    && crate::routes::transport_enters_own_tunnel(to)
                {
                    return;
                }
                let target = socket_target(self.local_udp, to);
                let sent = self.udp.try_send_to(&bytes, target);
                #[cfg(feature = "daemon")]
                self.note_own_udp_send(&sent);
                let _ = sent;
            }
            peer_relay::ClientAction::SendViaPlatformRelay {
                platform_relay,
                peer_relay,
                bytes,
            } => {
                let _ = self.send_via_platform_relay_id(&platform_relay, peer_relay, &bytes, false);
            }
            peer_relay::ClientAction::ControlWake {
                relay,
                peer,
                nonce,
                in_use,
            } => {
                if let Some((queue, notify)) = self
                    .peer_relay_wake
                    .read()
                    .expect("peer relay wake")
                    .as_ref()
                {
                    let mut q = queue.lock().expect("peer relay wake queue");
                    let full = q.len() >= 16;
                    if !full {
                        q.push((relay, peer, nonce, in_use));
                    }
                    drop(q);
                    if full {
                        self.on_peer_relay_wake_refused(relay, peer);
                    }
                    let _ = notify.try_send(());
                }
            }
            peer_relay::ClientAction::DeliverQuic { from, payload } => {
                if let Ok(peer) = NodeId::from_slice(&from) {
                    lock_unpoison(&self.direct).note_relayed(
                        std::time::Instant::now(),
                        peer,
                        direct::Arrival::PeerRelay,
                    );
                }
                self.socket().deliver_owned(from, payload);
            }
            peer_relay::ClientAction::DirectDelivers { peer, heard } => {
                lock_unpoison(&self.direct).on_delivered(std::time::Instant::now(), peer, heard);
            }
            peer_relay::ClientAction::DeliverCallme {
                from,
                source_hint,
                payload,
            } => {
                self.deliver_direct_relay_datagram(source_hint, from, &payload);
            }
        }
    }

    /// Evaluates peer-relay client handshakes, probes, stall detection, and composite-cost
    /// path selection without nesting locks.
    #[inline(never)]
    fn evaluate_peer_relay(&self, now: std::time::Instant) {
        let mut inputs: Vec<peer_relay::PeerEvalInput> = Vec::new();
        {
            let connected = lock_unpoison(&self.connected);
            for &key in connected.keys() {
                inputs.push(peer_relay::PeerEvalInput::new(NodeId::from_bytes(key)));
            }
        }
        {
            let mut dialing = lock_unpoison(&self.peer_relay_dialing);
            let mut i = 0;
            while i < dialing.len() {
                let (key, ts) = dialing[i];
                if now.saturating_duration_since(ts) < Duration::from_secs(15) {
                    let id = NodeId::from_bytes(key);
                    if !inputs.iter().any(|p| p.peer == id) {
                        inputs.push(peer_relay::PeerEvalInput::new(id));
                    }
                    i += 1;
                } else {
                    dialing.swap_remove(i);
                }
            }
        }
        {
            let peers = lock_unpoison(&self.peers);
            inputs.retain(|input| {
                peers
                    .get(input.peer.as_bytes())
                    .is_none_or(|path| !path.shared)
            });
        }
        let mut ready_platform_relays: Vec<RelayId> = Vec::new();
        let mut platform_meta: [(bool, Option<f64>); latchet_proto::limits::MAX_NETMAP_RELAYS] =
            [(false, None); latchet_proto::limits::MAX_NETMAP_RELAYS];
        {
            let relays = lock_unpoison(&self.relays);
            for (id, handle) in relays.iter().filter(|(_, handle)| !handle.entry.shared) {
                if let relay_client::State::Ready { rtt, transport, .. } = *handle.state.borrow() {
                    let idx = ready_platform_relays.len();
                    ready_platform_relays.push(id.clone());
                    if idx < platform_meta.len() {
                        platform_meta[idx] = (
                            matches!(transport, relay_client::RelayTransport::Tcp),
                            rtt.map(|d| d.as_secs_f64() * 1000.0),
                        );
                    }
                }
            }
        }
        let mut idle = Vec::new();
        if !inputs.is_empty() {
            {
                let peers = lock_unpoison(&self.peers);
                for inp in &mut inputs {
                    if let Some(home) = peers
                        .get(inp.peer.as_bytes())
                        .and_then(|p| p.home_relay.as_ref())
                    {
                        if let Some(pos) = ready_platform_relays.iter().position(|rid| rid == home)
                        {
                            let (tcp, rtt) =
                                platform_meta.get(pos).copied().unwrap_or((false, None));
                            inp.platform_ready = true;
                            inp.platform_tcp = tcp;
                            inp.platform_rtt_ms = rtt;
                        }
                    }
                }
            }
            {
                let direct = lock_unpoison(&self.direct);
                for inp in &mut inputs {
                    inp.direct_ready = matches!(direct.path_to(inp.peer), Some(PathKind::Direct));
                    inp.direct_rtt_ms = direct.rtt_ms(inp.peer).map(f64::from);
                    if let Some((rtts, answers)) = direct.last_probes(inp.peer) {
                        inp.direct_rtts = rtts;
                        inp.direct_loss = answers.loss();
                    }
                }
            }
            if let Some(quic_query) = self
                .quic_stats
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                let flows = self.flows.read().expect("flow query").clone();
                for inp in &mut inputs {
                    inp.quic = quic_query(inp.peer.as_bytes());
                    inp.idle = flows.as_ref().is_some_and(|f| !f(inp.peer.as_bytes()));
                    if inp.quic.is_some() && inp.idle {
                        idle.push(inp.peer);
                    }
                }
            }
        }
        let has_peers = !inputs.is_empty();
        let actions = {
            let mut pr = lock_unpoison(&self.peer_relay);
            for peer in idle {
                pr.on_flow_idle(peer);
            }
            let actions = pr.tick(now, &inputs, &ready_platform_relays);
            self.peer_relay_active
                .store(pr.has_active_or_dual(), Ordering::Release);
            let has_cand = pr.has_candidates();
            self.peer_relay_has_candidates
                .store(has_cand, Ordering::Release);
            self.peer_relay_fast_tick.store(
                has_cand && (has_peers || pr.has_live_work()),
                Ordering::Release,
            );
            actions
        };
        self.execute_peer_relay_actions(actions);
    }

    /// Rebuilds the candidate list from interfaces and relay observations,
    /// and handles a network change when there was one.
    async fn refresh_candidates(&self) {
        if self.is_paused() {
            return;
        }
        self.check_network(false, false).await;
    }

    /// Looks at the host's addresses and routes and reacts to a change.
    ///
    /// A change the host application `reported`, and a notification while the
    /// network is still `settling` from the last change, are handled as a
    /// change even when nothing looks different. Only a reported or a visible
    /// change starts a new settling period, so a stream of unrelated
    /// notifications cannot keep the node re-registering.
    ///
    /// The host is read on the blocking pool: see [read_host] for why.
    async fn check_network(&self, reported: bool, settling: bool) {
        if self.is_inactive() {
            return;
        }
        let _one_read = self.host_read.lock().await;
        // Silent mode or a stop can begin while this check waits for the lock
        // or for the read; reacting to a network change then would bring the
        // relays and the NAT measurement back.
        if self.is_inactive() {
            return;
        }
        let relays: Vec<SocketAddr> = {
            let mut relays: Vec<SocketAddr> = self
                .relay_sources
                .read()
                .expect("relay sources")
                .iter()
                .map(|(_, addr)| *addr)
                .collect();
            latchet_proto::sort::sort(&mut relays);
            relays.dedup();
            relays.truncate(MAX_ROUTE_CHECKS);
            relays
        };
        let reader = *self.host_reader.get_or_init(|| read_host);
        // Without a read there is nothing to compare; the next check tries
        // again, and an empty list must not pass for a network change.
        let Ok(host) = tokio::task::spawn_blocking(move || reader(relays)).await else {
            return;
        };
        if self.is_inactive() {
            return;
        }
        let (tunnelled, outgoing): (Vec<IpAddr>, Vec<IpAddr>) =
            host.outgoing.iter().partition(|source| {
                host.interfaces
                    .iter()
                    .any(|(ip, prefix_len)| ip == *source && is_tun_adapter(*ip, *prefix_len))
            });
        let (candidates, hosts, hints) =
            self.collect_candidates(host.interfaces, host.v6_flags, host.outgoing);
        let snapshot = NetworkSnapshot {
            hosts,
            routes: host.routes,
            outgoing,
            tunnelled: [true, false].map(|v4| tunnelled.iter().any(|ip| ip.is_ipv4() == v4)),
        };
        let previous = self
            .network
            .lock()
            .expect("network snapshot")
            .replace(snapshot.clone());
        let route_changed = previous
            .as_ref()
            .is_some_and(|previous| previous.differs(&snapshot));
        let hosts_changed = previous
            .as_ref()
            .is_some_and(|previous| previous.hosts != snapshot.hosts);
        if route_changed {
            self.moves.fetch_add(1, Ordering::Relaxed);
        }
        if route_changed || reported {
            *self.changed_at.lock().expect("network change time") = Some(std::time::Instant::now());
        }
        let network_changed = route_changed || reported || settling;
        if !(network_changed || hosts_changed) {
            let published = {
                let mut direct = self.direct.lock().expect("direct path");
                direct.set_addr_hints(hints);
                direct.set_local_candidates(std::time::Instant::now(), candidates);
                direct.local_candidates()
            };
            *self.candidates.write().expect("candidates") = published;
            return;
        }
        let old_hosts = previous.map(|previous| previous.hosts).unwrap_or_default();
        self.on_network_change(
            &old_hosts,
            &snapshot.hosts,
            candidates,
            hints,
            network_changed,
        );
    }

    fn route_source_for(&self, destination: SocketAddr) -> Option<IpAddr> {
        #[cfg(test)]
        if let Some(reader) = self.route_source_override.get() {
            return reader(destination);
        }
        crate::egress::transport_source(destination)
    }

    /// Updates direct paths after a host address or route change, and when
    /// `reset_network` is true also re-registers with relays, resets
    /// peer-relay state, and restarts NAT lifetime measurement.
    fn on_network_change(
        &self,
        old_hosts: &[EndpointAddr],
        new_hosts: &[EndpointAddr],
        candidates: Vec<Endpoint>,
        hints: direct::AddrHints,
        reset_network: bool,
    ) {
        if reset_network {
            debug!("the network changed; re-registering with the relays and probing peers again");
            // The relay sessions are bound to the old source address and must be
            // re-established at once instead of waiting for the keepalive to
            // notice.
            self.restart_relays();
        } else {
            debug!("local host addresses changed without a route change; updating direct paths");
        }
        // A direct path keeps working only if the host still routes it from
        // an address it had before the change.
        let selected = self.direct.lock().expect("direct path").selected_paths();
        let has = |hosts: &[EndpointAddr], ip: IpAddr| hosts.iter().any(|host| host.ip() == ip);
        let keep: Vec<EndpointAddr> = selected
            .into_iter()
            .take(MAX_ROUTE_CHECKS)
            .filter(|path| {
                to_socket_addr(*path)
                    .and_then(|addr| self.route_source_for(addr))
                    .is_some_and(|ip| has(old_hosts, ip) && has(new_hosts, ip))
            })
            .collect();
        let (out, published) = {
            let mut direct = self.direct.lock().expect("direct path");
            direct.set_addr_hints(hints);
            let out = direct.network_changed(std::time::Instant::now(), candidates, &keep);
            (out, direct.local_candidates())
        };
        *self.candidates.write().expect("candidates") = published;
        self.announce_pending.store(true, Ordering::Release);
        self.relay_notify.notify_one();
        self.dispatch_path_messages(out);
        if !reset_network {
            return;
        }
        {
            let mut pr = self.lock_peer_relay();
            pr.on_network_change();
            self.peer_relay_active
                .store(pr.has_active_or_dual(), Ordering::Release);
        }
        // A new network usually means a new NAT. A change the host reported
        // without new addresses (an application coming back to the
        // foreground) keeps the measurement it has.
        let measured = {
            let nat = self.nat.lock().expect("nat state");
            nat.measurement.is_some() || nat.task.is_some()
        };
        if matches!(
            self.power_mode(),
            Some(PowerMode::Foreground | PowerMode::Background)
        ) && (old_hosts != new_hosts || !measured)
        {
            self.start_measurement();
        }
    }

    /// The candidate list from interfaces and relay observations, the sorted
    /// host addresses, and what the OS says about them.
    fn collect_candidates(
        &self,
        interfaces: Vec<(IpAddr, u8)>,
        v6_flags: crate::sys::Ipv6AddressFlags,
        outgoing: Vec<IpAddr>,
    ) -> (Vec<Endpoint>, Vec<EndpointAddr>, direct::AddrHints) {
        let port = self.udp.local_addr().map(|addr| addr.port()).unwrap_or(0);
        let overlay = self
            .netmap
            .read()
            .expect("netmap")
            .as_ref()
            .map(|map| map.self_node.ip6);
        let host_ips: Vec<IpAddr> = interfaces
            .into_iter()
            .filter(|(ip, prefix_len)| !is_tun_adapter(*ip, *prefix_len))
            .map(|(ip, _)| ip)
            .filter(|ip| !is_own_overlay(*ip, overlay))
            .collect();
        let observed = self.observed.lock().expect("observed");
        let hints = direct::AddrHints {
            temporary_v6: v6_flags.temporary,
            outgoing,
        };
        let (candidates, hosts) = build_local_candidates(
            host_ips,
            port,
            observed.values().copied(),
            &v6_flags.unusable,
            &hints,
        );
        (candidates, hosts, hints)
    }

    /// Restarts every relay client so it authenticates from the current source
    /// address. Called when the host's addresses change (roaming).
    fn restart_relays(&self) {
        debug!("local addresses changed; re-authenticating with the relays");
        self.relays.lock().expect("relay table").clear();
        let netmap = self.netmap.read().expect("netmap").clone();
        if let Some(netmap) = netmap {
            self.ensure_relays(&netmap);
        }
    }

    /// Sets the power mode; see [`PowerMode`].
    ///
    /// The first active mode starts the NAT lifetime measurement. Entering
    /// silent mode tears down relay sessions, stops all probes and timers, and
    /// clears direct path selections. Leaving silent mode or returning from
    /// background to foreground immediately re-registers with relays and probes
    /// peers with a flow.
    pub fn set_power_mode(&self, mode: PowerMode) {
        let previous = self.power.lock().expect("power mode").replace(mode);
        if mode == PowerMode::Silent {
            self.pause();
            return;
        }
        self.direct.lock().expect("direct path").set_economy(true);
        let leaving_silent =
            self.paused.swap(false, Ordering::AcqRel) || previous == Some(PowerMode::Silent);
        if leaving_silent {
            self.power_notify.notify_waiters();
        }
        let measured = {
            let nat = self.nat.lock().expect("nat state");
            nat.measurement.is_some() || nat.task.is_some()
        };
        if previous.is_none() || (leaving_silent && !measured) {
            self.start_measurement();
        } else {
            self.apply_keepalive();
        }
        if leaving_silent
            || (previous == Some(PowerMode::Background) && mode == PowerMode::Foreground)
        {
            self.network_changed();
        }
    }

    /// Halts periodic probes, NAT lifetime measurements, and keepalive timers
    /// while letting already-open sockets flush peer close frames before full pause.
    pub fn quiesce_for_pause(&self) {
        let _ = self
            .power
            .lock()
            .expect("power mode")
            .replace(PowerMode::Silent);
        self.power_notify.notify_waiters();
        if let Some(task) = self.nat.lock().expect("nat state").task.take() {
            task.abort();
        }
        self.apply_keepalive();
        self.announce_pending.store(false, Ordering::Release);
    }

    /// True while silent mode has paused all relay and direct probing activity.
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// True while nothing may react to the network: silent mode, including
    /// the quiet period before the pause, or a stop.
    fn is_inactive(&self) -> bool {
        self.is_paused()
            || self.closed.load(Ordering::Acquire)
            || self.power_mode() == Some(PowerMode::Silent)
            || self
                .shutdown
                .get()
                .is_some_and(|shutdown| *shutdown.borrow())
    }

    fn pause(&self) {
        self.paused.store(true, Ordering::Release);
        self.power_notify.notify_waiters();
        if let Some(task) = self.nat.lock().expect("nat state").task.take() {
            task.abort();
        }
        self.apply_keepalive();
        self.announce_pending.store(false, Ordering::Release);
        *self.early.lock().expect("early datagrams") = EarlyDatagrams::default();
        self.observed.lock().expect("observed").clear();
        if self.home.borrow().is_some() {
            self.home.send_replace(None);
        }
        self.relays.lock().expect("relay table").clear();
        self.direct.lock().expect("direct path").pause();
        {
            let mut pr = self.lock_peer_relay();
            pr.on_network_change();
            self.peer_relay_active
                .store(pr.has_active_or_dual(), Ordering::Release);
        }
        #[cfg(feature = "daemon")]
        if let Some(host) = self
            .peer_relay_host
            .read()
            .expect("peer relay host")
            .clone()
        {
            host.set_host_state(false, None, &[]);
        }
    }

    /// The power mode the host set, if any.
    pub fn power_mode(&self) -> Option<PowerMode> {
        *self.power.lock().expect("power mode")
    }

    /// The power state, for status and tests.
    pub fn power_status(&self) -> PowerStatus {
        let nat = self.nat.lock().expect("nat state");
        PowerStatus {
            mode: self.power_mode(),
            relay_keepalive_secs: self.keepalive_secs.load(Ordering::Relaxed),
            nat_lifetime_secs: nat
                .measurement
                .and_then(|measurement| measurement.lifetime)
                .map(|lifetime| lifetime.as_secs()),
            measuring: nat.task.as_ref().is_some_and(|task| !task.is_finished()),
        }
    }

    /// Installs the query that tells which connected peers carry a flow.
    pub fn set_flow_query(&self, query: FlowQuery) {
        *self.flows.write().expect("flow query") = Some(query);
    }

    /// The connected peers and whether each carries a flow, in a power mode.
    /// Empty otherwise, so the default behaviour does not ask at all.
    /// Reads the QUIC engine's authenticated progress for `peers` and hands it
    /// to the direct path state machine, which turns direct QUIC that arrived
    /// before decryption into liveness only when the engine accepted it.
    ///
    /// Must be called without the direct path lock: the engine holds its own
    /// connection lock while it sends through this layer.
    fn read_quic_authenticated(&self, peers: &[NodeId]) {
        if peers.is_empty() {
            return;
        }
        let socket = self.socket();
        let reads: Vec<_> = peers
            .iter()
            .map(|&peer| {
                let progress = socket.authenticated_progress(peer.as_bytes());
                (peer, progress, std::time::Instant::now())
            })
            .collect();
        let mut direct = self.direct.lock().expect("direct path");
        for (peer, progress, at) in reads {
            direct.on_quic_authenticated(at, peer, progress);
        }
    }

    fn flowing_peers(&self) -> Vec<(PeerKey, bool)> {
        if self.power_mode().is_none() {
            return Vec::new();
        }
        let peers: Vec<PeerKey> = self
            .connected
            .lock()
            .expect("connected peers")
            .keys()
            .copied()
            .collect();
        let query = self.flows.read().expect("flow query").clone();
        peers
            .into_iter()
            .map(|peer| {
                let flowing = query.as_ref().is_some_and(|query| query(&peer));
                (peer, flowing)
            })
            .collect()
    }

    /// Sets the relay keepalive from the power mode and the measurement.
    ///
    /// Half the measured NAT lifetime, between 15 and 120 seconds, or 25
    /// seconds unmeasured; never more than half the relay's session idle
    /// time, so a lost keepalive still leaves time to retry before the relay
    /// forgets the session.
    fn apply_keepalive(&self) {
        let secs = match self.power_mode() {
            None | Some(PowerMode::Silent) => 0,
            Some(PowerMode::Foreground | PowerMode::Background) => {
                relay_keepalive_secs_for(self.nat.lock().expect("nat state").measurement)
            }
        };
        self.keepalive_secs.store(secs, Ordering::Relaxed);
    }

    /// Starts a new NAT lifetime measurement, replacing a running one. Until
    /// it ends the lifetime counts as unmeasured.
    fn start_measurement(&self) {
        let (Some(runtime), Some(this)) = (self.runtime.get(), self.this.get()) else {
            return;
        };
        let this = this.clone();
        let node = NodeId::from_bytes(self.local);
        // The lock is held until the task is stored. pause(),
        // quiesce_for_pause() and close() set their state and then take the
        // task under it, so a measurement is either aborted by them or never
        // started.
        let mut nat = self.nat.lock().expect("nat state");
        if self.is_inactive() {
            return;
        }
        if let Some(task) = nat.task.take() {
            task.abort();
        }
        nat.measurement = None;
        nat.task = Some(runtime.spawn(boxed(async move {
            let deadline = tokio::time::Instant::now() + MEASUREMENT_RELAY_WAIT;
            let relay = loop {
                let Some(layer) = this.upgrade() else {
                    return;
                };
                if let Some(relay) = layer.measurement_relay() {
                    break relay;
                }
                drop(layer);
                if tokio::time::Instant::now() >= deadline {
                    return;
                }
                tokio::time::sleep(HOME_RELAY_TICK).await;
            };
            let requester = this.clone();
            let measurement = nat_lifetime::measure(relay, node, move |probe| {
                requester
                    .upgrade()
                    .is_some_and(|layer| layer.request_nat_probe(probe))
            })
            .await;
            let Some(layer) = this.upgrade() else {
                return;
            };
            debug!(
                lifetime_secs = ?measurement.lifetime.map(|lifetime| lifetime.as_secs()),
                "measured the NAT mapping lifetime"
            );
            layer.nat.lock().expect("nat state").measurement = Some(measurement);
            layer.apply_keepalive();
        })));
        drop(nat);
        self.apply_keepalive();
    }

    /// The UDP address of the home relay once its session is ready over UDP.
    fn measurement_relay(&self) -> Option<SocketAddr> {
        let home = self.home.borrow().clone()?;
        let handle = self.relay_handle(&home)?;
        if !handle.is_ready() {
            return None;
        }
        handle.udp_addr
    }

    /// Hands a NAT_PROBE to the current home relay session.
    fn request_nat_probe(&self, probe: latchet_proto::relay::NatProbe) -> bool {
        let Some(home) = self.home.borrow().clone() else {
            return false;
        };
        self.relay_handle(&home).is_some_and(|handle| {
            handle
                .actions
                .try_send(relay_client::Action::NatProbe(probe))
                .is_ok()
        })
    }

    /// Asks every relay client to stop, and ends the loops of the layer's own
    /// data plane when there is one.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(task) = self.nat.lock().expect("nat state").task.take() {
            task.abort();
        }
        let sends = self.sends.snapshot();
        debug!(
            direct_sent = sends.direct_sent,
            direct_would_block = sends.direct_would_block,
            direct_failed = sends.direct_failed,
            segmented_unsupported = sends.segmented_unsupported,
            relay_queue_full = sends.relay_queue_full,
            "outbound packet totals"
        );
        *self.early.lock().expect("early datagrams") = EarlyDatagrams::default();
        self.relays.lock().expect("relay table").clear();
        for task in self.tasks.lock().expect("plane tasks").drain(..) {
            task.abort();
        }
    }
}

/// The relay a peer is reached through. A relay marked as shared serves only
/// peers of another network, whatever a map says about one of this network.
fn home_relay_of<'a>(netmap: &'a Netmap, peer: &'a Peer) -> Option<&'a RelayId> {
    let home = peer.home_relay.as_ref()?;
    let foreign_only = |relay: &latchet_proto::netmap::Relay| relay.shared && relay.id == *home;
    (peer.shared || !netmap.relays.iter().any(foreign_only)).then_some(home)
}

/// Keepalive interval for a power mode given a NAT measurement and the relay's
/// reported session idle limit.
fn relay_keepalive_secs_for(measurement: Option<nat_lifetime::Measurement>) -> u64 {
    let lifetime = measurement.and_then(|measurement| measurement.lifetime);
    let idle = measurement
        .and_then(|measurement| measurement.session_idle)
        .unwrap_or(DEFAULT_RELAY_SESSION_IDLE);
    nat_lifetime::keepalive_for(lifetime)
        .min(idle / 2)
        .max(Duration::from_secs(1))
        .as_secs()
}

/// Waits for the next network change notification, or forever without a
/// monitor.
async fn next_network_change(monitor: &mut Option<crate::sys::NetworkMonitor>) -> io::Result<()> {
    match monitor {
        Some(monitor) => monitor.changed().await,
        None => std::future::pending().await,
    }
}

/// Reads the host's interface addresses for [read_host].
type HostReader = fn(Vec<SocketAddr>) -> HostRead;

/// The host's addresses and relay routes at one moment.
struct HostRead {
    /// Each interface address with its prefix length.
    interfaces: Vec<(IpAddr, u8)>,
    v6_flags: crate::sys::Ipv6AddressFlags,
    /// Local address the host routes each relay address from.
    routes: Vec<(SocketAddr, Option<IpAddr>)>,
    /// Local addresses the host sends from by default, one per family.
    outgoing: Vec<IpAddr>,
}

/// Destinations only the default route covers: the documentation prefixes.
const ANY_DESTINATION: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
];

/// Reads the interface addresses and how each relay is routed.
///
/// Listing the interfaces is a netlink dump on Linux, and every dump waits for
/// the kernel's one routing lock. A host where containers or other network
/// namespaces come and go holds that lock for a second or more at a time, so
/// this runs on the blocking pool: on a runtime thread the wait stalls every
/// packet that thread would have carried.
fn read_host(relays: Vec<SocketAddr>) -> HostRead {
    let interfaces = if_addrs::get_if_addrs()
        .map(|interfaces| {
            interfaces
                .into_iter()
                .map(|interface| match interface.addr {
                    if_addrs::IfAddr::V4(v4) => (IpAddr::V4(v4.ip), v4.prefixlen),
                    if_addrs::IfAddr::V6(v6) => (IpAddr::V6(v6.ip), v6.prefixlen),
                })
                .collect()
        })
        .unwrap_or_default();
    HostRead {
        interfaces,
        v6_flags: crate::sys::ipv6_address_flags(),
        routes: relays
            .into_iter()
            .map(|relay| (relay, crate::egress::transport_source(relay)))
            .collect(),
        outgoing: ANY_DESTINATION
            .into_iter()
            .filter_map(|ip| crate::egress::transport_source(SocketAddr::new(ip, 9)))
            .collect(),
    }
}

/// The address to hand the socket for an outbound datagram.
///
/// A dual-stack socket only takes a sockaddr of its own family, so an IPv4
/// destination has to be written as the IPv4-mapped IPv6 address.
fn socket_target(local: SocketAddr, address: SocketAddr) -> SocketAddr {
    match (local, address) {
        (SocketAddr::V6(_), SocketAddr::V4(v4)) => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => address,
    }
}

/// Bytes per datagram in a received run: zero or a full-length stride means one.
fn run_stride(stride: usize, len: usize) -> usize {
    if stride == 0 || stride >= len {
        len.max(1)
    } else {
        stride
    }
}

/// The io error a failed batched or coalesced read reports.
fn udp_error(error: latchet_sys::UdpError) -> io::Error {
    match error {
        latchet_sys::UdpError::WouldBlock => io::Error::from(io::ErrorKind::WouldBlock),
        latchet_sys::UdpError::Unsupported => io::Error::from(io::ErrorKind::Unsupported),
        latchet_sys::UdpError::Io(error) => error,
    }
}

/// True for an address a peer must never probe: the TUN adapter's own IPv6
/// addresses. The IPv4 one is told by its interface; see
/// [is_overlay_v4_interface].
///
/// A probe sent to one would enter that peer's own adapter and travel the
/// overlay as an application datagram instead of reaching the path socket, so
/// it can never be a direct path and only shows up as a refused UDP stream.
fn is_own_overlay(ip: IpAddr, own_ip6: Option<Ipv6Addr>) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => own_ip6 == Some(v6) || in_reserved_ipv6(v6),
    }
}

/// True for the address of a TUN adapter of ours, with its prefix length.
pub(crate) fn is_tun_adapter(ip: IpAddr, prefix_len: u8) -> bool {
    match ip {
        IpAddr::V4(v4) => is_overlay_v4_interface(v4, prefix_len),
        IpAddr::V6(v6) => {
            is_overlay_v6_interface(v6, prefix_len, crate::egress::several_networks())
        }
    }
}

/// True for the IPv4 address of any TUN adapter on this host, which is no
/// direct path for the reason given at [is_own_overlay].
///
/// The adapter's address is the `.1.1` of whichever candidate block its
/// daemon chose, and the choice is not in the network map, so every
/// candidate's `.1.1` counts, whether or not the map has arrived. The adapter
/// carries it as a host address (`/32`); a candidate block can be a real LAN,
/// where the same address comes with its subnet and stays a candidate.
fn is_overlay_v4_interface(ip: Ipv4Addr, prefix_len: u8) -> bool {
    prefix_len == 32 && local_block_self_addrs().any(|own| own == ip)
}

/// The prefix length a TUN adapter gives its IPv6 overlay address.
const OVERLAY_V6_PREFIX_LEN: u8 = 48;

/// True for an IPv6 overlay address of any TUN adapter on this host: a unique
/// local address with the network's /48. Another daemon on the same host, or
/// this one before its map arrived, has one, and it is no direct path either.
/// A LAN's unique local addresses come as /64 and stay candidates.
///
/// One interface that carries several networks has each address as a /128.
/// A LAN may hand out those too, so they count only with several networks.
fn is_overlay_v6_interface(ip: Ipv6Addr, prefix_len: u8, several: bool) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
        && (prefix_len == OVERLAY_V6_PREFIX_LEN || several && prefix_len == 128)
}

/// The adapter address inside each candidate block.
fn local_block_self_addrs() -> impl Iterator<Item = Ipv4Addr> {
    latchet_proto::naming::LOCAL_BLOCK_CANDIDATES
        .iter()
        .filter_map(|cidr| {
            let base: Ipv4Addr = cidr.split('/').next()?.parse().ok()?;
            let [a, b, ..] = base.octets();
            let [c, d] = latchet_proto::naming::LOCAL_BLOCK_SELF_HOST;
            Some(Ipv4Addr::new(a, b, c, d))
        })
}

/// True when `ip` is inside the IPv6 prefix TUN mode keeps for itself.
pub(crate) fn in_reserved_ipv6(ip: Ipv6Addr) -> bool {
    let cidr = latchet_proto::naming::LOCAL_RESERVED_IPV6_CIDR;
    let Some((base, len)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(base), Ok(len)) = (base.parse::<Ipv6Addr>(), len.parse::<u32>()) else {
        return false;
    };
    let len = len.min(128);
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    u128::from(ip) & mask == u128::from(base) & mask
}

fn build_local_candidates(
    host_ips: impl IntoIterator<Item = IpAddr>,
    port: u16,
    observed: impl IntoIterator<Item = EndpointAddr>,
    unusable_v6: &HashSet<Ipv6Addr>,
    hints: &direct::AddrHints,
) -> (Vec<Endpoint>, Vec<EndpointAddr>) {
    let mut candidates: Vec<Endpoint> = Vec::new();
    for ip in host_ips {
        let usable_host = match ip {
            IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
            IpAddr::V6(v6) => {
                // A link-local IPv6 address is scoped to one link and carries
                // the interface index a peer cannot use; deprecated, tentative,
                // or DAD-failed addresses are skipped so retired dynamic
                // prefixes cannot displace live addresses under the 16-entry
                // cap.
                !v6.is_loopback()
                    && !v6.is_unicast_link_local()
                    && !v6.is_multicast()
                    && !unusable_v6.contains(&v6)
            }
        };
        if !usable_host {
            continue;
        }
        if let Some(addr) = EndpointAddr::from_ip(ip, port) {
            candidates.push(Endpoint {
                addr,
                kind: EndpointKind::Host,
            });
        }
    }
    let mut hosts: Vec<EndpointAddr> = candidates.iter().map(|endpoint| endpoint.addr).collect();
    latchet_proto::sort::sort(&mut hosts);
    for addr in observed {
        // A relay that saw this node over IPv6 cannot report the source
        // address in its IPv4 field; that placeholder is not a candidate.
        if addr.is_unspecified() {
            continue;
        }
        candidates.push(Endpoint {
            addr,
            kind: EndpointKind::Reflexive,
        });
    }
    (direct::select_bounded_candidates(&candidates, hints), hosts)
}

fn to_socket_addr(addr: EndpointAddr) -> Option<SocketAddr> {
    Some(addr.to_socket_addr())
}

/// The address a datagram really came from.
///
/// A dual-stack socket reports an IPv4 peer as an IPv4-mapped IPv6 address.
/// Peers are addressed by their own family everywhere else, so the mapping must
/// be undone before the address is compared with a candidate or a relay entry.
fn canonical_endpoint(source: SocketAddr) -> Option<EndpointAddr> {
    let ip = match source.ip() {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => IpAddr::V4(ip),
            None => IpAddr::V6(ip),
        },
    };
    EndpointAddr::from_ip(ip, source.port())
}

/// Socket buffer size requested for the path socket. The kernel may grant less.
///
/// Four MiB is about 40 ms of a 1 Gbit/s path, enough that a scheduling hiccup
/// in the read loop does not overflow the buffer and lose a burst of packets;
/// the kernel doubles the value internally, so the granted number is 8 MiB.
const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// Sizes the socket buffers and warns once when the kernel refused the request.
///
/// The request is only a hint: net.core.rmem_max and net.core.wmem_max cap it,
/// and their default (about 208 KiB) is far too small at gigabit rates: the
/// receive buffer overflows while the read loop is between polls, and the lost
/// bursts collapse the sender's congestion window. One line at bind tells an
/// operator what to raise; it never repeats per datagram.
fn apply_socket_buffers(socket: &socket2::Socket) {
    // net.core.rmem_max and net.core.wmem_max cap the plain request at about
    // 208 KiB by default, which overflows while the read loop is between polls
    // and loses a burst of packets. A node with CAP_NET_ADMIN may ask the kernel
    // to bypass the cap; one without it keeps the plain request and the warning
    // below tells the operator what to raise.
    let forced = latchet_sys::set_socket_buffer_force(
        latchet_sys::socket_of(socket),
        SOCKET_BUFFER,
        SOCKET_BUFFER,
    );
    if !forced {
        let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
        let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    }
    let recv = socket.recv_buffer_size().unwrap_or(0);
    let send = socket.send_buffer_size().unwrap_or(0);
    if recv < SOCKET_BUFFER / 2 || send < SOCKET_BUFFER / 2 {
        warn!(
            recv_bytes = recv,
            send_bytes = send,
            requested_bytes = SOCKET_BUFFER,
            "the kernel capped the path socket buffers; raise net.core.rmem_max and \
             net.core.wmem_max for high throughput"
        );
    }
}

/// Binds the path UDP socket, optionally carrying both address families.
///
/// A dual-stack socket is only useful on a host that has an IPv6 address, and
/// it must not make the node unusable on a host without an IPv6 stack: the
/// plain IPv4 bind is the fallback and the default.
fn bind_socket(bind: SocketAddr, dual_stack: bool) -> std::io::Result<std::net::UdpSocket> {
    if dual_stack {
        let address = match bind.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), bind.port())
            }
            IpAddr::V6(_) => bind,
            _ => bind,
        };
        if address.is_ipv6() {
            if let Ok(socket) = dual_stack_udp(address) {
                return Ok(socket);
            }
        }
    }
    bind_with_buffers(bind)
}

/// Binds a datagram socket with the larger buffers the bulk paths need.
///
/// The kernel may cap or double the request; the call is a hint and never a
/// reason to fail a bind, so a refusal falls back to the plain bind.
fn bind_with_buffers(bind: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if bind.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    apply_socket_buffers(&socket);
    forbid_local_fragmentation(&socket, bind.is_ipv6());
    crate::egress::mark_socket(&socket)?;
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    Ok(socket.into())
}

/// Creates a UDP socket that accepts both families.
fn dual_stack_udp(address: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    // Without this the socket would only reach IPv6 peers, which is the whole
    // point of a dual-stack bind.
    socket.set_only_v6(false)?;
    apply_socket_buffers(&socket);
    forbid_local_fragmentation(&socket, true);
    crate::egress::mark_socket(&socket)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// Stops the host from fragmenting datagrams that leave the path socket.
///
/// QUIC finds the path MTU by sending oversized probes and treating a missing
/// acknowledgement as "too big". A host that fragments the probe itself would
/// deliver it, and the session would settle on a size the link cannot carry
/// whole. With fragmentation forbidden an oversized send fails, and the send
/// path counts that as a lost packet. A platform that refuses the option keeps
/// the old behaviour, so this warns instead of failing the bind.
fn forbid_local_fragmentation(socket: &socket2::Socket, ipv6: bool) {
    if let Err(error) = crate::sys::forbid_fragmentation(socket, ipv6) {
        warn!(
            %error,
            "could not forbid local fragmentation; path MTU discovery may overestimate the path"
        );
    }
}

/// The relay a received datagram came from.
///
/// The network map never stores IPv4-mapped addresses, but a dual-stack socket
/// reports an IPv4 peer in that form, so the source is canonicalised first.
#[cfg(test)]
fn relay_for_source(netmap: &Netmap, source: SocketAddr) -> Option<RelayId> {
    let source = canonical_endpoint(source)?;
    let source = to_socket_addr(source)?;
    netmap
        .relays
        .iter()
        .find(|relay| {
            relay
                .udp
                .iter()
                .any(|addr| to_socket_addr(*addr) == Some(source))
        })
        .map(|relay| relay.id.clone())
}

/// Lazily allocated receive scratch storage that drops after an idle gap so
/// fallback and batched loops do not pin heap pages when quiet.
struct IdleBuffer {
    len: usize,
    idle: Duration,
    buf: Option<Box<[u8]>>,
    used_at: tokio::time::Instant,
}

impl IdleBuffer {
    fn new(len: usize, idle: Duration) -> Self {
        Self {
            len,
            idle,
            buf: None,
            used_at: tokio::time::Instant::now(),
        }
    }

    fn is_allocated(&self) -> bool {
        self.buf.is_some()
    }

    fn slice(&self) -> &[u8] {
        self.buf.as_deref().unwrap_or(&[])
    }

    fn get_or_alloc(&mut self, sleep: std::pin::Pin<&mut tokio::time::Sleep>) -> &mut [u8] {
        let now = tokio::time::Instant::now();
        self.used_at = now;
        if self.buf.is_none() {
            self.buf = Some(vec![0u8; self.len].into_boxed_slice());
            sleep.reset(now + self.idle);
        }
        self.buf.as_deref_mut().expect("buffer allocated")
    }

    fn maybe_release(&mut self, sleep: std::pin::Pin<&mut tokio::time::Sleep>) {
        if self.used_at.elapsed() >= self.idle {
            self.buf = None;
        } else {
            sleep.reset(self.used_at + self.idle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        direct, relay_for_source, run_stride, Config, EarlyDatagrams, NetworkSnapshot, PathLayer,
        Sender, EARLY_DATAGRAMS_PER_PEER,
    };
    use std::collections::{HashSet, VecDeque};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    #[test]
    fn local_reserved_addresses_are_never_host_candidates() {
        // Without a map, every block's adapter address and the reserved IPv6
        // prefix are already filtered.
        for own in ["100.127.1.1", "198.19.1.1", "198.18.1.1", "10.213.1.1"] {
            let ip: Ipv4Addr = own.parse().unwrap();
            assert!(super::is_overlay_v4_interface(ip, 32), "{own}");
            // The same address on a LAN interface, with its subnet, is the
            // host's real address (a router at 10.213.1.1, say).
            assert!(!super::is_overlay_v4_interface(ip, 24), "{own}");
            assert!(!super::is_overlay_v4_interface(ip, 16), "{own}");
            assert!(!super::is_own_overlay(IpAddr::V4(ip), None), "{own}");
        }
        assert!(!super::is_overlay_v4_interface(
            "10.213.4.4".parse().unwrap(),
            32
        ));
        for reserved in ["fd81:a0f3:8d5a::1", "fd81:a0f3:8d5a:ffff::7"] {
            let ip: IpAddr = reserved.parse().unwrap();
            assert!(super::is_own_overlay(ip, None), "{reserved}");
        }
        // The rest of a candidate block can be a real LAN.
        for other in [
            "10.213.4.4",
            "10.213.1.2",
            "100.127.1.2",
            "198.19.0.1",
            "192.0.2.7",
            "fd81:a0f3:8d5b::1",
            "fdaa:b2e9:7684:358e::1",
        ] {
            let ip: IpAddr = other.parse().unwrap();
            assert!(!super::is_own_overlay(ip, None), "{other}");
        }
        // Once the map is there, the node's own overlay IPv6 address goes too.
        let own6: std::net::Ipv6Addr = "fdaa:b2e9:7684:358e::1".parse().unwrap();
        assert!(super::is_own_overlay(IpAddr::V6(own6), Some(own6)));
        assert!(!super::is_own_overlay(
            "fdaa:b2e9:7684:358e::2".parse().unwrap(),
            Some(own6)
        ));
    }

    /// The overlay address of another daemon's adapter is no direct path; a
    /// LAN's unique local address is.
    #[test]
    fn overlay_ipv6_addresses_of_any_adapter_are_not_candidates() {
        let other: std::net::Ipv6Addr = "fdaa:b2e9:7684:358e::1".parse().unwrap();
        assert!(super::is_overlay_v6_interface(other, 48, false));
        assert!(!super::is_overlay_v6_interface(other, 64, true));
        assert!(super::is_overlay_v6_interface(other, 128, true));
        assert!(!super::is_overlay_v6_interface(other, 128, false));
        let global: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(!super::is_overlay_v6_interface(global, 48, true));
        assert!(!super::is_overlay_v6_interface(global, 128, true));
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn only_a_full_send_buffer_counts_as_congestion() {
        use std::io::{Error, ErrorKind};
        assert!(super::send_congested(&Err(ErrorKind::WouldBlock.into())));
        assert!(!super::send_congested(&Err(Error::other("no route"))));
        assert!(!super::send_congested(&Ok(1)));
    }

    use crate::server_key::ServerKeyTrust;
    use crate::tls::Identity;

    use latchet_proto::identity::{NetworkId, NodeId, NodeName};
    use latchet_proto::ip::EndpointAddr;
    use latchet_proto::netmap::{
        Endpoint, EndpointKind, Netmap, Network, Peer, Relay, RelayId, RelayTicket, SelfNode,
    };
    use latchet_proto::policy::AllowList;

    fn netmap_with_one_relay() -> Netmap {
        Netmap {
            version: 1,
            network: Network {
                id: NetworkId::from_bytes([9; 16]),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: SelfNode {
                key: NodeId::from_bytes([1; 32]),
                name: NodeName::parse("self").expect("name"),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(
                    &NetworkId::from_bytes([9; 16]),
                    &NodeId::from_bytes([1; 32]),
                ),
            },
            peers: Vec::new(),
            relays: vec![Relay {
                id: RelayId::parse("r1").expect("relay id"),
                key: NodeId::from_bytes([2; 32]),
                udp: vec![EndpointAddr::new(Ipv4Addr::LOCALHOST, 7301)],
                tcp: Vec::new(),
                region: "default".to_owned(),
                shared: false,
            }],
            relay_ticket: RelayTicket {
                payload: "AA".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: Vec::new(),
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        }
    }

    #[test]
    fn a_run_stride_of_zero_or_the_full_length_means_one_datagram() {
        assert_eq!(run_stride(0, 1200), 1200);
        assert_eq!(run_stride(1200, 1200), 1200);
        assert_eq!(run_stride(1200, 3600), 1200);
        assert_eq!(run_stride(0, 0), 1);
    }

    fn netmap_with_peer(home_relay: Option<RelayId>) -> Netmap {
        let mut netmap = netmap_with_one_relay();
        netmap.peers.push(Peer {
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::from_bytes([9; 16]),
                &NodeId::from_bytes([3; 32]),
            ),
            key: NodeId::from_bytes([3; 32]),
            name: NodeName::parse("api").expect("name"),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay,
            services: Vec::new(),
            allow_in: AllowList::default(),
            allow_out: AllowList::default(),
            lock: None,
            offers: Default::default(),
            shared: false,
        });
        netmap
    }

    #[test]
    fn early_datagrams_are_bounded_per_peer_and_globally() {
        let mut early = EarlyDatagrams::default();
        let peer = [1u8; 32];
        for _ in 0..EARLY_DATAGRAMS_PER_PEER {
            assert!(early.push(peer, b"datagram"));
        }
        assert!(
            !early.push(peer, b"datagram"),
            "one peer cannot grow the hold queue past its bound"
        );
        assert_eq!(early.take(&peer).len(), EARLY_DATAGRAMS_PER_PEER);
        assert!(early.take(&peer).is_empty());
    }

    /// A host read that waits like a netlink dump behind a routing lock that
    /// another network namespace holds.
    fn slow_host_read(relays: Vec<SocketAddr>) -> super::HostRead {
        std::thread::sleep(std::time::Duration::from_millis(600));
        super::HostRead {
            interfaces: vec![(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)), 24)],
            v6_flags: Default::default(),
            routes: relays.into_iter().map(|relay| (relay, None)).collect(),
            outgoing: Vec::new(),
        }
    }

    // One runtime thread carries both the refresh and the packets here, as the
    // data plane thread does; a read on that thread would stop the packets for
    // as long as the kernel makes it wait.
    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_host_read_does_not_hold_up_the_runtime() {
        let identity = Arc::new(Identity::from_seed(&[1; 32]).expect("identity"));
        let server = Identity::from_seed(&[2; 32]).expect("server identity");
        let trust = ServerKeyTrust::new(NodeId::from_bytes(server.node_key()), None);
        let layer = PathLayer::bind(identity, trust, Config::default()).expect("path layer");
        assert!(layer.host_reader.set(slow_host_read).is_ok());
        let refresh = tokio::spawn({
            let layer = layer.clone();
            async move { layer.candidates().await }
        });
        let mut longest = std::time::Duration::ZERO;
        let mut last = std::time::Instant::now();
        while !refresh.is_finished() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            longest = longest.max(last.elapsed());
            last = std::time::Instant::now();
        }
        let candidates = refresh.await.expect("refresh");
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.addr.ip() == IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
            "the slow read still lands: {candidates:?}"
        );
        assert!(
            longest < std::time::Duration::from_millis(300),
            "the runtime stood still for {longest:?} while the host was read"
        );
    }

    /// A layer in a power mode with a relay client and a NAT measurement
    /// running, whose host reads are slow.
    fn measuring_layer_with_slow_reads() -> Arc<PathLayer> {
        let layer = layer_with_candidates();
        let _ = layer.runtime.set(tokio::runtime::Handle::current());
        assert!(layer.host_reader.set(slow_host_read).is_ok());
        layer.update_netmap(netmap_with_one_relay());
        layer.set_power_mode(super::PowerMode::Foreground);
        assert!(layer.relay_handle(&RelayId::parse("r1").unwrap()).is_some());
        assert!(layer.power_status().measuring);
        layer
    }

    /// Runs a network check the host reported, and `interrupt` while its
    /// host read is under way.
    async fn interrupt_a_network_check(layer: &Arc<PathLayer>, interrupt: impl FnOnce(&PathLayer)) {
        let check = tokio::spawn({
            let layer = layer.clone();
            async move { layer.check_network(true, false).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(!check.is_finished(), "the host read is still under way");
        interrupt(layer);
        check.await.expect("network check");
    }

    #[tokio::test]
    async fn silent_mode_during_a_host_read_keeps_the_relays_and_the_measurement_stopped() {
        let layer = measuring_layer_with_slow_reads();
        interrupt_a_network_check(&layer, |layer| {
            layer.set_power_mode(super::PowerMode::Silent)
        })
        .await;
        assert!(
            layer.relay_handle(&RelayId::parse("r1").unwrap()).is_none(),
            "a read that finished in silent mode started a relay client"
        );
        assert!(
            !layer.power_status().measuring,
            "a read that finished in silent mode started a NAT measurement"
        );
    }

    #[tokio::test]
    async fn the_quiet_period_before_a_pause_does_not_start_a_measurement_after_a_host_read() {
        let layer = measuring_layer_with_slow_reads();
        let relay = RelayId::parse("r1").unwrap();
        let before = layer.relay_handle(&relay).expect("relay client");
        interrupt_a_network_check(&layer, PathLayer::quiesce_for_pause).await;
        assert!(
            !layer.power_status().measuring,
            "a read that finished while pausing started a NAT measurement"
        );
        let after = layer.relay_handle(&relay).expect("relay client");
        assert!(
            before.actions.same_channel(&after.actions),
            "a read that finished while pausing restarted the relay clients"
        );
    }

    #[tokio::test]
    async fn a_closed_layer_frees_its_udp_socket() {
        let layer = layer_with_candidates();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        layer.clone().start(shutdown);
        layer.update_netmap(netmap_with_one_relay());
        let connection = layer.socket().hold([7; 32]);
        let udp = Arc::downgrade(&layer.udp);

        stop.send_replace(true);
        layer.close();
        // A connection may outlive the node that made it.
        drop(layer);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while udp.strong_count() > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the UDP socket is still open");
        drop(connection);
    }

    #[tokio::test]
    async fn a_host_read_that_finishes_after_close_starts_nothing() {
        let layer = measuring_layer_with_slow_reads();
        interrupt_a_network_check(&layer, PathLayer::close).await;
        assert!(
            layer.relay_handle(&RelayId::parse("r1").unwrap()).is_none(),
            "a read that finished after close started a relay client"
        );
        assert!(
            !layer.power_status().measuring,
            "a read that finished after close started a NAT measurement"
        );
        // A map that arrives late must not start one either.
        layer.update_netmap(netmap_with_one_relay());
        assert!(layer.relay_handle(&RelayId::parse("r1").unwrap()).is_none());
    }

    #[tokio::test]
    async fn the_callmes_announcing_a_change_are_scheduled_from_after_the_host_read() {
        let layer = layer_with_candidates();
        assert!(layer.host_reader.set(slow_host_read).is_ok());
        let (netmap, keys) = many_peers(1);
        layer.update_netmap(netmap);
        let _connection = layer.socket().hold(*keys[0].as_bytes());
        let start = std::time::Instant::now();
        layer.announce_network_change().await;
        // The read took 600 ms, so the next CALLME is not due yet 300 ms
        // before the fast interval has passed since it ended.
        let at = start + direct::CALLME_FAST_INTERVAL + std::time::Duration::from_millis(300);
        let callmes = layer
            .direct
            .lock()
            .expect("direct path")
            .tick(at)
            .into_iter()
            .filter(|out| matches!(out, direct::Outbound::Relay { .. }))
            .count();
        assert_eq!(
            callmes, 0,
            "the CALLME schedule counted from before the host read"
        );
        // Once the interval since the end of the read has passed, the
        // CALLME must really go out; otherwise the check above would also
        // pass when nothing was scheduled at all.
        let due = start + std::time::Duration::from_millis(600) + direct::CALLME_FAST_INTERVAL;
        let callmes = layer
            .direct
            .lock()
            .expect("direct path")
            .tick(due + std::time::Duration::from_secs(1))
            .into_iter()
            .filter(|out| matches!(out, direct::Outbound::Relay { .. }))
            .count();
        assert!(
            callmes >= 1,
            "no CALLME was sent once the interval after the host read had passed"
        );
    }

    #[tokio::test]
    async fn a_datagram_for_a_peer_without_a_home_relay_is_held_until_the_map_names_one() {
        let identity = Arc::new(Identity::from_seed(&[1; 32]).expect("identity"));
        let server = Identity::from_seed(&[2; 32]).expect("server identity");
        let trust = ServerKeyTrust::new(NodeId::from_bytes(server.node_key()), None);
        let layer = PathLayer::bind(identity, trust, Config::default()).expect("path layer");
        let peer = NodeId::from_bytes([3; 32]);

        layer.update_netmap(netmap_with_peer(None));
        Sender::send(&*layer, *peer.as_bytes(), b"the first QUIC packet");
        assert_eq!(
            layer
                .early
                .lock()
                .expect("early datagrams")
                .per_peer
                .get(peer.as_bytes())
                .map(VecDeque::len),
            Some(1),
            "a peer that has not chosen a relay yet gets its datagram held"
        );

        layer.update_netmap(netmap_with_peer(Some(
            RelayId::parse("r1").expect("relay id"),
        )));
        assert!(
            !layer
                .early
                .lock()
                .expect("early datagrams")
                .per_peer
                .contains_key(peer.as_bytes()),
            "the map that names the relay flushes what was held"
        );
    }

    fn many_peers(count: usize) -> (Netmap, Vec<NodeId>) {
        let mut netmap = netmap_with_one_relay();
        let mut keys = Vec::new();
        for index in 0..count {
            let mut key = [7u8; 32];
            key[0] = index as u8;
            key[1] = (index >> 8) as u8;
            let key = NodeId::from_bytes(key);
            keys.push(key);
            netmap.peers.push(Peer {
                ip6: latchet_proto::names::node_ip6(&netmap.network.id, &key),
                key,
                name: NodeName::parse(&format!("peer{index}")).expect("name"),
                tags: Vec::new(),
                online: true,
                paused: false,
                endpoints: vec![Endpoint {
                    addr: peer_addr(index),
                    kind: EndpointKind::Host,
                }],
                home_relay: Some(RelayId::parse("r1").expect("relay id")),
                services: Vec::new(),
                allow_in: AllowList::default(),
                allow_out: AllowList::default(),
                lock: None,
                offers: Default::default(),
                shared: false,
            });
        }
        (netmap, keys)
    }

    fn peer_addr(index: usize) -> EndpointAddr {
        EndpointAddr::new(
            Ipv4Addr::new(198, 51, 100 + (index / 250) as u8, (index % 250) as u8 + 1),
            5000,
        )
    }

    fn layer_with_candidates() -> Arc<PathLayer> {
        let identity = Arc::new(Identity::from_seed(&[1; 32]).expect("identity"));
        let server = Identity::from_seed(&[2; 32]).expect("server identity");
        let trust = ServerKeyTrust::new(NodeId::from_bytes(server.node_key()), None);
        let layer = PathLayer::bind(identity, trust, Config::default()).expect("path layer");
        layer
            .direct
            .lock()
            .expect("direct path")
            .set_local_candidates(
                std::time::Instant::now(),
                vec![Endpoint {
                    addr: EndpointAddr::new(Ipv4Addr::new(192, 0, 2, 10), 4000),
                    kind: EndpointKind::Host,
                }],
            );
        layer
    }

    /// The PINGs one tick sends, by destination.
    fn probed_in_one_tick(layer: &PathLayer, at: std::time::Instant) -> Vec<EndpointAddr> {
        layer
            .direct
            .lock()
            .expect("direct path")
            .tick(at)
            .into_iter()
            .filter_map(|out| match out {
                direct::Outbound::Direct { to, .. } => Some(to),
                direct::Outbound::Relay { .. } => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_map_of_two_hundred_peers_probes_only_the_one_with_a_connection() {
        let layer = layer_with_candidates();
        let (netmap, keys) = many_peers(200);
        layer.update_netmap(netmap);
        assert_eq!(
            layer.direct_stats().pings_sent,
            0,
            "a map alone must not start probing"
        );

        let _connection = layer.socket().hold(*keys[42].as_bytes());
        assert!(
            layer.direct_stats().pings_sent > 0,
            "a connection starts probing"
        );

        let probed = probed_in_one_tick(&layer, std::time::Instant::now() + direct::PROBE_INTERVAL);
        assert!(!probed.is_empty(), "the connected peer is probed again");
        assert!(
            probed.iter().all(|to| *to == peer_addr(42)),
            "only the connected peer may be probed, got {probed:?}"
        );
    }

    #[tokio::test]
    async fn probing_stops_when_the_last_connection_to_a_peer_closes() {
        let layer = layer_with_candidates();
        let (netmap, keys) = many_peers(2);
        layer.update_netmap(netmap);
        let peer = *keys[0].as_bytes();

        let dial = layer.socket().hold(peer);
        let accepted = layer.socket().hold(peer);
        // After the first probes, so the next round is due one interval on.
        let start = std::time::Instant::now();
        drop(dial);
        assert!(
            !probed_in_one_tick(&layer, start + direct::PROBE_INTERVAL).is_empty(),
            "one connection still open keeps the peer probed"
        );
        drop(accepted);
        for step in 2..=4 {
            assert!(
                probed_in_one_tick(&layer, start + direct::PROBE_INTERVAL * step).is_empty(),
                "no probes once the last connection closed"
            );
        }
        // A map update must not bring probing back.
        let (netmap, _) = many_peers(2);
        layer.update_netmap(netmap);
        assert!(probed_in_one_tick(&layer, start + direct::PROBE_INTERVAL * 5).is_empty());
    }

    #[tokio::test]
    async fn a_connection_opened_before_the_map_names_its_peer_is_probed_once_it_does() {
        let layer = layer_with_candidates();
        let (netmap, keys) = many_peers(3);
        let _connection = layer.socket().hold(*keys[2].as_bytes());
        assert_eq!(layer.direct_stats().pings_sent, 0);

        layer.update_netmap(netmap);
        assert!(
            layer.direct_stats().pings_sent > 0,
            "the map that names a connected peer starts probing it"
        );
        let probed = probed_in_one_tick(&layer, std::time::Instant::now() + direct::PROBE_INTERVAL);
        assert!(
            probed.iter().all(|to| *to == peer_addr(2)),
            "got {probed:?}"
        );
    }

    #[test]
    fn a_mapped_source_is_matched_to_an_ipv4_relay() {
        let netmap = netmap_with_one_relay();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:7301".parse().expect("mapped");
        assert_eq!(
            relay_for_source(&netmap, mapped)
                .as_ref()
                .map(|id| id.as_str()),
            Some("r1"),
            "a dual-stack socket reports the IPv4 relay as an IPv4-mapped address"
        );
        let plain: SocketAddr = "127.0.0.1:7301".parse().expect("v4");
        assert_eq!(
            relay_for_source(&netmap, plain)
                .as_ref()
                .map(|id| id.as_str()),
            Some("r1")
        );
    }

    #[test]
    fn a_network_change_is_a_route_or_outgoing_change_not_an_unrouted_address() {
        let relay: SocketAddr = "203.0.113.250:7301".parse().expect("relay");
        let other: SocketAddr = "203.0.113.251:7301".parse().expect("relay");
        let lan: IpAddr = "192.0.2.10".parse().expect("ip");
        let cell: IpAddr = "198.51.100.7".parse().expect("ip");
        let lan_v6: IpAddr = "2001:db8::10".parse().expect("ip");
        let snapshot = |hosts: &[&str],
                        routes: Vec<(SocketAddr, Option<IpAddr>)>,
                        outgoing: Vec<IpAddr>| NetworkSnapshot {
            hosts: hosts
                .iter()
                .map(|text| EndpointAddr::parse(text).expect("host"))
                .collect(),
            routes,
            outgoing,
            tunnelled: [false; 2],
        };
        let before = snapshot(&["192.0.2.10:4000"], vec![(relay, Some(lan))], vec![lan]);
        assert!(!before.differs(&before.clone()));

        // Creating or removing a container network adds/removes a host address
        // without changing relay or default routes; that is not a network change.
        let with_bridge = snapshot(
            &["172.18.0.1:4000", "192.0.2.10:4000"],
            vec![(relay, Some(lan))],
            vec![lan],
        );
        assert!(!before.differs(&with_bridge));
        assert!(!with_bridge.differs(&before));

        // Same when relays are TCP-only (no UDP routes) but a default route exists.
        let tcp_only = snapshot(&["192.0.2.10:4000"], Vec::new(), vec![lan]);
        let tcp_only_with_bridge = snapshot(
            &["172.18.0.1:4000", "192.0.2.10:4000"],
            Vec::new(),
            vec![lan],
        );
        assert!(!tcp_only.differs(&tcp_only_with_bridge));
        assert!(!tcp_only_with_bridge.differs(&tcp_only));

        // Same on an air-gapped LAN with a UDP relay and no default route.
        let airgapped = snapshot(&["192.0.2.10:4000"], vec![(relay, Some(lan))], Vec::new());
        let airgapped_with_bridge = snapshot(
            &["172.18.0.1:4000", "192.0.2.10:4000"],
            vec![(relay, Some(lan))],
            Vec::new(),
        );
        assert!(!airgapped.differs(&airgapped_with_bridge));
        assert!(!airgapped_with_bridge.differs(&airgapped));

        // Default outgoing route changes (switching interface, losing default
        // route, or gaining IPv6) count as a network change.
        assert!(before.differs(&snapshot(
            &["192.0.2.10:4000"],
            vec![(relay, Some(lan))],
            vec![cell]
        )));
        assert!(before.differs(&snapshot(
            &["192.0.2.10:4000"],
            vec![(relay, Some(lan))],
            Vec::new()
        )));
        assert!(before.differs(&snapshot(
            &["192.0.2.10:4000", "[2001:db8::10]:4000"],
            vec![(relay, Some(lan))],
            vec![lan, lan_v6]
        )));

        // Same addresses, but the relay is now reached from another one, or
        // not at all (the link went down and took its routes along).
        assert!(before.differs(&snapshot(
            &["192.0.2.10:4000"],
            vec![(relay, Some(cell))],
            vec![lan]
        )));
        assert!(before.differs(&snapshot(
            &["192.0.2.10:4000"],
            vec![(relay, None)],
            vec![lan]
        )));

        // Without any default route or routed common relay, adding a bridge
        // still does not trigger a change, while losing an existing address or
        // coming online from no addresses does.
        let unrouted = snapshot(&["192.0.2.10:4000"], Vec::new(), Vec::new());
        assert!(!unrouted.differs(&snapshot(
            &["172.18.0.1:4000", "192.0.2.10:4000"],
            Vec::new(),
            Vec::new()
        )));
        assert!(unrouted.differs(&snapshot(&["198.51.100.7:4000"], Vec::new(), Vec::new())));
        let offline = snapshot(&[], Vec::new(), Vec::new());
        assert!(offline.differs(&unrouted));

        // A relay that only one map has is not a change of the network.
        assert!(!before.differs(&snapshot(
            &["192.0.2.10:4000"],
            vec![(relay, Some(lan)), (other, Some(cell))],
            vec![lan]
        )));
        assert!(!before.differs(&snapshot(&["192.0.2.10:4000"], Vec::new(), vec![lan])));

        // Without socket marks the default route goes into our TUN adapter
        // while an exit node is in use. Turning it on or off changes nothing
        // below; a relay reached from another address still does.
        let tunnelled = |relay_source: IpAddr| NetworkSnapshot {
            tunnelled: [true, false],
            ..snapshot(
                &["192.0.2.10:4000"],
                vec![(relay, Some(relay_source))],
                Vec::new(),
            )
        };
        assert!(!before.differs(&tunnelled(lan)));
        assert!(!tunnelled(lan).differs(&before));
        assert!(tunnelled(lan).differs(&tunnelled(cell)));
        assert!(before.differs(&tunnelled(cell)));
    }

    #[tokio::test]
    async fn container_network_churn_does_not_restart_relays() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static STEP: AtomicUsize = AtomicUsize::new(0);
        fn scripted_host_read(relays: Vec<SocketAddr>) -> super::HostRead {
            let lan = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
            let bridge = IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1));
            let cell = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
            match STEP.fetch_add(1, Ordering::SeqCst) {
                0 => super::HostRead {
                    interfaces: vec![(lan, 24)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(lan))).collect(),
                    outgoing: vec![lan],
                },
                1 => super::HostRead {
                    interfaces: vec![(lan, 24), (bridge, 16)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(lan))).collect(),
                    outgoing: vec![lan],
                },
                2 => super::HostRead {
                    interfaces: vec![(lan, 24)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(lan))).collect(),
                    outgoing: vec![lan],
                },
                _ => super::HostRead {
                    interfaces: vec![(cell, 24)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(cell))).collect(),
                    outgoing: vec![cell],
                },
            }
        }

        STEP.store(0, Ordering::SeqCst);
        let layer = layer_with_candidates();
        let _ = layer.runtime.set(tokio::runtime::Handle::current());
        assert!(layer.host_reader.set(scripted_host_read).is_ok());
        layer.update_netmap(netmap_with_one_relay());
        let r1 = RelayId::parse("r1").unwrap();
        let initial_relay = layer.relay_handle(&r1).expect("relay started");

        // Initial host read establishes the baseline snapshot.
        layer.check_network(false, false).await;
        let after_baseline = layer.relay_handle(&r1).expect("relay after baseline");
        assert!(Arc::ptr_eq(&initial_relay.inbound, &after_baseline.inbound));

        // Container bridge appears: relay stays up, bridge address is still published.
        layer.check_network(false, false).await;
        let after_create = layer.relay_handle(&r1).expect("relay after create");
        assert!(
            Arc::ptr_eq(&initial_relay.inbound, &after_create.inbound),
            "creating a container network must not restart relay sessions"
        );
        assert!(layer.changed_at.lock().expect("changed_at").is_none());
        let candidates = layer.candidates.read().expect("candidates").clone();
        assert!(
            candidates
                .iter()
                .any(|c| c.addr.ip() == IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1))),
            "container bridge address remains publishable without name filtering"
        );

        // Container bridge disappears: relay still stays up.
        layer.check_network(false, false).await;
        let after_remove = layer.relay_handle(&r1).expect("relay after remove");
        assert!(
            Arc::ptr_eq(&initial_relay.inbound, &after_remove.inbound),
            "removing a container network must not restart relay sessions"
        );
        assert!(layer.changed_at.lock().expect("changed_at").is_none());

        // Real network change (outgoing + relay route switches to cell): relay restarts.
        layer.check_network(false, false).await;
        let after_roam = layer.relay_handle(&r1).expect("relay after roam");
        assert!(
            !Arc::ptr_eq(&initial_relay.inbound, &after_roam.inbound),
            "a real route change must restart relay sessions"
        );
        assert!(layer.changed_at.lock().expect("changed_at").is_some());
    }

    #[tokio::test]
    async fn direct_path_survives_container_bridge_churn() {
        use super::PathKind;
        use latchet_proto::path::{Ping, Pong};
        use ring::signature::Ed25519KeyPair;
        use std::sync::atomic::{AtomicUsize, Ordering};

        static STEP: AtomicUsize = AtomicUsize::new(0);
        fn scripted_host_read(relays: Vec<SocketAddr>) -> super::HostRead {
            let lan = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
            let bridge = IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1));
            let cell = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
            match STEP.fetch_add(1, Ordering::SeqCst) {
                0 => super::HostRead {
                    interfaces: vec![(lan, 24)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(lan))).collect(),
                    outgoing: vec![lan],
                },
                1 => super::HostRead {
                    interfaces: vec![(lan, 24), (bridge, 16)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(lan))).collect(),
                    outgoing: vec![lan],
                },
                2 => super::HostRead {
                    interfaces: vec![(lan, 24)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(lan))).collect(),
                    outgoing: vec![lan],
                },
                _ => super::HostRead {
                    interfaces: vec![(cell, 24)],
                    v6_flags: Default::default(),
                    routes: relays.into_iter().map(|r| (r, Some(cell))).collect(),
                    outgoing: vec![cell],
                },
            }
        }
        fn scripted_route_source(_dest: SocketAddr) -> Option<IpAddr> {
            let lan = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
            let cell = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
            if STEP.load(Ordering::SeqCst) <= 3 {
                Some(lan)
            } else {
                Some(cell)
            }
        }

        STEP.store(0, Ordering::SeqCst);
        let layer = layer_with_candidates();
        let _ = layer.runtime.set(tokio::runtime::Handle::current());
        assert!(layer.host_reader.set(scripted_host_read).is_ok());
        assert!(layer
            .route_source_override
            .set(scripted_route_source)
            .is_ok());

        let r1 = RelayId::parse("r1").unwrap();
        let peer_identity = Identity::from_seed(&[3; 32]).expect("peer identity");
        let peer_key = NodeId::from_bytes(peer_identity.node_key());
        let peer_addr = EndpointAddr::new(Ipv4Addr::new(192, 0, 2, 20), 4000);
        let mut netmap = netmap_with_one_relay();
        netmap.peers.push(Peer {
            ip6: latchet_proto::names::node_ip6(&netmap.network.id, &peer_key),
            key: peer_key,
            name: NodeName::parse("api").expect("name"),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: vec![Endpoint {
                addr: peer_addr,
                kind: EndpointKind::Host,
            }],
            home_relay: Some(r1.clone()),
            services: Vec::new(),
            allow_in: AllowList::default(),
            allow_out: AllowList::default(),
            lock: None,
            offers: Default::default(),
            shared: false,
        });
        layer.update_netmap(netmap);
        let initial_relay = layer.relay_handle(&r1).expect("relay started");

        // Baseline host read establishes the initial local candidates and snapshot.
        layer.check_network(false, false).await;

        // Establish a verified, selected direct path to the peer.
        let now = std::time::Instant::now();
        let local_key = layer.direct.lock().expect("direct path").node_key();
        let outbound = layer
            .direct
            .lock()
            .expect("direct path")
            .on_peer_active(now, peer_key);
        let ping = outbound
            .iter()
            .find_map(|msg| match msg {
                direct::Outbound::Direct { to, datagram } if *to == peer_addr => {
                    Ping::decode(datagram).ok()
                }
                _ => None,
            })
            .expect("direct ping to peer");
        let mut pong = Pong::new(
            ping.tx_id,
            peer_key,
            local_key,
            EndpointAddr::new(Ipv4Addr::new(192, 0, 2, 10), 4000),
        );
        let peer_signer = Ed25519KeyPair::from_seed_unchecked(&[3; 32]).expect("peer signer");
        let sig = peer_signer.sign(&pong.signing_bytes());
        pong.sig.copy_from_slice(sig.as_ref());
        layer
            .direct
            .lock()
            .expect("direct path")
            .on_path_datagram(now, peer_addr, &pong.encode());
        assert_eq!(
            layer.direct.lock().expect("direct path").path_to(peer_key),
            Some(PathKind::Direct)
        );
        assert_eq!(
            layer.direct.lock().expect("direct path").selected_paths(),
            vec![peer_addr]
        );

        // Container bridge added: direct path and relay session both survive.
        layer.check_network(false, false).await;
        assert!(
            Arc::ptr_eq(
                &initial_relay.inbound,
                &layer.relay_handle(&r1).expect("relay").inbound
            ),
            "adding a bridge must not restart relay sessions"
        );
        assert_eq!(
            layer.direct.lock().expect("direct path").path_to(peer_key),
            Some(PathKind::Direct),
            "selected direct path must survive adding an unrouted bridge"
        );
        assert_eq!(
            layer.direct.lock().expect("direct path").selected_paths(),
            vec![peer_addr]
        );
        assert!(layer.changed_at.lock().expect("changed_at").is_none());

        // Container bridge removed: direct path and relay session still survive.
        layer.check_network(false, false).await;
        assert!(
            Arc::ptr_eq(
                &initial_relay.inbound,
                &layer.relay_handle(&r1).expect("relay").inbound
            ),
            "removing a bridge must not restart relay sessions"
        );
        assert_eq!(
            layer.direct.lock().expect("direct path").path_to(peer_key),
            Some(PathKind::Direct),
            "selected direct path must survive removing an unrouted bridge"
        );
        assert_eq!(
            layer.direct.lock().expect("direct path").selected_paths(),
            vec![peer_addr]
        );
        assert!(layer.changed_at.lock().expect("changed_at").is_none());

        // Real route change to cell: relay restarts and old direct path is cleared.
        layer.check_network(false, false).await;
        assert!(
            !Arc::ptr_eq(
                &initial_relay.inbound,
                &layer.relay_handle(&r1).expect("relay").inbound
            ),
            "a real route change must restart relay sessions"
        );
        assert_ne!(
            layer.direct.lock().expect("direct path").path_to(peer_key),
            Some(PathKind::Direct),
            "direct path routed from a new address must be cleared"
        );
        assert!(layer.changed_at.lock().expect("changed_at").is_some());
    }

    #[test]
    fn the_route_source_of_a_loopback_destination_is_loopback() {
        let destination: SocketAddr = "127.0.0.1:9".parse().expect("loopback");
        assert_eq!(
            crate::egress::transport_source(destination),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[test]
    fn a_full_socket_drops_a_segmented_burst_instead_of_retrying_each_packet() {
        use super::{segmented_outcome, Segmented};
        use latchet_sys::UdpError;
        use std::io;
        assert_eq!(segmented_outcome(&Ok(12_000)), Segmented::Sent);
        assert_eq!(
            segmented_outcome(&Err(UdpError::Unsupported)),
            Segmented::OnePerPacket
        );
        assert_eq!(
            segmented_outcome(&Err(UdpError::from(io::Error::from(
                io::ErrorKind::WouldBlock
            )))),
            Segmented::Drop
        );
        assert_eq!(
            segmented_outcome(&Err(UdpError::from(io::Error::from(
                io::ErrorKind::PermissionDenied
            )))),
            Segmented::Failed
        );
    }

    #[test]
    fn direct_sends_are_counted_by_what_the_kernel_did() {
        use super::SendCounters;
        use std::io;
        let counters = SendCounters::default();
        counters.direct(&Ok(1200), 1);
        counters.direct(&Ok(12_000), 10);
        counters.direct(&Err(io::Error::from(io::ErrorKind::WouldBlock)), 1);
        counters.direct(&Err(io::Error::from(io::ErrorKind::PermissionDenied)), 1);
        let stats = counters.snapshot();
        assert_eq!(stats.direct_sent, 11);
        assert_eq!(stats.direct_would_block, 1);
        assert_eq!(stats.direct_failed, 1);
        assert_eq!(stats.relay_queue_full, 0);
    }

    #[test]
    fn power_mode_keepalive_caps_at_half_the_relay_idle_and_120_seconds() {
        use super::{nat_lifetime::Measurement, relay_keepalive_secs_for};
        use std::time::Duration;
        let secs = Duration::from_secs;
        // Unmeasured NAT lifetime keeps the 25 s default.
        assert_eq!(relay_keepalive_secs_for(None), 25);
        // A 240 s relay allows the full 120 s keepalive when NAT permits.
        assert_eq!(
            relay_keepalive_secs_for(Some(Measurement {
                lifetime: Some(secs(240)),
                session_idle: Some(secs(240)),
            })),
            120
        );
        // Standard 60 s relay caps keepalive at 30 s.
        assert_eq!(
            relay_keepalive_secs_for(Some(Measurement {
                lifetime: Some(secs(240)),
                session_idle: Some(secs(60)),
            })),
            30
        );
        // A longer relay idle never raises the keepalive above 120 s.
        assert_eq!(
            relay_keepalive_secs_for(Some(Measurement {
                lifetime: Some(secs(300)),
                session_idle: Some(secs(300)),
            })),
            120
        );
    }

    #[test]
    fn early_datagrams_shrink_map_capacity_after_drain() {
        let mut early = EarlyDatagrams::default();
        for i in 0u8..32 {
            let mut key = [0u8; 32];
            key[0] = i;
            assert!(early.push(key, b"packet"));
        }
        assert!(early.per_peer.capacity() >= 32);
        for i in 0u8..32 {
            let mut key = [0u8; 32];
            key[0] = i;
            assert_eq!(early.take(&key).len(), 1);
        }
        assert!(early.per_peer.is_empty());
        assert_eq!(early.per_peer.capacity(), 0);
    }

    #[tokio::test]
    async fn idle_buffer_allocates_lazily_and_releases_after_idle() {
        let idle = std::time::Duration::from_millis(20);
        let mut buf = super::IdleBuffer::new(4096, idle);
        assert!(!buf.is_allocated());
        let sleep = tokio::time::sleep(idle);
        tokio::pin!(sleep);
        assert_eq!(buf.get_or_alloc(sleep.as_mut()).len(), 4096);
        assert!(buf.is_allocated());
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        buf.maybe_release(sleep.as_mut());
        assert!(!buf.is_allocated());
    }

    #[tokio::test]
    async fn a_relay_that_returns_with_a_new_key_gets_a_new_client() {
        let layer = layer_with_candidates();
        let id = RelayId::parse("r1").unwrap();
        let mut netmap = netmap_with_one_relay();
        layer.update_netmap(netmap.clone());
        let first = layer.relay_handle(&id).expect("relay client");

        netmap.relays[0].region = "renamed".to_owned();
        layer.update_netmap(netmap.clone());
        let same = layer.relay_handle(&id).expect("relay client");
        assert!(
            first.actions.same_channel(&same.actions),
            "a map that leaves the key and the addresses alone keeps the session"
        );

        netmap.relays[0].key = NodeId::from_bytes([0x5a; 32]);
        layer.update_netmap(netmap.clone());
        let second = layer.relay_handle(&id).expect("relay client");
        assert!(!first.actions.same_channel(&second.actions));
        assert_eq!(
            second.wire_id,
            latchet_proto::relay::relay_wire_id(netmap.relays[0].key)
        );

        netmap.relays[0].udp = vec![EndpointAddr::parse("198.51.100.77:7301").unwrap()];
        layer.update_netmap(netmap);
        let third = layer.relay_handle(&id).expect("relay client");
        assert!(!second.actions.same_channel(&third.actions));
    }

    /// A relay of another network serves its peers and nothing else, and a peer
    /// of another network never takes part in peer relays.
    #[tokio::test]
    async fn relays_and_peers_of_another_network_are_kept_apart() {
        let layer = layer_with_candidates();
        let (mut netmap, keys) = many_peers(2);
        let mut foreign_relay = netmap.relays[0].clone();
        foreign_relay.id = RelayId::parse("r2").unwrap();
        foreign_relay.key = NodeId::from_bytes([0x5a; 32]);
        foreign_relay.shared = true;
        netmap.relays.push(foreign_relay);
        let foreign = RelayId::parse("r2").unwrap();
        netmap.peers[0].home_relay = Some(foreign.clone());
        netmap.peers[1].home_relay = Some(foreign.clone());
        netmap.peers[1].shared = true;
        assert_eq!(super::home_relay_of(&netmap, &netmap.peers[0]), None);
        assert_eq!(
            super::home_relay_of(&netmap, &netmap.peers[1]),
            Some(&foreign)
        );

        layer.update_netmap(netmap.clone());
        assert!(!layer.is_foreign(keys[0]) && layer.is_foreign(keys[1]));
        let first = layer.relay_handle(&foreign).expect("relay client");

        // The same relay, once it is the network's own, gets a session that
        // may become the home.
        netmap.relays[1].shared = false;
        layer.update_netmap(netmap.clone());
        let second = layer.relay_handle(&foreign).expect("relay client");
        assert!(!first.actions.same_channel(&second.actions));
        assert_eq!(
            super::home_relay_of(&netmap, &netmap.peers[0]),
            Some(&foreign)
        );
    }

    #[tokio::test]
    async fn silent_power_mode_clears_relays_and_suppresses_sends() {
        let layer = layer_with_candidates();
        let (netmap, keys) = many_peers(2);
        layer.update_netmap(netmap);
        assert!(layer.relay_handle(&RelayId::parse("r1").unwrap()).is_some());

        layer.set_power_mode(super::PowerMode::Silent);
        assert!(layer.is_paused());
        assert!(layer.relay_handle(&RelayId::parse("r1").unwrap()).is_none());
        assert_eq!(layer.power_status().relay_keepalive_secs, 0);

        let stats_before = layer.send_stats();
        let early_before = layer.early.lock().expect("early").count;
        Sender::send(&*layer, *keys[0].as_bytes(), b"silent packet");
        assert_eq!(layer.send_stats(), stats_before);
        assert_eq!(layer.early.lock().expect("early").count, early_before);

        layer.set_power_mode(super::PowerMode::Foreground);
        assert!(!layer.is_paused());
    }

    #[test]
    fn candidate_collection_filters_deprecated_ranks_temporary_and_preserves_families() {
        use std::net::Ipv6Addr;

        let mut host_ips: Vec<IpAddr> = Vec::new();
        let mut flags = crate::sys::Ipv6AddressFlags::default();
        // 24 deprecated/tentative global IPv6 addresses like stale prefix delegations.
        for idx in 1u16..=24 {
            let ip: Ipv6Addr = format!("240e:1:2:{idx:x}::100").parse().unwrap();
            host_ips.push(IpAddr::V6(ip));
            flags.unusable.insert(ip);
        }
        // 8 active temporary global IPv6 addresses.
        for idx in 1u16..=8 {
            let temp_v6: Ipv6Addr = format!("240e:3:4:{idx:x}::200").parse().unwrap();
            host_ips.push(IpAddr::V6(temp_v6));
            flags.temporary.insert(temp_v6);
        }
        // 16 overlay ULA + CGNAT addresses.
        for idx in 1u16..=14 {
            let ula: Ipv6Addr = format!("fd7a:115c:a1e0::{idx:x}").parse().unwrap();
            host_ips.push(IpAddr::V6(ula));
        }
        host_ips.push(IpAddr::V4("100.64.0.5".parse().unwrap()));
        // Real working global IPv6, public IPv4, LAN IPv4, and reflexive IPv4.
        let preferred_v6: IpAddr = "240e:9::1".parse().unwrap();
        let public_v4: IpAddr = "203.0.113.10".parse().unwrap();
        let lan_v4: IpAddr = "10.20.30.40".parse().unwrap();
        let reflexive_v4 = EndpointAddr::parse("198.51.100.42:40000").unwrap();
        host_ips.push(preferred_v6);
        host_ips.push(public_v4);
        host_ips.push(lan_v4);

        let hints = direct::AddrHints {
            temporary_v6: flags.temporary,
            outgoing: Vec::new(),
        };
        let (candidates, hosts) =
            super::build_local_candidates(host_ips, 40000, [reflexive_v4], &flags.unusable, &hints);

        assert_eq!(candidates.len(), direct::MAX_CANDIDATES);
        // Reflexive address must come first (never evicted by Host addresses).
        assert_eq!(
            candidates[0],
            Endpoint {
                addr: reflexive_v4,
                kind: EndpointKind::Reflexive,
            }
        );
        // No deprecated IPv6 may survive in either published candidates or host snapshot.
        for ip in &flags.unusable {
            assert!(!candidates.iter().any(|c| c.addr.ip() == IpAddr::V6(*ip)));
            assert!(!hosts.iter().any(|h| h.ip() == IpAddr::V6(*ip)));
        }
        // Stable global IPv6 and public IPv4 outrank temporary IPv6 and LAN IPv4,
        // which outrank CGNAT IPv4, which outranks ULA.
        let preferred_v6_ep = EndpointAddr::from_ip(preferred_v6, 40000).unwrap();
        let public_v4_ep = EndpointAddr::from_ip(public_v4, 40000).unwrap();
        let temp1_ep = EndpointAddr::parse("[240e:3:4:1::200]:40000").unwrap();
        let lan_v4_ep = EndpointAddr::from_ip(lan_v4, 40000).unwrap();
        let cgnat_ep = EndpointAddr::parse("100.64.0.5:40000").unwrap();
        let idx_v4 = candidates
            .iter()
            .position(|c| c.addr == public_v4_ep)
            .expect("public IPv4 retained");
        let idx_v6 = candidates
            .iter()
            .position(|c| c.addr == preferred_v6_ep)
            .expect("stable IPv6 retained");
        let idx_temp = candidates
            .iter()
            .position(|c| c.addr == temp1_ep)
            .expect("temporary IPv6 retained ahead of CGNAT/ULA");
        let idx_lan = candidates
            .iter()
            .position(|c| c.addr == lan_v4_ep)
            .expect("LAN IPv4 retained");
        let idx_cgnat = candidates
            .iter()
            .position(|c| c.addr == cgnat_ep)
            .expect("CGNAT IPv4 retained ahead of remaining ULA");
        assert!(idx_v4 < idx_temp && idx_v6 < idx_temp);
        assert!(idx_temp < idx_cgnat && idx_lan < idx_cgnat);
        let ula_kept = candidates
            .iter()
            .filter(
                |c| matches!(c.addr.ip(), IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00),
            )
            .count();
        assert_eq!(ula_kept, 16 - (1 + 2 + 8 + 2));

        // Even on platforms where no OS flags are known, 20 stable IPv6 addresses
        // cannot evict IPv4 addresses and 20 IPv4 addresses cannot evict IPv6.
        let none = HashSet::new();
        let no_hints = direct::AddrHints::default();
        let mut v6_heavy: Vec<IpAddr> = (1u16..=20)
            .map(|i| IpAddr::V6(format!("240e:9::{i:x}").parse().unwrap()))
            .collect();
        v6_heavy.push(lan_v4);
        v6_heavy.push(public_v4);
        let (kept_v6_heavy, _) =
            super::build_local_candidates(v6_heavy, 40000, [], &none, &no_hints);
        assert_eq!(kept_v6_heavy.len(), direct::MAX_CANDIDATES);
        assert!(kept_v6_heavy.iter().any(|c| c.addr == public_v4_ep));
        assert!(kept_v6_heavy.iter().any(|c| c.addr == lan_v4_ep));

        let mut v4_heavy: Vec<IpAddr> = (1u8..=20)
            .map(|i| IpAddr::V4(format!("203.0.113.{i}").parse().unwrap()))
            .collect();
        let ula_v6: IpAddr = "fd7a:115c:a1e0::1".parse().unwrap();
        let ula_v6_ep = EndpointAddr::from_ip(ula_v6, 40000).unwrap();
        v4_heavy.push(preferred_v6);
        v4_heavy.push(ula_v6);
        let (kept_v4_heavy, _) =
            super::build_local_candidates(v4_heavy, 40000, [], &none, &no_hints);
        assert_eq!(kept_v4_heavy.len(), direct::MAX_CANDIDATES);
        assert!(kept_v4_heavy.iter().any(|c| c.addr == preferred_v6_ep));
        assert!(kept_v4_heavy.iter().any(|c| c.addr == ula_v6_ep));
    }

    #[test]
    fn container_networks_do_not_push_out_the_lan_address() {
        let lan: IpAddr = "10.0.0.20".parse().unwrap();
        let mut host_ips: Vec<IpAddr> = (1u8..=20)
            .map(|i| IpAddr::V4(Ipv4Addr::new(172, 17, i, 1)))
            .collect();
        host_ips.push(lan);
        let hints = direct::AddrHints {
            temporary_v6: HashSet::new(),
            outgoing: vec![lan],
        };
        let reflexive = EndpointAddr::parse("198.51.100.42:40000").unwrap();
        let (kept, _) =
            super::build_local_candidates(host_ips, 40000, [reflexive], &HashSet::new(), &hints);
        assert_eq!(kept.len(), direct::MAX_CANDIDATES);
        assert_eq!(kept[0].addr, reflexive);
        assert_eq!(kept[1].addr.ip(), lan);
    }

    fn test_relay_handle(
        entry: latchet_proto::netmap::Relay,
        queue_cap: usize,
        transport: super::relay_client::RelayTransport,
    ) -> (
        super::RelayHandle,
        tokio::sync::mpsc::Receiver<super::relay_client::Action>,
        tokio::sync::watch::Sender<super::relay_client::State>,
    ) {
        let wire_id = latchet_proto::relay::relay_wire_id(entry.key);
        let (actions, actions_rx) = tokio::sync::mpsc::channel(queue_cap);
        let (state_tx, state) = tokio::sync::watch::channel(super::relay_client::State::Ready {
            observed: None,
            rtt: Some(std::time::Duration::from_millis(10)),
            transport,
        });
        let handle = super::RelayHandle {
            entry: Arc::new(entry),
            wire_id,
            actions,
            state,
            inbound: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            udp_addr: None,
        };
        (handle, actions_rx, state_tx)
    }

    #[tokio::test]
    async fn a_change_of_either_half_of_the_route_is_noticed() {
        use super::relay_client::{RelayTransport, State};
        use super::{
            lock_unpoison,
            RouteChange::{Back, There},
        };
        use std::sync::{atomic::Ordering, Mutex};
        let layer = layer_with_candidates();
        let (r1, r2) = (
            RelayId::parse("r1").expect("id"),
            RelayId::parse("r2").expect("id"),
        );
        let map = |home: &RelayId| {
            let mut netmap = netmap_with_peer(Some(home.clone()));
            let mut second = netmap.relays[0].clone();
            second.id = r2.clone();
            second.key = NodeId::from_bytes([0x22; 32]);
            second.udp = vec![EndpointAddr::new(Ipv4Addr::LOCALHOST, 7302)];
            netmap.relays.push(second);
            netmap
        };
        let netmap = map(&r1);
        let node = netmap.peers[0].key;
        let peer = *node.as_bytes();
        let mut states = Vec::new();
        let relays = netmap.relays.clone();
        layer.update_netmap(netmap);
        for relay in relays {
            let id = relay.id.clone();
            let (handle, actions, state) = test_relay_handle(relay, 32, RelayTransport::Udp);
            layer.relays.lock().expect("relays").insert(id, handle);
            states.push((actions, state));
        }
        layer.connected.lock().expect("connected").insert(peer, 1);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hook = Arc::clone(&seen);
        layer.set_route_hook(Arc::new(move |_, change| {
            hook.lock().expect("seen").push(change);
        }));
        let look = || {
            layer.notice_routes();
            std::mem::take(&mut *seen.lock().expect("seen"))
        };
        let arrive = |by| {
            let now = std::time::Instant::now();
            lock_unpoison(&layer.direct).note_relayed(now, node, by);
        };
        layer.home.send_replace(Some(r1.clone()));
        let _ = lock_unpoison(&layer.direct).on_peer_active(std::time::Instant::now(), node);
        assert!(look().is_empty());
        arrive(super::direct::Arrival::Relay);
        assert!(look().is_empty(), "the first arrival is no change");

        // The peer sends through our home relay, we through the peer's.
        layer.home.send_replace(Some(r2.clone()));
        assert_eq!(look(), [Back]);
        layer.update_netmap(map(&r2));
        assert_eq!(look(), [There]);
        layer.moves.fetch_add(1, Ordering::Relaxed);
        assert_eq!(look(), [There]);

        // A session that is being set up again is no other route.
        let ready = *states[1].1.borrow();
        states[1].1.send_replace(State::Handshaking);
        assert!(look().is_empty());
        states[1].1.send_replace(ready);
        assert!(look().is_empty());

        // An idle connection is told when it is used again.
        layer.set_flow_query(Arc::new(|_| false));
        layer.update_netmap(map(&r1));
        assert!(look().is_empty());
        layer.set_flow_query(Arc::new(|_| true));
        assert_eq!(look(), [There]);
    }

    #[tokio::test]
    async fn send_segmented_relayed_home_multihop_and_no_home_relay() {
        let layer = layer_with_candidates();

        // 1. No home relay: segments are held in EarlyDatagrams up to the per-peer cap.
        let netmap_no_home = netmap_with_peer(None);
        let peer_key = *netmap_no_home.peers[0].key.as_bytes();
        layer.update_netmap(netmap_no_home);

        let early_burst = vec![0x7au8; (EARLY_DATAGRAMS_PER_PEER + 2) * 32];
        Sender::send_segmented(&*layer, peer_key, &early_burst, 32);
        {
            let early = layer.early.lock().expect("early datagrams");
            assert_eq!(early.count, EARLY_DATAGRAMS_PER_PEER);
            assert_eq!(
                early.per_peer.get(&peer_key).map(VecDeque::len),
                Some(EARLY_DATAGRAMS_PER_PEER)
            );
        }

        // 2. Home relay: every chunk in a burst is sent via RelayMessage::Send.
        let home_id = RelayId::parse("r1").unwrap();
        let entry_id = RelayId::parse("r2").unwrap();
        let mut netmap = netmap_with_peer(Some(home_id.clone()));
        let mut entry_relay = netmap.relays[0].clone();
        entry_relay.id = entry_id.clone();
        entry_relay.key = NodeId::from_bytes([0x22; 32]);
        entry_relay.udp = vec![EndpointAddr::new(Ipv4Addr::LOCALHOST, 7302)];
        netmap.relays.push(entry_relay.clone());
        let home_relay = netmap.relays[0].clone();
        let exit_wire = latchet_proto::relay::relay_wire_id(home_relay.key);
        layer.update_netmap(netmap);

        let (home_handle, mut home_rx, _home_state_tx) =
            test_relay_handle(home_relay, 32, super::relay_client::RelayTransport::Udp);
        let (entry_handle, mut entry_rx, entry_state_tx) =
            test_relay_handle(entry_relay, 32, super::relay_client::RelayTransport::Udp);
        {
            let mut relays = layer.relays.lock().expect("relay table");
            relays.insert(home_id, home_handle);
            relays.insert(entry_id.clone(), entry_handle);
        }

        let seg_size = 32usize;
        let burst: Vec<u8> = (0..(seg_size * 4)).map(|i| i as u8).collect();
        Sender::send_segmented(&*layer, peer_key, &burst, seg_size);
        for chunk in burst.chunks(seg_size) {
            let super::relay_client::Action::Send { message } =
                home_rx.try_recv().expect("home relay frame")
            else {
                panic!("expected Action::Send");
            };
            let latchet_proto::relay::RelayMessage::Send(frame) =
                latchet_proto::relay::RelayMessage::decode(&message).expect("valid SEND frame")
            else {
                panic!("expected RelayMessage::Send");
            };
            assert_eq!(*frame.dst.as_bytes(), peer_key);
            assert_eq!(frame.payload, chunk);
        }
        assert!(home_rx.try_recv().is_err());

        // 3. Multihop: UDP-ready entry relay receives MultihopMessage::Send frames and
        //    accounts for them; when entry relay stops being UDP-ready, falls back to home.
        let counters = Arc::new(super::multihop::MultihopFlowCounters::default());
        layer
            .peers
            .lock()
            .expect("peer table")
            .get_mut(&peer_key)
            .expect("peer")
            .multihop = Some(super::multihop::ActivePeerRoute {
            entry_relay: entry_id,
            exit_wire,
            counters: counters.clone(),
        });

        Sender::send_segmented(&*layer, peer_key, &burst, seg_size);
        for chunk in burst.chunks(seg_size) {
            let super::relay_client::Action::Send { message } =
                entry_rx.try_recv().expect("multihop frame")
            else {
                panic!("expected Action::Send");
            };
            let latchet_proto::relay::MultihopMessage::Send {
                destination,
                dst,
                payload,
            } = latchet_proto::relay::MultihopMessage::decode(&message)
                .expect("valid MULTIHOP_SEND frame")
            else {
                panic!("expected MultihopMessage::Send");
            };
            assert_eq!(destination, exit_wire);
            assert_eq!(*dst.as_bytes(), peer_key);
            assert_eq!(payload, chunk);
        }
        assert!(home_rx.try_recv().is_err());
        assert_eq!(
            counters
                .tx_packets
                .load(std::sync::atomic::Ordering::Relaxed),
            4
        );
        assert_eq!(layer.multihop_stats().packets_sent, 4);

        entry_state_tx
            .send(super::relay_client::State::Ready {
                observed: None,
                rtt: Some(std::time::Duration::from_millis(10)),
                transport: super::relay_client::RelayTransport::Tcp,
            })
            .unwrap();
        Sender::send_segmented(&*layer, peer_key, &burst, seg_size);
        for chunk in burst.chunks(seg_size) {
            let super::relay_client::Action::Send { message } =
                home_rx.try_recv().expect("fallback home relay frame")
            else {
                panic!("expected Action::Send");
            };
            let latchet_proto::relay::RelayMessage::Send(frame) =
                latchet_proto::relay::RelayMessage::decode(&message).expect("valid SEND frame")
            else {
                panic!("expected RelayMessage::Send");
            };
            assert_eq!(*frame.dst.as_bytes(), peer_key);
            assert_eq!(frame.payload, chunk);
        }
        assert!(entry_rx.try_recv().is_err());
        assert_eq!(layer.multihop_stats().packets_sent, 4);
    }

    #[tokio::test]
    async fn update_netmap_prunes_removed_peers_from_table_socket_and_early_queue() {
        let layer = layer_with_candidates();
        let (mut netmap, keys) = many_peers(6);
        // Leave peers 0 and 4 without a home relay so outbound datagrams stay in `early`.
        netmap.peers[0].home_relay = None;
        netmap.peers[4].home_relay = None;

        layer.update_netmap(netmap.clone());
        Sender::send(&*layer, *keys[0].as_bytes(), b"early-kept");
        Sender::send(&*layer, *keys[4].as_bytes(), b"early-pruned");

        assert_eq!(layer.peers.lock().expect("peer table").len(), 6);
        for key in &keys {
            assert!(
                layer.socket().peer_addr(key.as_bytes()).is_some(),
                "peer should be registered in PeerSocket"
            );
        }
        {
            let early = layer.early.lock().expect("early datagrams");
            assert!(early.per_peer.contains_key(keys[0].as_bytes()));
            assert!(early.per_peer.contains_key(keys[4].as_bytes()));
        }

        // Remove the second half of the peers (indices 3, 4, 5).
        let mut trimmed = netmap.clone();
        trimmed.peers.truncate(3);
        layer.update_netmap(trimmed);

        {
            let peers = layer.peers.lock().expect("peer table");
            assert_eq!(peers.len(), 3);
            for key in &keys[..3] {
                assert!(peers.contains_key(key.as_bytes()));
                assert!(layer.socket().peer_addr(key.as_bytes()).is_some());
            }
            for key in &keys[3..] {
                assert!(!peers.contains_key(key.as_bytes()));
                assert!(layer.socket().peer_addr(key.as_bytes()).is_none());
            }
        }
        {
            let early = layer.early.lock().expect("early datagrams");
            assert!(
                early.per_peer.contains_key(keys[0].as_bytes()),
                "retained peer without home relay keeps its queued early datagram"
            );
            assert!(
                !early.per_peer.contains_key(keys[4].as_bytes()),
                "removed peer has its queued early datagram cleared"
            );
        }

        // An empty netmap prunes every remaining peer, socket slot, and early datagram.
        let mut empty = netmap;
        empty.peers.clear();
        layer.update_netmap(empty);

        assert!(layer.peers.lock().expect("peer table").is_empty());
        for key in &keys {
            assert!(layer.socket().peer_addr(key.as_bytes()).is_none());
        }
        assert!(
            layer
                .early
                .lock()
                .expect("early datagrams")
                .per_peer
                .is_empty(),
            "empty netmap clears all queued early datagrams"
        );
    }

    #[tokio::test]
    async fn update_netmap_deduplicates_duplicate_peer_keys_keeping_last_metadata() {
        let layer = layer_with_candidates();
        let (mut netmap, keys) = many_peers(1);
        let mut second = netmap.peers[0].clone();
        netmap.peers[0].home_relay = None;
        netmap.peers[0].shared = false;
        second.home_relay = Some(RelayId::parse("r1").expect("relay id"));
        second.shared = true;
        netmap.peers.push(second);

        layer.update_netmap(netmap);

        let peers = layer.peers.lock().expect("peer table");
        assert_eq!(peers.len(), 1);
        let path = peers.get(keys[0].as_bytes()).expect("peer entry");
        assert!(path.shared, "last duplicate entry metadata must win");
        assert_eq!(path.home_relay.as_ref().map(RelayId::as_str), Some("r1"));
        assert!(layer.socket().peer_addr(keys[0].as_bytes()).is_some());
    }
}
