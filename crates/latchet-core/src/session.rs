//! Peer sessions: the QUIC stream layer of the node.
//!
//! One QUIC connection per peer carries every application stream between two
//! nodes. This module owns those connections, writes and reads the stream
//! headers and status bytes the protocol defines, and enforces the network map
//! on every stream it accepts or opens.
//!
//! Everything the peer sends is handled with bounded buffers: a stream header is
//! bounded, UDP reassembly is limited per flow and connection, and the number of
//! streams, associations, queued deliveries and stream opens per second has a
//! cap, so one peer cannot make us grow without bound.
//!
//! The layer talks to the network below only through 'PeerTransport', so the
//! code that carries QUIC packets can be replaced without touching stream
//! handling.
//!
//! ## Access checks
//!
//! The node that accepts a stream is the only authority: it checks that the peer
//! is in the applied network map, that the peer's compiled 'allow_in' list covers
//! the requested port, that the port is published locally, and that the stream can
//! be delivered. The dialling side checks its own 'allow_out' list and the peer's
//! published services first, as a fast fail, but never treats its copy of the
//! network map as authoritative.
//!
//! ## Network map changes
//!
//! Applying a map enforces it synchronously: streams that are no longer allowed
//! are reset with the protocol's 'not_allowed' code and the local application
//! sees the matching error, and connections to peers that left the map are
//! closed.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use latchet_proto::control::EventDirection;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::limits::{
    DIAL_STATUS_REUSED_TIMEOUT_SECS, DIAL_STATUS_TIMEOUT_SECS, MAX_UDP_PAYLOAD,
};
use latchet_proto::netmap::{Netmap, NetmapError, PathInfo, PathKind, Peer, Service};
use latchet_proto::policy::Proto;
use latchet_proto::routes::{
    check_host_dial, check_ip_dial, RouteIn, RouteOut, RouteRefusal, ViaTarget,
};
use latchet_proto::session::{
    StreamHeader, StreamStatus, UdpAssocReply, UdpDatagram, UdpFragment,
    CLOSE_DUPLICATE_CONNECTION, CLOSE_NO_ERROR, CLOSE_PEER_UNKNOWN, CLOSE_TOO_MANY_STREAMS,
    MAX_STREAM_HEADER_LEN, MAX_UDP_ASSOCIATIONS, PING_NONCE_LEN, STREAM_ERROR_MALFORMED_HEADER,
    STREAM_ERROR_NOT_ALLOWED, STREAM_RESERVED_L3, STREAM_TCP_CONNECT, STREAM_TCP_CONNECT_VIA,
    STREAM_UDP_ASSOC, STREAM_UDP_ASSOC_VIA,
};
use latchet_proto::varint;
use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::debug;

#[cfg(feature = "routed-icmp")]
mod lookup;
#[cfg(feature = "routed-icmp")]
pub use lookup::AnsweredOn;

#[cfg(feature = "router")]
use crate::cut::{carry, LocalStream};
use crate::cut::{Carried, Undelivered};
use crate::foreign::ForeignPeers;
use crate::node::UdpDropReason;
#[cfg(feature = "router")]
use crate::routes::{self as router, RoutePlan, SourceLimiter};
use crate::runtime::boxed;
use crate::tls::{Identity, NodeKey, PeerFilter};
use crate::transport::udp::PeerSocket;
use crate::transport::{PeerConn, Transport, TransportError, DATAGRAM_SEND_BUFFER};
use crate::udp_reassembly::{Flow as RxFlow, Outcome, Reassembler, MAX_FRAGMENTS};

/// Deadline for one call to [SessionLayer::dial_tcp] or
/// [SessionLayer::associate_udp], covering connection establishment and the
/// stream handshake.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Delays between connection attempts while a local caller is waiting, matching
/// the protocol's dial backoff. The last value repeats.
pub const DIAL_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 10];
/// Interval between keepalive pings while a connection carries activity.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// How long a keepalive waits for its echo before the attempt counts as failed.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Consecutive unanswered keepalives that mark the peer as gone.
///
/// Two attempts are required because a congested path can swallow a whole round
/// trip, and closing a connection that still carries a transfer is far worse
/// than detecting a dead peer about forty seconds later.
const KEEPALIVE_FAILURES_BEFORE_CLOSE: u32 = 2;
/// Datagram activity keeps a connection active for this long after it happened.
const DATAGRAM_ACTIVITY: Duration = Duration::from_secs(60);
/// Idle period after which a peer connection with no streams or recent datagrams
/// is closed on memory-first targets instead of waiting for the 300 s transport timeout.
const MEMORY_FIRST_IDLE_CLOSE: Duration = Duration::from_secs(10);
/// Length of the window over which a stream's sent bytes are counted.
pub(crate) const SCHEDULE_WINDOW: Duration = Duration::from_secs(1);
/// A stream that sends at least this many bytes within one window is bulk.
/// Request and reply streams stay far below it, while a transfer that fills a
/// 10 Mbit/s link crosses it within a fifth of a second.
pub(crate) const SCHEDULE_THRESHOLD: u64 = 256 * 1024;
/// Quinn sends higher priorities first; streams of one priority share the
/// connection round-robin because the transport enables send fairness.
pub(crate) const INTERACTIVE_PRIORITY: i32 = 1;
/// Priority of a stream that keeps sending a lot.
pub(crate) const BULK_PRIORITY: i32 = 0;
/// Queue depth of one TCP listener. A full queue is answered with "target
/// unreachable" instead of letting one slow application grow memory.
const LISTENER_QUEUE: usize = 256;
/// Queue depth of one UDP listener.
const UDP_QUEUE: usize = 256;
/// Stream opens allowed per second on one connection, with a burst of the same
/// size. The protocol says the excess waits instead of being dropped.
const STREAM_RATE: f64 = 1024.0;
/// Burst of the stream open limiter.
const STREAM_BURST: f64 = 1024.0;
/// Most streams of one node that are being opened: whose header is still on the
/// way, or that wait for their answer. The next ones stay with QUIC, which
/// holds them to the window of their connection.
const MAX_OPENING_STREAMS: usize = 2048;
/// Most of those of one connection, so that one peer cannot keep the others
/// waiting.
const MAX_OPENING_STREAMS_PER_CONNECTION: usize = 128;
/// How long a peer has for the header of a stream it opened, and to take the
/// answer. A stream it leaves unfinished must not hold its place for long.
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// Most routed ICMP echo requests of one node that wait for an answer. Each has
/// a thread, and the nodes of a process share those.
#[cfg(feature = "daemon")]
const MAX_ICMP_ECHOES: usize = 32;
/// Most datagrams a connection may have queued for one association.
const MAX_QUEUED_DATAGRAMS: usize = 512;
/// Most bytes queued for all associations of one connection together. An exit
/// node has all HTTP/3 of a device on one, which arrives in bursts.
const MAX_QUEUED_UDP_BYTES: usize = 1024 * 1024;
/// A queued datagram counts at least this much against those bytes, so that
/// tiny ones cannot be queued by the hundred thousand.
const MIN_QUEUED_CHARGE: usize = 256;
/// Connection events buffered for the control client before the oldest ones are
/// dropped. The data plane never blocks on this channel.
const EVENT_QUEUE: usize = 256;
/// Window after start in which the first dial waits for the map push that tells
/// peers this node exists.
///
/// A node that has just registered is in the first map immediately, but the
/// control plane coalesces pushes per connection, so a peer can answer a dial
/// before its own map names the dialling node. A first dial in this window
/// waits for the pushed map, which removes that race. Outside the window a node
/// has long been in every map and never waits.
const FIRST_DIAL_SYNC_WINDOW: Duration = Duration::from_secs(2);
/// Longest the first dial waits for that map.
const FIRST_DIAL_MAP_WAIT: Duration = Duration::from_millis(400);
/// Time for the peers' copies of the pushed map to land after ours.
const FIRST_DIAL_MAP_SETTLE: Duration = Duration::from_millis(20);
/// How long a caller waits past its dial deadline for the round it joined
/// to publish the outcome it reached at that same deadline.
const DIAL_PUBLISH_GRACE: Duration = Duration::from_millis(250);
/// How long a stream whose peer left the network map keeps draining before it
/// is revoked.
///
/// A peer that logs out may have already sent its reply and its FIN: the bytes
/// can sit in this node's receive buffer when the map update removes the peer.
/// Revoking at once would throw them away and turn ordinary "write, close, exit"
/// shutdown into a read error. The grace lets the application read what already
/// arrived; it stays well inside the protocol's five second enforcement budget,
/// so the removed peer still loses access in time. The active connection is
/// marked closed immediately, so no new stream or datagram is accepted.
const DEPARTED_PEER_GRACE: Duration = Duration::from_millis(1500);
/// How long a routed request waits on one router while another router of the
/// route is left to try. It covers reaching the router and the router's own
/// connection to the target, so it is longer than a session round trip; the
/// last router of the list keeps the full dial deadlines.
const VIA_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Two connections of one pair this close together come from both nodes dialling
/// at once; a dial takes no longer than this.
const SIMULTANEOUS_DIALS: Duration = Duration::from_secs(15);
/// How often a router that failed is checked again while it stays failed.
/// The check is a ping started by a routed request, so an idle node sends
/// nothing.
const ROUTER_PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// Most routers remembered as failed at once.
const MAX_FAILED_ROUTERS: usize = 64;

/// Bytes of a PING header: type byte plus the nonce.
const PING_HEADER_LEN: usize = 1 + PING_NONCE_LEN;
/// The stream type byte that means PING.
const PING_TYPE: u8 = latchet_proto::session::STREAM_PING;

/// The transport boundary the session layer depends on.
///
/// The path layer and the QUIC engine implement this; everything above the
/// session layer only ever sees streams. A different implementation (for example
/// one built on another transport library) can replace it, because the session
/// layer only calls these methods.
pub trait PeerTransport: fmt::Debug + Send + Sync {
    /// Open a connection to 'peer', which must already be registered with the
    /// layer below.
    fn connect(&self, peer: NodeKey) -> TransportFuture<'_, Result<PeerConn, TransportError>>;
    /// Accept the next inbound connection.
    ///
    /// Only mutually authenticated connections are returned; a rejected
    /// handshake is reported as an error and must not end the accept loop.
    fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>>;
    /// The path the layer below currently uses for 'peer', when it knows it.
    fn path_info(&self, peer: NodeKey) -> Option<PathInfo>;
    /// A new network map was applied. Implementations that need the peer list
    /// before a handshake can use it; the session layer enforces access itself.
    fn update_netmap(&self, netmap: &Netmap);
    /// Stop accepting and close every connection.
    fn close(&self);
    /// Wait until every connection of the transport is gone.
    fn wait_idle(&self) -> TransportFuture<'_, ()>;
}

/// A boxed future returned by [PeerTransport].
pub type TransportFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The QUIC implementation of [PeerTransport].
#[derive(Debug)]
struct QuinnTransport {
    transport: Arc<Transport>,
}

impl QuinnTransport {
    fn new(transport: Transport) -> Self {
        Self {
            transport: Arc::new(transport),
        }
    }
}

impl PeerTransport for QuinnTransport {
    fn connect(&self, peer: NodeKey) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
        let transport = self.transport.clone();
        Box::pin(async move { transport.connect(peer).await })
    }

    fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
        let transport = self.transport.clone();
        Box::pin(async move { transport.accept().await })
    }

    fn path_info(&self, _peer: NodeKey) -> Option<PathInfo> {
        // QUIC itself always believes it talks to one stable address per peer;
        // which path a datagram really takes is decided one layer below and is
        // not visible here.
        None
    }

    fn update_netmap(&self, _netmap: &Netmap) {
        // The QUIC engine needs no copy of the map: peers are registered with the
        // path layer when a connection starts, and inbound handshakes are
        // filtered by the session layer's view.
    }

    fn close(&self) {
        self.transport.close();
    }

    fn wait_idle(&self) -> TransportFuture<'_, ()> {
        let transport = self.transport.clone();
        Box::pin(async move { transport.wait_idle().await })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum IpDestination {
    Router(NodeId),
}

fn select_ip_destination(
    routes: &[RouteOut],
    ip: Ipv4Addr,
    proto: Proto,
    port: u16,
) -> Result<IpDestination, SessionError> {
    match router_for_ip(routes, ip, proto, port)? {
        Some(via) => Ok(IpDestination::Router(via)),
        None => Err(SessionError::AddressUnreachable(ip, port)),
    }
}

fn router_for_ip(
    routes: &[RouteOut],
    ip: Ipv4Addr,
    proto: Proto,
    port: u16,
) -> Result<Option<NodeId>, SessionError> {
    let mut selected = None;
    for route in routes {
        if latchet_proto::routes::check_ip_dial(
            std::slice::from_ref(route),
            route.via,
            ip,
            proto,
            port,
        )
        .is_err()
        {
            continue;
        }
        if selected.is_some_and(|via| via != route.via) {
            return Err(SessionError::AmbiguousRoute(ip, port));
        }
        selected = Some(route.via);
    }
    Ok(selected)
}

/// The named router, then the other routers of each route it serves that
/// covers the request, in each route's order. `None` for the port means ICMP
/// echo.
fn route_candidates(
    routes: &[RouteOut],
    named: NodeId,
    target: &ViaTarget,
    port: Option<(Proto, u16)>,
) -> Vec<NodeId> {
    use latchet_proto::routes::{
        check_host_dial, check_host_icmp_dial, check_ip_dial, check_ip_icmp_dial,
    };
    let mut order = vec![named];
    for route in routes {
        if route.standby.is_empty() || !route.served_by(named) {
            continue;
        }
        let one = std::slice::from_ref(route);
        let covered = match (target, port) {
            (ViaTarget::Ip(ip), Some((proto, port))) => {
                check_ip_dial(one, named, *ip, proto, port).is_ok()
            }
            (ViaTarget::Host(host), Some((proto, port))) => {
                check_host_dial(one, named, host, proto, port).is_ok()
            }
            (ViaTarget::Ip(ip), None) => check_ip_icmp_dial(one, named, *ip).is_ok(),
            (ViaTarget::Host(host), None) => check_host_icmp_dial(one, named, host).is_ok(),
        };
        if covered {
            for router in route.routers() {
                if !order.contains(&router) {
                    order.push(router);
                }
            }
        }
    }
    order
}

/// True when a routed request failed because of the router rather than the
/// request, so another router of the route may still serve it.
fn router_failure(error: &SessionError) -> bool {
    matches!(
        error,
        SessionError::Unreachable
            | SessionError::Timeout
            | SessionError::NotPublished
            | SessionError::PeerPaused(_)
            | SessionError::PeerUnknown(_)
            | SessionError::GrantExpired(_)
            | SessionError::Unsupported
            | SessionError::Transport(_)
            | SessionError::Io(_)
    )
}

/// Errors from the session layer.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The layer was closed or is closing.
    #[error("the session layer is closed")]
    Closed,
    /// A method that spawns tasks was called outside a tokio runtime.
    #[error("the session layer needs a running tokio runtime")]
    NoRuntime,
    /// Port zero is never a valid destination or publication.
    #[error("port 0 is not a valid port")]
    InvalidPort,
    /// The peer is not in the applied network map.
    #[error("peer {0} is not in the current network map")]
    PeerUnknown(NodeId),
    /// The policy does not allow the access.
    #[error("the policy does not allow this access")]
    Denied,
    /// An implicit IP dial has more than one destination.
    #[error("More than one route reaches {0}:{1}.")]
    AmbiguousRoute(Ipv4Addr, u16),
    /// No overlay peer or eligible route reaches the IP address.
    #[error("No route reaches {0}:{1}.")]
    AddressUnreachable(Ipv4Addr, u16),
    /// The destination does not publish the port.
    #[error("the destination does not publish that port")]
    NotPublished,
    /// The destination publishes the port but its local service is unreachable.
    #[error("the destination publishes that port but its local service is unreachable")]
    ServiceUnavailable,
    /// The peer intentionally paused its connections in silent mode.
    #[error("peer {} is paused", .0.short())]
    PeerPaused(NodeId),
    /// The network lock is waiting for a verified map before admitting sessions.
    #[error("new peer sessions are paused until a verified network map arrives")]
    LockPaused,
    /// A member's signed membership no longer allows new peer sessions.
    #[error("the network-lock membership for node {} has expired", .0.short())]
    GrantExpired(NodeId),
    /// The verified signed policy reached its deadline.
    #[error("the signed network policy expired")]
    PolicyExpired,
    /// The peer could not be reached or the connection was lost.
    #[error("the peer could not be reached")]
    Unreachable,
    /// The peer does not implement the requested stream type.
    #[error("the peer does not support this stream type")]
    Unsupported,
    /// The peer stopped the stream before acknowledging the data written to it.
    #[error("the peer stopped the stream before acknowledging the data written to it")]
    Stopped,
    /// The operation did not finish in its deadline.
    #[error("the operation timed out")]
    Timeout,
    /// The port already has a listener.
    #[error("port {0} is already published by this node")]
    PortInUse(u16),
    /// A configured resource limit was reached.
    #[error("a resource limit was reached: {0}")]
    ResourceLimit(&'static str),
    /// The peer violated the session protocol.
    #[error("the peer violated the session protocol: {0}")]
    Protocol(&'static str),
    /// The network map was rejected.
    #[error("the network map was rejected: {0}")]
    Netmap(#[from] NetmapError),
    /// The transport below failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// A local I/O operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl SessionError {
    /// The stable error code reported to the caller.
    pub fn code(&self) -> ErrorCode {
        match self {
            SessionError::Closed => ErrorCode::Cancelled,
            SessionError::NoRuntime => ErrorCode::Internal,
            SessionError::InvalidPort => ErrorCode::InvalidArgument,
            SessionError::PeerUnknown(_) => ErrorCode::PeerUnreachable,
            SessionError::Denied => ErrorCode::PolicyDenied,
            SessionError::AmbiguousRoute(..) => ErrorCode::AmbiguousRoute,
            SessionError::AddressUnreachable(..) => ErrorCode::NotFound,
            SessionError::NotPublished => ErrorCode::PortNotPublished,
            SessionError::ServiceUnavailable => ErrorCode::ServiceUnavailable,
            SessionError::PeerPaused(_) => ErrorCode::PeerPaused,
            SessionError::Unreachable => ErrorCode::PeerUnreachable,
            SessionError::LockPaused => ErrorCode::NetmapInvalid,
            SessionError::GrantExpired(_) | SessionError::PolicyExpired => ErrorCode::PolicyDenied,
            SessionError::Unsupported => ErrorCode::Unsupported,
            // The peer refused the rest of the stream, so the write side of a
            // local socket operation failed; io_error is what the bindings
            // report for the same condition.
            SessionError::Stopped => ErrorCode::IoError,
            SessionError::Timeout => ErrorCode::Timeout,
            SessionError::PortInUse(_) => ErrorCode::ServiceInvalid,
            SessionError::ResourceLimit(_) => ErrorCode::ResourceLimit,
            SessionError::Protocol(_) => ErrorCode::InvalidRequest,
            SessionError::Netmap(_) => ErrorCode::NetmapInvalid,
            SessionError::Io(_) => ErrorCode::IoError,
            SessionError::Transport(error) => transport_code(error),
        }
    }
}

impl SessionError {
    /// A copy for the callers that share one dial round.
    ///
    /// Every variant keeps its code. The few carrying a source error that
    /// cannot be cloned keep its text instead of the original value.
    fn shared_copy(&self) -> SessionError {
        match self {
            SessionError::Closed => SessionError::Closed,
            SessionError::NoRuntime => SessionError::NoRuntime,
            SessionError::InvalidPort => SessionError::InvalidPort,
            SessionError::PeerUnknown(peer) => SessionError::PeerUnknown(*peer),
            SessionError::Denied => SessionError::Denied,
            SessionError::AmbiguousRoute(ip, port) => SessionError::AmbiguousRoute(*ip, *port),
            SessionError::AddressUnreachable(ip, port) => {
                SessionError::AddressUnreachable(*ip, *port)
            }
            SessionError::NotPublished => SessionError::NotPublished,
            SessionError::ServiceUnavailable => SessionError::ServiceUnavailable,
            SessionError::PeerPaused(peer) => SessionError::PeerPaused(*peer),
            SessionError::LockPaused => SessionError::LockPaused,
            SessionError::GrantExpired(peer) => SessionError::GrantExpired(*peer),
            SessionError::PolicyExpired => SessionError::PolicyExpired,
            SessionError::Unreachable => SessionError::Unreachable,
            SessionError::Unsupported => SessionError::Unsupported,
            SessionError::Stopped => SessionError::Stopped,
            SessionError::Timeout => SessionError::Timeout,
            SessionError::PortInUse(port) => SessionError::PortInUse(*port),
            SessionError::ResourceLimit(what) => SessionError::ResourceLimit(what),
            SessionError::Protocol(what) => SessionError::Protocol(what),
            SessionError::Netmap(error) => SessionError::Netmap(error.clone()),
            SessionError::Io(error) => SessionError::Io(copy_io_error(error)),
            SessionError::Transport(error) => SessionError::Transport(match error {
                // Same code (tls_invalid); the TLS error itself has no copy.
                TransportError::Tls(_) => TransportError::UnauthenticatedPeer,
                TransportError::Config(text) => TransportError::Config(text.clone()),
                TransportError::Connect(error) => TransportError::Connect(error.clone()),
                TransportError::Connection(error) => TransportError::Connection(error.clone()),
                TransportError::UnknownPeer => TransportError::UnknownPeer,
                TransportError::UnauthenticatedPeer => TransportError::UnauthenticatedPeer,
                TransportError::Closed => TransportError::Closed,
                TransportError::DatagramTooLarge => TransportError::DatagramTooLarge,
                TransportError::DatagramTooLargeForPeer(limit) => {
                    TransportError::DatagramTooLargeForPeer(*limit)
                }
                TransportError::SendDatagram(error) => TransportError::SendDatagram(error.clone()),
                TransportError::Io(error) => TransportError::Io(copy_io_error(error)),
            }),
        }
    }
}

fn copy_io_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), error.to_string())
}

/// The outcome of one dial round, once it is published.
type DialRound = watch::Receiver<Option<Result<(), Arc<SessionError>>>>;

fn transport_code(error: &TransportError) -> ErrorCode {
    match error {
        TransportError::Tls(_) | TransportError::UnauthenticatedPeer => ErrorCode::TlsInvalid,
        TransportError::Config(_) => ErrorCode::InvalidRequest,
        TransportError::Connect(_)
        | TransportError::Connection(_)
        | TransportError::UnknownPeer
        | TransportError::SendDatagram(_) => ErrorCode::PeerUnreachable,
        TransportError::Closed => ErrorCode::Cancelled,
        TransportError::DatagramTooLarge | TransportError::DatagramTooLargeForPeer(_) => {
            ErrorCode::ResourceLimit
        }
        TransportError::Io(_) => ErrorCode::IoError,
    }
}

impl From<StreamStatus> for SessionError {
    fn from(status: StreamStatus) -> Self {
        match status {
            StreamStatus::Success => SessionError::Unreachable,
            StreamStatus::PolicyDenied => SessionError::Denied,
            StreamStatus::PortNotPublished => SessionError::NotPublished,
            StreamStatus::TargetUnreachable => SessionError::Unreachable,
            StreamStatus::Unsupported => SessionError::Unsupported,
        }
    }
}

/// What the session layer knows about the connection to one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPath {
    /// Smoothed round trip time of the QUIC connection, in milliseconds.
    pub rtt_ms: Option<u32>,
    /// The path chosen one layer below, when that layer reports one. The session
    /// layer itself only sees a stable address per peer, so it cannot name the
    /// real path.
    pub kind: Option<PathKind>,
    /// The key exchange group the QUIC handshake settled on.
    pub kx: Option<String>,
}

/// The identity of the peer behind an accepted stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    /// The peer's node key.
    pub key: NodeId,
    /// The peer's name in the network.
    pub name: NodeName,
    /// The tags the network gave the peer.
    pub tags: Vec<Tag>,
    /// The peer's overlay IPv6 address.
    pub ip6: std::net::Ipv6Addr,
    /// True when the peer is a node of another network that this node is
    /// shared with. Its name says which one, but only this member proves it.
    pub shared: bool,
}

impl PeerInfo {
    pub(crate) fn from_peer(peer: &Peer) -> Self {
        Self {
            key: peer.key,
            name: peer.name.clone(),
            tags: peer.tags.clone(),
            ip6: peer.ip6,
            shared: peer.shared,
        }
    }
}

/// What an access decision was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionEventKind {
    /// The access check allowed the stream.
    Allowed,
    /// The policy does not allow this peer to reach this port.
    Denied,
    /// The destination does not publish this port.
    NotPublished,
    /// The destination could not deliver the stream.
    DestinationUnreachable,
}

/// One access decision on a stream, for the connection event report the control
/// channel sends to the server.
///
/// Events are produced exactly where the access check decides, so the report
/// reflects what this node actually allowed, refused or could not deliver. They
/// are buffered in a bounded queue; a slow consumer loses the oldest events and
/// can observe how many were lost through [SessionLayer::dropped_events].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionEvent {
    /// The peer the decision was about.
    pub peer: NodeKey,
    /// Which side opened the stream.
    pub dir: EventDirection,
    /// The protocol of the stream.
    pub proto: Proto,
    /// The port the stream was aimed at.
    pub port: u16,
    /// The outcome of the access check.
    pub kind: ConnectionEventKind,
    /// UNIX seconds at the moment of the decision.
    pub ts: u64,
}

/// A snapshot of what the session layer is carrying.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Live QUIC connections, one per peer.
    pub connections: usize,
    /// Connections opened or accepted since the layer started.
    pub opened_connections: u64,
    /// Live application streams, local handles plus pumps.
    pub streams: usize,
}

/// Which side opened a stream: the difference decides which compiled allow list
/// applies when a network map change is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    /// The peer opened it; the peer's 'allow_in' list applies.
    Accepted,
    /// This node opened it; the peer's 'allow_out' list applies.
    Dialed,
}

/// Why one stream failed locally.
///
/// The value is stored in an atomic so the pump tasks, the enforcement pass and
/// the application handle all read the same reason without a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamFailure {
    PolicyDenied,
    PortNotPublished,
    Unreachable,
    Unsupported,
    Protocol,
    Closed,
}

impl StreamFailure {
    const fn as_u8(self) -> u8 {
        match self {
            StreamFailure::PolicyDenied => 1,
            StreamFailure::PortNotPublished => 2,
            StreamFailure::Unreachable => 3,
            StreamFailure::Unsupported => 4,
            StreamFailure::Protocol => 5,
            StreamFailure::Closed => 6,
        }
    }

    fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => StreamFailure::PolicyDenied,
            2 => StreamFailure::PortNotPublished,
            3 => StreamFailure::Unreachable,
            4 => StreamFailure::Unsupported,
            5 => StreamFailure::Protocol,
            6 => StreamFailure::Closed,
            _ => return None,
        })
    }

    fn error(self) -> SessionError {
        match self {
            StreamFailure::PolicyDenied => SessionError::Denied,
            StreamFailure::PortNotPublished => SessionError::NotPublished,
            StreamFailure::Unreachable => SessionError::Unreachable,
            StreamFailure::Unsupported => SessionError::Unsupported,
            StreamFailure::Protocol => {
                SessionError::Protocol("the peer reset the stream unexpectedly")
            }
            StreamFailure::Closed => SessionError::Closed,
        }
    }
}

/// How far the send side of one stream has got.
///
/// The application closes its write side, the send pump queues the FIN and the
/// peer acknowledges what it received; [SendEnd::Acknowledged] is the only state
/// that proves the data arrived. `wait_closed` and the graceful shutdown wait
/// for one of the terminal states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendEnd {
    /// The application can still write and the pump is still forwarding.
    Open,
    /// The FIN is queued; the peer has not acknowledged everything yet.
    FinQueued,
    /// The peer acknowledged every byte and the FIN.
    Acknowledged,
    /// The peer stopped the stream before acknowledging everything.
    Stopped,
    /// The stream ended without the peer's acknowledgement: it was reset,
    /// revoked or the connection was lost.
    Failed,
}

impl SendEnd {
    fn is_terminal(self) -> bool {
        matches!(
            self,
            SendEnd::Acknowledged | SendEnd::Stopped | SendEnd::Failed
        )
    }
}

/// One application stream tracked by the layer.
///
/// The entry exists from the moment the stream is accepted or opened until the
/// application handle and both pump tasks are gone, so a network map change can
/// find and stop it.
pub struct StreamShared {
    id: u64,
    peer: NodeKey,
    proto: Proto,
    port: u16,
    direction: Direction,
    /// The external target of a routed stream, and on the router the address
    /// it reached; None for an ordinary stream.
    via: Option<(ViaTarget, Option<IpAddr>)>,
    failure: AtomicU8Value,
    reset_code: AtomicU32Value,
    cancel: watch::Sender<bool>,
    /// True once the application closed its write side or dropped the stream.
    write_closed: AtomicBool,
    /// Send-side progress, watched by `wait_closed` and the graceful shutdown.
    send_end: watch::Sender<SendEnd>,
    /// Bytes the application wrote to this stream.
    bytes_out: AtomicU64,
    /// Direct QUIC send half; None once half-closed, dropped, or revoked.
    send: Mutex<Option<SendStream>>,
    /// Direct QUIC receive half; None once EOF, dropped, or revoked.
    recv: Mutex<Option<RecvStream>>,
    /// Waker of a task blocked in `TcpStream::poll_read`, woken on local revoke/fail.
    read_waker: Mutex<Option<Waker>>,
    /// Waker of a task blocked in `TcpStream::poll_write`, woken on local revoke/fail.
    write_waker: Mutex<Option<Waker>>,
    connection: Arc<ConnectionState>,
    registry: Weak<StreamRegistry>,
}

/// An atomic byte with a name that says what it holds.
type AtomicU8Value = std::sync::atomic::AtomicU8;
/// An atomic 32 bit value that holds a QUIC stream error code.
type AtomicU32Value = std::sync::atomic::AtomicU32;

impl StreamShared {
    fn peer_id(&self) -> NodeId {
        NodeId::from_bytes(self.peer)
    }

    pub(crate) fn failure(&self) -> Option<StreamFailure> {
        StreamFailure::from_u8(self.failure.load(Ordering::SeqCst))
    }

    /// A peer that stopped reading leaves the stream readable, so it is not
    /// marked failed; the code is still reported.
    fn error_code(&self) -> Option<ErrorCode> {
        let refused = self.send_end() == SendEnd::Stopped;
        self.failure()
            .or(refused.then_some(StreamFailure::Unreachable))
            .map(|failure| failure.error().code())
    }

    fn reset_code(&self) -> u32 {
        self.reset_code.load(Ordering::SeqCst)
    }

    /// Stop the stream: the application sees the reason and the peer sees the
    /// reset code the protocol assigns to revoked streams.
    pub(crate) fn revoke(&self, failure: StreamFailure) {
        self.failure.store(failure.as_u8(), Ordering::SeqCst);
        self.reset_code
            .store(STREAM_ERROR_NOT_ALLOWED, Ordering::SeqCst);
        self.cancel.send_replace(true);
        self.abort_tcp_halves(STREAM_ERROR_NOT_ALLOWED);
    }

    fn fail(&self, failure: StreamFailure) {
        let _ =
            self.failure
                .compare_exchange(0, failure.as_u8(), Ordering::SeqCst, Ordering::SeqCst);
        self.cancel.send_replace(true);
        self.wake_io();
    }

    fn attach_tcp(&self, send: SendStream, recv: RecvStream) {
        if self.failure().is_some() {
            let code = VarInt::from_u32(self.reset_code());
            let mut send = send;
            let mut recv = recv;
            let _ = send.reset(code);
            let _ = recv.stop(code);
            self.set_send_end(SendEnd::Failed);
            return;
        }
        *lock(&self.send) = Some(send);
        *lock(&self.recv) = Some(recv);
        // Re-check in case revoke() raced between the initial check and storing
        // the halves, so a revoked stream is never left open.
        if self.failure().is_some() {
            self.abort_tcp_halves(self.reset_code());
        }
    }

    fn abort_tcp_halves(&self, code: u32) {
        let send = lock(&self.send).take();
        let recv = lock(&self.recv).take();
        let varint_code = VarInt::from_u32(code);
        if let Some(mut send) = send {
            let _ = send.reset(varint_code);
            self.set_send_end(SendEnd::Failed);
        }
        if let Some(mut recv) = recv {
            let _ = recv.stop(varint_code);
        }
        self.wake_io();
    }

    fn wake_io(&self) {
        let read_waker = lock(&self.read_waker).take();
        let write_waker = lock(&self.write_waker).take();
        if let Some(waker) = read_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }

    fn finish_send(self: &Arc<Self>, spawn: &Spawn) {
        self.write_closed.store(true, Ordering::Release);
        let Some(mut send) = lock(&self.send).take() else {
            return;
        };
        if self.failure().is_some() {
            let _ = send.reset(VarInt::from_u32(self.reset_code()));
            self.set_send_end(SendEnd::Failed);
            return;
        }
        if send.finish().is_ok() {
            // The peer's acknowledgement is what makes the tail durable. Hand
            // the finished send half to a tiny waiter task so closing or
            // dropping the handle does not discard unacknowledged bytes.
            self.set_send_end(SendEnd::FinQueued);
            let shared = self.clone();
            spawn(Box::pin(wait_for_send_ack(send, shared)));
        } else {
            self.set_send_end(SendEnd::Failed);
            let _ = send.reset(VarInt::from_u32(self.reset_code()));
        }
    }

    /// True once the application closed the write side or dropped the handle.
    fn write_closed(&self) -> bool {
        self.write_closed.load(Ordering::Acquire)
    }

    fn send_end(&self) -> SendEnd {
        *self.send_end.borrow()
    }

    fn set_send_end(&self, state: SendEnd) {
        self.send_end.send_if_modified(|current| {
            if *current == state {
                return false;
            }
            *current = state;
            true
        });
    }

    /// Waits until the send side reached a terminal state.
    async fn wait_send_end(&self) -> SendEnd {
        let mut changes = self.send_end.subscribe();
        loop {
            let state = *changes.borrow_and_update();
            if state.is_terminal() {
                return state;
            }
            if changes.changed().await.is_err() {
                return SendEnd::Failed;
            }
        }
    }
}

impl Drop for StreamShared {
    fn drop(&mut self) {
        let remaining = self
            .connection
            .active_streams
            .fetch_sub(1, Ordering::AcqRel)
            - 1;
        if remaining == 0 && self.connection.pending_dials.load(Ordering::Acquire) == 0 {
            self.connection.touch_idle();
        }
        if let Some(registry) = self.registry.upgrade() {
            registry.remove(self.id);
        }
    }
}

impl fmt::Debug for StreamShared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamShared")
            .field("peer", &self.peer_id().short())
            .field("proto", &self.proto)
            .field("port", &self.port)
            .field("direction", &self.direction)
            .finish()
    }
}

/// Every live stream of the node.
#[derive(Debug, Default)]
pub(crate) struct StreamRegistry {
    next_id: AtomicU64,
    live: AtomicUsize,
    streams: Mutex<HashMap<u64, Weak<StreamShared>>>,
}

impl StreamRegistry {
    fn len(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }

    fn register(
        self: &Arc<Self>,
        peer: NodeKey,
        proto: Proto,
        port: u16,
        direction: Direction,
        connection: Arc<ConnectionState>,
    ) -> Arc<StreamShared> {
        self.register_with(peer, proto, port, direction, None, connection)
    }

    fn register_with(
        self: &Arc<Self>,
        peer: NodeKey,
        proto: Proto,
        port: u16,
        direction: Direction,
        via: Option<(ViaTarget, Option<IpAddr>)>,
        connection: Arc<ConnectionState>,
    ) -> Arc<StreamShared> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (cancel, _) = watch::channel(false);
        connection.active_streams.fetch_add(1, Ordering::SeqCst);
        let stream = Arc::new(StreamShared {
            id,
            peer,
            proto,
            port,
            direction,
            via,
            failure: AtomicU8Value::new(0),
            reset_code: AtomicU32Value::new(0),
            cancel,
            write_closed: AtomicBool::new(false),
            send_end: watch::channel(SendEnd::Open).0,
            bytes_out: AtomicU64::new(0),
            send: Mutex::new(None),
            recv: Mutex::new(None),
            read_waker: Mutex::new(None),
            write_waker: Mutex::new(None),
            connection,
            registry: Arc::downgrade(self),
        });
        let mut streams = lock(&self.streams);
        // Dead entries remove themselves when the stream is dropped; prune any
        // handle whose stream is already gone so the table cannot grow.
        streams.retain(|_, stream| stream.strong_count() > 0);
        streams.insert(id, Arc::downgrade(&stream));
        crate::shrink_map_if_sparse(&mut streams, 16);
        self.live.fetch_add(1, Ordering::Relaxed);
        stream
    }

    /// Registers a routed stream, remembering the external target so a later map
    /// change can enforce the route again.
    pub(crate) fn register_via(
        self: &Arc<Self>,
        peer: NodeKey,
        proto: Proto,
        port: u16,
        direction: Direction,
        target: (ViaTarget, Option<IpAddr>),
        connection: Arc<ConnectionState>,
    ) -> Arc<StreamShared> {
        self.register_with(peer, proto, port, direction, Some(target), connection)
    }

    fn remove(&self, id: u64) {
        let mut streams = lock(&self.streams);
        streams.remove(&id);
        crate::shrink_map_if_sparse(&mut streams, 16);
        self.live.fetch_sub(1, Ordering::Relaxed);
    }

    /// Every live stream, for the enforcement pass.
    fn snapshot(&self) -> Vec<Arc<StreamShared>> {
        lock(&self.streams)
            .values()
            .filter_map(Weak::upgrade)
            .collect()
    }
}

/// Stream opens per second on one connection, as a token bucket.
struct StreamLimiter {
    tokens: f64,
    last: Instant,
}

impl StreamLimiter {
    fn new() -> Self {
        Self {
            tokens: STREAM_BURST,
            last: Instant::now(),
        }
    }

    /// Wait until one more stream may be accepted. The protocol says the excess
    /// waits; it is never silently dropped.
    async fn acquire(limiter: &tokio::sync::Mutex<StreamLimiter>) {
        loop {
            let wait = {
                let mut state = limiter.lock().await;
                let now = Instant::now();
                let elapsed = now.saturating_duration_since(state.last);
                state.last = now;
                state.tokens =
                    (state.tokens + elapsed.as_secs_f64() * STREAM_RATE).min(STREAM_BURST);
                if state.tokens >= 1.0 {
                    state.tokens -= 1.0;
                    return;
                }
                Duration::from_secs_f64((1.0 - state.tokens) / STREAM_RATE)
            };
            tokio::time::sleep(wait).await;
        }
    }
}

type UdpDropReporter = Arc<dyn Fn(UdpDropReason, Option<NodeId>, Option<u16>) + Send + Sync>;

#[derive(Default)]
struct UdpFlows {
    flows: [HashMap<u64, UdpFlow>; 2],
    reassembler: Reassembler,
}

struct QueuedUdp {
    payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

struct UdpFlow {
    sender: mpsc::Sender<QueuedUdp>,
    assembly: RxFlow,
}

/// Per connection state shared by the connection task and its stream tasks.
pub(crate) struct ConnectionState {
    stale: AtomicBool,
    /// Whether the connection has a share of what the node may send.
    wide: AtomicBool,
    active_streams: AtomicUsize,
    pending_dials: AtomicUsize,
    idle_since: Mutex<Instant>,
    udp_flows: Mutex<UdpFlows>,
    udp_tx: Mutex<()>,
    udp_receive_budget: Arc<Semaphore>,
    udp_flush: mpsc::Sender<oneshot::Sender<()>>,
    udp_drop_reporter: Arc<OnceLock<UdpDropReporter>>,
    peer: Option<NodeId>,
    next_flow_id: AtomicU64,
    last_datagram: Mutex<Option<Instant>>,
    limiter: tokio::sync::Mutex<StreamLimiter>,
    /// See [MAX_OPENING_STREAMS_PER_CONNECTION].
    opening_streams: Arc<Semaphore>,
    closed: AtomicBool,
}

/// Keeps an idle connection from closing while a dial is opening a stream on it.
struct DialGuard {
    opening_replica: bool,
    state: Arc<ConnectionState>,
}

impl DialGuard {
    fn new(state: Arc<ConnectionState>) -> Self {
        state.pending_dials.fetch_add(1, Ordering::AcqRel);
        Self {
            state,
            opening_replica: false,
        }
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        // The caller can cancel a replica open before QUIC reports a timeout.
        if self.opening_replica {
            self.state.stale.store(true, Ordering::Release);
        }
        let remaining = self.state.pending_dials.fetch_sub(1, Ordering::AcqRel) - 1;
        if remaining == 0 && self.state.active_streams.load(Ordering::Acquire) == 0 {
            self.state.touch_idle();
        }
    }
}

impl ConnectionState {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_udp_reporter(None, Arc::default(), mpsc::channel(1).0)
    }
    fn with_udp_reporter(
        peer: Option<NodeId>,
        udp_drop_reporter: Arc<OnceLock<UdpDropReporter>>,
        udp_flush: mpsc::Sender<oneshot::Sender<()>>,
    ) -> Self {
        Self {
            stale: AtomicBool::new(false),
            wide: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            pending_dials: AtomicUsize::new(0),
            idle_since: Mutex::new(Instant::now()),
            udp_flows: Mutex::new(UdpFlows::default()),
            udp_tx: Mutex::new(()),
            udp_receive_budget: Arc::new(Semaphore::new(MAX_QUEUED_UDP_BYTES)),
            udp_flush,
            udp_drop_reporter,
            peer,
            next_flow_id: AtomicU64::new(0),
            last_datagram: Mutex::new(None),
            limiter: tokio::sync::Mutex::new(StreamLimiter::new()),
            opening_streams: Arc::new(Semaphore::new(MAX_OPENING_STREAMS_PER_CONNECTION)),
            closed: AtomicBool::new(false),
        }
    }

    fn touch_idle(&self) {
        *lock(&self.idle_since) = Instant::now();
    }

    /// True while streams are open, a dial is in flight, or datagram activity is
    /// recent enough that the protocol's keepalive applies.
    fn is_active(&self) -> bool {
        if self.active_streams.load(Ordering::Acquire) > 0
            || self.pending_dials.load(Ordering::Acquire) > 0
        {
            return true;
        }
        match *lock(&self.last_datagram) {
            Some(last) => last.elapsed() < DATAGRAM_ACTIVITY,
            None => false,
        }
    }

    fn idle_elapsed(&self) -> Option<Duration> {
        if self.is_active() {
            return None;
        }
        Some(lock(&self.idle_since).elapsed())
    }

    fn note_datagram(&self) {
        let now = Instant::now();
        *lock(&self.last_datagram) = Some(now);
        *lock(&self.idle_since) = now;
    }

    /// Allocate the next flow id for an association this node accepts.
    ///
    /// Returns None when the id space is exhausted; the caller closes the
    /// connection then, as the protocol requires.
    fn allocate_flow(&self) -> Option<u64> {
        let next = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        if next > latchet_proto::session::MAX_UDP_FLOW_ID {
            return None;
        }
        Some(next)
    }

    fn record_udp_drop(&self, reason: UdpDropReason, port: Option<u16>) {
        if let Some(report) = self.udp_drop_reporter.get() {
            report(reason, self.peer, port);
        }
    }

    fn insert_flow(&self, dialed: bool, flow_id: u64, to_local: mpsc::Sender<QueuedUdp>) -> bool {
        let mut udp = lock(&self.udp_flows);
        let flows = &mut udp.flows[usize::from(dialed)];
        if flows.len() >= MAX_UDP_ASSOCIATIONS {
            return false;
        }
        let std::collections::hash_map::Entry::Vacant(entry) = flows.entry(flow_id) else {
            return false;
        };
        entry.insert(UdpFlow {
            sender: to_local,
            assembly: RxFlow::default(),
        });
        true
    }

    /// Waits until the connection task has routed every datagram QUIC already
    /// received.
    ///
    /// The end of an association wakes another task than the datagrams that
    /// arrived before it, so releasing the flow at once can discard them.
    async fn flush_datagrams(&self) {
        let (done, flushed) = oneshot::channel();
        if self.udp_flush.send(done).await.is_ok() {
            // An error means the request was served or the connection ended.
            let _ = flushed.await;
        }
    }

    fn remove_flow(&self, dialed: bool, flow_id: u64) {
        let mut udp = lock(&self.udp_flows);
        if let Some(mut flow) = udp.flows[usize::from(dialed)].remove(&flow_id) {
            let dropped = udp.reassembler.discard(&mut flow.assembly);
            crate::shrink_map_if_sparse(&mut udp.flows[usize::from(dialed)], 8);
            drop(udp);
            for _ in 0..dropped {
                self.record_udp_drop(UdpDropReason::ReceiveDropped, None);
            }
        }
    }

    fn route_datagram(&self, bytes: &[u8], next_deadline: &mut Option<Instant>) {
        let Ok(datagram) = UdpDatagram::decode(bytes) else {
            self.record_udp_drop(UdpDropReason::InvalidFragment, None);
            return;
        };
        let mut udp = lock(&self.udp_flows);
        let UdpFlows { flows, reassembler } = &mut *udp;
        let Some(flow) = flows[usize::from(datagram.to_initiator())].get_mut(&datagram.flow_id())
        else {
            drop(udp);
            self.record_udp_drop(UdpDropReason::ReceiveDropped, None);
            return;
        };
        let now = Instant::now();
        let reason = match reassembler.push(&mut flow.assembly, &datagram, now) {
            Outcome::Pending => {
                if next_deadline.is_none() {
                    *next_deadline = Some(now + crate::udp_reassembly::TIMEOUT);
                }
                None
            }
            Outcome::Complete(payload) => {
                match self
                    .udp_receive_budget
                    .clone()
                    .try_acquire_many_owned(payload.len().max(MIN_QUEUED_CHARGE) as u32)
                {
                    Ok(budget) => flow
                        .sender
                        .try_send(QueuedUdp {
                            payload,
                            _budget: budget,
                        })
                        .err()
                        .map(|_| UdpDropReason::ReceiveDropped),
                    Err(_) => Some(UdpDropReason::ReceiveDropped),
                }
            }
            Outcome::Invalid => Some(UdpDropReason::InvalidFragment),
            Outcome::Limit => Some(UdpDropReason::ReassemblyLimit),
        };
        drop(udp);
        if let Some(reason) = reason {
            self.record_udp_drop(reason, None);
        }
    }

    fn expire_udp(&self, now: Instant) -> Option<Instant> {
        let mut udp = lock(&self.udp_flows);
        let UdpFlows { flows, reassembler } = &mut *udp;
        let mut expired = 0;
        let mut next_deadline = None;
        for flow in flows.iter_mut().flat_map(HashMap::values_mut) {
            let (count, deadline) = reassembler.expire(&mut flow.assembly, now);
            expired += count;
            if let Some(deadline) = deadline {
                next_deadline = Some(next_deadline.map_or(deadline, |next| deadline.min(next)));
            }
        }
        drop(udp);
        for _ in 0..expired {
            self.record_udp_drop(UdpDropReason::ReassemblyTimeout, None);
        }
        next_deadline
    }
}

impl fmt::Debug for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionState")
            .field(
                "active_streams",
                &self.active_streams.load(Ordering::Relaxed),
            )
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

#[derive(Debug)]
struct ConnEntry {
    conn: PeerConn,
    /// The shares of the node's windows it was given last, if any.
    receive_window: Option<u64>,
    send_window: Option<u64>,
    /// Earlier connections of the peer that still count, see [Receiver].
    held: usize,
    direction: Direction,
    since: Instant,
    state: Arc<ConnectionState>,
    task: JoinHandle<()>,
    keepalive: JoinHandle<()>,
}

/// The listener table key of the listener that serves every port without its own.
/// No peer can ask for port 0: the stream header does not decode.
#[cfg(feature = "daemon")]
const ANY_PORT: u16 = 0;

#[derive(Debug)]
struct TcpSlot {
    backend: Option<(crate::services::LocalTarget, Arc<Semaphore>)>,
    tx: mpsc::Sender<IncomingTcp>,
    generation: u64,
}

/// What a routed request holds.
#[cfg(feature = "router")]
type RoutedPermit = (crate::routes::SourcePermit, LocalSocket);

#[derive(Debug)]
struct UdpSlot {
    tx: mpsc::Sender<IncomingUdp>,
    generation: u64,
}

struct IncomingTcp {
    /// The port the peer asked for.
    port: u16,
    backend: Option<(tokio::net::TcpStream, BackendPermit)>,
    stream: TcpStream,
    peer: PeerInfo,
}

struct IncomingUdp {
    association: UdpAssociation,
    peer: PeerInfo,
}

/// Bounded queue of connection events, fed to one control client receiver.
///
/// The data plane only appends under a short lock, so a slow or absent consumer
/// can never throttle a stream. When the queue is full the oldest event is
/// dropped and counted, which keeps the most recent decisions.
struct EventSink {
    queue: Mutex<VecDeque<ConnectionEvent>>,
    dropped: AtomicU64,
    wake: watch::Sender<u64>,
    receiver: Mutex<Option<mpsc::Receiver<ConnectionEvent>>>,
}

impl EventSink {
    fn new(runtime: &tokio::runtime::Handle) -> (Arc<Self>, JoinHandle<()>) {
        let (wake, _) = watch::channel(0u64);
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        let sink = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            wake,
            receiver: Mutex::new(Some(rx)),
        });
        let forwarder = runtime.spawn(boxed(forward_events(sink.clone(), tx)));
        (sink, forwarder)
    }

    /// Record one decision. Never waits and never allocates past the cap.
    fn emit(&self, event: ConnectionEvent) {
        {
            let mut queue = lock(&self.queue);
            if queue.len() >= EVENT_QUEUE {
                queue.pop_front();
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            queue.push_back(event);
        }
        self.wake.send_modify(|wake| *wake = wake.wrapping_add(1));
    }

    fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn take_receiver(&self) -> mpsc::Receiver<ConnectionEvent> {
        let mut receiver = lock(&self.receiver).take();
        receiver.take().unwrap_or_else(|| {
            debug!("the connection event receiver was already taken");
            // Only one receiver exists; a second caller gets a closed channel
            // instead of a panic.
            let (_closed, receiver) = mpsc::channel(1);
            receiver
        })
    }
}

/// Move queued events into the control client's channel.
///
/// The receiver future is subscribed before the queue is drained, so an event
/// appended while draining still wakes the loop.
async fn forward_events(sink: Arc<EventSink>, tx: mpsc::Sender<ConnectionEvent>) {
    loop {
        let mut changed = sink.wake.subscribe();
        loop {
            let event = {
                let mut queue = lock(&sink.queue);
                let event = queue.pop_front();
                if event.is_none() {
                    crate::shrink_deque_if_empty(&mut queue, 16);
                }
                event
            };
            let Some(event) = event else { break };
            if tx.send(event).await.is_err() {
                return;
            }
        }
        if changed.changed().await.is_err() {
            return;
        }
    }
}

/// Pausing admission leaves the last applied map and verified deadlines
/// available to existing sessions.
#[derive(Debug, Default)]
struct AdmissionState {
    paused: bool,
    verified: Option<VerifiedSessionMap>,
}

#[derive(Debug, Default)]
pub(crate) struct SessionAdmission(RwLock<AdmissionState>);

#[derive(Debug)]
struct VerifiedSessionMap {
    version: u64,
    own_not_after: Option<u64>,
    policy_not_after: Option<u64>,
    peer_not_after: BTreeMap<NodeId, u64>,
}

impl SessionAdmission {
    pub(crate) fn pause(&self) {
        write(&self.0).paused = true;
    }

    #[cfg(test)]
    pub(crate) fn is_paused(&self) -> bool {
        let s = read(&self.0);
        s.paused || s.verified.is_none()
    }

    pub(crate) fn resume_after(&self, version: u64, lock: &crate::lock::NetworkLock) {
        let mut state = write(&self.0);
        state.paused = false;
        state.verified = Some(VerifiedSessionMap {
            version,
            own_not_after: lock.own_not_after(),
            policy_not_after: lock.policy_not_after(),
            peer_not_after: lock.peer_session_deadlines(),
        });
    }

    fn check(&self, applied: &Netmap, peer: NodeId, now: u64) -> Result<(), SessionError> {
        let state = read(&self.0);
        if state.paused {
            return Err(SessionError::LockPaused);
        }
        // The session layer receives maps asynchronously. It must not use the
        // deadlines from a different map, even when admission was already open.
        let verified = state
            .verified
            .as_ref()
            .filter(|verified| verified.version == applied.version)
            .ok_or(SessionError::LockPaused)?;
        Self::check_deadlines(verified, applied.self_node.key, peer, now)
    }

    /// Checks only the last verified deadlines for a new stream on an existing
    /// connection, ignoring the pause state and map version transitions.
    fn check_stream(&self, self_key: NodeId, peer: NodeId, now: u64) -> Result<(), SessionError> {
        let state = read(&self.0);
        let Some(verified) = state.verified.as_ref() else {
            return Ok(());
        };
        Self::check_deadlines(verified, self_key, peer, now)
    }

    fn check_deadlines(
        verified: &VerifiedSessionMap,
        self_key: NodeId,
        peer: NodeId,
        now: u64,
    ) -> Result<(), SessionError> {
        if verified.policy_not_after.is_some_and(|until| now >= until) {
            return Err(SessionError::PolicyExpired);
        }
        if verified
            .own_not_after
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(SessionError::GrantExpired(self_key));
        }
        if verified
            .peer_not_after
            .get(&peer)
            .is_some_and(|&deadline| now >= deadline)
        {
            return Err(SessionError::GrantExpired(peer));
        }
        Ok(())
    }
}

/// The applied network map, shared with the TLS handshake filter.
#[derive(Debug)]
struct NetmapView {
    current: RwLock<Option<Arc<Netmap>>>,
    version: AtomicU64,
    admission: Option<Arc<SessionAdmission>>,
    /// Refuses the peers of other networks once their time is over, which the
    /// map itself shows a moment later.
    foreign: Option<Arc<ForeignPeers>>,
    /// Sends every applied version, so a dial can wait for a map to land.
    changed: watch::Sender<u64>,
}

impl Default for NetmapView {
    fn default() -> Self {
        Self {
            current: RwLock::new(None),
            version: AtomicU64::new(0),
            admission: None,
            foreign: None,
            changed: watch::channel(0).0,
        }
    }
}

impl NetmapView {
    fn current(&self) -> Option<Arc<Netmap>> {
        read(&self.current).clone()
    }

    fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    fn check_new_session(&self, peer: &NodeKey, now: u64) -> Result<(), SessionError> {
        if let Some(admission) = &self.admission {
            let applied = read(&self.current);
            let applied = applied.as_deref().ok_or(SessionError::LockPaused)?;
            let peer = NodeId::from_bytes(*peer);
            admission.check(applied, peer, now)?;
            if !applied.peers.iter().any(|entry| entry.key == peer) {
                return Err(SessionError::PeerUnknown(peer));
            }
        }
        Ok(())
    }

    fn check_new_stream(
        &self,
        self_key: &NodeKey,
        peer: &NodeKey,
        now: u64,
    ) -> Result<(), SessionError> {
        if let Some(admission) = &self.admission {
            admission.check_stream(
                NodeId::from_bytes(*self_key),
                NodeId::from_bytes(*peer),
                now,
            )?;
        }
        Ok(())
    }

    /// The peer entry and its public identity, both from one map snapshot.
    fn peer_with_info(&self, key: &NodeKey) -> Option<(Peer, PeerInfo)> {
        let peer = self.peer(key)?;
        let info = PeerInfo::from_peer(&peer);
        Some((peer, info))
    }

    fn peer(&self, key: &NodeKey) -> Option<Peer> {
        self.current()?
            .peers
            .iter()
            .find(|peer| peer.key.as_bytes() == key)
            .filter(|peer| {
                !self
                    .foreign
                    .as_ref()
                    .is_some_and(|foreign| foreign.refuses(peer))
            })
            .cloned()
    }

    /// True for a map that changes nothing. Foreign peers are dropped, and may
    /// come back, without a new version.
    fn is_repeated(&self, map: &Netmap) -> bool {
        let version = self.version();
        let foreign = |map: &Netmap| map.peers.iter().filter(|peer| peer.shared).count();
        map.version < version
            || (map.version == version
                && self
                    .current()
                    .is_none_or(|current| foreign(&current) == foreign(map)))
    }

    fn store(&self, map: Arc<Netmap>) {
        let version = map.version;
        *write(&self.current) = Some(map);
        self.version.store(version, Ordering::Release);
        self.changed.send_replace(version);
    }

    /// Waits until a map newer than `after` is applied. False on timeout.
    async fn wait_newer(&self, after: u64, wait: Duration) -> bool {
        let mut changed = self.changed.subscribe();
        let deadline = Instant::now() + wait;
        loop {
            if *changed.borrow_and_update() > after {
                return true;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let received = tokio::select! {
                _ = tokio::time::sleep(remaining) => return false,
                received = changed.changed() => received,
            };
            if received.is_err() {
                return false;
            }
        }
    }
}

impl PeerFilter for NetmapView {
    fn allows(&self, key: &NodeKey) -> bool {
        // The TLS handshake must already refuse a peer that is not in the map,
        // not just the streams it would open afterwards.
        if self.admission.is_some() {
            self.check_new_session(key, unix_now()).is_ok()
        } else {
            self.peer(key).is_some()
        }
    }
}

#[cfg(feature = "router")]
type AcceptViaHandler = fn(
    Arc<Inner>,
    PeerConn,
    Arc<ConnectionState>,
    Proto,
    u16,
    ViaTarget,
    OpeningStream,
) -> Pin<Box<dyn Future<Output = ()> + Send>>;

#[cfg(feature = "router")]
fn accept_via_boxed(
    inner: Arc<Inner>,
    conn: PeerConn,
    state: Arc<ConnectionState>,
    proto: Proto,
    port: u16,
    target: ViaTarget,
    streams: OpeningStream,
) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(async move {
        inner
            .accept_via(conn, state, proto, port, target, streams)
            .await;
    })
}

/// A stream that was just accepted.
type NewStream = (SendStream, RecvStream, DialGuard);
/// A place among the opening streams of the connection and one among those of
/// the node.
type StreamPlace = (OwnedSemaphorePermit, OwnedSemaphorePermit);
/// The wait for a place, see [Inner::stream_place].
type StreamPlaceWait = Pin<Box<dyn Future<Output = Option<StreamPlace>> + Send>>;
/// A stream a peer opened, with its place.
type OpeningStream = (SendStream, RecvStream, StreamPlace);

struct Inner {
    self_key: NodeKey,
    transport: Arc<dyn PeerTransport>,
    netmap: Arc<NetmapView>,
    tcp_listeners: Mutex<HashMap<u16, TcpSlot>>,
    udp_listeners: Mutex<HashMap<u16, UdpSlot>>,
    connections: Mutex<Connections>,
    /// The connection attempt round running for each peer, if any.
    dial_rounds: Mutex<HashMap<NodeKey, DialRound>>,
    streams: Arc<StreamRegistry>,
    /// See [limit_local_sockets].
    local_sockets: Arc<Semaphore>,
    /// See [limit_connections].
    max_connections: usize,
    /// See [MAX_OPENING_STREAMS].
    opening_streams: Arc<Semaphore>,
    /// See [MAX_ICMP_ECHOES].
    #[cfg(feature = "daemon")]
    icmp_echoes: Arc<Semaphore>,
    /// The name lookups of other nodes in progress here.
    #[cfg(feature = "daemon")]
    lookups: lookup::Served,
    events: Arc<EventSink>,
    udp_drop_reporter: Arc<OnceLock<UdpDropReporter>>,
    opened_connections: AtomicU64,
    next_generation: AtomicU64,
    closed: AtomicBool,
    #[cfg(feature = "daemon")]
    router_ranges: OnceLock<Arc<[latchet_proto::ip::Ipv4Cidr]>>,
    /// True when this node serves VIA requests as a router; the second gate next
    /// to the policy that compiles the routes.
    router_enabled: AtomicBool,
    /// Routers of a route with standby routers whose last request failed, with
    /// when each was last probed. They go to the end of the order until a
    /// request or a probe through them succeeds.
    failed_routers: Mutex<Vec<(NodeId, Instant)>>,
    /// Installed lazily when `set_router(true)` is called so binaries that never
    /// enable the router role dead-strip the router-serving implementation under LTO.
    #[cfg(feature = "router")]
    router_handler: RwLock<Option<AcceptViaHandler>>,
    /// True while connections without a flow are closed instead of left to
    /// the idle timeout, which is how a node in the background stays quiet.
    close_idle: AtomicBool,
    /// True while the node is paused in silent mode: outbound dials and
    /// inbound peer connections are refused while listeners remain intact.
    paused: AtomicBool,
    /// Map version this layer started on, for the first-dial wait.
    map_version_at_start: u64,
    /// When this layer started, so only a fresh node waits for a map push.
    started_at: Instant,
    /// Per-source admission of routed requests, initialized lazily on first routed request.
    #[cfg(feature = "router")]
    router_limiter: OnceLock<Arc<SourceLimiter>>,
    /// Per-source admission of routed ICMP echo requests (20/s per source).
    #[cfg(feature = "daemon")]
    icmp_limiter: OnceLock<Arc<SourceLimiter>>,
    /// The cross-organization gate, present only on a connector running the
    /// cross-organization mode. The policy route stays in force beside it.
    #[cfg(feature = "cross-org")]
    cross_org: RwLock<Option<Arc<crate::cross_org::CrossOrgGate>>>,
    /// True from the start of a graceful shutdown: no new connections or
    /// streams are accepted while the remaining ones flush.
    stopping: AtomicBool,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The node's data plane when one was given to new_on: the thread the
    /// layer's own tasks run on. Keeping it here keeps the thread alive for
    /// the layer's lifetime.
    plane: Option<Arc<crate::dataplane::DataPlane>>,
    /// The Tokio runtime handle captured when the layer started, so drop paths
    /// and synchronous callers never depend on an ambient thread-local runtime.
    runtime: tokio::runtime::Handle,
}

/// What a graceful shutdown delivered before its deadline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    /// Streams whose data the peer had not acknowledged when the deadline
    /// expired, and whose connections were therefore closed with data in
    /// flight.
    pub unacknowledged_streams: usize,
    /// Bytes the application had written on those streams. A stream that was
    /// partly acknowledged cannot report the exact boundary, so everything
    /// written on it is counted: this is an upper bound on what was lost.
    pub undelivered_bytes: u64,
}

/// Detailed per-peer QUIC path statistics returned on demand to probe builds.
#[cfg(feature = "transport-probe")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerTransportStats {
    /// Minimum RTT observed by QUIC on this connection, in microseconds.
    pub rtt_min_us: u64,
    /// Smoothed RTT reported by QUIC, in microseconds.
    pub rtt_smoothed_us: u64,
    /// Latest reconstructed RTT sample from QUIC's estimator, in microseconds.
    pub rtt_latest_est_us: u64,
    /// Smoothed RTT jitter (RFC 3550 EWMA over RTT sample differences), in microseconds.
    pub rtt_jitter_us: u64,
    /// Bytes currently in flight at the end of the latest ACK batch.
    pub bytes_in_flight: u64,
    /// Current congestion window in bytes.
    pub cwnd_bytes: u64,
    /// Cumulative congestion events counted by QUIC.
    pub congestion_events: u64,
    /// Cumulative QUIC packets transmitted.
    pub sent_packets: u64,
    /// Cumulative QUIC packets declared lost.
    pub lost_packets: u64,
    /// Cumulative QUIC bytes declared lost.
    pub lost_bytes: u64,
    /// Cumulative QUIC bytes acknowledged by the peer.
    pub acked_bytes: u64,
    /// BBR delivery rate estimate in bits per second.
    pub bbr_delivery_bps: u64,
    /// Cumulative UDP payload bytes sent by the QUIC endpoint.
    pub udp_tx_bytes: u64,
    /// Cumulative UDP datagrams sent by the QUIC endpoint.
    pub udp_tx_datagrams: u64,
    /// Cumulative UDP transmit I/O calls.
    pub udp_tx_ios: u64,
    /// Cumulative UDP payload bytes received by the QUIC endpoint.
    pub udp_rx_bytes: u64,
    /// Cumulative UDP datagrams received by the QUIC endpoint.
    pub udp_rx_datagrams: u64,
    /// Cumulative UDP receive I/O calls.
    pub udp_rx_ios: u64,
    /// Cumulative ACK frames received from the peer.
    pub acks_rx: u64,
    /// Cumulative ACK frames sent to the peer.
    pub acks_tx: u64,
    /// Current QUIC UDP payload MTU.
    pub current_mtu: u16,
    /// Number of MTU black holes detected by QUIC.
    pub black_holes_detected: u64,
    /// BBR phase (`0` Startup, `1` Drain, `2` ProbeBw, `3` ProbeRtt, `4`
    /// ProbeBw at a policed rate).
    pub bbr_mode: u8,
    /// Policed rate the window follows, in bits per second; 0 when none.
    pub policed_bw_bps: u64,
}

/// The stream layer of one node.
///
/// Build it once, keep the returned handle in an Arc, and use it for every
/// listen, dial and network map update. Dropping the handle closes the layer.
pub struct SessionLayer {
    inner: Arc<Inner>,
}

impl SessionLayer {
    /// A place for a local socket that a peer makes this node open, or none
    /// when its peers have enough of them.
    pub fn local_socket(&self) -> Option<LocalSocket> {
        self.inner.local_socket()
    }

    pub(crate) fn set_udp_drop_reporter(&self, reporter: UdpDropReporter) {
        let _ = self.inner.udp_drop_reporter.set(reporter);
    }

    /// Build the layer on top of the QUIC transport for 'socket'.
    ///
    /// The receiver carries the network map from the control client; the value
    /// it already holds is applied before the first connection can arrive, and
    /// every later value is enforced as soon as it appears.
    ///
    /// Must be called from a tokio runtime: the layer spawns the task that
    /// accepts connections and the task that watches the network map.
    pub fn new(
        identity: Arc<Identity>,
        socket: Arc<PeerSocket>,
        netmap_rx: watch::Receiver<Arc<Netmap>>,
    ) -> Result<Arc<Self>, SessionError> {
        Self::new_on(identity, socket, netmap_rx, None)
    }

    /// Builds the layer with an explicit quinn runtime and a plane to run on.
    ///
    /// With a data plane the layer's own tasks (the map watcher, the accept
    /// loop, and every connection, stream and keepalive task spawned later)
    /// run on that plane instead of the caller's runtime; the quinn runtime
    /// keeps the engine's drivers and timers there too. The application's
    /// handles stay ordinary tokio primitives and keep working on whatever
    /// runtime the caller runs them on.
    pub fn new_on(
        identity: Arc<Identity>,
        socket: Arc<PeerSocket>,
        netmap_rx: watch::Receiver<Arc<Netmap>>,
        plane: Option<Arc<crate::dataplane::DataPlane>>,
    ) -> Result<Arc<Self>, SessionError> {
        Self::new_on_with_admission(identity, socket, netmap_rx, plane, None, None)
    }

    pub(crate) fn new_on_with_admission(
        identity: Arc<Identity>,
        socket: Arc<PeerSocket>,
        netmap_rx: watch::Receiver<Arc<Netmap>>,
        plane: Option<Arc<crate::dataplane::DataPlane>>,
        admission: Option<Arc<SessionAdmission>>,
        foreign: Option<Arc<ForeignPeers>>,
    ) -> Result<Arc<Self>, SessionError> {
        let view = Arc::new(NetmapView {
            admission,
            foreign,
            ..NetmapView::default()
        });
        let allowed: Arc<dyn PeerFilter> = view.clone();
        let quinn_runtime = plane.as_ref().map(|plane| plane.quinn_runtime());
        let transport =
            Transport::new_on(identity.clone(), socket.clone(), allowed, quinn_runtime)?;
        let layer = Self::start_on(
            identity.node_key(),
            Arc::new(QuinnTransport::new(transport)),
            view,
            netmap_rx,
            plane,
        )?;
        // The path layer may only treat direct QUIC as a sign of life once the
        // engine authenticated it; the socket reads that progress from here.
        // Weak, so the socket does not keep the layer alive.
        let inner = Arc::downgrade(&layer.inner);
        socket.set_frames_query(Arc::new(move |peer| inner.upgrade()?.frames_received(peer)));
        Ok(layer)
    }

    /// Build the layer on top of another [PeerTransport].
    ///
    /// The implementation is responsible for authenticating both ends of every
    /// connection it hands over; the layer still checks each stream against the
    /// network map.
    pub fn with_transport(
        self_key: NodeKey,
        transport: Arc<dyn PeerTransport>,
        netmap_rx: watch::Receiver<Arc<Netmap>>,
    ) -> Result<Arc<Self>, SessionError> {
        Self::start(
            self_key,
            transport,
            Arc::new(NetmapView::default()),
            netmap_rx,
        )
    }

    fn start(
        self_key: NodeKey,
        transport: Arc<dyn PeerTransport>,
        netmap: Arc<NetmapView>,
        netmap_rx: watch::Receiver<Arc<Netmap>>,
    ) -> Result<Arc<Self>, SessionError> {
        Self::start_on(self_key, transport, netmap, netmap_rx, None)
    }

    /// Like start, with an optional data plane to run the layer's tasks on.
    fn start_on(
        self_key: NodeKey,
        transport: Arc<dyn PeerTransport>,
        netmap: Arc<NetmapView>,
        mut netmap_rx: watch::Receiver<Arc<Netmap>>,
        plane: Option<Arc<crate::dataplane::DataPlane>>,
    ) -> Result<Arc<Self>, SessionError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| SessionError::NoRuntime)?;
        let (events, forwarder) = EventSink::new(&runtime);
        // The map the control client already holds must be in force before any
        // connection or stream is judged.
        let initial = netmap_rx.borrow_and_update().clone();
        let map_version_at_start = initial.version;
        let layer = Arc::new(Self {
            inner: Arc::new(Inner {
                plane: plane.clone(),
                runtime: runtime.clone(),
                self_key,
                transport: transport.clone(),
                netmap,
                map_version_at_start,
                started_at: Instant::now(),
                tcp_listeners: Mutex::new(HashMap::new()),
                udp_listeners: Mutex::new(HashMap::new()),
                connections: Mutex::default(),
                dial_rounds: Mutex::new(HashMap::new()),
                local_sockets: Arc::new(Semaphore::new(LOCAL_SOCKETS.load(Ordering::Relaxed))),
                max_connections: CONNECTIONS.load(Ordering::Relaxed),
                opening_streams: Arc::new(Semaphore::new(MAX_OPENING_STREAMS)),
                #[cfg(feature = "daemon")]
                icmp_echoes: Arc::new(Semaphore::new(MAX_ICMP_ECHOES)),
                #[cfg(feature = "daemon")]
                lookups: lookup::Served::default(),
                streams: Arc::new(StreamRegistry::default()),
                events,
                udp_drop_reporter: Arc::default(),
                opened_connections: AtomicU64::new(0),
                next_generation: AtomicU64::new(0),
                closed: AtomicBool::new(false),
                #[cfg(feature = "daemon")]
                router_ranges: OnceLock::new(),
                router_enabled: AtomicBool::new(false),
                failed_routers: Mutex::new(Vec::new()),
                #[cfg(feature = "router")]
                router_handler: RwLock::new(None),
                close_idle: AtomicBool::new(false),
                paused: AtomicBool::new(false),
                #[cfg(feature = "router")]
                router_limiter: OnceLock::new(),
                #[cfg(feature = "daemon")]
                icmp_limiter: OnceLock::new(),
                #[cfg(feature = "cross-org")]
                cross_org: RwLock::new(None),
                stopping: AtomicBool::new(false),
                tasks: Mutex::new(Vec::new()),
            }),
        });

        layer.inner.apply_netmap(&initial)?;

        // The futures are boxed so one closure can spawn both: the watcher's
        // future and the accept loop's differ in type.
        let spawn = |future: Pin<Box<dyn Future<Output = ()> + Send>>| match plane.as_ref() {
            Some(plane) => plane.spawn_task(future),
            None => runtime.spawn(future),
        };
        let inner = layer.inner.clone();
        let watcher = spawn(Box::pin(async move {
            loop {
                if netmap_rx.changed().await.is_err() || inner.is_closed() {
                    return;
                }
                let map = netmap_rx.borrow_and_update().clone();
                if let Err(error) = inner.apply_netmap(&map) {
                    debug!(error = %error, "rejected a network map update");
                }
            }
        }));
        let inner = layer.inner.clone();
        let acceptor = spawn(Box::pin(async move { inner.accept_loop(transport).await }));
        lock(&layer.inner.tasks).extend([watcher, acceptor, forwarder]);
        Ok(layer)
    }

    /// Publish a TCP port on this node.
    ///
    /// Only a port published here is reachable from peers; the protocol's
    /// publication check is exactly this registry.
    pub fn listen_tcp(&self, port: u16) -> Result<TcpListener, SessionError> {
        self.inner.listen_tcp(port, None)
    }

    pub(crate) fn listen_backend(
        &self,
        port: u16,
        target: crate::services::LocalTarget,
    ) -> Result<TcpListener, SessionError> {
        self.inner.listen_tcp(port, Some(target))
    }

    /// Publish every TCP port of the loopback interface that has no listener of
    /// its own. The policy still decides who may reach which port.
    #[cfg(feature = "daemon")]
    pub(crate) fn listen_any_tcp(&self) -> Result<TcpListener, SessionError> {
        self.inner.listen_any_tcp()
    }

    /// Publish a UDP port on this node.
    pub fn listen_udp(&self, port: u16) -> Result<UdpListener, SessionError> {
        self.inner.listen_udp(port)
    }

    /// Open a TCP connection to 'port' on 'peer'.
    pub async fn dial_tcp(&self, peer: NodeId, port: u16) -> Result<TcpStream, SessionError> {
        self.inner.dial_tcp(peer, port, true).await
    }

    pub(crate) async fn dial_replica(
        &self,
        peer: NodeId,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        self.inner.dial_tcp(peer, port, false).await
    }

    /// Open a UDP association to 'port' on 'peer'.
    pub async fn associate_udp(
        &self,
        peer: NodeId,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        self.inner.associate_udp(peer, port).await
    }

    /// Starts or stops serving routed requests to external targets.
    ///
    /// Without it the node answers every VIA request with "port not published":
    /// serving routes needs the node's own opt-in beside the policy that
    /// compiled the routes. Switching off takes effect for the next request.
    #[cfg(feature = "router")]
    pub fn set_router(&self, enabled: bool) {
        if enabled {
            *write(&self.inner.router_handler) = Some(accept_via_boxed);
        }
        self.inner.router_enabled.store(enabled, Ordering::Release);
    }

    /// True when this node serves routed requests.
    pub fn is_router(&self) -> bool {
        self.inner.router_enabled.load(Ordering::Acquire)
    }

    /// True while a router of a route with standby routers is remembered as
    /// failed: requests try the route's other routers first.
    pub fn router_failed(&self, router: NodeId) -> bool {
        self.inner.router_is_failed(router)
    }

    #[cfg(feature = "daemon")]
    pub(crate) fn restrict_router(&self, ranges: Arc<[latchet_proto::ip::Ipv4Cidr]>) {
        let _ = self.inner.router_ranges.set(ranges);
    }

    /// True when the layer's own tasks and the QUIC engine run on a dedicated
    /// data plane thread instead of the caller's runtime.
    pub fn on_data_plane(&self) -> bool {
        self.inner.plane.is_some()
    }

    /// Installs the cross-organization gate.
    ///
    /// Called once at startup by a connector; the gate then watches its
    /// directory and every routed request is additionally judged by it.
    #[cfg(feature = "cross-org")]
    pub fn enable_cross_org(&self, gate: Arc<crate::cross_org::CrossOrgGate>) {
        *self
            .inner
            .cross_org
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(gate);
    }

    /// The cross-organization gate, when this node runs the mode.
    #[cfg(feature = "cross-org")]
    pub fn cross_org_gate(&self) -> Option<Arc<crate::cross_org::CrossOrgGate>> {
        self.inner
            .cross_org
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) async fn dial_tcp_to(
        &self,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        match self.inner.route_for_ip(ip, Proto::Tcp, port)? {
            IpDestination::Router(via) => self.dial_tcp_via(via, ViaTarget::Ip(ip), port).await,
        }
    }

    pub(crate) async fn associate_udp_to(
        &self,
        ip: Ipv4Addr,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        match self.inner.route_for_ip(ip, Proto::Udp, port)? {
            IpDestination::Router(via) => {
                self.associate_udp_via(via, ViaTarget::Ip(ip), port).await
            }
        }
    }

    pub(crate) async fn dial_tcp_to_v6(
        &self,
        ip: std::net::Ipv6Addr,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        let peer = self.inner.peer_for_ip6(ip, port)?;
        self.dial_tcp(peer, port).await
    }

    pub(crate) async fn associate_udp_to_v6(
        &self,
        ip: std::net::Ipv6Addr,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        let peer = self.inner.peer_for_ip6(ip, port)?;
        self.associate_udp(peer, port).await
    }

    /// Open a TCP connection to an external target through a router node.
    pub async fn dial_tcp_via(
        &self,
        router: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        self.inner.dial_tcp_via(router, target, port).await
    }

    /// Open a TCP connection to an external target through an explicit list of
    /// routers in order, using `via_failover` when multiple routers are given.
    pub(crate) async fn dial_tcp_via_routers(
        &self,
        routers: &[NodeId],
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        self.inner.dial_tcp_via_routers(routers, target, port).await
    }

    /// Open a TCP connection through whichever route of this node matches.
    ///
    /// The local proxy uses it: a target that no route covers is refused instead
    /// of being connected from the host's own network stack.
    pub async fn dial_tcp_via_any(
        &self,
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        self.inner.dial_tcp_via_any(target, port).await
    }

    /// Open a UDP association to an external target through a router node.
    pub async fn associate_udp_via(
        &self,
        router: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        self.inner.associate_udp_via(router, target, port).await
    }

    /// Open a UDP association to an external target through an explicit list of
    /// routers in order, using `via_failover` when multiple routers are given.
    pub(crate) async fn associate_udp_via_routers(
        &self,
        routers: &[NodeId],
        target: ViaTarget,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        self.inner
            .associate_udp_via_routers(routers, target, port)
            .await
    }

    /// Round trip a cheap PING stream to 'peer'.
    ///
    /// This opens the connection if there is none; it is also what the keepalive
    /// uses.
    pub async fn ping(&self, peer: NodeId) -> Result<(), SessionError> {
        self.inner.ping(peer).await
    }

    /// Sends one unprivileged ICMP echo to an external target through a router node.
    ///
    /// Fails locally without opening a stream when no route for `router`
    /// permits `icmp` to `target`.
    #[cfg(feature = "routed-icmp")]
    pub async fn icmp_echo_via(
        &self,
        router: NodeId,
        target: ViaTarget,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpEchoOutcome, SessionError> {
        match self
            .inner
            .icmp_probe_via(router, target, id, seq, None, payload)
            .await?
        {
            crate::sys::IcmpProbeOutcome::Reply { rtt, payload } => {
                Ok(crate::sys::IcmpEchoOutcome { rtt, payload })
            }
            crate::sys::IcmpProbeOutcome::TimeExceeded { .. } => Err(SessionError::Unreachable),
        }
    }

    /// Sends one unprivileged ICMP echo to an external target through an
    /// explicit list of routers in order, using `via_failover` when multiple
    /// routers are given.
    #[cfg(feature = "routed-icmp")]
    pub(crate) async fn icmp_echo_via_routers(
        &self,
        routers: &[NodeId],
        target: ViaTarget,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpEchoOutcome, SessionError> {
        match self
            .inner
            .icmp_probe_via_routers(routers, target, id, seq, None, payload)
            .await?
        {
            crate::sys::IcmpProbeOutcome::Reply { rtt, payload } => {
                Ok(crate::sys::IcmpEchoOutcome { rtt, payload })
            }
            crate::sys::IcmpProbeOutcome::TimeExceeded { .. } => Err(SessionError::Unreachable),
        }
    }

    /// Sends one routed ICMP echo or TTL-limited traceroute probe through `router`.
    #[cfg(feature = "routed-icmp")]
    pub async fn icmp_probe_via(
        &self,
        router: NodeId,
        target: ViaTarget,
        id: u16,
        seq: u16,
        ttl: Option<u8>,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpProbeOutcome, SessionError> {
        self.inner
            .icmp_probe_via(router, target, id, seq, ttl, payload)
            .await
    }

    /// What the layer knows about the connection to 'peer'.
    pub fn path_info(&self, peer: NodeId) -> Option<SessionPath> {
        self.inner.path_info(peer)
    }

    /// Apply a network map immediately.
    ///
    /// A map that fails validation, or whose version is not newer than the
    /// applied one, is ignored. Called by the layer's own watcher; calling it
    /// directly is equivalent and useful when the caller already owns the map.
    pub fn update_netmap(&self, netmap: &Netmap) -> Result<(), SessionError> {
        self.inner.apply_netmap(&Arc::new(netmap.clone()))
    }

    /// The version of the network map currently in force.
    pub fn applied_version(&self) -> u64 {
        self.inner.netmap.version()
    }

    /// The receiver of connection events for the control client's report.
    ///
    /// The channel is bounded; a consumer that falls behind loses the oldest
    /// events, never blocks a stream, and can see how many were lost with
    /// [SessionLayer::dropped_events]. Only one receiver exists: a second call
    /// reports an already closed channel.
    pub fn connection_events(&self) -> mpsc::Receiver<ConnectionEvent> {
        self.inner.events.take_receiver()
    }

    /// How many connection events were dropped because the consumer was slow.
    pub fn dropped_events(&self) -> u64 {
        self.inner.events.dropped()
    }

    /// Counters for status reporting and tests.
    pub fn stats(&self) -> SessionStats {
        SessionStats {
            connections: lock(&self.inner.connections).len(),
            opened_connections: self.inner.opened_connections.load(Ordering::Relaxed),
            streams: self.inner.streams.len(),
        }
    }

    /// Close every connection and stop the layer.
    pub fn close(&self) {
        self.inner.close();
    }

    /// True when the connection to a peer carries open streams or recent
    /// datagrams.
    pub fn has_active_flow(&self, peer: &NodeKey) -> bool {
        self.inner
            .live_connection(peer)
            .is_some_and(|(_, state)| state.is_active())
    }

    /// Current QUIC round trip and packet counts of the connection to a peer.
    pub fn peer_quic_stats(&self, peer: &NodeKey) -> Option<crate::path::multihop::PeerQuicStats> {
        let (conn, _state) = self.inner.live_connection(peer)?;
        let quic = conn.connection();
        let stats = quic.stats();
        let (delivered, measured) = quic
            .congestion_state()
            .into_any()
            .downcast::<crate::transport::bbr::Bbr>()
            .map_or((stats.frame_rx.acks, true), |bbr| bbr.progress());
        let rtt = if measured {
            stats.path.rtt
        } else {
            std::time::Duration::ZERO
        };
        Some(crate::path::multihop::PeerQuicStats {
            rtt_us: u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX),
            delivered,
            data_frames: stats.frame_tx.stream
                + stats.frame_tx.datagram
                + stats.frame_tx.max_data
                + stats.frame_tx.max_stream_data,
            sent_packets: stats.path.sent_packets,
            lost_packets: stats.path.lost_packets,
            acks_rx: stats.frame_rx.acks,
            received_packets: stats.udp_rx.datagrams,
            datagrams: stats.frame_tx.datagram,
        })
    }

    /// Makes the connection to a peer measure its route again.
    pub(crate) fn route_changed(&self, peer: &NodeKey, change: crate::path::RouteChange) {
        if let Some((conn, _state)) = self.inner.live_connection(peer) {
            crate::transport::bbr::route_changed(conn.connection(), change);
        }
    }

    /// Detailed QUIC path statistics for on-demand probe reads.
    #[cfg(feature = "transport-probe")]
    pub fn peer_transport_stats(&self, peer: &NodeKey) -> Option<PeerTransportStats> {
        let (conn, _state) = self.inner.live_connection(peer)?;
        let quic = conn.connection();
        let stats = quic.stats();
        let bbr = quic
            .congestion_state()
            .into_any()
            .downcast::<crate::transport::bbr::Bbr>()
            .ok();
        let probe = bbr.map(|b| b.probe_metrics()).unwrap_or_default();
        Some(PeerTransportStats {
            rtt_min_us: stats.path.min_rtt.as_micros().min(u128::from(u64::MAX)) as u64,
            rtt_smoothed_us: stats.path.rtt.as_micros().min(u128::from(u64::MAX)) as u64,
            rtt_latest_est_us: probe.rtt_latest_est_us,
            rtt_jitter_us: probe.rtt_jitter_us,
            bytes_in_flight: probe.bytes_in_flight,
            cwnd_bytes: stats.path.cwnd,
            congestion_events: stats.path.congestion_events,
            sent_packets: stats.path.sent_packets,
            lost_packets: stats.path.lost_packets,
            lost_bytes: stats.path.lost_bytes,
            acked_bytes: probe.acked_bytes,
            bbr_delivery_bps: probe.delivery_rate_bps,
            udp_tx_bytes: stats.udp_tx.bytes,
            udp_tx_datagrams: stats.udp_tx.datagrams,
            udp_tx_ios: stats.udp_tx.ios,
            udp_rx_bytes: stats.udp_rx.bytes,
            udp_rx_datagrams: stats.udp_rx.datagrams,
            udp_rx_ios: stats.udp_rx.ios,
            acks_rx: stats.frame_rx.acks,
            acks_tx: stats.frame_tx.acks,
            current_mtu: stats.path.current_mtu,
            black_holes_detected: stats.path.black_holes_detected,
            bbr_mode: probe.mode,
            policed_bw_bps: probe.policed_bw_bps,
        })
    }

    /// Closes connections without a flow now and, while this stays on, every
    /// connection whose flow ends, at its next keepalive check.
    pub fn set_close_idle(&self, on: bool) {
        self.inner.close_idle.store(on, Ordering::Release);
        if !on {
            return;
        }
        let idle: Vec<(NodeKey, PeerConn, Arc<ConnectionState>)> = lock(&self.inner.connections)
            .iter()
            .filter(|(_, entry)| !entry.state.is_active())
            .map(|(&peer, entry)| (peer, entry.conn.clone(), entry.state.clone()))
            .collect();
        for (peer, conn, state) in idle {
            if let Some(keepalive) = self.inner.close_idle_connection(&peer, &conn, &state) {
                keepalive.abort();
            }
        }
    }

    /// Pauses or resumes peer session activity without tearing down listeners.
    ///
    /// While paused, cached peer connections are closed and new dials or
    /// accepted peer connections fail immediately so no QUIC keepalive or
    /// handshake packet leaves.
    pub fn set_paused(&self, paused: bool) {
        self.inner.paused.store(paused, Ordering::Release);
        if !paused {
            return;
        }
        let entries: Vec<ConnEntry> = {
            let mut connections = lock(&self.inner.connections);
            let drained = connections.drain_live();
            crate::shrink_map_if_sparse(&mut connections, 16);
            drained
        };
        for entry in entries {
            entry.state.closed.store(true, Ordering::Release);
            entry.conn.close(CLOSE_NO_ERROR, b"");
            entry.task.abort();
            entry.keepalive.abort();
        }
    }

    /// True while silent mode has paused peer session traffic.
    pub fn is_paused(&self) -> bool {
        self.inner.is_paused()
    }

    /// Stops accepting new connections and streams, waits up to `deadline` for
    /// the peers to acknowledge the data already written, then closes every
    /// connection.
    ///
    /// The report says what the deadline left unacknowledged, so a caller can
    /// log or report the loss instead of failing silently. Streams the
    /// application has not closed yet are not waited on: their pumps keep
    /// handing data to the transport until the connections close at the end of
    /// this call.
    pub async fn shutdown(&self, deadline: Duration) -> ShutdownReport {
        self.inner.shutdown(deadline).await
    }

    /// Waits until the transport reports no open connection.
    ///
    /// Bounded by `timeout`: the second half of a graceful stop, after
    /// [SessionLayer::shutdown] closed the connections.
    pub async fn wait_idle(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, self.inner.transport.wait_idle()).await;
    }
}

impl fmt::Debug for SessionLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionLayer")
            .field("self_key", &NodeId::from_bytes(self.inner.self_key).short())
            .field("stats", &self.stats())
            .finish()
    }
}

impl Drop for SessionLayer {
    fn drop(&mut self) {
        self.inner.close();
    }
}

impl Inner {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// True once the layer started a graceful shutdown.
    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    /// True while silent mode has paused peer sessions.
    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    /// True when new connections or streams must be refused: either a graceful
    /// shutdown is flushing the remaining streams or the layer is closed.
    fn refuses_new_work(&self) -> bool {
        self.is_closed() || self.is_stopping()
    }

    /// Stops accepting new work, waits for the peers to acknowledge what is in
    /// flight, then closes the connections.
    async fn shutdown(self: &Arc<Self>, deadline: Duration) -> ShutdownReport {
        self.stopping.store(true, Ordering::Release);
        let deadline_at = Instant::now() + deadline;
        // A stream whose application closed its write side still has data in
        // flight; the peer's acknowledgement is what proves it arrived. Streams
        // the application is still writing are not waited on here: their pumps
        // keep handing data over until the layer closes at the end.
        let waiting: Vec<Arc<StreamShared>> = self
            .streams
            .snapshot()
            .into_iter()
            .filter(|stream| stream.write_closed() && !stream.send_end().is_terminal())
            .collect();
        let flush = async {
            for stream in &waiting {
                stream.wait_send_end().await;
            }
        };
        let _ = tokio::time::timeout_at(deadline_at, flush).await;
        let mut report = ShutdownReport::default();
        for stream in &waiting {
            if stream.send_end() != SendEnd::Acknowledged {
                report.unacknowledged_streams += 1;
                report.undelivered_bytes += stream.bytes_out.load(Ordering::Relaxed);
            }
        }
        self.close();
        report
    }

    // ---------------------------------------------------------------- netmap

    fn apply_netmap(&self, netmap: &Arc<Netmap>) -> Result<(), SessionError> {
        netmap.validate()?;
        if self.netmap.is_repeated(netmap) {
            // Older and repeated maps change nothing; a duplicate must not
            // re-run enforcement.
            return Ok(());
        }
        debug!(
            version = netmap.version,
            peers = netmap.peers.len(),
            "applying a network map"
        );
        self.netmap.store(Arc::clone(netmap));
        self.transport.update_netmap(netmap);
        self.enforce(netmap);
        Ok(())
    }

    /// Enforce a map over every live stream and connection.
    ///
    /// This walks the open streams itself instead of waiting for the next
    /// packet, which is what keeps revocations inside the protocol's five second
    /// budget. Only policy changes revoke an established stream; a port that is
    /// merely no longer published refuses new streams but leaves the open ones
    /// alone, and a peer that left the map drains for a moment first.
    fn enforce(&self, netmap: &Netmap) {
        let mut peers: HashMap<NodeKey, &Peer> = HashMap::with_capacity(netmap.peers.len());
        for peer in &netmap.peers {
            peers.insert(*peer.key.as_bytes(), peer);
        }

        // Classify departed and paused connections in one lock pass so dials
        // and accepts do not stall behind repeated scans of `self.connections`.
        let mut departed: HashMap<NodeKey, (ConnEntry, Vec<Arc<StreamShared>>)> = HashMap::new();
        let mut paused_peers: Vec<NodeKey> = Vec::new();
        {
            let mut connections = lock(&self.connections);
            let mut departed_keys: Vec<NodeKey> = Vec::new();
            for key in connections.keys() {
                match peers.get(key) {
                    None => departed_keys.push(*key),
                    Some(peer) if peer.paused => paused_peers.push(*key),
                    Some(_) => {}
                }
            }
            if !departed_keys.is_empty() {
                departed.reserve(departed_keys.len());
                let mut needs_settle = false;
                for key in departed_keys {
                    if let Some((entry, had_receive_window)) = connections.end_deferred(&key) {
                        needs_settle |= had_receive_window;
                        departed.insert(key, (entry, Vec::new()));
                    }
                }
                if needs_settle {
                    connections.settle();
                }
                crate::shrink_map_if_sparse(&mut connections, 16);
            }
        }

        // A peer that left the map first stops accepting new streams and
        // datagrams; its connection and streams are closed after a short grace
        // so the application can read data and a FIN that already arrived.
        // Mark every departing connection closed before taking the stream
        // snapshot so no newly accepted stream can miss the grace timer.
        for (key, (entry, _)) in &departed {
            debug!(
                peer = %ShortPeer(key),
                version = netmap.version,
                "a peer left the network map; draining its streams for a moment"
            );
            entry.state.closed.store(true, Ordering::Release);
        }

        // Drop cached connections to peers that paused so later dials fail
        // locally with `peer_paused` rather than writing to a closing session.
        for key in paused_peers {
            self.forget_connection(key, None);
        }

        for stream in self.streams.snapshot() {
            let Some(&peer) = peers.get(&stream.peer) else {
                // Only the streams of the connection this map change removed: a
                // peer that registers again during the grace builds a new
                // connection and must not lose its streams to this timer.
                if let Some((entry, streams)) = departed.get_mut(&stream.peer) {
                    if Arc::ptr_eq(&stream.connection, &entry.state) {
                        streams.push(stream);
                    }
                }
                continue;
            };
            // A routed stream is governed by the routes, not by the pair allow
            // lists: a router grants no port itself, and a source needs no
            // allow_out for the router.
            if let Some((target, reached)) = stream.via.as_ref() {
                let still_allowed = match stream.direction {
                    Direction::Accepted => route_allowed_in(
                        netmap.self_node.routes_in.as_deref().unwrap_or_default(),
                        stream.peer_id(),
                        stream.proto,
                        stream.port,
                        target,
                        *reached,
                    ),
                    Direction::Dialed => {
                        route_allowed_out(netmap, stream.peer, stream.proto, stream.port, target)
                            .unwrap_or_default()
                    }
                };
                if !still_allowed {
                    debug!(
                        peer = %ShortPeer(&stream.peer),
                        proto = %stream.proto,
                        port = stream.port,
                        target = %target,
                        version = netmap.version,
                        "revoking a routed stream the new policy no longer covers"
                    );
                    stream.revoke(StreamFailure::PolicyDenied);
                }
                continue;
            }
            match stream.direction {
                Direction::Accepted => {
                    if !peer.allow_in.allows(stream.proto, stream.port) {
                        debug!(
                            peer = %ShortPeer(&stream.peer),
                            proto = %stream.proto,
                            port = stream.port,
                            "revoking an accepted stream the new policy no longer allows"
                        );
                        stream.revoke(StreamFailure::PolicyDenied);
                    } else if !self.is_published(stream.proto, stream.port) {
                        // The port stopped being published locally, but this
                        // stream is already established. Withdrawing a port
                        // only refuses new streams; cutting the ones that are
                        // open would drop data that is already in flight (the
                        // listener is often closed right after the last reply
                        // was written).
                        debug!(
                            peer = %ShortPeer(&stream.peer),
                            proto = %stream.proto,
                            port = stream.port,
                            "an accepted stream outlives its withdrawn local port"
                        );
                    }
                }
                Direction::Dialed => {
                    if !peer.allow_out.allows(stream.proto, stream.port) {
                        stream.revoke(StreamFailure::PolicyDenied);
                    } else if !publishes(peer, stream.proto, stream.port) {
                        // The destination withdrew the port while this stream
                        // was open. New dials are refused by the dial checks;
                        // an established stream keeps its data so a service
                        // that closes its listener right after writing the
                        // reply still delivers it.
                        debug!(
                            peer = %ShortPeer(&stream.peer),
                            proto = %stream.proto,
                            port = stream.port,
                            "a dialled stream outlives the destination's withdrawn port"
                        );
                    }
                }
            }
        }

        for (_, (entry, streams)) in departed {
            let conn = entry.conn;
            drop(self.spawn_on_plane(boxed(async move {
                tokio::time::sleep(DEPARTED_PEER_GRACE).await;
                for stream in streams {
                    stream.revoke(StreamFailure::Unreachable);
                }
                conn.close(CLOSE_PEER_UNKNOWN, b"");
            })));
        }
    }

    /// Record one access decision on a connection this node opened.
    fn record(&self, peer: &NodeKey, proto: Proto, port: u16, kind: ConnectionEventKind) {
        self.record_dir(peer, proto, port, kind, EventDirection::Outbound);
    }

    /// Record one access decision on a connection the peer opened to this node.
    fn record_inbound(&self, peer: &NodeKey, proto: Proto, port: u16, kind: ConnectionEventKind) {
        self.record_dir(peer, proto, port, kind, EventDirection::Inbound);
    }

    fn record_dir(
        &self,
        peer: &NodeKey,
        proto: Proto,
        port: u16,
        kind: ConnectionEventKind,
        dir: EventDirection,
    ) {
        self.events.emit(ConnectionEvent {
            peer: *peer,
            dir,
            proto,
            port,
            kind,
            ts: unix_now(),
        });
    }

    fn is_published(&self, proto: Proto, port: u16) -> bool {
        match proto {
            Proto::Tcp => lock(&self.tcp_listeners).contains_key(&port),
            Proto::Udp => lock(&self.udp_listeners).contains_key(&port),
        }
    }

    // ------------------------------------------------------------- listening

    fn local_socket(&self) -> Option<LocalSocket> {
        let sockets = Arc::clone(&self.local_sockets);
        sockets.try_acquire_owned().ok().map(LocalSocket)
    }

    /// The listener that serves a port: its own one, or else the one that
    /// publishes every port. The first member is its key in the table.
    #[allow(clippy::type_complexity)]
    fn tcp_slot(
        &self,
        port: u16,
    ) -> Option<(
        u16,
        mpsc::Sender<IncomingTcp>,
        Option<(crate::services::LocalTarget, Arc<Semaphore>)>,
    )> {
        let listeners = lock(&self.tcp_listeners);
        if let Some(slot) = listeners.get(&port) {
            return Some((port, slot.tx.clone(), slot.backend.clone()));
        }
        #[cfg(feature = "daemon")]
        if let Some(slot) = listeners.get(&ANY_PORT) {
            if crate::own_ports::is_own(Proto::Tcp, port) {
                return None;
            }
            let (_, permits) = slot.backend.as_ref()?;
            let target = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)).into();
            return Some((
                ANY_PORT,
                slot.tx.clone(),
                Some((target, Arc::clone(permits))),
            ));
        }
        None
    }

    /// Publishes every TCP port that has no listener of its own.
    #[cfg(feature = "daemon")]
    fn listen_any_tcp(self: &Arc<Self>) -> Result<TcpListener, SessionError> {
        let target = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, ANY_PORT));
        self.register_tcp(ANY_PORT, Some(target.into()))
    }

    fn listen_tcp(
        self: &Arc<Self>,
        port: u16,
        target: Option<crate::services::LocalTarget>,
    ) -> Result<TcpListener, SessionError> {
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        self.register_tcp(port, target)
    }

    fn register_tcp(
        self: &Arc<Self>,
        port: u16,
        target: Option<crate::services::LocalTarget>,
    ) -> Result<TcpListener, SessionError> {
        let (tx, incoming) = mpsc::channel(LISTENER_QUEUE);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        {
            let mut listeners = lock(&self.tcp_listeners);
            if listeners.contains_key(&port) {
                return Err(SessionError::PortInUse(port));
            }
            listeners.insert(
                port,
                TcpSlot {
                    tx,
                    generation,
                    backend: target.map(backend_slot),
                },
            );
        }
        Ok(TcpListener {
            port,
            incoming,
            registration: ListenerRegistration {
                inner: self.clone(),
                proto: Proto::Tcp,
                port,
                generation,
            },
        })
    }

    fn listen_udp(self: &Arc<Self>, port: u16) -> Result<UdpListener, SessionError> {
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let (tx, incoming) = mpsc::channel(UDP_QUEUE);
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        {
            let mut listeners = lock(&self.udp_listeners);
            if listeners.contains_key(&port) {
                return Err(SessionError::PortInUse(port));
            }
            listeners.insert(port, UdpSlot { tx, generation });
        }
        Ok(UdpListener {
            port,
            incoming,
            registration: ListenerRegistration {
                inner: self.clone(),
                proto: Proto::Udp,
                port,
                generation,
            },
        })
    }

    /// Stop publishing a port.
    ///
    /// Only new streams are affected: a connection that was accepted while the
    /// port was published keeps running, exactly as a closed listening socket
    /// leaves established connections alone. A network map change is what can
    /// revoke a running stream.
    fn unregister_listener(&self, proto: Proto, port: u16, generation: u64) {
        match proto {
            Proto::Tcp => {
                let mut listeners = lock(&self.tcp_listeners);
                if listeners.get(&port).map(|slot| slot.generation) == Some(generation) {
                    listeners.remove(&port);
                }
            }
            Proto::Udp => {
                let mut listeners = lock(&self.udp_listeners);
                if listeners.get(&port).map(|slot| slot.generation) == Some(generation) {
                    listeners.remove(&port);
                }
            }
        }
    }

    // ------------------------------------------------------------ connections

    async fn accept_loop(self: Arc<Self>, transport: Arc<dyn PeerTransport>) {
        loop {
            if self.refuses_new_work() {
                return;
            }
            match transport.accept().await {
                Ok(conn) => {
                    let _ = self.route_connection(conn, Direction::Accepted);
                }
                Err(TransportError::Closed) => return,
                Err(error) => debug!(error = %error, "rejected an inbound session"),
            }
        }
    }

    /// Keep at most one connection per peer, as the protocol requires.
    ///
    /// When both nodes dial each other at the same time, both connections
    /// complete; the one opened by the lexicographically smaller node key is
    /// kept, so both sides choose the same connection without negotiating.
    fn route_connection(
        self: &Arc<Self>,
        conn: PeerConn,
        direction: Direction,
    ) -> Result<(), SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            conn.close(CLOSE_NO_ERROR, b"");
            return Err(SessionError::Closed);
        }
        let peer = conn.peer();
        let mut connections = lock(&self.connections);
        if let Err(error) = self.netmap.check_new_session(&peer, unix_now()) {
            conn.close(CLOSE_PEER_UNKNOWN, b"");
            return Err(error);
        }
        if let Some(existing) = connections.get(&peer) {
            let keep_new = existing.state.closed.load(Ordering::Acquire)
                || newer_stays(
                    existing.direction,
                    direction,
                    peer < self.self_key,
                    existing.since.elapsed(),
                );
            if !keep_new {
                drop(connections);
                conn.close(CLOSE_DUPLICATE_CONNECTION, b"");
                return Ok(());
            }
        }
        let replaced = connections.end(&peer);
        if direction == Direction::Accepted
            && replaced.is_none()
            && connections.len() >= self.max_connections
        {
            let idle = connections
                .iter()
                .filter_map(|(key, entry)| Some((entry.state.idle_elapsed()?, *key)))
                .max();
            let Some((_, idle)) = idle else {
                drop(connections);
                debug!(peer = %ShortPeer(&peer), "the node has as many connections as it keeps open");
                conn.close(CLOSE_NO_ERROR, b"");
                return Ok(());
            };
            if let Some(entry) = connections.end(&idle) {
                entry.state.closed.store(true, Ordering::Release);
                entry.conn.close(CLOSE_NO_ERROR, b"");
                entry.task.abort();
                entry.keepalive.abort();
            }
        }
        let (udp_flush, flushes) = mpsc::channel(1);
        let state = Arc::new(ConnectionState::with_udp_reporter(
            Some(NodeId::from_bytes(peer)),
            self.udp_drop_reporter.clone(),
            udp_flush,
        ));
        let keepalive = self.spawn_keepalive(conn.clone(), state.clone());
        let task = self.spawn_connection_task(conn.clone(), state.clone(), flushes);
        connections.insert(
            peer,
            ConnEntry {
                conn: conn.clone(),
                receive_window: None,
                send_window: None,
                held: 0,
                direction,
                since: Instant::now(),
                state,
                task,
                keepalive,
            },
        );
        drop(connections);
        self.opened_connections.fetch_add(1, Ordering::Relaxed);
        if let Some(replaced) = replaced {
            replaced.state.closed.store(true, Ordering::Release);
            replaced.conn.close(CLOSE_DUPLICATE_CONNECTION, b"");
            replaced.task.abort();
            replaced.keepalive.abort();
        }
        Ok(())
    }

    fn spawn_connection_task(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        flushes: mpsc::Receiver<oneshot::Sender<()>>,
    ) -> JoinHandle<()> {
        let inner = self.clone();
        self.spawn_on_plane(async move { inner.connection_task(conn, state, flushes).await })
    }

    /// Runs a session task on the layer's data plane when there is one,
    /// falling back to the runtime handle captured at layer start.
    fn spawn_on_plane<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        match self.plane.as_ref() {
            Some(plane) => plane.spawn_task(future),
            None => self.runtime.spawn(future),
        }
    }

    /// The layer's spawner as a shared closure, for the free helper functions
    /// that start the stream pumps and the UDP lifetimes.
    fn spawner(self: &Arc<Self>) -> Spawn {
        let plane = self.plane.clone();
        let runtime = self.runtime.clone();
        Arc::new(move |future: Spawned| match plane.as_ref() {
            Some(plane) => plane.spawn_task(future),
            None => runtime.spawn(future),
        })
    }

    /// One task per connection: accepts the peer's streams and receives
    /// datagrams.
    ///
    /// The keepalive runs in its own task on purpose: awaiting a PING echo here
    /// would stop this task from accepting streams, and if both peers did that at
    /// the same moment neither would ever answer the other's PING.
    async fn connection_task(
        self: Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        mut flushes: mpsc::Receiver<oneshot::Sender<()>>,
    ) {
        let peer = conn.peer();
        let datagrams = conn.max_datagram_size().is_some();
        let mut deadline = None;
        let mut flush = None;
        // The stream accepted last, until there is a place for it.
        let mut waiting: Option<(NewStream, StreamPlaceWait)> = None;
        loop {
            // A graceful shutdown still waits for the peer to take the last data.
            if self.is_closed() || state.closed.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                biased;
                _ = async { tokio::time::sleep_until(deadline.expect("enabled with a deadline")).await }, if deadline.is_some() => {
                    deadline = state.expire_udp(Instant::now());
                }
                place = async { waiting.as_mut().expect("enabled with a stream").1.as_mut().await }, if waiting.is_some() => {
                    if let (Some((stream, _)), Some(place)) = (waiting.take(), place) {
                        self.spawn_stream_task(conn.clone(), state.clone(), stream, place);
                    }
                }
                accepted = conn.accept_bi(), if waiting.is_none() => match accepted {
                    Ok((send, recv)) => {
                        // Held from here on, so that the idle reaper cannot
                        // close the connection before the stream is registered.
                        let guard = DialGuard::new(state.clone());
                        let place: StreamPlaceWait = Box::pin(self.clone().stream_place(conn.clone(), state.clone()));
                        waiting = Some(((send, recv, guard), place));
                    }
                    Err(error) => {
                        debug!(peer = %ShortPeer(&peer), %error, "the peer session ended");
                        break;
                    }
                },
                datagram = conn.read_datagram(), if datagrams => match datagram {
                    Ok(bytes) => {
                        state.note_datagram();
                        state.route_datagram(&bytes, &mut deadline);
                    }
                    Err(TransportError::DatagramTooLarge) => {
                        state.record_udp_drop(UdpDropReason::InvalidFragment, None);
                    }
                    Err(error) => {
                        debug!(
                            peer = %ShortPeer(&peer),
                            %error,
                            "the peer session ended while receiving datagrams"
                        );
                        break;
                    }
                },
                // Answered one pass after it was taken: a datagram may have
                // arrived between finding none above and taking the request.
                _ = std::future::ready(()), if flush.is_some() => flush = None,
                request = flushes.recv() => flush = request,
            }
        }
        state.closed.store(true, Ordering::Release);
        let mut connections = lock(&self.connections);
        let is_current = connections
            .get(&peer)
            .map(|entry| Arc::ptr_eq(&entry.state, &state))
            .unwrap_or(false);
        if is_current {
            // Dropping the entry would only detach the keepalive task, which
            // waits up to one interval; close the connection first so it exits.
            if let Some(entry) = connections.end(&peer) {
                entry.keepalive.abort();
            }
            crate::shrink_map_if_sparse(&mut connections, 16);
        }
        drop(connections);
        // Closing an idle connection is not an error; a broken one is already
        // closed locally by QUIC.
        conn.close(CLOSE_NO_ERROR, b"");
        // Loss and congestion over the session's life tell a slow transfer
        // caused by the network from one caused by this host.
        let stats = conn.connection().stats();
        debug!(
            peer = %ShortPeer(&peer),
            sent_packets = stats.path.sent_packets,
            lost_packets = stats.path.lost_packets,
            lost_bytes = stats.path.lost_bytes,
            congestion_events = stats.path.congestion_events,
            "peer session transport totals"
        );
    }

    fn spawn_stream_task(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        (send, recv, guard): NewStream,
        place: StreamPlace,
    ) {
        let inner = self.clone();
        self.spawn_on_plane(async move {
            inner
                .handle_stream(conn, state, (send, recv, place), guard)
                .await
        });
    }

    /// Waits until the node can take one more stream of this connection, or
    /// answers `None` once the connection has ended.
    ///
    /// The wait is here and not in a task of the stream, so a peer that opens
    /// many streams, or a network with many such peers, does not make this node
    /// hold a task for each.
    async fn stream_place(
        self: Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
    ) -> Option<StreamPlace> {
        let place = async {
            // A peer may open only so many streams per second on one connection;
            // the excess waits instead of being dropped.
            StreamLimiter::acquire(&state.limiter).await;
            let own = Arc::clone(&state.opening_streams).acquire_owned().await;
            let node = Arc::clone(&self.opening_streams).acquire_owned().await;
            own.ok().zip(node.ok())
        };
        tokio::select! {
            biased;
            place = place => place,
            _ = conn.connection().closed() => None,
        }
    }

    /// Gives a connection with a stream its share of the node's windows, see
    /// [Connections::share_windows]. Called after the stream is registered.
    fn widen(&self, state: &Arc<ConnectionState>) {
        if state.wide.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(peer) = state.peer else { return };
        let mut connections = lock(&self.connections);
        connections.widen_peer(*peer.as_bytes(), state);
    }

    /// Keeps an active connection alive with the session PING the protocol
    /// defines.
    ///
    /// QUIC keepalive is disabled below this layer so that idle connections can
    /// time out; this task only works while streams are open or datagrams moved
    /// recently. It is separate from the task that accepts streams: awaiting a
    /// PING echo there would stop this side from answering the peer's PING, and
    /// two peers doing that at once would deadlock until both time out.
    ///
    /// A peer counts as gone only after two attempts in which its echo failed
    /// and it sent no datagram at all, so a congested path cannot close a
    /// connection that is still carrying traffic.
    fn spawn_keepalive(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
    ) -> JoinHandle<()> {
        let inner = self.clone();
        self.spawn_on_plane(boxed(async move {
            let peer = conn.peer();
            let mut ticker = tokio::time::interval(KEEPALIVE_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick of an interval completes immediately; the keepalive
            // must wait a whole interval like every other one.
            ticker.tick().await;
            let mut failures = 0u32;
            loop {
                ticker.tick().await;
                if inner.is_closed() || state.closed.load(Ordering::Acquire) {
                    return;
                }
                if !state.is_active() {
                    let close_for_memory = crate::sys::MEMORY_FIRST
                        && state
                            .idle_elapsed()
                            .is_some_and(|elapsed| elapsed >= MEMORY_FIRST_IDLE_CLOSE);
                    if (inner.close_idle.load(Ordering::Acquire) || close_for_memory)
                        && inner.close_idle_connection(&peer, &conn, &state).is_some()
                    {
                        debug!(peer = %ShortPeer(&peer), "closing a connection without a flow");
                        return;
                    }
                    failures = 0;
                    continue;
                }
                lock(&inner.connections).share_windows_if_due();
                let received_before = datagrams_received(&conn);
                let failed = match tokio::time::timeout(KEEPALIVE_TIMEOUT, ping(&conn)).await {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some("the ping was not answered in time".to_owned()),
                };
                let Some(reason) = failed else {
                    failures = 0;
                    continue;
                };
                // A congested path can delay the echo past the timeout while the
                // peer is perfectly alive. Only a peer that also stopped sending
                // datagrams counts as a failed attempt.
                let received_after = datagrams_received(&conn);
                if received_after != received_before {
                    debug!(
                        peer = %ShortPeer(&peer),
                        %reason,
                        "keepalive was slow, but the peer is still sending"
                    );
                    failures = 0;
                    continue;
                }
                failures = failures.saturating_add(1);
                if failures < KEEPALIVE_FAILURES_BEFORE_CLOSE {
                    debug!(
                        peer = %ShortPeer(&peer),
                        %reason,
                        failures,
                        "keepalive failed, the peer may be gone"
                    );
                    continue;
                }
                debug!(
                    peer = %ShortPeer(&peer),
                    %reason,
                    failures,
                    "keepalive failed repeatedly, closing the session"
                );
                conn.close(CLOSE_NO_ERROR, b"");
                return;
            }
        }))
    }

    /// Atomically marks and removes an idle connection before closing it so a
    /// concurrent dial cannot observe and open a stream on the closing handle.
    fn close_idle_connection(
        &self,
        peer: &NodeKey,
        conn: &PeerConn,
        state: &Arc<ConnectionState>,
    ) -> Option<JoinHandle<()>> {
        let mut connections = lock(&self.connections);
        let is_current = connections
            .get(peer)
            .is_some_and(|entry| Arc::ptr_eq(&entry.state, state));
        if !is_current || state.is_active() {
            return None;
        }
        state.closed.store(true, Ordering::Release);
        let removed = connections.end(peer);
        crate::shrink_map_if_sparse(&mut connections, 16);
        drop(connections);
        conn.close(CLOSE_NO_ERROR, b"");
        removed.map(|entry| entry.keepalive)
    }

    /// The peer's live connection, with the state its stream tasks use.
    /// Frames the QUIC engine authenticated from the peer's live connection.
    ///
    /// The engine counts a frame only after its packet decrypted and was not a
    /// duplicate, so forged or replayed datagrams never move this.
    fn frames_received(&self, peer: &NodeKey) -> Option<u64> {
        let (conn, _state) = self.live_connection(peer)?;
        let frames = conn.connection().stats().frame_rx;
        Some(
            [
                frames.acks,
                frames.ack_frequency,
                frames.crypto,
                frames.connection_close,
                frames.data_blocked,
                frames.datagram,
                u64::from(frames.handshake_done),
                frames.immediate_ack,
                frames.max_data,
                frames.max_stream_data,
                frames.max_streams_bidi,
                frames.max_streams_uni,
                frames.new_connection_id,
                frames.new_token,
                frames.path_challenge,
                frames.path_response,
                frames.ping,
                frames.reset_stream,
                frames.retire_connection_id,
                frames.stream_data_blocked,
                frames.streams_blocked_bidi,
                frames.streams_blocked_uni,
                frames.stop_sending,
                frames.stream,
            ]
            .iter()
            .fold(0u64, |sum, count| sum.wrapping_add(*count)),
        )
    }

    fn live_connection(&self, peer: &NodeKey) -> Option<(PeerConn, Arc<ConnectionState>)> {
        let connections = lock(&self.connections);
        let entry = connections.get(peer)?;
        if entry.state.closed.load(Ordering::Acquire) {
            return None;
        }
        Some((entry.conn.clone(), entry.state.clone()))
    }

    /// The peer's live connection paired with a dial guard acquired under the
    /// connection table lock so idle closure cannot race a new stream open.
    fn live_connection_for_dial(
        &self,
        peer: &NodeKey,
    ) -> Option<(PeerConn, Arc<ConnectionState>, DialGuard)> {
        let connections = lock(&self.connections);
        let entry = connections.get(peer)?;
        if entry.state.closed.load(Ordering::Acquire) {
            return None;
        }
        // Retire only the failed session, keeping accepted streams and
        // concurrent opens alive until they finish.
        if entry.state.stale.load(Ordering::Acquire)
            && entry.state.active_streams.load(Ordering::Acquire) == 0
            && entry.state.pending_dials.load(Ordering::Acquire) == 0
        {
            entry.state.closed.store(true, Ordering::Release);
            entry.conn.close(CLOSE_NO_ERROR, b"");
            return None;
        }
        let guard = DialGuard::new(entry.state.clone());
        Some((entry.conn.clone(), entry.state.clone(), guard))
    }

    /// Holds the first dial until the map that names this node has been pushed.
    ///
    /// The control plane coalesces network map pushes per connection for a few
    /// tens of milliseconds. A dial started in that window can reach a peer
    /// whose map does not contain the dialling node yet, and the peer's path
    /// layer then has no route for the answer. Waiting for the next applied map
    /// costs one push interval on a fresh node and nothing afterwards.
    async fn sync_first_dial(&self) {
        if self.started_at.elapsed() >= FIRST_DIAL_SYNC_WINDOW
            || self.netmap.version() != self.map_version_at_start
        {
            return;
        }
        if self
            .netmap
            .wait_newer(self.map_version_at_start, FIRST_DIAL_MAP_WAIT)
            .await
        {
            tokio::time::sleep(FIRST_DIAL_MAP_SETTLE).await;
        }
    }

    /// The peer's connection, dialling it when there is none.
    ///
    /// Concurrent callers for the same peer share one round of attempts: the
    /// first caller starts it and every caller that arrives while it runs
    /// waits for the same outcome, success or failure. Waiting for the round
    /// one after the other instead would let the last of many callers wait
    /// one full round per caller in front of it. The round is removed before
    /// its outcome is published, so a failure is not remembered: the next
    /// call tries the peer again. Each caller's [DIAL_TIMEOUT] counts from its
    /// own call.
    async fn connection(
        self: &Arc<Self>,
        peer: NodeKey,
    ) -> Result<(PeerConn, Arc<ConnectionState>, DialGuard), SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if self.netmap.peer(&peer).is_some_and(|entry| entry.paused) {
            return Err(SessionError::PeerPaused(NodeId::from_bytes(peer)));
        }
        let called = Instant::now();
        if let Some(found) = self.live_connection_for_dial(&peer) {
            self.netmap
                .check_new_stream(&self.self_key, &peer, unix_now())?;
            return Ok(found);
        }
        self.netmap.check_new_session(&peer, unix_now())?;
        let mut outcome = {
            let mut rounds = lock(&self.dial_rounds);
            // A round whose task ended without publishing (the runtime shut
            // down) is gone; it must not answer for a new one.
            match rounds
                .get(&peer)
                .filter(|round| round.has_changed().is_ok())
            {
                Some(round) => round.clone(),
                None => {
                    let (publish, round) = watch::channel(None);
                    rounds.insert(peer, round.clone());
                    let inner = self.clone();
                    let deadline = called + DIAL_TIMEOUT;
                    drop(self.spawn_on_plane(boxed(async move {
                        let result = inner.dial_round(peer, deadline).await;
                        let mut rounds = lock(&inner.dial_rounds);
                        rounds.remove(&peer);
                        crate::shrink_map_if_sparse(&mut rounds, 16);
                        drop(rounds);
                        publish.send_replace(Some(result.map_err(Arc::new)));
                    })));
                    round
                }
            }
        };
        // The round ends by the deadline of the caller that started it, which
        // is never later than this one's. The grace only lets the round
        // publish its own failure when both deadlines fall together; the bound
        // itself is for a round that cannot finish at all.
        let bound = called + DIAL_TIMEOUT + DIAL_PUBLISH_GRACE;
        let published =
            match tokio::time::timeout_at(bound, outcome.wait_for(Option::is_some)).await {
                Ok(Ok(result)) => result.clone(),
                Ok(Err(_)) => return Err(SessionError::Closed),
                Err(_) => None,
            };
        let result = published
            .or_else(|| outcome.borrow().clone())
            .unwrap_or_else(|| Err(Arc::new(SessionError::Timeout)));
        match result {
            Ok(()) => self
                .live_connection_for_dial(&peer)
                .ok_or(SessionError::Unreachable),
            Err(error) => Err(error.shared_copy()),
        }
    }

    /// One round of connection attempts to a peer, ending by `deadline`.
    async fn dial_round(
        self: &Arc<Self>,
        peer: NodeKey,
        deadline: Instant,
    ) -> Result<(), SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if self.netmap.peer(&peer).is_some_and(|entry| entry.paused) {
            return Err(SessionError::PeerPaused(NodeId::from_bytes(peer)));
        }
        if self.live_connection(&peer).is_some() {
            return Ok(());
        }
        self.netmap.check_new_session(&peer, unix_now())?;
        self.sync_first_dial().await;
        let mut attempt = 0usize;
        let mut last_error = None;
        debug!(peer = %ShortPeer(&peer), "dialling a peer");
        loop {
            if self.refuses_new_work() || self.is_paused() {
                return Err(SessionError::Closed);
            }
            if self.netmap.peer(&peer).is_some_and(|entry| entry.paused) {
                return Err(SessionError::PeerPaused(NodeId::from_bytes(peer)));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(last_error.unwrap_or(SessionError::Timeout));
            }
            self.netmap.check_new_session(&peer, unix_now())?;
            match tokio::time::timeout(remaining, self.transport.connect(peer)).await {
                Ok(Ok(conn)) => {
                    self.route_connection(conn, Direction::Dialed)?;
                    if self.live_connection(&peer).is_some() {
                        return Ok(());
                    }
                    return Err(SessionError::Unreachable);
                }
                Ok(Err(error)) => {
                    debug!(peer = %ShortPeer(&peer), %error, "a dial attempt failed");
                    last_error = Some(SessionError::from(error));
                }
                Err(_) => return Err(SessionError::Timeout),
            }
            let delay = Duration::from_secs(DIAL_BACKOFF_SECS[attempt.min(4)]);
            attempt = attempt.saturating_add(1);
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(last_error.unwrap_or(SessionError::Timeout));
            }
            tokio::time::sleep(delay.min(remaining)).await;
        }
    }

    fn dial_target(&self, peer: NodeKey, proto: Proto, port: u16) -> Result<Peer, SessionError> {
        let entry = self
            .netmap
            .current()
            .and_then(|map| {
                map.peers
                    .iter()
                    .find(|entry| entry.key.as_bytes() == &peer)
                    .cloned()
            })
            .ok_or_else(|| {
                self.record(
                    &peer,
                    proto,
                    port,
                    ConnectionEventKind::DestinationUnreachable,
                );
                SessionError::PeerUnknown(NodeId::from_bytes(peer))
            })?;
        // The destination stays the authority; these checks only fail fast on
        // what this node already knows.
        if !entry.allow_out.allows(proto, port) {
            self.record(&peer, proto, port, ConnectionEventKind::Denied);
            return Err(SessionError::Denied);
        }
        if entry.paused {
            return Err(SessionError::PeerPaused(NodeId::from_bytes(peer)));
        }
        // The destination stays the authority. allow_out and the service
        // state are facts this node can decide locally, but whether the port
        // is published is not: the map is a step behind the target (publish
        // loop, snapshot rebuild interval, push), so a port exposed a moment
        // ago is missing here. The request still goes out and the target
        // answers PortNotPublished from its own listener table; the error the
        // caller sees is the same.
        // A service the publishing node reported unreachable fails here, before
        // any stream is opened: waiting for the destination to reset the stream
        // only costs a round trip and hides the real reason.
        if service_unavailable(&entry, proto, port) {
            return Err(SessionError::ServiceUnavailable);
        }
        Ok(entry)
    }

    /// Writes one dial header and reads the destination's status byte.
    ///
    /// The status has a deadline: a peer that restarted leaves a cached
    /// session that looks idle but can never answer, and without a deadline
    /// every dial would wait on it instead of failing over to a new session.
    /// A reused session gets a shorter one, unless it still serves others: then
    /// only this request is slow, for example because a router waits for a
    /// target that does not answer.
    async fn open_dial_stream(
        conn: &PeerConn,
        header: &[u8],
        reused: bool,
        serves_others: impl Fn() -> bool,
    ) -> Result<(SendStream, RecvStream, StreamStatus), SessionError> {
        let mut opened = None;
        let result = {
            let request = async {
                let stream = conn.open_bi().await;
                let (send, recv) = opened.insert(stream.map_err(|_| SessionError::Unreachable)?);
                send.write_all(header).await.map_err(|error| match error {
                    quinn::WriteError::Stopped(code)
                        if code.into_inner() == u64::from(STREAM_ERROR_NOT_ALLOWED) =>
                    {
                        SessionError::Denied
                    }
                    _ => SessionError::Unreachable,
                })?;
                read_status(recv).await
            };
            tokio::pin!(request);
            let quick = Duration::from_secs(DIAL_STATUS_REUSED_TIMEOUT_SECS);
            let whole = Duration::from_secs(DIAL_STATUS_TIMEOUT_SECS);
            match tokio::time::timeout(if reused { quick } else { whole }, &mut request).await {
                Err(_) if reused && serves_others() => {
                    tokio::time::timeout(whole - quick, request).await
                }
                result => result,
            }
        };
        let error = match (result, opened.take()) {
            (Ok(Ok(status)), Some((send, recv))) => return Ok((send, recv, status)),
            (result, stream) => {
                if let Some((mut send, _)) = stream {
                    let _ = send.reset(VarInt::from_u32(0));
                }
                result.unwrap_or(Err(SessionError::Timeout)).err()
            }
        };
        Err(error.unwrap_or(SessionError::Unreachable))
    }

    /// Drops a cached peer session so the next dial opens a new one. With
    /// `failed`, only when it is still that one: another may have taken its
    /// place and carry streams.
    fn forget_connection(&self, peer: NodeKey, failed: Option<&Arc<ConnectionState>>) {
        let removed = {
            let mut connections = lock(&self.connections);
            let current = connections
                .get(&peer)
                .is_some_and(|entry| failed.is_none_or(|state| Arc::ptr_eq(state, &entry.state)));
            let removed = current.then(|| connections.end(&peer)).flatten();
            if removed.is_some() {
                crate::shrink_map_if_sparse(&mut connections, 16);
            }
            removed
        };
        if let Some(entry) = removed {
            entry.state.closed.store(true, Ordering::Release);
            entry.conn.close(CLOSE_NO_ERROR, b"");
            entry.task.abort();
            entry.keepalive.abort();
        }
    }

    /// Opens a stream for one dial request, retrying once on a new session.
    ///
    /// A session left behind by a peer that restarted carries no traffic and
    /// reports no error, so trusting it would make every dial fail until QUIC
    /// gives up on it. A transport failure here drops the session and the
    /// second attempt dials the peer again.
    async fn open_dial(
        self: &Arc<Self>,
        peer: NodeKey,
        header: Vec<u8>,
        retry_session: bool,
    ) -> Result<
        (
            PeerConn,
            SendStream,
            RecvStream,
            StreamStatus,
            Arc<ConnectionState>,
            DialGuard,
        ),
        SessionError,
    > {
        let mut failed = None;
        for _ in 0..=u8::from(retry_session) {
            if let Some((_, state)) = &failed {
                self.forget_connection(peer, Some(state));
            }
            let reused = self.live_connection(&peer).is_some();
            let (conn, state, mut dial_guard) = self.connection(peer).await?;
            dial_guard.opening_replica = !retry_session;
            let received = datagrams_received(&conn);
            // After one request without an answer, others that only wait for one
            // as well are no reason to keep the session.
            let serves_others = || {
                datagrams_received(&conn) != received
                    && (state.active_streams.load(Ordering::Acquire) > 0
                        || state.pending_dials.load(Ordering::Acquire) > 1
                            && !state.stale.load(Ordering::Acquire))
            };
            let opened = Self::open_dial_stream(&conn, &header, reused, serves_others).await;
            let (send, recv, status) = match opened {
                Ok(found) => found,
                Err(error) => {
                    let denied = matches!(error, SessionError::Denied);
                    if denied || (matches!(error, SessionError::Timeout) && serves_others()) {
                        // One without an answer still makes way for a new
                        // session once the others are done.
                        dial_guard.opening_replica = !denied;
                        return Err(error);
                    }
                    failed = Some((error, state));
                    continue;
                }
            };
            dial_guard.opening_replica = false;
            state.stale.store(false, Ordering::Release);
            return Ok((conn, send, recv, status, state, dial_guard));
        }
        Err(failed.map_or(SessionError::Unreachable, |(error, _)| error))
    }

    // ---------------------------------------------------------------- routes

    /// The routes this node may use, from the applied network map.
    fn routes_out(&self) -> Vec<RouteOut> {
        self.netmap
            .current()
            .and_then(|map| map.self_node.routes_out.clone())
            .unwrap_or_default()
    }

    fn route_for_ip(
        &self,
        ip: Ipv4Addr,
        proto: Proto,
        port: u16,
    ) -> Result<IpDestination, SessionError> {
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let map = self.netmap.current();
        let routes = map
            .as_ref()
            .and_then(|map| map.self_node.routes_out.as_deref())
            .unwrap_or_default();
        select_ip_destination(routes, ip, proto, port)
    }

    fn peer_for_ip6(&self, ip: std::net::Ipv6Addr, port: u16) -> Result<NodeId, SessionError> {
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let map = self.netmap.current();
        map.as_ref()
            .and_then(|map| {
                map.peers
                    .iter()
                    .find(|peer| peer.ip6 == ip)
                    .map(|peer| peer.key)
            })
            .ok_or(SessionError::Unreachable)
    }

    /// The routes this node serves as a router, from the applied network map.
    #[cfg(feature = "router")]
    fn routes_in(&self) -> Vec<RouteIn> {
        self.netmap
            .current()
            .and_then(|map| map.self_node.routes_in.clone())
            .unwrap_or_default()
    }

    fn order_routers(self: &Arc<Self>, mut order: Vec<NodeId>) -> Vec<NodeId> {
        if order.len() > 1 {
            let map = self.netmap.current();
            let (mut ready, waiting): (Vec<NodeId>, Vec<NodeId>) = order
                .into_iter()
                .partition(|router| self.router_ready(map.as_deref(), *router));
            ready.extend(waiting);
            order = ready;
        }
        order
    }

    /// The routers to try for one routed request, in order.
    ///
    /// The named router comes first, then the other routers of each route it
    /// serves that covers the request, in the route's order. Only routers the
    /// policy named for such a route are added, and a route is never left for
    /// a direct connection. Routers that cannot serve now (offline, paused,
    /// router role off, or failed recently) move behind the others but stay in
    /// the list: when every router looks down, trying them is still the only
    /// way to reach the target. `None` for the port means ICMP echo.
    fn router_order(
        self: &Arc<Self>,
        named: NodeId,
        target: &ViaTarget,
        port: Option<(Proto, u16)>,
    ) -> Vec<NodeId> {
        let map = self.netmap.current();
        let routes = map
            .as_ref()
            .and_then(|map| map.self_node.routes_out.as_deref())
            .unwrap_or_default();
        let order = route_candidates(routes, named, target, port);
        self.order_routers(order)
    }

    /// True when the router can take a request now. A router that failed is
    /// probed in the background at most every few seconds, so it returns to
    /// the front of the order once it answers again.
    fn router_ready(self: &Arc<Self>, map: Option<&Netmap>, router: NodeId) -> bool {
        let serving = map
            .and_then(|map| map.peers.iter().find(|peer| peer.key == router))
            .is_some_and(|peer| peer.online && !peer.paused && peer.offers.router());
        let probe = {
            let mut failed = lock(&self.failed_routers);
            match failed.iter_mut().find(|(key, _)| *key == router) {
                None => return serving,
                Some((_, probed)) if serving && probed.elapsed() >= ROUTER_PROBE_INTERVAL => {
                    *probed = Instant::now();
                    true
                }
                Some(_) => false,
            }
        };
        if probe {
            let inner = Arc::clone(self);
            (self.spawner())(Box::pin(async move {
                let answered =
                    tokio::time::timeout(ROUTER_PROBE_INTERVAL, inner.ping(router)).await;
                if matches!(answered, Ok(Ok(()))) {
                    inner.router_answered(router);
                }
            }));
        }
        false
    }

    /// Remembers that a request through the router failed.
    fn router_failed(&self, router: NodeId) {
        let mut failed = lock(&self.failed_routers);
        if failed.iter().any(|(key, _)| *key == router) {
            return;
        }
        if failed.len() == MAX_FAILED_ROUTERS {
            failed.remove(0);
        }
        failed.push((router, Instant::now()));
    }

    /// Forgets a failure once the router served a request or answered a probe.
    fn router_answered(&self, router: NodeId) {
        lock(&self.failed_routers).retain(|(key, _)| *key != router);
    }

    /// True while the router is remembered as failed.
    fn router_is_failed(&self, router: NodeId) -> bool {
        lock(&self.failed_routers)
            .iter()
            .any(|(key, _)| *key == router)
    }

    /// Runs one routed request through the routers in order.
    ///
    /// Every router but the last gets a short deadline, so a router that went
    /// away costs a new request a couple of seconds instead of the full dial
    /// deadlines. A refusal by policy is final: another router of the same
    /// route would refuse it as well. A route with one router keeps the
    /// behaviour of a single attempt.
    async fn via_failover<T, F, Fut>(
        &self,
        order: Vec<NodeId>,
        attempt: F,
    ) -> Result<T, SessionError>
    where
        F: Fn(NodeId) -> Fut,
        Fut: std::future::Future<Output = Result<T, SessionError>>,
    {
        let last_index = order.len().saturating_sub(1);
        let mut last = SessionError::Unreachable;
        for (index, router) in order.into_iter().enumerate() {
            let result = if index == last_index {
                attempt(router).await
            } else {
                tokio::time::timeout(VIA_ATTEMPT_TIMEOUT, attempt(router))
                    .await
                    .unwrap_or(Err(SessionError::Timeout))
            };
            match result {
                Ok(value) => {
                    if last_index > 0 {
                        self.router_answered(router);
                    }
                    return Ok(value);
                }
                Err(error) if last_index > 0 && router_failure(&error) => {
                    debug!(router = %router.short(), %error, "a routed request moves to the next router");
                    self.router_failed(router);
                    last = error;
                }
                Err(error) => return Err(error),
            }
        }
        Err(last)
    }

    /// The local fast-fail check before a routed stream is opened.
    fn check_dial_route(
        &self,
        via: NodeId,
        target: &ViaTarget,
        proto: Proto,
        port: u16,
    ) -> Result<(), SessionError> {
        if let Err(reason) = dial_route(&self.routes_out(), via, target, proto, port) {
            debug!(
                route = reason.as_str(),
                target = %target,
                port,
                "a routed dial is not covered by any route"
            );
            self.record(via.as_bytes(), proto, port, ConnectionEventKind::Denied);
            return Err(SessionError::Denied);
        }
        Ok(())
    }

    /// True while the map in force lets the peer route to the target.
    #[cfg(feature = "router")]
    fn still_routed(
        &self,
        peer: NodeId,
        proto: Proto,
        port: u16,
        target: &ViaTarget,
        reached: Option<IpAddr>,
    ) -> bool {
        let routes = self.routes_in();
        self.netmap
            .peer(peer.as_bytes())
            .is_some_and(|entry| !entry.paused)
            && router::decide(&routes, peer, proto, port, target).is_ok()
            && route_allowed_in(&routes, peer, proto, port, target, reached)
    }

    /// One line for whoever runs a router: which node ran into which limit.
    #[cfg(feature = "router")]
    fn warn_route_limit(&self, source: NodeId, limit: &'static str) {
        if !router::limit_warning_due(source, limit) {
            return;
        }
        let node = self.netmap.peer_with_info(source.as_bytes());
        let node = node.map_or_else(|| source.short(), |(_, info)| info.name.to_string());
        tracing::warn!(%node, limit, "refused a routed request: this node is at a limit");
    }

    /// The addresses the router may contact for one request, after the route
    /// checks and, for a name, after the one resolution.
    #[cfg(feature = "router")]
    async fn route_addresses(
        &self,
        plan: &RoutePlan,
        routes: &[RouteIn],
        src: NodeId,
        proto: Proto,
        port: u16,
    ) -> Result<Vec<std::net::SocketAddr>, StreamStatus> {
        match plan {
            RoutePlan::Ip(ip) => Ok(vec![std::net::SocketAddr::from((*ip, port))]),
            RoutePlan::Host { host, matched } => {
                let addresses = router::resolve(src, host).await.map_err(|reason| {
                    debug!(
                        reason = reason.as_str(),
                        host = %host,
                        "a routed host name could not be resolved"
                    );
                    match reason {
                        router::ResolveError::Busy => {
                            self.warn_route_limit(
                                src,
                                "too many host names are being looked up at once (64 for one node)",
                            );
                            StreamStatus::TargetUnreachable
                        }
                        router::ResolveError::Timeout => StreamStatus::TargetUnreachable,
                        router::ResolveError::Failed => StreamStatus::PolicyDenied,
                    }
                })?;
                Ok(router::filter_addresses(
                    routes, src, proto, port, *matched, &addresses,
                ))
            }
        }
    }

    /// Opens a routed TCP stream through the named router, or through another
    /// router of a route the named one serves when it fails.
    async fn dial_tcp_via(
        self: &Arc<Self>,
        router_node: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        let order = self.router_order(router_node, &target, Some((Proto::Tcp, port)));
        self.via_failover(order, |router| {
            self.dial_tcp_via_one(router, target.clone(), port)
        })
        .await
    }

    async fn dial_tcp_via_routers(
        self: &Arc<Self>,
        routers: &[NodeId],
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        let order = self.order_routers(routers.to_vec());
        self.via_failover(order, |router| {
            self.dial_tcp_via_one(router, target.clone(), port)
        })
        .await
    }

    async fn dial_tcp_via_one(
        self: &Arc<Self>,
        router_node: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let via = *router_node.as_bytes();
        let Some(entry) = self.netmap.peer(&via) else {
            return Err(SessionError::PeerUnknown(router_node));
        };
        self.check_dial_route(router_node, &target, Proto::Tcp, port)?;
        if entry.paused {
            return Err(SessionError::PeerPaused(router_node));
        }
        let header = StreamHeader::TcpConnectVia {
            port,
            target: target.clone(),
        }
        .encode();
        let (conn, send, recv, status, state, _dial_guard) =
            self.open_dial(via, header, true).await?;
        if !status.is_success() {
            reset_dial_stream(send, 0);
            self.record(&via, Proto::Tcp, port, status_kind(status));
            return Err(SessionError::from(status));
        }
        let shared = self.streams.register_via(
            via,
            Proto::Tcp,
            port,
            Direction::Dialed,
            (target, None),
            state,
        );
        self.widen(&shared.connection);
        Ok(TcpStream::new(shared, send, recv, &conn, self.spawner()))
    }

    async fn dial_tcp_via_any(
        self: &Arc<Self>,
        target: ViaTarget,
        port: u16,
    ) -> Result<TcpStream, SessionError> {
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let routes = self.routes_out();
        if let ViaTarget::Ip(ip) = &target {
            let via = router_for_ip(&routes, *ip, Proto::Tcp, port)?.ok_or(SessionError::Denied)?;
            return self.dial_tcp_via(via, target, port).await;
        }
        let mut known = routes
            .iter()
            .filter(|route| self.netmap.peer(route.via.as_bytes()).is_some());
        let first = known.clone().next().map(|route| route.via);
        let mut last = None;
        for route in known.by_ref() {
            let own = std::slice::from_ref(route);
            if dial_route(own, route.via, &target, Proto::Tcp, port).is_err() {
                continue;
            }
            match self.dial_tcp_via(route.via, target.clone(), port).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last = Some(error),
            }
        }
        // Denied only when none of the routers may carry it.
        Err(match (last, first) {
            (Some(error), _) => error,
            (None, Some(via)) => self
                .check_dial_route(via, &target, Proto::Tcp, port)
                .err()
                .unwrap_or(SessionError::Denied),
            (None, None) => SessionError::Denied,
        })
    }

    async fn associate_udp_via(
        self: &Arc<Self>,
        router_node: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        let order = self.router_order(router_node, &target, Some((Proto::Udp, port)));
        self.via_failover(order, |router| {
            self.associate_udp_via_one(router, target.clone(), port)
        })
        .await
    }

    async fn associate_udp_via_routers(
        self: &Arc<Self>,
        routers: &[NodeId],
        target: ViaTarget,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        let order = self.order_routers(routers.to_vec());
        self.via_failover(order, |router| {
            self.associate_udp_via_one(router, target.clone(), port)
        })
        .await
    }

    async fn associate_udp_via_one(
        self: &Arc<Self>,
        router_node: NodeId,
        target: ViaTarget,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let via = *router_node.as_bytes();
        let Some(entry) = self.netmap.peer(&via) else {
            return Err(SessionError::PeerUnknown(router_node));
        };
        self.check_dial_route(router_node, &target, Proto::Udp, port)?;
        if entry.paused {
            return Err(SessionError::PeerPaused(router_node));
        }
        let header = StreamHeader::UdpAssocVia {
            port,
            target: target.clone(),
        }
        .encode();
        let (conn, mut send, mut recv, status, state, _dial_guard) =
            self.open_dial(via, header, true).await?;
        if !status.is_success() {
            let _ = send.reset(VarInt::from_u32(0));
            self.record(&via, Proto::Udp, port, status_kind(status));
            return Err(SessionError::from(status));
        }
        let flow_id = read_varint(&mut recv).await?;
        let (to_local, incoming) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        if !state.insert_flow(true, flow_id, to_local) {
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
            return Err(SessionError::ResourceLimit("too many UDP associations"));
        }
        let shared = self.streams.register_via(
            via,
            Proto::Udp,
            port,
            Direction::Dialed,
            (target, None),
            state.clone(),
        );
        self.widen(&shared.connection);
        let spawn = self.spawner();
        let lifetime = spawn_udp_lifetime(
            send,
            recv,
            shared.clone(),
            state.clone(),
            true,
            flow_id,
            &spawn,
        );
        Ok(UdpAssociation {
            flow_id,
            tx: UdpTx::default(),
            peer: NodeId::from_bytes(via),
            conn: Some(conn),
            incoming: tokio::sync::Mutex::new(incoming),
            shared,
            state,
            dialed: true,
            _lifetime: lifetime,
        })
    }

    // ----------------------------------------------------------------- dial

    async fn dial_tcp(
        self: &Arc<Self>,
        peer: NodeId,
        port: u16,
        retry_session: bool,
    ) -> Result<TcpStream, SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let key = *peer.as_bytes();
        self.dial_target(key, Proto::Tcp, port)?;
        let header = StreamHeader::TcpConnect { port }.encode();
        let (conn, send, recv, status, state, _dial_guard) =
            match self.open_dial(key, header, retry_session).await {
                Ok(found) => found,
                Err(error) => {
                    self.record(
                        &key,
                        Proto::Tcp,
                        port,
                        ConnectionEventKind::DestinationUnreachable,
                    );
                    return Err(error);
                }
            };
        if !status.is_success() {
            reset_dial_stream(send, 0);
            self.record(&key, Proto::Tcp, port, status_kind(status));
            return Err(SessionError::from(status));
        }
        let shared = self
            .streams
            .register(key, Proto::Tcp, port, Direction::Dialed, state);
        self.widen(&shared.connection);
        Ok(TcpStream::new(shared, send, recv, &conn, self.spawner()))
    }

    async fn associate_udp(
        self: &Arc<Self>,
        peer: NodeId,
        port: u16,
    ) -> Result<UdpAssociation, SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if port == 0 {
            return Err(SessionError::InvalidPort);
        }
        let key = *peer.as_bytes();
        self.dial_target(key, Proto::Udp, port)?;
        let header = StreamHeader::UdpAssoc { port }.encode();
        let (conn, mut send, mut recv, status, state, _dial_guard) =
            match self.open_dial(key, header, true).await {
                Ok(found) => found,
                Err(error) => {
                    self.record(
                        &key,
                        Proto::Udp,
                        port,
                        ConnectionEventKind::DestinationUnreachable,
                    );
                    return Err(error);
                }
            };
        if conn.max_datagram_size().is_none() {
            let _ = send.reset(VarInt::from_u32(0));
            self.record(
                &key,
                Proto::Udp,
                port,
                ConnectionEventKind::DestinationUnreachable,
            );
            return Err(SessionError::Unsupported);
        }
        if !status.is_success() {
            let _ = send.reset(VarInt::from_u32(0));
            self.record(&key, Proto::Udp, port, status_kind(status));
            return Err(SessionError::from(status));
        }
        let flow_id = read_varint(&mut recv).await?;
        let (to_local, incoming) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        if !state.insert_flow(true, flow_id, to_local) {
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
            return Err(SessionError::ResourceLimit("too many UDP associations"));
        }
        let shared = self
            .streams
            .register(key, Proto::Udp, port, Direction::Dialed, state.clone());
        self.widen(&shared.connection);
        let spawn = self.spawner();
        let lifetime = spawn_udp_lifetime(
            send,
            recv,
            shared.clone(),
            state.clone(),
            true,
            flow_id,
            &spawn,
        );
        Ok(UdpAssociation {
            flow_id,
            tx: UdpTx::default(),
            peer: NodeId::from_bytes(key),
            conn: Some(conn),
            incoming: tokio::sync::Mutex::new(incoming),
            shared,
            state,
            dialed: true,
            _lifetime: lifetime,
        })
    }

    async fn ping(self: &Arc<Self>, peer: NodeId) -> Result<(), SessionError> {
        let key = *peer.as_bytes();
        let (conn, _state, _dial_guard) = self.connection(key).await?;
        ping(&conn).await
    }

    #[cfg(feature = "routed-icmp")]
    async fn icmp_probe_via(
        self: &Arc<Self>,
        router_node: NodeId,
        target: ViaTarget,
        id: u16,
        seq: u16,
        ttl: Option<u8>,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpProbeOutcome, SessionError> {
        let order = self.router_order(router_node, &target, None);
        self.via_failover(order, |router| {
            self.icmp_probe_via_one(router, target.clone(), id, seq, ttl, payload.clone())
        })
        .await
    }

    #[cfg(feature = "routed-icmp")]
    async fn icmp_probe_via_routers(
        self: &Arc<Self>,
        routers: &[NodeId],
        target: ViaTarget,
        id: u16,
        seq: u16,
        ttl: Option<u8>,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpProbeOutcome, SessionError> {
        let order = self.order_routers(routers.to_vec());
        self.via_failover(order, |router| {
            self.icmp_probe_via_one(router, target.clone(), id, seq, ttl, payload.clone())
        })
        .await
    }

    #[cfg(feature = "routed-icmp")]
    async fn icmp_probe_via_one(
        self: &Arc<Self>,
        router_node: NodeId,
        target: ViaTarget,
        id: u16,
        seq: u16,
        ttl: Option<u8>,
        payload: Vec<u8>,
    ) -> Result<crate::sys::IcmpProbeOutcome, SessionError> {
        if self.refuses_new_work() || self.is_paused() {
            return Err(SessionError::Closed);
        }
        if ttl == Some(0) {
            return Err(SessionError::Protocol("ICMP probe TTL must be 1..=255"));
        }
        if payload.len() > latchet_proto::limits::MAX_ICMP_ECHO_PAYLOAD {
            return Err(SessionError::Protocol("ICMP echo payload exceeds 1 KiB"));
        }
        let via = *router_node.as_bytes();
        let Some(entry) = self.netmap.peer(&via) else {
            return Err(SessionError::PeerUnknown(router_node));
        };
        let routes = self.routes_out();
        let allowed = match &target {
            ViaTarget::Ip(ip) => {
                latchet_proto::routes::check_ip_icmp_dial(&routes, router_node, *ip).is_ok()
            }
            ViaTarget::Host(host) => {
                latchet_proto::routes::check_host_icmp_dial(&routes, router_node, host).is_ok()
            }
        };
        if !allowed {
            return Err(SessionError::Denied);
        }
        if entry.paused {
            return Err(SessionError::PeerPaused(router_node));
        }
        let request = latchet_proto::session::IcmpEchoRequest {
            id,
            seq,
            ttl,
            payload,
        }
        .encode()
        .map_err(|_| SessionError::Protocol("ICMP echo request encoding failed"))?;
        let header = StreamHeader::IcmpEchoVia { target }.encode();
        let (conn, _state, _dial_guard) = self.connection(via).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|_| SessionError::Unreachable)?;
        if send.write_all(&header).await.is_err()
            || send.write_all(&request).await.is_err()
            || send.finish().is_err()
        {
            return Err(SessionError::Unreachable);
        }
        let raw = recv
            .read_to_end(latchet_proto::session::MAX_ICMP_ECHO_REPLY_LEN + 1)
            .await
            .map_err(|_| SessionError::Unreachable)?;
        let reply = latchet_proto::session::IcmpEchoReply::decode(&raw)
            .map_err(|_| SessionError::Protocol("malformed ICMP echo reply"))?;
        match reply {
            latchet_proto::session::IcmpEchoReply::Reply { rtt_us, payload } => {
                Ok(crate::sys::IcmpProbeOutcome::Reply {
                    rtt: Duration::from_micros(u64::from(rtt_us)),
                    payload,
                })
            }
            latchet_proto::session::IcmpEchoReply::TimeExceeded { hop, rtt_us } => {
                Ok(crate::sys::IcmpProbeOutcome::TimeExceeded {
                    hop,
                    rtt: Duration::from_micros(u64::from(rtt_us)),
                })
            }
            latchet_proto::session::IcmpEchoReply::Refused { status } => {
                Err(SessionError::from(status))
            }
        }
    }

    fn path_info(&self, peer: NodeId) -> Option<SessionPath> {
        let key = *peer.as_bytes();
        let (conn, _state) = self.live_connection(&key)?;
        let rtt = conn.connection().stats().path.rtt;
        let rtt_ms = Some(rtt.as_millis().min(u128::from(u32::MAX)) as u32);
        Some(SessionPath {
            rtt_ms,
            kind: self.transport.path_info(key).map(|info| info.kind),
            kx: crate::tls::quic_kx_group(conn.connection()),
        })
    }

    // ------------------------------------------------------------- accepting

    /// Read one stream header and dispatch on its type.
    async fn handle_stream(
        self: Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        (mut send, mut recv, place): OpeningStream,
        _dial_guard: DialGuard,
    ) {
        let header = tokio::time::timeout(STREAM_OPEN_TIMEOUT, read_header(&mut recv)).await;
        let header = match header.unwrap_or(Err(Some(STREAM_ERROR_MALFORMED_HEADER))) {
            Ok(header) => header,
            Err(code) => {
                if let Some(code) = code {
                    let _ = send.reset(VarInt::from_u32(code));
                }
                return;
            }
        };
        if !matches!(header, StreamHeader::Ping { .. } | StreamHeader::ReservedL3)
            && self
                .netmap
                .check_new_stream(&self.self_key, &conn.peer(), unix_now())
                .is_err()
        {
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
            return;
        }
        if self.is_stopping() && !matches!(header, StreamHeader::Ping { .. }) {
            answer_status(&mut send, StreamStatus::PortNotPublished).await;
            return;
        }
        match header {
            StreamHeader::TcpConnect { port } => {
                self.accept_tcp(conn, state, port, (send, recv, place))
                    .await;
            }
            StreamHeader::UdpAssoc { port } => {
                self.accept_udp(conn, state, port, send, recv).await;
            }
            StreamHeader::TcpConnectVia { port, target } => {
                self.dispatch_via(conn, state, Proto::Tcp, port, target, (send, recv, place))
                    .await;
            }
            StreamHeader::UdpAssocVia { port, target } => {
                self.dispatch_via(conn, state, Proto::Udp, port, target, (send, recv, place))
                    .await;
            }
            StreamHeader::IcmpEchoVia { target } => {
                #[cfg(feature = "daemon")]
                self.accept_icmp_via(conn, target, (send, recv)).await;
                #[cfg(not(feature = "daemon"))]
                {
                    let _ = (conn, target, recv);
                    answer_status(&mut send, StreamStatus::PortNotPublished).await;
                }
            }
            #[cfg(feature = "daemon")]
            StreamHeader::Lookup { record, name } => {
                // A lookup can wait for the resolver, and the places for opening
                // streams are the ones connections need. It has bounds of its own.
                drop(place);
                self.accept_lookup(conn.peer(), record, name, send).await;
            }
            // Only a daemon reads this header, see read_header.
            #[cfg(all(feature = "routed-icmp", not(feature = "daemon")))]
            StreamHeader::Lookup { .. } => {}
            StreamHeader::Ping { nonce } => {
                // A PING header is exactly nine bytes. Trailing bytes would be a
                // malformed header; they are detected without waiting for more.
                if has_buffered_byte(&mut recv).await {
                    let _ = send.reset(VarInt::from_u32(STREAM_ERROR_MALFORMED_HEADER));
                    return;
                }
                if answer(&mut send, &nonce).await {
                    let _ = send.finish();
                }
            }
            StreamHeader::ReservedL3 => {
                // No L3 format exists in this version, so nothing after the type
                // byte is read.
                let status = [StreamStatus::Unsupported.as_byte()];
                if answer(&mut send, &status).await {
                    let _ = send.finish();
                }
            }
        }
    }

    async fn accept_tcp(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        port: u16,
        (mut send, recv, place): OpeningStream,
    ) {
        let Some((peer_entry, peer_info)) = self.netmap.peer_with_info(&conn.peer()) else {
            // The peer left the map between the connection check and this
            // stream; the enforcement pass resets it the same way.
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
            return;
        };
        let peer = *peer_entry.key.as_bytes();
        if !peer_entry.allow_in.allows(Proto::Tcp, port) {
            self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::Denied);
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        let Some((slot_port, tx, backend)) = self.tcp_slot(port) else {
            self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::NotPublished);
            answer_status(&mut send, StreamStatus::PortNotPublished).await;
            return;
        };
        // Reserve delivery before answering success, so a full queue is reported
        // as a failure instead of a success followed by a dropped stream.
        let permit = match tx.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Full(_)) => {
                self.record_inbound(
                    &peer,
                    Proto::Tcp,
                    port,
                    ConnectionEventKind::DestinationUnreachable,
                );
                answer_status(&mut send, StreamStatus::TargetUnreachable).await;
                return;
            }
            Err(TrySendError::Closed(_)) => {
                self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::NotPublished);
                answer_status(&mut send, StreamStatus::PortNotPublished).await;
                return;
            }
        };
        // The queue of the port bounds it from here on, and a backend that is
        // slow to answer must not hold up the other ports.
        drop(place);
        // A replica may be retried only until success is sent.
        let needs_backend = backend.is_some();
        let backend = match backend {
            Some((target, permits)) => connect_backend(target, permits, self.local_socket()).await,
            None => None,
        };
        let shared = self.streams.register(
            *peer_entry.key.as_bytes(),
            Proto::Tcp,
            port,
            Direction::Accepted,
            state,
        );
        self.widen(&shared.connection);
        // Register before rechecking so a concurrent map change either
        // denies the open here or finds the stream in its enforcement pass.
        if !self
            .netmap
            .peer(&peer)
            .is_some_and(|p| !p.paused && p.allow_in.allows(Proto::Tcp, port))
        {
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        // The publication may have been withdrawn or replaced while connecting.
        let published = lock(&self.tcp_listeners)
            .get(&slot_port)
            .is_some_and(|slot| slot.tx.same_channel(&tx));
        // With every port published, a port nothing listens on is answered like
        // any unpublished port, and so is one this process took for itself while
        // the connection was being made.
        #[cfg(feature = "daemon")]
        let published = published
            && (slot_port != ANY_PORT
                || (backend.is_some() && !crate::own_ports::is_own(Proto::Tcp, port)));
        if !published || tx.is_closed() {
            self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::NotPublished);
            answer_status(&mut send, StreamStatus::PortNotPublished).await;
            return;
        }
        if needs_backend && backend.is_none() {
            self.record_inbound(
                &peer,
                Proto::Tcp,
                port,
                ConnectionEventKind::DestinationUnreachable,
            );
            answer_status(&mut send, StreamStatus::TargetUnreachable).await;
            return;
        }
        if !answer_status(&mut send, StreamStatus::Success).await {
            return;
        }
        self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::Allowed);
        permit.send(IncomingTcp {
            port,
            backend,
            stream: TcpStream::new(shared, send, recv, &conn, self.spawner()),
            peer: peer_info,
        });
    }

    async fn accept_udp(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        port: u16,
        mut send: SendStream,
        recv: RecvStream,
    ) {
        let Some((peer_entry, peer_info)) = self.netmap.peer_with_info(&conn.peer()) else {
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
            return;
        };
        if conn.max_datagram_size().is_none() {
            // The peer did not advertise the DATAGRAM extension, so no
            // association can carry data.
            answer_status(&mut send, StreamStatus::Unsupported).await;
            return;
        }
        let peer = *peer_entry.key.as_bytes();
        if !peer_entry.allow_in.allows(Proto::Udp, port) {
            self.record_inbound(&peer, Proto::Udp, port, ConnectionEventKind::Denied);
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        let slot = lock(&self.udp_listeners)
            .get(&port)
            .map(|slot| slot.tx.clone());
        let Some(tx) = slot else {
            self.record_inbound(&peer, Proto::Udp, port, ConnectionEventKind::NotPublished);
            answer_status(&mut send, StreamStatus::PortNotPublished).await;
            return;
        };
        let permit = match tx.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Full(_)) => {
                self.record_inbound(
                    &peer,
                    Proto::Udp,
                    port,
                    ConnectionEventKind::DestinationUnreachable,
                );
                answer_status(&mut send, StreamStatus::TargetUnreachable).await;
                return;
            }
            Err(TrySendError::Closed(_)) => {
                self.record_inbound(&peer, Proto::Udp, port, ConnectionEventKind::NotPublished);
                answer_status(&mut send, StreamStatus::PortNotPublished).await;
                return;
            }
        };
        let Some(flow_id) = state.allocate_flow() else {
            // The flow id space is exhausted; the connection cannot carry more
            // associations and is closed, as the protocol requires.
            conn.close(CLOSE_TOO_MANY_STREAMS, b"");
            return;
        };
        let (to_local, incoming) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        if !state.insert_flow(false, flow_id, to_local) {
            answer_status(&mut send, StreamStatus::TargetUnreachable).await;
            return;
        }
        let shared =
            self.streams
                .register(peer, Proto::Udp, port, Direction::Accepted, state.clone());
        self.widen(&shared.connection);
        // Register before rechecking, and before the answer that may have to
        // wait for the peer, so a concurrent map change either denies the open
        // here or finds the association in its enforcement pass.
        if !self
            .netmap
            .peer(&peer)
            .is_some_and(|p| !p.paused && p.allow_in.allows(Proto::Udp, port))
        {
            state.remove_flow(false, flow_id);
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        let reply = match (UdpAssocReply::Accepted { flow_id }).encode() {
            Ok(reply) => reply,
            Err(_) => {
                state.remove_flow(false, flow_id);
                let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
                return;
            }
        };
        if !answer(&mut send, &reply).await {
            state.remove_flow(false, flow_id);
            return;
        }
        let spawn = self.spawner();
        let lifetime = spawn_udp_lifetime(
            send,
            recv,
            shared.clone(),
            state.clone(),
            false,
            flow_id,
            &spawn,
        );
        permit.send(IncomingUdp {
            association: UdpAssociation {
                flow_id,
                tx: UdpTx::default(),
                peer: peer_entry.key,
                conn: Some(conn),
                incoming: tokio::sync::Mutex::new(incoming),
                shared,
                state,
                dialed: false,
                _lifetime: lifetime,
            },
            peer: peer_info,
        });
    }

    #[cfg(feature = "daemon")]
    fn outside_offer(&self, target: &ViaTarget) -> bool {
        self.router_ranges.get().is_some_and(|ranges| match target {
            ViaTarget::Ip(ip) => !ranges.iter().any(|range| range.contains(*ip)),
            ViaTarget::Host(_) => true,
        })
    }

    /// Authorize a routed request before handing it to either protocol.
    ///
    async fn dispatch_via(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        proto: Proto,
        port: u16,
        target: ViaTarget,
        (mut send, recv, place): OpeningStream,
    ) {
        #[cfg(feature = "router")]
        {
            if self.router_enabled.load(Ordering::Acquire) {
                let handler = *read(&self.router_handler);
                if let Some(handler) = handler {
                    handler(
                        Arc::clone(self),
                        conn,
                        state,
                        proto,
                        port,
                        target,
                        (send, recv, place),
                    )
                    .await;
                    return;
                }
            }
        }
        #[cfg(not(feature = "router"))]
        let _ = (conn, state, proto, port, target, recv);
        answer_status(&mut send, StreamStatus::PortNotPublished).await;
        drop(place);
    }

    /// A refusal is answered with a status byte and recorded as a denied
    /// connection event, which is what makes routing visible in the node events
    /// and in the control plane's report.
    #[cfg(feature = "router")]
    async fn accept_via(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        proto: Proto,
        port: u16,
        target: ViaTarget,
        (mut send, recv, place): OpeningStream,
    ) {
        let peer = conn.peer();
        let peer_id = NodeId::from_bytes(peer);
        #[cfg(feature = "daemon")]
        if self.outside_offer(&target) {
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        if !self.router_enabled.load(Ordering::Acquire) {
            // A node without the router role answers every VIA request as if the
            // stream were aimed at a port it does not publish.
            answer_status(&mut send, StreamStatus::PortNotPublished).await;
            return;
        }
        #[cfg(feature = "cross-org")]
        let gate = read(&self.cross_org).clone();
        // Cross-organization authorizations cover only TCP services.
        #[cfg(feature = "cross-org")]
        if proto == Proto::Udp && gate.is_some() {
            self.record_inbound(&peer, proto, port, ConnectionEventKind::Denied);
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        if proto == Proto::Udp && conn.max_datagram_size().is_none() {
            answer_status(&mut send, StreamStatus::Unsupported).await;
            return;
        }
        let limiter = self
            .router_limiter
            .get_or_init(|| Arc::new(SourceLimiter::default()));
        let admitted = match proto {
            Proto::Udp => limiter.try_acquire_udp(peer_id),
            _ => limiter.try_acquire(peer_id),
        };
        let permit = match admitted {
            None => {
                Err("it may have 1024 connections open through this node and open 512 a second")
            }
            Some(source) => self
                .local_socket()
                .map(|socket| (source, socket))
                .ok_or("this node has no room for another connection"),
        };
        let permit = match permit {
            Ok(permit) => permit,
            Err(limit) => {
                self.record_inbound(&peer, proto, port, ConnectionEventKind::Denied);
                self.warn_route_limit(peer_id, limit);
                answer_status(&mut send, StreamStatus::TargetUnreachable).await;
                return;
            }
        };
        // It counts as a routed request from here on.
        drop(place);
        // The ordinary routing policy also has to allow the request.
        #[cfg(feature = "cross-org")]
        let mut cross_org_grant = None;
        #[cfg(feature = "cross-org")]
        if let Some(gate) = gate.as_ref() {
            let gate_target = crate::cross_org::GateTarget::of_target(&target);
            match gate.decide(&peer_id, &gate_target, port) {
                crate::cross_org::Decision::Allow {
                    authorization_id,
                    pending,
                } => {
                    cross_org_grant = Some(((authorization_id, pending), gate_target));
                }
                crate::cross_org::Decision::Deny(reason) => {
                    self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::Denied);
                    debug!(
                        peer = %ShortPeer(&peer),
                        target = %target,
                        port,
                        reason = ?reason,
                        "a routed request was refused by the cross-organization gate"
                    );
                    answer_status(&mut send, StreamStatus::PolicyDenied).await;
                    return;
                }
            }
        }
        if proto == Proto::Udp {
            self.accept_udp_via(conn, state, port, target, (send, recv), permit)
                .await;
            return;
        }
        let _permit = permit;
        let answer_by = Instant::now() + router::VIA_ANSWER_TIMEOUT;
        let routes = self.routes_in();
        let plan = match router::decide(&routes, peer_id, Proto::Tcp, port, &target) {
            Ok(plan) => plan,
            Err(reason) => {
                self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::Denied);
                debug!(
                    peer = %ShortPeer(&peer),
                    target = %target,
                    port,
                    route = reason.as_str(),
                    "a routed request was refused"
                );
                answer_status(&mut send, StreamStatus::PolicyDenied).await;
                return;
            }
        };
        let addresses = match self
            .route_addresses(&plan, &routes, peer_id, Proto::Tcp, port)
            .await
        {
            Ok(addresses) if !addresses.is_empty() => addresses,
            refused => {
                self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::Denied);
                let status = refused.err().unwrap_or(StreamStatus::PolicyDenied);
                answer_status(&mut send, status).await;
                return;
            }
        };
        let Some(stream) = router::connect_any(&addresses, answer_by).await else {
            self.record_inbound(
                &peer,
                Proto::Tcp,
                port,
                ConnectionEventKind::DestinationUnreachable,
            );
            answer_status(&mut send, StreamStatus::TargetUnreachable).await;
            return;
        };
        let reached = stream.peer_addr().ok().map(|addr| addr.ip());
        let shared = self.streams.register_via(
            peer,
            Proto::Tcp,
            port,
            Direction::Accepted,
            (target.clone(), reached),
            state,
        );
        self.widen(&shared.connection);
        // The gate tracks the stream it admitted, so a revocation or an
        // expiry closes it within the specification's five second budget.
        #[cfg(feature = "cross-org")]
        if let (Some(gate), Some((grant, gate_target))) = (gate.as_ref(), cross_org_grant) {
            gate.register_stream(grant, peer_id, gate_target, port, &shared);
        }
        // Resolving and connecting took time, and the answer may have to wait
        // for the peer. A map change since the check above either denies the
        // open here or finds the registered stream in its enforcement pass.
        if !self.still_routed(peer_id, Proto::Tcp, port, &target, reached) {
            self.record_inbound(&peer, Proto::Tcp, port, ConnectionEventKind::Denied);
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        if !answer_status(&mut send, StreamStatus::Success).await {
            return;
        }
        let app = TcpStream::new(shared, send, recv, &conn, self.spawner());
        let mut app = app.reset_unless_finished();
        let _ = carry(&mut LocalStream::new(stream), &mut app).await;
    }

    /// Serves one routed unprivileged ICMP echo request on a router node.
    #[cfg(feature = "daemon")]
    async fn accept_icmp_via(
        self: &Arc<Self>,
        conn: PeerConn,
        target: ViaTarget,
        (mut send, mut recv): (SendStream, RecvStream),
    ) {
        let request = tokio::time::timeout(STREAM_OPEN_TIMEOUT, read_icmp_request(&mut recv)).await;
        let Ok(Some(request)) = request else {
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_MALFORMED_HEADER));
            return;
        };

        let peer = conn.peer();
        let peer_id = NodeId::from_bytes(peer);
        #[cfg(feature = "daemon")]
        if self.outside_offer(&target) {
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        if !self.router_enabled.load(Ordering::Acquire) {
            answer_status(&mut send, StreamStatus::PortNotPublished).await;
            return;
        }
        #[cfg(feature = "cross-org")]
        if read(&self.cross_org).is_some() {
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        let limiter = self.icmp_limiter.get_or_init(|| {
            Arc::new(SourceLimiter::new(
                latchet_proto::limits::MAX_ICMP_ECHO_CONCURRENT_PER_SOURCE,
                latchet_proto::limits::MAX_ICMP_ECHO_PER_SOURCE_PER_SEC,
            ))
        });
        let permit = limiter
            .try_acquire(peer_id)
            .zip(Arc::clone(&self.icmp_echoes).try_acquire_owned().ok())
            .zip(self.local_socket());
        let Some(permit) = permit else {
            self.warn_route_limit(
                peer_id,
                "too many pings at once or a second (20 for one node, 32 at once for all)",
            );
            answer_status(&mut send, StreamStatus::TargetUnreachable).await;
            return;
        };
        let routes = self.routes_in();
        let plan = match router::decide_icmp(&routes, peer_id, &target) {
            Ok(plan) => plan,
            Err(reason) => {
                debug!(
                    peer = %ShortPeer(&peer),
                    target = %target,
                    route = reason.as_str(),
                    "routed ICMP echo refused by policy"
                );
                answer_status(&mut send, StreamStatus::PolicyDenied).await;
                return;
            }
        };
        let ip = match plan {
            router::RoutePlan::Ip(ip) => {
                if !router::address_is_plausible(ip) {
                    answer_status(&mut send, StreamStatus::PolicyDenied).await;
                    return;
                }
                ip
            }
            router::RoutePlan::Host { host, matched } => {
                let Ok(resolved) = router::resolve(peer_id, &host).await else {
                    answer_status(&mut send, StreamStatus::TargetUnreachable).await;
                    return;
                };
                let filtered = router::filter_icmp_addresses(&routes, peer_id, matched, &resolved);
                let Some(first) = filtered
                    .into_iter()
                    .find(|ip| router::address_is_plausible(*ip))
                else {
                    answer_status(&mut send, StreamStatus::PolicyDenied).await;
                    return;
                };
                first
            }
        };

        let id = request.id;
        let seq = request.seq;
        let ttl = request.ttl;
        let payload = request.payload;
        let result = tokio::task::spawn_blocking(move || {
            // The thread and its socket stay until the probe ends, also when
            // the request is gone.
            let _permit = permit;
            crate::sys::send_icmp_probe(ip, id, seq, ttl, &payload, Duration::from_secs(1))
        })
        .await;
        let reply = match result {
            Ok(Ok(crate::sys::IcmpProbeOutcome::Reply { rtt, payload })) => {
                let rtt_us = rtt.as_micros().min(u128::from(u32::MAX)) as u32;
                latchet_proto::session::IcmpEchoReply::Reply { rtt_us, payload }
            }
            Ok(Ok(crate::sys::IcmpProbeOutcome::TimeExceeded { hop, rtt })) => {
                let rtt_us = rtt.as_micros().min(u128::from(u32::MAX)) as u32;
                latchet_proto::session::IcmpEchoReply::TimeExceeded { hop, rtt_us }
            }
            Ok(Err(crate::sys::IcmpEchoError::Unsupported)) => {
                latchet_proto::session::IcmpEchoReply::Refused {
                    status: StreamStatus::Unsupported,
                }
            }
            Ok(Err(
                crate::sys::IcmpEchoError::Timeout | crate::sys::IcmpEchoError::Unreachable,
            ))
            | Err(_) => latchet_proto::session::IcmpEchoReply::Refused {
                status: StreamStatus::TargetUnreachable,
            },
        };
        if let Ok(encoded) = reply.encode() {
            if answer(&mut send, &encoded).await {
                let _ = send.finish();
            }
        }
    }

    /// Serve one routed UDP request: bind a local socket, connect it to the
    /// target and carry datagrams in both directions.
    #[cfg(feature = "router")]
    async fn accept_udp_via(
        self: &Arc<Self>,
        conn: PeerConn,
        state: Arc<ConnectionState>,
        port: u16,
        target: ViaTarget,
        (mut send, recv): (SendStream, RecvStream),
        permit: RoutedPermit,
    ) {
        let peer = conn.peer();
        let peer_id = NodeId::from_bytes(peer);
        let routes = self.routes_in();
        // Read before the first check, so no change after it goes unseen.
        let routes_version = router::own_routes_version();
        let plan = match router::decide(&routes, peer_id, Proto::Udp, port, &target) {
            Ok(plan) => plan,
            Err(reason) => {
                self.record_inbound(&peer, Proto::Udp, port, ConnectionEventKind::Denied);
                debug!(
                    peer = %ShortPeer(&peer),
                    target = %target,
                    port,
                    route = reason.as_str(),
                    "a routed UDP request was refused"
                );
                answer_status(&mut send, StreamStatus::PolicyDenied).await;
                return;
            }
        };
        let addresses = match self
            .route_addresses(&plan, &routes, peer_id, Proto::Udp, port)
            .await
        {
            Ok(addresses) if !addresses.is_empty() => addresses,
            refused => {
                self.record_inbound(&peer, Proto::Udp, port, ConnectionEventKind::Denied);
                let status = refused.err().unwrap_or(StreamStatus::PolicyDenied);
                answer_status(&mut send, status).await;
                return;
            }
        };
        let socket = match crate::egress::bind_udp((Ipv4Addr::UNSPECIFIED, 0)).await {
            Ok(socket) => socket,
            Err(error) => {
                debug!(%error, "a routed UDP association could not bind a local socket");
                answer_status(&mut send, StreamStatus::TargetUnreachable).await;
                return;
            }
        };
        // A UDP association has one destination; the first allowed address is
        // the one the datagrams go to.
        let reached = Some(addresses[0].ip());
        if socket.connect(addresses[0]).await.is_err()
            || router::reaches_inside(Proto::Udp, socket.local_addr(), socket.peer_addr())
        {
            answer_status(&mut send, StreamStatus::TargetUnreachable).await;
            return;
        }
        let Some(flow_id) = state.allocate_flow() else {
            conn.close(CLOSE_TOO_MANY_STREAMS, b"");
            return;
        };
        let (to_local, incoming) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        if !state.insert_flow(false, flow_id, to_local) {
            self.warn_route_limit(
                peer_id,
                "it has 1024 UDP associations open through this node",
            );
            answer_status(&mut send, StreamStatus::TargetUnreachable).await;
            return;
        }
        let shared = self.streams.register_via(
            peer,
            Proto::Udp,
            port,
            Direction::Accepted,
            (target.clone(), reached),
            state.clone(),
        );
        self.widen(&shared.connection);
        // As for a routed TCP stream: registered first, then checked again.
        if !self.still_routed(peer_id, Proto::Udp, port, &target, reached) {
            state.remove_flow(false, flow_id);
            self.record_inbound(&peer, Proto::Udp, port, ConnectionEventKind::Denied);
            answer_status(&mut send, StreamStatus::PolicyDenied).await;
            return;
        }
        let reply = match (UdpAssocReply::Accepted { flow_id }).encode() {
            Ok(reply) => reply,
            Err(_) => {
                state.remove_flow(false, flow_id);
                let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
                return;
            }
        };
        if !answer(&mut send, &reply).await {
            state.remove_flow(false, flow_id);
            return;
        }
        let spawn = self.spawner();
        spawn_udp_via(
            shared,
            send,
            recv,
            state,
            socket,
            routes_version,
            flow_id,
            incoming,
            conn,
            permit,
            &spawn,
        );
    }

    // ---------------------------------------------------------------- closing

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let entries: Vec<ConnEntry> = {
            let mut connections = lock(&self.connections);
            connections.drain_live()
        };
        for entry in entries {
            entry.conn.close(CLOSE_NO_ERROR, b"");
            entry.task.abort();
            entry.keepalive.abort();
        }
        self.transport.close();
        let tasks: Vec<JoinHandle<()>> = lock(&self.tasks).drain(..).collect();
        for task in tasks {
            task.abort();
        }
        for stream in self.streams.snapshot() {
            stream.fail(StreamFailure::Closed);
        }
    }
}

/// Publishes one TCP port. Dropping it stops publishing the port.
pub struct TcpListener {
    port: u16,
    incoming: mpsc::Receiver<IncomingTcp>,
    #[allow(dead_code)]
    registration: ListenerRegistration,
}

/// Local addresses in use by the connections to published services.
///
/// The system can give connections to two services the same local address, and
/// a service asks by that address who is connected. It therefore stands for one
/// connection only, among all nodes of the process.
static SOURCES: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

/// How often a connection is made anew to get a local address of its own.
const SOURCE_ATTEMPTS: usize = 8;

/// Holds a local address in [`SOURCES`]. Drop it after the socket.
struct Source(SocketAddr);

impl Source {
    fn claim(address: SocketAddr) -> Option<Self> {
        let mut sources = lock(&SOURCES);
        if sources.contains(&address) {
            return None;
        }
        sources.push(address);
        Some(Self(address))
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        lock(&SOURCES).retain(|address| *address != self.0);
    }
}

async fn connect_backend(
    target: crate::services::LocalTarget,
    permits: Arc<Semaphore>,
    node: Option<LocalSocket>,
) -> Option<(tokio::net::TcpStream, BackendPermit)> {
    let port = permits.try_acquire_owned().ok()?;
    let node = node?;
    // Reply before a reused 0.2.x session times out (5s) and drops other streams.
    let deadline = Instant::now() + Duration::from_secs(1);
    // Open until the next one is, or the system could give the same address.
    let mut taken = None;
    let mut attempts = 0;
    let (socket, source) = loop {
        let socket = tokio::time::timeout_at(deadline, target.connect())
            .await
            .ok()?
            .ok()?;
        if let Some(source) = Source::claim(socket.local_addr().ok()?) {
            break (socket, source);
        }
        attempts += 1;
        if attempts == SOURCE_ATTEMPTS {
            return None;
        }
        taken = Some(socket);
    };
    drop(taken);
    // A loopback connection to a free port can pick that port as its own source
    // and reach itself, which looks like a service that echoes.
    if source.0 == socket.peer_addr().ok()? {
        return None;
    }
    let capacity = BackendPermit {
        _source: source,
        _port: port,
        _node: node,
    };
    Some((socket, capacity))
}

/// How many local sockets the peers of one node can hold open.
static LOCAL_SOCKETS: AtomicUsize = AtomicUsize::new(Semaphore::MAX_PERMITS);

/// Limits, for nodes started later, how many local sockets the peers of one
/// node can hold open together: connections to its published ports and the
/// requests it routes.
///
/// The nodes of a process share its file descriptors, and one network must not
/// be able to take those the others need.
pub fn limit_local_sockets(count: usize) {
    LOCAL_SOCKETS.store(count.clamp(1, Semaphore::MAX_PERMITS), Ordering::Relaxed);
}

/// How many connections with peers one node keeps open.
static CONNECTIONS: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Limits, for nodes started later, how many connections with peers one node
/// keeps open. Beyond it, a new peer takes the place of one that is not in use,
/// or is turned away.
///
/// Each connection takes memory, which the nodes of a process share, and a
/// network can have thousands of peers.
pub fn limit_connections(count: usize) {
    CONNECTIONS.store(count.max(1), Ordering::Relaxed);
}

/// The place of one local socket that is open for a peer.
#[derive(Debug)]
pub struct LocalSocket(#[allow(dead_code)] OwnedSemaphorePermit);

/// What a connection to a published port holds: its local address, a place of
/// the port and one of the node.
pub(crate) struct BackendPermit {
    _source: Source,
    _port: OwnedSemaphorePermit,
    _node: LocalSocket,
}

fn backend_slot(
    target: crate::services::LocalTarget,
) -> (crate::services::LocalTarget, Arc<Semaphore>) {
    (target, Arc::new(Semaphore::new(1024)))
}

impl TcpListener {
    pub(crate) fn set_backend(&self, target: crate::services::LocalTarget) {
        if let Some(slot) = lock(&self.registration.inner.tcp_listeners).get_mut(&self.port) {
            slot.backend.get_or_insert_with(|| backend_slot(target));
        }
    }
    pub(crate) async fn accept_backend(
        &mut self,
    ) -> Result<
        (
            TcpStream,
            PeerInfo,
            u16,
            (tokio::net::TcpStream, BackendPermit),
        ),
        SessionError,
    > {
        loop {
            let incoming = self.incoming.recv().await.ok_or(SessionError::Closed)?;
            let backend = match incoming.backend {
                Some(backend) => backend,
                None => {
                    // A plain listener may already have acknowledged streams
                    // before expose_tcp took ownership. Forward those too.
                    let (target, permits) = lock(&self.registration.inner.tcp_listeners)
                        .get(&self.port)
                        .and_then(|slot| slot.backend.clone())
                        .ok_or(SessionError::Closed)?;
                    let Some(backend) =
                        connect_backend(target, permits, self.registration.inner.local_socket())
                            .await
                    else {
                        continue;
                    };
                    backend
                }
            };
            return Ok((incoming.stream, incoming.peer, incoming.port, backend));
        }
    }

    /// The published port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the next accepted connection.
    pub async fn accept(&mut self) -> Result<(TcpStream, PeerInfo), SessionError> {
        let incoming = self.incoming.recv().await.ok_or(SessionError::Closed)?;
        Ok((incoming.stream, incoming.peer))
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener")
            .field("port", &self.port)
            .finish()
    }
}

/// Publishes one UDP port. Dropping it stops publishing the port.
pub struct UdpListener {
    port: u16,
    incoming: mpsc::Receiver<IncomingUdp>,
    #[allow(dead_code)]
    registration: ListenerRegistration,
}

impl UdpListener {
    /// The published port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the next accepted association.
    pub async fn accept(&mut self) -> Result<(UdpAssociation, PeerInfo), SessionError> {
        let incoming = self.incoming.recv().await.ok_or(SessionError::Closed)?;
        Ok((incoming.association, incoming.peer))
    }
}

impl fmt::Debug for UdpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpListener")
            .field("port", &self.port)
            .finish()
    }
}

/// Removes a listener from the layer when the application drops it.
struct ListenerRegistration {
    inner: Arc<Inner>,
    proto: Proto,
    port: u16,
    generation: u64,
}

impl Drop for ListenerRegistration {
    fn drop(&mut self) {
        self.inner
            .unregister_listener(self.proto, self.port, self.generation);
    }
}

/// One accepted TCP connection.
///
/// The handle is an ordinary asynchronous byte stream: a FIN in one direction is
/// propagated as a stream FIN and the other direction keeps flowing. When the
/// connection is revoked by a network map change, reads and writes fail with the
/// matching [SessionError].
pub struct TcpStream {
    shared: Arc<StreamShared>,
    class: StreamClass,
    spawn: Spawn,
    reset_unless_finished: bool,
    connection: quinn::Connection,
    /// See [Carried::undelivered]: how much was written when it was last asked,
    /// and how much the connection will have sent once that has left.
    waiting: (u64, u64),
}

impl TcpStream {
    fn new(
        shared: Arc<StreamShared>,
        send: SendStream,
        recv: RecvStream,
        conn: &PeerConn,
        spawn: Spawn,
    ) -> Self {
        shared.attach_tcp(send, recv);
        Self {
            shared,
            class: StreamClass::new(Instant::now()),
            spawn,
            reset_unless_finished: false,
            connection: conn.connection().clone(),
            waiting: (0, 0),
        }
    }

    /// Makes a drop reset the stream unless its write side was closed before.
    ///
    /// For a stream that is copied from another connection: whatever ends the
    /// copy early, the peer must not take what it has for the whole.
    #[must_use]
    pub fn reset_unless_finished(mut self) -> Self {
        self.set_reset_unless_finished();
        self
    }

    /// [Self::reset_unless_finished] for a stream inside a type that cannot be
    /// taken apart.
    pub fn set_reset_unless_finished(&mut self) {
        self.reset_unless_finished = true;
    }

    /// The peer behind this stream.
    pub fn peer(&self) -> NodeId {
        self.shared.peer_id()
    }

    /// Waits until the peer has acknowledged everything written to this stream.
    ///
    /// Closing the write side (`AsyncWrite::shutdown`, or dropping the stream)
    /// only queues a FIN; this waits for the peer's transport to confirm it
    /// received every byte before that FIN. Call it after closing the write
    /// side to know that the peer got the data. The same wait bounds
    /// [crate::node::Node::shutdown].
    ///
    /// Returns an error when the stream ended without that confirmation: the
    /// peer stopped reading, the stream was revoked, or the connection failed.
    pub async fn wait_closed(&self) -> Result<(), SessionError> {
        match self.shared.wait_send_end().await {
            SendEnd::Acknowledged => Ok(()),
            SendEnd::Stopped => Err(SessionError::Stopped),
            _ => Err(SessionError::Closed),
        }
    }

    /// Keeps tracking the send side after the stream was split into halves.
    ///
    /// The bindings split the stream into a reader and a writer; the handle
    /// lets the writer wait for the peer's acknowledgement after the split.
    pub fn send_ack(&self) -> SendAck {
        SendAck {
            shared: self.shared.clone(),
        }
    }

    /// The destination port on the peer, or the published port on this node.
    pub fn port(&self) -> u16 {
        self.shared.port
    }

    /// The error code of a stream that was revoked locally, when there is one.
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.shared.error_code()
    }

    /// Resets both directions of the stream instead of sending a clean FIN.
    ///
    /// Used when tearing down an in-progress stream so the remote side sees an
    /// abrupt cut rather than a completed write.
    pub fn reset(&self) {
        self.shared.write_closed.store(true, Ordering::Release);
        self.shared.abort_tcp_halves(self.shared.reset_code());
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if self.reset_unless_finished && !self.shared.write_closed() {
            self.reset();
        }
        // A dropped handle closes the write direction like an explicit half
        // close so graceful shutdown waits for the tail to be acknowledged.
        self.shared.finish_send(&self.spawn);
        if let Some(mut recv) = lock(&self.shared.recv).take() {
            let _ = recv.stop(VarInt::from_u32(self.shared.reset_code()));
        }
    }
}

/// A cloneable view of one stream's send side, for handlers that were split.
#[derive(Clone, Debug)]
pub struct SendAck {
    shared: Arc<StreamShared>,
}

impl SendAck {
    /// Waits until the peer acknowledged everything written, as
    /// [TcpStream::wait_closed] does.
    pub async fn wait(&self) -> Result<(), SessionError> {
        match self.shared.wait_send_end().await {
            SendEnd::Acknowledged => Ok(()),
            SendEnd::Stopped => Err(SessionError::Stopped),
            _ => Err(SessionError::Closed),
        }
    }

    /// Why the stream broke off, as [TcpStream::error_code] reports it.
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.shared.error_code()
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpStream")
            .field("peer", &self.shared.peer_id().short())
            .field("port", &self.shared.port)
            .finish()
    }
}

impl Carried for TcpStream {
    /// The transport does not tell what one stream still has to deliver. Its
    /// connection sends stream data while there is any, and the peer raises a
    /// limit as it reads. With other streams on the connection that never ends,
    /// so it counts until all of them have had their turn with what this one
    /// can have waiting.
    fn undelivered(&mut self) -> Undelivered {
        let written = self.shared.bytes_out.load(Ordering::Relaxed);
        if written == 0 || self.shared.failure().is_some() || lock(&self.shared.send).is_none() {
            return Undelivered::Bytes(0);
        }
        let stats = self.connection.stats();
        let streams = self
            .shared
            .connection
            .active_streams
            .load(Ordering::Relaxed) as u64;
        let sent = stats.udp_tx.bytes;
        if self.waiting.0 != written {
            let most = written.min(crate::transport::CONNECTION_SEND_WINDOW);
            self.waiting = (written, sent + streams * (most + most / 4));
        }
        if streams > 1 && sent > self.waiting.1 {
            return Undelivered::Moving(0);
        }
        let read = stats.frame_rx.max_stream_data + stats.frame_rx.max_data;
        Undelivered::Moving(stats.frame_tx.stream + read)
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(failure) = this.shared.failure() {
            return Poll::Ready(Err(io_error(failure.error())));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let mut guard = lock(&this.shared.recv);
        let Some(recv) = guard.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(recv).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() == before {
                    *guard = None;
                    drop(guard);
                    // A revoked stream ends locally; report the reason instead
                    // of a silent end of file.
                    if let Some(failure) = this.shared.failure() {
                        return Poll::Ready(Err(io_error(failure.error())));
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                *guard = None;
                drop(guard);
                let failure = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<quinn::ReadError>())
                    .map(read_failure)
                    .unwrap_or(StreamFailure::Unreachable);
                debug!(
                    peer = %ShortPeer(&this.shared.peer),
                    port = this.shared.port,
                    %error,
                    "the peer stream ended"
                );
                this.shared.fail(failure);
                Poll::Ready(Err(io_error(
                    this.shared.failure().unwrap_or(failure).error(),
                )))
            }
            Poll::Pending => {
                *lock(&this.shared.read_waker) = Some(cx.waker().clone());
                drop(guard);
                if let Some(failure) = this.shared.failure() {
                    return Poll::Ready(Err(io_error(failure.error())));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(failure) = this.shared.failure() {
            this.shared.set_send_end(SendEnd::Failed);
            return Poll::Ready(Err(io_error(failure.error())));
        }
        let mut guard = lock(&this.shared.send);
        let Some(send) = guard.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream write half is closed",
            )));
        };
        match Pin::new(&mut *send).poll_write(cx, buf) {
            Poll::Ready(Ok(written)) => {
                this.shared
                    .bytes_out
                    .fetch_add(written as u64, Ordering::Relaxed);
                if let Some(priority) = this.class.record(Instant::now(), written) {
                    let _ = send.set_priority(priority);
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                *guard = None;
                drop(guard);
                let send_end = if matches!(error, quinn::WriteError::Stopped(_)) {
                    SendEnd::Stopped
                } else {
                    SendEnd::Failed
                };
                this.shared.set_send_end(send_end);
                debug!(
                    peer = %ShortPeer(&this.shared.peer),
                    port = this.shared.port,
                    %error,
                    "the peer stopped accepting bytes on this stream"
                );
                // Unless the peer withdrew its permission, the connection is
                // still good: this stream ended, it was not lost.
                let withdrawn = u64::from(STREAM_ERROR_NOT_ALLOWED);
                let stopped = this.shared.failure().is_none()
                    && matches!(error, quinn::WriteError::Stopped(code) if code.into_inner() != withdrawn);
                if stopped {
                    // What the peer still sends, such as the reason, stays readable.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        StreamFailure::Unreachable.error(),
                    )));
                }
                this.shared.fail(StreamFailure::Unreachable);
                Poll::Ready(Err(io_error(
                    this.shared
                        .failure()
                        .unwrap_or(StreamFailure::Unreachable)
                        .error(),
                )))
            }
            Poll::Pending => {
                *lock(&this.shared.write_waker) = Some(cx.waker().clone());
                drop(guard);
                if let Some(failure) = this.shared.failure() {
                    return Poll::Ready(Err(io_error(failure.error())));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shared.finish_send(&this.spawn);
        Poll::Ready(Ok(()))
    }
}

/// One UDP association with a peer.
///
/// The connection carries UDP packets in QUIC DATAGRAM frames tagged with the
/// association and direction. Delivery is unreliable and unordered. Dropping
/// the handle releases the association.
pub struct UdpAssociation {
    flow_id: u64,
    tx: UdpTx,
    peer: NodeId,
    conn: Option<PeerConn>,
    // The receiver sits behind a mutex so a receive can be awaited with only
    // `&self`: a sender may then use the association at the same time, which is
    // what an asyncio-style datagram API needs.
    incoming: tokio::sync::Mutex<mpsc::Receiver<QueuedUdp>>,
    shared: Arc<StreamShared>,
    state: Arc<ConnectionState>,
    dialed: bool,
    _lifetime: JoinHandle<()>,
}

impl UdpAssociation {
    /// The flow id used on the wire for this association.
    pub fn flow_id(&self) -> u64 {
        self.flow_id
    }

    /// The peer behind this association.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The error code of an association that was revoked, when there is one.
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.shared.error_code()
    }

    /// Sends one UDP packet, fragmenting it when the path requires it.
    pub fn send(&self, payload: &[u8]) -> Result<(), SessionError> {
        let conn = self.conn.as_ref().ok_or(SessionError::Closed)?;
        self.tx
            .send(conn, self.flow_id, !self.dialed, payload, &self.shared)
    }

    /// Wait for the next inbound datagram, or None when the association ended.
    ///
    /// Takes `&self` so a task can wait for a datagram while another one sends
    /// on the same association; the two operations never wait for each other.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        if self.shared.failure().is_some() {
            return None;
        }
        let mut cancel = self.shared.cancel.subscribe();
        let mut incoming = self.incoming.lock().await;
        let packet = tokio::select! {
            packet = incoming.recv() => packet,
            // The peer may close right after its last datagram. What already
            // arrived still belongs to the application, unless the
            // association was revoked or closed here.
            _ = cancelled(&mut cancel) => match self.shared.failure() {
                Some(_) => None,
                None => incoming.try_recv().ok(),
            },
        };
        packet.map(|packet| packet.payload)
    }

    /// End the association now; the peer learns that the flow is gone.
    pub fn close(&self) {
        self.shared.fail(StreamFailure::Closed);
        self.state.remove_flow(self.dialed, self.flow_id);
    }
}

/// Datagrams that may always wait on a connection.
const DATAGRAM_QUEUE_MIN: usize = 256 * 1024;

/// Whether the connection takes that many more bytes of datagrams. A burst may
/// fill the buffer of a fast path, while a slow one drops early: a call would
/// otherwise wait behind a second of somebody else's upload.
fn may_queue_datagram(conn: &quinn::Connection, bytes: usize) -> bool {
    let space = conn.datagram_send_buffer_space();
    if space < bytes {
        return false;
    }
    let queued = DATAGRAM_SEND_BUFFER - space + bytes;
    queued <= DATAGRAM_QUEUE_MIN || {
        let path = conn.stats().path;
        // What the path carries in 50 ms.
        queued as u128 * path.rtt.as_micros() <= u128::from(path.cwnd) * 50_000
    }
}

#[derive(Default)]
struct UdpTx {
    next_packet: AtomicU64,
}

impl UdpTx {
    fn send(
        &self,
        conn: &PeerConn,
        flow_id: u64,
        to_initiator: bool,
        payload: &[u8],
        shared: &StreamShared,
    ) -> Result<(), SessionError> {
        let state = &shared.connection;
        if shared.failure().is_some() {
            return Err(SessionError::Closed);
        }
        let drop_packet = || state.record_udp_drop(UdpDropReason::SendDropped, Some(shared.port));
        let Some(limit) = conn.max_datagram_size() else {
            drop_packet();
            return Ok(());
        };
        if payload.len() > MAX_UDP_PAYLOAD {
            drop_packet();
            return Ok(());
        }
        let send_frame = |fragment, bytes| {
            let frame = UdpDatagram::new(flow_id, to_initiator, fragment, bytes)
                .and_then(|frame| frame.encode())
                .expect("locally sized UDP frame");
            conn.send_datagram(&frame)
        };
        let whole_header = UdpDatagram::header_len(flow_id, false);
        let fragment_header = UdpDatagram::header_len(flow_id, true);
        let fragmented = whole_header + payload.len() > limit;
        let mut chunk = payload.len().max(1);
        let mut queue_bytes = whole_header + payload.len();
        if fragmented {
            chunk = limit.saturating_sub(fragment_header);
            if chunk == 0 || payload.len().div_ceil(chunk) > MAX_FRAGMENTS {
                drop_packet();
                return Ok(());
            }
            queue_bytes = payload.len() + payload.len().div_ceil(chunk) * fragment_header;
        }
        // Quinn evicts old DATAGRAMs on a full queue. Reserve space for the
        // whole packet against concurrent writers so a new send cannot evict it.
        let guard = lock(&state.udp_tx);
        if !may_queue_datagram(conn.connection(), queue_bytes) {
            drop(guard);
            drop_packet();
            return Ok(());
        }
        let sent = if !fragmented {
            send_frame(None, payload)
        } else {
            let packet = self.next_packet.fetch_add(1, Ordering::Relaxed);
            payload
                .chunks(chunk)
                .enumerate()
                .try_for_each(|(index, data)| {
                    send_frame(
                        Some(UdpFragment {
                            packet,
                            offset: (index * chunk) as u16,
                            total: payload.len() as u16,
                        }),
                        data,
                    )
                })
        };
        drop(guard);
        match sent {
            Ok(()) => state.note_datagram(),
            Err(
                TransportError::DatagramTooLarge
                | TransportError::DatagramTooLargeForPeer(_)
                | TransportError::SendDatagram(_),
            ) => drop_packet(),
            Err(error) => return Err(SessionError::from(error)),
        }
        Ok(())
    }
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.close();
    }
}

impl fmt::Debug for UdpAssociation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpAssociation")
            .field("peer", &self.peer.short())
            .field("flow_id", &self.flow_id)
            .finish()
    }
}

// ---------------------------------------------------------------- internals

/// The spawner the layer's tasks use: the data plane when there is one, the
/// layer's captured Tokio runtime otherwise.
type Spawn = Arc<dyn Fn(Spawned) -> JoinHandle<()> + Send + Sync>;

/// A session task ready to hand to a spawner.
type Spawned = crate::runtime::BoxedTask;

/// Decides whether one stream is interactive or bulk from what it recently sent.
///
/// It is evaluated on write instead of by a timer, so an idle stream costs
/// nothing. A stream is demoted the moment it crosses the threshold and promoted
/// when a finished window stayed below it.
struct StreamClass {
    window_start: Instant,
    sent: u64,
    bulk: bool,
}

impl StreamClass {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            sent: 0,
            bulk: false,
        }
    }

    /// Accounts for `bytes` about to be written; returns the new priority when
    /// the class changed.
    fn record(&mut self, now: Instant, bytes: usize) -> Option<i32> {
        let before = self.bulk;
        let elapsed = now.saturating_duration_since(self.window_start);
        if elapsed >= SCHEDULE_WINDOW {
            // After two quiet windows the previous one counts as empty.
            let finished = if elapsed >= SCHEDULE_WINDOW * 2 {
                0
            } else {
                self.sent
            };
            if finished < SCHEDULE_THRESHOLD {
                self.bulk = false;
            }
            self.window_start = now;
            self.sent = 0;
        }
        self.sent = self.sent.saturating_add(bytes as u64);
        if self.sent >= SCHEDULE_THRESHOLD {
            self.bulk = true;
        }
        (self.bulk != before).then_some(if self.bulk {
            BULK_PRIORITY
        } else {
            INTERACTIVE_PRIORITY
        })
    }
}

/// Keeps a finished send half alive until the peer acknowledges every byte
/// before the FIN, or until the stream is revoked.
async fn wait_for_send_ack(mut send: SendStream, shared: Arc<StreamShared>) {
    let mut cancel = shared.cancel.subscribe();
    let state = tokio::select! {
        biased;
        _ = cancelled(&mut cancel) => SendEnd::Failed,
        result = send.stopped() => match result {
            Ok(None) => SendEnd::Acknowledged,
            // The peer told us it will not read the rest; the bytes we
            // queued are lost, but the stream itself is finished.
            Ok(Some(_)) => SendEnd::Stopped,
            Err(_) => SendEnd::Failed,
        },
    };
    shared.set_send_end(state);
    if state != SendEnd::Acknowledged {
        let _ = send.reset(VarInt::from_u32(shared.reset_code()));
    }
}

/// A node key shortened for one log line.
struct ShortPeer<'a>(&'a NodeKey);

impl fmt::Display for ShortPeer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&NodeId::from_bytes(*self.0).short())
    }
}

fn read_failure(error: &quinn::ReadError) -> StreamFailure {
    match error {
        quinn::ReadError::Reset(code) => match code.into_inner() {
            code if code == u64::from(STREAM_ERROR_NOT_ALLOWED) => StreamFailure::PolicyDenied,
            // A node resets with 0 what it cannot finish.
            0x01 | 0x02 => StreamFailure::Protocol,
            _ => StreamFailure::Unreachable,
        },
        _ => StreamFailure::Unreachable,
    }
}

/// Keep an accepted association alive until either side ends it.
fn spawn_udp_lifetime(
    mut send: SendStream,
    mut recv: RecvStream,
    shared: Arc<StreamShared>,
    state: Arc<ConnectionState>,
    dialed: bool,
    flow_id: u64,
    spawn: &Spawn,
) -> JoinHandle<()> {
    let mut cancel = shared.cancel.subscribe();
    spawn(Box::pin(async move {
        // The stream carries no bytes: it only exists while the association is
        // alive, so bytes arriving here are ignored and are not forwarded.
        let mut discard = [0u8; 64];
        loop {
            tokio::select! {
                biased;
                _ = cancelled(&mut cancel) => {
                    // QUIC writes a reset ahead of queued DATAGRAMs but a FIN
                    // after them. A reset here would make the peer discard
                    // what the application sent just before it closed.
                    if shared.failure() == Some(StreamFailure::Closed) {
                        let _ = send.finish();
                    } else {
                        let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
                    }
                    let _ = recv.stop(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
                    break;
                }
                read = recv.read(&mut discard) => match read {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => {
                        state.flush_datagrams().await;
                        break;
                    }
                },
            }
        }
        state.remove_flow(dialed, flow_id);
        // Wake the application handle on this side of the hop.
        shared.cancel.send_replace(true);
    }))
}

/// Carry the datagrams of one routed UDP association between the session stream
/// and the connected socket on the router.
///
/// The task ends when the association is revoked, when the peer closes the
/// stream, or when the local socket fails; every path removes the flow id.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "router")]
fn spawn_udp_via(
    shared: Arc<StreamShared>,
    mut send: SendStream,
    mut recv: RecvStream,
    state: Arc<ConnectionState>,
    socket: tokio::net::UdpSocket,
    // Read before the target was checked.
    mut routes_version: u32,
    flow_id: u64,
    mut incoming: mpsc::Receiver<QueuedUdp>,
    conn: PeerConn,
    // The per-source slot the association holds until it ends.
    permit: RoutedPermit,
    spawn: &Spawn,
) -> JoinHandle<()> {
    let mut cancel = shared.cancel.subscribe();
    spawn(Box::pin(async move {
        let tx = UdpTx::default();
        let mut buffer = vec![0u8; MAX_UDP_PAYLOAD + 1];
        let mut discard = [0u8; 64];
        let place = permit.0.udp();
        let evicted = async {
            match &place {
                Some(place) => place.evicted().await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(evicted);
        loop {
            tokio::select! {
                biased;
                _ = cancelled(&mut cancel) => {
                    let _ = send.reset(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
                    let _ = recv.stop(VarInt::from_u32(STREAM_ERROR_NOT_ALLOWED));
                    break;
                }
                // The source's next datagram opens an association again.
                _ = &mut evicted => break,
                // A datagram from the source node goes to the target.
                payload = incoming.recv() => match payload {
                    Some(payload) => {
                        if let Some(place) = &place {
                            place.touch();
                        }
                        if !still_outside(&socket, &mut routes_version) {
                            break;
                        }
                        let _ = socket.send(&payload.payload).await;
                    }
                    None => break,
                },
                // A datagram from the target goes to the source node.
                read = socket.recv(&mut buffer) => match read {
                    Ok(read) => {
                        if let Some(place) = &place {
                            place.touch();
                        }
                        if tx.send(&conn, flow_id, true, &buffer[..read], &shared).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                // The stream itself carries no bytes; a clean end or an error
                // both end the association.
                read = recv.read(&mut discard) => match read {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => {
                        state.flush_datagrams().await;
                        while let Ok(payload) = incoming.try_recv() {
                            if !still_outside(&socket, &mut routes_version) {
                                break;
                            }
                            let _ = socket.send(&payload.payload).await;
                        }
                        break;
                    }
                },
            }
        }
        state.remove_flow(false, flow_id);
        shared.cancel.send_replace(true);
        drop(permit);
    }))
}

/// False when, since the last look, a new route sends the association's
/// datagrams into this host's own TUN device, or this process took the port
/// they go to. A connected UDP socket follows both, unlike the check made when
/// it was opened.
#[cfg(feature = "router")]
fn still_outside(socket: &tokio::net::UdpSocket, seen: &mut u32) -> bool {
    let version = router::own_routes_version();
    if version == *seen {
        return true;
    }
    *seen = version;
    !router::reaches_inside(Proto::Udp, socket.local_addr(), socket.peer_addr())
}

/// True when the peer has already written another byte that the protocol does
/// not allow in this header.
///
/// This polls once without waiting, so a well formed header costs no latency; a
/// header that arrives split across packets is not detected, which is the price
/// of never delaying a valid PING.
async fn has_buffered_byte(recv: &mut RecvStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::ZERO, recv.read(&mut byte)).await,
        Ok(Ok(Some(_)))
    )
}

async fn cancelled(rx: &mut watch::Receiver<bool>) -> bool {
    loop {
        if *rx.borrow_and_update() {
            return true;
        }
        if rx.changed().await.is_err() {
            return true;
        }
    }
}

/// Resets a dial stream the destination refused.
fn reset_dial_stream(mut send: SendStream, code: u32) {
    let _ = send.reset(VarInt::from_u32(code));
}

/// How much the peer has sent: a peer that is gone sends nothing more.
fn datagrams_received(conn: &PeerConn) -> u64 {
    conn.connection().stats().udp_rx.datagrams
}

async fn read_status(recv: &mut RecvStream) -> Result<StreamStatus, SessionError> {
    let mut status = [0u8; 1];
    match recv.read(&mut status).await {
        Ok(Some(1)) => Ok(StreamStatus::from_byte(status[0])),
        Err(error) if matches!(read_failure(&error), StreamFailure::PolicyDenied) => {
            Err(SessionError::Denied)
        }
        _ => Err(SessionError::Unreachable),
    }
}

async fn read_varint(recv: &mut RecvStream) -> Result<u64, SessionError> {
    let mut buffer = [0u8; 8];
    recv.read_exact(&mut buffer[..1])
        .await
        .map_err(|_| SessionError::Unreachable)?;
    let len = match buffer[0] >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if len > 1 {
        recv.read_exact(&mut buffer[1..len])
            .await
            .map_err(|_| SessionError::Unreachable)?;
    }
    varint::decode(&buffer[..len])
        .map(|(value, _)| value)
        .map_err(|_| SessionError::Protocol("the peer sent a malformed flow id"))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn io_error(error: SessionError) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, error)
}

/// Reads the header of a stream. The error is the code to reset the stream with,
/// or `None` when nothing arrived at all, so that there is nothing to answer.
async fn read_header(recv: &mut RecvStream) -> Result<StreamHeader, Option<u32>> {
    let mut header = [0u8; MAX_STREAM_HEADER_LEN];
    if recv.read_exact(&mut header[..1]).await.is_err() {
        return Err(None);
    }
    // The routed headers carry a variable length target after the port, so
    // the header is read in two steps instead of one fixed size.
    let used = match header[0] {
        STREAM_TCP_CONNECT | STREAM_UDP_ASSOC => {
            if recv.read_exact(&mut header[1..3]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            3
        }
        STREAM_TCP_CONNECT_VIA | STREAM_UDP_ASSOC_VIA => {
            if recv.read_exact(&mut header[1..4]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            let length = header[3] as usize;
            if length == 0 {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            if recv.read_exact(&mut header[4..4 + length]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            4 + length
        }
        latchet_proto::session::STREAM_ICMP_ECHO_VIA => {
            if recv.read_exact(&mut header[1..2]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            let length = header[1] as usize;
            if length == 0 {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            if recv.read_exact(&mut header[2..2 + length]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            2 + length
        }
        #[cfg(feature = "daemon")]
        latchet_proto::session::STREAM_LOOKUP => {
            if recv.read_exact(&mut header[1..4]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            let length = header[3] as usize;
            if recv.read_exact(&mut header[4..4 + length]).await.is_err() {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            4 + length
        }
        PING_TYPE => {
            if recv
                .read_exact(&mut header[1..PING_HEADER_LEN])
                .await
                .is_err()
            {
                return Err(Some(STREAM_ERROR_MALFORMED_HEADER));
            }
            PING_HEADER_LEN
        }
        STREAM_RESERVED_L3 => 1,
        _ => {
            return Err(Some(
                latchet_proto::session::STREAM_ERROR_UNKNOWN_STREAM_TYPE,
            ));
        }
    };
    StreamHeader::decode(&header[..used])
        .map(|(header, _)| header)
        .map_err(|_| Some(STREAM_ERROR_MALFORMED_HEADER))
}

/// Reads the rest of an ICMP echo stream; `None` when it is malformed.
#[cfg(feature = "daemon")]
async fn read_icmp_request(
    recv: &mut RecvStream,
) -> Option<latchet_proto::session::IcmpEchoRequest> {
    let mut raw = vec![0u8; 7];
    recv.read_exact(&mut raw).await.ok()?;
    let payload_len = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    if payload_len > latchet_proto::limits::MAX_ICMP_ECHO_PAYLOAD {
        return None;
    }
    raw.resize(7 + payload_len, 0);
    recv.read_exact(&mut raw[7..]).await.ok()?;
    if has_buffered_byte(recv).await {
        return None;
    }
    latchet_proto::session::IcmpEchoRequest::decode(&raw).ok()
}

/// Writes an answer. A peer can withhold the room for it, so it does not wait
/// for ever.
async fn answer(send: &mut SendStream, bytes: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(STREAM_OPEN_TIMEOUT, send.write_all(bytes)).await,
        Ok(Ok(()))
    )
}

/// The connections of a node, one per peer, and how its windows are divided.
#[derive(Default)]
struct Connections {
    live: HashMap<NodeKey, ConnEntry>,
    /// The peers with a receive window, in the order they got one.
    receivers: Vec<Receiver>,
    /// Maps each peer in `receivers` to its slot index for O(1) lookup.
    receiver_index: HashMap<NodeKey, usize>,
    /// Number of live connections currently counted as wide senders.
    live_senders: usize,
    /// Number of receivers with non-empty `ended` whose live connection (if any)
    /// is not currently counted as a wide sender.
    ended_only_senders: usize,
    /// Power-of-two sender bucket last applied to live wide connections' send windows.
    applied_send_bucket: u64,
    /// When `share_windows` last ran via `share_windows_if_due`.
    last_shared: Option<Instant>,
}

/// A peer that can have sent data nobody has read yet.
struct Receiver {
    peer: NodeKey,
    /// Its connections that ended. A local application that does not read keeps
    /// the streams of one, and with them what the peer had sent, so a peer must
    /// not get the whole window again just by connecting again.
    ended: Vec<Weak<ConnectionState>>,
}

impl std::ops::Deref for Connections {
    type Target = HashMap<NodeKey, ConnEntry>;
    fn deref(&self) -> &Self::Target {
        &self.live
    }
}

impl std::ops::DerefMut for Connections {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.live
    }
}

fn sender_bucket(senders: usize) -> u64 {
    (senders.max(1) as u64).next_power_of_two()
}

fn prune_ended(ended: &mut Vec<Weak<ConnectionState>>) {
    ended.retain(|state| {
        state.upgrade().is_some_and(|state| {
            // An open that is under way becomes a stream.
            state.pending_dials.load(Ordering::SeqCst) > 0
                || state.active_streams.load(Ordering::SeqCst) > 0
        })
    });
}

impl Connections {
    /// Rebalances windows unless a pass already ran within half a keepalive
    /// interval. Returns `true` when a pass ran.
    fn share_windows_if_due(&mut self) -> bool {
        self.share_windows_if_due_at(Instant::now())
    }

    fn share_windows_if_due_at(&mut self, now: Instant) -> bool {
        if self
            .last_shared
            .is_some_and(|last| now.saturating_duration_since(last) < KEEPALIVE_INTERVAL / 2)
        {
            return false;
        }
        self.last_shared = Some(now);
        self.share_windows();
        true
    }

    /// Drains all live connections and settles receiver accounting.
    fn drain_live(&mut self) -> Vec<ConnEntry> {
        self.live_senders = 0;
        self.applied_send_bucket = 0;
        let drained = self.live.drain().map(|(_, entry)| entry).collect();
        if !self.receivers.is_empty() {
            self.settle();
        }
        drained
    }

    /// Registers a newly widened peer in O(1), and only rescans all live send
    /// windows when the total sender count crosses a power-of-two boundary.
    fn widen_peer(&mut self, peer: NodeKey, state: &Arc<ConnectionState>) {
        let Some(entry) = self.live.get_mut(&peer) else {
            return;
        };
        // A connection that was replaced meanwhile is about to close.
        if !Arc::ptr_eq(&entry.state, state) {
            return;
        }
        // Periodic `share_windows` may have already withdrawn `wide` after all
        // streams closed, or already widened this connection before we locked.
        if !entry.state.wide.load(Ordering::SeqCst) || entry.send_window.is_some() {
            return;
        }

        let idx = if let Some(&idx) = self.receiver_index.get(&peer) {
            let known = &mut self.receivers[idx];
            let was_ended_only = !known.ended.is_empty();
            prune_ended(&mut known.ended);
            if was_ended_only {
                self.ended_only_senders = self.ended_only_senders.saturating_sub(1);
            }
            entry.held = known.ended.len();
            idx
        } else {
            let idx = self.receivers.len();
            self.receivers.push(Receiver {
                peer,
                ended: Vec::new(),
            });
            self.receiver_index.insert(peer, idx);
            entry.held = 0;
            idx
        };

        let receive_window = crate::transport::shared_window(idx + 1, entry.held);
        if entry
            .receive_window
            .is_none_or(|given| given < receive_window)
        {
            entry.receive_window = Some(receive_window);
            entry.conn.set_receive_window(receive_window);
        }

        self.live_senders += 1;
        let senders = self.live_senders + self.ended_only_senders;
        let new_bucket = sender_bucket(senders);
        let send = Some(crate::transport::shared_window(senders, entry.held));
        entry.send_window = send;
        entry.conn.set_send_window(send);

        if self.applied_send_bucket != new_bucket && self.live_senders > 1 {
            for entry in self.live.values_mut() {
                if entry.send_window.is_none() {
                    continue;
                }
                let send = Some(crate::transport::shared_window(senders, entry.held));
                if entry.send_window != send {
                    entry.send_window = send;
                    entry.conn.set_send_window(send);
                }
            }
        }
        self.applied_send_bucket = new_bucket;
    }

    /// Divides the windows of a node between its connections.
    ///
    /// What a stream sends and the application does not read stays in memory up
    /// to the window, so the windows of all peers together have to have a bound
    /// too. What this side sends can be limited at any time, so the connections
    /// with a stream now share that equally.
    ///
    /// What a peer may send cannot be taken back once it was told: a smaller
    /// window would leave the peer no room at all until everything it sent is
    /// read. So a connection gets its receive window with its first stream, by
    /// how many peers came before, keeps it until it ends, and only gets more
    /// when something before it ends.
    fn share_windows(&mut self) {
        let mut live_senders = 0;
        for (peer, entry) in &mut self.live {
            if !entry.state.wide.load(Ordering::SeqCst) {
                if entry.send_window.take().is_some() {
                    entry.conn.set_send_window(None);
                }
                continue;
            }
            // Withdrawn before looking: a stream that is registered meanwhile
            // either shows here or finds the share gone and asks again.
            entry.state.wide.store(false, Ordering::SeqCst);
            if entry.state.active_streams.load(Ordering::SeqCst) == 0 {
                if entry.send_window.take().is_some() {
                    entry.conn.set_send_window(None);
                }
                continue;
            }
            entry.state.wide.store(true, Ordering::SeqCst);
            live_senders += 1;
            entry.send_window.get_or_insert(0);
            if entry.receive_window.is_none() {
                entry.receive_window = Some(0);
                if !self.receiver_index.contains_key(peer) {
                    let idx = self.receivers.len();
                    self.receivers.push(Receiver {
                        peer: *peer,
                        ended: Vec::new(),
                    });
                    self.receiver_index.insert(*peer, idx);
                }
            }
        }
        self.settle();
        let senders = live_senders + self.ended_only_senders;
        for entry in self.live.values_mut() {
            if entry.send_window.is_none() {
                continue;
            }
            let send = Some(crate::transport::shared_window(senders, entry.held));
            if entry.send_window != send {
                entry.send_window = send;
                entry.conn.set_send_window(send);
            }
        }
        self.live_senders = live_senders;
        self.applied_send_bucket = if live_senders > 0 {
            sender_bucket(senders)
        } else {
            0
        };
    }

    /// Forgets the peers that hold nothing any more, and gives the others the
    /// receive window of their place.
    fn settle(&mut self) {
        let live = &mut self.live;
        let receiver_index = &mut self.receiver_index;
        let mut compacted = false;
        self.receivers.retain_mut(|known| {
            prune_ended(&mut known.ended);
            let receives = |entry: &ConnEntry| entry.receive_window.is_some();
            let keep = !known.ended.is_empty() || live.get(&known.peer).is_some_and(receives);
            if !keep {
                receiver_index.remove(&known.peer);
                compacted = true;
            }
            keep
        });
        let mut ended_only_senders = 0;
        for (before, known) in self.receivers.iter().enumerate() {
            if compacted {
                receiver_index.insert(known.peer, before);
            }
            let Some(entry) = live.get_mut(&known.peer) else {
                if !known.ended.is_empty() {
                    ended_only_senders += 1;
                }
                continue;
            };
            if !known.ended.is_empty() && entry.send_window.is_none() {
                ended_only_senders += 1;
            }
            entry.held = known.ended.len();
            let window = crate::transport::shared_window(before + 1, entry.held);
            if entry.receive_window.is_some_and(|given| given < window) {
                entry.receive_window = Some(window);
                entry.conn.set_receive_window(window);
            }
        }
        self.ended_only_senders = ended_only_senders;
        if compacted {
            crate::shrink_map_if_sparse(receiver_index, 16);
        }
    }

    /// Takes out a connection that ends without running `settle`.
    /// Returns the removed entry and whether it held a receive window, so
    /// batch callers can defer `settle` until after removing all departed peers.
    fn end_deferred(&mut self, peer: &NodeKey) -> Option<(ConnEntry, bool)> {
        let entry = self.live.remove(peer)?;
        if entry.send_window.is_some() {
            self.live_senders = self.live_senders.saturating_sub(1);
            if self.live_senders == 0 {
                self.applied_send_bucket = 0;
            }
        }
        let had_receive_window = entry.receive_window.is_some();
        if had_receive_window {
            if let Some(&idx) = self.receiver_index.get(peer) {
                self.receivers[idx].ended.push(Arc::downgrade(&entry.state));
            }
        }
        Some((entry, had_receive_window))
    }

    /// Takes out a connection that ends.
    fn end(&mut self, peer: &NodeKey) -> Option<ConnEntry> {
        let (entry, had_receive_window) = self.end_deferred(peer)?;
        if had_receive_window {
            self.settle();
        }
        Some(entry)
    }
}

/// Write the status byte that answers a stream header; true when it was written.
async fn answer_status(send: &mut SendStream, status: StreamStatus) -> bool {
    if !answer(send, &[status.as_byte()]).await {
        return false;
    }
    if !status.is_success() {
        let _ = send.finish();
    }
    true
}

/// One cheap round trip on a fresh PING stream.
async fn ping(conn: &PeerConn) -> Result<(), SessionError> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|_| SessionError::Unreachable)?;
    let mut nonce = [0u8; PING_NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| SessionError::NoRuntime)?;
    let mut header = [0u8; PING_HEADER_LEN];
    header[0] = PING_TYPE;
    header[1..].copy_from_slice(&nonce);
    send.write_all(&header)
        .await
        .map_err(|_| SessionError::Unreachable)?;
    let mut echo = [0u8; PING_NONCE_LEN];
    recv.read_exact(&mut echo)
        .await
        .map_err(|error| match error {
            // The path went away while the answer was on its way.
            quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(_)) => {
                SessionError::Unreachable
            }
            _ => SessionError::Protocol("the peer did not echo the ping"),
        })?;
    if echo != nonce {
        return Err(SessionError::Protocol(
            "the peer echoed a different ping nonce",
        ));
    }
    let _ = send.finish();
    Ok(())
}

fn status_kind(status: StreamStatus) -> ConnectionEventKind {
    match status {
        StreamStatus::Success => ConnectionEventKind::Allowed,
        StreamStatus::PolicyDenied => ConnectionEventKind::Denied,
        StreamStatus::PortNotPublished => ConnectionEventKind::NotPublished,
        StreamStatus::TargetUnreachable | StreamStatus::Unsupported => {
            ConnectionEventKind::DestinationUnreachable
        }
    }
}

/// True when a second connection of one pair takes the place of the first,
/// which is `age` old.
fn newer_stays(first: Direction, second: Direction, peer_is_smaller: bool, age: Duration) -> bool {
    match (first, second) {
        // After that long it is no simultaneous dial: the peer lost the first.
        (Direction::Dialed, Direction::Accepted) => peer_is_smaller || age > SIMULTANEOUS_DIALS,
        (Direction::Accepted, Direction::Dialed) => !peer_is_smaller,
        // A newer mutually-authenticated inbound connection means the peer
        // discarded or restarted its earlier accepted session while ours was
        // still open; replacing the stale entry prevents lockouts on resume.
        (Direction::Accepted, Direction::Accepted) => true,
        (Direction::Dialed, Direction::Dialed) => false,
    }
}

/// True when the routes of this router still admit the source and target, and
/// the address the target's name led to.
fn route_allowed_in(
    routes: &[RouteIn],
    src: NodeId,
    proto: Proto,
    port: u16,
    target: &ViaTarget,
    reached: Option<IpAddr>,
) -> bool {
    use latchet_proto::routes::{check_host_target, check_ip_target, HostMatch};
    match target {
        ViaTarget::Ip(ip) => check_ip_target(routes, src, *ip, proto, port).is_ok(),
        ViaTarget::Host(host) => match check_host_target(routes, src, host, proto, port) {
            Ok(HostMatch::Pattern) => true,
            // Only the ranges admit this name, so they decide about the address.
            Ok(HostMatch::Resolution) => matches!(reached, Some(IpAddr::V4(ip))
                if check_ip_target(routes, src, ip, proto, port).is_ok()),
            Err(_) => false,
        },
    }
}

/// True when this node's routes still let it reach the target through a peer.
fn route_allowed_out(
    netmap: &Netmap,
    via: NodeKey,
    proto: Proto,
    port: u16,
    target: &ViaTarget,
) -> Option<bool> {
    let routes = netmap.self_node.routes_out.as_deref()?;
    Some(dial_route(routes, NodeId::from_bytes(via), target, proto, port).is_ok())
}

/// Checks a target against the routes this node may use through `via`.
fn dial_route(
    routes: &[RouteOut],
    via: NodeId,
    target: &ViaTarget,
    proto: Proto,
    port: u16,
) -> Result<(), RouteRefusal> {
    match target {
        ViaTarget::Ip(ip) => check_ip_dial(routes, via, *ip, proto, port),
        ViaTarget::Host(host) => check_host_dial(routes, via, host, proto, port).map(|_| ()),
    }
}

fn publishes(peer: &Peer, proto: Proto, port: u16) -> bool {
    peer.services
        .iter()
        .any(|service: &Service| service.proto == proto && service.port == port)
}

/// True when an online peer's map entry reports the published service unreachable.
///
/// Stale health reports left on an offline peer must not short-circuit dials into
/// `ServiceUnavailable`, because callers expect peer-unreachable or timeout behaviour
/// when the peer itself is down rather than an immediate refusal blaming a local service.
fn service_unavailable(peer: &Peer, proto: Proto, port: u16) -> bool {
    peer.online
        && peer.services.iter().any(|service: &Service| {
            service.proto == proto && service.port == port && service.available == Some(false)
        })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|error| error.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_peer_that_lost_its_connection_gets_a_new_one_whatever_its_key() {
        use super::{newer_stays, Direction::*};
        use std::time::Duration;
        let now = Duration::from_secs(1);
        // Both sides of a simultaneous dial keep the one of the smaller key.
        for smaller in [true, false] {
            assert_eq!(newer_stays(Dialed, Accepted, smaller, now), smaller);
            assert_eq!(newer_stays(Accepted, Dialed, smaller, now), !smaller);
        }
        let later = Duration::from_secs(60);
        assert!(newer_stays(Dialed, Accepted, false, later));
    }

    use super::*;

    #[tokio::test]
    async fn a_local_address_in_use_is_not_given_to_a_second_connection() {
        let service = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the local service");
        let target = crate::services::LocalTarget::Addr(service.local_addr().expect("address"));
        // Other services have a quarter of the addresses the system chooses from.
        let others: Vec<Source> = (32768..=u16::MAX)
            .filter(|port| port % 8 < 2)
            .filter_map(|port| Source::claim((Ipv4Addr::LOCALHOST, port).into()))
            .collect();
        let permits = Arc::new(Semaphore::new(64));
        let places = Arc::new(Semaphore::new(64));
        let mut open = Vec::new();
        for _ in 0..32 {
            let place = places.clone().try_acquire_owned().ok().map(LocalSocket);
            // Eight taken addresses in a row are unlikely, but not impossible.
            open.extend(connect_backend(target.clone(), permits.clone(), place).await);
        }
        assert!(open.len() > 24);
        for (socket, _) in &open {
            assert!(socket.local_addr().expect("address").port() % 8 >= 2);
        }

        // An address is free again once its connection is gone.
        let (socket, permit) = open.pop().expect("a connection");
        let address = socket.local_addr().expect("address");
        assert!(Source::claim(address).is_none());
        drop(socket);
        drop(permit);
        assert!(Source::claim(address).is_some());
        drop(others);
    }

    #[test]
    fn schedule_constants_are_fixed() {
        assert_eq!(SCHEDULE_WINDOW, Duration::from_secs(1));
        assert_eq!(SCHEDULE_THRESHOLD, 256 * 1024);
        const _: () = assert!(INTERACTIVE_PRIORITY > BULK_PRIORITY);
    }

    #[test]
    fn small_exchanges_stay_interactive() {
        let start = Instant::now();
        let mut class = StreamClass::new(start);
        for step in 0..50u32 {
            let now = start + Duration::from_millis(100) * step;
            assert_eq!(class.record(now, 1024), None);
        }
    }

    #[test]
    fn crossing_the_threshold_demotes_once() {
        let start = Instant::now();
        let mut class = StreamClass::new(start);
        let mut changes = Vec::new();
        for step in 0..8u32 {
            let now = start + Duration::from_millis(10) * step;
            changes.extend(class.record(now, 64 * 1024));
        }
        assert_eq!(changes, vec![BULK_PRIORITY]);
    }

    #[test]
    fn a_bulk_stream_is_promoted_after_a_quiet_window() {
        let start = Instant::now();
        let mut class = StreamClass::new(start);
        assert_eq!(
            class.record(start, SCHEDULE_THRESHOLD as usize),
            Some(BULK_PRIORITY)
        );
        // Still sending hard in the next window: stays bulk.
        let next = start + SCHEDULE_WINDOW;
        assert_eq!(class.record(next, SCHEDULE_THRESHOLD as usize), None);
        // A window that stayed below the threshold, then more data: promoted.
        let quiet = next + SCHEDULE_WINDOW;
        assert_eq!(class.record(quiet, 1024), None);
        let after = quiet + SCHEDULE_WINDOW;
        assert_eq!(class.record(after, 1024), Some(INTERACTIVE_PRIORITY));
    }

    #[test]
    fn a_long_pause_promotes_on_the_next_write() {
        let start = Instant::now();
        let mut class = StreamClass::new(start);
        class.record(start, SCHEDULE_THRESHOLD as usize);
        let later = start + SCHEDULE_WINDOW * 3;
        assert_eq!(class.record(later, 1024), Some(INTERACTIVE_PRIORITY));
    }

    fn test_route(name: &str, via: NodeId, target: &str) -> RouteOut {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "via": via,
            "targets": [target],
            "ports": ["tcp:8080", "udp:8080"]
        }))
        .expect("a route")
    }

    #[test]
    fn implicit_ip_dial_refuses_overlapping_routers_in_either_order() {
        let ip = Ipv4Addr::new(203, 0, 113, 42);
        let mut routes = [
            test_route("customer-a", NodeId::from_bytes([2; 32]), "203.0.113.0/24"),
            test_route("customer-b", NodeId::from_bytes([3; 32]), "203.0.113.0/24"),
        ];
        for proto in [Proto::Tcp, Proto::Udp] {
            for _ in 0..2 {
                let error = select_ip_destination(&routes, ip, proto, 8080)
                    .expect_err("the destination has two routers");
                assert_eq!(error.code().as_str(), "ambiguous_route");
                routes.reverse();
            }
        }
    }

    #[test]
    fn implicit_ip_dial_allows_overlapping_routes_through_one_router() {
        let ip = Ipv4Addr::new(203, 0, 113, 42);
        let router = NodeId::from_bytes([2; 32]);
        let routes = [
            test_route("subnet", router, "203.0.113.0/24"),
            test_route("host", router, "203.0.113.42"),
        ];
        assert_eq!(
            select_ip_destination(&routes, ip, Proto::Tcp, 8080).unwrap(),
            IpDestination::Router(router)
        );
        assert_eq!(
            select_ip_destination(&routes, ip, Proto::Tcp, 22)
                .unwrap_err()
                .code(),
            ErrorCode::NotFound
        );
    }

    /// An exit route carries public addresses on its ports and nothing else;
    /// there is no direct connection to fall back to.
    #[test]
    fn an_exit_route_carries_covered_ports_and_refuses_the_rest() {
        let router = NodeId::from_bytes([2; 32]);
        let routes = [test_route("exit", router, "0.0.0.0/0")];
        let public = Ipv4Addr::new(1, 1, 1, 1);
        for proto in [Proto::Tcp, Proto::Udp] {
            assert_eq!(
                select_ip_destination(&routes, public, proto, 8080).unwrap(),
                IpDestination::Router(router)
            );
            assert!(select_ip_destination(&routes, public, proto, 53).is_err());
        }
        let lan = Ipv4Addr::new(192, 168, 1, 1);
        assert!(select_ip_destination(&routes, lan, Proto::Tcp, 8080).is_err());
    }

    #[test]
    fn standby_routers_follow_the_named_router_and_never_cross_routes() {
        let ip = Ipv4Addr::new(10, 20, 0, 5);
        let (first, second, other) = (
            NodeId::from_bytes([2; 32]),
            NodeId::from_bytes([3; 32]),
            NodeId::from_bytes([4; 32]),
        );
        let mut crm = test_route("crm", first, "10.20.0.0/24");
        crm.standby = vec![second];
        // Another customer's connector reaches the same addresses.
        let customer = test_route("customer", other, "10.20.0.0/24");
        let routes = [crm.clone(), customer.clone()];
        let target = ViaTarget::Ip(ip);
        let tcp = Some((Proto::Tcp, 8080));
        assert_eq!(
            route_candidates(&routes, first, &target, tcp),
            vec![first, second]
        );
        // Naming the standby prefers it, then falls back to the first router.
        assert_eq!(
            route_candidates(&routes, second, &target, tcp),
            vec![second, first]
        );
        // A router outside every route with standbys has no alternative.
        assert_eq!(route_candidates(&routes, other, &target, tcp), vec![other]);
        // A port or target the route does not cover adds no router.
        assert_eq!(
            route_candidates(&routes, first, &target, Some((Proto::Tcp, 22))),
            vec![first]
        );
        assert_eq!(
            route_candidates(
                &routes,
                first,
                &ViaTarget::Ip(Ipv4Addr::new(10, 30, 0, 1)),
                tcp
            ),
            vec![first]
        );
        assert_eq!(route_candidates(&routes, first, &target, None), vec![first]);

        // An implicit dial picks the preferred router as before; the standby
        // routers come from the routes that router serves.
        let plain = test_route("plain", first, "10.20.0.5");
        assert_eq!(
            select_ip_destination(&[crm.clone(), plain], ip, Proto::Tcp, 8080).unwrap(),
            IpDestination::Router(first)
        );
        let mut swapped = test_route("swapped", second, "10.20.0.5");
        swapped.standby = vec![first];
        assert_eq!(
            select_ip_destination(&[crm, swapped], ip, Proto::Tcp, 8080)
                .unwrap_err()
                .code(),
            ErrorCode::AmbiguousRoute
        );
    }

    #[test]
    fn only_router_failures_move_a_request_to_the_next_router() {
        assert!(router_failure(&SessionError::Unreachable));
        assert!(router_failure(&SessionError::Timeout));
        assert!(router_failure(&SessionError::NotPublished));
        let router = NodeId::from_bytes([7; 32]);
        assert!(router_failure(&SessionError::GrantExpired(router)));
        assert!(!router_failure(&SessionError::PolicyExpired));
        assert!(!router_failure(&SessionError::Denied));
        assert!(!router_failure(&SessionError::Closed));
        assert!(!router_failure(&SessionError::InvalidPort));
    }

    fn event(port: u16) -> ConnectionEvent {
        ConnectionEvent {
            peer: [0x11; 32],
            dir: EventDirection::Outbound,
            proto: Proto::Tcp,
            port,
            kind: ConnectionEventKind::Denied,
            ts: 1_760_000_000,
        }
    }

    fn test_map(version: u64) -> Arc<Netmap> {
        use latchet_proto::identity::{NetworkId, NodeId, NodeName};
        use latchet_proto::netmap::{Network, RelayTicket, SelfNode};
        Arc::new(Netmap {
            version,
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
            relays: Vec::new(),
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
        })
    }

    /// A transport that never connects: enough to run the map watcher.
    #[derive(Debug)]
    pub(super) struct IdleTransport;

    impl PeerTransport for IdleTransport {
        fn connect(&self, _peer: NodeKey) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
            Box::pin(std::future::pending())
        }
        fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
            Box::pin(std::future::pending())
        }
        fn path_info(&self, _peer: NodeKey) -> Option<PathInfo> {
            None
        }
        fn update_netmap(&self, _netmap: &Netmap) {}
        fn close(&self) {}
        fn wait_idle(&self) -> TransportFuture<'_, ()> {
            Box::pin(std::future::ready(()))
        }
    }

    /// A map that passes validation, which the layer runs before applying.
    pub(super) fn valid_map(version: u64) -> Arc<Netmap> {
        use latchet_proto::netmap::{RelayTicket, RelayTicketPayload};
        let mut map = Netmap::clone(&test_map(version));
        let payload = RelayTicketPayload::new(map.self_node.key, map.network.id, 1_760_003_600);
        map.relay_ticket =
            RelayTicket::from_raw(&serde_json::to_vec(&payload).expect("ticket"), &[0u8; 64]);
        Arc::new(map)
    }

    #[cfg(feature = "daemon")]
    #[tokio::test]
    async fn an_open_routed_udp_association_ends_when_this_process_takes_its_port() {
        let target = std::net::SocketAddr::from(([127, 0, 0, 1], 28_432));
        let mut seen = router::own_routes_version();
        let socket = crate::egress::bind_udp((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        socket.connect(target).await.unwrap();
        assert!(still_outside(&socket, &mut seen));
        let _own = crate::own_ports::OwnPort::claim(Proto::Udp, target);
        assert!(!still_outside(&socket, &mut seen));
    }

    #[tokio::test]
    async fn the_layer_keeps_the_map_it_was_handed_instead_of_a_copy() {
        let first = valid_map(1);
        let (sender, receiver) = watch::channel(Arc::clone(&first));
        let layer = SessionLayer::with_transport([1; 32], Arc::new(IdleTransport), receiver)
            .expect("layer");
        let current = layer.inner.netmap.current().expect("applied");
        assert!(Arc::ptr_eq(&current, &first));

        let second = valid_map(2);
        sender.send_replace(Arc::clone(&second));
        tokio::time::timeout(Duration::from_secs(5), async {
            while layer.applied_version() != 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the second map is applied");
        let current = layer.inner.netmap.current().expect("applied");
        assert!(Arc::ptr_eq(&current, &second));
    }

    #[test]
    fn rejected_map_pauses_tls_admission_until_the_verified_replacement_is_applied() {
        use crate::lock::tests::locked_session_fixture;
        use crate::lock::PrepareOutcome;
        use crate::node::prepare_locked_netmap;

        let (mut lock, map, key) = locked_session_fixture(None, None, None);
        let admission = Arc::new(SessionAdmission::default());
        let view = NetmapView {
            admission: Some(admission.clone()),
            ..NetmapView::default()
        };
        let mut verified = map.clone();
        let Ok(PrepareOutcome::Apply(prepared)) =
            prepare_locked_netmap(&mut lock, &admission, &mut verified)
        else {
            panic!("expected verified map to prepare for apply");
        };
        lock.commit_prepared(prepared);
        view.store(Arc::new(verified));
        admission.resume_after(map.version, &lock);
        assert!(PeerFilter::allows(&view, key.as_bytes()));

        let mut rejected = map.clone();
        rejected.version += 1;
        rejected.lock_policy = None;
        let Err(error) = prepare_locked_netmap(&mut lock, &admission, &mut rejected) else {
            panic!("expected map without lock policy to be rejected");
        };
        assert_eq!(error.code, ErrorCode::NetmapInvalid);
        assert!(!PeerFilter::allows(&view, key.as_bytes()));
        let retained = view.peer(key.as_bytes()).unwrap();
        assert!(retained.allow_in.allows(Proto::Tcp, 80));

        // No admission key of this network signed a node of another one.
        let mut foreign = map.clone();
        foreign.version += 1;
        foreign.peers[0].shared = true;
        let Err(error) = prepare_locked_netmap(&mut lock, &admission, &mut foreign) else {
            panic!("expected foreign peer in locked map to be rejected");
        };
        assert_eq!(error.code, ErrorCode::NetmapInvalid);
        assert!(!PeerFilter::allows(&view, key.as_bytes()));

        let mut replacement = map;
        replacement.version += 2;
        let Ok(PrepareOutcome::Apply(prepared)) =
            prepare_locked_netmap(&mut lock, &admission, &mut replacement)
        else {
            panic!("expected replacement map to prepare for apply");
        };
        lock.commit_prepared(prepared);
        admission.resume_after(replacement.version, &lock);
        assert!(!PeerFilter::allows(&view, key.as_bytes()));
        view.store(Arc::new(replacement));
        assert!(PeerFilter::allows(&view, key.as_bytes()));
    }

    #[test]
    fn signed_deadlines_apply_to_new_sessions_without_a_netmap_update() {
        use crate::lock::tests::locked_session_fixture;

        let peer_deadline = unix_now();
        let own_deadline = peer_deadline + 60;
        let policy_deadline = own_deadline + 60;
        let (mut lock, mut map, peer) = locked_session_fixture(
            Some(own_deadline),
            Some(peer_deadline),
            Some(policy_deadline),
        );
        lock.apply_to_map(&mut map, peer_deadline - 1).unwrap();
        let own_key = map.self_node.key;
        let admission = Arc::new(SessionAdmission::default());
        admission.resume_after(map.version, &lock);
        let view = NetmapView {
            admission: Some(admission),
            ..NetmapView::default()
        };
        view.store(Arc::new(map));

        let key = peer.as_bytes();
        assert!(view.check_new_session(key, peer_deadline - 1).is_ok());
        assert!(matches!(
            view.check_new_session(key, peer_deadline),
            Err(SessionError::GrantExpired(expired)) if expired == peer
        ));
        assert!(!PeerFilter::allows(&view, key));
        assert!(matches!(
            view.check_new_session(key, own_deadline),
            Err(SessionError::GrantExpired(expired)) if expired == own_key
        ));
        assert!(matches!(
            view.check_new_session(key, policy_deadline),
            Err(SessionError::PolicyExpired)
        ));
        assert!(view.peer(key).unwrap().allow_in.allows(Proto::Tcp, 80));
    }

    /// The first dial waits for the next map push and is woken by it.
    #[tokio::test]
    async fn waiting_for_a_newer_map_wakes_on_the_next_push() {
        let view = Arc::new(NetmapView::default());
        let writer = view.clone();
        let pushed = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            writer.store(test_map(7));
        });
        assert!(view.wait_newer(0, Duration::from_secs(1)).await);
        assert_eq!(view.version(), 7);
        pushed.await.expect("push task");
        // Nothing newer arrives, so the wait reports the timeout instead of
        // blocking forever.
        assert!(!view.wait_newer(7, Duration::from_millis(20)).await);
    }

    /// The queue keeps the newest decisions and counts what it dropped.
    #[tokio::test]
    async fn connection_event_queue_drops_the_oldest_and_counts_it() {
        let runtime = tokio::runtime::Handle::current();
        let (sink, forwarder) = EventSink::new(&runtime);
        // No await between the emissions, so nothing is forwarded and the queue
        // has to make room by itself.
        for port in 0..(EVENT_QUEUE as u16 + 44) {
            sink.emit(event(port));
        }
        assert_eq!(sink.dropped(), 44);

        let mut receiver = sink.take_receiver();
        let mut received = Vec::new();
        while let Ok(Some(event)) =
            tokio::time::timeout(Duration::from_millis(100), receiver.recv()).await
        {
            received.push(event.port);
        }
        assert_eq!(received.len(), EVENT_QUEUE);
        assert_eq!(received.first().copied(), Some(44));
        assert_eq!(received.last().copied(), Some(EVENT_QUEUE as u16 + 43));
        forwarder.abort();
    }

    /// The per connection UDP flow table refuses to grow past the protocol
    /// limit, so one peer cannot make the node allocate without bound.
    #[tokio::test]
    async fn the_udp_flow_table_is_bounded() {
        let state = ConnectionState::new();
        let (sender, _receiver) = mpsc::channel(1);
        for flow in 0..MAX_UDP_ASSOCIATIONS as u64 {
            assert!(state.insert_flow(false, flow, sender.clone()));
        }
        assert!(!state.insert_flow(false, MAX_UDP_ASSOCIATIONS as u64, sender));
        // The two directions have separate tables, as the association flow ids
        // do, so filling one does not block the other.
        let (sender, _receiver) = mpsc::channel(1);
        assert!(state.insert_flow(true, 0, sender));
    }

    #[test]
    fn udp_direction_distinguishes_shared_flow_ids_and_expiry_reports_loss() {
        let (reported, mut drops) = mpsc::unbounded_channel();
        let reporter: UdpDropReporter = Arc::new(move |reason, _, _| {
            reported.send(reason).unwrap();
        });
        let state = ConnectionState::with_udp_reporter(
            None,
            Arc::new(OnceLock::from(reporter)),
            mpsc::channel(1).0,
        );
        let (dialed, mut dialed_rx) = mpsc::channel(1);
        let (accepted, mut accepted_rx) = mpsc::channel(1);
        assert!(state.insert_flow(true, 0, dialed));
        assert!(state.insert_flow(false, 0, accepted));
        let mut deadline = None;
        let encode = |to_initiator, fragment, payload| {
            UdpDatagram::new(0, to_initiator, fragment, payload)
                .unwrap()
                .encode()
                .unwrap()
        };
        state.route_datagram(&encode(false, None, b"accepted"), &mut deadline);
        state.route_datagram(&encode(true, None, b"dialed"), &mut deadline);
        assert_eq!(dialed_rx.try_recv().unwrap().payload, b"dialed");
        assert_eq!(accepted_rx.try_recv().unwrap().payload, b"accepted");
        assert!(deadline.is_none());
        let fragment = UdpFragment {
            packet: 0,
            offset: 0,
            total: 3,
        };
        state.route_datagram(&encode(true, Some(fragment), b"ab"), &mut deadline);
        let deadline = deadline.unwrap();
        assert_eq!(state.expire_udp(deadline), None);
        assert!(dialed_rx.try_recv().is_err());
        assert_eq!(drops.try_recv().unwrap(), UdpDropReason::ReassemblyTimeout);
        assert!(drops.try_recv().is_err());
    }

    #[test]
    fn a_burst_waits_for_a_late_receiver_but_not_without_bound() {
        let state = ConnectionState::new();
        let (sender, mut receiver) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
        assert!(state.insert_flow(false, 0, sender));
        let deliver = |payload: &[u8]| {
            let frame = UdpDatagram::new(0, false, None, payload)
                .unwrap()
                .encode()
                .unwrap();
            state.route_datagram(&frame, &mut None);
        };
        // 10 ms of a 300 Mbit/s flow.
        for _ in 0..313 {
            deliver(&[0; 1200]);
        }
        let mut queued = Vec::new();
        while let Ok(datagram) = receiver.try_recv() {
            queued.push(datagram);
        }
        assert_eq!(queued.len(), 313);
        queued.clear();
        // Tiny datagrams use up the share of the connection before the queues.
        let share = MAX_QUEUED_UDP_BYTES / MIN_QUEUED_CHARGE;
        let mut receivers = vec![receiver];
        for flow in 1..=(share / MAX_QUEUED_DATAGRAMS) as u64 {
            let (sender, receiver) = mpsc::channel(MAX_QUEUED_DATAGRAMS);
            assert!(state.insert_flow(false, flow, sender));
            receivers.push(receiver);
        }
        for flow in 0..receivers.len() as u64 {
            let frame = UdpDatagram::new(flow, false, None, b"x")
                .unwrap()
                .encode()
                .unwrap();
            for _ in 0..MAX_QUEUED_DATAGRAMS {
                state.route_datagram(&frame, &mut None);
            }
        }
        let waiting: usize = receivers.iter().map(mpsc::Receiver::len).sum();
        assert_eq!(waiting, share);
    }

    /// Only one receiver exists; a second caller gets a closed channel.
    #[tokio::test]
    async fn a_second_event_receiver_is_closed() {
        let runtime = tokio::runtime::Handle::current();
        let (sink, forwarder) = EventSink::new(&runtime);
        let _first = sink.take_receiver();
        let mut second = sink.take_receiver();
        assert!(second.recv().await.is_none());
        forwarder.abort();
    }

    #[test]
    fn stream_registry_shrinks_capacity_after_burst_streams_drop() {
        let registry = Arc::new(StreamRegistry::default());
        let state = Arc::new(ConnectionState::new());
        let peer = [0x11; 32];
        let mut held = Vec::with_capacity(100);
        for _ in 0..100 {
            held.push(registry.register(peer, Proto::Tcp, 9400, Direction::Dialed, state.clone()));
        }
        assert_eq!(registry.len(), 100);
        assert!(lock(&registry.streams).capacity() >= 100);
        held.clear();
        assert_eq!(registry.len(), 0);
        // Deleted slots lower the capacity a map reports, and by how much
        // depends on its random hash seed; up to 16 the map is left as it is.
        assert!(lock(&registry.streams).capacity() <= 16);
        assert!(state.idle_elapsed().is_some());
    }

    #[test]
    fn dial_guard_keeps_connection_active_until_dropped() {
        let state = Arc::new(ConnectionState::new());
        assert!(!state.is_active());
        assert!(state.idle_elapsed().is_some());
        {
            let _guard = DialGuard::new(state.clone());
            assert!(state.is_active());
            assert!(state.idle_elapsed().is_none());
        }
        assert!(!state.is_active());
        assert!(state.idle_elapsed().is_some());
    }

    #[tokio::test]
    async fn paused_peer_fails_dial_and_ping_immediately_without_touching_transport() {
        #[derive(Debug, Default)]
        struct NeverDialTransport {
            dials: AtomicU64,
        }

        impl PeerTransport for NeverDialTransport {
            fn connect(
                &self,
                _peer: NodeKey,
            ) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
                self.dials.fetch_add(1, Ordering::Relaxed);
                Box::pin(std::future::pending())
            }
            fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
                Box::pin(std::future::pending())
            }
            fn path_info(&self, _peer: NodeKey) -> Option<PathInfo> {
                None
            }
            fn update_netmap(&self, _netmap: &Netmap) {}
            fn close(&self) {}
            fn wait_idle(&self) -> TransportFuture<'_, ()> {
                Box::pin(std::future::ready(()))
            }
        }

        let peer_id = NodeId::from_bytes([2; 32]);
        let mut map = Netmap::clone(&valid_map(1));
        map.peers.push(latchet_proto::netmap::Peer {
            key: peer_id,
            name: NodeName::parse("mobile").expect("name"),
            ip6: latchet_proto::names::node_ip6(
                &latchet_proto::identity::NetworkId::from_bytes([9; 16]),
                &peer_id,
            ),
            tags: Vec::new(),
            online: false,
            paused: true,
            endpoints: Vec::new(),
            home_relay: None,
            services: vec![Service::new(Proto::Tcp, 8080)],
            allow_in: Default::default(),
            allow_out: latchet_proto::policy::AllowList::canonicalise(vec![
                latchet_proto::policy::PortSpec::tcp(8080),
            ]),
            lock: None,
            offers: Default::default(),
            shared: false,
        });
        let transport = Arc::new(NeverDialTransport::default());
        let (_tx, rx) = watch::channel(Arc::new(map));
        let layer = SessionLayer::with_transport([1; 32], transport.clone(), rx).expect("layer");

        let started = Instant::now();
        let error = layer
            .dial_tcp(peer_id, 8080)
            .await
            .expect_err("paused peer dial fails");
        assert_eq!(error.code(), ErrorCode::PeerPaused);
        assert!(started.elapsed() < Duration::from_secs(1));

        let denied = layer
            .dial_tcp(peer_id, 9090)
            .await
            .expect_err("policy check stays ahead of paused");
        assert_eq!(denied.code(), ErrorCode::PolicyDenied);

        let ping_err = layer
            .ping(peer_id)
            .await
            .expect_err("ping paused peer fails");
        assert_eq!(ping_err.code(), ErrorCode::PeerPaused);

        // Pausing the local layer stops dials cleanly while leaving listeners usable on resume.
        let listener = layer.listen_tcp(7000).expect("listen");
        layer.set_paused(true);
        assert!(layer.is_paused());
        let local_paused = layer
            .dial_tcp(peer_id, 8080)
            .await
            .expect_err("local silent mode refuses dials");
        assert_eq!(local_paused.code(), ErrorCode::Cancelled);
        layer.set_paused(false);
        assert!(!layer.is_paused());
        assert_eq!(listener.port(), 7000);
        assert_eq!(transport.dials.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn via_routers_uses_exact_router_list_and_via_failover() {
        #[derive(Debug, Default)]
        struct RecordingTransport {
            dialed: Mutex<Vec<NodeKey>>,
        }

        impl RecordingTransport {
            fn take_dialed_routers(&self) -> Vec<NodeKey> {
                let mut seen = Vec::new();
                for key in std::mem::take(&mut *lock(&self.dialed)) {
                    if !seen.contains(&key) {
                        seen.push(key);
                    }
                }
                seen
            }
        }

        impl PeerTransport for RecordingTransport {
            fn connect(
                &self,
                peer: NodeKey,
            ) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
                lock(&self.dialed).push(peer);
                Box::pin(std::future::ready(Err(TransportError::Io(
                    std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "unreachable"),
                ))))
            }
            fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
                Box::pin(std::future::pending())
            }
            fn path_info(&self, _peer: NodeKey) -> Option<PathInfo> {
                None
            }
            fn update_netmap(&self, _netmap: &Netmap) {}
            fn close(&self) {}
            fn wait_idle(&self) -> TransportFuture<'_, ()> {
                Box::pin(std::future::ready(()))
            }
        }

        let primary_key = [2; 32];
        let standby_key = [3; 32];
        let primary = NodeId::from_bytes(primary_key);
        let standby = NodeId::from_bytes(standby_key);
        let net_id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
        let make_router = |key: NodeId, name: &str| latchet_proto::netmap::Peer {
            key,
            name: NodeName::parse(name).expect("name"),
            ip6: latchet_proto::names::node_ip6(&net_id, &key),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: Default::default(),
            allow_out: Default::default(),
            lock: None,
            offers: latchet_proto::netmap::Offers::with_router(true),
            shared: false,
        };

        let mut map = Netmap::clone(&valid_map(1));
        map.peers.push(make_router(primary, "exit-a"));
        map.peers.push(make_router(standby, "exit-b"));
        let exit_route = RouteOut {
            name: "exit".to_owned(),
            via: primary,
            targets: vec![
                latchet_proto::routes::RouteTarget::parse("0.0.0.0/0").expect("default cidr")
            ],
            ports: latchet_proto::policy::AllowList::parse(vec![
                latchet_proto::policy::PortSpec::tcp(443),
                latchet_proto::policy::PortSpec::udp(53),
                latchet_proto::policy::PortSpec::parse("icmp").expect("icmp"),
            ])
            .expect("ports"),
            standby: vec![standby],
        };
        map.self_node.routes_out = Some(vec![exit_route]);
        let map = Arc::new(map);

        let make_layer = || {
            let transport = Arc::new(RecordingTransport::default());
            let (tx, rx) = watch::channel(Arc::clone(&map));
            let layer =
                SessionLayer::with_transport([1; 32], transport.clone(), rx).expect("layer");
            (layer, transport, tx)
        };

        let (primary_layer, primary_transport, _tx1) = make_layer();
        let (standby_layer, standby_transport, _tx2) = make_layer();
        let (pair_layer, pair_transport, _tx3) = make_layer();
        let target = ViaTarget::Ip(Ipv4Addr::new(1, 1, 1, 1));

        let primary_check = async {
            let only_primary = [primary];
            #[cfg(feature = "routed-icmp")]
            let (tcp, udp, icmp) = tokio::join!(
                primary_layer.dial_tcp_via_routers(&only_primary, target.clone(), 443),
                primary_layer.associate_udp_via_routers(&only_primary, target.clone(), 53),
                primary_layer.icmp_echo_via_routers(
                    &only_primary,
                    target.clone(),
                    7,
                    1,
                    vec![1, 2, 3]
                ),
            );
            #[cfg(not(feature = "routed-icmp"))]
            let (tcp, udp) = tokio::join!(
                primary_layer.dial_tcp_via_routers(&only_primary, target.clone(), 443),
                primary_layer.associate_udp_via_routers(&only_primary, target.clone(), 53),
            );
            assert!(tcp.is_err());
            assert!(udp.is_err());
            #[cfg(feature = "routed-icmp")]
            assert!(icmp.is_err());
        };

        let standby_check = async {
            let only_standby = [standby];
            #[cfg(feature = "routed-icmp")]
            let (tcp, udp, icmp) = tokio::join!(
                standby_layer.dial_tcp_via_routers(&only_standby, target.clone(), 443),
                standby_layer.associate_udp_via_routers(&only_standby, target.clone(), 53),
                standby_layer.icmp_echo_via_routers(
                    &only_standby,
                    target.clone(),
                    7,
                    2,
                    vec![1, 2, 3]
                ),
            );
            #[cfg(not(feature = "routed-icmp"))]
            let (tcp, udp) = tokio::join!(
                standby_layer.dial_tcp_via_routers(&only_standby, target.clone(), 443),
                standby_layer.associate_udp_via_routers(&only_standby, target.clone(), 53),
            );
            assert!(tcp.is_err());
            assert!(udp.is_err());
            #[cfg(feature = "routed-icmp")]
            assert!(icmp.is_err());
        };

        let pair_check = async {
            assert!(pair_layer
                .dial_tcp_via_routers(&[primary, standby], target.clone(), 443)
                .await
                .is_err());
        };

        tokio::join!(primary_check, standby_check, pair_check);

        // Single-router list dialed only primary and never touched standby.
        assert_eq!(primary_transport.take_dialed_routers(), vec![primary_key]);
        // Single-router list dialed only standby and never fell back to primary.
        assert_eq!(standby_transport.take_dialed_routers(), vec![standby_key]);
        // Multi-router list ran via_failover from primary to standby and remembered failures.
        assert_eq!(
            pair_transport.take_dialed_routers(),
            vec![primary_key, standby_key]
        );
        assert!(pair_layer.router_failed(primary));
        assert!(pair_layer.router_failed(standby));
    }

    #[tokio::test]
    async fn via_routers_denies_disallowed_router_and_ports_without_dialing() {
        #[derive(Debug, Default)]
        struct CountingTransport {
            dials: AtomicUsize,
        }

        impl PeerTransport for CountingTransport {
            fn connect(
                &self,
                _peer: NodeKey,
            ) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
                self.dials.fetch_add(1, Ordering::Relaxed);
                Box::pin(std::future::ready(Err(TransportError::Io(
                    std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "should not dial"),
                ))))
            }
            fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
                Box::pin(std::future::pending())
            }
            fn path_info(&self, _peer: NodeKey) -> Option<PathInfo> {
                None
            }
            fn update_netmap(&self, _netmap: &Netmap) {}
            fn close(&self) {}
            fn wait_idle(&self) -> TransportFuture<'_, ()> {
                Box::pin(std::future::ready(()))
            }
        }

        let allowed_router = NodeId::from_bytes([2; 32]);
        let disallowed_router = NodeId::from_bytes([4; 32]);
        let net_id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
        let make_router = |key: NodeId, name: &str| latchet_proto::netmap::Peer {
            key,
            name: NodeName::parse(name).expect("name"),
            ip6: latchet_proto::names::node_ip6(&net_id, &key),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: Default::default(),
            allow_out: Default::default(),
            lock: None,
            offers: latchet_proto::netmap::Offers::with_router(true),
            shared: false,
        };

        let mut map = Netmap::clone(&valid_map(1));
        map.peers.push(make_router(allowed_router, "exit-a"));
        map.peers
            .push(make_router(disallowed_router, "other-router"));
        map.self_node.routes_out = Some(vec![RouteOut {
            name: "exit".to_owned(),
            via: allowed_router,
            targets: vec![
                latchet_proto::routes::RouteTarget::parse("0.0.0.0/0").expect("default cidr")
            ],
            ports: latchet_proto::policy::AllowList::parse(vec![
                latchet_proto::policy::PortSpec::tcp(443),
                latchet_proto::policy::PortSpec::udp(53),
                latchet_proto::policy::PortSpec::parse("icmp").expect("icmp"),
            ])
            .expect("ports"),
            standby: Vec::new(),
        }]);

        let transport = Arc::new(CountingTransport::default());
        let (_tx, rx) = watch::channel(Arc::new(map));
        let layer = SessionLayer::with_transport([1; 32], transport.clone(), rx).expect("layer");
        let target = ViaTarget::Ip(Ipv4Addr::new(1, 1, 1, 1));

        assert!(matches!(
            layer
                .dial_tcp_via_routers(&[disallowed_router], target.clone(), 443)
                .await,
            Err(SessionError::Denied)
        ));
        assert!(matches!(
            layer
                .associate_udp_via_routers(&[disallowed_router], target.clone(), 53)
                .await,
            Err(SessionError::Denied)
        ));
        #[cfg(feature = "routed-icmp")]
        assert!(matches!(
            layer
                .icmp_echo_via_routers(&[disallowed_router], target.clone(), 7, 1, vec![1, 2, 3])
                .await,
            Err(SessionError::Denied)
        ));

        assert!(matches!(
            layer
                .dial_tcp_via_routers(&[allowed_router], target.clone(), 80)
                .await,
            Err(SessionError::Denied)
        ));
        assert!(matches!(
            layer
                .associate_udp_via_routers(&[allowed_router], target.clone(), 443)
                .await,
            Err(SessionError::Denied)
        ));

        assert_eq!(transport.dials.load(Ordering::Relaxed), 0);
    }
}

#[cfg(test)]
#[path = "tests/session_enforce.rs"]
mod enforce_tests;
