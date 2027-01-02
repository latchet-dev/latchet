//! Node side of the control channel.
//!
//! One task owns the connection: it registers, subscribes to network map
//! pushes, answers liveness pings and reconnects with the backoff the protocol
//! prescribes. The rest of the node talks to it through a handle that sends
//! requests and receives events on a channel, so no other module needs to know
//! about framing, correlation ids or TLS.
//!
//! Nothing here logs a join key, a join key or a relay ticket: the
//! protocol types already redact those, and the request that carries a join
//! secret is built from the token without ever formatting it.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::control::{
    encode_request_frame, AccessRequestUpdate, ConnectionEvent, DirectPeerPath, EmptyParams,
    FrameDecoder, ListAccessRequestsResult, Method, MintChildKeyParams, MintChildKeyResult,
    PeerRelayPunchEvent, PeerRelaysEvent, PushEvent, RegisterLock, RegisterParams, RegisterResult,
    ReportEventsParams, RequestAccessParams, RequestAccessResult, RevokeChildKeyParams,
    ServerFrame, SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{ControlEndpoint, JoinSecret, JoinToken, NodeId, NodeName, Tag};
use latchet_proto::limits::MAX_INFLIGHT_REQUESTS;
use latchet_proto::naming;
use latchet_proto::netmap::{Endpoint, Netmap, Offers, RelayId, Service};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::netmap_view::{MapView, ResyncReason, ViewOutcome};
use crate::pace::Pace;
use crate::proxy::{ProxySettings, TargetAddr};
use crate::server_key::{self, NextServerKey, ServerKeyTrust};
use crate::tls::{self, Identity};

/// Deadline for the TCP connection to one control endpoint.
///
/// A token may name several addresses, and a node tries them in order, so each
/// one gets a short deadline instead of one long deadline for the whole dial: a
/// black-holed first address must not stall the attempt for long enough that a
/// healthy second address times out behind it.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for one request or response.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// How long pausing waits for the server to acknowledge `pause` before
/// shutting down the control socket anyway.
const PAUSE_ACK_TIMEOUT: Duration = Duration::from_secs(2);
/// Interval between liveness pings.
pub const PING_INTERVAL: Duration = Duration::from_secs(30);
/// A connection that delivers no frame for this long is treated as lost.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Window of the first reconnect attempt after a connection was lost, in
/// milliseconds.
///
/// A server restart drops every node at the same instant. A fixed first delay
/// would bring them all back within one second of each other, which is exactly
/// the burst that overwhelms the control plane; spreading the first attempt
/// over five seconds turns the restart into an even arrival process.
pub const FIRST_RECONNECT_SPREAD_MS: u64 = 5_000;
/// Largest reconnect delay in seconds; the exponential stops here.
pub const MAX_BACKOFF_SECS: u64 = 60;
/// Uniform jitter applied to every delay after the first, in percent.
pub const JITTER_PERCENT: u64 = 20;
/// How long a working backup control endpoint is tried before the primary
/// endpoint on reconnects before falling back to canonical order.
pub const BACKUP_STICKY_DURATION: Duration = Duration::from_secs(300);
/// How often a node connected through a backup control endpoint probes the
/// primary control endpoint in the background to switch back once it recovers.
pub const PRIMARY_PROBE_INTERVAL: Duration = Duration::from_secs(300);
/// Optional environment variable overriding [`PRIMARY_PROBE_INTERVAL`] in
/// seconds (`1..=86400`), for lab verification and operator tuning.
const PRIMARY_PROBE_SECS_ENV: &str = "LATCHET_CONTROL_PRIMARY_PROBE_SECS";
/// Size of the buffer used to read frames from the socket.
const READ_BUFFER: usize = 8192;

fn default_primary_probe_interval() -> Duration {
    std::env::var(PRIMARY_PROBE_SECS_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|secs| (1..=86_400).contains(secs))
        .map(Duration::from_secs)
        .unwrap_or(PRIMARY_PROBE_INTERVAL)
}

fn dedup_endpoints(list: Vec<ControlEndpoint>) -> Vec<ControlEndpoint> {
    let mut out = Vec::with_capacity(list.len());
    for endpoint in list {
        if !out.contains(&endpoint) {
            out.push(endpoint);
        }
    }
    out
}

/// The error for a control plane that negotiated no control channel ALPN.
///
/// Every release of the control plane negotiates it, so a server that does not
/// is one this node cannot talk to at all; the node's own release is the one to
/// move the control plane to.
fn control_alpn_missing() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::VersionUnsupported,
        format!(
            "This node runs Latchet {} (protocol {}). \
             The control plane is too old to speak the protocol of this node.",
            naming::PRODUCT_VERSION,
            naming::PROTOCOL_VERSION
        ),
    )
    .with_hint(format!(
        "The control plane needs Latchet {} to work with this node. \
         If you run the control plane yourself, see {}/operator/server for the steps.",
        naming::PRODUCT_VERSION,
        naming::docs_base()
    ))
}

/// State the application can observe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlState {
    /// The client is establishing a connection.
    Connecting,
    /// The server accepted the registration.
    Registered {
        /// Assigned node name.
        name: NodeName,
    },
    /// The connection intentionally paused in silent mode.
    Paused,
    /// The connection was lost and is retried after the given delay.
    Reconnecting {
        /// Consecutive failed attempts so far.
        attempt: u32,
        /// Delay before the next attempt, in milliseconds, after jitter.
        delay_ms: u64,
        /// Error code that ended the previous attempt, when one was reported.
        code: Option<ErrorCode>,
    },
    /// The client stopped on request or after a logout.
    Stopped,
    /// A permanent failure; the client task has stopped and will not retry.
    Failed(ErrorObject),
}

/// Something the control connection produced.
#[derive(Debug, Clone)]
pub enum ControlEvent {
    /// A connection state change.
    State(ControlState),
    /// The control endpoint the connection that registered went through.
    ///
    /// Sent just before [`ControlEvent::Identity`], so the node can keep the
    /// endpoint that works first in its saved list.
    Endpoint(ControlEndpoint),
    /// The identity attributes assigned by the server.
    Identity(RegisterResult),
    /// A complete network map that passed validation and is now applied.
    ///
    /// The map is shared with the view that merges the next delta onto it, so
    /// the node holds one copy of the wire map.
    Netmap(Arc<Netmap>),
    /// A map that arrived but was rejected; the node keeps its previous view.
    NetmapRejected(ErrorObject),
    /// A connection authenticated the announced next server key and the client
    /// pinned it. The node persists the new key before anything else.
    ServerKeyPinned(NodeId),
    /// The key exchange group the control connection just negotiated.
    KeyExchange(Option<String>),
    /// A decision update for an access request submitted by this node.
    AccessRequestUpdate(Box<AccessRequestUpdate>),
    /// Assigned peer relays and host authorization from the control plane.
    PeerRelays(Box<PeerRelaysEvent>),
    /// NAT punch or wake coordination event for peer relays.
    PeerRelayPunch(Box<PeerRelayPunchEvent>),
}

/// Largest number of non-map events held for an application that is not
/// draining its event channel.
///
/// Network maps are not queued: only the newest one matters, because every map
/// is complete and carries its own version. State and identity events are small
/// and rare; the cap only exists so that a stalled receiver cannot make the
/// client grow without bound.
const MAX_QUEUED_EVENTS: usize = 64;

/// Minimum spacing between two `netmap_resync` requests on one connection.
///
/// A node that cannot apply a change asks for a whole map; asking again for
/// every following delta would only add load to a server that is already sending
/// the map, so the requests are spaced out and the server's own rate limit is
/// never the thing that stops the repair.
const RESYNC_INTERVAL: Duration = Duration::from_secs(1);

/// How many resyncs one connection may need before it is replaced.
///
/// A server that keeps sending changes the node cannot apply is either broken or
/// out of step with the version the node holds; reconnecting starts from a whole
/// map and is the one repair the node can make on its own.
const MAX_RESYNC_STREAK: u32 = 3;

/// Events waiting for the application to read them.
///
/// The connection never blocks on event delivery: a client that stops reading
/// its channel would otherwise also stop answering pings, and the server would
/// drop the connection. Delivery is attempted after every protocol step and on
/// the watchdog tick; a full channel keeps the newest map and the queued state
/// events until the next attempt.
#[derive(Debug, Default)]
struct Outbox {
    queue: VecDeque<ControlEvent>,
    map: Option<Arc<Netmap>>,
    /// How many events went into the channel after the last map.
    after_map: Option<usize>,
    closed: bool,
}

impl Outbox {
    /// Whether the last map is still in the channel. The next one waits for it
    /// here, where a newer one replaces it: each map is a whole copy, and a
    /// channel of them is a lot of memory.
    fn map_is_queued(&self, events: &mpsc::Sender<ControlEvent>) -> bool {
        let queued = events.max_capacity() - events.capacity();
        self.after_map.is_some_and(|after| queued > after)
    }

    /// Queues an event for the application.
    fn push(&mut self, event: ControlEvent) {
        match event {
            ControlEvent::Netmap(map) => self.map = Some(map),
            other => {
                // A queued map predating a rejection cannot reopen admission.
                if matches!(other, ControlEvent::NetmapRejected(_)) {
                    self.map = None;
                }
                if self.queue.len() >= MAX_QUEUED_EVENTS {
                    self.queue.pop_front();
                }
                self.queue.push_back(other);
            }
        }
    }

    /// Tries to hand the queued events to the application without blocking.
    ///
    /// Returns false when the application dropped its receiver, which the
    /// client reports as a stop.
    fn flush(&mut self, events: &mpsc::Sender<ControlEvent>) -> bool {
        while let Some(event) = self.queue.pop_front() {
            match events.try_send(event) {
                Ok(()) => self.after_map = self.after_map.map(|after| after + 1),
                Err(TrySendError::Full(event)) => {
                    self.queue.push_front(event);
                    return true;
                }
                Err(TrySendError::Closed(_)) => {
                    self.closed = true;
                    return false;
                }
            }
        }
        crate::shrink_deque_if_empty(&mut self.queue, 16);
        if self.map_is_queued(events) {
            return !events.is_closed();
        }
        if let Some(map) = self.map.take() {
            match events.try_send(ControlEvent::Netmap(map)) {
                Ok(()) => self.after_map = Some(0),
                Err(TrySendError::Full(ControlEvent::Netmap(map))) => {
                    self.map = Some(map);
                    return true;
                }
                Err(TrySendError::Full(_)) => return true,
                Err(TrySendError::Closed(_)) => {
                    self.closed = true;
                    return false;
                }
            }
        }
        true
    }

    /// True when the application dropped its receiver.
    fn is_closed(&self) -> bool {
        self.closed
    }

    fn has_pending(&self) -> bool {
        !self.queue.is_empty() || self.map.is_some()
    }
}

/// Why the client task stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEnd {
    /// A logout was sent and answered, or a shutdown was requested.
    Stopped,
    /// A permanent registration error; retrying cannot help.
    Failed(ErrorObject),
    /// Membership ended after the node had registered.
    MembershipEnded(ErrorObject),
}

/// Why one connection attempt ended.
enum Attempt {
    /// The client was told to stop or logged out.
    Stopped,
    /// The client paused in silent mode and holds the socket closed.
    Paused,
    /// A permanent error: the whole task stops.
    Permanent(ErrorObject),
    /// The background probe established an authenticated TLS 1.3 connection to
    /// the primary control endpoint; switch over without reconnect backoff.
    SwitchToPrimary(StagedPrimary),
    /// A transient error: the task reconnects.
    Transient {
        /// Whether registration succeeded before the error.
        registered: bool,
        /// The error code the server reported, when it reported one.
        code: Option<ErrorCode>,
        cause: RetryCause,
    },
}

/// An authenticated primary control connection handed off from a background
/// probe to replace an active backup session.
struct StagedPrimary {
    endpoint: ControlEndpoint,
    tls: Box<tokio_rustls::client::TlsStream<TcpStream>>,
    matched: Option<NodeId>,
    previous: ControlEndpoint,
}

struct TransportParams {
    server_keys: Arc<ServerKeyTrust>,
    identity: Arc<Identity>,
    proxy: Option<Arc<ProxySettings>>,
    /// The addresses are from the join key, which the user chose to trust.
    joining: bool,
}

#[derive(Clone, Copy, Debug)]
enum RetryCause {
    ProtocolDesign,
    HandshakeTimeout,
    RequestTimeout,
    ServerClosed,
    ServerError,
    IdleTimeout,
    TransportError,
}

impl RetryCause {
    fn label(self) -> &'static str {
        match self {
            Self::ProtocolDesign => "protocol_design",
            Self::HandshakeTimeout => "handshake_timeout",
            Self::RequestTimeout => "request_timeout",
            Self::ServerClosed => "server_closed",
            Self::ServerError => "server_error",
            Self::IdleTimeout => "idle_timeout",
            Self::TransportError => "transport_error",
        }
    }
}

/// Why one connection attempt ended internally.
#[derive(Debug, thiserror::Error)]
enum ConnectionError {
    /// The socket or TLS layer failed.
    #[error("control connection I/O failed: {0}")]
    Io(io::Error),
    /// The TLS configuration was rejected locally.
    #[error("control channel TLS setup failed: {0}")]
    Tls(#[from] tls::TlsError),
    /// The peer sent bytes that are not a valid message.
    #[error("the server sent a message this client cannot decode")]
    Protocol,
    /// The TCP connection opened but the TLS handshake missed its deadline.
    #[error("the control endpoint did not finish the TLS handshake in time")]
    HandshakeTimeout,
    /// A request was not answered in time.
    #[error("the server did not answer within 15 seconds")]
    RequestTimeout,
    /// Nothing arrived for too long.
    #[error("the server sent nothing for 90 seconds")]
    Idle,
    /// The connection was closed by the server.
    #[error("the server closed the control connection")]
    Closed,
    /// The server presented a key this node does not trust.
    #[error("the server presented a key this node does not trust")]
    ServerKeyChanged,
    /// The server kept sending map changes the node could not apply.
    #[error("the server sent network map changes this node could not apply")]
    MapStreamBroken,
}

impl ConnectionError {
    /// The code reported to the application for a transient failure.
    fn code(&self) -> ErrorCode {
        match self {
            ConnectionError::Io(_)
            | ConnectionError::Tls(_)
            | ConnectionError::HandshakeTimeout
            | ConnectionError::Closed => ErrorCode::ControlUnavailable,
            ConnectionError::Protocol => ErrorCode::InvalidRequest,
            ConnectionError::RequestTimeout | ConnectionError::Idle => ErrorCode::Timeout,
            ConnectionError::ServerKeyChanged => ErrorCode::ServerKeyChanged,
            ConnectionError::MapStreamBroken => ErrorCode::NetmapInvalid,
        }
    }

    fn retry_cause(&self) -> RetryCause {
        match self {
            Self::Protocol | Self::MapStreamBroken | Self::ServerKeyChanged => {
                RetryCause::ProtocolDesign
            }
            Self::HandshakeTimeout => RetryCause::HandshakeTimeout,
            Self::RequestTimeout => RetryCause::RequestTimeout,
            Self::Closed => RetryCause::ServerClosed,
            Self::Idle => RetryCause::IdleTimeout,
            Self::Io(_) | Self::Tls(_) => RetryCause::TransportError,
        }
    }

    /// The error object reported to the application when a request fails.
    fn to_error_object(&self) -> ErrorObject {
        ErrorObject::new(self.code(), self.to_string())
    }
}

/// Everything the client needs to reach and authenticate to the control plane.
pub struct ControlConfig {
    /// Control endpoint from the join key or the node state file.
    pub endpoint: ControlEndpoint,
    /// Other control endpoints from the join key, in its order.
    ///
    /// Empty for a token that names one address, and for a node that reconnects
    /// from saved state without a token.
    pub additional_endpoints: Vec<ControlEndpoint>,
    /// The server keys this connection may trust.
    ///
    /// Holds the pinned key and, while a rotation is in flight, the announced
    /// next key. The node passes its own shared trust state so pinning the next
    /// key here is visible to the path layer too.
    pub server_keys: Arc<ServerKeyTrust>,
    /// This node's key and certificate.
    pub identity: Arc<Identity>,
    /// Join key used for the first registration, if any.
    pub join_secret: Option<JoinSecret>,
    /// Name the node asks for at its first registration.
    pub requested_name: Option<NodeName>,
    /// Whether the node keeps its identity only in memory.
    pub ephemeral: bool,
    /// Operating system host name; informational only.
    pub hostname: String,
    /// Operating system family; informational only.
    pub os: String,
    /// CPU architecture; informational only.
    pub arch: String,
    /// Client software version; informational only.
    pub version: String,
    /// Outbound proxy the TCP connection to the control endpoint goes through.
    pub proxy: Option<Arc<ProxySettings>>,
    /// The lock proof sent with the first registration of a locked network.
    ///
    /// None in an unlocked network, which is every network that was not
    /// initialised with a network key.
    pub lock_proof: Option<RegisterLock>,
    /// Backup endpoint to try first when starting from saved state after a
    /// previous failover, while keeping `endpoint` as the canonical primary.
    pub preferred_endpoint: Option<ControlEndpoint>,
    /// How long a working backup endpoint stays preferred on reconnects.
    pub backup_sticky_duration: Duration,
    /// How often to probe the primary endpoint while connected via a backup.
    pub primary_probe_interval: Duration,
}

impl ControlConfig {
    /// Builds a configuration from a join key and a node identity.
    ///
    /// The lock proof, when the network is locked, is set by the caller with
    /// [ControlConfig::with_lock_proof]: it is signed by the node at start, not
    /// carried ready-made in the token.
    pub fn from_token(token: &JoinToken, identity: Arc<Identity>) -> Self {
        Self {
            endpoint: token.endpoint().clone(),
            additional_endpoints: token.additional_endpoints().to_vec(),
            server_keys: ServerKeyTrust::new(token.server_key(), None),
            identity,
            join_secret: Some(token.secret().clone()),
            requested_name: None,
            ephemeral: false,
            hostname: hostname(),
            os: platform_os(),
            arch: platform_arch(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            proxy: None,
            lock_proof: None,
            preferred_endpoint: None,
            backup_sticky_duration: BACKUP_STICKY_DURATION,
            primary_probe_interval: default_primary_probe_interval(),
        }
    }

    /// Attaches the lock proof of a locked network's first registration.
    pub fn with_lock_proof(mut self, proof: Option<RegisterLock>) -> Self {
        self.lock_proof = proof;
        self
    }

    /// Builds a configuration for a node that reconnects from saved state.
    ///
    /// A node that already registered keeps the control endpoints and the
    /// server key in its state directory, so it can reconnect without the join
    /// key. The first endpoint is the one that answered last; the others are
    /// tried after it, in order.
    pub fn from_saved(
        endpoint: ControlEndpoint,
        additional_endpoints: Vec<ControlEndpoint>,
        server_key: NodeId,
        identity: Arc<Identity>,
    ) -> Self {
        Self {
            endpoint,
            additional_endpoints,
            server_keys: ServerKeyTrust::new(server_key, None),
            identity,
            join_secret: None,
            requested_name: None,
            ephemeral: false,
            hostname: hostname(),
            os: platform_os(),
            arch: platform_arch(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            proxy: None,
            lock_proof: None,
            preferred_endpoint: None,
            backup_sticky_duration: BACKUP_STICKY_DURATION,
            primary_probe_interval: default_primary_probe_interval(),
        }
    }

    /// Routes the control connection through an outbound proxy.
    pub fn with_proxy(mut self, proxy: Option<Arc<ProxySettings>>) -> Self {
        self.proxy = proxy;
        self
    }

    /// Replaces the requested node name.
    pub fn with_name(mut self, name: NodeName) -> Self {
        self.requested_name = Some(name);
        self
    }

    /// Attaches the additional control endpoints of a multi-address token.
    pub fn with_additional_endpoints(mut self, endpoints: Vec<ControlEndpoint>) -> Self {
        self.additional_endpoints = endpoints;
        self
    }

    /// Sets an initially preferred backup endpoint while keeping `endpoint` as
    /// the canonical primary.
    pub fn with_preferred_endpoint(mut self, endpoint: Option<ControlEndpoint>) -> Self {
        self.preferred_endpoint = endpoint;
        self
    }

    /// Overrides how long a working backup endpoint stays preferred on reconnects.
    pub fn with_backup_sticky_duration(mut self, duration: Duration) -> Self {
        self.backup_sticky_duration = duration;
        self
    }

    /// Overrides how often the primary endpoint is probed while on a backup.
    pub fn with_primary_probe_interval(mut self, interval: Duration) -> Self {
        self.primary_probe_interval = interval;
        self
    }

    /// Uses the node's shared server key trust state.
    pub fn with_server_keys(mut self, keys: Arc<ServerKeyTrust>) -> Self {
        self.server_keys = keys;
        self
    }

    /// The name presented in the TLS SNI field for one endpoint.
    ///
    /// The receiver ignores it; the control channel specification asks for the
    /// token host when it is a name and for the network suffix when it is an
    /// address literal, because TLS requires a syntactically valid server name.
    fn server_name_for(endpoint: &ControlEndpoint) -> ServerName<'static> {
        let suffix = || {
            ServerName::try_from(naming::DOMAIN_SUFFIX.to_owned())
                .expect("the network suffix is a valid server name")
        };
        if endpoint.host().parse::<Ipv4Addr>().is_ok() {
            // An IP literal is not a valid DNS name, so the network suffix is
            // presented instead; the receiver ignores the value either way.
            return suffix();
        }
        ServerName::try_from(endpoint.host().to_owned()).unwrap_or_else(|_| suffix())
    }
}

impl fmt::Debug for ControlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlConfig")
            .field("endpoint", &self.endpoint.to_string())
            .field("server_key", &self.server_keys.pinned().short())
            .field(
                "node_key",
                &NodeId::from_bytes(self.identity.node_key()).short(),
            )
            .finish_non_exhaustive()
    }
}

/// The reply channel of a pending request.
enum Reply {
    /// A regular request.
    Request(oneshot::Sender<Result<Box<RawValue>, ErrorObject>>),
    /// The logout request, which stops the connection once answered.
    Logout(oneshot::Sender<Result<(), ErrorObject>>),
}

/// A pending request on the current connection.
struct Pending {
    reply: Reply,
    deadline: Instant,
}

/// Commands the node side sends to the connection task.
enum Command {
    /// One request with pre-encoded JSON parameters and a matching reply channel.
    Request {
        method: Method,
        params: Box<RawValue>,
        reply: oneshot::Sender<Result<Box<RawValue>, ErrorObject>>,
    },
    /// Send logout, wait for the answer, then stop.
    Logout {
        reply: oneshot::Sender<Result<(), ErrorObject>>,
    },
    /// Stop without logging out.
    Shutdown,
}

/// The handle the rest of the node uses to talk to the control plane.
#[derive(Debug, Clone)]
pub struct ControlHandle {
    commands: mpsc::Sender<Command>,
    paused: watch::Sender<bool>,
}

impl ControlHandle {
    /// Publishes the reachability candidates and the chosen home relay.
    pub async fn set_endpoints(
        &self,
        candidates: Vec<Endpoint>,
        home_relay: Option<RelayId>,
    ) -> Result<(), ErrorObject> {
        let params = SetEndpointsParams {
            candidates,
            home_relay,
        };
        self.request(Method::SetEndpoints, &params)
            .await
            .map(|_| ())
    }

    /// Publishes the ports this node accepts.
    pub async fn set_services(
        &self,
        services: Vec<Service>,
        offers: Offers,
    ) -> Result<(), ErrorObject> {
        let params = SetServicesParams { services, offers };
        self.request(Method::SetServices, &params).await.map(|_| ())
    }

    /// Reports a batch of connection events.
    pub async fn report_events(&self, events: Vec<ConnectionEvent>) -> Result<(), ErrorObject> {
        let params = ReportEventsParams { events };
        self.request(Method::ReportEvents, &params)
            .await
            .map(|_| ())
    }

    /// Declares peer-relay capability and whether this node offers to host peer relays.
    pub async fn set_peer_relay(&self, capable: bool, offer_host: bool) -> Result<(), ErrorObject> {
        let params = encode_set_peer_relay_params(capable, offer_host)?;
        self.request_raw(Method::SetPeerRelay, params)
            .await
            .map(|_| ())
    }

    /// Reports verified direct peer paths and platform UDP relay reachability.
    pub async fn report_paths(
        &self,
        direct_peers: Vec<DirectPeerPath>,
        udp_relay_ok: bool,
    ) -> Result<(), ErrorObject> {
        let params = encode_report_paths_params(&direct_peers, udp_relay_ok)?;
        self.request_raw(Method::ReportPaths, params)
            .await
            .map(|_| ())
    }

    /// Requests control-plane NAT punch / wake coordination for peer relay `relay` and `peer`.
    pub async fn peer_relay_wake(
        &self,
        relay: NodeId,
        peer: NodeId,
        nonce: String,
    ) -> Result<(), ErrorObject> {
        let params = encode_peer_relay_wake_params(relay, peer, &nonce)?;
        self.request_raw(Method::PeerRelayWake, params)
            .await
            .map(|_| ())
    }

    /// Mints a narrower, shorter lived join key for a child node.
    ///
    /// The request is answered by the control plane, which checks it against the
    /// delegation scope a human set on this node's join key: the tags must be a
    /// non-empty subset, the lifetime must not exceed the scope's maximum and the
    /// node must stay below its child limit.
    pub async fn mint_child_key(
        &self,
        tags: Vec<Tag>,
        ttl_secs: u64,
        max_uses: u32,
        persistent: bool,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        let params = MintChildKeyParams {
            tags,
            ttl: ttl_secs,
            max_uses,
            persistent,
        };
        let result = self.request(Method::MintChildKey, &params).await?;
        serde_json::from_str(result.get()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The control server returned an invalid child key response.",
            )
        })
    }

    /// Revokes an unused child join key previously minted by this node.
    pub async fn revoke_child_key(&self, key_id: String) -> Result<(), ErrorObject> {
        let params = RevokeChildKeyParams { key_id };
        params.validate()?;
        self.request(Method::RevokeChildKey, &params)
            .await
            .map(|_| ())
    }

    /// Submits an access request to the control plane for administrator review.
    pub async fn request_access(
        &self,
        params: RequestAccessParams,
    ) -> Result<RequestAccessResult, ErrorObject> {
        params.validate()?;
        let raw = self.request(Method::RequestAccess, &params).await?;
        let parsed: RequestAccessResult = serde_json::from_str(raw.get()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The control server returned an invalid access request response.",
            )
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Lists this node's own access requests from the control plane.
    pub async fn list_access_requests(&self) -> Result<ListAccessRequestsResult, ErrorObject> {
        let raw = self
            .request(Method::ListAccessRequests, &EmptyParams {})
            .await?;
        let parsed: ListAccessRequestsResult = serde_json::from_str(raw.get()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The control server returned an invalid access request list.",
            )
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Logs out and stops the client task.
    pub async fn logout(&self) -> Result<(), ErrorObject> {
        let (reply, wait) = oneshot::channel();
        self.send(Command::Logout { reply }).await?;
        wait_for_logout(wait).await
    }

    /// Stops the client task without logging out.
    pub fn shutdown(&self) {
        let _ = self.commands.try_send(Command::Shutdown);
    }

    /// Pauses or resumes the control connection without logging out.
    pub fn set_paused(&self, paused: bool) {
        self.paused.send_if_modified(|current| {
            if *current == paused {
                false
            } else {
                *current = paused;
                true
            }
        });
    }

    /// Asks for a whole network map without waiting for the answer.
    pub(crate) fn resync(&self) {
        let (reply, _) = oneshot::channel();
        if let Ok(params) = serde_json::value::to_raw_value(&empty_params()) {
            let _ = self.commands.try_send(Command::Request {
                method: Method::NetmapResync,
                params,
                reply,
            });
        }
    }

    pub(crate) async fn request_raw(
        &self,
        method: Method,
        params: Box<RawValue>,
    ) -> Result<Box<RawValue>, ErrorObject> {
        let (reply, wait) = oneshot::channel();
        self.send(Command::Request {
            method,
            params,
            reply,
        })
        .await?;
        wait_for(wait).await
    }

    async fn request<T: Serialize>(
        &self,
        method: Method,
        params: &T,
    ) -> Result<Box<RawValue>, ErrorObject> {
        let params = serde_json::value::to_raw_value(params).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The request parameters could not be encoded.",
            )
        })?;
        self.request_raw(method, params).await
    }

    async fn send(&self, command: Command) -> Result<(), ErrorObject> {
        self.commands.send(command).await.map_err(|_| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "The control client is not running.",
            )
        })
    }
}

#[inline(never)]
fn raw_json_params(json: String) -> Result<Box<RawValue>, ErrorObject> {
    RawValue::from_string(json).map_err(|_| {
        ErrorObject::new(
            ErrorCode::Internal,
            "The request parameters could not be encoded.",
        )
    })
}

#[inline(never)]
fn push_hex(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    for chunk in bytes.chunks(32) {
        for (i, &b) in chunk.iter().enumerate() {
            buf[i * 2] = HEX[(b >> 4) as usize];
            buf[i * 2 + 1] = HEX[(b & 0x0f) as usize];
        }
        if let Ok(s) = std::str::from_utf8(&buf[..chunk.len() * 2]) {
            out.push_str(s);
        }
    }
}

#[inline(never)]
fn push_u16(out: &mut String, mut val: u16) {
    let mut buf = [0u8; 5];
    let mut i = 5;
    loop {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    if let Ok(s) = std::str::from_utf8(&buf[i..]) {
        out.push_str(s);
    }
}

#[inline(never)]
pub(crate) fn encode_set_peer_relay_params(
    capable: bool,
    offer_host: bool,
) -> Result<Box<RawValue>, ErrorObject> {
    let s = match (capable, offer_host) {
        (true, true) => "{\"capable\":true,\"offer_host\":true}",
        (true, false) => "{\"capable\":true,\"offer_host\":false}",
        (false, true) => "{\"capable\":false,\"offer_host\":true}",
        (false, false) => "{\"capable\":false,\"offer_host\":false}",
    };
    raw_json_params(s.to_owned())
}

#[inline(never)]
pub(crate) fn encode_report_paths_params(
    direct_peers: &[DirectPeerPath],
    udp_relay_ok: bool,
) -> Result<Box<RawValue>, ErrorObject> {
    let mut json = String::with_capacity(40 + direct_peers.len() * 88);
    json.push_str("{\"direct_peers\":[");
    for (i, entry) in direct_peers.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        json.push_str("{\"peer\":\"");
        push_hex(&mut json, entry.peer.as_bytes());
        json.push_str("\",\"rtt_ms\":");
        push_u16(&mut json, entry.rtt_ms);
        json.push('}');
    }
    json.push_str("],\"udp_relay_ok\":");
    json.push_str(if udp_relay_ok { "true" } else { "false" });
    json.push('}');
    raw_json_params(json)
}

#[inline(never)]
pub(crate) fn encode_peer_relay_wake_params(
    relay: NodeId,
    peer: NodeId,
    nonce: &str,
) -> Result<Box<RawValue>, ErrorObject> {
    let mut json = String::with_capacity(180);
    json.push_str("{\"relay\":\"");
    push_hex(&mut json, relay.as_bytes());
    json.push_str("\",\"peer\":\"");
    push_hex(&mut json, peer.as_bytes());
    json.push_str("\",\"nonce\":\"");
    for b in nonce.bytes() {
        if b == b'"' || b == b'\\' || b < 0x20 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "invalid wake nonce",
            ));
        }
    }
    json.push_str(nonce);
    json.push_str("\"}");
    raw_json_params(json)
}

#[inline(never)]
pub(crate) fn encode_peer_relay_wake_nonce_params(
    relay: NodeId,
    peer: NodeId,
    nonce: latchet_proto::relay::Nonce,
    in_use: bool,
) -> Result<Box<RawValue>, ErrorObject> {
    let mut json = String::with_capacity(180);
    json.push_str("{\"relay\":\"");
    push_hex(&mut json, relay.as_bytes());
    json.push_str("\",\"peer\":\"");
    push_hex(&mut json, peer.as_bytes());
    json.push_str("\",\"nonce\":\"");
    push_hex(&mut json, &nonce);
    json.push_str(if in_use { "\",\"in_use\":true}" } else { "\"}" });
    raw_json_params(json)
}

async fn wait_for(
    wait: oneshot::Receiver<Result<Box<RawValue>, ErrorObject>>,
) -> Result<Box<RawValue>, ErrorObject> {
    match tokio::time::timeout(REQUEST_TIMEOUT, wait).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(ErrorObject::new(
            ErrorCode::ControlUnavailable,
            "The control connection ended before the request was answered.",
        )),
        Err(_) => Err(ErrorObject::new(
            ErrorCode::Timeout,
            "The control server did not answer within 15 seconds.",
        )),
    }
}

async fn wait_for_logout(
    wait: oneshot::Receiver<Result<(), ErrorObject>>,
) -> Result<(), ErrorObject> {
    match tokio::time::timeout(REQUEST_TIMEOUT, wait).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(ErrorObject::new(
            ErrorCode::ControlUnavailable,
            "The control connection ended before the logout was answered.",
        )),
        Err(_) => Err(ErrorObject::new(
            ErrorCode::Timeout,
            "The control server did not answer the logout within 15 seconds.",
        )),
    }
}

/// The client task. It owns the connection and is driven by the caller.
pub struct ControlClient {
    config: ControlConfig,
    registered_once: bool,
    /// Whether the current or last connection registered.
    registered_now: bool,
    /// The lock proof, taken from the config and sent once.
    lock_proof: Option<RegisterLock>,
    /// Canonical ordered control endpoints; index 0 is the primary endpoint.
    ///
    /// Updated in place whenever a `register` response carries a valid
    /// `control_endpoints` list so a running client learns newly added backup
    /// entries without needing a restart.
    endpoints: Vec<ControlEndpoint>,
    /// Working backup endpoint remembered for [`ControlConfig::backup_sticky_duration`].
    ///
    /// None when the primary endpoint is active or no backup has succeeded.
    sticky: Option<(ControlEndpoint, Instant)>,
    /// Last endpoint that successfully registered, so the fallback warning is
    /// logged once per transition onto a backup rather than repeated on every
    /// reconnect while sticky.
    last_connected: Option<ControlEndpoint>,
}

impl ControlClient {
    /// Creates a client for one network.
    pub fn new(config: ControlConfig) -> Self {
        let lock_proof = config.lock_proof.clone();
        let endpoints = dedup_endpoints(
            std::iter::once(config.endpoint.clone())
                .chain(config.additional_endpoints.iter().cloned())
                .collect(),
        );
        let sticky = config
            .preferred_endpoint
            .as_ref()
            .filter(|preferred| {
                Some(*preferred) != endpoints.first() && endpoints.contains(*preferred)
            })
            .cloned()
            .map(|preferred| (preferred, Instant::now()));
        Self {
            config,
            registered_once: false,
            registered_now: false,
            lock_proof,
            endpoints,
            sticky,
            last_connected: None,
        }
    }

    /// Every control endpoint in canonical order: the primary one first.
    fn endpoints(&self) -> Vec<ControlEndpoint> {
        self.endpoints.clone()
    }

    /// The order to try the endpoints in for one connection attempt.
    ///
    /// While a remembered backup endpoint is still inside its sticky window, it
    /// is tried first so a brief reconnect does not stall on an unreachable
    /// primary; after the window expires, dialing returns to canonical order
    /// (primary first).
    fn attempt_order(&mut self) -> Vec<usize> {
        let count = self.endpoints.len();
        if let Some((ref endpoint, since)) = self.sticky {
            if since.elapsed() < self.config.backup_sticky_duration {
                if let Some(pos) = self.endpoints.iter().position(|known| known == endpoint) {
                    if pos != 0 {
                        return std::iter::once(pos)
                            .chain((0..count).filter(|index| *index != pos))
                            .collect();
                    }
                }
            }
            self.sticky = None;
        }
        (0..count).collect()
    }

    /// Applies an authoritative endpoint list sent by the server in `register`.
    fn apply_server_endpoints(&mut self, list: Vec<ControlEndpoint>) {
        let deduped = dedup_endpoints(list);
        if deduped.is_empty() {
            return;
        }
        self.endpoints = deduped;
    }

    fn node_id(&self) -> NodeId {
        NodeId::from_bytes(self.config.identity.node_key())
    }

    fn transport_params(&self) -> TransportParams {
        TransportParams {
            server_keys: Arc::clone(&self.config.server_keys),
            identity: Arc::clone(&self.config.identity),
            proxy: self.config.proxy.clone(),
            joining: self.config.join_secret.is_some(),
        }
    }

    /// Starts the client and returns its handle and the task to drive.
    pub fn start(
        mut self,
        events: mpsc::Sender<ControlEvent>,
    ) -> (
        ControlHandle,
        impl std::future::Future<Output = ControlEnd> + Send,
    ) {
        let (sender, commands) = mpsc::channel(32);
        let (paused_tx, paused_rx) = watch::channel(false);
        let handle = ControlHandle {
            commands: sender,
            paused: paused_tx,
        };
        let task = async move { self.run(events, commands, paused_rx).await };
        (handle, task)
    }

    /// Starts the client on the current runtime.
    pub fn spawn(self, events: mpsc::Sender<ControlEvent>) -> ControlHandle {
        let (handle, task) = self.start(events);
        tokio::spawn(task);
        handle
    }

    async fn run(
        &mut self,
        events: mpsc::Sender<ControlEvent>,
        mut commands: mpsc::Receiver<Command>,
        mut paused: watch::Receiver<bool>,
    ) -> ControlEnd {
        let mut attempt: u32 = 0;
        let mut outbox = Outbox::default();
        let mut staged: Option<StagedPrimary> = None;
        loop {
            if *paused.borrow_and_update() {
                attempt = 0;
                staged = None;
                if !wait_paused(&mut paused, &mut outbox, &events, &mut commands).await {
                    return ControlEnd::Stopped;
                }
                continue;
            }
            if staged.is_none() {
                outbox.push(ControlEvent::State(ControlState::Connecting));
                if !outbox.flush(&events) {
                    return ControlEnd::Stopped;
                }
            }
            match self
                .connect_and_serve(
                    &events,
                    &mut outbox,
                    &mut commands,
                    &mut paused,
                    staged.take(),
                )
                .await
            {
                Ok(Attempt::Stopped) => {
                    outbox.push(ControlEvent::State(ControlState::Stopped));
                    let _ = outbox.flush(&events);
                    return ControlEnd::Stopped;
                }
                Ok(Attempt::Paused) => {
                    attempt = 0;
                    if !wait_paused(&mut paused, &mut outbox, &events, &mut commands).await {
                        return ControlEnd::Stopped;
                    }
                }
                Ok(Attempt::SwitchToPrimary(next)) => {
                    attempt = 0;
                    staged = Some(next);
                }
                Ok(Attempt::Permanent(error)) => {
                    outbox.push(ControlEvent::State(ControlState::Failed(error.clone())));
                    let _ = outbox.flush(&events);
                    if self.registered_once
                        && matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired)
                    {
                        return ControlEnd::MembershipEnded(error);
                    }
                    return ControlEnd::Failed(error);
                }
                Ok(Attempt::Transient {
                    registered,
                    code,
                    cause,
                }) => {
                    if *paused.borrow_and_update() {
                        attempt = 0;
                        if !wait_paused(&mut paused, &mut outbox, &events, &mut commands).await {
                            return ControlEnd::Stopped;
                        }
                        continue;
                    }
                    attempt = if registered {
                        1
                    } else {
                        attempt.saturating_add(1)
                    };
                    match Self::reconnect(
                        &events,
                        &mut outbox,
                        &mut commands,
                        &mut paused,
                        attempt,
                        code,
                        cause,
                    )
                    .await
                    {
                        BackoffOutcome::Resume => {}
                        BackoffOutcome::Paused => {
                            attempt = 0;
                            if !wait_paused(&mut paused, &mut outbox, &events, &mut commands).await
                            {
                                return ControlEnd::Stopped;
                            }
                        }
                        BackoffOutcome::Stopped => return ControlEnd::Stopped,
                    }
                }
                Err(ConnectionError::ServerKeyChanged) if self.key_change_is_final() => {
                    // Retrying cannot help: the server's identity changed and
                    // this node only has the old key. The node reports the
                    // error and stops instead of looping forever.
                    let error = server_key_changed();
                    outbox.push(ControlEvent::State(ControlState::Failed(error.clone())));
                    let _ = outbox.flush(&events);
                    return ControlEnd::Failed(error);
                }
                Err(error) => {
                    if *paused.borrow_and_update() {
                        attempt = 0;
                        if !wait_paused(&mut paused, &mut outbox, &events, &mut commands).await {
                            return ControlEnd::Stopped;
                        }
                        continue;
                    }
                    attempt = if self.registered_now {
                        1
                    } else {
                        attempt.saturating_add(1)
                    };
                    debug!(%error, attempt, "control connection failed");
                    match Self::reconnect(
                        &events,
                        &mut outbox,
                        &mut commands,
                        &mut paused,
                        attempt,
                        Some(error.code()),
                        error.retry_cause(),
                    )
                    .await
                    {
                        BackoffOutcome::Resume => {}
                        BackoffOutcome::Paused => {
                            attempt = 0;
                            if !wait_paused(&mut paused, &mut outbox, &events, &mut commands).await
                            {
                                return ControlEnd::Stopped;
                            }
                        }
                        BackoffOutcome::Stopped => return ControlEnd::Stopped,
                    }
                }
            }
        }
    }

    /// Whether a server with another key ends this client.
    ///
    /// A Wi-Fi or company network that inspects connections, or another network
    /// of this device, can answer for the server for a while. So a node that has
    /// joined goes on trying and says why it is not connected. A node that is
    /// only joining has nothing to lose.
    fn key_change_is_final(&self) -> bool {
        self.config.join_secret.is_some()
    }

    /// Reports the reconnect delay and waits it out.
    async fn reconnect(
        events: &mpsc::Sender<ControlEvent>,
        outbox: &mut Outbox,
        commands: &mut mpsc::Receiver<Command>,
        paused: &mut watch::Receiver<bool>,
        attempt: u32,
        code: Option<ErrorCode>,
        cause: RetryCause,
    ) -> BackoffOutcome {
        let delay = jittered_delay(attempt, random_jitter_sample());
        outbox.push(ControlEvent::State(ControlState::Reconnecting {
            attempt,
            delay_ms: delay.as_millis() as u64,
            code,
        }));
        if !outbox.flush(events) {
            return BackoffOutcome::Stopped;
        }
        debug!(
            target: "latchet_core::control::retry",
            cause = cause.label(),
            attempt,
            delay_ms = delay.as_millis() as u64,
            "waiting before the next control connection"
        );
        wait_backoff(delay, outbox, events, commands, paused).await
    }

    async fn connect_and_serve(
        &mut self,
        events: &mpsc::Sender<ControlEvent>,
        outbox: &mut Outbox,
        commands: &mut mpsc::Receiver<Command>,
        paused: &mut watch::Receiver<bool>,
        staged: Option<StagedPrimary>,
    ) -> Result<Attempt, ConnectionError> {
        self.registered_now = false;
        if *paused.borrow_and_update() {
            return Ok(Attempt::Paused);
        }
        let (active_endpoint, tls, matched, primary_failed, switched_from) = match staged {
            Some(staged) => (
                staged.endpoint,
                *staged.tls,
                staged.matched,
                false,
                Some(staged.previous),
            ),
            None => {
                crate::egress::set_connected_control(self.node_id(), None);
                // Connect to the first address that answers. Every address is dialed
                // and authenticated on its own attempt: its name is resolved again
                // here (a domain may point somewhere else than it did last time),
                // and its certificate has to carry the pinned server key, so an
                // address that answers with another key fails exactly like an
                // unreachable one. A working backup stays preferred for its sticky
                // window; after that dialing returns to canonical order.
                let order = self.attempt_order();
                let endpoints = self.endpoints();
                let mut first_error = None;
                let mut saw_key_change = false;
                let mut primary_failed = false;
                let mut connected = None;
                for index in order {
                    let dialed = tokio::select! {
                        biased;
                        _ = wait_until_paused(paused) => return Ok(Attempt::Paused),
                        result = connect_transport(self.transport_params(), endpoints[index].clone()) => result,
                    };
                    match dialed {
                        Ok((tls, matched)) => {
                            connected = Some((endpoints[index].clone(), tls, matched));
                            break;
                        }
                        Err(error) => {
                            debug!(
                                endpoint = %endpoints[index],
                                %error,
                                "control endpoint attempt failed"
                            );
                            if index == 0 {
                                primary_failed = true;
                            }
                            saw_key_change |= matches!(error, ConnectionError::ServerKeyChanged);
                            if first_error.is_none() {
                                first_error = Some(error);
                            }
                        }
                    }
                }
                let Some((endpoint, tls, matched)) = connected else {
                    // Every address answered with a key this node does not trust: the
                    // network rotated its server key and this node was left behind.
                    if saw_key_change {
                        return Err(ConnectionError::ServerKeyChanged);
                    }
                    return Err(first_error.expect("a token names at least one endpoint"));
                };
                (endpoint, tls, matched, primary_failed, None)
            }
        };
        debug!(endpoint = %active_endpoint, "control connection established");
        // Through a proxy, the address of the server is not known.
        let proxy = self.config.proxy.as_ref();
        let mut carried = None;
        if !proxy.is_some_and(|proxy| proxy.leads_to(&active_endpoint)) {
            let address = crate::egress::proven_control(self.node_id(), active_endpoint.host());
            let server =
                address.map(|address| std::net::SocketAddr::new(address, active_endpoint.port()));
            carried = server.filter(|_| crate::egress::went_into_tunnel(tls.get_ref().0));
            crate::egress::set_connected_control(self.node_id(), address);
        }
        outbox.push(ControlEvent::KeyExchange(tls::kx_group_name(
            tls.get_ref().1.negotiated_key_exchange_group(),
        )));
        // A connection that landed on the announced next key pins it now: the
        // node reports the new key so it is persisted, and the old one is never
        // accepted again.
        if let Some(matched) = matched {
            if self.config.server_keys.pin(matched) {
                outbox.push(ControlEvent::ServerKeyPinned(matched));
                if !outbox.flush(events) {
                    return Ok(Attempt::Stopped);
                }
            }
        }

        // A server that negotiated no control ALPN does not speak this
        // protocol, and nothing it would answer can be read.
        if tls.get_ref().1.alpn_protocol() != Some(naming::CONTROL_ALPN) {
            return Ok(Attempt::Permanent(control_alpn_missing()));
        }
        let (read_half, mut write_half) = tokio::io::split(tls);
        let mut reader = FrameReader::new(read_half);

        // Registration is the first request on every connection.
        let params = RegisterParams {
            // The restored server recognizes registered nodes by their key.
            join_secret: self.config.join_secret.take(),
            name: if self.registered_once {
                None
            } else {
                self.config.requested_name.clone()
            },
            hostname: self.config.hostname.clone(),
            os: self.config.os.clone(),
            arch: self.config.arch.clone(),
            version: self.config.version.clone(),
            ephemeral: self.config.ephemeral.then_some(true),
            protocol: naming::PROTOCOL_VERSION,
            // The lock proof is sent on the first registration of this client:
            // later ones are recognised by the saved identity.
            lock: if !self.registered_once {
                self.lock_proof.take()
            } else {
                None
            },
        };
        let result: RegisterResult = match self
            .request_once(&mut write_half, &mut reader, 1, Method::Register, &params)
            .await?
        {
            Ok(raw) => serde_json::from_str(raw.get()).map_err(|_| ConnectionError::Protocol)?,
            Err(error) => {
                // The key is used up for this client, so the next attempt would
                // hear that the node is unknown instead of this reason.
                let no_room =
                    error.code == ErrorCode::ResourceLimit && params.join_secret.is_some();
                if is_permanent(error.code) || no_room {
                    return Ok(Attempt::Permanent(error));
                }
                if error.code == ErrorCode::RateLimited {
                    // The key is not what was refused. Without it the next
                    // attempt would be told that the node is unknown.
                    self.config.join_secret = params.join_secret;
                    self.lock_proof = params.lock;
                    // Every retry inside the server's window is refused too, so
                    // a start can wait out its whole deadline here; without a
                    // line at the default level that wait is silent.
                    warn!("the control plane refused this registration: too many came from this address in the last minute; retrying");
                }
                return Ok(Attempt::Transient {
                    registered: false,
                    code: Some(error.code),
                    cause: RetryCause::ServerError,
                });
            }
        };
        self.registered_once = true;
        self.registered_now = true;
        if let Some(list) = result.control_endpoint_list() {
            self.apply_server_endpoints(list);
        }
        let primary = self.endpoints[0].clone();
        if active_endpoint == primary {
            self.sticky = None;
            if let Some(previous) = switched_from {
                warn!(
                    primary = %primary,
                    previous = %previous,
                    "primary control endpoint recovered; switched back to primary endpoint"
                );
            }
        } else if !self.endpoints.contains(&active_endpoint) {
            // The server removed the endpoint we just registered on; do not
            // keep it sticky so reconnects and probes return to the new primary.
            self.sticky = None;
            if self.last_connected.as_ref() != Some(&active_endpoint) {
                warn!(
                    primary = %primary,
                    backup = %active_endpoint,
                    "connected through retired control endpoint; primary will be probed periodically"
                );
            }
        } else {
            // Preserve the original sticky timestamp across routine reconnects
            // to the same backup so brief disconnects cannot extend the sticky
            // window indefinitely; only start/refresh the window when we just
            // observed the primary fail or moved onto a different backup.
            if primary_failed || self.sticky.as_ref().map(|(ep, _)| ep) != Some(&active_endpoint) {
                self.sticky = Some((active_endpoint.clone(), Instant::now()));
            }
            if primary_failed {
                warn!(
                    primary = %primary,
                    backup = %active_endpoint,
                    "primary control endpoint unreachable; connected through backup endpoint"
                );
            } else if self.last_connected.as_ref() != Some(&active_endpoint) {
                warn!(
                    primary = %primary,
                    backup = %active_endpoint,
                    "connected through backup control endpoint; primary will be probed periodically"
                );
            }
        }
        self.last_connected = Some(active_endpoint.clone());
        outbox.push(ControlEvent::Endpoint(active_endpoint.clone()));
        outbox.push(ControlEvent::Identity(result.clone()));
        outbox.push(ControlEvent::State(ControlState::Registered {
            name: result.name.clone(),
        }));
        if !outbox.flush(events) {
            return Ok(Attempt::Stopped);
        }

        // Ask for standby routers before the first map, so it carries them. The
        // answer is not awaited on its own: a server without standby routers
        // answers unknown_method, and either way the next request's answer
        // follows it, so this costs no round trip.
        write_request(
            &mut write_half,
            2,
            Method::AcceptRouteStandby,
            &EmptyParams {},
        )
        .await?;
        // The same goes for peers of other networks: without this the control
        // plane shares this node with nobody.
        write_request(
            &mut write_half,
            3,
            Method::AcceptSharedPeers,
            &EmptyParams {},
        )
        .await?;
        // Subscribe before anything else can change, so no map update is
        // missed between registration and the first push.
        match self
            .request_once(
                &mut write_half,
                &mut reader,
                4,
                Method::WatchNetmap,
                &EmptyParams {},
            )
            .await?
        {
            Ok(_) => {}
            Err(error) if is_permanent(error.code) => return Ok(Attempt::Permanent(error)),
            Err(error) => {
                return Ok(Attempt::Transient {
                    registered: true,
                    code: Some(error.code),
                    cause: RetryCause::ServerError,
                })
            }
        }

        let self_id = NodeId::from_bytes(self.config.identity.node_key());
        let server_keys = Arc::clone(&self.config.server_keys);

        let mut pending: HashMap<u64, Pending> = HashMap::new();
        let mut next_id: u64 = 5;
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick of an interval completes immediately; the connection
        // just registered, so the first ping is due one interval from now.
        ping.tick().await;
        let mut watchdog = tokio::time::interval(Duration::from_millis(250));
        watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let need_primary_probe = active_endpoint != primary;
        let probe_period = self
            .config
            .primary_probe_interval
            .max(Duration::from_millis(10));
        let mut primary_probe = tokio::time::interval(probe_period);
        primary_probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        primary_probe.tick().await;
        let mut probe_in_flight: Option<TransportFuture> = None;
        let mut logging_out = false;
        let mut last_frame = Instant::now();
        let mut stop = false;
        // The view turns whole maps, deltas and parts back into one map. It is
        // per connection: the first map of every connection is whole and clears
        // whatever the previous connection left behind.
        let mut view = MapView::new(self_id);
        let mut resync_streak: u32 = 0;
        let mut last_resync: Option<Instant> = None;

        while !stop {
            if *paused.borrow_and_update() {
                return self
                    .pause_connection(&mut write_half, &mut reader, next_id, &mut pending)
                    .await;
            }
            tokio::select! {
                biased;
                // Entering silent mode closes the control connection cleanly
                // after informing the server, rather than letting the TCP
                // session look unexpectedly dropped.
                _ = wait_until_paused(paused) => {
                    return self
                        .pause_connection(&mut write_half, &mut reader, next_id, &mut pending)
                        .await;
                }
                // Reading directly in this select, instead of from a detached
                // reader task, means the TLS stream is closed the moment this
                // loop ends: both halves live here, so the server sees the
                // disconnect and marks the node offline immediately.
                message = reader.next_message() => {
                    match message {
                        Ok(frame @ (ServerFrame::ResponseOk { .. } | ServerFrame::ResponseErr { .. })) => {
                            last_frame = Instant::now();
                            stop = resolve(&mut pending, frame);
                        }
                        Ok(ServerFrame::Event(event)) => {
                            last_frame = Instant::now();
                            // Any event other than a part ends a running part
                            // sequence: the parts of one version arrive back to
                            // back, so an event in between means the rest cannot
                            // be trusted.
                            let outcome = match event {
                                PushEvent::Netmap(map) => {
                                    let _ = view.on_other_event();
                                    Some(reader.pace.run(|| view.on_full(*map)))
                                }
                                PushEvent::Delta(delta) => {
                                    let _ = view.on_other_event();
                                    Some(reader.pace.run(|| view.on_delta(&delta)))
                                }
                                PushEvent::Part(part) => {
                                    let now = std::time::Instant::now();
                                    Some(reader.pace.run(|| view.on_part(&part, now)))
                                }
                                PushEvent::MapError { error } => {
                                    if is_permanent(error.code) {
                                        return Ok(Attempt::Permanent(error));
                                    }
                                    // The server cannot build a map this node can
                                    // receive. Surface it like a rejected map so
                                    // the application and the event stream see
                                    // the reason instead of a silent reconnect
                                    // loop.
                                    let _ = view.on_other_event();
                                    outbox.push(ControlEvent::NetmapRejected(error));
                                    None
                                }
                                PushEvent::AccessRequestUpdate(update) => {
                                    outbox.push(ControlEvent::AccessRequestUpdate(update));
                                    Some(view.on_other_event())
                                }
                                PushEvent::PeerRelays(ev) => {
                                    let _ = view.on_other_event();
                                    outbox.push(ControlEvent::PeerRelays(ev));
                                    if !outbox.flush(events) {
                                        return Ok(Attempt::Stopped);
                                    }
                                    None
                                }
                                PushEvent::PeerRelayPunch(ev) => {
                                    let _ = view.on_other_event();
                                    outbox.push(ControlEvent::PeerRelayPunch(ev));
                                    if !outbox.flush(events) {
                                        return Ok(Attempt::Stopped);
                                    }
                                    None
                                }
                                PushEvent::Unknown { .. } => {
                                    let _ = view.on_other_event();
                                    None
                                }
                            };
                            if let Some(outcome) = outcome {
                                let mut resync_reason = None;
                                match outcome {
                                    ViewOutcome::Apply(map) => {
                                        resync_streak = 0;
                                        let verified = reader.pace.run(|| verify_netmap(&map, self_id, &server_keys));
                                        match verified {
                                            Ok(()) => {
                                                outbox.push(ControlEvent::Netmap(map));
                                            }
                                            Err(error) => {
                                                outbox.push(ControlEvent::NetmapRejected(error));
                                                // The view already moved to this
                                                // version; a delta arriving next would
                                                // merge onto a map this node did not
                                                // accept. Ask for a whole map instead.
                                                resync_reason =
                                                    view.on_verification_failed().needs_resync();
                                            }
                                        }
                                    }
                                    // Asking again would bring the same map.
                                    ViewOutcome::Reject(error)
                                        if error.code == ErrorCode::NetmapTooLarge =>
                                    {
                                        return Ok(Attempt::Permanent(error));
                                    }
                                    ViewOutcome::Reject(error) => {
                                        outbox.push(ControlEvent::NetmapRejected(error));
                                    }
                                    ViewOutcome::Ignore => {}
                                    ViewOutcome::Resync(reason) => resync_reason = Some(reason),
                                }
                                if let Some(reason) = resync_reason {
                                    if let Err(error) = note_resync(reason, &mut resync_streak) {
                                        return Ok(self.transient(&error));
                                    }
                                    if let Err(error) = request_resync(
                                        &mut write_half,
                                        &mut next_id,
                                        &mut pending,
                                        &mut last_resync,
                                    )
                                    .await
                                    {
                                        return Ok(self.transient(&error));
                                    }
                                }
                                if !outbox.flush(events) {
                                    return Ok(Attempt::Stopped);
                                }
                            }
                        }
                        Err(error) => return Ok(self.transient(&error)),
                    }
                }
                command = commands.recv() => {
                    match command {
                        None | Some(Command::Shutdown) => return Ok(Attempt::Stopped),
                        Some(Command::Logout { reply }) => {
                            logging_out = true;
                            probe_in_flight = None;
                            let id = next_id;
                            next_id += 1;
                            match write_request(&mut write_half, id, Method::Logout, &empty_params()).await {
                                Ok(()) => {
                                    pending.insert(id, Pending {
                                        reply: Reply::Logout(reply),
                                        deadline: Instant::now() + REQUEST_TIMEOUT,
                                    });
                                }
                                Err(error) => {
                                    let _ = reply.send(Err(error.to_error_object()));
                                    return Ok(self.transient(&error));
                                }
                            }
                        }
                        Some(Command::Request { method, params, reply }) => {
                            // The specification caps in-flight requests on one
                            // connection; once the pending map is full, refuse
                            // locally instead of queueing without bound. The
                            // caller sees the same code the server uses when a
                            // rate limit is hit, so retry policy is unchanged.
                            if pending.len() >= MAX_INFLIGHT_REQUESTS {
                                debug!(
                                    method = method.as_str(),
                                    limit = MAX_INFLIGHT_REQUESTS,
                                    "control request refused locally: too many in flight"
                                );
                                let _ = reply.send(Err(ErrorObject::from_code(ErrorCode::RateLimited)));
                            } else {
                                let id = next_id;
                                next_id += 1;
                                match write_request(&mut write_half, id, method, &params).await {
                                    Ok(()) => {
                                        pending.insert(id, Pending {
                                            reply: Reply::Request(reply),
                                            deadline: Instant::now() + REQUEST_TIMEOUT,
                                        });
                                    }
                                    Err(error) => {
                                        let _ = reply.send(Err(error.to_error_object()));
                                        return Ok(self.transient(&error));
                                    }
                                }
                            }
                        }
                    }
                }
                _ = ping.tick() => {
                    // A saturated connection keeps its map at the limit: the
                    // ping is skipped rather than allowed to grow it past the
                    // cap. The watchdog already fails the pending requests if
                    // the connection is dead.
                    if pending.len() < MAX_INFLIGHT_REQUESTS {
                        let id = next_id;
                        next_id += 1;
                        if let Err(error) = write_request(&mut write_half, id, Method::Ping, &empty_params()).await {
                            return Ok(self.transient(&error));
                        }
                        // The ping answer is not used; its deadline is, because a
                        // missing answer means the connection is no longer usable.
                        let (reply, _discard) = oneshot::channel();
                        pending.insert(id, Pending {
                            reply: Reply::Request(reply),
                            deadline: Instant::now() + REQUEST_TIMEOUT,
                        });
                    }
                }
                _ = watchdog.tick() => {
                    if !outbox.flush(events) {
                        return Ok(Attempt::Stopped);
                    }
                    // The connection went through another network, whose routes
                    // leave the server out by now. Nothing comes back on it.
                    if carried.is_some_and(|server| !crate::egress::is_carried(server)) {
                        let error = io::Error::other("the server is reached directly now");
                        return Ok(self.transient(&ConnectionError::Io(error)));
                    }
                    // A part sequence that never finished is dropped, and the
                    // node asks for a whole map instead of waiting for parts that
                    // are not coming.
                    if let ViewOutcome::Resync(reason) = view.on_timeout(std::time::Instant::now()) {
                        if let Err(error) = note_resync(reason, &mut resync_streak) {
                            return Ok(self.transient(&error));
                        }
                        if let Err(error) = request_resync(
                            &mut write_half,
                            &mut next_id,
                            &mut pending,
                            &mut last_resync,
                        )
                        .await
                        {
                            return Ok(self.transient(&error));
                        }
                    }
                    if last_frame.elapsed() >= IDLE_TIMEOUT {
                        return Ok(self.transient(&ConnectionError::Idle));
                    }
                    if let Some(deadline) = pending.values().map(|entry| entry.deadline).min() {
                        if Instant::now() >= deadline {
                            fail_pending(&mut pending, &ConnectionError::RequestTimeout);
                            return Ok(self.transient(&ConnectionError::RequestTimeout));
                        }
                    }
                }
                _ = primary_probe.tick(), if need_primary_probe && !logging_out && probe_in_flight.is_none() => {
                    probe_in_flight = Some(connect_transport(self.transport_params(), primary.clone()));
                }
                probed = async {
                    probe_in_flight
                        .as_mut()
                        .expect("guarded by probe_in_flight.is_some()")
                        .await
                }, if probe_in_flight.is_some() => {
                    probe_in_flight = None;
                    if logging_out || pending.values().any(|entry| matches!(entry.reply, Reply::Logout(_))) {
                        // A logout is in flight on this connection; discard the
                        // probe stream and let logout finish cleanly.
                        continue;
                    }
                    match probed {
                        Ok((tls, matched))
                            if tls.get_ref().1.alpn_protocol() == Some(naming::CONTROL_ALPN) =>
                        {
                            fail_pending(&mut pending, &ConnectionError::Closed);
                            return Ok(Attempt::SwitchToPrimary(StagedPrimary {
                                endpoint: primary,
                                tls: Box::new(tls),
                                matched,
                                previous: active_endpoint,
                            }));
                        }
                        Ok(_) => {
                            debug!(
                                primary = %primary,
                                "primary control endpoint probe did not negotiate control ALPN; staying on backup"
                            );
                            if self.endpoints.contains(&active_endpoint) {
                                self.sticky = Some((active_endpoint.clone(), Instant::now()));
                            }
                        }
                        Err(error) => {
                            debug!(
                                primary = %primary,
                                %error,
                                "primary control endpoint probe failed; staying on backup"
                            );
                            // We just proved the primary is still unreachable, so
                            // extend the sticky window on the active backup.
                            if self.endpoints.contains(&active_endpoint) {
                                self.sticky = Some((active_endpoint.clone(), Instant::now()));
                            }
                        }
                    }
                }
            }
        }
        Ok(Attempt::Stopped)
    }

    /// Notifies the server that the node is pausing for silent mode, waits
    /// briefly for acknowledgement (tolerating `unknown_method` on older
    /// servers), and shuts down the TLS write side cleanly.
    async fn pause_connection<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
        &self,
        write_half: &mut W,
        reader: &mut FrameReader<R>,
        pause_id: u64,
        pending: &mut HashMap<u64, Pending>,
    ) -> Result<Attempt, ConnectionError> {
        if write_request(write_half, pause_id, Method::Pause, &empty_params())
            .await
            .is_ok()
        {
            let deadline = Instant::now() + PAUSE_ACK_TIMEOUT;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, reader.next_message()).await {
                    Ok(Ok(ServerFrame::ResponseOk { id, .. })) if id == pause_id => {
                        break;
                    }
                    Ok(Ok(ServerFrame::ResponseErr { id, error })) if id == pause_id => {
                        // Silent mode starts locally whatever the server said:
                        // it then marks the node offline when the connection
                        // closes.
                        debug!(%error, "pause request failed before silent sleep");
                        break;
                    }
                    Ok(Ok(_)) => continue,
                    Ok(Err(_)) | Err(_) => break,
                }
            }
        }
        fail_pending(pending, &ConnectionError::Closed);
        let _ = tokio::time::timeout(Duration::from_millis(200), write_half.shutdown()).await;
        Ok(Attempt::Paused)
    }

    /// Reports a transient failure that ended the connection.
    fn transient(&self, error: &ConnectionError) -> Attempt {
        debug!(%error, "control connection ended");
        Attempt::Transient {
            registered: self.registered_once,
            code: Some(error.code()),
            cause: error.retry_cause(),
        }
    }

    /// One request before the main loop exists.
    async fn request_once<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        reader: &mut FrameReader<impl AsyncRead + Unpin>,
        id: u64,
        method: Method,
        params: &impl Serialize,
    ) -> Result<Result<Box<RawValue>, ErrorObject>, ConnectionError> {
        write_request(writer, id, method, params).await?;
        let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
        loop {
            let message = tokio::time::timeout_at(deadline, reader.next_message())
                .await
                .map_err(|_| ConnectionError::RequestTimeout)??;
            return match message {
                ServerFrame::ResponseOk { id: got, result } if got == id => Ok(Ok(result)),
                ServerFrame::ResponseErr { id: got, error } if got == id => Ok(Err(error)),
                // The answer to a request written without waiting for it.
                ServerFrame::ResponseOk { id: got, .. }
                | ServerFrame::ResponseErr { id: got, .. }
                    if got < id && got > 1 =>
                {
                    continue
                }
                ServerFrame::Event(PushEvent::MapError { error })
                    if method == Method::WatchNetmap && is_permanent(error.code) =>
                {
                    Ok(Err(error))
                }
                _ => Err(ConnectionError::Protocol),
            };
        }
    }
}

/// The empty parameter object of a method that takes none.
const fn empty_params() -> EmptyParams {
    EmptyParams {}
}

/// Resolves one response against the pending requests. Returns true when the
/// answered request was the logout that stops the connection.
fn resolve(pending: &mut HashMap<u64, Pending>, frame: ServerFrame) -> bool {
    let id = match &frame {
        ServerFrame::ResponseOk { id, .. } | ServerFrame::ResponseErr { id, .. } => *id,
        ServerFrame::Event(_) => return false,
    };
    let Some(entry) = pending.remove(&id) else {
        // A response to an id this client is not waiting for is ignored.
        return false;
    };
    crate::shrink_map_if_sparse(pending, 16);
    match (entry.reply, frame) {
        (Reply::Request(reply), ServerFrame::ResponseOk { result, .. }) => {
            let _ = reply.send(Ok(result));
            false
        }
        (Reply::Request(reply), ServerFrame::ResponseErr { error, .. }) => {
            let _ = reply.send(Err(error));
            false
        }
        (Reply::Logout(reply), ServerFrame::ResponseOk { .. }) => {
            let _ = reply.send(Ok(()));
            true
        }
        (Reply::Logout(reply), ServerFrame::ResponseErr { error, .. }) => {
            let _ = reply.send(Err(error));
            false
        }
        (_, ServerFrame::Event(_)) => false,
    }
}

/// Counts one repair the node had to ask for.
///
/// A repeated need for a whole map means the changes arriving do not fit the
/// version the node holds; replacing the connection is the only repair left, so
/// the streak is bounded. A delta that arrives while a resync is already
/// outstanding is not a new attempt.
fn note_resync(reason: ResyncReason, streak: &mut u32) -> Result<(), ConnectionError> {
    if reason == ResyncReason::ResyncPending {
        return Ok(());
    }
    *streak += 1;
    if *streak > MAX_RESYNC_STREAK {
        return Err(ConnectionError::MapStreamBroken);
    }
    Ok(())
}

/// Sends one `netmap_resync` request, at most once per [RESYNC_INTERVAL].
///
/// The answer carries nothing; the repair is the whole map the server pushes
/// next. The request is tracked as a pending request so its answer is consumed
/// and a server that never answers still trips the request timeout.
async fn request_resync<W: AsyncWrite + Unpin>(
    writer: &mut W,
    next_id: &mut u64,
    pending: &mut HashMap<u64, Pending>,
    last: &mut Option<Instant>,
) -> Result<(), ConnectionError> {
    let now = Instant::now();
    if last.is_some_and(|previous| now.duration_since(previous) < RESYNC_INTERVAL) {
        return Ok(());
    }
    if pending.len() >= MAX_INFLIGHT_REQUESTS {
        return Ok(());
    }
    let id = *next_id;
    *next_id += 1;
    write_request(writer, id, Method::NetmapResync, &empty_params()).await?;
    *last = Some(now);
    let (reply, _discard) = oneshot::channel();
    pending.insert(
        id,
        Pending {
            reply: Reply::Request(reply),
            deadline: now + REQUEST_TIMEOUT,
        },
    );
    Ok(())
}

/// Fails every pending request with the reason the connection ended.
fn fail_pending(pending: &mut HashMap<u64, Pending>, error: &ConnectionError) {
    let object = error.to_error_object();
    for (_, entry) in pending.drain() {
        match entry.reply {
            Reply::Request(reply) => {
                let _ = reply.send(Err(object.clone()));
            }
            Reply::Logout(reply) => {
                let _ = reply.send(Err(object.clone()));
            }
        }
    }
    crate::shrink_map_if_sparse(pending, 16);
}

/// Verifies a network map before it is applied.
///
/// The map must be internally valid for this node and its relay ticket must
/// carry a valid signature from the pinned server key. A map that fails is not
/// applied and the node keeps its previous view.
fn verify_netmap(
    map: &Netmap,
    self_id: NodeId,
    server_keys: &ServerKeyTrust,
) -> Result<(), ErrorObject> {
    let invalid = |message: String| ErrorObject::new(ErrorCode::NetmapInvalid, message);
    map.validate_for(self_id)
        .map_err(|error| invalid(format!("The network map is not valid: {error}.")))?;
    let payload = map
        .relay_ticket
        .payload_bytes()
        .map_err(|error| invalid(format!("The relay ticket payload is not valid: {error}.")))?;
    let signature = map
        .relay_ticket
        .signature()
        .map_err(|error| invalid(format!("The relay ticket signature is not valid: {error}.")))?;
    if !server_keys.verifies_ticket(&payload, &signature, server_key::unix_now()) {
        return Err(invalid(
            "The relay ticket is not signed by this network's server key.".to_owned(),
        ));
    }
    Ok(())
}

/// Reads length prefixed JSON messages from one connection.
struct FrameReader<R> {
    read: R,
    decoder: FrameDecoder,
    // Keep the read scratch buffer off the async state machine stack so
    // `ControlClient::connect_and_serve` does not embed 8 KiB per future.
    read_buf: Box<[u8]>,
    /// The time spent on what this server sent.
    pace: Pace,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(read: R) -> Self {
        Self {
            read,
            decoder: FrameDecoder::new(),
            read_buf: vec![0u8; READ_BUFFER].into_boxed_slice(),
            pace: Pace::default(),
        }
    }

    async fn next_message(&mut self) -> Result<ServerFrame, ConnectionError> {
        self.pace.wait().await;
        loop {
            match self.decoder.next_frame() {
                Ok(Some(payload)) => {
                    return self.pace.run(|| match ServerFrame::decode(&payload) {
                        Ok(message) => Ok(message),
                        Err(_) => {
                            if let Some(error) = classify_invalid_netmap(&payload) {
                                Ok(ServerFrame::Event(PushEvent::MapError { error }))
                            } else {
                                Err(ConnectionError::Protocol)
                            }
                        }
                    });
                }
                Ok(None) => {}
                Err(_) => return Err(ConnectionError::Protocol),
            }
            let read = self
                .read
                .read(&mut self.read_buf)
                .await
                .map_err(ConnectionError::Io)?;
            if read == 0 {
                return Err(ConnectionError::Closed);
            }
            self.decoder
                .push(&self.read_buf[..read])
                .map_err(|_| ConnectionError::Protocol)?;
        }
    }
}

/// Classifies a `"netmap"` push that failed [`Netmap::validate`] so the node
/// surfaces `netmap_invalid` via [`ControlEvent::NetmapRejected`] instead of
/// dropping the connection with a generic protocol-decode error.
fn classify_invalid_netmap(payload: &[u8]) -> Option<ErrorObject> {
    latchet_proto::json::validate(payload).ok()?;
    #[derive(Deserialize)]
    struct Envelope<'a> {
        event: Option<&'a str>,
        #[serde(borrow)]
        data: Option<&'a RawValue>,
    }
    let env: Envelope<'_> = serde_json::from_slice(payload).ok()?;
    if env.event != Some("netmap") {
        return None;
    }
    let data = env.data?;
    let map: Netmap = serde_json::from_str(data.get()).ok()?;
    let error = map.validate().err()?;
    Some(ErrorObject::new(
        ErrorCode::NetmapInvalid,
        format!("The network map is not valid: {error}."),
    ))
}

/// Writes one request frame.
async fn write_request<W: AsyncWrite + Unpin, T: Serialize + ?Sized>(
    writer: &mut W,
    id: u64,
    method: Method,
    params: &T,
) -> Result<(), ConnectionError> {
    let frame = encode_request_frame(id, method, params).map_err(|_| ConnectionError::Protocol)?;
    writer
        .write_all(&frame)
        .await
        .map_err(ConnectionError::Io)?;
    writer.flush().await.map_err(ConnectionError::Io)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffOutcome {
    Resume,
    Paused,
    Stopped,
}

async fn wait_until_paused(paused: &mut watch::Receiver<bool>) {
    loop {
        if *paused.borrow_and_update() {
            return;
        }
        if paused.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Waits while silent mode is active with zero periodic wakeups once pending
/// events are flushed. Returns false when the client stopped or dropped.
async fn wait_paused(
    paused: &mut watch::Receiver<bool>,
    outbox: &mut Outbox,
    events: &mpsc::Sender<ControlEvent>,
    commands: &mut mpsc::Receiver<Command>,
) -> bool {
    outbox.push(ControlEvent::State(ControlState::Paused));
    if !outbox.flush(events) {
        return false;
    }
    loop {
        if !*paused.borrow_and_update() {
            return true;
        }
        let flush_pending = outbox.has_pending();
        tokio::select! {
            changed = paused.changed() => {
                if changed.is_err() {
                    return false;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)), if flush_pending => {
                if !outbox.flush(events) {
                    return false;
                }
            }
            command = commands.recv() => match command {
                None | Some(Command::Shutdown) => return false,
                Some(Command::Logout { reply }) => {
                    let _ = reply.send(Err(unavailable()));
                }
                Some(Command::Request { reply, .. }) => {
                    let _ = reply.send(Err(unavailable()));
                }
            },
        }
    }
}

/// Waits for the reconnect delay while answering queued commands with a
/// transient failure, so callers do not hang while the client is offline.
///
/// The application may drain its events while the client waits, so delivery is
/// retried on a short tick and the newest map is handed over as soon as room
/// appears.
async fn wait_backoff(
    delay: Duration,
    outbox: &mut Outbox,
    events: &mpsc::Sender<ControlEvent>,
    commands: &mut mpsc::Receiver<Command>,
    paused: &mut watch::Receiver<bool>,
) -> BackoffOutcome {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    let mut delivery = tokio::time::interval(Duration::from_millis(50));
    delivery.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if *paused.borrow_and_update() {
            return BackoffOutcome::Paused;
        }
        tokio::select! {
            _ = wait_until_paused(paused) => return BackoffOutcome::Paused,
            _ = &mut sleep => {
                let _ = outbox.flush(events);
                return if outbox.is_closed() {
                    BackoffOutcome::Stopped
                } else {
                    BackoffOutcome::Resume
                };
            }
            _ = delivery.tick() => {
                if !outbox.flush(events) {
                    return BackoffOutcome::Stopped;
                }
            }
            command = commands.recv() => match command {
                None => return BackoffOutcome::Stopped,
                Some(Command::Shutdown) => return BackoffOutcome::Stopped,
                Some(Command::Logout { reply }) => {
                    let _ = reply.send(Err(unavailable()));
                }
                Some(Command::Request { reply, .. }) => {
                    let _ = reply.send(Err(unavailable()));
                }
            },
        }
    }
}

/// Outcome of logging a node out from its saved identity when the daemon is
/// not running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedLogout {
    /// There was no saved registration to clear.
    Nothing,
    /// The server acknowledged the logout and the local registration is gone.
    LoggedOut,
    /// The server no longer knows the node, so the local registration is gone.
    Removed,
}

fn removed_on_server(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired)
}

type TransportResult =
    Result<(tokio_rustls::client::TlsStream<TcpStream>, Option<NodeId>), ConnectionError>;
/// What a node reports when its server has another key.
pub(crate) fn server_key_changed() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ServerKeyChanged,
        "The server presented a key this node does not trust, so the network has rotated its server key.",
    )
    .with_hint(
        "Try another network, as this one may inspect connections. If the server was set up again, use a new join key.",
    )
}

type TransportFuture = Pin<Box<dyn Future<Output = TransportResult> + Send>>;

// Keep the TCP and TLS state machines out of both select loops.
fn connect_transport(params: TransportParams, endpoint: ControlEndpoint) -> TransportFuture {
    Box::pin(connect_transport_with(params, endpoint))
}

/// Dials one control endpoint and authenticates the server on it.
///
/// The TCP connection and the TLS handshake are separate deadlines: a name that
/// resolves but does not answer must not hold the attempt longer than one
/// connect timeout, and the handshake deadline covers a peer that completes the
/// TCP connection but never speaks.
async fn connect_transport_with(
    params: TransportParams,
    endpoint: ControlEndpoint,
) -> TransportResult {
    let host = endpoint.host();
    let proxy = params.proxy.as_ref();
    if let Some(proxy) = proxy.filter(|proxy| proxy.leads_to(&endpoint)) {
        let target = TargetAddr::new(host, endpoint.port())
            .map_err(|error| ConnectionError::Io(io::Error::other(error.to_string())))?;
        let stream = proxy
            .connect(&target, CONNECT_TIMEOUT)
            .await
            .map_err(|error| ConnectionError::Io(io::Error::other(error.to_string())))?;
        return authenticate(&params, &endpoint, stream).await;
    }
    let node = NodeId::from_bytes(params.identity.node_key());
    let before = crate::egress::exit_in_use();
    let lookup = crate::egress::control_addresses(Some(node), host, endpoint.port());
    let addresses = tokio::time::timeout(CONNECT_TIMEOUT, lookup)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .map_err(ConnectionError::Io)?;
    let lookup = if before || crate::egress::exit_in_use() {
        Lookup::Doubtful
    } else if crate::egress::several_networks() {
        Lookup::Shared
    } else {
        Lookup::Own
    };
    if let (true, Some(found)) = (addresses.answered, addresses.parts.first()) {
        if lookup != Lookup::Doubtful {
            crate::egress::try_control(node, found);
        }
    }
    connect_parts(&params, &endpoint, addresses, lookup).await
}

/// Who can have a hand in the lookup of a control server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lookup {
    /// The device is in no other network.
    Own,
    /// Another network may have left something in a cache.
    Shared,
    /// An exit node may have answered it.
    Doubtful,
}

/// Most servers one attempt speaks to before it fails.
const MAX_SPOKEN: usize = 6;

/// Tries the addresses of a control endpoint, one part after the other. What
/// answers without the key of the network does not count, and the others get
/// their turn after the later parts.
///
/// A server with a new key ends the connection for good, and what only looks
/// like one must not. So the lookup has to work without an exit node and, when
/// other networks may have a hand in it, the address that had the key before
/// has to have another one as well. Otherwise it has to be where the name leads
/// now: somebody else can have an earlier address of the server.
async fn connect_parts(
    params: &TransportParams,
    endpoint: &ControlEndpoint,
    addresses: crate::egress::ControlAddresses,
    lookup: Lookup,
) -> TransportResult {
    let crate::egress::ControlAddresses {
        proven,
        answered,
        parts,
    } = addresses;
    let named = parts.first().filter(|_| answered).cloned();
    let named = named.unwrap_or_default();
    let mut parts = std::collections::VecDeque::from(parts);
    let mut last = ConnectionError::Io(io::Error::from(io::ErrorKind::NotFound));
    let mut other_key = false;
    let mut other_key_named = false;
    let mut proven_holds = proven.is_some();
    let mut spoken = 0;
    // An address in two parts is not worth waiting for twice.
    let mut tried: Vec<std::net::SocketAddr> = Vec::new();
    while let Some(mut addresses) = parts.pop_front() {
        let node = NodeId::from_bytes(params.identity.node_key());
        addresses.retain(|address| {
            !tried.contains(address)
                && (params.joining
                    || crate::egress::may_reach_control(node, endpoint.host(), *address))
        });
        if addresses.is_empty() {
            continue;
        }
        let showing: Vec<_> = addresses
            .iter()
            .copied()
            .filter(|address| crate::egress::shows_server(node, *address))
            .collect();
        let connect = crate::egress::connect_relay(addresses.clone());
        let (stream, address) = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            Ok(Ok(connected)) => connected,
            Ok(Err(error)) => {
                crate::egress::unanswered(node, &addresses);
                tried.extend(addresses);
                last = ConnectionError::Io(error);
                continue;
            }
            Err(_) => {
                crate::egress::unanswered(node, &addresses);
                tried.extend(addresses);
                last = ConnectionError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the control endpoint {endpoint} did not accept a connection within {} seconds",
                        CONNECT_TIMEOUT.as_secs()
                    ),
                ));
                continue;
            }
        };
        match authenticate(params, endpoint, stream).await {
            Ok(done) => {
                crate::egress::prove_control(node, endpoint.host(), address.ip());
                if showing.contains(&address) && crate::egress::shows_server(node, address) {
                    crate::egress::prove_server(node, address);
                }
                return Ok(done);
            }
            Err(ConnectionError::ServerKeyChanged) => {
                other_key = true;
                other_key_named |= named.contains(&address);
                proven_holds &= Some(address) != proven;
                last = ConnectionError::Io(io::Error::other(format!(
                    "what answers at {address} does not have the key of the network"
                )));
            }
            Err(error) => last = error,
        }
        crate::egress::unanswered(node, &[address]);
        spoken += 1;
        if spoken == MAX_SPOKEN {
            break;
        }
        tried.push(address);
        if !addresses.is_empty() {
            parts.push_back(addresses);
        }
    }
    let certain = match lookup {
        Lookup::Own => other_key_named,
        Lookup::Shared => !proven_holds,
        Lookup::Doubtful => false,
    };
    if other_key && answered && certain {
        return Err(ConnectionError::ServerKeyChanged);
    }
    Err(last)
}

/// Speaks TLS on a connection to a control endpoint and checks the server key.
async fn authenticate(
    params: &TransportParams,
    endpoint: &ControlEndpoint,
    stream: TcpStream,
) -> TransportResult {
    stream.set_nodelay(true).ok();

    // While a rotation is in flight more than one server key is accepted, and
    // the handshake reports which one answered: a connection that landed on the
    // announced next key pins it.
    let now = server_key::unix_now();
    let accepted: Vec<tls::NodeKey> = params
        .server_keys
        .accepted(now)
        .into_iter()
        .map(|key| *key.as_bytes())
        .collect();
    let outcome = tls::ServerKeyOutcome::new();
    let tls_config =
        tls::client_config_control_accepting(&params.identity, accepted, Arc::clone(&outcome))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let tls = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        connector.connect(ControlConfig::server_name_for(endpoint), stream),
    )
    .await
    .map_err(|_| ConnectionError::HandshakeTimeout)?
    .map_err(|error| {
        // A handshake that failed after the server presented a key this node
        // does not accept is the rotation case, not a broken peer: the caller
        // reports it as a changed server key.
        if outcome.rejected() {
            ConnectionError::ServerKeyChanged
        } else {
            ConnectionError::Io(io::Error::other(error.to_string()))
        }
    })?;
    let matched = outcome.matched().map(NodeId::from_bytes);
    Ok((tls, matched))
}

/// Logs out using only the saved identity and state directory.
///
/// This is the fallback for `latchet logout` when the daemon is not running. It
/// opens a control connection, waits for registration, sends logout, and clears
/// the local registration only when the server confirms or reports the identity
/// as already removed. A transport failure leaves the registration untouched.
/// The connection goes through the outbound proxy the environment names.
pub async fn logout_saved(
    location: &crate::state::StateLocation,
) -> Result<SavedLogout, ErrorObject> {
    logout_saved_through(location, crate::node::proxy_settings(None, None)?).await
}

/// [logout_saved] through the proxy a node was configured with.
pub(crate) async fn logout_saved_through(
    location: &crate::state::StateLocation,
    proxy: Option<ProxySettings>,
) -> Result<SavedLogout, ErrorObject> {
    let Some(saved) = crate::state::load(location)? else {
        return Ok(SavedLogout::Nothing);
    };
    let identity = crate::state::load_or_create_identity(location)?;
    let mut endpoints = saved.endpoints()?;
    let endpoint = endpoints.remove(0);
    let next =
        crate::state::server_key_next_for(location, Some(saved.server_key), saved.server_key)?.map(
            |record| NextServerKey {
                key: record.key,
                at: record.at,
            },
        );
    let config = ControlConfig::from_saved(endpoint, endpoints, saved.server_key, identity)
        .with_server_keys(ServerKeyTrust::new(saved.server_key, next))
        .with_proxy(proxy.map(Arc::new));
    let (sender, mut events) = mpsc::channel(8);
    let handle = ControlClient::new(config).spawn(sender);
    let registered = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match events.recv().await {
                Some(ControlEvent::State(ControlState::Registered { .. })) => return Ok(true),
                Some(ControlEvent::State(ControlState::Failed(error)))
                    if removed_on_server(error.code) =>
                {
                    return Ok(false)
                }
                Some(ControlEvent::State(ControlState::Failed(error))) => return Err(error),
                // Retrying does not end while another key answers.
                Some(ControlEvent::State(ControlState::Reconnecting {
                    code: Some(ErrorCode::ServerKeyChanged),
                    ..
                })) => return Err(server_key_changed()),
                Some(_) => {}
                None => return Err(unavailable()),
            }
        }
    })
    .await
    .map_err(|_| {
        ErrorObject::new(
            ErrorCode::ControlUnavailable,
            "The control plane did not answer the logout in time. Check the network and try again.",
        )
    })??;
    let result = if registered {
        match handle.logout().await {
            Ok(()) => Ok(SavedLogout::LoggedOut),
            Err(error) if removed_on_server(error.code) => Ok(SavedLogout::Removed),
            Err(error) => Err(error),
        }
    } else {
        Ok(SavedLogout::Removed)
    };
    match result {
        Ok(outcome) => {
            crate::state::clear_registration(location)?;
            Ok(outcome)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod logout_saved_tests {
    use super::*;

    #[test]
    fn only_removed_and_expired_identities_clear_the_registration() {
        assert!(removed_on_server(ErrorCode::NodeRemoved));
        assert!(removed_on_server(ErrorCode::NodeExpired));
        assert!(!removed_on_server(ErrorCode::Unauthorized));
        assert!(!removed_on_server(ErrorCode::ControlUnavailable));
    }
}

fn unavailable() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "The control plane is currently unreachable.",
    )
}

/// True when retrying a registration cannot help.
///
/// A refused first registration has already used the join key from the
/// config, so a retry would arrive without it and be answered as an unknown,
/// removed node; that is why `NodeLimit` is reported at once.
pub fn is_permanent(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::JoinSecretInvalid
            | ErrorCode::JoinSecretExpired
            | ErrorCode::JoinSecretRevoked
            | ErrorCode::JoinSecretExhausted
            | ErrorCode::InvalidJoinToken
            | ErrorCode::NodeRemoved
            | ErrorCode::NodeExpired
            | ErrorCode::NodeLimit
            | ErrorCode::VersionUnsupported
            | ErrorCode::NameTaken
            | ErrorCode::NodeKeyInUse
    )
}

/// The nominal delay before reconnect attempt number `attempt`, starting at 1.
///
/// Attempt 1 is the first reconnect after a connection was lost; it is spread
/// uniformly over [FIRST_RECONNECT_SPREAD_MS] instead of growing. From attempt 2
/// the delay doubles from one second and stops at [MAX_BACKOFF_SECS].
pub fn backoff_delay(attempt: u32) -> Duration {
    match attempt {
        0 | 1 => Duration::ZERO,
        2 => Duration::from_secs(1),
        _ => Duration::from_secs(1u64 << (attempt - 2).min(6))
            .min(Duration::from_secs(MAX_BACKOFF_SECS)),
    }
}

/// Applies the reconnect policy of the protocol to one sample in 0..=1000.
///
/// The first attempt draws its whole delay uniformly from the five second
/// window; later attempts apply the ±[JITTER_PERCENT] jitter to the nominal
/// exponential and cap the result at [MAX_BACKOFF_SECS], so no reconnect waits
/// longer than the documented maximum even with jitter.
///
/// The sample makes the result reproducible in tests while production draws it
/// from the system random number generator.
pub fn jittered_delay(attempt: u32, sample: u64) -> Duration {
    let sample = sample.min(1000);
    if attempt <= 1 {
        return Duration::from_millis(FIRST_RECONNECT_SPREAD_MS * sample / 1000);
    }
    let base = backoff_delay(attempt).as_millis() as u64;
    let low = base * (100 - JITTER_PERCENT) / 100;
    let high = base * (100 + JITTER_PERCENT) / 100;
    let span = high - low;
    Duration::from_millis(low + span * sample / 1000).min(Duration::from_secs(MAX_BACKOFF_SECS))
}

/// Draws a jitter sample from the system random number generator.
fn random_jitter_sample() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::getrandom(&mut bytes).is_err() {
        // A failing system random number generator is fatal elsewhere; here the
        // midpoint keeps the reconnect loop working without biasing it.
        return 500;
    }
    u64::from_le_bytes(bytes) % 1001
}

pub fn platform_os() -> String {
    match std::env::consts::OS {
        "linux" => "linux",
        "macos" => "macos",
        "windows" => "windows",
        _ => "other",
    }
    .to_owned()
}

pub fn platform_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "arm" => "armv7",
        "x86" => "x86",
        _ => "other",
    }
    .to_owned()
}

/// The operating system host name, bounded to what the protocol accepts.
pub fn hostname() -> String {
    // The OS answer comes first: a service manager starts the daemon without
    // the shell's HOSTNAME variable, which would name every installed node
    // "unknown".
    let Some(text) = latchet_sys::host_name().or_else(|| std::env::var("HOSTNAME").ok()) else {
        return "unknown".to_owned();
    };
    let text = text.as_str();
    let bytes = text.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 253
        || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
    {
        return "unknown".to_owned();
    }
    text.to_owned()
}

#[cfg(test)]
pub(crate) mod tests;
