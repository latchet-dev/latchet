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
    ReportEventsParams, RequestAccessParams, RequestAccessResult, ServerFrame, SetEndpointsParams,
    SetServicesParams,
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
use crate::proxy::{ProxySettings, TargetAddr};
use crate::server_key::{self, ServerKeyTrust};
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
    closed: bool,
}

impl Outbox {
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
                Ok(()) => {}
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
        if let Some(map) = self.map.take() {
            match events.try_send(ControlEvent::Netmap(map)) {
                Ok(()) => {}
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
    ) -> Result<MintChildKeyResult, ErrorObject> {
        let params = MintChildKeyParams {
            tags,
            ttl: ttl_secs,
            max_uses,
        };
        let result = self.request(Method::MintChildKey, &params).await?;
        serde_json::from_str(result.get()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The control server returned an invalid child key response.",
            )
        })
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
) -> Result<Box<RawValue>, ErrorObject> {
    let mut json = String::with_capacity(180);
    json.push_str("{\"relay\":\"");
    push_hex(&mut json, relay.as_bytes());
    json.push_str("\",\"peer\":\"");
    push_hex(&mut json, peer.as_bytes());
    json.push_str("\",\"nonce\":\"");
    push_hex(&mut json, &nonce);
    json.push_str("\"}");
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

    fn transport_params(&self) -> TransportParams {
        TransportParams {
            server_keys: Arc::clone(&self.config.server_keys),
            identity: Arc::clone(&self.config.identity),
            proxy: self.config.proxy.clone(),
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
                Err(ConnectionError::ServerKeyChanged) => {
                    // Retrying cannot help: the server's identity changed and
                    // this node only has the old key. The node reports the
                    // error and stops instead of looping forever.
                    let error = ErrorObject::new(
                        ErrorCode::ServerKeyChanged,
                        "The server presented a key this node does not trust, so the network has rotated its server key.",
                    )
                    .with_hint(
                        "Ask the network administrator for a new join key that carries the current server key.",
                    );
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
                    attempt = if self.registered_once {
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
                if is_permanent(error.code) {
                    return Ok(Attempt::Permanent(error));
                }
                if error.code == ErrorCode::RateLimited {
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
                                    Some(view.on_full(*map))
                                }
                                PushEvent::Delta(delta) => {
                                    let _ = view.on_other_event();
                                    Some(view.on_delta(&delta))
                                }
                                PushEvent::Part(part) => {
                                    Some(view.on_part(&part, std::time::Instant::now()))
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
                                        match verify_netmap(&map, self_id, &server_keys) {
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
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn new(read: R) -> Self {
        Self {
            read,
            decoder: FrameDecoder::new(),
            read_buf: vec![0u8; READ_BUFFER].into_boxed_slice(),
        }
    }

    async fn next_message(&mut self) -> Result<ServerFrame, ConnectionError> {
        loop {
            match self.decoder.next_frame() {
                Ok(Some(payload)) => {
                    return match ServerFrame::decode(&payload) {
                        Ok(message) => Ok(message),
                        Err(_) => {
                            if let Some(error) = classify_invalid_netmap(&payload) {
                                Ok(ServerFrame::Event(PushEvent::MapError { error }))
                            } else {
                                Err(ConnectionError::Protocol)
                            }
                        }
                    };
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
    // An IPv6 control endpoint is an address literal, which a socket address
    // string has to write in brackets.
    let host = endpoint.host();
    let address = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{}", endpoint.port())
    } else {
        format!("{host}:{}", endpoint.port())
    };
    let stream = match &params.proxy {
        Some(proxy) => {
            let target = TargetAddr::new(host, endpoint.port())
                .map_err(|error| ConnectionError::Io(io::Error::other(error.to_string())))?;
            proxy
                .connect(&target, CONNECT_TIMEOUT)
                .await
                .map_err(|error| ConnectionError::Io(io::Error::other(error.to_string())))?
        }
        None => tokio::time::timeout(CONNECT_TIMEOUT, crate::egress::connect_tcp(&address))
            .await
            .map_err(|_| {
                ConnectionError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "the control endpoint {endpoint} did not accept a connection within {} seconds",
                        CONNECT_TIMEOUT.as_secs()
                    ),
                ))
            })?
            .map_err(ConnectionError::Io)?,
    };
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
        connector.connect(ControlConfig::server_name_for(&endpoint), stream),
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
pub async fn logout_saved(
    location: &crate::state::StateLocation,
) -> Result<SavedLogout, ErrorObject> {
    let Some(saved) = crate::state::load(location)? else {
        return Ok(SavedLogout::Nothing);
    };
    let identity = crate::state::load_or_create_identity(location)?;
    let mut endpoints = saved.endpoints()?;
    let endpoint = endpoints.remove(0);
    let config = ControlConfig::from_saved(endpoint, endpoints, saved.server_key, identity);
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
mod tests {
    use super::*;
    use crate::server_key::NextServerKey;
    use latchet_proto::control::Response;
    use latchet_proto::identity::NetworkId;
    use latchet_proto::netmap::{Network, RelayTicket, RelayTicketPayload, SelfNode};
    use ring::signature::KeyPair;

    const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
    const SERVER_SEED: [u8; 32] = [7u8; 32];

    fn server_keypair() -> ring::signature::Ed25519KeyPair {
        ring::signature::Ed25519KeyPair::from_seed_unchecked(&SERVER_SEED).expect("key")
    }

    fn server_key() -> NodeId {
        let key = server_keypair();
        NodeId::from_slice(key.public_key().as_ref()).expect("node id")
    }

    fn node_id(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).expect("node id")
    }

    fn signed_ticket(node: NodeId, exp: u64) -> RelayTicket {
        let payload = serde_json::to_vec(&RelayTicketPayload::new(
            node,
            NetworkId::parse(NETWORK_ID).expect("network id"),
            exp,
        ))
        .expect("ticket json");
        let key = server_keypair();
        let signature = key.sign(&latchet_proto::sign::relay_ticket_signing_input(&payload));
        let mut bytes = [0u8; 64];
        bytes.copy_from_slice(signature.as_ref());
        RelayTicket::from_raw(&payload, &bytes)
    }

    fn sample_map(self_id: NodeId) -> Netmap {
        Netmap {
            version: 1,
            network: Network {
                id: NetworkId::parse(NETWORK_ID).expect("network id"),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: SelfNode {
                key: self_id,
                name: NodeName::parse("api").expect("name"),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(
                    &NetworkId::parse(NETWORK_ID).expect("network id"),
                    &self_id,
                ),
            },
            peers: Vec::new(),
            relays: Vec::new(),
            relay_ticket: signed_ticket(self_id, 1_760_003_600),
            endpoints: Vec::new(),
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        }
    }

    #[test]
    fn backoff_follows_the_documented_sequence() {
        // Attempts 0 and 1 are the first reconnect and carry no nominal delay:
        // their delay is the uniform spread, applied by `jittered_delay`.
        assert_eq!(backoff_delay(0), Duration::ZERO);
        assert_eq!(backoff_delay(1), Duration::ZERO);
        let seconds: Vec<u64> = (2..=10)
            .map(|attempt| backoff_delay(attempt).as_secs())
            .collect();
        assert_eq!(seconds, vec![1, 2, 4, 8, 16, 32, 60, 60, 60]);
    }

    #[test]
    fn the_first_reconnect_is_spread_over_five_seconds() {
        // A server restart drops every node at once; the first attempt must not
        // be a fixed one second that re-creates the burst.
        assert_eq!(jittered_delay(1, 0), Duration::ZERO);
        assert_eq!(
            jittered_delay(1, 500),
            Duration::from_millis(FIRST_RECONNECT_SPREAD_MS / 2)
        );
        assert_eq!(
            jittered_delay(1, 1000),
            Duration::from_millis(FIRST_RECONNECT_SPREAD_MS)
        );
        assert_eq!(jittered_delay(0, 1000), jittered_delay(1, 1000));
        // Every sample lands inside the window, and the low samples are far
        // from the old fixed one second.
        for sample in 0..=1000 {
            let delay = jittered_delay(1, sample).as_millis() as u64;
            assert!(
                delay <= FIRST_RECONNECT_SPREAD_MS,
                "sample {sample}: {delay}"
            );
        }
        assert!(jittered_delay(1, 0) < Duration::from_millis(500));
    }

    #[test]
    fn jitter_stays_within_twenty_percent_and_caps_at_a_minute() {
        for attempt in 2..=12 {
            let base = backoff_delay(attempt).as_millis() as u64;
            let low = base * 80 / 100;
            let high = (base * 120 / 100).min(MAX_BACKOFF_SECS * 1000);
            assert_eq!(jittered_delay(attempt, 0).as_millis() as u64, low);
            assert_eq!(jittered_delay(attempt, 1000).as_millis() as u64, high);
            let mut previous = 0;
            for sample in 0..=1000 {
                let delay = jittered_delay(attempt, sample).as_millis() as u64;
                assert!(
                    delay >= low && delay <= high,
                    "attempt {attempt} sample {sample} gave {delay}"
                );
                assert!(
                    delay >= previous,
                    "jitter must not shorten with a larger sample"
                );
                previous = delay;
            }
            assert!(
                jittered_delay(attempt, 1000) <= Duration::from_secs(MAX_BACKOFF_SECS),
                "attempt {attempt} exceeded the documented cap"
            );
        }
        // The exponential reaches the cap and stays there.
        assert_eq!(backoff_delay(12), Duration::from_secs(MAX_BACKOFF_SECS));
    }

    #[test]
    fn permanent_errors_match_the_specification() {
        for code in [
            ErrorCode::JoinSecretInvalid,
            ErrorCode::JoinSecretExpired,
            ErrorCode::JoinSecretRevoked,
            ErrorCode::JoinSecretExhausted,
            ErrorCode::InvalidJoinToken,
            ErrorCode::NodeRemoved,
            ErrorCode::NodeExpired,
            ErrorCode::NodeLimit,
            ErrorCode::VersionUnsupported,
            ErrorCode::NameTaken,
            ErrorCode::NodeKeyInUse,
        ] {
            assert!(is_permanent(code), "{code} must be permanent");
        }
        for code in [
            ErrorCode::Internal,
            ErrorCode::RateLimited,
            ErrorCode::ResourceLimit,
            ErrorCode::ControlUnavailable,
            ErrorCode::Timeout,
            ErrorCode::Unauthorized,
        ] {
            assert!(!is_permanent(code), "{code} must be retried");
        }
    }

    #[test]
    fn a_map_with_a_valid_ticket_is_accepted() {
        let self_id = node_id(0x11);
        let map = sample_map(self_id);
        verify_netmap(&map, self_id, &ServerKeyTrust::new(server_key(), None)).expect("valid map");
    }

    #[test]
    fn a_map_with_a_tampered_ticket_is_rejected() {
        let self_id = node_id(0x11);
        let mut map = sample_map(self_id);
        let payload = map.relay_ticket.payload_bytes().expect("payload");
        let mut signature = map.relay_ticket.signature().expect("signature");
        signature[0] ^= 1;
        map.relay_ticket = RelayTicket::from_raw(&payload, &signature);
        let error = verify_netmap(&map, self_id, &ServerKeyTrust::new(server_key(), None))
            .expect_err("tampered ticket");
        assert_eq!(error.code, ErrorCode::NetmapInvalid);
    }

    #[test]
    fn a_map_addressed_to_another_node_is_rejected() {
        let self_id = node_id(0x11);
        let map = sample_map(self_id);
        let error = verify_netmap(
            &map,
            node_id(0x22),
            &ServerKeyTrust::new(server_key(), None),
        )
        .expect_err("foreign map");
        assert_eq!(error.code, ErrorCode::NetmapInvalid);
    }

    #[test]
    fn a_map_signed_by_another_key_is_rejected() {
        let self_id = node_id(0x11);
        let map = sample_map(self_id);
        let error = verify_netmap(&map, self_id, &ServerKeyTrust::new(node_id(0x99), None))
            .expect_err("wrong server key");
        assert_eq!(error.code, ErrorCode::NetmapInvalid);
    }

    #[tokio::test]
    async fn frame_reader_decodes_responses() {
        let (mut peer, local) = tokio::io::duplex(4096);
        let mut reader = FrameReader::new(local);
        let payload = Response::ok(9).encode().expect("response");
        let frame = encode_frame(&payload).expect("frame");
        peer.write_all(&frame).await.expect("write");
        match reader.next_message().await.expect("message") {
            ServerFrame::ResponseOk { id, result } => {
                assert_eq!(id, 9);
                assert!(result.get().trim_start().starts_with('{'));
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[tokio::test]
    async fn frame_reader_rejects_garbage_and_reports_a_closed_connection() {
        let (mut peer, local) = tokio::io::duplex(4096);
        let mut reader = FrameReader::new(local);
        let payload = br#"{"neither":"response nor event"}"#;
        let frame = encode_frame(payload).expect("frame");
        peer.write_all(&frame).await.expect("write");
        match reader.next_message().await {
            Err(ConnectionError::Protocol) => {}
            other => panic!("unexpected result: {other:?}"),
        }

        let (peer, local) = tokio::io::duplex(4096);
        let mut reader = FrameReader::new(local);
        drop(peer);
        match reader.next_message().await {
            Err(ConnectionError::Closed) => {}
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[tokio::test]
    async fn frame_reader_surfaces_netmap_invalid_for_forged_ip6_map() {
        let (mut peer, local) = tokio::io::duplex(16384);
        let mut reader = FrameReader::new(local);
        let node = NodeId::from_bytes([0x11; 32]);
        let mut map = sample_map(node);
        let mut forged = latchet_proto::names::node_ip6(&map.network.id, &node).octets();
        forged[15] ^= 0xff;
        map.self_node.ip6 = std::net::Ipv6Addr::from(forged);
        let payload = PushEvent::Netmap(Box::new(map)).encode().expect("encode");
        let frame = encode_frame(&payload).expect("frame");
        peer.write_all(&frame).await.expect("write");
        match reader
            .next_message()
            .await
            .expect("classified netmap error")
        {
            ServerFrame::Event(PushEvent::MapError { error }) => {
                assert_eq!(error.code, ErrorCode::NetmapInvalid);
                assert!(
                    error.message.contains("IPv6 overlay address"),
                    "unexpected message: {}",
                    error.message
                );
            }
            other => panic!("expected MapError(NetmapInvalid), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn responses_for_unknown_ids_are_ignored() {
        let mut pending: HashMap<u64, Pending> = HashMap::new();
        let (reply, mut wait) = oneshot::channel();
        pending.insert(
            5,
            Pending {
                reply: Reply::Request(reply),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            },
        );
        let ok = |id| ServerFrame::ResponseOk {
            id,
            result: RawValue::from_string("{}".to_owned()).expect("empty object"),
        };
        assert!(!resolve(&mut pending, ok(6)));
        assert!(pending.contains_key(&5));
        assert!(!resolve(&mut pending, ok(5)));
        assert_eq!(wait.try_recv().expect("answer").expect("ok").get(), "{}");
    }

    #[tokio::test]
    async fn a_logout_response_stops_the_connection() {
        let mut pending: HashMap<u64, Pending> = HashMap::new();
        let (reply, wait) = oneshot::channel();
        pending.insert(
            3,
            Pending {
                reply: Reply::Logout(reply),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            },
        );
        assert!(resolve(
            &mut pending,
            ServerFrame::ResponseOk {
                id: 3,
                result: RawValue::from_string("{}".to_owned()).expect("empty object"),
            }
        ));
        assert_eq!(wait.await.expect("answer"), Ok(()));
    }

    #[tokio::test]
    async fn a_failed_connection_fails_every_pending_request() {
        let mut pending: HashMap<u64, Pending> = HashMap::new();
        let (request, request_wait) = oneshot::channel();
        let (logout, logout_wait) = oneshot::channel();
        pending.insert(
            1,
            Pending {
                reply: Reply::Request(request),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            },
        );
        pending.insert(
            2,
            Pending {
                reply: Reply::Logout(logout),
                deadline: Instant::now() + REQUEST_TIMEOUT,
            },
        );
        fail_pending(&mut pending, &ConnectionError::RequestTimeout);
        assert!(pending.is_empty());
        assert_eq!(
            request_wait.await.expect("answer").expect_err("error").code,
            ErrorCode::Timeout
        );
        assert_eq!(
            logout_wait.await.expect("answer").expect_err("error").code,
            ErrorCode::Timeout
        );
    }

    // --- tests against an in-process TLS server -------------------------

    use std::io;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    use latchet_proto::control::{encode_frame, FrameDecoder, Method, PushEvent, Request};
    use latchet_proto::netmap::Service;

    /// A TLS server that speaks the control channel just well enough to test
    /// the client, without the real control plane.
    #[derive(Debug)]
    struct AcceptAny;

    impl crate::tls::PeerFilter for AcceptAny {
        fn allows(&self, _key: &crate::tls::NodeKey) -> bool {
            true
        }
    }

    #[derive(Debug, Default)]
    struct Behaviour {
        register_error: Option<ErrorCode>,
        pause_error: Option<ErrorCode>,
        push_netmap: bool,
        close_immediately: bool,
        close_after_register: bool,
        /// Read requests but never answer them, so a test can stall the client.
        withhold_responses: bool,
        /// Negotiate no control ALPN, as a server that does not speak this
        /// protocol would.
        no_alpn: bool,
        /// Send a partial netmap_part followed by an access_request_update
        /// push to verify the client resyncs and flushes the update immediately.
        interrupt_netmap_part_with_access_update: bool,
        /// A notice the register result carries.
        register_notice: Option<String>,
        /// A control endpoint list the register result carries.
        register_endpoints: Option<Vec<String>>,
        received: Mutex<Vec<Method>>,
        register_ephemeral: Mutex<Option<bool>>,
    }

    async fn spawn_server(behaviour: Arc<Behaviour>) -> SocketAddr {
        spawn_server_seeded(behaviour, &SERVER_SEED).await
    }

    /// A server with its own key, so a test can present the wrong key on one
    /// address and the pinned one on another.
    async fn spawn_server_seeded(behaviour: Arc<Behaviour>, seed: &[u8; 32]) -> SocketAddr {
        let identity = Identity::from_seed(seed).expect("server identity");
        let mut config = crate::tls::server_config_control(&identity, Arc::new(AcceptAny))
            .expect("server tls config");
        if behaviour.no_alpn {
            config.alpn_protocols.clear();
        }
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let behaviour = Arc::clone(&behaviour);
                tokio::spawn(async move {
                    let _ = serve_test_connection(acceptor, stream, behaviour).await;
                });
            }
        });
        address
    }

    async fn serve_test_connection(
        acceptor: TlsAcceptor,
        stream: TcpStream,
        behaviour: Arc<Behaviour>,
    ) -> io::Result<()> {
        let tls = acceptor
            .accept(stream)
            .await
            .map_err(|error| io::Error::other(error.to_string()))?;
        if behaviour.close_immediately {
            return Ok(());
        }
        let peer_key = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|list| list.first())
            .and_then(|certificate| {
                crate::tls::peer_key_from_certificate(certificate.as_ref()).ok()
            })
            .map(NodeId::from_bytes)
            .ok_or_else(|| io::Error::other("no client certificate"))?;
        let (read_half, mut write_half) = tokio::io::split(tls);
        let mut reader = TestFrameReader::new(read_half);
        loop {
            let Some(payload) = reader.next_payload().await? else {
                return Ok(());
            };
            let request = match Request::decode(&payload) {
                Ok(request) => request,
                Err(_) => return Ok(()),
            };
            behaviour
                .received
                .lock()
                .expect("record mutex")
                .push(request.method);
            match request.method {
                Method::Register => {
                    let params: RegisterParams =
                        serde_json::from_value(request.params).map_err(io::Error::other)?;
                    *behaviour.register_ephemeral.lock().expect("register mutex") =
                        params.ephemeral;
                    if let Some(code) = behaviour.register_error {
                        respond(
                            &mut write_half,
                            Response::err(request.id, ErrorObject::from_code(code)),
                        )
                        .await?;
                        return Ok(());
                    }
                    let result = RegisterResult {
                        name: NodeName::parse("api").expect("name"),
                        tags: Vec::new(),
                        network: latchet_proto::netmap::Network {
                            id: NetworkId::parse(NETWORK_ID).expect("network id"),
                            suffix: "latchet.internal".to_owned(),
                        },
                        expires_at: None,
                        notice: behaviour.register_notice.clone(),
                        control_endpoints: behaviour.register_endpoints.clone(),
                        network_name: None,
                    };
                    respond(
                        &mut write_half,
                        Response::ok_with(request.id, &result).expect("response"),
                    )
                    .await?;
                }
                Method::WatchNetmap => {
                    respond(&mut write_half, Response::ok(request.id)).await?;
                    if behaviour.interrupt_netmap_part_with_access_update {
                        push_event(
                            &mut write_half,
                            PushEvent::Part(Box::new(latchet_proto::netmap::NetmapPart::new(
                                2,
                                0,
                                2,
                                b"{\"partial\":true}",
                            ))),
                        )
                        .await?;
                        push_event(
                            &mut write_half,
                            PushEvent::AccessRequestUpdate(Box::new(
                                latchet_proto::control::AccessRequestUpdate {
                                    id: "ar_01j9x7k2m4p8q3r6s5t1v0w2yz".to_owned(),
                                    target: "db".to_owned(),
                                    proto: latchet_proto::policy::Proto::Tcp,
                                    port: 5432,
                                    status: latchet_proto::control::AccessRequestStatus::Denied,
                                    note: Some("Use db-ro".to_owned()),
                                    created_at: 1000,
                                    expires_at: 2000,
                                    decided_at: Some(1050),
                                },
                            )),
                        )
                        .await?;
                    } else if behaviour.push_netmap {
                        push_event(
                            &mut write_half,
                            PushEvent::Netmap(Box::new(sample_map(peer_key))),
                        )
                        .await?;
                    }
                    if behaviour.close_after_register {
                        return Ok(());
                    }
                }
                Method::Logout => {
                    respond(&mut write_half, Response::ok(request.id)).await?;
                    return Ok(());
                }
                Method::Pause => {
                    if let Some(code) = behaviour.pause_error {
                        respond(
                            &mut write_half,
                            Response::err(request.id, ErrorObject::from_code(code)),
                        )
                        .await?;
                    } else {
                        respond(&mut write_half, Response::ok(request.id)).await?;
                    }
                    return Ok(());
                }
                _ => {
                    if !behaviour.withhold_responses {
                        respond(&mut write_half, Response::ok(request.id)).await?;
                    }
                }
            }
        }
    }

    async fn respond<W: AsyncWrite + Unpin>(writer: &mut W, response: Response) -> io::Result<()> {
        let payload = response
            .encode()
            .map_err(|error| io::Error::other(error.to_string()))?;
        let frame = encode_frame(&payload).map_err(|error| io::Error::other(error.to_string()))?;
        writer.write_all(&frame).await?;
        writer.flush().await
    }

    async fn push_event<W: AsyncWrite + Unpin>(writer: &mut W, event: PushEvent) -> io::Result<()> {
        let payload = event
            .encode()
            .map_err(|error| io::Error::other(error.to_string()))?;
        let frame = encode_frame(&payload).map_err(|error| io::Error::other(error.to_string()))?;
        writer.write_all(&frame).await?;
        writer.flush().await
    }

    struct TestFrameReader<R> {
        read: R,
        decoder: FrameDecoder,
    }

    impl<R: AsyncRead + Unpin> TestFrameReader<R> {
        fn new(read: R) -> Self {
            Self {
                read,
                decoder: FrameDecoder::new(),
            }
        }

        async fn next_payload(&mut self) -> io::Result<Option<Vec<u8>>> {
            loop {
                match self.decoder.next_frame() {
                    Ok(Some(payload)) => return Ok(Some(payload)),
                    Ok(None) => {}
                    Err(_) => return Ok(None),
                }
                let mut buffer = [0u8; 8192];
                let read = self.read.read(&mut buffer).await?;
                if read == 0 {
                    return Ok(None);
                }
                self.decoder
                    .push(&buffer[..read])
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad frame"))?;
            }
        }
    }

    fn test_config(address: SocketAddr) -> ControlConfig {
        ControlConfig {
            endpoint: ControlEndpoint::parse(&format!("127.0.0.1:{}", address.port()))
                .expect("endpoint"),
            additional_endpoints: Vec::new(),
            server_keys: ServerKeyTrust::new(server_key(), None),
            identity: Arc::new(Identity::generate().expect("identity")),
            join_secret: Some(
                JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
            ),
            requested_name: Some(NodeName::parse("api").expect("name")),
            ephemeral: false,
            hostname: "test-host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            proxy: None,
            lock_proof: None,
            preferred_endpoint: None,
            backup_sticky_duration: BACKUP_STICKY_DURATION,
            primary_probe_interval: PRIMARY_PROBE_INTERVAL,
        }
    }

    async fn next_event(receiver: &mut mpsc::Receiver<ControlEvent>) -> ControlEvent {
        tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .expect("an event within ten seconds")
            .expect("the event channel stays open")
    }

    #[tokio::test]
    async fn the_registered_endpoint_is_reported_before_the_identity_with_the_notice_and_list() {
        let behaviour = Arc::new(Behaviour {
            register_notice: Some(String::from("Version 0.1 stops working on 2027-06-01.")),
            register_endpoints: Some(vec![
                String::from("a.example:7300"),
                String::from("b.example:7300"),
            ]),
            ..Behaviour::default()
        });
        let live = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(test_config(live)).start(events);
        let task = tokio::spawn(task);
        let mut endpoint = None;
        let mut result = None;
        for _ in 0..8 {
            match next_event(&mut received).await {
                ControlEvent::Endpoint(found) => endpoint = Some(found),
                ControlEvent::Identity(found) => {
                    result = Some(found);
                    break;
                }
                _ => {}
            }
        }
        let result = result.expect("the registration result");
        assert_eq!(
            endpoint.expect("the endpoint comes first").to_string(),
            format!("127.0.0.1:{}", live.port())
        );
        assert_eq!(
            result.display_notice().as_deref(),
            Some("Version 0.1 stops working on 2027-06-01.")
        );
        assert_eq!(result.control_endpoint_list().expect("list").len(), 2);
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn node_declares_memory_only_identity_and_logs_out_when_requested() {
        use crate::node::{Node, NodeConfig};
        use crate::state::StateLocation;

        for (memory, explicit_logout) in [(true, false), (false, false), (false, true)] {
            let behaviour = Arc::new(Behaviour {
                push_netmap: true,
                ..Behaviour::default()
            });
            let address = spawn_server(Arc::clone(&behaviour)).await;
            let config = test_config(address);
            let token = JoinToken::new(config.endpoint, server_key(), config.join_secret.unwrap());
            let directory = std::env::temp_dir().join(
                format!("latchet-lifecycle-{}-{address}", std::process::id()).replace(':', "-"),
            );
            let location = if memory {
                StateLocation::memory()
            } else {
                StateLocation::directory(directory.clone())
            };
            let node = tokio::time::timeout(
                Duration::from_secs(10),
                Node::start(NodeConfig::new(location).with_token(token)),
            )
            .await
            .expect("registration deadline")
            .expect("node joins");
            assert_eq!(
                *behaviour.register_ephemeral.lock().unwrap(),
                memory.then_some(true)
            );
            if explicit_logout {
                node.logout().await.expect("explicit logout");
            } else {
                node.shutdown().await.expect("clean shutdown");
            }
            assert_eq!(
                behaviour.received.lock().unwrap().contains(&Method::Logout),
                memory || explicit_logout
            );
            if !memory {
                assert_eq!(
                    crate::state::load(&StateLocation::directory(&directory))
                        .expect("load registration")
                        .is_some(),
                    !explicit_logout,
                );
                assert_eq!(
                    directory.join(crate::state::NODE_KEY_FILE).exists(),
                    !explicit_logout,
                );
                std::fs::remove_dir_all(directory).expect("remove test state");
            }
        }
    }

    #[tokio::test]
    async fn the_client_registers_receives_a_map_and_can_set_services() {
        let behaviour = Arc::new(Behaviour {
            push_netmap: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        let mut identity = false;
        let mut applied_map = None;
        for _ in 0..8 {
            match next_event(&mut received).await {
                ControlEvent::Identity(_) => identity = true,
                ControlEvent::Netmap(map) => {
                    applied_map = Some(Arc::unwrap_or_clone(map));
                    break;
                }
                ControlEvent::NetmapRejected(error) => panic!("the map was rejected: {error}"),
                ControlEvent::ServerKeyPinned(key) => {
                    panic!("no rotation announcement was sent, pinned {key}")
                }
                ControlEvent::State(_)
                | ControlEvent::KeyExchange(_)
                | ControlEvent::Endpoint(_)
                | ControlEvent::AccessRequestUpdate(_)
                | ControlEvent::PeerRelays(_)
                | ControlEvent::PeerRelayPunch(_) => {}
            }
        }
        assert!(identity, "the register result must be reported");
        let map = applied_map.expect("the pushed map must be applied");
        assert_eq!(map.self_node.name.as_str(), "api");

        handle
            .set_services(
                vec![Service {
                    proto: latchet_proto::policy::Proto::Tcp,
                    port: 80,
                    available: None,
                }],
                Default::default(),
            )
            .await
            .expect("set_services");
        {
            let received = behaviour.received.lock().expect("record mutex");
            assert!(
                received.contains(&Method::SetServices),
                "the server must receive set_services"
            );
            let position = |method| received.iter().position(|seen| *seen == method);
            assert!(
                position(Method::AcceptSharedPeers).expect("the declaration")
                    < position(Method::WatchNetmap).expect("the subscription"),
                "the first map already depends on the declaration"
            );
        }

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[test]
    fn a_token_config_carries_the_token_endpoints_in_order() {
        let token = JoinToken::new(
            ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
            server_key(),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
        )
        .with_additional_endpoints(vec![
            ControlEndpoint::parse("198.51.100.7:7300").expect("endpoint"),
            ControlEndpoint::parse("backup.example.net:7300").expect("endpoint"),
        ]);
        let identity = Arc::new(Identity::generate().expect("identity"));
        let client = ControlClient::new(ControlConfig::from_token(&token, identity.clone()));
        assert_eq!(
            client
                .endpoints()
                .iter()
                .map(|endpoint| endpoint.to_string())
                .collect::<Vec<_>>(),
            vec![
                "control.example.net:7300",
                "198.51.100.7:7300",
                "backup.example.net:7300"
            ]
        );
        // A node that reconnects from its saved state has no token, so it has
        // one endpoint: the one recorded in the state file.
        let saved = ControlConfig::from_saved(
            ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
            Vec::new(),
            server_key(),
            identity,
        );
        assert!(saved.additional_endpoints.is_empty());
    }

    #[test]
    fn the_endpoint_order_starts_with_the_address_that_worked() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(5));
        let ep1 = ControlEndpoint::parse("198.51.100.2:7300").expect("endpoint");
        let ep2 = ControlEndpoint::parse("198.51.100.3:7300").expect("endpoint");
        let config = test_config("127.0.0.1:7300".parse().expect("address"))
            .with_additional_endpoints(vec![ep1.clone(), ep2.clone()])
            .with_backup_sticky_duration(Duration::from_secs(60));
        let mut client = ControlClient::new(config);
        // Before anything worked the token's order is the order.
        assert_eq!(client.attempt_order(), vec![0, 1, 2]);
        // A remembered backup goes first while inside its sticky window.
        client.sticky = Some((ep2.clone(), Instant::now()));
        assert_eq!(client.attempt_order(), vec![2, 0, 1]);
        client.sticky = Some((ep1.clone(), Instant::now()));
        assert_eq!(client.attempt_order(), vec![1, 0, 2]);
        // An unknown endpoint falls back to canonical order and clears sticky.
        client.sticky = Some((
            ControlEndpoint::parse("198.51.100.99:7300").expect("endpoint"),
            Instant::now(),
        ));
        assert_eq!(client.attempt_order(), vec![0, 1, 2]);
        assert!(client.sticky.is_none());
        // An expired sticky entry returns to canonical order (primary first).
        client.config.backup_sticky_duration = Duration::ZERO;
        client.sticky = Some((ep1, Instant::now()));
        assert_eq!(client.attempt_order(), vec![0, 1, 2]);
        assert!(client.sticky.is_none());
    }

    #[tokio::test]
    async fn client_switches_back_to_primary_when_periodic_probe_succeeds() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let backup_behaviour = Arc::new(Behaviour::default());
        let backup = spawn_server(Arc::clone(&backup_behaviour)).await;

        let primary_up = Arc::new(AtomicBool::new(false));
        let primary_behaviour = Arc::new(Behaviour::default());
        let primary_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let primary = primary_listener.local_addr().expect("addr");
        {
            let primary_up = Arc::clone(&primary_up);
            let primary_behaviour = Arc::clone(&primary_behaviour);
            tokio::spawn(async move {
                let server = Identity::from_seed(&SERVER_SEED).expect("server identity");
                let acceptor = TlsAcceptor::from(Arc::new(
                    tls::server_config_control(&server, Arc::new(AcceptAny)).expect("server tls"),
                ));
                while let Ok((stream, _)) = primary_listener.accept().await {
                    if !primary_up.load(Ordering::Acquire) {
                        // Drop immediately to simulate TCP reset / unreachable primary.
                        drop(stream);
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    let behaviour = Arc::clone(&primary_behaviour);
                    tokio::spawn(async move {
                        let _ = serve_test_connection(acceptor, stream, behaviour).await;
                    });
                }
            });
        }

        let primary_ep =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", primary.port())).expect("primary");
        let backup_ep =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", backup.port())).expect("backup");
        let mut config = test_config(primary);
        config.endpoint = primary_ep.clone();
        config.additional_endpoints = vec![backup_ep.clone()];
        config.primary_probe_interval = Duration::from_millis(100);
        config.backup_sticky_duration = Duration::from_secs(60);

        let (events, mut received) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(config).start(events);
        let task = tokio::spawn(task);

        // First registration must fail over to backup while primary drops connections.
        let mut first_ep = None;
        for _ in 0..8 {
            if let ControlEvent::Endpoint(ep) = next_event(&mut received).await {
                first_ep = Some(ep);
                break;
            }
        }
        assert_eq!(
            first_ep,
            Some(backup_ep),
            "client must fail over to backup when primary resets connections"
        );

        // Let at least one probe fail while primary is still down: the backup
        // session must stay healthy (no disconnect/reconnect churn).
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            primary_behaviour.received.lock().expect("mutex").is_empty(),
            "primary has not answered yet"
        );

        // Now bring primary back online; periodic probe should switch back.
        primary_up.store(true, Ordering::Release);
        let mut switched_ep = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), received.recv()).await {
                Ok(Some(ControlEvent::Endpoint(ep))) if ep == primary_ep => {
                    switched_ep = Some(ep);
                    break;
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => continue,
            }
        }
        assert_eq!(
            switched_ep,
            Some(primary_ep),
            "client must switch back to primary once periodic probe succeeds"
        );
        assert!(
            primary_behaviour
                .received
                .lock()
                .expect("mutex")
                .contains(&Method::Register),
            "primary must receive registration after switchback"
        );

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn server_control_endpoints_update_running_client_for_later_failover() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let backup_behaviour = Arc::new(Behaviour::default());
        let backup = spawn_server(Arc::clone(&backup_behaviour)).await;
        let backup_ep =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", backup.port())).expect("backup");

        let primary_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let primary = primary_listener.local_addr().expect("addr");
        let primary_ep =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", primary.port())).expect("primary");
        let primary_alive = Arc::new(AtomicBool::new(true));
        let primary_behaviour = Arc::new(Behaviour {
            // Advertise [primary, backup] on register, then drop the connection
            // so the running client must reconnect and fail over to backup
            // without restarting.
            register_endpoints: Some(vec![primary_ep.to_string(), backup_ep.to_string()]),
            close_after_register: true,
            ..Behaviour::default()
        });
        {
            let primary_alive = Arc::clone(&primary_alive);
            let primary_behaviour = Arc::clone(&primary_behaviour);
            tokio::spawn(async move {
                let server = Identity::from_seed(&SERVER_SEED).expect("server identity");
                let acceptor = TlsAcceptor::from(Arc::new(
                    tls::server_config_control(&server, Arc::new(AcceptAny)).expect("server tls"),
                ));
                while let Ok((stream, _)) = primary_listener.accept().await {
                    if !primary_alive.swap(false, Ordering::AcqRel) {
                        drop(stream);
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    let behaviour = Arc::clone(&primary_behaviour);
                    tokio::spawn(async move {
                        let _ = serve_test_connection(acceptor, stream, behaviour).await;
                    });
                }
            });
        }

        // Start with ONLY the primary endpoint (no backups in token/state).
        let mut config = test_config(primary);
        config.endpoint = primary_ep.clone();
        config.additional_endpoints = Vec::new();
        let (events, mut received) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(config).start(events);
        let task = tokio::spawn(task);

        let mut saw_primary = false;
        let mut saw_backup = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), received.recv()).await {
                Ok(Some(ControlEvent::Endpoint(ep))) => {
                    if ep == primary_ep {
                        saw_primary = true;
                    } else if ep == backup_ep {
                        saw_backup = true;
                        break;
                    }
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => continue,
            }
        }
        assert!(saw_primary, "initial registration must land on primary");
        assert!(
            saw_backup,
            "running client must learn backup from register control_endpoints and fail over without restart"
        );
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn backup_reconnect_does_not_reset_sticky_ttl_and_returns_to_primary_on_expiry() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Backup closes every session right after register so the client
        // reconnects repeatedly while sticky. Primary stays offline initially,
        // then comes back online before the sticky TTL expires; if reconnects
        // reset the sticky timestamp, the client would never retry primary.
        let backup_behaviour = Arc::new(Behaviour {
            close_after_register: true,
            ..Behaviour::default()
        });
        let backup = spawn_server(Arc::clone(&backup_behaviour)).await;
        let backup_ep =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", backup.port())).expect("backup");

        let primary_up = Arc::new(AtomicBool::new(false));
        let primary_behaviour = Arc::new(Behaviour::default());
        let primary_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let primary = primary_listener.local_addr().expect("addr");
        let primary_ep =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", primary.port())).expect("primary");
        {
            let primary_up = Arc::clone(&primary_up);
            let primary_behaviour = Arc::clone(&primary_behaviour);
            tokio::spawn(async move {
                let server = Identity::from_seed(&SERVER_SEED).expect("server identity");
                let acceptor = TlsAcceptor::from(Arc::new(
                    tls::server_config_control(&server, Arc::new(AcceptAny)).expect("server tls"),
                ));
                while let Ok((stream, _)) = primary_listener.accept().await {
                    if !primary_up.load(Ordering::Acquire) {
                        drop(stream);
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    let behaviour = Arc::clone(&primary_behaviour);
                    tokio::spawn(async move {
                        let _ = serve_test_connection(acceptor, stream, behaviour).await;
                    });
                }
            });
        }

        let mut config = test_config(primary);
        config.endpoint = primary_ep.clone();
        config.additional_endpoints = vec![backup_ep.clone()];
        // Disable background probing via a long interval so only sticky TTL
        // expiration can return the client to primary on reconnect.
        config.primary_probe_interval = Duration::from_secs(3600);
        config.backup_sticky_duration = Duration::from_millis(600);

        let (events, mut received) = mpsc::channel(32);
        let (handle, task) = ControlClient::new(config).start(events);
        let task = tokio::spawn(task);

        // Wait for initial failover to backup.
        let mut saw_backup = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ControlEvent::Endpoint(ep))) =
                tokio::time::timeout(Duration::from_millis(500), received.recv()).await
            {
                if ep == backup_ep {
                    saw_backup = true;
                    break;
                }
            }
        }
        assert!(saw_backup, "initial registration must fail over to backup");

        // Primary recovers; once the 600ms sticky window expires, a reconnect
        // must try primary first and land on primary even though backup keeps
        // accepting and dropping connections.
        primary_up.store(true, Ordering::Release);
        let mut returned_to_primary = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(ControlEvent::Endpoint(ep))) =
                tokio::time::timeout(Duration::from_millis(500), received.recv()).await
            {
                if ep == primary_ep {
                    returned_to_primary = true;
                    break;
                }
            }
        }
        assert!(
            returned_to_primary,
            "sticky window must expire across backup reconnects and retry primary"
        );
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn the_client_tries_the_next_endpoint_when_the_first_is_unreachable() {
        let behaviour = Arc::new(Behaviour::default());
        let live = spawn_server(Arc::clone(&behaviour)).await;
        // A port that was bound and released: nothing answers there.
        let dead = {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            listener.local_addr().expect("address")
        };
        let mut config = test_config(live);
        config.endpoint =
            ControlEndpoint::parse(&format!("127.0.0.1:{}", dead.port())).expect("endpoint");
        config.additional_endpoints =
            vec![ControlEndpoint::parse(&format!("127.0.0.1:{}", live.port())).expect("endpoint")];
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(config).start(events);
        let task = tokio::spawn(task);
        // The registration result only arrives when the second address answered.
        let mut identity = false;
        for _ in 0..8 {
            if let ControlEvent::Identity(_) = next_event(&mut received).await {
                identity = true;
                break;
            }
        }
        assert!(identity, "the second address must carry the registration");
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn an_address_with_another_server_key_is_skipped() {
        // The first address answers with a different key. The pinned key is the
        // second server's, so the client must reject the first one instead of
        // trusting whichever address answered first.
        let other_seed = [9u8; 32];
        let wrong = Arc::new(Behaviour::default());
        let right = Arc::new(Behaviour::default());
        let wrong_address = spawn_server_seeded(Arc::clone(&wrong), &other_seed).await;
        let right_address = spawn_server(Arc::clone(&right)).await;
        let mut config = test_config(right_address);
        config.endpoint = ControlEndpoint::parse(&format!("127.0.0.1:{}", wrong_address.port()))
            .expect("endpoint");
        config.additional_endpoints =
            vec![
                ControlEndpoint::parse(&format!("127.0.0.1:{}", right_address.port()))
                    .expect("endpoint"),
            ];
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(config).start(events);
        let task = tokio::spawn(task);
        let mut identity = false;
        for _ in 0..8 {
            if let ControlEvent::Identity(_) = next_event(&mut received).await {
                identity = true;
                break;
            }
        }
        assert!(
            identity,
            "the pinned key must be found on the second address"
        );
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        // The wrong server never saw a registration: its key was rejected
        // during the handshake.
        assert!(
            wrong.received.lock().expect("mutex").is_empty(),
            "a server with another key must not receive the registration"
        );
        assert!(
            right
                .received
                .lock()
                .expect("mutex")
                .contains(&Method::Register),
            "the pinned server must receive the registration"
        );
    }

    #[tokio::test]
    async fn a_changed_server_key_is_a_permanent_failure() {
        // The server presents the key of seed 9; the join key pins the key of
        // seed 7, so the node cannot trust the connection.
        let behaviour = Arc::new(Behaviour::default());
        let address = spawn_server_seeded(Arc::clone(&behaviour), &[9u8; 32]).await;
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);
        let mut failed = None;
        for _ in 0..12 {
            match next_event(&mut received).await {
                ControlEvent::State(ControlState::Failed(error)) => {
                    failed = Some(error);
                    break;
                }
                ControlEvent::State(_)
                | ControlEvent::KeyExchange(_)
                | ControlEvent::Endpoint(_)
                | ControlEvent::AccessRequestUpdate(_)
                | ControlEvent::PeerRelays(_)
                | ControlEvent::PeerRelayPunch(_) => {}
                other => panic!("unexpected event: {other:?}"),
            }
        }
        let error = failed.expect("the client must report the changed key");
        assert_eq!(error.code, ErrorCode::ServerKeyChanged);
        assert!(error.hint.contains("join key"), "{}", error.hint);
        // The task stopped: retrying cannot recover an old pinned key.
        match tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task stops")
        {
            Ok(ControlEnd::Failed(reported)) => {
                assert_eq!(reported.code, ErrorCode::ServerKeyChanged)
            }
            other => panic!("unexpected end: {other:?}"),
        }
        let _ = handle;
    }

    #[tokio::test]
    async fn the_client_pins_the_announced_next_key() {
        // The server presents the key of seed 9; the node still pins the key of
        // seed 7 but was told that seed 9 takes over ten seconds ago.
        let behaviour = Arc::new(Behaviour::default());
        let address = spawn_server_seeded(Arc::clone(&behaviour), &[9u8; 32]).await;
        let next = NodeId::from_bytes(
            Identity::from_seed(&[9u8; 32])
                .expect("identity")
                .node_key(),
        );
        let mut config = test_config(address);
        config.server_keys = ServerKeyTrust::new(
            server_key(),
            Some(NextServerKey {
                key: next,
                at: crate::server_key::unix_now() - 10,
            }),
        );
        let trust = Arc::clone(&config.server_keys);
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(config).start(events);
        let task = tokio::spawn(task);
        let mut pinned = None;
        let mut identity = false;
        for _ in 0..8 {
            match next_event(&mut received).await {
                ControlEvent::ServerKeyPinned(key) => pinned = Some(key),
                ControlEvent::Identity(_) => {
                    identity = true;
                    break;
                }
                ControlEvent::State(_)
                | ControlEvent::KeyExchange(_)
                | ControlEvent::Endpoint(_)
                | ControlEvent::AccessRequestUpdate(_)
                | ControlEvent::PeerRelays(_)
                | ControlEvent::PeerRelayPunch(_) => {}
                other => panic!("unexpected event: {other:?}"),
            }
        }
        assert_eq!(pinned, Some(next), "the pinned key must be reported");
        assert!(identity, "the connection must still register");
        // The trust state dropped the old key: the node never accepts it again.
        assert_eq!(trust.pinned(), next);
        assert_eq!(trust.next(), None);
        assert_eq!(trust.accepted(crate::server_key::unix_now()), vec![next]);
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn the_client_reconnects_with_the_documented_backoff() {
        let behaviour = Arc::new(Behaviour {
            close_immediately: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        let mut delay_ms = None;
        for _ in 0..8 {
            if let ControlEvent::State(ControlState::Reconnecting {
                attempt,
                delay_ms: delay,
                code,
            }) = next_event(&mut received).await
            {
                assert_eq!(
                    attempt, 1,
                    "a failed registration starts the backoff at one"
                );
                assert_eq!(code, Some(ErrorCode::ControlUnavailable));
                delay_ms = Some(delay);
                break;
            }
        }
        let delay = delay_ms.expect("a reconnect must be reported");
        assert!(
            delay <= FIRST_RECONNECT_SPREAD_MS,
            "the first reconnect must be spread over the five second window, got {delay} ms"
        );
        handle.shutdown();
        match tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task stops")
        {
            Ok(ControlEnd::Stopped) => {}
            Ok(other) => panic!("unexpected end: {other:?}"),
            Err(error) => panic!("the task failed: {error}"),
        }
    }

    #[tokio::test]
    async fn a_permanent_registration_error_stops_the_client() {
        let behaviour = Arc::new(Behaviour {
            register_error: Some(ErrorCode::JoinSecretInvalid),
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(8);
        let (_handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        let mut failure = None;
        for _ in 0..8 {
            if let ControlEvent::State(ControlState::Failed(error)) =
                next_event(&mut received).await
            {
                failure = Some(error);
                break;
            }
        }
        assert_eq!(
            failure.expect("a permanent failure must be reported").code,
            ErrorCode::JoinSecretInvalid
        );
        match tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task stops")
            .expect("the task is not cancelled")
        {
            ControlEnd::Failed(error) => assert_eq!(error.code, ErrorCode::JoinSecretInvalid),
            other => panic!("unexpected end: {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_logout_stops_the_client_after_the_answer() {
        let behaviour = Arc::new(Behaviour::default());
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        loop {
            if let ControlEvent::State(ControlState::Registered { .. }) =
                next_event(&mut received).await
            {
                break;
            }
        }
        handle.logout().await.expect("logout");
        match tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task stops")
        {
            Ok(ControlEnd::Stopped) => {}
            Ok(other) => panic!("unexpected end: {other:?}"),
            Err(error) => panic!("the task failed: {error}"),
        }
    }

    #[tokio::test]
    async fn a_full_event_channel_does_not_stall_the_client() {
        // Regression: the connection loop used to await event delivery, so an
        // application that stopped reading its channel also stopped answering
        // pings and could not be shut down.
        let behaviour = Arc::new(Behaviour {
            push_netmap: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, _unread) = mpsc::channel(1);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        let mut registered = false;
        for _ in 0..200 {
            if behaviour
                .received
                .lock()
                .expect("record mutex")
                .contains(&Method::Register)
            {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            registered,
            "the client must register before the channel fills"
        );
        // Give the client time to run into the full channel.
        tokio::time::sleep(Duration::from_millis(100)).await;

        handle.shutdown();
        match tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the client must stop even with a full event channel")
        {
            Ok(ControlEnd::Stopped) => {}
            Ok(other) => panic!("unexpected end: {other:?}"),
            Err(error) => panic!("the task failed: {error}"),
        }
    }

    #[tokio::test]
    async fn the_in_flight_request_limit_is_enforced() {
        // The specification caps in-flight requests per connection. A peer that
        // withholds answers must not be able to make the client queue requests
        // or grow its pending map without bound: the excess is refused locally.
        let behaviour = Arc::new(Behaviour {
            withhold_responses: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(8);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);
        loop {
            if let ControlEvent::State(ControlState::Registered { .. }) =
                next_event(&mut received).await
            {
                break;
            }
        }

        const EXTRA: usize = 8;
        let mut requests = tokio::task::JoinSet::new();
        for _ in 0..MAX_INFLIGHT_REQUESTS + EXTRA {
            let handle = handle.clone();
            requests.spawn(async move {
                handle
                    .set_services(
                        vec![Service {
                            proto: latchet_proto::policy::Proto::Tcp,
                            port: 80,
                            available: None,
                        }],
                        Default::default(),
                    )
                    .await
            });
        }

        // Every request above the limit must come back at once with a local
        // rate limit error; the ones within the limit stay in flight.
        let mut refused = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while refused < EXTRA {
            let joined = tokio::time::timeout_at(deadline, requests.join_next())
                .await
                .expect("a request above the limit must be refused without waiting for the server");
            match joined {
                Some(Ok(Err(error))) => {
                    assert_eq!(error.code, ErrorCode::RateLimited);
                    refused += 1;
                }
                Some(Ok(Ok(()))) => panic!("a withheld request must not be answered"),
                Some(Err(error)) => panic!("the request task failed: {error}"),
                None => panic!("too few requests were refused"),
            }
        }
        assert_eq!(
            requests.len(),
            MAX_INFLIGHT_REQUESTS,
            "the requests within the limit stay in flight instead of being queued"
        );

        // Nothing above the limit reached the wire, and the server saw exactly
        // the number of requests the pending map is allowed to hold.
        let count_sent = || {
            behaviour
                .received
                .lock()
                .expect("record mutex")
                .iter()
                .filter(|method| **method == Method::SetServices)
                .count()
        };
        let mut seen = count_sent();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while seen < MAX_INFLIGHT_REQUESTS && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
            seen = count_sent();
        }
        assert_eq!(
            seen, MAX_INFLIGHT_REQUESTS,
            "only the in-flight limit may reach the wire"
        );

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn pause_notifies_server_holds_quiet_and_resumes_immediately() {
        let behaviour = Arc::new(Behaviour::default());
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        loop {
            if let ControlEvent::State(ControlState::Registered { .. }) =
                next_event(&mut received).await
            {
                break;
            }
        }
        handle.set_paused(true);
        loop {
            if matches!(
                next_event(&mut received).await,
                ControlEvent::State(ControlState::Paused)
            ) {
                break;
            }
        }
        assert!(behaviour
            .received
            .lock()
            .expect("record mutex")
            .contains(&Method::Pause));

        let seen_during_pause = behaviour.received.lock().expect("record mutex").len();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            behaviour.received.lock().expect("record mutex").len(),
            seen_during_pause,
            "silent mode must not reconnect or emit pings while paused"
        );

        let resume_started = tokio::time::Instant::now();
        handle.set_paused(false);
        loop {
            if let ControlEvent::State(ControlState::Registered { .. }) =
                next_event(&mut received).await
            {
                break;
            }
        }
        assert!(
            resume_started.elapsed() < Duration::from_secs(1),
            "resume must skip the 5s reconnect spread"
        );

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn a_control_plane_without_the_control_alpn_is_a_permanent_version_error() {
        let behaviour = Arc::new(Behaviour {
            no_alpn: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);
        loop {
            if let ControlEvent::State(ControlState::Failed(error)) =
                next_event(&mut received).await
            {
                assert_eq!(error.code, ErrorCode::VersionUnsupported);
                assert!(
                    error.hint.starts_with("The control plane needs Latchet "),
                    "{}",
                    error.hint
                );
                break;
            }
        }
        assert!(behaviour.received.lock().unwrap().is_empty());
        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn pause_enters_silent_mode_even_when_the_server_answers_with_an_error() {
        let behaviour = Arc::new(Behaviour {
            pause_error: Some(ErrorCode::Internal),
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        loop {
            if let ControlEvent::State(ControlState::Registered { .. }) =
                next_event(&mut received).await
            {
                break;
            }
        }
        handle.set_paused(true);
        loop {
            match next_event(&mut received).await {
                ControlEvent::State(ControlState::Paused) => break,
                ControlEvent::State(ControlState::Failed(error)) => {
                    panic!("a failed pause request must not fail silent mode: {error}")
                }
                _ => {}
            }
        }
        handle.set_paused(false);
        loop {
            if let ControlEvent::State(ControlState::Registered { .. }) =
                next_event(&mut received).await
            {
                break;
            }
        }

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }

    #[tokio::test]
    async fn access_request_update_interrupting_netmap_part_triggers_resync_and_flushes() {
        let behaviour = Arc::new(Behaviour {
            interrupt_netmap_part_with_access_update: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let (events, mut received) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(test_config(address)).start(events);
        let task = tokio::spawn(task);

        let update = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let ControlEvent::AccessRequestUpdate(update) = next_event(&mut received).await {
                    return update;
                }
            }
        })
        .await
        .expect("access_request_update should flush immediately");
        assert_eq!(update.id, "ar_01j9x7k2m4p8q3r6s5t1v0w2yz");
        assert_eq!(
            update.status,
            latchet_proto::control::AccessRequestStatus::Denied
        );

        // Wait briefly for the server task to record the resync request triggered by
        // the interrupted netmap_part sequence.
        let saw_resync = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if behaviour
                    .received
                    .lock()
                    .expect("record mutex")
                    .contains(&Method::NetmapResync)
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            saw_resync,
            "interrupting a netmap_part sequence with access_request_update must trigger netmap_resync"
        );

        handle.shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
}
