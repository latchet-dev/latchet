//! The node side of the relay protocol.
//!
//! One task per relay keeps the authentication state machine, the keepalive
//! timer and the forwarding queue. The path layer feeds it inbound relay
//! messages and outbound datagrams through a bounded queue, so a slow or dead
//! relay can never block QUIC's driver thread.
//!
//! UDP is the primary transport. When a middlebox silently drops UDP the relay
//! never answers a HELLO, and after three unanswered HELLOs (about three
//! seconds) the client opens the TCP/TLS fallback and runs the same state
//! machine over it. While the fallback carries traffic the client probes UDP
//! again on every retry interval and moves back as soon as a HELLO is
//! answered, because UDP is cheaper and it is what the network was measured
//! with.

mod relay_transport;

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::netmap::{RelayId, RelayTicket, RelayTicketPayload};
use latchet_proto::relay::{
    auth_ok_signing_input, auth_signing_input, Auth, AuthErrCode, AuthOk, Challenge, Hello,
    MultihopMessage, NatProbe, Nonce, RelayMessage, RelayWireId, Send as RelaySend,
};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::proxy::ProxySettings;
use crate::server_key::ServerKeyTrust;
use crate::tls::NodeKey;
use crate::transport::udp::PeerSocket;

pub use relay_transport::RelayTransport;
use relay_transport::{send_encoded_frames, send_frame, Link, TcpLink};

/// Pending outbound datagrams before new ones are dropped.
pub const ACTION_QUEUE: usize = 256;
/// Largest payload that fits one SEND message with the relay envelope.
pub const MAX_PAYLOAD: usize = latchet_proto::limits::MAX_RELAY_PAYLOAD;
/// Outbound datagrams held while one relay handshake is in flight.
///
/// QUIC sends the first packets of a dial immediately, which is usually before
/// the relay session is ready. Holding a few of them until the session is up
/// keeps the first connection from waiting for a retransmission; the bound is
/// small because only the handshake packets of a just started connection can
/// arrive inside this window.
const DEFERRED_SENDS: usize = 16;
/// HELLO attempts on UDP before the TCP fallback is used.
const MAX_UDP_ATTEMPTS: u32 = 3;

/// How long before the ticket expiry the node renews its relay session.
const TICKET_REAUTH_WINDOW_SECS: u64 = 10 * 60;

/// The expiry of the ticket currently in the network map, in UNIX seconds.
fn ticket_expires_at(config: &ClientConfig) -> Option<u64> {
    let ticket = config.ticket.borrow().clone()?;
    ticket.decoded_payload().ok().map(|payload| payload.exp)
}

/// What the ticket a session was authenticated with allows.
#[derive(Debug, Clone, Default)]
struct Grant {
    /// UNIX seconds when the ticket expires. The session is renewed on the
    /// same link before this point.
    expires_at: u64,
    /// The other networks this node is shared into.
    shared_into: Vec<NetworkId>,
    /// Whether and how the node may use multihop.
    multihop: (Option<bool>, Option<u8>),
}

impl Grant {
    fn of(payload: &[u8]) -> Self {
        RelayTicketPayload::decode(payload).map_or_else(
            |_| Self::default(),
            |payload| Self {
                expires_at: payload.exp,
                shared_into: payload.xn.unwrap_or_default(),
                multihop: (payload.mh, payload.cp),
            },
        )
    }
}

/// Tells when a session must be authenticated again because the ticket names
/// other networks or multihop rights than the relay was told about: until then
/// the relay drops what the nodes of a new network send here, still passes on
/// what the nodes of one that is gone send, and drops multihop packets.
struct SharedNetworks {
    /// `None` once the path layer is gone.
    tickets: Option<watch::Receiver<Option<RelayTicket>>>,
    known: Vec<NetworkId>,
    multihop: (Option<bool>, Option<u8>),
    /// When to authenticate again, if the ticket says something else.
    due_at: Option<Instant>,
}

impl SharedNetworks {
    fn new(config: &ClientConfig, grant: &Grant) -> Self {
        let mut networks = Self {
            tickets: Some(config.ticket.clone()),
            known: Vec::new(),
            multihop: (None, None),
            due_at: None,
        };
        networks.renewed(grant);
        networks
    }

    fn is_due(&self) -> bool {
        self.due_at.is_some_and(|at| Instant::now() >= at)
    }

    /// The relay accepted a ticket with these networks.
    fn renewed(&mut self, grant: &Grant) {
        self.known.clone_from(&grant.shared_into);
        self.multihop = grant.multihop;
        self.due_at = None;
        self.check();
    }

    fn retry_after(&mut self, delay: Duration) {
        self.due_at = self.due_at.map(|_| Instant::now() + delay);
    }

    fn check(&mut self) {
        let Some(tickets) = &mut self.tickets else {
            return;
        };
        let ticket = tickets.borrow_and_update().clone();
        // Both lists have the one order a valid ticket has.
        let same = ticket
            .and_then(|ticket| ticket.decoded_payload().ok())
            .is_none_or(|payload| {
                (payload.mh, payload.cp) == self.multihop
                    && payload.xn.unwrap_or_default() == self.known
            });
        if same {
            self.due_at = None;
        } else if self.due_at.is_none() {
            self.due_at = Some(Instant::now());
        }
    }

    /// Waits until [`Self::is_due`] may have changed.
    async fn changed(&mut self) {
        let due_at = self.due_at;
        let due = async {
            match due_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let Some(tickets) = &mut self.tickets else {
            return due.await;
        };
        let open = tokio::select! {
            () = due => return,
            changed = tickets.changed() => changed.is_ok(),
        };
        if open {
            self.check();
        } else {
            self.tickets = None;
        }
    }
}

/// Current UNIX time in seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// True when the session must be renewed: its ticket is close to expiry and a
/// later one is already in the network map.
fn reauth_due(config: &ClientConfig, session_expires_at: u64, now_secs: u64) -> bool {
    if session_expires_at == 0 {
        return false;
    }
    if session_expires_at.saturating_sub(now_secs) > TICKET_REAUTH_WINDOW_SECS {
        return false;
    }
    ticket_expires_at(config).is_some_and(|expiry| expiry > session_expires_at)
}
/// Keepalive answers that may be missed before the session is declared dead.
const MAX_MISSED_KEEPALIVES: u32 = 3;

/// How often a session that goes through another network looks whether the
/// relay is left out of its routes by now. The connection is dead then.
const WAY_CHECK: Duration = Duration::from_secs(1);

/// Timings of the UDP to TCP fallback, with the protocol defaults.
///
/// They are configurable only so that a test can exercise a fallback and a
/// switch back without waiting a minute; a node in the field uses the default.
#[derive(Debug, Clone, Copy)]
pub struct FallbackConfig {
    /// How long one HELLO on UDP waits for a CHALLENGE.
    pub udp_handshake_timeout: Duration,
    /// Delay before a new authentication after a refused or ended session.
    pub handshake_backoff: Duration,
    /// TCP connect and TLS handshake timeout for the fallback.
    pub tcp_connect_timeout: Duration,
    /// How often a session on the fallback probes UDP again.
    pub retry_udp_after: Duration,
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            udp_handshake_timeout: Duration::from_secs(1),
            handshake_backoff: Duration::from_secs(2),
            tcp_connect_timeout: Duration::from_secs(10),
            retry_udp_after: Duration::from_secs(60),
        }
    }
}

/// What the relay client is doing, for the path layer and status reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    /// Not authenticated yet.
    #[default]
    Idle,
    /// A HELLO/CHALLENGE/AUTH exchange is in flight.
    Handshaking,
    /// Authenticated; the relay forwards our datagrams.
    Ready {
        /// Our address as the relay sees it, when reported.
        observed: Option<EndpointAddr>,
        /// Measured HELLO to CHALLENGE round trip, when measured.
        rtt: Option<Duration>,
        /// The transport carrying this session.
        transport: RelayTransport,
    },
    /// Authentication failed for a reason that is not retried.
    Failed,
}

/// Work handed to one relay client task.
#[derive(Debug)]
pub enum Action {
    /// Forward an opaque datagram to a peer.
    Send {
        /// The relay SEND message, already encoded.
        ///
        /// Encoding happens where the datagram is produced, so the payload is
        /// copied once instead of twice and the session task only hands the
        /// bytes to the kernel.
        message: Vec<u8>,
    },
    /// One inbound message from the relay.
    Inbound(RelayMessage),
    /// Ask the relay for a delayed NAT probe echo. Only a UDP session carries
    /// it; it is dropped while the session is not ready or on the fallback.
    NatProbe(NatProbe),
}

/// Most relay messages one wake may hand to the kernel in one batch.
const MAX_BATCH_MESSAGES: usize = 32;

/// Byte cap for one batch, so a burst cannot hold an unbounded buffer.
const MAX_BATCH_BYTES: usize = 32 * 1024;

/// The actions taken from the queue in one wake.
#[derive(Default)]
struct Outbound {
    sends: Vec<Vec<u8>>,
    inbounds: Vec<RelayMessage>,
    probes: Vec<NatProbe>,
    bytes: usize,
}

impl Outbound {
    fn is_full(&self) -> bool {
        self.sends.len() >= MAX_BATCH_MESSAGES || self.bytes >= MAX_BATCH_BYTES
    }

    fn push(&mut self, action: Action) {
        match action {
            Action::Send { message } => {
                self.bytes = self.bytes.saturating_add(message.len());
                self.sends.push(message);
            }
            Action::Inbound(message) => self.inbounds.push(message),
            Action::NatProbe(probe) => self.probes.push(probe),
        }
    }
}

/// Takes the actions already queued behind `first`, up to the batch bounds.
///
/// Batching happens on the consumer side: whatever QUIC handed over before the
/// task ran is sent with one batch syscall instead of one syscall per datagram.
/// Nothing is held back waiting for a batch, so a single datagram leaves
/// immediately and no timer adds latency.
fn drain_outbound(actions: &mut mpsc::Receiver<Action>, first: Action) -> Outbound {
    let mut out = Outbound::default();
    out.push(first);
    while !out.is_full() {
        match actions.try_recv() {
            Ok(action) => out.push(action),
            Err(_) => break,
        }
    }
    out
}

/// Outbound datagrams that arrived before the session could carry them.
///
/// The handshake and the session share one action queue, so a datagram that
/// QUIC hands over while the relay is still being authenticated is held here
/// instead of being dropped with the queue item. When the queue is full the
/// oldest datagram is discarded: QUIC rediscovers it exactly as it would a
/// packet lost on the path.
#[derive(Default)]
struct Deferred {
    datagrams: VecDeque<Vec<u8>>,
}

impl Deferred {
    /// Holds one encoded message, discarding the oldest when the bound is
    /// reached.
    fn push(&mut self, message: Vec<u8>) {
        if self.datagrams.len() >= DEFERRED_SENDS {
            self.datagrams.pop_front();
        }
        self.datagrams.push_back(message);
    }

    /// Sends everything held, in arrival order.
    async fn flush(&mut self, session: &mut Session) {
        while let Some(message) = self.datagrams.pop_front() {
            if session.link.send_encoded(&message).await.is_ok() {
                session.replies.sent(&message);
            }
        }
    }
}

/// The keys and ticket one relay client needs for the handshake.
struct Credentials {
    key_pair: Ed25519KeyPair,
    local_id: NodeId,
    relay_id: NodeId,
    server_keys: Arc<ServerKeyTrust>,
    ticket: watch::Receiver<Option<RelayTicket>>,
}

/// Optional hook back to [`super::PathLayer`] for non-QUIC relayed frames and `PEER_GONE`.
#[doc(hidden)]
pub type PathLayerHook = std::sync::Weak<super::PathLayer>;

/// Everything one relay client task needs.
pub struct ClientConfig {
    /// Relay identifier, for logs and status.
    pub id: RelayId,
    /// Relay public key, also the key the auth signature binds to.
    pub relay_key: NodeKey,
    /// UDP addresses to try.
    pub addrs: Vec<SocketAddr>,
    /// TCP/TLS addresses for the fallback, used when UDP does not answer.
    pub tcp_addrs: Vec<SocketAddr>,
    /// This node's key.
    pub local: NodeKey,
    /// Seed used to sign the authentication message.
    pub seed: [u8; 32],
    /// Server keys that may sign relay tickets.
    ///
    /// During a server key rotation a fresh map may carry a ticket signed by the
    /// announced next key while the node still pins the old one.
    pub server_keys: Arc<ServerKeyTrust>,
    /// Shared UDP socket owned by the path layer.
    pub udp: Arc<UdpSocket>,
    /// Current ticket, refreshed when the network map changes.
    pub ticket: watch::Receiver<Option<RelayTicket>>,
    /// The QUIC side of this node, for delivering inbound datagrams.
    pub socket: Arc<PeerSocket>,
    /// Inbound work queue.
    pub actions: mpsc::Receiver<Action>,
    /// Counts inbound datagrams the path layer delivered to QUIC itself.
    ///
    /// The path layer hands an authenticated relayed RECV straight to the QUIC
    /// engine instead of queueing it here, so the session task watches this
    /// counter: traffic that never reaches the queue still proves the relay is
    /// alive.
    pub activity: Arc<std::sync::atomic::AtomicU64>,
    /// Published state for the path layer.
    pub state: watch::Sender<State>,
    /// Shutdown signal.
    pub shutdown: watch::Receiver<bool>,
    /// Fallback timings; the defaults are the protocol values.
    pub fallback: FallbackConfig,
    /// Outbound proxy for the TCP fallback, when the host may only reach the
    /// network through one. UDP cannot traverse an HTTP or SOCKS5 proxy, so a
    /// configured proxy means the fallback is used straight away.
    pub proxy: Option<Arc<ProxySettings>>,
    /// Keepalive interval chosen by the node, in seconds; 0 means the interval
    /// the relay announced. Read before every keepalive, so a change applies
    /// from the next one. Only the UDP session uses it.
    pub keepalive_secs: Arc<std::sync::atomic::AtomicU64>,
    /// Optional weak reference to the owning `PathLayer` for non-QUIC relayed
    /// payloads (`first_byte < 0x40`) and validated `PEER_GONE(dst)` notifications.
    #[doc(hidden)]
    pub path_layer: Option<PathLayerHook>,
}

/// An authenticated relay session, ready to carry datagrams.
struct Session {
    link: Link,
    keepalive: Duration,
    observed: EndpointAddr,
    rtt: Option<Duration>,
    grant: Grant,
    replies: PendingReplies,
}

/// Why an authentication attempt did not produce a session.
enum AuthFailure {
    /// UDP HELLOs went unanswered, so the fallback may be tried.
    Unanswered,
    /// The attempt failed for a reason that is simply retried.
    Retry,
}

/// What a session ended with.
enum Served {
    /// The task should stop.
    Stop,
    /// The session ended; authenticate again after a backoff.
    Ended,
    /// A UDP session replaced the TCP fallback and is ready to serve.
    Switched(Box<Session>),
}

fn request_nonce() -> Option<Nonce> {
    let mut nonce = Nonce::default();
    SystemRandom::new().fill(&mut nonce).ok()?;
    Some(nonce)
}

/// What building the AUTH message needs beyond the challenge.
enum AuthBuild {
    Ready(Box<RelayMessage>, Grant),
    NoTicket,
    BadTicket,
}

/// One UDP probe while a TCP session is carrying traffic.
struct Probe {
    addr: SocketAddr,
    deadline: Instant,
    sent_at: Instant,
    request: ProbeRequest,
}

enum ProbeRequest {
    Hello(Nonce),
    /// With the HELLO to CHALLENGE round trip.
    Auth(Nonce, Grant, Duration),
}

/// Transport restriction for relay measurement probes.
#[cfg(feature = "transport-probe")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProbeRelayTransport {
    /// Normal behavior: UDP primary with TCP/TLS fallback when UDP fails.
    #[default]
    Auto,
    /// Only authenticate and run over UDP; never fall back to TCP.
    UdpOnly,
    /// Skip UDP and remain on the TCP/TLS fallback without probing UDP.
    TcpOnly,
}

/// Runs one relay client until shutdown or a permanent failure.
pub async fn run(config: ClientConfig) {
    #[cfg(feature = "transport-probe")]
    {
        run_with_probe(config, ProbeRelayTransport::Auto).await;
    }
    #[cfg(not(feature = "transport-probe"))]
    {
        run_inner(config).await;
    }
}

/// Runs one relay client with an explicit transport mode for measurement probes.
#[cfg(feature = "transport-probe")]
pub async fn run_with_probe(config: ClientConfig, probe_transport: ProbeRelayTransport) {
    run_inner(config, probe_transport).await;
}

async fn run_inner(
    mut config: ClientConfig,
    #[cfg(feature = "transport-probe")] probe_transport: ProbeRelayTransport,
) {
    let Some(credentials) = credentials(&config) else {
        warn!(relay = %config.id, "relay client has no usable key material");
        let _ = config.state.send(State::Failed);
        return;
    };

    let mut pending: Option<Session> = None;
    // Datagrams handed over while a handshake is running wait here for the
    // session the handshake produces.
    let mut deferred = Deferred::default();
    loop {
        if stopping(&config) {
            return;
        }
        let mut session = match pending.take() {
            Some(session) => session,
            None => {
                let _ = config.state.send(State::Handshaking);
                // UDP cannot be carried by an HTTP CONNECT or SOCKS5 proxy, so
                // a node that may only leave through one goes straight to the
                // fallback instead of waiting for UDP handshakes nobody sees.
                #[cfg(feature = "transport-probe")]
                let tcp_only =
                    config.proxy.is_some() || probe_transport == ProbeRelayTransport::TcpOnly;
                #[cfg(not(feature = "transport-probe"))]
                let tcp_only = config.proxy.is_some();
                if tcp_only {
                    match tcp_authenticate(&mut config, &credentials).await {
                        Ok(session) => session,
                        Err(_) => {
                            let _ = config.state.send(State::Idle);
                            if !backoff(&mut config).await {
                                return;
                            }
                            continue;
                        }
                    }
                } else {
                    match udp_authenticate(&mut config, &credentials, &mut deferred, None).await {
                        Ok(session) => session,
                        Err(AuthFailure::Unanswered) => {
                            // The UDP wait can end because the path layer retired
                            // this client. A new TCP AUTH would replace its successor.
                            if stopping(&config) {
                                return;
                            }
                            #[cfg(feature = "transport-probe")]
                            if probe_transport == ProbeRelayTransport::UdpOnly {
                                debug!(
                                    relay = %config.id,
                                    "UDP-only probe skips TCP fallback after unanswered HELLO"
                                );
                                let _ = config.state.send(State::Idle);
                                if !backoff(&mut config).await {
                                    return;
                                }
                                continue;
                            }
                            if config.tcp_addrs.is_empty() {
                                debug!(
                                    relay = %config.id,
                                    "the relay does not answer on UDP and has no TCP address"
                                );
                                let _ = config.state.send(State::Idle);
                                if !backoff(&mut config).await {
                                    return;
                                }
                                continue;
                            }
                            debug!(
                                relay = %config.id,
                                "the relay does not answer on UDP; trying the TCP fallback"
                            );
                            match tcp_authenticate(&mut config, &credentials).await {
                                Ok(session) => session,
                                Err(_) => {
                                    let _ = config.state.send(State::Idle);
                                    if !backoff(&mut config).await {
                                        return;
                                    }
                                    continue;
                                }
                            }
                        }
                        Err(AuthFailure::Retry) => {
                            let _ = config.state.send(State::Idle);
                            if !backoff(&mut config).await {
                                return;
                            }
                            continue;
                        }
                    }
                }
            }
        };

        let transport = session.link.transport();
        let _ = config.state.send(State::Ready {
            observed: Some(session.observed),
            rtt: session.rtt,
            transport,
        });
        debug!(
            relay = %config.id,
            ?transport,
            keepalive_secs = session.keepalive.as_secs(),
            "relay session established"
        );
        // The first QUIC packets of a dial arrive before this point; send them
        // on the session that just became ready instead of waiting for QUIC's
        // probe timeout.
        deferred.flush(&mut session).await;
        let served = match transport {
            RelayTransport::Udp => serve_udp(&mut config, session).await,
            RelayTransport::Tcp => {
                #[cfg(feature = "transport-probe")]
                let skip_udp_retry = probe_transport == ProbeRelayTransport::TcpOnly;
                #[cfg(not(feature = "transport-probe"))]
                let skip_udp_retry = false;
                serve_tcp(&mut config, session, skip_udp_retry).await
            }
        };
        let _ = config.state.send(State::Idle);
        match served {
            Served::Stop => return,
            Served::Switched(session) => pending = Some(*session),
            Served::Ended => {
                if !backoff(&mut config).await {
                    return;
                }
            }
        }
    }
}

/// Builds the signing material once, so the session loops never touch the
/// configuration mutably while they also read from it.
fn credentials(config: &ClientConfig) -> Option<Credentials> {
    let key_pair = Ed25519KeyPair::from_seed_unchecked(&config.seed).ok()?;
    let local_id = NodeId::from_slice(&config.local).ok()?;
    let relay_id = NodeId::from_slice(&config.relay_key).ok()?;
    Some(Credentials {
        key_pair,
        local_id,
        relay_id,
        server_keys: Arc::clone(&config.server_keys),
        ticket: config.ticket.clone(),
    })
}

/// The path layer closes the queue when it replaces a relay client.
fn stopping(config: &ClientConfig) -> bool {
    *config.shutdown.borrow() || config.actions.is_closed()
}

/// Sleeps for the handshake backoff unless shutdown or queue closure fires. False means stop.
async fn backoff(config: &mut ClientConfig) -> bool {
    if stopping(config) {
        return false;
    }
    let mut shutdown = config.shutdown.clone();
    let actions = &mut config.actions;
    tokio::select! {
        _ = tokio::time::sleep(config.fallback.handshake_backoff) => !*shutdown.borrow(),
        _ = shutdown.changed() => !*shutdown.borrow(),
        _ = async {
            while actions.recv().await.is_some() {}
        } => false,
    }
}

/// False for an address behind this host's own TUN device: a network would
/// send the device to a host of another one there.
fn outside_own_tunnel(addr: SocketAddr) -> bool {
    #[cfg(feature = "daemon")]
    return !crate::routes::transport_enters_own_tunnel(addr);
    #[cfg(not(feature = "daemon"))]
    {
        let _ = addr;
        true
    }
}

/// Authenticates over UDP, starting at `first` when it is one of the addresses.
async fn udp_authenticate(
    config: &mut ClientConfig,
    credentials: &Credentials,
    deferred: &mut Deferred,
    first: Option<SocketAddr>,
) -> Result<Session, AuthFailure> {
    if config.addrs.is_empty() {
        return Err(AuthFailure::Unanswered);
    }
    let first = config.addrs.iter().position(|addr| Some(*addr) == first);
    for attempt in 0..MAX_UDP_ATTEMPTS {
        if stopping(config) {
            return Err(AuthFailure::Retry);
        }
        let addr = config.addrs[(first.unwrap_or(0) + attempt as usize) % config.addrs.len()];
        if !outside_own_tunnel(addr) {
            continue;
        }
        let mut link = Link::udp(config.udp.clone(), addr);
        let outcome = {
            let mut channel = HandshakeChannel::Udp {
                link: &mut link,
                actions: &mut config.actions,
                deferred,
            };
            run_handshake_exchange(
                &mut channel,
                credentials,
                &config.shutdown,
                config.fallback.udp_handshake_timeout,
                config.fallback.udp_handshake_timeout * 2,
            )
            .await
        };
        match outcome {
            HandshakeOutcome::Authenticated {
                auth_ok,
                grant,
                rtt,
            } => {
                if outside_own_tunnel(addr) {
                    crate::egress::prove_server(credentials.local_id, addr);
                }
                return Ok(build_session(auth_ok, grant, link, rtt));
            }
            HandshakeOutcome::ChallengeTimedOut => {
                debug!(relay = %config.id, %addr, "UDP HELLO went unanswered");
                continue;
            }
            HandshakeOutcome::NoAnswer => continue,
            HandshakeOutcome::NoNonce => return Err(AuthFailure::Retry),
            HandshakeOutcome::NoTicket => {
                debug!(relay = %config.id, "no relay ticket yet");
                return Err(AuthFailure::Retry);
            }
            HandshakeOutcome::BadTicket => {
                debug!(relay = %config.id, "the relay ticket is not usable");
                return Err(AuthFailure::Retry);
            }
            HandshakeOutcome::Refused(code) => {
                debug!(relay = %config.id, code = %code.name(), "the relay refused authentication");
                return Err(AuthFailure::Retry);
            }
        }
    }
    Err(AuthFailure::Unanswered)
}

/// Authenticates over the TCP/TLS fallback.
async fn tcp_authenticate(
    config: &mut ClientConfig,
    credentials: &Credentials,
) -> Result<Session, AuthFailure> {
    let uses_proxy = config.proxy.as_ref().is_some_and(|proxy| {
        config.tcp_addrs.iter().any(|addr| {
            crate::proxy::TargetAddr::from_socket_addr(*addr)
                .is_ok_and(|target| proxy.uses_proxy_for(&target))
        })
    });
    if uses_proxy {
        for addr in config.tcp_addrs.clone() {
            if stopping(config) {
                return Err(AuthFailure::Retry);
            }
            let link = match TcpLink::connect(
                config.relay_key,
                addr,
                config.fallback.tcp_connect_timeout,
                config.shutdown.clone(),
                config.proxy.as_deref(),
            )
            .await
            {
                Ok(link) => link,
                Err(error) => {
                    debug!(relay = %config.id, %addr, %error, "the relay TCP fallback could not connect");
                    continue;
                }
            };
            match authenticate_tcp_link(config, credentials, link, addr).await {
                Ok(Some(session)) => return Ok(session),
                Ok(None) => continue,
                Err(failure) => return Err(failure),
            }
        }
        return Err(AuthFailure::Retry);
    }

    let mut remaining = config.tcp_addrs.clone();
    // A route of another network can cover the relay until it proved its key.
    let node = credentials.local_id;
    remaining.retain(|addr| crate::egress::shows_server(node, *addr));
    while !remaining.is_empty() {
        if stopping(config) {
            return Err(AuthFailure::Retry);
        }
        let (link, peer) = match TcpLink::connect_any(
            config.relay_key,
            &remaining,
            config.fallback.tcp_connect_timeout,
            config.shutdown.clone(),
        )
        .await
        {
            Ok(connected) => connected,
            Err((Some(peer), error)) => {
                debug!(relay = %config.id, addr = %peer, %error, "the relay TCP fallback failed TLS handshake");
                crate::egress::unanswered(node, &[peer]);
                let before = remaining.len();
                remaining.retain(|candidate| *candidate != peer);
                if remaining.len() == before {
                    break;
                }
                continue;
            }
            Err((None, error)) => {
                debug!(relay = %config.id, %error, "the relay TCP fallback could not connect");
                crate::egress::unanswered(node, &remaining);
                break;
            }
        };
        let before = remaining.len();
        remaining.retain(|candidate| *candidate != peer);
        if remaining.len() == before {
            remaining.clear();
        }
        match authenticate_tcp_link(config, credentials, link, peer).await {
            Ok(Some(session)) => {
                if crate::egress::shows_server(node, peer) {
                    crate::egress::prove_server(node, peer);
                }
                return Ok(session);
            }
            Ok(None) => continue,
            Err(failure) => return Err(failure),
        }
    }
    Err(AuthFailure::Retry)
}

/// Runs the Hello/Challenge/Auth exchange on an already connected relay TCP
/// link. Returns `Ok(None)` when this link did not answer and the caller may
/// try another address.
async fn authenticate_tcp_link(
    config: &ClientConfig,
    credentials: &Credentials,
    mut link: TcpLink,
    addr: SocketAddr,
) -> Result<Option<Session>, AuthFailure> {
    let outcome = {
        let (writer, inbound) = link.parts_mut();
        let mut channel = HandshakeChannel::Tcp { writer, inbound };
        run_handshake_exchange(
            &mut channel,
            credentials,
            &config.shutdown,
            config.fallback.udp_handshake_timeout,
            config.fallback.udp_handshake_timeout * 2,
        )
        .await
    };
    match outcome {
        HandshakeOutcome::Authenticated {
            auth_ok,
            grant,
            rtt,
        } => {
            debug!(relay = %config.id, %addr, "relay TCP fallback session established");
            Ok(Some(build_session(auth_ok, grant, Link::Tcp(link), rtt)))
        }
        HandshakeOutcome::ChallengeTimedOut => {
            debug!(relay = %config.id, %addr, "the relay TCP fallback did not answer");
            Ok(None)
        }
        HandshakeOutcome::NoAnswer => Ok(None),
        HandshakeOutcome::NoNonce => Err(AuthFailure::Retry),
        HandshakeOutcome::NoTicket => {
            debug!(relay = %config.id, "no relay ticket yet");
            Err(AuthFailure::Retry)
        }
        HandshakeOutcome::BadTicket => {
            debug!(relay = %config.id, "the relay ticket is not usable");
            Err(AuthFailure::Retry)
        }
        HandshakeOutcome::Refused(code) => {
            debug!(
                relay = %config.id,
                code = %code.name(),
                "the relay refused authentication over TCP"
            );
            Err(AuthFailure::Retry)
        }
    }
}

/// Builds an authenticated session from a verified AUTH_OK reply.
fn build_session(auth_ok: AuthOk, grant: Grant, link: Link, rtt: Duration) -> Session {
    Session {
        grant,
        link,
        keepalive: keepalive_of(&auth_ok),
        observed: auth_ok.observed_addr,
        rtt: Some(rtt),
        replies: PendingReplies::default(),
    }
}

/// The keepalive interval the relay asked for, clamped to a sane minimum.
fn keepalive_of(auth_ok: &AuthOk) -> Duration {
    Duration::from_secs(u64::from(auth_ok.keepalive_secs.max(1)))
}

/// Builds the AUTH message for one challenge.
fn build_auth(credentials: &Credentials, challenge: &Challenge, nonce: Nonce) -> AuthBuild {
    let ticket = credentials.ticket.borrow().clone();
    let Some(ticket) = ticket else {
        return AuthBuild::NoTicket;
    };
    let payload = match ticket.payload_bytes() {
        Ok(payload) => payload,
        Err(_) => return AuthBuild::BadTicket,
    };
    let signature = match ticket.signature() {
        Ok(signature) => signature,
        Err(_) => return AuthBuild::BadTicket,
    };
    // The ticket is signed by the server; a node must not use one it cannot
    // verify, because that would mean trusting an unauthenticated source. The
    // accepted keys include the announced next one while a rotation is in
    // flight, so a map that arrives during the switch is still usable.
    if !credentials
        .server_keys
        .verifies_ticket(&payload, &signature, crate::server_key::unix_now())
    {
        return AuthBuild::BadTicket;
    }
    let context = auth_signing_input(&challenge.cookie, credentials.relay_id, nonce);
    let node_sig: [u8; 64] = match credentials.key_pair.sign(&context).as_ref().try_into() {
        Ok(signature) => signature,
        Err(_) => return AuthBuild::BadTicket,
    };
    let grant = Grant::of(&payload);
    let message = RelayMessage::Auth(Auth {
        nonce,
        node: credentials.local_id,
        cookie: challenge.cookie,
        ticket_payload: payload,
        ticket_sig: signature,
        node_sig,
    });
    AuthBuild::Ready(Box::new(message), grant)
}

fn challenge_reply(message: RelayMessage, nonce: Nonce) -> Option<Challenge> {
    match message {
        RelayMessage::Challenge(challenge) if challenge.nonce == nonce => Some(challenge),
        _ => None,
    }
}

fn auth_reply(
    message: RelayMessage,
    credentials: &Credentials,
    nonce: Nonce,
) -> Option<Result<AuthOk, AuthErrCode>> {
    match message {
        RelayMessage::AuthOk(ok) if ok.nonce == nonce => {
            let input = auth_ok_signing_input(
                nonce,
                credentials.local_id,
                credentials.relay_id,
                ok.observed_addr,
                ok.keepalive_secs,
            );
            UnparsedPublicKey::new(&ED25519, credentials.relay_id.as_bytes())
                .verify(&input, &ok.signature)
                .ok()?;
            Some(Ok(ok))
        }
        RelayMessage::AuthErr(error) if error.nonce == nonce => Some(Err(error.code)),
        _ => None,
    }
}

type TcpWriter = tokio::io::WriteHalf<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

/// The send/receive surface shared by UDP, TCP fallback, and inline TCP handshakes.
enum HandshakeChannel<'a> {
    Udp {
        link: &'a mut Link,
        actions: &'a mut mpsc::Receiver<Action>,
        deferred: &'a mut Deferred,
    },
    Tcp {
        writer: &'a mut TcpWriter,
        inbound: &'a mut mpsc::Receiver<RelayMessage>,
    },
}

impl HandshakeChannel<'_> {
    async fn send(&mut self, message: &RelayMessage) -> io::Result<()> {
        match self {
            Self::Udp { link, .. } => link.send(message).await,
            Self::Tcp { writer, .. } => send_frame(writer, message).await,
        }
    }

    async fn next_message(&mut self) -> Option<RelayMessage> {
        match self {
            Self::Udp {
                actions, deferred, ..
            } => loop {
                match actions.recv().await? {
                    Action::Inbound(message) => return Some(message),
                    Action::Send { message } => deferred.push(message),
                    Action::NatProbe(_) => {}
                }
            },
            Self::Tcp { inbound, .. } => inbound.recv().await,
        }
    }
}

/// Result of one HELLO / CHALLENGE / AUTH exchange.
enum HandshakeOutcome {
    Authenticated {
        auth_ok: AuthOk,
        grant: Grant,
        rtt: Duration,
    },
    ChallengeTimedOut,
    NoAnswer,
    NoNonce,
    NoTicket,
    BadTicket,
    Refused(AuthErrCode),
}

/// Waits for a matching reply on `channel` until `deadline` or `shutdown`.
async fn wait_for_reply<T, F>(
    channel: &mut HandshakeChannel<'_>,
    deadline: Instant,
    mut shutdown: watch::Receiver<bool>,
    mut match_reply: F,
) -> Option<T>
where
    F: FnMut(RelayMessage) -> Option<T>,
{
    loop {
        let message = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return None,
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return None;
                }
                continue;
            }
            message = channel.next_message() => message?,
        };
        if let Some(reply) = match_reply(message) {
            return Some(reply);
        }
    }
}

/// Runs one HELLO, CHALLENGE, and AUTH exchange on `channel`.
async fn run_handshake_exchange(
    channel: &mut HandshakeChannel<'_>,
    credentials: &Credentials,
    shutdown: &watch::Receiver<bool>,
    challenge_timeout: Duration,
    auth_timeout: Duration,
) -> HandshakeOutcome {
    let Some(hello_nonce) = request_nonce() else {
        return HandshakeOutcome::NoNonce;
    };
    let hello = RelayMessage::Hello(Hello {
        nonce: hello_nonce,
        node: credentials.local_id,
    });
    if channel.send(&hello).await.is_err() {
        return HandshakeOutcome::NoAnswer;
    }
    let sent_at = Instant::now();
    let Some(challenge) = wait_for_reply(
        channel,
        sent_at + challenge_timeout,
        shutdown.clone(),
        |message| challenge_reply(message, hello_nonce),
    )
    .await
    else {
        return HandshakeOutcome::ChallengeTimedOut;
    };
    let Some(auth_nonce) = request_nonce() else {
        return HandshakeOutcome::NoNonce;
    };
    let (auth, grant) = match build_auth(credentials, &challenge, auth_nonce) {
        AuthBuild::Ready(message, grant) => (*message, grant),
        AuthBuild::NoTicket => return HandshakeOutcome::NoTicket,
        AuthBuild::BadTicket => return HandshakeOutcome::BadTicket,
    };
    if channel.send(&auth).await.is_err() {
        return HandshakeOutcome::NoAnswer;
    }
    let rtt = sent_at.elapsed();
    match wait_for_reply(
        channel,
        Instant::now() + auth_timeout,
        shutdown.clone(),
        |message| auth_reply(message, credentials, auth_nonce),
    )
    .await
    {
        Some(Ok(auth_ok)) => HandshakeOutcome::Authenticated {
            auth_ok,
            grant,
            rtt,
        },
        Some(Err(code)) => HandshakeOutcome::Refused(code),
        None => HandshakeOutcome::NoAnswer,
    }
}

/// Serves an authenticated session over UDP.
async fn serve_udp(config: &mut ClientConfig, mut session: Session) -> Served {
    let chosen = Arc::clone(&config.keepalive_secs);
    let mut last_sent = Instant::now();
    let mut next = last_sent + keepalive_interval(&chosen, session.keepalive);
    let mut shutdown = config.shutdown.clone();
    let socket = config.socket.clone();
    let relay = config.id.clone();
    let mut missed: u32 = 0;
    let activity = Arc::clone(&config.activity);
    let mut delivered = activity.load(Ordering::Relaxed);
    let mut shared_networks = SharedNetworks::new(config, &session.grant);
    let mut renew_after = Instant::now();
    loop {
        // Renew the session on the same link before its ticket runs out. Renewal
        // only happens when a later ticket has already arrived with a map, so a
        // removed node cannot extend its own relay access.
        if shared_networks.is_due()
            || (Instant::now() >= renew_after
                && reauth_due(config, session.grant.expires_at, unix_now()))
        {
            if let Some(credentials) = credentials(config) {
                let mut deferred = Deferred::default();
                let first = session.link.udp_addr();
                match udp_authenticate(config, &credentials, &mut deferred, first).await {
                    Ok(mut refreshed) => {
                        debug!(relay = %relay, "renewed the relay session with a newer ticket");
                        shared_networks.renewed(&refreshed.grant);
                        deferred.flush(&mut refreshed).await;
                        last_sent = Instant::now();
                        next = last_sent + keepalive_interval(&chosen, refreshed.keepalive);
                        let _ = config.state.send(State::Ready {
                            observed: Some(refreshed.observed),
                            rtt: refreshed.rtt,
                            transport: RelayTransport::Udp,
                        });
                        session = refreshed;
                        missed = 0;
                    }
                    Err(_) => {
                        debug!(relay = %relay, "the relay session could not be renewed");
                        shared_networks.retry_after(config.fallback.handshake_backoff);
                        renew_after = Instant::now() + config.fallback.handshake_backoff;
                        // The old session still carries them.
                        deferred.flush(&mut session).await;
                    }
                }
            }
        }
        let actions = &mut config.actions;
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return Served::Stop;
                }
            }
            () = shared_networks.changed() => {}
            _ = tokio::time::sleep_until(next) => {
                // Datagrams the path layer delivered for this session are as
                // good a liveness proof as a keepalive answer.
                let current = activity.load(Ordering::Relaxed);
                if current != delivered {
                    delivered = current;
                    missed = 0;
                }
                let interval = keepalive_interval(&chosen, session.keepalive);
                let now = Instant::now();
                // With an interval longer than the relay's, the keepalive is
                // checked at the relay's pace; an answered one waits out the
                // rest of the interval, so a dead relay is still noticed a few
                // relay intervals after the keepalive that found it.
                if session.replies.keepalive.is_none() && now < last_sent + interval {
                    next = last_sent + interval;
                    continue;
                }
                missed = missed.saturating_add(1);
                if missed >= MAX_MISSED_KEEPALIVES {
                    debug!(relay = %relay, "the relay stopped answering keepalives over UDP");
                    return Served::Ended;
                }
                let Some(nonce) = request_nonce() else { return Served::Ended; };
                if session.link.send(&RelayMessage::Keepalive(nonce)).await.is_err() {
                    return Served::Ended;
                }
                session.replies.keepalive = Some(nonce);
                last_sent = now;
                next = now + interval.min(session.keepalive);
            }
            action = actions.recv() => match action {
                None => return Served::Stop,
                Some(action) => {
                    let out = drain_outbound(actions, action);
                    for message in out.inbounds {
                        if handle_inbound(
                            &socket,
                            &mut session.replies,
                            message,
                            &config.id,
                            config.relay_key,
                            config.path_layer.as_ref(),
                        ) {
                            missed = 0;
                        }
                    }
                    for probe in out.probes {
                        let _ = session.link.send(&RelayMessage::NatProbe(probe)).await;
                    }
                    if !out.sends.is_empty() {
                        // A send failure is a lost datagram, exactly as before:
                        // QUIC recovers it like any packet lost on the path.
                        if session.link.send_batch_encoded(&out.sends).await.is_ok() {
                            for message in &out.sends {
                                session.replies.sent(message);
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Re-runs HELLO, CHALLENGE and AUTH on the TCP link already in use.
async fn tcp_reauth_inline(
    config: &ClientConfig,
    writer: &mut TcpWriter,
    inbound: &mut mpsc::Receiver<RelayMessage>,
) -> Option<(AuthOk, Grant)> {
    let credentials = credentials(config)?;
    let attempt = config.fallback.udp_handshake_timeout * 3;
    let mut channel = HandshakeChannel::Tcp { writer, inbound };
    match run_handshake_exchange(
        &mut channel,
        &credentials,
        &config.shutdown,
        attempt,
        attempt,
    )
    .await
    {
        HandshakeOutcome::Authenticated { auth_ok, grant, .. } => Some((auth_ok, grant)),
        _ => None,
    }
}

/// Writes a drained batch of TCP relay messages in one coalesced write and
/// records each message as sent only after the write succeeds.
async fn flush_tcp_sends<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sends: &[Vec<u8>],
    replies: &mut PendingReplies,
) -> io::Result<()> {
    if sends.is_empty() {
        return Ok(());
    }
    send_encoded_frames(writer, sends).await?;
    for message in sends {
        replies.sent(message);
    }
    Ok(())
}

/// Serves an authenticated session over the TCP/TLS fallback.
///
/// While it runs, the session also probes UDP on every retry interval: a HELLO
/// that is answered leads to a full UDP authentication, and a successful one
/// replaces this session because the relay keeps one transport per node. The
/// probe leaves the TCP session running meanwhile, so the switch costs one
/// handshake and does not disturb traffic on the old transport before it
/// happens.
async fn serve_tcp(config: &mut ClientConfig, session: Session, skip_udp_retry: bool) -> Served {
    let Session {
        link,
        keepalive,
        observed: _,
        rtt,
        mut grant,
        mut replies,
    } = session;
    let Link::Tcp(tcp) = link else {
        return Served::Ended;
    };
    let parts = tcp.into_parts();
    let mut writer = parts.writer;
    let mut inbound = parts.inbound;
    let carried = parts.carried;
    let mut way = tokio::time::interval(WAY_CHECK);
    way.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // Everything the loop needs is copied out first, so no branch of the select
    // borrows the configuration while another branch reads from it.
    let Some(credentials) = credentials(config) else {
        return Served::Ended;
    };
    let udp = config.udp.clone();
    let socket = config.socket.clone();
    let fallback = config.fallback;
    let relay = config.id.clone();
    let addrs = config.addrs.clone();
    let mut shutdown = config.shutdown.clone();

    let mut timer = keepalive_timer(keepalive);
    let retry = fallback.retry_udp_after;
    // Behind a proxy (or a TCP-only probe) the fallback is the only transport,
    // so probing UDP again would disturb the measurement.
    let proxy_egress = config.proxy.is_some() || skip_udp_retry;
    let mut udp_retry = tokio::time::interval_at(Instant::now() + retry, retry);
    udp_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut missed: u32 = 0;
    let mut probe: Option<Probe> = None;
    let mut next_udp = 0usize;
    let mut shared_networks = SharedNetworks::new(config, &grant);
    // A black-holed connection leaves a write pending for many minutes, and
    // the loop sees no keepalive meanwhile.
    let write_limit = keepalive * MAX_MISSED_KEEPALIVES;

    let served = 'serve: loop {
        // Renew the session on the same link before its ticket runs out, with
        // the later ticket that arrived with a map. A node the server has
        // removed stops receiving maps, so it cannot renew beyond its ticket.
        if shared_networks.is_due() || reauth_due(config, grant.expires_at, unix_now()) {
            let reauth = tokio::time::timeout(
                write_limit + fallback.udp_handshake_timeout * 6,
                tcp_reauth_inline(config, &mut writer, &mut inbound),
            );
            match reauth.await.ok().flatten() {
                Some((ok, renewed)) => {
                    debug!(relay = %relay, "renewed the relay session with a newer ticket");
                    shared_networks.renewed(&renewed);
                    grant = renewed;
                    timer = keepalive_timer(keepalive_of(&ok));
                    replies = PendingReplies::default();
                    let _ = config.state.send(State::Ready {
                        observed: Some(ok.observed_addr),
                        rtt,
                        transport: RelayTransport::Tcp,
                    });
                    missed = 0;
                }
                None => break Served::Ended,
            }
        }
        let actions = &mut config.actions;
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break Served::Stop;
                }
            }
            () = shared_networks.changed() => {}
            _ = way.tick(), if carried.is_some() => {
                if carried.is_some_and(|relay| !crate::egress::is_carried(relay)) {
                    debug!(relay = %relay, "the relay can be reached without another network now");
                    break Served::Ended;
                }
            }
            _ = timer.tick() => {
                missed = missed.saturating_add(1);
                if missed >= MAX_MISSED_KEEPALIVES {
                    debug!(relay = %relay, "the relay stopped answering keepalives over TCP");
                    break Served::Ended;
                }
                let Some(nonce) = request_nonce() else { break Served::Ended; };
                let keepalive = RelayMessage::Keepalive(nonce);
                let sent = tokio::time::timeout(write_limit, send_frame(&mut writer, &keepalive));
                if !matches!(sent.await, Ok(Ok(()))) {
                    break Served::Ended;
                }
                replies.keepalive = Some(nonce);
            }
            _ = udp_retry.tick() => {
                if !proxy_egress && probe.is_none() && !addrs.is_empty() {
                    let addr = addrs[next_udp % addrs.len()];
                    next_udp = next_udp.wrapping_add(1);
                    if !outside_own_tunnel(addr) {
                        continue;
                    }
                    let Some(nonce) = request_nonce() else { break Served::Ended; };
                    let hello = RelayMessage::Hello(Hello { nonce, node: credentials.local_id });
                    if let Ok(bytes) = hello.encode() {
                        if udp.send_to(&bytes, addr).await.is_ok() {
                            let sent_at = Instant::now();
                            probe = Some(Probe {
                                addr,
                                deadline: sent_at + fallback.udp_handshake_timeout,
                                sent_at,
                                request: ProbeRequest::Hello(nonce),
                            });
                        }
                    }
                }
            }
            action = actions.recv() => match action {
                None => break 'serve Served::Stop,
                Some(action) => {
                    let out = drain_outbound(actions, action);
                    let flush = flush_tcp_sends(&mut writer, &out.sends, &mut replies);
                    if !matches!(tokio::time::timeout(write_limit, flush).await, Ok(Ok(()))) {
                        break 'serve Served::Ended;
                    }
                    let mut inbounds = out.inbounds.into_iter();
                    while let Some(message) = inbounds.next() {
                        match probe.take() {
                            Some(current) if Instant::now() < current.deadline => match &current.request {
                                &ProbeRequest::Hello(nonce) => {
                                    if let Some(challenge) = challenge_reply(message, nonce) {
                                        let Some(auth_nonce) = request_nonce() else { break 'serve Served::Ended; };
                                        if let AuthBuild::Ready(auth, grant) = build_auth(&credentials, &challenge, auth_nonce) {
                                            if let Ok(bytes) = auth.encode() {
                                                if udp.send_to(&bytes, current.addr).await.is_ok() {
                                                    probe = Some(Probe {
                                                        deadline: Instant::now() + fallback.udp_handshake_timeout * 2,
                                                        request: ProbeRequest::Auth(
                                                            auth_nonce,
                                                            grant,
                                                            current.sent_at.elapsed(),
                                                        ),
                                                        addr: current.addr,
                                                        sent_at: current.sent_at,
                                                    });
                                                }
                                            }
                                        }
                                    } else {
                                        probe = Some(current);
                                    }
                                }
                                ProbeRequest::Auth(nonce, grant, rtt) => match auth_reply(message, &credentials, *nonce) {
                                    Some(Ok(ok)) => {
                                        debug!(relay = %relay, "UDP answers again; moving the session off TCP");
                                        // The relay forwards over UDP right after
                                        // its answer, so datagrams can be waiting.
                                        for message in inbounds {
                                            handle_inbound(
                                                &socket,
                                                &mut replies,
                                                message,
                                                &config.id,
                                                config.relay_key,
                                                config.path_layer.as_ref(),
                                            );
                                        }
                                        if outside_own_tunnel(current.addr) {
                                            crate::egress::prove_server(credentials.local_id, current.addr);
                                        }
                                        break 'serve Served::Switched(Box::new(build_session(
                                            ok,
                                            grant.clone(),
                                            Link::udp(udp, current.addr),
                                            *rtt,
                                        )));
                                    }
                                    Some(Err(code)) => {
                                        debug!(relay = %relay, code = %code.name(), "the UDP probe was refused");
                                    }
                                    None => probe = Some(current),
                                },
                            },
                            Some(_) => {},
                            None => {
                                if handle_inbound(
                                    &socket,
                                    &mut replies,
                                    message,
                                    &config.id,
                                    config.relay_key,
                                    config.path_layer.as_ref(),
                                ) {
                                    missed = 0;
                                }
                            }
                        }
                    }
                }
            },
            message = inbound.recv() => match message {
                None => break Served::Ended,
                Some(message) => {
                    if handle_inbound(
                        &socket,
                        &mut replies,
                        message,
                        &config.id,
                        config.relay_key,
                        config.path_layer.as_ref(),
                    ) {
                        missed = 0;
                    }
                }
            }
        }
        let expired = probe
            .as_ref()
            .is_some_and(|current| Instant::now() >= current.deadline);
        if expired {
            probe = None;
        }
    };
    // The close has to be written after whatever is still stuck.
    let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
    parts.reader.abort();
    served
}

/// The keepalive interval of a UDP session: the node's own choice when it set
/// one that is longer than the relay's, otherwise the relay's.
fn keepalive_interval(chosen: &std::sync::atomic::AtomicU64, relay: Duration) -> Duration {
    match chosen.load(Ordering::Relaxed) {
        0 => relay,
        secs => Duration::from_secs(secs).max(relay),
    }
}

fn keepalive_timer(interval: Duration) -> tokio::time::Interval {
    let mut timer = tokio::time::interval_at(Instant::now() + interval, interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer
}

// SEND has no positive acknowledgement. Bound the window for negative replies
// by both count and time, and consume a matching reply at most once.
const PENDING_SENDS: usize = 64;
const PEER_GONE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Default)]
struct PendingReplies {
    keepalive: Option<Nonce>,
    sends: VecDeque<(Nonce, NodeId, Instant)>,
}

impl PendingReplies {
    fn sent(&mut self, message: &[u8]) {
        if let Ok((nonce, dst, _)) = RelaySend::decode_parts(message) {
            if self.sends.len() == PENDING_SENDS {
                self.sends.pop_front();
            }
            self.sends
                .push_back((nonce, dst, Instant::now() + PEER_GONE_WINDOW));
        }
    }

    fn peer_gone(&mut self, nonce: Nonce, dst: NodeId) -> bool {
        let now = Instant::now();
        while self.sends.front().is_some_and(|entry| entry.2 <= now) {
            self.sends.pop_front();
        }
        let Some(position) = self
            .sends
            .iter()
            .position(|entry| (entry.0, entry.1) == (nonce, dst))
        else {
            return false;
        };
        self.sends.remove(position);
        true
    }
}

/// Handles one inbound message from the relay. True when it proves liveness.
fn handle_inbound(
    socket: &Arc<PeerSocket>,
    replies: &mut PendingReplies,
    message: RelayMessage,
    relay_id: &RelayId,
    relay_key: NodeKey,
    path_layer: Option<&PathLayerHook>,
) -> bool {
    match message {
        RelayMessage::Recv(recv) => {
            if let Some(&first) = recv.payload.first() {
                if first < 0x40 {
                    if let Some(layer) = path_layer.and_then(std::sync::Weak::upgrade) {
                        let _ = layer.handle_platform_recv_control(
                            relay_id,
                            NodeId::from_bytes(relay_key),
                            recv.src,
                            &recv.payload,
                        );
                        return true;
                    }
                }
            }
            // The decoded payload is a fresh buffer; handing it over without
            // copying it again is what the relay framing already paid for.
            socket.deliver_owned(*recv.src.as_bytes(), recv.payload);
            true
        }
        RelayMessage::KeepaliveAck(ack) if replies.keepalive == Some(ack.nonce) => {
            replies.keepalive = None;
            true
        }
        RelayMessage::PeerGone(gone) => {
            let matched = replies.peer_gone(gone.nonce, gone.dst);
            if matched {
                if let Some(layer) = path_layer.and_then(std::sync::Weak::upgrade) {
                    layer.on_platform_peer_gone(relay_id, NodeId::from_bytes(relay_key), gone.dst);
                }
            }
            matched
        }
        _ => false,
    }
}

/// Encodes one outbound datagram as a relay SEND message.
///
/// The message is built from the borrowed datagram, so its payload is copied
/// once: the session task then hands the bytes to the kernel as they are. An
/// empty or oversized datagram is not a SEND message and is dropped, exactly as
/// before.
pub fn encode_send(dst: &NodeKey, payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return None;
    }
    let dst = NodeId::from_slice(dst).ok()?;
    RelaySend::encode_parts(request_nonce()?, &dst, payload).ok()
}

/// Encodes one outbound datagram as a `0x2B MULTIHOP_SEND` frame to the entry relay.
pub fn encode_multihop_send(
    destination: RelayWireId,
    dst: &NodeKey,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_PAYLOAD {
        return None;
    }
    let dst = NodeId::from_slice(dst).ok()?;
    MultihopMessage::Send {
        destination,
        dst,
        payload,
    }
    .encode()
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fallback_defaults_are_the_protocol_values() {
        let fallback = FallbackConfig::default();
        assert_eq!(fallback.udp_handshake_timeout, Duration::from_secs(1));
        assert_eq!(fallback.handshake_backoff, Duration::from_secs(2));
        assert_eq!(fallback.tcp_connect_timeout, Duration::from_secs(10));
        assert_eq!(fallback.retry_udp_after, Duration::from_secs(60));
        // Three attempts of one second each is the "about three seconds" of the
        // path layer specification.
        assert_eq!(MAX_UDP_ATTEMPTS, 3);
        assert_eq!(
            fallback.udp_handshake_timeout * MAX_UDP_ATTEMPTS,
            Duration::from_secs(3)
        );
    }

    #[test]
    fn a_datagram_that_cannot_be_forwarded_is_refused() {
        let peer = [7u8; 32];
        assert!(encode_send(&peer, &[]).is_none());
        assert!(encode_send(&peer, &[0u8; MAX_PAYLOAD + 1]).is_none());
        let message = encode_send(&peer, &[1, 2, 3]).expect("a small datagram is forwarded");
        match RelayMessage::decode(&message).expect("the encoded message decodes") {
            RelayMessage::Send(send) => {
                assert_eq!(send.dst.as_bytes(), &peer);
                assert_eq!(send.payload, vec![1, 2, 3]);
            }
            other => panic!("expected a SEND message, got {other:?}"),
        }
    }

    /// A datagram handed over during the handshake must not be lost: QUIC sent
    /// its first flight before the relay session was ready, and waiting for the
    /// probe timeout is what made the first dial take about a second.
    #[tokio::test]
    async fn a_datagram_queued_during_the_handshake_is_sent_when_the_session_is_ready() {
        use std::net::Ipv4Addr;
        use std::sync::Arc;

        use latchet_proto::identity::NetworkId;
        use latchet_proto::netmap::{RelayTicket, RelayTicketPayload};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tokio::net::UdpSocket;
        use tokio::sync::Notify;

        use crate::transport::udp::{Config as SocketConfig, PeerKey, PeerSocket, Sender};

        #[derive(Debug)]
        struct NullSender;
        impl Sender for NullSender {
            fn send(&self, _peer: PeerKey, _datagram: &[u8]) {}
        }

        fn keypair(byte: u8) -> Ed25519KeyPair {
            Ed25519KeyPair::from_seed_unchecked(&[byte; 32]).expect("key pair")
        }
        fn key_id(pair: &Ed25519KeyPair) -> NodeId {
            NodeId::from_slice(pair.public_key().as_ref()).expect("node id")
        }

        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay socket");
        let relay_addr = relay.local_addr().expect("relay address");
        let server = keypair(0x51);
        let server_key = key_id(&server);
        let client_keys = keypair(0x52);
        let node = key_id(&client_keys);
        let peer = NodeId::from_bytes([0x33; 32]);
        let payload = vec![0x44u8; 1200];
        let ticket_payload = serde_json::to_vec(&RelayTicketPayload::new(
            node,
            NetworkId::from_bytes([0x31; 16]),
            4_000_000_000,
        ))
        .expect("ticket payload");
        let mut signature = [0u8; 64];
        let signing_input = latchet_proto::sign::relay_ticket_signing_input(&ticket_payload);
        signature.copy_from_slice(server.sign(&signing_input).as_ref());
        let ticket = RelayTicket::from_raw(&ticket_payload, &signature);

        let hello_seen = Arc::new(Notify::new());
        let relay_hello_seen = hello_seen.clone();
        let action_payload = payload.clone();
        let relay_task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            // The first HELLO opens the handshake; the caller queues its
            // datagram only after this arrives, which puts it inside the window
            // this test is about.
            let (len, from) = relay.recv_from(&mut buffer).await.expect("HELLO");
            let RelayMessage::Hello(hello) =
                RelayMessage::decode(&buffer[..len]).expect("decode HELLO")
            else {
                panic!("expected HELLO")
            };
            relay_hello_seen.notify_one();
            // Hold the challenge back so the datagram is certainly in the
            // action queue while the handshake is still running.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut challenge = Challenge {
                nonce: hello.nonce,
                cookie: [0x33; 16],
                observed_addr: EndpointAddr::new(Ipv4Addr::LOCALHOST, 1),
            };
            challenge.nonce[0] ^= 1;
            challenge.cookie[0] ^= 1;
            relay
                .send_to(&RelayMessage::Challenge(challenge).encode().unwrap(), from)
                .await
                .unwrap();
            challenge.nonce = hello.nonce;
            challenge.cookie[0] ^= 1;
            relay
                .send_to(
                    &RelayMessage::Challenge(challenge)
                        .encode()
                        .expect("challenge"),
                    from,
                )
                .await
                .expect("send challenge");
            let (len, _) = relay.recv_from(&mut buffer).await.expect("AUTH");
            let RelayMessage::Auth(auth) =
                RelayMessage::decode(&buffer[..len]).expect("decode AUTH")
            else {
                panic!("expected AUTH")
            };
            assert_eq!(auth.cookie, challenge.cookie);
            let observed_addr = EndpointAddr::new(Ipv4Addr::LOCALHOST, 2);
            let mut stale_nonce = auth.nonce;
            stale_nonce[0] ^= 1;
            let signed = |nonce, observed_addr, signer: &Ed25519KeyPair| {
                let mut signature = [0; 64];
                signature.copy_from_slice(
                    signer
                        .sign(&auth_ok_signing_input(
                            nonce,
                            auth.node,
                            server_key,
                            observed_addr,
                            60,
                        ))
                        .as_ref(),
                );
                AuthOk {
                    nonce,
                    keepalive_secs: 60,
                    observed_addr,
                    signature,
                }
            };
            let ok = signed(auth.nonce, observed_addr, &server);
            let impostor = keypair(0x53);
            for invalid in [
                RelayMessage::AuthErr(latchet_proto::relay::AuthErr {
                    nonce: stale_nonce,
                    code: AuthErrCode::BadCookie,
                }),
                RelayMessage::AuthOk(signed(stale_nonce, challenge.observed_addr, &server)),
                RelayMessage::AuthOk(signed(auth.nonce, challenge.observed_addr, &impostor)),
                RelayMessage::AuthOk(AuthOk {
                    keepalive_secs: 1,
                    observed_addr: challenge.observed_addr,
                    ..ok
                }),
                RelayMessage::AuthOk(AuthOk {
                    observed_addr: challenge.observed_addr,
                    ..ok
                }),
            ] {
                relay
                    .send_to(&invalid.encode().unwrap(), from)
                    .await
                    .unwrap();
            }
            let auth_ok = RelayMessage::AuthOk(ok);
            relay
                .send_to(&auth_ok.encode().expect("auth ok"), from)
                .await
                .expect("send auth ok");
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !remaining.is_zero(),
                    "the queued datagram was never forwarded"
                );
                let received = tokio::time::timeout(remaining, relay.recv_from(&mut buffer)).await;
                let Ok(Ok((len, _))) = received else {
                    panic!("the queued datagram was never forwarded");
                };
                if let Ok(RelayMessage::Send(send)) = RelayMessage::decode(&buffer[..len]) {
                    assert_eq!(send.dst, peer);
                    assert_eq!(send.payload, payload);
                    return;
                }
            }
        });

        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client socket"));
        let socket = PeerSocket::new(
            udp.local_addr().expect("client address"),
            Arc::new(NullSender),
            SocketConfig::default(),
        );
        let (actions_tx, actions_rx) = mpsc::channel(ACTION_QUEUE);
        // The path layer normally feeds inbound relay messages into the action
        // queue; act as that pump for the shared socket here.
        let pump_socket = udp.clone();
        let pump_actions = actions_tx.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let Ok((len, _from)) = pump_socket.recv_from(&mut buffer).await else {
                    continue;
                };
                if let Ok(message) = RelayMessage::decode(&buffer[..len]) {
                    let _ = pump_actions.try_send(Action::Inbound(message));
                }
            }
        });
        let (state_tx, mut state_rx) = watch::channel(State::Idle);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let config = ClientConfig {
            id: "r1".parse().expect("relay id"),
            relay_key: *server_key.as_bytes(),
            addrs: vec![relay_addr],
            tcp_addrs: Vec::new(),
            local: *node.as_bytes(),
            seed: [0x52; 32],
            server_keys: ServerKeyTrust::new(server_key, None),
            udp,
            ticket: watch::channel(Some(ticket)).1,
            socket,
            actions: actions_rx,
            activity: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            state: state_tx,
            shutdown: shutdown_rx,
            fallback: FallbackConfig {
                udp_handshake_timeout: Duration::from_millis(500),
                ..FallbackConfig::default()
            },
            proxy: None,
            keepalive_secs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            path_layer: None,
        };
        let client = tokio::spawn(run(config));

        tokio::time::timeout(Duration::from_secs(1), hello_seen.notified())
            .await
            .expect("the client sent a HELLO");
        actions_tx
            .send(Action::Send {
                message: encode_send(peer.as_bytes(), &action_payload).expect("encoded send"),
            })
            .await
            .expect("action queue");

        tokio::time::timeout(Duration::from_secs(3), relay_task)
            .await
            .expect("the relay task finished")
            .expect("the relay task did not panic");
        let ready = state_rx
            .wait_for(|state| matches!(state, State::Ready { .. }))
            .await
            .unwrap();
        assert!(matches!(*ready, State::Ready { observed: Some(addr), .. } if addr.port() == 2));
        client.abort();
    }

    /// A keepalive interval chosen by the node replaces the relay's, and a
    /// relay that stops answering is still noticed a couple of relay intervals
    /// after the keepalive that found it.
    #[tokio::test]
    async fn a_longer_keepalive_interval_is_used_and_a_silent_relay_is_still_noticed() {
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
        use std::sync::Arc;

        use latchet_proto::identity::NetworkId;
        use latchet_proto::netmap::{RelayTicket, RelayTicketPayload};
        use latchet_proto::relay::KeepaliveAck;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tokio::net::UdpSocket;

        use crate::transport::udp::{Config as SocketConfig, PeerKey, PeerSocket, Sender};

        #[derive(Debug)]
        struct NullSender;
        impl Sender for NullSender {
            fn send(&self, _peer: PeerKey, _datagram: &[u8]) {}
        }

        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("relay socket"));
        let relay_addr = relay.local_addr().expect("relay address");
        let server = Ed25519KeyPair::from_seed_unchecked(&[0x61; 32]).expect("key pair");
        let server_key = NodeId::from_slice(server.public_key().as_ref()).expect("node id");
        let client_keys = Ed25519KeyPair::from_seed_unchecked(&[0x62; 32]).expect("key pair");
        let node = NodeId::from_slice(client_keys.public_key().as_ref()).expect("node id");
        let ticket_payload = serde_json::to_vec(&RelayTicketPayload::new(
            node,
            NetworkId::from_bytes([0x31; 16]),
            4_000_000_000,
        ))
        .expect("ticket payload");
        let mut signature = [0u8; 64];
        let signing_input = latchet_proto::sign::relay_ticket_signing_input(&ticket_payload);
        signature.copy_from_slice(server.sign(&signing_input).as_ref());
        let ticket = RelayTicket::from_raw(&ticket_payload, &signature);

        // A relay that announces a one second interval, answers keepalives
        // while `answering` is set and counts the keepalives it sees.
        let answering = Arc::new(AtomicBool::new(true));
        let keepalives = Arc::new(AtomicUsize::new(0));
        let relay_task = {
            let relay = relay.clone();
            let answering = answering.clone();
            let keepalives = keepalives.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                let observed_addr = EndpointAddr::new(Ipv4Addr::LOCALHOST, 2);
                loop {
                    let Ok((len, from)) = relay.recv_from(&mut buffer).await else {
                        return;
                    };
                    let reply = match RelayMessage::decode(&buffer[..len]) {
                        Ok(RelayMessage::Hello(hello)) => RelayMessage::Challenge(Challenge {
                            nonce: hello.nonce,
                            cookie: [0x33; 16],
                            observed_addr,
                        }),
                        Ok(RelayMessage::Auth(auth)) => {
                            let mut signature = [0; 64];
                            signature.copy_from_slice(
                                server
                                    .sign(&auth_ok_signing_input(
                                        auth.nonce,
                                        auth.node,
                                        server_key,
                                        observed_addr,
                                        1,
                                    ))
                                    .as_ref(),
                            );
                            RelayMessage::AuthOk(AuthOk {
                                nonce: auth.nonce,
                                keepalive_secs: 1,
                                observed_addr,
                                signature,
                            })
                        }
                        Ok(RelayMessage::Keepalive(nonce)) => {
                            keepalives.fetch_add(1, Ordering::Relaxed);
                            if !answering.load(Ordering::Relaxed) {
                                continue;
                            }
                            RelayMessage::KeepaliveAck(KeepaliveAck {
                                nonce,
                                observed_addr,
                            })
                        }
                        _ => continue,
                    };
                    let _ = relay.send_to(&reply.encode().expect("reply"), from).await;
                }
            })
        };

        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client socket"));
        let socket = PeerSocket::new(
            udp.local_addr().expect("client address"),
            Arc::new(NullSender),
            SocketConfig::default(),
        );
        let (actions_tx, actions_rx) = mpsc::channel(ACTION_QUEUE);
        let pump_socket = udp.clone();
        let pump_actions = actions_tx.clone();
        let pump = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let Ok((len, _from)) = pump_socket.recv_from(&mut buffer).await else {
                    continue;
                };
                if let Ok(message) = RelayMessage::decode(&buffer[..len]) {
                    let _ = pump_actions.try_send(Action::Inbound(message));
                }
            }
        });
        let (state_tx, mut state_rx) = watch::channel(State::Idle);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let client = tokio::spawn(run(ClientConfig {
            id: "r1".parse().expect("relay id"),
            relay_key: *server_key.as_bytes(),
            addrs: vec![relay_addr],
            tcp_addrs: Vec::new(),
            local: *node.as_bytes(),
            seed: [0x62; 32],
            server_keys: ServerKeyTrust::new(server_key, None),
            udp,
            ticket: watch::channel(Some(ticket)).1,
            socket,
            actions: actions_rx,
            activity: Arc::new(AtomicU64::new(0)),
            state: state_tx,
            shutdown: shutdown_rx,
            fallback: FallbackConfig::default(),
            proxy: None,
            keepalive_secs: Arc::new(AtomicU64::new(2)),
            path_layer: None,
        }));

        tokio::time::timeout(
            Duration::from_secs(3),
            state_rx.wait_for(|state| matches!(state, State::Ready { .. })),
        )
        .await
        .expect("the session became ready")
        .expect("state");
        // Two keepalives in four and a half seconds, where the relay's own
        // interval would have asked for four.
        tokio::time::sleep(Duration::from_millis(4_500)).await;
        assert_eq!(keepalives.load(Ordering::Relaxed), 2);

        // The relay goes silent: the next keepalive is due at six seconds and
        // retried at the relay's pace, so the session ends near eight.
        answering.store(false, Ordering::Relaxed);
        tokio::time::timeout(
            Duration::from_millis(4_500),
            state_rx.wait_for(|state| !matches!(state, State::Ready { .. })),
        )
        .await
        .expect("the silent relay was noticed")
        .expect("state");
        assert_eq!(keepalives.load(Ordering::Relaxed), 4);
        client.abort();
        pump.abort();
        relay_task.abort();
    }

    #[test]
    fn live_replies_match_one_pending_request_on_the_session() {
        use crate::transport::udp::{Config, PeerKey, Sender};
        use latchet_proto::relay::{KeepaliveAck, PeerGone};

        #[derive(Debug)]
        struct NullSender;
        impl Sender for NullSender {
            fn send(&self, _: PeerKey, _: &[u8]) {}
        }

        let endpoint = "127.0.0.1:1234";
        let socket = PeerSocket::new(
            endpoint.parse().unwrap(),
            Arc::new(NullSender),
            Config::default(),
        );
        let mut replies = PendingReplies {
            keepalive: Some([1; 16]),
            ..PendingReplies::default()
        };
        let ack = |nonce| {
            RelayMessage::KeepaliveAck(KeepaliveAck {
                nonce,
                observed_addr: EndpointAddr::parse(endpoint).unwrap(),
            })
        };
        let rid = RelayId::parse("r1").unwrap();
        let rkey = [9u8; 32];
        assert!(!handle_inbound(
            &socket,
            &mut replies,
            ack([2; 16]),
            &rid,
            rkey,
            None
        ));
        assert!(handle_inbound(
            &socket,
            &mut replies,
            ack([1; 16]),
            &rid,
            rkey,
            None
        ));
        assert!(!handle_inbound(
            &socket,
            &mut replies,
            ack([1; 16]),
            &rid,
            rkey,
            None
        ));

        let dst = NodeId::from_bytes([3; 32]);
        let other = NodeId::from_bytes([4; 32]);
        let gone = |nonce, dst| RelayMessage::PeerGone(PeerGone { nonce, dst });
        let send = RelaySend::encode_parts([3; 16], &dst, b"data").unwrap();
        assert!(!handle_inbound(
            &socket,
            &mut replies,
            gone([3; 16], dst),
            &rid,
            rkey,
            None
        ));
        replies.sent(&send);
        assert!(!handle_inbound(
            &socket,
            &mut replies,
            gone([1; 16], dst),
            &rid,
            rkey,
            None
        ));
        assert!(!handle_inbound(
            &socket,
            &mut replies,
            gone([3; 16], other),
            &rid,
            rkey,
            None
        ));
        assert!(handle_inbound(
            &socket,
            &mut replies,
            gone([3; 16], dst),
            &rid,
            rkey,
            None
        ));
        assert!(!handle_inbound(
            &socket,
            &mut replies,
            gone([3; 16], dst),
            &rid,
            rkey,
            None
        ));
    }

    fn queued_send(index: u8, len: usize) -> Action {
        Action::Send {
            message: encode_send(&[index; 32], &vec![index; len]).expect("encoded send"),
        }
    }

    fn queued_inbound() -> Action {
        Action::Inbound(RelayMessage::Keepalive([1; 16]))
    }

    #[test]
    fn a_batch_stops_at_the_message_limit() {
        let (queue, mut actions) = mpsc::channel(64);
        for index in 0..40u8 {
            queue.try_send(queued_send(index, 8)).expect("queue");
        }
        let first = actions.try_recv().expect("first");
        let batch = drain_outbound(&mut actions, first);
        assert_eq!(batch.sends.len(), MAX_BATCH_MESSAGES);
        assert!(batch.inbounds.is_empty());
        // The rest stays queued for the next wake: batching never blocks the
        // producer and never grows the buffer past its bound.
        assert!(actions.try_recv().is_ok());
    }

    #[test]
    fn a_batch_stops_at_the_byte_limit() {
        let (queue, mut actions) = mpsc::channel(64);
        for index in 0..40u8 {
            queue
                .try_send(queued_send(index, MAX_PAYLOAD))
                .expect("queue");
        }
        let first = actions.try_recv().expect("first");
        let batch = drain_outbound(&mut actions, first);
        // The batch bound counts the encoded message, which is the payload plus
        // the one-byte type and the 32-byte destination.
        let message_len = 1 + 32 + MAX_PAYLOAD;
        assert_eq!(batch.sends.len(), MAX_BATCH_BYTES / MAX_PAYLOAD);
        assert!(batch.bytes >= MAX_BATCH_BYTES);
        assert!(batch.bytes < MAX_BATCH_BYTES + message_len);
    }

    #[test]
    fn inbound_actions_are_kept_inside_a_batch() {
        let (queue, mut actions) = mpsc::channel(8);
        queue.try_send(queued_inbound()).expect("queue");
        queue.try_send(queued_send(2, 8)).expect("queue");
        queue.try_send(queued_inbound()).expect("queue");
        let first = actions.try_recv().expect("first");
        let batch = drain_outbound(&mut actions, first);
        assert_eq!(batch.inbounds.len(), 2);
        assert_eq!(batch.sends.len(), 1);
        assert_eq!(batch.bytes, latchet_proto::relay::SEND_HEADER_LEN + 8);
    }

    #[test]
    fn draining_every_batch_loses_nothing() {
        let (queue, mut actions) = mpsc::channel(64);
        for index in 0..40u8 {
            queue.try_send(queued_send(index, 8)).expect("queue");
        }
        let mut taken = 0usize;
        while let Ok(first) = actions.try_recv() {
            taken += drain_outbound(&mut actions, first).sends.len();
        }
        assert_eq!(taken, 40);
    }

    #[tokio::test]
    async fn a_udp_link_sends_every_message_of_a_batch() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind relay");
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind client");
        let relay_addr = relay.local_addr().expect("relay address");
        let mut link = Link::udp(Arc::new(client), relay_addr);
        let messages = vec![
            RelaySend::encode_parts([1; 16], &NodeId::from_bytes([1; 32]), b"first")
                .expect("encode first"),
            RelaySend::encode_parts([1; 16], &NodeId::from_bytes([2; 32]), b"second")
                .expect("encode second"),
        ];
        link.send_batch_encoded(&messages)
            .await
            .expect("send batch");
        let mut buffer = vec![0u8; 2048];
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(1), relay.recv_from(&mut buffer))
                    .await
                    .expect("receive in time")
                    .expect("receive");
            seen.push(RelayMessage::decode(&buffer[..len]).expect("decode"));
        }
        assert!(matches!(seen[0], RelayMessage::Send(ref send) if send.payload == b"first"));
        assert!(matches!(seen[1], RelayMessage::Send(ref send) if send.payload == b"second"));
    }

    #[derive(Default)]
    struct CountingWriter {
        write_calls: usize,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.write_calls += 1;
            self.bytes.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn decode_all_tcp_frames(bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut decoder = latchet_proto::relay::TcpFrameDecoder::new();
        let mut decoded = Vec::new();
        for chunk in bytes.chunks(latchet_proto::limits::MAX_RELAY_TCP_MESSAGE) {
            decoder.push(chunk).expect("push chunk");
            while let Some(message) = decoder.next_message().expect("decode frame") {
                decoded.push(message);
            }
        }
        assert_eq!(decoder.buffered(), 0, "no trailing bytes left undecoded");
        decoded
    }

    #[tokio::test]
    async fn tcp_batch_writer_coalesces_queued_sends_into_one_write_call() {
        let (queue, mut actions) = mpsc::channel(64);
        let mut expected = Vec::new();
        for index in 0..16u8 {
            let message = RelaySend::encode_parts(
                [index; 16],
                &NodeId::from_bytes([index; 32]),
                &[index; 48],
            )
            .expect("encode send");
            expected.push(message.clone());
            queue.try_send(Action::Send { message }).expect("queue");
        }

        let first = actions.try_recv().expect("first");
        let out = drain_outbound(&mut actions, first);
        assert_eq!(out.sends.len(), 16);

        let mut writer = CountingWriter::default();
        let mut replies = PendingReplies::default();
        flush_tcp_sends(&mut writer, &out.sends, &mut replies)
            .await
            .expect("flush batch");

        assert_eq!(
            writer.write_calls, 1,
            "a batch of 16 queued sends must coalesce into a single write call"
        );

        let decoded = decode_all_tcp_frames(&writer.bytes);
        assert_eq!(decoded, expected);

        for index in 0..16u8 {
            assert!(
                replies.peer_gone([index; 16], NodeId::from_bytes([index; 32])),
                "every message in the coalesced batch must be recorded with replies.sent"
            );
        }
    }

    #[tokio::test]
    async fn serve_tcp_flushes_drained_sends_before_switching_back_to_udp() {
        use crate::transport::udp::{Config as SocketConfig, PeerKey, PeerSocket, Sender};
        use latchet_proto::relay::auth_ok_signing_input;
        use ring::signature::KeyPair;
        use std::net::Ipv4Addr;
        use tokio::io::AsyncReadExt;

        #[derive(Debug)]
        struct NullSender;
        impl Sender for NullSender {
            fn send(&self, _peer: PeerKey, _datagram: &[u8]) {}
        }

        let relay_seed = [0x51; 32];
        let relay_identity = crate::tls::Identity::from_seed(&relay_seed).expect("relay identity");
        let relay_key = relay_identity.node_key();
        let relay_id = NodeId::from_bytes(relay_key);
        let relay_signer = Ed25519KeyPair::from_seed_unchecked(&relay_seed).expect("relay signer");
        let server_signer = Ed25519KeyPair::from_seed_unchecked(&[0x53; 32]).expect("server");
        let server_key =
            NodeId::from_slice(server_signer.public_key().as_ref()).expect("server key");
        let client_seed = [0x52; 32];
        let client_signer =
            Ed25519KeyPair::from_seed_unchecked(&client_seed).expect("client signer");
        let node = NodeId::from_slice(client_signer.public_key().as_ref()).expect("client node");

        let ticket_payload = serde_json::to_vec(&RelayTicketPayload::new(
            node,
            NetworkId::from_bytes([0x31; 16]),
            4_000_000_000,
        ))
        .expect("ticket payload");
        let mut ticket_sig = [0u8; 64];
        ticket_sig.copy_from_slice(
            server_signer
                .sign(&latchet_proto::sign::relay_ticket_signing_input(
                    &ticket_payload,
                ))
                .as_ref(),
        );
        let ticket = RelayTicket::from_raw(&ticket_payload, &ticket_sig);

        let server_cfg =
            crate::tls::server_config_relay_fallback(&relay_identity).expect("relay TLS config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("tcp bind");
        let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
        let tcp_server = tokio::spawn(async move {
            let (stream, _) = tcp_listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(stream).await.expect("tls accept");
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf))
                    .await
                    .expect("read timeout")
                    .expect("read")
                {
                    0 => break,
                    n => received.extend_from_slice(&buf[..n]),
                }
            }
            received
        });

        let relay_udp = UdpSocket::bind("127.0.0.1:0").await.expect("relay udp");
        let relay_udp_addr = relay_udp.local_addr().expect("relay udp addr");
        let client_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client udp"));
        let socket = PeerSocket::new(
            client_udp.local_addr().expect("client addr"),
            Arc::new(NullSender),
            SocketConfig::default(),
        );
        socket.register_peer([0x71; 32]).expect("register peer");
        let delivered = socket.clone();

        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let tcp = TcpLink::connect(
            relay_key,
            tcp_addr,
            Duration::from_secs(2),
            shutdown_rx.clone(),
            None,
        )
        .await
        .expect("connect tcp");
        let session = Session {
            grant: Grant {
                expires_at: 4_000_000_000,
                shared_into: Vec::new(),
                multihop: (None, None),
            },
            link: Link::Tcp(tcp),
            keepalive: Duration::from_secs(60),
            observed: EndpointAddr::new(Ipv4Addr::LOCALHOST, 1),
            rtt: None,
            replies: PendingReplies::default(),
        };

        let (actions_tx, actions_rx) = mpsc::channel(ACTION_QUEUE);
        let (state_tx, _state_rx) = watch::channel(State::Idle);
        let mut config = ClientConfig {
            id: "r1".parse().expect("relay id"),
            relay_key,
            addrs: vec![relay_udp_addr],
            tcp_addrs: vec![tcp_addr],
            local: *node.as_bytes(),
            seed: client_seed,
            server_keys: ServerKeyTrust::new(server_key, None),
            udp: client_udp,
            ticket: watch::channel(Some(ticket)).1,
            socket,
            actions: actions_rx,
            activity: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            state: state_tx,
            shutdown: shutdown_rx,
            fallback: FallbackConfig {
                udp_handshake_timeout: Duration::from_secs(2),
                handshake_backoff: Duration::from_millis(50),
                tcp_connect_timeout: Duration::from_secs(2),
                retry_udp_after: Duration::from_millis(20),
            },
            proxy: None,
            keepalive_secs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            path_layer: None,
        };

        let expected_sends = vec![
            RelaySend::encode_parts([0x11; 16], &NodeId::from_bytes([0x21; 32]), b"first-send")
                .expect("encode first"),
            RelaySend::encode_parts([0x12; 16], &NodeId::from_bytes([0x22; 32]), b"second-send")
                .expect("encode second"),
        ];

        let serve = tokio::spawn(async move { serve_tcp(&mut config, session, false).await });

        let mut udp_buf = [0u8; 2048];
        let observed_addr = EndpointAddr::new(Ipv4Addr::LOCALHOST, 2);

        // Wait for the UDP recovery HELLO and feed back a matching CHALLENGE.
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), relay_udp.recv_from(&mut udp_buf))
                .await
                .expect("HELLO timeout")
                .expect("HELLO recv");
        let RelayMessage::Hello(hello) =
            RelayMessage::decode(&udp_buf[..len]).expect("decode HELLO")
        else {
            panic!("expected HELLO");
        };
        actions_tx
            .try_send(Action::Inbound(RelayMessage::Challenge(Challenge {
                nonce: hello.nonce,
                cookie: [0x33; 16],
                observed_addr,
            })))
            .expect("queue CHALLENGE");

        // Wait for the UDP recovery AUTH, then enqueue AUTH_OK together with
        // outbound sends in the same batch without yielding between them.
        let (len, _) =
            tokio::time::timeout(Duration::from_secs(2), relay_udp.recv_from(&mut udp_buf))
                .await
                .expect("AUTH timeout")
                .expect("AUTH recv");
        let RelayMessage::Auth(auth) = RelayMessage::decode(&udp_buf[..len]).expect("decode AUTH")
        else {
            panic!("expected AUTH");
        };
        let mut auth_ok_sig = [0u8; 64];
        auth_ok_sig.copy_from_slice(
            relay_signer
                .sign(&auth_ok_signing_input(
                    auth.nonce,
                    auth.node,
                    relay_id,
                    observed_addr,
                    30,
                ))
                .as_ref(),
        );
        let auth_ok = RelayMessage::AuthOk(AuthOk {
            nonce: auth.nonce,
            keepalive_secs: 30,
            observed_addr,
            signature: auth_ok_sig,
        });

        // A slow AUTH_OK is not part of the measured round trip.
        tokio::time::sleep(Duration::from_millis(500)).await;
        actions_tx
            .try_send(Action::Inbound(auth_ok))
            .expect("queue AUTH_OK");
        // The relay forwards over UDP right after its answer.
        for byte in 1..=3u8 {
            actions_tx
                .try_send(Action::Inbound(RelayMessage::Recv(
                    latchet_proto::relay::Recv {
                        src: NodeId::from_bytes([0x71; 32]),
                        payload: vec![0x40, byte],
                    },
                )))
                .expect("queue RECV");
        }
        for message in &expected_sends {
            actions_tx
                .try_send(Action::Send {
                    message: message.clone(),
                })
                .expect("queue send");
        }

        let served = tokio::time::timeout(Duration::from_secs(2), serve)
            .await
            .expect("serve_tcp timeout")
            .expect("serve_tcp join");
        assert!(
            matches!(served, Served::Switched(ref switched) if switched.rtt < Some(Duration::from_millis(500))),
            "the round trip ends at the CHALLENGE"
        );
        assert!(
            matches!(served, Served::Switched(ref switched) if switched.link.transport() == RelayTransport::Udp),
            "serve_tcp must switch back to UDP on AUTH_OK"
        );
        assert_eq!(
            delivered.stats().delivered,
            3,
            "datagrams queued behind the UDP-switch AUTH_OK must reach QUIC"
        );

        let tcp_bytes = tokio::time::timeout(Duration::from_secs(2), tcp_server)
            .await
            .expect("tcp server timeout")
            .expect("tcp server join");
        assert_eq!(
            decode_all_tcp_frames(&tcp_bytes),
            expected_sends,
            "sends drained in the same batch as the UDP-switch AUTH_OK must be flushed before exiting"
        );
    }

    /// A client with a valid ticket whose session a test drives by hand.
    struct Driven {
        config: ClientConfig,
        actions: mpsc::Sender<Action>,
        tickets: watch::Sender<Option<RelayTicket>>,
        relay: UdpSocket,
        client: Arc<UdpSocket>,
        _shutdown: watch::Sender<bool>,
        _state: watch::Receiver<State>,
    }

    fn signed_ticket(multihop: bool) -> RelayTicket {
        use ring::signature::KeyPair;
        let server = Ed25519KeyPair::from_seed_unchecked(&[0x53; 32]).expect("server");
        let client = Ed25519KeyPair::from_seed_unchecked(&[0x52; 32]).expect("client");
        let mut payload = RelayTicketPayload::new(
            NodeId::from_slice(client.public_key().as_ref()).expect("node id"),
            NetworkId::from_bytes([0x31; 16]),
            4_000_000_000,
        );
        payload.mh = multihop.then_some(true);
        let payload = serde_json::to_vec(&payload).expect("ticket payload");
        let mut signature = [0u8; 64];
        signature.copy_from_slice(
            server
                .sign(&latchet_proto::sign::relay_ticket_signing_input(&payload))
                .as_ref(),
        );
        RelayTicket::from_raw(&payload, &signature)
    }

    async fn driven(relay_key: NodeKey, tcp_addrs: Vec<SocketAddr>) -> Driven {
        use crate::transport::udp::{Config as SocketConfig, PeerKey, PeerSocket, Sender};
        use ring::signature::KeyPair;

        #[derive(Debug)]
        struct NullSender;
        impl Sender for NullSender {
            fn send(&self, _peer: PeerKey, _datagram: &[u8]) {}
        }

        let server = Ed25519KeyPair::from_seed_unchecked(&[0x53; 32]).expect("server");
        let client = Ed25519KeyPair::from_seed_unchecked(&[0x52; 32]).expect("client");
        let relay = UdpSocket::bind("127.0.0.1:0").await.expect("relay udp");
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client udp"));
        let (actions, actions_rx) = mpsc::channel(ACTION_QUEUE);
        let (tickets, ticket) = watch::channel(Some(signed_ticket(false)));
        let (state, state_rx) = watch::channel(State::Idle);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let config = ClientConfig {
            id: "r1".parse().expect("relay id"),
            relay_key,
            addrs: vec![relay.local_addr().expect("relay addr")],
            tcp_addrs,
            local: client.public_key().as_ref().try_into().expect("key"),
            seed: [0x52; 32],
            server_keys: ServerKeyTrust::new(
                NodeId::from_slice(server.public_key().as_ref()).expect("server key"),
                None,
            ),
            udp: udp.clone(),
            ticket,
            socket: PeerSocket::new(
                udp.local_addr().expect("client addr"),
                Arc::new(NullSender),
                SocketConfig::default(),
            ),
            actions: actions_rx,
            activity: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            state,
            shutdown: shutdown_rx,
            fallback: FallbackConfig {
                udp_handshake_timeout: Duration::from_millis(100),
                handshake_backoff: Duration::from_secs(30),
                tcp_connect_timeout: Duration::from_secs(2),
                retry_udp_after: Duration::from_secs(60),
            },
            proxy: None,
            keepalive_secs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            path_layer: None,
        };
        Driven {
            config,
            actions,
            tickets,
            relay,
            client: udp,
            _shutdown: shutdown,
            _state: state_rx,
        }
    }

    fn driven_session(link: Link, keepalive: Duration, expires_at: u64) -> Session {
        Session {
            grant: Grant {
                expires_at,
                ..Grant::default()
            },
            link,
            keepalive,
            observed: EndpointAddr::new(std::net::Ipv4Addr::LOCALHOST, 1),
            rtt: None,
            replies: PendingReplies::default(),
        }
    }

    async fn next_datagram(relay: &UdpSocket, wait: Duration) -> Option<RelayMessage> {
        let mut buffer = [0u8; 2048];
        let (len, _) = tokio::time::timeout(wait, relay.recv_from(&mut buffer))
            .await
            .ok()?
            .expect("receive");
        Some(RelayMessage::decode(&buffer[..len]).expect("decode"))
    }

    #[tokio::test]
    async fn a_failed_renewal_keeps_the_old_session_sending_and_waits() {
        let driven = driven([0x61; 32], Vec::new()).await;
        let session = driven_session(
            Link::udp(driven.client, driven.config.addrs[0]),
            Duration::from_secs(60),
            unix_now() + 60,
        );
        let mut config = driven.config;
        let serve = tokio::spawn(async move { serve_udp(&mut config, session).await });
        let wait = Duration::from_secs(2);
        assert!(matches!(
            next_datagram(&driven.relay, wait).await,
            Some(RelayMessage::Hello(_))
        ));
        let message =
            RelaySend::encode_parts([1; 16], &NodeId::from_bytes([2; 32]), b"held").expect("send");
        driven
            .actions
            .try_send(Action::Send { message })
            .expect("queue");
        // The other attempts of this renewal, then what it held.
        loop {
            match next_datagram(&driven.relay, wait).await {
                Some(RelayMessage::Hello(_)) => {}
                Some(RelayMessage::Send(_)) => break,
                other => panic!("the held datagram was lost: {other:?}"),
            }
        }
        assert!(next_datagram(&driven.relay, Duration::from_millis(500))
            .await
            .is_none());
        serve.abort();
    }

    #[tokio::test]
    async fn a_ticket_that_adds_multihop_renews_the_session() {
        let driven = driven([0x61; 32], Vec::new()).await;
        let session = driven_session(
            Link::udp(driven.client, driven.config.addrs[0]),
            Duration::from_secs(60),
            4_000_000_000,
        );
        let mut config = driven.config;
        let serve = tokio::spawn(async move { serve_udp(&mut config, session).await });
        assert!(next_datagram(&driven.relay, Duration::from_millis(200))
            .await
            .is_none());
        driven
            .tickets
            .send(Some(signed_ticket(true)))
            .expect("send");
        assert!(matches!(
            next_datagram(&driven.relay, Duration::from_secs(2)).await,
            Some(RelayMessage::Hello(_))
        ));
        serve.abort();
    }

    #[tokio::test]
    async fn a_black_holed_tcp_session_ends_while_data_is_being_sent() {
        let identity = crate::tls::Identity::from_seed(&[0x51; 32]).expect("relay identity");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            crate::tls::server_config_relay_fallback(&identity).expect("relay TLS config"),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        // Accepts and then reads nothing.
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _tls = acceptor.accept(stream).await.expect("tls accept");
            std::future::pending::<()>().await;
        });
        let driven = driven(identity.node_key(), vec![address]).await;
        let tcp = TcpLink::connect(
            identity.node_key(),
            address,
            Duration::from_secs(2),
            driven.config.shutdown.clone(),
            None,
        )
        .await
        .expect("connect");
        let session = driven_session(Link::Tcp(tcp), Duration::from_secs(1), 4_000_000_000);
        let actions = driven.actions.clone();
        let feeder = tokio::spawn(async move {
            while actions
                .send(Action::Send {
                    message: vec![0; 1300],
                })
                .await
                .is_ok()
            {}
        });
        let mut config = driven.config;
        let served = tokio::time::timeout(
            Duration::from_secs(20),
            serve_tcp(&mut config, session, true),
        )
        .await
        .expect("the stuck write has a limit");
        assert!(matches!(served, Served::Ended));
        feeder.abort();
        server.abort();
    }

    #[cfg(feature = "transport-probe")]
    #[tokio::test]
    async fn tcp_only_probe_skips_udp_and_uses_tcp_fallback_without_probing_udp() {
        use crate::transport::udp::{Config as SocketConfig, PeerKey, PeerSocket, Sender};

        #[derive(Debug)]
        struct NullSender;
        impl Sender for NullSender {
            fn send(&self, _peer: PeerKey, _datagram: &[u8]) {}
        }

        let relay_key = [0x61; 32];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("tcp bind");
        let tcp_addr = listener.local_addr().expect("tcp addr");
        let udp_socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("udp bind");
        let udp_addr = udp_socket.local_addr().expect("udp addr");
        let udp_saw_packet = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let udp_seen_flag = Arc::clone(&udp_saw_packet);
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if tokio::time::timeout(Duration::from_millis(400), udp_socket.recv_from(&mut buf))
                .await
                .is_ok()
            {
                udp_seen_flag.store(true, Ordering::Release);
            }
        });

        let client_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client udp"));
        let socket = PeerSocket::new(
            client_udp.local_addr().expect("client addr"),
            Arc::new(NullSender),
            SocketConfig::default(),
        );
        let (actions_tx, actions_rx) = mpsc::channel(ACTION_QUEUE);
        let (state_tx, state_rx) = watch::channel(State::Idle);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let tcp_seen = Arc::new(tokio::sync::Notify::new());
        let tcp_seen_notify = Arc::clone(&tcp_seen);
        let tcp_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tcp_seen_notify.notify_one();
            }
        });
        let server_key = NodeId::from_bytes([0x62; 32]);
        let client = tokio::spawn(run_with_probe(
            ClientConfig {
                id: "r1".parse().expect("relay id"),
                relay_key,
                addrs: vec![udp_addr],
                tcp_addrs: vec![tcp_addr],
                local: [0x63; 32],
                seed: [0x64; 32],
                server_keys: ServerKeyTrust::new(server_key, None),
                udp: client_udp,
                ticket: watch::channel(None).1,
                socket,
                actions: actions_rx,
                activity: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                state: state_tx,
                shutdown: shutdown_rx,
                fallback: FallbackConfig {
                    udp_handshake_timeout: Duration::from_millis(100),
                    handshake_backoff: Duration::from_millis(50),
                    tcp_connect_timeout: Duration::from_secs(2),
                    retry_udp_after: Duration::from_secs(60),
                },
                proxy: None,
                keepalive_secs: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                path_layer: None,
            },
            ProbeRelayTransport::TcpOnly,
        ));
        tokio::time::timeout(Duration::from_secs(2), tcp_seen.notified())
            .await
            .expect("tcp_only probe connects over TCP directly");
        let _ = udp_task.await;
        assert!(
            !udp_saw_packet.load(Ordering::Acquire),
            "tcp_only probe must not send UDP HELLO probes"
        );
        let _ = shutdown_tx.send(true);
        drop(actions_tx);
        let _ = state_rx.borrow();
        let _ = client.await;
        let _ = tcp_task.await;
    }
}
