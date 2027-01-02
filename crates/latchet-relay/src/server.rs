// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The relay itself: a reuse port group of UDP sockets, one optional TCP/TLS
//! listener and the state machine that authenticates nodes and forwards opaque
//! payloads. One forwarding task runs per CPU and the kernel gives each source
//! address to exactly one socket of the group, so a session's datagrams always
//! reach the same task.
//!
//! The forwarding path is allocation free. A SEND message already has the
//! layout "0x26 || dst[32] || payload" and the RECV message that carries it on
//! is "0x27 || src[32] || payload", so the relay overwrites the type byte and
//! the destination with the sender's key and sends the buffer it was given. It
//! never looks at the payload and never keeps a copy of it.
//!
//! Everything that runs before an AUTH is deliberately incapable of storing
//! per-client state: the cookie is a keyed hash recomputed from the AUTH, and
//! what is kept before authentication is the fixed capacity source address
//! limiter and, for open fallback connections only, a count per source.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use latchet_core::tls::server_config_relay_fallback;
use latchet_proto::identity::NodeId;
use latchet_proto::ip::{source_prefix, EndpointAddr};
use latchet_proto::limits::{MAX_LINK_PROBE_LEN, MAX_RELAY_DATAGRAM, MAX_RELAY_TCP_MESSAGE};
use latchet_proto::relay::{
    auth_ok_signing_input, relay_wire_id, AuthErr, AuthErrCode, AuthOk, KeepaliveAck, NatProbeEcho,
    Nonce, PeerGone, RelayMessage, RelayWireId, Send as RelaySend, NONCE_LEN,
};
use latchet_proto::relay_stats::RelayStatsSnapshot;
use latchet_proto::routing_table::RoutingTable;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::auth::Authenticator;
use crate::clock::Clock;
use crate::config::{RelayConfig, RelayLimits, SESSION_EXPIRY_SECS};
use crate::error::RelayError;
use crate::limit::{DemandTable, NetworkTable, PreAuthLimiter, RelayPairTable, TotalByteLimiter};
use crate::link::LinkTable;
use crate::multihop::{
    build_stats_snapshot, dispatch_multihop_or_link, poll_routing_table, run_links,
    MultihopCounters, TableStore,
};
use crate::nat_probe::NatProbes;
use crate::session::{
    Frame, Inserted, OutQueue, Outbound, Session, SessionTable, SourceAddr, Transport,
};
use crate::stats_socket::{bind_stats_socket, serve_stats_socket};

/// How long a TLS handshake on the fallback listener may take.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a fallback connection may go without progress before the relay
/// gives up on it when it has no session.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a fallback connection has to authenticate, whatever it sends.
const TCP_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Unauthenticated fallback connections one source may hold once slots are scarce.
const MAX_UNPROVEN_PER_SOURCE: usize = 32;
/// Pause after a failed accept.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(50);
/// Receive batches one forwarding task handles before it lets other tasks run.
const BATCHES_PER_TURN: usize = 64;
/// How long one frame may wait for a peer that does not read.
const TCP_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How often session expiry and limiter pruning run.
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_millis(500);

/// How many forwarding tasks a relay starts, at most.
///
/// Each task owns a UDP socket and a receive slab, so the count is bounded even
/// on a host that reports hundreds of CPUs. Beyond a few dozen cores the shared
/// session table, not the number of syscall loops, is what a relay costs.
const MAX_FORWARD_WORKERS: usize = 32;

/// How many forwarding tasks to start: one per CPU the host gives us.
fn forward_workers() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .clamp(1, MAX_FORWARD_WORKERS)
}

/// How many outbound frames one TCP session may have waiting.
///
/// Sixteen frames of at most 1400 bytes is about 22 KiB per fallback
/// connection. Beyond that the relay drops, because buffering for a slow peer
/// would let one peer grow the relay's memory.
const TCP_QUEUE_FRAMES: usize = 16;

/// Upper bound on bytes drained into one coalesced TCP write batch.
const TCP_WRITE_BATCH_CAP: usize = TCP_QUEUE_FRAMES * (MAX_RELAY_TCP_MESSAGE + 2);

/// What the transport loop must do after one inbound message.
pub(crate) enum Next {
    /// Nothing: no reply is due, or the reply was queued already.
    Nothing,
    /// Send these bytes back to the sender on its own transport.
    Reply(Vec<u8>),
    /// Send a contiguous slice of the inbound receive buffer to this UDP address.
    ForwardSlice {
        to: SocketAddr,
        start: usize,
        end: usize,
    },
    /// Send a newly built envelope (used when entry encapsulation expands headers).
    ForwardOwned { to: SocketAddr, datagram: Vec<u8> },
}

/// Receive buffer upper bound across node messages, transit envelopes, and padded MTU probes.
const MAX_INBOUND_MESSAGE: usize = MAX_LINK_PROBE_LEN;

/// Multihop rejection counters for the running relay.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MultihopDrops {
    /// Valid envelopes rejected because multihop forwarding is not configured.
    pub multihop_unsupported: u64,
    /// `MULTIHOP_SEND` rejected because ticket lacks `mh` or network is outside `share`.
    pub multihop_not_offered: u64,
    /// Multihop frame dropped because no healthy route or valid table existed.
    pub multihop_no_route: u64,
    /// Transit envelopes with nothing left in their hop budget.
    pub hops_exhausted: u64,
    /// Transit envelopes declaring more hops than the protocol allows.
    pub hop_limit_exceeded: u64,
    /// `TRANSIT` dropped at exit because destination session network disagreed.
    pub network_mismatch: u64,
    /// Neighbor links excluded after failing bidirectional MTU probes.
    pub mtu_insufficient: u64,
    /// Multihop frames dropped after exceeding a per-relay-pair forwarding bucket.
    pub pair_rate_limited: u64,
}

/// Everything a task needs to handle one message.
pub(crate) struct RelayInner {
    /// The forwarding sockets, one per forwarding task.
    ///
    /// They are a `SO_REUSEPORT` group, so the kernel pins every source address
    /// to one of them and a session's datagrams always reach the same task. A
    /// host without reuse port groups binds one socket, which is the single
    /// forwarding task the relay used to have.
    pub(crate) udp: Vec<Arc<UdpSocket>>,
    pub(crate) auth: Arc<Authenticator>,
    pub(crate) signer: ring::signature::Ed25519KeyPair,
    pub(crate) relay_key: NodeId,
    pub(crate) wire_id: RelayWireId,
    pub(crate) multihop_enabled: bool,
    pub(crate) multihop: MultihopCounters,
    pub(crate) tables: Mutex<TableStore>,
    pub(crate) links: Mutex<LinkTable>,
    pub(crate) routing_table_rejections: AtomicU64,
    pub(crate) routing_table_expirations: AtomicU64,
    pub(crate) reload_notify: Notify,
    pub(crate) link_notify: Notify,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) limits: RelayLimits,
    pub(crate) state: Mutex<State>,
    pub(crate) shutdown: watch::Receiver<bool>,
    pub(crate) expiry_ms: u64,
    pub(crate) tcp_connections: Arc<AtomicUsize>,
    /// Fallback connections per source prefix that have not authenticated.
    unproven: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

pub(crate) struct State {
    pub(crate) sessions: SessionTable,
    pub(crate) preauth: PreAuthLimiter,
    /// Per-network admission and byte budgets. Created only after AUTH.
    pub(crate) networks: NetworkTable,
    /// The whole-relay byte budget, when one is configured.
    pub(crate) total: TotalByteLimiter,
    /// Delayed NAT probe echoes asked for by authenticated sessions.
    pub(crate) probes: NatProbes,
    /// Bounded per-`(src_relay, dst_relay)` multihop rate limits and counters.
    pub(crate) pair_limits: RelayPairTable,
    /// Bounded inter-relay multihop demand counters by `(exit, service_class)`.
    pub(crate) demand: DemandTable,
}

impl RelayInner {
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A panic in a handler must not stop the relay forever. The state is
        // plain data that stays consistent across a push or a pop, so the
        // poisoned guard is reused instead of panicking on every later message.
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Builds a read-only aggregate statistics snapshot without exposing
    /// client node identities, session addresses, or payload bytes.
    fn stats_snapshot(&self, relay_key: NodeId) -> RelayStatsSnapshot {
        build_stats_snapshot(self, relay_key)
    }

    /// Removes the session of a fallback connection that has ended.
    fn remove_connection_session(&self, key: &SourceAddr, queue: &Arc<OutQueue>) {
        let mut state = self.lock();
        let belongs = state
            .sessions
            .get(key)
            .map(|session| match session.outbound() {
                Outbound::Tcp(existing) => Arc::ptr_eq(existing, queue),
                Outbound::Udp => false,
            })
            .unwrap_or(false);
        if belongs {
            if let Some(session) = state.sessions.remove(key) {
                close_outbound(&session);
            }
        }
    }
}

/// Keeps the fallback connection counter accurate when a connection task ends.
struct ConnectionGuard {
    count: Arc<AtomicUsize>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A running relay.
pub struct Relay {
    inner: Arc<RelayInner>,
    udp_address: SocketAddr,
    tcp_address: Option<SocketAddr>,
    stats_socket: Option<PathBuf>,
    relay_key: NodeId,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Relay {
    /// Binds the listeners and starts forwarding.
    ///
    /// The UDP socket is bound first. The TCP/TLS listener is bound when the
    /// configuration asks for one, and a failure to bind either address is
    /// returned instead of leaving a half running relay behind.
    pub async fn bind(config: RelayConfig) -> Result<Self, RelayError> {
        config.validate()?;
        let relay_key = config.relay_key();
        let auth = Arc::new(Authenticator::with_pool(
            config.server_keys.clone(),
            relay_key,
            config.pool,
        )?);

        // A wildcard IPv4 listen address means every address of this host, so
        // the relay also answers on IPv6 where the host has it. The v6-only
        // option is cleared by the binder, and a host without IPv6 falls back
        // to the plain IPv4 bind.
        //
        // The sockets are a reuse port group: the kernel pins each source
        // address to one socket, so every session keeps arriving at one
        // forwarding task and the tasks need no lock between them.
        let udp = latchet_core::transport::bind_udp_group(config.listen, forward_workers())
            .await
            .map_err(|source| RelayError::Bind {
                addr: config.listen,
                source,
            })?;
        let udp_address = udp
            .first()
            .ok_or_else(|| RelayError::LocalAddr(io::Error::other("the relay bound no socket")))?
            .local_addr()
            .map_err(RelayError::LocalAddr)?;

        let multihop_enabled = config.routing_table.is_some();
        let poll_interval = config.routing_table_poll_interval;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let forward_limits = config.limits.to_forward_limits();
        let inner = Arc::new(RelayInner {
            udp: udp.into_iter().map(Arc::new).collect(),
            auth,
            signer: ring::signature::Ed25519KeyPair::from_seed_unchecked(
                config.identity.to_seed().as_slice(),
            )
            .map_err(|_| RelayError::Config("invalid relay signing key"))?,
            relay_key,
            wire_id: relay_wire_id(relay_key),
            multihop_enabled,
            multihop: MultihopCounters::default(),
            tables: Mutex::new(TableStore::default()),
            links: Mutex::new(LinkTable::new(relay_key)),
            routing_table_rejections: AtomicU64::new(0),
            routing_table_expirations: AtomicU64::new(0),
            reload_notify: Notify::new(),
            link_notify: Notify::new(),
            clock: Arc::clone(&config.clock),
            limits: config.limits,
            state: Mutex::new(State {
                sessions: SessionTable::new(config.limits.max_sessions),
                preauth: PreAuthLimiter::new(forward_limits),
                networks: NetworkTable::new(forward_limits),
                total: TotalByteLimiter::new(forward_limits),
                probes: NatProbes::default(),
                pair_limits: RelayPairTable::new(config.limits),
                demand: DemandTable::default(),
            }),
            shutdown: shutdown_rx,
            expiry_ms: SESSION_EXPIRY_SECS * 1000,
            tcp_connections: Arc::new(AtomicUsize::new(0)),
            unproven: Arc::default(),
        });

        let mut tasks = Vec::with_capacity(inner.udp.len() + 3);
        for socket in &inner.udp {
            tasks.push(tokio::spawn(run_udp(
                Arc::clone(&inner),
                Arc::clone(socket),
            )));
        }

        let tcp_address = match config.tcp_listen {
            Some(address) => {
                let listener =
                    latchet_core::transport::bind_tcp(address)
                        .await
                        .map_err(|source| RelayError::Bind {
                            addr: address,
                            source,
                        })?;
                let bound = listener.local_addr().map_err(RelayError::LocalAddr)?;
                let mut server_config = server_config_relay_fallback(&config.identity)?;
                // The fallback offers TLS 1.3 only and no session resumption, so
                // a reconnecting node always does a full handshake against the
                // pinned relay key instead of resuming a ticket-only session.
                server_config.send_tls13_tickets = 0;
                let acceptor = TlsAcceptor::from(Arc::new(server_config));
                tasks.push(tokio::spawn(run_tcp_accept(
                    Arc::clone(&inner),
                    listener,
                    acceptor,
                )));
                Some(bound)
            }
            None => None,
        };

        let stats_socket = match config.stats_socket {
            Some(path) => {
                let listener = bind_stats_socket(&path)?;
                let inner_for_stats = Arc::clone(&inner);
                let shutdown_for_stats = inner.shutdown.clone();
                tasks.push(tokio::spawn(serve_stats_socket(
                    listener,
                    path.clone(),
                    move || inner_for_stats.stats_snapshot(relay_key),
                    shutdown_for_stats,
                )));
                Some(path)
            }
            None => None,
        };
        if let Some(path) = config.routing_table {
            tasks.push(tokio::spawn(poll_routing_table(
                Arc::clone(&inner),
                path,
                relay_key,
                poll_interval,
            )));
            tasks.push(tokio::spawn(run_links(Arc::clone(&inner))));
        }
        tasks.push(tokio::spawn(run_housekeeping(Arc::clone(&inner))));
        info!(
            udp = %udp_address,
            tcp = ?tcp_address,
            relay_key = %relay_key.to_hex(),
            "relay listening"
        );
        Ok(Self {
            inner,
            udp_address,
            tcp_address,
            stats_socket,
            relay_key,
            shutdown: shutdown_tx,
            tasks,
        })
    }

    /// The address the UDP listener is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.udp_address
    }

    /// The address the TCP/TLS listener is bound to, when there is one.
    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_address
    }

    /// Returns the current unexpired, locally verified route table, if present.
    pub fn routing_table(&self) -> Option<Arc<RoutingTable>> {
        let now = self.inner.clock.unix_secs();
        let tables = self.inner.tables.lock().unwrap_or_else(|e| e.into_inner());
        tables.active_unexpired(now)
    }

    /// Requests an immediate routing table poll/reload cycle if configured.
    pub fn trigger_routing_table_reload(&self) {
        self.inner.reload_notify.notify_one();
    }

    /// Returns how many invalid or unreadable routing table updates were rejected.
    pub fn routing_table_rejections(&self) -> u64 {
        self.inner.routing_table_rejections.load(Ordering::Relaxed)
    }

    /// Returns how many times an active routing table expired during operation.
    pub fn routing_table_expirations(&self) -> u64 {
        self.inner.routing_table_expirations.load(Ordering::Relaxed)
    }

    /// Reads the process-local multihop rejection counters.
    pub fn multihop_drops(&self) -> MultihopDrops {
        self.inner.multihop.to_drops()
    }

    /// Reads the current aggregate relay statistics snapshot.
    pub fn stats_snapshot(&self) -> RelayStatsSnapshot {
        self.inner.stats_snapshot(self.relay_key)
    }

    /// How many sessions the relay holds right now.
    ///
    /// The table is shared with the forwarding tasks, so this takes the state
    /// lock; administration reads it, the datagram path never does.
    pub fn session_count(&self) -> usize {
        self.inner.lock().sessions.len()
    }

    /// Serves one TLS fallback connection that someone else accepted.
    ///
    /// A relay embedded in a single-port server does not own its TCP listener:
    /// the server demultiplexes by ALPN and hands the relay profile here. The
    /// connection then behaves exactly like one accepted by the relay itself,
    /// including the connection cap and the session bookkeeping.
    pub async fn serve_fallback(
        &self,
        stream: tokio_rustls::server::TlsStream<TcpStream>,
        peer: SocketAddr,
    ) {
        let peer = canonical_peer(peer);
        let inner = Arc::clone(&self.inner);
        let Some((_guard, unproven)) = admit_connection(&inner, peer) else {
            return;
        };
        run_tcp_session(inner, stream, peer, unproven).await;
    }

    /// This relay's public key.
    pub fn key(&self) -> NodeId {
        self.relay_key
    }

    /// The server keys tickets are verified with right now.
    pub fn server_keys(&self) -> Vec<NodeId> {
        self.inner.auth.server_keys()
    }

    /// Replaces the trusted server keys.
    ///
    /// The embedded relay follows a server key rotation through this: the next
    /// key is trusted as soon as it is announced, and the previous one is
    /// dropped after the protocol's grace period. A standalone relay never calls
    /// it, so its configured list stays fixed.
    pub fn set_server_keys(&self, server_keys: Vec<NodeId>) -> Result<(), RelayError> {
        self.inner
            .auth
            .set_server_keys(server_keys)
            .map_err(RelayError::from)
    }

    /// A handle that stops the relay from another task.
    pub fn shutdown_handle(&self) -> RelayShutdown {
        RelayShutdown {
            shutdown: self.shutdown.clone(),
        }
    }

    /// Stops the listeners and waits for them to finish.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        for task in self.tasks.drain(..) {
            if let Err(error) = task.await {
                warn!(%error, "a relay task ended unexpectedly");
            }
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
        if let Some(path) = self.stats_socket.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// A copyable handle that stops a relay.
#[derive(Clone, Debug)]
pub struct RelayShutdown {
    shutdown: watch::Sender<bool>,
}

impl RelayShutdown {
    /// Asks the relay to stop.
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }
}

/// Resolves when the relay has been asked to stop.
pub(crate) async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

/// Runs one forwarding task for one socket of the reuse port group.
async fn run_udp(inner: Arc<RelayInner>, udp: Arc<UdpSocket>) {
    if latchet_sys::batching_supported() {
        run_udp_batched(inner, udp).await;
    } else {
        run_udp_one_by_one(inner, udp).await;
    }
}

/// Batched UDP path: `recvmmsg` and `sendmmsg` move a burst of datagrams with
/// one syscall each, which is where a relay spends most of its time.
async fn run_udp_batched(inner: Arc<RelayInner>, udp: Arc<UdpSocket>) {
    let max_len = MAX_INBOUND_MESSAGE + 1;
    let batch_size = latchet_sys::MAX_BATCH;
    // The slab and the outbox are allocated when this socket first has
    // something to forward: a relay with more forwarding tasks than traffic
    // does not pay for the ones that never see a datagram.
    let mut buffer: Vec<u8> = Vec::new();
    let mut outbox: Vec<(usize, usize, SocketAddr)> = Vec::new();
    let mut owned_outbox: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
    let fd = latchet_sys::socket_of(udp.as_ref());
    let is_ipv6 = socket_is_ipv6(&udp);
    let mut shutdown = inner.shutdown.clone();
    loop {
        tokio::select! {
            _ = stopped(&mut shutdown) => break,
            ready = udp.readable() => {
                if ready.is_err() {
                    break;
                }
                if buffer.is_empty() {
                    buffer = vec![0u8; batch_size * max_len];
                }
                let mut batches = 0;
                while let Ok(batch) = udp.try_io(Interest::READABLE, || {
                    latchet_sys::recv_batch(fd, &mut buffer, batch_size, max_len)
                        .map_err(udp_error_to_io)
                }) {
                    if batch.is_empty() {
                        break;
                    }
                    outbox.clear();
                    owned_outbox.clear();
                    for datagram in batch {
                        if datagram.len == 0 || datagram.len > MAX_INBOUND_MESSAGE {
                            debug!(len = datagram.len, "relay dropped an out of range datagram");
                            continue;
                        }
                        let slice = &mut buffer[datagram.offset..datagram.offset + datagram.len];
                        let source = canonical_peer(datagram.addr);
                        match handle_message(&inner, slice, source, Transport::Udp, None) {
                            Next::Nothing => {}
                            Next::Reply(reply) => {
                                // Defer reply sends until after the zero-copy
                                // forwarding batch is flushed so a reply syscall
                                // never stalls queued forwards.
                                owned_outbox.push((reply, source));
                            }
                            Next::ForwardSlice { to, start, end } => {
                                // The header of the message was rewritten in
                                // place, so the datagram can go out straight from
                                // the receive slab: the outbox keeps its offset,
                                // and nothing is copied. The slab is not touched
                                // again until the next receive, after the flush.
                                outbox.push((datagram.offset + start, end - start, to));
                            }
                            Next::ForwardOwned { to, datagram } => {
                                owned_outbox.push((datagram, to));
                            }
                        }
                    }
                    flush_udp_batch(&udp, is_ipv6, fd, &buffer, &outbox).await;
                    for (datagram, to) in owned_outbox.drain(..) {
                        let _ = udp.send_to(&datagram, udp_target(is_ipv6, to)).await;
                    }
                    // Nothing above has to wait, so a socket that never runs dry
                    // would keep every other task on this thread from running.
                    batches += 1;
                    if batches == BATCHES_PER_TURN {
                        tokio::task::yield_now().await;
                        break;
                    }
                }
            }
        }
    }
}

/// Writes one batch, falling back to plain sends for whatever is left when the
/// batched syscall cannot take it.
async fn flush_udp_batch(
    udp: &UdpSocket,
    is_ipv6: bool,
    fd: latchet_sys::RawSocket,
    buffer: &[u8],
    outbox: &[(usize, usize, SocketAddr)],
) {
    if outbox.is_empty() {
        return;
    }
    let datagrams: Vec<(&[u8], SocketAddr)> = outbox
        .iter()
        .map(|(offset, len, address)| {
            (
                &buffer[*offset..*offset + *len],
                udp_target(is_ipv6, *address),
            )
        })
        .collect();
    let mut sent = 0usize;
    while sent < datagrams.len() {
        let rest = &datagrams[sent..];
        match udp.try_io(Interest::WRITABLE, || {
            latchet_sys::send_batch(fd, rest).map_err(udp_error_to_io)
        }) {
            Ok(0) => break,
            Ok(count) => sent += count,
            Err(_) => {
                // One destination the kernel refuses must not cost the others
                // their datagrams.
                for (payload, address) in rest {
                    let _ = udp.send_to(payload, *address).await;
                }
                return;
            }
        }
    }
}

fn udp_error_to_io(error: latchet_sys::UdpError) -> io::Error {
    match error {
        latchet_sys::UdpError::WouldBlock => io::Error::from(io::ErrorKind::WouldBlock),
        latchet_sys::UdpError::Unsupported => {
            io::Error::new(io::ErrorKind::Unsupported, "unsupported on this platform")
        }
        latchet_sys::UdpError::Io(error) => error,
    }
}

/// Portable UDP path: one datagram per syscall.
async fn run_udp_one_by_one(inner: Arc<RelayInner>, udp: Arc<UdpSocket>) {
    // One byte more than the protocol limit so that an oversized datagram is
    // recognised instead of being silently truncated into a valid one.
    let mut buffer = [0u8; MAX_INBOUND_MESSAGE + 1];
    let is_ipv6 = socket_is_ipv6(&udp);
    let mut shutdown = inner.shutdown.clone();
    loop {
        tokio::select! {
            _ = stopped(&mut shutdown) => break,
            received = udp.recv_from(&mut buffer) => {
                let Ok((len, source)) = received else {
                    continue;
                };
                if len == 0 || len > MAX_INBOUND_MESSAGE {
                    debug!(%source, len, "relay dropped an out of range datagram");
                    continue;
                }
                let source = canonical_peer(source);
                match handle_message(&inner, &mut buffer[..len], source, Transport::Udp, None) {
                    Next::Nothing => {}
                    Next::Reply(reply) => {
                        let _ = udp.send_to(&reply, udp_target(is_ipv6, source)).await;
                    }
                    Next::ForwardSlice { to, start, end } => {
                        let _ = udp.send_to(&buffer[start..end], udp_target(is_ipv6, to)).await;
                    }
                    Next::ForwardOwned { to, datagram } => {
                        let _ = udp.send_to(&datagram, udp_target(is_ipv6, to)).await;
                    }
                }
            }
        }
    }
}

async fn run_tcp_accept(inner: Arc<RelayInner>, listener: TcpListener, acceptor: TlsAcceptor) {
    let mut shutdown = inner.shutdown.clone();
    loop {
        tokio::select! {
            _ = stopped(&mut shutdown) => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        // Out of descriptors leaves the listener readable: without
                        // a pause this loop would take a whole core.
                        warn!(%error, "relay fallback accept failed");
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        continue;
                    }
                };
                let peer = canonical_peer(peer);
                let Some((guard, unproven)) = admit_connection(&inner, peer) else {
                    drop(stream);
                    continue;
                };
                let inner = Arc::clone(&inner);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _guard = guard;
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => run_tcp_session(inner, tls, peer, unproven).await,
                        Ok(Err(error)) => debug!(%peer, %error, "relay tls handshake failed"),
                        Err(_) => debug!(%peer, "relay tls handshake timed out"),
                    }
                });
            }
        }
    }
}

type FallbackStream = tokio_rustls::server::TlsStream<TcpStream>;

/// A fallback connection's place under its source's share, given up when it
/// authenticates or ends.
struct Unproven {
    held: Arc<Mutex<HashMap<IpAddr, usize>>>,
    source: IpAddr,
}

impl Drop for Unproven {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = held.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.source);
            }
        }
    }
}

/// Takes a slot for one fallback connection. Once half of the slots are taken,
/// one source may hold only a few that have not authenticated, so that it
/// cannot keep everybody else out by opening connections and saying nothing.
fn admit_connection(inner: &RelayInner, peer: SocketAddr) -> Option<(ConnectionGuard, Unproven)> {
    let max = inner.limits.max_tcp_connections;
    let count = inner.tcp_connections.fetch_add(1, Ordering::AcqRel) + 1;
    let guard = ConnectionGuard {
        count: Arc::clone(&inner.tcp_connections),
    };
    if count > max {
        debug!(%peer, "relay refused a fallback connection above the limit");
        return None;
    }
    let source = source_prefix(peer.ip());
    let mut held = inner.unproven.lock().unwrap_or_else(|e| e.into_inner());
    let waiting = held.entry(source).or_default();
    if count > max / 2 && *waiting >= MAX_UNPROVEN_PER_SOURCE {
        debug!(%peer, "relay refused a fallback connection above the share of its source");
        return None;
    }
    *waiting += 1;
    let unproven = Unproven {
        held: Arc::clone(&inner.unproven),
        source,
    };
    Some((guard, unproven))
}

async fn run_tcp_session(
    inner: Arc<RelayInner>,
    stream: FallbackStream,
    peer: SocketAddr,
    unproven: Unproven,
) {
    // The fallback frames are only defined under the relay ALPN; a client that
    // negotiated nothing does not speak them.
    if stream.get_ref().1.alpn_protocol() != Some(latchet_proto::naming::RELAY_ALPN) {
        debug!(%peer, "relay fallback connection without the relay ALPN closed");
        return;
    }
    let key = SourceAddr::tcp(peer);
    let queue = Arc::new(OutQueue::new(TCP_QUEUE_FRAMES));
    let (read_half, write_half) = tokio::io::split(stream);
    let writer = tokio::spawn(write_frames(
        inner.shutdown.clone(),
        write_half,
        Arc::clone(&queue),
    ));
    let unauthenticated = async {
        tokio::time::sleep(TCP_AUTH_TIMEOUT).await;
        if inner.lock().sessions.get(&key).is_some() {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = read_frames(Arc::clone(&inner), read_half, peer, &queue, unproven) => {}
        _ = unauthenticated => {
            debug!(%peer, "relay closed a fallback connection that did not authenticate");
        }
    }
    // A session must not outlive its connection: close the queue so the writer
    // stops and the reader that may still be waiting wakes up.
    queue.close();
    inner.remove_connection_session(&key, &queue);
    let _ = writer.await;
}

async fn read_frames(
    inner: Arc<RelayInner>,
    mut reader: tokio::io::ReadHalf<FallbackStream>,
    peer: SocketAddr,
    queue: &Arc<OutQueue>,
    unproven: Unproven,
) {
    let key = SourceAddr::tcp(peer);
    let mut unproven = Some(unproven);
    let mut length = [0u8; 2];
    let mut filled: usize;
    let mut message = vec![0u8; 0];
    let is_ipv6 = socket_is_ipv6(&inner.udp[0]);
    let mut shutdown = inner.shutdown.clone();
    loop {
        if queue.is_closed() {
            return;
        }
        filled = 0;
        // A frame that has not started arriving within the idle timeout cannot
        // belong to an authenticated session: those are closed by expiry, and
        // the queue close wakes this loop. Without the timeout an unauthenticated
        // peer could hold a connection and a task forever with one TLS frame.
        let ready = tokio::time::timeout(
            TCP_IDLE_TIMEOUT,
            read_into(&mut reader, &mut length, &mut filled, &mut shutdown, queue),
        )
        .await;
        match ready {
            Ok(Outcome::Complete) => {}
            Ok(Outcome::Closed) => return,
            Err(_) => {
                let connected = {
                    let state = inner.lock();
                    state.sessions.get(&key).is_some()
                };
                if !connected {
                    debug!(%peer, "relay closed an idle unauthenticated fallback connection");
                    return;
                }
                continue;
            }
        }
        let declared = usize::from(u16::from_be_bytes(length));
        if declared == 0 || declared > MAX_RELAY_TCP_MESSAGE {
            debug!(%peer, declared, "relay closed a fallback connection on a bad frame length");
            return;
        }
        message.resize(declared, 0);
        filled = 0;
        let ready = tokio::time::timeout(
            TCP_IDLE_TIMEOUT,
            read_into(&mut reader, &mut message, &mut filled, &mut shutdown, queue),
        )
        .await;
        match ready {
            Ok(Outcome::Complete) => {}
            Ok(Outcome::Closed) | Err(_) => return,
        }
        let next = handle_message(&inner, &mut message, peer, Transport::Tcp, Some(queue));
        if unproven.is_some() && inner.lock().sessions.get(&key).is_some() {
            unproven = None;
        }
        match next {
            Next::Nothing => {}
            Next::Reply(reply) => {
                if let Some(frame) = Frame::from_message(&reply) {
                    queue.push(frame);
                }
            }
            Next::ForwardSlice { to, start, end } => {
                // A fallback connection sends through the first forwarding
                // socket: any socket of the group reaches the same peers, and
                // the destination's own replies are still pinned to the socket
                // that carries its session.
                let udp = &inner.udp[0];
                let _ = udp
                    .send_to(&message[start..end], udp_target(is_ipv6, to))
                    .await;
            }
            Next::ForwardOwned { to, datagram } => {
                let udp = &inner.udp[0];
                let _ = udp.send_to(&datagram, udp_target(is_ipv6, to)).await;
            }
        }
    }
}

enum Outcome {
    Complete,
    Closed,
}

/// Reads until the buffer is full, keeping partial progress in "filled" so
/// that cancelling this future (the idle timeout does) never loses bytes.
async fn read_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    filled: &mut usize,
    shutdown: &mut watch::Receiver<bool>,
    queue: &OutQueue,
) -> Outcome {
    while *filled < buffer.len() {
        tokio::select! {
            _ = stopped(shutdown) => return Outcome::Closed,
            _ = queue.closed() => return Outcome::Closed,
            read = reader.read(&mut buffer[*filled..]) => {
                match read {
                    Ok(0) => return Outcome::Closed,
                    Ok(count) => *filled += count,
                    Err(_) => return Outcome::Closed,
                }
            }
        }
    }
    Outcome::Complete
}

async fn write_frames<W: AsyncWrite + Unpin>(
    mut shutdown: watch::Receiver<bool>,
    mut writer: W,
    queue: Arc<OutQueue>,
) {
    loop {
        let mut batch = Vec::new();
        let count = tokio::select! {
            _ = stopped(&mut shutdown) => break,
            count = queue.drain_into(&mut batch, TCP_WRITE_BATCH_CAP) => count,
        };
        if count == 0 {
            break;
        }
        let written = tokio::time::timeout(TCP_WRITE_TIMEOUT, writer.write_all(&batch));
        if !matches!(written.await, Ok(Ok(()))) {
            break;
        }
    }
    queue.close();
    let _ = tokio::time::timeout(TCP_WRITE_TIMEOUT, writer.shutdown()).await;
}

async fn run_housekeeping(inner: Arc<RelayInner>) {
    let mut ticker = tokio::time::interval(HOUSEKEEPING_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = inner.shutdown.clone();
    loop {
        tokio::select! {
            _ = stopped(&mut shutdown) => break,
            _ = ticker.tick() => {
                let now_ms = inner.clock.now_millis();
                let unix_secs = inner.clock.unix_secs();
                let (expired, due) = {
                    let mut state = inner.lock();
                    let expired = state.sessions.expire(now_ms, inner.expiry_ms, unix_secs);
                    let state = &mut *state;
                    state
                        .networks
                        .prune(now_ms, |net| state.sessions.count_in_net(net) > 0);
                    state.preauth.expire(now_ms);
                    let due = state.probes.take_due(now_ms);
                    // An echo goes out only while the session that asked for it
                    // still exists.
                    let due = due
                        .into_iter()
                        .filter(|due| state.sessions.get(&due.session).is_some())
                        .collect::<Vec<_>>();
                    (expired, due)
                };
                for session in &expired {
                    close_outbound(session);
                }
                if !expired.is_empty() {
                    debug!(count = expired.len(), "relay expired sessions");
                }
                send_nat_probe_echoes(&inner, &due).await;
            }
        }
    }
}

/// Sends due NAT probe echoes from the first forwarding socket.
async fn send_nat_probe_echoes(inner: &RelayInner, due: &[crate::nat_probe::Due]) {
    let Some(udp) = inner.udp.first() else {
        return;
    };
    let is_ipv6 = socket_is_ipv6(udp);
    let idle_secs = u16::try_from(inner.expiry_ms / 1000).unwrap_or(u16::MAX);
    for due in due {
        let echo = RelayMessage::NatProbeEcho(NatProbeEcho {
            nonce: due.nonce,
            session_idle_secs: idle_secs,
        });
        if let Ok(bytes) = echo.encode() {
            let _ = udp.send_to(&bytes, udp_target(is_ipv6, due.target)).await;
        }
    }
}

/// Closes the transport of a session that no longer exists.
pub(crate) fn close_outbound(session: &Session) {
    if let Outbound::Tcp(queue) = session.outbound() {
        queue.close();
    }
}

fn endpoint_of(address: SocketAddr) -> Option<EndpointAddr> {
    EndpointAddr::from_socket_addr(canonical_peer(address))
}

/// The address a peer really has.
///
/// A dual-stack socket reports an IPv4 peer as an IPv4-mapped IPv6 address.
/// Sessions, cookies and netmap comparisons all use the peer's own family, so
/// the mapping is undone as soon as a datagram or connection arrives.
fn canonical_peer(peer: SocketAddr) -> SocketAddr {
    crate::link::canonical_sockaddr(peer)
}

/// The address to hand the dual-stack socket for an outbound datagram.
///
/// The kernel takes a sockaddr of the socket's own family, so an IPv4
/// destination of a dual-stack socket has to be written as its IPv4-mapped
/// IPv6 form. Whether the socket is IPv6 is decided once when the forwarding
/// task starts: `local_addr` is a `getsockname` syscall, and one per forwarded
/// datagram would cost more than the forwarding itself.
pub(crate) fn udp_target(socket_is_ipv6: bool, address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(v4) if socket_is_ipv6 => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => address,
    }
}

/// True when this socket is the IPv6 (dual-stack) one.
pub(crate) fn socket_is_ipv6(udp: &UdpSocket) -> bool {
    matches!(udp.local_addr(), Ok(SocketAddr::V6(_)))
}

fn encode(message: RelayMessage) -> Next {
    match message.encode() {
        Ok(bytes) => Next::Reply(bytes),
        Err(_) => Next::Nothing,
    }
}

/// Whether a failed AUTH may spend the source's failure budget.
///
/// The cookie proves the source address is real. A packet that fails the cookie
/// check may be spoofed, so it must not lock the real client out of its own
/// budget.
fn records_auth_failure(code: AuthErrCode) -> bool {
    code != AuthErrCode::BadCookie
}

fn auth_error(nonce: Nonce, code: AuthErrCode) -> Next {
    encode(RelayMessage::AuthErr(AuthErr { nonce, code }))
}

/// Handles one inbound message.
///
/// The buffer always holds exactly one message; a forwarding message is
/// rewritten in place and reported as "Next::ForwardSlice".
fn handle_message(
    inner: &RelayInner,
    buffer: &mut [u8],
    source: SocketAddr,
    transport: Transport,
    tcp: Option<&Arc<OutQueue>>,
) -> Next {
    let Some(&kind) = buffer.first() else {
        return Next::Nothing;
    };
    let Some(observed) = endpoint_of(source) else {
        return Next::Nothing;
    };
    let now_ms = inner.clock.now_millis();
    let unix_secs = inner.clock.unix_secs();
    if let Some(next) = dispatch_multihop_or_link(
        inner, kind, buffer, source, observed, transport, now_ms, unix_secs,
    ) {
        return next;
    }
    if buffer.len() > MAX_RELAY_DATAGRAM {
        return Next::Nothing;
    }
    let key = SourceAddr::new(transport, source);
    let type_byte = buffer[0];
    match type_byte {
        latchet_proto::relay::RELAY_HELLO => {
            return handle_hello(inner, buffer, source, observed, key, now_ms, unix_secs);
        }
        latchet_proto::relay::RELAY_AUTH => {
            return handle_auth(
                inner, buffer, source, observed, key, now_ms, unix_secs, transport, tcp,
            );
        }
        _ => {}
    }
    let mut state = inner.lock();
    // A session that has outlived its timeout is removed before anything else,
    // so a message is never accepted on a session whose expiry has passed, even
    // when the housekeeping task has not run yet.
    if let Some(expired) = state
        .sessions
        .remove_expired(&key, now_ms, inner.expiry_ms, unix_secs)
    {
        close_outbound(&expired);
    }
    let State {
        sessions,
        preauth,
        networks,
        total,
        probes,
        ..
    } = &mut *state;

    if sessions.get(&key).is_some() {
        handle_session_message(
            inner, sessions, networks, total, probes, buffer, observed, key, now_ms, unix_secs,
        )
    } else {
        // Nothing here has proven the source address yet, so only the coarse
        // global bound is charged: an off-path spoofer must not be able to
        // empty a real client's per-source buckets.
        if !preauth.allow_unproven(now_ms) {
            debug!(?source, type_byte, "relay preauth: unproven datagram limit");
        }
        Next::Nothing
    }
}

enum AuthGate {
    Drop,
    BadCookie,
    Verify { preauth: bool },
}

enum InsertOutcome {
    Drop,
    RateLimited,
    Ok(NodeId),
}

fn handle_hello(
    inner: &RelayInner,
    buffer: &[u8],
    source: SocketAddr,
    observed: EndpointAddr,
    key: SourceAddr,
    now_ms: u64,
    unix_secs: u64,
) -> Next {
    let decoded = match RelayMessage::decode(buffer) {
        Ok(RelayMessage::Hello(hello)) => Some(hello),
        _ => None,
    };
    let allowed = {
        let mut state = inner.lock();
        if let Some(expired) =
            state
                .sessions
                .remove_expired(&key, now_ms, inner.expiry_ms, unix_secs)
        {
            close_outbound(&expired);
        }
        if let Some(session) = state.sessions.get_mut(&key) {
            session.touch(now_ms);
            if !session.rates_mut().allow_packet(now_ms, 0) {
                debug!(
                    node = %session.node().short(),
                    "relay dropped a message above the session packet limit"
                );
                false
            } else {
                true
            }
        } else if !state.preauth.allow_unproven(now_ms) {
            debug!(
                ?source,
                type_byte = latchet_proto::relay::RELAY_HELLO,
                "relay preauth: unproven datagram limit"
            );
            false
        } else {
            true
        }
    };
    if !allowed {
        return Next::Nothing;
    }
    let Some(hello) = decoded else {
        debug!(
            ?source,
            len = buffer.len(),
            "relay preauth: undecodable HELLO"
        );
        return Next::Nothing;
    };
    // The answer is a stateless cookie; it costs no per-source state and does
    // not need the global state lock.
    encode(RelayMessage::Challenge(
        inner.auth.challenge(observed, hello, unix_secs),
    ))
}

#[allow(clippy::too_many_arguments)]
fn handle_auth(
    inner: &RelayInner,
    buffer: &[u8],
    source: SocketAddr,
    observed: EndpointAddr,
    key: SourceAddr,
    now_ms: u64,
    unix_secs: u64,
    transport: Transport,
    tcp: Option<&Arc<OutQueue>>,
) -> Next {
    // Decode and check the stateless cookie outside the state lock so only a
    // source that proved its address can spend per-source or session auth
    // budgets. Undecodable AUTH messages still charge the packet budget below.
    let decoded = match RelayMessage::decode(buffer) {
        Ok(RelayMessage::Auth(auth)) => {
            let cookie_ok = inner.auth.cookie_proven(observed, &auth, unix_secs);
            Some((auth, cookie_ok))
        }
        _ => None,
    };

    let gate = {
        let mut state = inner.lock();
        if let Some(expired) =
            state
                .sessions
                .remove_expired(&key, now_ms, inner.expiry_ms, unix_secs)
        {
            close_outbound(&expired);
        }
        if let Some(session) = state.sessions.get_mut(&key) {
            session.touch(now_ms);
            if !session.rates_mut().allow_packet(now_ms, 0) {
                debug!(
                    node = %session.node().short(),
                    "relay dropped a message above the session packet limit"
                );
                AuthGate::Drop
            } else {
                match decoded.as_ref() {
                    None => AuthGate::Drop,
                    Some((_, false)) => AuthGate::BadCookie,
                    Some((_, true)) => {
                        if !session.rates_mut().allow_auth(now_ms) {
                            AuthGate::Drop
                        } else {
                            AuthGate::Verify { preauth: false }
                        }
                    }
                }
            }
        } else if !state.preauth.allow_unproven(now_ms) {
            debug!(
                ?source,
                type_byte = latchet_proto::relay::RELAY_AUTH,
                "relay preauth: unproven datagram limit"
            );
            AuthGate::Drop
        } else {
            match decoded.as_ref() {
                None => AuthGate::Drop,
                Some((_, false)) => AuthGate::BadCookie,
                Some((_, true)) => match state.preauth.entry(source.ip(), now_ms) {
                    None => {
                        debug!(?source, "relay preauth: no limiter entry");
                        AuthGate::Drop
                    }
                    Some(entry) => {
                        if !entry.take_datagram(now_ms) {
                            debug!(
                                ?source,
                                type_byte = latchet_proto::relay::RELAY_AUTH,
                                "relay preauth: datagram limit"
                            );
                            AuthGate::Drop
                        } else if !entry.auth_allowed(now_ms) {
                            AuthGate::Drop
                        } else {
                            AuthGate::Verify { preauth: true }
                        }
                    }
                },
            }
        }
    };

    let Some((auth, _)) = decoded else {
        return Next::Nothing;
    };
    let is_preauth = match gate {
        AuthGate::Drop => return Next::Nothing,
        AuthGate::BadCookie => return auth_error(auth.nonce, AuthErrCode::BadCookie),
        AuthGate::Verify { preauth } => preauth,
    };

    // Run both Ed25519 verifications outside the global state lock.
    let grant = match inner.auth.verify_after_cookie(&auth, unix_secs) {
        Ok(grant) => grant,
        Err(code) => {
            // Only a pre-auth source that answered the cookie challenge can be
            // locked out: a spoofed datagram must not spend the real client's
            // failure budget.
            if is_preauth && records_auth_failure(code) {
                let mut state = inner.lock();
                if let Some(entry) = state.preauth.entry(source.ip(), now_ms) {
                    entry.record_auth_failure(now_ms);
                }
            }
            return auth_error(auth.nonce, code);
        }
    };

    let outcome = {
        let mut state = inner.lock();
        // Check under the state lock so a concurrent connection teardown that
        // closed the queue and ran `remove_connection_session` cannot leave a
        // zombie session behind.
        if tcp.is_some_and(|queue| queue.is_closed()) {
            InsertOutcome::Drop
        } else {
            // Re-check expiry atomically in case the session expired while
            // verification ran unlocked.
            if let Some(expired) =
                state
                    .sessions
                    .remove_expired(&key, now_ms, inner.expiry_ms, unix_secs)
            {
                close_outbound(&expired);
            }
            let State {
                sessions, networks, ..
            } = &mut *state;
            insert_session(
                inner, sessions, networks, key, grant, now_ms, transport, tcp,
            )
        }
    };

    match outcome {
        InsertOutcome::Drop => Next::Nothing,
        InsertOutcome::RateLimited => auth_error(auth.nonce, AuthErrCode::RateLimited),
        InsertOutcome::Ok(node) => auth_ok(inner, node, auth.nonce, observed),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_send(
    inner: &RelayInner,
    sessions: &mut SessionTable,
    networks: &mut NetworkTable,
    total: &mut TotalByteLimiter,
    buffer: &mut [u8],
    key: SourceAddr,
    now_ms: u64,
    unix_secs: u64,
) -> Next {
    let len = buffer.len();
    let Ok((nonce, dst, payload)) = RelaySend::decode_parts(buffer) else {
        return Next::Nothing;
    };
    let payload_len = payload.len() as u64;
    let (node, net) = {
        let Some(session) = sessions.get_mut(&key) else {
            return Next::Nothing;
        };
        if !session.rates_mut().allow_bytes(now_ms, payload_len) {
            debug!(
                node = %session.node().short(),
                bytes = payload_len,
                "relay dropped a packet above the session byte limit"
            );
            return Next::Nothing;
        }
        (session.node(), session.net())
    };
    if !total.allow(now_ms, payload_len) || !networks.allow_bytes(net, now_ms, payload_len) {
        debug!(
            node = %node.short(),
            bytes = payload_len,
            "relay dropped a packet above a shared byte limit"
        );
        return Next::Nothing;
    }
    // Shares are looked up only after the network itself, so they cost
    // traffic inside one network nothing.
    let Some(destination) = sessions
        .address_of(net, dst)
        .or_else(|| sessions.foreign_address_of(&key, dst))
    else {
        return peer_gone(sessions, key, dst, nonce, now_ms);
    };
    if dst == node {
        return peer_gone(sessions, key, dst, nonce, now_ms);
    }
    if sessions
        .get(&destination)
        .is_some_and(|session| session.is_expired(now_ms, inner.expiry_ms, unix_secs))
    {
        if let Some(expired) = sessions.remove(&destination) {
            close_outbound(&expired);
        }
        debug!(%dst, "relay dropped a send to an expired session");
        return peer_gone(sessions, key, dst, nonce, now_ms);
    }
    let Some(destination_session) = sessions.get(&destination) else {
        debug!(%dst, "relay has no session for the destination of a send");
        return peer_gone(sessions, key, dst, nonce, now_ms);
    };
    let (udp, queue) = match destination_session.outbound() {
        Outbound::Udp => (true, None),
        Outbound::Tcp(queue) => (false, Some(Arc::clone(queue))),
    };
    // Turn the SEND header into a RECV header in place: the payload bytes are never copied.
    let frame = &mut buffer[NONCE_LEN..];
    frame[0] = latchet_proto::relay::RELAY_RECV;
    frame[1..33].copy_from_slice(node.as_bytes());
    networks.record_rx(net, now_ms, payload_len);
    if udp {
        networks.record_tx(net, now_ms, payload_len);
        Next::ForwardSlice {
            to: destination.address(),
            start: NONCE_LEN,
            end: len,
        }
    } else {
        if let Some(queue) = queue {
            if let Some(frame) = Frame::from_message(frame) {
                if queue.push(frame) {
                    networks.record_tx(net, now_ms, payload_len);
                }
            }
        }
        Next::Nothing
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_session_message(
    inner: &RelayInner,
    sessions: &mut SessionTable,
    networks: &mut NetworkTable,
    total: &mut TotalByteLimiter,
    probes: &mut NatProbes,
    buffer: &mut [u8],
    observed: EndpointAddr,
    key: SourceAddr,
    now_ms: u64,
    unix_secs: u64,
) -> Next {
    let type_byte = buffer[0];
    // Every message from an authenticated node costs one packet token. Without
    // this a node could make the relay verify signatures or answer control
    // messages far above its forwarding budget; with it, all post-authentication
    // work is bounded by the per-session packet rate and nothing else needs a
    // separate bucket.
    {
        let Some(session) = sessions.get_mut(&key) else {
            return Next::Nothing;
        };
        session.touch(now_ms);
        if !session.rates_mut().allow_packet(now_ms, 0) {
            debug!(
                node = %session.node().short(),
                "relay dropped a message above the session packet limit"
            );
            return Next::Nothing;
        }
    }
    match type_byte {
        latchet_proto::relay::RELAY_SEND => handle_send(
            inner, sessions, networks, total, buffer, key, now_ms, unix_secs,
        ),
        latchet_proto::relay::RELAY_KEEPALIVE => {
            let Ok(RelayMessage::Keepalive(nonce)) = RelayMessage::decode(buffer) else {
                return Next::Nothing;
            };
            if sessions.get(&key).is_none() {
                return Next::Nothing;
            }
            encode(RelayMessage::KeepaliveAck(KeepaliveAck {
                nonce,
                observed_addr: observed,
            }))
        }
        latchet_proto::relay::RELAY_NAT_PROBE => {
            let Ok(RelayMessage::NatProbe(probe)) = RelayMessage::decode(buffer) else {
                return Next::Nothing;
            };
            let target = probe.target.to_socket_addr();
            if let Err(reason) = probes.request(
                key,
                observed.to_socket_addr().ip(),
                target,
                probe.delay_secs,
                probe.nonce,
                now_ms,
            ) {
                debug!(?reason, "relay dropped a NAT probe request");
            }
            Next::Nothing
        }
        _ => Next::Nothing,
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_session(
    inner: &RelayInner,
    sessions: &mut SessionTable,
    networks: &mut NetworkTable,
    key: SourceAddr,
    grant: crate::auth::Grant,
    now_ms: u64,
    transport: Transport,
    tcp: Option<&Arc<OutQueue>>,
) -> InsertOutcome {
    let outbound = match transport {
        Transport::Udp => Outbound::Udp,
        Transport::Tcp => match tcp {
            Some(queue) => Outbound::Tcp(Arc::clone(queue)),
            None => return InsertOutcome::Drop,
        },
    };
    let keep = match &outbound {
        Outbound::Tcp(queue) => Some(Arc::clone(queue)),
        Outbound::Udp => None,
    };
    // Re-authentication of the same identity preserves the transport and rate limits.
    if let Some(existing) = sessions.get_mut(&key) {
        if existing.identity() == (grant.net, grant.node) {
            if grant.exp >= existing.expires_at() {
                existing.set_multihop(grant.mh, grant.cp);
            }
            existing.set_shared_into(grant.exp, grant.xn);
            existing.refresh(now_ms, grant.exp);
            debug!(
                node = %grant.node,
                source = ?key,
                expires_at = grant.exp,
                "relay session refreshed"
            );
            return InsertOutcome::Ok(grant.node);
        }
    }
    // The network comes from the ticket that just verified, so this is the
    // first moment the relay knows it. Admission is refused while the
    // network holds its configured session count, and the network table
    // itself is fixed size: a network beyond the capacity is refused rather
    // than evicting a live one.
    // A replacement of an existing session in this network adds no slot.
    let live_in_net = sessions.count_in_net(grant.net)
        - usize::from(
            sessions.address_of(grant.net, grant.node).is_some()
                || sessions
                    .get(&key)
                    .is_some_and(|session| session.net() == grant.net),
        );
    if !networks.allow_session(grant.net, live_in_net, now_ms) {
        debug!(
            node = %grant.node,
            net = ?grant.net,
            live = live_in_net,
            "relay refused AUTH above the per-network session limit"
        );
        return InsertOutcome::RateLimited;
    }
    let mut session = Session::new(
        grant.node,
        grant.net,
        now_ms,
        grant.exp,
        outbound,
        &inner.limits.to_forward_limits(),
    );
    session.set_multihop(grant.mh, grant.cp);
    session.set_shared_into(grant.exp, grant.xn);
    match sessions.insert(key, session) {
        Inserted::Full => InsertOutcome::RateLimited,
        Inserted::Ok(removed) => {
            for replaced in removed.into_iter().flatten() {
                // Re-authenticating on the same connection must not close it.
                let same_connection = match (replaced.outbound(), &keep) {
                    (Outbound::Tcp(old), Some(queue)) => Arc::ptr_eq(old, queue),
                    _ => false,
                };
                if !same_connection {
                    close_outbound(&replaced);
                }
            }
            debug!(
                node = %grant.node,
                source = ?key,
                "relay session authenticated"
            );
            InsertOutcome::Ok(grant.node)
        }
    }
}

fn auth_ok(inner: &RelayInner, node: NodeId, nonce: Nonce, observed_addr: EndpointAddr) -> Next {
    let keepalive_secs = inner.limits.keepalive_secs;
    let input = auth_ok_signing_input(
        nonce,
        node,
        inner.auth.relay_key(),
        observed_addr,
        keepalive_secs,
    );
    let mut signature = [0; 64];
    signature.copy_from_slice(inner.signer.sign(&input).as_ref());
    encode(RelayMessage::AuthOk(AuthOk {
        nonce,
        keepalive_secs,
        observed_addr,
        signature,
    }))
}

fn peer_gone(
    sessions: &mut SessionTable,
    key: SourceAddr,
    dst: NodeId,
    nonce: Nonce,
    now_ms: u64,
) -> Next {
    let Some(session) = sessions.get_mut(&key) else {
        return Next::Nothing;
    };
    if !session.rates_mut().allow_peer_gone(dst, now_ms) {
        return Next::Nothing;
    }
    encode(RelayMessage::PeerGone(PeerGone { nonce, dst }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spoofed_auth_does_not_spend_the_real_client_failure_budget() {
        // The cookie is the only proof that the source address is real; a
        // message that fails it may come from anywhere.
        assert!(!records_auth_failure(AuthErrCode::BadCookie));
        // Everything past the cookie check is attributable to the source.
        assert!(records_auth_failure(AuthErrCode::TicketInvalid));
        assert!(records_auth_failure(AuthErrCode::TicketExpired));
        assert!(records_auth_failure(AuthErrCode::NodeMismatch));
        // A spoofed AUTH does not spend the real client's failure budget.
        assert!(records_auth_failure(AuthErrCode::NodeSigInvalid));
    }

    #[tokio::test]
    async fn a_refused_destination_does_not_drop_the_rest_of_a_batch() {
        if !latchet_sys::batching_supported() {
            return;
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("socket");
        let receiver = UdpSocket::bind("127.0.0.1:0").await.expect("receiver");
        let refused: SocketAddr = "127.0.0.1:0".parse().expect("address");
        let outbox = [
            (0, 1, refused),
            (1, 1, receiver.local_addr().expect("address")),
        ];
        let fd = latchet_sys::socket_of(&socket);
        flush_udp_batch(&socket, false, fd, b"ab", &outbox).await;
        let mut got = [0u8; 4];
        let len = tokio::time::timeout(Duration::from_secs(5), receiver.recv(&mut got))
            .await
            .expect("the datagram behind the refused one arrives")
            .expect("recv");
        assert_eq!(&got[..len], b"b");
    }

    #[tokio::test]
    async fn a_writer_whose_peer_stops_reading_gives_up() {
        // A pipe that takes a few bytes and is never drained.
        let (near, _far) = tokio::io::duplex(16);
        let (_shutdown, stopping) = watch::channel(false);
        let queue = Arc::new(OutQueue::new(1));
        assert!(queue.push(Frame::from_message(&[0x29; 64]).expect("frame")));
        let writer = write_frames(stopping, near, Arc::clone(&queue));
        tokio::time::timeout(Duration::from_secs(15), writer)
            .await
            .expect("the blocked write never timed out");
        assert!(queue.is_closed());
    }

    #[tokio::test]
    async fn write_frames_coalesces_queued_frames_into_one_write_call() {
        use latchet_proto::relay::TcpFrameDecoder;
        use std::pin::Pin;
        use std::sync::Mutex;
        use std::task::{Context, Poll};

        #[derive(Clone, Default)]
        struct SharedCountingWriter {
            state: Arc<Mutex<(usize, Vec<u8>)>>,
        }

        impl AsyncWrite for SharedCountingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut guard = self.state.lock().expect("lock");
                guard.0 += 1;
                guard.1.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (_shutdown, stopping) = watch::channel(false);
        let queue = Arc::new(OutQueue::new(TCP_QUEUE_FRAMES));
        let mut expected = Vec::new();
        for index in 0..TCP_QUEUE_FRAMES {
            let payload = vec![index as u8; 64 + index];
            assert!(queue.push(Frame::from_message(&payload).expect("frame")));
            expected.push(payload);
        }
        // Close after enqueueing so write_frames drains the full batch and exits.
        queue.close();

        let writer = SharedCountingWriter::default();
        let observer = writer.clone();
        write_frames(stopping, writer, Arc::clone(&queue)).await;

        let (write_calls, bytes) = {
            let guard = observer.state.lock().expect("lock");
            (guard.0, guard.1.clone())
        };
        assert_eq!(
            write_calls, 1,
            "a full batch of {TCP_QUEUE_FRAMES} queued frames must coalesce into a single write call"
        );

        let mut decoder = TcpFrameDecoder::new();
        let mut decoded = Vec::new();
        for chunk in bytes.chunks(MAX_RELAY_TCP_MESSAGE) {
            decoder.push(chunk).expect("push chunk");
            while let Some(message) = decoder.next_message().expect("decode frame") {
                decoded.push(message);
            }
        }
        assert_eq!(decoder.buffered(), 0);
        assert_eq!(decoded, expected);
    }

    fn build_auth_bytes(
        server: &ring::signature::Ed25519KeyPair,
        node_key: &ring::signature::Ed25519KeyPair,
        relay_key: NodeId,
        net: latchet_proto::identity::NetworkId,
        cookie: [u8; 16],
        exp: u64,
        corrupt_node_sig: bool,
    ) -> Vec<u8> {
        use latchet_proto::netmap::RelayTicketPayload;
        use latchet_proto::relay::{auth_signing_input, Auth};
        use latchet_proto::sign::relay_ticket_signing_input;
        use ring::signature::KeyPair;

        let node = NodeId::from_bytes(
            node_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );
        let ticket_payload =
            serde_json::to_vec(&RelayTicketPayload::new(node, net, exp)).expect("ticket payload");
        let sig = server.sign(&relay_ticket_signing_input(&ticket_payload));
        let mut ticket_sig = [0u8; 64];
        ticket_sig.copy_from_slice(sig.as_ref());
        let mut node_sig = [0u8; 64];
        if !corrupt_node_sig {
            let sig = node_key.sign(&auth_signing_input(&cookie, relay_key, [0x66; 16]));
            node_sig.copy_from_slice(sig.as_ref());
        }
        RelayMessage::Auth(Auth {
            nonce: [0x66; 16],
            node,
            cookie,
            ticket_payload,
            ticket_sig,
            node_sig,
        })
        .encode()
        .expect("auth encodes")
    }

    #[tokio::test]
    async fn relay_send_completes_without_waiting_on_concurrent_auth() {
        use latchet_core::tls::Identity;
        use latchet_proto::identity::NetworkId;
        use latchet_proto::relay::Hello;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::net::Ipv4Addr;
        use std::sync::atomic::AtomicBool;
        use std::time::Instant;

        let server_key = Ed25519KeyPair::from_seed_unchecked(&[0x51; 32]).expect("server key");
        let server_id = NodeId::from_bytes(
            server_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );
        let identity = Arc::new(Identity::from_seed(&[0x9a; 32]).expect("relay identity"));
        let relay_key = NodeId::from_bytes(identity.node_key());
        let limits = RelayLimits {
            session_packets_per_sec: 1_000_000,
            session_packets_burst: 1_000_000,
            session_bytes_per_sec: 1_000_000_000,
            session_bytes_burst: 1_000_000_000,
            preauth_packets_per_sec: 1_000_000,
            preauth_packets_burst: 1_000_000,
            auth_failures_per_minute: 1_000_000,
            ..RelayLimits::default()
        };
        let config = RelayConfig::new(
            identity,
            vec![server_id],
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .with_limits(limits);
        let relay = Relay::bind(config).await.expect("relay binds");
        let inner = Arc::clone(&relay.inner);
        let net = NetworkId::from_bytes([0x31; 16]);
        let exp = inner.clock.unix_secs() + 3600;

        // Authenticate sender and receiver sessions directly.
        let sender_key = Ed25519KeyPair::from_seed_unchecked(&[0x41; 32]).expect("sender key");
        let receiver_key = Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).expect("receiver key");
        let sender_id = NodeId::from_bytes(
            sender_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );
        let receiver_id = NodeId::from_bytes(
            receiver_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );
        let sender_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_001));
        let receiver_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_002));
        for (keypair, id, addr) in [
            (&sender_key, sender_id, sender_addr),
            (&receiver_key, receiver_id, receiver_addr),
        ] {
            let mut hello = RelayMessage::Hello(Hello {
                nonce: [0x66; 16],
                node: id,
            })
            .encode()
            .expect("hello");
            let challenge = match handle_message(&inner, &mut hello, addr, Transport::Udp, None) {
                Next::Reply(bytes) => match RelayMessage::decode(&bytes) {
                    Ok(RelayMessage::Challenge(c)) => c,
                    other => panic!("expected challenge, got {other:?}"),
                },
                _ => panic!("expected challenge reply"),
            };
            let mut auth = build_auth_bytes(
                &server_key,
                keypair,
                relay_key,
                net,
                challenge.cookie,
                exp,
                false,
            );
            assert!(matches!(
                handle_message(&inner, &mut auth, addr, Transport::Udp, None),
                Next::Reply(_)
            ));
        }

        // Prepare a pre-auth RELAY_AUTH frame with valid cookie + valid ticket
        // signature + invalid node signature so every call runs both Ed25519
        // verifications without exhausting the per-session re-auth burst.
        let auth_key = Ed25519KeyPair::from_seed_unchecked(&[0x43; 32]).expect("auth key");
        let auth_id = NodeId::from_bytes(
            auth_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );
        let auth_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_003));
        let mut auth_hello = RelayMessage::Hello(Hello {
            nonce: [0x66; 16],
            node: auth_id,
        })
        .encode()
        .expect("hello");
        let auth_challenge =
            match handle_message(&inner, &mut auth_hello, auth_addr, Transport::Udp, None) {
                Next::Reply(bytes) => match RelayMessage::decode(&bytes) {
                    Ok(RelayMessage::Challenge(c)) => c,
                    other => panic!("expected challenge, got {other:?}"),
                },
                _ => panic!("expected challenge reply"),
            };
        let auth_template = build_auth_bytes(
            &server_key,
            &auth_key,
            relay_key,
            net,
            auth_challenge.cookie,
            exp,
            true,
        );

        let send_template =
            RelaySend::encode_parts([0x11; 16], &receiver_id, &[0x5a; 64]).expect("send encodes");

        // Measure uncontended RELAY_SEND handling time.
        const SEND_ITERS: usize = 10_000;
        let mut send_buf = send_template.clone();
        let t0 = Instant::now();
        for _ in 0..SEND_ITERS {
            send_buf.copy_from_slice(&send_template);
            assert!(matches!(
                handle_message(&inner, &mut send_buf, sender_addr, Transport::Udp, None),
                Next::ForwardSlice { .. }
            ));
        }
        let uncontended = t0.elapsed();

        // Spawn one dedicated OS thread hammering RELAY_AUTH verification so
        // there is no Tokio scheduler contention or CPU oversubscription.
        let stop = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicUsize::new(0));
        let inner_auth = Arc::clone(&inner);
        let stop_auth = Arc::clone(&stop);
        let started_auth = Arc::clone(&started);
        let auth_thread = std::thread::spawn(move || {
            let mut buf = auth_template.clone();
            while !stop_auth.load(Ordering::Relaxed) {
                buf.copy_from_slice(&auth_template);
                let next = handle_message(&inner_auth, &mut buf, auth_addr, Transport::Udp, None);
                assert!(matches!(next, Next::Reply(_)));
                started_auth.fetch_add(1, Ordering::Relaxed);
            }
        });

        // Wait until the auth thread is actively verifying signatures.
        while started.load(Ordering::Relaxed) < 5 {
            std::thread::yield_now();
        }

        // Measure contended RELAY_SEND handling time across the same iterations.
        // On the old code (where RELAY_AUTH held `RelayInner::state` across
        // Ed25519 verification), each RELAY_SEND blocks behind verification
        // and slows down by >100x. With verification outside the lock, it stays
        // within a small factor of the uncontended baseline.
        let max_allowed = uncontended
            .saturating_mul(10)
            .max(Duration::from_millis(500));
        // A busy machine can spoil one round, so the best of a few counts. With
        // the lock held during verification every round is over the limit.
        let mut completed = 0usize;
        let mut contended = Duration::ZERO;
        let mut verified_during = 0;
        for _ in 0..5 {
            let verified_before = started.load(Ordering::Relaxed);
            let t1 = Instant::now();
            completed = 0;
            while completed < SEND_ITERS && t1.elapsed() <= max_allowed {
                send_buf.copy_from_slice(&send_template);
                assert!(matches!(
                    handle_message(&inner, &mut send_buf, sender_addr, Transport::Udp, None),
                    Next::ForwardSlice { .. }
                ));
                completed += 1;
            }
            contended = t1.elapsed();
            verified_during = started
                .load(Ordering::Relaxed)
                .saturating_sub(verified_before);
            if completed == SEND_ITERS
                && verified_during >= 10
                && contended < uncontended.saturating_mul(10)
            {
                break;
            }
        }

        stop.store(true, Ordering::Relaxed);
        auth_thread.join().expect("auth thread");

        assert_eq!(
            completed, SEND_ITERS,
            "RELAY_SEND stalled under concurrent RELAY_AUTH: completed {completed}/{SEND_ITERS} \
             in {contended:?} (uncontended={uncontended:?}, limit={max_allowed:?}, verified_during={verified_during})"
        );
        assert!(
            verified_during >= 10,
            "expected concurrent auth thread to run >=10 verifications during measurement, got {verified_during}"
        );
        let slowdown = contended.as_secs_f64() / uncontended.as_secs_f64().max(1e-6);
        assert!(
            slowdown < 10.0,
            "RELAY_SEND slowed down {slowdown:.2}x under concurrent RELAY_AUTH \
             (uncontended={uncontended:?}, contended={contended:?}, verified_during={verified_during})"
        );
    }

    #[tokio::test]
    async fn tcp_auth_drops_closed_queue_and_closes_replaced_queue() {
        use latchet_core::tls::Identity;
        use latchet_proto::identity::NetworkId;
        use latchet_proto::relay::Hello;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::net::Ipv4Addr;

        let server_key = Ed25519KeyPair::from_seed_unchecked(&[0x51; 32]).expect("server key");
        let server_id = NodeId::from_bytes(
            server_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );
        let identity = Arc::new(Identity::from_seed(&[0x9a; 32]).expect("relay identity"));
        let relay_key = NodeId::from_bytes(identity.node_key());
        let config = RelayConfig::new(
            identity,
            vec![server_id],
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        );
        let relay = Relay::bind(config).await.expect("relay binds");
        let inner = Arc::clone(&relay.inner);
        let net = NetworkId::from_bytes([0x31; 16]);
        let exp = inner.clock.unix_secs() + 3600;

        let node_key = Ed25519KeyPair::from_seed_unchecked(&[0x44; 32]).expect("node key");
        let node_id = NodeId::from_bytes(
            node_key
                .public_key()
                .as_ref()
                .try_into()
                .expect("32-byte key"),
        );

        let challenge_for = |addr: SocketAddr, queue: &Arc<OutQueue>| {
            let mut hello = RelayMessage::Hello(Hello {
                nonce: [0x66; 16],
                node: node_id,
            })
            .encode()
            .expect("hello");
            match handle_message(&inner, &mut hello, addr, Transport::Tcp, Some(queue)) {
                Next::Reply(bytes) => match RelayMessage::decode(&bytes) {
                    Ok(RelayMessage::Challenge(c)) => c,
                    other => panic!("expected challenge, got {other:?}"),
                },
                _ => panic!("expected challenge reply"),
            }
        };

        // 1. A TCP AUTH whose OutQueue is already closed must be dropped and
        // must not insert a zombie session into the table.
        let addr_closed = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_001));
        let closed_queue = Arc::new(OutQueue::new(TCP_QUEUE_FRAMES));
        let challenge = challenge_for(addr_closed, &closed_queue);
        closed_queue.close();
        let mut auth = build_auth_bytes(
            &server_key,
            &node_key,
            relay_key,
            net,
            challenge.cookie,
            exp,
            false,
        );
        assert!(matches!(
            handle_message(
                &inner,
                &mut auth,
                addr_closed,
                Transport::Tcp,
                Some(&closed_queue)
            ),
            Next::Nothing
        ));
        assert!(inner
            .lock()
            .sessions
            .get(&SourceAddr::tcp(addr_closed))
            .is_none());

        // 2. Replacing an existing TCP session for the same node from a new
        // address must close the replaced OutQueue.
        let addr_old = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_002));
        let queue_old = Arc::new(OutQueue::new(TCP_QUEUE_FRAMES));
        let challenge_old = challenge_for(addr_old, &queue_old);
        let mut auth_old = build_auth_bytes(
            &server_key,
            &node_key,
            relay_key,
            net,
            challenge_old.cookie,
            exp,
            false,
        );
        assert!(matches!(
            handle_message(
                &inner,
                &mut auth_old,
                addr_old,
                Transport::Tcp,
                Some(&queue_old)
            ),
            Next::Reply(_)
        ));
        assert!(!queue_old.is_closed());

        let addr_new = SocketAddr::from((Ipv4Addr::LOCALHOST, 41_003));
        let queue_new = Arc::new(OutQueue::new(TCP_QUEUE_FRAMES));
        let challenge_new = challenge_for(addr_new, &queue_new);
        let mut auth_new = build_auth_bytes(
            &server_key,
            &node_key,
            relay_key,
            net,
            challenge_new.cookie,
            exp,
            false,
        );
        assert!(matches!(
            handle_message(
                &inner,
                &mut auth_new,
                addr_new,
                Transport::Tcp,
                Some(&queue_new)
            ),
            Next::Reply(_)
        ));
        assert!(
            queue_old.is_closed(),
            "replaced TCP session queue must be closed"
        );
        assert!(
            !queue_new.is_closed(),
            "replacement TCP session queue must remain open"
        );
    }
}
