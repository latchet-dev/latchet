// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! One control connection: framing, authorisation and dispatch.

use std::future::pending as wait_forever;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use latchet_core::tls::NodeKey;
use latchet_proto::control::{
    check_register_protocol_with, encode_frame, EmptyParams, FrameDecoder, Method,
    PeerRelayWakeParams, PushEvent, RegisterParams, ReportPathsParams, Request, RequestError,
    Response, SetEndpointsParams, SetPeerRelayParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NetworkId;
use latchet_proto::ip::source_prefix;
use latchet_proto::limits::MAX_REGISTER_FRAME;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tracing::{debug, warn};

use super::{
    ActiveSession, ControlServer, Handler, NetmapPush, NetmapRequest, PendingRegistration,
};

/// Operator notice attached to `RegisterResult` when another active session
/// already holds the same node key. Never revokes any node.
const DUPLICATE_KEY_NOTICE: &str = "Possible duplicate node key: another connection with this key was still active. If this device did not just reconnect, stop the other daemon or wipe one state directory and rejoin.";

/// An existing same-host session that sent traffic within this window is
/// treated as live rather than a stale half-open handover socket.
/// A little more than the interval at which a connected node pings: a session
/// that has been silent for longer is one that a lost network left behind.
const DUPLICATE_ACTIVITY_WINDOW: Duration = Duration::from_secs(35);
/// A node pings every 30 s; one silent for longer than that and a request
/// timeout has lost its connection.
const SILENT_SESSION: Duration = Duration::from_secs(45);

/// A per-connection protocol state.
pub(super) struct Session {
    pub(super) session_id: u64,
    pub(super) key: NodeKey,
    pub(super) peer: SocketAddr,
    pub(super) tls: TlsStream<TcpStream>,
    /// The listener's idle timeout, which also bounds a write.
    pub(super) idle_timeout: Duration,
    pub(super) decoder: FrameDecoder,
    pub(super) registered: bool,
    /// True once this connection's registration was accepted, so the handler
    /// counts it as a live control connection and the disconnect callback takes
    /// its turn in the per-node count.
    pub(super) counted: bool,
    pub(super) duplicate_warned: bool,
    pub(super) watching: bool,
    map_requested: bool,
    first_map: bool,
    pub(super) last_frame: Instant,
    pub(super) last_sent_netmap: u64,
    pub(super) last_report: Option<Instant>,
    pub(super) pings: RateLimiter,
    /// Spaces out `netmap_resync` requests from this connection.
    pub(super) resync: RateLimiter,
    /// Spaces out `list_access_requests` requests from this connection.
    pub(super) list_access_requests: RateLimiter,
    /// Bounds `set_endpoints` requests from this connection.
    set_endpoints_limit: RateLimiter,
    /// Bounds `set_services` requests from this connection.
    set_services_limit: RateLimiter,
    /// Spaces out `set_peer_relay` requests from this connection.
    pub(super) set_peer_relay_limit: RateLimiter,
    /// Spaces out `report_paths` requests from this connection.
    pub(super) report_paths_limit: RateLimiter,
    /// Per-`(relay, peer)` and per-minute limiter for `peer_relay_wake`.
    pub(super) wake_limit: crate::peer_relay::WakeRateLimiter,
    /// True once this connection announced `set_peer_relay { capable: true }`.
    pub(super) peer_relay_capable: bool,
    /// True once the node asked for standby routers: only such a node accepts
    /// the `standby` member in its route list.
    pub(super) route_standby: bool,
    /// True once the node declared `accept_shared_peers`, whether or not the
    /// server could record it.
    shared_peers_declared: bool,
    /// True once the server recorded that declaration: only such a node
    /// accepts a peer or a relay marked as shared.
    shared_peers: bool,
    /// True while the node needs a whole map whatever the versions say.
    ///
    /// Set by `netmap_resync` and cleared once a map has been sent: the resync is
    /// a repair, not a permanent property of the connection.
    pub(super) force_full: bool,
    /// When each step of joining happened, for the stage timing debug line.
    pub(super) stages: Stages,
}

/// The steps of one connection from accept to its first map.
///
/// A join storm shows up to the client as one timeout that covers the TLS
/// handshake, the registration and the first map; this splits it so a lab run
/// can tell which of them the time went to.
pub(super) struct Stages {
    pub(super) accepted: Instant,
    pub(super) handshake: Option<Duration>,
    pub(super) register_read: Option<Duration>,
    pub(super) registered: Option<Duration>,
    pub(super) watch: Option<Duration>,
    pub(super) first_map: Option<Duration>,
}

impl Stages {
    fn new() -> Self {
        Self {
            accepted: Instant::now(),
            handshake: None,
            register_read: None,
            registered: None,
            watch: None,
            first_map: None,
        }
    }

    fn mark(&self) -> Option<Duration> {
        Some(self.accepted.elapsed())
    }

    pub(super) fn log(&self, key: &NodeKey, message: &'static str) {
        let ms = |stage: Option<Duration>| stage.map(|value| value.as_millis() as u64);
        debug!(
            node = %short_key(key),
            handshake_ms = ?ms(self.handshake),
            register_read_ms = ?ms(self.register_read),
            registered_ms = ?ms(self.registered),
            watch_ms = ?ms(self.watch),
            first_map_ms = ?ms(self.first_map),
            total_ms = self.accepted.elapsed().as_millis() as u64,
            "{message}"
        );
    }
}

impl Session {
    pub(super) fn new(
        session_id: u64,
        key: NodeKey,
        peer: SocketAddr,
        tls: TlsStream<TcpStream>,
    ) -> Self {
        Self {
            session_id,
            key,
            peer,
            tls,
            idle_timeout: super::limits::IDLE_TIMEOUT,
            decoder: FrameDecoder::new(),
            registered: false,
            counted: false,
            duplicate_warned: false,
            watching: false,
            map_requested: false,
            first_map: true,
            last_frame: Instant::now(),
            last_sent_netmap: 0,
            last_report: None,
            pings: RateLimiter::new(super::limits::PING_BURST, super::limits::PING_REFILL),
            resync: RateLimiter::new(1, super::limits::NETMAP_RESYNC_INTERVAL),
            list_access_requests: RateLimiter::new(1, super::limits::LIST_ACCESS_REQUESTS_INTERVAL),
            set_endpoints_limit: RateLimiter::new(
                super::limits::SET_ENDPOINTS_BURST,
                super::limits::SET_PUBLICATION_INTERVAL,
            ),
            set_services_limit: RateLimiter::new(
                super::limits::SET_SERVICES_BURST,
                super::limits::SET_PUBLICATION_INTERVAL,
            ),
            set_peer_relay_limit: RateLimiter::new(2, super::limits::SET_PEER_RELAY_INTERVAL),
            report_paths_limit: RateLimiter::new(1, super::limits::REPORT_PATHS_INTERVAL),
            wake_limit: crate::peer_relay::WakeRateLimiter::default(),
            peer_relay_capable: false,
            route_standby: false,
            shared_peers_declared: false,
            shared_peers: false,
            force_full: false,
            stages: Stages::new(),
        }
    }

    /// Reads the first frame, the one that has to be `register`.
    async fn read_register(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            // Nothing is known about the peer yet, so it may only make the
            // server hold and parse as much as a registration needs.
            if self
                .decoder
                .declared_len()
                .is_some_and(|len| len > MAX_REGISTER_FRAME)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "registration frame too large",
                ));
            }
            if let Some(payload) = self
                .decoder
                .next_frame()
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame"))?
            {
                self.last_frame = Instant::now();
                return Ok(Some(payload));
            }
            let mut buffer = [0u8; 8192];
            let read = self.tls.read(&mut buffer).await?;
            if read == 0 {
                return Ok(None);
            }
            self.decoder
                .push(&buffer[..read])
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad frame"))?;
        }
    }

    pub(super) async fn respond(&mut self, response: Response) -> Result<(), ConnectionError> {
        let payload = response.encode().map_err(|_| ConnectionError::Encoding)?;
        let frame = encode_frame(&payload).map_err(|_| ConnectionError::Encoding)?;
        self.send(&frame).await
    }

    /// Writes one frame. A peer that stopped reading would otherwise hold the
    /// session open, as nothing else is looked at while a write waits.
    async fn send(&mut self, frame: &[u8]) -> Result<(), ConnectionError> {
        // The floor is for a node that was heard long ago only because the
        // server was busy writing to it.
        let limit = self
            .idle_timeout
            .saturating_sub(self.last_frame.elapsed())
            .max(self.idle_timeout / 3);
        tokio::time::timeout(limit, async {
            self.tls.write_all(frame).await?;
            self.tls.flush().await
        })
        .await
        .map_err(|_| ConnectionError::Idle)?
        .map_err(ConnectionError::Io)
    }

    pub(super) async fn respond_error(
        &mut self,
        id: u64,
        error: ErrorObject,
    ) -> Result<(), ConnectionError> {
        self.respond(Response::err(id, error)).await
    }

    /// Sends one unsolicited push event.
    pub(super) async fn push_event(&mut self, event: PushEvent) -> Result<(), ConnectionError> {
        let payload = event.encode().map_err(|_| ConnectionError::Encoding)?;
        let frame = encode_frame(&payload).map_err(|_| ConnectionError::Encoding)?;
        self.send(&frame).await
    }
}

impl<H: Handler> ControlServer<H> {
    pub(super) async fn run_session(
        &self,
        session: &mut Session,
        pending: &mut PendingRegistration<H>,
    ) -> Result<(), ConnectionError> {
        // The first request must be register and must arrive in time.
        let first = tokio::time::timeout(self.config.register_deadline, session.read_register())
            .await
            .map_err(|_| ConnectionError::RegisterDeadline)?
            .map_err(ConnectionError::Io)?;
        let Some(payload) = first else {
            return Err(ConnectionError::Closed);
        };
        session.stages.register_read = session.stages.mark();
        let network = match Request::decode(&payload) {
            Ok(request) if request.method == Method::Register => {
                self.handle_register(session, request, pending).await?
            }
            Ok(request) => {
                let _ = session
                    .respond_error(request.id, ErrorObject::from_code(ErrorCode::Unauthorized))
                    .await;
                return Err(ConnectionError::NotRegistered);
            }
            Err(RequestError::UnknownMethod) => {
                let error = ErrorObject::from_code(ErrorCode::Unauthorized);
                if let Some(id) = extract_id(&payload) {
                    let _ = session.respond_error(id, error).await;
                }
                return Err(ConnectionError::NotRegistered);
            }
            Err(RequestError::InvalidRequest) => {
                if let Some(id) = extract_id(&payload) {
                    let _ = session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidRequest))
                        .await;
                }
                return Err(ConnectionError::ProtocolViolation);
            }
        };

        let mut netmap_version = self.handler.subscribe(&network);
        let mut lead = NodeLead::new(self.handler.subscribe_node(&network, session.key));
        let mut access_updates = self
            .handler
            .subscribe_access_requests(&network, session.key);
        let mut peer_relay_rx = self.handler.subscribe_peer_relay(&network, session.key);
        let mut network_closed = false;
        let mut building = None;
        let mut push_at: Option<Instant> = None;
        // A failed build has used up the notification that asked for it.
        let mut retry_at: Option<Instant> = None;
        let mut failed_builds = 0u32;
        loop {
            if session.map_requested && building.is_none() {
                if session.shared_peers && lead.updates.is_none() {
                    lead.updates = self.handler.subscribe_node(&network, session.key);
                }
                let wanted = *netmap_version.borrow_and_update() + lead.current();
                let wants_map = session.watching || session.force_full;
                let request = NetmapRequest {
                    first_map: wants_map && session.first_map,
                    force_full: session.force_full,
                    route_standby: session.route_standby,
                    shared_peers: session.shared_peers,
                    // Until the node watches, check membership without sending a map.
                    last_version: if wants_map {
                        session.last_sent_netmap
                    } else {
                        u64::MAX
                    },
                };
                let key = session.key;
                building = Some(Box::pin(async move {
                    let first_map = request.first_map;
                    let force_full = request.force_full;
                    let result = if network_closed {
                        self.handler.netmap_for(&network, key, request).await
                    } else {
                        self.build_netmap(&network, key, request, wanted).await
                    };
                    (result, wanted, first_map, force_full)
                }));
                session.map_requested = false;
                session.force_full = false;
                push_at = None;
                retry_at = None;
            }
            // Complete frames are handled before waiting for more input.
            match session.decoder.next_frame() {
                Ok(Some(payload)) => {
                    let started = Instant::now();
                    self.handle_frame(session, &payload).await?;
                    // A request that takes seconds here delays every answer on
                    // the same connection, and the client gives up after fifteen
                    // seconds; a debug line makes such a stall visible in a lab
                    // run without measuring on the hot path.
                    if started.elapsed() > Duration::from_secs(2) {
                        debug!(
                            node = %short_key(&session.key),
                            millis = started.elapsed().as_millis() as u64,
                            "slow control request"
                        );
                    }
                    continue;
                }
                Ok(None) => {}
                Err(_) => return Err(ConnectionError::ProtocolViolation),
            }

            let idle_remaining = self
                .config
                .idle_timeout
                .saturating_sub(session.last_frame.elapsed());
            let mut buffer = [0u8; 8192];
            tokio::select! {
                biased;
                read = session.tls.read(&mut buffer) => {
                    let read = read.map_err(ConnectionError::Io)?;
                    if read == 0 {
                        return Err(ConnectionError::Closed);
                    }
                    if session.decoder.push(&buffer[..read]).is_err() {
                        return Err(ConnectionError::ProtocolViolation);
                    }
                    session.last_frame = Instant::now();
                }
                _ = tokio::time::sleep(idle_remaining) => {
                    return Err(ConnectionError::Idle);
                }
                result = async {
                    match &mut building {
                        Some(build) => build.await,
                        None => wait_forever().await,
                    }
                } => {
                    building = None;
                    let (push, wanted, first_map, force_full) = result;
                    let version = push.as_ref().ok().and_then(|push| push.as_ref()).map(|push| push.version);
                    if push.is_err() {
                        retry_at = Some(Instant::now() + build_retry_delay(&session.key, failed_builds));
                        failed_builds = failed_builds.saturating_add(1);
                    } else {
                        failed_builds = 0;
                    }
                    self.write_netmap(session, push).await?;
                    if network_closed {
                        return Err(ConnectionError::Closed);
                    }
                    if let Some(version) = version {
                        if first_map && session.stages.first_map.is_none() {
                            session.stages.first_map = session.stages.mark();
                            session.stages.log(&session.key, "control stages");
                        }
                        session.first_map = false;
                        if first_map && version < wanted && push_at.is_none() {
                            // Deliver the first available map so the node can join, then catch up.
                            push_at = Some(Instant::now() + PUSH_RETRY_DELAY);
                        }
                    } else {
                        session.force_full |= force_full;
                    }
                }
                _ = async {
                    match push_at.into_iter().chain(retry_at).min() {
                        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                        None => wait_forever().await,
                    }
                } => {
                    debug!(node = %short_key(&session.key), "map push timer fired");
                    push_at = None;
                    retry_at = None;
                    session.map_requested = true;
                }
                changed = netmap_version.changed(), if !network_closed => {
                    if changed.is_err() {
                        // Resolve removal once against the handler, even if the version did not advance.
                        network_closed = true;
                        building = None;
                        session.map_requested = true;
                    } else {
                        let lead_before = lead.value;
                        let seen = *netmap_version.borrow_and_update() + lead.current();
                        debug!(
                            node = %short_key(&session.key),
                            version = seen,
                            last_sent = session.last_sent_netmap,
                            timer = push_at.is_some(),
                            requested = session.map_requested,
                            building = building.is_some(),
                            "map version changed"
                        );
                        if session.map_requested {
                            // The map about to be built carries the change.
                        } else if lead.value > lead_before {
                            // Reading the lead here takes its wake as well.
                            push_at = Some(self.push_soon(push_at));
                        } else if seen > session.last_sent_netmap && push_at.is_none() {
                            // Wait for a burst of changes without holding up control replies.
                            let connections = self.connections.lock().map(|map| map.len()).unwrap_or(0);
                            push_at = Some(Instant::now()
                                + self.config.netmap_push_delay_for(
                                    connections,
                                    self.handler.netmap_build_estimate(),
                                    self.handler.netmap_build_workers(),
                                ));
                        }
                    }
                }
                () = lead.raised(), if !network_closed && !session.map_requested => {
                    push_at = Some(self.push_soon(push_at));
                }
                // Only push access_request_update after watch_netmap has been answered,
                // because 0.2.x nodes reject push events arriving before watch_netmap.
                // write_netmap writes all netmap_part frames atomically before returning
                // to this select, so updates are never interleaved inside a part sequence.
                update = async {
                    match &mut access_updates {
                        Some(rx) => rx.recv().await,
                        None => wait_forever().await,
                    }
                }, if session.watching && access_updates.is_some() => {
                    match update {
                        Some(update) => {
                            if update.validate().is_ok() {
                                session
                                    .push_event(PushEvent::AccessRequestUpdate(Box::new(update)))
                                    .await?;
                            }
                        }
                        None => {
                            access_updates = None;
                        }
                    }
                }
                event = recv_peer_relay(&mut peer_relay_rx),
                    if session.watching && !session.first_map && session.peer_relay_capable && !network_closed =>
                {
                    if let Some(event) = event {
                        session.push_event(event).await?;
                    } else {
                        peer_relay_rx = None;
                    }
                }
            }
        }
    }

    /// When to push after this one node was woken, given a push already due.
    ///
    /// That is often to take access away, so the window that spares a whole
    /// network is not used.
    fn push_soon(&self, due: Option<Instant>) -> Instant {
        let soon = Instant::now() + self.config.netmap_push_delay;
        due.map_or(soon, |at| at.min(soon))
    }

    async fn handle_register(
        &self,
        session: &mut Session,
        request: Request,
        pending: &mut PendingRegistration<H>,
    ) -> Result<NetworkId, ConnectionError> {
        let ip = session.peer.ip();
        // The per-address budget is there to slow down joins, which add keys
        // to a network. A node the server already admits, whose key the TLS
        // handshake has just proved, is only coming back; charging it would
        // keep a whole site behind one address offline for minutes after a
        // control plane restart. A register with a join key is a join whatever
        // the key, and the server's word, not the client's, decides "current".
        // Asking the server costs a lookup, so it is only asked while the key
        // has free reconnects left and the address has misses left.
        let reconnect = self.may_be_reconnect(&request.params, session.key, ip)
            && self.is_current_node(session.key, ip).await
            && self.take_node_reconnect(session.key);
        if !reconnect {
            if let Err(error) = self.check_registration_rate(ip) {
                // Answering lets the node report why it cannot register; a bare
                // close looks like a network fault and leaves nothing in its log.
                let _ = session
                    .respond_error(request.id, ErrorObject::from_code(ErrorCode::RateLimited))
                    .await;
                return Err(error);
            }
        }
        let result = self.register_session(session, request, pending).await;
        if charges_reconnect_budget(reconnect, session.registered, result.is_err()) {
            // A reconnect the server then refused (the node was removed in the
            // meantime, its lock grant lapsed, it holds too many connections)
            // was not a current node's after all: it costs like any other
            // attempt, and the key loses its free reconnects for a minute so
            // its retries are charged before they reach the server again.
            let _ = self.check_registration_rate(ip);
            self.node_reconnects.lock().unwrap().insert(
                session.key,
                (super::limits::NODE_RECONNECTS_PER_MINUTE, Instant::now()),
            );
        }
        result
    }

    /// Whether a register may be a free reconnect, decided from what the
    /// listener already holds, before anything asks the server.
    ///
    /// Malformed parameters and a join key are never reconnects. A key that
    /// used up its free reconnects, or was refused within the minute, would be
    /// charged whatever the server says. An address whose keys the server
    /// keeps answering "not current" for is probing with keys it does not
    /// hold; past its misses its registers are charged without a lookup, so
    /// one address cannot turn a stream of connections into server lookups.
    fn may_be_reconnect(
        &self,
        params: &serde_json::Value,
        key: NodeKey,
        _ip: std::net::IpAddr,
    ) -> bool {
        params.is_object()
            && !carries_join_secret(params)
            && under_per_minute(
                &self.node_reconnects.lock().unwrap(),
                &key,
                super::limits::NODE_RECONNECTS_PER_MINUTE,
            )
        // The address's miss budget is reserved, not just read, right before
        // the lookup it gates: see `is_current_node`.
    }

    /// Asks the server whether `key` is current, counting a "no" against the
    /// source address's misses.
    ///
    /// A lookup in flight holds a place in that budget: a burst of concurrent
    /// registers would otherwise all pass the check before any of them finishes.
    /// One that finds no place free waits for a lookup to end, so that the
    /// nodes of one site can all come back at once.
    async fn is_current_node(&self, key: NodeKey, ip: std::net::IpAddr) -> bool {
        let ip = source_prefix(ip);
        let (lookups, done) = &*self.current_lookups;
        loop {
            let mut finished = std::pin::pin!(done.notified());
            finished.as_mut().enable();
            {
                let mut lookups = lookups.lock().unwrap();
                let misses = self.current_misses.lock().unwrap();
                let limit = super::limits::CURRENT_MISSES_PER_MINUTE;
                if !under_per_minute(&misses, &ip, limit) {
                    return false;
                }
                let missed = misses
                    .get(&ip)
                    .filter(|(_, started)| started.elapsed() < Duration::from_secs(60))
                    .map_or(0, |(count, _)| *count);
                let running = lookups.entry(ip).or_insert(0);
                if missed.saturating_add(*running) < limit {
                    *running += 1;
                    break;
                }
            }
            finished.await;
        }
        // Gives the place back however the lookup ends.
        let _place = LookupPlace {
            lookups: &self.current_lookups,
            ip,
        };
        let current = self.handler.is_current_node(key).await;
        if !current {
            let mut misses = self.current_misses.lock().unwrap();
            count_per_minute(&mut misses, ip, super::limits::CURRENT_MISSES_PER_MINUTE);
        }
        current
    }

    async fn register_session(
        &self,
        session: &mut Session,
        request: Request,
        pending: &mut PendingRegistration<H>,
    ) -> Result<NetworkId, ConnectionError> {
        // The version comes first: a client of another protocol version may send
        // members this schema rejects, and it has to learn which side to
        // upgrade instead of reading that its parameters are invalid.
        if let Err(error) = check_register_protocol_with(&request.params, &self.config.sites) {
            let _ = session.respond_error(request.id, error).await;
            return Err(ConnectionError::VersionUnsupported);
        }
        let params = match request.decode_params::<RegisterParams>() {
            Ok(params) => params,
            Err(error) => {
                let _ = session.respond_error(request.id, error).await;
                return Err(ConnectionError::ProtocolViolation);
            }
        };
        let hostname = params.hostname.clone();
        match self
            .handler
            .register(session.key, params, session.peer)
            .await
        {
            Ok(mut result) => {
                // The connection registered, so it stops being one of the ones
                // waiting for a register.
                pending.registered();
                // The handler has counted this connection from now on, even if
                // the per-node limit refuses it below: the disconnect callback
                // has to take the same connection out of the count.
                session.counted = true;
                let (too_many, duplicate_peer, active_count) = {
                    let mut map = self.connections.lock().unwrap();
                    let sessions = map.entry(session.key).or_default();
                    let limit = self.config.max_connections_per_node as usize;
                    // A node that changed network leaves connections behind
                    // that will never speak again. They must not keep it out.
                    if sessions.len() >= limit {
                        if let Some(at) = stalest(sessions) {
                            sessions.remove(at);
                        }
                    }
                    if sessions.len() >= limit {
                        (true, None, sessions.len())
                    } else {
                        let duplicate_peer = sessions
                            .iter()
                            .find(|existing| {
                                existing.last_activity.elapsed() < DUPLICATE_ACTIVITY_WINDOW
                            })
                            .map(|existing| (existing.peer_ip, existing.hostname.clone()));
                        sessions.push(ActiveSession {
                            id: session.session_id,
                            peer_ip: session.peer.ip(),
                            hostname,
                            last_activity: Instant::now(),
                        });
                        (false, duplicate_peer, sessions.len())
                    }
                };
                if too_many {
                    warn!(
                        node = %short_key(&session.key),
                        peer = %session.peer,
                        active_connections = active_count,
                        "rejecting extra control connection for node key already at connection limit (possible duplicate node key)"
                    );
                    let _ = session
                        .respond_error(
                            request.id,
                            ErrorObject::new(
                                ErrorCode::RateLimited,
                                "This node key already has too many active control connections (possible duplicate node key).",
                            )
                            .with_hint(
                                "Check whether two processes or state directories share the same node.key. Each machine or daemon must use its own state directory and identity.",
                            ),
                        )
                        .await;
                    return Err(ConnectionError::TooManyConnections);
                }
                if let Some((existing_peer, existing_hostname)) = duplicate_peer {
                    session.duplicate_warned = true;
                    warn!(
                        node = %short_key(&session.key),
                        peer = %session.peer,
                        existing_peer = %existing_peer,
                        existing_hostname = %existing_hostname,
                        active_connections = active_count,
                        "possible duplicate node key: another control session with this key was active just now"
                    );
                    if result.notice.is_none() {
                        result.notice = Some(DUPLICATE_KEY_NOTICE.to_owned());
                    }
                }
                session.registered = true;
                let response = Response::ok_with(request.id, &result)
                    .map_err(|_| ConnectionError::Encoding)?;
                session.respond(response).await?;
                session.stages.registered = session.stages.mark();
                Ok(result.network.id)
            }
            Err(error) => {
                let _ = session.respond_error(request.id, error).await;
                Err(ConnectionError::RegistrationFailed)
            }
        }
    }

    pub(super) fn check_registration_rate(
        &self,
        ip: std::net::IpAddr,
    ) -> Result<(), ConnectionError> {
        let mut map = self.registration_attempts.lock().unwrap();
        if count_per_minute(
            &mut map,
            source_prefix(ip),
            self.config.registration_attempts_per_minute,
        ) {
            Ok(())
        } else {
            Err(ConnectionError::RateLimited)
        }
    }

    /// Takes one of the free reconnects of a current node.
    ///
    /// Without a bound a node holding a valid key could reconnect in a loop
    /// for free, and every register writes state and moves the network map
    /// for all its peers. Past the bound its attempts fall back to the
    /// address budget, which is how every attempt was counted before.
    fn take_node_reconnect(&self, key: NodeKey) -> bool {
        let mut map = self.node_reconnects.lock().unwrap();
        count_per_minute(&mut map, key, super::limits::NODE_RECONNECTS_PER_MINUTE)
    }

    async fn handle_frame(
        &self,
        session: &mut Session,
        payload: &[u8],
    ) -> Result<(), ConnectionError> {
        let request = match Request::decode(payload) {
            Ok(request) => request,
            Err(RequestError::UnknownMethod) => {
                match extract_id(payload) {
                    Some(id) => {
                        session
                            .respond_error(id, ErrorObject::from_code(ErrorCode::UnknownMethod))
                            .await?;
                    }
                    None => return Err(ConnectionError::ProtocolViolation),
                }
                return Ok(());
            }
            Err(RequestError::InvalidRequest) => {
                if let Some(id) = extract_id(payload) {
                    let _ = session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidRequest))
                        .await;
                }
                return Err(ConnectionError::ProtocolViolation);
            }
        };
        let id = request.id;
        {
            let mut map = self.connections.lock().unwrap();
            if let Some(sessions) = map.get_mut(&session.key) {
                if let Some(active) = sessions.iter_mut().find(|s| s.id == session.session_id) {
                    active.last_activity = Instant::now();
                }
                if outlived_newer(sessions, session.session_id) && !session.duplicate_warned {
                    session.duplicate_warned = true;
                    warn!(
                        node = %short_key(&session.key),
                        peer = %session.peer,
                        active_connections = sessions.len(),
                        "duplicate node key detected: a control session is still sending requests after a newer one registered"
                    );
                }
            }
        }
        match request.method {
            Method::Register => {
                // A second register on one connection is a protocol error.
                let _ = session
                    .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidRequest))
                    .await;
                Err(ConnectionError::ProtocolViolation)
            }
            Method::Ping => {
                if !session.pings.try_acquire(Instant::now()) {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                session.respond(Response::ok(id)).await?;
                self.handler.on_ping(session.key);
                Ok(())
            }
            Method::AcceptRouteStandby => {
                if request.decode_params::<EmptyParams>().is_err() {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidParams))
                        .await?;
                    return Ok(());
                }
                session.route_standby = true;
                session.respond(Response::ok(id)).await?;
                Ok(())
            }
            Method::AcceptSharedPeers => {
                if request.decode_params::<EmptyParams>().is_err() {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidParams))
                        .await?;
                    return Ok(());
                }
                session.shared_peers_declared = true;
                match self.handler.set_shared_peers(session.key, true).await {
                    Ok(()) => {
                        session.shared_peers = true;
                        session.respond(Response::ok(id)).await?;
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::WatchNetmap => {
                if request.decode_params::<EmptyParams>().is_err() {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidParams))
                        .await?;
                    return Ok(());
                }
                if !session.shared_peers {
                    // A declaration that could not be recorded gets a second
                    // try: the node sends it once, and taking it for a missing
                    // one would withdraw the node's shares. A failure to clear
                    // only delays what other networks see.
                    let declared = session.shared_peers_declared;
                    let recorded = self.handler.set_shared_peers(session.key, declared).await;
                    session.shared_peers = declared && recorded.is_ok();
                }
                session.watching = true;
                if session.stages.watch.is_none() {
                    session.stages.watch = session.stages.mark();
                }
                session.respond(Response::ok(id)).await?;
                session.map_requested = true;
                Ok(())
            }
            Method::SetEndpoints => {
                match request.decode_params::<SetEndpointsParams>() {
                    Ok(params) => {
                        if let Err(error) = params.validate() {
                            session.respond_error(id, error).await?;
                            return Ok(());
                        }
                        if !session.set_endpoints_limit.try_acquire(Instant::now()) {
                            session
                                .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                                .await?;
                            return Ok(());
                        }
                        match self.handler.set_endpoints(session.key, params).await {
                            Ok(()) => session.respond(Response::ok(id)).await?,
                            Err(error) => session.respond_error(id, error).await?,
                        }
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::SetServices => {
                match request.decode_params::<SetServicesParams>() {
                    Ok(params) => {
                        if let Err(error) = params.validate() {
                            session.respond_error(id, error).await?;
                            return Ok(());
                        }
                        if !session.set_services_limit.try_acquire(Instant::now()) {
                            session
                                .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                                .await?;
                            return Ok(());
                        }
                        match self.handler.set_services(session.key, params).await {
                            Ok(()) => session.respond(Response::ok(id)).await?,
                            Err(error) => session.respond_error(id, error).await?,
                        }
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::ReportEvents => {
                let params =
                    match request.decode_params::<latchet_proto::control::ReportEventsParams>() {
                        Ok(params) => params,
                        Err(error) => {
                            session.respond_error(id, error).await?;
                            return Ok(());
                        }
                    };
                if let Err(error) = params.validate() {
                    session.respond_error(id, error).await?;
                    return Ok(());
                }
                let too_soon = session
                    .last_report
                    .is_some_and(|last: Instant| last.elapsed() < self.config.report_interval);
                if too_soon {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                session.last_report = Some(Instant::now());
                match self.handler.report_events(session.key, params).await {
                    Ok(()) => session.respond(Response::ok(id)).await?,
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::MintChildKey => {
                match request.decode_params::<latchet_proto::control::MintChildKeyParams>() {
                    Ok(params) => {
                        if let Err(error) = params.validate() {
                            session.respond_error(id, error).await?;
                            return Ok(());
                        }
                        if !self.try_acquire_mint_child_key(session.key) {
                            session
                                .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                                .await?;
                            return Ok(());
                        }
                        match self.handler.mint_child_key(session.key, params).await {
                            Ok(result) => {
                                let response = Response::ok_with(id, &result)
                                    .map_err(|_| ConnectionError::Encoding)?;
                                session.respond(response).await?;
                            }
                            Err(error) => session.respond_error(id, error).await?,
                        }
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::RevokeChildKey => {
                match request.decode_params::<latchet_proto::control::RevokeChildKeyParams>() {
                    Ok(params) => {
                        if let Err(error) = params.validate() {
                            session.respond_error(id, error).await?;
                            return Ok(());
                        }
                        if !self.try_acquire_revoke_child_key(session.key) {
                            session
                                .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                                .await?;
                            return Ok(());
                        }
                        match self.handler.revoke_child_key(session.key, params).await {
                            Ok(()) => session.respond(Response::ok(id)).await?,
                            Err(error) => session.respond_error(id, error).await?,
                        }
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::NetmapResync => {
                if request.decode_params::<EmptyParams>().is_err() {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidParams))
                        .await?;
                    return Ok(());
                }
                if !session.resync.try_acquire(Instant::now()) {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                session.respond(Response::ok(id)).await?;
                // The node could not apply the last change it received, so it
                // gets a whole map whether or not that version is newer than the
                // one it holds. The flag is cleared when the map is written; a
                // push that cannot answer yet leaves it set for the retry.
                session.force_full = true;
                session.map_requested = true;
                Ok(())
            }
            Method::SetPeerRelay => {
                let params = match request.decode_params::<SetPeerRelayParams>() {
                    Ok(params) => params,
                    Err(error) => {
                        session.respond_error(id, error).await?;
                        return Ok(());
                    }
                };
                if let Err(error) = params.validate() {
                    session.respond_error(id, error).await?;
                    return Ok(());
                }
                if !session.set_peer_relay_limit.try_acquire(Instant::now()) {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                match self
                    .handler
                    .set_peer_relay(session.key, params, session.peer)
                    .await
                {
                    Ok(()) => {
                        session.peer_relay_capable = true;
                        session.respond(Response::ok(id)).await?;
                    }
                    Err(error) => {
                        session.respond_error(id, error).await?;
                    }
                }
                Ok(())
            }
            Method::ReportPaths => {
                let params = match request.decode_params::<ReportPathsParams>() {
                    Ok(params) => params,
                    Err(error) => {
                        session.respond_error(id, error).await?;
                        return Ok(());
                    }
                };
                if let Err(error) = params.validate() {
                    session.respond_error(id, error).await?;
                    return Ok(());
                }
                if !session.report_paths_limit.try_acquire(Instant::now()) {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                match self.handler.report_paths(session.key, params).await {
                    Ok(()) => session.respond(Response::ok(id)).await?,
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::PeerRelayWake => {
                let params = match request.decode_params::<PeerRelayWakeParams>() {
                    Ok(params) => params,
                    Err(error) => {
                        session.respond_error(id, error).await?;
                        return Ok(());
                    }
                };
                if let Err(error) = params.validate() {
                    session.respond_error(id, error).await?;
                    return Ok(());
                }
                if !session
                    .wake_limit
                    .try_acquire(params.relay, params.peer, Instant::now())
                {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                match self.handler.peer_relay_wake(session.key, params).await {
                    Ok(()) => session.respond(Response::ok(id)).await?,
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::Pause => {
                if request.decode_params::<EmptyParams>().is_err() {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidParams))
                        .await?;
                    return Ok(());
                }
                match self.handler.pause(session.key).await {
                    Ok(()) => {
                        let _ = session.respond(Response::ok(id)).await;
                        Err(ConnectionError::Closed)
                    }
                    Err(error) => {
                        session.respond_error(id, error).await?;
                        Ok(())
                    }
                }
            }
            Method::Logout => match self.handler.logout(session.key).await {
                Ok(()) => {
                    let _ = session.respond(Response::ok(id)).await;
                    Err(ConnectionError::Closed)
                }
                Err(error) => {
                    session.respond_error(id, error).await?;
                    Ok(())
                }
            },
            Method::RequestAccess => {
                match request.decode_params::<latchet_proto::control::RequestAccessParams>() {
                    Ok(params) => {
                        if let Err(error) = params.validate() {
                            session.respond_error(id, error).await?;
                            return Ok(());
                        }
                        match self.handler.request_access(session.key, params).await {
                            Ok(result) => {
                                let response = Response::ok_with(id, &result)
                                    .map_err(|_| ConnectionError::Encoding)?;
                                session.respond(response).await?;
                            }
                            Err(error) => session.respond_error(id, error).await?,
                        }
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
            Method::ListAccessRequests => {
                if request.decode_params::<EmptyParams>().is_err() {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::InvalidParams))
                        .await?;
                    return Ok(());
                }
                if !session.list_access_requests.try_acquire(Instant::now()) {
                    session
                        .respond_error(id, ErrorObject::from_code(ErrorCode::RateLimited))
                        .await?;
                    return Ok(());
                }
                match self.handler.list_access_requests(session.key).await {
                    Ok(result) => {
                        let response = Response::ok_with(id, &result)
                            .map_err(|_| ConnectionError::Encoding)?;
                        session.respond(response).await?;
                    }
                    Err(error) => session.respond_error(id, error).await?,
                }
                Ok(())
            }
        }
    }

    /// Builds one map while the session keeps reading control requests.
    async fn build_netmap(
        &self,
        network: &NetworkId,
        key: NodeKey,
        request: NetmapRequest,
        wanted: u64,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let mut attempts = 0u32;
        loop {
            match self.handler.netmap_for(network, key, request.clone()).await {
                // A cached map may advance this connection without carrying
                // the change whose notification was just consumed.
                Ok(Some(push))
                    if !request.first_map && attempts < PUSH_RETRIES && push.version < wanted =>
                {
                    attempts += 1;
                    tokio::time::sleep(PUSH_RETRY_DELAY).await;
                }
                Ok(Some(push)) => break Ok(Some(push)),
                Ok(None) if attempts < PUSH_RETRIES && wanted > request.last_version => {
                    attempts += 1;
                    tokio::time::sleep(PUSH_RETRY_DELAY).await;
                }
                Ok(None) => break Ok(None),
                Err(error) if error.code == ErrorCode::Unauthorized && attempts < PUSH_RETRIES => {
                    attempts += 1;
                    tokio::time::sleep(PUSH_RETRY_DELAY).await;
                }
                Err(error) => break Err(error),
            }
        }
    }

    async fn write_netmap(
        &self,
        session: &mut Session,
        push: Result<Option<NetmapPush>, ErrorObject>,
    ) -> Result<(), ConnectionError> {
        let push = match push {
            Ok(Some(push)) => push,
            Ok(None) => return Ok(()),
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::NetmapTooLarge | ErrorCode::NodeRemoved | ErrorCode::NodeExpired
                ) =>
            {
                let code = error.code;
                session.push_event(PushEvent::MapError { error }).await?;
                return Err(ConnectionError::MapUnavailable(code));
            }
            Err(error) => {
                debug!(node = %short_key(&session.key), code = %error.code, "no netmap to push");
                return Ok(());
            }
        };
        // The handler owns the version decision: a resync may legitimately repeat
        // the version the connection already has, and a whole map may carry a
        // newer version than a delta would. Whatever it returns is written.
        session.last_sent_netmap = push.version;
        for frame in &push.frames {
            session.send(frame).await?;
        }
        #[cfg(feature = "lab-counters")]
        self.handler
            .netmap_push_written(push.frames.iter().map(|frame| frame.len() as u64).sum());
        crate::netmap::recycle(push.frames);
        Ok(())
    }
}

/// How far one node's map versions are ahead of its network's.
struct NodeLead {
    updates: Option<tokio::sync::watch::Receiver<u64>>,
    /// The highest lead seen. Kept when the sender goes away: the versions
    /// already sent do not become smaller.
    value: u64,
}

impl NodeLead {
    fn new(updates: Option<tokio::sync::watch::Receiver<u64>>) -> Self {
        Self { updates, value: 0 }
    }

    fn current(&mut self) -> u64 {
        if let Some(updates) = &mut self.updates {
            self.value = self.value.max(*updates.borrow_and_update());
        }
        self.value
    }

    /// Waits until the lead grows.
    async fn raised(&mut self) {
        loop {
            let before = self.value;
            let open = match &mut self.updates {
                Some(updates) => updates.changed().await.is_ok(),
                None => false,
            };
            if !open {
                wait_forever::<()>().await;
            }
            if self.current() > before {
                return;
            }
        }
    }
}

/// How many times one push waits for a snapshot the node is not in yet.
///
/// The map build serves a snapshot that may be a little older than the newest
/// version; a node that registered after that snapshot existed is invisible to it
/// until the rebuild spacing has passed. Three tries of [PUSH_RETRY_DELAY] cover
/// that spacing with margin and stay far inside the request timeout.
const PUSH_RETRIES: u32 = 3;

/// Wait between two attempts of one push.
const PUSH_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Wait before a build that failed is tried again: one second at first, a
/// minute at most, and up to half as long again, by node, so that the nodes of
/// a server whose database was away do not all come back in the same moment.
pub(super) fn build_retry_delay(key: &NodeKey, failures: u32) -> Duration {
    let base = Duration::from_secs(60.min(1 << failures.min(6)));
    base + base * u32::from(key[0]) / 512
}

/// A burst/refill rate limiter.
pub(super) struct RateLimiter {
    tokens: u32,
    burst: u32,
    refill: Duration,
    last: Instant,
}

impl RateLimiter {
    pub(super) fn new(burst: u32, refill: Duration) -> Self {
        Self::with_now(burst, refill, Instant::now())
    }

    pub(super) fn with_now(burst: u32, refill: Duration, now: Instant) -> Self {
        Self {
            tokens: burst,
            burst,
            refill,
            last: now,
        }
    }

    fn refilled_tokens(&self, now: Instant) -> u32 {
        let elapsed = now.saturating_duration_since(self.last);
        let steps = elapsed.as_nanos() / self.refill.as_nanos().max(1);
        u32::try_from(steps).unwrap_or(u32::MAX)
    }

    pub(super) fn try_acquire(&mut self, now: Instant) -> bool {
        let refilled = self.refilled_tokens(now);
        if refilled > 0 {
            self.tokens = self.tokens.saturating_add(refilled).min(self.burst);
            self.last = if self.tokens == self.burst {
                now
            } else {
                self.last + self.refill * refilled
            };
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    pub(super) fn is_full(&self, now: Instant) -> bool {
        if self.tokens >= self.burst {
            return true;
        }
        self.tokens.saturating_add(self.refilled_tokens(now)) >= self.burst
    }
}

/// Minimum spacing between periodic idle-entry sweeps of [`DelegationLimitMap`].
const DELEGATION_LIMIT_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
/// Map size above which [`DelegationLimitMap`] sweeps idle entries immediately.
const MAX_DELEGATION_LIMIT_ENTRIES: usize = 4096;

/// Per-node token buckets for `mint_child_key` and `revoke_child_key`.
struct DelegationRateLimiters {
    mint: RateLimiter,
    revoke: RateLimiter,
}

impl DelegationRateLimiters {
    fn new(now: Instant) -> Self {
        Self {
            mint: RateLimiter::with_now(
                super::limits::MINT_CHILD_KEY_BURST,
                super::limits::MINT_CHILD_KEY_INTERVAL,
                now,
            ),
            revoke: RateLimiter::with_now(
                super::limits::MINT_CHILD_KEY_BURST,
                super::limits::MINT_CHILD_KEY_INTERVAL,
                now,
            ),
        }
    }

    fn is_idle(&self, now: Instant) -> bool {
        self.mint.is_full(now) && self.revoke.is_full(now)
    }
}

/// Per-node delegation rate limiters kept across reconnects, with idle eviction.
pub(crate) struct DelegationLimitMap {
    entries: std::collections::HashMap<NodeKey, DelegationRateLimiters>,
    last_prune: Instant,
}

impl DelegationLimitMap {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            last_prune: now,
        }
    }

    pub(crate) fn evict_idle(&mut self, now: Instant) {
        self.entries.retain(|_, entry| !entry.is_idle(now));
        self.last_prune = now;
    }

    fn maybe_evict_idle(&mut self, now: Instant) {
        if self.entries.len() > MAX_DELEGATION_LIMIT_ENTRIES
            || now.saturating_duration_since(self.last_prune) >= DELEGATION_LIMIT_PRUNE_INTERVAL
        {
            self.evict_idle(now);
        }
    }

    pub(crate) fn try_acquire_mint(&mut self, key: NodeKey, now: Instant) -> bool {
        self.maybe_evict_idle(now);
        self.entries
            .entry(key)
            .or_insert_with(|| DelegationRateLimiters::new(now))
            .mint
            .try_acquire(now)
    }

    pub(crate) fn try_acquire_revoke(&mut self, key: NodeKey, now: Instant) -> bool {
        self.maybe_evict_idle(now);
        self.entries
            .entry(key)
            .or_insert_with(|| DelegationRateLimiters::new(now))
            .revoke
            .try_acquire(now)
    }
}

impl<H: Handler> ControlServer<H> {
    fn try_acquire_mint_child_key(&self, key: NodeKey) -> bool {
        self.delegation_limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_acquire_mint(key, Instant::now())
    }

    fn try_acquire_revoke_child_key(&self, key: NodeKey) -> bool {
        self.delegation_limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .try_acquire_revoke(key, Instant::now())
    }
}

/// Reads the request id from a payload whose method is unknown.
fn extract_id(payload: &[u8]) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let id = value.get("id")?.as_u64()?;
    if id == 0 || id > latchet_proto::json::MAX_JSON_SAFE_INT as u64 {
        None
    } else {
        Some(id)
    }
}

/// Truncated key for logs.
pub(super) fn short_key(key: &NodeKey) -> String {
    hex::encode(&key[..5])
}

/// Why a connection ended.
#[derive(Debug, thiserror::Error)]
pub(super) enum ConnectionError {
    /// The TLS handshake failed.
    #[error("TLS handshake failed: {0}")]
    Tls(std::io::Error),
    /// The TLS handshake did not finish in time.
    #[error("TLS handshake timed out")]
    HandshakeTimeout,
    /// The peer presented no ed25519 certificate.
    #[error("the peer did not present an ed25519 certificate")]
    NoPeerIdentity,
    /// The first request was not register.
    #[error("the peer did not register in time")]
    RegisterDeadline,
    /// The peer sent a request before registering.
    #[error("the peer sent a request before registering")]
    NotRegistered,
    /// The peer violated the protocol.
    #[error("the peer violated the protocol")]
    ProtocolViolation,
    /// The peer did not negotiate the control channel ALPN.
    #[error("the peer did not negotiate the control channel protocol")]
    NoAlpn,
    /// The peer speaks another protocol version.
    #[error("the peer speaks another protocol version")]
    VersionUnsupported,
    /// The peer closed the connection.
    #[error("the peer closed the connection")]
    Closed,
    /// The connection was idle.
    #[error("the connection was idle")]
    Idle,
    /// The server could not encode a frame.
    #[error("the server could not encode a frame")]
    Encoding,
    /// An I/O error.
    #[error("I/O error: {0}")]
    Io(std::io::Error),
    /// Registration failed in the server state.
    #[error("registration failed")]
    RegistrationFailed,
    /// The node holds too many connections.
    #[error("too many connections for this node")]
    TooManyConnections,
    /// The registration rate limit was exceeded.
    #[error("registration rate limit exceeded")]
    RateLimited,
    /// The node cannot receive a network map on this connection.
    #[error("the network map is unavailable: {0}")]
    MapUnavailable(ErrorCode),
}

/// Counts one attempt for `key` in a one-minute window and says whether it is
/// within `limit`.
///
/// The map holds one entry per key seen in the last minute and is cleared of
/// stale entries before it can grow past a fixed bound.
/// Whether `key` has used fewer than `limit` within its current minute,
/// without using one.
fn under_per_minute<K: std::hash::Hash + Eq>(
    map: &std::collections::HashMap<K, (u32, Instant)>,
    key: &K,
    limit: u32,
) -> bool {
    map.get(key).is_none_or(|(count, started)| {
        *count < limit || started.elapsed() >= Duration::from_secs(60)
    })
}

fn count_per_minute<K: std::hash::Hash + Eq>(
    map: &mut std::collections::HashMap<K, (u32, Instant)>,
    key: K,
    limit: u32,
) -> bool {
    let now = Instant::now();
    if map.len() > 4096 {
        map.retain(|_, (_, started)| now.duration_since(*started) < Duration::from_secs(60));
    }
    let entry = map.entry(key).or_insert((0, now));
    if now.duration_since(entry.1) >= Duration::from_secs(60) {
        *entry = (0, now);
    }
    entry.0 = entry.0.saturating_add(1);
    entry.0 <= limit
}

/// One lookup's place in the budget of its source address.
struct LookupPlace<'a> {
    lookups: &'a Lookups,
    ip: std::net::IpAddr,
}

impl Drop for LookupPlace<'_> {
    fn drop(&mut self) {
        let (lookups, done) = self.lookups;
        let mut lookups = lookups.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(running) = lookups.get_mut(&self.ip) {
            *running -= 1;
            if *running == 0 {
                lookups.remove(&self.ip);
            }
        }
        drop(lookups);
        done.notify_waiters();
    }
}

/// The lookups in flight per source address, and the wake for one that ended.
pub(crate) type Lookups = (
    std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u32>>,
    tokio::sync::Notify,
);

async fn recv_peer_relay(
    rx: &mut Option<tokio::sync::mpsc::Receiver<PushEvent>>,
) -> Option<PushEvent> {
    match rx {
        Some(rx) => rx.recv().await,
        None => wait_forever().await,
    }
}

/// The longest silent session among those that missed their ping.
fn stalest(sessions: &[ActiveSession]) -> Option<usize> {
    sessions
        .iter()
        .enumerate()
        .filter(|(_, session)| session.last_activity.elapsed() > SILENT_SESSION)
        .min_by_key(|(_, session)| session.last_activity)
        .map(|(at, _)| at)
}

/// Whether `id` spoke although a session that registered after it is open, which
/// shows that it is alive and not what a lost network left behind. The sessions
/// are in the order they registered.
fn outlived_newer(sessions: &[ActiveSession], id: u64) -> bool {
    sessions
        .iter()
        .position(|session| session.id == id)
        .is_some_and(|at| at + 1 < sessions.len())
}

/// Whether a register request carries a join key, read before its parameters
/// are checked so the rate limit can be applied first.
fn carries_join_secret(params: &serde_json::Value) -> bool {
    !matches!(
        params.get("join_secret"),
        None | Some(serde_json::Value::Null)
    )
}

/// Whether a failed register also costs the key its free-reconnect budget.
///
/// Only a refusal the server itself made does: once `registered` is true the
/// handler has already accepted the node, and a later error only means the
/// reply afterward did not reach it (a dropped connection, not a refusal), so
/// it must not be charged.
fn charges_reconnect_budget(reconnect: bool, registered: bool, result_is_err: bool) -> bool {
    reconnect && result_is_err && !registered
}

#[cfg(test)]
mod reconnect_budget_tests {
    use super::charges_reconnect_budget;

    #[test]
    fn only_a_refusal_before_registration_charges_the_budget() {
        assert!(charges_reconnect_budget(true, false, true));
        assert!(
            !charges_reconnect_budget(true, true, true),
            "a reply that failed to reach an already-registered node is not a refusal"
        );
        assert!(!charges_reconnect_budget(true, false, false));
        assert!(!charges_reconnect_budget(false, false, true));
    }
}

#[cfg(test)]
mod delegation_limit_tests {
    use super::{DelegationLimitMap, DELEGATION_LIMIT_PRUNE_INTERVAL};
    use crate::limits::{MINT_CHILD_KEY_BURST, MINT_CHILD_KEY_INTERVAL};
    use std::time::{Duration, Instant};

    #[test]
    fn stale_delegation_limit_entries_are_evicted_after_full_refill() {
        let t0 = Instant::now();
        let mut map = DelegationLimitMap::new(t0);
        let node_a = [1u8; 32];
        let node_b = [2u8; 32];
        let node_c = [3u8; 32];

        assert!(map.try_acquire_mint(node_a, t0));
        for _ in 0..3 {
            assert!(map.try_acquire_revoke(node_b, t0));
        }
        assert_eq!(map.entries.len(), 2);

        // After one refill interval, node_a is back to full capacity while
        // node_b still has tokens missing. Another node's call sweeps node_a.
        let t1 = t0 + MINT_CHILD_KEY_INTERVAL.max(DELEGATION_LIMIT_PRUNE_INTERVAL);
        assert!(map.try_acquire_mint(node_c, t1));
        assert!(
            !map.entries.contains_key(&node_a),
            "refilled node_a entry must be evicted"
        );
        assert!(
            map.entries.contains_key(&node_b),
            "partially refilled node_b entry must be retained"
        );
        assert!(map.entries.contains_key(&node_c));

        // Exhaust node_b's full burst and verify it stays tracked until the
        // entire burst has refilled.
        for _ in 0..MINT_CHILD_KEY_BURST {
            map.try_acquire_mint(node_b, t1);
        }
        let half_refill = t1 + MINT_CHILD_KEY_INTERVAL * (MINT_CHILD_KEY_BURST / 2);
        map.evict_idle(half_refill);
        assert!(
            map.entries.contains_key(&node_b),
            "node_b must stay tracked while still below full burst"
        );
        assert!(
            !map.entries.contains_key(&node_c),
            "refilled node_c entry must be evicted"
        );

        let full_refill =
            t1 + MINT_CHILD_KEY_INTERVAL * MINT_CHILD_KEY_BURST + Duration::from_secs(1);
        map.evict_idle(full_refill);
        assert!(
            map.entries.is_empty(),
            "all entries must be evicted once their buckets refill to full capacity"
        );
    }
}

#[cfg(test)]
mod duplicate_key_tests {
    use super::{outlived_newer, ActiveSession, Instant};

    #[test]
    fn only_an_older_session_that_speaks_shows_a_duplicate() {
        let session = |id| ActiveSession {
            id,
            peer_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            hostname: String::new(),
            last_activity: Instant::now(),
        };
        // In the order they registered, whatever order they were accepted in.
        let sessions = [session(2), session(1)];
        assert!(outlived_newer(&sessions, 2));
        assert!(!outlived_newer(&sessions, 1));
        assert!(!outlived_newer(&sessions[..1], 2));
    }
}
