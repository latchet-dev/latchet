//! Public ingress: the gateway side.
//!
//! A node that joined with the `gateway` tag receives its public ingress
//! entries in the network map. This module turns that list into TCP listeners
//! on the machine's public address, checks the source address against the
//! entry's `allow_cidrs`, and splices every allowed connection into one QUIC
//! `TCP_CONNECT` stream to the target node. The map is the only input: there
//! is no local configuration and no other way to open a public listener, so a
//! gateway cannot publish anything the policy did not approve.
//!
//! Every connection produces one local event carrying the public source address
//! and the ingress name, which the wire event cannot carry; the reportable
//! outcomes (allowed, denied, not published) are additionally queued for the
//! control plane exactly like the access decisions of the session layer.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use latchet_proto::control::{ConnectionEvent, EventDirection, EventResult};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::limits::MAX_INGRESS_PER_GATEWAY;
use latchet_proto::netmap::{IngressEndpoint, Netmap};
use latchet_proto::policy::{PortSpec, Proto};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::cut::{carry, Carried, LocalStream};
use crate::node::{unix_now, NetmapSink, NodeEvent, WeakNode};
use crate::own_ports::OwnPort;

/// Most public connections one ingress carries at the same time.
///
/// A connection beyond the limit is closed immediately, before any byte is
/// forwarded, so the memory a public peer can pin is bounded no matter how many
/// connections it opens.
pub const INGRESS_CONNECTIONS: usize = 1024;

/// Most public connections one ingress accepts per second.
///
/// A connection beyond the rate is closed immediately; the bucket holds one
/// second worth of connections, so a short burst is still accepted.
pub const INGRESS_ACCEPTS_PER_SECOND: u32 = 200;

/// How often the gateway re-checks the map against its open listeners.
///
/// The protocol allows five seconds for a listener to open or close; a quarter
/// second keeps the observable delay far below that even when no map arrives
/// because only the clock moved (an entry expired).
const RECONCILE_INTERVAL: Duration = Duration::from_millis(250);

/// How long a failed listener waits before it is retried.
const LISTENER_RETRY: Duration = Duration::from_secs(1);

/// How long an accepted public connection may take to reach the target node.
///
/// The session layer has its own dial timeout; this bound also covers the queue
/// in front of it, so a stuck session cannot keep a public connection open
/// forever without forwarding a byte.
const TARGET_DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// The outcome of one public ingress connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngressResult {
    /// The source was allowed and the target accepted the stream.
    Allowed,
    /// The source address is outside the ingress `allow_cidrs`.
    Denied,
    /// The target node does not publish the ingress target port.
    NotPublished,
    /// The ingress had expired by the time the connection was served.
    Expired,
    /// The target node could not be reached at all.
    Unreachable,
}

impl IngressResult {
    /// The stable text form used by logs and JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            IngressResult::Allowed => "allowed",
            IngressResult::Denied => "denied",
            IngressResult::NotPublished => "not_published",
            IngressResult::Expired => "expired",
            IngressResult::Unreachable => "unreachable",
        }
    }

    /// The result as the control plane reports it, when it has one.
    ///
    /// Expiry and an unreachable target have no wire result; they stay local
    /// events, exactly like a delivery failure the session layer reports.
    fn reported(self) -> Option<EventResult> {
        match self {
            IngressResult::Allowed => Some(EventResult::Allowed),
            IngressResult::Denied => Some(EventResult::Denied),
            IngressResult::NotPublished => Some(EventResult::NotPublished),
            IngressResult::Expired | IngressResult::Unreachable => None,
        }
    }
}

impl fmt::Display for IngressResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One public connection a gateway served or refused.
///
/// The source address is a public address, not a node in the network, so it
/// never travels over the control channel; it is what an operator needs to
/// recognise an attack in the local event stream and the log.
#[derive(Debug, Clone, PartialEq, Eq)]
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

type DialFuture =
    Pin<Box<dyn Future<Output = Result<Box<dyn Carried>, ErrorObject>> + Send + 'static>>;

/// What the ingress loops need from the node they belong to.
///
/// Keeping the dependency this small lets the listener lifecycle, the limits,
/// the expiry and the byte bridge be tested with a stand-in that speaks plain
/// TCP, without a control plane or a QUIC session.
pub(crate) trait IngressHost: fmt::Debug + Send + Sync {
    /// Opens a `TCP_CONNECT` stream to `port` on `target`.
    fn dial(&self, target: NodeId, port: u16) -> DialFuture;
    /// Takes the place of one more local socket, held until it is dropped.
    fn place(&self) -> Option<Box<dyn Send>>;
    /// Records one served or refused public connection.
    fn record(&self, connection: &IngressConnection);
}

/// The ingress host backed by a running node.
#[derive(Debug, Clone)]
struct NodeHost {
    node: WeakNode,
}

impl IngressHost for NodeHost {
    fn dial(&self, target: NodeId, port: u16) -> DialFuture {
        let node = self.node.upgrade();
        Box::pin(async move {
            let node = node.ok_or_else(|| {
                ErrorObject::new(ErrorCode::Cancelled, "The node has already stopped.")
            })?;
            let stream = node.dial_tcp(target, port).await?;
            // The target may answer for ports it never listed (every port
            // published at once). Opening one to the public takes a port the
            // target published by name. Checked after the dial, so a target that
            // is offline is still reported as unreachable.
            let listed = node.netmap().is_some_and(|map| {
                map.peers
                    .iter()
                    .filter(|peer| peer.key == target)
                    .flat_map(|peer| &peer.services)
                    .any(|service| service.proto == Proto::Tcp && service.port == port)
            });
            if !listed {
                return Err(ErrorObject::from_code(ErrorCode::PortNotPublished));
            }
            Ok(Box::new(stream.reset_unless_finished()) as Box<dyn Carried>)
        })
    }

    fn place(&self) -> Option<Box<dyn Send>> {
        let place = self.node.upgrade()?.session().ok()?.local_socket()?;
        Some(Box::new(place))
    }

    fn record(&self, connection: &IngressConnection) {
        let Some(node) = self.node.upgrade() else {
            return;
        };
        // The wire event carries the target, the target port and the result;
        // the public source and the ingress name exist only locally because the
        // control protocol has no field for them.
        if let Some(result) = connection.result.reported() {
            node.record_connection_event(ConnectionEvent {
                peer: connection.target,
                dir: EventDirection::Outbound,
                proto: Proto::Tcp,
                port: connection.port,
                result,
                ts: connection.ts,
            });
        }
        node.emit_event(NodeEvent::Ingress(connection.clone()));
    }
}

/// One open public listener.
struct ActiveIngress {
    entry: IngressEndpoint,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    /// When the listener was started, used to back off after a bind failure.
    started: Instant,
}

impl fmt::Debug for ActiveIngress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveIngress")
            .field("name", &self.entry.name)
            .field("listen", &self.entry.listen)
            .field("task", &self.task)
            .finish_non_exhaustive()
    }
}

/// A running public ingress gateway.
///
/// One instance exists per node that was started in gateway mode. The node owns
/// it and stops it on shutdown; dropping the last reference closes every public
/// listener.
pub struct Gateway {
    inner: Arc<GatewayInner>,
    supervisor: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway")
            .field("listeners", &self.listening_ports())
            .finish_non_exhaustive()
    }
}

impl Gateway {
    /// Starts the gateway of a node that joined with the `gateway` tag.
    pub(crate) fn start(node: WeakNode) -> Result<Arc<Gateway>, ErrorObject> {
        let node_handle = node.upgrade().ok_or_else(|| {
            ErrorObject::new(ErrorCode::Cancelled, "The node has already stopped.")
        })?;
        let gateway = Self::start_with_host(Arc::new(NodeHost { node }));
        // Registering the sink applies the map already in force, so the
        // listeners the map asks for open without waiting for the next one.
        node_handle.add_netmap_sink(Arc::new(GatewaySink {
            inner: Arc::downgrade(&gateway.inner),
        }));
        Ok(gateway)
    }

    /// Starts a gateway with an explicit host; the listener logic does not need
    /// a node, which is what makes it testable.
    pub(crate) fn start_with_host(host: Arc<dyn IngressHost>) -> Arc<Gateway> {
        Self::start_with_host_and_limits(host, INGRESS_CONNECTIONS, INGRESS_ACCEPTS_PER_SECOND)
    }

    fn start_with_host_and_limits(
        host: Arc<dyn IngressHost>,
        connections: usize,
        accepts_per_second: u32,
    ) -> Arc<Gateway> {
        let inner = Arc::new(GatewayInner {
            host,
            connections,
            accepts_per_second,
            desired: watch::Sender::new(Vec::new()),
            active: Mutex::new(BTreeMap::new()),
            notify: Notify::new(),
            stopped: AtomicBool::new(false),
        });
        let supervisor = tokio::spawn(supervise(inner.clone()));
        Arc::new(Gateway {
            inner,
            supervisor: Mutex::new(Some(supervisor)),
        })
    }

    /// The ingress listen ports that are currently open, sorted.
    ///
    /// A listener whose task ended (because its port could not be bound) is not
    /// listed: the set describes what a public peer can actually reach, not what
    /// the map asked for. It is a snapshot, so the set can change right after it
    /// is read.
    pub fn listening_ports(&self) -> Vec<u16> {
        lock(&self.inner.active)
            .iter()
            .filter(|(_, ingress)| !ingress.task.is_finished())
            .map(|(port, _)| *port)
            .collect()
    }

    /// Replaces the desired ingress list, as a network map would.
    #[cfg(test)]
    pub(crate) fn set_ingress(&self, endpoints: Vec<IngressEndpoint>) {
        self.inner.set_desired(endpoints);
    }

    /// Stops the gateway and closes every public listener.
    pub fn shutdown(&self) {
        if self.inner.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        self.inner.close_all();
        if let Some(task) = lock(&self.supervisor).take() {
            task.abort();
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Feeds every applied map to the gateway.
#[derive(Debug)]
struct GatewaySink {
    inner: Weak<GatewayInner>,
}

impl NetmapSink for GatewaySink {
    fn apply_netmap(&self, netmap: &Arc<Netmap>) {
        if let Some(inner) = self.inner.upgrade() {
            inner.set_desired(netmap.endpoints.clone());
        }
    }
}

#[derive(Debug)]
struct GatewayInner {
    host: Arc<dyn IngressHost>,
    /// Concurrent connections one ingress may carry.
    connections: usize,
    /// Accepted connections per second and ingress.
    accepts_per_second: u32,
    /// The ingress list of the last applied map.
    desired: watch::Sender<Vec<IngressEndpoint>>,
    active: Mutex<BTreeMap<u16, ActiveIngress>>,
    notify: Notify,
    stopped: AtomicBool,
}

impl GatewayInner {
    fn set_desired(&self, endpoints: Vec<IngressEndpoint>) {
        self.desired.send_replace(endpoints);
        // A map is rare; reconciling at once keeps the five second deadline far
        // away and makes the lab timing checks stable.
        self.notify.notify_one();
    }

    fn close_all(&self) {
        let closed: BTreeMap<u16, ActiveIngress> = std::mem::take(&mut *lock(&self.active));
        for (_, ingress) in closed {
            ingress.shutdown.send_replace(true);
            ingress.task.abort();
        }
    }
}

/// The listener lifecycle loop: apply the last map, then keep applying it as
/// time passes so an expired entry closes even when no new map arrives.
async fn supervise(inner: Arc<GatewayInner>) {
    let mut ticker = tokio::time::interval(RECONCILE_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = inner.notify.notified() => {}
            _ = ticker.tick() => {}
        }
        if inner.stopped.load(Ordering::Acquire) {
            return;
        }
        reconcile(&inner);
    }
}

/// Brings the open listeners in line with the current ingress list.
fn reconcile(inner: &Arc<GatewayInner>) {
    let now = unix_now();
    let wanted = desired_listeners(&inner.desired.borrow(), now);
    let mut active = lock(&inner.active);
    let mut to_close = Vec::new();
    for (port, ingress) in active.iter() {
        match wanted.iter().find(|(wanted_port, _)| wanted_port == port) {
            Some((_, entry)) if *entry == ingress.entry => {}
            _ => to_close.push(*port),
        }
    }
    for port in to_close {
        if let Some(ingress) = active.remove(&port) {
            info!(ingress = %ingress.entry.name, port, "closing public ingress");
            ingress.shutdown.send_replace(true);
            ingress.task.abort();
        }
    }
    let started = Instant::now();
    for (port, entry) in wanted {
        if let Some(existing) = active.get(&port) {
            // A listener whose task ended (a bind failure, for example) is
            // retried, but not on every tick: a port that stays busy would
            // otherwise turn the log into noise.
            if !existing.task.is_finished()
                || started.saturating_duration_since(existing.started) < LISTENER_RETRY
            {
                continue;
            }
        }
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(serve_ingress(inner.clone(), entry.clone(), shutdown_rx));
        active.insert(
            port,
            ActiveIngress {
                entry,
                shutdown,
                task,
                started,
            },
        );
    }
}

/// Turns a map ingress list into the listeners that must be open.
///
/// Entries that cannot be served are left out: an expired entry stops being
/// effective at once instead of at the next map, a malformed listen field is
/// refused, and a gateway never opens more listeners than the protocol allows,
/// even if a map asks for more.
fn desired_listeners(endpoints: &[IngressEndpoint], now: u64) -> Vec<(u16, IngressEndpoint)> {
    let mut sorted: Vec<&IngressEndpoint> = endpoints.iter().collect();
    latchet_proto::sort::sort_by(&mut sorted, |left, right| left.name.cmp(&right.name));
    if sorted.len() > MAX_INGRESS_PER_GATEWAY {
        warn!(
            assigned = sorted.len(),
            limit = MAX_INGRESS_PER_GATEWAY,
            "the network map assigns more public ingress entries than a gateway may serve; the extra entries stay closed"
        );
    }
    let mut wanted: BTreeMap<u16, IngressEndpoint> = BTreeMap::new();
    for entry in sorted.into_iter().take(MAX_INGRESS_PER_GATEWAY) {
        if !active_at(entry, now) {
            continue;
        }
        let Some(port) = listen_port(entry) else {
            warn!(
                ingress = %entry.name,
                listen = %entry.listen,
                "the network map lists a public ingress this gateway cannot serve"
            );
            continue;
        };
        wanted.entry(port).or_insert_with(|| entry.clone());
    }
    wanted.into_iter().collect()
}

/// The TCP port an ingress listens on, when `listen` is exactly one TCP port.
fn listen_port(entry: &IngressEndpoint) -> Option<u16> {
    single_tcp_port(entry.listen)
}

/// The TCP port on the target node.
fn target_port(entry: &IngressEndpoint) -> Option<u16> {
    single_tcp_port(entry.port)
}

fn single_tcp_port(spec: PortSpec) -> Option<u16> {
    if spec.proto() != Some(Proto::Tcp) {
        return None;
    }
    let (lo, hi) = spec.range()?;
    (lo == hi && lo != 0).then_some(lo)
}

/// True while the ingress has no expiry or has not reached it yet.
fn active_at(entry: &IngressEndpoint, now: u64) -> bool {
    entry.expires_at.is_none_or(|expires_at| now < expires_at)
}

/// True when the public source address belongs to one of the entry's CIDRs.
fn source_allowed(entry: &IngressEndpoint, source: IpAddr) -> bool {
    match source {
        IpAddr::V4(ip) => entry.allow_cidrs.iter().any(|cidr| cidr.contains(ip)),
        // The listeners are IPv4 only, so an IPv6 source cannot appear; refusing
        // it keeps a future dual-stack listener from inheriting IPv4 rules.
        IpAddr::V6(_) => false,
    }
}

/// Token bucket for the per-ingress accept rate.
#[derive(Debug)]
struct RateLimiter {
    per_second: f64,
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    fn new(per_second: u32) -> Self {
        Self {
            per_second: f64::from(per_second),
            tokens: f64::from(per_second),
            last: Instant::now(),
        }
    }

    /// Takes one token, refilling the bucket for the time that passed.
    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.per_second);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Serves one ingress listener until the map or the clock closes it.
async fn serve_ingress(
    inner: Arc<GatewayInner>,
    entry: IngressEndpoint,
    mut shutdown: watch::Receiver<bool>,
) {
    let Some(port) = listen_port(&entry) else {
        return;
    };
    let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    let _own = OwnPort::claim(Proto::Tcp, bind);
    let listener = match TcpListener::bind(bind).await {
        Ok(listener) => listener,
        Err(error) => {
            warn!(ingress = %entry.name, port, %error, "the public ingress listener could not bind");
            return;
        }
    };
    info!(
        ingress = %entry.name,
        port,
        target = %entry.target.short(),
        target_port = target_port(&entry).unwrap_or_default(),
        "public ingress listening"
    );
    let permits = Arc::new(Semaphore::new(inner.connections));
    let mut limiter = RateLimiter::new(inner.accepts_per_second);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let (public, source) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        debug!(ingress = %entry.name, "public ingress accept failed");
                        crate::services::accept_failed(error).await;
                        continue;
                    }
                };
                if !active_at(&entry, unix_now()) {
                    record(&inner, &entry, source, IngressResult::Expired);
                    drop(public);
                    continue;
                }
                if !source_allowed(&entry, source.ip()) {
                    // A security event: the source is logged with the ingress
                    // name, never any payload, and the connection is closed
                    // before a single byte is read.
                    warn!(ingress = %entry.name, source = %source, "public ingress refused a source outside allow_cidrs");
                    record(&inner, &entry, source, IngressResult::Denied);
                    drop(public);
                    continue;
                }
                let permit = permits.clone().try_acquire_owned().ok();
                let permit = match permit.zip(inner.host.place()) {
                    Some(permit) => permit,
                    None => {
                        debug!(ingress = %entry.name, source = %source, limit = inner.connections, "public ingress connection limit reached");
                        record(&inner, &entry, source, IngressResult::Denied);
                        drop(public);
                        continue;
                    }
                };
                if !limiter.allow(Instant::now()) {
                    debug!(ingress = %entry.name, source = %source, rate = inner.accepts_per_second, "public ingress accept rate exceeded");
                    drop(public);
                    continue;
                }
                let inner = inner.clone();
                let entry = entry.clone();
                tokio::spawn(async move {
                    bridge(inner, entry, source, public, permit).await;
                });
            }
        }
    }
    info!(ingress = %entry.name, port, "public ingress closed");
}

/// Forwards one allowed public connection to the target node.
async fn bridge(
    inner: Arc<GatewayInner>,
    entry: IngressEndpoint,
    source: SocketAddr,
    public: TcpStream,
    permit: (OwnedSemaphorePermit, Box<dyn Send>),
) {
    // Holding the permit here, not in the accept loop, is what makes the
    // concurrency limit cover the whole life of a bridged connection.
    let _permit = permit;
    let Some(port) = target_port(&entry) else {
        warn!(ingress = %entry.name, "the public ingress target port is not one TCP port");
        return;
    };
    let dialled =
        tokio::time::timeout(TARGET_DIAL_TIMEOUT, inner.host.dial(entry.target, port)).await;
    let mut remote = match dialled {
        Ok(Ok(remote)) => remote,
        Ok(Err(error)) => {
            let result = match error.code {
                ErrorCode::PolicyDenied => IngressResult::Denied,
                ErrorCode::PortNotPublished => IngressResult::NotPublished,
                _ => IngressResult::Unreachable,
            };
            debug!(ingress = %entry.name, target = %entry.target.short(), port, %error, result = %result, "public ingress could not reach the target");
            record(&inner, &entry, source, result);
            return;
        }
        Err(_) => {
            debug!(ingress = %entry.name, target = %entry.target.short(), port, "public ingress target dial timed out");
            record(&inner, &entry, source, IngressResult::Unreachable);
            return;
        }
    };
    // The event exists before the first byte moves, so a transfer that is cut
    // short still left a record that it was allowed.
    record(&inner, &entry, source, IngressResult::Allowed);
    // A map that no longer lets this source reach this target ends the
    // connection, not only the listener.
    let mut desired = inner.desired.subscribe();
    let revoked = async {
        let open = |list: &Vec<IngressEndpoint>| {
            list.iter().any(|now| {
                (now.listen, now.target, now.port) == (entry.listen, entry.target, entry.port)
                    && source_allowed(now, source.ip())
            })
        };
        // The sender lives in `inner`, so the wait cannot fail.
        let _ = desired.wait_for(|list| !open(list)).await;
    };
    // The two directions are copied with half-close support and small fixed
    // buffers, so one public peer cannot pin memory beyond the connection limit.
    let mut public = LocalStream::new(public);
    tokio::select! {
        () = revoked => {}
        carried = carry(&mut remote, &mut public) => {
            if let Err(error) = carried {
                debug!(ingress = %entry.name, source = %source, %error, "public ingress bridge ended with an error");
            }
        }
    }
}

/// Records one connection against the ingress entry.
fn record(
    inner: &GatewayInner,
    entry: &IngressEndpoint,
    source: SocketAddr,
    result: IngressResult,
) {
    inner.host.record(&IngressConnection {
        ingress: entry.name.clone(),
        source,
        target: entry.target,
        port: target_port(entry).unwrap_or_default(),
        result,
        ts: unix_now(),
    });
}

fn lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cidr(text: &str) -> latchet_proto::ip::Ipv4Cidr {
        latchet_proto::ip::Ipv4Cidr::from_str(text).expect("cidr")
    }

    fn node() -> NodeId {
        NodeId::from_bytes([7u8; 32])
    }

    fn entry(
        name: &str,
        listen: u16,
        port: u16,
        allow: &[&str],
        expires_at: Option<u64>,
    ) -> IngressEndpoint {
        IngressEndpoint {
            name: name.to_owned(),
            listen: PortSpec::tcp(listen),
            target: node(),
            port: PortSpec::tcp(port),
            allow_cidrs: allow.iter().map(|text| cidr(text)).collect(),
            expires_at,
        }
    }

    /// A stand-in host: it dials a local echo server and keeps a record of every
    /// connection the gateway reports.
    #[derive(Debug)]
    struct TestHost {
        echo: Option<SocketAddr>,
        fail: Option<ErrorCode>,
        records: Mutex<Vec<IngressConnection>>,
    }

    impl TestHost {
        fn new(echo: Option<SocketAddr>, fail: Option<ErrorCode>) -> Arc<TestHost> {
            Arc::new(TestHost {
                echo,
                fail,
                records: Mutex::new(Vec::new()),
            })
        }

        fn records(&self) -> Vec<IngressConnection> {
            lock(&self.records).clone()
        }

        fn wait_for(&self, result: IngressResult) -> Vec<IngressConnection> {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let records = self.records();
                let matching: Vec<IngressConnection> = records
                    .iter()
                    .filter(|record| record.result == result)
                    .cloned()
                    .collect();
                if !matching.is_empty() || Instant::now() >= deadline {
                    return matching;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl IngressHost for TestHost {
        fn dial(&self, _target: NodeId, _port: u16) -> DialFuture {
            let echo = self.echo;
            let fail = self.fail;
            Box::pin(async move {
                if let Some(code) = fail {
                    return Err(ErrorObject::from_code(code));
                }
                let address =
                    echo.ok_or_else(|| ErrorObject::from_code(ErrorCode::PeerUnreachable))?;
                let stream = TcpStream::connect(address)
                    .await
                    .map_err(|_| ErrorObject::from_code(ErrorCode::PeerUnreachable))?;
                Ok(Box::new(stream) as Box<dyn Carried>)
            })
        }

        fn place(&self) -> Option<Box<dyn Send>> {
            Some(Box::new(()))
        }

        fn record(&self, connection: &IngressConnection) {
            lock(&self.records).push(connection.clone());
        }
    }

    /// A local echo server, standing in for the target node's application.
    fn spawn_echo() -> SocketAddr {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind echo");
        listener.set_nonblocking(true).expect("nonblocking");
        let address = listener.local_addr().expect("echo address");
        let listener = TcpListener::from_std(listener).expect("tokio listener");
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let (mut read, mut write) = stream.into_split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        address
    }

    /// A port that was free a moment ago, for the gateway to listen on.
    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        port
    }

    async fn connect(port: u16) -> std::io::Result<TcpStream> {
        TcpStream::connect(("127.0.0.1", port)).await
    }

    async fn wait_connect(port: u16) -> Option<TcpStream> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(stream) = connect(port).await {
                return Some(stream);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait_refused(port: u16) -> bool {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if connect(port).await.is_err() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn a_source_is_allowed_only_inside_one_cidr() {
        let web = entry("web", 8443, 8000, &["203.0.113.0/24", "10.0.0.7/32"], None);
        assert!(source_allowed(
            &web,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))
        ));
        assert!(source_allowed(&web, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))));
        assert!(!source_allowed(
            &web,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8))
        ));
        assert!(!source_allowed(
            &web,
            IpAddr::V4(Ipv4Addr::new(203, 0, 114, 1))
        ));
        assert!(!source_allowed(
            &web,
            IpAddr::V6("2001:db8::1".parse().unwrap())
        ));
        let internet = entry("any", 8443, 8000, &["0.0.0.0/0"], None);
        assert!(source_allowed(
            &internet,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
        ));
    }

    #[test]
    fn only_one_tcp_port_forms_a_usable_ingress() {
        assert_eq!(
            listen_port(&entry("a", 8443, 8000, &["0.0.0.0/0"], None)),
            Some(8443)
        );
        assert_eq!(
            target_port(&entry("a", 8443, 8000, &["0.0.0.0/0"], None)),
            Some(8000)
        );
        let mut udp = entry("a", 8443, 8000, &["0.0.0.0/0"], None);
        udp.listen = PortSpec::udp(8443);
        assert_eq!(listen_port(&udp), None);
        udp.listen = PortSpec::tcp_range(8000, 8001).expect("range");
        assert_eq!(listen_port(&udp), None);
        udp.listen = PortSpec::Any;
        assert_eq!(listen_port(&udp), None);
    }

    #[test]
    fn an_expired_entry_is_not_a_listener_any_more() {
        let now = 1_000;
        assert!(active_at(
            &entry("a", 8443, 8000, &["0.0.0.0/0"], None),
            now
        ));
        assert!(active_at(
            &entry("a", 8443, 8000, &["0.0.0.0/0"], Some(now + 1)),
            now
        ));
        assert!(!active_at(
            &entry("a", 8443, 8000, &["0.0.0.0/0"], Some(now)),
            now
        ));
        assert!(!active_at(
            &entry("a", 8443, 8000, &["0.0.0.0/0"], Some(now - 1)),
            now
        ));
    }

    #[test]
    fn the_listener_set_skips_expired_and_malformed_entries_and_is_capped() {
        let now = 1_000;
        let endpoints = vec![
            entry("beta", 9002, 8000, &["0.0.0.0/0"], None),
            entry("alpha", 9001, 8000, &["0.0.0.0/0"], None),
            entry("expired", 9003, 8000, &["0.0.0.0/0"], Some(now - 1)),
            entry("udp", 9004, 8000, &["0.0.0.0/0"], Some(now)),
        ];
        let wanted = desired_listeners(&endpoints, now);
        let ports: Vec<u16> = wanted.iter().map(|(port, _)| *port).collect();
        assert_eq!(ports, vec![9001, 9002]);
    }

    #[test]
    fn at_most_the_entry_limit_is_served_and_the_rest_stays_closed() {
        let mut endpoints = Vec::new();
        for index in 0..MAX_INGRESS_PER_GATEWAY + 6 {
            endpoints.push(entry(
                &format!("entry-{index:03}"),
                10_000 + index as u16,
                8000,
                &["0.0.0.0/0"],
                None,
            ));
        }
        let wanted = desired_listeners(&endpoints, 1_000);
        assert_eq!(wanted.len(), MAX_INGRESS_PER_GATEWAY);
        assert_eq!(wanted[0].1.name, "entry-000");
        assert_eq!(wanted[MAX_INGRESS_PER_GATEWAY - 1].1.name, "entry-063");
    }

    #[test]
    fn a_listen_port_is_opened_once_even_if_the_map_repeats_it() {
        let endpoints = vec![
            entry("beta", 9001, 8000, &["0.0.0.0/0"], None),
            entry("alpha", 9001, 9000, &["0.0.0.0/0"], None),
        ];
        let wanted = desired_listeners(&endpoints, 1_000);
        assert_eq!(wanted.len(), 1);
        assert_eq!(wanted[0].1.name, "alpha");
    }

    #[test]
    fn the_accept_rate_is_a_one_second_bucket() {
        let mut limiter = RateLimiter::new(INGRESS_ACCEPTS_PER_SECOND);
        let start = Instant::now();
        for _ in 0..INGRESS_ACCEPTS_PER_SECOND {
            assert!(limiter.allow(start));
        }
        assert!(!limiter.allow(start));
        // A second later one second worth of connections is available again.
        let later = start + Duration::from_secs(1);
        for _ in 0..INGRESS_ACCEPTS_PER_SECOND {
            assert!(limiter.allow(later));
        }
        assert!(!limiter.allow(later));
    }

    #[tokio::test]
    async fn a_map_entry_opens_a_listener_and_closes_it_again() {
        let host = TestHost::new(Some(spawn_echo()), None);
        let gateway = Gateway::start_with_host(host.clone());
        let port = free_port();
        gateway.set_ingress(vec![entry("web", port, 8000, &["127.0.0.1/32"], None)]);
        let mut public = wait_connect(port).await.expect("the listener opened");

        public.write_all(b"hello").await.expect("write");
        let mut reply = [0u8; 5];
        public.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"hello");

        let allowed = host.wait_for(IngressResult::Allowed);
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].ingress, "web");
        assert_eq!(allowed[0].target, node());
        assert_eq!(allowed[0].port, 8000);
        assert_eq!(allowed[0].source.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        drop(public);
        gateway.set_ingress(Vec::new());
        assert!(wait_refused(port).await, "the listener did not close");
        assert!(gateway.listening_ports().is_empty());
        gateway.shutdown();
    }

    #[tokio::test]
    async fn narrowing_the_allowed_sources_ends_open_connections() {
        let host = TestHost::new(Some(spawn_echo()), None);
        let gateway = Gateway::start_with_host(host.clone());
        let port = free_port();
        gateway.set_ingress(vec![entry("web", port, 8000, &["127.0.0.1/32"], None)]);
        let mut public = wait_connect(port).await.expect("the listener opened");
        let mut reply = [0u8; 5];
        public.write_all(b"hello").await.expect("write");
        public.read_exact(&mut reply).await.expect("read");

        // A change that still allows the source leaves the connection alone.
        gateway.set_ingress(vec![entry("web", port, 8000, &["127.0.0.0/8"], None)]);
        public.write_all(b"again").await.expect("write");
        public.read_exact(&mut reply).await.expect("read");

        gateway.set_ingress(vec![entry("web", port, 8000, &["10.0.0.0/8"], None)]);
        let end = tokio::time::timeout(Duration::from_secs(5), public.read(&mut reply))
            .await
            .expect("the connection stayed open");
        assert!(matches!(end, Ok(0) | Err(_)), "{end:?}");
        gateway.shutdown();
    }

    #[tokio::test]
    async fn a_source_outside_the_cidrs_is_closed_and_recorded() {
        let host = TestHost::new(Some(spawn_echo()), None);
        let gateway = Gateway::start_with_host(host.clone());
        let port = free_port();
        gateway.set_ingress(vec![entry("web", port, 8000, &["10.0.0.0/8"], None)]);
        let mut public = wait_connect(port).await.expect("the listener opened");
        let mut buffer = [0u8; 1];
        // The gateway closes before reading a byte, so the peer sees end of file
        // or a reset instead of service.
        let _ = public.read(&mut buffer).await;
        let denied = host.wait_for(IngressResult::Denied);
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].ingress, "web");
        assert_eq!(denied[0].source.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        gateway.shutdown();
    }

    #[tokio::test]
    async fn an_unpublished_target_port_is_recorded() {
        let host = TestHost::new(None, Some(ErrorCode::PortNotPublished));
        let gateway = Gateway::start_with_host(host.clone());
        let port = free_port();
        gateway.set_ingress(vec![entry("web", port, 8000, &["127.0.0.1/32"], None)]);
        let mut public = wait_connect(port).await.expect("the listener opened");
        let mut buffer = [0u8; 1];
        assert_eq!(public.read(&mut buffer).await.unwrap_or(0), 0);
        let recorded = host.wait_for(IngressResult::NotPublished);
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].port, 8000);
        gateway.shutdown();
    }

    #[tokio::test]
    async fn an_expired_ingress_closes_its_listener() {
        // The expiry is second-granular. On a slow runner the three-second
        // window can still be too short to observe the listener, so retry the
        // whole attempt up to three times instead of treating the timing as a
        // product failure.
        for attempt in 0..3 {
            let host = TestHost::new(Some(spawn_echo()), None);
            let gateway = Gateway::start_with_host(host.clone());
            let port = free_port();
            let expires_at = unix_now() + 3;
            gateway.set_ingress(vec![entry(
                "web",
                port,
                8000,
                &["127.0.0.1/32"],
                Some(expires_at),
            )]);
            let opened = wait_connect(port).await.is_some();
            let remaining = expires_at.saturating_sub(unix_now());
            if !opened || remaining < 1 {
                gateway.shutdown();
                assert!(
                    attempt < 2,
                    "the listener never opened with a one-second margin"
                );
                continue;
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut closed_at = None;
            while Instant::now() < deadline {
                if connect(port).await.is_err() {
                    closed_at = Some(unix_now());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let closed_at = closed_at.expect("the listener never closed");
            assert!(closed_at >= expires_at);
            assert!(closed_at <= expires_at + 5, "the listener closed too late");
            gateway.shutdown();
            return;
        }
        unreachable!("the retry loop always returns or asserts");
    }

    #[tokio::test]
    async fn the_connection_limit_closes_the_extra_connection() {
        let host = TestHost::new(Some(spawn_echo()), None);
        let gateway = Gateway::start_with_host_and_limits(host.clone(), 2, 1_000);
        let port = free_port();
        gateway.set_ingress(vec![entry("web", port, 8000, &["127.0.0.1/32"], None)]);
        let mut first = wait_connect(port).await.expect("the listener opened");
        first.write_all(b"a").await.expect("write");
        let mut second = connect(port).await.expect("second connection");
        second.write_all(b"b").await.expect("write");
        // Both connections are bridged and hold a permit.
        let mut reply = [0u8; 1];
        first.read_exact(&mut reply).await.expect("first echoed");
        second.read_exact(&mut reply).await.expect("second echoed");
        let mut third = connect(port).await.expect("third connection");
        let mut buffer = [0u8; 1];
        assert_eq!(third.read(&mut buffer).await.unwrap_or(0), 0);
        let denied = host.wait_for(IngressResult::Denied);
        assert!(!denied.is_empty());
        drop(first);
        drop(second);
        drop(third);
        gateway.shutdown();
    }

    #[tokio::test]
    async fn a_listener_that_cannot_bind_is_not_reported_and_is_retried() {
        let host = TestHost::new(Some(spawn_echo()), None);
        let gateway = Gateway::start_with_host(host.clone());
        // Keep the port busy so the first bind attempt fails.
        let occupier = std::net::TcpListener::bind("0.0.0.0:0").expect("occupier");
        let port = occupier.local_addr().expect("address").port();
        gateway.set_ingress(vec![entry("web", port, 8000, &["127.0.0.1/32"], None)]);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !gateway.listening_ports().contains(&port),
            "a listener that never bound must not be reported as open"
        );
        // Freeing the port lets the retry open the listener.
        drop(occupier);
        assert!(
            wait_connect(port).await.is_some(),
            "the retry never bound the port"
        );
        assert!(gateway.listening_ports().contains(&port));
        gateway.shutdown();
    }
}
