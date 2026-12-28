//! The router role: which requests a router accepts, how a host name target is
//! resolved once and the per-source limits that keep one peer from exhausting a
//! router.
//!
//! The routing checks themselves live in the protocol crate, so the control
//! plane and the router share one implementation; this module adds the parts that
//! need the network stack: name resolution, address filtering after resolution and
//! the connection attempt.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::Ipv4Cidr;
#[cfg(feature = "daemon")]
use latchet_proto::limits::{MAX_DIRECT_PATH_PEERS, MAX_PATH_CANDIDATES};
use latchet_proto::limits::{
    MAX_NETMAP_PEERS, MAX_VIA_CONCURRENT_RESOLUTIONS, MAX_VIA_CONNECTIONS_PER_SECOND,
    MAX_VIA_CONNECTIONS_PER_SOURCE, MAX_VIA_RESOLUTIONS_PER_SOURCE, MAX_VIA_RESOLVED_ADDRESSES,
    VIA_RESOLVE_TIMEOUT_SECS,
};
use latchet_proto::policy::Proto;
use latchet_proto::routes::{self, HostMatch, HostPattern, RouteIn, RouteRefusal, ViaTarget};

/// How long one connection attempt to a routed target may take.
pub const VIA_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long all attempts for one request may take together.
pub const VIA_TOTAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The range this host's own TUN device answers for, if it has one.
///
/// Process wide, like the bypass mark: it describes the host's routing.
static OWN_BLOCK: RwLock<Option<Ipv4Cidr>> = RwLock::new(None);

/// Names the range this host's own TUN device answers for.
///
/// A connection the router opens to an address in it enters the network again
/// as the router itself, so what the policy gives the router would be open to
/// every node that may route through it. No route reaches the range.
pub fn set_own_block(block: Option<Ipv4Cidr>) {
    *OWN_BLOCK.write().unwrap_or_else(|error| error.into_inner()) = block;
}

fn own_block() -> Option<Ipv4Cidr> {
    *OWN_BLOCK.read().unwrap_or_else(|error| error.into_inner())
}

/// True for an address that means something only behind this host's own TUN
/// device: a peer or a name that a network answers for.
pub fn is_own_address(ip: IpAddr) -> bool {
    let Some(block) = own_block() else {
        return false;
    };
    match ip {
        IpAddr::V4(ip) => block.contains(ip),
        IpAddr::V6(ip) => crate::path::in_reserved_ipv6(ip),
    }
}

/// Counts the changes to the system routes into this host's TUN device, and to
/// the ports this process listens on for its own user.
static OWN_ROUTES: AtomicU32 = AtomicU32::new(0);

/// Says that the system routes into this host's TUN device may have changed,
/// so the open routed UDP associations look again where they send.
pub fn own_routes_changed() {
    OWN_ROUTES.fetch_add(1, Ordering::Release);
}

/// The current count of [own_routes_changed].
pub fn own_routes_version() -> u32 {
    OWN_ROUTES.load(Ordering::Acquire)
}

/// True when the host would send to the address through its own TUN device.
///
/// That is the whole local block, and also every route or exit this node uses
/// itself. The system's routing table is asked instead of a copy of the
/// installed routes, so the answer also holds for routes changed by others.
pub(crate) fn enters_own_device(ip: Ipv4Addr) -> bool {
    enters_device(ip, crate::egress::route_source)
}

fn enters_device(ip: Ipv4Addr, source: fn(SocketAddr) -> Option<IpAddr>) -> bool {
    own_block().is_some_and(|block| {
        block.contains(ip)
            || source(SocketAddr::from((ip, 9))).is_some_and(|source| in_block(block, source))
    })
}

/// How long a cached `enters_own_tunnel` lookup stays valid before re-checking
/// the kernel routing table for changes made by external processes.
#[cfg(feature = "daemon")]
const OWN_TUNNEL_CACHE_TTL: Duration = Duration::from_secs(30);

/// Maximum cached IPv4 destinations in `enters_own_tunnel`: matches the worst
/// case of probing every candidate of every direct peer.
#[cfg(feature = "daemon")]
const OWN_TUNNEL_CACHE_MAX_ENTRIES: usize = MAX_DIRECT_PATH_PEERS * MAX_PATH_CANDIDATES;

/// Incremented when the transport observes a host network change so cached
/// `enters_own_tunnel` decisions are discarded immediately.
#[cfg(feature = "daemon")]
static OWN_TUNNEL_CACHE_GENERATION: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "daemon")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunnelRouteStamp {
    routes_version: u32,
    generation: u32,
    block: Ipv4Cidr,
    bypass_mark: Option<u32>,
    transport_interface: u32,
}

#[cfg(feature = "daemon")]
#[derive(Debug, Clone, Copy)]
struct TunnelRouteEntry {
    enters: bool,
    checked_at: Instant,
}

#[cfg(feature = "daemon")]
#[derive(Default)]
struct TunnelRouteCache {
    stamp: Option<TunnelRouteStamp>,
    entries: HashMap<(Ipv4Addr, bool), TunnelRouteEntry>,
}

#[cfg(feature = "daemon")]
static OWN_TUNNEL_CACHE: LazyLock<Mutex<TunnelRouteCache>> =
    LazyLock::new(|| Mutex::new(TunnelRouteCache::default()));

/// Discards cached `enters_own_tunnel` decisions after a host network change.
#[cfg(feature = "daemon")]
pub(crate) fn invalidate_own_tunnel_cache() {
    OWN_TUNNEL_CACHE_GENERATION.fetch_add(1, Ordering::Release);
    let mut cache = OWN_TUNNEL_CACHE
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache.entries.clear();
}

#[cfg(feature = "daemon")]
impl TunnelRouteStamp {
    fn current(block: Ipv4Cidr) -> Self {
        Self {
            routes_version: own_routes_version(),
            generation: OWN_TUNNEL_CACHE_GENERATION.load(Ordering::Acquire),
            block,
            bypass_mark: crate::egress::bypass_mark(),
            transport_interface: crate::egress::transport_interface_index(),
        }
    }
}

#[cfg(feature = "daemon")]
fn enters_own_ipv6(ip: std::net::Ipv6Addr) -> bool {
    crate::path::in_reserved_ipv6(ip)
        || OWN_IPV6
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .any(|own| own.octets()[..6] == ip.octets()[..6])
}

#[cfg(feature = "daemon")]
fn enters_own_tunnel_with<B, S, F>(
    cache: &Mutex<TunnelRouteCache>,
    to: SocketAddr,
    transport: bool,
    now: Instant,
    read_block: B,
    read_stamp: S,
    lookup: F,
) -> bool
where
    B: Fn() -> Option<Ipv4Cidr>,
    S: Fn(Ipv4Cidr) -> TunnelRouteStamp,
    F: FnOnce(Ipv4Addr, Ipv4Cidr) -> bool,
{
    let ip = match to.ip().to_canonical() {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(ip) => return enters_own_ipv6(ip),
    };
    if ip.is_loopback() {
        return false;
    }
    let Some(block) = read_block() else {
        return false;
    };
    if block.contains(ip) {
        return true;
    }

    let stamp = read_stamp(block);
    let key = (ip, transport);

    {
        let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
        if guard.stamp != Some(stamp) {
            guard.entries.clear();
            guard.stamp = Some(stamp);
        } else if let Some(&entry) = guard.entries.get(&key) {
            if now.saturating_duration_since(entry.checked_at) < OWN_TUNNEL_CACHE_TTL {
                return entry.enters;
            }
        }
    }

    let enters = lookup(ip, block);

    // Skip caching if routing state changed while the kernel lookup was running.
    let Some(after_block) = read_block() else {
        return enters;
    };
    if read_stamp(after_block) != stamp {
        return enters;
    }

    let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
    if guard.stamp != Some(stamp) {
        guard.entries.clear();
        guard.stamp = Some(stamp);
    }
    if !guard.entries.contains_key(&key) && guard.entries.len() >= OWN_TUNNEL_CACHE_MAX_ENTRIES {
        guard.entries.clear();
    }
    guard.entries.insert(
        key,
        TunnelRouteEntry {
            enters,
            checked_at: now,
        },
    );
    enters
}

/// True when what this host sends to an address goes into its own TUN device.
#[cfg(feature = "daemon")]
pub fn enters_own_tunnel(to: SocketAddr) -> bool {
    enters_tunnel(to, false, crate::egress::route_source)
}

/// True when a datagram of the transport itself would go into this host's own
/// TUN device.
///
/// A subnet router's LAN address lies in the subnet it routes, so a node that
/// uses the route finds that address behind the route. A probe sent there is
/// carried through the tunnel and answered, but the tunnel cannot run over
/// itself.
#[cfg(feature = "daemon")]
pub(crate) fn transport_enters_own_tunnel(to: SocketAddr) -> bool {
    enters_tunnel(to, true, crate::egress::transport_source)
}

#[cfg(feature = "daemon")]
fn enters_tunnel(
    to: SocketAddr,
    transport: bool,
    source: fn(SocketAddr) -> Option<IpAddr>,
) -> bool {
    enters_own_tunnel_with(
        &OWN_TUNNEL_CACHE,
        to,
        transport,
        Instant::now(),
        own_block,
        TunnelRouteStamp::current,
        |ip, block| source(SocketAddr::from((ip, 9))).is_some_and(|source| in_block(block, source)),
    )
}

/// The addresses of this host's own TUN device in its networks, each of which
/// has the /48 around one. The prefix of the mapped names is the same on every
/// device and not listed.
#[cfg(feature = "daemon")]
static OWN_IPV6: RwLock<Vec<std::net::Ipv6Addr>> = RwLock::new(Vec::new());

/// Names the IPv6 addresses this host's own TUN device has.
#[cfg(feature = "daemon")]
pub fn set_own_ipv6(addresses: Vec<std::net::Ipv6Addr>) {
    *OWN_IPV6.write().unwrap_or_else(|error| error.into_inner()) = addresses;
}

fn in_block(block: Ipv4Cidr, ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if block.contains(ip))
}

/// True when a connected socket sends to where no route may lead: a route or
/// a listener may have changed since the check of the address.
///
/// The peer is looked up again because the local address stays what it was
/// when the connection started, also when a repeated SYN took a new route.
pub(crate) fn reaches_inside(
    proto: Proto,
    local: std::io::Result<SocketAddr>,
    peer: std::io::Result<SocketAddr>,
) -> bool {
    let (Ok(local), Ok(SocketAddr::V4(peer))) = (local, peer) else {
        return true;
    };
    own_block().is_some_and(|block| in_block(block, local.ip()))
        || is_inside(*peer.ip(), proto, peer.port())
}

/// True for a target that no route may lead to, whatever the policy says.
fn is_inside(ip: Ipv4Addr, proto: Proto, port: u16) -> bool {
    enters_own_device(ip) || is_own_listener(ip, proto, port)
}

/// True when the target is this host itself on a port the process listens on
/// for its own user. See the `own_ports` module.
fn is_own_listener(ip: Ipv4Addr, proto: Proto, port: u16) -> bool {
    crate::own_ports::is_own_at(proto, IpAddr::V4(ip), port)
        && (ip.is_loopback()
            || crate::egress::route_source(SocketAddr::from((ip, port))) == Some(IpAddr::V4(ip)))
}

/// What a router resolved one VIA request into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutePlan {
    /// An address literal: the checks are complete.
    Ip(Ipv4Addr),
    /// A host name: it must be resolved once and the addresses filtered.
    Host {
        /// The name as the header carried it.
        host: HostPattern,
        /// How a route matched the name.
        matched: HostMatch,
    },
}

/// Decides whether a VIA request may be attempted and how.
///
/// The whole route check order the specification lists is applied here except
/// name resolution: check 1 (source and port), check 2 (targets), check 4
/// (special addresses) and check 5 (private ranges under an exit route).
pub fn decide(
    routes: &[RouteIn],
    src: NodeId,
    proto: Proto,
    port: u16,
    target: &ViaTarget,
) -> Result<RoutePlan, RouteRefusal> {
    match target {
        ViaTarget::Ip(ip) => {
            routes::check_ip_target(routes, src, *ip, proto, port)?;
            if is_inside(*ip, proto, port) {
                return Err(RouteRefusal::SpecialAddress);
            }
            Ok(RoutePlan::Ip(*ip))
        }
        ViaTarget::Host(host) => {
            let matched = routes::check_host_target(routes, src, host, proto, port)?;
            Ok(RoutePlan::Host {
                host: host.clone(),
                matched,
            })
        }
    }
}

/// Decides whether a routed ICMP echo request may be attempted and how.
#[cfg(feature = "daemon")]
pub fn decide_icmp(
    routes: &[RouteIn],
    src: NodeId,
    target: &ViaTarget,
) -> Result<RoutePlan, RouteRefusal> {
    match target {
        ViaTarget::Ip(ip) => {
            routes::check_ip_icmp_target(routes, src, *ip)?;
            if enters_own_device(*ip) {
                return Err(RouteRefusal::SpecialAddress);
            }
            Ok(RoutePlan::Ip(*ip))
        }
        ViaTarget::Host(host) => {
            let matched = routes::check_host_icmp_target(routes, src, host)?;
            Ok(RoutePlan::Host {
                host: host.clone(),
                matched,
            })
        }
    }
}

/// Filters resolved IPv4 addresses for a routed ICMP echo request.
#[cfg(feature = "daemon")]
pub fn filter_icmp_addresses(
    routes: &[RouteIn],
    src: NodeId,
    matched: HostMatch,
    addresses: &[Ipv4Addr],
) -> Vec<Ipv4Addr> {
    addresses
        .iter()
        .copied()
        .filter(|ip| {
            if matched == HostMatch::Resolution && !routes::resolved_icmp_in_range(routes, src, *ip)
            {
                return false;
            }
            routes::check_resolved_icmp_address(routes, src, *ip, matched).is_ok()
                && !enters_own_device(*ip)
        })
        .collect()
}

/// Why a host name target could not be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveError {
    /// The resolver did not answer within the deadline.
    Timeout,
    /// The resolver failed or returned no IPv4 address.
    Failed,
    /// Too many resolutions were already in flight.
    Busy,
}

impl ResolveError {
    /// The stable reason token for events and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            ResolveError::Timeout => "resolve_timeout",
            ResolveError::Failed => "resolve_failed",
            ResolveError::Busy => "resolve_busy",
        }
    }
}

/// The slots every host name resolution shares.
///
/// This is process wide on purpose: a router serves every peer from one
/// process, and the blocking pool a resolution occupies is shared by all of
/// them, so one peer opening many routed host name streams must not be able to
/// consume it.
fn resolution_slots() -> Arc<tokio::sync::Semaphore> {
    static SLOTS: LazyLock<Arc<tokio::sync::Semaphore>> =
        LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(MAX_VIA_CONCURRENT_RESOLUTIONS)));
    Arc::clone(&SLOTS)
}

/// The share of those slots one peer may hold, so a peer whose names resolve
/// slowly does not take the others' names away.
fn resolution_shares() -> &'static Arc<SourceLimiter> {
    static SHARES: LazyLock<Arc<SourceLimiter>> =
        LazyLock::new(|| Arc::new(SourceLimiter::new(MAX_VIA_RESOLUTIONS_PER_SOURCE, u32::MAX)));
    &SHARES
}

/// Resolves a host name exactly once for one peer, keeping only IPv4 addresses.
///
/// The caller must use the addresses this returns and must not resolve again: a
/// second lookup is what a rebinding attack needs.
pub async fn resolve(source: NodeId, host: &HostPattern) -> Result<Vec<Ipv4Addr>, ResolveError> {
    // Refuse instead of queueing: a request refused here fails fast and the
    // peer sees a routed refusal, while an unbounded queue would keep a
    // blocking thread for every request and stall the whole process.
    let Some(share) = resolution_shares().try_acquire(source) else {
        return Err(ResolveError::Busy);
    };
    let Ok(slot) = resolution_slots().try_acquire_owned() else {
        return Err(ResolveError::Busy);
    };
    let name = host.as_str().to_owned();
    let looked_up = tokio::time::timeout(
        Duration::from_secs(VIA_RESOLVE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            // The thread is busy until the lookup ends, also when nobody waits
            // for it any more, so the places are held until then.
            let _held = (share, slot);
            // Port 0 only satisfies the resolver API; nothing connects to it.
            let addresses: Vec<SocketAddr> = match (name.as_str(), 0u16).to_socket_addrs() {
                Ok(addresses) => addresses.collect(),
                Err(_) => Vec::new(),
            };
            addresses
        }),
    )
    .await;
    let mut addresses = match looked_up {
        Err(_) => return Err(ResolveError::Timeout),
        Ok(Err(_)) => return Err(ResolveError::Failed),
        Ok(Ok(addresses)) => addresses,
    };
    let mut ipv4: Vec<Ipv4Addr> = addresses
        .drain(..)
        .filter_map(|address| match address {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
        .collect();
    latchet_proto::sort::sort(&mut ipv4);
    ipv4.dedup();
    if ipv4.is_empty() {
        return Err(ResolveError::Failed);
    }
    ipv4.truncate(MAX_VIA_RESOLVED_ADDRESSES);
    Ok(ipv4)
}

/// The addresses one resolution may be contacted on, in order.
///
/// A range target additionally requires the address to fall inside a named
/// range; every address then has to pass the special-address and exit-route
/// rules. Refusals are dropped instead of failing the request, because the
/// protocol says to try the addresses one by one.
pub fn filter_addresses(
    routes: &[RouteIn],
    src: NodeId,
    proto: Proto,
    port: u16,
    matched: HostMatch,
    addresses: &[Ipv4Addr],
) -> Vec<SocketAddr> {
    addresses
        .iter()
        .filter(|ip| {
            if matched == HostMatch::Resolution
                && !routes::resolved_in_range(routes, src, **ip, proto, port)
            {
                return false;
            }
            routes::check_resolved_address(routes, src, **ip, proto, port, matched).is_ok()
                && !is_inside(**ip, proto, port)
        })
        .map(|ip| SocketAddr::from((*ip, port)))
        .collect()
}

/// True when the address is one a route may reach at all.
///
/// The router uses it for a target it has not classified, so an overlay or
/// loopback literal never reaches a connection attempt by accident.
pub fn address_is_plausible(ip: Ipv4Addr) -> bool {
    !ip.is_broadcast() && !ip.is_multicast() && !ip.is_unspecified()
}

/// Attempts the addresses in order within one overall deadline.
///
/// The first successful connection wins; a refused or timed out address is
/// skipped, which is what the protocol asks for when a name has several
/// addresses. Returns None when none of them connected.
pub async fn connect_any(addresses: &[SocketAddr]) -> Option<TcpStream> {
    let limit = if addresses.len() <= 1 {
        VIA_CONNECT_TIMEOUT
    } else {
        VIA_TOTAL_CONNECT_TIMEOUT
    };
    tokio::time::timeout(limit, crate::egress::connect_routed(addresses))
        .await
        .ok()
        .and_then(Result::ok)
        .filter(|stream| !reaches_inside(Proto::Tcp, stream.local_addr(), stream.peer_addr()))
}

/// One per-source admission of VIA requests on a router.
///
/// A source has at most a fixed number of connections in flight and a fixed
/// number of new ones per second. The table is bounded: stale entries are
/// dropped before a new source is inserted, so a network with many peers cannot
/// grow it without limit.
#[derive(Debug)]
pub struct SourceLimiter {
    max_connections: usize,
    per_second: u32,
    sources: Mutex<HashMap<NodeId, SourceState>>,
}

#[derive(Debug)]
struct SourceState {
    active: usize,
    window_start: Instant,
    opened_in_window: u32,
}

impl Default for SourceLimiter {
    fn default() -> Self {
        Self::new(
            MAX_VIA_CONNECTIONS_PER_SOURCE,
            MAX_VIA_CONNECTIONS_PER_SECOND,
        )
    }
}

impl SourceLimiter {
    /// Builds a limiter with the given bounds.
    pub fn new(max_connections: usize, per_second: u32) -> Self {
        Self {
            max_connections: max_connections.max(1),
            per_second: per_second.max(1),
            sources: Mutex::new(HashMap::new()),
        }
    }

    /// Admits one request from a source, or refuses it.
    ///
    /// The returned permit decrements the active count when it is dropped, so a
    /// connection that ends gives its slot back.
    pub fn try_acquire(self: &Arc<Self>, source: NodeId) -> Option<SourcePermit> {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        if !sources.contains_key(&source) && sources.len() >= MAX_NETMAP_PEERS {
            sources.retain(|_, state| {
                state.active > 0 || now.duration_since(state.window_start) < Duration::from_secs(2)
            });
            if sources.len() >= MAX_NETMAP_PEERS {
                return None;
            }
        }
        let state = sources.entry(source).or_insert(SourceState {
            active: 0,
            window_start: now,
            opened_in_window: 0,
        });
        if now.duration_since(state.window_start) >= Duration::from_secs(1) {
            state.window_start = now;
            state.opened_in_window = 0;
        }
        if state.active >= self.max_connections || state.opened_in_window >= self.per_second {
            return None;
        }
        state.active += 1;
        state.opened_in_window += 1;
        Some(SourcePermit {
            limiter: self.clone(),
            source,
        })
    }
}

/// The slot one admitted request holds on its router.
#[derive(Debug)]
pub struct SourcePermit {
    limiter: Arc<SourceLimiter>,
    source: NodeId,
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        let mut sources = self
            .limiter
            .sources
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(state) = sources.get_mut(&self.source) {
            state.active = state.active.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests;
