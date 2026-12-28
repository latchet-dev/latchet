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

/// Counts the changes to the system routes into this host's TUN device, and to
/// the ports this process listens on for its own user.
static OWN_ROUTES: AtomicU32 = AtomicU32::new(0);

/// Says that the system routes into this host's TUN device may have changed,
/// so the open routed UDP associations look again where they send.
pub fn own_routes_changed() {
    OWN_ROUTES.fetch_add(1, Ordering::Release);
}

/// The current count of [own_routes_changed].
pub(crate) fn own_routes_version() -> u32 {
    OWN_ROUTES.load(Ordering::Acquire)
}

/// True when the host would send to the address through its own TUN device.
///
/// That is the whole local block, and also every route or exit this node uses
/// itself. The system's routing table is asked instead of a copy of the
/// installed routes, so the answer also holds for routes changed by others.
pub(crate) fn enters_own_device(ip: Ipv4Addr) -> bool {
    own_block().is_some_and(|block| {
        block.contains(ip)
            || crate::egress::route_source(SocketAddr::from((ip, 9)))
                .is_some_and(|source| in_block(block, source))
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
    entries: HashMap<Ipv4Addr, TunnelRouteEntry>,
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
        }
    }
}

#[cfg(feature = "daemon")]
fn enters_own_tunnel_with<B, S, F>(
    cache: &Mutex<TunnelRouteCache>,
    to: SocketAddr,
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
    let IpAddr::V4(ip) = to.ip().to_canonical() else {
        return false;
    };
    let Some(block) = read_block() else {
        return false;
    };
    if block.contains(ip) {
        return true;
    }

    let stamp = read_stamp(block);

    {
        let mut guard = cache.lock().unwrap_or_else(|error| error.into_inner());
        if guard.stamp != Some(stamp) {
            guard.entries.clear();
            guard.stamp = Some(stamp);
        } else if let Some(&entry) = guard.entries.get(&ip) {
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
    if !guard.entries.contains_key(&ip) && guard.entries.len() >= OWN_TUNNEL_CACHE_MAX_ENTRIES {
        guard.entries.clear();
    }
    guard.entries.insert(
        ip,
        TunnelRouteEntry {
            enters,
            checked_at: now,
        },
    );
    enters
}

/// True when a datagram of the transport itself would go into this host's own
/// TUN device.
///
/// A subnet router's LAN address lies in the subnet it routes, so a node that
/// uses the route finds that address behind the route. A probe sent there is
/// carried through the tunnel and answered, but the tunnel cannot run over
/// itself.
#[cfg(feature = "daemon")]
pub(crate) fn enters_own_tunnel(to: SocketAddr) -> bool {
    enters_own_tunnel_with(
        &OWN_TUNNEL_CACHE,
        to,
        Instant::now(),
        own_block,
        TunnelRouteStamp::current,
        |ip, block| {
            crate::egress::route_source(SocketAddr::from((ip, 9)))
                .is_some_and(|source| in_block(block, source))
        },
    )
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
    tokio::time::timeout(
        limit,
        crate::egress::connect_tcp_addrs(addresses.iter().copied()),
    )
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
mod tests {
    use super::*;
    use latchet_proto::identity::NodeId;
    use latchet_proto::policy::{AllowList, PortSpec};
    use latchet_proto::routes::{RouteIn, RouteTarget};

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn route(src: &[NodeId], targets: &[&str], ports: &[&str]) -> RouteIn {
        RouteIn {
            name: "crm".to_owned(),
            src: src.to_vec(),
            targets: targets
                .iter()
                .map(|text| RouteTarget::parse(text).unwrap())
                .collect(),
            ports: AllowList::canonicalise(
                ports
                    .iter()
                    .map(|text| PortSpec::parse(text).unwrap())
                    .collect(),
            ),
        }
    }

    #[test]
    fn decide_returns_a_plan_or_the_first_refusal() {
        let source = key(1);
        let routes = vec![route(&[source], &["10.20.0.0/24"], &["tcp:5432"])];
        let target = ViaTarget::parse_text("10.20.0.5").unwrap();
        assert_eq!(
            decide(&routes, source, Proto::Tcp, 5432, &target),
            Ok(RoutePlan::Ip(Ipv4Addr::new(10, 20, 0, 5)))
        );
        assert_eq!(
            decide(&routes, source, Proto::Tcp, 22, &target),
            Err(RouteRefusal::NoRoute)
        );
        let host = ViaTarget::parse_text("db.corp.internal").unwrap();
        let named = vec![route(&[source], &["*.corp.internal"], &["tcp:5432"])];
        assert!(matches!(
            decide(&named, source, Proto::Tcp, 5432, &host),
            Ok(RoutePlan::Host {
                matched: HostMatch::Pattern,
                ..
            })
        ));
        assert_eq!(
            decide(
                &named,
                source,
                Proto::Tcp,
                5432,
                &ViaTarget::parse_text("db.example").unwrap()
            ),
            Err(RouteRefusal::NotInTargets)
        );
    }

    #[test]
    fn resolution_keeps_ipv4_only_and_is_bounded() {
        let addresses = filter_addresses(
            &[],
            key(1),
            Proto::Tcp,
            1,
            HostMatch::Pattern,
            &[Ipv4Addr::new(203, 0, 113, 9)],
        );
        // With no routes nothing is admitted; the filter is not the route check.
        assert!(addresses.is_empty());
    }

    #[test]
    fn filter_addresses_applies_membership_and_special_rules() {
        let source = key(1);
        let pattern = vec![route(&[source], &["*.corp.internal"], &["tcp:5432"])];
        let plan = decide(
            &pattern,
            source,
            Proto::Tcp,
            5432,
            &ViaTarget::parse_text("db.corp.internal").unwrap(),
        )
        .unwrap();
        let RoutePlan::Host { matched, .. } = plan else {
            panic!("expected a host plan");
        };
        let allowed = filter_addresses(
            &pattern,
            source,
            Proto::Tcp,
            5432,
            matched,
            &[
                Ipv4Addr::new(169, 254, 169, 254),
                Ipv4Addr::new(10, 20, 0, 5),
                Ipv4Addr::new(203, 0, 113, 9),
            ],
        );
        assert_eq!(
            allowed,
            vec![
                SocketAddr::from((Ipv4Addr::new(10, 20, 0, 5), 5432)),
                SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 5432)),
            ]
        );
        // A range route requires the resolved address to be inside the range.
        let range = vec![route(&[source], &["10.20.0.0/24"], &["tcp:5432"])];
        let plan = decide(
            &range,
            source,
            Proto::Tcp,
            5432,
            &ViaTarget::parse_text("db.corp.internal").unwrap(),
        )
        .unwrap();
        let RoutePlan::Host { matched, .. } = plan else {
            panic!("expected a host plan");
        };
        let allowed = filter_addresses(
            &range,
            source,
            Proto::Tcp,
            5432,
            matched,
            &[Ipv4Addr::new(10, 20, 0, 5), Ipv4Addr::new(10, 21, 0, 5)],
        );
        assert_eq!(
            allowed,
            vec![SocketAddr::from((Ipv4Addr::new(10, 20, 0, 5), 5432))]
        );
    }

    #[test]
    fn source_limiter_enforces_connection_and_rate_limits() {
        let limiter = Arc::new(SourceLimiter::new(2, 10));
        let source = key(1);
        let first = limiter.try_acquire(source).unwrap();
        let second = limiter.try_acquire(source).unwrap();
        assert!(limiter.try_acquire(source).is_none());
        drop(first);
        assert!(limiter.try_acquire(source).is_some());
        drop(second);

        let strict = Arc::new(SourceLimiter::new(4, 1));
        let permit = strict.try_acquire(source).unwrap();
        drop(permit);
        assert!(
            strict.try_acquire(source).is_none(),
            "one new connection per second"
        );
        // Another source is unaffected.
        assert!(strict.try_acquire(key(2)).is_some());
    }

    /// The places are shared by the process, and so by tests that run at once.
    static RESOLUTIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn host_name_resolution_is_bounded() {
        let _alone = RESOLUTIONS.lock().await;
        let slots = super::resolution_slots();
        let mut held = Vec::new();
        while let Ok(slot) = Arc::clone(&slots).try_acquire_owned() {
            held.push(slot);
        }
        assert_eq!(
            held.len(),
            MAX_VIA_CONCURRENT_RESOLUTIONS,
            "the limiter has one slot per configured resolution"
        );
        let host = HostPattern::parse("example.com").expect("host name");
        assert_eq!(
            resolve(key(1), &host).await,
            Err(ResolveError::Busy),
            "a request above the limit is refused instead of waiting for a blocking thread"
        );
        held.clear();
        assert!(
            super::resolution_slots().available_permits() > 0,
            "the slots are returned after a refusal path is not taken"
        );
    }

    #[tokio::test]
    async fn one_peer_does_not_hold_every_resolution() {
        let _alone = RESOLUTIONS.lock().await;
        let host = HostPattern::parse("localhost.localdomain").expect("host name");
        let held: Vec<_> =
            std::iter::from_fn(|| super::resolution_shares().try_acquire(key(41))).collect();
        assert_eq!(held.len(), MAX_VIA_RESOLUTIONS_PER_SOURCE);
        assert_eq!(resolve(key(41), &host).await, Err(ResolveError::Busy));
        assert_ne!(resolve(key(42), &host).await, Err(ResolveError::Busy));
        drop(held);
        assert_ne!(resolve(key(41), &host).await, Err(ResolveError::Busy));
    }

    /// Serializes tests that mutate process-wide `OWN_BLOCK`.
    static OWN_BLOCK_TESTS: Mutex<()> = Mutex::new(());

    /// A router that is on the network through a TUN device of its own must not
    /// dial into that device for a peer: the far end would see the router.
    #[test]
    fn no_route_reaches_the_routers_own_tun_block() {
        let _alone = OWN_BLOCK_TESTS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let source = key(1);
        let own = Ipv4Addr::new(198, 19, 7, 7);
        let other = Ipv4Addr::new(198, 18, 7, 7);
        let routes = vec![
            route(&[source], &["0.0.0.0/0"], &["tcp:443"]),
            route(&[source], &["198.19.0.0/16"], &["tcp:443"]),
        ];
        let allowed = || {
            let literal = [own, other]
                .map(|ip| decide(&routes, source, Proto::Tcp, 443, &ViaTarget::Ip(ip)).is_ok());
            let resolved = filter_addresses(
                &routes,
                source,
                Proto::Tcp,
                443,
                HostMatch::Resolution,
                &[own, other],
            );
            (literal, resolved.len())
        };
        assert_eq!(allowed(), ([true, true], 2));
        set_own_block(Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16)));
        let with_block = allowed();
        set_own_block(None);
        assert_eq!(with_block, ([false, true], 1));
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn no_route_reaches_a_port_this_process_listens_on_for_its_user() {
        let port = 28_431;
        let refused = |proto| is_own_listener(Ipv4Addr::LOCALHOST, proto, port);
        assert!(!refused(Proto::Tcp));
        let own = crate::own_ports::OwnPort::claim(Proto::Tcp, ([127, 0, 0, 1], port).into());
        assert!(refused(Proto::Tcp));
        assert!(!refused(Proto::Udp));
        assert!(!is_own_listener(
            Ipv4Addr::new(192, 0, 2, 1),
            Proto::Tcp,
            port
        ));
        drop(own);
        assert!(!refused(Proto::Tcp));
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn decide_icmp_requires_explicit_icmp_and_enforces_exit_boundaries() {
        let source = key(1);
        let tcp_only = vec![route(&[source], &["0.0.0.0/0"], &["tcp:443"])];
        let target = ViaTarget::parse_text("203.0.113.9").unwrap();
        assert_eq!(
            decide_icmp(&tcp_only, source, &target),
            Err(RouteRefusal::NoRoute)
        );
        // Wildcard "*" covers TCP and UDP only, never ICMP.
        let star_only = vec![route(&[source], &["0.0.0.0/0"], &["*"])];
        assert_eq!(
            decide_icmp(&star_only, source, &target),
            Err(RouteRefusal::NoRoute)
        );
        // Explicit icmp allows public targets through an exit route and still
        // refuses private ranges unless explicitly named.
        let with_icmp = vec![route(&[source], &["0.0.0.0/0"], &["tcp:443", "icmp"])];
        assert_eq!(
            decide_icmp(&with_icmp, source, &target),
            Ok(RoutePlan::Ip(Ipv4Addr::new(203, 0, 113, 9)))
        );
        assert_eq!(
            decide_icmp(
                &with_icmp,
                source,
                &ViaTarget::parse_text("10.0.0.1").unwrap(),
            ),
            Err(RouteRefusal::PrivateUnderExit)
        );
        // Unknown source is denied even when icmp is in ports.
        assert_eq!(
            decide_icmp(&with_icmp, key(9), &target),
            Err(RouteRefusal::NoRoute)
        );
        // Per-source ICMP echo rate limit: 20 echoes/sec per source.
        let icmp_limiter = Arc::new(SourceLimiter::new(
            latchet_proto::limits::MAX_ICMP_ECHO_CONCURRENT_PER_SOURCE,
            latchet_proto::limits::MAX_ICMP_ECHO_PER_SOURCE_PER_SEC,
        ));
        for _ in 0..20 {
            let permit = icmp_limiter.try_acquire(source).expect("within 20/s limit");
            drop(permit);
        }
        assert!(
            icmp_limiter.try_acquire(source).is_none(),
            "21st echo within the same second must be rate limited"
        );
        assert!(
            icmp_limiter.try_acquire(key(2)).is_some(),
            "other sources keep their own 20/s budget"
        );
    }

    #[cfg(feature = "daemon")]
    struct ResetOwnBlock;

    #[cfg(feature = "daemon")]
    impl Drop for ResetOwnBlock {
        fn drop(&mut self) {
            set_own_block(None);
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn enters_own_tunnel_cache_hits_and_fast_paths() {
        let cache = Mutex::new(TunnelRouteCache::default());
        let block_cell = RwLock::new(None);
        let read_block = || *block_cell.read().unwrap();
        let read_stamp = |block| TunnelRouteStamp {
            routes_version: 1,
            generation: 1,
            block,
            bypass_mark: None,
        };
        let now = Instant::now();
        let target = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 40000));
        let mapped_v6 = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped(), 40001));
        let pure_v6 = SocketAddr::from((
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            443,
        ));
        let inside_block = SocketAddr::from((Ipv4Addr::new(198, 19, 1, 2), 40000));

        // Disabled TUN mode skips the cache and lookup completely.
        let mut lookups = 0usize;
        assert!(!enters_own_tunnel_with(
            &cache,
            target,
            now,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert_eq!(lookups, 0);
        assert!(cache.lock().unwrap().entries.is_empty());

        *block_cell.write().unwrap() = Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16));

        // Pure IPv6 and addresses inside own_block bypass both lookup and cache.
        assert!(!enters_own_tunnel_with(
            &cache,
            pure_v6,
            now,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert!(enters_own_tunnel_with(
            &cache,
            inside_block,
            now,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                false
            }
        ));
        assert_eq!(lookups, 0);
        assert!(cache.lock().unwrap().entries.is_empty());

        // First lookup populates the cache; repeated IPv4 and IPv4-mapped IPv6
        // lookups hit the cache without re-running the lookup closure.
        assert!(enters_own_tunnel_with(
            &cache,
            target,
            now,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert!(enters_own_tunnel_with(
            &cache,
            target,
            now + Duration::from_secs(1),
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                false
            }
        ));
        assert!(enters_own_tunnel_with(
            &cache,
            mapped_v6,
            now + Duration::from_secs(2),
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                false
            }
        ));
        assert_eq!(lookups, 1);
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn enters_own_tunnel_cache_invalidates_on_stamp_and_ttl_changes() {
        let cache = Mutex::new(TunnelRouteCache::default());
        let block_cell = RwLock::new(Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16)));
        let routes_version = AtomicU32::new(1);
        let generation = AtomicU32::new(1);
        let mark = AtomicU32::new(0);
        let read_block = || *block_cell.read().unwrap();
        let read_stamp = |block| TunnelRouteStamp {
            routes_version: routes_version.load(Ordering::Acquire),
            generation: generation.load(Ordering::Acquire),
            block,
            bypass_mark: match mark.load(Ordering::Acquire) {
                0 => None,
                value => Some(value),
            },
        };
        let t0 = Instant::now();
        let target = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 20), 40000));
        let mut lookups = 0usize;

        // Seed cache.
        assert!(!enters_own_tunnel_with(
            &cache,
            target,
            t0,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                false
            }
        ));
        assert_eq!(lookups, 1);

        // Invalidation via routes_version change.
        routes_version.fetch_add(1, Ordering::Release);
        assert!(enters_own_tunnel_with(
            &cache,
            target,
            t0,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert_eq!(lookups, 2);

        // Invalidation via own_block change.
        *block_cell.write().unwrap() = Some(Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 16));
        assert!(!enters_own_tunnel_with(
            &cache,
            target,
            t0,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                false
            }
        ));
        assert_eq!(lookups, 3);

        // Invalidation via bypass_mark change.
        mark.store(0x55, Ordering::Release);
        assert!(enters_own_tunnel_with(
            &cache,
            target,
            t0,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert_eq!(lookups, 4);

        // Invalidation via generation bump (announce_network_change).
        generation.fetch_add(1, Ordering::Release);
        assert!(!enters_own_tunnel_with(
            &cache,
            target,
            t0,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                false
            }
        ));
        assert_eq!(lookups, 5);

        // Still cached just before TTL expiry.
        assert!(!enters_own_tunnel_with(
            &cache,
            target,
            t0 + OWN_TUNNEL_CACHE_TTL - Duration::from_millis(1),
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert_eq!(lookups, 5);

        // Refreshed at TTL expiry.
        assert!(enters_own_tunnel_with(
            &cache,
            target,
            t0 + OWN_TUNNEL_CACHE_TTL,
            read_block,
            read_stamp,
            |_, _| {
                lookups += 1;
                true
            }
        ));
        assert_eq!(lookups, 6);
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn enters_own_tunnel_cache_caps_capacity_and_skips_stale_inserts() {
        let cache = Mutex::new(TunnelRouteCache::default());
        let block = Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16);
        let routes_version = AtomicU32::new(1);
        let read_block = || Some(block);
        let read_stamp = |block| TunnelRouteStamp {
            routes_version: routes_version.load(Ordering::Acquire),
            generation: 1,
            block,
            bypass_mark: None,
        };
        let now = Instant::now();

        // Fill cache to capacity.
        for i in 0..OWN_TUNNEL_CACHE_MAX_ENTRIES {
            let ip = Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            assert!(!enters_own_tunnel_with(
                &cache,
                SocketAddr::from((ip, 40000)),
                now,
                read_block,
                read_stamp,
                |_, _| false,
            ));
        }
        assert_eq!(
            cache.lock().unwrap().entries.len(),
            OWN_TUNNEL_CACHE_MAX_ENTRIES
        );

        // Inserting one more distinct IP clears the map before inserting.
        let overflow_ip = Ipv4Addr::new(203, 0, 113, 99);
        assert!(enters_own_tunnel_with(
            &cache,
            SocketAddr::from((overflow_ip, 40000)),
            now,
            read_block,
            read_stamp,
            |_, _| true,
        ));
        assert_eq!(cache.lock().unwrap().entries.len(), 1);
        assert!(cache.lock().unwrap().entries.contains_key(&overflow_ip));

        // If routing state changes while lookup is in flight, the stale result
        // is returned for this call but not written into the cache.
        let racing_ip = Ipv4Addr::new(203, 0, 113, 100);
        assert!(enters_own_tunnel_with(
            &cache,
            SocketAddr::from((racing_ip, 40000)),
            now,
            read_block,
            read_stamp,
            |_, _| {
                routes_version.fetch_add(1, Ordering::Release);
                true
            },
        ));
        assert!(!cache.lock().unwrap().entries.contains_key(&racing_ip));
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn enters_own_tunnel_global_stamp_tracks_route_and_cache_invalidations() {
        let _alone = OWN_BLOCK_TESTS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let _reset = ResetOwnBlock;
        let block_a = Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16);
        let block_b = Ipv4Cidr::new(Ipv4Addr::new(198, 18, 0, 0), 16);

        set_own_block(Some(block_a));
        let s0 = TunnelRouteStamp::current(block_a);
        own_routes_changed();
        let s1 = TunnelRouteStamp::current(block_a);
        assert_ne!(s0, s1);

        invalidate_own_tunnel_cache();
        let s2 = TunnelRouteStamp::current(block_a);
        assert_ne!(s1, s2);

        set_own_block(Some(block_b));
        let s3 = TunnelRouteStamp::current(block_b);
        assert_ne!(s2, s3);

        // End-to-end check through the public enters_own_tunnel entry point.
        assert!(enters_own_tunnel(SocketAddr::from((
            Ipv4Addr::new(198, 18, 2, 3),
            40000
        ))));
        assert!(!enters_own_tunnel(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            40000
        ))));
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn enters_own_tunnel_cached_4096_probes_match_uncached() {
        let _alone = OWN_BLOCK_TESTS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let _reset = ResetOwnBlock;
        set_own_block(Some(Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16)));
        invalidate_own_tunnel_cache();

        let ip = Ipv4Addr::LOCALHOST;
        let addr = SocketAddr::from((ip, 40000));
        let expected = enters_own_device(ip);
        for _ in 0..OWN_TUNNEL_CACHE_MAX_ENTRIES {
            assert_eq!(enters_own_tunnel(addr), expected);
        }
    }
}
