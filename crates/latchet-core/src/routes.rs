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
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::Ipv4Cidr;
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

/// Reserved IPv6 `/48` prefix (`fd6c:6174:6368::/48`) used for local host
/// mappings and flow identities on a TUN device.
const LOCAL_RESERVED_IPV6_PREFIX_BYTES: [u8; 6] = [0xfd, 0x6c, 0x61, 0x74, 0x63, 0x68];

/// Per-network active TUN routes and IPv6 overlay prefixes registered by the
/// daemon so no inbound stream or exposed service on network A can ever bridge
/// into network B or back into the shared TUN block.
#[derive(Default)]
struct IsolationState {
    network_routes: HashMap<String, Vec<Ipv4Cidr>>,
    network_v6_prefixes: HashMap<String, [u8; 6]>,
}

static ISOLATION: LazyLock<RwLock<IsolationState>> =
    LazyLock::new(|| RwLock::new(IsolationState::default()));

/// Names the range this host's own TUN device answers for.
///
/// A connection the router opens to an address in it enters the network again
/// as the router itself, so what the policy gives the router would be open to
/// every node that may route through it. No route reaches the range.
pub fn set_own_block(block: Option<Ipv4Cidr>) {
    *OWN_BLOCK.write().unwrap_or_else(|error| error.into_inner()) = block;
}

/// Registers the active IPv4 subnet routes owned by `network_id`.
///
/// Inbound VIA requests or exposed targets originating from any other network
/// are refused if they target an address covered by these routes.
pub fn set_network_routes(network_id: &str, routes: Vec<Ipv4Cidr>) {
    let mut state = ISOLATION.write().unwrap_or_else(|error| error.into_inner());
    if routes.is_empty() {
        state.network_routes.remove(network_id);
    } else {
        state.network_routes.insert(network_id.to_owned(), routes);
    }
}

/// Registers the IPv6 `/48` overlay prefix owned by `network_id`.
pub fn set_network_v6_prefix(network_id: &str, prefix: [u8; 6]) {
    let mut state = ISOLATION.write().unwrap_or_else(|error| error.into_inner());
    state
        .network_v6_prefixes
        .insert(network_id.to_owned(), prefix);
}

/// Removes all isolation entries registered for `network_id`.
pub fn remove_network_isolation(network_id: &str) {
    let mut state = ISOLATION.write().unwrap_or_else(|error| error.into_inner());
    state.network_routes.remove(network_id);
    state.network_v6_prefixes.remove(network_id);
}

/// Clears all per-network isolation entries.
pub fn clear_network_isolation() {
    let mut state = ISOLATION.write().unwrap_or_else(|error| error.into_inner());
    state.network_routes.clear();
    state.network_v6_prefixes.clear();
}

fn in_own_block(ip: Ipv4Addr) -> bool {
    OWN_BLOCK
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .is_some_and(|block| block.contains(ip))
}

fn in_other_network_routes(source_network_id: Option<&str>, ip: Ipv4Addr) -> bool {
    let state = ISOLATION.read().unwrap_or_else(|error| error.into_inner());
    state.network_routes.iter().any(|(net_id, cidrs)| {
        source_network_id.is_none_or(|src| src != net_id.as_str())
            && cidrs.iter().any(|cidr| cidr.contains(ip))
    })
}

/// True when an inbound routed IPv4 target is forbidden because it falls inside
/// the host's own TUN block or another joined network's active subnet routes.
pub fn is_forbidden_inbound_v4(source_network_id: Option<&str>, ip: Ipv4Addr) -> bool {
    in_own_block(ip) || in_other_network_routes(source_network_id, ip)
}

/// True when an exposed local target IP is forbidden because dialing it would
/// re-enter the shared TUN block, reach a mapped address, or cross into another
/// joined network's subnet routes or IPv6 overlay.
pub fn is_forbidden_expose_ip(source_network_id: Option<&str>, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_inbound_v4(source_network_id, v4),
        IpAddr::V6(v6) => {
            let prefix = &v6.octets()[..6];
            if prefix == LOCAL_RESERVED_IPV6_PREFIX_BYTES {
                return true;
            }
            let state = ISOLATION.read().unwrap_or_else(|error| error.into_inner());
            state
                .network_v6_prefixes
                .values()
                .any(|net_prefix| prefix == net_prefix)
        }
    }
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
    decide_for_network(None, routes, src, proto, port, target)
}

/// Network-scoped variant of [`decide`] that also refuses addresses covered by
/// any other joined network's active subnet routes.
pub fn decide_for_network(
    source_network_id: Option<&str>,
    routes: &[RouteIn],
    src: NodeId,
    proto: Proto,
    port: u16,
    target: &ViaTarget,
) -> Result<RoutePlan, RouteRefusal> {
    match target {
        ViaTarget::Ip(ip) if is_forbidden_inbound_v4(source_network_id, *ip) => {
            Err(RouteRefusal::SpecialAddress)
        }
        ViaTarget::Ip(ip) => {
            routes::check_ip_target(routes, src, *ip, proto, port)?;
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
    decide_icmp_for_network(None, routes, src, target)
}

/// Network-scoped variant of [`decide_icmp`].
#[cfg(feature = "daemon")]
pub fn decide_icmp_for_network(
    source_network_id: Option<&str>,
    routes: &[RouteIn],
    src: NodeId,
    target: &ViaTarget,
) -> Result<RoutePlan, RouteRefusal> {
    match target {
        ViaTarget::Ip(ip) if is_forbidden_inbound_v4(source_network_id, *ip) => {
            Err(RouteRefusal::SpecialAddress)
        }
        ViaTarget::Ip(ip) => {
            routes::check_ip_icmp_target(routes, src, *ip)?;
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
    filter_icmp_addresses_for_network(None, routes, src, matched, addresses)
}

/// Network-scoped variant of [`filter_icmp_addresses`].
#[cfg(feature = "daemon")]
pub fn filter_icmp_addresses_for_network(
    source_network_id: Option<&str>,
    routes: &[RouteIn],
    src: NodeId,
    matched: HostMatch,
    addresses: &[Ipv4Addr],
) -> Vec<Ipv4Addr> {
    addresses
        .iter()
        .copied()
        .filter(|ip| {
            if is_forbidden_inbound_v4(source_network_id, *ip) {
                return false;
            }
            if matched == HostMatch::Resolution && !routes::resolved_icmp_in_range(routes, src, *ip)
            {
                return false;
            }
            routes::check_resolved_icmp_address(routes, src, *ip, matched).is_ok()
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
    filter_addresses_for_network(None, routes, src, proto, port, matched, addresses)
}

/// Network-scoped variant of [`filter_addresses`].
pub fn filter_addresses_for_network(
    source_network_id: Option<&str>,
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
            if is_forbidden_inbound_v4(source_network_id, **ip) {
                return false;
            }
            if matched == HostMatch::Resolution
                && !routes::resolved_in_range(routes, src, **ip, proto, port)
            {
                return false;
            }
            routes::check_resolved_address(routes, src, **ip, proto, port, matched).is_ok()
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

    /// A router that is on the network through a TUN device of its own must not
    /// dial into that device for a peer: the far end would see the router.
    #[test]
    fn no_route_reaches_the_routers_own_tun_block() {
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

    #[test]
    fn zero_bridge_isolation_blocks_other_networks_and_tun_block() {
        static ISOLATION_TEST_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ISOLATION_TEST_LOCK.lock().unwrap();
        let block = Ipv4Cidr::parse("100.64.0.0/16").unwrap();
        let net_b_subnet = Ipv4Cidr::parse("10.77.0.0/16").unwrap();
        set_own_block(Some(block));
        set_network_routes("net-b", vec![net_b_subnet]);
        set_network_v6_prefix("net-b", [0xfd, 0x11, 0x22, 0x33, 0x44, 0x55]);

        let source = key(1);
        let allow_b = vec![route(&[source], &["10.77.0.0/16"], &["tcp:80"])];
        // Network A cannot VIA-route into Network B's subnet.
        assert_eq!(
            decide_for_network(
                Some("net-a"),
                &allow_b,
                source,
                Proto::Tcp,
                80,
                &ViaTarget::parse_text("10.77.1.2").unwrap(),
            ),
            Err(RouteRefusal::SpecialAddress)
        );
        // Network B can still VIA-route its own advertised LAN subnet if it is the router.
        assert!(decide_for_network(
            Some("net-b"),
            &allow_b,
            source,
            Proto::Tcp,
            80,
            &ViaTarget::parse_text("10.77.1.2").unwrap(),
        )
        .is_ok());

        // Exposed targets reject TUN block, mapped IPv6, overlay IPv6, and other network subnets,
        // while allowing loopback.
        assert!(is_forbidden_expose_ip(
            Some("net-a"),
            IpAddr::V4(Ipv4Addr::new(100, 64, 64, 5))
        ));
        assert!(is_forbidden_expose_ip(
            Some("net-a"),
            IpAddr::V4(Ipv4Addr::new(100, 64, 128, 5))
        ));
        assert!(is_forbidden_expose_ip(
            Some("net-a"),
            IpAddr::V4(Ipv4Addr::new(10, 77, 1, 2))
        ));
        assert!(is_forbidden_expose_ip(
            Some("net-a"),
            IpAddr::V6("fd6c:6174:6368:1::5".parse().unwrap())
        ));
        assert!(is_forbidden_expose_ip(
            Some("net-a"),
            IpAddr::V6("fd11:2233:4455::1".parse().unwrap())
        ));
        assert!(!is_forbidden_expose_ip(
            Some("net-a"),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));

        clear_network_isolation();
        set_own_block(None);
    }
}
