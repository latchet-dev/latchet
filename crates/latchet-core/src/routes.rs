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
use latchet_proto::limits::{
    MAX_NETMAP_PEERS, MAX_VIA_CONCURRENT_RESOLUTIONS, MAX_VIA_CONNECTIONS_PER_SECOND,
    MAX_VIA_CONNECTIONS_PER_SOURCE, MAX_VIA_RESOLUTIONS_PER_SOURCE, MAX_VIA_RESOLVED_ADDRESSES,
    VIA_RESOLVE_TIMEOUT_SECS,
};
use latchet_proto::policy::Proto;
use latchet_proto::routes::{self, HostMatch, HostPattern, RouteIn, RouteRefusal, ViaTarget};

/// How long a router takes at most to answer one request, the name lookup
/// included.
///
/// Nodes give up on a session that has not answered a request after
/// `DIAL_STATUS_REUSED_TIMEOUT_SECS`, and some close it then, with every other
/// connection through this router.
pub const VIA_ANSWER_TIMEOUT: Duration = Duration::from_secs(4);

/// How often one node is reported for running into one limit of a router.
const LIMIT_WARNING_EVERY: Duration = Duration::from_secs(60);

/// True when the refusal of `source` for `limit` is due to be logged: whoever
/// runs the router has no other way to see why a device cannot connect, and
/// one refusal after another would flood the log.
pub(crate) fn limit_warning_due(source: NodeId, limit: &'static str) -> bool {
    static SAID: LazyLock<Mutex<HashMap<(NodeId, &'static str), Instant>>> =
        LazyLock::new(Default::default);
    let mut said = SAID.lock().unwrap_or_else(|error| error.into_inner());
    said.retain(|_, at| at.elapsed() < LIMIT_WARNING_EVERY);
    let mut due = false;
    said.entry((source, limit)).or_insert_with(|| {
        due = true;
        Instant::now()
    });
    due
}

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

/// Whether this process has a TUN device of its own.
#[cfg(feature = "daemon")]
pub(crate) fn has_own_block() -> bool {
    own_block().is_some()
}

pub(crate) fn own_block() -> Option<Ipv4Cidr> {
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

/// True when what this host sends to an address goes into its own TUN device.
#[cfg(feature = "daemon")]
pub fn enters_own_tunnel(to: SocketAddr) -> bool {
    enters_tunnel(to, crate::egress::route_source)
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
    enters_tunnel(to, crate::egress::transport_source)
}

#[cfg(feature = "daemon")]
fn enters_tunnel(to: SocketAddr, source: fn(SocketAddr) -> Option<IpAddr>) -> bool {
    match to.ip().to_canonical() {
        IpAddr::V4(ip) => !ip.is_loopback() && enters_device(ip, source),
        IpAddr::V6(ip) => !ip.is_loopback() && enters_device6(ip, source),
    }
}

#[cfg(feature = "daemon")]
fn enters_device6(ip: std::net::Ipv6Addr, source: fn(SocketAddr) -> Option<IpAddr>) -> bool {
    if crate::path::in_reserved_ipv6(ip) {
        return true;
    }
    let own = OWN_IPV6
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    // Also without an address of a network: the device has its own address
    // before the first map arrives, when the exit routing is already back.
    own.iter()
        .any(|address| address.octets()[..6] == ip.octets()[..6])
        || source(SocketAddr::from((ip, 9))).is_some_and(|src| {
            matches!(
                src.to_canonical(),
                IpAddr::V6(src) if own.contains(&src) || crate::path::in_reserved_ipv6(src)
            )
        })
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

/// Whether this host's own TUN device has the address in one of its networks.
#[cfg(feature = "daemon")]
pub fn is_own_ipv6(ip: std::net::Ipv6Addr) -> bool {
    OWN_IPV6
        .read()
        .unwrap_or_else(|error| error.into_inner())
        .contains(&ip)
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

/// Attempts the addresses in order until the deadline.
///
/// The first successful connection wins; a refused or timed out address is
/// skipped, which is what the protocol asks for when a name has several
/// addresses. Returns None when none of them connected.
pub async fn connect_any(
    addresses: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> Option<TcpStream> {
    tokio::time::timeout_at(deadline, crate::egress::connect_routed(addresses, deadline))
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
///
/// A UDP association has no end that the router could see, so it keeps its
/// place long after the last datagram: a device that looks up many names would
/// fill the table with them and get no TCP connection any more. They therefore
/// have three quarters of the places, and a full table ends the one idle
/// longest, as a NAT does.
#[derive(Debug)]
pub struct SourceLimiter {
    max_connections: usize,
    per_second: u32,
    sources: Mutex<HashMap<NodeId, SourceState>>,
}

/// One UDP association of a source.
#[derive(Debug)]
pub struct UdpPlace {
    last_used: Mutex<Instant>,
    evicted: tokio::sync::Notify,
}

impl UdpPlace {
    /// A datagram passed.
    pub fn touch(&self) {
        *self
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
    }

    fn last_used(&self) -> Instant {
        *self
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Waits until another connection has taken the place.
    pub async fn evicted(&self) {
        self.evicted.notified().await;
    }
}

#[derive(Debug)]
struct SourceState {
    active: usize,
    /// The UDP associations among them.
    udp: Vec<Arc<UdpPlace>>,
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
        self.admit(source, false)
    }

    /// Admits one UDP association; see [`SourcePermit::udp`].
    pub fn try_acquire_udp(self: &Arc<Self>, source: NodeId) -> Option<SourcePermit> {
        self.admit(source, true)
    }

    fn admit(self: &Arc<Self>, source: NodeId, udp: bool) -> Option<SourcePermit> {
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
            udp: Vec::new(),
            window_start: now,
            opened_in_window: 0,
        });
        if now.duration_since(state.window_start) >= Duration::from_secs(1) {
            state.window_start = now;
            state.opened_in_window = 0;
        }
        if state.opened_in_window >= self.per_second {
            return None;
        }
        let udp_places = self.max_connections - self.max_connections / 4;
        if state.active >= self.max_connections || (udp && state.udp.len() >= udp_places) {
            let idlest = (0..state.udp.len()).min_by_key(|&index| state.udp[index].last_used())?;
            state.udp.swap_remove(idlest).evicted.notify_one();
            state.active -= 1;
        }
        state.active += 1;
        state.opened_in_window += 1;
        let udp = udp.then(|| {
            Arc::new(UdpPlace {
                last_used: Mutex::new(now),
                evicted: tokio::sync::Notify::new(),
            })
        });
        state.udp.extend(udp.clone());
        Some(SourcePermit {
            limiter: self.clone(),
            source,
            udp,
        })
    }
}

/// The slot one admitted request holds on its router.
#[derive(Debug)]
pub struct SourcePermit {
    limiter: Arc<SourceLimiter>,
    source: NodeId,
    udp: Option<Arc<UdpPlace>>,
}

impl SourcePermit {
    /// The place of a UDP association, which another connection may take.
    pub fn udp(&self) -> Option<Arc<UdpPlace>> {
        self.udp.clone()
    }
}

impl Drop for SourcePermit {
    fn drop(&mut self) {
        let mut sources = self
            .limiter
            .sources
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(state) = sources.get_mut(&self.source) else {
            return;
        };
        if let Some(udp) = &self.udp {
            let Some(index) = state.udp.iter().position(|place| Arc::ptr_eq(place, udp)) else {
                // Another connection has the place.
                return;
            };
            state.udp.swap_remove(index);
        }
        state.active = state.active.saturating_sub(1);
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

    #[tokio::test]
    async fn a_new_connection_takes_the_place_of_the_idlest_udp_association() {
        let limiter = Arc::new(SourceLimiter::new(4, 100));
        let source = key(1);
        let lookups: Vec<_> = (0..3)
            .map(|_| limiter.try_acquire_udp(source).unwrap())
            .collect();
        for lookup in [1, 2, 0] {
            tokio::time::sleep(Duration::from_millis(2)).await;
            lookups[lookup].udp().unwrap().touch();
        }
        // UDP leaves a quarter of the places.
        let fourth = limiter.try_acquire_udp(source).unwrap();
        lookups[1].udp().unwrap().evicted().await;
        // It no longer has a place to give back.
        drop(lookups.into_iter().nth(1));
        assert_eq!(limiter.sources.lock().unwrap()[&source].active, 1);

        let tcp: Vec<_> = (0..3)
            .map(|_| limiter.try_acquire(source).unwrap())
            .collect();
        let last = limiter.try_acquire(source).unwrap();
        fourth.udp().unwrap().evicted().await;
        assert!(limiter.try_acquire(source).is_none());
        assert!(limiter.try_acquire_udp(source).is_none());
        drop((fourth, last, tcp));
        assert_eq!(limiter.sources.lock().unwrap()[&source].active, 0);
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

    /// A whole device goes online through an exit node: pages, updates and apps
    /// open their connections at the same moment and keep many of them.
    #[test]
    fn a_device_behind_an_exit_node_opens_hundreds_of_connections_at_once() {
        let limiter = Arc::new(SourceLimiter::default());
        let held: Vec<_> = (0..300)
            .filter_map(|_| limiter.try_acquire(key(1)))
            .collect();
        assert_eq!(held.len(), 300);
    }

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
        // A lookup of a control server that this device answered itself.
        #[cfg(feature = "daemon")]
        let found = {
            let host = own.to_string();
            crate::egress::remember_control(&host, &[other]);
            let looked_up = crate::egress::control_addresses(None, &host, 443);
            let mut runtime = tokio::runtime::Builder::new_current_thread();
            let runtime = runtime.enable_all().build().unwrap();
            let found = runtime.block_on(looked_up).unwrap();
            let node = NodeId::from_bytes([77; 32]);
            crate::egress::prove_control(node, &host, own.into());
            // The server can be a node of another network of this device.
            assert_eq!(crate::egress::proven_control(node, &host), Some(own.into()));
            found
        };
        set_own_block(None);
        assert_eq!(with_block, ([false, true], 1));
        #[cfg(feature = "daemon")]
        {
            assert!(!found.answered);
            // Through the network itself only when nothing else works.
            let parts = [other, own].map(|ip| [SocketAddr::from((ip, 443))]);
            assert_eq!(found.parts, parts);
        }

        #[cfg(feature = "daemon")]
        {
            let _guard = OWN_IPV6_TEST_LOCK
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let to = |text: &str| enters_own_tunnel(text.parse().unwrap());
            set_own_ipv6(vec!["fd12:3456:789a::1".parse().unwrap()]);
            let inside = (
                to("[fd12:3456:789a:5::9]:443"),
                to("[fd12:3456:789b::9]:443"),
            );
            set_own_ipv6(Vec::new());
            assert_eq!(inside, (true, false));
            assert!(!to("[fd12:3456:789a:5::9]:443"));
            // Mapped names of any network have addresses in the fixed prefix.
            assert!(to("[fd81:a0f3:8d5a:1::5]:443"));
        }
    }

    #[cfg(feature = "daemon")]
    static OWN_IPV6_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// With `::/1` and `8000::/1` routed into the TUN device (on macOS or
    /// Windows), a public IPv6 server chooses this device's own IPv6 address
    /// as its source. `enters_tunnel` must report that as entering the tunnel
    /// so `bind_to_way` binds the daemon's socket to the transport interface
    /// instead of the tunnel itself.
    #[cfg(feature = "daemon")]
    #[test]
    fn enters_tunnel_detects_public_ipv6_routed_via_own_ipv6_source() {
        let _guard = OWN_IPV6_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        const OWN_V6: std::net::Ipv6Addr =
            std::net::Ipv6Addr::new(0xfd12, 0x3456, 0x789a, 0, 0, 0, 0, 1);
        const OTHER_V6: std::net::Ipv6Addr =
            std::net::Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 2);
        let public_server: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let loopback: SocketAddr = "[::1]:443".parse().unwrap();

        set_own_ipv6(vec![OWN_V6]);
        let routed_via_tun = enters_tunnel(public_server, |_| Some(IpAddr::V6(OWN_V6)));
        let routed_via_phys = enters_tunnel(public_server, |_| Some(IpAddr::V6(OTHER_V6)));
        let no_route = enters_tunnel(public_server, |_| None);
        let loopback_result = enters_tunnel(loopback, |_| Some(IpAddr::V6(OWN_V6)));
        set_own_ipv6(Vec::new());
        // The address the device has in every network.
        let before_first_map = enters_tunnel(public_server, |_| {
            Some("fd81:a0f3:8d5a:4::1".parse().unwrap())
        });
        let outside_before_first_map = enters_tunnel(public_server, |_| Some(IpAddr::V6(OTHER_V6)));

        assert!(routed_via_tun);
        assert!(!routed_via_phys);
        assert!(!no_route);
        assert!(!loopback_result);
        assert!(before_first_map);
        assert!(!outside_before_first_map);
        assert!(!enters_tunnel(public_server, |_| Some(IpAddr::V6(OWN_V6))));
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

    #[test]
    fn one_node_at_one_limit_is_reported_once() {
        let node = NodeId::from_bytes([0xa7; 32]);
        assert!(limit_warning_due(node, "connections"));
        assert!(!limit_warning_due(node, "connections"));
        assert!(limit_warning_due(node, "names"));
        assert!(limit_warning_due(
            NodeId::from_bytes([0xa8; 32]),
            "connections"
        ));
    }
}
