//! Outbound TCP and UDP egress helpers, including the firewall mark that keeps
//! the daemon's own traffic out of the tunnel and RFC 8305 (Happy Eyeballs v2)
//! dual-stack TCP connection racing.
//!
//! A host that sends all of its traffic into the TUN device must still let the
//! daemon reach the control server, relays and peers on the real network, or the
//! tunnel would carry itself. The operator routes by a socket mark, so every
//! socket the node opens for the outside world is marked here, in one place.
//! macOS and Windows have no marks: there the sockets of the control connection,
//! the paths and the relays are bound to the interface of the default route
//! instead, see [set_transport_interfaces].
//! Even without a mark, TCP connections use Happy Eyeballs v2 so a blackholed
//! address family does not starve the other.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
#[cfg(feature = "daemon")]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
#[cfg(feature = "tun-state")]
use std::sync::Mutex;
#[cfg(feature = "daemon")]
use std::sync::{RwLock, Weak};
use std::time::Duration;

#[cfg(feature = "daemon")]
use tokio::net::TcpSocket;
use tokio::net::{lookup_host, TcpStream, ToSocketAddrs, UdpSocket};

use latchet_proto::identity::NodeId;

use crate::sys::Markable;

/// RFC 8305 Section 5 connection attempt delay before starting the next
/// address concurrently.
const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// How long two addresses of a routed name have before the next two are tried.
#[cfg(feature = "router")]
const ROUTED_PAIR_TIMEOUT: Duration = Duration::from_secs(2);

const FAMILY_NONE: u8 = 0;
const FAMILY_V4: u8 = 4;
const FAMILY_V6: u8 = 6;

/// Last address family that succeeded for a dual-stack connection in this
/// process: 0 = none yet (IPv6 first per RFC 8305), 4 = IPv4, 6 = IPv6.
static PREFERRED_FAMILY: AtomicU8 = AtomicU8::new(FAMILY_NONE);

/// The mark for new sockets, zero for none.
///
/// It is process wide because the mark describes the host's routing setup, not
/// one node, and every socket site would otherwise need it passed down.
#[cfg(feature = "daemon")]
static MARK: AtomicU32 = AtomicU32::new(0);

/// Marks every socket this process has open and every one it opens from now
/// on.
///
/// The mark is tried on a throwaway socket first, so a host that refuses it
/// (no network administration capability, or no support on the platform) fails
/// here with the system's reason and nothing is marked.
///
/// A running node can call this before it sends the host's traffic into the
/// tunnel. New sockets take the mark before the open ones are listed, and
/// [mark_socket] reads it after the socket exists, so a socket opened meanwhile
/// is caught by one of the two.
#[cfg(feature = "daemon")]
pub fn set_bypass_mark(mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bypass mark must not be zero",
        ));
    }
    let probe = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    crate::sys::set_socket_mark(&probe, mark)?;
    let before = MARK.swap(mark, Ordering::SeqCst);
    latchet_sys::mark_open_sockets(mark).inspect_err(|_| MARK.store(before, Ordering::SeqCst))
}

/// The mark in force, if any.
#[cfg(feature = "daemon")]
pub fn bypass_mark() -> Option<u32> {
    match MARK.load(Ordering::SeqCst) {
        0 => None,
        mark => Some(mark),
    }
}

/// Applies the mark to a socket, when one is set.
#[cfg(feature = "daemon")]
pub fn mark_socket<S: Markable>(socket: &S) -> io::Result<()> {
    match bypass_mark() {
        Some(mark) => crate::sys::set_socket_mark(socket, mark),
        None => Ok(()),
    }
}

/// Applies the mark to a socket, when one is set (no-op in SDK builds without `daemon`).
#[cfg(not(feature = "daemon"))]
pub fn mark_socket<S: Markable>(_socket: &S) -> io::Result<()> {
    Ok(())
}

/// The interface the IPv4 sockets of the transport are bound to, zero for
/// none. Process wide for the same reason as [MARK].
#[cfg(feature = "daemon")]
static INTERFACE: AtomicU32 = AtomicU32::new(0);

/// [INTERFACE] for IPv6.
#[cfg(feature = "daemon")]
static INTERFACE6: AtomicU32 = AtomicU32::new(0);

/// The path sockets open now. The lock is held while [INTERFACE] and
/// [INTERFACE6] change, so a socket opened meanwhile is bound by one of the two.
#[cfg(feature = "daemon")]
static PATH_SOCKETS: Mutex<Vec<Weak<UdpSocket>>> = Mutex::new(Vec::new());

/// Keeps what the paths and relays send on one interface whatever the routing
/// table says, or lets it follow the table again with `None`.
///
/// A host without socket marks calls this before it sends its traffic into the
/// tunnel. A route around the tunnel for each server and peer would do the same
/// for the transport, but every program on the host would use those routes, and
/// the networks choose the addresses. Sockets that carry the traffic of others
/// (published services, routes, the proxy) are not bound.
#[cfg(feature = "daemon")]
pub fn set_transport_interface(name: Option<&str>) -> io::Result<()> {
    set_transport_interfaces(name, name)
}

/// [set_transport_interface] with an interface for each address family.
///
/// Either family is bound even when the other cannot be: the interface of one
/// may be gone while the other still has a way out. An error can therefore
/// leave one of them bound.
#[cfg(feature = "daemon")]
pub fn set_transport_interfaces(v4: Option<&str>, v6: Option<&str>) -> io::Result<()> {
    let all = match v4.or(v6) {
        Some(_) => if_addrs::get_if_addrs()?,
        None => Vec::new(),
    };
    let mut sockets = PATH_SOCKETS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    sockets.retain(|socket| socket.strong_count() > 0);
    let open: Vec<Arc<UdpSocket>> = sockets.iter().filter_map(Weak::upgrade).collect();
    let v4 = interface_index(v4, &all).and_then(|index| rebind(false, index, &all, &open));
    let v6 = interface_index(v6, &all).and_then(|index| rebind(true, index, &all, &open));
    v4.and(v6)
}

/// The index of an interface given by its name or its index; zero for none.
#[cfg(feature = "daemon")]
fn interface_index(name: Option<&str>, all: &[if_addrs::Interface]) -> io::Result<u32> {
    let Some(name) = name else {
        return Ok(0);
    };
    all.iter()
        .find(|interface| interface.name == name)
        .and_then(|interface| interface.index)
        .or_else(|| {
            let parsed: u32 = name.parse().ok()?;
            (parsed != 0 && all.iter().any(|interface| interface.index == Some(parsed)))
                .then_some(parsed)
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such interface"))
}

/// Moves the open sockets and the later ones of one address family.
///
/// Windows takes no interface on which the family is switched off. The sockets
/// then go on the loopback interface: what they send fails there, and does not
/// enter the tunnel. The caller asks again when the addresses change.
#[cfg(feature = "daemon")]
fn rebind(
    ipv6: bool,
    mut index: u32,
    all: &[if_addrs::Interface],
    open: &[Arc<UdpSocket>],
) -> io::Result<()> {
    let (interface, loopback): (_, IpAddr) = if ipv6 {
        (&INTERFACE6, Ipv6Addr::LOCALHOST.into())
    } else {
        (&INTERFACE, Ipv4Addr::LOCALHOST.into())
    };
    let before = interface.load(Ordering::SeqCst);
    if index == before {
        return Ok(());
    }
    // A host without this family has no sockets of it to bind either.
    if let Ok(probe) = std::net::UdpSocket::bind((loopback, 0)) {
        if let Err(error) = crate::sys::bind_to_interface(&probe, ipv6, index) {
            let inside = all.iter().find(|interface| interface.ip() == loopback);
            index = match inside.and_then(|interface| interface.index) {
                Some(inside) if error.kind() == io::ErrorKind::InvalidInput => inside,
                _ => return Err(error),
            };
            if index == before {
                return Ok(());
            }
            crate::sys::bind_to_interface(&probe, ipv6, index)?;
        }
    }
    for socket in open {
        if let Err(error) = crate::sys::bind_to_interface(&**socket, ipv6, index) {
            for socket in open {
                let _ = crate::sys::bind_to_interface(&**socket, ipv6, before);
            }
            return Err(error);
        }
    }
    interface.store(index, Ordering::SeqCst);
    Ok(())
}

/// The name of the interface the IPv4 transport is bound to.
#[cfg(feature = "daemon")]
pub fn transport_interface() -> Option<String> {
    let index = INTERFACE.load(Ordering::SeqCst);
    let mut all = if_addrs::get_if_addrs().ok()?.into_iter();
    all.find(|interface| index != 0 && interface.index == Some(index))
        .map(|interface| interface.name)
}

/// Binds a path socket to the interface in force, now and when it changes.
pub(crate) fn keep_path_socket(socket: &Arc<UdpSocket>) -> io::Result<()> {
    #[cfg(feature = "daemon")]
    {
        let mut sockets = PATH_SOCKETS
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        bind_transport(&**socket)?;
        sockets.retain(|socket| socket.strong_count() > 0);
        sockets.push(Arc::downgrade(socket));
    }
    #[cfg(not(feature = "daemon"))]
    let _ = socket;
    Ok(())
}

#[cfg(feature = "daemon")]
fn bind_transport<S: Markable>(socket: &S) -> io::Result<()> {
    for (interface, ipv6) in [(&INTERFACE, false), (&INTERFACE6, true)] {
        match interface.load(Ordering::SeqCst) {
            0 => {}
            index => crate::sys::bind_to_interface(socket, ipv6, index)?,
        }
    }
    Ok(())
}

/// Binds the socket of a relay or control connection to the interface that leads there
/// now, so that the connection outlives the exit node being switched on.
///
/// The interface of the transport is only taken for a relay the tunnel would
/// carry: one behind another interface (another VPN, this host itself) has no
/// other way.
#[cfg(feature = "daemon")]
fn bind_to_way(socket: &TcpSocket, relay: SocketAddr) -> io::Result<()> {
    // An address of this device itself is nowhere but behind the tunnel.
    if !crate::sys::BINDS_TO_INTERFACE || crate::routes::is_own_address(relay.ip()) {
        return Ok(());
    }
    let told = INTERFACE.load(Ordering::SeqCst) != 0 || INTERFACE6.load(Ordering::SeqCst) != 0;
    if crate::routes::enters_own_tunnel(relay) || beside_tunnel(relay.ip(), told) {
        return bind_transport(socket);
    }
    let Some(source) = route_source(relay) else {
        return Ok(());
    };
    let index = if_addrs::get_if_addrs()?
        .into_iter()
        .find(|interface| interface.ip() == source)
        .and_then(|interface| interface.index);
    index.map_or(Ok(()), |index| {
        crate::sys::bind_to_interface(socket, relay.is_ipv6(), index)
    })
}

/// A process that has no tunnel of its own and was told which interface to use is
/// probing beside the tunnel of another one, which the routing table leads into.
#[cfg(feature = "daemon")]
fn beside_tunnel(destination: IpAddr, told: bool) -> bool {
    told && !destination.is_loopback() && !crate::routes::has_own_block()
}

/// [route_source] as the paths and relays send: on their interface, when one
/// is in force.
pub(crate) fn transport_source(destination: SocketAddr) -> Option<IpAddr> {
    source_of(destination, true)
}

/// The local address the host would send to `destination` from, without
/// sending anything: connecting a UDP socket only asks the routing table.
#[cfg(feature = "router")]
pub(crate) fn route_source(destination: SocketAddr) -> Option<IpAddr> {
    source_of(destination, false)
}

fn source_of(destination: SocketAddr, transport: bool) -> Option<IpAddr> {
    let bind = match destination {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = std::net::UdpSocket::bind(bind).ok()?;
    // Unmarked, a full tunnel would answer with the TUN address and look like a
    // network change.
    mark_socket(&socket).ok()?;
    #[cfg(feature = "daemon")]
    if transport && !destination.ip().is_loopback() {
        bind_transport(&socket).ok()?;
    }
    #[cfg(not(feature = "daemon"))]
    let _ = transport;
    socket.connect(destination).ok()?;
    let source = socket.local_addr().ok()?.ip();
    (!source.is_unspecified()).then_some(source)
}

/// Opens a TCP connection using RFC 8305 (Happy Eyeballs v2), carrying the
/// bypass mark when one is configured.
///
/// Resolved addresses are interleaved by address family (starting with the
/// family that succeeded most recently in this process, or IPv6 by default),
/// started with a 250 ms stagger, and raced concurrently so a blackholed
/// address family does not starve the other. Overall timeouts remain owned by
/// the caller.
pub async fn connect_tcp<A: ToSocketAddrs>(target: A) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = lookup_host(target).await?.collect();
    connect_tcp_addrs_vec(addresses)
        .await
        .map(|(stream, _)| stream)
}

/// Opens a TCP connection to one of the already resolved addresses using
/// RFC 8305 (Happy Eyeballs v2), carrying the bypass mark when configured.
pub async fn connect_tcp_addrs<I>(addresses: I) -> io::Result<TcpStream>
where
    I: IntoIterator<Item = SocketAddr>,
{
    connect_tcp_addrs_vec(addresses.into_iter().collect())
        .await
        .map(|(stream, _)| stream)
}

/// [connect_tcp] on the interface of the transport, whatever the routing table
/// says: for a process that does not know the tunnel it has to stay out of.
#[cfg(feature = "daemon")]
pub async fn connect_past_tunnel<A: ToSocketAddrs>(target: A) -> io::Result<TcpStream> {
    let race: TcpRace = Box::pin(connect_addrs_with(
        lookup_host(target).await?.collect(),
        &PREFERRED_FAMILY,
        CONNECTION_ATTEMPT_DELAY,
        |address| connect_one(address, Way::Transport),
    ));
    race.await.map(|(stream, _)| stream)
}

/// [connect_tcp_addrs] on the way the connection to a control server takes. Only
/// what the tunnel would carry is held to the interface of the transport.
#[cfg(feature = "daemon")]
pub async fn connect_as_control(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    connect_relay(addresses).await.map(|(stream, _)| stream)
}

/// [bind_udp] on the interface of the transport.
#[cfg(feature = "daemon")]
pub async fn bind_past_tunnel(address: SocketAddr) -> io::Result<UdpSocket> {
    bind_relay_udp(address).await
}

/// What is known of the control servers.
#[cfg(feature = "daemon")]
struct ControlServers {
    /// What lookups found, by host name.
    found: Vec<(String, Vec<IpAddr>)>,
    /// Where each node of this process gets on. By node: the server of one
    /// network can name the host of another as its own.
    nodes: Vec<(NodeId, Reached)>,
    /// The control servers that are reached through a proxy, by host name.
    proxied: Vec<String>,
}

/// Where one node reaches its control server.
#[cfg(feature = "daemon")]
#[derive(Default)]
struct Reached {
    /// The address of the open connection.
    connected: Option<IpAddr>,
    /// The address of the last one, open or not.
    last: Option<IpAddr>,
    /// Where a server proved the key of the network last, by host name.
    proven: Vec<(String, IpAddr)>,
    /// What the lookups gave since the connection was lost.
    tried: Vec<IpAddr>,
    /// See [proven_servers], the last one last, and whether it was reached
    /// without another network.
    servers: Vec<(IpAddr, bool)>,
    /// Those that only answer through another network.
    not_direct: Vec<IpAddr>,
}

#[cfg(feature = "daemon")]
static CONTROL: Mutex<ControlServers> = Mutex::new(ControlServers {
    found: Vec::new(),
    nodes: Vec::new(),
    proxied: Vec::new(),
});

/// Told when a node lost its control server, found new addresses to try or got
/// on again.
#[cfg(feature = "daemon")]
static CONTROL_CHANGED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Whether an exit node may carry the lookups of this host, see
/// [set_exit_in_use].
static EXIT_IN_USE: AtomicBool = AtomicBool::new(false);

/// Most addresses of a control server kept in mind.
#[cfg(feature = "daemon")]
pub const MAX_CONTROL: usize = 8;

/// How long the lookup of a control server may take once an address of it is
/// known. The connection attempt has a deadline of its own to keep.
#[cfg(feature = "daemon")]
const CONTROL_LOOKUP_WAIT: Duration = Duration::from_secs(2);

/// Says whether an exit node may carry the traffic of this host. Whoever runs
/// it can then answer any lookup with what suits them.
pub fn set_exit_in_use(on: bool) {
    EXIT_IN_USE.store(on, Ordering::SeqCst);
}

/// Whether the device was in several networks since the process started, see
/// [set_several_networks].
static SEVERAL_NETWORKS: AtomicBool = AtomicBool::new(false);

/// Says that the device is in several networks. From then on, one of them may
/// have had a hand in what the system's resolver says of another, which can
/// also come from its cache long after.
pub fn set_several_networks() {
    SEVERAL_NETWORKS.store(true, Ordering::SeqCst);
}

/// Whether the device is or was in several networks.
pub fn several_networks() -> bool {
    SEVERAL_NETWORKS.load(Ordering::SeqCst)
}

/// Whether an exit node may have answered a lookup.
pub fn exit_in_use() -> bool {
    EXIT_IN_USE.load(Ordering::SeqCst)
}

/// Adds the addresses a lookup found to those known before. The first half
/// stays whatever is found later: many wrong ones do not push out the right one.
#[cfg(feature = "daemon")]
pub fn add_control<T: PartialEq + Copy>(known: &mut Vec<T>, found: impl IntoIterator<Item = T>) {
    for address in found {
        if known.contains(&address) {
            continue;
        }
        if known.len() >= MAX_CONTROL {
            known.remove(MAX_CONTROL / 2);
        }
        known.push(address);
    }
}

#[cfg(feature = "daemon")]
fn control_servers() -> std::sync::MutexGuard<'static, ControlServers> {
    CONTROL.lock().unwrap_or_else(|error| error.into_inner())
}

#[cfg(feature = "daemon")]
impl ControlServers {
    fn add_found(&mut self, host: &str, found: impl IntoIterator<Item = IpAddr>) {
        let place = self.found.iter().position(|(name, _)| name == host);
        let place = place.unwrap_or_else(|| {
            self.found.push((host.to_owned(), Vec::new()));
            self.found.len() - 1
        });
        add_control(&mut self.found[place].1, found);
    }

    fn node(&mut self, node: NodeId) -> &mut Reached {
        let place = self.nodes.iter().position(|(id, _)| *id == node);
        let place = place.unwrap_or_else(|| {
            self.nodes.push((node, Reached::default()));
            self.nodes.len() - 1
        });
        &mut self.nodes[place].1
    }

    fn found(&self, host: &str) -> Vec<IpAddr> {
        let mut all = self.found.iter();
        let known = all.find(|(name, _)| name == host);
        known.map(|(_, found)| found.clone()).unwrap_or_default()
    }

    fn proven(&self, node: NodeId, host: &str) -> Option<IpAddr> {
        let (_, reached) = self.nodes.iter().find(|(id, _)| *id == node)?;
        reached.proven_at(host)
    }
}

#[cfg(feature = "daemon")]
impl Reached {
    fn proven_at(&self, host: &str) -> Option<IpAddr> {
        let mut all = self.proven.iter();
        all.find(|(name, _)| name == host).map(|(_, at)| *at)
    }
}

/// Keeps the addresses of a control server for when its name cannot be looked
/// up. With an exit node on, a public name server is behind the tunnel, and
/// the tunnel may need this very control server to work again.
#[cfg(feature = "daemon")]
pub fn remember_control(host: &str, addresses: &[Ipv4Addr]) {
    let addresses = addresses.iter().copied().map(IpAddr::V4);
    control_servers().add_found(host, addresses);
}

/// Keeps the addresses a node tries while it is not connected.
pub(crate) fn try_control(node: NodeId, addresses: &[SocketAddr]) {
    #[cfg(feature = "daemon")]
    {
        let mut servers = control_servers();
        let reached = servers.node(node);
        // One that looks for its primary server has a connection already.
        if reached.connected.is_some() {
            return;
        }
        let before = reached.tried.clone();
        add_control(&mut reached.tried, addresses.iter().map(SocketAddr::ip));
        if reached.tried != before {
            CONTROL_CHANGED.notify_one();
        }
    }
    #[cfg(not(feature = "daemon"))]
    let _ = (node, addresses);
}

/// Says at which address a node is connected to its control server now, or that
/// it is not connected.
pub fn set_connected_control(node: NodeId, address: Option<IpAddr>) {
    #[cfg(feature = "daemon")]
    {
        let mut servers = control_servers();
        let reached = servers.node(node);
        if address.is_some() {
            reached.tried.clear();
            reached.last = address;
        }
        if std::mem::replace(&mut reached.connected, address) != address {
            CONTROL_CHANGED.notify_one();
        }
    }
    #[cfg(not(feature = "daemon"))]
    let _ = (node, address);
}

/// The host names of the outbound proxies the user set.
#[cfg(feature = "tun-state")]
static PROXIES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Most outbound proxies kept in mind.
#[cfg(feature = "tun-state")]
const MAX_PROXIES: usize = 8;

/// Most control servers noted as reached through a proxy.
#[cfg(feature = "daemon")]
const MAX_PROXIED: usize = 64;

/// Keeps the outbound proxy the user set, and the control servers that are
/// reached through it. The user chose it, so no network on this host gets its
/// name or its addresses: it may be the only way to every control server, and
/// it is sent a password.
pub fn use_proxy<'a>(proxy: &str, control: impl IntoIterator<Item = &'a str>) {
    #[cfg(feature = "tun-state")]
    {
        let mut proxies = PROXIES.lock().unwrap_or_else(|error| error.into_inner());
        if !proxies.iter().any(|host| host == proxy) {
            if proxies.len() >= MAX_PROXIES {
                proxies.remove(0);
            }
            proxies.push(proxy.to_owned());
            #[cfg(feature = "daemon")]
            CONTROL_CHANGED.notify_one();
        }
    }
    #[cfg(not(feature = "tun-state"))]
    let _ = proxy;
    #[cfg(feature = "daemon")]
    {
        let mut servers = control_servers();
        for host in control {
            if !servers.proxied.iter().any(|known| known == host) {
                if servers.proxied.len() >= MAX_PROXIED {
                    servers.proxied.remove(0);
                }
                servers.proxied.push(host.to_owned());
            }
        }
    }
    #[cfg(not(feature = "daemon"))]
    drop(control);
}

/// The host names of the outbound proxies in use.
#[cfg(feature = "tun-state")]
pub fn proxy_hosts() -> Vec<String> {
    let proxies = PROXIES.lock().unwrap_or_else(|error| error.into_inner());
    proxies.clone()
}

#[cfg(feature = "daemon")]
impl ControlServers {
    fn proxy_addresses(&self, proxy: &str) -> Vec<IpAddr> {
        let literal = proxy.trim_matches(['[', ']']).parse();
        literal.map_or_else(|_| self.found(proxy), |address| vec![address])
    }
}

/// The known addresses of the outbound proxies. One on this host itself is
/// left out: no route takes it.
#[cfg(feature = "daemon")]
pub fn control_proxies() -> Vec<IpAddr> {
    let proxies = proxy_hosts();
    let servers = control_servers();
    let all = proxies.iter();
    let all = all.flat_map(|proxy| servers.proxy_addresses(proxy));
    all.filter(|address| !address.is_loopback()).collect()
}

/// Whether this control server is reached through an outbound proxy.
#[cfg(feature = "daemon")]
pub fn is_proxied(control: &str) -> bool {
    let servers = control_servers();
    servers.proxied.iter().any(|host| host == control)
}

/// Whether an address of every outbound proxy is known.
#[cfg(feature = "daemon")]
pub fn is_proxy_known() -> bool {
    let proxies = proxy_hosts();
    let mut proxies = proxies.iter();
    let servers = control_servers();
    proxies.all(|proxy| !servers.proxy_addresses(proxy).is_empty())
}

/// Whether a proxy that leads to a control server runs on this machine. What
/// it sends follows the routes of the machine, unlike what this process sends,
/// so with everything routed into the tunnel it reaches no server.
#[cfg(feature = "daemon")]
pub fn is_proxy_local() -> bool {
    let proxies = proxy_hosts();
    let addresses: Vec<IpAddr> = {
        let servers = control_servers();
        if servers.proxied.is_empty() {
            return false;
        }
        let all = proxies.iter();
        all.flat_map(|proxy| servers.proxy_addresses(proxy))
            .collect()
    };
    let is_name = |proxy: &String| proxy.eq_ignore_ascii_case("localhost");
    if proxies.iter().any(is_name) || addresses.iter().any(IpAddr::is_loopback) {
        return true;
    }
    let own = if_addrs::get_if_addrs().unwrap_or_default();
    own.iter().any(|own| addresses.contains(&own.ip()))
        // So does one in a container or a virtual machine of this host.
        || own.iter().any(|own| {
            addresses.iter().any(|address| is_attached(own, *address))
                && crate::sys::leads_to_guests(&own.name)
        })
}

/// Whether an address is in the subnet of an interface.
#[cfg(feature = "daemon")]
fn is_attached(interface: &if_addrs::Interface, address: IpAddr) -> bool {
    match (&interface.addr, address) {
        (if_addrs::IfAddr::V4(own), IpAddr::V4(address)) => {
            let mask = u32::from(own.netmask);
            mask != 0 && u32::from(own.ip) & mask == u32::from(address) & mask
        }
        (if_addrs::IfAddr::V6(own), IpAddr::V6(address)) => {
            let mask = u128::from(own.netmask);
            mask != 0 && u128::from(own.ip) & mask == u128::from(address) & mask
        }
        _ => false,
    }
}

/// Whether an address is this machine or on a network it is attached to.
#[cfg(feature = "daemon")]
pub fn is_local(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_broadcast() {
        return true;
    }
    let own = if_addrs::get_if_addrs().unwrap_or_default();
    own.iter()
        .any(|interface| is_attached(interface, IpAddr::V4(ip)))
}

/// The addresses of every interface of this host. It can block for a second
/// or more, see `read_host` of the paths.
#[cfg(feature = "daemon")]
pub fn interface_addresses() -> io::Result<Vec<IpAddr>> {
    let all = if_addrs::get_if_addrs()?;
    Ok(all.iter().map(if_addrs::Interface::ip).collect())
}

/// Opens a TCP connection to the outbound proxy that leads to a control
/// server.
///
/// The exit node of one of several networks may answer the lookup, and whoever
/// is taken for the proxy is sent its password. Only addresses known from
/// before are used then, and without one there is no connection.
pub(crate) async fn connect_proxy(host: &str, port: u16) -> io::Result<TcpStream> {
    #[cfg(feature = "daemon")]
    let known = || {
        let known = control_servers().proxy_addresses(host).into_iter();
        let known: Vec<_> = known.map(|at| SocketAddr::new(at, port)).collect();
        (exit_in_use() && several_networks()).then_some(known)
    };
    #[cfg(feature = "daemon")]
    let dial = |known: Vec<SocketAddr>| async move {
        if known.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the address of the outbound proxy is not known, and it is not looked up through the exit node",
            ));
        }
        connect_parts(vec![known]).await
    };
    #[cfg(feature = "daemon")]
    if let Some(known) = known() {
        return dial(known).await;
    }
    // Another network can have a hand in the lookup, so what is known has the
    // first turn.
    #[cfg(feature = "daemon")]
    if several_networks() {
        let known = control_servers().proxy_addresses(host).into_iter();
        let known = known.map(|at| SocketAddr::new(at, port)).collect();
        let dialed = tokio::time::timeout(CONTROL_LOOKUP_WAIT, connect_parts(vec![known])).await;
        if let Ok(Ok(stream)) = dialed {
            return Ok(stream);
        }
    }
    let found = control_addresses(None, host, port).await?.parts;
    // Switched on during the lookup.
    #[cfg(feature = "daemon")]
    if let Some(known) = known() {
        return dial(known).await;
    }
    #[cfg(feature = "daemon")]
    if proxy_hosts().iter().any(|proxy| proxy == host) {
        let mut servers = control_servers();
        let before = servers.found(host);
        let addresses = found.iter().flatten().map(SocketAddr::ip);
        let outside = addresses.filter(|address| !crate::routes::is_own_address(*address));
        servers.add_found(host, outside);
        if servers.found(host) != before {
            CONTROL_CHANGED.notify_one();
        }
    }
    connect_parts(found).await
}

/// Keeps the address the control server of a node proved its key at.
pub(crate) fn prove_control(node: NodeId, host: &str, address: IpAddr) {
    #[cfg(feature = "daemon")]
    {
        control_servers().set_proven(node, host, address);
    }
    #[cfg(not(feature = "daemon"))]
    let _ = (node, host, address);
}

#[cfg(feature = "daemon")]
impl ControlServers {
    /// Keeps the address before it as well, among those that were found.
    fn set_proven(&mut self, node: NodeId, host: &str, address: IpAddr) {
        let before = self.proven(node, host);
        let proven = &mut self.node(node).proven;
        proven.retain(|(name, _)| name != host);
        // The server names the hosts, so there is a limit.
        let dropped = proven.split_off(proven.len().min(MAX_CONTROL - 1));
        proven.insert(0, (host.to_owned(), address));
        // The server names the hosts. It has no say in where the proxy is.
        let proxies = proxy_hosts();
        let is_proxy = |host: &str| proxies.iter().any(|proxy| proxy == host);
        for (name, _) in dropped {
            let known = |(_, reached): &(NodeId, Reached)| reached.proven_at(&name).is_some();
            if !is_proxy(&name) && !self.nodes.iter().any(known) {
                self.found.retain(|(host, _)| *host != name);
            }
        }
        if let Some(before) = before.filter(|before| *before != address && !is_proxy(host)) {
            self.add_found(host, [before]);
        }
    }
}

/// The address the control server of a node proved its key at last.
pub fn proven_control(node: NodeId, host: &str) -> Option<IpAddr> {
    #[cfg(feature = "daemon")]
    return control_servers().proven(node, host);
    #[cfg(not(feature = "daemon"))]
    {
        let _ = (node, host);
        None
    }
}

/// Takes up the address a control server proved its key at in an earlier run.
pub fn recall_control(node: NodeId, host: &str, address: IpAddr) {
    #[cfg(feature = "daemon")]
    {
        let mut servers = control_servers();
        if servers.proven(node, host).is_none() {
            servers.set_proven(node, host, address);
        }
    }
    #[cfg(not(feature = "daemon"))]
    let _ = (node, host, address);
}

/// The address a node is connected to its control server at.
#[cfg(feature = "daemon")]
pub fn connected_control(node: NodeId) -> Option<IpAddr> {
    let servers = control_servers();
    let mut nodes = servers.nodes.iter();
    nodes.find(|(id, _)| *id == node)?.1.connected
}

/// The address a node was connected to its control server at last, whether the
/// connection is still open or not.
#[cfg(feature = "daemon")]
pub fn last_control(node: NodeId) -> Option<IpAddr> {
    let servers = control_servers();
    let mut nodes = servers.nodes.iter();
    nodes.find(|(id, _)| *id == node)?.1.last
}

/// Where a node may find its control server while it is not connected: every
/// address a server proved the key of the network at, whatever its name, and
/// what the node tries now.
#[cfg(feature = "daemon")]
pub fn control_candidates(node: NodeId) -> Vec<IpAddr> {
    let servers = control_servers();
    let mut nodes = servers.nodes.iter();
    let Some((_, reached)) = nodes.find(|(id, _)| *id == node) else {
        return Vec::new();
    };
    let mut all: Vec<IpAddr> = Vec::new();
    let proven = reached.proven.iter().map(|(_, at)| *at);
    for address in proven.chain(reached.tried.iter().copied()) {
        if !all.contains(&address) {
            all.push(address);
        }
    }
    all
}

/// Those of [proven_servers] where the control server is: the address the node
/// is connected at, or else every one that had the key.
#[cfg(feature = "daemon")]
pub fn proven_controls(node: NodeId) -> Vec<IpAddr> {
    let servers = control_servers();
    let mut nodes = servers.nodes.iter();
    let Some((_, reached)) = nodes.find(|(id, _)| *id == node) else {
        return Vec::new();
    };
    let mut controls: Vec<IpAddr> = match reached.connected {
        Some(at) => vec![at],
        None => reached.proven.iter().map(|(_, at)| *at).collect(),
    };
    controls.retain(|at| reached.servers.iter().any(|(known, _)| known == at));
    controls
}

/// Says whose node takes what enters this host's own TUN device for an address.
#[cfg(feature = "daemon")]
pub type Carrier = Box<dyn Fn(IpAddr) -> Option<NodeId> + Send + Sync>;

#[cfg(feature = "daemon")]
static CARRIER: RwLock<Option<Carrier>> = RwLock::new(None);

/// Sets the [Carrier] of this process.
#[cfg(feature = "daemon")]
pub fn set_carrier(carrier: Carrier) {
    *CARRIER.write().unwrap_or_else(|error| error.into_inner()) = Some(carrier);
}

/// Whether another network of this device carries what goes to a public address.
#[cfg(feature = "daemon")]
pub(crate) fn is_carried_by_other(node: NodeId, address: SocketAddr) -> bool {
    let IpAddr::V4(ip) = address.ip().to_canonical() else {
        return false;
    };
    if ip.is_private() || ip.is_link_local() || crate::routes::is_own_address(ip.into()) {
        return false;
    }
    carrier_of(address).is_some_and(|by| by != node)
}

#[cfg(feature = "daemon")]
fn carrier_of(address: SocketAddr) -> Option<NodeId> {
    let carrier = CARRIER.read().unwrap_or_else(|error| error.into_inner());
    carrier
        .as_ref()
        .and_then(|carrier| carrier(address.ip().to_canonical()))
}

/// Whether the control connection of a node may go to an address.
///
/// The server says where else it can be reached. An address in another network
/// of this device would make the device open connections there for that server,
/// which learns from the time they take what answers. A server that really is in
/// another network was reached there when the user joined, and is known by that.
pub(crate) fn may_reach_control(node: NodeId, host: &str, address: SocketAddr) -> bool {
    #[cfg(feature = "daemon")]
    {
        use crate::routes::transport_enters_own_tunnel;
        if !several_networks()
            || !transport_enters_own_tunnel(address)
            || is_carried_by_other(node, address)
            || carrier_of(address) == Some(node)
        {
            return true;
        }
        let proven = control_servers().proven(node, host);
        proven.is_some_and(|ip| {
            let at = SocketAddr::new(ip, address.port());
            // Its address there can change.
            ip == address.ip()
                || transport_enters_own_tunnel(at)
                    && !is_carried_by_other(node, at)
                    && carrier_of(at) != Some(node)
        })
    }
    #[cfg(not(feature = "daemon"))]
    {
        let _ = (node, host, address);
        true
    }
}

/// Whether what has the key of a server at an address shows that the server is
/// there. Not where the network of the server carries the connection itself:
/// one of its nodes can answer at any address then.
pub(crate) fn shows_server(node: NodeId, address: SocketAddr) -> bool {
    #[cfg(feature = "daemon")]
    return !crate::routes::transport_enters_own_tunnel(address)
        || is_carried_by_other(node, address);
    #[cfg(not(feature = "daemon"))]
    {
        let _ = (node, address);
        true
    }
}

/// Whether what this process sends to an address enters its own TUN device.
pub fn is_carried(address: SocketAddr) -> bool {
    #[cfg(feature = "daemon")]
    return crate::routes::transport_enters_own_tunnel(address);
    #[cfg(not(feature = "daemon"))]
    {
        let _ = address;
        false
    }
}

/// Whether an open connection goes through this host's own TUN device. The
/// routes can have changed since it was opened.
pub(crate) fn went_into_tunnel(stream: &TcpStream) -> bool {
    #[cfg(feature = "daemon")]
    return stream
        .local_addr()
        .is_ok_and(|from| crate::routes::is_own_address(from.ip()));
    #[cfg(not(feature = "daemon"))]
    {
        let _ = stream;
        false
    }
}

/// Most addresses kept of the servers of one network.
#[cfg(feature = "daemon")]
const MAX_SERVERS: usize = 2 * MAX_CONTROL;

/// Keeps the address a server of a node's network, a relay or the control
/// server, proved its key at, see [shows_server]. The routes of the networks
/// joined earlier then leave it out.
pub(crate) fn prove_server(node: NodeId, address: SocketAddr) {
    note_server(node, address.ip(), !is_carried(address));
}

/// Takes up an address of [proven_servers] from an earlier run.
pub fn recall_server(node: NodeId, address: IpAddr) {
    note_server(node, address, true);
}

fn note_server(node: NodeId, address: IpAddr, direct: bool) {
    #[cfg(feature = "daemon")]
    {
        let mut servers = control_servers();
        let reached = servers.node(node);
        if direct {
            reached.not_direct.retain(|at| *at != address);
        } else if reached.not_direct.contains(&address) {
            return;
        }
        let known = reached.servers.iter().position(|(at, _)| *at == address);
        // The one proved last goes last, so those in use are not dropped.
        let before = known.map(|place| reached.servers.remove(place).1);
        if reached.servers.len() >= MAX_SERVERS {
            reached.servers.remove(0);
        }
        let now = direct || before == Some(true);
        reached.servers.push((address, now));
        if before != Some(now) {
            CONTROL_CHANGED.notify_one();
        }
    }
    #[cfg(not(feature = "daemon"))]
    let _ = (node, address, direct);
}

/// Says that servers do not answer directly. One that was only ever reached
/// through another network goes back into the routes of that network.
pub(crate) fn unanswered(node: NodeId, addresses: &[SocketAddr]) {
    #[cfg(feature = "daemon")]
    for address in addresses {
        let ip = address.ip();
        let is_known = |servers: &mut ControlServers| {
            let known = &servers.node(node).servers;
            known.iter().any(|(at, direct)| *at == ip && !direct)
        };
        if !is_known(&mut control_servers()) || is_carried(*address) {
            continue;
        }
        let mut servers = control_servers();
        let reached = servers.node(node);
        reached.servers.retain(|(at, _)| *at != ip);
        if reached.not_direct.len() >= MAX_SERVERS {
            reached.not_direct.remove(0);
        }
        reached.not_direct.push(ip);
        CONTROL_CHANGED.notify_one();
    }
    #[cfg(not(feature = "daemon"))]
    let _ = (node, addresses);
}

/// Where the servers of a node's network proved their key, also in an earlier
/// run. With `direct`, only those that did without another network.
pub fn proven_servers(node: NodeId, direct: bool) -> Vec<IpAddr> {
    #[cfg(feature = "daemon")]
    {
        let servers = control_servers();
        let mut nodes = servers.nodes.iter();
        let known = nodes.find(|(id, _)| *id == node).into_iter();
        let known = known.flat_map(|(_, reached)| &reached.servers);
        let known = known.filter(|(_, was)| *was || !direct);
        known.map(|(at, _)| *at).collect()
    }
    #[cfg(not(feature = "daemon"))]
    {
        let _ = (node, direct);
        Vec::new()
    }
}

/// Whether some node knows where the control server of this name is.
#[cfg(feature = "daemon")]
pub fn is_control_proven(host: &str) -> bool {
    let servers = control_servers();
    let mut nodes = servers.nodes.iter();
    nodes.any(|(_, reached)| reached.proven_at(host).is_some())
}

/// Waits until a node lost its control server, found new addresses to try or
/// got on again. For one caller.
#[cfg(feature = "daemon")]
pub async fn control_changed() {
    CONTROL_CHANGED.notified().await;
}

/// The addresses to reach a control server at.
pub(crate) struct ControlAddresses {
    /// Where it proved its key last.
    pub proven: Option<SocketAddr>,
    /// The lookup gave an answer.
    pub answered: bool,
    /// The addresses in the order to try them, those of one part at once: what
    /// the name leads to now, the proven one, what earlier lookups found, and
    /// last what only leads there through the network itself.
    ///
    /// The later parts matter even after a lookup that worked: the answer can
    /// come from the exit node of another network, which gains by a wrong one.
    pub parts: Vec<Vec<SocketAddr>>,
}

pub(crate) async fn control_addresses(
    node: Option<NodeId>,
    host: &str,
    port: u16,
) -> io::Result<ControlAddresses> {
    let lookup = async { Ok(lookup_host((host, port)).await?.collect::<Vec<_>>()) };
    #[cfg(feature = "daemon")]
    {
        let at = |address| SocketAddr::new(address, port);
        let (proven, mut earlier) = {
            let servers = control_servers();
            let proven = node.and_then(|node| servers.proven(node, host)).map(at);
            let earlier = servers.found(host).into_iter();
            (proven, earlier.map(at).collect::<Vec<_>>())
        };
        if proven.is_some() || !earlier.is_empty() {
            let found = match tokio::time::timeout(CONTROL_LOOKUP_WAIT, lookup).await {
                Ok(Ok::<_, io::Error>(found)) => found,
                Ok(Err(_)) | Err(_) => Vec::new(),
            };
            // A route of the network can cover the name of its own server. The
            // way to the server must not need the network.
            let (own, found): (Vec<_>, Vec<_>) = found
                .into_iter()
                .partition(|address| crate::routes::is_own_address(address.ip()));
            earlier.retain(|address| !found.contains(address) && Some(*address) != proven);
            let answered = !found.is_empty();
            // After the server moved, though, that can be the only way left.
            let parts = [found, proven.into_iter().collect(), earlier, own];
            let parts = parts.into_iter().filter(|part| !part.is_empty()).collect();
            return Ok(ControlAddresses {
                proven,
                answered,
                parts,
            });
        }
    }
    #[cfg(not(feature = "daemon"))]
    let _ = node;
    let found: io::Result<_> = lookup.await;
    Ok(ControlAddresses {
        proven: None,
        answered: true,
        parts: vec![found?],
    })
}

/// Opens a TCP connection to a control server on the interface of the
/// transport.
pub(crate) async fn connect_control(host: &str, port: u16) -> io::Result<TcpStream> {
    connect_parts(control_addresses(None, host, port).await?.parts).await
}

async fn connect_parts(parts: Vec<Vec<SocketAddr>>) -> io::Result<TcpStream> {
    let mut last = io::Error::from(io::ErrorKind::NotFound);
    for addresses in parts {
        match connect_relay(addresses).await {
            Ok((stream, _)) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

/// Opens a TCP connection to one of the addresses of a relay, on the interface
/// of the transport, and returns the address that answered.
pub(crate) async fn connect_relay(
    addresses: Vec<SocketAddr>,
) -> io::Result<(TcpStream, SocketAddr)> {
    let race: TcpRace = Box::pin(connect_addrs_with(
        addresses,
        &PREFERRED_FAMILY,
        CONNECTION_ATTEMPT_DELAY,
        |address| connect_one(address, Way::Relay),
    ));
    race.await
}

type TcpRace = Pin<Box<dyn Future<Output = io::Result<(TcpStream, SocketAddr)>> + Send + Sync>>;

// Share both polling and cancellation code across callers, including timeouts.
fn connect_tcp_addrs_vec(addresses: Vec<SocketAddr>) -> TcpRace {
    Box::pin(connect_addrs_with(
        addresses,
        &PREFERRED_FAMILY,
        CONNECTION_ATTEMPT_DELAY,
        |address| connect_one(address, Way::Any),
    ))
}

/// Opens a TCP connection to one of the already resolved addresses using
/// RFC 8305 (Happy Eyeballs v2) without applying the daemon bypass mark.
///
/// Used when forwarding user traffic (such as the local proxy's direct public
/// connections) that must follow the host's normal routing policy, including
/// any `--exit-node` or full-tunnel rules rather than bypassing them.
#[cfg(feature = "daemon")]
pub(crate) async fn connect_tcp_addrs_unmarked<I>(addresses: I) -> io::Result<TcpStream>
where
    I: IntoIterator<Item = SocketAddr>,
{
    connect_tcp_addrs_unmarked_vec(addresses.into_iter().collect()).await
}

#[cfg(feature = "daemon")]
#[inline(never)]
async fn connect_tcp_addrs_unmarked_vec(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    connect_addrs_with(
        addresses,
        &PREFERRED_FAMILY,
        CONNECTION_ATTEMPT_DELAY,
        TcpStream::connect,
    )
    .await
    .map(|(stream, _)| stream)
}

fn family_of(address: SocketAddr) -> u8 {
    if address.is_ipv4() {
        FAMILY_V4
    } else {
        FAMILY_V6
    }
}

/// Orders resolved addresses per RFC 8305 Section 4: deduplicates while
/// preserving each family's resolver order, then interleaves IPv6 and IPv4
/// starting with the preferred family (IPv6 by default).
///
/// Returns `(ordered, is_dual_stack)`.
fn order_addresses(addresses: Vec<SocketAddr>, preferred: u8) -> (Vec<SocketAddr>, bool) {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for address in addresses {
        let bucket = if address.is_ipv6() { &mut v6 } else { &mut v4 };
        if !bucket.contains(&address) {
            bucket.push(address);
        }
    }
    let dual_stack = !v6.is_empty() && !v4.is_empty();
    if !dual_stack {
        return (if v6.is_empty() { v4 } else { v6 }, false);
    }
    let (first, second) = if preferred == FAMILY_V4 {
        (v4, v6)
    } else {
        (v6, v4)
    };
    let mut ordered = Vec::with_capacity(first.len() + second.len());
    let mut first_iter = first.into_iter();
    let mut second_iter = second.into_iter();
    loop {
        match (first_iter.next(), second_iter.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                ordered.push(b);
            }
            (Some(a), None) => {
                ordered.push(a);
                ordered.extend(first_iter);
                break;
            }
            (None, Some(b)) => {
                ordered.push(b);
                ordered.extend(second_iter);
                break;
            }
            (None, None) => break,
        }
    }
    (ordered, true)
}

enum RaceEvent {
    Finished(Option<(SocketAddr, io::Result<TcpStream>)>),
    DelayElapsed,
}

/// Aborts all spawned connection attempts when the racing future returns or is
/// cancelled by an outer timeout.
struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

/// Reports a task panic back to the racer if a spawned attempt unwinds before
/// sending its result.
struct OutcomeSender {
    addr: SocketAddr,
    tx: Option<tokio::sync::mpsc::UnboundedSender<(SocketAddr, io::Result<TcpStream>)>>,
}

impl OutcomeSender {
    fn send(mut self, result: io::Result<TcpStream>) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send((self.addr, result));
        }
    }
}

impl Drop for OutcomeSender {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send((
                self.addr,
                Err(io::Error::other("connection attempt task failed")),
            ));
        }
    }
}

/// [connect_tcp_addrs] for a request of a peer: at most two attempts at a time.
/// The request counts as one local socket, and the peer can choose a name with
/// many addresses that do not answer.
#[cfg(feature = "router")]
pub(crate) async fn connect_routed(
    addresses: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> io::Result<TcpStream> {
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    let share = (left / addresses.len().div_ceil(2).max(1) as u32).min(ROUTED_PAIR_TIMEOUT);
    let mut last = None;
    let mut pairs = addresses.chunks(2).peekable();
    while let Some(pair) = pairs.next() {
        let attempt = connect_tcp_addrs(pair.iter().copied());
        // The last ones have all the time the caller leaves.
        if pairs.peek().is_none() {
            return attempt.await;
        }
        match tokio::time::timeout(share, attempt).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => last = Some(error),
            Err(_) => last = Some(io::ErrorKind::TimedOut.into()),
        }
    }
    Err(last.unwrap_or_else(|| io::ErrorKind::InvalidInput.into()))
}

async fn connect_addrs_with<F, Fut>(
    addresses: Vec<SocketAddr>,
    preferred: &AtomicU8,
    attempt_delay: Duration,
    dial: F,
) -> io::Result<(TcpStream, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let (ordered, dual_stack) = order_addresses(addresses, preferred.load(Ordering::Relaxed));
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the name has no address",
        ));
    }
    if ordered.len() == 1 {
        let addr = ordered[0];
        let stream = dial(addr).await?;
        return Ok((stream, addr));
    }

    let mut pending = ordered.into_iter();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut handles = AbortOnDrop(Vec::new());
    let start = |addr: SocketAddr| {
        let attempt = dial(addr);
        let sender = OutcomeSender {
            addr,
            tx: Some(tx.clone()),
        };
        tokio::spawn(async move {
            sender.send(attempt.await);
        })
    };
    let mut in_flight: usize = 0;
    let mut last_error: Option<io::Error> = None;

    if let Some(first) = pending.next() {
        handles.0.push(start(first));
        in_flight += 1;
    }
    let delay = tokio::time::sleep(attempt_delay);
    tokio::pin!(delay);

    while in_flight > 0 {
        let event = if pending.len() > 0 {
            tokio::select! {
                biased;
                finished = rx.recv() => RaceEvent::Finished(finished),
                () = &mut delay => RaceEvent::DelayElapsed,
            }
        } else {
            RaceEvent::Finished(rx.recv().await)
        };

        match event {
            RaceEvent::Finished(Some((addr, Ok(stream)))) => {
                if dual_stack {
                    preferred.store(family_of(addr), Ordering::Relaxed);
                }
                return Ok((stream, addr));
            }
            RaceEvent::Finished(Some((_addr, Err(error)))) => {
                in_flight -= 1;
                last_error = Some(error);
                // RFC 8305 Section 5: when no other attempts remain in flight,
                // start the next candidate immediately instead of waiting for
                // the attempt delay timer.
                if in_flight == 0 {
                    if let Some(next) = pending.next() {
                        handles.0.push(start(next));
                        in_flight += 1;
                        delay
                            .as_mut()
                            .reset(tokio::time::Instant::now() + attempt_delay);
                    }
                }
            }
            RaceEvent::Finished(None) => break,
            RaceEvent::DelayElapsed => {
                if let Some(next) = pending.next() {
                    handles.0.push(start(next));
                    in_flight += 1;
                    delay
                        .as_mut()
                        .reset(tokio::time::Instant::now() + attempt_delay);
                }
            }
        }
    }

    Err(last_error
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the name has no address")))
}

/// Which interface a connection leaves on.
#[derive(Clone, Copy)]
enum Way {
    /// The one the routing table names.
    Any,
    /// See [bind_to_way].
    Relay,
    /// The one of the transport.
    #[cfg(feature = "daemon")]
    Transport,
}

async fn connect_one(address: SocketAddr, way: Way) -> io::Result<TcpStream> {
    #[cfg(feature = "daemon")]
    {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        mark_socket(&socket)?;
        match way {
            Way::Relay => bind_to_way(&socket, address)?,
            Way::Transport if !address.ip().is_loopback() => bind_transport(&socket)?,
            Way::Any | Way::Transport => {}
        }
        socket.connect(address).await
    }
    #[cfg(not(feature = "daemon"))]
    {
        let _ = way;
        TcpStream::connect(address).await
    }
}

/// Binds a UDP socket that carries the mark.
pub async fn bind_udp<A: ToSocketAddrs>(address: A) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(address).await?;
    mark_socket(&socket)?;
    Ok(socket)
}

/// [bind_udp] for a socket that talks to a relay.
pub(crate) async fn bind_relay_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = bind_udp(address).await?;
    #[cfg(feature = "daemon")]
    if !address.ip().is_loopback() {
        bind_transport(&socket)?;
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use tokio::net::TcpListener;

    async fn spawn_listener_v4() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind v4 listener");
        let addr = listener.local_addr().expect("v4 local addr");
        let task =
            tokio::spawn(async move { while let Ok((_stream, _)) = listener.accept().await {} });
        (addr, task)
    }

    /// Only a transport that cannot be held to its interface tells the two ways
    /// apart without a second network card. The test runs in its own process,
    /// because the interface is that of the whole process.
    #[cfg(all(feature = "daemon", target_os = "linux"))]
    #[tokio::test]
    async fn a_server_outside_the_tunnel_is_checked_on_its_own_route() {
        const CHILD: &str = "LATCHET_TEST_OWN_PROCESS";
        const NAME: &str = "egress::tests::a_server_outside_the_tunnel_is_checked_on_its_own_route";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NAME, "--exact"])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let address = if_addrs::get_if_addrs()
            .unwrap()
            .into_iter()
            .find(|interface| !interface.is_loopback() && interface.ip().is_ipv4())
            .expect("a network card")
            .ip();
        let listener = TcpListener::bind((address, 0)).await.unwrap();
        let server = listener.local_addr().unwrap();
        // As in a daemon with an exit node, which has its own device.
        let block = latchet_proto::ip::Ipv4Cidr::new(Ipv4Addr::new(198, 19, 0, 0), 16);
        crate::routes::set_own_block(Some(block));
        INTERFACE.store(1, Ordering::SeqCst);
        connect_past_tunnel(server)
            .await
            .expect_err("held to the transport's interface");
        connect_as_control(vec![server]).await.expect("its own way");
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_probe_beside_another_tunnel_stays_on_the_interface_it_was_given() {
        let far = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert!(beside_tunnel(far, true));
        assert!(!beside_tunnel(far, false));
        assert!(!beside_tunnel(IpAddr::V4(Ipv4Addr::LOCALHOST), true));
    }

    /// On the loopback interface, because the interfaces are those of the whole
    /// process and the other tests talk to themselves.
    #[cfg(feature = "daemon")]
    #[test]
    fn a_family_moves_although_the_interface_of_the_other_is_gone() {
        if !crate::sys::BINDS_TO_INTERFACE {
            return;
        }
        let loopback = if_addrs::get_if_addrs()
            .expect("interfaces")
            .into_iter()
            .find(|interface| interface.is_loopback())
            .and_then(|interface| interface.index)
            .expect("loopback index");
        let name = loopback.to_string();
        let bound = || {
            (
                INTERFACE.load(Ordering::SeqCst),
                INTERFACE6.load(Ordering::SeqCst),
            )
        };

        assert!(set_transport_interfaces(Some(&name), Some("gone")).is_err());
        assert_eq!(bound(), (loopback, 0));
        set_transport_interfaces(None, None).expect("unbound");
        assert_eq!(bound(), (0, 0));

        assert!(set_transport_interfaces(Some("gone"), Some(&name)).is_err());
        assert_eq!(bound(), (0, loopback));
        set_transport_interfaces(None, None).expect("unbound");
        assert_eq!(bound(), (0, 0));

        // A card that does not have the family: Windows says so, and what goes
        // out by it stays on this machine.
        let all = if_addrs::get_if_addrs().expect("interfaces");
        let taken = rebind(true, u32::from(u16::MAX), &all, &[]).is_ok();
        assert_eq!(bound(), (0, if taken { loopback } else { 0 }));
        rebind(true, 0, &all, &[]).expect("unbound");
        assert_eq!(bound(), (0, 0));
    }

    /// The server names the addresses, so one could be in another network, where
    /// it has no business.
    #[cfg(feature = "daemon")]
    #[test]
    fn a_server_does_not_send_the_device_into_another_network() {
        set_several_networks();
        let node = NodeId::from_bytes([0xd4; 32]);
        let inside: SocketAddr = "[fd81:a0f3:8d5a:1::5]:443".parse().unwrap();
        let beside: SocketAddr = "[fd81:a0f3:8d5a:1::6]:443".parse().unwrap();
        let outside: SocketAddr = "192.0.2.5:443".parse().unwrap();
        let allowed = |host, address| may_reach_control(node, host, address);
        assert!(allowed("named.example", outside));
        assert!(!allowed("named.example", inside));
        // Being reached outside says nothing about an address inside.
        prove_control(node, "named.example", outside.ip());
        assert!(!allowed("named.example", inside));
        // One the user joined there may move there, and only that one.
        prove_control(node, "there.example", inside.ip());
        assert!(allowed("there.example", inside) && allowed("there.example", beside));
        assert!(!allowed("named.example", inside));
    }

    /// One that only answers through another network must not be kept out of
    /// the routes of that network, or it is never reached again.
    #[cfg(feature = "daemon")]
    #[test]
    fn a_server_that_does_not_answer_directly_is_not_left_out() {
        let node = NodeId::from_bytes([0xd1; 32]);
        let at = |last| IpAddr::from([203, 0, 113, last]);
        let of = |last| SocketAddr::new(at(last), 7300);
        note_server(node, at(1), false);
        note_server(node, at(2), true);
        assert_eq!(proven_servers(node, false), [at(1), at(2)]);
        assert_eq!(proven_servers(node, true), [at(2)], "what is saved");
        unanswered(node, &[of(1), of(2)]);
        assert_eq!(proven_servers(node, false), [at(2)]);
        note_server(node, at(1), false);
        assert_eq!(proven_servers(node, false), [at(2)]);
        // Until it does answer directly.
        note_server(node, at(1), true);
        assert_eq!(proven_servers(node, true), [at(2), at(1)]);
        unanswered(node, &[of(1)]);
        assert_eq!(proven_servers(node, true), [at(2), at(1)]);
        // The one in use stays, however many others there are.
        for last in 10..100 {
            note_server(node, at(last), true);
            note_server(node, at(1), true);
        }
        assert!(proven_servers(node, true).contains(&at(1)));
    }

    /// An exit node may lie between this machine and its name server.
    #[cfg(feature = "daemon")]
    #[tokio::test]
    async fn a_control_server_is_reached_while_its_name_cannot_be_looked_up() {
        let (address, server) = spawn_listener_v4().await;
        // Too long for a label, so no name server is asked: some answer every name.
        let host = &format!("{}.invalid", "a".repeat(64));
        assert!(connect_control(host, address.port()).await.is_err());
        remember_control(host, &[Ipv4Addr::LOCALHOST]);
        assert!(connect_control(host, address.port()).await.is_ok());
        server.abort();
    }

    /// Whoever answers the lookups cannot push out what worked before.
    #[cfg(feature = "daemon")]
    #[test]
    fn found_addresses_do_not_replace_the_ones_that_worked() {
        let host = "kept.latchet-test.invalid";
        let node = NodeId::from_bytes([1; 32]);
        let at = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
        prove_control(node, host, at(1));
        for last in 2..200 {
            remember_control(host, &[Ipv4Addr::new(192, 0, 2, last)]);
        }
        prove_control(node, host, at(250));
        assert_eq!(proven_control(node, host), Some(at(250)));
        let found = control_servers().found(host);
        assert_eq!(found.len(), MAX_CONTROL);
        assert_eq!(found.last(), Some(&at(1)));
        // What an earlier run saw is older than what this one saw.
        recall_control(node, host, at(9));
        assert_eq!(proven_control(node, host), Some(at(250)));
    }

    /// The server of one network can name the host of another as its own.
    #[cfg(feature = "daemon")]
    #[test]
    fn a_node_keeps_where_its_own_server_is() {
        let host = "shared.latchet-test.invalid";
        let [node, other] = [2, 3].map(|byte| NodeId::from_bytes([byte; 32]));
        let at = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
        prove_control(node, host, at(1));
        prove_control(other, host, at(2));
        assert_eq!(proven_control(node, host), Some(at(1)));
        assert_eq!(connected_control(node), None);
        set_connected_control(node, Some(at(1)));
        set_connected_control(other, Some(at(2)));
        // Looking for another server does not end the connection there is.
        try_control(node, &[SocketAddr::new(at(9), 443)]);
        assert_eq!(connected_control(node), Some(at(1)));
        assert_eq!(control_candidates(node), [at(1)]);
        // Without a connection, what is tried now counts too, and where a
        // server was under another name.
        prove_control(node, "backup.latchet-test.invalid", at(4));
        set_connected_control(node, None);
        try_control(node, &[SocketAddr::new(at(3), 443)]);
        assert_eq!(connected_control(node), None);
        assert_eq!(connected_control(other), Some(at(2)));
        assert_eq!(control_candidates(node), [at(4), at(1), at(3)]);
        assert_eq!(control_candidates(other), [at(2)]);
        set_connected_control(node, Some(at(3)));
        assert_eq!(control_candidates(node), [at(4), at(1)]);
        // The server names the hosts, so only so many are kept.
        for number in 0..40 {
            prove_control(other, &format!("{number}.{host}"), at(2));
        }
        let servers = control_servers();
        let (_, reached) = servers.nodes.iter().find(|(id, _)| *id == other).unwrap();
        assert_eq!(reached.proven.len(), MAX_CONTROL);
    }

    #[tokio::test]
    async fn blackhole_ipv6_falls_back_to_reachable_ipv4_within_happy_eyeballs_delay() {
        let (v4_addr, server) = spawn_listener_v4().await;
        let blackhole_v6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let (v6_drop_tx, v6_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let v6_drop_tx = Arc::new(Mutex::new(Some(v6_drop_tx)));
        let preferred = AtomicU8::new(0);

        let started = Instant::now();
        let v6_drop_tx_clone = Arc::clone(&v6_drop_tx);
        let result = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![blackhole_v6, v4_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| {
                    let tx = if addr == blackhole_v6 {
                        v6_drop_tx_clone.lock().expect("lock").take()
                    } else {
                        None
                    };
                    async move {
                        if addr == blackhole_v6 {
                            let _guard = tx;
                            pending::<io::Result<TcpStream>>().await
                        } else {
                            TcpStream::connect(addr).await
                        }
                    }
                },
            ),
        )
        .await;

        let elapsed = started.elapsed();
        let (stream, winner) = result
            .expect("must not time out on blackholed IPv6")
            .expect("must connect over reachable IPv4");
        assert_eq!(winner, v4_addr);
        assert_eq!(stream.peer_addr().expect("peer addr"), v4_addr);
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(600),
            "expected IPv4 fallback around ~250-300ms, got {elapsed:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), v6_drop_rx)
            .await
            .expect("losing blackhole IPv6 attempt must be cancelled when IPv4 wins")
            .expect_err("drop sender must close on abort");
        server.abort();
    }

    #[tokio::test]
    async fn remembers_last_successful_address_family_for_next_connect() {
        let (v4_addr, server) = spawn_listener_v4().await;
        let v6_addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443));
        let preferred = AtomicU8::new(0);

        // First attempt: default prefers IPv6, which is blackholed; IPv4 wins after ~250ms.
        let (first, first_winner) = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v6_addr, v4_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| async move {
                    if addr == v6_addr {
                        pending::<io::Result<TcpStream>>().await
                    } else {
                        TcpStream::connect(addr).await
                    }
                },
            ),
        )
        .await
        .expect("first connect timed out")
        .expect("first connect failed");
        assert_eq!(first_winner, v4_addr);
        assert_eq!(first.peer_addr().expect("peer"), v4_addr);

        // Second attempt: IPv4 is now preferred, so it connects immediately without waiting 250ms.
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let attempts_clone = Arc::clone(&attempts);
        let started = Instant::now();
        let (second, second_winner) = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v6_addr, v4_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| {
                    let log = Arc::clone(&attempts_clone);
                    async move {
                        log.lock().expect("lock").push(addr);
                        if addr == v6_addr {
                            pending::<io::Result<TcpStream>>().await
                        } else {
                            TcpStream::connect(addr).await
                        }
                    }
                },
            ),
        )
        .await
        .expect("second connect timed out")
        .expect("second connect failed");
        let elapsed = started.elapsed();
        assert_eq!(second_winner, v4_addr);
        assert_eq!(second.peer_addr().expect("peer"), v4_addr);
        assert!(
            elapsed < Duration::from_millis(150),
            "remembered IPv4 should connect immediately, took {elapsed:?}"
        );
        assert_eq!(
            attempts.lock().expect("lock").first().copied(),
            Some(v4_addr),
            "IPv4 must be attempted first after it won previously"
        );

        // Third attempt: now IPv4 blackholes and IPv6 succeeds; preference flips back to IPv6.
        let third = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v4_addr, v6_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| async move {
                    if addr == v4_addr {
                        pending::<io::Result<TcpStream>>().await
                    } else {
                        // Simulate a reachable IPv6 endpoint via our local listener so the test
                        // does not depend on host IPv6 loopback availability.
                        TcpStream::connect(v4_addr).await
                    }
                },
            ),
        )
        .await
        .expect("third connect timed out")
        .expect("third connect failed");
        drop(third);

        // Fourth attempt: IPv6 should now be attempted first immediately.
        let attempts4 = Arc::new(Mutex::new(Vec::new()));
        let attempts4_clone = Arc::clone(&attempts4);
        let started4 = Instant::now();
        let _fourth = tokio::time::timeout(
            Duration::from_millis(900),
            connect_addrs_with(
                vec![v4_addr, v6_addr],
                &preferred,
                CONNECTION_ATTEMPT_DELAY,
                move |addr| {
                    let log = Arc::clone(&attempts4_clone);
                    async move {
                        log.lock().expect("lock").push(addr);
                        if addr == v4_addr {
                            pending::<io::Result<TcpStream>>().await
                        } else {
                            TcpStream::connect(v4_addr).await
                        }
                    }
                },
            ),
        )
        .await
        .expect("fourth connect timed out")
        .expect("fourth connect failed");
        assert!(
            started4.elapsed() < Duration::from_millis(150),
            "remembered IPv6 should connect immediately"
        );
        assert_eq!(
            attempts4.lock().expect("lock").first().copied(),
            Some(v6_addr),
            "IPv6 must be attempted first after it won previously"
        );
        server.abort();
    }

    #[tokio::test]
    async fn all_unreachable_returns_last_error() {
        let v6_addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3), 443));
        let v4_addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
        let preferred = AtomicU8::new(0);

        let error = connect_addrs_with(
            vec![v6_addr, v4_addr],
            &preferred,
            Duration::from_millis(30),
            move |addr| async move {
                if addr == v6_addr {
                    Err(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        "first failed",
                    ))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "last failed",
                    ))
                }
            },
        )
        .await
        .expect_err("all unreachable must fail");

        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(error.to_string().contains("last failed"));
    }

    #[tokio::test]
    async fn interleaves_v6_and_v4_with_default_v6_first() {
        let v6_a = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10), 443));
        let v6_b = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 11), 443));
        let v4_a = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 443));
        let v4_b = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 11), 443));
        let preferred = AtomicU8::new(0);
        let order = Arc::new(Mutex::new(Vec::new()));
        let order_clone = Arc::clone(&order);

        let err = connect_addrs_with(
            vec![v4_a, v4_b, v6_a, v6_b],
            &preferred,
            Duration::from_millis(20),
            move |addr| {
                let log = Arc::clone(&order_clone);
                async move {
                    log.lock().expect("lock").push(addr);
                    Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                }
            },
        )
        .await
        .expect_err("all fail");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(
            *order.lock().expect("lock"),
            vec![v6_a, v4_a, v6_b, v4_b],
            "addresses must be interleaved v6/v4 starting with v6 by default"
        );
    }

    #[tokio::test]
    async fn single_family_behaves_unchanged() {
        let (v4_addr, server) = spawn_listener_v4().await;
        let preferred = AtomicU8::new(0);

        // Single reachable IPv4 connects immediately and leaves preferred family untouched.
        let started = Instant::now();
        let (stream, winner) = connect_addrs_with(
            vec![v4_addr],
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            |address| connect_one(address, Way::Any),
        )
        .await
        .expect("single v4 connects");
        assert_eq!(winner, v4_addr);
        assert_eq!(stream.peer_addr().expect("peer"), v4_addr);
        assert!(started.elapsed() < Duration::from_millis(150));
        assert_eq!(preferred.load(Ordering::Relaxed), 0);

        // Multiple IPv4-only addresses preserve resolver order and fail fast to the second.
        let v4_dead = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 20), 443));
        let order = Arc::new(Mutex::new(Vec::new()));
        let order_clone = Arc::clone(&order);
        let started2 = Instant::now();
        let (stream2, winner2) = connect_addrs_with(
            vec![v4_dead, v4_addr],
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            move |addr| {
                let log = Arc::clone(&order_clone);
                async move {
                    log.lock().expect("lock").push(addr);
                    if addr == v4_dead {
                        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "dead"))
                    } else {
                        TcpStream::connect(addr).await
                    }
                }
            },
        )
        .await
        .expect("second v4 connects");
        assert_eq!(winner2, v4_addr);
        assert_eq!(stream2.peer_addr().expect("peer"), v4_addr);
        assert_eq!(*order.lock().expect("lock"), vec![v4_dead, v4_addr]);
        assert!(
            started2.elapsed() < Duration::from_millis(150),
            "fast failure on first address should not wait 250ms"
        );
        assert_eq!(preferred.load(Ordering::Relaxed), 0);

        // Empty list returns InvalidInput.
        let empty_err = connect_addrs_with(
            Vec::new(),
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            |address| connect_one(address, Way::Any),
        )
        .await
        .expect_err("empty list must fail");
        assert_eq!(empty_err.kind(), io::ErrorKind::InvalidInput);

        // Public connect_tcp and internal helpers work with a real single IPv4 address.
        let direct = connect_tcp(v4_addr).await.expect("public connect_tcp");
        assert_eq!(direct.peer_addr().expect("peer"), v4_addr);
        let (with_peer, peer) = connect_relay(vec![v4_addr])
            .await
            .expect("connect_tcp_addrs_with_peer");
        assert_eq!(peer, v4_addr);
        assert_eq!(with_peer.peer_addr().expect("peer"), v4_addr);
        #[cfg(feature = "daemon")]
        {
            let unmarked = connect_tcp_addrs_unmarked([v4_addr])
                .await
                .expect("connect_tcp_addrs_unmarked");
            assert_eq!(unmarked.peer_addr().expect("peer"), v4_addr);
        }

        server.abort();
    }

    #[tokio::test]
    async fn single_family_ipv6_only_behaves_unchanged() {
        let (v4_sink, server) = spawn_listener_v4().await;
        let v6_dead = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 30), 443));
        let v6_live = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 31), 443));
        let preferred = AtomicU8::new(FAMILY_V4);
        let order = Arc::new(Mutex::new(Vec::new()));
        let order_clone = Arc::clone(&order);

        let started = Instant::now();
        let stream = connect_addrs_with(
            vec![v6_dead, v6_live],
            &preferred,
            CONNECTION_ATTEMPT_DELAY,
            move |addr| {
                let log = Arc::clone(&order_clone);
                async move {
                    log.lock().expect("lock").push(addr);
                    if addr == v6_dead {
                        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "v6 dead"))
                    } else {
                        TcpStream::connect(v4_sink).await
                    }
                }
            },
        )
        .await
        .expect("second v6 connects");
        drop(stream);
        assert_eq!(*order.lock().expect("lock"), vec![v6_dead, v6_live]);
        assert!(started.elapsed() < Duration::from_millis(150));
        // Single-family attempts must not clobber the remembered dual-stack preference.
        assert_eq!(preferred.load(Ordering::Relaxed), FAMILY_V4);
        server.abort();
    }

    #[tokio::test]
    async fn all_unreachable_with_staggered_failures_returns_last_error() {
        let v6_addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 40), 443));
        let v4_addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 40), 443));
        let preferred = AtomicU8::new(0);

        // v6 starts at 0ms and fails at 120ms; v4 starts at 30ms and fails at 40ms.
        // The last error chronologically is v6's TimedOut at 120ms.
        let error = connect_addrs_with(
            vec![v6_addr, v4_addr],
            &preferred,
            Duration::from_millis(30),
            move |addr| async move {
                if addr == v6_addr {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    Err(io::Error::new(io::ErrorKind::TimedOut, "v6 timed out last"))
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "v4 refused earlier",
                    ))
                }
            },
        )
        .await
        .expect_err("all unreachable must fail");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("v6 timed out last"));
    }

    #[tokio::test]
    async fn caller_timeout_cancels_all_in_flight_attempts() {
        use std::sync::atomic::AtomicUsize;

        let v6_addr = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 50), 443));
        let v4_addr = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 50), 443));
        let preferred = AtomicU8::new(0);
        let (v6_drop_tx, v6_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let (v4_drop_tx, v4_drop_rx) = tokio::sync::oneshot::channel::<()>();
        let v6_drop_tx = Arc::new(Mutex::new(Some(v6_drop_tx)));
        let v4_drop_tx = Arc::new(Mutex::new(Some(v4_drop_tx)));
        let started_count = Arc::new(AtomicUsize::new(0));
        let both_started = Arc::new(tokio::sync::Notify::new());
        let started_counter = Arc::clone(&started_count);
        let started_notify = Arc::clone(&both_started);

        let mut connect_fut = Box::pin(connect_addrs_with(
            vec![v6_addr, v4_addr],
            &preferred,
            Duration::from_millis(20),
            move |addr| {
                let tx = if addr == v6_addr {
                    v6_drop_tx.lock().expect("lock").take()
                } else {
                    v4_drop_tx.lock().expect("lock").take()
                };
                let count = Arc::clone(&started_counter);
                let notify = Arc::clone(&started_notify);
                async move {
                    let _guard = tx;
                    if count.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                        notify.notify_one();
                    }
                    pending::<io::Result<TcpStream>>().await
                }
            },
        ));

        // Drive connect_fut until both attempts have deterministically entered
        // pending, then drop connect_fut to simulate caller timeout cancellation.
        let both_entered = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                _ = &mut connect_fut => panic!("blackhole attempts must not complete"),
                () = both_started.notified() => {}
            }
        })
        .await;
        assert!(both_entered.is_ok(), "both attempts must start");
        drop(connect_fut);

        tokio::time::timeout(Duration::from_secs(1), v6_drop_rx)
            .await
            .expect("v6 task must be aborted on drop")
            .expect_err("v6 sender must close");
        tokio::time::timeout(Duration::from_secs(1), v4_drop_rx)
            .await
            .expect("v4 task must be aborted on drop")
            .expect_err("v4 sender must close");
    }

    #[test]
    fn order_addresses_deduplicates_and_interleaves() {
        let v6_a = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 60), 443));
        let v6_b = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 61), 443));
        let v4_a = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 60), 443));
        let v4_b = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 61), 443));

        let (ordered, dual) =
            order_addresses(vec![v4_a, v6_a, v4_a, v6_b, v6_a, v4_b], FAMILY_NONE);
        assert!(dual);
        assert_eq!(ordered, vec![v6_a, v4_a, v6_b, v4_b]);

        let (ordered_v4, dual_v4) = order_addresses(vec![v6_a, v6_b, v4_a, v4_b], FAMILY_V4);
        assert!(dual_v4);
        assert_eq!(ordered_v4, vec![v4_a, v6_a, v4_b, v6_b]);
    }

    /// Every address of a proxy counts, before it answered once: a route of a
    /// network could cover the others.
    #[cfg(feature = "daemon")]
    #[test]
    fn a_proxy_is_known_by_all_its_addresses() {
        let (named, literal) = ("proxy.latchet-test.invalid", "[2001:db8::8]");
        let host = "behind-proxy.latchet-test.invalid";
        assert!(!is_proxied(host));
        use_proxy(named, [host]);
        assert!(proxy_hosts().contains(&named.to_owned()));
        assert!(is_proxied(host) && !is_proxy_known());
        assert!(!is_proxied("exempt.latchet-test.invalid"));
        let found = [Ipv4Addr::new(192, 0, 2, 31), Ipv4Addr::new(192, 0, 2, 32)];
        remember_control(named, &found);
        assert!(is_proxy_known());
        use_proxy(literal, []);
        assert!(is_proxy_known() && !is_proxy_local());
        let all = control_proxies();
        assert!(found.iter().all(|at| all.contains(&IpAddr::V4(*at))));
        assert!(all.contains(&"2001:db8::8".parse().unwrap()));
        use_proxy("127.0.0.1", []);
        assert!(is_proxy_local());
        assert_eq!(control_proxies(), all, "no route takes this one");
        // The server of a network names its hosts, and the proxy is sent a
        // password.
        let node = NodeId::from_bytes([0xd2; 32]);
        for last in [1, 2] {
            prove_control(node, named, [192, 0, 2, last].into());
        }
        assert_eq!(control_proxies(), all);
    }

    /// A lost connection does not take away where it led.
    #[cfg(feature = "daemon")]
    #[test]
    fn the_last_control_address_outlives_the_connection() {
        let node = NodeId::from_bytes([0xe7; 32]);
        let at = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40));
        assert_eq!(last_control(node), None);
        set_connected_control(node, Some(at));
        set_connected_control(node, None);
        assert_eq!(
            (connected_control(node), last_control(node)),
            (None, Some(at))
        );
    }
}
