//! The userspace TUN bridge: device, route, hosts block and the flow pump.
//!
//! The bridge owns the device and the cleanup. This adapter only connects it to
//! the node: it answers TCP and UDP flows with ordinary peer sessions, through a
//! route when the destination is a target of one, and it keeps the managed hosts
//! block and the routed target routes current from the network map.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use latchet_core::node::{Node, NodeEvent};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::names::network_prefix;
use latchet_proto::naming::{DNS_OVERLAY_ADDR, OVERLAY_IPV4_CIDR};
use latchet_tun::dns::Records;
use latchet_tun::mapping::MAPPED_RANGES_CIDR;

use super::exit::ExitRules;
use crate::daemon::view::TunView;
use crate::tun::{
    self, PeerFuture, PeerNetwork, PeerStream, SystemRunner, TunBridge, TunOptions, UdpPipes,
    UDP_QUEUE,
};
use crate::tun_check::TunChecks;
use crate::tun_guard::{GuardSpec, SharedChecks, TunGuard};

/// A running TUN bridge with the tasks that keep it attached to the node.
pub struct Bridge {
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    view: TunView,
    checks: SharedChecks,
}

impl Bridge {
    /// What the status output shows about the bridge.
    pub fn view(&self) -> &TunView {
        &self.view
    }

    /// The conflict checks status and doctor read.
    pub fn checks(&self) -> SharedChecks {
        std::sync::Arc::clone(&self.checks)
    }

    /// Stops the bridge and waits until the route and hosts block are gone.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // The task owns the cleanup; asking it to stop is the best a drop can
        // do without blocking.
        let _ = self.shutdown.send(true);
    }
}

/// Starts the bridge for a node that is already registered.
pub async fn start(
    node: Node,
    address: Ipv4Addr,
    dns: super::DnsSettings,
    control_host: Option<String>,
    exit_mark: Option<u32>,
) -> Result<Bridge, ErrorObject> {
    let (overlay, prefix_len) = overlay_network()?;
    let mut options = TunOptions::new(address, overlay, prefix_len);
    options.dns = dns.enabled;
    options.dns_resolv_conf = dns.resolv_conf;
    let mut overlay6_cidr = None;
    if let Some(map) = node.netmap() {
        if let Some(v6) = map.self_node.ip6 {
            let net6 = tun::overlay_v6_network(network_prefix(&map.network.id));
            options.address_v6 = Some(v6);
            options.overlay_v6 = Some((net6, 48));
            overlay6_cidr = Some(format!("{net6}/48"));
        }
    }
    let dns = dns.enabled;
    let mapping = if dns {
        vec![(String::from("mapped host range"), MAPPED_RANGES_CIDR)]
    } else {
        Vec::new()
    };
    let guard = TunGuard::preflight(
        &node,
        GuardSpec {
            mapping,
            device: options.device_name.clone(),
            resolv_conf: options.resolv_path.clone(),
            control_host,
            dns,
        },
    )
    .await?;
    let view = TunView {
        device: String::from("latchet0"),
        overlay: tun::overlay_range_text(node.network().map(|network| network.range), address),
        overlay6: overlay6_cidr.clone(),
        hosts_file: options.hosts_path.display().to_string(),
        mode: String::from("userspace"),
        dns: String::new(),
        dns_listen: None,
        checks: TunChecks::default(),
    };
    let _ = DNS_OVERLAY_ADDR;
    let network: Arc<dyn PeerNetwork> = Arc::new(NodePeerNetwork { node: node.clone() });
    let bridge = TunBridge::start(options, network).await?;
    let view = TunView {
        device: bridge.device_name().to_owned(),
        overlay: view.overlay,
        overlay6: if crate::sys::host_net::ipv6_disabled(Some(bridge.device_name())) == Some(true) {
            None
        } else {
            overlay6_cidr
        },
        hosts_file: view.hosts_file,
        mode: String::from("userspace"),
        dns: match (dns, bridge.dns_connection()) {
            (_, Some(connection)) => connection.to_owned(),
            (true, None) => String::from("hosts"),
            (false, None) => String::from("off"),
        },
        dns_listen: None,
        checks: TunChecks::default(),
    };
    guard.set_device(bridge.device_name());
    let checks = guard.checks();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let exit = exit_mark.map(|mark| ExitRules::new(bridge.device_name(), mark, &SystemRunner));
    // The peers are routed before the bridge counts as started.
    if let Some(map) = node.netmap() {
        apply_route_targets(&bridge, &guard, &node, &map);
    }
    let task = tokio::spawn(supervise(node, bridge, guard, exit, shutdown_rx));
    Ok(Bridge {
        shutdown,
        task: Some(task),
        view,
        checks,
    })
}

/// Keeps the managed hosts block current and stops the bridge on request.
async fn supervise(
    node: Node,
    bridge: TunBridge,
    guard: std::sync::Arc<TunGuard>,
    mut exit: Option<ExitRules>,
    mut shutdown: watch::Receiver<bool>,
) {
    let monitor = guard.spawn_monitor(node.clone());
    if let Some(map) = node.netmap() {
        if let Err(error) = bridge.update_hosts(&tun::hosts_entries(&map)) {
            warn!(%error, "the managed hosts block could not be written");
        }
        apply_route_targets(&bridge, &guard, &node, &map);
        apply_dns(&bridge, &map);
        apply_exit(&mut exit, &guard, &map);
    }
    guard.recheck();
    let mut events = node.events();
    loop {
        tokio::select! {
            _ = bridge.closed() => break,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            event = events.recv() => match event {
                Some(NodeEvent::NetmapApplied { .. }) => {
                    if let Some(map) = node.netmap() {
                        if let Err(error) = bridge.update_hosts(&tun::hosts_entries(&map)) {
                            warn!(%error, "the managed hosts block could not be written");
                        }
                        apply_route_targets(&bridge, &guard, &node, &map);
                        apply_dns(&bridge, &map);
                        apply_exit(&mut exit, &guard, &map);
                    }
                    guard.recheck();
                }
                Some(_) => {}
                None => break,
            },
        }
    }
    monitor.abort();
    if let Some(exit) = exit.as_mut() {
        exit.set(false, &[], &SystemRunner);
    }
    let _ = bridge.shutdown();
}

/// Sends the traffic no other route claims to the exit node while a route
/// offers one.
fn apply_exit(exit: &mut Option<ExitRules>, guard: &TunGuard, map: &latchet_proto::netmap::Netmap) {
    if let Some(exit) = exit.as_mut() {
        let transport = guard.transport_addresses(map);
        exit.set(super::exit::offered(map), &transport, &SystemRunner);
    }
}

/// Installs the kernel routes for the peers (one host route each) and for the
/// IP and CIDR targets of this node's routes.
///
/// Routes that clash with the host are left out and reported.
fn apply_route_targets(
    bridge: &TunBridge,
    guard: &TunGuard,
    node: &Node,
    map: &latchet_proto::netmap::Netmap,
) {
    let routes = map.self_node.routes_out.as_deref().unwrap_or_default();
    let targets: Vec<(Ipv4Addr, u8)> = tun::route_targets(routes)
        .into_iter()
        .filter(|(_, prefix)| *prefix != 0)
        .collect();
    let allowed = guard.allow_routes(&targets, &crate::tun_guard::peer_addresses(map), node);
    if let Err(error) = bridge.update_routes(&allowed) {
        warn!(%error, "the routed target routes could not be updated");
    }
}

/// Hands the answerer the names of the current map and points the resolver at it.
///
/// The domains the resolver is told about come from the same records the
/// answerer answers from, so the two can never disagree about which names go
/// to the answerer.
fn apply_dns(bridge: &TunBridge, map: &latchet_proto::netmap::Netmap) {
    if bridge.dns_address().is_none() {
        return;
    }
    let records = Records::from_netmap(map);
    if let Err(error) = bridge.update_dns(&records, &records.domains()) {
        warn!(%error, "the DNS answerer could not be updated");
    }
}

/// The overlay subnet from the product default, as the device layer needs it.
fn overlay_network() -> Result<(Ipv4Addr, u8), ErrorObject> {
    let cidr = Ipv4Cidr::parse(OVERLAY_IPV4_CIDR).map_err(|error| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("Invalid overlay address range: {error}."),
        )
    })?;
    let text = cidr.to_string();
    let (address, _) = text.split_once('/').ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::Internal,
            "Invalid overlay address range: missing prefix length.",
        )
    })?;
    let address = address.parse::<Ipv4Addr>().map_err(|_| {
        ErrorObject::new(
            ErrorCode::Internal,
            "Invalid overlay address range: invalid network address.",
        )
    })?;
    Ok((address, cidr.prefix()))
}

/// Answers overlay flows with ordinary peer sessions.
struct NodePeerNetwork {
    node: Node,
}

impl NodePeerNetwork {
    /// The dial target for a name the map's custom names cover.
    fn custom_name(&self, name: &str) -> Option<latchet_core::node::Target> {
        let map = self.node.netmap()?;
        let names = map.names.as_deref()?;
        latchet_proto::names::lookup_name(names, name)
            .map(|_| latchet_core::node::Target::Name(name.to_owned()))
    }
}

impl PeerNetwork for NodePeerNetwork {
    fn dial_tcp(&self, peer: IpAddr, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        let node = self.node.clone();
        Box::pin(async move {
            let stream = node.dial_tcp_to_ip(peer, port).await.map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp(&self, peer: IpAddr, port: u16) -> PeerFuture<UdpPipes> {
        let node = self.node.clone();
        Box::pin(async move {
            let socket = node.dial_udp_to_ip(peer, port).await.map_err(io_failure)?;
            Ok(pipes_for(socket))
        })
    }

    fn peer_route(&self, address: IpAddr) -> Option<latchet_tun::PeerRoute> {
        let status = self.node.status();
        let peer = status.peers.iter().find(|candidate| {
            candidate.online
                && match address {
                    IpAddr::V4(v4) => candidate.peer.ip == v4,
                    IpAddr::V6(v6) => candidate.peer.ip6 == Some(v6),
                }
        })?;
        let path = peer.path.as_ref()?;
        let relay = match &path.kind {
            latchet_proto::netmap::PathKind::Direct => None,
            latchet_proto::netmap::PathKind::Relay(id)
            | latchet_proto::netmap::PathKind::RelayTcp(id) => Some(id.clone()),
        };
        Some(latchet_tun::PeerRoute {
            relay,
            rtt_ms: path.rtt_ms,
        })
    }

    fn ping(&self, peer: IpAddr) -> Option<PeerFuture<()>> {
        let status = self.node.status();
        let key = status
            .peers
            .iter()
            .find(|candidate| {
                candidate.online
                    && match peer {
                        IpAddr::V4(v4) => candidate.peer.ip == v4,
                        IpAddr::V6(v6) => candidate.peer.ip6 == Some(v6),
                    }
            })
            .map(|candidate| candidate.peer.key)?;
        let node = self.node.clone();
        Some(Box::pin(
            async move { node.ping(key).await.map_err(io_failure) },
        ))
    }

    fn ping_routed(
        &self,
        destination: Ipv4Addr,
        host: Option<&str>,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        let (router, target_text) = super::system::pick_icmp_router(&self.node, destination, host)?;
        let node = self.node.clone();
        Some(Box::pin(async move {
            let outcome = node
                .icmp_echo_via(router, &target_text, id, seq, payload)
                .await
                .map_err(io_failure)?;
            Ok(outcome.payload)
        }))
    }

    fn routed_icmp_path(
        &self,
        destination: Ipv4Addr,
        host: Option<&str>,
    ) -> Option<latchet_tun::RoutedIcmpPath> {
        super::system::routed_icmp_path_for(&self.node, destination, host)
    }

    fn ping_exit(&self, destination: Ipv4Addr, host: Option<&str>) -> Option<PeerFuture<()>> {
        super::system::ping_exit_for(&self.node, destination, host)
    }

    fn probe_routed(
        &self,
        destination: Ipv4Addr,
        host: Option<&str>,
        id: u16,
        seq: u16,
        ttl: u8,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
        super::system::probe_routed_for(&self.node, destination, host, id, seq, ttl, payload)
    }

    fn routes(&self) -> Vec<latchet_proto::routes::RouteOut> {
        self.node.routes()
    }

    fn dial_tcp_name(&self, name: &str, port: u16) -> Option<PeerFuture<Box<dyn PeerStream>>> {
        let target = self.custom_name(name)?;
        let node = self.node.clone();
        Some(Box::pin(async move {
            let peer = node.resolve(&target).map_err(io_failure)?;
            let stream = node.dial_tcp(peer, port).await.map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        }))
    }

    fn open_udp_name(&self, name: &str, port: u16) -> Option<PeerFuture<UdpPipes>> {
        let target = self.custom_name(name)?;
        let node = self.node.clone();
        Some(Box::pin(async move {
            let peer = node.resolve(&target).map_err(io_failure)?;
            let socket = node.dial_udp(peer, port).await.map_err(io_failure)?;
            Ok(pipes_for(socket))
        }))
    }

    fn dial_tcp_host(
        &self,
        router: NodeId,
        host: &str,
        port: u16,
    ) -> PeerFuture<Box<dyn PeerStream>> {
        let node = self.node.clone();
        let host = host.to_owned();
        Box::pin(async move {
            let stream = node
                .dial_tcp_via(latchet_core::node::Target::Key(router), &host, port)
                .await
                .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp_host(&self, router: NodeId, host: &str, port: u16) -> PeerFuture<UdpPipes> {
        let node = self.node.clone();
        let host = host.to_owned();
        Box::pin(async move {
            let socket = node
                .dial_udp_via(latchet_core::node::Target::Key(router), &host, port)
                .await
                .map_err(io_failure)?;
            Ok(pipes_for(socket))
        })
    }
}

/// Pumps one network UDP association through the two bounded pipes a flow uses.
fn pipes_for(socket: latchet_core::udp::UdpSocket) -> UdpPipes {
    let (to_network, mut outbound) = mpsc::channel::<Vec<u8>>(UDP_QUEUE);
    let (inbound, from_network) = mpsc::channel::<Vec<u8>>(UDP_QUEUE);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                payload = outbound.recv() => match payload {
                    Some(payload) => {
                        if socket.send(&payload).is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                received = socket.recv() => match received {
                    Some(payload) => {
                        if inbound.send(payload).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
        socket.close();
    });
    UdpPipes {
        to_network,
        from_network,
    }
}

fn io_failure(error: ErrorObject) -> io::Error {
    io::Error::other(error)
}
