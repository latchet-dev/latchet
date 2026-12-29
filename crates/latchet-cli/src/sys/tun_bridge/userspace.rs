//! The userspace TUN bridge: device, route, hosts block and the flow pump.
//!
//! The bridge owns the device and the cleanup. This adapter only connects it to
//! the node: it answers TCP and UDP flows with ordinary peer sessions, by name
//! for a pinned address and through a route when the destination is a target of
//! one, and it keeps the pinned names, the answerer, the name files and the
//! routed target routes current from the network map.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use latchet_core::node::Node;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::names::network_prefix;
use latchet_proto::policy::Proto;
use latchet_tun::LocalBlock;

use super::exit::{decide_outside_route, ExitNode, FlowKind};
use super::system::{block_target, block_target_in, peer_route_for, ping_for};
use super::{Attachment, StartFailure, TunSettings};
use crate::daemon::view::TunView;
use crate::tun::{
    self, BridgeStartError, PeerFuture, PeerNetwork, PeerStream, SystemRunner, TunBridge,
    TunOptions, UdpPipes, UDP_QUEUE,
};
use crate::tun_check::TunChecks;
use crate::tun_guard::{GuardSpec, SharedChecks, TunGuard};
use crate::tun_names::{self, lock_files, LocalNames, NameSync};
use latchet_core::pace::Pace;
use latchet_tun::networks::Networks;

/// A running TUN bridge with the tasks that keep it attached to the node.
pub struct Bridge {
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    ended: watch::Receiver<bool>,
    view: TunView,
    checks: SharedChecks,
    attachment: Attachment,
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

    pub(super) fn attachment(&self) -> &Attachment {
        &self.attachment
    }

    /// Becomes `true` when the bridge stopped and cleaned up.
    pub fn ended(&self) -> watch::Receiver<bool> {
        self.ended.clone()
    }

    /// Stops the bridge and waits until the route and hosts block are gone
    /// and the device is closed.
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
    networks: Arc<Networks>,
    settings: TunSettings,
    given_up: &[latchet_tun::Blocked],
) -> Result<Bridge, StartFailure> {
    let TunSettings {
        dns,
        exit,
        state_dir,
        ..
    } = settings;
    if let Some(state_dir) = state_dir.as_deref().filter(|_| dns.enabled) {
        crate::sys::resolver::note_settings(state_dir);
    }
    let guard = TunGuard::preflight(
        &networks.current(),
        GuardSpec {
            device: String::from(tun::DEVICE_NAME),
            resolv_conf: PathBuf::from(tun::RESOLV_PATH),
            dns: dns.enabled,
            state_dir: state_dir.clone(),
        },
        given_up,
    )
    .await?;
    let block = guard.block();
    let mut options = TunOptions::new(block);
    options.instance = tun::instance_tag(&guard.state_location());
    options.dns = dns.enabled;
    options.dns_resolv_conf = dns.resolv_conf;
    options.state_dir = state_dir;
    let applied = networks.applied();
    let view = networks.refresh();
    let overlay6_cidr = view.first().map(|id| {
        let net6 = tun::overlay_v6_network(network_prefix(&id));
        format!("{net6}/48")
    });
    let hosts_file = options.hosts_path.display().to_string();
    let pinned = exit.pinned_watch();
    let network = Arc::new(NodePeerNetwork {
        networks: Arc::clone(&networks),
        block,
        names: OnceLock::new(),
        pinned,
    });
    let bridge = match TunBridge::start(options, Arc::clone(&network) as Arc<dyn PeerNetwork>).await
    {
        Ok(bridge) => bridge,
        Err(BridgeStartError::BlockTaken(reason)) => {
            return Err(StartFailure::BlockTaken(latchet_tun::Blocked {
                block,
                reason,
            }))
        }
        Err(BridgeStartError::Failed(error)) => return Err(error.into()),
    };
    // The bridge drops IPv6 when the device refuses the address; the names
    // and the leak check follow what the device really carries.
    let ip6 = bridge.has_ipv6()
        && crate::sys::host_net::ipv6_disabled(Some(bridge.device_name())) != Some(true);
    guard.set_ipv6(ip6);
    let names = Arc::new(LocalNames::new(
        block,
        guard.seed(),
        &guard.state_location(),
        ip6,
    ));
    let responder = bridge.responder();
    let files = bridge.name_files();
    let view = networks.refresh();
    names.adopt(&view);
    latchet_tun::lock_responder(&responder)
        .mapping()
        .begin_anywhere();
    let initial = if view.is_known() {
        let (records, set) = tun_names::apply(&names, &view);
        names.switch(&networks, &view, &responder, records);
        set
    } else {
        networks.put_in_force(&view);
        Default::default()
    };
    network.set_names(Arc::clone(&names));
    // A resolver that refuses the write does not stop the device: the hosts
    // file still names the peers, and the failure is published as a note.
    if let Err(error) = lock_files(&files).write(&initial) {
        warn!(%error, "the system resolver could not be updated");
    }
    let listeners = if dns.enabled {
        match super::serve_dns_on(&dns, &responder).await {
            Ok(listeners) => listeners,
            Err(error) => {
                let _ = bridge.shutdown().await;
                return Err(error.into());
            }
        }
    } else {
        Vec::new()
    };
    let view = TunView {
        device: bridge.device_name().to_owned(),
        local_block: block.to_string(),
        dns_address: block.dns().to_string(),
        ip6_prefix: overlay6_cidr.filter(|_| ip6),
        hosts_file,
        mode: String::from("userspace"),
        dns: match (dns.enabled, bridge.dns_connection()) {
            (_, Some(connection)) => connection.to_owned(),
            (true, None) => String::from("hosts"),
            (false, None) => String::from("off"),
        },
        dns_listen: dns
            .listen
            .filter(|_| dns.enabled)
            .map(|listen| listen.to_string()),
        checks: TunChecks::default(),
        moves: Vec::new(),
    };
    guard.set_device(bridge.device_name());
    let checks = guard.checks();
    lock_files(&files).set_checks(Arc::clone(&checks));
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (ended_tx, ended) = watch::channel(false);
    let exit = ExitNode::new(
        exit,
        bridge.device_name(),
        ip6,
        &SystemRunner,
        &networks,
        block,
        bridge.resets().clone(),
    );
    let name_sync = NameSync::start(files, initial);
    let attachment = Attachment::new(&guard, &names);
    let mut attached = Attached {
        networks,
        applied,
        bridge,
        guard,
        names,
        name_sync,
        responder,
        listeners,
        exit,
        mapped: false,
    };
    // The route targets are routed before the bridge counts as started.
    attached.apply_map();
    attached.apply_exit();
    if let Err(error) = attached.bridge.give_address() {
        attached.stop().await;
        return Err(error.into());
    }
    attached.guard.keep_block();
    let task = tokio::spawn(async move {
        supervise(attached, shutdown_rx).await;
        ended_tx.send_replace(true);
    });
    Ok(Bridge {
        shutdown,
        task: Some(task),
        ended,
        view,
        checks,
        attachment,
    })
}

/// A started bridge and everything that keeps it in step with the node.
struct Attached {
    networks: Arc<Networks>,
    applied: watch::Receiver<u64>,
    bridge: TunBridge,
    guard: Arc<TunGuard>,
    names: Arc<LocalNames>,
    name_sync: NameSync,
    responder: Arc<std::sync::Mutex<latchet_tun::Responder>>,
    listeners: Vec<JoinHandle<()>>,
    exit: ExitNode,
    /// A map was applied, so there may be something to take back.
    mapped: bool,
}

impl Attached {
    /// Applies the current network map: the pinned table and the answerer
    /// records, the name files through the name task, the routed target routes
    /// and the exit rules.
    fn apply_map(&mut self) {
        let view = self.networks.refresh();
        self.mapped |= view.is_known();
        if self.mapped {
            let (records, set) = tun_names::apply(&self.names, &view);
            self.names
                .switch(&self.networks, &view, &self.responder, records);
            self.name_sync.update(set);
            if self.names.has_ipv6() {
                latchet_core::routes::set_own_ipv6(view.own_ipv6());
                self.bridge.update_ipv6(&view.own_ipv6());
            }
            let allowed = self.guard.allow_routes(&view);
            let away = match self.names.has_ipv6() {
                true => crate::tun::away_ipv6_routes(&view, self.bridge.device_name()),
                false => Vec::new(),
            };
            if let Err(error) = self.bridge.update_routes(&allowed, away) {
                warn!(%error, "the routed target routes could not be updated");
            }
            latchet_core::routes::own_routes_changed();
        } else {
            self.names.adopt(&view);
            self.networks.put_in_force(&view);
        }
        self.guard.set_active(self.names.active());
        self.guard.recheck();
    }

    /// Takes IPv6 off the device after the guard found its overlay leaking:
    /// the address and the IPv6 routes go, and the names stop carrying IPv6
    /// addresses.
    fn withdraw_ipv6(&mut self, reason: &str) {
        self.exit.withdraw_ipv6(&SystemRunner);
        self.bridge.withdraw_ipv6();
        self.names.withdraw_ipv6();
        lock_files(&self.bridge.name_files()).withdraw_ipv6(reason);
        self.apply_map();
    }

    fn apply_exit(&mut self) {
        let view = self.networks.view();
        let guard = &self.guard;
        self.exit
            .apply(&view, |host| guard.knows_control(host), &SystemRunner);
        self.exit.tell(&self.networks);
        latchet_core::routes::own_routes_changed();
    }

    async fn stop(mut self) {
        self.name_sync.stop();
        for listener in &self.listeners {
            listener.abort();
        }
        // Wait until the sockets are closed, so a bridge started next on the same
        // address can bind it.
        for listener in std::mem::take(&mut self.listeners) {
            let _ = listener.await;
        }
        self.bridge.resets().reset(|_| true);
        self.exit.stop(&SystemRunner);
        if let Err(error) = self.bridge.shutdown().await {
            warn!(error = %error.message, "TUN mode cleanup failed");
        }
    }
}

/// Keeps the bridge in step with the network map and stops it on request.
async fn supervise(mut attached: Attached, mut shutdown: watch::Receiver<bool>) {
    let monitor = attached.guard.spawn_monitor(Arc::clone(&attached.networks));
    let mut applied = attached.applied.clone();
    let mut pace = Pace::default();
    let mut lost6 = attached.guard.lost6();
    let mut exit_clock = attached.exit.clock();
    let removed = super::device_removed(attached.bridge.device_name().to_owned());
    tokio::pin!(removed);
    loop {
        tokio::select! {
            _ = attached.bridge.closed() => break,
            () = &mut removed => break,
            () = exit_clock.due() => {
                // The choice of another network does not wait behind the maps.
                let chosen = attached.networks.current().exit_network();
                if chosen != attached.networks.view().exit_network() {
                    attached.apply_map();
                }
                let view = attached.networks.view();
                let guard = &attached.guard;
                attached
                    .exit
                    .check(&view, |host| guard.knows_control(host), &SystemRunner);
                attached.exit.tell(&attached.networks);
                latchet_core::routes::own_routes_changed();
            }
            changed = lost6.changed() => {
                if changed.is_ok() {
                    let reason = lost6.borrow_and_update().clone();
                    if let Some(reason) = reason {
                        attached.withdraw_ipv6(&reason);
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            changed = async { pace.wait().await; applied.changed().await } => {
                if changed.is_err() {
                    break;
                }
                pace.run(|| {
                    attached.apply_map();
                    attached.apply_exit();
                });
            }
        }
    }
    monitor.abort();
    attached.stop().await;
}

/// Answers flows with ordinary peer sessions.
struct NodePeerNetwork {
    networks: Arc<Networks>,
    /// The block is known before the device exists, so the addresses in it
    /// are refused from the first packet, also before the names are set.
    block: LocalBlock,
    /// The pinned peer names, set once the bridge is up; before that no
    /// address of the block stands for anything.
    names: OnceLock<Arc<LocalNames>>,
    /// Watched pinned exit router `NodeId` (`None` in `Off`/`Auto` mode).
    pinned: watch::Receiver<Option<NodeId>>,
}

impl NodePeerNetwork {
    fn set_names(&self, names: Arc<LocalNames>) {
        let _ = self.names.set(names);
    }

    fn names(&self) -> Option<&Arc<LocalNames>> {
        self.names.get()
    }

    /// The node that serves an address of the device.
    fn node_at(&self, address: IpAddr, mapped: Option<&str>) -> Option<Node> {
        let names = self.names().map(Arc::as_ref);
        super::system::node_at(&self.networks, names, address, mapped)
    }

    /// The peer name a destination address stands for, if any, and the node
    /// that serves it.
    fn way_to(&self, address: IpAddr) -> io::Result<(Option<String>, Node)> {
        let view = self.networks.view();
        let name = self.block_name(address)?;
        let place = view.behind(address, name.as_deref());
        let node = place.and_then(|place| view.node(place));
        Ok((name, node.ok_or_else(no_network)?))
    }

    /// The peer name a destination address stands for, `Ok(None)` for an
    /// address outside the block, and an error for an address in the block
    /// that stands for nothing, so the connection is refused at once.
    fn block_name(&self, address: IpAddr) -> io::Result<Option<String>> {
        let target = match self.names() {
            Some(names) => block_target(names, address),
            None => block_target_in(self.block, None, address),
        };
        match target {
            None => Ok(None),
            Some(Some(name)) => Ok(Some(name)),
            Some(None) => Err(io_failure(ErrorObject::new(
                ErrorCode::NotFound,
                format!("No node uses the local address {address}."),
            ))),
        }
    }

    /// The dial target for a name the map's custom names cover.
    fn custom_name(&self, name: &str) -> Option<(Node, latchet_core::node::Target)> {
        let node = self.networks.node_of_name(name)?;
        let map = node.netmap()?;
        let names = map.names.as_deref()?;
        latchet_proto::names::lookup_name(names, name).map(|_| {
            (
                node.clone(),
                latchet_core::node::Target::Name(name.to_owned()),
            )
        })
    }
}

impl PeerNetwork for NodePeerNetwork {
    fn exit_watch(&self) -> Option<watch::Receiver<Option<NodeId>>> {
        Some(self.pinned.clone())
    }

    fn is_exit_destination(&self, peer: IpAddr, port: u16, proto: Proto) -> bool {
        let IpAddr::V4(v4) = peer else {
            return false;
        };
        if self.block.contains(v4) {
            return false;
        }
        let Some(node) = self.node_at(peer, None) else {
            return false;
        };
        let routes = node.routes();
        let map = node.netmap();
        let pinned = *self.pinned.borrow();
        let kind = match proto {
            Proto::Tcp => FlowKind::Tcp(port),
            Proto::Udp => FlowKind::Udp(port),
        };
        decide_outside_route(map.as_deref(), &routes, v4, kind, pinned)
            .is_some_and(|route| route.is_exit())
    }

    fn dial_tcp(&self, peer: IpAddr, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        let way = self.way_to(peer);
        let pinned = *self.pinned.borrow();
        Box::pin(async move {
            let (name, node) = way?;
            let stream = match name {
                Some(name) => {
                    node.dial_tcp_target(&latchet_core::node::Target::Name(name), port)
                        .await
                }
                None => match peer {
                    IpAddr::V4(v4) => {
                        let routes = node.routes();
                        let map = node.netmap();
                        let outside = decide_outside_route(
                            map.as_deref(),
                            &routes,
                            v4,
                            FlowKind::Tcp(port),
                            pinned,
                        )
                        .ok_or_else(|| {
                            io_failure(ErrorObject::new(
                                ErrorCode::Forbidden,
                                format!("No permitted exit or subnet route covers {v4}:{port}."),
                            ))
                        })?;
                        node.dial_tcp_via_routers(outside.routers(), &v4.to_string(), port)
                            .await
                    }
                    IpAddr::V6(_) => node.dial_tcp_to_ip(peer, port).await,
                },
            }
            .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp(&self, peer: IpAddr, port: u16) -> PeerFuture<UdpPipes> {
        let way = self.way_to(peer);
        let pinned = *self.pinned.borrow();
        Box::pin(async move {
            let (name, node) = way?;
            let socket = match name {
                Some(name) => {
                    node.dial_udp_target(&latchet_core::node::Target::Name(name), port)
                        .await
                }
                None => match peer {
                    IpAddr::V4(v4) => {
                        let routes = node.routes();
                        let map = node.netmap();
                        let outside = decide_outside_route(
                            map.as_deref(),
                            &routes,
                            v4,
                            FlowKind::Udp(port),
                            pinned,
                        )
                        .ok_or_else(|| {
                            io_failure(ErrorObject::new(
                                ErrorCode::Forbidden,
                                format!("No permitted exit or subnet route covers {v4}:{port}."),
                            ))
                        })?;
                        node.dial_udp_via_routers(outside.routers(), &v4.to_string(), port)
                            .await
                    }
                    IpAddr::V6(_) => node.dial_udp_to_ip(peer, port).await,
                },
            }
            .map_err(io_failure)?;
            Ok(pipes_for(socket))
        })
    }

    fn peer_route(&self, address: IpAddr) -> Option<latchet_tun::PeerRoute> {
        peer_route_for(&self.node_at(address, None)?, self.names()?, address)
    }

    fn ping(&self, peer: IpAddr) -> Option<PeerFuture<()>> {
        ping_for(&self.node_at(peer, None)?, self.names()?, peer)
    }

    fn ping_routed(
        &self,
        destination: Ipv4Addr,
        host: Option<&str>,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        let pinned = *self.pinned.borrow();
        let node = self.node_at(IpAddr::V4(destination), host)?.clone();
        let (router, target_text) =
            super::system::pick_icmp_router(&node, self.block, destination, host, pinned)?;
        Some(Box::pin(async move {
            let outcome = if pinned.is_some() {
                node.icmp_echo_via_routers(&[router], &target_text, id, seq, payload)
                    .await
            } else {
                node.icmp_echo_via(router, &target_text, id, seq, payload)
                    .await
            }
            .map_err(io_failure)?;
            Ok(outcome.payload)
        }))
    }

    fn routed_icmp_path(
        &self,
        destination: Ipv4Addr,
        host: Option<&str>,
    ) -> Option<latchet_tun::RoutedIcmpPath> {
        let pinned = *self.pinned.borrow();
        let node = self.node_at(IpAddr::V4(destination), host)?;
        super::system::routed_icmp_path_for(&node, self.names()?, destination, host, pinned)
    }

    fn ping_exit(&self, destination: Ipv4Addr, host: Option<&str>) -> Option<PeerFuture<()>> {
        let pinned = *self.pinned.borrow();
        let node = self.node_at(IpAddr::V4(destination), host)?;
        super::system::ping_exit_for(&node, self.block, destination, host, pinned)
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
        let pinned = *self.pinned.borrow();
        super::system::probe_routed_for(
            &self.node_at(IpAddr::V4(destination), host)?,
            self.block,
            destination,
            host,
            pinned,
            (id, seq),
            ttl,
            payload,
        )
    }

    fn routes(&self) -> Vec<latchet_proto::routes::RouteOut> {
        self.networks.view().host_routes()
    }

    fn dial_tcp_name(&self, name: &str, port: u16) -> Option<PeerFuture<Box<dyn PeerStream>>> {
        let (node, target) = self.custom_name(name)?;
        Some(Box::pin(async move {
            let stream = node
                .dial_tcp_target(&target, port)
                .await
                .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        }))
    }

    fn open_udp_name(&self, name: &str, port: u16) -> Option<PeerFuture<UdpPipes>> {
        let (node, target) = self.custom_name(name)?;
        Some(Box::pin(async move {
            let socket = node
                .dial_udp_target(&target, port)
                .await
                .map_err(io_failure)?;
            Ok(pipes_for(socket))
        }))
    }

    fn dial_tcp_host(
        &self,
        router: NodeId,
        host: &str,
        port: u16,
    ) -> PeerFuture<Box<dyn PeerStream>> {
        let node = self.networks.node_of_name(host);
        let host = host.to_owned();
        Box::pin(async move {
            let node = node.ok_or_else(no_network)?;
            let stream = node
                .dial_tcp_via(latchet_core::node::Target::Key(router), &host, port)
                .await
                .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp_host(&self, router: NodeId, host: &str, port: u16) -> PeerFuture<UdpPipes> {
        let node = self.networks.node_of_name(host);
        let host = host.to_owned();
        Box::pin(async move {
            let node = node.ok_or_else(no_network)?;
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

fn no_network() -> io::Error {
    io::Error::from(io::ErrorKind::HostUnreachable)
}

fn io_failure(error: ErrorObject) -> io::Error {
    io::Error::other(error)
}
