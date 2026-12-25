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
use latchet_tun::{lock_responder, LocalBlock};

use super::exit::{ExitNode, ExitSwitch};
use super::system::{block_target, block_target_in, peer_route_for, ping_for};
use super::{spawn_netmap_watcher, Attachment, NodeRegistry, StartFailure, TunSettings};
use crate::daemon::view::TunView;
use crate::tun::{
    self, BridgeStartError, PeerFuture, PeerNetwork, PeerStream, SystemRunner, TunBridge,
    TunOptions, UdpPipes, UDP_QUEUE,
};
use crate::tun_check::TunChecks;
use crate::tun_guard::{GuardSpec, SharedChecks, TunGuard};
use crate::tun_names::{lock_files, LocalNames, NameSync};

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

/// Starts the bridge for all joined nodes in `registry`.
pub async fn start(
    registry: NodeRegistry,
    settings: TunSettings,
    given_up: &[latchet_tun::Blocked],
) -> Result<Bridge, StartFailure> {
    let Some(primary) = registry.primary() else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Cannot start TUN mode without a joined network.",
        )
        .into());
    };
    let TunSettings {
        dns,
        control_host,
        exit,
        state_dir,
        ..
    } = settings;
    if let Some(state_dir) = state_dir.as_deref().filter(|_| dns.enabled) {
        crate::sys::resolver::note_settings(state_dir);
    }
    let guard = TunGuard::preflight(
        &primary,
        GuardSpec {
            device: String::from(tun::DEVICE_NAME),
            resolv_conf: PathBuf::from(tun::RESOLV_PATH),
            control_host,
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
    let mut overlay6_cidr = None;
    if let Some(map) = primary.netmap() {
        {
            let v6 = map.self_node.ip6;
            let net6 = tun::overlay_v6_network(network_prefix(&map.network.id));
            options.address_v6 = Some(v6);
            options.overlay_v6 = Some((net6, tun::OVERLAY_V6_PREFIX));
            overlay6_cidr = Some(format!("{net6}/48"));
        }
    }
    let hosts_file = options.hosts_path.display().to_string();
    let network = Arc::new(NodePeerNetwork {
        registry: registry.clone(),
        exit_switch: Arc::clone(&exit),
        block,
        names: OnceLock::new(),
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
    network.set_names(Arc::clone(&names));
    let responder = bridge.responder();
    let files = bridge.name_files();
    let initial = {
        let maps = registry.netmaps();
        if maps.is_empty() {
            Default::default()
        } else {
            let map_refs: Vec<_> = maps.iter().map(Arc::as_ref).collect();
            let (records, set) = names.apply_multi(&map_refs);
            lock_responder(&responder).set_records(records);
            set
        }
    };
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
    let exit = ExitNode::new(exit, bridge.device_name(), &SystemRunner);
    let name_sync = NameSync::start(files, initial);
    let attachment = Attachment::new(&guard, &names);
    let attached = Attached {
        registry,
        bridge,
        guard,
        names,
        name_sync,
        responder,
        listeners,
        exit,
    };
    // The route targets are routed before the bridge counts as started.
    attached.apply_map();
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

/// A started bridge and everything that keeps it in step with the nodes.
struct Attached {
    registry: NodeRegistry,
    bridge: TunBridge,
    guard: Arc<TunGuard>,
    names: Arc<LocalNames>,
    name_sync: NameSync,
    responder: Arc<std::sync::Mutex<latchet_tun::Responder>>,
    listeners: Vec<JoinHandle<()>>,
    exit: ExitNode,
}

impl Attached {
    /// Applies the current network maps across all joined networks: the pinned
    /// table and the answerer records, the name files through the name task,
    /// the routed target routes, zero-bridge isolation, and the exit rules.
    fn apply_map(&self) {
        let maps = self.registry.netmaps();
        if !maps.is_empty() {
            let map_refs: Vec<_> = maps.iter().map(Arc::as_ref).collect();
            let (records, set) = self.names.apply_multi(&map_refs);
            lock_responder(&self.responder).set_records(records);
            self.name_sync.update(set);
            let (allowed, _) = self.registry.sync_isolation_and_routes(&self.guard);
            if let Err(error) = self.bridge.update_routes(&allowed) {
                warn!(%error, "the routed target routes could not be updated");
            }
        }
        self.guard.set_active(self.names.active());
        self.guard.recheck();
    }

    /// Takes IPv6 off the device after the guard found its overlay leaking:
    /// the address and the IPv6 routes go, and the names stop carrying IPv6
    /// addresses.
    fn withdraw_ipv6(&self, reason: &str) {
        let address = self
            .registry
            .primary()
            .and_then(|n| n.netmap())
            .map(|map| map.self_node.ip6);
        self.bridge.withdraw_ipv6(address);
        self.names.withdraw_ipv6();
        lock_files(&self.bridge.name_files()).withdraw_ipv6(reason);
        self.apply_map();
    }

    fn apply_exit(&mut self) {
        let maps = self.registry.netmaps();
        if !maps.is_empty() {
            let map_refs: Vec<_> = maps.iter().map(Arc::as_ref).collect();
            let registry = &self.registry;
            let guard = &self.guard;
            self.exit.apply_multi(
                &map_refs,
                || registry.transport_addresses(guard),
                &SystemRunner,
            );
        }
    }
}

/// Keeps the bridge in step with the network maps and stops it on request.
async fn supervise(mut attached: Attached, mut shutdown: watch::Receiver<bool>) {
    let monitor = attached
        .registry
        .primary()
        .map(|node| attached.guard.spawn_monitor(node));
    attached.apply_exit();
    let (mut netmap_rx, watcher) = spawn_netmap_watcher(attached.registry.clone());
    let mut lost6 = attached.guard.lost6();
    let mut exit_clock = attached.exit.clock();
    let removed = super::device_removed(attached.bridge.device_name().to_owned());
    tokio::pin!(removed);
    loop {
        tokio::select! {
            _ = attached.bridge.closed() => break,
            () = &mut removed => break,
            () = exit_clock.due() => {
                let maps = attached.registry.netmaps();
                if !maps.is_empty() {
                    let map_refs: Vec<_> = maps.iter().map(Arc::as_ref).collect();
                    let registry = &attached.registry;
                    let guard = &attached.guard;
                    attached.exit.check_multi(
                        &map_refs,
                        || registry.transport_addresses(guard),
                        &SystemRunner,
                    );
                }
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
            tick = netmap_rx.recv() => match tick {
                Some(()) => {
                    attached.apply_map();
                    attached.apply_exit();
                }
                None => break,
            },
        }
    }
    watcher.abort();
    if let Some(monitor) = monitor {
        monitor.abort();
    }
    latchet_core::routes::clear_network_isolation();
    attached.name_sync.stop();
    for listener in &attached.listeners {
        listener.abort();
    }
    // Wait until the sockets are closed, so a bridge started next on the same
    // address can bind it.
    for listener in std::mem::take(&mut attached.listeners) {
        let _ = listener.await;
    }
    attached.exit.stop(&SystemRunner);
    if let Err(error) = attached.bridge.shutdown().await {
        warn!(error = %error.message, "TUN mode cleanup failed");
    }
}

/// Answers flows with ordinary peer sessions across all joined networks.
struct NodePeerNetwork {
    registry: NodeRegistry,
    exit_switch: Arc<ExitSwitch>,
    /// The block is known before the device exists, so the addresses in it
    /// are refused from the first packet, also before the names are set.
    block: LocalBlock,
    /// The pinned peer names, set once the bridge is up; before that no
    /// address of the block stands for anything.
    names: OnceLock<Arc<LocalNames>>,
}

impl NodePeerNetwork {
    fn set_names(&self, names: Arc<LocalNames>) {
        let _ = self.names.set(names);
    }

    fn names(&self) -> Option<&Arc<LocalNames>> {
        self.names.get()
    }

    fn node_for_ip(&self, address: IpAddr) -> Option<Node> {
        let exit_net = self.exit_switch.wanted_network();
        self.registry.node_for_ip(
            address,
            self.block,
            self.names().map(Arc::as_ref),
            exit_net.as_deref(),
        )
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

    /// The owning node and dial target for a custom name in first-joined order.
    fn custom_name(&self, name: &str) -> Option<(Node, latchet_core::node::Target)> {
        for node in self.registry.snapshot() {
            let Some(map) = node.netmap() else { continue };
            if let Some(names) = map.names.as_deref() {
                if latchet_proto::names::lookup_name(names, name).is_some() {
                    return Some((node, latchet_core::node::Target::Name(name.to_owned())));
                }
            }
        }
        None
    }
}

impl PeerNetwork for NodePeerNetwork {
    fn dial_tcp(&self, peer: IpAddr, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        let name = self.block_name(peer);
        let node = self.node_for_ip(peer);
        Box::pin(async move {
            let Some(node) = node else {
                return Err(io_failure(ErrorObject::new(
                    ErrorCode::NotFound,
                    format!("No joined network owns {peer}."),
                )));
            };
            let stream = match name? {
                Some(name) => {
                    node.dial_tcp_target(&latchet_core::node::Target::Name(name), port)
                        .await
                }
                None => node.dial_tcp_to_ip(peer, port).await,
            }
            .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp(&self, peer: IpAddr, port: u16) -> PeerFuture<UdpPipes> {
        let name = self.block_name(peer);
        let node = self.node_for_ip(peer);
        Box::pin(async move {
            let Some(node) = node else {
                return Err(io_failure(ErrorObject::new(
                    ErrorCode::NotFound,
                    format!("No joined network owns {peer}."),
                )));
            };
            let socket = match name? {
                Some(name) => {
                    node.dial_udp_target(&latchet_core::node::Target::Name(name), port)
                        .await
                }
                None => node.dial_udp_to_ip(peer, port).await,
            }
            .map_err(io_failure)?;
            Ok(pipes_for(socket))
        })
    }

    fn peer_route(&self, address: IpAddr) -> Option<latchet_tun::PeerRoute> {
        let node = self.node_for_ip(address)?;
        peer_route_for(&node, self.names()?, address)
    }

    fn ping(&self, peer: IpAddr) -> Option<PeerFuture<()>> {
        let node = self.node_for_ip(peer)?;
        ping_for(&node, self.names()?, peer)
    }

    fn ping_routed(
        &self,
        destination: Ipv4Addr,
        host: Option<&str>,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        let node = self.node_for_ip(IpAddr::V4(destination))?;
        let (router, target_text) =
            super::system::pick_icmp_router(&node, self.block, destination, host)?;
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
        let node = self.node_for_ip(IpAddr::V4(destination))?;
        super::system::routed_icmp_path_for(&node, self.names()?, destination, host)
    }

    fn ping_exit(&self, destination: Ipv4Addr, host: Option<&str>) -> Option<PeerFuture<()>> {
        let node = self.node_for_ip(IpAddr::V4(destination))?;
        super::system::ping_exit_for(&node, self.block, destination, host)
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
        let node = self.node_for_ip(IpAddr::V4(destination))?;
        super::system::probe_routed_for(
            &node,
            self.block,
            destination,
            host,
            (id, seq),
            ttl,
            payload,
        )
    }

    fn routes(&self) -> Vec<latchet_proto::routes::RouteOut> {
        self.registry
            .snapshot()
            .into_iter()
            .flat_map(|node| node.routes())
            .collect()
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
        let node = self.registry.node_for_router(router);
        let host = host.to_owned();
        Box::pin(async move {
            let Some(node) = node else {
                return Err(io_failure(ErrorObject::new(
                    ErrorCode::NotFound,
                    "No joined network owns this route.",
                )));
            };
            let stream = node
                .dial_tcp_via(latchet_core::node::Target::Key(router), &host, port)
                .await
                .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp_host(&self, router: NodeId, host: &str, port: u16) -> PeerFuture<UdpPipes> {
        let node = self.registry.node_for_router(router);
        let host = host.to_owned();
        Box::pin(async move {
            let Some(node) = node else {
                return Err(io_failure(ErrorObject::new(
                    ErrorCode::NotFound,
                    "No joined network owns this route.",
                )));
            };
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
