//! System-stack TUN wiring: device, routes, answerer and the rewrite engine.
//!
//! This is the Linux and macOS side of the system-stack termination mode. The
//! device layer captures local applications' traffic to the local address
//! block and the routed targets; [latchet_tun::rewrite] rewrites
//! every TCP flow so the kernel's own TCP stack terminates it on a local
//! listener, and this module bridges the accepted socket to the node. UDP and
//! ICMP are handled by the engine directly.
//!
//! The device and the route table need root, exactly like the userspace TUN
//! bridge. Windows does not start this mode (see `sys::tun::SYSTEM_STACK`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use latchet_core::node::Node;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::names::network_prefix;
use latchet_proto::policy::Proto;
use latchet_tun::dns::Responder;
use latchet_tun::mapping::{
    DEFAULT_MAPPING_CAPACITY, DEFAULT_MAPPING_TTL_MS, FLOW_IDENTITY_IPV6_NET,
    FLOW_IDENTITY_IPV6_PREFIX, HOST_MAPPING_IPV6_NET, HOST_MAPPING_IPV6_PREFIX,
};
use latchet_tun::rewrite::PeerStream;
use latchet_tun::LocalBlock;
use latchet_tun::{
    lock_responder, PeerFuture, RewriteConfig, RewriteHost, RewriteTarget, RewriteTerminator,
    UdpAssociation,
};

use super::exit::{ExitNode, ExitSwitch};
use super::{spawn_netmap_watcher, Attachment, NodeRegistry, StartFailure, TunSettings};
use crate::daemon::view::TunView;
use crate::sys::tun::{TunConfig, TunDevice};
use crate::tun::{
    self, CommandRunner, HostsBlock, Resolver, RoutePlan, SystemRunner, TunOptions, UDP_QUEUE,
};
use crate::tun_check::TunChecks;
use crate::tun_guard::{GuardSpec, SharedChecks, TunGuard};
use crate::tun_names::{lock_files, LocalNames, NameFiles, NameSync};

/// How often the engine is polled while flows are alive, in milliseconds.
const POLL_TICK_MS: u64 = 5;
/// How often it is polled when it has no flows, in milliseconds.
const IDLE_TICK_MS: u64 = 250;

/// A running system-stack bridge.
pub struct SystemBridge {
    shutdown: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    ended: watch::Receiver<bool>,
    view: TunView,
    checks: SharedChecks,
    attachment: Attachment,
}

impl SystemBridge {
    /// What the status output shows about the bridge.
    pub fn view(&self) -> &TunView {
        &self.view
    }

    /// The conflict checks status and doctor read.
    pub fn checks(&self) -> SharedChecks {
        Arc::clone(&self.checks)
    }

    pub(super) fn attachment(&self) -> &Attachment {
        &self.attachment
    }

    /// Becomes `true` when the packet loop stopped and cleaned up.
    pub fn ended(&self) -> watch::Receiver<bool> {
        self.ended.clone()
    }

    /// Stops the bridge, waits for the packet loop and lets it clean up.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let task = self.task.lock().ok().and_then(|mut task| task.take());
        if let Some(task) = task {
            let _ = task.await;
        }
    }
}

impl Drop for SystemBridge {
    fn drop(&mut self) {
        // The task owns the routes and the hosts block; asking it to stop is the
        // best a drop can do without blocking.
        let _ = self.shutdown.send(true);
    }
}

/// Everything the packet loop owns and must remove when it stops.
struct Resources {
    /// Routes the bridge always needs.
    routes: Vec<RoutePlan>,
    /// Routes that follow the network map: the route targets.
    map_routes: Vec<RoutePlan>,
    exit: ExitNode,
    names: Arc<LocalNames>,
    files: Arc<Mutex<NameFiles>>,
    name_sync: NameSync,
    runner: Arc<dyn CommandRunner>,
    device: String,
    guard: Arc<TunGuard>,
    monitor: JoinHandle<()>,
    /// The listeners that serve the answerer to the containers of this host and
    /// to the local proxy.
    listeners: Vec<JoinHandle<()>>,
}

impl Resources {
    fn cleanup(&mut self) {
        self.monitor.abort();
        self.name_sync.stop();
        for listener in &self.listeners {
            listener.abort();
        }
        self.exit.stop(self.runner.as_ref());
        for plan in self.map_routes.iter().chain(&self.routes) {
            if let Err(error) = plan.remove(self.runner.as_ref()) {
                warn!(route = %plan.cidr(), %error, "a system-stack route could not be removed");
            }
        }
        if let Err(error) = lock_files(&self.files).close() {
            warn!(%error, "the managed host names or resolver configuration could not be removed");
        }
    }
}

/// Starts the system-stack bridge for a registered node.
///
/// The answerer answers the network suffix from the pinned table and allocates
/// addresses for custom names and route host names; the engine answers those
/// datagrams in this process, so this mode needs no userspace TCP stack at all.
pub async fn start_system(
    registry: NodeRegistry,
    tun_settings: TunSettings,
    given_up: &[latchet_tun::Blocked],
) -> Result<SystemBridge, StartFailure> {
    let Some(primary) = registry.primary() else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Cannot start TUN mode without a joined network.",
        )
        .into());
    };
    let TunSettings {
        dns: settings,
        control_host,
        exit,
        state_dir,
        ..
    } = tun_settings;
    let dns = settings.enabled;
    if let Some(state_dir) = state_dir.as_deref().filter(|_| dns) {
        crate::sys::resolver::note_settings(state_dir);
    }
    let guard = TunGuard::preflight(
        &primary,
        GuardSpec {
            device: String::from(tun::DEVICE_NAME),
            resolv_conf: PathBuf::from(tun::RESOLV_PATH),
            control_host,
            dns,
            state_dir: state_dir.clone(),
        },
        given_up,
    )
    .await?;
    let block = guard.block();
    let mut options = TunOptions::new(block);
    options.instance = tun::instance_tag(&guard.state_location());
    options.dns = settings.enabled;
    options.dns_resolv_conf = settings.resolv_conf;
    options.state_dir = state_dir;
    let device = TunDevice::open(&TunConfig {
        name: options.device_name.clone(),
        address: block.self_addr(),
        mtu: options.mtu,
    })
    .map_err(|error| match error.kind() {
        io::ErrorKind::PermissionDenied => ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!("Starting TUN mode needs permission to create the TUN device: {error}."),
        )
        .with_hint(crate::sys::tun::fallback_permission_hint()),
        _ => crate::sys::tun::open_failure(&error),
    })?;
    let device_name = device.name().to_owned();
    guard.set_device(&device_name);
    info!(device = %device_name, block = %block, "TUN device created for the system stack");

    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
    let mut routes = Vec::new();
    // The whole block goes into the device in one route: the pinned peers, the
    // mapped names, the identities the kernel replies to, the relay hops and the
    // answerer. Nothing outside it is taken over.
    let block_route = RoutePlan::block(block, device_name.clone())?
        .with_rule_record(options.state_dir.as_deref());
    if let Err(error) = block_route.add(runner.as_ref()) {
        if error.kind() == io::ErrorKind::AddrInUse {
            return Err(StartFailure::BlockTaken(latchet_tun::Blocked {
                block,
                reason: error.to_string(),
            }));
        }
        return Err(route_error("install the local address route", error).into());
    }
    routes.push(block_route);
    let map = primary.netmap();
    let mut address_v6 = None;
    let mut overlay6_cidr = None;
    let owner = tun::reserved_ipv6_owner(&device_name);
    if let Some(owner) = &owner {
        warn!(
            device = %device_name,
            %owner,
            "another TUN device on this host already routes the reserved IPv6 range; continuing with IPv4 only"
        );
    }
    if let Some(map) = map.as_ref().filter(|_| owner.is_none()) {
        {
            let v6 = map.self_node.ip6;
            let prefix_bytes = network_prefix(&map.network.id);
            let net6 = tun::overlay_v6_network(prefix_bytes);
            match tun::configure_ipv6_address(
                runner.as_ref(),
                &device_name,
                v6,
                tun::OVERLAY_V6_PREFIX,
            ) {
                Ok(()) => {
                    guard.set_ipv6(true);
                    address_v6 = Some(v6);
                    overlay6_cidr = Some(format!("{net6}/48"));
                    for (range6, prefix6) in [
                        (HOST_MAPPING_IPV6_NET, HOST_MAPPING_IPV6_PREFIX),
                        (FLOW_IDENTITY_IPV6_NET, FLOW_IDENTITY_IPV6_PREFIX),
                    ] {
                        if let Ok(plan) = RoutePlan::new_v6(range6, prefix6, device_name.clone())
                            .map(RoutePlan::with_bypass_rule)
                            .map(|plan| plan.with_rule_record(options.state_dir.as_deref()))
                        {
                            match plan.add(runner.as_ref()) {
                                Ok(()) => routes.push(plan),
                                Err(error) => {
                                    warn!(route = %plan.cidr(), %error, "a reserved IPv6 range route could not be added")
                                }
                            }
                        }
                    }
                }
                Err(error) => {
                    warn!(
                        device = %device_name,
                        %error,
                        "IPv6 overlay address could not be added to TUN device; continuing with IPv4 only"
                    );
                }
            }
        }
    }
    let names = Arc::new(LocalNames::new(
        block,
        guard.seed(),
        &guard.state_location(),
        address_v6.is_some(),
    ));
    let responder = Arc::new(Mutex::new(Responder::for_block(
        block,
        DEFAULT_MAPPING_CAPACITY,
        DEFAULT_MAPPING_TTL_MS,
    )));
    let resolver = if dns {
        let resolver = Resolver::for_options(&options, &device_name, Arc::clone(&runner));
        if resolver.is_none() {
            warn!(
                "this machine has no per-domain resolver to connect the DNS answerer to; only the hosts file names the peers (use --dns=resolv-conf to rewrite the resolver file)"
            );
        }
        resolver
    } else {
        None
    };
    // The hosts block is written on every system, also next to a resolver
    // connection: it answers before any resolver does and names the peers when
    // the resolver connection does not reach the answerer.
    // A hosts file that cannot be written now stays in the name files: every
    // later write tries again, and its failure is what tells the user which
    // file is in the way.
    let hosts = HostsBlock::new(options.hosts_path.clone()).with_instance(&options.instance);
    if let Err(error) = hosts.write(&[]) {
        warn!(%error, "the managed hosts block could not be written");
    }
    let hosts = Some(hosts);
    let files = Arc::new(Mutex::new(NameFiles::new(hosts, resolver, block.dns())));
    let initial_maps = registry.netmaps();
    let initial_refs: Vec<&latchet_proto::netmap::Netmap> =
        initial_maps.iter().map(Arc::as_ref).collect();
    let initial = if initial_refs.is_empty() {
        Default::default()
    } else {
        let (records, set) = names.apply_multi(&initial_refs);
        lock_responder(&responder).set_records(records);
        set
    };
    let dns_connection = lock_files(&files).resolver_kind();
    if let Some(connection) = dns_connection {
        info!(
            connection,
            "the DNS answerer is connected to the system resolver"
        );
    }
    // A resolver that refuses the write does not stop the device: the hosts
    // file still names the peers, and the failure is published as a note.
    if let Err(error) = lock_files(&files).write(&initial) {
        warn!(%error, "the system resolver could not be updated");
    }
    let listeners = if dns {
        match super::serve_dns_on(&settings, &responder).await {
            Ok(listeners) => listeners,
            Err(error) => {
                let _ = lock_files(&files).close();
                resources_cleanup(&routes, runner.as_ref());
                return Err(error.into());
            }
        }
    } else {
        Vec::new()
    };
    let mut config = RewriteConfig::new(block.self_addr());
    config.mtu = options.mtu;
    config.nic_address_v6 = address_v6;
    config.listen_address_v6 = address_v6;
    config.flow_identity_base = block.flow_identities().network();
    config.flow_identity_prefix = block.flow_identities().prefix();
    config.relay_hop_block = Some(block);
    let host = Arc::new(NodeRewriteHost {
        registry: registry.clone(),
        responder: Arc::clone(&responder),
        names: Arc::clone(&names),
        exit_switch: Arc::clone(&exit),
    });
    let engine = match RewriteTerminator::new(config, host, tokio::runtime::Handle::current()) {
        Ok(engine) => engine,
        Err(error) => {
            for listener in listeners {
                listener.abort();
                let _ = listener.await;
            }
            let _ = lock_files(&files).close();
            resources_cleanup(&routes, runner.as_ref());
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("TUN mode cannot use this configuration: {error}."),
            )
            .into());
        }
    };

    let view = TunView {
        device: device_name.clone(),
        local_block: block.to_string(),
        dns_address: block.dns().to_string(),
        ip6_prefix: overlay6_cidr,
        hosts_file: options.hosts_path.display().to_string(),
        mode: String::from("system-stack"),
        dns: match (dns, dns_connection) {
            (_, Some(connection)) => connection.to_owned(),
            (true, None) => String::from("hosts"),
            (false, None) => String::from("off"),
        },
        dns_listen: settings
            .listen
            .filter(|_| dns)
            .map(|listen| listen.to_string()),
        checks: TunChecks::default(),
        moves: Vec::new(),
    };
    let checks = guard.checks();
    lock_files(&files).set_checks(Arc::clone(&checks));
    let monitor = guard.spawn_monitor(primary.clone());
    let exit = ExitNode::new(exit, &device_name, runner.as_ref());
    let name_sync = NameSync::start(Arc::clone(&files), initial);
    let attachment = Attachment::new(&guard, &names);
    let mut resources = Resources {
        routes,
        map_routes: Vec::new(),
        exit,
        names,
        files,
        name_sync,
        runner: Arc::clone(&runner),
        device: device_name,
        guard,
        monitor,
        listeners,
    };
    // The route targets are routed before the bridge counts as started.
    apply_map(&registry, &responder, &mut resources);
    resources.guard.keep_block();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (ended_tx, ended) = watch::channel(false);
    let task = tokio::spawn(async move {
        run(registry, device, engine, responder, resources, shutdown_rx).await;
        ended_tx.send_replace(true);
    });
    Ok(SystemBridge {
        shutdown,
        task: Mutex::new(Some(task)),
        ended,
        view,
        checks,
        attachment,
    })
}

fn resources_cleanup(routes: &[RoutePlan], runner: &dyn CommandRunner) {
    for plan in routes {
        let _ = plan.remove(runner);
    }
}

/// The packet loop: device in, engine, device out; map updates on the side.
async fn run(
    registry: NodeRegistry,
    device: TunDevice,
    mut engine: RewriteTerminator,
    responder: Arc<Mutex<Responder>>,
    mut resources: Resources,
    mut shutdown: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = tokio::io::split(device);
    let (mut netmap_rx, watcher) = spawn_netmap_watcher(registry.clone());
    let mut lost6 = resources.guard.lost6();
    let mut exit_clock = resources.exit.clock();
    let mut buffer = vec![0u8; engine.mtu() + 4];
    let removed = super::device_removed(resources.device.clone());
    tokio::pin!(removed);
    loop {
        let tick = if engine.has_pending_work() {
            POLL_TICK_MS
        } else {
            IDLE_TICK_MS
        };
        tokio::select! {
            () = &mut removed => break,
            read = reader.read(&mut buffer) => match read {
                Ok(0) => break,
                Ok(count) => {
                    engine.ingest(&buffer[..count], latchet_tun::now_ms());
                    pump(&mut engine, &mut writer).await;
                }
                Err(error) => {
                    debug!(%error, "the TUN device read failed");
                    break;
                }
            },
            _ = tokio::time::sleep(Duration::from_millis(tick)) => {
                pump(&mut engine, &mut writer).await;
            }
            tick = netmap_rx.recv() => match tick {
                Some(()) => {
                    apply_map(&registry, &responder, &mut resources);
                    pump(&mut engine, &mut writer).await;
                }
                None => break,
            },
            () = exit_clock.due() => {
                let maps = registry.netmaps();
                if !maps.is_empty() {
                    let map_refs: Vec<_> = maps.iter().map(Arc::as_ref).collect();
                    let guard = &resources.guard;
                    resources.exit.check_multi(
                        &map_refs,
                        || registry.transport_addresses(guard),
                        resources.runner.as_ref(),
                    );
                }
            }
            changed = lost6.changed() => {
                if changed.is_ok() {
                    let reason = lost6.borrow_and_update().clone();
                    if let Some(reason) = reason {
                        withdraw_ipv6(&registry, &responder, &mut resources, &reason);
                        pump(&mut engine, &mut writer).await;
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    watcher.abort();
    latchet_core::routes::clear_network_isolation();
    resources.cleanup();
    // The answerer's sockets are closed only when the aborted tasks are gone;
    // a bridge started next on the same address would otherwise find it taken.
    for listener in std::mem::take(&mut resources.listeners) {
        let _ = listener.await;
    }
}

/// Takes IPv6 off the device after the guard found its overlay leaking: the
/// address and the IPv6 routes go, and the names stop carrying IPv6 addresses.
fn withdraw_ipv6(
    registry: &NodeRegistry,
    responder: &Arc<Mutex<Responder>>,
    resources: &mut Resources,
    reason: &str,
) {
    let address = registry
        .primary()
        .and_then(|n| n.netmap())
        .map(|map| map.self_node.ip6);
    resources.routes.retain(|plan| {
        if plan.is_v6() {
            if let Err(error) = plan.remove(resources.runner.as_ref()) {
                warn!(route = %plan.cidr(), %error, "an IPv6 route could not be removed");
            }
            false
        } else {
            true
        }
    });
    if let Some(address) = address {
        tun::remove_ipv6_address(
            resources.runner.as_ref(),
            &resources.device,
            address,
            tun::OVERLAY_V6_PREFIX,
        );
    }
    resources.names.withdraw_ipv6();
    lock_files(&resources.files).withdraw_ipv6(reason);
    apply_map(registry, responder, resources);
}

/// Applies all joined network maps: the pinned table and the answerer records,
/// the hosts block and the resolver through the name task, the routed target
/// routes, zero-bridge isolation, and the exit rules.
fn apply_map(
    registry: &NodeRegistry,
    responder: &Arc<Mutex<Responder>>,
    resources: &mut Resources,
) {
    let maps = registry.netmaps();
    if maps.is_empty() {
        return;
    }
    let map_refs: Vec<_> = maps.iter().map(Arc::as_ref).collect();
    let (records, set) = resources.names.apply_multi(&map_refs);
    lock_responder(responder).set_records(records);
    resources.name_sync.update(set);
    let (allowed, _) = registry.sync_isolation_and_routes(&resources.guard);
    let desired: Vec<RoutePlan> = allowed
        .into_iter()
        .filter_map(|(address, prefix)| {
            RoutePlan::new(address, prefix, resources.device.clone()).ok()
        })
        .filter(|plan| !resources.routes.contains(plan))
        .collect();
    tun::sync_routes(
        &mut resources.map_routes,
        desired,
        resources.runner.as_ref(),
    );
    let guard = &resources.guard;
    resources.exit.apply_multi(
        &map_refs,
        || registry.transport_addresses(guard),
        resources.runner.as_ref(),
    );
    resources.guard.set_active(resources.names.active());
    resources.guard.recheck();
}

/// Polls the engine and writes every packet it produced.
async fn pump(engine: &mut RewriteTerminator, writer: &mut (impl AsyncWriteExt + Unpin)) {
    let mut packets = Vec::new();
    engine.poll(latchet_tun::now_ms(), &mut |packet| {
        packets.push(packet.to_vec());
    });
    for packet in packets {
        if let Err(error) = writer.write(&packet).await {
            debug!(%error, "the TUN device write failed");
            return;
        }
    }
}

/// The node side of the engine: dials peers by name and routed targets across
/// all joined networks and answers the block's DNS address from the shared
/// responder.
struct NodeRewriteHost {
    registry: NodeRegistry,
    exit_switch: Arc<ExitSwitch>,
    responder: Arc<Mutex<Responder>>,
    names: Arc<LocalNames>,
}

impl NodeRewriteHost {
    /// The `(network_id, name)` the answerer mapped `address` to, if it did.
    fn mapped_entry(&self, address: IpAddr) -> Option<(String, String)> {
        lock_responder(&self.responder)
            .mapping()
            .lookup_ip_scoped(address, latchet_tun::now_ms())
    }

    fn node_for_ip(&self, address: IpAddr) -> Option<Node> {
        let exit_net = self.exit_switch.wanted_network();
        self.registry.node_for_ip(
            address,
            self.names.block(),
            Some(&self.names),
            exit_net.as_deref(),
        )
    }
}

/// What a destination address stands for in the local block.
///
/// A pinned address is the name of a peer; the adapter address is this node;
/// anything else in the block that the answerer did not map is nothing, and
/// must never be dialled as an address.
pub(super) fn block_target(names: &LocalNames, address: IpAddr) -> Option<Option<String>> {
    block_target_in(names.block(), Some(names), address)
}

/// [block_target] for a bridge whose pinned names may not exist yet: before
/// they do, every address of the block stands for nothing.
pub(super) fn block_target_in(
    block: LocalBlock,
    names: Option<&LocalNames>,
    address: IpAddr,
) -> Option<Option<String>> {
    let IpAddr::V4(v4) = address else {
        return None;
    };
    if !block.contains(v4) {
        return None;
    }
    Some(names.and_then(|names| names.name_of(v4)))
}

/// The peer a destination address stands for: a pinned address through its
/// name, so the same checks as a dial by name apply, an IPv6 address through
/// the peer that owns it.
pub(super) fn peer_for(
    node: &Node,
    names: &LocalNames,
    address: IpAddr,
) -> Option<latchet_proto::identity::NodeId> {
    match address {
        IpAddr::V4(v4) => {
            let name = names.name_of(v4)?;
            node.resolve(&latchet_core::node::Target::Name(name)).ok()
        }
        IpAddr::V6(v6) => node
            .peers()
            .into_iter()
            .find(|peer| peer.ip6 == v6)
            .map(|peer| peer.key),
    }
}

/// The path to the peer a destination address stands for, for traceroute.
pub(super) fn peer_route_for(
    node: &Node,
    names: &LocalNames,
    address: IpAddr,
) -> Option<latchet_tun::PeerRoute> {
    let key = peer_for(node, names, address)?;
    let status = node.status();
    let peer = status
        .peers
        .iter()
        .find(|candidate| candidate.online && candidate.peer.key == key)?;
    let path = peer.path.as_ref()?;
    let relay = match &path.kind {
        latchet_proto::netmap::PathKind::Direct => None,
        latchet_proto::netmap::PathKind::Relay(id)
        | latchet_proto::netmap::PathKind::RelayTcp(id)
        | latchet_proto::netmap::PathKind::PeerRelay(id)
        | latchet_proto::netmap::PathKind::PeerRelayChained(id) => Some(id.clone()),
    };
    Some(latchet_tun::PeerRoute {
        relay,
        rtt_ms: path.rtt_ms,
    })
}

/// A session ping to the online peer a destination address stands for.
pub(super) fn ping_for(node: &Node, names: &LocalNames, address: IpAddr) -> Option<PeerFuture<()>> {
    let key = peer_for(node, names, address)?;
    let online = node
        .status()
        .peers
        .iter()
        .any(|peer| peer.online && peer.peer.key == key);
    if !online {
        return None;
    }
    let node = node.clone();
    Some(Box::pin(
        async move { node.ping(key).await.map_err(io_failure) },
    ))
}

impl RewriteHost for NodeRewriteHost {
    fn resolve(&self, address: IpAddr, port: u16, proto: Proto) -> Option<RewriteTarget> {
        // A mapped name first: the answerer handed the application an address
        // that stands for a custom name or routed host name in a specific network.
        if let Some((net_id, name)) = self.mapped_entry(address) {
            let node = self.registry.node_for_network(&net_id)?;
            // A custom name picks its target when the connection is made.
            let custom = node.netmap().is_some_and(|map| {
                map.names
                    .as_deref()
                    .is_some_and(|names| latchet_proto::names::lookup_name(names, &name).is_some())
            });
            if custom {
                return Some(RewriteTarget::Name(name));
            }
            let routes = node.routes();
            return latchet_tun::mapping::route_for_hostname(&routes, &name, proto, port).map(
                |route| RewriteTarget::Via {
                    router: route.via,
                    target: name,
                },
            );
        }
        // Inside the block only a pinned name stands for something; any other
        // address there is refused rather than dialled as it is.
        if let Some(name) = block_target(&self.names, address) {
            return name.map(RewriteTarget::Name);
        }
        Some(RewriteTarget::Address(address))
    }

    fn dial_tcp(&self, target: RewriteTarget, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        let node = match &target {
            RewriteTarget::Address(address) => self.node_for_ip(*address),
            RewriteTarget::Via { router, .. } => self.registry.node_for_router(*router),
            RewriteTarget::Name(name) => self.registry.node_for_name(name),
        };
        Box::pin(async move {
            let Some(node) = node else {
                return Err(io_failure(ErrorObject::new(
                    ErrorCode::NotFound,
                    "No joined network owns this destination.",
                )));
            };
            let stream = match target {
                RewriteTarget::Address(address) => node.dial_tcp_to_ip(address, port).await,
                RewriteTarget::Via { router, target } => {
                    node.dial_tcp_via(router, &target, port).await
                }
                RewriteTarget::Name(name) => {
                    node.dial_tcp_target(&latchet_core::node::Target::Name(name), port)
                        .await
                }
            }
            .map_err(io_failure)?;
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp(&self, target: RewriteTarget, port: u16) -> PeerFuture<UdpAssociation> {
        let node = match &target {
            RewriteTarget::Address(address) => self.node_for_ip(*address),
            RewriteTarget::Via { router, .. } => self.registry.node_for_router(*router),
            RewriteTarget::Name(name) => self.registry.node_for_name(name),
        };
        Box::pin(async move {
            let Some(node) = node else {
                return Err(io_failure(ErrorObject::new(
                    ErrorCode::NotFound,
                    "No joined network owns this destination.",
                )));
            };
            let socket = match target {
                RewriteTarget::Address(address) => node.dial_udp_to_ip(address, port).await,
                RewriteTarget::Via { router, target } => {
                    node.dial_udp_via(router, &target, port).await
                }
                RewriteTarget::Name(name) => {
                    node.dial_udp_target(&latchet_core::node::Target::Name(name), port)
                        .await
                }
            }
            .map_err(io_failure)?;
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
            Ok(UdpAssociation {
                to_network,
                from_network,
            })
        })
    }

    fn peer_route(&self, address: IpAddr) -> Option<latchet_tun::PeerRoute> {
        let node = self.node_for_ip(address)?;
        peer_route_for(&node, &self.names, address)
    }

    fn ping(&self, address: IpAddr) -> Option<PeerFuture<()>> {
        let node = self.node_for_ip(address)?;
        ping_for(&node, &self.names, address)
    }

    fn ping_routed(
        &self,
        destination: Ipv4Addr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        let mapped = self.mapped_entry(IpAddr::V4(destination));
        let node = match &mapped {
            Some((net_id, _)) => self.registry.node_for_network(net_id)?,
            None => self.node_for_ip(IpAddr::V4(destination))?,
        };
        let mapped_name = mapped.map(|(_, name)| name);
        let (router, target_text) = pick_icmp_router(
            &node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
        )?;
        Some(Box::pin(async move {
            let outcome = node
                .icmp_echo_via(router, &target_text, id, seq, payload)
                .await
                .map_err(io_failure)?;
            Ok(outcome.payload)
        }))
    }

    fn routed_icmp_path(&self, destination: Ipv4Addr) -> Option<latchet_tun::RoutedIcmpPath> {
        let mapped = self.mapped_entry(IpAddr::V4(destination));
        let node = match &mapped {
            Some((net_id, _)) => self.registry.node_for_network(net_id)?,
            None => self.node_for_ip(IpAddr::V4(destination))?,
        };
        let mapped_name = mapped.map(|(_, name)| name);
        routed_icmp_path_for(&node, &self.names, destination, mapped_name.as_deref())
    }

    fn ping_exit(&self, destination: Ipv4Addr) -> Option<PeerFuture<()>> {
        let mapped = self.mapped_entry(IpAddr::V4(destination));
        let node = match &mapped {
            Some((net_id, _)) => self.registry.node_for_network(net_id)?,
            None => self.node_for_ip(IpAddr::V4(destination))?,
        };
        let mapped_name = mapped.map(|(_, name)| name);
        ping_exit_for(
            &node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
        )
    }

    fn probe_routed(
        &self,
        destination: Ipv4Addr,
        id: u16,
        seq: u16,
        ttl: u8,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
        let mapped = self.mapped_entry(IpAddr::V4(destination));
        let node = match &mapped {
            Some((net_id, _)) => self.registry.node_for_network(net_id)?,
            None => self.node_for_ip(IpAddr::V4(destination))?,
        };
        let mapped_name = mapped.map(|(_, name)| name);
        probe_routed_for(
            &node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
            (id, seq),
            ttl,
            payload,
        )
    }

    fn serve_udp(&self, destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let responder = lock_responder(&self.responder);
        if !is_dns_destination(responder.address(), destination) {
            return None;
        }
        responder.answer(payload, latchet_tun::now_ms())
    }
}

/// True for a datagram sent to the answerer's own address on the DNS port;
/// any other port there is not a query and gets no answer.
fn is_dns_destination(answerer: Ipv4Addr, destination: SocketAddr) -> bool {
    destination.ip() == IpAddr::V4(answerer) && destination.port() == latchet_tun::dns::PORT
}

fn route_error(action: &str, error: io::Error) -> ErrorObject {
    // Starting `ip` fails with NotFound only when the program itself is
    // missing, which is how a minimal container image looks.
    if error.kind() == io::ErrorKind::NotFound {
        return ErrorObject::new(
            ErrorCode::IoError,
            "TUN mode needs the ip command, which is not installed on this machine.",
        )
        .with_hint(
            "Install iproute2 (apt install iproute2, or apk add iproute2), then run latchet up --tun again.",
        );
    }
    ErrorObject::new(
        ErrorCode::IoError,
        format!("The TUN routing table could not be changed ({action}): {error}."),
    )
}

/// Whether an echo to `destination` may be handed to an exit route.
///
/// Inside the local block an address is either pinned to a peer, mapped to a
/// name by the answerer, or nothing. None of them may fall back to the literal
/// address: a tombstoned or never issued block address would otherwise leave
/// through an exit node as if it were a public host.
pub(super) fn routed_icmp_allowed(
    block: LocalBlock,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> bool {
    mapped_host.is_some() || !block.contains(destination)
}

/// Picks a unique router that covers `destination` (or its mapped host name)
/// with `icmp` in its route's `ports` list and is online. Returns `None` when no
/// route allows `icmp`, when the router is offline, or when multiple distinct
/// routers match ambiguously.
pub(super) fn pick_icmp_router(
    node: &Node,
    block: LocalBlock,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> Option<(latchet_proto::identity::NodeId, String)> {
    if !routed_icmp_allowed(block, destination, mapped_host) {
        return None;
    }
    let map = node.netmap()?;
    let routes = map.self_node.routes_out.as_deref()?;
    let mut routers: Vec<latchet_proto::identity::NodeId> = Vec::new();
    let target_text = if let Some(host) = mapped_host {
        // Custom names resolve to overlay peers, not routed ICMP targets.
        if map
            .names
            .as_deref()
            .is_some_and(|names| latchet_proto::names::lookup_name(names, host).is_some())
        {
            return None;
        }
        let pattern = latchet_proto::routes::HostPattern::parse(host).ok()?;
        for route in routes {
            if !routers.contains(&route.via)
                && latchet_proto::routes::check_host_icmp_dial(routes, route.via, &pattern).is_ok()
            {
                routers.push(route.via);
            }
        }
        host.to_owned()
    } else {
        for route in routes {
            if !routers.contains(&route.via)
                && latchet_proto::routes::check_ip_icmp_dial(routes, route.via, destination).is_ok()
            {
                routers.push(route.via);
            }
        }
        destination.to_string()
    };
    if routers.len() != 1 {
        return None;
    }
    let router = routers[0];
    let online = map
        .peers
        .iter()
        .any(|peer| peer.key == router && peer.online);
    online.then_some((router, target_text))
}

/// Returns the Latchet path to the exit router serving `destination` (or its
/// mapped host name) when a unique `icmp`-enabled route covers it.
pub(super) fn routed_icmp_path_for(
    node: &Node,
    names: &LocalNames,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> Option<latchet_tun::RoutedIcmpPath> {
    let (router, _) = pick_icmp_router(node, names.block(), destination, mapped_host)?;
    let status = node.status();
    let peer = status
        .peers
        .iter()
        .find(|candidate| candidate.peer.key == router && candidate.online)?;
    let relay = peer.path.as_ref().and_then(|path| match &path.kind {
        latchet_proto::netmap::PathKind::Direct => None,
        latchet_proto::netmap::PathKind::Relay(id)
        | latchet_proto::netmap::PathKind::RelayTcp(id)
        | latchet_proto::netmap::PathKind::PeerRelay(id)
        | latchet_proto::netmap::PathKind::PeerRelayChained(id) => Some(id.clone()),
    });
    // The router answers as its pinned address, the one its name resolves to
    // on this host.
    let suffix = node
        .netmap()
        .map(|map| map.network.suffix.clone())
        .unwrap_or_default();
    let router_ip = names.address_of(&peer.peer.name.with_suffix(&suffix));
    Some(latchet_tun::RoutedIcmpPath { router_ip, relay })
}

/// Sends one session ping to the exit router serving `destination`.
pub(super) fn ping_exit_for(
    node: &Node,
    block: LocalBlock,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> Option<PeerFuture<()>> {
    let (router, _) = pick_icmp_router(node, block, destination, mapped_host)?;
    let node = node.clone();
    Some(Box::pin(async move {
        node.ping(router).await.map_err(io_failure)
    }))
}

/// Sends one TTL-limited traceroute probe through the exit router serving `destination`.
pub(super) fn probe_routed_for(
    node: &Node,
    block: LocalBlock,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
    echo_id: (u16, u16),
    ttl: u8,
    payload: Vec<u8>,
) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
    let (id, seq) = echo_id;
    let (router, target_text) = pick_icmp_router(node, block, destination, mapped_host)?;
    let node = node.clone();
    Some(Box::pin(async move {
        let outcome = node
            .icmp_probe_via(router, &target_text, id, seq, Some(ttl), payload)
            .await
            .map_err(io_failure)?;
        Ok(match outcome {
            latchet_core::sys::IcmpProbeOutcome::TimeExceeded { hop, .. } => {
                latchet_tun::RoutedProbeReply::TimeExceeded { hop }
            }
            latchet_core::sys::IcmpProbeOutcome::Reply { payload, .. } => {
                latchet_tun::RoutedProbeReply::Reached { payload }
            }
        })
    }))
}

fn io_failure(error: ErrorObject) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A container without iproute2 used to be reported as a bad path.
    #[test]
    fn a_missing_ip_command_is_named_as_such() {
        let error = route_error(
            "install the overlay route",
            io::Error::from(io::ErrorKind::NotFound),
        );
        assert_eq!(error.code, ErrorCode::IoError);
        assert!(error.message.contains("ip command"), "{}", error.message);
        assert!(error.hint.contains("iproute2"), "{}", error.hint);
        assert!(!error.message.contains("os error"), "{}", error.message);
    }

    #[test]
    fn only_port_53_of_the_answerer_is_a_dns_destination() {
        let answerer = Ipv4Addr::new(100, 127, 255, 53);
        assert!(is_dns_destination(
            answerer,
            SocketAddr::from((answerer, 53))
        ));
        assert!(!is_dns_destination(
            answerer,
            SocketAddr::from((answerer, 5353))
        ));
        assert!(!is_dns_destination(
            answerer,
            SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53))
        ));
    }

    fn test_block() -> LocalBlock {
        LocalBlock::candidates()[1]
    }

    /// The addresses a block holds that no peer owns must never leave through
    /// an exit route, whether they were never issued or were pinned once.
    #[test]
    fn echo_to_an_address_inside_the_block_is_never_routed() {
        let block = test_block();
        let network = u32::from(block.network());
        for offset in [1u32, 0x0102, 0x4000, 0x8001, 0xc001, 0xff01] {
            let inside = Ipv4Addr::from(network + offset);
            assert!(block.contains(inside));
            assert!(!routed_icmp_allowed(block, inside, None), "{inside}");
        }
    }

    #[test]
    fn echo_to_a_mapped_name_or_an_outside_address_may_be_routed() {
        let block = test_block();
        let inside = Ipv4Addr::from(u32::from(block.network()) + 0x8001);
        assert!(routed_icmp_allowed(block, inside, Some("db.corp.example")));
        assert!(routed_icmp_allowed(block, Ipv4Addr::new(8, 8, 8, 8), None));
    }

    /// Before the pinned names exist no address of the block stands for a
    /// peer, and none is dialled as written.
    #[test]
    fn an_address_of_the_block_stands_for_nothing_before_the_names_exist() {
        let block = test_block();
        let inside = IpAddr::V4(Ipv4Addr::from(u32::from(block.network()) + 0x0102));
        assert_eq!(block_target_in(block, None, inside), Some(None));
        let outside = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(block_target_in(block, None, outside), None);
    }

    #[test]
    fn other_route_failures_keep_their_cause() {
        let error = route_error("install the overlay route", io::Error::other("busy"));
        assert!(error.message.contains("busy"), "{}", error.message);
    }
}
