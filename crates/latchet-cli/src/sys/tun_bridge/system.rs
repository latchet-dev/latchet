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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use latchet_core::node::{EventStream, Node, NodeEvent};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::names::network_prefix;
use latchet_proto::netmap::Netmap;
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

use super::exit::{decide_outside_route, ExitClock, ExitNode, FlowKind};
use super::{Attachment, StartFailure, TunSettings};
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

/// Everything the packet loop owns outside the blocking route state.
struct Resources {
    names: Arc<LocalNames>,
    files: Arc<Mutex<NameFiles>>,
    name_sync: NameSync,
    device: String,
    guard: Arc<TunGuard>,
    monitor: JoinHandle<()>,
    /// The listeners that serve the answerer to the containers of this host and
    /// to the local proxy.
    listeners: Vec<JoinHandle<()>>,
}

impl Resources {
    fn stop_tasks(&mut self) {
        self.monitor.abort();
        self.name_sync.stop();
        for listener in &self.listeners {
            listener.abort();
        }
    }
}

/// Route and exit-node state moved into `spawn_blocking` for each pass.
struct RouteState {
    /// Routes the bridge always needs.
    routes: Vec<RoutePlan>,
    /// Routes that follow the network map: the route targets.
    map_routes: Vec<RoutePlan>,
    exit: ExitNode,
    runner: Arc<dyn CommandRunner>,
    device: String,
    guard: Arc<TunGuard>,
    names: Arc<LocalNames>,
}

impl RouteState {
    fn apply_map(&mut self, map: &Netmap) {
        let targets = crate::tun_guard::route_targets(map);
        let allowed = self.guard.allow_routes(&targets, map);
        let desired: Vec<RoutePlan> = allowed
            .into_iter()
            .filter_map(|(address, prefix)| {
                RoutePlan::new(address, prefix, self.device.clone()).ok()
            })
            .filter(|plan| !self.routes.contains(plan))
            .collect();
        tun::sync_routes(&mut self.map_routes, desired, self.runner.as_ref());
        // Now, and not only after the exit rules: those run more commands.
        latchet_core::routes::own_routes_changed();
        let guard = &self.guard;
        self.exit
            .apply(map, || guard.transport_addresses(map), self.runner.as_ref());
        latchet_core::routes::own_routes_changed();
        self.guard.set_active(self.names.active());
        self.guard.recheck();
    }

    fn check_exit(&mut self, map: &Netmap) {
        let guard = &self.guard;
        self.exit
            .check(map, || guard.transport_addresses(map), self.runner.as_ref());
        latchet_core::routes::own_routes_changed();
    }

    fn withdraw_ipv6(&mut self, address: Option<Ipv6Addr>, map: Option<&Netmap>) {
        self.routes.retain(|plan| {
            if plan.is_v6() {
                if let Err(error) = plan.remove(self.runner.as_ref()) {
                    warn!(route = %plan.cidr(), %error, "an IPv6 route could not be removed");
                }
                false
            } else {
                true
            }
        });
        if let Some(address) = address {
            tun::remove_ipv6_address(
                self.runner.as_ref(),
                &self.device,
                address,
                tun::OVERLAY_V6_PREFIX,
            );
        }
        if let Some(map) = map {
            self.apply_map(map);
        }
    }

    fn cleanup(&mut self) {
        self.exit.stop(self.runner.as_ref());
        for plan in self.map_routes.iter().chain(&self.routes) {
            if let Err(error) = plan.remove(self.runner.as_ref()) {
                warn!(route = %plan.cidr(), %error, "a system-stack route could not be removed");
            }
        }
    }
}

/// Work queued while a blocking route or exit pass is already running.
#[derive(Default)]
struct PendingWork {
    map: Option<Arc<Netmap>>,
    exit_check: bool,
    withdraw_v6: Option<Option<Ipv6Addr>>,
}

/// Route and exit-node reconciliation runs off the packet loop, one pass at a time.
enum RouteWork {
    Idle(Box<RouteState>),
    Running(JoinHandle<Box<RouteState>>),
    Failed,
}

impl RouteWork {
    fn maybe_start(
        self,
        pending: &mut PendingWork,
        current_map: impl FnOnce() -> Option<Arc<Netmap>>,
    ) -> Self {
        let Self::Idle(mut state) = self else {
            return self;
        };
        if let Some(address) = pending.withdraw_v6.take() {
            let map = pending.map.take().or_else(current_map);
            pending.exit_check = false;
            return Self::Running(tokio::task::spawn_blocking(move || {
                state.withdraw_ipv6(address, map.as_deref());
                state
            }));
        }
        if let Some(map) = pending.map.take() {
            pending.exit_check = false;
            return Self::Running(tokio::task::spawn_blocking(move || {
                state.apply_map(&map);
                state
            }));
        }
        if pending.exit_check {
            pending.exit_check = false;
            if let Some(map) = current_map() {
                return Self::Running(tokio::task::spawn_blocking(move || {
                    state.check_exit(&map);
                    state
                }));
            }
        }
        Self::Idle(state)
    }

    async fn finish(&mut self) -> Result<(), tokio::task::JoinError> {
        let result = match self {
            Self::Idle(_) | Self::Failed => return std::future::pending().await,
            Self::Running(handle) => (&mut *handle).await,
        };
        match result {
            Ok(state) => {
                *self = Self::Idle(state);
                Ok(())
            }
            Err(error) => {
                *self = Self::Failed;
                Err(error)
            }
        }
    }

    async fn into_state(self) -> Option<Box<RouteState>> {
        match self {
            Self::Idle(state) => Some(state),
            Self::Running(handle) => handle.await.ok(),
            Self::Failed => None,
        }
    }
}

/// Starts the system-stack bridge for a registered node.
///
/// The answerer answers the network suffix from the pinned table and allocates
/// addresses for custom names and route host names; the engine answers those
/// datagrams in this process, so this mode needs no userspace TCP stack at all.
pub async fn start_system(
    node: Node,
    tun_settings: TunSettings,
    given_up: &[latchet_tun::Blocked],
) -> Result<SystemBridge, StartFailure> {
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
        &node,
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
    // Subscribe before reading the first map so an update that arrives during
    // startup is queued rather than missed.
    let events = node.events();
    let map = node.netmap();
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
    let initial = match &map {
        Some(map) => {
            let (records, set) = names.apply(map);
            lock_responder(&responder).set_records(records);
            set
        }
        None => Default::default(),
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
    let pinned_watch = exit.pinned_watch();
    let host = Arc::new(NodeRewriteHost {
        node: node.clone(),
        responder: Arc::clone(&responder),
        names: Arc::clone(&names),
        pinned: pinned_watch.clone(),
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
    let monitor = guard.spawn_monitor(node.clone());
    let exit = ExitNode::new(exit, &device_name, runner.as_ref());
    let exit_clock = exit.clock();
    let name_sync = NameSync::start(Arc::clone(&files), initial);
    let attachment = Attachment::new(&guard, &names);
    let mut route_state = RouteState {
        routes,
        map_routes: Vec::new(),
        exit,
        runner: Arc::clone(&runner),
        device: device_name.clone(),
        guard: Arc::clone(&guard),
        names: Arc::clone(&names),
    };
    // The route targets are routed before the bridge counts as started.
    if let Some(map) = node.netmap() {
        apply_names(&map, &responder, &names, &name_sync);
        route_state.apply_map(&map);
    }
    guard.keep_block();
    let resources = Resources {
        names,
        files,
        name_sync,
        device: device_name,
        guard,
        monitor,
        listeners,
    };
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (ended_tx, ended) = watch::channel(false);
    let task = tokio::spawn(async move {
        run(
            node,
            events,
            device,
            engine,
            responder,
            resources,
            route_state,
            exit_clock,
            pinned_watch,
            shutdown_rx,
        )
        .await;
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
#[allow(clippy::too_many_arguments)]
async fn run(
    node: Node,
    mut events: EventStream,
    device: TunDevice,
    mut engine: RewriteTerminator,
    responder: Arc<Mutex<Responder>>,
    mut resources: Resources,
    route_state: RouteState,
    mut exit_clock: ExitClock,
    mut pinned_watch: watch::Receiver<Option<latchet_proto::identity::NodeId>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = pinned_watch.borrow_and_update();
    let (mut reader, mut writer) = tokio::io::split(device);
    let mut lost6 = resources.guard.lost6();
    let mut route_work = RouteWork::Idle(Box::new(route_state));
    let mut pending = PendingWork::default();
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
            done = route_work.finish() => match done {
                Ok(()) => {
                    route_work = route_work.maybe_start(&mut pending, || node.netmap());
                }
                Err(error) => {
                    warn!(%error, "route reconciliation task failed");
                    break;
                }
            },
            event = events.recv() => match event {
                Some(NodeEvent::NetmapApplied { .. }) => {
                    if let Some(map) = node.netmap() {
                        apply_names(&map, &responder, &resources.names, &resources.name_sync);
                        pending.map = Some(map);
                        route_work = route_work.maybe_start(&mut pending, || node.netmap());
                    }
                    pump(&mut engine, &mut writer).await;
                }
                Some(_) => {}
                None => break,
            },
            () = exit_clock.due() => {
                pending.exit_check = true;
                route_work = route_work.maybe_start(&mut pending, || node.netmap());
            }
            changed = pinned_watch.changed() => {
                if changed.is_ok() {
                    let _ = pinned_watch.borrow_and_update();
                    if engine.close_exit_flows() > 0 {
                        pump(&mut engine, &mut writer).await;
                    }
                }
            }
            changed = lost6.changed() => {
                if changed.is_ok() {
                    let reason = lost6.borrow_and_update().clone();
                    if let Some(reason) = reason {
                        withdraw_ipv6_names(&node, &responder, &resources, &reason, &mut pending);
                        route_work = route_work.maybe_start(&mut pending, || node.netmap());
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
    resources.stop_tasks();
    if let Some(mut state) = route_work.into_state().await {
        let _ = tokio::task::spawn_blocking(move || state.cleanup()).await;
    }
    let files = Arc::clone(&resources.files);
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(error) = lock_files(&files).close() {
            warn!(%error, "the managed host names or resolver configuration could not be removed");
        }
    })
    .await;
    // The answerer's sockets are closed only when the aborted tasks are gone;
    // a bridge started next on the same address would otherwise find it taken.
    for listener in std::mem::take(&mut resources.listeners) {
        let _ = listener.await;
    }
}

/// Drops IPv6 from the in-memory names and files immediately and queues the OS
/// route/address removal for the blocking pass.
fn withdraw_ipv6_names(
    node: &Node,
    responder: &Arc<Mutex<Responder>>,
    resources: &Resources,
    reason: &str,
    pending: &mut PendingWork,
) {
    resources.names.withdraw_ipv6();
    lock_files(&resources.files).withdraw_ipv6(reason);
    let map = node.netmap();
    pending.withdraw_v6 = Some(map.as_ref().map(|map| map.self_node.ip6));
    if let Some(map) = map {
        apply_names(&map, responder, &resources.names, &resources.name_sync);
        pending.map = Some(map);
    }
}

/// Updates the pinned table, DNS answerer and name files from a network map.
fn apply_names(
    map: &Netmap,
    responder: &Arc<Mutex<Responder>>,
    names: &LocalNames,
    name_sync: &NameSync,
) {
    let (records, set) = names.apply(map);
    lock_responder(responder).set_records(records);
    name_sync.update(set);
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

/// The node side of the engine: dials peers by name and routed targets and
/// answers the block's DNS address from the shared responder.
struct NodeRewriteHost {
    node: Node,
    responder: Arc<Mutex<Responder>>,
    names: Arc<LocalNames>,
    pinned: watch::Receiver<Option<latchet_proto::identity::NodeId>>,
}

impl NodeRewriteHost {
    /// The name the answerer mapped `address` to, if it did.
    fn mapped_name(&self, address: IpAddr) -> Option<String> {
        lock_responder(&self.responder)
            .mapping()
            .lookup_ip(address, latchet_tun::now_ms())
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
        // that stands for a custom name or routed host name.
        if let Some(name) = self.mapped_name(address) {
            // A custom name picks its target when the connection is made.
            let custom = self.node.netmap().is_some_and(|map| {
                map.names
                    .as_deref()
                    .is_some_and(|names| latchet_proto::names::lookup_name(names, &name).is_some())
            });
            if custom {
                return Some(RewriteTarget::Name(name));
            }
            let routes = self.node.routes();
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
        if let IpAddr::V4(v4) = address {
            let routes = self.node.routes();
            let map = self.node.netmap();
            let pinned = *self.pinned.borrow();
            let kind = match proto {
                Proto::Tcp => FlowKind::Tcp(port),
                Proto::Udp => FlowKind::Udp(port),
            };
            let outside = decide_outside_route(map.as_deref(), &routes, v4, kind, pinned)?;
            return Some(RewriteTarget::ViaRouters {
                routers: outside.routers().to_vec(),
                target: v4.to_string(),
                exit: outside.is_exit(),
            });
        }
        Some(RewriteTarget::Address(address))
    }

    fn dial_tcp(&self, target: RewriteTarget, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        let node = self.node.clone();
        Box::pin(async move {
            let stream = match target {
                RewriteTarget::Address(address) => node.dial_tcp_to_ip(address, port).await,
                RewriteTarget::Via { router, target } => {
                    node.dial_tcp_via(router, &target, port).await
                }
                RewriteTarget::ViaRouters {
                    routers, target, ..
                } => node.dial_tcp_via_routers(&routers, &target, port).await,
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
        let node = self.node.clone();
        Box::pin(async move {
            let socket = match target {
                RewriteTarget::Address(address) => node.dial_udp_to_ip(address, port).await,
                RewriteTarget::Via { router, target } => {
                    node.dial_udp_via(router, &target, port).await
                }
                RewriteTarget::ViaRouters {
                    routers, target, ..
                } => node.dial_udp_via_routers(&routers, &target, port).await,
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
        peer_route_for(&self.node, &self.names, address)
    }

    fn ping(&self, address: IpAddr) -> Option<PeerFuture<()>> {
        ping_for(&self.node, &self.names, address)
    }

    fn ping_routed(
        &self,
        destination: Ipv4Addr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        let pinned = *self.pinned.borrow();
        let (router, target_text) = pick_icmp_router(
            &self.node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
            pinned,
        )?;
        let node = self.node.clone();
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

    fn routed_icmp_path(&self, destination: Ipv4Addr) -> Option<latchet_tun::RoutedIcmpPath> {
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        let pinned = *self.pinned.borrow();
        routed_icmp_path_for(
            &self.node,
            &self.names,
            destination,
            mapped_name.as_deref(),
            pinned,
        )
    }

    fn ping_exit(&self, destination: Ipv4Addr) -> Option<PeerFuture<()>> {
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        let pinned = *self.pinned.borrow();
        ping_exit_for(
            &self.node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
            pinned,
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
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        let pinned = *self.pinned.borrow();
        probe_routed_for(
            &self.node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
            pinned,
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
    pinned: Option<latchet_proto::identity::NodeId>,
) -> Option<(latchet_proto::identity::NodeId, String)> {
    if !routed_icmp_allowed(block, destination, mapped_host) {
        return None;
    }
    let map = node.netmap()?;
    let routes = map.self_node.routes_out.as_deref()?;
    if let Some(host) = mapped_host {
        // Custom names resolve to overlay peers, not routed ICMP targets.
        if map
            .names
            .as_deref()
            .is_some_and(|names| latchet_proto::names::lookup_name(names, host).is_some())
        {
            return None;
        }
        let pattern = latchet_proto::routes::HostPattern::parse(host).ok()?;
        let mut routers: Vec<latchet_proto::identity::NodeId> = Vec::new();
        for route in routes {
            if !routers.contains(&route.via)
                && latchet_proto::routes::check_host_icmp_dial(routes, route.via, &pattern).is_ok()
            {
                routers.push(route.via);
            }
        }
        if routers.len() != 1 {
            return None;
        }
        let router = routers[0];
        let online = map
            .peers
            .iter()
            .any(|peer| peer.key == router && peer.online && !peer.paused);
        return online.then_some((router, host.to_owned()));
    }
    let outside = decide_outside_route(Some(&map), routes, destination, FlowKind::Icmp, pinned)?;
    let router = outside.routers().iter().copied().find(|candidate| {
        map.peers
            .iter()
            .any(|peer| peer.key == *candidate && peer.online && !peer.paused)
    })?;
    Some((router, destination.to_string()))
}

/// Returns the Latchet path to the exit router serving `destination` (or its
/// mapped host name) when a unique `icmp`-enabled route covers it.
pub(super) fn routed_icmp_path_for(
    node: &Node,
    names: &LocalNames,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
    pinned: Option<latchet_proto::identity::NodeId>,
) -> Option<latchet_tun::RoutedIcmpPath> {
    let (router, _) = pick_icmp_router(node, names.block(), destination, mapped_host, pinned)?;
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
    pinned: Option<latchet_proto::identity::NodeId>,
) -> Option<PeerFuture<()>> {
    let (router, _) = pick_icmp_router(node, block, destination, mapped_host, pinned)?;
    let node = node.clone();
    Some(Box::pin(async move {
        node.ping(router).await.map_err(io_failure)
    }))
}

/// Sends one TTL-limited traceroute probe through the exit router serving `destination`.
#[allow(clippy::too_many_arguments)]
pub(super) fn probe_routed_for(
    node: &Node,
    block: LocalBlock,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
    pinned: Option<latchet_proto::identity::NodeId>,
    echo_id: (u16, u16),
    ttl: u8,
    payload: Vec<u8>,
) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
    let (id, seq) = echo_id;
    let (router, target_text) = pick_icmp_router(node, block, destination, mapped_host, pinned)?;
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

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    struct BlockingRunner {
        entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        commands: std::sync::Mutex<Vec<String>>,
    }

    impl CommandRunner for BlockingRunner {
        fn run(&self, program: &str, args: &[String]) -> io::Result<crate::tun::CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            self.commands.lock().unwrap().push(line.clone());
            if line.contains("10.200.1.0/24") {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.lock().unwrap().take() {
                    rx.recv_timeout(TEST_TIMEOUT)
                        .expect("blocking pass timed out waiting for release");
                }
            }
            Ok(crate::tun::CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    struct PanickingRunner;

    impl CommandRunner for PanickingRunner {
        fn run(&self, _program: &str, args: &[String]) -> io::Result<crate::tun::CommandOutput> {
            if args.iter().any(|arg| arg.contains("10.200.1.0/24")) {
                panic!("simulated route command panic");
            }
            Ok(crate::tun::CommandOutput {
                success: true,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    fn test_record_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "latchet-system-exit-record-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn test_route_state(runner: Arc<dyn CommandRunner>, tag: &str) -> (RouteState, PathBuf) {
        let guard = TunGuard::bare_for_test();
        let names = Arc::new(LocalNames::new(
            guard.block(),
            guard.seed(),
            &latchet_core::state::StateLocation::Memory,
            false,
        ));
        let record = test_record_path(tag);
        let exit = ExitNode::with_record(
            Arc::new(super::super::exit::ExitSwitch::new(
                super::super::exit::ExitMode::Off,
            )),
            "latchet0",
            record.clone(),
            runner.as_ref(),
        );
        (
            RouteState {
                routes: Vec::new(),
                map_routes: Vec::new(),
                exit,
                runner,
                device: String::from("latchet0"),
                guard,
                names,
            },
            record,
        )
    }

    fn map_with_route(cidr: &str) -> Arc<Netmap> {
        let mut map = latchet_tun::dns::block_fixture().2;
        map.self_node.routes_out = Some(vec![latchet_proto::routes::RouteOut {
            name: String::from("corp"),
            via: map.peers[0].key,
            targets: vec![latchet_proto::routes::RouteTarget::parse(cidr).unwrap()],
            ports: latchet_proto::policy::AllowList::canonicalise(Vec::new()),
            standby: Vec::new(),
        }]);
        Arc::new(map)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn route_work_runs_off_loop_and_coalesces_pending_maps() {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let runner = Arc::new(BlockingRunner {
            entered: std::sync::Mutex::new(Some(entered_tx)),
            release: std::sync::Mutex::new(Some(release_rx)),
            commands: std::sync::Mutex::new(Vec::new()),
        });
        let (state, record) = test_route_state(runner.clone(), "coalesce");
        let mut work = RouteWork::Idle(Box::new(state));
        let mut pending = PendingWork {
            map: Some(map_with_route("10.200.1.0/24")),
            ..PendingWork::default()
        };
        work = work.maybe_start(&mut pending, || None);
        tokio::time::timeout(TEST_TIMEOUT, entered_rx)
            .await
            .expect("blocking pass did not start off the loop")
            .unwrap();

        // While the blocking pass is stalled in `ip`/`route`, the current-thread
        // async loop still polls other arms immediately.
        let other_arm_ran = tokio::select! {
            _ = work.finish() => false,
            _ = tokio::task::yield_now() => true,
        };
        assert!(other_arm_ran);

        // Two newer maps arrive while running; only the latest is kept.
        pending.map = Some(map_with_route("10.200.2.0/24"));
        pending.map = Some(map_with_route("10.200.3.0/24"));

        release_tx.send(()).unwrap();
        tokio::time::timeout(TEST_TIMEOUT, work.finish())
            .await
            .expect("blocking pass did not finish in time")
            .unwrap();
        work = work.maybe_start(&mut pending, || None);
        let mut state = tokio::time::timeout(TEST_TIMEOUT, work.into_state())
            .await
            .expect("shutdown wait did not finish in time")
            .unwrap();
        state.cleanup();
        let _ = std::fs::remove_file(&record);

        let cmds = runner.commands.lock().unwrap();
        assert!(cmds.iter().any(|c| c.contains("10.200.1.0/24")));
        assert!(!cmds.iter().any(|c| c.contains("10.200.2.0/24")));
        assert!(cmds.iter().any(|c| c.contains("10.200.3.0/24")));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn route_work_into_state_after_failed_pass_returns_none() {
        let (state, record) = test_route_state(Arc::new(PanickingRunner), "failed");
        let mut work = RouteWork::Idle(Box::new(state));
        let mut pending = PendingWork {
            map: Some(map_with_route("10.200.1.0/24")),
            ..PendingWork::default()
        };
        work = work.maybe_start(&mut pending, || None);

        let error = tokio::time::timeout(TEST_TIMEOUT, work.finish())
            .await
            .expect("failed pass did not resolve in time")
            .expect_err("panicking pass must return JoinError");
        assert!(error.is_panic());

        // Shutdown calls into_state after breaking out of the loop; this must
        // not re-await the finished JoinHandle.
        let state = tokio::time::timeout(TEST_TIMEOUT, work.into_state())
            .await
            .expect("into_state timed out after failed pass");
        assert!(state.is_none());
        let _ = std::fs::remove_file(&record);
    }
}
