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

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

use super::exit::ExitNode;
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

/// Desired state handed from the packet loop to the background control worker.
///
/// Rapid netmap updates overwrite `map` in place so a burst collapses into the
/// latest snapshot while a blocking pass is running. `withdraw_v6` is sticky so
/// a subsequent netmap update never drops a pending IPv6 withdrawal.
#[derive(Clone, Default)]
struct ControlDesired {
    map: Option<Arc<Netmap>>,
    withdraw_v6: bool,
    v6_address: Option<Ipv6Addr>,
}

/// All OS routing and exit-node state owned exclusively by the serialized
/// control reconciler. Moving this struct into and back out of `spawn_blocking`
/// guarantees only one OS routing pass runs at a time.
struct ControlState {
    /// Routes the bridge always needs.
    routes: Vec<RoutePlan>,
    /// Routes that follow the network map: the route targets.
    map_routes: Vec<RoutePlan>,
    exit: ExitNode,
    runner: Arc<dyn CommandRunner>,
    device: String,
    guard: Arc<TunGuard>,
    names: Arc<LocalNames>,
    last_map: Option<Arc<Netmap>>,
    ipv6_withdrawn: bool,
}

impl ControlState {
    fn reconcile_desired(&mut self, desired: ControlDesired) {
        if desired.withdraw_v6 && !self.ipv6_withdrawn {
            self.withdraw_ipv6(
                desired
                    .v6_address
                    .or_else(|| desired.map.as_ref().map(|map| map.self_node.ip6))
                    .or_else(|| self.last_map.as_ref().map(|map| map.self_node.ip6)),
            );
        }
        if let Some(map) = desired.map {
            self.reconcile_map(map);
        }
    }

    fn withdraw_ipv6(&mut self, address: Option<Ipv6Addr>) {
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
        self.ipv6_withdrawn = true;
    }

    fn reconcile_map(&mut self, map: Arc<Netmap>) {
        let targets = crate::tun_guard::route_targets(&map);
        let allowed = self.guard.allow_routes_for_map(&targets, Some(&map));
        let desired: Vec<RoutePlan> = allowed
            .into_iter()
            .filter_map(|(address, prefix)| {
                RoutePlan::new(address, prefix, self.device.clone()).ok()
            })
            .filter(|plan| !self.routes.contains(plan))
            .collect();
        tun::sync_routes(&mut self.map_routes, desired, self.runner.as_ref());
        let guard = &self.guard;
        self.exit.apply(
            &map,
            || guard.transport_addresses(&map),
            self.runner.as_ref(),
        );
        self.guard.set_active(self.names.active());
        self.guard.recheck();
        self.last_map = Some(map);
    }

    fn check_exit(&mut self, map: &Netmap) {
        let guard = &self.guard;
        self.exit
            .check(map, || guard.transport_addresses(map), self.runner.as_ref());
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

/// Runs one blocking control step, moving `state` into `spawn_blocking` and
/// returning it so no two OS routing passes can overlap.
async fn run_control_step(
    mut state: ControlState,
    step: impl FnOnce(&mut ControlState) + Send + 'static,
) -> Option<ControlState> {
    match tokio::task::spawn_blocking(move || {
        step(&mut state);
        state
    })
    .await
    {
        Ok(state) => Some(state),
        Err(error) => {
            warn!(%error, "the system-stack control reconciliation step failed");
            None
        }
    }
}

/// Serialized background reconciler for routes, IPv6 withdrawal and exit rules,
/// modeled on [`NameSync`].
struct ControlSync {
    desired: watch::Sender<ControlDesired>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ControlSync {
    /// Runs the initial map reconciliation inside `spawn_blocking` so startup
    /// readiness is preserved without blocking Tokio worker threads, then
    /// spawns the coalescing background reconciler.
    async fn start(state: ControlState, initial_map: Option<Arc<Netmap>>) -> Self {
        let state = if let Some(map) = initial_map.clone() {
            run_control_step(state, move |state| {
                state.reconcile_map(map);
            })
            .await
        } else {
            Some(state)
        };
        let (desired, mut desired_rx) = watch::channel(ControlDesired {
            map: initial_map,
            withdraw_v6: false,
            v6_address: None,
        });
        let (stop, mut stop_rx) = watch::channel(false);
        // Subscribe to ExitSwitch before returning so a toggle immediately
        // after startup cannot race ahead of the spawned reconciler task.
        let exit_clock = state.as_ref().map(|state| state.exit.clock());
        let task = tokio::spawn(async move {
            let (Some(mut state), Some(mut exit_clock)) = (state, exit_clock) else {
                return;
            };
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    changed = desired_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let next = desired_rx.borrow_and_update().clone();
                        let Some(updated) = run_control_step(state, move |state| {
                            state.reconcile_desired(next);
                        }).await else {
                            return;
                        };
                        state = updated;
                    }
                    () = exit_clock.due() => {
                        if let Some(map) = state.last_map.clone() {
                            let Some(updated) = run_control_step(state, move |state| {
                                state.check_exit(&map);
                            }).await else {
                                return;
                            };
                            state = updated;
                        }
                    }
                }
            }
            let _ = tokio::task::spawn_blocking(move || {
                state.cleanup();
            })
            .await;
        });
        Self {
            desired,
            stop,
            task,
        }
    }

    /// Queues a netmap reconciliation, coalescing with any pending snapshot.
    fn update_map(&self, map: Arc<Netmap>) {
        self.desired.send_modify(|desired| {
            desired.map = Some(map);
        });
    }

    /// Queues IPv6 route/address removal and a follow-up map reconciliation.
    fn withdraw_ipv6(&self, address: Option<Ipv6Addr>, map: Option<Arc<Netmap>>) {
        self.desired.send_modify(|desired| {
            desired.withdraw_v6 = true;
            if address.is_some() {
                desired.v6_address = address;
            }
            if let Some(map) = map {
                desired.map = Some(map);
            }
        });
    }

    /// Signals the reconciler to stop, waits for any in-flight blocking step to
    /// finish, and waits for final exit and route cleanup to complete.
    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let mut this = self;
        let _ = (&mut this.task).await;
    }
}

impl Drop for ControlSync {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// Everything the packet loop owns and must remove when it stops.
struct Resources {
    control: Option<ControlSync>,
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
    async fn cleanup(&mut self) {
        self.monitor.abort();
        self.name_sync.stop();
        for listener in &self.listeners {
            listener.abort();
        }
        if let Some(control) = self.control.take() {
            control.shutdown().await;
        }
        let files = Arc::clone(&self.files);
        let _ = tokio::task::spawn_blocking(move || {
            if let Err(error) = lock_files(&files).close() {
                warn!(%error, "the managed host names or resolver configuration could not be removed");
            }
        })
        .await;
        // The answerer's sockets are closed only when the aborted tasks are
        // gone; a bridge started next on the same address would otherwise find
        // it taken.
        for listener in std::mem::take(&mut self.listeners) {
            let _ = listener.await;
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
    let host = Arc::new(NodeRewriteHost {
        node: node.clone(),
        responder: Arc::clone(&responder),
        names: Arc::clone(&names),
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
    let exit_device = device_name.clone();
    let exit_runner = Arc::clone(&runner);
    let exit = match tokio::task::spawn_blocking(move || {
        ExitNode::new(exit, &exit_device, exit_runner.as_ref())
    })
    .await
    {
        Ok(exit) => exit,
        Err(error) => {
            monitor.abort();
            for listener in listeners {
                listener.abort();
                let _ = listener.await;
            }
            let _ = lock_files(&files).close();
            resources_cleanup(&routes, runner.as_ref());
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                format!("TUN exit routing could not be initialized: {error}."),
            )
            .into());
        }
    };
    let name_sync = NameSync::start(Arc::clone(&files), initial);
    let attachment = Attachment::new(&guard, &names);
    let initial_map = node.netmap();
    if let Some(map) = &initial_map {
        let (records, set) = names.apply(map);
        lock_responder(&responder).set_records(records);
        name_sync.update(set);
    }
    // The route targets are routed before the bridge counts as started.
    let control = ControlSync::start(
        ControlState {
            routes,
            map_routes: Vec::new(),
            exit,
            runner: Arc::clone(&runner),
            device: device_name.clone(),
            guard: Arc::clone(&guard),
            names: Arc::clone(&names),
            last_map: None,
            ipv6_withdrawn: false,
        },
        initial_map,
    )
    .await;
    let resources = Resources {
        control: Some(control),
        names,
        files,
        name_sync,
        device: device_name,
        guard,
        monitor,
        listeners,
    };
    resources.guard.keep_block();
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (ended_tx, ended) = watch::channel(false);
    let task = tokio::spawn(async move {
        run(node, device, engine, responder, resources, shutdown_rx).await;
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

/// Source of netmap events for the packet loop, abstracted so unit tests can
/// drive the real packet loop without a live control server.
trait MapEvents {
    async fn next_event(&mut self) -> Option<NodeEvent>;
    fn netmap(&self) -> Option<Arc<Netmap>>;
}

struct NodeMapEvents {
    node: Node,
    events: EventStream,
}

impl MapEvents for NodeMapEvents {
    async fn next_event(&mut self) -> Option<NodeEvent> {
        self.events.recv().await
    }

    fn netmap(&self) -> Option<Arc<Netmap>> {
        self.node.netmap()
    }
}

/// The packet loop: device in, engine, device out; map updates on the side.
async fn run(
    node: Node,
    device: TunDevice,
    engine: RewriteTerminator,
    responder: Arc<Mutex<Responder>>,
    resources: Resources,
    shutdown: watch::Receiver<bool>,
) {
    let events = node.events();
    let removed = super::device_removed(resources.device.clone());
    run_loop(
        NodeMapEvents { node, events },
        device,
        engine,
        responder,
        resources,
        removed,
        shutdown,
    )
    .await;
}

async fn run_loop<E, D, R>(
    mut events: E,
    device: D,
    mut engine: RewriteTerminator,
    responder: Arc<Mutex<Responder>>,
    mut resources: Resources,
    removed: R,
    mut shutdown: watch::Receiver<bool>,
) where
    E: MapEvents,
    D: AsyncRead + AsyncWrite + Unpin,
    R: std::future::Future<Output = ()>,
{
    let (mut reader, mut writer) = tokio::io::split(device);
    let mut lost6 = resources.guard.lost6();
    // Handle a leak detected by the guard monitor before the packet loop was
    // first polled.
    let initial_lost6 = lost6.borrow_and_update().clone();
    if let Some(reason) = initial_lost6 {
        withdraw_ipv6(events.netmap(), &responder, &resources, &reason);
        pump(&mut engine, &mut writer).await;
    }
    let mut buffer = vec![0u8; engine.mtu() + 4];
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
            event = events.next_event() => match event {
                Some(NodeEvent::NetmapApplied { .. }) => {
                    if let Some(map) = events.netmap() {
                        apply_map(&map, &responder, &resources);
                    }
                    pump(&mut engine, &mut writer).await;
                }
                Some(_) => {}
                None => break,
            },
            changed = lost6.changed() => {
                if changed.is_ok() {
                    let reason = lost6.borrow_and_update().clone();
                    if let Some(reason) = reason {
                        withdraw_ipv6(events.netmap(), &responder, &resources, &reason);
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
    resources.cleanup().await;
}

/// Takes IPv6 off the device after the guard found its overlay leaking: the
/// names drop IPv6 immediately on the packet loop and the control reconciler
/// removes the OS address and IPv6 routes off the loop.
fn withdraw_ipv6(
    map: Option<Arc<Netmap>>,
    responder: &Arc<Mutex<Responder>>,
    resources: &Resources,
    reason: &str,
) {
    let address = map.as_ref().map(|map| map.self_node.ip6);
    resources.names.withdraw_ipv6();
    lock_files(&resources.files).withdraw_ipv6(reason);
    if let Some(map) = &map {
        let (records, set) = resources.names.apply(map);
        lock_responder(responder).set_records(records);
        resources.name_sync.update(set);
    }
    if let Some(control) = &resources.control {
        control.withdraw_ipv6(address, map);
    }
}

/// Applies a network map: the pinned table and the answerer records immediately
/// here, the hosts block and resolver through the name task, and the routed
/// target routes and exit rules through the background control reconciler.
fn apply_map(map: &Arc<Netmap>, responder: &Arc<Mutex<Responder>>, resources: &Resources) {
    let (records, set) = resources.names.apply(map);
    lock_responder(responder).set_records(records);
    resources.name_sync.update(set);
    if let Some(control) = &resources.control {
        control.update_map(Arc::clone(map));
    }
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
        let (router, target_text) = pick_icmp_router(
            &self.node,
            self.names.block(),
            destination,
            mapped_name.as_deref(),
        )?;
        let node = self.node.clone();
        Some(Box::pin(async move {
            let outcome = node
                .icmp_echo_via(router, &target_text, id, seq, payload)
                .await
                .map_err(io_failure)?;
            Ok(outcome.payload)
        }))
    }

    fn routed_icmp_path(&self, destination: Ipv4Addr) -> Option<latchet_tun::RoutedIcmpPath> {
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        routed_icmp_path_for(&self.node, &self.names, destination, mapped_name.as_deref())
    }

    fn ping_exit(&self, destination: Ipv4Addr) -> Option<PeerFuture<()>> {
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        ping_exit_for(
            &self.node,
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
        let mapped_name = self.mapped_name(IpAddr::V4(destination));
        probe_routed_for(
            &self.node,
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

    mod reconciler_tests {
        use super::*;

        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Condvar;

        use latchet_core::state::StateLocation;
        use latchet_proto::ip::Ipv4Cidr;
        use latchet_proto::routes::RouteTarget;

        use crate::sys::tun_bridge::exit::ExitSwitch;
        use crate::tun::CommandOutput;
        use crate::tun_names::Lookups;

        /// A `CommandRunner` that records every command, asserts strict
        /// single-threaded serialization, and optionally blocks on a gate when
        /// a matching command runs.
        struct GateRunner {
            gate_pattern: Option<String>,
            gate_open: Mutex<bool>,
            gate_cv: Condvar,
            entered: tokio::sync::Notify,
            entered_once: AtomicBool,
            active: AtomicUsize,
            max_concurrent: AtomicUsize,
            commands: Mutex<Vec<Vec<String>>>,
        }

        impl GateRunner {
            fn recording() -> Arc<Self> {
                Arc::new(Self {
                    gate_pattern: None,
                    gate_open: Mutex::new(true),
                    gate_cv: Condvar::new(),
                    entered: tokio::sync::Notify::new(),
                    entered_once: AtomicBool::new(false),
                    active: AtomicUsize::new(0),
                    max_concurrent: AtomicUsize::new(0),
                    commands: Mutex::new(Vec::new()),
                })
            }

            fn blocking_on(pattern: impl Into<String>) -> Arc<Self> {
                Arc::new(Self {
                    gate_pattern: Some(pattern.into()),
                    gate_open: Mutex::new(false),
                    gate_cv: Condvar::new(),
                    entered: tokio::sync::Notify::new(),
                    entered_once: AtomicBool::new(false),
                    active: AtomicUsize::new(0),
                    max_concurrent: AtomicUsize::new(0),
                    commands: Mutex::new(Vec::new()),
                })
            }

            async fn wait_entered(&self) {
                if self.entered_once.load(Ordering::Acquire) {
                    return;
                }
                let notified = self.entered.notified();
                if self.entered_once.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }

            fn release(&self) {
                let mut open = self.gate_open.lock().expect("gate lock");
                *open = true;
                self.gate_cv.notify_all();
            }

            fn commands(&self) -> Vec<Vec<String>> {
                self.commands.lock().expect("commands lock").clone()
            }

            fn max_concurrent(&self) -> usize {
                self.max_concurrent.load(Ordering::Acquire)
            }
        }

        impl CommandRunner for GateRunner {
            fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
                let current = self.active.fetch_add(1, Ordering::AcqRel) + 1;
                self.max_concurrent.fetch_max(current, Ordering::AcqRel);

                let mut full = Vec::with_capacity(args.len() + 1);
                full.push(program.to_owned());
                full.extend(args.iter().cloned());
                let joined = full.join(" ");
                self.commands.lock().expect("commands lock").push(full);

                if let Some(pattern) = &self.gate_pattern {
                    if joined.contains(pattern) {
                        self.entered_once.store(true, Ordering::Release);
                        self.entered.notify_waiters();
                        let mut open = self.gate_open.lock().expect("gate lock");
                        while !*open {
                            open = self.gate_cv.wait(open).expect("gate wait");
                        }
                    }
                }

                self.active.fetch_sub(1, Ordering::AcqRel);
                Ok(CommandOutput {
                    success: true,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }

        struct TestMapEvents {
            current: Arc<Mutex<Option<Arc<Netmap>>>>,
            rx: mpsc::Receiver<NodeEvent>,
        }

        impl MapEvents for TestMapEvents {
            async fn next_event(&mut self) -> Option<NodeEvent> {
                self.rx.recv().await
            }

            fn netmap(&self) -> Option<Arc<Netmap>> {
                self.current.lock().expect("netmap lock").clone()
            }
        }

        struct DnsOnlyHost {
            responder: Arc<Mutex<Responder>>,
        }

        impl RewriteHost for DnsOnlyHost {
            fn resolve(
                &self,
                _address: IpAddr,
                _port: u16,
                _proto: Proto,
            ) -> Option<RewriteTarget> {
                None
            }

            fn dial_tcp(
                &self,
                _target: RewriteTarget,
                _port: u16,
            ) -> PeerFuture<Box<dyn PeerStream>> {
                Box::pin(async { Err(io::Error::other("unused")) })
            }

            fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
                Box::pin(async { Err(io::Error::other("unused")) })
            }

            fn serve_udp(&self, destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
                let responder = lock_responder(&self.responder);
                if !is_dns_destination(responder.address(), destination) {
                    return None;
                }
                responder.answer(payload, latchet_tun::now_ms())
            }
        }

        fn map_with_cidrs(cidrs: &[(Ipv4Addr, u8)]) -> Arc<Netmap> {
            let (_block, _pinned, mut map) = latchet_tun::dns::block_fixture();
            let targets = cidrs
                .iter()
                .map(|&(net, prefix)| RouteTarget::Cidr(Ipv4Cidr::new(net, prefix)))
                .collect();
            if let Some(routes) = map.self_node.routes_out.as_mut() {
                if let Some(route) = routes.first_mut() {
                    route.targets = targets;
                }
            }
            Arc::new(map)
        }

        fn dns_query_payload(name: &str) -> Vec<u8> {
            let mut msg = Vec::new();
            msg.extend_from_slice(&0x1234u16.to_be_bytes());
            msg.extend_from_slice(&0x0100u16.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&[0u8; 6]);
            for label in name.split('.') {
                msg.push(label.len() as u8);
                msg.extend_from_slice(label.as_bytes());
            }
            msg.push(0);
            msg.extend_from_slice(&1u16.to_be_bytes()); // A
            msg.extend_from_slice(&1u16.to_be_bytes()); // IN
            msg
        }

        fn ipv4_udp_packet(
            src: Ipv4Addr,
            dst: Ipv4Addr,
            src_port: u16,
            dst_port: u16,
            payload: &[u8],
        ) -> Vec<u8> {
            let udp_len = (8 + payload.len()) as u16;
            let total_len = 20 + udp_len;
            let mut pkt = vec![0u8; total_len as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            let mut sum = 0u32;
            for chunk in pkt[..20].chunks_exact(2) {
                sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            let checksum = !(sum as u16);
            pkt[10..12].copy_from_slice(&checksum.to_be_bytes());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            pkt
        }

        fn test_engine(block: LocalBlock, responder: Arc<Mutex<Responder>>) -> RewriteTerminator {
            let mut config = RewriteConfig::new(block.self_addr());
            config.listen_address = Ipv4Addr::LOCALHOST;
            config.flow_identity_base = block.flow_identities().network();
            config.flow_identity_prefix = block.flow_identities().prefix();
            config.relay_hop_block = Some(block);
            RewriteTerminator::new(
                config,
                Arc::new(DnsOnlyHost { responder }),
                tokio::runtime::Handle::current(),
            )
            .expect("rewrite engine")
        }

        fn test_name_sync(block: LocalBlock) -> (Arc<Mutex<NameFiles>>, NameSync) {
            let files = Arc::new(Mutex::new(NameFiles::new(None, None, block.dns())));
            let sync = NameSync::start_with(
                Arc::clone(&files),
                Default::default(),
                Arc::new(Lookups {
                    probe: Box::new(|_, _| crate::tun_names::Probe::Right),
                    proxy: Box::new(Default::default),
                }),
            );
            (files, sync)
        }

        fn spawn_test_bridge(
            guard: Arc<TunGuard>,
            names: Arc<LocalNames>,
            responder: Arc<Mutex<Responder>>,
            control: ControlSync,
            current_map: Arc<Mutex<Option<Arc<Netmap>>>>,
            event_rx: mpsc::Receiver<NodeEvent>,
        ) -> (SystemBridge, tokio::io::DuplexStream) {
            let block = guard.block();
            let (files, name_sync) = test_name_sync(block);
            let engine = test_engine(block, Arc::clone(&responder));
            let (tun_end, app_end) = tokio::io::duplex(65536);
            let attachment = Attachment::new(&guard, &names);
            let checks = guard.checks();
            let monitor = tokio::spawn(std::future::pending::<()>());
            let resources = Resources {
                control: Some(control),
                names,
                files,
                name_sync,
                device: String::from("latchet0"),
                guard,
                monitor,
                listeners: Vec::new(),
            };
            let (shutdown, shutdown_rx) = watch::channel(false);
            let (ended_tx, ended) = watch::channel(false);
            let task = tokio::spawn(async move {
                run_loop(
                    TestMapEvents {
                        current: current_map,
                        rx: event_rx,
                    },
                    tun_end,
                    engine,
                    responder,
                    resources,
                    std::future::pending::<()>(),
                    shutdown_rx,
                )
                .await;
                ended_tx.send_replace(true);
            });
            let view = TunView {
                device: String::from("latchet0"),
                local_block: block.to_string(),
                dns_address: block.dns().to_string(),
                ip6_prefix: None,
                hosts_file: String::new(),
                mode: String::from("system-stack"),
                dns: String::from("off"),
                dns_listen: None,
                checks: TunChecks::default(),
                moves: Vec::new(),
            };
            let bridge = SystemBridge {
                shutdown,
                task: Mutex::new(Some(task)),
                ended,
                view,
                checks,
                attachment,
            };
            (bridge, app_end)
        }

        /// Packet reads and writes on the TUN loop must continue uninterrupted
        /// while a slow `CommandRunner` blocks inside route and exit
        /// reconciliation. If reconciliation ran inline on the packet loop,
        /// this test would deadlock and time out.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn packet_io_continues_while_route_and_exit_reconciliation_blocks() {
            let guard = TunGuard::bare_for_test();
            let block = guard.block();
            let names = Arc::new(LocalNames::new(
                block,
                guard.seed(),
                &StateLocation::Memory,
                false,
            ));
            let responder = Arc::new(Mutex::new(Responder::for_block(
                block,
                DEFAULT_MAPPING_CAPACITY,
                DEFAULT_MAPPING_TTL_MS,
            )));
            let runner = GateRunner::blocking_on("10.42.0.0/24");
            let switch = Arc::new(ExitSwitch::new(false));
            let exit = ExitNode::new(Arc::clone(&switch), "latchet0", runner.as_ref());
            let control = ControlSync::start(
                ControlState {
                    routes: Vec::new(),
                    map_routes: Vec::new(),
                    exit,
                    runner: Arc::clone(&runner) as Arc<dyn CommandRunner>,
                    device: String::from("latchet0"),
                    guard: Arc::clone(&guard),
                    names: Arc::clone(&names),
                    last_map: None,
                    ipv6_withdrawn: false,
                },
                None,
            )
            .await;

            let current_map = Arc::new(Mutex::new(None));
            let (event_tx, event_rx) = mpsc::channel(8);
            let (bridge, mut app) = spawn_test_bridge(
                guard,
                names,
                responder,
                control,
                Arc::clone(&current_map),
                event_rx,
            );

            // Trigger a netmap update whose route add blocks inside GateRunner.
            let map = map_with_cidrs(&[(Ipv4Addr::new(10, 42, 0, 0), 24)]);
            let peer_fqdn = format!(
                "{}.{}",
                map.peers[0].name.as_str(),
                map.network.suffix.as_str()
            );
            *current_map.lock().expect("map lock") = Some(map);
            event_tx
                .send(NodeEvent::NetmapApplied { version: 1 })
                .await
                .expect("send event");

            tokio::time::timeout(Duration::from_secs(2), runner.wait_entered())
                .await
                .expect("reconciler entered slow route command");

            // While the route command is blocked, send a DNS query over the
            // TUN stream and verify the packet loop answers immediately using
            // the freshly applied in-memory LocalNames/Responder state.
            let query = ipv4_udp_packet(
                block.self_addr(),
                block.dns(),
                43210,
                latchet_tun::dns::PORT,
                &dns_query_payload(&peer_fqdn),
            );
            app.write_all(&query).await.expect("write query");
            let mut reply = vec![0u8; 1500];
            let n = tokio::time::timeout(Duration::from_secs(1), app.read(&mut reply))
                .await
                .expect("packet loop did not stall during blocking route sync")
                .expect("read reply");
            assert!(n >= 28 + 12, "expected DNS reply packet, got {n} bytes");
            assert_eq!(&reply[28..30], &0x1234u16.to_be_bytes());

            runner.release();
            bridge.shutdown().await;
            assert_eq!(runner.max_concurrent(), 1);
        }

        /// Rapid netmap bursts arriving while a slow reconciliation pass is in
        /// flight must coalesce into a single follow-up pass for the newest
        /// netmap instead of executing intermediate route updates.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn rapid_netmap_updates_coalesce_to_latest_snapshot() {
            let guard = TunGuard::bare_for_test();
            let block = guard.block();
            let names = Arc::new(LocalNames::new(
                block,
                guard.seed(),
                &StateLocation::Memory,
                false,
            ));
            let runner = GateRunner::blocking_on("10.1.0.0/24");
            let switch = Arc::new(ExitSwitch::new(false));
            let exit = ExitNode::new(switch, "latchet0", runner.as_ref());
            let control = ControlSync::start(
                ControlState {
                    routes: Vec::new(),
                    map_routes: Vec::new(),
                    exit,
                    runner: Arc::clone(&runner) as Arc<dyn CommandRunner>,
                    device: String::from("latchet0"),
                    guard,
                    names,
                    last_map: None,
                    ipv6_withdrawn: false,
                },
                None,
            )
            .await;

            control.update_map(map_with_cidrs(&[(Ipv4Addr::new(10, 1, 0, 0), 24)]));
            tokio::time::timeout(Duration::from_secs(2), runner.wait_entered())
                .await
                .expect("first pass entered");

            // Queue three newer netmaps while pass #1 is blocked.
            control.update_map(map_with_cidrs(&[(Ipv4Addr::new(10, 2, 0, 0), 24)]));
            control.update_map(map_with_cidrs(&[(Ipv4Addr::new(10, 3, 0, 0), 24)]));
            control.update_map(map_with_cidrs(&[(Ipv4Addr::new(10, 4, 0, 0), 24)]));

            runner.release();

            // Wait until the newest route appears in the recorded commands.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                let seen = runner
                    .commands()
                    .iter()
                    .any(|cmd| cmd.iter().any(|arg| arg.contains("10.4.0.0/24")));
                if seen {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for coalesced route 10.4.0.0/24"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            control.shutdown().await;

            let commands = runner.commands();
            let has_cidr = |cidr: &str| {
                commands
                    .iter()
                    .any(|cmd| cmd.iter().any(|arg| arg.contains(cidr)))
            };
            assert!(has_cidr("10.1.0.0/24"), "initial route should run");
            assert!(
                !has_cidr("10.2.0.0/24"),
                "intermediate netmap 10.2.0.0/24 should have coalesced"
            );
            assert!(
                !has_cidr("10.3.0.0/24"),
                "intermediate netmap 10.3.0.0/24 should have coalesced"
            );
            assert!(has_cidr("10.4.0.0/24"), "latest netmap should reconcile");
            assert_eq!(runner.max_concurrent(), 1);
        }

        /// Toggling `ExitSwitch::set` on a running bridge must still wake the
        /// background reconciler and report the updated `ExitOutcome`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn exit_switch_set_observes_updated_outcome() {
            let guard = TunGuard::bare_for_test();
            let block = guard.block();
            let names = Arc::new(LocalNames::new(
                block,
                guard.seed(),
                &StateLocation::Memory,
                false,
            ));
            let runner = GateRunner::recording();
            let switch = Arc::new(ExitSwitch::new(false));
            let exit = ExitNode::new(Arc::clone(&switch), "latchet0", runner.as_ref());
            let map = map_with_cidrs(&[(Ipv4Addr::UNSPECIFIED, 0)]);
            let control = ControlSync::start(
                ControlState {
                    routes: Vec::new(),
                    map_routes: Vec::new(),
                    exit,
                    runner: Arc::clone(&runner) as Arc<dyn CommandRunner>,
                    device: String::from("latchet0"),
                    guard,
                    names,
                    last_map: None,
                    ipv6_withdrawn: false,
                },
                Some(map),
            )
            .await;

            tokio::time::timeout(Duration::from_secs(2), switch.set(true, true))
                .await
                .expect("switch.set(true) should complete promptly");
            assert!(switch.outcome().wanted);

            tokio::time::timeout(Duration::from_secs(2), switch.set(false, true))
                .await
                .expect("switch.set(false) should complete promptly");
            assert!(!switch.outcome().wanted);
            assert!(!switch.outcome().installed);

            control.shutdown().await;
            assert_eq!(runner.max_concurrent(), 1);
        }

        /// `SystemBridge::shutdown` must wait for any in-flight blocking pass,
        /// remove all managed routes and exit rules sequentially, and only
        /// then signal `ended`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn shutdown_waits_for_inflight_reconciliation_and_removes_routes() {
            let guard = TunGuard::bare_for_test();
            let block = guard.block();
            let names = Arc::new(LocalNames::new(
                block,
                guard.seed(),
                &StateLocation::Memory,
                false,
            ));
            let responder = Arc::new(Mutex::new(Responder::for_block(
                block,
                DEFAULT_MAPPING_CAPACITY,
                DEFAULT_MAPPING_TTL_MS,
            )));
            let runner = GateRunner::blocking_on("10.9.0.0/24");
            let switch = Arc::new(ExitSwitch::new(false));
            let exit = ExitNode::new(switch, "latchet0", runner.as_ref());
            let base_route =
                RoutePlan::block(block, String::from("latchet0")).expect("block route");
            let base_cidr = base_route.cidr();
            let control = ControlSync::start(
                ControlState {
                    routes: vec![base_route],
                    map_routes: Vec::new(),
                    exit,
                    runner: Arc::clone(&runner) as Arc<dyn CommandRunner>,
                    device: String::from("latchet0"),
                    guard: Arc::clone(&guard),
                    names: Arc::clone(&names),
                    last_map: None,
                    ipv6_withdrawn: false,
                },
                None,
            )
            .await;

            let current_map = Arc::new(Mutex::new(None));
            let (event_tx, event_rx) = mpsc::channel(8);
            let (bridge, _app) = spawn_test_bridge(
                guard,
                names,
                responder,
                control,
                Arc::clone(&current_map),
                event_rx,
            );
            let ended = bridge.ended();

            *current_map.lock().expect("map lock") =
                Some(map_with_cidrs(&[(Ipv4Addr::new(10, 9, 0, 0), 24)]));
            event_tx
                .send(NodeEvent::NetmapApplied { version: 1 })
                .await
                .expect("send event");

            tokio::time::timeout(Duration::from_secs(2), runner.wait_entered())
                .await
                .expect("reconciler entered blocking pass");

            let shutdown_task = tokio::spawn(async move {
                bridge.shutdown().await;
            });

            // While the blocking pass is held at the gate, `ended` must stay false.
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !*ended.borrow(),
                "ended must not flip to true while blocking reconciliation is still in flight"
            );

            runner.release();
            tokio::time::timeout(Duration::from_secs(2), shutdown_task)
                .await
                .expect("shutdown completed")
                .expect("shutdown task");

            assert!(*ended.borrow(), "ended must be true after shutdown");
            assert_eq!(
                runner.max_concurrent(),
                1,
                "route/exit commands must never overlap concurrently"
            );

            let commands = runner.commands();
            assert!(
                commands
                    .iter()
                    .any(|cmd| cmd.iter().any(|arg| arg == &base_cidr)),
                "base block route must be removed on cleanup: {commands:?}"
            );
            let route_10_9_count = commands
                .iter()
                .filter(|cmd| cmd.iter().any(|arg| arg.contains("10.9.0.0/24")))
                .count();
            assert!(
                route_10_9_count >= 2,
                "in-flight route 10.9.0.0/24 must be added and then removed on cleanup: {commands:?}"
            );
        }

        /// IPv6 withdrawal must disable IPv6 in `LocalNames` immediately on the
        /// packet loop while removing IPv6 OS routes and the device address off
        /// the packet loop in `ControlSync`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn withdraw_ipv6_updates_memory_immediately_and_reconciles_off_loop() {
            let guard = TunGuard::bare_for_test();
            let block = guard.block();
            let names = Arc::new(LocalNames::new(
                block,
                guard.seed(),
                &StateLocation::Memory,
                true,
            ));
            let responder = Arc::new(Mutex::new(Responder::for_block(
                block,
                DEFAULT_MAPPING_CAPACITY,
                DEFAULT_MAPPING_TTL_MS,
            )));
            let runner = GateRunner::recording();
            let switch = Arc::new(ExitSwitch::new(false));
            let exit = ExitNode::new(switch, "latchet0", runner.as_ref());
            let v6_route = RoutePlan::new_v6(
                HOST_MAPPING_IPV6_NET,
                HOST_MAPPING_IPV6_PREFIX,
                String::from("latchet0"),
            )
            .expect("v6 route");
            let v6_cidr = v6_route.cidr();
            let map = map_with_cidrs(&[]);
            let self_ip6 = map.self_node.ip6.to_string();
            let control = ControlSync::start(
                ControlState {
                    routes: vec![v6_route],
                    map_routes: Vec::new(),
                    exit,
                    runner: Arc::clone(&runner) as Arc<dyn CommandRunner>,
                    device: String::from("latchet0"),
                    guard: Arc::clone(&guard),
                    names: Arc::clone(&names),
                    last_map: None,
                    ipv6_withdrawn: false,
                },
                Some(Arc::clone(&map)),
            )
            .await;

            let current_map = Arc::new(Mutex::new(Some(map)));
            let (_event_tx, event_rx) = mpsc::channel(8);
            let (bridge, _app) = spawn_test_bridge(
                Arc::clone(&guard),
                Arc::clone(&names),
                responder,
                control,
                current_map,
                event_rx,
            );

            assert!(names.has_ipv6());
            guard.trigger_lost6("leaking ipv6");

            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while names.has_ipv6() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "names did not drop IPv6 promptly"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            // Wait for background reconciler to remove both the v6 route and address.
            loop {
                let commands = runner.commands();
                let removed_route = commands
                    .iter()
                    .any(|cmd| cmd.iter().any(|arg| arg == &v6_cidr));
                let removed_addr = commands
                    .iter()
                    .any(|cmd| cmd.iter().any(|arg| arg.contains(&self_ip6)));
                if removed_route && removed_addr {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for background IPv6 removal: {commands:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            bridge.shutdown().await;
            assert_eq!(runner.max_concurrent(), 1);
        }
    }
}
