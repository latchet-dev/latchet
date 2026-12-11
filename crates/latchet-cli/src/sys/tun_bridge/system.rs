//! System-stack TUN wiring: device, routes, answerer and the rewrite engine.
//!
//! This is the Linux side of the system-stack termination mode. The device layer
//! captures local applications' IPv4 traffic; [latchet_tun::rewrite] rewrites
//! every TCP flow so the kernel's own TCP stack terminates it on a local
//! listener, and this module bridges the accepted socket to the node. UDP and
//! ICMP are handled by the engine directly.
//!
//! The device and the route table need root, exactly like the userspace TUN
//! bridge. Windows does not start this mode (see `sys::tun::SYSTEM_STACK`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use latchet_core::node::{Node, NodeEvent};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::names::network_prefix;
use latchet_proto::naming::{DNS_OVERLAY_ADDR, OVERLAY_IPV4_CIDR};
use latchet_proto::policy::Proto;
use latchet_tun::dns::{Records, Responder};
use latchet_tun::mapping::{
    ipv4_route_targets, MappingTable, DEFAULT_MAPPING_TTL_MS, FLOW_IDENTITY_CIDR,
    FLOW_IDENTITY_IPV6_NET, FLOW_IDENTITY_IPV6_PREFIX, HOST_MAPPING_CIDR, HOST_MAPPING_IPV6_NET,
    HOST_MAPPING_IPV6_PREFIX,
};
use latchet_tun::rewrite::PeerStream;
use latchet_tun::{
    PeerFuture, RewriteConfig, RewriteHost, RewriteTarget, RewriteTerminator, UdpAssociation,
};

use super::exit::ExitRules;
use crate::daemon::view::TunView;
use crate::sys::tun::{TunConfig, TunDevice};
use crate::tun::{
    self, CommandRunner, HostsBlock, Resolver, RoutePlan, SystemRunner, TunOptions, UDP_QUEUE,
};
use crate::tun_check::TunChecks;
use crate::tun_guard::{GuardSpec, SharedChecks, TunGuard};

/// How often the engine is polled while flows are alive, in milliseconds.
const POLL_TICK_MS: u64 = 5;
/// How often it is polled when it has no flows, in milliseconds.
const IDLE_TICK_MS: u64 = 250;

/// A running system-stack bridge.
pub struct SystemBridge {
    shutdown: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
    view: TunView,
    checks: SharedChecks,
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
    /// Routes that follow the network map: the peers and the route targets.
    map_routes: Vec<RoutePlan>,
    /// The exit node rules, with --exit-node.
    exit: Option<ExitRules>,
    hosts: Option<HostsBlock>,
    resolv: Option<Resolver>,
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
        for listener in &self.listeners {
            listener.abort();
        }
        if let Some(exit) = self.exit.as_mut() {
            exit.set(false, &[], self.runner.as_ref());
        }
        for plan in self.map_routes.iter().chain(&self.routes) {
            if let Err(error) = plan.remove(self.runner.as_ref()) {
                warn!(route = %plan.cidr(), %error, "a system-stack route could not be removed");
            }
        }
        if let Some(hosts) = &self.hosts {
            if let Err(error) = hosts.remove() {
                warn!(%error, "the managed hosts block could not be removed");
            }
        }
        if let Some(resolv) = &self.resolv {
            if let Err(error) = resolv.remove() {
                warn!(%error, "the managed resolver block could not be removed");
            }
        }
    }
}

/// Starts the system-stack bridge for a registered node.
///
/// With `dns` the reserved answerer answers the network suffix and allocates
/// addresses for route host names; the engine answers those datagrams in this
/// process, so this mode needs no userspace TCP stack at all.
pub async fn start_system(
    node: Node,
    address: Ipv4Addr,
    settings: super::DnsSettings,
    control_host: Option<String>,
    exit_mark: Option<u32>,
) -> Result<SystemBridge, ErrorObject> {
    let (overlay, prefix_len) = overlay_network()?;
    let mut options = TunOptions::new(address, overlay, prefix_len);
    options.dns = settings.enabled;
    options.dns_resolv_conf = settings.resolv_conf;
    let dns = settings.enabled;
    let guard = TunGuard::preflight(
        &node,
        GuardSpec {
            mapping: vec![
                (String::from("mapped host range"), HOST_MAPPING_CIDR),
                (String::from("flow identity range"), FLOW_IDENTITY_CIDR),
            ],
            device: options.device_name.clone(),
            resolv_conf: options.resolv_path.clone(),
            control_host,
            dns,
        },
    )
    .await?;
    let device = TunDevice::open(&TunConfig {
        name: options.device_name.clone(),
        address,
        mtu: options.mtu,
    })
    .map_err(|error| match error.kind() {
        io::ErrorKind::PermissionDenied => ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!("Starting TUN mode needs permission to create the TUN device: {error}."),
        )
        .with_hint(
            "Run the command as root, or start the daemon without --tun to use the library API instead.",
        ),
        _ => ErrorObject::new(
            ErrorCode::IoError,
            format!("The TUN device could not be created: {error}."),
        )
        .with_hint("Check that the system provides /dev/net/tun."),
    })?;
    let device_name = device.name().to_owned();
    guard.set_device(&device_name);
    info!(device = %device_name, "TUN device created for the system stack");

    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
    let mut routes = Vec::new();
    // The device has a host address only. Peers get one host route each as the
    // map arrives; of the shared range Latchet routes only the relay hop
    // addresses and its reserved blocks, never the rest of it.
    let hop_route = RoutePlan::relay_hops(device_name.clone())?;
    hop_route
        .add(runner.as_ref())
        .map_err(|error| route_error("install the relay hop route", error))?;
    routes.push(hop_route);
    // Both reserved ranges are routed into the device: one carries the mapped
    // route host names, the other the fake identities the kernel replies are
    // addressed to.
    for (range, prefix) in [
        (HOST_MAPPING_CIDR.network(), HOST_MAPPING_CIDR.prefix()),
        (FLOW_IDENTITY_CIDR.network(), FLOW_IDENTITY_CIDR.prefix()),
    ] {
        if let Ok(plan) = RoutePlan::new(range, prefix, device_name.clone()) {
            match plan.add(runner.as_ref()) {
                Ok(()) => routes.push(plan),
                Err(error) => {
                    warn!(route = %plan.cidr(), %error, "a reserved range route could not be added")
                }
            }
        }
    }
    let map = node.netmap();
    let mut address_v6 = None;
    let mut overlay6_cidr = None;
    if let Some(map) = &map {
        if let Some(v6) = map.self_node.ip6 {
            let prefix_bytes = network_prefix(&map.network.id);
            let net6 = tun::overlay_v6_network(prefix_bytes);
            match tun::configure_ipv6_address(runner.as_ref(), &device_name, v6, 48) {
                Ok(()) => {
                    address_v6 = Some(v6);
                    overlay6_cidr = Some(format!("{net6}/48"));
                    for (range6, prefix6) in [
                        (HOST_MAPPING_IPV6_NET, HOST_MAPPING_IPV6_PREFIX),
                        (FLOW_IDENTITY_IPV6_NET, FLOW_IDENTITY_IPV6_PREFIX),
                    ] {
                        if let Ok(plan) = RoutePlan::new_v6(range6, prefix6, device_name.clone()) {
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
    let mut hosts = None;
    let mut resolv = None;
    let mut responder = None;
    if dns {
        // The resolver connection comes first: without one the answerer is
        // not reachable from the system, so it gets no route and the hosts
        // file carries the names instead.
        let resolver = Resolver::for_options(&options, &device_name, Arc::clone(&runner));
        if resolver.is_none() {
            warn!(
                "this machine has no per-domain resolver to connect the DNS answerer to; only the hosts file names the peers (use --dns=resolv-conf to rewrite the resolver file)"
            );
        }
        if resolver.is_some() || settings.listen.is_some() || settings.local_proxy.is_some() {
            let mapping = Arc::new(MappingTable::new(
                HOST_MAPPING_CIDR,
                latchet_tun::mapping::MAX_MAPPING_CAPACITY.min(256),
                DEFAULT_MAPPING_TTL_MS,
            ));
            let mut answerer = Responder::new(DNS_OVERLAY_ADDR, mapping);
            if let Some(map) = &map {
                answerer.set_records(Records::from_netmap(map));
            }
            responder = Some(Arc::new(Mutex::new(answerer)));
        }
        if let Some(resolver) = resolver {
            if let Ok(plan) = RoutePlan::new(DNS_OVERLAY_ADDR, 32, device_name.clone()) {
                match plan.add(runner.as_ref()) {
                    Ok(()) => routes.push(plan),
                    Err(error) => {
                        warn!(route = %plan.cidr(), %error, "the answerer route could not be added")
                    }
                }
            }
            let domains = map
                .as_deref()
                .map(|map| Records::from_netmap(map).domains())
                .unwrap_or_default();
            info!(
                connection = resolver.kind(),
                "the DNS answerer is connected to the system resolver"
            );
            if let Err(error) = resolver.write(DNS_OVERLAY_ADDR, &domains) {
                resources_cleanup(&routes, runner.as_ref());
                return Err(ErrorObject::new(
                    ErrorCode::PermissionDenied,
                    format!("The system resolver could not be updated: {error}."),
                ));
            }
            resolv = Some(resolver);
        }
    }
    if resolv.is_none() {
        let block = HostsBlock::new(options.hosts_path.clone());
        let mut written = block.write(&[]).is_ok();
        if written {
            if let Some(map) = &map {
                written = block.write(&tun::hosts_entries(map)).is_ok();
            }
        }
        if written {
            hosts = Some(block);
        } else {
            warn!("the managed hosts block could not be written");
        }
    }

    // The containers of this host cannot see the resolver connection of the
    // host, so the answerer is also served on one local address for them.
    let mut listeners = Vec::new();
    for listen in [settings.listen, settings.local_proxy]
        .into_iter()
        .flatten()
    {
        let Some(responder) = responder.as_ref() else {
            continue;
        };
        match tokio::net::UdpSocket::bind(std::net::SocketAddr::V4(listen)).await {
            Ok(socket) => {
                info!(%listen, "the DNS answerer is also served on this address");
                listeners.push(tokio::spawn(serve_dns(socket, Arc::clone(responder))));
            }
            Err(error) => {
                for listener in &listeners {
                    listener.abort();
                }
                resources_cleanup(&routes, runner.as_ref());
                return Err(ErrorObject::new(
                    ErrorCode::IoError,
                    format!("The DNS answerer cannot listen on {listen}: {error}."),
                )
                .with_hint(
                    "Use an address of this host, and check that nothing else listens on the port.",
                ));
            }
        }
    }
    let mut config = RewriteConfig::new(address);
    config.mtu = options.mtu;
    config.nic_address_v6 = address_v6;
    config.listen_address_v6 = address_v6;
    let host = Arc::new(NodeRewriteHost {
        node: node.clone(),
        responder: responder.clone(),
    });
    let engine = match RewriteTerminator::new(config, host, tokio::runtime::Handle::current()) {
        Ok(engine) => engine,
        Err(error) => {
            resources_cleanup(&routes, runner.as_ref());
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("TUN mode cannot use this configuration: {error}."),
            ));
        }
    };

    let dns_connection = resolv.as_ref().map(Resolver::kind);
    let view = TunView {
        device: device_name.clone(),
        overlay: tun::overlay_range_text(node.network().map(|network| network.range), address),
        overlay6: overlay6_cidr,
        hosts_file: options.hosts_path.display().to_string(),
        mode: String::from("system-stack"),
        dns: match (dns, dns_connection) {
            (_, Some(connection)) => connection.to_owned(),
            (true, None) => String::from("hosts"),
            (false, None) => String::from("off"),
        },
        dns_listen: settings.listen.map(|listen| listen.to_string()),
        checks: TunChecks::default(),
    };
    let checks = guard.checks();
    let monitor = guard.spawn_monitor(node.clone());
    let exit = exit_mark.map(|mark| ExitRules::new(&device_name, mark, runner.as_ref()));
    let mut resources = Resources {
        routes,
        map_routes: Vec::new(),
        exit,
        hosts,
        resolv,
        runner: Arc::clone(&runner),
        device: device_name,
        guard,
        monitor,
        listeners,
    };
    // The peers are routed before the bridge counts as started.
    apply_map(&node, &responder, &mut resources);
    let (shutdown, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(run(node, device, engine, responder, resources, shutdown_rx));
    Ok(SystemBridge {
        shutdown,
        task: Mutex::new(Some(task)),
        view,
        checks,
    })
}

/// Answers the datagrams that arrive on the extra DNS address.
///
/// The input is bounded by the answerer itself: a message larger than the
/// classic DNS limit is dropped, and the answer is never larger than that limit.
async fn serve_dns(socket: tokio::net::UdpSocket, responder: Arc<Mutex<Responder>>) {
    let mut buffer = vec![0u8; latchet_tun::dns::MAX_MESSAGE + 1];
    loop {
        let Ok((length, source)) = socket.recv_from(&mut buffer).await else {
            return;
        };
        let reply = match responder.lock() {
            Ok(responder) => responder.answer(&buffer[..length], latchet_tun::now_ms()),
            Err(_) => None,
        };
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, source).await;
        }
    }
}

fn resources_cleanup(routes: &[RoutePlan], runner: &dyn CommandRunner) {
    for plan in routes {
        let _ = plan.remove(runner);
    }
}

/// The packet loop: device in, engine, device out; map updates on the side.
async fn run(
    node: Node,
    device: TunDevice,
    mut engine: RewriteTerminator,
    responder: Option<Arc<Mutex<Responder>>>,
    mut resources: Resources,
    mut shutdown: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = tokio::io::split(device);
    let mut events = node.events();
    let mut buffer = vec![0u8; engine.mtu() + 4];
    loop {
        let tick = if engine.has_pending_work() {
            POLL_TICK_MS
        } else {
            IDLE_TICK_MS
        };
        tokio::select! {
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
            event = events.recv() => match event {
                Some(NodeEvent::NetmapApplied { .. }) => {
                    apply_map(&node, &responder, &mut resources);
                    pump(&mut engine, &mut writer).await;
                }
                Some(_) => {}
                None => break,
            },
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    resources.cleanup();
}

/// Applies a network map: answerer records, resolver suffixes, hosts block,
/// the host routes of the peers, the routed target routes and the exit rules.
fn apply_map(node: &Node, responder: &Option<Arc<Mutex<Responder>>>, resources: &mut Resources) {
    let Some(map) = node.netmap() else {
        return;
    };
    if let Some(responder) = responder {
        if let Ok(mut responder) = responder.lock() {
            responder.set_records(Records::from_netmap(&map));
        }
    }
    if let Some(resolv) = &resources.resolv {
        if let Err(error) = resolv.write(DNS_OVERLAY_ADDR, &Records::from_netmap(&map).domains()) {
            warn!(%error, "the system resolver could not be updated");
        }
    }
    if let Some(hosts) = &resources.hosts {
        if let Err(error) = hosts.write(&tun::hosts_entries(&map)) {
            warn!(%error, "the managed hosts block could not be updated");
        }
    }
    let targets = map
        .self_node
        .routes_out
        .as_deref()
        .map(ipv4_route_targets)
        .unwrap_or_default();
    let targets: Vec<(Ipv4Addr, u8)> = targets
        .into_iter()
        .filter(|(_, prefix)| *prefix != 0)
        .collect();
    let allowed =
        resources
            .guard
            .allow_routes(&targets, &crate::tun_guard::peer_addresses(&map), node);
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
    if let Some(exit) = resources.exit.as_mut() {
        let transport = resources.guard.transport_addresses(&map);
        exit.set(
            super::exit::offered(&map),
            &transport,
            resources.runner.as_ref(),
        );
    }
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

/// The node side of the engine: dials overlay peers and routed targets and
/// answers the reserved DNS address from the shared responder.
struct NodeRewriteHost {
    node: Node,
    responder: Option<Arc<Mutex<Responder>>>,
}

impl RewriteHost for NodeRewriteHost {
    fn resolve(&self, address: IpAddr, port: u16, proto: Proto) -> Option<RewriteTarget> {
        // A mapped name first: the answerer handed the application an address
        // that stands for a custom name or routed host name.
        if let Some(responder) = &self.responder {
            if let Ok(responder) = responder.lock() {
                if let Some(name) = responder
                    .mapping()
                    .lookup_ip(address, latchet_tun::now_ms())
                {
                    // A custom name picks its target when the connection is made.
                    let custom = self.node.netmap().is_some_and(|map| {
                        map.names.as_deref().is_some_and(|names| {
                            latchet_proto::names::lookup_name(names, &name).is_some()
                        })
                    });
                    if custom {
                        return Some(RewriteTarget::Name(name));
                    }
                    let routes = self.node.routes();
                    if let Some(route) =
                        latchet_tun::mapping::route_for_hostname(&routes, &name, proto, port)
                    {
                        return Some(RewriteTarget::Via {
                            router: route.via,
                            target: name,
                        });
                    }
                }
            }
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
                    let peer = node.resolve(&latchet_core::node::Target::Name(name));
                    match peer {
                        Ok(peer) => node.dial_tcp(peer, port).await,
                        Err(error) => Err(error),
                    }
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
                    let peer = node.resolve(&latchet_core::node::Target::Name(name));
                    match peer {
                        Ok(peer) => node.dial_udp(peer, port).await,
                        Err(error) => Err(error),
                    }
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

    fn ping(&self, address: IpAddr) -> Option<PeerFuture<()>> {
        let status = self.node.status();
        let key = status
            .peers
            .iter()
            .find(|peer| {
                peer.online
                    && match address {
                        IpAddr::V4(v4) => peer.peer.ip == v4,
                        IpAddr::V6(v6) => peer.peer.ip6 == Some(v6),
                    }
            })
            .map(|peer| peer.peer.key)?;
        let node = self.node.clone();
        Some(Box::pin(
            async move { node.ping(key).await.map_err(io_failure) },
        ))
    }

    fn ping_routed(
        &self,
        destination: Ipv4Addr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        let mapped_name = self.responder.as_ref().and_then(|responder| {
            responder
                .lock()
                .ok()?
                .mapping()
                .lookup_ip(IpAddr::V4(destination), latchet_tun::now_ms())
        });
        let (router, target_text) =
            pick_icmp_router(&self.node, destination, mapped_name.as_deref())?;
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
        let mapped_name = self.responder.as_ref().and_then(|responder| {
            responder
                .lock()
                .ok()?
                .mapping()
                .lookup_ip(IpAddr::V4(destination), latchet_tun::now_ms())
        });
        routed_icmp_path_for(&self.node, destination, mapped_name.as_deref())
    }

    fn ping_exit(&self, destination: Ipv4Addr) -> Option<PeerFuture<()>> {
        let mapped_name = self.responder.as_ref().and_then(|responder| {
            responder
                .lock()
                .ok()?
                .mapping()
                .lookup_ip(IpAddr::V4(destination), latchet_tun::now_ms())
        });
        ping_exit_for(&self.node, destination, mapped_name.as_deref())
    }

    fn probe_routed(
        &self,
        destination: Ipv4Addr,
        id: u16,
        seq: u16,
        ttl: u8,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
        let mapped_name = self.responder.as_ref().and_then(|responder| {
            responder
                .lock()
                .ok()?
                .mapping()
                .lookup_ip(IpAddr::V4(destination), latchet_tun::now_ms())
        });
        probe_routed_for(
            &self.node,
            destination,
            mapped_name.as_deref(),
            id,
            seq,
            ttl,
            payload,
        )
    }

    fn serve_udp(&self, destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let responder = self.responder.as_ref()?;
        if destination.ip() != IpAddr::V4(responder.lock().ok()?.address()) {
            return None;
        }
        let responder = responder.lock().ok()?;
        responder.answer(payload, latchet_tun::now_ms())
    }
}

/// The overlay subnet from the product default.
fn overlay_network() -> Result<(Ipv4Addr, u8), ErrorObject> {
    let cidr = Ipv4Cidr::parse(OVERLAY_IPV4_CIDR).map_err(|error| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("Invalid overlay address range: {error}."),
        )
    })?;
    Ok((cidr.network(), cidr.prefix()))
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

/// Picks a unique router that covers `destination` (or its mapped host name)
/// with `icmp` in its route's `ports` list and is online. Returns `None` when no
/// route allows `icmp`, when the router is offline, or when multiple distinct
/// routers match ambiguously.
pub(super) fn pick_icmp_router(
    node: &Node,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> Option<(latchet_proto::identity::NodeId, String)> {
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
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> Option<latchet_tun::RoutedIcmpPath> {
    let (router, _) = pick_icmp_router(node, destination, mapped_host)?;
    let status = node.status();
    let peer = status
        .peers
        .iter()
        .find(|candidate| candidate.peer.key == router && candidate.online)?;
    let relay = peer.path.as_ref().and_then(|path| match &path.kind {
        latchet_proto::netmap::PathKind::Direct => None,
        latchet_proto::netmap::PathKind::Relay(id)
        | latchet_proto::netmap::PathKind::RelayTcp(id) => Some(id.clone()),
    });
    Some(latchet_tun::RoutedIcmpPath {
        router_ip: Some(peer.peer.ip),
        relay,
    })
}

/// Sends one session ping to the exit router serving `destination`.
pub(super) fn ping_exit_for(
    node: &Node,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
) -> Option<PeerFuture<()>> {
    let (router, _) = pick_icmp_router(node, destination, mapped_host)?;
    let node = node.clone();
    Some(Box::pin(async move {
        node.ping(router).await.map_err(io_failure)
    }))
}

/// Sends one TTL-limited traceroute probe through the exit router serving `destination`.
pub(super) fn probe_routed_for(
    node: &Node,
    destination: Ipv4Addr,
    mapped_host: Option<&str>,
    id: u16,
    seq: u16,
    ttl: u8,
    payload: Vec<u8>,
) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
    let (router, target_text) = pick_icmp_router(node, destination, mapped_host)?;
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
    fn other_route_failures_keep_their_cause() {
        let error = route_error("install the overlay route", io::Error::other("busy"));
        assert!(error.message.contains("busy"), "{}", error.message);
    }
}
