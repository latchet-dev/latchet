//! Wiring of the TUN conflict checks to a running node.
//!
//! `tun_check` decides; this module gathers the host facts, applies the
//! decisions at the three moments that matter (before the device exists, when
//! route targets are installed, after routes exist and whenever the network map
//! changes) and keeps the result where status and doctor can read it.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{error, warn};

use latchet_core::node::Node;
use latchet_proto::errors::ErrorObject;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::naming::DNS_OVERLAY_ADDR;
use latchet_proto::netmap::Netmap;

use crate::sys::host_net;
use crate::tun_check::{
    check_egress, check_egress_v6, check_takeover, partition_peers, partition_targets, refusal,
    Egress, EgressState, HostFacts, Takeover, TunChecks,
};

pub use crate::tun_check::SharedChecks;

/// The route targets and peer addresses last judged, and the routes allowed.
type TargetCache = (Vec<(Ipv4Addr, u8)>, Vec<Ipv4Addr>, Vec<(Ipv4Addr, u8)>);

/// What one bridge asks the guard to protect.
pub struct GuardSpec {
    /// Reserved mapping ranges the bridge routes into the device.
    pub mapping: Vec<(String, Ipv4Cidr)>,
    /// Interface name the device is created with.
    pub device: String,
    /// The resolver file the bridge manages.
    pub resolv_conf: PathBuf,
    /// Control plane host name or address.
    pub control_host: Option<String>,
    /// Whether the bridge answers DNS on the reserved overlay address.
    pub dns: bool,
}

/// The conflict guard of one TUN bridge.
pub struct TunGuard {
    spec: GuardSpec,
    checks: SharedChecks,
    device: Mutex<String>,
    facts_available: bool,
    wake: Notify,
    targets: Mutex<Option<TargetCache>>,
}

impl TunGuard {
    /// Checks the host before the device is created.
    ///
    /// Refuses when the overlay or a mapping range is occupied or a control
    /// plane, relay or resolver address would be routed into the device. A host
    /// that cannot be inspected is not refused; the report says it was not
    /// checked.
    pub async fn preflight(node: &Node, spec: GuardSpec) -> Result<Arc<Self>, ErrorObject> {
        let facts = read_facts(&spec).await;
        let device = spec.device.clone();
        let mut checks = TunChecks {
            checked: facts.is_some(),
            ipv6_disabled: host_net::ipv6_disabled(None),
            ..TunChecks::default()
        };
        if let (Some(facts), Some(map)) = (&facts, node.netmap()) {
            let takeover = takeover_for(&spec, &map);
            let (conflicts, hints) =
                check_takeover(&takeover, facts, &spec.device, own_resolver(&spec));
            if !conflicts.is_empty() {
                for conflict in &conflicts {
                    warn!(conflict = %conflict.text(), "TUN mode conflicts with the host");
                }
                return Err(refusal(&conflicts));
            }
            checks.hints = hints;
        }
        Ok(Arc::new(Self {
            spec,
            checks: Arc::new(Mutex::new(checks)),
            device: Mutex::new(device),
            facts_available: facts.is_some(),
            wake: Notify::new(),
            targets: Mutex::new(None),
        }))
    }

    /// The shared result for status and doctor.
    pub fn checks(&self) -> SharedChecks {
        Arc::clone(&self.checks)
    }

    /// Records the interface name the kernel assigned.
    pub fn set_device(&self, name: &str) {
        if let Ok(mut device) = self.device.lock() {
            *device = name.to_owned();
        }
    }

    /// The routes to install for the route targets and the peer addresses,
    /// without the ones that clash with the host; those are recorded.
    ///
    /// Each peer gets a host route (`/32`). The host is read again only when
    /// the targets or the peers changed.
    pub fn allow_routes(
        &self,
        targets: &[(Ipv4Addr, u8)],
        peers: &[Ipv4Addr],
        node: &Node,
    ) -> Vec<(Ipv4Addr, u8)> {
        let everything = || {
            let mut all = targets.to_vec();
            all.extend(peers.iter().map(|peer| (*peer, 32)));
            all
        };
        if !self.facts_available {
            return everything();
        }
        if let Ok(cache) = self.targets.lock() {
            if let Some((seen, seen_peers, allowed)) = cache.as_ref() {
                if seen == targets && seen_peers == peers {
                    return allowed.clone();
                }
            }
        }
        let Ok(facts) = host_net::gather(&self.spec.resolv_conf, self.spec.control_host.as_deref())
        else {
            return everything();
        };
        let relays = node
            .netmap()
            .map(|map| relay_addresses(&map))
            .unwrap_or_default();
        let own = self.device_name();
        let (mut allowed, mut skipped) =
            partition_targets(targets, &relays, &facts, &own, own_resolver(&self.spec));
        let (peers_allowed, peers_skipped) =
            partition_peers(peers, &relays, &facts, &own, own_resolver(&self.spec));
        allowed.extend(peers_allowed.into_iter().map(|peer| (peer, 32)));
        skipped.extend(peers_skipped);
        for conflict in &skipped {
            warn!(conflict = %conflict.text(), "a route target was skipped because it conflicts with the host");
        }
        if let Ok(mut checks) = self.checks.lock() {
            checks.skipped_routes = skipped;
        }
        if let Ok(mut cache) = self.targets.lock() {
            *cache = Some((targets.to_vec(), peers.to_vec(), allowed.clone()));
        }
        allowed
    }

    /// Schedules the egress check; the monitor runs it off the packet loop.
    pub fn recheck(&self) {
        if let Ok(mut checks) = self.checks.lock() {
            if checks.egress.state != EgressState::Error {
                checks.egress.state = EgressState::Pending;
            }
        }
        self.wake.notify_one();
    }

    /// The addresses the daemon's own transport talks to: the control plane,
    /// the relays and the public endpoints of the peers. An exit node must not
    /// carry them, or the tunnel would carry itself.
    pub fn transport_addresses(&self, map: &Netmap) -> Vec<Ipv4Addr> {
        let mut addresses = self
            .spec
            .control_host
            .as_deref()
            .map(host_net::resolve_ipv4)
            .unwrap_or_default();
        addresses.extend(relay_addresses(map));
        addresses.extend(crate::sys::tun_bridge::exit::peer_endpoints(map));
        addresses.sort();
        addresses.dedup();
        addresses
    }

    fn device_name(&self) -> String {
        self.device
            .lock()
            .map(|device| device.clone())
            .unwrap_or_default()
    }

    /// Starts the task that re-reads the host after every request.
    ///
    /// It checks the egress of the local overlay address and the peers, and
    /// whether the overlay addresses now clash with something that appeared
    /// after the start.
    pub fn spawn_monitor(self: &Arc<Self>, node: Node) -> JoinHandle<()> {
        let guard = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                guard.wake.notified().await;
                let Some(map) = node.netmap() else {
                    continue;
                };
                let device = guard.device_name();
                let spec_resolv = guard.spec.resolv_conf.clone();
                let control = guard.spec.control_host.clone();
                let own = map.self_node.ip;
                let peers: Vec<Ipv4Addr> = map.peers.iter().map(|peer| peer.ip).collect();
                let own6 = map.self_node.ip6;
                let peers6: Vec<std::net::Ipv6Addr> =
                    map.peers.iter().filter_map(|peer| peer.ip6).collect();
                let takeover = takeover_for(&guard.spec, &map);
                let resolver = own_resolver(&guard.spec);
                let probe_device = device.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let ipv6_disabled = host_net::ipv6_disabled(Some(&probe_device));
                    let mut egress = check_egress(&probe_device, own, &peers, &host_net::route_get);
                    if ipv6_disabled == Some(false) {
                        if let Some(own6) = own6 {
                            let egress6 = check_egress_v6(
                                &probe_device,
                                own6,
                                &peers6,
                                &host_net::route_get_v6,
                            );
                            if egress6.state != EgressState::NotChecked {
                                egress.checked += egress6.checked;
                                egress.total += egress6.total;
                                egress.leaks.extend(egress6.leaks);
                                if !egress.leaks.is_empty() {
                                    egress.state = EgressState::Error;
                                }
                            }
                        }
                    }
                    let conflicts = host_net::gather(&spec_resolv, control.as_deref())
                        .ok()
                        .map(|facts| check_takeover(&takeover, &facts, &probe_device, resolver).0)
                        .unwrap_or_default();
                    (egress, conflicts, ipv6_disabled)
                })
                .await;
                let Ok((egress, conflicts, ipv6_disabled)) = result else {
                    continue;
                };
                if egress.state == EgressState::Error {
                    for leak in &egress.leaks {
                        error!(
                            address = %leak.address,
                            device = %leak.device,
                            "traffic to an overlay address does not enter the TUN device and leaves in the clear through another interface"
                        );
                    }
                }
                for conflict in &conflicts {
                    warn!(conflict = %conflict.text(), "an address on this host now conflicts with TUN mode");
                }
                if let Ok(mut checks) = guard.checks.lock() {
                    checks.egress = egress;
                    checks.conflicts = conflicts;
                    checks.ipv6_disabled = ipv6_disabled;
                }
            }
        })
    }
}

async fn read_facts(spec: &GuardSpec) -> Option<HostFacts> {
    let resolv = spec.resolv_conf.clone();
    let control = spec.control_host.clone();
    tokio::task::spawn_blocking(move || host_net::gather(&resolv, control.as_deref()).ok())
        .await
        .ok()
        .flatten()
}

fn own_resolver(spec: &GuardSpec) -> Option<Ipv4Addr> {
    spec.dns.then_some(DNS_OVERLAY_ADDR)
}

fn relay_addresses(map: &Netmap) -> Vec<Ipv4Addr> {
    map.relays
        .iter()
        .flat_map(|relay| relay.udp.iter().chain(relay.tcp.iter()))
        .filter_map(|address| address.ipv4())
        .collect()
}

/// The overlay addresses of the peers, which get one host route each.
pub fn peer_addresses(map: &Netmap) -> Vec<Ipv4Addr> {
    let mut peers: Vec<Ipv4Addr> = map
        .peers
        .iter()
        .map(|peer| peer.ip)
        .filter(|ip| *ip != map.self_node.ip)
        .collect();
    peers.sort();
    peers.dedup();
    peers
}

fn takeover_for(spec: &GuardSpec, map: &Netmap) -> Takeover {
    let mut in_use = vec![map.self_node.ip];
    in_use.extend(map.peers.iter().map(|peer| peer.ip));
    Takeover {
        in_use,
        mapping: spec.mapping.clone(),
        relays: relay_addresses(map),
    }
}

/// The checks the doctor runs when TUN mode is not running: what would happen
/// if it were enabled now.
pub fn preflight_report(
    node: &Node,
    control_host: Option<&str>,
    mapping: Vec<(String, Ipv4Cidr)>,
) -> TunChecks {
    let spec = GuardSpec {
        mapping,
        device: String::from("latchet0"),
        resolv_conf: PathBuf::from("/etc/resolv.conf"),
        control_host: control_host.map(str::to_owned),
        dns: false,
    };
    let Ok(facts) = host_net::gather(&spec.resolv_conf, spec.control_host.as_deref()) else {
        return TunChecks::default();
    };
    let mut checks = TunChecks {
        checked: true,
        egress: Egress::default(),
        ipv6_disabled: host_net::ipv6_disabled(None),
        ..TunChecks::default()
    };
    let Some(map) = node.netmap() else {
        return checks;
    };
    let takeover = takeover_for(&spec, &map);
    let (conflicts, hints) = check_takeover(&takeover, &facts, &spec.device, None);
    checks.conflicts = conflicts;
    checks.hints = hints;
    let targets = map
        .self_node
        .routes_out
        .as_deref()
        .map(latchet_tun::mapping::ipv4_route_targets)
        .unwrap_or_default();
    let targets: Vec<(Ipv4Addr, u8)> = targets
        .into_iter()
        .filter(|(_, prefix)| *prefix != 0)
        .collect();
    let relays = relay_addresses(&map);
    let mut skipped = partition_targets(&targets, &relays, &facts, &spec.device, None).1;
    skipped.extend(partition_peers(&peer_addresses(&map), &relays, &facts, &spec.device, None).1);
    checks.skipped_routes = skipped;
    checks
}
