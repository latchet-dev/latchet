//! Wiring of the TUN conflict checks to a running node.
//!
//! `tun_check` decides; this module gathers the host facts, applies the
//! decisions at the three moments that matter (before the device exists, when
//! route targets are installed, after routes exist and whenever the network map
//! changes) and keeps the result where status and doctor can read it.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio::sync::{watch, Notify};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use latchet_core::node::Node;
use latchet_core::state::StateLocation;
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_tun::{choose, Blocked, LocalBlock};

use crate::sys::host_net;
use crate::sys::tun_bridge::StartError;
use crate::tun_check::{
    block_facts, check_egress, check_egress_v6, check_takeover, egress_probes, partition_targets,
    Conflict, Egress, EgressState, HostFacts, Takeover, TunChecks,
};
use latchet_proto::ip::Ipv4Cidr;
use latchet_tun::networks::{Networks, Target, View};
use latchet_tun::ownership::is_private;

pub use crate::tun_check::SharedChecks;

/// How often the host is read again when nothing asked for it.
///
/// A route or policy rule that steals the block can appear at any time, not
/// only when the network map changes. One round asks the kernel about a few
/// dozen addresses, so once a minute keeps the cost negligible.
const MONITOR_PERIOD: std::time::Duration = std::time::Duration::from_secs(60);

/// The route targets last judged and the routes allowed.
type TargetCache = (TargetInputs, Vec<(Ipv4Addr, u8)>);

/// What a judgement depends on besides the host: the targets, and for each
/// network that has one the relays and the control servers it must not hold.
pub(crate) type TargetInputs = (Vec<Target>, Vec<Servers>);

/// The servers the routes of one network have to do with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Servers {
    /// Its own relays and control servers. A route that holds one is skipped.
    relays: Vec<Ipv4Addr>,
    control: Vec<Ipv4Addr>,
    /// Those of other networks and where it looks for its own, which its routes
    /// leave out one by one.
    others: Vec<Ipv4Addr>,
}

/// Most relay addresses of one network that the routes of the others leave
/// out.
const MAX_RELAYS_LEFT_OUT: usize = 8;

/// Takes single addresses out of the routes that hold them, by routing what is
/// around each instead.
fn leave_out(routes: Vec<(Ipv4Addr, u8)>, addresses: &[Ipv4Addr]) -> Vec<(Ipv4Addr, u8)> {
    let mut left = Vec::with_capacity(routes.len());
    let mut open = routes;
    while let Some((network, prefix)) = open.pop() {
        let range = Ipv4Cidr::new(network, prefix);
        if !addresses.iter().any(|address| range.contains(*address)) {
            left.push((network, prefix));
        } else if prefix < 32 {
            let half = u32::from(network) | (1 << (31 - prefix));
            open.push((Ipv4Addr::from(half), prefix + 1));
            open.push((network, prefix + 1));
        }
    }
    left
}

/// What one bridge asks the guard to protect.
pub struct GuardSpec {
    /// Interface name the device is created with.
    pub device: String,
    /// The resolver file the bridge manages.
    pub resolv_conf: PathBuf,
    /// Whether the bridge connects its answerer to the system resolver.
    pub dns: bool,
    /// The state directory whose `node-config.json` keeps the chosen block and
    /// the address seed, or `None` for a node that keeps no state.
    pub state_dir: Option<PathBuf>,
}

/// The conflict guard of one TUN bridge.
pub struct TunGuard {
    spec: GuardSpec,
    checks: SharedChecks,
    device: Mutex<String>,
    facts_available: bool,
    wake: Notify,
    targets: Mutex<Option<TargetCache>>,
    block: LocalBlock,
    seed: [u8; 16],
    /// Pinned addresses in use, sampled by the egress check.
    active: Mutex<Vec<Ipv4Addr>>,
    /// The block given up for this one when this start had to move.
    moved: Option<BlockMove>,
    /// Whether the block and the seed may be written to the preferences.
    keepable: bool,
    /// Set once, with the reason, when something took the block while the
    /// bridge runs; the owner of the bridge then moves to another block.
    lost: watch::Sender<Option<String>>,
    /// Set once, with the reason, when the IPv6 overlay of the device turned
    /// out to leak; the owner of the bridge then takes IPv6 off the device.
    lost6: watch::Sender<Option<String>>,
    /// True once IPv6 was taken off: it is not checked again in this run.
    ipv6_off: std::sync::atomic::AtomicBool,
    /// True when the device carries the IPv6 overlay. A device that could not
    /// be given its IPv6 address has nothing to leak, and asking the kernel
    /// about that address would only find the host's default route.
    ipv6_on: std::sync::atomic::AtomicBool,
    /// The fake-ip probe of this run: made at the start, and again only when
    /// the name servers or the default gateways change.
    fake_ip: Arc<host_net::FakeIpProbe>,
    /// The control server's addresses from the last lookup that found any.
    /// The packet loop must never look the name up itself: with an exit node
    /// on, the answer may have to come through that very loop.
    control: Mutex<ControlAddresses>,
}

/// A block given up for another one, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMove {
    /// The block given up.
    pub from: LocalBlock,
    /// The block used now.
    pub to: LocalBlock,
    /// What took the old one, as one readable clause.
    pub reason: String,
    /// True when no block was kept from an earlier run: the preferred block
    /// was never in use, so nothing moved, a different one was picked.
    pub first_choice: bool,
}

impl BlockMove {
    /// The line status, doctor and the log show.
    pub fn text(&self) -> String {
        if self.first_choice {
            return format!("Local addresses use {} because {}.", self.to, self.reason);
        }
        format!(
            "Local addresses moved from {} to {} because {}.",
            self.from, self.to, self.reason
        )
    }
}

/// The block this start runs on, the node's address seed and the move it made.
struct Chosen {
    block: LocalBlock,
    seed: [u8; 16],
    moved: Option<BlockMove>,
    /// False when the preferences could not be read: the seed is a new one
    /// and the file is not written over.
    keepable: bool,
}

/// Chooses the block against `host` and reads the address seed from the node
/// preferences at `location`.
///
/// Nothing is written here: the block is kept only once the bridge runs on it
/// ([keep_chosen]), so a start that fails later, for lack of permission or
/// because the block's route cannot go in, leaves the preferences, `tun`
/// among them, as they were.
fn choose_block(
    location: Option<&StateLocation>,
    host: &latchet_tun::HostFacts,
    given_up: &[Blocked],
) -> Result<Chosen, StartError> {
    let saved = location.and_then(|location| {
        latchet_core::state::load_preferences(location)
            .map_err(|error| warn!(error = %error.message, "the node preferences could not be read; choosing the local address block again"))
            .ok()
    });
    let stored = saved
        .and_then(|saved| saved.local_block)
        .and_then(LocalBlock::candidate);
    let candidates = open_candidates(given_up);
    let block = match choose(&candidates, stored, host) {
        Ok(block) => block,
        Err(blocked) => {
            let blocked = all_blocked(given_up, blocked);
            for candidate in &blocked {
                warn!(block = %candidate.block, reason = %candidate.reason, "a local address block is in use on this host");
            }
            return Err(StartError::NoFreeBlock(blocked));
        }
    };
    // Only a real change is worth a line; a kept block is not news.
    let moved = block_left(stored, &LocalBlock::candidates(), block).map(|passed| {
        let reason = given_up
            .iter()
            .find(|gone| gone.block == passed)
            .map(|gone| gone.reason.clone())
            .or_else(|| latchet_tun::block::conflict(passed, host))
            .unwrap_or_else(|| String::from("this host uses it"));
        BlockMove {
            from: passed,
            to: block,
            reason,
            first_choice: stored.is_none(),
        }
    });
    if let Some(moved) = &moved {
        info!("{}", moved.text());
    }
    let read = latchet_core::state::local_addr_seed(location.unwrap_or(&StateLocation::Memory))
        .map_err(StartError::Failed)?;
    if let Some(error) = &read.not_kept {
        warn!(error = %error.message, "the chosen local address block cannot be saved; it may change after a restart");
    }
    latchet_core::routes::set_own_block(Some(block.cidr()));
    Ok(Chosen {
        block,
        seed: read.seed,
        moved,
        keepable: read.not_kept.is_none(),
    })
}

/// Keeps the chosen block and the seed in the node preferences at `location`.
fn keep_chosen(location: &StateLocation, block: LocalBlock, seed: [u8; 16]) {
    if let Some(error) = latchet_core::state::save_local_block(location, block.network(), seed) {
        warn!(error = %error.message, "the chosen local address block could not be saved; it may change after a restart");
    }
}

/// The candidates still open: every one this run did not give up.
pub fn open_candidates(given_up: &[Blocked]) -> Vec<LocalBlock> {
    LocalBlock::candidates()
        .into_iter()
        .filter(|block| given_up.iter().all(|gone| gone.block != *block))
        .collect()
}

/// Every candidate with the reason it cannot be used: the ones given up in
/// this run and the ones the host blocks now, in candidate order.
fn all_blocked(given_up: &[Blocked], blocked: Vec<Blocked>) -> Vec<Blocked> {
    LocalBlock::candidates()
        .into_iter()
        .filter_map(|block| {
            given_up
                .iter()
                .chain(&blocked)
                .find(|reason| reason.block == block)
                .cloned()
        })
        .collect()
}

impl TunGuard {
    /// Reads the host before the device is created and chooses the local
    /// address block.
    ///
    /// The block kept from an earlier run stays while it is usable; otherwise
    /// the first candidate nothing on the host uses is taken and kept. The
    /// blocks in `given_up` were taken from this daemon while it ran and are
    /// not chosen again before it restarts, so a block that comes and goes
    /// cannot make the bridge move back and forth. Only when every candidate
    /// is in use or given up does this fail, with the reason for each. A host
    /// that cannot be inspected is not refused: the first open candidate (or
    /// the kept one) is used and the report says the host was not checked.
    pub async fn preflight(
        view: &View,
        spec: GuardSpec,
        given_up: &[Blocked],
    ) -> Result<Arc<Self>, StartError> {
        let fake_ip = Arc::new(host_net::FakeIpProbe::default());
        let probe = !latchet_core::egress::several_networks() && probe_is_ours(view);
        let probe = probe.then(|| Arc::clone(&fake_ip));
        let mut facts = read_facts(&spec, hosts_to_find(view), probe).await;
        // The operator of each network says where its control server is, and
        // could so take every block from the others.
        if let Some(facts) = facts.as_mut().filter(|_| view.is_shared()) {
            facts.control.clear();
        }
        let location = spec
            .state_dir
            .as_ref()
            .map(|directory| StateLocation::directory(directory.clone()));
        let (relays, targets) = block_claims(view);
        // The device does not exist yet, so no interface on the host is ours:
        // a device of the same name belongs to another daemon on this host,
        // and its block is as taken as anyone else's.
        let host = facts
            .as_ref()
            .map(|facts| block_facts(facts, "", &relays, &targets))
            .unwrap_or_default();
        let Chosen {
            block,
            seed,
            moved,
            keepable,
        } = choose_block(location.as_ref(), &host, given_up)?;
        let facts_available = facts.is_some();
        let checks = TunChecks {
            checked: facts_available,
            ipv6_disabled: host_net::ipv6_disabled(None),
            fake_ip: facts.as_ref().is_some_and(|facts| facts.fake_ip.is_some()),
            ..TunChecks::default()
        };
        let device = spec.device.clone();
        let control = facts.map(|facts| facts.control_of).unwrap_or_default();
        let (lost, _) = watch::channel(None);
        let (lost6, _) = watch::channel(None);
        let guard = Self {
            spec,
            checks: Arc::new(Mutex::new(checks)),
            device: Mutex::new(device),
            facts_available,
            wake: Notify::new(),
            targets: Mutex::new(None),
            block,
            seed,
            active: Mutex::new(Vec::new()),
            moved,
            keepable,
            lost,
            lost6,
            ipv6_off: std::sync::atomic::AtomicBool::new(false),
            ipv6_on: std::sync::atomic::AtomicBool::new(false),
            fake_ip,
            control: Mutex::default(),
        };
        guard.learn_control(control);
        Ok(Arc::new(guard))
    }

    /// Records whether the device carries the IPv6 overlay; the leak check
    /// asks about IPv6 only when it does.
    pub fn set_ipv6(&self, on: bool) {
        self.ipv6_on.store(on, std::sync::atomic::Ordering::Release);
    }

    /// True when the leak check asks about IPv6: the device carries it and it
    /// was not taken off.
    fn checks6(&self) -> bool {
        self.ipv6_on.load(std::sync::atomic::Ordering::Acquire)
            && !self.ipv6_off.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Keeps the block and the address seed in the node preferences. Called
    /// once the bridge runs on the block, so the next start begins there.
    pub fn keep_block(&self) {
        if self.keepable {
            keep_chosen(&self.state_location(), self.block, self.seed);
        }
    }

    /// The block given up for this one when this start had to move.
    pub fn moved(&self) -> Option<&BlockMove> {
        self.moved.as_ref()
    }

    /// Becomes `Some(reason)` when something took the block while the bridge
    /// runs.
    pub fn lost(&self) -> watch::Receiver<Option<String>> {
        self.lost.subscribe()
    }

    /// Becomes `Some(reason)` when the IPv6 overlay of the device leaks and
    /// IPv6 has to come off the bridge.
    pub fn lost6(&self) -> watch::Receiver<Option<String>> {
        self.lost6.subscribe()
    }

    /// The local address block this bridge uses.
    pub fn block(&self) -> LocalBlock {
        self.block
    }

    /// The seed that spreads peer names over the pinned range.
    pub fn seed(&self) -> [u8; 16] {
        self.seed
    }

    /// Where the pinned names are kept across restarts.
    pub fn state_location(&self) -> StateLocation {
        self.spec
            .state_dir
            .clone()
            .map(StateLocation::directory)
            .unwrap_or(StateLocation::Memory)
    }

    /// Records the pinned addresses in use, for the egress check.
    pub fn set_active(&self, addresses: Vec<Ipv4Addr>) {
        if let Ok(mut active) = self.active.lock() {
            *active = addresses;
        }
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

    /// The routes to install for the route targets, without the ones that
    /// clash with the host; those are recorded.
    ///
    /// A target must not hold the control plane or a relay of its own network.
    /// Those of the other networks are left out of it one by one, or a network
    /// could keep another from ever connecting; inside a private range only
    /// those of earlier networks are.
    ///
    /// The host is read again only when one of these changed.
    pub fn allow_routes(&self, view: &View) -> Vec<(Ipv4Addr, u8)> {
        self.routes_for(view, false)
    }

    /// [allow_routes](Self::allow_routes), with the host read again when
    /// `reread` is set: it may be on another local network by now.
    fn routes_for(&self, view: &View, reread: bool) -> Vec<(Ipv4Addr, u8)> {
        let inputs = self.target_inputs(view);
        let unchecked = || {
            let networks = inputs.1.iter().enumerate();
            networks
                .flat_map(|(index, servers)| {
                    let own = inputs.0.iter().filter(|target| target.network == index);
                    leave_out(ranges(own), &servers.others)
                })
                .collect()
        };
        if !self.facts_available {
            return unchecked();
        }
        let known = match self.targets.lock() {
            Ok(cache) => cache.clone().filter(|(seen, _)| *seen == inputs),
            Err(_) => None,
        };
        let known = known.map(|(_, allowed)| allowed);
        if let Some(known) = known.as_ref().filter(|_| !reread) {
            return known.clone();
        }
        // The route targets are checked against the host's routes and
        // addresses only; the fake-ip answer plays no part, and its lookup
        // could hold this thread up to the probe's wait.
        let Ok(mut facts) = host_net::gather(
            &self.spec.resolv_conf,
            &[],
            Some(self.block.self_addr()),
            host_net::FakeIp::Skip,
        ) else {
            return known.unwrap_or_else(unchecked);
        };
        let own = self.device_name();
        let mut allowed = Vec::new();
        let mut skipped = Vec::new();
        for (index, servers) in inputs.1.iter().enumerate() {
            facts.control.clone_from(&servers.control);
            let (inside, of_network): (Vec<Target>, Vec<Target>) = inputs
                .0
                .iter()
                .filter(|target| target.network == index)
                .cloned()
                .partition(|target| {
                    // In one network the block makes way instead.
                    view.is_shared() && crate::tun_check::overlaps(target.cidr, self.block.cidr())
                });
            skipped.extend(inside.iter().map(|target| Conflict {
                range: format!("route target {}", target.cidr),
                with: format!("the local addresses of this device ({})", self.block),
            }));
            let (kept, conflicts) = partition_targets(
                &ranges(&of_network),
                &servers.relays,
                &facts,
                &own,
                own_resolver(&self.spec, self.block),
            );
            allowed.extend(leave_out(kept, &servers.others));
            skipped.extend(conflicts);
        }
        if known.as_ref() != Some(&allowed) {
            for conflict in &skipped {
                warn!(conflict = %conflict.text(), "a route target was skipped because it conflicts with the host");
            }
        }
        if let Ok(mut checks) = self.checks.lock() {
            checks.skipped_routes = skipped;
        }
        if let Ok(mut cache) = self.targets.lock() {
            *cache = Some((inputs, allowed.clone()));
        }
        allowed
    }

    pub(crate) fn target_inputs(&self, view: &View) -> TargetInputs {
        let mut targets = view.targets();
        // Until the control plane of a network that is away is found, its
        // routes could cover it, and it would never be reached.
        let hosts = view.control_servers();
        targets.retain(|target| {
            !view.is_away(target.network)
                || hosts
                    .get(target.network)
                    .is_some_and(|(host, _)| self.knows_control(host))
        });
        let last = targets.iter().map(|target| target.network).max();
        let count = last.map_or(0, |last| last + 1);
        // A route that holds the server its network is connected at is not
        // for a device on this side of it. A lost connection changes nothing
        // about that. What the node tries meanwhile is only left out.
        let own = |index: usize| {
            let Some((host, node)) = hosts.get(index) else {
                return Vec::new();
            };
            let last = node.and_then(|node| {
                let recalled = || latchet_core::egress::proven_control(node, host);
                latchet_core::egress::last_control(node).or_else(recalled)
            });
            match last {
                Some(IpAddr::V4(at)) => vec![at],
                Some(IpAddr::V6(_)) => Vec::new(),
                None => self.control_of(&[(host.clone(), None)]),
            }
        };
        let is_connected = |index: usize| {
            let node = hosts.get(index).and_then(|(_, node)| *node);
            node.and_then(latchet_core::egress::connected_control)
                .is_some()
        };
        let v4 = |address: IpAddr| match address {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        };
        let control = |index: usize| {
            let host = hosts.get(index).map(std::slice::from_ref);
            let mut control = self.control_of(host.unwrap_or_default());
            control.sort_unstable();
            control
        };
        // The user chose these, so no route covers them, whoever sent it.
        let proxies: Vec<Ipv4Addr> = latchet_core::egress::control_proxies()
            .into_iter()
            .filter_map(|address| match address {
                IpAddr::V4(address) if view.is_shared() => Some(address),
                _ => None,
            })
            .collect();
        let servers = (0..count).map(|index| Servers {
            relays: view.relays_of(index),
            control: own(index),
            others: (0..hosts.len())
                .filter(|other| *other != index)
                .flat_map(|other| {
                    if other < index {
                        let relays = view.relays_of(other).into_iter();
                        let mut servers = control(other);
                        servers.extend(relays.take(MAX_RELAYS_LEFT_OUT));
                        return servers;
                    }
                    // What goes to an address that is left out leaves in the
                    // clear, so a network joined later has to show that its
                    // server is there. Inside a private range not even then.
                    let node = hosts.get(other).and_then(|(_, node)| *node);
                    let control = node.map(latchet_core::egress::proven_controls);
                    let control = control.into_iter().flatten().filter_map(v4);
                    let mut servers: Vec<Ipv4Addr> = control.collect();
                    servers.extend(view.proven_relays_of(other));
                    servers.retain(|address| !is_private(Ipv4Cidr::new(*address, 32)));
                    servers
                })
                .filter(|address| !address.is_loopback())
                .chain(proxies.iter().copied())
                .chain(control(index).into_iter().filter(|_| !is_connected(index)))
                .collect(),
        });
        let servers = servers.collect();
        (targets, servers)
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

    /// Whether this control server can be reached while no name can be looked
    /// up: an address of it is known, or of the proxy that leads there. A proxy
    /// on this machine needs both, since the routes here carry what it sends.
    pub fn knows_control(&self, host: &str) -> bool {
        use latchet_core::egress;
        let known = egress::is_control_proven(host)
            || !self.control_of(&[(host.to_owned(), None)]).is_empty();
        if egress::is_proxied(host) {
            egress::is_proxy_known() && (known || !egress::is_proxy_local())
        } else {
            known
        }
    }

    /// Addresses the daemon's own transport talks to across all joined
    /// networks: control servers, outbound proxies, relays, and peers' public
    /// endpoints. Used on Windows where `/32` underlay host bypass routes keep
    /// transport traffic off the TUN adapter.
    pub fn transport_addresses(&self, view: &View) -> Vec<Ipv4Addr> {
        let mut addresses = self.control_of(&view.control_servers());
        for address in latchet_core::egress::control_proxies() {
            if let IpAddr::V4(v4) = address {
                if !v4.is_loopback() && !addresses.contains(&v4) {
                    addresses.push(v4);
                }
            }
        }
        addresses.extend(view.relays());
        addresses.extend(crate::sys::tun_bridge::exit::peer_endpoints(view));
        addresses
    }

    #[cfg(test)]
    pub(crate) fn bare_for_test() -> Arc<Self> {
        Arc::new(tests::bare_guard())
    }

    #[cfg(test)]
    pub(crate) fn find_control(&self, control: &[(&str, Ipv4Addr)]) {
        let found = control.iter().map(|(host, at)| ((*host).into(), vec![*at]));
        self.learn_control(found.collect());
    }

    /// The known addresses of control servers, in turn from each: where only
    /// so many can be used, no network goes without.
    ///
    /// Of a node that is connected only the address it uses counts: an exit
    /// node can have answered the lookups, and what it said stays in caches
    /// after it is switched off. Without a connection every address may be the
    /// one that leads back.
    fn control_of(&self, servers: &[(String, Option<NodeId>)]) -> Vec<Ipv4Addr> {
        let Ok(known) = self.control.lock() else {
            return Vec::new();
        };
        let v4 = |address: IpAddr| match address {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        };
        let lists: Vec<Vec<Ipv4Addr>> = servers
            .iter()
            .map(|(host, node)| {
                if let Some(at) = node.and_then(latchet_core::egress::connected_control) {
                    return v4(at).into_iter().collect();
                }
                let candidates = node.map(latchet_core::egress::control_candidates);
                let candidates = candidates.into_iter().flatten();
                let mut all: Vec<Ipv4Addr> = candidates.filter_map(v4).collect();
                for found in known.get(host).into_iter().flatten() {
                    if !all.contains(found) {
                        all.push(*found);
                    }
                }
                all
            })
            .collect();
        let most = lists.iter().map(Vec::len).max().unwrap_or(0);
        (0..most)
            .flat_map(|place| lists.iter().filter_map(move |list| list.get(place)))
            .copied()
            .collect()
    }

    /// Adds what a lookup found to what is known. A name server may hand out
    /// other addresses each time, and the open connection still uses an earlier
    /// one; a lookup that found nothing changes nothing.
    fn learn_control(&self, found: ControlAddresses) {
        let Ok(mut control) = self.control.lock() else {
            return;
        };
        for (host, found) in found {
            latchet_core::egress::remember_control(&host, &found);
            latchet_core::egress::add_control(control.entry(host).or_default(), found);
        }
    }

    fn device_name(&self) -> String {
        self.device
            .lock()
            .map(|device| device.clone())
            .unwrap_or_default()
    }

    /// Starts the task that re-reads the host after every request, and once a
    /// [MONITOR_PERIOD] without one.
    ///
    /// It checks that traffic to the block still enters the device, and
    /// whether something that appeared after the start now uses the block.
    /// When either fails, the block is given up: [lost](Self::lost) names the
    /// reason and the monitor stops, since the bridge is torn down next.
    pub fn spawn_monitor(self: &Arc<Self>, networks: Arc<Networks>) -> JoinHandle<()> {
        let guard = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = guard.wake.notified() => {}
                    // A route may cover the way back to a server that was lost.
                    _ = latchet_core::egress::control_changed() => networks.changed(),
                    _ = tokio::time::sleep(MONITOR_PERIOD) => {}
                }
                let view = networks.view();
                if !view.is_known() {
                    continue;
                }
                // What an exit node may have answered says nothing.
                let direct = !latchet_core::egress::exit_in_use();
                let inputs = guard.round_inputs(&view, direct);
                let probe = inputs.probe;
                let first = run_round(Arc::new(inputs)).await;
                let Some(round) = confirmed_round(first, CONFIRM_DELAY, || {
                    // A network can have been left meanwhile.
                    let inputs = Arc::new(guard.round_inputs(&networks.view(), direct));
                    // The confirming round asks the resolver again instead of
                    // repeating the answer that led to the finding.
                    inputs.fake_ip.forget();
                    async move { run_round(inputs).await }
                })
                .await
                else {
                    continue;
                };
                let Round {
                    egress,
                    conflicts,
                    ipv6_disabled,
                    lost,
                    leak6,
                    control,
                    fake_ip,
                } = round;
                // The networks can have changed while the round ran.
                let view = networks.view();
                let before = guard.allow_routes(&view);
                if direct && !latchet_core::egress::exit_in_use() {
                    guard.learn_control(control);
                }
                // A route that was allowed may hold a server found just now, or
                // clash with a local network the host has joined since.
                if guard.routes_for(&view, true) != before {
                    networks.changed();
                }
                if egress.state == EgressState::Error {
                    for leak in &egress.leaks {
                        error!(
                            address = %leak.address,
                            device = %leak.device,
                            "traffic to a local TUN address does not enter the TUN device and leaves in the clear through another interface"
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
                    if probe {
                        checks.fake_ip = fake_ip;
                    }
                }
                if let Some(reason) = lost {
                    warn!(block = %guard.block, %reason, "the local address block is no longer usable on this host");
                    guard.lost.send_replace(Some(reason));
                    return;
                }
                // A network that was left meanwhile leaks nothing any more.
                let leak6 = leak6.filter(|(network, _)| view.ipv6().any(|(id, ..)| id == *network));
                if let Some((network, reason)) = leak6 {
                    if view.is_shared() {
                        warn!(%network, %reason, "IPv6 traffic of a network does not enter the TUN device; IPv6 of this network is switched off for this run");
                        networks.withdraw_ipv6(network);
                        continue;
                    }
                    warn!(%reason, "IPv6 traffic of the overlay does not enter the TUN device; IPv6 is switched off for this run");
                    guard
                        .ipv6_off
                        .store(true, std::sync::atomic::Ordering::Release);
                    guard.lost6.send_replace(Some(reason));
                }
            }
        })
    }

    /// Everything one round of the monitor needs, read once so that the
    /// confirming round asks the same questions.
    fn round_inputs(&self, view: &View, direct: bool) -> RoundInputs {
        let active = self
            .active
            .lock()
            .map(|active| active.clone())
            .unwrap_or_default();
        let (relays, targets) = block_claims(view);
        RoundInputs {
            device: self.device_name(),
            resolv_conf: self.spec.resolv_conf.clone(),
            control_hosts: match direct {
                true => hosts_to_find(view),
                false => Vec::new(),
            },
            block: self.block,
            probes: egress_probes(self.block, &active),
            ipv6: view.ipv6().collect(),
            targets,
            shared: view.is_shared(),
            takeover: takeover_for(self.block, relays.clone()),
            relays,
            resolver: own_resolver(&self.spec, self.block),
            check6: self.checks6(),
            // Another network may have left an answer in a cache, and a wrong
            // one takes the addresses of all of them.
            probe: direct && !latchet_core::egress::several_networks() && probe_is_ours(view),
            fake_ip: Arc::clone(&self.fake_ip),
        }
    }
}

/// The hosts whose addresses the routes of several networks must not take: the
/// control servers and the proxies that lead to them.
fn hosts_to_find(view: &View) -> Vec<String> {
    let mut hosts = view.control_hosts();
    if view.is_shared() {
        hosts.extend(latchet_core::egress::proxy_hosts());
    }
    hosts
}

/// Whether the fake-ip probe asks the host's name server. A network that has
/// the name answers it itself, with an address of the local block.
fn probe_is_ours(view: &View) -> bool {
    let name = latchet_proto::naming::FAKE_IP_PROBE_NAME;
    view.ownership().network_of_name(name).is_none()
}

/// What the network map claims of the addresses the local block could use, and
/// so may move it: the relays and the routes. In several networks the maps
/// have no say, or one network could take the block from the others.
fn block_claims(view: &View) -> (Vec<Ipv4Addr>, Vec<(Ipv4Addr, u8)>) {
    if view.is_shared() {
        return Default::default();
    }
    (view.relays(), ranges(&view.targets()))
}

/// The addresses of each control server, by host name.
type ControlAddresses = std::collections::HashMap<String, Vec<Ipv4Addr>>;

/// How long a conflict or leak must persist before it counts: a route that is
/// being replaced or a lookup that raced with a link change shows up once and
/// is gone, and giving up the block over it would drop every connection.
const CONFIRM_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

/// What one round of the monitor asks.
struct RoundInputs {
    device: String,
    resolv_conf: PathBuf,
    control_hosts: Vec<String>,
    block: LocalBlock,
    probes: Vec<Ipv4Addr>,
    /// This device's address and its peers' in every network.
    ipv6: Vec<(NetworkId, std::net::Ipv6Addr, Vec<std::net::Ipv6Addr>)>,
    targets: Vec<(Ipv4Addr, u8)>,
    /// The device is in several networks.
    shared: bool,
    takeover: Takeover,
    relays: Vec<Ipv4Addr>,
    resolver: Option<Ipv4Addr>,
    check6: bool,
    /// Whether the fake-ip probe tells something.
    probe: bool,
    fake_ip: Arc<host_net::FakeIpProbe>,
}

/// What one round found.
#[derive(Debug, Clone)]
struct Round {
    egress: Egress,
    conflicts: Vec<Conflict>,
    ipv6_disabled: Option<bool>,
    /// Why the block cannot be used any more, when something took it.
    lost: Option<String>,
    /// The network whose IPv6 traffic does not enter the device, and why.
    leak6: Option<(NetworkId, String)>,
    /// The addresses of the control servers, empty when the lookup failed.
    control: ControlAddresses,
    /// The system resolver answers with fake-ip addresses.
    fake_ip: bool,
}

/// Whether a round asks about the IPv6 overlay. Only Linux can tell that IPv6
/// is switched off (`Some(true)`); elsewhere the answer is unknown and the
/// check runs, since the device carries IPv6 whenever `check6` is set.
fn checks_ipv6(check6: bool, ipv6_disabled: Option<bool>) -> bool {
    check6 && ipv6_disabled != Some(true)
}

/// Reads the host and asks the kernel, off the async threads.
async fn run_round(inputs: Arc<RoundInputs>) -> Option<Round> {
    tokio::task::spawn_blocking(move || round(&inputs))
        .await
        .ok()
}

fn round(inputs: &RoundInputs) -> Round {
    let own = inputs.block.self_addr();
    let ipv6_disabled = host_net::ipv6_disabled(Some(&inputs.device));
    let mut egress = check_egress(&inputs.device, own, &inputs.probes, &host_net::route_get);
    // An IPv4 leak is the block's: another block fixes it. An IPv6 leak is not,
    // so it only switches the IPv6 half off.
    let leaked = egress
        .leaks
        .first()
        .map(|leak| format!("traffic to {} leaves through {}", leak.address, leak.device));
    let mut leak6 = None;
    if checks_ipv6(inputs.check6, ipv6_disabled) {
        for (network, own6, peers6) in &inputs.ipv6 {
            let egress6 = check_egress_v6(&inputs.device, *own6, peers6, &host_net::route_get_v6);
            if egress6.state != EgressState::NotChecked {
                leak6 = leak6.or_else(|| {
                    egress6.leaks.first().map(|leak| {
                        let reason =
                            format!("traffic to {} leaves through {}", leak.address, leak.device);
                        (*network, reason)
                    })
                });
                egress.checked += egress6.checked;
                egress.total += egress6.total;
                egress.leaks.extend(egress6.leaks);
                if !egress.leaks.is_empty() {
                    egress.state = EgressState::Error;
                }
            }
        }
    }
    let mut facts = host_net::gather(
        &inputs.resolv_conf,
        &inputs.control_hosts,
        Some(own),
        if inputs.probe {
            host_net::FakeIp::Remembered(&inputs.fake_ip)
        } else {
            host_net::FakeIp::Skip
        },
    )
    .ok();
    let control = facts
        .as_mut()
        .map(|facts| std::mem::take(&mut facts.control_of))
        .unwrap_or_default();
    // The operator of each network says where its control server is.
    if let Some(facts) = facts.as_mut().filter(|_| inputs.shared) {
        facts.control.clear();
    }
    let conflicts = facts
        .as_ref()
        .map(|facts| check_takeover(&inputs.takeover, facts, &inputs.device, inputs.resolver))
        .unwrap_or_default();
    let taken = facts.as_ref().and_then(|facts| {
        let host = block_facts(facts, &inputs.device, &inputs.relays, &inputs.targets);
        latchet_tun::block::conflict(inputs.block, &host)
    });
    Round {
        egress,
        conflicts,
        ipv6_disabled,
        lost: taken.or(leaked),
        leak6,
        fake_ip: facts.as_ref().is_some_and(|facts| facts.fake_ip.is_some()),
        control,
    }
}

/// A round whose finding must hold twice before it counts.
///
/// When the first round found the block taken or the IPv6 overlay leaking,
/// `again` runs after `delay` and only what both rounds found is kept; the
/// second round's readings are the ones reported. A round that could not run
/// at all counts as nothing found, and `None` is returned when the first one
/// did not run.
async fn confirmed_round<F, Fut>(
    first: Option<Round>,
    delay: std::time::Duration,
    again: F,
) -> Option<Round>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<Round>>,
{
    let first = first?;
    if first.lost.is_none() && first.leak6.is_none() {
        return Some(first);
    }
    tokio::time::sleep(delay).await;
    let Some(mut second) = again().await else {
        return Some(Round {
            lost: None,
            leak6: None,
            ..first
        });
    };
    if first.lost.is_none() {
        second.lost = None;
    }
    let network = |round: &Round| round.leak6.as_ref().map(|(network, _)| *network);
    if network(&first) != network(&second) {
        second.leak6 = None;
    }
    Some(second)
}

async fn read_facts(
    spec: &GuardSpec,
    control_hosts: Vec<String>,
    fake_ip: Option<Arc<host_net::FakeIpProbe>>,
) -> Option<HostFacts> {
    let resolv = spec.resolv_conf.clone();
    tokio::task::spawn_blocking(move || {
        let fake_ip = match &fake_ip {
            Some(probe) => host_net::FakeIp::Remembered(probe),
            None => host_net::FakeIp::Skip,
        };
        host_net::gather(&resolv, &control_hosts, None, fake_ip).ok()
    })
    .await
    .ok()
    .flatten()
}

/// The answerer address the system resolver may name, which is ours.
fn own_resolver(spec: &GuardSpec, block: LocalBlock) -> Option<Ipv4Addr> {
    spec.dns.then_some(block.dns())
}

fn ranges<'a>(targets: impl IntoIterator<Item = &'a Target>) -> Vec<(Ipv4Addr, u8)> {
    targets
        .into_iter()
        .map(|target| (target.cidr.network(), target.cidr.prefix()))
        .collect()
}

fn takeover_for(block: LocalBlock, relays: Vec<Ipv4Addr>) -> Takeover {
    Takeover {
        mapping: vec![(String::from("local address block"), block.cidr())],
        relays,
    }
}

/// The block this run gave up: the kept one when there is one and it is not
/// the one chosen now, the first candidate when nothing was kept. `None` when
/// the choice is the kept block, which is what every ordinary restart does.
fn block_left(
    stored: Option<LocalBlock>,
    candidates: &[LocalBlock],
    chosen: LocalBlock,
) -> Option<LocalBlock> {
    let previous = match stored {
        Some(stored) => Some(stored),
        None => candidates.first().copied(),
    };
    previous.filter(|previous| *previous != chosen)
}

/// The block kept in `state_dir` by an earlier run, if it is still a candidate.
fn kept_block(state_dir: &Path) -> Option<LocalBlock> {
    let location = StateLocation::directory(state_dir.to_path_buf());
    latchet_core::state::load_preferences(&location)
        .ok()
        .and_then(|saved| saved.local_block)
        .and_then(LocalBlock::candidate)
}

/// The checks the doctor runs when TUN mode is not running: what would happen
/// if it were enabled now.
///
/// The doctor has no say over the block, so the ranges it passes are not used:
/// the block kept in `state_dir` is judged first, as the daemon does, then
/// every candidate, and the report says which one would be taken, or why none
/// could be.
pub fn preflight_report(
    node: &Node,
    control_hosts: &[String],
    state_dir: &Path,
    _mapping: Vec<(String, latchet_proto::ip::Ipv4Cidr)>,
) -> TunChecks {
    // TUN mode is not running, so no device on this host is this daemon's.
    let device = "";
    let Ok(facts) = host_net::gather(
        std::path::Path::new("/etc/resolv.conf"),
        control_hosts,
        None,
        host_net::FakeIp::Probe,
    ) else {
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
    let relays = latchet_tun::facts::relay_addresses(&map);
    let targets = latchet_tun::facts::route_targets(&map);
    let host = block_facts(&facts, device, &relays, &targets);
    let candidates = LocalBlock::candidates();
    match choose(&candidates, kept_block(state_dir), &host) {
        Ok(block) => {
            if let Some(passed) = block_left(kept_block(state_dir), &candidates, block) {
                let reason = latchet_tun::block::conflict(passed, &host).unwrap_or_default();
                checks.hints.push(format!(
                    "TUN mode would use the local addresses {block}, because {reason}."
                ));
            }
        }
        Err(blocked) => {
            checks.conflicts = blocked
                .into_iter()
                .map(|blocked| Conflict {
                    range: format!("local address block {}", blocked.block),
                    with: blocked.reason,
                })
                .collect();
        }
    }
    checks.skipped_routes = partition_targets(&targets, &relays, &facts, device, None).1;
    checks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates() -> Vec<LocalBlock> {
        LocalBlock::candidates()
    }

    pub(super) fn bare_guard() -> TunGuard {
        let (lost, _) = watch::channel(None);
        let (lost6, _) = watch::channel(None);
        TunGuard {
            spec: GuardSpec {
                device: String::from("latchet0"),
                resolv_conf: PathBuf::from("/nonexistent"),
                dns: false,
                state_dir: None,
            },
            checks: Arc::new(Mutex::new(TunChecks::default())),
            device: Mutex::new(String::from("latchet0")),
            facts_available: false,
            wake: Notify::new(),
            targets: Mutex::new(None),
            block: candidates()[0],
            seed: [0; 16],
            active: Mutex::new(Vec::new()),
            moved: None,
            keepable: false,
            lost,
            lost6,
            ipv6_off: std::sync::atomic::AtomicBool::new(false),
            ipv6_on: std::sync::atomic::AtomicBool::new(false),
            fake_ip: Default::default(),
            control: Mutex::default(),
        }
    }

    /// An earlier network could otherwise keep a later one offline with one
    /// route to its server. The later one could take the traffic of the earlier
    /// one out of the tunnel if its word were enough.
    #[test]
    fn a_route_leaves_out_the_public_servers_of_the_other_networks() {
        let guard = bare_guard();
        let mut first = latchet_tun::dns::block_fixture().2;
        first.network.id = NetworkId::from_bytes([1; 16]);
        first.relays.clear();
        let targets = ["203.0.113.0/24", "192.0.9.7/32", "10.0.0.0/8"];
        first.self_node.routes_out = Some(vec![latchet_proto::routes::RouteOut {
            name: String::from("office"),
            via: first.peers[0].key,
            targets: targets
                .iter()
                .map(|text| latchet_proto::routes::RouteTarget::parse(text).unwrap())
                .collect(),
            ports: Default::default(),
            standby: Vec::new(),
        }]);
        let mut second = first.clone();
        second.network.id = NetworkId::from_bytes([2; 16]);
        second.network.suffix = String::from("beta-owl");
        second.self_node.routes_out = None;
        second.self_node.key = NodeId::from_bytes([0x5a; 32]);
        second.relays = vec![latchet_proto::netmap::Relay {
            id: latchet_proto::netmap::RelayId::parse("r1").unwrap(),
            key: NodeId::from_bytes([0x33; 32]),
            udp: vec!["203.0.113.77:7301".parse().unwrap()],
            tcp: Vec::new(),
            region: String::from("default"),
            shared: false,
        }];
        let node = second.self_node.key;
        let view = View::of_parts(&[
            (first.network.id, "a.example", Some(&first), None),
            (second.network.id, "b.example", Some(&second), None),
        ]);
        let at = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        guard.learn_control(ControlAddresses::from([(
            String::from("b.example"),
            vec![at("203.0.113.9"), at("192.0.9.7"), at("10.5.5.5")],
        )]));
        let routed = |address: &str| {
            let routes = guard.allow_routes(&view);
            let holding = routes
                .iter()
                .filter(|(network, prefix)| Ipv4Cidr::new(*network, *prefix).contains(at(address)));
            holding.count()
        };
        // What the later network says of its servers takes nothing away.
        let servers = ["203.0.113.9", "192.0.9.7", "203.0.113.77"];
        assert_eq!(servers.map(routed), [1, 1, 1]);
        for (host, address) in [("b.example", servers[0]), ("b2.example", servers[1])] {
            latchet_core::egress::recall_control(node, host, at(address).into());
        }
        // The key can have come from a node of that network.
        assert_eq!(servers.map(routed), [1, 1, 1]);
        for relay in [servers[0], servers[1], servers[2], "203.0.113.78"] {
            latchet_core::egress::recall_server(node, at(relay).into());
        }
        assert_eq!(servers.map(routed), [0, 0, 0]);
        // It is not a relay any more.
        assert_eq!(routed("203.0.113.78"), 1);
        for address in [
            "203.0.113.0",
            "203.0.113.8",
            "203.0.113.10",
            "203.0.113.255",
        ] {
            assert_eq!(routed(address), 1, "{address}");
        }
        // Inside a private range the network joined first keeps its route.
        assert_eq!(routed("10.5.5.5"), 1);

        // A later one leaves out the server, and only that address of it.
        let swapped = View::of_parts(&[
            (second.network.id, "b.example", Some(&second), None),
            (first.network.id, "a.example", Some(&first), None),
        ]);
        let holds = |address: &str| {
            let mut routes = guard.allow_routes(&swapped).into_iter();
            routes.any(|(network, prefix)| Ipv4Cidr::new(network, prefix).contains(at(address)))
        };
        assert!(!holds("10.5.5.5") && holds("10.5.5.4") && holds("10.5.5.6"));
    }

    /// The exit node's host routes are made for the known addresses, so a
    /// failed lookup must not make the daemon forget the control server.
    #[test]
    fn a_failed_lookup_keeps_the_control_addresses() {
        let guard = bare_guard();
        let hosts = ["a.example", "b.example"].map(|host| (String::from(host), None));
        let learn = |host: &str, found: &[Ipv4Addr]| {
            guard.learn_control([(host.to_owned(), found.to_vec())].into());
        };
        let known = Ipv4Addr::new(203, 0, 113, 9);
        learn("a.example", &[known]);
        learn("a.example", &[]);
        assert_eq!(guard.control_of(&hosts), [known]);
        let other = Ipv4Addr::new(203, 0, 113, 8);
        learn("a.example", &[other, other]);
        assert_eq!(guard.control_of(&hosts), [known, other]);
        // Many addresses of one server push out none of another.
        let many: Vec<Ipv4Addr> = (0..64).map(|last| [198, 51, 100, last].into()).collect();
        learn("b.example", &many);
        assert_eq!(guard.control_of(&hosts)[..3], [known, many[0], other]);
        assert_eq!(guard.control_of(&hosts[..1]), [known, other]);
        // Where a server proved its key counts first. The server can have
        // moved, so what lookups find counts as well.
        let proven = Ipv4Addr::new(192, 0, 2, 77);
        let node = NodeId::from_bytes([77; 32]);
        latchet_core::egress::recall_control(node, "proven.example", proven.into());
        let host = [(String::from("proven.example"), Some(node))];
        assert_eq!(guard.control_of(&host), [proven]);
        learn("proven.example", &[known]);
        assert_eq!(guard.control_of(&host), [proven, known]);
        // The server of another network can name the same host.
        let theirs = Ipv4Addr::new(192, 0, 2, 78);
        let other_node = NodeId::from_bytes([78; 32]);
        latchet_core::egress::recall_control(other_node, "proven.example", theirs.into());
        assert_eq!(guard.control_of(&host), [proven, known]);
        // One without an IPv4 address is known as well.
        assert!(!guard.knows_control("proven6.example"));
        let proven = std::net::Ipv6Addr::LOCALHOST.into();
        latchet_core::egress::recall_control(
            NodeId::from_bytes([79; 32]),
            "proven6.example",
            proven,
        );
        assert!(guard.knows_control("proven6.example"));
    }

    /// The name of the fake-ip probe is answered from the local block when a
    /// network has it, which says nothing about the host's name server.
    #[test]
    fn a_network_that_has_the_name_of_the_probe_switches_it_off() {
        let mut map = latchet_tun::dns::block_fixture().2;
        let guard = bare_guard();
        let view = View::of(&map);
        if latchet_core::egress::several_networks() {
            return; // Another test of this process has several.
        }
        assert!(guard.round_inputs(&view, true).probe);
        // An exit node may answer it as well.
        assert!(!guard.round_inputs(&view, false).probe);
        map.names = Some(vec![latchet_proto::names::NameEntry {
            name: String::from(latchet_proto::naming::FAKE_IP_PROBE_NAME),
            targets: vec![latchet_proto::names::NameTarget::Node {
                key: map.peers[0].key,
            }],
        }]);
        assert!(!guard.round_inputs(&View::of(&map), true).probe);
    }

    /// A device that could not be given its IPv6 address is not checked for
    /// IPv6 leaks: the kernel would only show the host's default route for it.
    #[test]
    fn ipv6_is_checked_only_while_the_device_carries_it() {
        let guard = bare_guard();
        assert!(!guard.checks6());
        guard.set_ipv6(true);
        assert!(guard.checks6());
        guard
            .ipv6_off
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(!guard.checks6());
    }

    /// macOS cannot say whether IPv6 is switched off; the leak check must
    /// still run there, and only a host that says it is off skips it.
    #[test]
    fn the_ipv6_leak_check_runs_where_the_ipv6_switch_cannot_be_read() {
        assert!(checks_ipv6(true, None));
        assert!(checks_ipv6(true, Some(false)));
        assert!(!checks_ipv6(true, Some(true)));
        assert!(!checks_ipv6(false, None));
    }

    #[test]
    fn a_kept_block_that_is_not_the_first_candidate_is_not_news_on_restart() {
        let all = candidates();
        assert_eq!(block_left(Some(all[1]), &all, all[1]), None);
    }

    #[test]
    fn a_kept_block_that_had_to_change_names_the_kept_one() {
        let all = candidates();
        assert_eq!(block_left(Some(all[1]), &all, all[2]), Some(all[1]));
    }

    #[test]
    fn without_a_kept_block_the_first_candidate_is_the_one_passed_over() {
        let all = candidates();
        assert_eq!(block_left(None, &all, all[0]), None);
        assert_eq!(block_left(None, &all, all[1]), Some(all[0]));
    }

    fn given_up(index: usize) -> Blocked {
        Blocked {
            block: candidates()[index],
            reason: format!("reason {index}"),
        }
    }

    #[test]
    fn a_block_given_up_in_this_run_is_not_chosen_again() {
        let all = candidates();
        let gone = [given_up(0)];
        let open = open_candidates(&gone);
        assert!(!open.contains(&all[0]));
        // The block came back free, and it is the kept one: still not taken.
        let free = latchet_tun::HostFacts::default();
        assert_eq!(choose(&open, Some(all[0]), &free), Ok(all[1]));
        let gone = [given_up(0), given_up(1)];
        assert_eq!(
            choose(&open_candidates(&gone), Some(all[1]), &free),
            Ok(all[2])
        );
    }

    #[test]
    fn with_every_block_given_up_each_keeps_its_reason_in_candidate_order() {
        let all = candidates();
        let gone: Vec<Blocked> = (0..all.len()).rev().map(given_up).collect();
        let open = open_candidates(&gone);
        assert!(open.is_empty());
        let blocked =
            choose(&open, None, &latchet_tun::HostFacts::default()).expect_err("nothing is left");
        let blocked = all_blocked(&gone, blocked);
        let order: Vec<LocalBlock> = blocked.iter().map(|blocked| blocked.block).collect();
        assert_eq!(order, all);
        assert_eq!(blocked[2].reason, "reason 2");
    }

    fn found(lost: Option<&str>, leak6: Option<&str>) -> Round {
        Round {
            egress: Egress::default(),
            conflicts: Vec::new(),
            ipv6_disabled: None,
            lost: lost.map(str::to_owned),
            leak6: leak6.map(|reason| (NetworkId::from_bytes([1; 16]), reason.to_owned())),
            control: Default::default(),
            fake_ip: false,
        }
    }

    /// A conflict seen once is a reading that raced with a change; only one
    /// that is still there after the pause gives the block up.
    #[tokio::test]
    async fn a_finding_counts_only_when_the_second_round_agrees() {
        let delay = std::time::Duration::ZERO;
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let clean = confirmed_round(Some(found(None, None)), delay, || async {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(found(Some("never asked"), None))
        })
        .await
        .expect("round");
        assert_eq!(clean.lost, None);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);

        let gone = confirmed_round(
            Some(found(Some("eth1 routes it"), Some("leak"))),
            delay,
            || async { Some(found(None, None)) },
        )
        .await
        .expect("round");
        assert_eq!((gone.lost, gone.leak6), (None, None));

        let held = confirmed_round(Some(found(Some("eth1 routes it"), None)), delay, || async {
            Some(found(Some("eth1 still routes it"), Some("a new v6 leak")))
        })
        .await
        .expect("round");
        assert_eq!(held.lost.as_deref(), Some("eth1 still routes it"));
        assert_eq!(
            held.leak6, None,
            "a finding the first round did not make is not confirmed"
        );

        let unreadable =
            confirmed_round(Some(found(Some("eth1 routes it"), None)), delay, || async {
                None
            })
            .await
            .expect("round");
        assert_eq!(unreadable.lost, None);
        assert!(
            confirmed_round(None, delay, || async { Some(found(None, None)) })
                .await
                .is_none()
        );
    }

    #[test]
    fn a_move_names_both_blocks_and_the_reason() {
        let all = candidates();
        let moved = BlockMove {
            from: all[0],
            to: all[1],
            reason: String::from(
                "interface eth1 has a route to 100.127.64.0/18, which overlaps 100.127.0.0/16",
            ),
            first_choice: false,
        };
        assert_eq!(
            moved.text(),
            "Local addresses moved from 100.127.0.0/16 to 198.19.0.0/16 because interface eth1 has a route to 100.127.64.0/18, which overlaps 100.127.0.0/16."
        );
        let first = BlockMove {
            first_choice: true,
            ..moved
        };
        assert_eq!(
            first.text(),
            "Local addresses use 198.19.0.0/16 because interface eth1 has a route to 100.127.64.0/18, which overlaps 100.127.0.0/16."
        );
    }

    fn temp_state(label: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("latchet-guard-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create the state directory");
        directory
    }

    #[test]
    fn a_move_keeps_the_new_block_and_the_seed_and_leaves_tun_on() {
        let all = candidates();
        let directory = temp_state("move");
        let location = StateLocation::directory(directory.clone());
        let mut preferences = latchet_core::state::NodePreferences {
            tun: true,
            ..Default::default()
        };
        preferences.local_block = Some(all[0].network());
        preferences.local_addr_seed = Some([5; 16]);
        latchet_core::state::save_preferences(&location, &preferences).expect("save");
        let gone = [given_up(0)];
        let chosen = choose_block(Some(&location), &latchet_tun::HostFacts::default(), &gone)
            .unwrap_or_else(|_| panic!("a block is left"));
        assert_eq!(chosen.block, all[1]);
        assert_eq!(chosen.seed, [5; 16]);
        assert!(chosen.keepable);
        assert_eq!(
            chosen.moved.map(|moved| (moved.from, moved.reason)),
            Some((all[0], String::from("reason 0")))
        );
        // Choosing alone writes nothing: a start that fails after this must
        // leave the block of the last run that worked.
        assert_eq!(
            latchet_core::state::load_preferences(&location)
                .expect("load")
                .local_block,
            Some(all[0].network())
        );
        keep_chosen(&location, chosen.block, chosen.seed);
        let after = latchet_core::state::load_preferences(&location).expect("load");
        assert_eq!(after.local_block, Some(all[1].network()));
        assert!(after.tun);
        std::fs::remove_dir_all(&directory).expect("remove the state directory");
    }

    #[test]
    fn a_first_start_writes_no_block_before_the_bridge_runs() {
        let all = candidates();
        let directory = temp_state("unkept");
        let location = StateLocation::directory(directory.clone());
        let chosen = choose_block(Some(&location), &latchet_tun::HostFacts::default(), &[])
            .unwrap_or_else(|_| panic!("a block is free"));
        assert_eq!(chosen.block, all[0]);
        assert!(!directory.join("node-config.json").exists());
        keep_chosen(&location, chosen.block, chosen.seed);
        let kept = latchet_core::state::load_preferences(&location).expect("load");
        assert_eq!(kept.local_block, Some(all[0].network()));
        assert_eq!(kept.local_addr_seed, Some(chosen.seed));
        std::fs::remove_dir_all(&directory).expect("remove the state directory");
    }

    #[test]
    fn falling_back_leaves_the_preferences_and_tun_as_they_were() {
        let all = candidates();
        let directory = temp_state("fallback");
        let location = StateLocation::directory(directory.clone());
        let mut preferences = latchet_core::state::NodePreferences {
            tun: true,
            ..Default::default()
        };
        preferences.local_block = Some(all[0].network());
        preferences.local_addr_seed = Some([5; 16]);
        latchet_core::state::save_preferences(&location, &preferences).expect("save");
        let file = directory.join("node-config.json");
        let before = std::fs::read(&file).expect("read");
        let gone: Vec<Blocked> = (0..all.len()).map(given_up).collect();
        let result = choose_block(Some(&location), &latchet_tun::HostFacts::default(), &gone);
        match result {
            Err(StartError::NoFreeBlock(blocked)) => assert_eq!(blocked.len(), all.len()),
            _ => panic!("no block may be left"),
        }
        assert_eq!(std::fs::read(&file).expect("read"), before);
        assert!(
            latchet_core::state::load_preferences(&location)
                .expect("load")
                .tun
        );
        std::fs::remove_dir_all(&directory).expect("remove the state directory");
    }

    #[test]
    fn the_doctor_reads_the_block_the_daemon_kept() {
        let all = candidates();
        let directory =
            std::env::temp_dir().join(format!("latchet-guard-kept-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("create the state directory");
        assert_eq!(kept_block(&directory), None);
        latchet_core::state::keep_local_block(
            &StateLocation::directory(directory.clone()),
            all[1].network(),
        )
        .expect("keep the block");
        assert_eq!(kept_block(&directory), Some(all[1]));
        std::fs::remove_dir_all(&directory).expect("remove the state directory");
    }

    #[test]
    fn a_route_is_judged_again_when_a_control_server_is_found() {
        use latchet_proto::identity::NetworkId;
        use latchet_proto::routes::RouteTarget;

        let first = latchet_tun::dns::block_fixture().2;
        let mut second = first.clone();
        second.network.id = NetworkId::from_bytes([2; 16]);
        second.network.suffix = String::from("b.example");
        let route = &mut second.self_node.routes_out.as_mut().unwrap()[0];
        route.targets = vec![RouteTarget::parse("203.0.113.0/24").unwrap()];
        let both = View::of_parts(&[
            (first.network.id, "control.test", Some(&first), None),
            (second.network.id, "", Some(&second), None),
        ]);
        let guard = TunGuard::bare_for_test();
        let unknown = guard.target_inputs(&both);
        let server = [203, 0, 113, 9].into();
        guard.find_control(&[("control.test", server)]);
        let known = guard.target_inputs(&both);
        assert_ne!(known, unknown);
        // The later network's route has to leave out the server of the first.
        assert!(known.1[1].others.contains(&server));
        let routes = guard.allow_routes(&both);
        assert!(routes.len() > 1 && !routes.contains(&([203, 0, 113, 0].into(), 24)));
    }

    /// A route to the site a backup server stands in stays while the
    /// connection is lost, without that one address.
    #[test]
    fn a_lost_connection_keeps_the_routes_of_the_network() {
        use latchet_core::egress::{recall_control, set_connected_control};
        use latchet_proto::routes::RouteTarget;

        let mut map = latchet_tun::dns::block_fixture().2;
        let node = NodeId::from_bytes([0x5c; 32]);
        map.self_node.key = node;
        let route = &mut map.self_node.routes_out.as_mut().unwrap()[0];
        route.targets = vec![RouteTarget::parse("198.51.100.0/24").unwrap()];
        let view = View::of_parts(&[(map.network.id, "vpn.example", Some(&map), None)]);
        assert_eq!(view.control_servers()[0].1, Some(node));
        let guard = bare_guard();
        let at = |last| Ipv4Addr::new(198, 51, 100, last);
        let holds = |last| {
            let mut routes = guard.allow_routes(&view).into_iter();
            routes.any(|(network, prefix)| Ipv4Cidr::new(network, prefix).contains(at(last)))
        };
        recall_control(node, "backup.example", at(5).into());
        set_connected_control(node, Some([192, 0, 2, 9].into()));
        assert!(holds(5) && holds(6));
        set_connected_control(node, None);
        assert!(!holds(5) && holds(4) && holds(6) && holds(200));
        // On the site itself the route goes, also while the connection is lost.
        let skips = || guard.target_inputs(&view).1[0].control.clone();
        set_connected_control(node, Some(at(5).into()));
        assert_eq!(skips(), [at(5)]);
        set_connected_control(node, None);
        assert_eq!(skips(), [at(5)]);
    }

    /// After a restart the proxy has not answered yet, and a saved route over
    /// it would cut off every network.
    #[test]
    fn the_routes_of_a_network_that_is_away_wait_for_the_proxy() {
        use latchet_core::egress::{control_proxies, remember_control, use_proxy};

        let (proxy, host) = ("proxy.guard-test.invalid", "behind.guard-test.invalid");
        let guard = bare_guard();
        guard.find_control(&[(host, Ipv4Addr::new(192, 0, 2, 61))]);
        assert!(guard.knows_control(host));
        use_proxy(proxy, [host]);
        assert!(!guard.knows_control(host));
        let at = Ipv4Addr::new(192, 0, 2, 62);
        remember_control(proxy, &[at]);
        assert!(guard.knows_control(host));
        assert!(control_proxies().contains(&IpAddr::V4(at)));
        let first = latchet_tun::dns::block_fixture().2;
        let mut second = first.clone();
        second.network.id = NetworkId::from_bytes([2; 16]);
        second.network.suffix = String::from("b.example");
        let route = &mut second.self_node.routes_out.as_mut().unwrap()[0];
        route.targets = vec![latchet_proto::routes::RouteTarget::parse("192.0.2.0/24").unwrap()];
        let both = View::of_parts(&[
            (first.network.id, "a.example", Some(&first), None),
            (second.network.id, "b.example", Some(&second), None),
        ]);
        let (_, servers) = guard.target_inputs(&both);
        assert!(servers[1].others.contains(&at));
        assert!(hosts_to_find(&both).contains(&proxy.to_owned()));
    }
}
