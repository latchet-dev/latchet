//! The networks this device is in, as the parts shared by all of them see it:
//! the TUN device, the answerer, the routes and the exit node.
//!
//! Every network has a node of its own. What the device does with a name or an
//! address is decided by the ownership table, and the connection is then made
//! by the node of the network that owns it, under that network's policy.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};

use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::ownership::Claims;
use crate::Ownership;
use latchet_core::node::{Node, NodeEvent};
use latchet_core::pace::Pace;
use latchet_core::state::StateLocation;
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteOut;

mod claims;

/// One network this device is in.
#[derive(Clone)]
pub struct Member {
    /// Its node, or none in a test.
    node: Option<Node>,
    /// This device in the network, also while the node does not run.
    node_id: Option<NodeId>,
    id: NetworkId,
    control_host: String,
    /// The state directory of the network, or none when nothing is saved.
    dir: Option<PathBuf>,
    /// What it had when it last sent a map, until it sends one.
    saved: Option<Arc<Claims>>,
    /// Its IPv6 addresses do not work on this host.
    without_ipv6: bool,
}

impl Member {
    /// A network whose control plane is at `control_host` and whose files are
    /// in `dir`. `node` is none until it is connected.
    pub fn new(
        node: Option<Node>,
        id: NetworkId,
        control_host: Option<&str>,
        dir: Option<&Path>,
    ) -> Self {
        let control_host = control_host.unwrap_or_default().to_owned();
        let saved = dir
            .and_then(|dir| claims::load(dir, id, &control_host))
            .map(Arc::new);
        let saved_id = || {
            let location = StateLocation::directory(dir?);
            let state = latchet_core::state::load(&location).ok().flatten()?;
            Some(state.node_id)
        };
        let node_id = node.as_ref().map(Node::node_id).or_else(saved_id);
        // Before a route of another network can cover them.
        if let (Some(node), Some(saved)) = (node_id, &saved) {
            for server in &saved.servers {
                latchet_core::egress::recall_server(node, (*server).into());
            }
        }
        Self {
            node_id,
            node,
            id,
            control_host,
            dir: dir.map(Path::to_path_buf),
            saved,
            without_ipv6: false,
        }
    }

    fn proven_servers(&self, direct: bool) -> Vec<Ipv4Addr> {
        let proven = |node| latchet_core::egress::proven_servers(node, direct);
        let proven = self.node_id.map(proven);
        let proven = proven.into_iter().flatten();
        proven
            .filter_map(|address| match address {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            })
            .collect()
    }

    /// Keeps the suffix in the node's own state for a network without saved
    /// claims. The one joined first had it before any other network could ask
    /// for it, so it holds the suffix; a further one still has to get it.
    fn keep_suffix(&mut self, first: bool) {
        if let (Some(dir), None) = (&self.dir, &self.saved) {
            let mut claims = claims::suffix_of(dir, self.id, &self.control_host);
            if let Some(claims) = &mut claims {
                claims.held_suffix = first;
            }
            self.saved = claims.map(Arc::new);
        }
    }
}

/// The networks, in the order the device joined them.
pub struct Networks {
    current: RwLock<Current>,
    /// The count of applied maps the view was made at.
    seen: AtomicU64,
    /// Counts the maps applied and the networks joined and left. It stays
    /// open while every network is away.
    changes: Arc<watch::Sender<u64>>,
    /// The task that follows the maps of each node. It ends with its set.
    watchers: Mutex<HashMap<NetworkId, JoinSet<()>>>,
    /// Held while the claims of one network are written.
    saving: Mutex<()>,
}

/// Whether the exit node of a network carries this machine's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExitUse {
    /// No exit node is in use.
    #[default]
    Off,
    /// It does while the network offers one. The device takes its routing back
    /// when the network stops.
    Offered,
    /// Everything enters the interface until the user says otherwise. What the
    /// network does not carry must not reach another one.
    Always,
}

#[derive(Default)]
struct Current {
    members: Vec<Member>,
    /// The network whose exit nodes may carry this machine's traffic.
    exit: Option<NetworkId>,
    /// Whether that exit node is in use.
    exit_on: ExitUse,
    /// What the device goes by.
    view: Arc<View>,
    /// What was decided last, in force or not yet.
    latest: Arc<View>,
}

impl Current {
    /// Decides who owns what in the current maps.
    fn decide(&self) -> View {
        let entries = self
            .members
            .iter()
            .map(|member| {
                let map = member.node.as_ref().and_then(Node::netmap);
                let before = self.latest.held_suffix(member.id).or_else(|| {
                    let saved = member.saved.as_deref()?;
                    saved.held_suffix.then_some(saved.suffix.as_str())
                });
                let held_suffix = map
                    .as_deref()
                    .is_some_and(|map| before == Some(&map.network.suffix));
                Entry {
                    member: member.clone(),
                    held_suffix,
                    map,
                }
            })
            .collect();
        View::new(entries, self.exit, self.exit_on)
    }
}

impl Networks {
    /// The networks the device is in. `exit` names the one whose exit nodes
    /// may carry the machine's traffic when it is not the first.
    pub fn new(members: Vec<Member>, exit: Option<NetworkId>) -> Arc<Self> {
        let networks = Self {
            current: RwLock::new(Current {
                exit,
                ..Current::default()
            }),
            seen: AtomicU64::new(0),
            changes: Arc::new(watch::channel(0u64).0),
            watchers: Mutex::default(),
            saving: Mutex::default(),
        };
        for member in members {
            networks.add(member);
        }
        let first = networks.refresh();
        networks.put_in_force(&first);
        let networks = Arc::new(networks);
        tokio::spawn(keep_claims(Arc::downgrade(&networks), networks.applied()));
        networks
    }

    /// Adds a network the device joined, or the node of one that was away.
    pub fn add(&self, mut member: Member) {
        self.unwatch(member.id);
        if let Some(node) = &member.node {
            // Subscribed before the first map is read, so none is missed.
            let mut events = node.events();
            let changes = Arc::clone(&self.changes);
            let mut watcher = JoinSet::new();
            watcher.spawn(async move {
                while let Some(event) = events.recv().await {
                    if matches!(event, NodeEvent::NetmapApplied { .. }) {
                        changes.send_modify(|count| *count = count.wrapping_add(1));
                    }
                }
            });
            self.watchers().insert(member.id, watcher);
        }
        {
            let mut current = self.write();
            // The node of a network that was away takes its place.
            match current.members.iter_mut().find(|now| now.id == member.id) {
                Some(now) => {
                    member.saved = member.saved.or(now.saved.take());
                    *now = member;
                }
                None => {
                    member.keep_suffix(current.members.is_empty());
                    current.members.push(member);
                    if current.members.len() > 1 {
                        latchet_core::egress::set_several_networks();
                    }
                }
            }
        }
        self.changed();
    }

    /// Takes out a network the device left.
    pub fn remove(&self, id: NetworkId) {
        self.unwatch(id);
        self.write().members.retain(|member| member.id != id);
        // Its files are removed next, and nothing may write one again.
        drop(self.saving());
        self.changed();
    }

    fn watchers(&self) -> MutexGuard<'_, HashMap<NetworkId, JoinSet<()>>> {
        self.watchers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn saving(&self) -> MutexGuard<'_, ()> {
        self.saving
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Stops following a node. One that is taken off can stay open, and its
    /// task would then stay as long.
    fn unwatch(&self, id: NetworkId) {
        self.watchers().remove(&id);
    }

    /// Names the network whose exit nodes may carry this machine's traffic.
    pub fn set_exit(&self, exit: Option<NetworkId>) {
        self.write().exit = exit;
        self.changed();
    }

    /// Says how the exit node carries this machine's traffic. While one does, no
    /// other network gets a route to public addresses.
    pub fn set_exit_use(&self, exit_on: ExitUse) {
        let before = std::mem::replace(&mut self.write().exit_on, exit_on);
        if before != exit_on {
            self.changed();
        }
    }

    /// Stops using the IPv6 addresses of one network for this run. The other
    /// networks keep theirs.
    pub fn withdraw_ipv6(&self, id: NetworkId) {
        for member in &mut self.write().members {
            member.without_ipv6 |= member.id == id;
        }
        self.changed();
    }

    /// Has everything that follows the networks look at them again.
    pub fn changed(&self) {
        self.changes
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    fn read(&self) -> RwLockReadGuard<'_, Current> {
        self.current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, Current> {
        self.current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Changes whenever a node applied a map or the networks changed.
    pub fn applied(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Reads the current maps and decides again who owns what.
    ///
    /// The result is not in force yet: the addresses of names that changed
    /// hands have to be taken back first, or a new connection to one would go
    /// to the new owner. [LocalNames::switch](crate::names::LocalNames::switch)
    /// does both.
    pub fn refresh(&self) -> Arc<View> {
        let mut current = self.write();
        self.seen.store(*self.changes.borrow(), Ordering::Release);
        let next = Arc::new(current.decide());
        current.latest = Arc::clone(&next);
        next
    }

    /// Has the device go by `view` from now on.
    pub fn put_in_force(&self, view: &Arc<View>) {
        self.write().view = Arc::clone(view);
    }

    /// What is in force. To find the network behind a local address, take the
    /// view first and look the address up in the tables afterwards: they are
    /// changed before the view.
    pub fn view(&self) -> Arc<View> {
        Arc::clone(&self.read().view)
    }

    /// The view of the maps the nodes have now, in force or not, for a caller
    /// that uses no local address and follows no changes itself.
    pub fn current(&self) -> Arc<View> {
        if self.seen.load(Ordering::Acquire) == *self.changes.borrow() {
            Arc::clone(&self.read().latest)
        } else {
            self.refresh()
        }
    }

    /// The version of the map each network has now, or zero without one.
    pub fn map_versions(&self) -> Vec<(NetworkId, u64)> {
        let version = |member: &Member| {
            let map = member.node.as_ref().and_then(Node::netmap);
            map.map_or(0, |map| map.version)
        };
        let current = self.read();
        let members = current.members.iter();
        members.map(|member| (member.id, version(member))).collect()
    }

    /// The node that serves a full name.
    pub fn node_of_name(&self, name: &str) -> Option<Node> {
        let view = self.view();
        view.node(view.ownership.network_of_name(name)?)
    }

    /// The node that serves an address outside the local block.
    pub fn node_of_address(&self, address: IpAddr) -> Option<Node> {
        let view = self.view();
        view.node(view.behind(address, None)?)
    }

    /// Saves what each network has, so that no other network takes it while one
    /// is away. The only network is saved too: another one can be joined while
    /// it cannot be reached.
    fn save_claims(&self) {
        // Not put in force from here: the addresses that changed hands have to
        // be taken back first.
        let view = self.read().decide();
        for (index, entry) in view.entries.iter().enumerate() {
            let (Some(dir), Some(_)) = (&entry.member.dir, &entry.map) else {
                continue;
            };
            let claims = Claims {
                held_suffix: view.ownership.holds_suffix(index),
                servers: entry.member.proven_servers(true),
                ..entry.claims()
            };
            if entry.member.saved.as_deref() == Some(&claims) {
                continue;
            }
            let _saving = self.saving();
            let is_this = |member: &Member| member.id == entry.member.id;
            if !self.read().members.iter().any(is_this) {
                continue;
            }
            if let Err(error) = claims::save(dir, entry.member.id, &claims) {
                tracing::warn!(%error, "what a network has on this device could not be saved");
                continue;
            }
            let mut current = self.write();
            if let Some(member) = current.members.iter_mut().find(|member| is_this(member)) {
                member.saved = Some(Arc::new(claims));
            }
        }
    }
}

/// Saves the claims after every change, one change at a time.
async fn keep_claims(networks: Weak<Networks>, mut applied: watch::Receiver<u64>) {
    let mut pace = Pace::default();
    loop {
        applied.mark_unchanged();
        let Some(networks) = networks.upgrade() else {
            return;
        };
        let saving = tokio::task::spawn_blocking(move || {
            pace.run(|| networks.save_claims());
            pace
        });
        pace = saving.await.unwrap_or_default();
        pace.wait().await;
        if applied.changed().await.is_err() {
            return;
        }
    }
}

/// One network in a [View].
struct Entry {
    member: Member,
    held_suffix: bool,
    /// None until the node has its first map.
    map: Option<Arc<Netmap>>,
}

impl Entry {
    fn claims(&self) -> Claims {
        let mut claims = match (&self.map, &self.member.saved) {
            (Some(map), _) => Claims::from_map(map, &self.member.control_host, self.held_suffix),
            (None, Some(saved)) => Claims::clone(saved),
            (None, None) => Claims {
                control_host: self.member.control_host.clone(),
                ..Claims::default()
            },
        };
        if self.member.without_ipv6 {
            claims.overlay_v6 = None;
        }
        claims
    }
}

/// Whether `name` is `base` or a name below it.
fn under(name: &str, base: &str) -> bool {
    name.strip_suffix(base)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// One route target of a network that is in force on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The range, never a catch-all.
    pub cidr: Ipv4Cidr,
    /// The network it belongs to, by its place in the join order.
    pub network: usize,
}

/// The maps of every network at one moment and who owns what in them.
#[derive(Default)]
pub struct View {
    entries: Vec<Entry>,
    /// The place of the network whose exit nodes may carry this machine's
    /// traffic.
    exit: usize,
    /// True when exit mode is currently active for the selected exit network.
    exit_active: bool,
    ownership: Ownership,
}

impl View {
    fn new(entries: Vec<Entry>, exit: Option<NetworkId>, exit_on: ExitUse) -> Self {
        let claims: Vec<Claims> = entries.iter().map(Entry::claims).collect();
        // A network that is not there any more offers no exit, so the traffic
        // is not handed to another one.
        let exit = match exit {
            Some(id) => entries
                .iter()
                .position(|entry| entry.member.id == id)
                .unwrap_or(usize::MAX),
            None => 0,
        };
        // When the network offers no exit node, nothing carries the public
        // addresses the others would have to leave to it. One that is gone is
        // something else: the choice stands until the user makes another one.
        let used = match exit_on {
            ExitUse::Off => false,
            ExitUse::Offered => claims.get(exit).is_none_or(|claims| claims.exit),
            ExitUse::Always => true,
        };
        Self {
            exit,
            exit_active: used,
            entries,
            ownership: Ownership::resolve_with_exit(&claims, used.then_some(exit)),
        }
    }

    /// The view of a device in one network.
    pub fn of(map: &Netmap) -> Self {
        Self::of_all(&[map])
    }

    /// The view of a device in several networks, in join order.
    #[doc(hidden)]
    pub fn of_all(maps: &[&Netmap]) -> Self {
        let parts: Vec<_> = maps
            .iter()
            .map(|map| (map.network.id, "", Some(*map), None))
            .collect();
        Self::of_parts(&parts)
    }

    /// The view of networks given as id, control plane, map and what the
    /// network had before. One without a map is away.
    #[doc(hidden)]
    pub fn of_parts(parts: &[(NetworkId, &str, Option<&Netmap>, Option<Claims>)]) -> Self {
        Self::new(
            parts
                .iter()
                .map(|(id, control_host, map, saved)| Entry {
                    member: Member {
                        node: None,
                        node_id: map.map(|map| map.self_node.key),
                        id: *id,
                        control_host: (*control_host).to_owned(),
                        dir: None,
                        saved: saved.clone().map(Arc::new),
                        without_ipv6: false,
                    },
                    held_suffix: false,
                    map: map.map(|map| Arc::new(map.clone())),
                })
                .collect(),
            None,
            ExitUse::Off,
        )
    }

    fn position(&self, id: NetworkId) -> Option<usize> {
        self.entries.iter().position(|entry| entry.member.id == id)
    }

    /// The suffix a network holds, or none when it holds none.
    pub fn held_suffix(&self, id: NetworkId) -> Option<&str> {
        let index = self
            .position(id)
            .filter(|index| self.ownership.holds_suffix(*index))?;
        let entry = &self.entries[index];
        match (&entry.map, &entry.member.saved) {
            (Some(map), _) => Some(&map.network.suffix),
            (None, saved) => saved.as_deref().map(|saved| saved.suffix.as_str()),
        }
    }

    /// The host names of the control planes.
    pub fn control_hosts(&self) -> Vec<String> {
        let hosts = self.control_servers().into_iter().map(|(host, _)| host);
        hosts.filter(|host| !host.is_empty()).collect()
    }

    /// The control plane of every network: its host name, empty when it is not
    /// known, and the node that goes there.
    pub fn control_servers(&self) -> Vec<(String, Option<NodeId>)> {
        let members = self.entries.iter().map(|entry| &entry.member);
        members
            .map(|member| (member.control_host.clone(), member.node_id))
            .collect()
    }

    /// The first network.
    pub fn first(&self) -> Option<NetworkId> {
        self.networks().next()
    }

    /// Every network, in the order they were joined.
    pub fn networks(&self) -> impl Iterator<Item = NetworkId> + '_ {
        self.entries.iter().map(|entry| entry.member.id)
    }

    /// The network whose exit nodes may carry this machine's traffic.
    pub fn exit_network(&self) -> Option<NetworkId> {
        self.entries.get(self.exit).map(|entry| entry.member.id)
    }

    /// True when exit mode is currently active.
    pub fn exit_active(&self) -> bool {
        self.exit_active
    }

    /// The node of the active exit network, when exit mode is active.
    pub fn exit_node(&self) -> Option<Node> {
        self.exit_active.then(|| self.node(self.exit)).flatten()
    }

    /// The node of a network, by its place in the join order.
    pub fn node(&self, network: usize) -> Option<Node> {
        self.entries.get(network)?.member.node.clone()
    }

    /// The network behind an address of the device: `name` is the peer or the
    /// mapped name the address stands for, if it stands for one. An address no
    /// network owns can only leave through the exit node, so its network is
    /// asked, and its own policy decides.
    pub fn behind(&self, address: IpAddr, name: Option<&str>) -> Option<usize> {
        if let Some(name) = name {
            return self.ownership.network_of_name(name);
        }
        let owner = match address {
            IpAddr::V4(address) => self.ownership.network_of_ipv4(address),
            IpAddr::V6(address) => self.ownership.network_of_ipv6(address),
        };
        Some(owner.unwrap_or(self.exit))
    }

    /// Who owns what.
    pub fn ownership(&self) -> &Ownership {
        &self.ownership
    }

    /// Whether the device is in more than one network.
    pub fn is_shared(&self) -> bool {
        self.entries.len() > 1
    }

    /// What the networks that have sent no map yet had before.
    pub fn away(&self) -> impl Iterator<Item = (usize, &Claims)> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.map.is_none())
            .filter_map(|(index, entry)| Some((index, entry.member.saved.as_deref()?)))
    }

    /// Whether anything is known of a network: its map, or what it had before
    /// it went away. That is enough to keep its traffic on this device.
    pub fn is_known(&self) -> bool {
        self.is_ready() || self.away().next().is_some()
    }

    /// Whether something is known of every network.
    pub fn is_known_whole(&self) -> bool {
        self.maps().count() + self.away().count() == self.entries.len()
    }

    /// The short names of the first network while that one is away.
    pub fn away_short_names(&self) -> Vec<&str> {
        let Some((0, claims)) = self.away().next() else {
            return Vec::new();
        };
        if !self.ownership.holds_suffix(0) {
            return Vec::new();
        }
        let of_suffix = |name: &'_ String| {
            let (short, suffix) = name.split_once('.')?;
            (short != "*" && suffix.eq_ignore_ascii_case(&claims.suffix)).then_some(short.len())
        };
        let custom = claims.names.iter();
        let custom = custom.filter_map(|name| Some(&name[..of_suffix(name)?]));
        let nodes = claims.nodes.iter().map(String::as_str);
        nodes
            .chain(custom)
            .filter(|name| *name != "localhost")
            .collect()
    }

    /// The IPv6 ranges in force of the networks that are away.
    pub fn away_ipv6(&self) -> Vec<Ipv6Addr> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(index, entry)| entry.map.is_none() && self.ownership.holds_ipv6(*index))
            .map(|(_, entry)| {
                let mut octets = [0; 16];
                octets[..6]
                    .copy_from_slice(&latchet_proto::names::network_prefix(&entry.member.id));
                Ipv6Addr::from(octets)
            })
            .collect()
    }

    /// Whether at least one network has sent a map.
    pub fn is_ready(&self) -> bool {
        self.entries.iter().any(|entry| entry.map.is_some())
    }

    /// The maps with their place in the join order.
    pub fn maps(&self) -> impl Iterator<Item = (usize, &Netmap)> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| Some((index, entry.map.as_deref()?)))
    }

    /// The route targets in force, without exit routes: only these become
    /// kernel routes. Those of a network that is away stay, so that traffic
    /// for it fails on this device instead of leaving in the clear.
    pub fn targets(&self) -> Vec<Target> {
        let live = self.maps().flat_map(|(network, map)| {
            crate::facts::route_targets(map)
                .into_iter()
                .map(move |(address, prefix)| Target {
                    cidr: Ipv4Cidr::new(address, prefix),
                    network,
                })
        });
        let away = self.away().flat_map(|(network, claims)| {
            let routes = claims.routes.iter().copied();
            routes.map(move |cidr| Target { cidr, network })
        });
        live.chain(away)
            .filter(|target| self.ownership.holds_route(target.network, target.cidr))
            .collect()
    }

    /// Whether a network has sent no map yet.
    pub fn is_away(&self, network: usize) -> bool {
        let entry = self.entries.get(network);
        entry.is_some_and(|entry| entry.map.is_none())
    }

    /// The names in force of each network that is away: a suffix as itself and
    /// `*.suffix`, the others as they were claimed.
    ///
    /// A name above the host of a control plane is left out. The system would
    /// send the lookup of that host here as well, and the network that is
    /// away could then never be reached again.
    pub fn away_names(&self) -> Vec<Vec<String>> {
        let ownership = &self.ownership;
        self.away()
            .map(|(network, claims)| {
                let suffix = ownership
                    .holds_suffix(network)
                    .then(|| claims.suffix.to_ascii_lowercase());
                let suffix = suffix.map(|suffix| [format!("*.{suffix}"), suffix]);
                let names = claims.names.iter();
                let names = names.filter(move |name| ownership.has_name(network, name));
                let names = suffix.into_iter().flatten().chain(names.cloned());
                names
                    .filter(|name| {
                        let base = name.strip_prefix("*.").unwrap_or(name);
                        !ownership.control_hosts().any(|host| under(host, base))
                    })
                    .collect()
            })
            .collect()
    }

    /// The addresses of the relays of one network.
    pub fn relays_of(&self, network: usize) -> Vec<Ipv4Addr> {
        let map = self
            .entries
            .get(network)
            .and_then(|entry| entry.map.as_deref());
        map.map(crate::facts::relay_addresses).unwrap_or_default()
    }

    /// The node whose network has the route that takes an address.
    pub fn carrier(&self, address: IpAddr) -> Option<NodeId> {
        let IpAddr::V4(address) = address else {
            return None;
        };
        let network = self.ownership.network_of_ipv4(address)?;
        self.entries.get(network)?.member.node_id
    }

    /// Those of the relays of one network that proved their key. A map can name
    /// any address. While the network is away, it is every server that did.
    pub fn proven_relays_of(&self, network: usize) -> Vec<Ipv4Addr> {
        let Some(entry) = self.entries.get(network) else {
            return Vec::new();
        };
        let mut proven = entry.member.proven_servers(false);
        if entry.map.is_some() {
            let listed = self.relays_of(network);
            proven.retain(|relay| listed.contains(relay));
        }
        proven
    }

    /// The addresses of every relay, in turn from each network: where only so
    /// many can be used, no network goes without.
    pub fn relays(&self) -> Vec<Ipv4Addr> {
        let mut parts: Vec<_> = self
            .maps()
            .map(|(_, map)| crate::facts::relay_addresses(map).into_iter())
            .collect();
        let mut relays = Vec::new();
        loop {
            let before = relays.len();
            relays.extend(parts.iter_mut().filter_map(Iterator::next));
            if relays.len() == before {
                return relays;
            }
        }
    }

    /// This device's address and the addresses of its peers in every network
    /// whose IPv6 range is in force.
    pub fn ipv6(&self) -> impl Iterator<Item = (NetworkId, Ipv6Addr, Vec<Ipv6Addr>)> + '_ {
        self.maps()
            .filter(|(index, _)| self.ownership.holds_ipv6(*index))
            .map(|(index, map)| {
                (
                    self.entries[index].member.id,
                    map.self_node.ip6,
                    map.peers.iter().map(|peer| peer.ip6).collect(),
                )
            })
    }

    /// This device's IPv6 address in every network whose range is in force.
    pub fn own_ipv6(&self) -> Vec<Ipv6Addr> {
        self.ipv6().map(|(_, own, _)| own).collect()
    }

    /// The routes whose host names are in force, for finding the router of a
    /// mapped name.
    pub fn host_routes(&self) -> Vec<RouteOut> {
        use latchet_proto::routes::RouteTarget;
        self.maps()
            .flat_map(|(network, map)| {
                map.self_node
                    .routes_out
                    .iter()
                    .flatten()
                    .filter_map(move |route| {
                        let mut route = route.clone();
                        route.targets.retain(|target| match target {
                            RouteTarget::Host(pattern) => {
                                self.ownership.has_name(network, pattern.as_str())
                            }
                            RouteTarget::Ip(_) | RouteTarget::Cidr(_) => false,
                        });
                        (!route.targets.is_empty()).then_some(route)
                    })
            })
            .collect()
    }

    /// The control server of the exit network when that network is away and
    /// offered an exit node before. A `pinned` exit node holds the traffic also
    /// when the network had stopped offering it.
    pub fn exit_held(&self, pinned: bool) -> Option<&str> {
        let entry = self.entries.get(self.exit)?;
        let saved = entry.member.saved.as_deref();
        let had = saved.is_some_and(|had| had.exit || pinned);
        (entry.map.is_none() && had).then_some(entry.member.control_host.as_str())
    }

    /// True when the exit network currently has a network map.
    pub fn exit_connected(&self) -> bool {
        self.entries
            .get(self.exit)
            .is_some_and(|entry| entry.map.is_some())
    }

    /// True when a route of the exit network offers to carry everything.
    pub fn exit_offered(&self) -> bool {
        self.maps()
            .any(|(index, map)| index == self.exit && crate::facts::offers_exit(map))
    }
}

#[cfg(test)]
mod tests;
