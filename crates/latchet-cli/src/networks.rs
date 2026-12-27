//! The networks this device is in, as the parts shared by all of them see it:
//! the TUN device, the answerer, the routes and the exit node.
//!
//! Every network has a node of its own. What the device does with a name or an
//! address is decided by the ownership table, and the connection is then made
//! by the node of the network that owns it, under that network's policy.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::watch;
use tokio::task::JoinSet;

use latchet_core::node::{Node, NodeEvent};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteOut;
use latchet_tun::ownership::Claims;
use latchet_tun::Ownership;

/// One network this device is in.
struct Member {
    node: Node,
    control_host: String,
}

/// The networks, in the order the device joined them.
pub struct Networks {
    members: Vec<Member>,
    view: RwLock<Arc<View>>,
    /// The count of applied maps the view was made at.
    seen: AtomicU64,
    /// Counts the maps applied; closed once no node is left to apply one.
    applied: watch::Receiver<u64>,
    _watchers: Mutex<JoinSet<()>>,
}

impl Networks {
    /// The device in one network, whose control plane is at `control_host`.
    pub fn single(node: Node, control_host: Option<&str>) -> Arc<Self> {
        let (sender, applied) = watch::channel(0u64);
        let mut watchers = JoinSet::new();
        // Subscribed before the first map is read, so none is missed.
        let mut events = node.events();
        watchers.spawn(async move {
            while let Some(event) = events.recv().await {
                if matches!(event, NodeEvent::NetmapApplied { .. }) {
                    sender.send_modify(|count| *count = count.wrapping_add(1));
                }
            }
        });
        let networks = Self {
            members: vec![Member {
                node,
                control_host: control_host.unwrap_or_default().to_owned(),
            }],
            view: RwLock::default(),
            seen: AtomicU64::new(0),
            applied,
            _watchers: Mutex::new(watchers),
        };
        networks.refresh();
        Arc::new(networks)
    }

    /// Changes whenever a node applied a map; an error means that every node
    /// is closed.
    pub fn applied(&self) -> watch::Receiver<u64> {
        self.applied.clone()
    }

    /// Reads the current maps and decides again who owns what.
    pub fn refresh(&self) -> Arc<View> {
        let mut current = self
            .view
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.seen.store(*self.applied.borrow(), Ordering::Release);
        let next = Arc::new(View::new(
            self.members
                .iter()
                .enumerate()
                .map(|(index, member)| {
                    let map = member.node.netmap();
                    let suffix = map.as_deref().map(|map| map.network.suffix.as_str());
                    Entry {
                        control_host: member.control_host.clone(),
                        held_suffix: current.ownership.holds_suffix(index)
                            && current.suffix(index) == suffix,
                        map,
                    }
                })
                .collect(),
        ));
        *current = Arc::clone(&next);
        next
    }

    /// What the last [refresh](Self::refresh) found.
    pub fn view(&self) -> Arc<View> {
        Arc::clone(
            &self
                .view
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// The view of the maps in force now, for a caller that follows no
    /// changes itself.
    pub fn current(&self) -> Arc<View> {
        if self.seen.load(Ordering::Acquire) == *self.applied.borrow() {
            self.view()
        } else {
            self.refresh()
        }
    }

    /// The node of a network, by its place in the join order.
    pub fn node(&self, network: usize) -> Option<Node> {
        self.members.get(network).map(|member| member.node.clone())
    }

    /// The node that serves a full name.
    pub fn node_of_name(&self, name: &str) -> Option<&Node> {
        let index = self.view().ownership.network_of_name(name)?;
        self.members.get(index).map(|member| &member.node)
    }

    /// The node that serves an address outside the local block. An address no
    /// network owns can only leave through the exit node, so its network is
    /// asked, and its own policy decides.
    pub fn node_of_address(&self, address: IpAddr) -> Option<&Node> {
        let view = self.view();
        let index = match address {
            IpAddr::V4(address) => view.ownership.network_of_ipv4(address),
            IpAddr::V6(address) => view.ownership.network_of_ipv6(address),
        };
        self.members
            .get(index.unwrap_or(EXIT))
            .map(|member| &member.node)
    }

    /// The node behind an address of the device: `name` is the peer or the
    /// mapped name the address stands for, if it stands for one.
    pub fn node_behind(&self, address: IpAddr, name: Option<&str>) -> Option<&Node> {
        match name {
            Some(name) => self.node_of_name(name),
            None => self.node_of_address(address),
        }
    }
}

/// The network whose exit nodes may carry this machine's traffic.
const EXIT: usize = 0;

/// One network in a [View].
struct Entry {
    control_host: String,
    held_suffix: bool,
    /// None until the node has its first map.
    map: Option<Arc<Netmap>>,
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
    ownership: Ownership,
}

impl View {
    fn new(entries: Vec<Entry>) -> Self {
        let claims: Vec<Claims> = entries
            .iter()
            .map(|entry| match &entry.map {
                Some(map) => Claims::from_map(map, &entry.control_host, entry.held_suffix),
                None => Claims {
                    control_host: entry.control_host.clone(),
                    ..Claims::default()
                },
            })
            .collect();
        Self {
            entries,
            ownership: Ownership::resolve(&claims),
        }
    }

    /// The view of a device in one network.
    #[cfg(test)]
    pub fn of(map: &Netmap) -> Self {
        Self::of_all(&[map])
    }

    /// The view of a device in several networks, in join order.
    #[cfg(test)]
    pub fn of_all(maps: &[&Netmap]) -> Self {
        Self::new(
            maps.iter()
                .map(|map| Entry {
                    control_host: String::new(),
                    held_suffix: false,
                    map: Some(Arc::new((*map).clone())),
                })
                .collect(),
        )
    }

    fn suffix(&self, index: usize) -> Option<&str> {
        let map = self.entries.get(index)?.map.as_ref()?;
        Some(&map.network.suffix)
    }

    /// Who owns what.
    pub fn ownership(&self) -> &Ownership {
        &self.ownership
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
    /// kernel routes.
    pub fn targets(&self) -> Vec<Target> {
        self.maps()
            .flat_map(|(network, map)| {
                crate::tun_guard::route_targets(map)
                    .into_iter()
                    .map(move |(address, prefix)| Target {
                        cidr: Ipv4Cidr::new(address, prefix),
                        network,
                    })
            })
            .filter(|target| {
                self.ownership.network_of_ipv4(target.cidr.network()) == Some(target.network)
            })
            .collect()
    }

    /// The addresses of the relays of the networks joined up to `last`.
    pub fn relays_up_to(&self, last: usize) -> Vec<Ipv4Addr> {
        self.maps()
            .filter(|(index, _)| *index <= last)
            .flat_map(|(_, map)| crate::tun_guard::relay_addresses(map))
            .collect()
    }

    /// The addresses of every relay, in turn from each network: where only so
    /// many can be used, no network goes without.
    pub fn relays(&self) -> Vec<Ipv4Addr> {
        let mut parts: Vec<_> = self
            .maps()
            .map(|(_, map)| crate::tun_guard::relay_addresses(map).into_iter())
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

    /// The public endpoints of the peers of every network.
    pub fn peer_endpoints(&self) -> Vec<Ipv4Addr> {
        let mut seen = HashSet::new();
        self.maps()
            .flat_map(|(_, map)| crate::sys::tun_bridge::exit::peer_endpoints(map))
            .filter(|address| seen.insert(*address))
            .collect()
    }

    /// This device's address and the addresses of its peers in every network
    /// whose IPv6 range is in force.
    pub fn ipv6(&self) -> impl Iterator<Item = (Ipv6Addr, Vec<Ipv6Addr>)> + '_ {
        self.maps()
            .filter(|(index, _)| self.ownership.holds_ipv6(*index))
            .map(|(_, map)| {
                (
                    map.self_node.ip6,
                    map.peers.iter().map(|peer| peer.ip6).collect(),
                )
            })
    }

    /// This device's IPv6 address in every network whose range is in force.
    pub fn own_ipv6(&self) -> Vec<Ipv6Addr> {
        self.ipv6().map(|(own, _)| own).collect()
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

    /// True when a route of the exit network offers to carry everything.
    pub fn exit_offered(&self) -> bool {
        self.maps()
            .any(|(index, map)| index == EXIT && crate::sys::tun_bridge::exit::offered(map))
    }
}
