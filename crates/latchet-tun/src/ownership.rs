//! Which network a name or an address belongs to on a device that is in several
//! networks.
//!
//! Every name and address has one owner, and every way in (the answerer, the
//! device, the local proxy, the router role) asks this table. It is computed
//! from what each network claims, in the order the device joined them, and is
//! replaced as a whole when a claim changes. An earlier network keeps what it
//! has: nothing a later network's administrator or control plane sends can take
//! a name or an address from it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteTarget;
use serde::{Deserialize, Serialize};

use crate::mapping::{ipv4_route_targets, normalize, LOCAL_RESERVED_IPV6_PREFIX_BYTES};

/// Most routes a network has on a device that is in several, so that one
/// network cannot hold up or fill the routing the others need as well.
pub const MAX_SHARED_ROUTES: usize = 512;

/// The targets of the routes this device is a router for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Served {
    /// Host names, exact or `*.base`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// Addresses, without a catch-all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Ipv4Cidr>,
    /// Whether it is an exit node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exit: bool,
}

impl Served {
    fn from_map(map: &Netmap) -> Self {
        let routes = map.self_node.routes_in.iter().flatten();
        let mut served = Self::default();
        for target in routes.flat_map(|route| &route.targets) {
            match target {
                RouteTarget::Host(pattern) => served.names.push(pattern.as_str().to_owned()),
                RouteTarget::Ip(address) => served.routes.push(Ipv4Cidr::new(*address, 32)),
                RouteTarget::Cidr(cidr) if cidr.prefix() == 0 => served.exit = true,
                RouteTarget::Cidr(cidr) => served.routes.push(*cidr),
            }
        }
        served.names.sort_unstable();
        served.names.dedup();
        served.routes.sort_unstable();
        served.routes.dedup();
        served
    }

    /// Whether there is nothing.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What one network asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims {
    /// The host name of its control plane.
    pub control_host: String,
    /// The suffix of its managed names.
    pub suffix: String,
    /// Whether the network already held this suffix.
    ///
    /// The caller keeps the answer of [Ownership::holds_suffix] with the
    /// network, and clears it when the network changes its suffix. A new
    /// suffix is only granted when it takes no name from another network,
    /// while a held one keeps every name below it.
    pub held_suffix: bool,
    /// Its custom names and the host names of its routes, exact or `*.base`.
    pub names: Vec<String>,
    /// The short names of its nodes, this device included. They are claimed
    /// through the suffix and only tell a short name of the network that is
    /// away from one of the local network.
    pub nodes: Vec<String>,
    /// The address targets of its routes, without a catch-all.
    pub routes: Vec<Ipv4Cidr>,
    /// Whether it offers an exit node.
    pub exit: bool,
    /// What this device carries for others in the network, as its router. It
    /// has to reach these itself, so no network joined later gets them. Only
    /// counts for the first network: a device is a router for no other.
    pub served: Served,
    /// The first 48 bits of its IPv6 addresses.
    pub overlay_v6: Option<[u8; 6]>,
    /// Where its control server and its relays proved their key.
    pub servers: Vec<Ipv4Addr>,
}

impl Claims {
    /// What the current map of a network asks for.
    pub fn from_map(map: &Netmap, control_host: &str, held_suffix: bool) -> Self {
        let routes = map.self_node.routes_out.as_deref().unwrap_or_default();
        let hosts =
            routes
                .iter()
                .flat_map(|route| &route.targets)
                .filter_map(|target| match target {
                    RouteTarget::Host(pattern) => Some(pattern.as_str().to_owned()),
                    RouteTarget::Ip(_) | RouteTarget::Cidr(_) => None,
                });
        let mut names: Vec<String> = map
            .names
            .iter()
            .flatten()
            .map(|entry| entry.name.clone())
            .chain(hosts)
            .collect();
        names.sort_unstable();
        names.dedup();
        let own = std::iter::once(map.self_node.name.as_str());
        let mut nodes: Vec<String> = own
            .chain(map.named_peers().map(|peer| peer.name.as_str()))
            .map(str::to_ascii_lowercase)
            .collect();
        nodes.sort_unstable();
        nodes.dedup();
        Self {
            control_host: control_host.to_owned(),
            suffix: map.network.suffix.clone(),
            held_suffix,
            names,
            nodes,
            routes: ipv4_route_targets(routes)
                .into_iter()
                .filter(|(_, prefix)| *prefix != 0)
                .map(|(address, prefix)| Ipv4Cidr::new(address, prefix))
                .collect(),
            exit: crate::facts::offers_exit(map),
            served: Served::from_map(map),
            overlay_v6: Some(latchet_proto::names::network_prefix(&map.network.id)),
            servers: Vec::new(),
        }
    }
}

/// One thing a network asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// The suffix, and with it every managed name of the network.
    Suffix(String),
    /// A custom name or the host name of a route.
    Name(String),
    /// The address target of a route.
    Route(Ipv4Cidr),
    /// The IPv6 range of the network.
    Ipv6,
}

/// A claim that is not in force on this device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// The network that asked, by its place in the join order.
    pub network: usize,
    /// What it asked for.
    pub claim: Claim,
    /// The network that has it, or none when it belongs to the device itself.
    pub owner: Option<usize>,
    /// Why, when it is not that the owner had it first.
    pub why: Option<Why>,
}

/// Why a route is not in force although no other network has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It leads to public addresses, which the exit node of another network
    /// carries while it is in use.
    Exit,
    /// It is beyond [MAX_SHARED_ROUTES]. Stands for every one that is.
    Limit,
}

/// The owner of every claimed name and address.
#[derive(Debug, Clone, Default)]
pub struct Ownership {
    /// By network, in join order.
    control_hosts: Vec<Option<String>>,
    /// The outbound proxies, when there are several networks.
    proxies: Vec<String>,
    suffixes: HashMap<String, usize>,
    exact: HashMap<String, usize>,
    wildcard: HashMap<String, usize>,
    /// How many labels the names in `wildcard` have, one bit for each number.
    /// A name has up to 127 parents, and only those of such a length are
    /// looked up.
    wildcard_labels: u128,
    /// Disjoint ranges between networks, sorted by first address.
    routes: Vec<(u32, u32, usize)>,
    overlay_v6: HashMap<[u8; 6], usize>,
    refused: Vec<Refused>,
    refused_routes: HashSet<(usize, Ipv4Cidr)>,
}

/// The names above a name, nearest first, without the name itself.
fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(name.split_once('.'), |(_, rest)| rest.split_once('.'))
        .map(|(_, rest)| rest)
}

fn covers(suffix: &str, name: &str) -> bool {
    name.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// A name read backwards: the names below one follow it in order.
fn backwards(name: &str) -> String {
    name.chars().rev().collect()
}

/// The bit of [Ownership::wildcard_labels] for a name: its number of dots.
fn label_bit(name: &str) -> u128 {
    let dots = name.bytes().filter(|byte| *byte == b'.').count();
    1 << dots.min(127)
}

fn bounds(cidr: Ipv4Cidr) -> (u32, u32) {
    let first = u32::from(cidr.network());
    let hosts = u32::MAX.checked_shr(u32::from(cidr.prefix())).unwrap_or(0);
    (first, first | hosts)
}

/// The owner of the range that overlaps `first..=last`, among ranges that are
/// sorted and apart.
fn range_owner(ranges: &[(u32, u32, usize)], first: u32, last: u32) -> Option<usize> {
    let after = ranges.partition_point(|range| range.0 <= last);
    let range = ranges[..after].last()?;
    (range.1 >= first).then_some(range.2)
}

/// The ranges of the first network, sorted and with those that overlap joined.
fn apart(ranges: &[Ipv4Cidr]) -> Vec<(u32, u32, usize)> {
    let mut ranges: Vec<_> = ranges.iter().map(|cidr| bounds(*cidr)).collect();
    ranges.sort_unstable();
    let mut apart: Vec<(u32, u32, usize)> = Vec::new();
    for (first, last) in ranges {
        match apart.last_mut() {
            Some(before) if first <= before.1 => before.1 = before.1.max(last),
            _ => apart.push((first, last, 0)),
        }
    }
    apart
}

/// Whether every address of a range is one the public internet does not use.
pub fn is_private(cidr: Ipv4Cidr) -> bool {
    const PRIVATE: [([u8; 4], u8); 6] = [
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
    ];
    PRIVATE.iter().any(|(network, prefix)| {
        *prefix <= cidr.prefix()
            && Ipv4Cidr::new(Ipv4Addr::from(*network), *prefix).contains(cidr.network())
    })
}

/// A name claim: its text without the wildcard, and whether it had one.
fn name_claim(name: &str) -> Option<(String, bool)> {
    match name.strip_prefix("*.") {
        Some(base) => normalize(base).map(|base| (base, true)),
        None => normalize(name).map(|name| (name, false)),
    }
}

/// The owner of the closest of these wildcards over a name; `labels` has the
/// [label_bit] of each of them.
fn wildcard_above(wildcards: &HashMap<String, usize>, labels: u128, name: &str) -> Option<usize> {
    let mut dots = name.bytes().filter(|byte| *byte == b'.').count();
    parents(name).find_map(|parent| {
        dots -= 1;
        let some = labels >> dots.min(127) & 1 == 1;
        some.then(|| wildcards.get(parent)).flatten().copied()
    })
}

/// The host names the device looks up as a router of the first network. They
/// have no answer of their own here.
#[derive(Default)]
struct ServedNames {
    exact: HashMap<String, usize>,
    wildcard: HashMap<String, usize>,
    wildcard_labels: u128,
}

impl ServedNames {
    fn add(&mut self, served: &Served, below: &mut BTreeMap<String, usize>) {
        for (name, wildcard) in served.names.iter().filter_map(|name| name_claim(name)) {
            below.entry(backwards(&name)).or_insert(0);
            if wildcard {
                self.wildcard_labels |= label_bit(&name);
                self.wildcard.insert(name, 0);
            } else {
                self.exact.insert(name, 0);
            }
        }
    }

    /// The network that a claim would take a name from. What is below a
    /// claimed wildcard is not looked at.
    fn owner(&self, name: &str, wildcard: bool) -> Option<usize> {
        let same = if wildcard {
            &self.wildcard
        } else {
            &self.exact
        };
        let same = same.get(name).copied();
        same.or_else(|| wildcard_above(&self.wildcard, self.wildcard_labels, name))
    }
}

impl Ownership {
    /// Decides every claim. The networks are in the order they were joined.
    pub fn resolve(networks: &[Claims]) -> Self {
        Self::resolve_with_exit(networks, None)
    }

    /// Decides every claim while the exit node of the network `exit` carries
    /// this machine's traffic. A route of another network to public addresses
    /// would take part of that traffic away.
    pub fn resolve_with_exit(networks: &[Claims], exit: Option<usize>) -> Self {
        let mut table = Self {
            control_hosts: networks
                .iter()
                .map(|network| normalize(&network.control_host))
                .collect(),
            ..Self::default()
        };
        if networks.len() > 1 {
            // The user chose the outbound proxy. It leads to every control
            // server and is sent a password.
            let proxies = latchet_core::egress::proxy_hosts();
            table.proxies = proxies.iter().filter_map(|host| normalize(host)).collect();
        }
        table.take_suffixes(networks);
        table.take_names(networks);
        table.take_addresses(networks, exit);
        table
    }

    fn refuse(&mut self, network: usize, claim: Claim, owner: Option<usize>) {
        self.refused.push(Refused {
            network,
            claim,
            owner,
            why: None,
        });
    }

    fn refuse_route(&mut self, network: usize, cidr: Ipv4Cidr, owner: Option<usize>, why: Why) {
        self.refused.push(Refused {
            network,
            claim: Claim::Route(cidr),
            owner,
            why: Some(why),
        });
    }

    fn take_suffixes(&mut self, networks: &[Claims]) {
        for held in [true, false] {
            for (index, network) in networks.iter().enumerate() {
                if network.held_suffix != held {
                    continue;
                }
                // A network without a suffix has no managed names to give.
                let Some(suffix) = normalize(&network.suffix) else {
                    continue;
                };
                if index > 0 && self.covers_proxy(&suffix)
                    || (networks.len() > 1 && covers("localhost", &suffix))
                {
                    self.refuse(index, Claim::Suffix(suffix), None);
                    continue;
                }
                let overlapping = self
                    .suffixes
                    .iter()
                    .filter(|(other, _)| covers(other, &suffix) || covers(&suffix, other))
                    .map(|(_, owner)| *owner)
                    .min();
                let owner = overlapping.or_else(|| {
                    (!held)
                        .then(|| would_lose_a_name(networks, index, &suffix))
                        .flatten()
                });
                match owner {
                    Some(owner) => self.refuse(index, Claim::Suffix(suffix), Some(owner)),
                    None => {
                        self.suffixes.insert(suffix, index);
                    }
                }
            }
        }
    }

    fn take_names(&mut self, networks: &[Claims]) {
        // The names of the networks looked at, backwards. A server chooses
        // names with many labels, so not every parent of each is kept.
        let mut below: BTreeMap<String, usize> = BTreeMap::new();
        let mut served = ServedNames::default();
        let last = networks.len().saturating_sub(1);
        for (index, network) in networks.iter().enumerate() {
            let mut taken = Vec::new();
            for text in &network.names {
                let Some((name, wildcard)) = name_claim(text) else {
                    continue;
                };
                if !wildcard && self.is_control_host(&name) || index > 0 && self.covers_proxy(&name)
                {
                    self.refuse(index, Claim::Name(text.clone()), None);
                    continue;
                }
                // Short names lead to the nodes of the networks, and the
                // device has this name itself.
                let short = index > 0 && !wildcard && !name.contains('.');
                if short || (networks.len() > 1 && covers("localhost", &name)) {
                    self.refuse(index, Claim::Name(text.clone()), None);
                    continue;
                }
                // The system sends the lookup of every name below a claimed
                // one here, and the host of an earlier network's control plane
                // is not answered: that network could not connect any more.
                let blocks =
                    |host: &Option<String>| host.as_deref().is_some_and(|host| covers(&name, host));
                if let Some(owner) = self.control_hosts[..index].iter().position(blocks) {
                    self.refuse(index, Claim::Name(text.clone()), Some(owner));
                    continue;
                }
                let owner = self
                    .suffix_owner(&name)
                    .or_else(|| wildcard.then(|| self.suffix_below(&name, index)).flatten())
                    .filter(|owner| *owner != index)
                    .or_else(|| self.wildcard_above(&name))
                    .or_else(|| served.owner(&name, wildcard))
                    .or_else(|| {
                        if !wildcard {
                            return self.exact.get(&name).copied();
                        }
                        self.wildcard.get(&name).copied().or_else(|| {
                            let base = backwards(&name) + ".";
                            let (found, owner) = below.range(base.clone()..).next()?;
                            found.starts_with(&base).then_some(*owner)
                        })
                    });
                match owner {
                    Some(owner) => self.refuse(index, Claim::Name(text.clone()), Some(owner)),
                    None => taken.push((name, wildcard)),
                }
            }
            // Added after the whole network was looked at: its own names may
            // overlap each other.
            for (name, wildcard) in taken {
                if index < last {
                    below.entry(backwards(&name)).or_insert(index);
                }
                if wildcard {
                    self.wildcard_labels |= label_bit(&name);
                }
                let names = if wildcard {
                    &mut self.wildcard
                } else {
                    &mut self.exact
                };
                names.insert(name, index);
            }
            if index == 0 && last > 0 {
                served.add(&network.served, &mut below);
            }
        }
    }

    fn take_addresses(&mut self, networks: &[Claims], exit: Option<usize>) {
        let served = networks.first().map(|network| &network.served);
        let carried = apart(served.map_or(&[], |served| &served.routes));
        let carries_exit = served.is_some_and(|served| served.exit);
        for (index, network) in networks.iter().enumerate() {
            let mut taken = Vec::new();
            let mut over = false;
            for cidr in &network.routes {
                let (first, last) = bounds(*cidr);
                let other_exit = exit.filter(|exit| *exit != index && !is_private(*cidr));
                let is_carried = index > 0
                    && (range_owner(&carried, first, last).is_some()
                        || carries_exit && !is_private(*cidr));
                let owner = self.route_owner(first, last);
                // On a cloud machine the default route leads to the service
                // with its credentials, so no route of the host stands for it.
                let link_local = Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16);
                let (link_first, link_last) = bounds(link_local);
                if index > 0 && first <= link_last && last >= link_first {
                    self.refuse(index, Claim::Route(*cidr), None);
                } else if let Some(owner) = owner.or(is_carried.then_some(0)) {
                    self.refuse(index, Claim::Route(*cidr), Some(owner));
                } else if other_exit.is_some() {
                    self.refuse_route(index, *cidr, other_exit, Why::Exit);
                } else if networks.len() > 1 && taken.len() >= MAX_SHARED_ROUTES {
                    if !over {
                        self.refuse_route(index, *cidr, None, Why::Limit);
                    }
                    over = true;
                } else {
                    taken.push((first, last, index));
                    continue;
                }
                self.refused_routes.insert((index, *cidr));
            }
            taken.sort_unstable();
            for (first, last, index) in taken {
                // Ranges of one network nest or are apart; keep the outer one.
                match self.routes.iter_mut().rev().find(|range| range.2 == index) {
                    Some(range) if first <= range.1 => range.1 = range.1.max(last),
                    _ => self.routes.push((first, last, index)),
                }
            }
            self.routes.sort_unstable();

            if let Some(prefix) = network.overlay_v6 {
                let owner = self.overlay_v6.get(&prefix).copied();
                if owner.is_some() || prefix == LOCAL_RESERVED_IPV6_PREFIX_BYTES {
                    self.refuse(index, Claim::Ipv6, owner);
                } else {
                    self.overlay_v6.insert(prefix, index);
                }
            }
        }
    }

    /// The owner of a range that overlaps `first..=last`.
    fn route_owner(&self, first: u32, last: u32) -> Option<usize> {
        range_owner(&self.routes, first, last)
    }

    /// The network that has the suffix of a full name in lower case.
    pub(crate) fn suffix_owner(&self, name: &str) -> Option<usize> {
        let mut suffixes = self.suffixes.iter();
        suffixes
            .find(|(suffix, _)| covers(suffix, name))
            .map(|(_, owner)| *owner)
    }

    /// The owner of a suffix that a wildcard of `network` over `base` would
    /// reach into. Its own suffix can be below the same name.
    fn suffix_below(&self, base: &str, network: usize) -> Option<usize> {
        self.suffixes
            .iter()
            .filter(|(suffix, _)| suffix.as_str() != base && covers(base, suffix))
            .map(|(_, owner)| *owner)
            .filter(|owner| *owner != network)
            .min()
    }

    /// Whether a proxy has this name or one below it. The first network may
    /// have the names around it, as it has on its own.
    fn covers_proxy(&self, base: &str) -> bool {
        self.proxies.iter().any(|host| covers(base, host))
    }

    fn is_control_host(&self, name: &str) -> bool {
        self.control_hosts().any(|host| host == name)
    }

    /// The network whose wildcard is around the host of its own control plane.
    /// The device itself keeps the addresses the server had, see
    /// [is_own_address](latchet_core::routes::is_own_address).
    fn around_own_host(&self, name: &str) -> Option<usize> {
        let owner = self.wildcard_above(name)?;
        (self.control_hosts.get(owner)?.as_deref() == Some(name)).then_some(owner)
    }

    /// The network that answers for a full name, if any does.
    ///
    /// The host name of a control plane has no owner: the device has to find
    /// that host itself. The exceptions are a control plane that is a node of a
    /// network the device is in, which may be its own, and one below a wildcard
    /// of its own network. The system sends the lookup of that name here, so
    /// without an answer no program on the device could find the host.
    pub fn network_of_name(&self, name: &str) -> Option<usize> {
        let Some(name) = normalize(name) else {
            // Not the name of a node, `_dns.db.corp` for one, but still below
            // a suffix or a wildcard, so nobody else is asked for it.
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            let owner = self.suffix_owner(&name);
            return owner.or_else(|| self.wildcard_above(&name));
        };
        if let Some(owner) = self.suffix_owner(&name) {
            // A suffix of one label is also what a machine of the local network
            // may be called. Only the first network has names without a dot.
            return (owner == 0 || name.contains('.')).then_some(owner);
        }
        if self.is_control_host(&name) {
            return self.around_own_host(&name);
        }
        let exact = self.exact.get(&name).copied();
        exact.or_else(|| self.wildcard_above(&name))
    }

    /// The owner of the closest wildcard over a name.
    fn wildcard_above(&self, name: &str) -> Option<usize> {
        wildcard_above(&self.wildcard, self.wildcard_labels, name)
    }

    /// The network whose route takes an address, if any does.
    pub fn network_of_ipv4(&self, address: Ipv4Addr) -> Option<usize> {
        let address = u32::from(address);
        self.route_owner(address, address)
    }

    /// Whether a route, as claimed, is in force for a network.
    pub fn holds_route(&self, network: usize, cidr: Ipv4Cidr) -> bool {
        self.network_of_ipv4(cidr.network()) == Some(network)
            && !self.refused_routes.contains(&(network, cidr))
    }

    /// The network an IPv6 address is in, if it is in one.
    pub fn network_of_ipv6(&self, address: Ipv6Addr) -> Option<usize> {
        let prefix = address.octets()[..6].try_into().ok()?;
        self.overlay_v6.get::<[u8; 6]>(&prefix).copied()
    }

    /// Whether the managed names of a network work on this device.
    pub fn holds_suffix(&self, network: usize) -> bool {
        self.suffixes.values().any(|owner| *owner == network)
    }

    /// Whether a custom name or the host name of a route, as claimed, is in
    /// force for a network.
    pub fn has_name(&self, network: usize, claimed: &str) -> bool {
        let Some((name, wildcard)) = name_claim(claimed) else {
            return false;
        };
        let names = if wildcard {
            &self.wildcard
        } else {
            &self.exact
        };
        names.get(&name) == Some(&network)
    }

    /// Whether the IPv6 range of a network is in force.
    pub fn holds_ipv6(&self, network: usize) -> bool {
        self.overlay_v6.values().any(|owner| *owner == network)
    }

    /// The host names of the control planes and of the proxies that lead to
    /// them. No claim of exactly such a name is in force.
    pub fn control_hosts(&self) -> impl Iterator<Item = &str> {
        let hosts = self.control_hosts.iter().flatten();
        hosts.chain(&self.proxies).map(String::as_str)
    }

    /// Those of [control_hosts](Self::control_hosts) that nothing here may
    /// answer for.
    pub fn outside_hosts(&self) -> impl Iterator<Item = &str> {
        let hosts = self.control_hosts();
        hosts.filter(|host| self.around_own_host(host).is_none())
    }

    /// The claims that are not in force.
    pub fn refused(&self) -> &[Refused] {
        &self.refused
    }
}

/// Another network that has a name a new suffix would take over: its control
/// plane, or a name it claims at or below the suffix, or a wildcard above it.
fn would_lose_a_name(networks: &[Claims], index: usize, suffix: &str) -> Option<usize> {
    let others = networks.iter().enumerate();
    others
        .filter(|(other, _)| *other != index)
        .find(|(other, network)| {
            let served = networks.first().filter(|_| *other == 0);
            let served = served.into_iter().flat_map(|first| &first.served.names);
            normalize(&network.control_host).is_some_and(|host| covers(suffix, &host))
                || network
                    .names
                    .iter()
                    .chain(served)
                    .filter_map(|name| name_claim(name))
                    .any(|(name, wildcard)| {
                        covers(suffix, &name) || (wildcard && covers(&name, suffix))
                    })
        })
        .map(|(other, _)| other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(suffix: &str, names: &[&str], routes: &[&str]) -> Claims {
        Claims {
            control_host: format!("control.{suffix}.example"),
            suffix: suffix.to_owned(),
            held_suffix: false,
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            nodes: Vec::new(),
            routes: routes
                .iter()
                .map(|text| Ipv4Cidr::parse(text).unwrap())
                .collect(),
            exit: false,
            served: Served::default(),
            overlay_v6: None,
            servers: Vec::new(),
        }
    }

    fn owners(table: &Ownership, names: &[&str]) -> Vec<Option<usize>> {
        names
            .iter()
            .map(|name| table.network_of_name(name))
            .collect()
    }

    fn refusals(table: &Ownership) -> Vec<(usize, String, Option<usize>)> {
        table
            .refused()
            .iter()
            .map(|refused| {
                let claim = match &refused.claim {
                    Claim::Suffix(text) | Claim::Name(text) => text.clone(),
                    Claim::Route(cidr) => format!("{}/{}", cidr.network(), cidr.prefix()),
                    Claim::Ipv6 => String::from("ipv6"),
                };
                (refused.network, claim, refused.owner)
            })
            .collect()
    }

    #[test]
    fn full_names_go_to_the_network_that_has_the_suffix() {
        let table = Ownership::resolve(&[
            network("alpha-fox", &[], &[]),
            network("beta-owl", &[], &[]),
        ]);
        assert_eq!(
            owners(
                &table,
                &["db.alpha-fox", "DB.Beta-Owl.", "a.b.beta-owl", "db.gamma"]
            ),
            [Some(0), Some(1), Some(1), None]
        );
        assert!(table.refused().is_empty());
    }

    /// Two networks of one organization: neither gets a wildcard over both.
    #[test]
    fn a_wildcard_over_two_suffixes_is_refused() {
        let wide = network("a.corp.example", &["*.corp.example"], &[]);
        let second = network("b.corp.example", &["git.b.corp.example"], &[]);
        let held = |network: &Claims| Claims {
            held_suffix: true,
            ..network.clone()
        };
        let table = Ownership::resolve(&[held(&wide), held(&second)]);
        let wildcard = String::from("*.corp.example");
        assert_eq!(refusals(&table), [(0, wildcard.clone(), Some(1))]);
        assert!(table.has_name(1, "git.b.corp.example"));
        let table = Ownership::resolve(&[held(&second), held(&wide)]);
        assert_eq!(refusals(&table), [(1, wildcard, Some(0))]);
        // Alone it covers its own suffix.
        assert_eq!(refusals(&Ownership::resolve(&[held(&wide)])), []);
    }

    #[test]
    fn the_same_or_a_nested_suffix_stays_with_the_first_network() {
        for (first, second) in [("corp", "corp"), ("corp", "sub.corp"), ("sub.corp", "corp")] {
            let table = Ownership::resolve(&[network(first, &[], &[]), network(second, &[], &[])]);
            assert!(table.holds_suffix(0) && !table.holds_suffix(1));
            assert_eq!(
                refusals(&table),
                [(1, second.to_owned(), Some(0))],
                "{first} {second}"
            );
        }
        // Not nested: only the text ends alike.
        let table = Ownership::resolve(&[network("corp", &[], &[]), network("megacorp", &[], &[])]);
        assert!(table.holds_suffix(1));
    }

    #[test]
    fn an_earlier_network_cannot_claim_names_below_a_held_suffix() {
        let mut later = network("beta-owl", &[], &[]);
        later.held_suffix = true;
        let earlier = network("alpha-fox", &["db.beta-owl", "*.beta-owl", "beta-owl"], &[]);
        let table = Ownership::resolve(&[earlier, later]);
        assert_eq!(table.network_of_name("db.beta-owl"), Some(1));
        assert_eq!(table.network_of_name("beta-owl"), None);
        assert_eq!(table.refused().len(), 3);
    }

    #[test]
    fn a_wildcard_does_not_reach_into_the_suffix_of_another_network() {
        let mut later = network("owl.example", &[], &[]);
        later.held_suffix = true;
        let table = Ownership::resolve(&[network("alpha-fox", &["*.example"], &[]), later]);
        assert!(!table.has_name(0, "*.example"));
        assert_eq!(table.network_of_name("db.owl.example"), Some(1));
    }

    #[test]
    fn a_new_suffix_takes_no_name_from_another_network() {
        for name in ["db.corp.example", "*.corp.example", "*.example"] {
            let table = Ownership::resolve(&[
                network("alpha-fox", &[name], &[]),
                network("corp.example", &[], &[]),
            ]);
            assert!(!table.holds_suffix(1), "{name}");
            assert_eq!(table.network_of_name("db.corp.example"), Some(0), "{name}");
        }
        let mut first = network("alpha-fox", &[], &[]);
        first.control_host = String::from("latchet.corp.example");
        let table = Ownership::resolve(&[first, network("corp.example", &[], &[])]);
        assert!(!table.holds_suffix(1));
    }

    /// The system sends the lookups below a wildcard here, so a refusal would
    /// leave the programs on this device without an address of the server.
    #[test]
    fn a_wildcard_of_a_network_answers_for_the_host_of_its_own_server() {
        let mut first = network("alpha-fox", &["*.corp.example"], &[]);
        first.control_host = String::from("latchet.corp.example");
        let mut second = network("beta-owl", &[], &[]);
        second.control_host = String::from("other.corp.example");
        let outside = |table: &Ownership| -> Vec<String> {
            // Another test names an outbound proxy for the whole process.
            let hosts = table
                .outside_hosts()
                .filter(|host| host.ends_with("corp.example"));
            hosts.map(str::to_owned).collect()
        };
        let alone = Ownership::resolve(std::slice::from_ref(&first));
        assert_eq!(alone.network_of_name("latchet.corp.example"), Some(0));
        assert!(outside(&alone).is_empty());
        let both = Ownership::resolve(&[first.clone(), second]);
        assert_eq!(both.network_of_name("latchet.corp.example"), Some(0));
        assert_eq!(both.network_of_name("other.corp.example"), None);
        assert_eq!(outside(&both), ["other.corp.example"]);
        // Exactly this name is still not taken.
        first.names = vec![String::from("latchet.corp.example")];
        let exact = Ownership::resolve(&[first]);
        assert_eq!(exact.network_of_name("latchet.corp.example"), None);
        assert_eq!(outside(&exact), ["latchet.corp.example"]);
    }

    /// A cloud machine reads its credentials from there.
    #[test]
    fn only_the_first_network_routes_link_local_addresses() {
        let routes = ["169.254.169.254/32", "168.0.0.0/7", "10.1.0.0/16"];
        let table = Ownership::resolve(&[
            network("alpha-fox", &[], &[]),
            network("beta-owl", &[], &routes),
        ]);
        let owner = |text: &str| table.network_of_ipv4(text.parse().unwrap());
        assert_eq!(owner("169.254.169.254"), None);
        assert_eq!(owner("10.1.0.1"), Some(1));
        assert_eq!(table.refused().len(), 2);
        let table = Ownership::resolve(&[network("alpha-fox", &[], &routes)]);
        assert_eq!(table.refused().len(), 0);
    }

    #[test]
    fn a_changed_suffix_does_not_displace_one_in_use() {
        let mut later = network("beta-owl", &[], &[]);
        later.held_suffix = true;
        // The first network now calls itself what the second one is called.
        let table = Ownership::resolve(&[network("beta-owl", &[], &[]), later]);
        assert!(!table.holds_suffix(0) && table.holds_suffix(1));
    }

    #[test]
    fn overlapping_custom_names_stay_with_the_first_network() {
        let table = Ownership::resolve(&[
            network("alpha-fox", &["crm.example", "*.lab.example"], &[]),
            network(
                "beta-owl",
                &[
                    "crm.example",
                    "*.example",
                    "x.lab.example",
                    "*.y.lab.example",
                    "lab.example",
                    "other.example",
                ],
                &[],
            ),
        ]);
        assert_eq!(
            owners(
                &table,
                &[
                    "crm.example",
                    "x.lab.example",
                    "z.y.lab.example",
                    "lab.example",
                    "other.example",
                    "free.example"
                ]
            ),
            [Some(0), Some(0), Some(0), Some(1), Some(1), None]
        );
        assert_eq!(table.refused().len(), 4);
    }

    #[test]
    fn a_control_plane_host_belongs_to_no_other_network() {
        let mut second = network(
            "beta-owl",
            &["control.alpha-fox.example", "*.beta.example"],
            &[],
        );
        second.control_host = String::from("Control.Beta.example.");
        let table = Ownership::resolve(&[network("alpha-fox", &[], &[]), second]);
        assert_eq!(
            owners(
                &table,
                &[
                    "control.alpha-fox.example",
                    "control.beta.example",
                    "x.beta.example"
                ]
            ),
            [None, Some(1), Some(1)]
        );
        assert_eq!(
            refusals(&table),
            [(1, String::from("control.alpha-fox.example"), None)]
        );
    }

    /// The system would send the lookup of the control server here too, and
    /// the network could not connect any more.
    /// A server chooses how many labels its names have.
    #[test]
    fn names_with_many_labels_cost_no_more_than_their_length() {
        let deep = |tag: &str, count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("{}{tag}{n:05}.example", "a.".repeat(110)))
                .collect()
        };
        let (first, mut second) = (deep("x", 16_000), deep("y", 16_000));
        second.push(format!("*.{}", &first[7][20..]));
        second.push(String::from("*.free.example"));
        fn names(names: &[String]) -> Vec<&str> {
            names.iter().map(String::as_str).collect()
        }
        let started = std::time::Instant::now();
        let table = Ownership::resolve(&[
            network("alpha-fox", &names(&first), &[]),
            network("beta-owl", &names(&second), &[]),
        ]);
        // Far above what it takes, a busy machine with a debug build included.
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        assert_eq!(table.network_of_name(&first[9]), Some(0));
        assert_eq!(table.network_of_name(&second[9]), Some(1));
        assert_eq!(table.network_of_name("db.free.example"), Some(1));
        assert_eq!(table.refused().len(), 1);
        assert_eq!(table.refused()[0].owner, Some(0));
    }

    #[test]
    fn a_later_network_gets_no_name_above_an_earlier_control_plane() {
        let above = ["*.example", "alpha-fox.example", "*.alpha-fox.example"];
        let (first, wide) = (
            network("alpha-fox", &[], &[]),
            network("beta-owl", &above, &[]),
        );
        let table = Ownership::resolve(&[first.clone(), wide.clone()]);
        assert_eq!(
            refusals(&table),
            above.map(|name| (1, String::from(name), Some(0)))
        );
        // The network joined first keeps its names.
        assert_eq!(Ownership::resolve(&[wide, first]).refused(), []);
    }

    /// `_dns.db.corp` is not the name of a node, but it is private.
    #[test]
    fn every_name_below_a_suffix_belongs_to_its_network() {
        let table = Ownership::resolve(&[network("alpha-fox", &[], &[])]);
        assert_eq!(
            owners(&table, &["_x.alpha-fox", "_x.db.Alpha-Fox.", "_x.example"]),
            [Some(0), Some(0), None]
        );
    }

    #[test]
    fn a_control_plane_may_be_a_node_of_another_network() {
        let mut second = network("beta-owl", &[], &[]);
        second.control_host = String::from("hub.alpha-fox");
        let mut first = network("alpha-fox", &[], &[]);
        first.control_host = String::from("control.alpha-fox");
        first.held_suffix = true;
        let table = Ownership::resolve(&[first, second]);
        assert_eq!(
            owners(&table, &["hub.alpha-fox", "control.alpha-fox"]),
            [Some(0), Some(0)]
        );
    }

    #[test]
    fn a_refused_route_is_not_in_force_where_a_smaller_one_is() {
        let table = Ownership::resolve(&[
            network("alpha-fox", &[], &["10.9.0.0/16"]),
            network("beta-owl", &[], &["10.0.0.0/8", "10.0.0.0/16"]),
        ]);
        let holds = |text: &str| table.holds_route(1, Ipv4Cidr::parse(text).unwrap());
        assert!(holds("10.0.0.0/16"));
        assert!(!holds("10.0.0.0/8"));
    }

    #[test]
    fn overlapping_routes_stay_with_the_first_network() {
        let table = Ownership::resolve(&[
            network(
                "alpha-fox",
                &[],
                &["10.0.0.0/16", "10.0.5.0/24", "10.2.0.0/24"],
            ),
            network(
                "beta-owl",
                &[],
                &[
                    "10.0.0.0/8",
                    "10.0.5.7/32",
                    "10.1.0.0/16",
                    "198.51.100.0/24",
                ],
            ),
        ]);
        let of = |text: &str| table.network_of_ipv4(text.parse().unwrap());
        assert_eq!(of("10.0.5.7"), Some(0));
        assert_eq!(of("10.0.255.255"), Some(0));
        assert_eq!(of("10.1.0.0"), Some(1));
        assert_eq!(of("10.2.0.9"), Some(0));
        assert_eq!(of("10.3.0.1"), None);
        assert_eq!(of("198.51.100.255"), Some(1));
        assert_eq!(of("9.255.255.255"), None);
        assert_eq!(
            refusals(&table),
            [
                (1, String::from("10.0.0.0/8"), Some(0)),
                (1, String::from("10.0.5.7/32"), Some(0))
            ]
        );
    }

    #[test]
    fn an_ipv6_range_has_one_owner_and_the_local_one_none() {
        let mut networks = [
            network("a-1", &[], &[]),
            network("b-1", &[], &[]),
            network("c-1", &[], &[]),
        ];
        networks[0].overlay_v6 = Some([0xfd, 1, 2, 3, 4, 5]);
        networks[1].overlay_v6 = Some([0xfd, 1, 2, 3, 4, 5]);
        networks[2].overlay_v6 = Some(LOCAL_RESERVED_IPV6_PREFIX_BYTES);
        let table = Ownership::resolve(&networks);
        assert_eq!(
            table.network_of_ipv6("fd01:203:405::9".parse().unwrap()),
            Some(0)
        );
        assert_eq!(
            refusals(&table),
            [
                (1, String::from("ipv6"), Some(0)),
                (2, String::from("ipv6"), None)
            ]
        );
    }

    /// Whatever a network that joined last claims, the others keep what they had.
    #[test]
    fn a_later_network_never_changes_what_an_earlier_one_has() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut pick = |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % limit as u64) as usize
        };
        let labels = ["a", "b", "c-1"];
        for _ in 0..3_000 {
            let mut networks = Vec::new();
            for _ in 0..4 {
                let mut name = || {
                    let count = 1 + pick(3);
                    let parts: Vec<&str> = (0..count).map(|_| labels[pick(3)]).collect();
                    (parts.join("."), pick(3) == 0)
                };
                let suffix = name().0;
                let control_host = name().0;
                let names = (0..3)
                    .map(|_| match name() {
                        (name, true) => format!("*.{name}"),
                        (name, false) => name,
                    })
                    .collect();
                let routes = (0..3)
                    .map(|_| {
                        let prefix = 26 + pick(7) as u8;
                        let address = (pick(64) as u32) & (u32::MAX << (32 - prefix));
                        Ipv4Cidr::new(Ipv4Addr::from(0x0a00_0000 | address), prefix)
                    })
                    .collect();
                networks.push(Claims {
                    nodes: Vec::new(),
                    control_host,
                    suffix,
                    held_suffix: false,
                    names,
                    routes,
                    exit: false,
                    served: Served::default(),
                    overlay_v6: Some([0xfd, 0, 0, 0, 0, pick(3) as u8]),
                    servers: Vec::new(),
                });
            }
            let last = networks.pop().unwrap();
            let before = Ownership::resolve(&networks);
            for (index, network) in networks.iter_mut().enumerate() {
                network.held_suffix = before.holds_suffix(index);
            }
            networks.push(last);
            let after = Ownership::resolve(&networks);
            let reserved = normalize(&networks[3].control_host).unwrap();
            for one in labels {
                for two in labels {
                    for three in labels {
                        for name in [
                            one.to_owned(),
                            format!("{one}.{two}"),
                            format!("{one}.{two}.{three}"),
                        ] {
                            if let Some(owner) = before.network_of_name(&name) {
                                if name != reserved || before.suffix_owner(&name).is_some() {
                                    assert_eq!(
                                        after.network_of_name(&name),
                                        Some(owner),
                                        "{name} {networks:#?}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            for low in 0..64_u32 {
                let address = Ipv4Addr::from(0x0a00_0000 | low);
                if let Some(owner) = before.network_of_ipv4(address) {
                    assert_eq!(after.network_of_ipv4(address), Some(owner));
                }
            }
            for (prefix, owner) in &before.overlay_v6 {
                assert_eq!(after.overlay_v6.get(prefix), Some(owner));
            }
        }
    }

    #[test]
    fn a_later_network_gets_no_short_name() {
        let first = network("one-1", &["intranet"], &[]);
        let second = network(
            "two-2",
            &["db", "localhost", "*.localhost", "db.two.example"],
            &[],
        );
        let both = Ownership::resolve(&[first, second.clone()]);
        assert_eq!(both.network_of_name("intranet"), Some(0));
        assert_eq!(both.network_of_name("db.two.example"), Some(1));
        for name in ["db", "localhost", "a.localhost"] {
            assert_eq!(both.network_of_name(name), None, "{name}");
        }
        assert_eq!(both.refused().len(), 3);
        let alone = Ownership::resolve(&[second]);
        assert!(alone.refused().is_empty());
    }

    #[test]
    fn public_routes_stay_with_the_exit_in_use() {
        let networks = [
            network(
                "alpha-fox",
                &[],
                &["8.0.0.0/7", "10.1.0.0/16", "172.0.0.0/8"],
            ),
            network("beta-owl", &[], &["9.9.9.9/32"]),
        ];
        let holds = |table: &Ownership, network, cidr: &str| {
            table.holds_route(network, cidr.parse().unwrap())
        };
        let table = Ownership::resolve(&networks);
        assert!(holds(&table, 0, "8.0.0.0/7") && !holds(&table, 1, "9.9.9.9/32"));

        let table = Ownership::resolve_with_exit(&networks, Some(1));
        assert!(!holds(&table, 0, "8.0.0.0/7") && !holds(&table, 0, "172.0.0.0/8"));
        assert!(holds(&table, 0, "10.1.0.0/16") && holds(&table, 1, "9.9.9.9/32"));
        assert_eq!(table.network_of_ipv4([8, 8, 8, 8].into()), None);
        assert!(table
            .refused()
            .iter()
            .all(|it| it.why == Some(Why::Exit) && it.owner == Some(1)));

        // The exit's own routes are untouched.
        let table = Ownership::resolve_with_exit(&networks, Some(0));
        assert!(holds(&table, 0, "8.0.0.0/7"));
    }

    #[test]
    fn one_of_several_networks_gets_only_so_many_routes() {
        let many: Vec<String> = (0..MAX_SHARED_ROUTES + 50)
            .map(|index| format!("10.{}.{}.0/24", index / 256, index % 256))
            .collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let held = |table: &Ownership| {
            let routes = many.iter().map(|cidr| cidr.parse().unwrap());
            routes.filter(|cidr| table.holds_route(0, *cidr)).count()
        };
        let first = network("alpha-fox", &[], &many);
        let alone = Ownership::resolve(std::slice::from_ref(&first));
        assert_eq!(held(&alone), many.len());
        let table = Ownership::resolve(&[first, network("beta-owl", &[], &["10.200.0.0/16"])]);
        assert_eq!(held(&table), MAX_SHARED_ROUTES);
        assert!(table.holds_route(1, "10.200.0.0/16".parse().unwrap()));
        assert_eq!(table.refused().len(), 1, "one line stands for all of them");
    }

    /// A router has to reach what it carries for others by itself. A network
    /// joined later would take that away from the first one.
    #[test]
    fn what_the_device_carries_as_a_router_goes_to_no_later_network() {
        let mut first = network("one", &[], &["10.9.0.0/16"]);
        first.served = Served {
            names: vec!["db.corp.example".into(), "*.lab.example".into()],
            routes: ["10.0.0.0/16", "10.0.5.0/24", "203.0.113.0/24"]
                .map(|text| Ipv4Cidr::parse(text).unwrap())
                .to_vec(),
            exit: false,
        };
        let names = [
            "db.corp.example",
            "a.lab.example",
            "*.corp.example",
            "*.a.lab.example",
            "web.corp.example",
        ];
        let routes = [
            "10.0.2.0/24",
            "10.0.200.0/24",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "203.0.113.9/32",
            "198.51.100.0/24",
        ];
        let second = network("two", &names, &routes);
        let table = Ownership::resolve(&[first.clone(), second.clone()]);
        let refused: Vec<String> = refusals(&table).into_iter().map(|it| it.1).collect();
        assert_eq!(
            [&refused[..4], &refused[4..]],
            [
                &names[..4],
                &[
                    "10.0.2.0/24",
                    "10.0.200.0/24",
                    "10.0.0.0/8",
                    "203.0.113.9/32",
                ]
            ]
        );
        assert!(refusals(&table).iter().all(|it| it.2 == Some(0)));
        // The device reaches them itself: they are no part of the network.
        let at = |last| table.network_of_ipv4(Ipv4Addr::from(last));
        assert_eq!((at([10, 0, 2, 1]), at([10, 1, 0, 1])), (None, Some(1)));
        assert_eq!(table.network_of_name("db.corp.example"), None);

        // The network joined first keeps its routes, and a suffix is a claim
        // like the others.
        first.routes.clear();
        let table = Ownership::resolve(&[second.clone(), first.clone()]);
        assert!(refusals(&table).is_empty(), "{:?}", refusals(&table));
        let table = Ownership::resolve(&[first.clone(), network("corp.example", &[], &[])]);
        assert_eq!(refusals(&table), [(1, "corp.example".into(), Some(0))]);

        // The device is a router for the first network only.
        let networks = [network("zero", &[], &[]), first.clone(), second.clone()];
        let table = Ownership::resolve(&networks);
        assert!(refusals(&table).is_empty(), "{:?}", refusals(&table));

        // An exit node carries every public address.
        first.served.exit = true;
        let table = Ownership::resolve(&[first, network("two", &[], &routes[3..])]);
        let refused: Vec<String> = refusals(&table).into_iter().map(|it| it.1).collect();
        assert_eq!(refused, ["203.0.113.9/32", "198.51.100.0/24"]);
    }

    /// Such a name is still not one of the public internet.
    #[test]
    fn a_name_no_node_can_have_belongs_to_the_wildcard_above_it() {
        let table = Ownership::resolve(&[network("one", &["*.corp.example"], &[])]);
        assert_eq!(table.network_of_name("My_App.corp.example."), Some(0));
        assert_eq!(table.network_of_name("my_app.other.example"), None);
    }

    /// The proxy is sent a password and leads to every control server.
    #[test]
    fn a_later_network_gets_no_name_of_the_outbound_proxy() {
        let proxy = "proxy.corp-net.invalid";
        latchet_core::egress::use_proxy(proxy, []);
        let named = |suffix: &str, names: &[&str]| Claims {
            suffix: suffix.to_owned(),
            names: names.iter().map(|name| (*name).to_owned()).collect(),
            ..Claims::default()
        };
        let first = named("a.example", &["*.corp-net.invalid"]);
        for claims in [
            named("b.example", &[proxy]),
            named("b.example", &["*.corp-net.invalid"]),
            named("b.example", &["*.proxy.corp-net.invalid"]),
            named("corp-net.invalid", &[]),
        ] {
            let alone = named("a.example", &[]);
            let table = Ownership::resolve(&[alone, claims.clone()]);
            assert_eq!(table.network_of_name(proxy), None, "{claims:?}");
            assert_eq!(table.refused().len(), 1, "{claims:?}");
        }
        // The first network keeps the names around it, not the name itself.
        let table = Ownership::resolve(&[first, named("b.example", &[])]);
        assert_eq!(table.network_of_name("wiki.corp-net.invalid"), Some(0));
        assert_eq!(table.network_of_name(proxy), None);
        assert!(table.control_hosts().any(|host| host == proxy));
        // Neither may this device itself be named by a network.
        let table = Ownership::resolve(&[named("a.example", &[]), named("app.localhost", &[])]);
        assert!(!table.holds_suffix(1));
    }
}
