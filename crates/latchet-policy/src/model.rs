//! The data model of the policy engine: what selectors match against, what
//! compilation produces and what a proposal diff carries.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use latchet_proto::control::EventResult;
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::limits::{MAX_INGRESS_PER_GATEWAY, MAX_ROUTES_PER_NODE};
use latchet_proto::netmap::IngressEndpoint;
use latchet_proto::policy::{
    AllowList, NodeIdent, PolicyDocument, PortSpec, Proto, Rule, Selector, UtcTimestamp,
    DEFAULT_INGRESS_PORT_MAX, DEFAULT_INGRESS_PORT_MIN,
};
use latchet_proto::routes::{RouteIn, RouteOut, RouteTarget};

use crate::PolicyError;

/// The tag a node must carry before the server assigns public ingress to it.
///
/// The tag is granted by a join key like any other, so being able to serve a
/// public port is always an explicit operator decision.
pub const GATEWAY_TAG: &str = "gateway";

/// The parts of a registered node that policy selectors match against.
///
/// Tags are sorted and unique so that two nodes with the same grant compare the
/// same way and a suggestion over them is deterministic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// The node's public key.
    pub id: NodeId,
    /// The unique name inside the network.
    pub name: NodeName,
    /// The tags granted at registration.
    pub tags: Vec<Tag>,
    /// The ports shared with this network, for a node registered in another
    /// one; `None` for a node of this network.
    ///
    /// Only a `shared:` selector matches a node that has a scope, and whatever
    /// the rules allow is cut down to it.
    pub scope: Option<AllowList>,
}

impl NodeInfo {
    /// Builds the matching view of one node.
    pub fn new(id: NodeId, name: NodeName, mut tags: Vec<Tag>) -> Self {
        tags.sort_unstable();
        tags.dedup();
        Self {
            id,
            name,
            tags,
            scope: None,
        }
    }

    /// Builds the view of a node of another network that is shared into this
    /// one, under the name it has here.
    ///
    /// The scope is a list of single ports, at most
    /// [`latchet_proto::limits::MAX_SHARE_PORTS`] of them, so one pair never
    /// needs more allow entries than a map may carry.
    pub fn foreign(id: NodeId, name: NodeName, scope: AllowList) -> Self {
        Self {
            id,
            name,
            tags: Vec::new(),
            scope: Some(scope),
        }
    }

    /// True for a node that is shared into this network from another one.
    pub fn is_foreign(&self) -> bool {
        self.scope.is_some()
    }

    /// True when a selector applies to this node.
    pub(crate) fn matched_by(&self, selector: &Selector) -> bool {
        match selector {
            Selector::Shared(name) => self.is_foreign() && self.name == *name,
            _ => {
                !self.is_foreign()
                    && selector.matches(&NodeIdent {
                        name: &self.name,
                        tags: &self.tags,
                    })
            }
        }
    }

    /// True when a rule allows this node to reach a port on another one,
    /// before the scope of a shared destination is applied.
    pub(crate) fn may_reach(
        &self,
        destination: &NodeInfo,
        rule: &Rule,
        proto: Proto,
        port: u16,
    ) -> bool {
        rule.src.iter().any(|selector| self.matched_by(selector))
            && rule
                .dst
                .iter()
                .any(|selector| destination.matched_by(selector))
            && rule.ports.iter().any(|spec| spec.allows(proto, port))
    }

    /// True when the node carries the given tag.
    pub(crate) fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t.as_str() == tag)
    }
}

/// The registered nodes, indexed by id and by name.
///
/// Names and ids must both be unique; the server allocates them that way, and a
/// duplicate would make selector resolution ambiguous.
pub struct NodeIndex<'a> {
    nodes: &'a [NodeInfo],
    by_id: BTreeMap<NodeId, usize>,
    /// Nodes registered in this network.
    by_name: BTreeMap<&'a NodeName, usize>,
    /// Nodes shared into it. A separate index, so that no lookup of a
    /// registered node can return one of another network.
    by_shared_name: BTreeMap<&'a NodeName, usize>,
}

impl<'a> NodeIndex<'a> {
    /// Indexes the node list, rejecting duplicate ids or names.
    pub fn new(nodes: &'a [NodeInfo]) -> Result<Self, PolicyError> {
        let mut by_id: BTreeMap<NodeId, usize> = BTreeMap::new();
        let mut by_name: BTreeMap<&'a NodeName, usize> = BTreeMap::new();
        let mut by_shared_name: BTreeMap<&'a NodeName, usize> = BTreeMap::new();
        for (index, node) in nodes.iter().enumerate() {
            if let Some(previous) = by_id.insert(node.id, index) {
                return Err(PolicyError::invalid(format!(
                    "nodes {} and {} have the same public key",
                    nodes[previous].name, node.name
                )));
            }
            // A map lists both kinds together, so a name is unique over both.
            let (names, others) = if node.is_foreign() {
                (&mut by_shared_name, &by_name)
            } else {
                (&mut by_name, &by_shared_name)
            };
            let previous = others.get(&node.name).copied();
            if let Some(previous) = previous.or(names.insert(&node.name, index)) {
                return Err(PolicyError::invalid(format!(
                    "nodes {} and {} have the same name",
                    nodes[previous].name, node.name
                )));
            }
        }
        Ok(Self {
            nodes,
            by_id,
            by_name,
            by_shared_name,
        })
    }

    /// Every node.
    pub(crate) fn all(&self) -> &'a [NodeInfo] {
        self.nodes
    }

    /// Looks a node up by public key.
    pub(crate) fn by_id(&self, id: NodeId) -> Option<&'a NodeInfo> {
        self.by_id.get(&id).map(|&index| &self.nodes[index])
    }

    /// Looks a node shared into this network up by its name here.
    pub(crate) fn by_shared_name(&self, name: &NodeName) -> Option<&'a NodeInfo> {
        self.by_shared_name
            .get(name)
            .map(|&index| &self.nodes[index])
    }

    /// Looks a node registered in this network up by name.
    pub(crate) fn by_name(&self, name: &NodeName) -> Option<&'a NodeInfo> {
        self.by_name.get(name).map(|&index| &self.nodes[index])
    }

    /// Resolves a selector to the matching nodes.
    ///
    /// A node: selector naming no registered node matches nothing. Authoring
    /// rejects unknown names as typos (see `validate`); here the name belonged
    /// to a node that was removed or expired after the policy was applied, and
    /// compiling must keep working so that the removal takes effect and a
    /// corrected policy can still be proposed. A tag: selector may match
    /// nothing, because a later join key can grant it. A shared: selector
    /// matches nothing once the share has ended.
    pub fn resolve(&self, selector: &Selector) -> Result<Vec<&'a NodeInfo>, PolicyError> {
        match selector {
            Selector::Any | Selector::Tag(_) => Ok(self
                .nodes
                .iter()
                .filter(|node| node.matched_by(selector))
                .collect()),
            Selector::Node(name) => Ok(self.by_name(name).into_iter().collect()),
            Selector::Shared(name) => Ok(self.by_shared_name(name).into_iter().collect()),
        }
    }

    /// Resolves one rule's selector list to the union of the matching nodes.
    pub fn resolve_rule(&self, selectors: &[Selector]) -> Result<Vec<&'a NodeInfo>, PolicyError> {
        let mut matched: BTreeMap<NodeId, &'a NodeInfo> = BTreeMap::new();
        for selector in selectors {
            for node in self.resolve(selector)? {
                matched.insert(node.id, node);
            }
        }
        Ok(matched.into_values().collect())
    }
}

/// True when the sorted node id list contains the id.
///
/// A binary search over the sorted sets the compiler produced; every per-pair
/// answer is built from these lookups, so they must stay logarithmic.
pub(crate) fn contains_id(sorted: &[NodeId], id: NodeId) -> bool {
    sorted.binary_search(&id).is_ok()
}

/// Merges a sorted, unique list into another, keeping it sorted and unique.
fn union_sorted(into: &mut Vec<NodeId>, side: &[NodeId]) {
    if into.is_empty() {
        into.extend_from_slice(side);
        return;
    }
    let mut merged = Vec::with_capacity(into.len() + side.len());
    let (mut left, mut right) = (into.iter().peekable(), side.iter().peekable());
    loop {
        let next = match (left.peek(), right.peek()) {
            (Some(&&a), Some(&&b)) if a < b => left.next(),
            (Some(&&a), Some(&&b)) if b < a => right.next(),
            (Some(_), Some(_)) => {
                right.next();
                left.next()
            }
            (Some(_), None) => left.next(),
            (None, Some(_)) => right.next(),
            (None, None) => break,
        };
        merged.extend(next.copied());
    }
    *into = merged;
}

/// The two directions of one peer relationship, as a network map carries them.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NodeAllow {
    /// Ports the peer may reach on this node.
    pub allow_in: AllowList,
    /// Ports this node may reach on the peer.
    pub allow_out: AllowList,
}

/// One public ingress as the gateway receives it in its network map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledIngress {
    /// Ingress name, unique in the network.
    pub name: NodeName,
    /// The gateway that listens for this ingress.
    pub gateway: NodeId,
    /// TCP port the gateway listens on publicly.
    pub listen: u16,
    /// Node the connection is forwarded to.
    pub target: NodeId,
    /// TCP port on the target node.
    pub port: u16,
    /// Source networks allowed to connect.
    pub allow_cidrs: Vec<Ipv4Cidr>,
    /// UNIX seconds when the ingress expires, or null.
    pub expires_at: Option<u64>,
}

impl CompiledIngress {
    /// The wire form placed in the gateway's network map.
    pub fn to_netmap(&self) -> IngressEndpoint {
        IngressEndpoint {
            name: self.name.to_string(),
            listen: PortSpec::tcp(self.listen),
            target: self.target,
            port: PortSpec::tcp(self.port),
            allow_cidrs: self.allow_cidrs.clone(),
            expires_at: self.expires_at,
        }
    }
}

/// One compiled route: the router, the source nodes and the targets.
///
/// It keeps node ids because it is what the network map carries; a summary in
/// authored terms is derived for a diff and the admin output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRoute {
    /// Route name, unique in the network.
    pub name: String,
    /// Node that routes the connection: the first router of the route that is
    /// registered.
    pub via: NodeId,
    /// The other registered routers of the route, in order of preference.
    pub standby: Vec<NodeId>,
    /// Source nodes admitted by the route, sorted by id.
    pub sources: Vec<NodeId>,
    /// Targets the route covers, sorted.
    pub targets: Vec<RouteTarget>,
    /// Ports the route allows, canonical.
    pub ports: AllowList,
}

impl CompiledRoute {
    /// The form a source node receives.
    pub fn to_route_out(&self) -> RouteOut {
        RouteOut {
            name: self.name.clone(),
            via: self.via,
            targets: self.targets.clone(),
            ports: self.ports.clone(),
            standby: self.standby.clone(),
        }
    }

    /// The routers of the route, the preferred one first.
    pub fn routers(&self) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::once(self.via).chain(self.standby.iter().copied())
    }

    /// The form the router node receives.
    pub fn to_route_in(&self) -> RouteIn {
        RouteIn {
            name: self.name.clone(),
            src: self.sources.clone(),
            targets: self.targets.clone(),
            ports: self.ports.clone(),
        }
    }

    /// True when this route admits the source node on the port.
    pub fn admits(&self, src: NodeId, proto: Proto, port: u16) -> bool {
        self.ports.allows(proto, port) && self.sources.contains(&src)
    }
}

/// One permission group: a source node set, a destination node set and the
/// ports the rules over those sets allow, as one canonical list.
///
/// A group is what several rules collapse into when they resolve to the same
/// two node sets. Groups are the compiled unit of storage: the policy never
/// enumerates ordered node pairs, so a permissive rule over ten thousand nodes
/// costs one group instead of a hundred million pair entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleGroup {
    /// Source nodes, sorted and unique.
    pub sources: Vec<NodeId>,
    /// Destination nodes, sorted and unique.
    pub destinations: Vec<NodeId>,
    /// The ports every rule over these two sets allows, canonical.
    pub ports: AllowList,
}

/// The compiled policy: permission groups, public ingress and routes.
///
/// Nothing here enumerates ordered node pairs. A group stores the sorted node
/// sets it was resolved to, and every per-pair answer is computed on demand:
/// the union of the ports of the groups whose source side contains the source
/// and whose destination side contains the destination. The visible peer set of
/// a node is derived the same way, so the network map minimisation rule is
/// unchanged: two nodes see each other exactly when one direction allows a
/// port, or when a route relates them, because the source of a route must be
/// able to open a session to its router.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledPolicy {
    selector_inputs: BTreeMap<NodeId, NodeInfo>,
    groups: Vec<RuleGroup>,
    /// For every node, the groups it appears in on either side.
    ///
    /// A map pull starts from these indices, so the work is proportional to the
    /// groups that touch the node rather than to every group in the document.
    /// A node with no entry is denied everywhere and sees only route peers.
    node_groups: BTreeMap<NodeId, Vec<usize>>,
    ingress: BTreeMap<NodeId, Vec<CompiledIngress>>,
    routes: Vec<CompiledRoute>,
    routes_out: BTreeMap<NodeId, Vec<RouteOut>>,
    routes_in: BTreeMap<NodeId, Vec<RouteIn>>,
    route_pairs: BTreeMap<NodeId, BTreeSet<NodeId>>,
}

impl CompiledPolicy {
    /// Stores the compiled permission groups, per-gateway ingress and routes,
    /// and indexes which groups each node takes part in.
    pub(crate) fn new(
        nodes: &[NodeInfo],
        groups: Vec<RuleGroup>,
        ingress: BTreeMap<NodeId, Vec<CompiledIngress>>,
        mut routes: Vec<CompiledRoute>,
    ) -> Self {
        routes.sort_unstable_by(|left, right| left.name.cmp(&right.name));
        let mut node_groups: BTreeMap<NodeId, Vec<usize>> = BTreeMap::new();
        for (position, group) in groups.iter().enumerate() {
            let mut members: BTreeSet<NodeId> = BTreeSet::new();
            members.extend(group.sources.iter().copied());
            members.extend(group.destinations.iter().copied());
            for node in members {
                node_groups.entry(node).or_default().push(position);
            }
        }
        let mut routes_out: BTreeMap<NodeId, Vec<RouteOut>> = BTreeMap::new();
        let mut routes_in: BTreeMap<NodeId, Vec<RouteIn>> = BTreeMap::new();
        let mut route_pairs: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
        for route in &routes {
            // Every router of the route serves it, so a standby can take a
            // source's connection the moment the preferred router fails.
            for router in route.routers() {
                routes_in
                    .entry(router)
                    .or_default()
                    .push(route.to_route_in());
            }
            for source in &route.sources {
                if route.routers().any(|router| router == *source) {
                    continue;
                }
                routes_out
                    .entry(*source)
                    .or_default()
                    .push(route.to_route_out());
                for router in route.routers() {
                    route_pairs.entry(*source).or_default().insert(router);
                    route_pairs.entry(router).or_default().insert(*source);
                }
            }
        }
        Self {
            selector_inputs: nodes.iter().map(|node| (node.id, node.clone())).collect(),
            groups,
            node_groups,
            ingress,
            routes,
            routes_out,
            routes_in,
            route_pairs,
        }
    }

    /// Every node id evaluated during this compile, including denied nodes.
    pub fn covered_node_ids(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.selector_inputs.keys().copied()
    }

    /// The name and tags evaluated for this node during compilation.
    pub fn selector_input(&self, node: NodeId) -> Option<&NodeInfo> {
        self.selector_inputs.get(&node)
    }

    /// The ports one node may reach on another; empty when the pair is denied.
    ///
    /// Computed from the groups on demand: the union of the ports of every
    /// group whose source side holds the source and whose destination side
    /// holds the destination. The scan starts from the source's group index,
    /// so it visits only the groups the source takes part in. A node's access
    /// to itself is not governed by policy, so a self pair is always empty.
    pub fn allowed(&self, src: NodeId, dst: NodeId) -> AllowList {
        if src == dst {
            return AllowList::empty();
        }
        let Some(mine) = self.node_groups.get(&src) else {
            return AllowList::empty();
        };
        let mut specs: Vec<PortSpec> = Vec::new();
        for &position in mine {
            let group = &self.groups[position];
            if contains_id(&group.sources, src) && contains_id(&group.destinations, dst) {
                specs.extend_from_slice(group.ports.as_slice());
            }
        }
        if specs.is_empty() {
            return AllowList::empty();
        }
        AllowList::canonicalise(specs)
    }

    /// Every source that appears on the source side of any group, sorted.
    pub(crate) fn sources(&self) -> Vec<NodeId> {
        self.node_groups
            .keys()
            .copied()
            .filter(|&node| {
                self.groups
                    .iter()
                    .any(|group| contains_id(&group.sources, node))
            })
            .collect()
    }

    /// Iterates every allowed (destination, ports) of one source, in
    /// destination order, without building a pair table.
    ///
    /// The walk is source-major: the groups that hold the source on their
    /// source side are collected once, their destination sets are merged into
    /// one ordered candidate list, and each candidate's ports are the union of
    /// the groups that cover it. A source covered by a single group gets its
    /// ports computed once and reused for every destination in that group,
    /// which is the common shape of a broad rule and the reason this walk is
    /// linear in the pairs it emits rather than quadratic in the groups.
    pub(crate) fn pairs_of(&self, src: NodeId) -> DestinationPorts<'_> {
        let groups: Vec<usize> = self
            .node_groups
            .get(&src)
            .map(|mine| {
                mine.iter()
                    .copied()
                    .filter(|&position| contains_id(&self.groups[position].sources, src))
                    .collect()
            })
            .unwrap_or_default();
        // The destination sets are individually sorted, so their union is a
        // merge of sorted lists rather than a set build; one source's walk is
        // then linear in the destinations it reaches. The single-group case,
        // which is the shape of a broad rule, reuses the group's own list and
        // copies nothing.
        let mut destinations: Vec<NodeId> = Vec::new();
        if groups.len() == 1 {
            destinations.extend_from_slice(&self.groups[groups[0]].destinations);
            destinations.retain(|&destination| destination != src);
        } else {
            for &position in &groups {
                destinations.extend_from_slice(&self.groups[position].destinations);
            }
            destinations.sort_unstable();
            destinations.dedup();
            destinations.retain(|&destination| destination != src);
        }
        DestinationPorts {
            policy: self,
            groups,
            destinations,
            next: 0,
            ports: AllowList::empty(),
        }
    }

    /// The compiled allow list of one ordered pair, or None when denied.
    pub fn allowed_ref(&self, src: NodeId, dst: NodeId) -> Option<AllowList> {
        let allowed = self.allowed(src, dst);
        (src != dst && !allowed.is_empty()).then_some(allowed)
    }

    /// What decides which peers one node sees and with which ports.
    ///
    /// Two nodes with the same class take part in the same groups on the same
    /// sides. For every third node, the ports either may reach the other, and
    /// so its visibility, are then the same for both, which lets a map builder
    /// share peer entries between them. A node a route relates to another has
    /// no class, because route visibility is decided per pair.
    pub fn view_class(&self, node: NodeId) -> Option<Vec<(usize, bool, bool)>> {
        if self.route_pairs.contains_key(&node) {
            return None;
        }
        let groups = self.node_groups.get(&node).map_or(&[][..], Vec::as_slice);
        Some(
            groups
                .iter()
                .map(|&position| {
                    let group = &self.groups[position];
                    (
                        position,
                        contains_id(&group.sources, node),
                        contains_id(&group.destinations, node),
                    )
                })
                .collect(),
        )
    }

    /// Both directions of one peer relationship.
    pub fn peer_allow(&self, node: NodeId, peer: NodeId) -> NodeAllow {
        NodeAllow {
            allow_in: self.allowed(peer, node),
            allow_out: self.allowed(node, peer),
        }
    }

    /// Project mixed-version relay scopes without expanding policy groups into pairs.
    /// An empty vector means wildcard. A legacy witness keeps an empty mixed
    /// scope distinct from a wildcard when there are no capable destinations.
    ///
    /// A shared node is left out: no peer relay is ever planned for it, and it
    /// must not narrow what the others may use one for.
    pub fn relay_scopes(&self, capable: impl Fn(NodeId) -> bool) -> BTreeMap<NodeId, Vec<NodeId>> {
        self.relay_scopes_among(|_| true, capable)
    }

    /// [Self::relay_scopes] where a node that is not `present` needs no list:
    /// one that is offline does not make the others send explicit ones.
    pub fn relay_scopes_among(
        &self,
        present: impl Fn(NodeId) -> bool,
        capable: impl Fn(NodeId) -> bool,
    ) -> BTreeMap<NodeId, Vec<NodeId>> {
        let legacy_node = |id: &NodeId| present(*id) && !capable(*id);
        let foreign = |id: &NodeId| {
            self.selector_inputs
                .get(id)
                .is_some_and(NodeInfo::is_foreign)
        };
        let limit = latchet_proto::limits::MAX_PEER_RELAY_SCOPED_PEERS;
        let mut mixed = BTreeMap::new();
        for group in &self.groups {
            for (left, right) in [
                (&group.sources, &group.destinations),
                (&group.destinations, &group.sources),
            ] {
                if let Some(&legacy) = right.iter().find(|p| !foreign(p) && legacy_node(p)) {
                    for &id in left {
                        if !foreign(&id) && capable(id) {
                            mixed.insert(id, legacy);
                        }
                    }
                }
            }
        }
        for (&id, others) in &self.route_pairs {
            if capable(id) {
                if let Some(&legacy) = others.iter().find(|p| legacy_node(p)) {
                    mixed.insert(id, legacy);
                }
            }
        }
        if mixed.is_empty() {
            return BTreeMap::new();
        }
        let mut scopes = BTreeMap::<NodeId, BTreeSet<NodeId>>::new();
        for group in &self.groups {
            for (left, right) in [
                (&group.sources, &group.destinations),
                (&group.destinations, &group.sources),
            ] {
                let sample: Vec<_> = right
                    .iter()
                    .copied()
                    .filter(|p| !foreign(p) && present(*p) && capable(*p))
                    .take(limit + 1)
                    .collect();
                for &id in left {
                    if mixed.contains_key(&id) {
                        let peers = scopes.entry(id).or_default();
                        for &p in &sample {
                            if p != id {
                                peers.insert(p);
                                if peers.len() > limit {
                                    peers.pop_last();
                                }
                            }
                        }
                    }
                }
            }
        }
        mixed
            .into_iter()
            .map(|(id, witness)| {
                let mut peers = scopes.remove(&id).unwrap_or_default();
                if let Some(others) = self.route_pairs.get(&id) {
                    peers.extend(
                        others
                            .iter()
                            .copied()
                            .filter(|p| present(*p) && capable(*p)),
                    );
                }
                let mut out: Vec<_> = peers.into_iter().take(limit).collect();
                out.push(witness);
                (id, out)
            })
            .collect()
    }

    /// The nodes that appear in one node's map, sorted by id.
    ///
    /// A peer is visible when either direction allows a port or a route relates
    /// the two. The candidates come from the union of the opposite sides of the
    /// groups this node takes part in, plus its route relations, so the scan
    /// stays proportional to the peers the policy can actually connect this
    /// node to. The result is sorted by id, the order the pair form had.
    pub fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        // The sides are sorted and unique, so they are merged as they are: a
        // node in a single group costs one copy, never more than the node set
        // is held, and no tree of a few thousand ids is allocated per call.
        let mut peers: Vec<NodeId> = Vec::new();
        if let Some(mine) = self.node_groups.get(&node) {
            for &position in mine {
                let group = &self.groups[position];
                if contains_id(&group.sources, node) {
                    union_sorted(&mut peers, &group.destinations);
                }
                if contains_id(&group.destinations, node) {
                    union_sorted(&mut peers, &group.sources);
                }
            }
        }
        if let Some(related) = self.route_pairs.get(&node) {
            let related: Vec<NodeId> = related.iter().copied().collect();
            union_sorted(&mut peers, &related);
        }
        peers.retain(|peer| *peer != node);
        peers
    }

    /// True when a permission group relates the two nodes in either direction.
    fn pair_related(&self, a: NodeId, b: NodeId) -> bool {
        let Some(mine) = self.node_groups.get(&a) else {
            return false;
        };
        mine.iter().any(|&position| {
            let group = &self.groups[position];
            (contains_id(&group.sources, a) && contains_id(&group.destinations, b))
                || (contains_id(&group.sources, b) && contains_id(&group.destinations, a))
        })
    }

    /// True when either direction allows a port, so the nodes see each other.
    pub fn is_visible(&self, a: NodeId, b: NodeId) -> bool {
        if a == b {
            return false;
        }
        self.pair_related(a, b) || self.is_route_related(a, b)
    }

    /// The pairs the policy allows, one by one, in (source, destination)
    /// order, without building a pair table.
    ///
    /// Each group contributes its sources crossed with its destinations; a
    /// pair covered by several groups is yielded exactly once. The iterator
    /// holds no materialised table, only the group it is walking and, when a
    /// pair is shared, the groups ahead of it in order.
    /// The largest number of port entries one pair can receive from the groups.
    ///
    /// The compiler caps a single pair at the per-pair entry bound, but a
    /// caller sizing a map conservatively wants the total the document could
    /// contribute before that cap; it is a sum over the groups, never over
    /// pairs.
    pub fn groups_port_total(&self) -> usize {
        self.groups.iter().map(|group| group.ports.len()).sum()
    }

    /// True when two compiled policies allow exactly the same pairs with the
    /// same ports.
    ///
    /// A diff between structurally identical compilations cannot produce a
    /// reachability entry, so the whole pair walk is skipped. This is exact,
    /// not a heuristic: the groups are the complete compiled permission state.
    pub(crate) fn same_permissions(&self, other: &CompiledPolicy) -> bool {
        self.groups == other.groups
    }

    /// How many permission groups the policy compiled to.
    ///
    /// The count is the compiled form's own size statement: it grows with the
    /// rules and the distinct node sets they resolve to, never with the pairs
    /// those sets cover.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// The active public ingress assigned to a gateway, sorted by name.
    pub fn ingress_for(&self, gateway: NodeId) -> &[CompiledIngress] {
        self.ingress.get(&gateway).map_or(&[], Vec::as_slice)
    }

    /// Every gateway with at least one active ingress.
    pub fn ingress_map(&self) -> &BTreeMap<NodeId, Vec<CompiledIngress>> {
        &self.ingress
    }

    /// True when the node currently serves public ingress.
    pub fn is_gateway(&self, node: NodeId) -> bool {
        self.ingress.get(&node).is_some_and(|list| !list.is_empty())
    }

    /// The compiled routes, sorted by name.
    pub fn routes(&self) -> &[CompiledRoute] {
        &self.routes
    }

    /// The routes one source node may use, sorted by name.
    pub fn routes_out_for(&self, node: NodeId) -> &[RouteOut] {
        self.routes_out.get(&node).map_or(&[], Vec::as_slice)
    }

    /// The routes one router node serves, sorted by name.
    pub fn routes_in_for(&self, node: NodeId) -> &[RouteIn] {
        self.routes_in.get(&node).map_or(&[], Vec::as_slice)
    }

    /// True when a route connects the two nodes, so each must see the other.
    pub fn is_route_related(&self, a: NodeId, b: NodeId) -> bool {
        self.route_pairs
            .get(&a)
            .is_some_and(|related| related.contains(&b))
    }

    /// Rejects a node whose compiled route list would exceed the map bound.
    pub fn check_route_limits(&self) -> Result<(), crate::PolicyError> {
        for (node, routes) in &self.routes_out {
            if routes.len() > MAX_ROUTES_PER_NODE {
                return Err(crate::PolicyError::invalid(format!(
                    "one node has {} routes to use, the limit is {MAX_ROUTES_PER_NODE}",
                    routes.len()
                )));
            }
            let _ = node;
        }
        for routes in self.routes_in.values() {
            if routes.len() > MAX_ROUTES_PER_NODE {
                return Err(crate::PolicyError::invalid(format!(
                    "one router serves {} routes, the limit is {MAX_ROUTES_PER_NODE}",
                    routes.len()
                )));
            }
        }
        Ok(())
    }
}

/// The ports of one walked pair: borrowed when a single group covers it,
/// owned when several groups had to be unioned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortsOf<'a> {
    /// One group covers the pair; its compiled list, by reference.
    One(&'a AllowList),
    /// Several groups cover the pair; their canonical union.
    Many(AllowList),
}

impl PortsOf<'_> {
    /// The ports as a reference, whatever shape they came in.
    pub(crate) fn as_allow_list(&self) -> &AllowList {
        match self {
            PortsOf::One(list) => list,
            PortsOf::Many(list) => list,
        }
    }
}

/// The destinations one source may reach, with the ports of each pair.
///
/// Built by [CompiledPolicy::pairs_of]; the ports are computed on demand and
/// are borrowed from the covering group whenever one group suffices, so the
/// walk of a broad rule allocates nothing per pair.
pub(crate) struct DestinationPorts<'a> {
    policy: &'a CompiledPolicy,
    /// The groups whose source side holds the source.
    groups: Vec<usize>,
    /// The union of those groups' destination sides, ordered.
    destinations: Vec<NodeId>,
    next: usize,
    /// The union last computed, for the destinations covered by several groups.
    ports: AllowList,
}

impl<'a> Iterator for DestinationPorts<'a> {
    type Item = (NodeId, PortsOf<'a>);

    fn next(&mut self) -> Option<Self::Item> {
        while self.next < self.destinations.len() {
            let destination = self.destinations[self.next];
            self.next += 1;
            let mut single: Option<usize> = None;
            let mut multiple = false;
            for &position in &self.groups {
                if contains_id(&self.policy.groups[position].destinations, destination) {
                    if single.is_some() {
                        multiple = true;
                        break;
                    }
                    single = Some(position);
                }
            }
            let Some(position) = single else {
                continue;
            };
            if !multiple {
                // The fast path of a broad rule: one group covers the pair, so
                // its ports are the answer by reference and the walk of this
                // source allocates nothing per pair.
                return Some((
                    destination,
                    PortsOf::One(&self.policy.groups[position].ports),
                ));
            }
            let mut specs: Vec<PortSpec> = Vec::new();
            for &other in &self.groups {
                if contains_id(&self.policy.groups[other].destinations, destination) {
                    specs.extend_from_slice(self.policy.groups[other].ports.as_slice());
                }
            }
            self.ports = AllowList::canonicalise(specs);
            return Some((destination, PortsOf::Many(self.ports.clone())));
        }
        None
    }
}

/// One reachable relation, canonically one port range per entry.
///
/// The text and JSON forms name nodes by name, so a diff in a stored proposal
/// stays readable and does not depend on addresses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ReachEntry {
    /// Source node name.
    pub src: NodeName,
    /// Destination node name.
    pub dst: NodeName,
    /// Transport protocol.
    pub proto: Proto,
    /// Inclusive lower port bound.
    pub lo: u16,
    /// Inclusive upper port bound.
    pub hi: u16,
}

impl ReachEntry {
    /// Builds one range entry.
    pub(crate) fn new(src: &NodeName, dst: &NodeName, proto: Proto, lo: u16, hi: u16) -> Self {
        Self {
            src: src.clone(),
            dst: dst.clone(),
            proto,
            lo,
            hi,
        }
    }
}

impl fmt::Display for ReachEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let spec = match self.proto {
            Proto::Tcp => PortSpec::Tcp {
                lo: self.lo,
                hi: self.hi,
            },
            Proto::Udp => PortSpec::Udp {
                lo: self.lo,
                hi: self.hi,
            },
        };
        write!(f, "{} -> {} : {}", self.src, self.dst, spec)
    }
}

/// Every reachable source to destination port relation, in canonical order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReachSet {
    entries: Vec<ReachEntry>,
}

impl ReachSet {
    /// Builds the set from arbitrary entries, sorting and de-duplicating them.
    pub(crate) fn from_entries(mut entries: Vec<ReachEntry>) -> Self {
        entries.sort_unstable();
        entries.dedup();
        Self { entries }
    }

    /// The canonical entries, sorted by source, destination, protocol and port.
    pub fn entries(&self) -> &[ReachEntry] {
        &self.entries
    }

    /// True when nothing is reachable.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the exact entry is present.
    pub fn contains(&self, entry: &ReachEntry) -> bool {
        self.entries.binary_search(entry).is_ok()
    }

    /// One human readable line per entry.
    pub fn lines(&self) -> Vec<String> {
        self.entries.iter().map(ToString::to_string).collect()
    }

    /// The whole set as one text block, one relation per line.
    pub fn to_text(&self) -> String {
        self.lines().join("\n")
    }
}

/// One public ingress in the authored terms a diff and the admin output show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressSummary {
    /// Ingress name, unique in the network.
    pub name: NodeName,
    /// Gateway node name.
    pub gateway: NodeName,
    /// TCP port the gateway listens on publicly.
    pub listen: u16,
    /// Target node name.
    pub target: NodeName,
    /// TCP port on the target node.
    pub port: u16,
    /// Source networks allowed to connect.
    pub allow_cidrs: Vec<Ipv4Cidr>,
    /// UNIX seconds when the ingress expires, or null.
    pub expires_at: Option<u64>,
}

impl fmt::Display for IngressSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cidrs = self
            .allow_cidrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        write!(
            f,
            "{}: {} tcp:{} -> {} tcp:{}, allow {}",
            self.name, self.gateway, self.listen, self.target, self.port, cidrs
        )?;
        if let Some(expires) = self.expires_at {
            write!(f, ", expires {}", UtcTimestamp::from_unix(expires))?;
        }
        Ok(())
    }
}

/// One route in the authored terms a diff and the admin output show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSummary {
    /// Route name, unique in the network.
    pub name: String,
    /// Router node name, the preferred router.
    pub via: NodeName,
    /// The other router node names, in order of preference.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<NodeName>,
    /// Source node names, sorted. Empty while no node matches the src of the
    /// route; the first one that does gets the route.
    pub sources: Vec<NodeName>,
    /// Targets the route covers, sorted.
    pub targets: Vec<RouteTarget>,
    /// Ports the route allows, canonical.
    pub ports: AllowList,
}

impl fmt::Display for RouteSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let targets = self
            .targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let sources = self
            .sources
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let sources = if sources.is_empty() {
            "no node yet"
        } else {
            sources.as_str()
        };
        let ports = self
            .ports
            .as_slice()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        write!(f, "{}: {}", self.name, self.via)?;
        for standby in &self.standby {
            write!(f, ", {standby}")?;
        }
        write!(f, " -> {targets}, src {sources}, ports {ports}")
    }
}

/// One route that exists in both documents with different fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteChange {
    /// Route name, unique in the network.
    pub name: String,
    /// The route as the effective policy has it.
    pub before: RouteSummary,
    /// The route as the proposed document has it.
    pub after: RouteSummary,
}

impl fmt::Display for RouteChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} => {}", self.name, self.before, self.after)
    }
}

/// One ingress that exists in both documents with different fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressChange {
    /// Ingress name, unique in the network.
    pub name: NodeName,
    /// The ingress as the effective policy has it.
    pub before: IngressSummary,
    /// The ingress as the proposed document has it.
    pub after: IngressSummary,
}

impl fmt::Display for IngressChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} => {}", self.name, self.before, self.after)
    }
}

/// The reachability and public ingress difference between two documents.
///
/// It is stored in a proposal, so it must serialise, clone and compare
/// deterministically. Reachability is expressed as canonical port ranges, never
/// as one entry per port.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiff {
    /// Relations the proposed document adds.
    pub added: Vec<ReachEntry>,
    /// Relations the proposed document removes.
    pub removed: Vec<ReachEntry>,
    /// Public ingress the proposed document adds.
    pub endpoints_added: Vec<IngressSummary>,
    /// Public ingress the proposed document removes.
    pub endpoints_removed: Vec<IngressSummary>,
    /// Public ingress present in both with different fields.
    pub endpoints_changed: Vec<IngressChange>,
    /// Routes the proposed document adds.
    pub routes_added: Vec<RouteSummary>,
    /// Routes the proposed document removes.
    pub routes_removed: Vec<RouteSummary>,
    /// Routes present in both with different fields.
    pub routes_changed: Vec<RouteChange>,
    /// True when the proposal makes anything reachable that was not before.
    pub widening: bool,
}

impl PolicyDiff {
    /// True when the proposal changes nothing.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.endpoints_added.is_empty()
            && self.endpoints_removed.is_empty()
            && self.endpoints_changed.is_empty()
            && self.routes_added.is_empty()
            && self.routes_removed.is_empty()
            && self.routes_changed.is_empty()
    }

    /// Why the proposal is flagged as widening, for the approval prompt.
    pub fn widening_reason(&self) -> Option<String> {
        if !self.widening {
            return None;
        }
        let mut parts = Vec::new();
        if !self.added.is_empty() {
            parts.push(format!("{} new reachable port ranges", self.added.len()));
        }
        if !self.endpoints_added.is_empty() {
            parts.push(format!(
                "{} public ingress added",
                self.endpoints_added.len()
            ));
        }
        if !self.endpoints_removed.is_empty() {
            parts.push(format!(
                "{} public ingress removed",
                self.endpoints_removed.len()
            ));
        }
        if !self.endpoints_changed.is_empty() {
            parts.push(format!(
                "{} public ingress changed",
                self.endpoints_changed.len()
            ));
        }
        if !self.routes_added.is_empty() {
            parts.push(format!("{} routes added", self.routes_added.len()));
        }
        if !self.routes_changed.is_empty() {
            parts.push(format!("{} routes changed", self.routes_changed.len()));
        }
        if parts.is_empty() {
            parts.push("it also covers nodes that have not joined yet".to_owned());
        }
        Some(parts.join(", "))
    }

    /// The whole difference as one text block, one change per line.
    pub fn to_text(&self) -> String {
        let mut lines = Vec::new();
        lines.extend(self.added.iter().map(|entry| format!("+ {entry}")));
        lines.extend(self.removed.iter().map(|entry| format!("- {entry}")));
        lines.extend(
            self.endpoints_added
                .iter()
                .map(|entry| format!("+ ingress {entry}")),
        );
        lines.extend(
            self.endpoints_removed
                .iter()
                .map(|entry| format!("- ingress {entry}")),
        );
        lines.extend(
            self.endpoints_changed
                .iter()
                .map(|change| format!("~ ingress {change}")),
        );
        lines.extend(
            self.routes_added
                .iter()
                .map(|entry| format!("+ route {entry}")),
        );
        lines.extend(
            self.routes_removed
                .iter()
                .map(|entry| format!("- route {entry}")),
        );
        lines.extend(
            self.routes_changed
                .iter()
                .map(|change| format!("~ route {change}")),
        );
        match self.widening_reason() {
            Some(reason) => lines.push(format!("widening: yes ({reason})")),
            None => lines.push("widening: no".to_owned()),
        }
        lines.join("\n")
    }
}

/// One route the queried source may use, as the explanation lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteExplain {
    /// Route name.
    pub name: String,
    /// Router node name, the preferred router.
    pub via: NodeName,
    /// The other router node names, in order of preference.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<NodeName>,
    /// Targets the route covers, as authored.
    pub targets: Vec<RouteTarget>,
    /// Ports the route allows, as authored.
    pub ports: Vec<PortSpec>,
    /// True when the queried port is one the route allows.
    pub port_allowed: bool,
}

impl fmt::Display for RouteExplain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let targets = self
            .targets
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let ports = self
            .ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let state = if self.port_allowed {
            "allows"
        } else {
            "does not allow"
        };
        write!(f, "{} via {}", self.name, self.via)?;
        for standby in &self.standby {
            write!(f, ", {standby}")?;
        }
        write!(f, " -> {targets} ports {ports} ({state} this port)")
    }
}

/// Why the engine allows or denies one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explanation {
    /// True when a rule allows the triple.
    pub allowed: bool,
    /// Zero-based index of the first matching rule.
    pub rule: Option<usize>,
    /// Whether the destination publishes the port; null when unknown or when
    /// the destination side of the query names no single node.
    pub published: Option<bool>,
    /// Routes the queried source may use, whether or not they allow the port.
    pub routes: Vec<RouteExplain>,
    /// What the operator can do next.
    pub hint: String,
}

impl Explanation {
    /// The stable reason token: rule, route or default_deny.
    pub fn reason(&self) -> &'static str {
        if self.rule.is_some() {
            "rule"
        } else if self.allowed {
            "route"
        } else {
            "default_deny"
        }
    }
}

/// One non-fatal finding a proposal carries for the reviewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyWarning {
    /// The kind of finding, stable across versions.
    pub kind: WarningKind,
    /// The finding in one sentence.
    pub message: String,
}

impl PolicyWarning {
    /// A tag no registered node carries; a later join key may grant it.
    pub(crate) fn unused_tag(tag: &Tag) -> Self {
        Self {
            kind: WarningKind::UnusedTag,
            message: format!("no registered node carries tag {tag}"),
        }
    }

    /// A public ingress whose expiry has already passed.
    pub(crate) fn expired_ingress(name: &NodeName, expires: u64) -> Self {
        Self {
            kind: WarningKind::ExpiredIngress,
            message: format!(
                "public ingress {name} expired at {} and is not compiled into any map",
                UtcTimestamp::from_unix(expires)
            ),
        }
    }
}

/// The kinds of non-fatal policy findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningKind {
    /// A tag selector matches no registered node.
    UnusedTag,
    /// A public ingress has already expired.
    ExpiredIngress,
}

/// What a validation run found: it either failed, or it passed with warnings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validation {
    /// Non-fatal findings, in document order.
    pub warnings: Vec<PolicyWarning>,
}

/// What only the server knows about a document: the public ingress port range
/// it is configured with and the shares that are no longer active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyLimits {
    /// Smallest port a public ingress may listen on.
    pub ingress_port_min: u16,
    /// Largest port a public ingress may listen on.
    pub ingress_port_max: u16,
    /// Names of nodes that were shared into this network and are not now.
    ///
    /// A document may keep naming them, so that the end of a share never
    /// blocks a later policy change.
    pub inactive_shares: BTreeSet<NodeName>,
    /// Names of nodes that are gone and that the document may still name; see
    /// [`keep_removed`](Self::keep_removed).
    pub removed_nodes: BTreeSet<NodeName>,
}

impl PolicyLimits {
    /// Builds a range, rejecting an empty or inverted one.
    pub fn new(min: u16, max: u16) -> Result<Self, PolicyError> {
        if min == 0 || min > max {
            return Err(PolicyError::invalid(format!(
                "public ingress port range must be 1..=65535 with min <= max, got {min}..={max}"
            )));
        }
        Ok(Self {
            ingress_port_min: min,
            ingress_port_max: max,
            inactive_shares: BTreeSet::new(),
            removed_nodes: BTreeSet::new(),
        })
    }

    /// Lets a document keep the names in `current`, the policy in force, that
    /// none of `nodes` has any more.
    ///
    /// Such a name matches nothing. Refusing it would block every other change
    /// until all of them are gone at once. A name `current` does not have is
    /// still refused, as a typo.
    pub fn keep_removed(&mut self, current: &PolicyDocument, nodes: &[NodeInfo]) {
        // `node:` never names a node of another network.
        let own = nodes.iter().filter(|node| !node.is_foreign());
        let present: BTreeSet<&NodeName> = own.map(|node| &node.name).collect();
        let named = node_names(current);
        self.removed_nodes = named.difference(&present).copied().cloned().collect();
    }

    /// The largest number of ingress entries one gateway may serve.
    pub(crate) fn max_ingress_per_gateway(&self) -> usize {
        MAX_INGRESS_PER_GATEWAY
    }
}

impl Default for PolicyLimits {
    fn default() -> Self {
        Self {
            ingress_port_min: DEFAULT_INGRESS_PORT_MIN,
            ingress_port_max: DEFAULT_INGRESS_PORT_MAX,
            inactive_shares: BTreeSet::new(),
            removed_nodes: BTreeSet::new(),
        }
    }
}

/// Every name a policy document gives in a `node:` selector.
pub fn node_names(document: &PolicyDocument) -> BTreeSet<&NodeName> {
    let rules = document
        .rules
        .iter()
        .flat_map(|rule| rule.src.iter().chain(&rule.dst));
    let tests = document
        .tests
        .iter()
        .flat_map(|test| [&test.src, &test.dst]);
    let routes = document
        .routes
        .iter()
        .flat_map(|route| route.src.iter().chain(route.via.as_slice()));
    let endpoints = document
        .endpoints
        .iter()
        .flat_map(|endpoint| [&endpoint.gateway, &endpoint.target]);
    rules
        .chain(tests)
        .chain(routes)
        .chain(endpoints)
        .filter_map(|selector| match selector {
            Selector::Node(name) => Some(name),
            _ => None,
        })
        .collect()
}

/// One connection attempt a node reported, aggregated over a window.
///
/// The engine only uses the outcome and the triple; a caller that stores
/// counters adapts its own record into this shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedAccess {
    /// The node that initiated the connection.
    pub src: NodeId,
    /// The node that was dialled.
    pub dst: NodeId,
    /// Transport protocol.
    pub proto: Proto,
    /// Port.
    pub port: u16,
    /// What happened.
    pub result: EventResult,
}

impl ObservedAccess {
    /// Builds one observed access.
    pub fn new(src: NodeId, dst: NodeId, proto: Proto, port: u16, result: EventResult) -> Self {
        Self {
            src,
            dst,
            proto,
            port,
            result,
        }
    }
}
