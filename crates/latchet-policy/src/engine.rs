//! Compilation, reachability, diffs, self tests and the first-run document.
//!
//! Compilation is a pure function of the document and the registered nodes, so
//! the same inputs always produce a byte-identical map. Reachability and diffs
//! are derived from the same compiled pair table, which means a proposal diff
//! always describes exactly what the maps would change.

use std::collections::{BTreeMap, BTreeSet};

use latchet_proto::identity::{NodeId, NodeName};
use latchet_proto::limits::{MAX_ALLOW_ENTRIES, MAX_INGRESS_PER_GATEWAY};
use latchet_proto::policy::{
    AllowList, Expect, PolicyDocument, PolicyTest, PortSpec, Proto, RouteSpec, Rule, Selector,
};
use latchet_proto::routes::{targets_cover, RouteTarget};

use crate::model::{
    contains_id, CompiledIngress, CompiledPolicy, CompiledRoute, IngressChange, IngressSummary,
    NodeIndex, NodeInfo, PolicyDiff, PortsOf, ReachEntry, ReachSet, RouteChange, RouteSummary,
    RuleGroup, GATEWAY_TAG,
};
use crate::ranges::PortRanges;
use crate::validate::{is_single_port, is_single_tcp_port};
use crate::PolicyError;

/// Largest number of entries one proposal diff may contain.
///
/// A diff is shown to a human before it is applied; an unbounded one could not
/// be reviewed, so a change that large has to be split into smaller proposals.
pub const MAX_DIFF_ENTRIES: usize = 100_000;

/// Compiles a document into permission groups and per-gateway ingress.
///
/// The compiled form never enumerates ordered node pairs: rules that resolve to
/// the same two node sets become one group holding the sorted source set, the
/// sorted destination set and the canonical union of their ports, and every
/// per-pair answer is derived from the groups on demand. Public ingress
/// contributes exactly one implicit permission per active entry, gateway to
/// target on the target port, as its own group. A group whose port union would
/// exceed the per-pair entry bound is rejected, exactly as the pair form was.
/// A shared destination always forms a group of its own, because its ports are
/// cut down to what is shared.
pub fn compile(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    now_unix: u64,
) -> Result<CompiledPolicy, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    let mut grouped: BTreeMap<(Vec<NodeId>, Vec<NodeId>), Vec<PortSpec>> = BTreeMap::new();
    for rule in &document.rules {
        let sources = index.resolve_rule(&rule.src)?;
        let (shared, destinations): (Vec<_>, Vec<_>) = index
            .resolve_rule(&rule.dst)?
            .into_iter()
            .partition(|node| node.is_foreign());
        if sources.is_empty() {
            continue;
        }
        let sources: Vec<NodeId> = sources.iter().map(|node| node.id).collect();
        for node in shared {
            grouped
                .entry((sources.clone(), vec![node.id]))
                .or_default()
                .extend_from_slice(&rule.ports);
        }
        if destinations.is_empty() {
            continue;
        }
        let key = (sources, destinations.iter().map(|node| node.id).collect());
        grouped
            .entry(key)
            .or_default()
            .extend_from_slice(&rule.ports);
    }
    let ingress = compile_ingress(document, &index, now_unix)?;
    for entries in ingress.values() {
        for entry in entries {
            if entry.gateway == entry.target {
                continue;
            }
            grouped
                .entry((vec![entry.gateway], vec![entry.target]))
                .or_default()
                .push(PortSpec::tcp(entry.port));
        }
    }
    let routes = compile_routes(document, &index)?;
    let mut groups = Vec::with_capacity(grouped.len());
    for ((sources, destinations), specs) in grouped {
        let mut ports = AllowList::canonicalise(specs);
        let scope = match destinations.as_slice() {
            [only] => index.by_id(*only).and_then(|node| node.scope.as_ref()),
            _ => None,
        };
        if let Some(scope) = scope {
            ports = PortRanges::from_allow_list(Some(&ports))
                .intersect(&PortRanges::from_allow_list(Some(scope)))
                .to_allow_list();
        }
        if ports.is_empty() {
            continue;
        }
        // The per-pair entry bound is enforced on the union of the groups that
        // share a pair, which is what the pair form used to check: a pair the
        // groups would allow with more ranges than the bound is refused with
        // the same message. The scan is over the pairs the groups cover, never
        // over the whole node set.
        let over_pair = if scope.is_some() {
            // However many groups cover the pair, their union stays inside the
            // scope, which is far below the bound.
            None
        } else if ports.len() > MAX_ALLOW_ENTRIES {
            first_self_pair(&sources, &destinations)
        } else {
            first_pair_over_bound(&sources, &destinations, &groups)
        };
        if let Some((src, dst)) = over_pair {
            let source_name = name_of(&index, src)?;
            let destination_name = name_of(&index, dst)?;
            return Err(PolicyError::invalid(format!(
                "{source_name} -> {destination_name} compiles to more than {MAX_ALLOW_ENTRIES} port ranges; merge the rules into larger ranges"
            )));
        }
        groups.push(RuleGroup {
            sources,
            destinations,
            ports,
        });
    }
    let compiled = CompiledPolicy::new(nodes, groups, ingress, routes);
    compiled.check_route_limits()?;
    Ok(compiled)
}

/// The first non-self pair of two node sets, for the message of a group whose
/// own port list already exceeds the per-pair entry bound.
fn first_self_pair(sources: &[NodeId], destinations: &[NodeId]) -> Option<(NodeId, NodeId)> {
    for &source in sources {
        for &destination in destinations {
            if source != destination {
                return Some((source, destination));
            }
        }
    }
    None
}

/// One pair whose accumulated ports would exceed the per-pair entry bound.
///
/// The candidate pairs of a new group are its own sources crossed with its own
/// destinations, intersected with the groups stored so far: a pair only exceeds
/// the bound when several groups overlap on it, so the check visits each such
/// pair once and stops at the first violation. A single group alone cannot
/// exceed the bound because its ports are already canonical.
fn first_pair_over_bound(
    sources: &[NodeId],
    destinations: &[NodeId],
    stored: &[RuleGroup],
) -> Option<(NodeId, NodeId)> {
    for &source in sources {
        for &destination in destinations {
            if source == destination {
                // A node's access to its own services is not governed by
                // policy, so a self pair never appears in a map.
                continue;
            }
            let mut total = 0usize;
            let mut over = false;
            for group in stored {
                if contains_id(&group.sources, source)
                    && contains_id(&group.destinations, destination)
                {
                    total += group.ports.len();
                    if total > MAX_ALLOW_ENTRIES {
                        over = true;
                        break;
                    }
                }
            }
            if over {
                return Some((source, destination));
            }
        }
    }
    None
}

/// Refuses a route whose src names one of its own routers.
///
/// Only a node:<name> selector is a mistake here. `*` and tags match a router
/// by accident, for example when the whole network uses one exit, and the
/// compiler leaves it out of the sources.
pub(crate) fn refuse_router_as_source(
    route: &RouteSpec,
    routers: &[&NodeInfo],
) -> Result<(), PolicyError> {
    let named = routers.iter().find(|router| {
        route
            .src
            .iter()
            .any(|selector| matches!(selector, Selector::Node(name) if *name == router.name))
    });
    match named {
        Some(router) => Err(PolicyError::invalid(format!(
            "route {} would route node {} through itself",
            route.name, router.name
        ))),
        None => Ok(()),
    }
}

/// Compiles the routes of a document for every registered node.
///
/// A route is compiled as one entry: the router node, the source nodes that match
/// its src selectors and the target list. A route whose src matches no node is
/// left out (a document must be proposable before the first node with that tag
/// joins). The routers of a route are never among its sources, because a node
/// routed through itself could only loop: `*` and tags skip them, and a src that
/// names one of them is refused.
pub fn compile_routes(
    document: &PolicyDocument,
    index: &NodeIndex<'_>,
) -> Result<Vec<CompiledRoute>, PolicyError> {
    let mut routes = Vec::with_capacity(document.routes.len());
    for spec in &document.routes {
        // A router that was removed or expired after the policy was applied is
        // skipped: the next registered router takes its place, and a route
        // with none left carries no traffic until a new policy names a router.
        let mut routers = Vec::with_capacity(spec.via.as_slice().len());
        for selector in spec.via.as_slice() {
            let Selector::Node(name) = selector else {
                return Err(PolicyError::invalid(format!(
                    "route {} via must be a node:<name> selector",
                    spec.name
                )));
            };
            if let Some(router) = index.by_name(name) {
                routers.push(router);
            }
        }
        let Some(via) = routers.first().copied() else {
            continue;
        };
        refuse_router_as_source(spec, &routers)?;
        let sources: Vec<NodeId> = index
            .resolve_rule(&spec.src)?
            .into_iter()
            .map(|node| node.id)
            .filter(|id| routers.iter().all(|router| router.id != *id))
            .collect();
        if sources.is_empty() {
            continue;
        }
        let mut targets: Vec<RouteTarget> = spec.targets.clone();
        targets.sort_unstable();
        targets.dedup();
        let ports = AllowList::canonicalise(spec.ports.clone());
        if ports.is_empty() {
            continue;
        }
        routes.push(CompiledRoute {
            name: spec.name.clone(),
            via: via.id,
            standby: routers[1..].iter().map(|router| router.id).collect(),
            sources,
            targets,
            ports,
        });
    }
    routes.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(routes)
}

/// Compiles the public ingress of a document for the gateways that carry it.
///
/// Expired entries are left out, so a gateway closes the listener on the next
/// map refresh without any separate reaping step.
pub fn compile_ingress(
    document: &PolicyDocument,
    index: &NodeIndex<'_>,
    now_unix: u64,
) -> Result<BTreeMap<NodeId, Vec<CompiledIngress>>, PolicyError> {
    let mut per_gateway: BTreeMap<NodeId, Vec<CompiledIngress>> = BTreeMap::new();
    for endpoint in &document.endpoints {
        let expires_at = endpoint.expires_at.map(|timestamp| timestamp.unix());
        if expires_at.is_some_and(|expires| expires <= now_unix) {
            continue;
        }
        let gateway = match &endpoint.gateway {
            // A gateway removed or expired after the policy was applied leaves
            // the ingress inactive; it never moves to another node.
            Selector::Node(name) => match index.by_name(name) {
                Some(node) => node,
                None => continue,
            },
            _ => {
                return Err(PolicyError::endpoint(format!(
                    "public ingress {} gateway must be a node:<name> selector",
                    endpoint.name
                )))
            }
        };
        if !gateway.has_tag(GATEWAY_TAG) {
            return Err(PolicyError::endpoint(format!(
                "public ingress {} gateway {} does not carry the {GATEWAY_TAG} tag",
                endpoint.name, gateway.name
            )));
        }
        let target = match &endpoint.target {
            // A target removed or expired after the policy was applied leaves
            // the ingress inactive; it never moves to another node.
            Selector::Node(name) => match index.by_name(name) {
                Some(node) => node,
                None => continue,
            },
            _ => {
                return Err(PolicyError::endpoint(format!(
                    "public ingress {} target must be a node:<name> selector",
                    endpoint.name
                )))
            }
        };
        if gateway.id == target.id {
            return Err(PolicyError::endpoint(format!(
                "public ingress {} targets its own gateway node {}",
                endpoint.name, gateway.name
            )));
        }
        let listen = single_tcp_port(endpoint.listen).ok_or_else(|| {
            PolicyError::endpoint(format!(
                "public ingress {} listen must be one tcp:<port>",
                endpoint.name
            ))
        })?;
        let port = single_tcp_port(endpoint.port).ok_or_else(|| {
            PolicyError::endpoint(format!(
                "public ingress {} port must be one tcp:<port>",
                endpoint.name
            ))
        })?;
        per_gateway
            .entry(gateway.id)
            .or_default()
            .push(CompiledIngress {
                name: endpoint.name.clone(),
                gateway: gateway.id,
                listen,
                target: target.id,
                port,
                allow_cidrs: endpoint.allow_cidrs.clone(),
                expires_at,
            });
    }
    for entries in per_gateway.values_mut() {
        if entries.len() > MAX_INGRESS_PER_GATEWAY {
            return Err(PolicyError::endpoint(format!(
                "a gateway serves {} public ingress entries, the limit is {MAX_INGRESS_PER_GATEWAY}",
                entries.len()
            )));
        }
        entries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    }
    Ok(per_gateway)
}

/// Every allowed source to destination port relation, as canonical ranges.
///
/// The pairs are walked group by group and never stored as a table: each pair
/// is visited once, its ports are computed from the groups that cover it, and
/// only the resulting entries are collected.
pub fn reachability(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    now_unix: u64,
) -> Result<ReachSet, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    let compiled = compile(document, nodes, now_unix)?;
    let mut entries = Vec::new();
    // Source-major walk: one source's groups are collected once and its
    // destinations are walked in order, so no pair table is built and each
    // distinct port union is computed once.
    for source in compiled.sources() {
        let source_name = name_of(&index, source)?;
        for (destination, ports) in compiled.pairs_of(source) {
            let allow = ports.as_allow_list();
            if allow.is_empty() {
                continue;
            }
            let destination_name = name_of(&index, destination)?;
            for (proto, lo, hi) in PortRanges::from_allow_list(Some(allow)).entries() {
                entries.push(ReachEntry::new(
                    source_name,
                    destination_name,
                    proto,
                    lo,
                    hi,
                ));
            }
        }
    }
    Ok(ReachSet::from_entries(entries))
}

/// The deterministic difference between two documents over the registered nodes.
///
/// Reachability is subtracted as range sets, so an added and a removed range
/// produce one entry each instead of one entry per port. Any ingress added,
/// removed or changed counts as widening: a public listener appearing or
/// changing is exactly what a reviewer must notice.
pub fn diff(
    before: &PolicyDocument,
    after: &PolicyDocument,
    nodes: &[NodeInfo],
    now_unix: u64,
) -> Result<PolicyDiff, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    let before = compile(before, nodes, now_unix)?;
    let after = compile(after, nodes, now_unix)?;
    // The pairs are streamed source by source: for each source either document
    // mentions, the two destination walks are merged online in destination
    // order, so no pair table is ever materialised and the resulting entries
    // keep the (source, destination) order the pair table used to produce.
    // Structurally identical compilations differ nowhere, so their walk is
    // skipped outright.
    let mut added = Vec::new();
    let mut removed = Vec::new();
    if !before.same_permissions(&after) {
        for source in merged_sources(&before, &after) {
            // The overwhelmingly common pair is unchanged: both sides compile to
            // the same list, so no entry is produced and the names are never
            // resolved. Everything past this point only runs for a pair that
            // actually moved.
            let mut old_pairs = before.pairs_of(source).peekable();
            let mut new_pairs = after.pairs_of(source).peekable();
            let mut source_name: Option<&NodeName> = None;
            loop {
                let next = match (old_pairs.peek(), new_pairs.peek()) {
                    (None, None) => break,
                    (Some((destination, _)), None) => Some((*destination, true)),
                    (None, Some((destination, _))) => Some((*destination, false)),
                    (Some((old_dst, _)), Some((new_dst, _))) => {
                        // The old side leads when both walks sit on the same
                        // destination, so the pair is compared once.
                        if old_dst <= new_dst {
                            Some((*old_dst, true))
                        } else {
                            Some((*new_dst, false))
                        }
                    }
                };
                let Some((destination, old_side)) = next else {
                    break;
                };
                let (old_ports, new_ports) = if old_side {
                    let old = old_pairs.next().expect("peeked");
                    let new = if new_pairs.peek().is_some_and(|(dst, _)| *dst == destination) {
                        Some(new_pairs.next().expect("peeked").1)
                    } else {
                        None
                    };
                    (Some(old.1), new)
                } else {
                    let new = new_pairs.next().expect("peeked");
                    (None, Some(new.1))
                };
                // The overwhelmingly common pair is unchanged: both sides compile
                // to the same ports, so no entry is produced and the names are
                // never resolved. The comparison is over references on the fast
                // path, so an unchanged broad rule costs no allocation per pair.
                let equal = match (&old_ports, &new_ports) {
                    (Some(old), Some(new)) => old.as_allow_list() == new.as_allow_list(),
                    (None, None) => true,
                    _ => false,
                };
                if equal {
                    continue;
                }
                if source_name.is_none() {
                    source_name = Some(name_of(&index, source)?);
                }
                let destination_name = name_of(&index, destination)?;
                let empty = AllowList::empty();
                let old_ports = old_ports.as_ref().map(PortsOf::as_allow_list);
                let new_ports = new_ports.as_ref().map(PortsOf::as_allow_list);
                let old = PortRanges::from_allow_list(Some(old_ports.unwrap_or(&empty)));
                let new = PortRanges::from_allow_list(Some(new_ports.unwrap_or(&empty)));
                let source_name = source_name.expect("resolved above");
                for (proto, lo, hi) in new.subtract(&old).entries() {
                    added.push(ReachEntry::new(
                        source_name,
                        destination_name,
                        proto,
                        lo,
                        hi,
                    ));
                }
                for (proto, lo, hi) in old.subtract(&new).entries() {
                    removed.push(ReachEntry::new(
                        source_name,
                        destination_name,
                        proto,
                        lo,
                        hi,
                    ));
                }
            }
            if added.len() + removed.len() > MAX_DIFF_ENTRIES {
                return Err(PolicyError::ResourceLimit {
                message: format!(
                    "the policy change has more than {MAX_DIFF_ENTRIES} reachability entries; split it into smaller proposals"
                ),
            });
            }
        }
    }
    added.sort_unstable();
    removed.sort_unstable();
    let old_ingress = ingress_summaries(&before, &index)?;
    let new_ingress = ingress_summaries(&after, &index)?;
    let mut endpoints_added = Vec::new();
    let mut endpoints_removed = Vec::new();
    let mut endpoints_changed = Vec::new();
    for (name, entry) in &new_ingress {
        match old_ingress.get(name) {
            None => endpoints_added.push(entry.clone()),
            Some(old) if old != entry => endpoints_changed.push(IngressChange {
                name: name.clone(),
                before: old.clone(),
                after: entry.clone(),
            }),
            Some(_) => {}
        }
    }
    for (name, entry) in &old_ingress {
        if !new_ingress.contains_key(name) {
            endpoints_removed.push(entry.clone());
        }
    }
    let before_routes = route_summaries(&before, &index)?;
    let after_routes = route_summaries(&after, &index)?;
    let mut routes_added = Vec::new();
    let mut routes_removed = Vec::new();
    let mut routes_changed = Vec::new();
    let mut routes_widened = false;
    let before_compiled: BTreeMap<&str, &CompiledRoute> = before
        .routes()
        .iter()
        .map(|route| (route.name.as_str(), route))
        .collect();
    let after_compiled: BTreeMap<&str, &CompiledRoute> = after
        .routes()
        .iter()
        .map(|route| (route.name.as_str(), route))
        .collect();
    for (name, entry) in &after_routes {
        match before_routes.get(name) {
            None => {
                routes_added.push(entry.clone());
                routes_widened = true;
            }
            Some(old) if old != entry => {
                routes_changed.push(RouteChange {
                    name: name.clone(),
                    before: old.clone(),
                    after: entry.clone(),
                });
                if let (Some(old), Some(new)) = (
                    before_compiled.get(name.as_str()),
                    after_compiled.get(name.as_str()),
                ) {
                    if route_widens(old, new) {
                        routes_widened = true;
                    }
                }
            }
            Some(_) => {}
        }
    }
    for (name, entry) in &before_routes {
        if !after_routes.contains_key(name) {
            routes_removed.push(entry.clone());
        }
    }
    let widening = !added.is_empty()
        || !endpoints_added.is_empty()
        || !endpoints_removed.is_empty()
        || !endpoints_changed.is_empty()
        || routes_widened;
    Ok(PolicyDiff {
        added,
        removed,
        endpoints_added,
        endpoints_removed,
        endpoints_changed,
        routes_added,
        routes_removed,
        routes_changed,
        widening,
    })
}

/// Every source either compiled policy mentions, in id order.
///
/// The union is merged from both sides' sorted source lists, so a source only
/// one document knows is still visited and its pairs compare against the empty
/// list.
fn merged_sources(before: &CompiledPolicy, after: &CompiledPolicy) -> Vec<NodeId> {
    let mut sources: BTreeSet<NodeId> = BTreeSet::new();
    sources.extend(before.sources());
    sources.extend(after.sources());
    sources.into_iter().collect()
}

/// True when the new route reaches more than the old one did.
///
/// A route that only narrows its targets, ports or sources is a change a reviewer
/// still sees, but it is not a widening: it does not make anything newly
/// reachable.
fn route_widens(old: &CompiledRoute, new: &CompiledRoute) -> bool {
    // A new router, preferred or standby, is a different node that sees the
    // customer's traffic and a different member of the network serving it. The
    // route reaches the same targets through a node a reviewer did not approve,
    // so it is a widening even when every target, port and source is
    // unchanged. Reordering the same routers is a change but not a widening:
    // every one of them was already approved to carry the traffic.
    if new
        .routers()
        .any(|router| !old.routers().any(|known| known == router))
    {
        return true;
    }
    if !targets_cover(&old.targets, &new.targets) {
        return true;
    }
    if !new.ports.is_subset_of(&old.ports) {
        return true;
    }
    !new.sources
        .iter()
        .all(|source| old.sources.contains(source))
}

/// The routes of a compiled policy in authored terms, by name.
fn route_summaries(
    compiled: &CompiledPolicy,
    index: &NodeIndex<'_>,
) -> Result<BTreeMap<String, RouteSummary>, PolicyError> {
    let mut summaries = BTreeMap::new();
    for route in compiled.routes() {
        let via = name_of(index, route.via)?.clone();
        let standby = route
            .standby
            .iter()
            .map(|router| name_of(index, *router).cloned())
            .collect::<Result<Vec<_>, _>>()?;
        let sources = route
            .sources
            .iter()
            .map(|source| name_of(index, *source).cloned())
            .collect::<Result<Vec<_>, _>>()?;
        summaries.insert(
            route.name.clone(),
            RouteSummary {
                name: route.name.clone(),
                via,
                standby,
                sources,
                targets: route.targets.clone(),
                ports: route.ports.clone(),
            },
        );
    }
    Ok(summaries)
}

/// Runs the document's self tests.
///
/// Tests are evaluated against the rules only: publication, the implicit
/// ingress permission and the scope of a share are not part of what a test
/// asserts. A test is strict so
/// that it cannot hide half a policy: an allow test needs every matching pair
/// to be allowed, a deny test needs every matching pair to be denied. Pairs of
/// a node with itself are skipped because policy does not govern local access.
///
/// A query that matches no pair is vacuously satisfied. A tag: selector may name
/// a tag no node carries yet, so a document must be proposable before the first
/// node with that tag joins; rejecting it would contradict the warning that
/// reports the unused tag. A typo in a node: selector is caught by validation
/// instead, which rejects names that are not registered.
pub fn run_tests(document: &PolicyDocument, nodes: &[NodeInfo]) -> Result<(), PolicyError> {
    test_outcomes(document, nodes).map(|_| ())
}

/// What one passing self test checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestOutcome {
    /// Registered source and destination pairs the test matched. Zero means
    /// the test passed without checking anything, because no registered node
    /// matches its selectors yet.
    pub pairs: usize,
}

/// Runs the self tests like [run_tests] and reports what each one checked.
pub fn test_outcomes(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
) -> Result<Vec<TestOutcome>, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    let mut outcomes = Vec::with_capacity(document.tests.len());
    for (test_index, test) in document.tests.iter().enumerate() {
        if !is_single_port(test.port) {
            return Err(PolicyError::invalid(format!(
                "test {test_index} port {} must be one tcp:<port> or udp:<port>",
                test.port
            )));
        }
        let sources = index.resolve(&test.src)?;
        let destinations = index.resolve(&test.dst)?;
        let (proto, port) = single_port(test.port).ok_or_else(|| {
            PolicyError::invalid(format!(
                "test {test_index} port {} must be one tcp:<port> or udp:<port>",
                test.port
            ))
        })?;
        let mut any_allowed = false;
        let mut all_allowed = true;
        let mut pairs = 0usize;
        for source in &sources {
            for destination in &destinations {
                if source.id == destination.id {
                    continue;
                }
                pairs += 1;
                let allowed = document
                    .rules
                    .iter()
                    .any(|rule| source.may_reach(destination, rule, proto, port));
                any_allowed |= allowed;
                all_allowed &= allowed;
            }
        }
        // What the policy actually says for the queried triple: an allow test
        // needs every matching pair to be allowed, a deny test needs none. With
        // no matching pair both hold, which is what makes an unused tag usable
        // in a document prepared before its first node joins.
        let actual = match test.expect {
            Expect::Allow => all_allowed,
            Expect::Deny => any_allowed,
        };
        let passed = match test.expect {
            Expect::Allow => actual,
            Expect::Deny => !actual,
        };
        if !passed {
            return Err(PolicyError::test_failed(
                test_index,
                test.src.to_string(),
                test.dst.to_string(),
                test.port.to_string(),
                test.expect,
                actual,
            ));
        }
        outcomes.push(TestOutcome { pairs });
    }
    Ok(outcomes)
}

/// The explicit starter policy a fresh network begins with.
///
/// It is deliberately permissive between members of the new network so that a
/// first connection works, and it is visible: explain reports rule 0 as the
/// reason for every allowed triple. The two self tests show the intent and make
/// the permissiveness obvious in the first proposal that keeps or replaces it.
pub fn first_run_policy() -> PolicyDocument {
    PolicyDocument {
        rules: vec![Rule {
            src: vec![Selector::Any],
            dst: vec![Selector::Any],
            ports: vec![PortSpec::Any],
        }],
        tests: vec![
            PolicyTest {
                src: Selector::Any,
                dst: Selector::Any,
                port: PortSpec::tcp(1),
                expect: Expect::Allow,
            },
            PolicyTest {
                src: Selector::Any,
                dst: Selector::Any,
                port: PortSpec::udp(9),
                expect: Expect::Allow,
            },
        ],
        endpoints: Vec::new(),
        routes: Vec::new(),
    }
}

fn name_of<'a>(index: &NodeIndex<'a>, id: NodeId) -> Result<&'a NodeName, PolicyError> {
    index
        .by_id(id)
        .map(|node| &node.name)
        .ok_or_else(|| PolicyError::invalid("compiled policy references an unregistered node"))
}

fn single_port(spec: PortSpec) -> Option<(Proto, u16)> {
    match spec {
        PortSpec::Tcp { lo, hi } if lo == hi => Some((Proto::Tcp, lo)),
        PortSpec::Udp { lo, hi } if lo == hi => Some((Proto::Udp, lo)),
        _ => None,
    }
}

fn single_tcp_port(spec: PortSpec) -> Option<u16> {
    if is_single_tcp_port(spec) {
        spec.range().map(|(port, _)| port)
    } else {
        None
    }
}

fn ingress_summaries(
    compiled: &CompiledPolicy,
    index: &NodeIndex<'_>,
) -> Result<BTreeMap<NodeName, IngressSummary>, PolicyError> {
    let mut summaries = BTreeMap::new();
    for entries in compiled.ingress_map().values() {
        for entry in entries {
            let gateway = name_of(index, entry.gateway)?;
            let target = name_of(index, entry.target)?;
            summaries.insert(
                entry.name.clone(),
                IngressSummary {
                    name: entry.name.clone(),
                    gateway: gateway.clone(),
                    listen: entry.listen,
                    target: target.clone(),
                    port: entry.port,
                    allow_cidrs: entry.allow_cidrs.clone(),
                    expires_at: entry.expires_at,
                },
            );
        }
    }
    Ok(summaries)
}
