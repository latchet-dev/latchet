//! Compilation, reachability, diffs, self tests and the first-run document.
//!
//! Compilation is a pure function of the document and the registered nodes, so
//! the same inputs always produce a byte-identical map. Reachability and diffs
//! are derived from the same compiled pair table, which means a proposal diff
//! always describes exactly what the maps would change.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use latchet_proto::identity::{NodeId, NodeName};
use latchet_proto::limits::{MAX_ALLOW_ENTRIES, MAX_INGRESS_PER_GATEWAY};
use latchet_proto::policy::{
    AllowList, Expect, PolicyDocument, PolicyTest, PortSpec, Proto, RouteSpec, Rule, Selector,
};
use latchet_proto::routes::{opens_more_addresses, targets_cover, RouteTarget};

use crate::model::{
    CompiledIngress, CompiledPolicy, CompiledRoute, IngressChange, IngressSummary, NodeIndex,
    NodeInfo, PolicyDiff, PortsOf, ReachEntry, ReachSet, RouteChange, RouteSummary, RuleGroup,
    GATEWAY_TAG,
};
use crate::ranges::PortRanges;
use crate::validate::{is_single_port, resolve_ingress_endpoint, MissingNode};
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
    compile_inner(document, nodes, now_unix, true)
}

/// Compiles an already-applied policy without enforcing the per-pair port-range
/// entry bound.
///
/// Proposals and applies still use [`compile`], which rejects any pair above
/// `MAX_ALLOW_ENTRIES`. This entry point exists for compiling a policy that was
/// already stored before the bound counted the last overlapping group, so a
/// server restart can still build network maps for unaffected nodes and an
/// operator can propose and apply a replacement.
pub fn compile_applied(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    now_unix: u64,
) -> Result<CompiledPolicy, PolicyError> {
    compile_inner(document, nodes, now_unix, false)
}

fn compile_inner(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    now_unix: u64,
    enforce_port_bound: bool,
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
    let mut unscoped_indices = Vec::new();
    let mut unscoped_total_ports = 0usize;
    let mut open_scope_ports: BTreeMap<NodeId, BTreeSet<PortSpec>> = BTreeMap::new();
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
        // A scope of every port bounds nothing, and this network's rules end up
        // in the map of a node in another network, which must stay valid
        // whatever the policy says. No pair's list is longer than the number of
        // different ranges in all rules for that node.
        if let (Some(scope), [only]) = (scope, destinations.as_slice()) {
            if scope.allows_all_tcp_udp() {
                let known = open_scope_ports.entry(*only).or_default();
                let added = ports
                    .as_slice()
                    .iter()
                    .filter(|port| !known.contains(port))
                    .count();
                if known.len() + added > MAX_ALLOW_ENTRIES {
                    if enforce_port_bound {
                        if let Some((src, dst)) = first_non_self_pair(&sources, &destinations) {
                            return Err(pair_over_bound_error(&index, src, dst)?);
                        }
                    }
                    continue;
                }
                known.extend(ports.as_slice().iter().copied());
            }
        }
        // Other foreign destinations stay bounded by their share scope, so
        // only unscoped groups participate in the per-pair entry bound check.
        if enforce_port_bound && scope.is_none() {
            if ports.len() > MAX_ALLOW_ENTRIES {
                if let Some((src, dst)) = first_non_self_pair(&sources, &destinations) {
                    return Err(pair_over_bound_error(&index, src, dst)?);
                }
            }
            unscoped_total_ports = unscoped_total_ports.saturating_add(ports.len());
            unscoped_indices.push(groups.len());
        }
        groups.push(RuleGroup {
            sources,
            destinations,
            ports,
        });
    }
    // Fast path: when the sum of port ranges across all unscoped groups is at
    // most MAX_ALLOW_ENTRIES, no pair can exceed the bound regardless of how
    // groups overlap. Otherwise, partition nodes into rule-membership
    // equivalence classes and check each non-self class pair once.
    if enforce_port_bound && unscoped_total_ports > MAX_ALLOW_ENTRIES {
        if let Some((src, dst)) = first_class_pair_over_bound(&groups, &unscoped_indices) {
            return Err(pair_over_bound_error(&index, src, dst)?);
        }
    }
    let compiled = CompiledPolicy::new(nodes, groups, ingress, routes);
    compiled.check_route_limits()?;
    Ok(compiled)
}

/// Formats the per-pair port-range limit error for an offending pair.
fn pair_over_bound_error(
    index: &NodeIndex<'_>,
    src: NodeId,
    dst: NodeId,
) -> Result<PolicyError, PolicyError> {
    let source_name = name_of(index, src)?;
    let destination_name = name_of(index, dst)?;
    Ok(PolicyError::invalid(format!(
        "{source_name} -> {destination_name} compiles to more than {MAX_ALLOW_ENTRIES} port ranges; merge the rules into larger ranges"
    )))
}

/// The lowest non-self pair of two sorted, unique node sets in `NodeId` order.
///
/// Checking at most the first two entries on each side suffices because the
/// slices are strictly increasing: if `sources[0] == destinations[0]`, the
/// smallest non-self pair is either `(sources[0], destinations[1])` or
/// `(sources[1], destinations[0])`.
fn first_non_self_pair(sources: &[NodeId], destinations: &[NodeId]) -> Option<(NodeId, NodeId)> {
    for &source in sources.iter().take(2) {
        for &destination in destinations.iter().take(2) {
            if source != destination {
                return Some((source, destination));
            }
        }
    }
    None
}

/// The lowest non-self pair in `NodeId` order whose accumulated ports across
/// unscoped groups exceed the per-pair entry bound.
///
/// Nodes that belong to the exact same set of unscoped groups on the source
/// side (respectively destination side) experience identical port unions, so
/// partitioning into source and destination equivalence classes evaluates the
/// bound once per class pair instead of once per node pair.
fn first_class_pair_over_bound(
    groups: &[RuleGroup],
    unscoped_indices: &[usize],
) -> Option<(NodeId, NodeId)> {
    // Intern identical canonical port lists across unscoped groups. Union is
    // idempotent, so if the distinct port lists sum to at most
    // MAX_ALLOW_ENTRIES, no pair can exceed the bound regardless of how many
    // groups repeat them.
    let mut port_list_ids: HashMap<&[PortSpec], usize> = HashMap::new();
    let mut unique_ports: Vec<&[PortSpec]> = Vec::new();
    let mut unique_total_ports = 0usize;
    let mut group_port_ids: Vec<usize> = vec![0; groups.len()];
    for &group_idx in unscoped_indices {
        let ports = groups[group_idx].ports.as_slice();
        let port_id = match port_list_ids.get(ports) {
            Some(&id) => id,
            None => {
                let id = unique_ports.len();
                port_list_ids.insert(ports, id);
                unique_ports.push(ports);
                unique_total_ports = unique_total_ports.saturating_add(ports.len());
                id
            }
        };
        group_port_ids[group_idx] = port_id;
    }
    if unique_total_ports <= MAX_ALLOW_ENTRIES {
        return None;
    }

    let mut src_membership: BTreeMap<NodeId, Vec<usize>> = BTreeMap::new();
    let mut dst_membership: BTreeMap<NodeId, Vec<usize>> = BTreeMap::new();
    for &group_idx in unscoped_indices {
        let group = &groups[group_idx];
        for &source in &group.sources {
            src_membership.entry(source).or_default().push(group_idx);
        }
        for &destination in &group.destinations {
            dst_membership
                .entry(destination)
                .or_default()
                .push(group_idx);
        }
    }

    // Iterating BTreeMap<NodeId, _> yields nodes in ascending NodeId order, so
    // each class's node list is sorted and unique.
    let mut src_by_groups: BTreeMap<Vec<usize>, Vec<NodeId>> = BTreeMap::new();
    for (node, group_list) in src_membership {
        src_by_groups.entry(group_list).or_default().push(node);
    }
    let mut dst_by_groups: BTreeMap<Vec<usize>, Vec<NodeId>> = BTreeMap::new();
    for (node, group_list) in dst_membership {
        dst_by_groups.entry(group_list).or_default().push(node);
    }

    let mut src_classes: Vec<(Vec<usize>, Vec<NodeId>)> = src_by_groups.into_iter().collect();
    src_classes.sort_unstable_by_key(|(_, nodes)| nodes[0]);
    let mut dst_classes: Vec<(Vec<usize>, Vec<NodeId>)> = dst_by_groups.into_iter().collect();
    dst_classes.sort_unstable_by_key(|(_, nodes)| nodes[0]);

    let mut seen_stamp: Vec<u64> = vec![0; unique_ports.len()];
    let mut stamp: u64 = 0;
    let mut matched_port_ids: Vec<usize> = Vec::new();
    let mut best_witness: Option<(NodeId, NodeId)> = None;
    for (src_groups, src_nodes) in &src_classes {
        if best_witness.is_some_and(|(best_src, _)| src_nodes[0] > best_src) {
            break;
        }
        for (dst_groups, dst_nodes) in &dst_classes {
            let Some(witness) = first_non_self_pair(src_nodes, dst_nodes) else {
                // Both sides are singletons holding the same NodeId; self pairs
                // are not governed by policy.
                continue;
            };
            if best_witness.is_some_and(|best| witness >= best) {
                continue;
            }
            stamp += 1;
            if class_pair_exceeds_bound(
                &group_port_ids,
                &unique_ports,
                src_groups,
                dst_groups,
                &mut seen_stamp,
                stamp,
                &mut matched_port_ids,
            ) {
                best_witness = Some(witness);
            }
        }
    }
    best_witness
}

/// True when the canonical union of ports across all unscoped groups shared by
/// `src_groups` and `dst_groups` exceeds `MAX_ALLOW_ENTRIES`.
///
/// Identical port lists are skipped via `seen_stamp` so repeated rules with the
/// same port set are merged at most once per class pair.
fn class_pair_exceeds_bound(
    group_port_ids: &[usize],
    unique_ports: &[&[PortSpec]],
    src_groups: &[usize],
    dst_groups: &[usize],
    seen_stamp: &mut [u64],
    stamp: u64,
    matched_port_ids: &mut Vec<usize>,
) -> bool {
    matched_port_ids.clear();
    let mut raw_total = 0usize;
    let (mut i, mut j) = (0usize, 0usize);
    while i < src_groups.len() && j < dst_groups.len() {
        match src_groups[i].cmp(&dst_groups[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                let port_id = group_port_ids[src_groups[i]];
                if seen_stamp[port_id] != stamp {
                    seen_stamp[port_id] = stamp;
                    matched_port_ids.push(port_id);
                    raw_total = raw_total.saturating_add(unique_ports[port_id].len());
                }
                i += 1;
                j += 1;
            }
        }
    }
    if raw_total <= MAX_ALLOW_ENTRIES {
        return false;
    }
    let mut specs = Vec::with_capacity(raw_total);
    for &port_id in matched_port_ids.iter() {
        specs.extend_from_slice(unique_ports[port_id]);
    }
    AllowList::canonicalise(specs).len() > MAX_ALLOW_ENTRIES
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
    let names: Vec<&NodeName> = routers.iter().map(|router| &router.name).collect();
    refuse_router_as_source_names(route, &names)
}

/// Refuses a route whose src names one of its own routers by node name.
pub(crate) fn refuse_router_as_source_names(
    route: &RouteSpec,
    routers: &[&NodeName],
) -> Result<(), PolicyError> {
    let named = routers.iter().find(|router| {
        route
            .src
            .iter()
            .any(|selector| matches!(selector, Selector::Node(name) if name == **router))
    });
    match named {
        Some(router) => Err(PolicyError::invalid(format!(
            "route {} would route node {} through itself",
            route.name, router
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
    let mut routes = authored_routes(document, index)?;
    routes.retain(|route| !route.sources.is_empty());
    Ok(routes)
}

/// The routes of [compile_routes] and those whose src matches no node yet,
/// with an empty source list. A reviewer has to see them: the first node that
/// matches gets the route without another review.
fn authored_routes(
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
        // A gateway or target removed or expired after the policy was applied
        // leaves the ingress inactive; it never moves to another node. So does
        // a gateway that lost its tag since: one node's tags must not stop the
        // whole network's maps from compiling.
        if let Selector::Node(name) = &endpoint.gateway {
            if index
                .by_name(name)
                .is_some_and(|node| !node.has_tag(GATEWAY_TAG))
            {
                continue;
            }
        }
        let Some(resolved) = resolve_ingress_endpoint(endpoint, index, MissingNode::Skip)? else {
            continue;
        };
        per_gateway
            .entry(resolved.gateway.id)
            .or_default()
            .push(CompiledIngress {
                name: endpoint.name.clone(),
                gateway: resolved.gateway.id,
                listen: resolved.listen,
                target: resolved.target.id,
                port: resolved.port,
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
    // Skip the per-pair port bound on `before` so an already-stored over-limit
    // policy (for example one accepted before the bound counted the last
    // overlapping group) can still be diffed and replaced by a valid `after`.
    let (old_document, new_document) = (before, after);
    let before = compile_applied(before, nodes, now_unix)?;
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
    let old_routes = authored_routes(old_document, &index)?;
    let new_routes = authored_routes(new_document, &index)?;
    let before_routes = route_summaries(&old_routes, &index)?;
    let after_routes = route_summaries(&new_routes, &index)?;
    let mut routes_added = Vec::new();
    let mut routes_removed = Vec::new();
    let mut routes_changed = Vec::new();
    for (name, entry) in &after_routes {
        match before_routes.get(name) {
            None => routes_added.push(entry.clone()),
            Some(old) if old != entry => routes_changed.push(RouteChange {
                name: name.clone(),
                before: old.clone(),
                after: entry.clone(),
            }),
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
        || !routes_added.is_empty()
        || authored_widens(old_document, new_document, &index, now_unix);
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

/// True when the new document, as written, lets something through that the old
/// one did not.
///
/// The compiled comparison only sees registered nodes. A selector can also be
/// new for a node that joins, or reclaims its name, after the review.
fn authored_widens(
    before: &PolicyDocument,
    after: &PolicyDocument,
    index: &NodeIndex<'_>,
    now_unix: u64,
) -> bool {
    let ingress_widens = after.endpoints.iter().any(|endpoint| {
        endpoint
            .expires_at
            .is_none_or(|expires| expires.unix() > now_unix)
            && !before.endpoints.contains(endpoint)
    });
    ingress_widens
        || rules_widen(&before.rules, &after.rules, index)
        || after.routes.iter().any(|new| {
            before
                .routes
                .iter()
                .find(|old| old.name == new.name)
                .is_none_or(|old| route_widens(old, new, index))
        })
}

/// The selectors an old document may have used to cover `selector`.
fn covering(selector: &Selector, index: &NodeIndex<'_>) -> Vec<Selector> {
    let mut covering = vec![selector.clone()];
    match selector {
        Selector::Node(name) => {
            covering.push(Selector::Any);
            if let Some(node) = index.by_name(name) {
                covering.extend(node.tags.iter().cloned().map(Selector::Tag));
            }
        }
        Selector::Tag(_) => covering.push(Selector::Any),
        // `*` never matches a node shared from another network.
        Selector::Any | Selector::Shared(_) => {}
    }
    covering
}

/// True when a rule allows a source, destination and port that no combination
/// of the old rules allowed, comparing selectors rather than registered nodes.
fn rules_widen(before: &[Rule], after: &[Rule], index: &NodeIndex<'_>) -> bool {
    let words = before.len().div_ceil(64);
    let mut sources: BTreeMap<&Selector, Vec<usize>> = BTreeMap::new();
    let mut destinations: BTreeMap<&Selector, Vec<usize>> = BTreeMap::new();
    for (position, rule) in before.iter().enumerate() {
        for selector in &rule.src {
            sources.entry(selector).or_default().push(position);
        }
        for selector in &rule.dst {
            destinations.entry(selector).or_default().push(position);
        }
    }
    // The old rules that cover a selector, as a bit per rule.
    let rules_of = |side: &BTreeMap<&Selector, Vec<usize>>, selector: &Selector| {
        let mut bits = vec![0u64; words];
        for candidate in covering(selector, index) {
            for position in side.get(&candidate).into_iter().flatten() {
                bits[position / 64] |= 1 << (position % 64);
            }
        }
        bits
    };
    after
        .iter()
        .filter(|rule| !before.contains(rule))
        .any(|rule| {
            let ports = AllowList::canonicalise(rule.ports.clone());
            let by_destination: Vec<_> = rule
                .dst
                .iter()
                .map(|selector| rules_of(&destinations, selector))
                .collect();
            rule.src.iter().any(|source| {
                let by_source = rules_of(&sources, source);
                by_destination.iter().any(|by_destination| {
                    let mut allowed = Vec::new();
                    for (word, (left, right)) in by_source.iter().zip(by_destination).enumerate() {
                        let mut bits = left & right;
                        while bits != 0 {
                            let position = word * 64 + bits.trailing_zeros() as usize;
                            allowed.extend_from_slice(&before[position].ports);
                            bits &= bits - 1;
                        }
                    }
                    !ports.is_subset_of(&AllowList::canonicalise(allowed))
                })
            })
        })
}

/// True when the new route reaches more than the old one did.
///
/// A route that only narrows its targets, ports or sources is a change a reviewer
/// still sees, but it is not a widening: it does not make anything newly
/// reachable.
fn route_widens(old: &RouteSpec, new: &RouteSpec, index: &NodeIndex<'_>) -> bool {
    // A new router, preferred or standby, is a different node that sees the
    // customer's traffic and a different member of the network serving it. The
    // route reaches the same targets through a node a reviewer did not approve,
    // so it is a widening even when every target, port and source is
    // unchanged. Reordering the same routers is a change but not a widening:
    // every one of them was already approved to carry the traffic.
    new.via
        .as_slice()
        .iter()
        .any(|router| !old.via.as_slice().contains(router))
        || !targets_cover(&old.targets, &new.targets)
        || opens_more_addresses(&old.targets, &new.targets)
        || !AllowList::canonicalise(new.ports.clone())
            .is_subset_of(&AllowList::canonicalise(old.ports.clone()))
        || !new.src.iter().all(|source| {
            covering(source, index)
                .iter()
                .any(|known| old.src.contains(known))
        })
}

/// Compiled routes in authored terms, by name.
fn route_summaries(
    routes: &[CompiledRoute],
    index: &NodeIndex<'_>,
) -> Result<BTreeMap<String, RouteSummary>, PolicyError> {
    let mut summaries = BTreeMap::new();
    for route in routes {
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
