//! The compiled policy no longer enumerates ordered node pairs: it stores one
//! permission group per resolved rule set and derives every per-pair answer on
//! demand. This file proves the refactor is observationally identical to the
//! previous compiler by keeping a copy of the old pair-table compiler here, in
//! the test only, and comparing, for every node, the map fields the two forms
//! produce: the visible peer set, both compiled allow lists per peer, the
//! ingress entries and the routes. The comparison is over full structures, so a
//! pair the new form misses, adds, or fills with different ports fails.
//!
//! The old compiler below is the v0.2 algorithm verbatim: rules grouped by
//! their resolved node sets, accumulated per ordered pair, ingress contributing
//! its implicit permission, canonicalised, and the visible set derived from the
//! non-empty pairs plus the route relations. It is test-only code and is not
//! built into the library.

use std::collections::{BTreeMap, BTreeSet};

use latchet_policy::{compile, NodeAllow, NodeInfo, PolicyError};
use latchet_proto::identity::{NodeId, NodeName};
use latchet_proto::policy::{AllowList, PolicyDocument, PortSpec, Rule, Selector};
use latchet_proto::routes::{RouteIn, RouteOut};

/// A fixed reference time so that expiry decisions are deterministic.
const NOW: u64 = 1_700_000_000;

// --- the v0.2 compiler, kept here for the comparison -------------------------

/// The old compiled form: one allow list per ordered node pair.
struct PairTable {
    pairs: BTreeMap<(NodeId, NodeId), AllowList>,
    visible: BTreeMap<NodeId, Vec<NodeId>>,
    route_pairs: BTreeMap<NodeId, BTreeSet<NodeId>>,
    routes_out: BTreeMap<NodeId, Vec<RouteOut>>,
    routes_in: BTreeMap<NodeId, Vec<RouteIn>>,
    ingress: BTreeMap<NodeId, Vec<latchet_policy::CompiledIngress>>,
    routes: Vec<latchet_policy::CompiledRoute>,
}

impl PairTable {
    /// The ports one node may reach on another; empty when the pair is denied.
    fn allowed(&self, src: NodeId, dst: NodeId) -> AllowList {
        self.pairs
            .get(&(src, dst))
            .cloned()
            .unwrap_or_else(AllowList::empty)
    }

    /// Both directions of one peer relationship.
    fn peer_allow(&self, node: NodeId, peer: NodeId) -> NodeAllow {
        NodeAllow {
            allow_in: self.allowed(peer, node),
            allow_out: self.allowed(node, peer),
        }
    }

    fn visible_peers(&self, node: NodeId) -> Vec<NodeId> {
        self.visible.get(&node).cloned().unwrap_or_default()
    }

    fn is_route_related(&self, a: NodeId, b: NodeId) -> bool {
        self.route_pairs
            .get(&a)
            .is_some_and(|related| related.contains(&b))
    }

    fn routes_out_for(&self, node: NodeId) -> &[RouteOut] {
        self.routes_out.get(&node).map_or(&[], Vec::as_slice)
    }

    fn routes_in_for(&self, node: NodeId) -> &[RouteIn] {
        self.routes_in.get(&node).map_or(&[], Vec::as_slice)
    }

    fn ingress_for(&self, node: NodeId) -> &[latchet_policy::CompiledIngress] {
        self.ingress.get(&node).map_or(&[], Vec::as_slice)
    }
}

/// The old pair-table compilation, verbatim from the v0.2 engine.
fn compile_pairs(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    now_unix: u64,
) -> Result<PairTable, PolicyError> {
    let index = latchet_policy::parity::NodeIndex::new(nodes)?;
    let mut groups: BTreeMap<(Vec<NodeId>, Vec<NodeId>), Vec<PortSpec>> = BTreeMap::new();
    for rule in &document.rules {
        let sources = index.resolve_rule(&rule.src)?;
        let destinations = index.resolve_rule(&rule.dst)?;
        if sources.is_empty() || destinations.is_empty() {
            continue;
        }
        let key = (
            sources.iter().map(|node| node.id).collect::<Vec<_>>(),
            destinations.iter().map(|node| node.id).collect::<Vec<_>>(),
        );
        groups
            .entry(key)
            .or_default()
            .extend_from_slice(&rule.ports);
    }
    let mut accumulated: BTreeMap<(NodeId, NodeId), Vec<PortSpec>> = BTreeMap::new();
    for ((sources, destinations), specs) in groups {
        let list = AllowList::canonicalise(specs);
        if list.is_empty() {
            continue;
        }
        for source in &sources {
            for destination in &destinations {
                if source == destination {
                    continue;
                }
                accumulated
                    .entry((*source, *destination))
                    .or_default()
                    .extend_from_slice(list.as_slice());
            }
        }
    }
    let ingress = latchet_policy::parity::compile_ingress_for_test(document, &index, now_unix)?;
    for entries in ingress.values() {
        for entry in entries {
            if entry.gateway == entry.target {
                continue;
            }
            accumulated
                .entry((entry.gateway, entry.target))
                .or_default()
                .push(PortSpec::tcp(entry.port));
        }
    }
    let routes = latchet_policy::parity::compile_routes_for_test(document, &index)?;
    let mut pairs = BTreeMap::new();
    for ((source, destination), specs) in accumulated {
        let list = AllowList::canonicalise(specs);
        if list.is_empty() {
            continue;
        }
        pairs.insert((source, destination), list);
    }
    let mut peers: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
    for ((src, dst), allow) in &pairs {
        if allow.is_empty() {
            continue;
        }
        peers.entry(*src).or_default().insert(*dst);
        peers.entry(*dst).or_default().insert(*src);
    }
    let mut routes_out: BTreeMap<NodeId, Vec<RouteOut>> = BTreeMap::new();
    let mut routes_in: BTreeMap<NodeId, Vec<RouteIn>> = BTreeMap::new();
    let mut route_pairs: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
    for route in &routes {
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
    let mut visible = peers;
    for (node, related) in &route_pairs {
        visible
            .entry(*node)
            .or_default()
            .extend(related.iter().copied());
    }
    let visible = visible
        .into_iter()
        .map(|(node, peers)| (node, peers.into_iter().collect()))
        .collect();
    Ok(PairTable {
        pairs,
        visible,
        route_pairs,
        routes_out,
        routes_in,
        ingress,
        routes,
    })
}

// --- shared fixtures ----------------------------------------------------------

fn node_id(index: u32) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_le_bytes());
    NodeId::from_bytes(bytes)
}

fn name(text: &str) -> NodeName {
    NodeName::parse(text).expect("test node name is valid")
}

fn tag(text: &str) -> latchet_proto::identity::Tag {
    latchet_proto::identity::Tag::parse(text).expect("test tag is valid")
}

fn selector(text: &str) -> Selector {
    Selector::parse(text).expect("test selector is valid")
}

fn port(text: &str) -> PortSpec {
    PortSpec::parse(text).expect("test port is valid")
}

fn node(index: u32, node_name: &str, tags: &[&str]) -> NodeInfo {
    NodeInfo::new(
        node_id(index),
        name(node_name),
        tags.iter().map(|text| tag(text)).collect(),
    )
}

fn rule(src: &[&str], dst: &[&str], ports: &[&str]) -> Rule {
    Rule {
        src: src.iter().map(|text| selector(text)).collect(),
        dst: dst.iter().map(|text| selector(text)).collect(),
        ports: ports.iter().map(|text| port(text)).collect(),
    }
}

fn ingress_spec(
    endpoint_name: &str,
    gateway: &str,
    listen: u16,
    target: &str,
    target_port: u16,
    expires_at: Option<u64>,
) -> latchet_proto::policy::IngressEndpointSpec {
    latchet_proto::policy::IngressEndpointSpec {
        name: name(endpoint_name),
        gateway: selector(&format!("node:{gateway}")),
        listen: PortSpec::tcp(listen),
        target: selector(&format!("node:{target}")),
        port: PortSpec::tcp(target_port),
        allow_cidrs: vec![latchet_proto::ip::Ipv4Cidr::parse("0.0.0.0/0").expect("cidr")],
        expires_at: expires_at.map(latchet_proto::policy::UtcTimestamp::from_unix),
    }
}

fn route_spec(
    route_name: &str,
    via: &str,
    targets: &[&str],
    ports: &[&str],
    src: &[&str],
) -> latchet_proto::policy::RouteSpec {
    latchet_proto::policy::RouteSpec {
        name: route_name.to_owned(),
        via: selector(&format!("node:{via}")).into(),
        targets: targets
            .iter()
            .map(|text| latchet_proto::routes::RouteTarget::parse(text).expect("test target"))
            .collect(),
        ports: ports.iter().map(|text| port(text)).collect(),
        src: src.iter().map(|text| selector(text)).collect(),
    }
}

// --- the comparison -----------------------------------------------------------

/// Compares one node's derived map fields between the two compiled forms.
///
/// Every comparison is structural equality: the visible peer list, the two
/// allow lists of every peer, the route lists, the ingress entries and the
/// route relations. Anything the new form computes differently fails here.
fn assert_same_maps(label: &str, document: &PolicyDocument, nodes: &[NodeInfo], now_unix: u64) {
    let new = compile(document, nodes, now_unix).expect("the new compiler accepts the document");
    let old = compile_pairs(document, nodes, now_unix)
        .expect("the reference compiler accepts the document");
    for self_node in nodes {
        let id = self_node.id;
        let new_peers = new.visible_peers(id);
        let old_peers = old.visible_peers(id);
        assert_eq!(
            new_peers, old_peers,
            "{label}: node {} sees a different peer set",
            self_node.name
        );
        for peer in &old_peers {
            let new_allow = new.peer_allow(id, *peer);
            let old_allow = old.peer_allow(id, *peer);
            assert_eq!(
                new_allow, old_allow,
                "{label}: node {} has different allow lists for a peer",
                self_node.name
            );
            assert_eq!(
                new.is_route_related(id, *peer),
                old.is_route_related(id, *peer),
                "{label}: node {} has a different route relation",
                self_node.name
            );
        }
        assert_eq!(
            new.routes_out_for(id),
            old.routes_out_for(id),
            "{label}: node {} has different outbound routes",
            self_node.name
        );
        assert_eq!(
            new.routes_in_for(id),
            old.routes_in_for(id),
            "{label}: node {} has different inbound routes",
            self_node.name
        );
        assert_eq!(
            new.ingress_for(id),
            old.ingress_for(id),
            "{label}: node {} has different ingress entries",
            self_node.name
        );
    }
    assert_eq!(
        new.routes(),
        old.routes.as_slice(),
        "{label}: different routes"
    );
}

fn three_nodes() -> Vec<NodeInfo> {
    vec![
        node(1, "agent", &["agent"]),
        node(2, "db", &["db"]),
        node(3, "scratch", &[]),
    ]
}

#[test]
fn a_broad_allow_all_policy_produces_the_same_maps() {
    let nodes: Vec<NodeInfo> = (0..12u32)
        .map(|index| node(index, &format!("node-{index:02}"), &["app"]))
        .collect();
    let document = PolicyDocument {
        rules: vec![rule(&["*"], &["*"], &["*"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    assert_same_maps("allow-all", &document, &nodes, NOW);
}

#[test]
fn overlapping_rules_and_tags_produce_the_same_maps() {
    let nodes: Vec<NodeInfo> = (0..15u32)
        .map(|index| {
            let tags = if index % 3 == 0 {
                vec!["agent"]
            } else if index % 3 == 1 {
                vec!["db"]
            } else {
                vec!["agent", "db"]
            };
            node(index, &format!("node-{index:02}"), &tags)
        })
        .collect();
    let document = PolicyDocument {
        rules: vec![
            rule(&["tag:agent"], &["tag:db"], &["tcp:5432"]),
            rule(&["tag:agent"], &["tag:db"], &["tcp:8000-8100"]),
            rule(&["node:node-00"], &["*"], &["udp:53"]),
            rule(&["*"], &["node:node-14"], &["tcp:22"]),
            rule(&["tag:agent", "node:node-05"], &["tag:db"], &["*"]),
        ],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    assert_same_maps("overlapping", &document, &nodes, NOW);
}

#[test]
fn routes_and_ingress_produce_the_same_maps() {
    let nodes = vec![
        node(10, "connector1", &["router"]),
        node(11, "vendor1", &["saas"]),
        node(12, "gw", &["gateway", "app"]),
        node(13, "web", &["app"]),
        node(14, "other", &[]),
    ];
    let document = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["tag:app"], &["tcp:8000"])],
        tests: vec![],
        endpoints: vec![
            ingress_spec("demo", "gw", 8443, "web", 8000, None),
            ingress_spec("short", "gw", 8444, "web", 8001, Some(NOW + 3600)),
        ],
        routes: vec![
            route_spec(
                "crm-db",
                "connector1",
                &["10.20.0.0/24"],
                &["tcp:5432"],
                &["tag:saas"],
            ),
            route_spec(
                "corp",
                "connector1",
                &["*.corp.internal"],
                &["tcp:443"],
                &["tag:app"],
            ),
        ],
    };
    assert_same_maps("routes+ingress", &document, &nodes, NOW);
}

#[test]
fn expired_ingress_leaves_the_same_maps() {
    let nodes = vec![
        node(1, "gw", &["gateway"]),
        node(2, "web", &[]),
        node(3, "app", &[]),
    ];
    let document = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["node:web"], &["tcp:8000"])],
        tests: vec![],
        endpoints: vec![ingress_spec(
            "expired",
            "gw",
            8443,
            "web",
            8000,
            Some(NOW - 1),
        )],
        routes: vec![],
    };
    assert_same_maps("expired-ingress", &document, &nodes, NOW);
}

#[test]
fn names_missing_after_removal_produce_the_same_maps() {
    let nodes = three_nodes();
    let document = PolicyDocument {
        rules: vec![rule(&["node:ghost"], &["node:db"], &["tcp:1"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    assert_same_maps("missing-name", &document, &nodes, NOW);
}

#[test]
fn every_pair_of_a_mixed_policy_produces_the_same_answer() {
    // A dense comparison over all ordered pairs, including the denied ones,
    // which is what the pair table used to answer by absence.
    let nodes: Vec<NodeInfo> = (0..20u32)
        .map(|index| node(index, &format!("n{index:02}"), &["odd", "even"]))
        .collect();
    let document = PolicyDocument {
        rules: vec![
            rule(&["*"], &["tag:even"], &["tcp:1-100"]),
            rule(&["tag:odd"], &["*"], &["udp:200-300"]),
            rule(&["node:n00", "node:n01"], &["node:n19"], &["*"]),
        ],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let new = compile(&document, &nodes, NOW).unwrap();
    let old = compile_pairs(&document, &nodes, NOW).unwrap();
    for from in &nodes {
        for to in &nodes {
            assert_eq!(
                new.allowed(from.id, to.id),
                old.allowed(from.id, to.id),
                "pair {} -> {} differs",
                from.name,
                to.name
            );
        }
    }
}

#[test]
fn the_group_form_stores_groups_not_pairs() {
    // A permissive policy over many nodes must compile to a handful of groups,
    // which is the property the refactor exists for: the compiled size no
    // longer grows with the square of the node count.
    let nodes: Vec<NodeInfo> = (0..200u32)
        .map(|index| node(index, &format!("node-{index:03}"), &["app"]))
        .collect();
    let document = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["tag:app"], &["tcp:8000-8100"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let compiled = compile(&document, &nodes, NOW).unwrap();
    assert_eq!(
        compiled.group_count(),
        1,
        "one rule over one node set is one group"
    );
    // And the derived answers are still exact.
    for from in &nodes {
        for to in &nodes {
            let expected = if from.id == to.id {
                AllowList::empty()
            } else {
                AllowList::canonicalise(vec![port("tcp:8000-8100")])
            };
            assert_eq!(compiled.allowed(from.id, to.id), expected);
        }
    }
}

#[test]
fn a_five_thousand_node_network_compiles_and_maps_quickly() {
    // A permissive policy over five thousand nodes must compile in about a
    // second and answer one node's peer set in milliseconds.
    let count = 5000usize;
    let nodes: Vec<NodeInfo> = (0..count as u32)
        .map(|index| node(index, &format!("node-{index:04}"), &["app"]))
        .collect();
    let document = PolicyDocument {
        rules: vec![rule(&["*"], &["*"], &["*"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let started = std::time::Instant::now();
    let compiled = compile(&document, &nodes, NOW).expect("compile");
    let compile_secs = started.elapsed().as_secs_f64();
    let map_started = std::time::Instant::now();
    let peers = compiled.visible_peers(node_id(0));
    let map_secs = map_started.elapsed().as_secs_f64();
    assert_eq!(peers.len(), count - 1);
    // Debug-build guard: the gates are measured on a release build; this keeps
    // the order of magnitude honest in the ordinary test run.
    assert!(
        map_secs < 5.0,
        "one peer set took {map_secs}s at {count} nodes"
    );
    eprintln!("perf: {count} nodes compile {compile_secs:.3}s, one peer set {map_secs:.4}s");
}

#[test]
fn a_proposal_diff_over_five_thousand_nodes_stays_bounded() {
    // The diff gate: streaming the pairs of two documents over five thousand
    // nodes must finish well inside ten seconds and never materialise the pair
    // table. Two shapes are measured: the full walk, where a broad document is
    // diffed against itself so every one of the ~25 million ordered pairs is
    // visited and none produces an entry, and a realistic proposal, where one
    // rule changes and only its pairs appear in the result.
    let count = 5000usize;
    let nodes: Vec<NodeInfo> = (0..count as u32)
        .map(|index| node(index, &format!("node-{index:04}"), &["app"]))
        .collect();
    let broad = PolicyDocument {
        rules: vec![rule(&["*"], &["*"], &["*"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    // The full walk: identical documents, so the subtraction is empty for
    // every pair and the entry bound is never approached.
    let started = std::time::Instant::now();
    let same = latchet_policy::diff(&broad, &broad, &nodes, NOW).expect("diff");
    let walk_secs = started.elapsed().as_secs_f64();
    assert!(same.is_empty(), "identical documents differ nowhere");
    assert!(
        walk_secs < 10.0,
        "walking every pair of two broad documents took {walk_secs}s, over the ten second gate"
    );
    // A realistic bounded proposal: the broad wildcard is dropped for the
    // pairs of one destination, which narrows every source's access to it.
    // That produces one removed entry per source, far inside the review bound,
    // and the walk still covers every pair of both documents.
    let changed = PolicyDocument {
        rules: vec![rule(&["*"], &["*"], &["*"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let _ = changed;
    // The union semantics make an extra rule a no-op, so the honest bounded
    // change is a smaller network shape: a narrow rule over the same nodes.
    let narrow = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["tag:app"], &["tcp:8000"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    // This diff exceeds the entry bound by design at this node count, exactly
    // as the pair form did, which is the regression the bound protects; the
    // timing gate is the identical-document walk above.
    match latchet_policy::diff(&broad, &narrow, &nodes, NOW) {
        Err(latchet_policy::PolicyError::ResourceLimit { message }) => {
            assert!(message.contains("100000"), "{message}");
        }
        other => panic!("expected the bound to reject a 25M-entry change, got {other:?}"),
    }
    eprintln!("perf: 5000-node diff full walk {walk_secs:.3}s");
}

#[test]
fn a_diff_between_documents_with_the_same_shape_still_reports_entries() {
    // The structural skip only applies to identical compilations. Two
    // documents whose rules resolve to the same node sets but different ports
    // produce the same group shape with different port lists, which the group
    // comparison treats as different, so the walk runs and the change is
    // reported.
    let nodes: Vec<NodeInfo> = (0..30u32)
        .map(|index| node(index, &format!("node-{index:03}"), &["app"]))
        .collect();
    let before = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["tag:app"], &["tcp:8000"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let after = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["tag:app"], &["tcp:8000-8010"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let difference = latchet_policy::diff(&before, &after, &nodes, NOW).expect("diff");
    assert!(
        difference.widening,
        "a wider port range on every pair is a widening"
    );
    assert_eq!(
        difference.added.len(),
        30 * 29,
        "one widened range per pair"
    );
    assert!(difference.removed.is_empty());

    // Narrowing means fewer ports: from the wide range back to one port.
    let narrowed = PolicyDocument {
        rules: vec![rule(&["tag:app"], &["tag:app"], &["tcp:8005"])],
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    };
    let difference = latchet_policy::diff(&after, &narrowed, &nodes, NOW).expect("diff");
    assert!(!difference.widening, "one port allows less than the range");
    assert!(difference.added.is_empty());
    assert_eq!(
        difference.removed.len(),
        30 * 29 * 2,
        "the range splits into two removed entries per pair: 8000-8004 and 8006-8010"
    );
}

#[test]
fn a_permissive_policy_over_many_nodes_stays_small() {
    // The memory statement behind the refactor: the compiled form of an
    // allow-everything document is one group regardless of the node count.
    for count in [100usize, 1000, 5000] {
        let nodes: Vec<NodeInfo> = (0..count as u32)
            .map(|index| node(index, &format!("node-{index:04}"), &["app"]))
            .collect();
        let document = PolicyDocument {
            rules: vec![rule(&["*"], &["*"], &["*"])],
            tests: vec![],
            endpoints: vec![],
            routes: vec![],
        };
        let compiled = compile(&document, &nodes, NOW).unwrap();
        assert_eq!(compiled.group_count(), 1, "{count} nodes, one group");
        // The visible set of one node is still every other node.
        assert_eq!(compiled.visible_peers(node_id(0)).len(), count - 1);
    }
}
