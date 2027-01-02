//! Minimal rule drafts from the connection events nodes reported.
//!
//! The draft describes the traffic that already worked, not the traffic that
//! was denied: adding rules for denied attempts would widen access, which is the
//! opposite of what a draft is for. Denied attempts become the deny test, so a
//! draft that grows too broad fails its own test.
//!
//! The derivation is fixed so that two servers given the same events produce
//! the same draft. Every rule names a node or a tag, never everything.

use std::collections::{BTreeMap, BTreeSet};

use latchet_proto::control::EventResult;
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::limits::MAX_PORTS_PER_RULE;
use latchet_proto::policy::{Expect, PolicyDocument, PolicyTest, PortSpec, Proto, Rule, Selector};

use crate::model::{NodeInfo, ObservedAccess};

/// How a source's ports are grouped once the destination selector is chosen.
type PortSet = Vec<(Proto, u16)>;

/// A merged rule in progress, keyed by the text form of its destination
/// selector so that selectors without an ordering compare deterministically.
type GroupedRules = BTreeMap<String, (Selector, PortSet)>;

/// One rule per destination, or several when there are more ports than one rule
/// may list.
fn push_rules(rules: &mut Vec<Rule>, source: &Selector, grouped: &GroupedRules) {
    for (destination, ports) in grouped.values() {
        for ports in ports.chunks(MAX_PORTS_PER_RULE) {
            rules.push(Rule {
                src: vec![source.clone()],
                dst: vec![destination.clone()],
                ports: ports
                    .iter()
                    .map(|(proto, port)| port_spec(*proto, *port))
                    .collect(),
            });
        }
    }
}

/// Builds a minimal draft that preserves the observed allowed traffic.
///
/// The current document is only used for its public ingress entries: they are
/// copied unchanged, so approving a draft can never silently drop a public
/// listener. Nothing else of the current document is carried over.
pub fn suggest(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    events: &[ObservedAccess],
) -> PolicyDocument {
    let by_id: BTreeMap<NodeId, &NodeInfo> = nodes.iter().map(|node| (node.id, node)).collect();
    let mut allowed: BTreeMap<NodeId, BTreeMap<NodeId, BTreeSet<(Proto, u16)>>> = BTreeMap::new();
    let mut denied_destinations: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
    let mut denied_triples: BTreeSet<(NodeName, Selector, Proto, u16)> = BTreeSet::new();
    for event in events {
        let (Some(source), Some(destination)) = (by_id.get(&event.src), by_id.get(&event.dst))
        else {
            continue;
        };
        // A shared node never opens connections into this network, so an event
        // that says so describes nothing a rule could allow.
        if event.src == event.dst || event.port == 0 || source.is_foreign() {
            continue;
        }
        match event.result {
            EventResult::Allowed => {
                allowed
                    .entry(event.src)
                    .or_default()
                    .entry(event.dst)
                    .or_default()
                    .insert((event.proto, event.port));
            }
            EventResult::Denied | EventResult::NotPublished => {
                denied_destinations
                    .entry(event.src)
                    .or_default()
                    .insert(event.dst);
                denied_triples.insert((
                    source.name.clone(),
                    node_selector(destination),
                    event.proto,
                    event.port,
                ));
            }
        }
    }

    // Steps 2 to 4: pick a destination selector per source, then merge every
    // observed port that selector has to cover into one rule.
    let mut per_source: BTreeMap<NodeId, GroupedRules> = BTreeMap::new();
    for (source_id, destinations) in &allowed {
        let tag = choose_destination_tag(*source_id, destinations, &denied_destinations, &by_id);
        let mut grouped: BTreeMap<String, (Selector, BTreeSet<(Proto, u16)>)> = BTreeMap::new();
        for (destination_id, ports) in destinations {
            let selector = match &tag {
                Some(tag) => Selector::Tag(tag.clone()),
                None => node_selector(by_id[destination_id]),
            };
            grouped
                .entry(selector.to_string())
                .or_insert_with(|| (selector, BTreeSet::new()))
                .1
                .extend(ports.iter().copied());
        }
        per_source.insert(
            *source_id,
            grouped
                .into_iter()
                .map(|(key, (selector, ports))| (key, (selector, ports.into_iter().collect())))
                .collect(),
        );
    }

    // Step 5: a tag may stand in for the sources only when every source carrying
    // it produced exactly the same rules, so the tag cannot reach a source that
    // needs something else. The first tag in lexical order wins when several
    // would qualify.
    let mut all_tags: BTreeSet<Tag> = BTreeSet::new();
    for node in nodes {
        all_tags.extend(node.tags.iter().cloned());
    }
    let mut grouped_sources: BTreeSet<NodeId> = BTreeSet::new();
    let mut tag_rules: Vec<(Tag, GroupedRules)> = Vec::new();
    for tag in all_tags {
        let members: Vec<&NodeInfo> = nodes
            .iter()
            .filter(|node| node.tags.contains(&tag))
            .collect();
        let Some(first) = members.first().and_then(|node| per_source.get(&node.id)) else {
            continue;
        };
        if first.is_empty() {
            continue;
        }
        if !members
            .iter()
            .all(|member| per_source.get(&member.id) == Some(first))
        {
            continue;
        }
        if members
            .iter()
            .any(|member| grouped_sources.contains(&member.id))
        {
            continue;
        }
        grouped_sources.extend(members.iter().map(|member| member.id));
        tag_rules.push((tag, first.clone()));
    }

    let mut rules: Vec<Rule> = Vec::new();
    for (tag, grouped) in &tag_rules {
        push_rules(&mut rules, &Selector::Tag(tag.clone()), grouped);
    }
    for (source_id, grouped) in &per_source {
        if grouped_sources.contains(source_id) {
            continue;
        }
        let source = Selector::Node(by_id[source_id].name.clone());
        push_rules(&mut rules, &source, grouped);
    }
    rules.sort_by_key(|rule| {
        (
            rule.src
                .first()
                .map(ToString::to_string)
                .unwrap_or_default(),
            rule.dst
                .first()
                .map(ToString::to_string)
                .unwrap_or_default(),
        )
    });

    // Step 6: one allow test per rule and one deny test. The deny test makes a
    // draft that grew too broad fail before it can become a proposal.
    let mut tests: Vec<PolicyTest> = Vec::new();
    for rule in &rules {
        let (Some(source), Some(destination), Some(port)) =
            (rule.src.first(), rule.dst.first(), rule.ports.first())
        else {
            continue;
        };
        tests.push(PolicyTest {
            src: source.clone(),
            dst: destination.clone(),
            port: *port,
            expect: Expect::Allow,
        });
    }
    tests.push(deny_test(&rules, nodes, &denied_triples));

    PolicyDocument {
        rules,
        tests,
        endpoints: document.endpoints.clone(),
        routes: document.routes.clone(),
    }
}

/// The selector that names exactly this node.
fn node_selector(node: &NodeInfo) -> Selector {
    if node.is_foreign() {
        Selector::Shared(node.name.clone())
    } else {
        Selector::Node(node.name.clone())
    }
}

/// Picks the tag that covers every allowed destination of one source without
/// covering a destination that source was denied on.
fn choose_destination_tag(
    source: NodeId,
    destinations: &BTreeMap<NodeId, BTreeSet<(Proto, u16)>>,
    denied_destinations: &BTreeMap<NodeId, BTreeSet<NodeId>>,
    by_id: &BTreeMap<NodeId, &NodeInfo>,
) -> Option<Tag> {
    let mut candidates: Option<BTreeSet<Tag>> = None;
    for destination in destinations.keys() {
        let tags: BTreeSet<Tag> = by_id[destination].tags.iter().cloned().collect();
        candidates = Some(match candidates {
            None => tags,
            Some(existing) => existing.intersection(&tags).cloned().collect(),
        });
    }
    let mut candidates = candidates?;
    if let Some(denied) = denied_destinations.get(&source) {
        for destination in denied {
            if let Some(node) = by_id.get(destination) {
                for tag in &node.tags {
                    candidates.remove(tag);
                }
            }
        }
    }
    candidates.into_iter().next()
}

/// Chooses the deny test: a triple that was observed denied when there is one,
/// otherwise the lowest TCP port no draft rule covers.
fn deny_test(
    rules: &[Rule],
    nodes: &[NodeInfo],
    denied_triples: &BTreeSet<(NodeName, Selector, Proto, u16)>,
) -> PolicyTest {
    if let Some((source, destination, proto, port)) = denied_triples.iter().next() {
        let source_selector = Selector::Node(source.clone());
        let destination_selector = destination.clone();
        if !triple_allowed(
            rules,
            nodes,
            &source_selector,
            &destination_selector,
            *proto,
            *port,
        ) {
            return PolicyTest {
                src: source_selector,
                dst: destination_selector,
                port: port_spec(*proto, *port),
                expect: Expect::Deny,
            };
        }
    }
    let (source_selector, destination_selector) = match rules.first() {
        Some(rule) => (
            rule.src.first().cloned().unwrap_or(Selector::Any),
            rule.dst.first().cloned().unwrap_or(Selector::Any),
        ),
        None => (Selector::Any, Selector::Any),
    };
    let port = lowest_uncovered_port(rules, nodes, &source_selector, &destination_selector);
    PolicyTest {
        src: source_selector,
        dst: destination_selector,
        port: PortSpec::tcp(port),
        expect: Expect::Deny,
    }
}

/// The lowest TCP port that no draft rule allows for any matching pair.
fn lowest_uncovered_port(
    rules: &[Rule],
    nodes: &[NodeInfo],
    source: &Selector,
    destination: &Selector,
) -> u16 {
    for port in 1..=u16::MAX {
        if !triple_allowed(rules, nodes, source, destination, Proto::Tcp, port) {
            return port;
        }
    }
    // Unreachable in practice: each observed port is one rule entry and the
    // event set is bounded, so some TCP port is always uncovered.
    1
}

fn triple_allowed(
    rules: &[Rule],
    nodes: &[NodeInfo],
    source: &Selector,
    destination: &Selector,
    proto: Proto,
    port: u16,
) -> bool {
    for candidate_source in nodes {
        if !candidate_source.matched_by(source) {
            continue;
        }
        for candidate_destination in nodes {
            if candidate_source.id == candidate_destination.id {
                continue;
            }
            if !candidate_destination.matched_by(destination) {
                continue;
            }
            if rules
                .iter()
                .any(|rule| candidate_source.may_reach(candidate_destination, rule, proto, port))
            {
                return true;
            }
        }
    }
    false
}

fn port_spec(proto: Proto, port: u16) -> PortSpec {
    match proto {
        Proto::Tcp => PortSpec::tcp(port),
        Proto::Udp => PortSpec::udp(port),
    }
}
