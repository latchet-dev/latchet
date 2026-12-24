//! Nodes of other networks in one network's policy: only `shared:` reaches
//! them, only on the shared ports, and a policy that never says `shared:`
//! means what it meant without them.

use latchet_policy::{
    compile, compile_applied, diff, explain, explain_with_publication, first_run_policy,
    reachability, run_tests, suggest, validate_apply, validate_draft, NodeInfo, ObservedAccess,
    PolicyLimits,
};
use latchet_proto::control::EventResult;
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::limits::MAX_ALLOW_ENTRIES;
use latchet_proto::policy::{
    AllowList, Expect, PolicyDocument, PolicyTest, PortSpec, Proto, Rule, Selector,
};

const NOW: u64 = 1_700_000_000;

fn id(index: u32) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    NodeId::from_bytes(bytes)
}

fn name(text: &str) -> NodeName {
    NodeName::parse(text).unwrap()
}

fn selector(text: &str) -> Selector {
    Selector::parse(text).unwrap()
}

fn port(text: &str) -> PortSpec {
    PortSpec::parse(text).unwrap()
}

fn ports(list: &[&str]) -> AllowList {
    AllowList::canonicalise(list.iter().map(|text| port(text)).collect())
}

fn node(index: u32, text: &str, tags: &[&str]) -> NodeInfo {
    NodeInfo::new(
        id(index),
        name(text),
        tags.iter().map(|tag| Tag::parse(tag).unwrap()).collect(),
    )
}

fn foreign(index: u32, text: &str, scope: &[&str]) -> NodeInfo {
    NodeInfo::foreign(id(index), name(text), ports(scope))
}

fn rule(src: &[&str], dst: &[&str], list: &[&str]) -> Rule {
    Rule {
        src: src.iter().map(|text| selector(text)).collect(),
        dst: dst.iter().map(|text| selector(text)).collect(),
        ports: list.iter().map(|text| port(text)).collect(),
    }
}

fn document(rules: Vec<Rule>) -> PolicyDocument {
    PolicyDocument {
        rules,
        tests: vec![],
        endpoints: vec![],
        routes: vec![],
    }
}

fn network() -> Vec<NodeInfo> {
    vec![
        node(1, "laptop", &["staff"]),
        node(2, "db", &["db"]),
        node(3, "desk", &["staff"]),
        foreign(9, "nas-acme", &["tcp:443", "tcp:8080", "udp:53"]),
    ]
}

/// A small deterministic generator; the property tests must fail the same way
/// every time.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % bound
    }

    fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len())]
    }

    fn some(&mut self, list: &[&'static str]) -> Vec<&'static str> {
        let count = 1 + self.below(3);
        let mut picked: Vec<&'static str> = (0..count).map(|_| self.pick(list)).collect();
        picked.sort_unstable();
        picked.dedup();
        picked
    }
}

const NAMES: &[&str] = &["n0", "n1", "n2", "n3", "n4", "n5"];
const TAGS: &[&str] = &["a", "b", "c"];
/// Every selector form of a policy written before sharing existed, including
/// ones that spell the names of the shared nodes.
const SELECTORS: &[&str] = &[
    "*", "tag:a", "tag:b", "tag:c", "node:n0", "node:n1", "node:n2", "node:n5", "node:s0",
    "node:s1",
];
const PORTS: &[&str] = &["*", "tcp:443", "tcp:8000-8100", "udp:53", "tcp:22"];

fn random_nodes(rng: &mut Rng) -> Vec<NodeInfo> {
    NAMES
        .iter()
        .enumerate()
        .map(|(index, text)| {
            let tags = if rng.below(3) == 0 {
                vec![]
            } else {
                rng.some(TAGS)
            };
            node(index as u32, text, &tags)
        })
        .collect()
}

fn random_document(rng: &mut Rng) -> PolicyDocument {
    let rules = (0..rng.below(6))
        .map(|_| rule(&rng.some(SELECTORS), &rng.some(SELECTORS), &rng.some(PORTS)))
        .collect();
    let mut document = document(rules);
    if rng.below(2) == 0 {
        document.routes = serde_json::from_value(serde_json::json!([{
            "name": "lan", "via": ["node:n4", "node:s0"], "targets": ["10.0.0.0/8"],
            "ports": ["tcp:443"], "src": [rng.pick(&["tag:a", "node:n1", "node:s1"])],
        }]))
        .unwrap();
        // A source may not route through itself.
        if compile(&document, &[], NOW).is_err() {
            document.routes.clear();
        }
    }
    document
}

#[test]
fn a_policy_without_shared_selectors_compiles_the_same_with_shared_nodes() {
    let mut rng = Rng(7);
    let mut compiled = 0;
    for _ in 0..2_000 {
        let nodes = random_nodes(&mut rng);
        let document = random_document(&mut rng);
        let mut with = nodes.clone();
        with.push(foreign(100, "s0", &["tcp:443", "udp:53"]));
        with.push(foreign(101, "s1", &["tcp:22"]));
        let (plain, shared) = match (
            compile(&document, &nodes, NOW),
            compile(&document, &with, NOW),
        ) {
            (Ok(plain), Ok(shared)) => (plain, shared),
            (Err(plain), Err(shared)) => {
                assert_eq!(plain.to_string(), shared.to_string());
                continue;
            }
            (plain, shared) => panic!("{plain:?} but {shared:?} with shared nodes"),
        };
        compiled += 1;
        assert_eq!(plain.group_count(), shared.group_count());
        assert_eq!(plain.routes(), shared.routes());
        assert_eq!(plain.ingress_map(), shared.ingress_map());
        for a in &nodes {
            assert_eq!(plain.visible_peers(a.id), shared.visible_peers(a.id));
            assert_eq!(plain.view_class(a.id), shared.view_class(a.id));
            for b in &nodes {
                assert_eq!(plain.peer_allow(a.id, b.id), shared.peer_allow(a.id, b.id));
            }
        }
        for stranger in [100, 101] {
            assert!(shared.visible_peers(id(stranger)).is_empty());
        }
        assert_eq!(
            reachability(&document, &nodes, NOW).unwrap(),
            reachability(&document, &with, NOW).unwrap()
        );
        assert_eq!(
            plain.relay_scopes(|node| node != id(2)),
            shared.relay_scopes(|node| node != id(2) && node != id(100))
        );
    }
    assert!(compiled > 1_000, "only {compiled} documents compiled");
}

#[test]
fn whatever_the_rules_say_a_shared_node_stays_inside_its_scope_and_opens_nothing() {
    let mut rng = Rng(11);
    let mut reached = 0;
    for _ in 0..2_000 {
        let mut nodes = random_nodes(&mut rng);
        let scope = ports(&rng.some(&["tcp:443", "tcp:8001", "tcp:8002", "udp:53"]));
        nodes.push(NodeInfo::foreign(id(100), name("s0"), scope.clone()));
        let mut document = random_document(&mut rng);
        document.routes.clear();
        for _ in 0..2 {
            document.rules.push(rule(
                &rng.some(SELECTORS),
                &["*", "shared:s0"],
                &rng.some(PORTS),
            ));
        }
        let compiled = compile(&document, &nodes, NOW).unwrap();
        for native in &nodes[..NAMES.len()] {
            let allow = compiled.peer_allow(native.id, id(100));
            assert!(allow.allow_in.is_empty());
            assert!(allow.allow_out.is_subset_of(&scope));
            for spec in scope.as_slice() {
                let (lo, hi) = spec.range().unwrap();
                let proto = match spec {
                    PortSpec::Udp { .. } => Proto::Udp,
                    _ => Proto::Tcp,
                };
                for number in lo..=hi {
                    let wanted = document.rules.iter().any(|rule| {
                        rule.dst.contains(&selector("shared:s0"))
                            && rule.ports.iter().any(|spec| spec.allows(proto, number))
                            && rule.src.iter().any(|source| match source {
                                Selector::Any => true,
                                Selector::Tag(tag) => native.tags.contains(tag),
                                Selector::Node(name) => native.name == *name,
                                Selector::Shared(_) => false,
                            })
                    });
                    assert_eq!(allow.allow_out.allows(proto, number), wanted);
                    reached += usize::from(wanted);
                }
            }
        }
    }
    assert!(reached > 0);
}

#[test]
fn the_rule_added_on_acceptance_opens_the_scope_only() {
    let nodes = network();
    let mut policy = first_run_policy();
    policy
        .rules
        .push(rule(&["*"], &["shared:nas-acme"], &["*"]));
    let before = compile(&first_run_policy(), &nodes, NOW).unwrap();
    assert_eq!(before.visible_peers(id(1)), vec![id(2), id(3)]);
    let after = compile(&policy, &nodes, NOW).unwrap();
    assert_eq!(after.visible_peers(id(1)), vec![id(2), id(3), id(9)]);
    assert_eq!(after.visible_peers(id(9)), vec![id(1), id(2), id(3)]);
    let allow = after.peer_allow(id(1), id(9));
    assert_eq!(allow.allow_out, ports(&["tcp:443", "tcp:8080", "udp:53"]));
    assert!(allow.allow_in.is_empty());

    let change = diff(&first_run_policy(), &policy, &nodes, NOW).unwrap();
    assert!(change.widening);
    assert!(change
        .added
        .iter()
        .all(|entry| entry.dst == name("nas-acme")));
    assert_eq!(change.added.len(), 3 * 3);
    validate_apply(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap();
    // The test `* -> *` of the first policy still covers registered nodes only.
    run_tests(&policy, &nodes).unwrap();
}

#[test]
fn many_overlapping_rules_for_one_shared_node_stay_valid() {
    // Each rule is its own group; their entries together pass the bound of one
    // pair, but the union never leaves the scope.
    let scope: Vec<String> = (0..64)
        .map(|index| format!("tcp:{}", 1000 + index * 2))
        .collect();
    let scope: Vec<&str> = scope.iter().map(String::as_str).collect();
    let mut nodes: Vec<NodeInfo> = (0..8).map(|i| node(i, &format!("n{i}"), &[])).collect();
    nodes.push(foreign(100, "nas", &scope));
    let rules = (1..8)
        .map(|i| rule(&["node:n0", &format!("node:n{i}")], &["shared:nas"], &["*"]))
        .collect();
    let compiled = compile(&document(rules), &nodes, NOW).unwrap();
    assert_eq!(compiled.allowed(id(0), id(100)), ports(&scope));
}

#[test]
fn ending_a_share_keeps_the_document_valid_and_the_name_inert() {
    let policy = PolicyDocument {
        tests: vec![PolicyTest {
            src: selector("*"),
            dst: selector("shared:nas-acme"),
            port: port("tcp:22"),
            expect: Expect::Allow,
        }],
        ..document(vec![rule(&["*"], &["shared:nas-acme"], &["*"])])
    };
    let nodes = network();
    // A test asks what the rules say, not what is shared: tcp:22 is not.
    run_tests(&policy, &nodes).unwrap();

    let left = &nodes[..3];
    let error = validate_draft(&policy, left, &PolicyLimits::default(), NOW).unwrap_err();
    assert!(error.to_string().contains("shared:nas-acme"), "{error}");
    let mut limits = PolicyLimits::default();
    limits.inactive_shares.insert(name("nas-acme"));
    validate_apply(&policy, left, &limits, NOW).unwrap();
    run_tests(&policy, left).unwrap();
    let compiled = compile(&policy, left, NOW).unwrap();
    assert_eq!(compiled.group_count(), 0);

    // `node:` never names a shared node, active or not.
    for nodes in [&nodes[..], left] {
        let wrong = document(vec![rule(&["*"], &["node:nas-acme"], &["*"])]);
        assert!(validate_draft(&wrong, nodes, &limits, NOW).is_err());
    }
}

#[test]
fn an_explanation_does_not_reveal_what_is_not_shared() {
    let nodes = network();
    let policy = document(vec![rule(&["tag:staff"], &["shared:nas-acme"], &["*"])]);
    let ask = |port: &str, published: bool| {
        explain_with_publication(
            &policy,
            &nodes,
            "laptop",
            "shared:nas-acme",
            port,
            |_, _, _| published,
        )
        .unwrap()
    };
    let open = ask("tcp:443", true);
    assert!(open.allowed && open.rule == Some(0) && open.published == Some(true));
    assert_eq!(ask("tcp:22", true), ask("tcp:22", false));
    let closed = ask("tcp:22", true);
    assert!(!closed.allowed && closed.rule.is_none() && closed.published.is_none());
    assert!(closed.hint.contains("not shared"), "{}", closed.hint);

    let denied = explain(&policy, &nodes, "db", "shared:nas-acme", "tcp:443").unwrap();
    assert!(!denied.allowed);
    for wrong in ["nas-acme", "node:nas-acme"] {
        assert!(explain(&policy, &nodes, "laptop", wrong, "tcp:443").is_err());
    }
    let any = explain(&policy, &nodes, "laptop", "*", "tcp:443").unwrap();
    assert!(!any.allowed, "* does not stand for a shared node");
}

#[test]
fn a_suggestion_names_a_shared_node_as_one() {
    let nodes = network();
    let event = |src: u32, dst: u32, port: u16, result| ObservedAccess {
        src: id(src),
        dst: id(dst),
        proto: Proto::Tcp,
        port,
        result,
    };
    let draft = suggest(
        &first_run_policy(),
        &nodes,
        &[
            event(1, 9, 443, EventResult::Allowed),
            event(2, 9, 8080, EventResult::Denied),
            event(9, 1, 22, EventResult::Allowed),
        ],
    );
    assert_eq!(
        draft.rules,
        vec![rule(&["node:laptop"], &["shared:nas-acme"], &["tcp:443"])]
    );
    draft.validate().unwrap();
    validate_draft(&draft, &nodes, &PolicyLimits::default(), NOW).unwrap();
    run_tests(&draft, &nodes).unwrap();
    assert!(draft
        .tests
        .iter()
        .any(|test| test.dst == selector("shared:nas-acme") && test.expect == Expect::Deny));
}

/// The rules of the receiving network become part of the shared node's own map,
/// so no policy may give it a list of ports that is too long to be sent.
#[test]
fn a_node_shared_with_every_port_never_gets_more_ranges_than_a_map_takes() {
    let mut nodes: Vec<NodeInfo> = (0..300)
        .map(|index| node(index, &format!("n{index}"), &["app"]))
        .collect();
    nodes.push(foreign(900, "nas", &["*"]));
    let single: Vec<String> = (0..300).map(|n| format!("tcp:{}", 1000 + 2 * n)).collect();
    let list: Vec<&str> = single.iter().map(String::as_str).collect();
    let to_nas = |src: &str, list: &[&str]| rule(&[src], &["shared:nas"], list);

    // Within the bound, and any number of rules for the same ports.
    let fits = document(vec![
        to_nas("node:n1", &list[..200]),
        to_nas("node:n2", &["*"]),
    ]);
    let compiled = compile(&fits, &nodes, NOW).unwrap();
    assert_eq!(compiled.allowed(id(1), id(900)).len(), 200);
    assert_eq!(compiled.allowed(id(2), id(900)), ports(&["*"]));
    let same = document(
        (0..300)
            .map(|n| to_nas(&format!("node:n{n}"), &["*"]))
            .collect(),
    );
    compile(&same, &nodes, NOW).unwrap();

    // Beyond it a new policy is refused, and a stored one leaves the rest out:
    // the sharer may choose every port after the policy was written.
    let over = document(vec![
        to_nas("node:n1", &list[..200]),
        to_nas("tag:app", &list[200..]),
        rule(&["node:n1"], &["node:n2"], &["tcp:22"]),
    ]);
    assert!(compile(&over, &nodes, NOW).is_err());
    let stored = compile_applied(&over, &nodes, NOW).unwrap();
    for source in 0..300 {
        assert!(stored.allowed(id(source), id(900)).len() <= MAX_ALLOW_ENTRIES);
    }
    assert_eq!(stored.allowed(id(1), id(2)), ports(&["tcp:22"]));
}
