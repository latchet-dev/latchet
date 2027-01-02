//! Integration tests for the policy engine: default denial, selector matching,
//! compilation and map minimisation, reachability diffs, public ingress, self
//! tests, suggestions, the first-run document and the performance bounds.

use std::time::Instant;

use serde_json::json;

use latchet_policy::{
    compile, compile_applied, diff, explain, explain_with_publication, first_run_policy,
    reachability, run_tests, suggest, test_outcomes, validate_apply, validate_draft,
    IngressSummary, NodeInfo, ObservedAccess, PolicyDiff, PolicyError, PolicyLimits, ReachEntry,
    WarningKind, GATEWAY_TAG,
};
use latchet_proto::control::EventResult;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::policy::{
    Expect, IngressEndpointSpec, PolicyDocument, PolicyTest, PortSpec, Proto, Rule, Selector,
    UtcTimestamp,
};

/// A fixed reference time so that expiry decisions are deterministic.
const NOW: u64 = 1_700_000_000;

fn node_id(index: u32) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_le_bytes());
    NodeId::from_bytes(bytes)
}

fn name(text: &str) -> NodeName {
    NodeName::parse(text).expect("test node name is valid")
}

fn tag(text: &str) -> Tag {
    Tag::parse(text).expect("test tag is valid")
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

fn document(
    rules: Vec<Rule>,
    tests: Vec<PolicyTest>,
    endpoints: Vec<IngressEndpointSpec>,
) -> PolicyDocument {
    PolicyDocument {
        rules,
        tests,
        endpoints,
        routes: vec![],
    }
}

fn reach(src: &str, dst: &str, proto: Proto, lo: u16, hi: u16) -> ReachEntry {
    ReachEntry {
        src: name(src),
        dst: name(dst),
        proto,
        lo,
        hi,
    }
}

fn ingress(
    endpoint_name: &str,
    gateway: &str,
    listen: u16,
    target: &str,
    target_port: u16,
    cidrs: &[&str],
    expires_at: Option<u64>,
) -> IngressEndpointSpec {
    IngressEndpointSpec {
        name: name(endpoint_name),
        gateway: selector(&format!("node:{gateway}")),
        listen: PortSpec::tcp(listen),
        target: selector(&format!("node:{target}")),
        port: PortSpec::tcp(target_port),
        allow_cidrs: cidrs
            .iter()
            .map(|text| Ipv4Cidr::parse(text).expect("test cidr is valid"))
            .collect(),
        expires_at: expires_at.map(UtcTimestamp::from_unix),
    }
}

/// One agent, one database and one unrelated node used by several tests.
fn three_nodes() -> Vec<NodeInfo> {
    vec![
        node(1, "agent", &["agent"]),
        node(2, "db", &["db"]),
        node(3, "scratch", &[]),
    ]
}

fn agent_db_policy() -> PolicyDocument {
    document(
        vec![rule(&["tag:agent"], &["tag:db"], &["tcp:5432"])],
        vec![],
        vec![],
    )
}

#[test]
fn default_deny_when_no_rule_matches() {
    let nodes = three_nodes();
    let policy = document(vec![], vec![], vec![]);
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    for from in &nodes {
        for to in &nodes {
            assert!(
                compiled.allowed(from.id, to.id).is_empty(),
                "an empty policy allows nothing"
            );
        }
    }
    assert!(compiled.visible_peers(node_id(1)).is_empty());
    assert!(compiled.allowed(node_id(1), node_id(2)).is_empty());
    let reachable = reachability(&policy, &nodes, NOW).unwrap();
    assert!(reachable.is_empty());
    let explanation = explain(&policy, &nodes, "agent", "db", "tcp:5432").unwrap();
    assert!(!explanation.allowed);
    assert_eq!(explanation.reason(), "default_deny");
    assert_eq!(explanation.rule, None);
    assert!(explanation.hint.contains("no rule matches"));
}

#[test]
fn selectors_match_by_name_and_tag() {
    let nodes = three_nodes();
    let compiled = compile(&agent_db_policy(), &nodes, NOW).unwrap();
    assert_eq!(
        compiled.allowed(node_id(1), node_id(2)),
        latchet_proto::policy::AllowList::canonicalise(vec![port("tcp:5432")])
    );
    assert!(compiled.allowed(node_id(1), node_id(3)).is_empty());
    assert!(compiled.allowed(node_id(3), node_id(2)).is_empty());
    assert!(compiled.allowed(node_id(2), node_id(1)).is_empty());

    // A node: selector names one node and nothing else.
    let by_name = document(
        vec![rule(&["node:agent"], &["node:db"], &["tcp:1"])],
        vec![],
        vec![],
    );
    let compiled = compile(&by_name, &nodes, NOW).unwrap();
    assert_eq!(compiled.allowed(node_id(1), node_id(2)).len(), 1);
    assert!(compiled.allowed(node_id(1), node_id(3)).is_empty());
}

#[test]
fn one_direction_is_enough_to_see_a_peer() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["node:db"], &["node:agent"], &["tcp:5432"])],
        vec![],
        vec![],
    );
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    assert_eq!(compiled.visible_peers(node_id(1)), vec![node_id(2)]);
    assert_eq!(compiled.visible_peers(node_id(2)), vec![node_id(1)]);
    assert!(compiled.visible_peers(node_id(3)).is_empty());
    let pair = compiled.peer_allow(node_id(1), node_id(2));
    assert_eq!(
        pair.allow_in,
        latchet_proto::policy::AllowList::canonicalise(vec![port("tcp:5432")]),
        "the agent receives connections from the db"
    );
    assert!(pair.allow_out.is_empty(), "the agent cannot dial the db");
}

#[test]
fn self_pairs_never_appear_in_a_map() {
    let nodes = three_nodes();
    let compiled = compile(
        &document(vec![rule(&["*"], &["*"], &["*"])], vec![], vec![]),
        &nodes,
        NOW,
    )
    .unwrap();
    for node in &nodes {
        assert!(!compiled.visible_peers(node.id).contains(&node.id));
        assert!(compiled.allowed(node.id, node.id).is_empty());
    }
}

#[test]
fn wildcard_rule_allows_every_ordered_pair() {
    let nodes = three_nodes();
    let compiled = compile(
        &document(vec![rule(&["*"], &["*"], &["*"])], vec![], vec![]),
        &nodes,
        NOW,
    )
    .unwrap();
    // Three nodes give six ordered pairs; the loop below walks every ordered
    // pair and every node's visible set, which is the same statement.
    let mut allowed_pairs = 0;
    for from in &nodes {
        assert_eq!(compiled.visible_peers(from.id).len(), 2);
        for to in &nodes {
            if from.id == to.id {
                continue;
            }
            assert_eq!(
                compiled.allowed(from.id, to.id),
                latchet_proto::policy::AllowList::canonicalise(vec![PortSpec::Any]),
                "{} to {} must be allowed everywhere",
                from.name,
                to.name
            );
            allowed_pairs += 1;
        }
    }
    assert_eq!(allowed_pairs, 6);
}

#[test]
fn port_ranges_are_kept_as_ranges() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["tag:agent"], &["tag:db"], &["tcp:8000-8100"])],
        vec![],
        vec![],
    );
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    assert_eq!(
        compiled.allowed(node_id(1), node_id(2)).as_slice(),
        &[PortSpec::Tcp { lo: 8000, hi: 8100 }]
    );
    let reachable = reachability(&policy, &nodes, NOW).unwrap();
    assert_eq!(
        reachable.entries(),
        &[reach("agent", "db", Proto::Tcp, 8000, 8100)]
    );
    assert_eq!(
        reachable.to_text(),
        "agent -> db : tcp:8000-8100",
        "a range is one human readable line"
    );
}

#[test]
fn adjacent_ranges_merge_into_one_canonical_entry() {
    let nodes = three_nodes();
    let policy = document(
        vec![
            rule(&["tag:agent"], &["tag:db"], &["tcp:8000-8100"]),
            rule(&["node:agent"], &["node:db"], &["tcp:8101-8200"]),
            rule(&["tag:agent"], &["node:db"], &["tcp:9000"]),
            rule(&["tag:agent"], &["tag:db"], &["tcp:9001-9100"]),
        ],
        vec![],
        vec![],
    );
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    assert_eq!(
        compiled.allowed(node_id(1), node_id(2)).as_slice(),
        &[
            PortSpec::Tcp { lo: 8000, hi: 8200 },
            PortSpec::Tcp { lo: 9000, hi: 9100 },
        ]
    );
}

#[test]
fn wildcard_and_specific_ports_merge_to_the_wildcard() {
    let nodes = three_nodes();
    let policy = document(
        vec![
            rule(&["tag:agent"], &["tag:db"], &["tcp:5432"]),
            rule(&["tag:agent"], &["tag:db"], &["*"]),
        ],
        vec![],
        vec![],
    );
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    assert_eq!(
        compiled.allowed(node_id(1), node_id(2)).as_slice(),
        &[PortSpec::Any]
    );
}

#[test]
fn a_too_many_range_pair_is_rejected() {
    let nodes = three_nodes();
    let mut rules = Vec::new();
    // Non-adjacent ports so that every port stays its own canonical range.
    for offset in 0..257u16 {
        let port_number = 1000 + offset * 2;
        let port_text = format!("tcp:{port_number}");
        rules.push(rule(&["tag:agent"], &["tag:db"], &[port_text.as_str()]));
    }
    let result = compile(&document(rules, vec![], vec![]), &nodes, NOW);
    match result {
        Err(PolicyError::InvalidPolicy { message }) => {
            assert!(message.contains("256"), "{message}");
        }
        other => panic!("expected the 256 range limit to reject the policy, got {other:?}"),
    }
}

#[test]
fn passing_tests_are_accepted() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["tag:agent"], &["tag:db"], &["tcp:5432"])],
        vec![
            PolicyTest {
                src: selector("tag:agent"),
                dst: selector("tag:db"),
                port: port("tcp:5432"),
                expect: Expect::Allow,
            },
            PolicyTest {
                src: selector("tag:agent"),
                dst: selector("tag:db"),
                port: port("tcp:22"),
                expect: Expect::Deny,
            },
        ],
        vec![],
    );
    assert_eq!(run_tests(&policy, &nodes), Ok(()));
}

#[test]
fn each_passing_test_reports_how_many_pairs_it_checked() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["tag:agent"], &["tag:db"], &["tcp:5432"])],
        vec![
            PolicyTest {
                src: selector("tag:agent"),
                dst: selector("tag:db"),
                port: port("tcp:5432"),
                expect: Expect::Allow,
            },
            PolicyTest {
                src: selector("*"),
                dst: selector("tag:db"),
                port: port("tcp:22"),
                expect: Expect::Deny,
            },
            // A tag no node carries yet: the test passes without checking
            // anything, which is what a reviewer needs to see.
            PolicyTest {
                src: selector("tag:billing"),
                dst: selector("tag:db"),
                port: port("tcp:5432"),
                expect: Expect::Deny,
            },
        ],
        vec![],
    );
    let pairs: Vec<usize> = test_outcomes(&policy, &nodes)
        .expect("tests pass")
        .iter()
        .map(|outcome| outcome.pairs)
        .collect();
    assert_eq!(pairs, vec![1, 2, 0]);
}

#[test]
fn a_test_that_matches_no_pair_is_vacuously_satisfied() {
    let nodes = three_nodes();
    let policy = document(
        vec![],
        vec![
            PolicyTest {
                src: selector("tag:future"),
                dst: selector("tag:not-yet"),
                port: port("tcp:1"),
                expect: Expect::Allow,
            },
            PolicyTest {
                src: selector("tag:future"),
                dst: selector("node:db"),
                port: port("tcp:1"),
                expect: Expect::Deny,
            },
        ],
        vec![],
    );
    assert_eq!(
        run_tests(&policy, &nodes),
        Ok(()),
        "a tag that no node carries yet must not block a document"
    );
    // The unused tag is still visible to the reviewer as a warning.
    let validation = validate_draft(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap();
    assert!(validation
        .warnings
        .iter()
        .any(|warning| warning.kind == WarningKind::UnusedTag));
}

#[test]
fn a_failing_test_reports_index_expectation_and_outcome() {
    let nodes = three_nodes();
    let policy = document(
        vec![],
        vec![PolicyTest {
            src: selector("tag:agent"),
            dst: selector("tag:db"),
            port: port("tcp:5432"),
            expect: Expect::Allow,
        }],
        vec![],
    );
    match run_tests(&policy, &nodes) {
        Err(PolicyError::TestFailed {
            index,
            expected,
            actual,
            src,
            dst,
            port: port_text,
            message,
        }) => {
            assert_eq!(index, 0);
            assert_eq!(expected, Expect::Allow);
            assert!(!actual);
            assert_eq!(src, "tag:agent");
            assert_eq!(dst, "tag:db");
            assert_eq!(port_text, "tcp:5432");
            assert!(message.contains("test 0"), "{message}");
            assert!(message.contains("expects allow"), "{message}");
        }
        other => panic!("expected a test failure, got {other:?}"),
    }
    let error = run_tests(&policy, &nodes).unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyTestFailed);
    let object = error.to_error_object();
    assert_eq!(object.code, ErrorCode::PolicyTestFailed);
    assert!(!object.hint.is_empty());
}

#[test]
fn an_allow_test_requires_every_matching_pair_to_be_allowed() {
    let nodes = vec![
        node(1, "agent", &["agent"]),
        node(2, "db", &["db"]),
        node(3, "scratch", &[]),
    ];
    // Only the agent may reach the db, so a wildcard source test must fail:
    // the scratch node is denied and a test cannot claim otherwise.
    let policy = document(
        vec![rule(&["tag:agent"], &["node:db"], &["tcp:1"])],
        vec![PolicyTest {
            src: selector("*"),
            dst: selector("node:db"),
            port: port("tcp:1"),
            expect: Expect::Allow,
        }],
        vec![],
    );
    assert!(matches!(
        run_tests(&policy, &nodes),
        Err(PolicyError::TestFailed { .. })
    ));
}

#[test]
fn a_deny_test_requires_every_matching_pair_to_be_denied() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["tag:agent"], &["tag:db"], &["tcp:5432"])],
        vec![PolicyTest {
            src: selector("*"),
            dst: selector("tag:db"),
            port: port("tcp:5432"),
            expect: Expect::Deny,
        }],
        vec![],
    );
    assert!(matches!(
        run_tests(&policy, &nodes),
        Err(PolicyError::TestFailed { .. })
    ));
}

#[test]
fn reachability_is_canonical_and_sorted() {
    let nodes = vec![
        node(1, "a", &["agent"]),
        node(2, "b", &["db"]),
        node(3, "c", &["db"]),
    ];
    let policy = document(
        vec![
            rule(&["tag:agent"], &["tag:db"], &["udp:53"]),
            rule(&["tag:agent"], &["tag:db"], &["tcp:8000-8100"]),
        ],
        vec![],
        vec![],
    );
    let reachable = reachability(&policy, &nodes, NOW).unwrap();
    assert_eq!(
        reachable.entries(),
        &[
            reach("a", "b", Proto::Tcp, 8000, 8100),
            reach("a", "b", Proto::Udp, 53, 53),
            reach("a", "c", Proto::Tcp, 8000, 8100),
            reach("a", "c", Proto::Udp, 53, 53),
        ]
    );
    assert_eq!(
        reachable.lines(),
        vec![
            "a -> b : tcp:8000-8100",
            "a -> b : udp:53",
            "a -> c : tcp:8000-8100",
            "a -> c : udp:53",
        ]
    );
}

#[test]
fn reach_entry_json_matches_the_specification() {
    let entry = reach("a", "b", Proto::Tcp, 5432, 5432);
    assert_eq!(
        serde_json::to_value(&entry).unwrap(),
        json!({"src": "a", "dst": "b", "proto": "tcp", "lo": 5432, "hi": 5432})
    );
    let range = reach("a", "b", Proto::Tcp, 8000, 8100);
    assert_eq!(
        serde_json::to_value(&range).unwrap(),
        json!({"src": "a", "dst": "b", "proto": "tcp", "lo": 8000, "hi": 8100})
    );
}

#[test]
fn tag_selectors_pick_up_a_tag_added_later() {
    let before = vec![node(1, "agent", &[]), node(2, "db", &[])];
    let after = vec![node(1, "agent", &[]), node(2, "db", &["db"])];
    let policy = document(vec![rule(&["*"], &["tag:db"], &["tcp:1"])], vec![], vec![]);
    let empty = compile(&policy, &before, NOW).unwrap();
    assert!(empty.allowed(node_id(1), node_id(2)).is_empty());
    assert!(!empty.is_visible(node_id(1), node_id(2)));
    let compiled = compile(&policy, &after, NOW).unwrap();
    assert!(compiled.is_visible(node_id(1), node_id(2)));
}

#[test]
fn an_unused_tag_is_a_warning_not_an_error() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["tag:nobody"], &["*"], &["tcp:1"])],
        vec![],
        vec![],
    );
    let validation = validate_draft(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap();
    assert_eq!(validation.warnings.len(), 1);
    assert_eq!(validation.warnings[0].kind, WarningKind::UnusedTag);
    assert!(validation.warnings[0].message.contains("nobody"));
}

#[test]
fn diff_reports_added_and_removed_ranges_as_one_entry_each() {
    let nodes = vec![node(1, "a", &[]), node(2, "b", &[])];
    let before = document(
        vec![rule(&["node:a"], &["node:b"], &["tcp:8000-8100"])],
        vec![],
        vec![],
    );
    let after = document(
        vec![rule(&["node:a"], &["node:b"], &["tcp:8050-8200"])],
        vec![],
        vec![],
    );
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    assert_eq!(
        difference.added,
        vec![reach("a", "b", Proto::Tcp, 8101, 8200)],
        "only the new tail of the range is added"
    );
    assert_eq!(
        difference.removed,
        vec![reach("a", "b", Proto::Tcp, 8000, 8049)],
        "only the dropped head of the range is removed"
    );
    assert!(difference.widening);
    assert!(difference
        .widening_reason()
        .unwrap()
        .contains("new reachable"));
    assert!(difference.to_text().contains("+ a -> b : tcp:8101-8200"));
    assert!(difference.to_text().contains("widening: yes"));
}

#[test]
fn changing_a_routes_router_is_widening() {
    // Two routers and a source: moving the route from one router to the other
    // changes which node sees the customer's traffic, even though the targets,
    // ports and sources are identical.
    let nodes = vec![
        node(10, "connector1", &["router"]),
        node(13, "connector2", &["router"]),
        node(11, "vendor1", &["saas"]),
    ];
    let before = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.0/24"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let after = route_document(vec![route_spec(
        "crm-db",
        "connector2",
        &["10.20.0.0/24"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    assert_eq!(difference.routes_changed.len(), 1);
    assert!(
        difference.widening,
        "moving a route to another router must be marked widening"
    );
    assert!(difference.to_text().contains("~ route crm-db"));
}

#[test]
fn a_narrowing_diff_is_not_widening() {
    let nodes = vec![node(1, "a", &[]), node(2, "b", &[])];
    let before = document(
        vec![rule(&["node:a"], &["node:b"], &["tcp:8000-8100"])],
        vec![],
        vec![],
    );
    let after = document(
        vec![rule(&["node:a"], &["node:b"], &["tcp:8000-8099"])],
        vec![],
        vec![],
    );
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    assert!(difference.added.is_empty());
    assert_eq!(
        difference.removed,
        vec![reach("a", "b", Proto::Tcp, 8100, 8100)]
    );
    assert!(!difference.widening);
    assert_eq!(difference.widening_reason(), None);
    assert!(difference.to_text().contains("widening: no"));
}

#[test]
fn an_unchanged_policy_has_an_empty_diff() {
    let policy = agent_db_policy();
    let difference = diff(&policy, &policy, &three_nodes(), NOW).unwrap();
    assert!(difference.is_empty());
    assert!(!difference.widening);
}

#[test]
fn a_policy_diff_round_trips_through_json() {
    let nodes = vec![
        node(1, "gw", &["gateway"]),
        node(2, "web", &[]),
        node(3, "agent", &["agent"]),
    ];
    let before = document(
        vec![rule(&["tag:agent"], &["node:web"], &["tcp:80"])],
        vec![],
        vec![],
    );
    let after = document(
        vec![rule(&["tag:agent"], &["node:web"], &["tcp:80-90"])],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    let encoded = serde_json::to_value(&difference).unwrap();
    let decoded: PolicyDiff = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, difference, "a proposal stores the diff as json");
    assert_eq!(
        decoded.added.len(),
        2,
        "the new port range and the ingress implicit permission are both added"
    );
    assert_eq!(decoded.endpoints_added.len(), 1);
}

#[test]
fn adding_ingress_adds_one_implicit_permission() {
    let nodes = vec![
        node(1, "gw", &["gateway"]),
        node(2, "web", &[]),
        node(3, "other", &[]),
    ];
    let before = document(vec![], vec![], vec![]);
    let after = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    assert_eq!(
        difference.added,
        vec![reach("gw", "web", Proto::Tcp, 8000, 8000)]
    );
    assert_eq!(
        difference.endpoints_added,
        vec![IngressSummary {
            name: name("demo"),
            gateway: name("gw"),
            listen: 8443,
            target: name("web"),
            port: 8000,
            allow_cidrs: vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
            expires_at: None,
        }]
    );
    assert!(difference.widening);
    assert!(difference.endpoints_removed.is_empty());

    let compiled = compile(&after, &nodes, NOW).unwrap();
    assert!(compiled.is_gateway(node_id(1)));
    assert!(!compiled.is_gateway(node_id(2)));
    assert_eq!(compiled.ingress_for(node_id(1)).len(), 1);
    assert_eq!(compiled.ingress_for(node_id(3)), &[]);
    assert_eq!(
        compiled.allowed(node_id(1), node_id(2)).as_slice(),
        &[PortSpec::tcp(8000)],
        "the gateway may reach exactly the target port"
    );
    assert!(compiled.allowed(node_id(1), node_id(3)).is_empty());
    assert!(compiled.allowed(node_id(3), node_id(2)).is_empty());
    let endpoint = compiled.ingress_for(node_id(1))[0].to_netmap();
    assert_eq!(endpoint.listen, PortSpec::tcp(8443));
    assert_eq!(endpoint.port, PortSpec::tcp(8000));
    assert_eq!(endpoint.target, node_id(2));
    assert_eq!(endpoint.expires_at, None);
    assert_eq!(endpoint.name, "demo");
}

#[test]
fn removing_ingress_is_reported_and_is_widening() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let before = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let after = document(vec![], vec![], vec![]);
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    assert_eq!(difference.endpoints_added.len(), 0);
    assert_eq!(difference.endpoints_removed.len(), 1);
    assert_eq!(
        difference.removed,
        vec![reach("gw", "web", Proto::Tcp, 8000, 8000)]
    );
    assert!(
        difference.widening,
        "any change to a public listener is flagged, including its removal"
    );
}

#[test]
fn changing_ingress_is_reported_as_a_change() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let before = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let after = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["10.0.0.0/8"],
            None,
        )],
    );
    let difference = diff(&before, &after, &nodes, NOW).unwrap();
    assert!(difference.added.is_empty());
    assert!(difference.removed.is_empty());
    assert_eq!(difference.endpoints_changed.len(), 1);
    let change = &difference.endpoints_changed[0];
    assert_eq!(change.name, name("demo"));
    assert_eq!(
        change.before.allow_cidrs,
        vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()]
    );
    assert_eq!(
        change.after.allow_cidrs,
        vec![Ipv4Cidr::parse("10.0.0.0/8").unwrap()]
    );
    assert!(difference.widening);
    assert!(difference.to_text().contains("~ ingress demo"));
}

#[test]
fn expired_ingress_is_excluded_reported_and_rejected() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let expired = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            Some(NOW - 1),
        )],
    );
    let compiled = compile(&expired, &nodes, NOW).unwrap();
    assert!(compiled.ingress_map().is_empty());
    assert!(!compiled.is_gateway(node_id(1)));
    assert!(
        compiled.allowed(node_id(1), node_id(2)).is_empty(),
        "no implicit permission survives expiry"
    );
    assert!(compiled.visible_peers(node_id(1)).is_empty());
    let validation = validate_draft(&expired, &nodes, &PolicyLimits::default(), NOW).unwrap();
    assert_eq!(validation.warnings.len(), 1);
    assert_eq!(validation.warnings[0].kind, WarningKind::ExpiredIngress);
    assert!(validation.warnings[0].message.contains("demo"));
    let error = validate_apply(&expired, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);

    let future = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            Some(NOW + 60),
        )],
    );
    let compiled = compile(&future, &nodes, NOW).unwrap();
    assert_eq!(compiled.ingress_for(node_id(1)).len(), 1);
    assert_eq!(
        compiled.ingress_for(node_id(1))[0].expires_at,
        Some(NOW + 60)
    );
}

#[test]
fn ingress_gateway_must_carry_the_gateway_tag() {
    let nodes = vec![node(1, "gw", &[]), node(2, "web", &[])];
    let policy = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let error = validate_apply(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);
    assert!(error.message().contains(GATEWAY_TAG), "{}", error.message());
}

#[test]
fn ingress_must_name_registered_gateway_and_target() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let unknown_gateway = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "ghost",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let error =
        validate_draft(&unknown_gateway, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);

    let unknown_target = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "ghost",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let error = validate_draft(&unknown_target, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);
    assert!(error.message().contains("ghost"), "{}", error.message());
}

#[test]
fn compile_skips_missing_nodes_and_expired_invalid_ingress() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];

    let unknown_gateway = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "ghost",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    assert!(compile(&unknown_gateway, &nodes, NOW)
        .unwrap()
        .ingress_map()
        .is_empty());

    let unknown_target = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "ghost",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    assert!(compile(&unknown_target, &nodes, NOW)
        .unwrap()
        .ingress_map()
        .is_empty());

    let mut expired_invalid = ingress(
        "demo",
        "web",
        8443,
        "web",
        8000,
        &["0.0.0.0/0"],
        Some(NOW - 1),
    );
    expired_invalid.gateway = Selector::Any;
    let expired_policy = document(vec![], vec![], vec![expired_invalid]);
    assert!(compile(&expired_policy, &nodes, NOW)
        .unwrap()
        .ingress_map()
        .is_empty());
}

#[test]
fn ingress_must_not_target_its_own_gateway() {
    let nodes = vec![node(1, "gw", &["gateway"])];
    let policy = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "gw",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let error = validate_draft(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);
}

#[test]
fn ingress_requires_cidrs_and_listen_port_in_the_configured_range() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let no_cidrs = document(
        vec![],
        vec![],
        vec![ingress("demo", "gw", 8443, "web", 8000, &[], None)],
    );
    let error = validate_draft(&no_cidrs, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);

    let duplicate_cidrs = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["10.0.0.0/8", "10.0.0.0/8"],
            None,
        )],
    );
    let error =
        validate_draft(&duplicate_cidrs, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);

    let privileged_port = document(
        vec![],
        vec![],
        vec![ingress("demo", "gw", 80, "web", 8000, &["0.0.0.0/0"], None)],
    );
    let error =
        validate_draft(&privileged_port, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidEndpoint);
}

#[test]
fn two_ingress_entries_may_not_share_a_gateway_port() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let policy = document(
        vec![],
        vec![],
        vec![
            ingress("first", "gw", 8443, "web", 8000, &["0.0.0.0/0"], None),
            ingress("second", "gw", 8443, "web", 8001, &["0.0.0.0/0"], None),
        ],
    );
    let error = validate_draft(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::EndpointConflict);
}

#[test]
fn a_rule_naming_an_unknown_node_is_rejected() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["node:ghost"], &["node:db"], &["tcp:1"])],
        vec![],
        vec![],
    );
    let error = validate_draft(&policy, &nodes, &PolicyLimits::default(), NOW).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidPolicy);
    assert!(error.message().contains("ghost"), "{}", error.message());
    // Once applied, a name can disappear (removal, expiry). Authoring still
    // rejects it above; the runtime compile treats it as matching nothing, so
    // the rest of the network keeps receiving maps and nothing widens.
    let compiled = compile(&policy, &nodes, NOW).expect("compile with a missing name");
    for from in &nodes {
        for to in &nodes {
            assert!(compiled.allowed(from.id, to.id).is_empty());
        }
    }
    assert!(compiled.visible_peers(node_id(2)).is_empty());
    assert!(reachability(&policy, &nodes, NOW).is_ok());
}

#[test]
fn duplicate_selectors_and_ports_are_rejected() {
    let nodes = three_nodes();
    let duplicate_selector = document(
        vec![Rule {
            src: vec![selector("node:agent"), selector("node:agent")],
            dst: vec![selector("node:db")],
            ports: vec![port("tcp:1")],
        }],
        vec![],
        vec![],
    );
    assert!(matches!(
        validate_draft(&duplicate_selector, &nodes, &PolicyLimits::default(), NOW),
        Err(PolicyError::InvalidPolicy { .. })
    ));
    let duplicate_port = document(
        vec![Rule {
            src: vec![selector("node:agent")],
            dst: vec![selector("node:db")],
            ports: vec![port("tcp:1"), port("tcp:1")],
        }],
        vec![],
        vec![],
    );
    assert!(matches!(
        validate_draft(&duplicate_port, &nodes, &PolicyLimits::default(), NOW),
        Err(PolicyError::InvalidPolicy { .. })
    ));
}

#[test]
fn a_test_port_must_name_exactly_one_port() {
    let nodes = three_nodes();
    let policy = document(
        vec![rule(&["tag:agent"], &["tag:db"], &["tcp:1-2"])],
        vec![PolicyTest {
            src: selector("tag:agent"),
            dst: selector("tag:db"),
            port: port("tcp:1-2"),
            expect: Expect::Allow,
        }],
        vec![],
    );
    assert!(matches!(
        validate_draft(&policy, &nodes, &PolicyLimits::default(), NOW),
        Err(PolicyError::InvalidPolicy { .. })
    ));
    assert!(matches!(
        run_tests(&policy, &nodes),
        Err(PolicyError::InvalidPolicy { .. })
    ));
}

#[test]
fn explain_names_the_matching_rule() {
    let nodes = three_nodes();
    let policy = document(
        vec![
            rule(&["tag:agent"], &["tag:db"], &["tcp:5432"]),
            rule(&["tag:agent"], &["tag:db"], &["tcp:5432"]),
        ],
        vec![],
        vec![],
    );
    let explanation = explain(&policy, &nodes, "tag:agent", "tag:db", "tcp:5432").unwrap();
    assert!(explanation.allowed);
    assert_eq!(
        explanation.rule,
        Some(0),
        "the first matching rule is named"
    );
    assert_eq!(explanation.reason(), "rule");
    assert_eq!(explanation.published, None);

    let by_id = explain(&policy, &nodes, &node_id(1).to_hex(), "db", "tcp:5432").unwrap();
    assert!(by_id.allowed);
    let denied = explain(&policy, &nodes, "agent", "db", "tcp:22").unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.reason(), "default_deny");
    assert!(denied.hint.contains("no rule matches"));
}

#[test]
fn explain_rejects_unknown_names_and_bad_ports() {
    let nodes = three_nodes();
    let policy = agent_db_policy();
    assert!(matches!(
        explain(&policy, &nodes, "node:ghost", "db", "tcp:1"),
        Err(PolicyError::InvalidPolicy { .. })
    ));
    assert!(matches!(
        explain(&policy, &nodes, "ghost", "db", "tcp:1"),
        Err(PolicyError::InvalidPolicy { .. })
    ));
    assert!(matches!(
        explain(&policy, &nodes, "agent", "db", "tcp:1-2"),
        Err(PolicyError::InvalidPolicy { .. })
    ));
    assert!(matches!(
        explain(&policy, &nodes, "agent", "db", "tcp:0"),
        Err(PolicyError::InvalidPolicy { .. })
    ));
}

#[test]
fn explain_reports_publication_when_the_caller_knows_it() {
    let nodes = three_nodes();
    let policy = agent_db_policy();
    let published = explain_with_publication(
        &policy,
        &nodes,
        "agent",
        "db",
        "tcp:5432",
        |candidate, proto, port_number| {
            candidate.name == name("db") && proto == Proto::Tcp && port_number == 5432
        },
    )
    .unwrap();
    assert_eq!(published.published, Some(true));
    let not_published = explain_with_publication(
        &policy,
        &nodes,
        "agent",
        "db",
        "tcp:5432",
        |_candidate, _proto, _port| false,
    )
    .unwrap();
    assert_eq!(not_published.published, Some(false));
    assert!(not_published.hint.contains("does not publish"));
}

#[test]
fn explain_answers_from_rules_only() {
    let nodes = vec![node(1, "gw", &["gateway"]), node(2, "web", &[])];
    let policy = document(
        vec![],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    // The compiled map contains the implicit ingress permission...
    assert!(!compile(&policy, &nodes, NOW)
        .unwrap()
        .allowed(node_id(1), node_id(2))
        .is_empty());
    // ...but explain answers for the rule engine, which has no rule for it.
    let explanation = explain(&policy, &nodes, "gw", "web", "tcp:8000").unwrap();
    assert!(!explanation.allowed);
    assert_eq!(explanation.reason(), "default_deny");
}

#[test]
fn suggest_derives_a_minimal_draft_from_observed_traffic() {
    let nodes = vec![
        node(1, "a1", &["client"]),
        node(2, "a2", &["client"]),
        node(3, "b", &["db"]),
        node(4, "c", &["db"]),
        node(5, "d", &["web"]),
    ];
    let events = vec![
        ObservedAccess::new(
            node_id(1),
            node_id(3),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(
            node_id(1),
            node_id(4),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(
            node_id(1),
            node_id(4),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(
            node_id(2),
            node_id(3),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(
            node_id(2),
            node_id(4),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(node_id(1), node_id(5), Proto::Tcp, 22, EventResult::Denied),
        ObservedAccess::new(node_id(9), node_id(3), Proto::Tcp, 1, EventResult::Allowed),
    ];
    let current = document(
        vec![],
        vec![],
        vec![ingress("demo", "a1", 8443, "b", 8000, &["0.0.0.0/0"], None)],
    );
    let draft = suggest(&current, &nodes, &events);
    assert_eq!(
        draft.endpoints, current.endpoints,
        "ingress is copied unchanged"
    );
    assert_eq!(
        draft.rules,
        vec![rule(&["tag:client"], &["tag:db"], &["tcp:5432"])],
        "both sources and both destinations merge into tags and one rule"
    );
    assert_eq!(draft.tests.len(), 2);
    assert_eq!(
        draft.tests[0],
        PolicyTest {
            src: selector("tag:client"),
            dst: selector("tag:db"),
            port: port("tcp:5432"),
            expect: Expect::Allow,
        }
    );
    assert_eq!(
        draft.tests[1],
        PolicyTest {
            src: selector("node:a1"),
            dst: selector("node:d"),
            port: port("tcp:22"),
            expect: Expect::Deny,
        }
    );
    assert_eq!(
        run_tests(&draft, &nodes),
        Ok(()),
        "the draft must pass its own tests"
    );
}

#[test]
fn suggest_keeps_a_node_selector_when_a_tag_would_cover_a_denied_destination() {
    let nodes = vec![
        node(1, "s", &[]),
        node(2, "db1", &["db"]),
        node(3, "db2", &["db"]),
    ];
    let events = vec![
        ObservedAccess::new(
            node_id(1),
            node_id(2),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(
            node_id(1),
            node_id(3),
            Proto::Tcp,
            5432,
            EventResult::Denied,
        ),
    ];
    let draft = suggest(&document(vec![], vec![], vec![]), &nodes, &events);
    assert_eq!(
        draft.rules,
        vec![rule(&["node:s"], &["node:db1"], &["tcp:5432"])]
    );
}

#[test]
fn suggest_keeps_sources_individual_when_their_traffic_differs() {
    let nodes = vec![
        node(1, "a1", &["client"]),
        node(2, "a2", &["client"]),
        node(3, "b", &["db"]),
        node(4, "c", &["cache"]),
    ];
    let events = vec![
        ObservedAccess::new(
            node_id(1),
            node_id(3),
            Proto::Tcp,
            5432,
            EventResult::Allowed,
        ),
        ObservedAccess::new(
            node_id(2),
            node_id(4),
            Proto::Tcp,
            6379,
            EventResult::Allowed,
        ),
    ];
    let draft = suggest(&document(vec![], vec![], vec![]), &nodes, &events);
    assert_eq!(
        draft.rules,
        vec![
            rule(&["node:a1"], &["tag:db"], &["tcp:5432"]),
            rule(&["node:a2"], &["tag:cache"], &["tcp:6379"]),
        ],
        "each source keeps its own name, but a destination tag that covers its whole set is used"
    );
    assert_eq!(run_tests(&draft, &nodes), Ok(()));
}

#[test]
fn suggest_without_events_emits_a_deny_test_only() {
    let nodes = three_nodes();
    let draft = suggest(&document(vec![], vec![], vec![]), &nodes, &[]);
    assert!(draft.rules.is_empty());
    assert_eq!(draft.tests.len(), 1);
    assert_eq!(draft.tests[0].src, Selector::Any);
    assert_eq!(draft.tests[0].dst, Selector::Any);
    assert_eq!(draft.tests[0].port, PortSpec::tcp(1));
    assert_eq!(draft.tests[0].expect, Expect::Deny);
    assert_eq!(run_tests(&draft, &nodes), Ok(()));
}

#[test]
fn suggest_never_emits_a_wildcard_rule() {
    let nodes = vec![
        node(1, "a", &[]),
        node(2, "b", &["db"]),
        node(3, "c", &["db"]),
    ];
    let events = vec![
        ObservedAccess::new(node_id(1), node_id(2), Proto::Tcp, 1, EventResult::Allowed),
        ObservedAccess::new(node_id(1), node_id(3), Proto::Tcp, 2, EventResult::Allowed),
    ];
    let draft = suggest(&document(vec![], vec![], vec![]), &nodes, &events);
    for suggested in &draft.rules {
        assert!(!suggested.src.contains(&Selector::Any));
        assert!(!suggested.dst.contains(&Selector::Any));
        assert!(!suggested.ports.contains(&PortSpec::Any));
    }
}

#[test]
fn first_run_policy_allows_every_pair_between_members() {
    let policy = first_run_policy();
    assert_eq!(policy.rules.len(), 1);
    assert_eq!(policy.rules[0].src, vec![Selector::Any]);
    assert_eq!(policy.rules[0].dst, vec![Selector::Any]);
    assert_eq!(policy.rules[0].ports, vec![PortSpec::Any]);
    assert!(policy.endpoints.is_empty());
    assert!(
        !policy.tests.is_empty(),
        "the starter document demonstrates its intent with tests"
    );
    // The starter document is valid before any node joins, so init can write it
    // and the check command can inspect it on a fresh network.
    assert_eq!(run_tests(&policy, &[]), Ok(()));
    let nodes = three_nodes();
    assert_eq!(run_tests(&policy, &nodes), Ok(()));
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    let mut allowed_pairs = 0;
    for from in &nodes {
        for to in &nodes {
            if from.id != to.id && !compiled.allowed(from.id, to.id).is_empty() {
                allowed_pairs += 1;
            }
        }
    }
    assert_eq!(allowed_pairs, 6);
    let explanation = explain(&policy, &nodes, "agent", "db", "tcp:22").unwrap();
    assert!(explanation.allowed);
    assert_eq!(explanation.rule, Some(0));
}

#[test]
fn policy_limits_reject_an_empty_or_inverted_range() {
    assert!(PolicyLimits::new(0, 8000).is_err());
    assert!(PolicyLimits::new(9000, 8000).is_err());
    assert_eq!(PolicyLimits::new(1024, 65535), Ok(PolicyLimits::default()));
}

#[test]
fn performance_two_hundred_nodes_with_a_few_rules_stays_bounded() {
    let nodes: Vec<NodeInfo> = (0..200u32)
        .map(|index| node(index, &format!("node-{index:03}"), &["app"]))
        .collect();
    let policy = document(
        vec![rule(&["tag:app"], &["tag:app"], &["tcp:8000-8100"])],
        vec![],
        vec![],
    );
    let started = Instant::now();
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    let reachable = reachability(&policy, &nodes, NOW).unwrap();
    assert_eq!(reachable.len(), 200 * 199);
    assert_eq!(compiled.visible_peers(node_id(0)).len(), 199);
    assert!(
        started.elapsed().as_secs() < 30,
        "compiling 200 nodes must stay well inside a request"
    );
}

#[test]
fn performance_one_thousand_nodes_with_4096_rules_stays_bounded() {
    let nodes: Vec<NodeInfo> = (0..1000u32)
        .map(|index| node(index, &format!("node-{index:04}"), &[]))
        .collect();
    let mut rules = Vec::with_capacity(4096);
    for index in 0..4096u32 {
        let from = index % 1000;
        let to = (index + 1) % 1000;
        let port_number = 1000 + (index % 60_000) as u16;
        let src = format!("node:node-{from:04}");
        let dst = format!("node:node-{to:04}");
        let port_text = format!("tcp:{port_number}");
        rules.push(rule(
            &[src.as_str()],
            &[dst.as_str()],
            &[port_text.as_str()],
        ));
    }
    let started = Instant::now();
    let reachable = reachability(&document(rules, vec![], vec![]), &nodes, NOW).unwrap();
    assert_eq!(reachable.len(), 4096);
    assert!(
        started.elapsed().as_secs() < 60,
        "one thousand nodes and the maximum rule count must stay bounded"
    );
}

#[test]
fn an_enormous_diff_is_rejected() {
    let nodes: Vec<NodeInfo> = (0..320u32)
        .map(|index| node(index, &format!("node-{index:03}"), &[]))
        .collect();
    let before = document(vec![], vec![], vec![]);
    let after = document(vec![rule(&["*"], &["*"], &["tcp:1"])], vec![], vec![]);
    match diff(&before, &after, &nodes, NOW) {
        Err(PolicyError::ResourceLimit { message }) => {
            assert!(message.contains("100000"), "{message}");
        }
        other => panic!("expected the diff to be rejected as too large, got {other:?}"),
    }
}
// --- routes -----------------------------------------------------------------

fn route_spec(
    route_name: &str,
    via: &str,
    targets: &[&str],
    ports: &[&str],
    src: &[&str],
) -> latchet_proto::policy::RouteSpec {
    latchet_proto::policy::RouteSpec {
        name: route_name.to_owned(),
        // A comma separates standby routers, the preferred one first.
        via: latchet_proto::policy::RouteVia::new(
            via.split(',')
                .map(|name| selector(&format!("node:{name}")))
                .collect(),
        ),
        targets: targets
            .iter()
            .map(|text| latchet_proto::routes::RouteTarget::parse(text).expect("test target"))
            .collect(),
        ports: ports.iter().map(|text| port(text)).collect(),
        src: src.iter().map(|text| selector(text)).collect(),
    }
}

/// A router, a source that carries the tag the route names and an unrelated
/// node.
fn route_nodes() -> Vec<NodeInfo> {
    vec![
        node(10, "connector1", &["router"]),
        node(11, "vendor1", &["saas"]),
        node(12, "other", &[]),
    ]
}

fn route_document(routes: Vec<latchet_proto::policy::RouteSpec>) -> PolicyDocument {
    PolicyDocument {
        rules: vec![],
        tests: vec![],
        endpoints: vec![],
        routes,
    }
}

#[test]
fn routes_compile_into_both_directions_and_only_for_their_nodes() {
    let nodes = route_nodes();
    let policy = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.0/24", "10.20.0.5", "*.corp.internal"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    assert_eq!(compiled.routes().len(), 1);
    let out = compiled.routes_out_for(node_id(11));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].name, "crm-db");
    assert_eq!(out[0].via, node_id(10));
    // Targets are canonical: address, then range, then host name.
    let targets: Vec<String> = out[0].targets.iter().map(ToString::to_string).collect();
    assert_eq!(
        targets,
        vec!["10.20.0.5", "10.20.0.0/24", "*.corp.internal"]
    );
    assert!(out[0].admits(Proto::Tcp, 5432));
    assert!(!out[0].admits(Proto::Tcp, 22));
    let inbound = compiled.routes_in_for(node_id(10));
    assert_eq!(inbound.len(), 1);
    assert_eq!(inbound[0].src, vec![node_id(11)]);

    // A route makes the source and the router see each other and nobody else.
    assert!(compiled.is_route_related(node_id(11), node_id(10)));
    assert!(compiled.is_route_related(node_id(10), node_id(11)));
    assert!(!compiled.is_route_related(node_id(12), node_id(10)));
    assert!(compiled.visible_peers(node_id(12)).is_empty());
    assert!(compiled.routes_out_for(node_id(12)).is_empty());
}

#[test]
fn a_route_needs_a_registered_router_and_never_loops() {
    let nodes = route_nodes();
    // A router needs no tag: the node's own opt-in and the approved route are
    // the two gates, and the tag is only one way to select it.
    let untagged = vec![node(10, "connector1", &[]), node(11, "vendor1", &["saas"])];
    let policy = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.5"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let compiled = compile(&policy, &untagged, NOW).expect("a router needs no tag");
    assert_eq!(compiled.routes().len(), 1);
    validate_draft(&policy, &untagged, &PolicyLimits::default(), NOW)
        .expect("a draft needs no tag");

    // An unknown router is refused when the policy is authored; a router that
    // disappears after the policy was applied leaves the route carrying nothing.
    let error = validate_draft(&policy, &nodes[1..], &PolicyLimits::default(), NOW).unwrap_err();
    assert!(
        error.message().contains("not registered"),
        "{}",
        error.message()
    );
    let compiled = compile(&policy, &nodes[1..], NOW).expect("compile without the router");
    assert!(compiled.routes().is_empty());

    // A tag the router carries too leaves the router out of the sources.
    let tagged = vec![
        node(10, "connector1", &["router", "saas"]),
        node(11, "vendor1", &["saas"]),
    ];
    validate_draft(&policy, &tagged, &PolicyLimits::default(), NOW)
        .expect("a tag may match the router");
    let compiled = compile(&policy, &tagged, NOW).expect("a tag may match the router");
    assert_eq!(compiled.routes()[0].sources, vec![node_id(11)]);

    // A src that matches no node yet is valid and compiles to nothing.
    let empty_src = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.5"],
        &["tcp:5432"],
        &["tag:not-yet"],
    )]);
    let compiled = compile(&empty_src, &nodes, NOW).unwrap();
    assert!(compiled.routes().is_empty());
    assert!(!compiled.is_route_related(node_id(10), node_id(11)));
}

#[test]
fn a_route_that_matches_no_node_yet_is_reviewed_as_a_new_route() {
    let router_only = vec![node(12, "connector1", &["connector"])];
    let exit = |src: &str, targets: &[&str]| {
        route_document(vec![route_spec(
            "exit",
            "connector1",
            targets,
            &["tcp:443"],
            &[src],
        )])
    };
    let none = route_document(vec![]);
    for src in ["*", "tag:not-yet"] {
        let added = diff(&none, &exit(src, &["0.0.0.0/0"]), &router_only, NOW).unwrap();
        assert_eq!(added.routes_added.len(), 1, "{src}");
        assert!(added.routes_added[0].sources.is_empty());
        assert!(added.widening, "{src}");
        assert!(
            added.to_text().contains("src no node yet"),
            "{}",
            added.to_text()
        );
    }

    // Changes of a route without a source are compared like those of any other.
    let one = exit("*", &["10.20.0.5"]);
    let two = exit("*", &["10.20.0.5", "10.20.0.6"]);
    assert!(diff(&one, &two, &router_only, NOW).unwrap().widening);
    let narrowed = diff(&two, &one, &router_only, NOW).unwrap();
    assert_eq!(narrowed.routes_changed.len(), 1);
    assert!(!narrowed.widening);
    let removed = diff(&one, &none, &router_only, NOW).unwrap();
    assert_eq!(removed.routes_removed.len(), 1);
    assert!(!removed.widening);

    // It still gives nobody the route.
    let compiled = compile(&one, &router_only, NOW).unwrap();
    assert!(compiled.routes().is_empty());
}

#[test]
fn a_new_or_widened_route_is_widening_and_a_narrowed_one_is_not() {
    let nodes = route_nodes();
    let before = route_document(vec![]);
    let after = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.5"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let added = diff(&before, &after, &nodes, NOW).unwrap();
    assert_eq!(added.routes_added.len(), 1);
    assert!(added.widening);
    assert_eq!(added.widening_reason().unwrap(), "1 routes added");

    // A route that also allows another port.
    let two_ports = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.5"],
        &["tcp:5432", "tcp:8080"],
        &["tag:saas"],
    )]);
    let two_ports_diff = diff(&after, &two_ports, &nodes, NOW).unwrap();
    assert_eq!(two_ports_diff.routes_changed.len(), 1);
    assert!(two_ports_diff.widening);

    // Removing a port is a visible change but not a widening.
    let narrowed = diff(&two_ports, &after, &nodes, NOW).unwrap();
    assert_eq!(narrowed.routes_changed.len(), 1);
    assert!(!narrowed.widening);

    // Widening the target list is a widening.
    let wider = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.0/24"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let widened = diff(&after, &wider, &nodes, NOW).unwrap();
    assert!(widened.widening);
    assert_eq!(widened.routes_changed.len(), 1);

    // Removing a route is shown but is not a widening.
    let removed = diff(&after, &before, &nodes, NOW).unwrap();
    assert_eq!(removed.routes_removed.len(), 1);
    assert!(!removed.widening);
}

/// Two routers in front of one network, a source and an unrelated node.
fn standby_nodes() -> Vec<NodeInfo> {
    vec![
        node(10, "connector1", &[]),
        node(13, "connector2", &[]),
        node(11, "vendor1", &["saas"]),
        node(12, "other", &[]),
    ]
}

fn standby_route(via: &str) -> PolicyDocument {
    route_document(vec![route_spec(
        "crm-db",
        via,
        &["10.20.0.5"],
        &["tcp:5432"],
        &["tag:saas"],
    )])
}

#[test]
fn standby_routers_serve_the_route_and_follow_the_preference_order() {
    let nodes = standby_nodes();
    let compiled = compile(&standby_route("connector1,connector2"), &nodes, NOW).unwrap();
    let out = compiled.routes_out_for(node_id(11));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].via, node_id(10), "the first router is preferred");
    assert_eq!(out[0].standby, vec![node_id(13)]);
    // Both routers serve the route and see the source; nobody else does.
    for router in [10, 13] {
        let inbound = compiled.routes_in_for(node_id(router));
        assert_eq!(inbound.len(), 1, "router {router}");
        assert_eq!(inbound[0].src, vec![node_id(11)]);
        assert!(compiled.is_route_related(node_id(11), node_id(router)));
    }
    assert!(!compiled.is_route_related(node_id(12), node_id(13)));
    assert!(compiled.routes_out_for(node_id(12)).is_empty());

    // The order is the policy's: naming the routers the other way round
    // prefers the other router.
    let swapped = compile(&standby_route("connector2,connector1"), &nodes, NOW).unwrap();
    let out = swapped.routes_out_for(node_id(11));
    assert_eq!(
        (out[0].via, out[0].standby.clone()),
        (node_id(13), vec![node_id(10)])
    );

    // A preferred router that left the network hands the route to the next one.
    let without_first: Vec<NodeInfo> = nodes
        .iter()
        .filter(|node| node.name.as_str() != "connector1")
        .cloned()
        .collect();
    let compiled = compile(&standby_route("connector1,connector2"), &without_first, NOW).unwrap();
    let out = compiled.routes_out_for(node_id(11));
    assert_eq!((out[0].via, out[0].standby.len()), (node_id(13), 0));
}

#[test]
fn everyone_may_use_an_exit_and_its_routers_are_left_out() {
    let nodes = standby_nodes();
    let exit = |via: &str| {
        route_document(vec![route_spec(
            "exit",
            via,
            &["0.0.0.0/0"],
            &["*", "icmp"],
            &["*"],
        )])
    };
    let both = exit("connector1,connector2");
    validate_draft(&both, &nodes, &PolicyLimits::default(), NOW).expect("everyone may use an exit");
    let compiled = compile(&both, &nodes, NOW).unwrap();
    assert_eq!(compiled.routes()[0].sources, vec![node_id(11), node_id(12)]);
    for router in [10, 13] {
        assert!(compiled.routes_out_for(node_id(router)).is_empty());
        assert_eq!(compiled.routes_in_for(node_id(router)).len(), 1);
    }

    // The explanation agrees with what the nodes get.
    let answer = |source: &str| {
        explain(&both, &nodes, source, "1.1.1.1", "tcp:443")
            .unwrap()
            .allowed
    };
    assert!(!answer("node:connector1") && !answer("node:connector2"));
    assert!(answer("*"));

    // With one router the other node is a source like any other.
    let compiled = compile(&exit("connector1"), &nodes, NOW).unwrap();
    assert_eq!(
        compiled.routes()[0].sources,
        vec![node_id(11), node_id(12), node_id(13)]
    );

    // A network of only routers has nobody to route for.
    let compiled = compile(&both, &nodes[..2], NOW).unwrap();
    assert!(compiled.routes().is_empty());
}

#[test]
fn a_standby_router_must_be_registered_distinct_and_not_named_as_a_source() {
    let nodes = standby_nodes();
    let limits = PolicyLimits::default();
    let unknown = standby_route("connector1,connector9");
    let error = validate_draft(&unknown, &nodes, &limits, NOW).unwrap_err();
    assert!(
        error.message().contains("not registered"),
        "{}",
        error.message()
    );

    // Naming a router of the route as its source is a mistake, standby or not.
    for named in ["node:connector1", "node:connector2"] {
        let looping = route_document(vec![route_spec(
            "crm-db",
            "connector1,connector2",
            &["10.20.0.5"],
            &["tcp:5432"],
            &["*", named],
        )]);
        for error in [
            validate_draft(&looping, &nodes, &limits, NOW).unwrap_err(),
            compile(&looping, &nodes, NOW).unwrap_err(),
        ] {
            assert!(
                error.message().contains("through itself"),
                "{}",
                error.message()
            );
        }
    }

    let twice = standby_route("connector1,connector1");
    assert!(validate_draft(&twice, &nodes, &limits, NOW).is_err());
}

#[test]
fn adding_a_standby_router_is_widening_and_reordering_is_not() {
    let nodes = standby_nodes();
    let one = standby_route("connector1");
    let two = standby_route("connector1,connector2");
    let added = diff(&one, &two, &nodes, NOW).unwrap();
    assert_eq!(added.routes_changed.len(), 1);
    assert!(added.widening, "a new router sees the traffic");
    assert_eq!(
        added.routes_changed[0].after.standby,
        vec![NodeName::parse("connector2").unwrap()]
    );
    assert!(
        added.to_text().contains("connector1, connector2"),
        "{}",
        added.to_text()
    );

    // Swapping the preference moves traffic between two approved routers.
    let reordered = diff(&two, &standby_route("connector2,connector1"), &nodes, NOW).unwrap();
    assert_eq!(reordered.routes_changed.len(), 1);
    assert!(!reordered.widening);

    // Dropping a standby router narrows the route.
    let removed = diff(&two, &one, &nodes, NOW).unwrap();
    assert_eq!(removed.routes_changed.len(), 1);
    assert!(!removed.widening);

    // Replacing the standby router with another node is a widening.
    let other = standby_nodes()
        .into_iter()
        .chain([node(14, "connector3", &[])])
        .collect::<Vec<_>>();
    let replaced = diff(&two, &standby_route("connector1,connector3"), &other, NOW).unwrap();
    assert!(replaced.widening);

    // A new route with standby routers is widening like any new route.
    let fresh = diff(&route_document(vec![]), &two, &nodes, NOW).unwrap();
    assert_eq!(fresh.routes_added.len(), 1);
    assert!(fresh.widening);
}

#[test]
fn explaining_a_source_lists_its_routes_and_whether_they_allow_the_port() {
    let nodes = route_nodes();
    let policy = route_document(vec![route_spec(
        "crm-db",
        "connector1",
        &["10.20.0.5"],
        &["tcp:5432"],
        &["tag:saas"],
    )]);
    let explained = explain(&policy, &nodes, "tag:saas", "node:connector1", "tcp:5432").unwrap();
    assert_eq!(explained.routes.len(), 1);
    assert_eq!(explained.routes[0].name, "crm-db");
    assert!(explained.routes[0].port_allowed);
    let other = explain(&policy, &nodes, "tag:saas", "node:connector1", "tcp:22").unwrap();
    assert_eq!(other.routes.len(), 1);
    assert!(!other.routes[0].port_allowed);
    let unrelated = explain(&policy, &nodes, "node:other", "node:connector1", "tcp:22").unwrap();
    assert!(unrelated.routes.is_empty());
}

#[test]
fn icmp_is_route_only_default_deny_and_explained_clearly() {
    let nodes = route_nodes();
    // Rules must reject icmp.
    let bad_rule = document(
        vec![rule(&["tag:saas"], &["node:connector1"], &["icmp"])],
        vec![],
        vec![],
    );
    assert!(validate_draft(&bad_rule, &nodes, &PolicyLimits::default(), NOW).is_err());

    // Route without icmp (even with "*") denies icmp and explains why.
    let no_icmp = route_document(vec![route_spec(
        "exit",
        "connector1",
        &["0.0.0.0/0"],
        &["*"],
        &["tag:saas"],
    )]);
    validate_draft(&no_icmp, &nodes, &PolicyLimits::default(), NOW).expect("wildcard route valid");
    let denied = explain(&no_icmp, &nodes, "tag:saas", "203.0.113.9", "icmp").unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.routes.len(), 1);
    assert!(!denied.routes[0].port_allowed);
    assert!(
        denied.hint.contains("does not include icmp"),
        "expected missing icmp explanation, got: {}",
        denied.hint
    );

    // Adding icmp to the route is valid, counts as widening in diff, and allows explain.
    let with_icmp = route_document(vec![route_spec(
        "exit",
        "connector1",
        &["0.0.0.0/0"],
        &["*", "icmp"],
        &["tag:saas"],
    )]);
    validate_draft(&with_icmp, &nodes, &PolicyLimits::default(), NOW).expect("icmp route valid");
    let delta = diff(&no_icmp, &with_icmp, &nodes, NOW).unwrap();
    assert!(delta.widening, "adding icmp to a route must be widening");
    let allowed = explain(&with_icmp, &nodes, "tag:saas", "203.0.113.9", "icmp").unwrap();
    assert!(allowed.allowed);
    assert_eq!(allowed.reason(), "route");
    assert_eq!(allowed.routes.len(), 1);
    assert!(allowed.routes[0].port_allowed);
}

// --- per-pair port bound fast path and equivalence classes ------------------

fn non_adjacent_tcp_ports(start: u16, count: usize) -> Vec<String> {
    (0..count)
        .map(|offset| format!("tcp:{}", start + (offset as u16) * 2))
        .collect()
}

#[test]
fn fast_path_accepts_multi_group_policy_within_total_port_bound() {
    let nodes: Vec<NodeInfo> = (0..10u32)
        .map(|i| node(i, &format!("node-{i:02}"), &["a", "b"]))
        .collect();
    let ports_a = non_adjacent_tcp_ports(1000, 128);
    let ports_b = non_adjacent_tcp_ports(2000, 128);
    let refs_a: Vec<&str> = ports_a.iter().map(String::as_str).collect();
    let refs_b: Vec<&str> = ports_b.iter().map(String::as_str).collect();
    // Distinct resolved node sets so they stay two groups whose combined total
    // is exactly MAX_ALLOW_ENTRIES (256), exercising the O(G) fast path.
    let policy = document(
        vec![
            rule(&["tag:a"], &["tag:a"], &refs_a),
            rule(&["node:node-00", "node:node-01"], &["tag:b"], &refs_b),
        ],
        vec![],
        vec![],
    );
    let compiled = compile(&policy, &nodes, NOW).expect("256 total ports must compile");
    assert_eq!(compiled.group_count(), 2);
    assert_eq!(compiled.allowed(node_id(0), node_id(1)).len(), 256);
    assert_eq!(compiled.allowed(node_id(2), node_id(1)).len(), 128);
}

#[test]
fn equivalence_class_detects_overflow_across_overlapping_groups() {
    let nodes = vec![
        node(1, "both-src", &["a", "b"]),
        node(2, "only-a-src", &["a"]),
        node(3, "both-dst", &["x", "y"]),
        node(4, "only-y-dst", &["y"]),
    ];
    let ports_a = non_adjacent_tcp_ports(1000, 128);
    let ports_b = non_adjacent_tcp_ports(2000, 128);
    let refs_a: Vec<&str> = ports_a.iter().map(String::as_str).collect();
    let refs_b: Vec<&str> = ports_b.iter().map(String::as_str).collect();

    // Exactly 256 combined ports on (both-src -> both-dst) stays valid.
    let at_limit = document(
        vec![
            rule(&["tag:a"], &["tag:x"], &refs_a),
            rule(&["tag:b"], &["tag:y"], &refs_b),
        ],
        vec![],
        vec![],
    );
    let compiled = compile(&at_limit, &nodes, NOW).expect("256 combined ports must compile");
    assert_eq!(compiled.allowed(node_id(1), node_id(3)).len(), 256);

    // Adding one more non-adjacent port pushes (both-src -> both-dst) to 257.
    let ports_b_over = non_adjacent_tcp_ports(2000, 129);
    let refs_b_over: Vec<&str> = ports_b_over.iter().map(String::as_str).collect();
    let over_limit = document(
        vec![
            rule(&["tag:a"], &["tag:x"], &refs_a),
            rule(&["tag:b"], &["tag:y"], &refs_b_over),
        ],
        vec![],
        vec![],
    );
    match compile(&over_limit, &nodes, NOW) {
        Err(PolicyError::InvalidPolicy { message }) => {
            assert_eq!(
                message,
                "both-src -> both-dst compiles to more than 256 port ranges; merge the rules into larger ranges"
            );
        }
        other => panic!("expected InvalidPolicy for 257 combined ports, got {other:?}"),
    }

    // Identical overlapping ports across two groups whose raw sum exceeds 256
    // still canonicalise to <= 256 ranges and remain valid.
    let shared_ports = non_adjacent_tcp_ports(3000, 200);
    let shared_refs: Vec<&str> = shared_ports.iter().map(String::as_str).collect();
    let overlapping_same = document(
        vec![
            rule(&["tag:a"], &["tag:x"], &shared_refs),
            rule(&["tag:b"], &["tag:y"], &shared_refs),
        ],
        vec![],
        vec![],
    );
    let compiled =
        compile(&overlapping_same, &nodes, NOW).expect("identical overlapping ports must compile");
    assert_eq!(compiled.allowed(node_id(1), node_id(3)).len(), 200);
}

#[test]
fn singleton_self_pair_over_bound_is_not_rejected() {
    let ports_single = non_adjacent_tcp_ports(1000, 260);
    let refs_single: Vec<&str> = ports_single.iter().map(String::as_str).collect();

    // Single group covering only (solo -> solo) has no non-self pair.
    let solo_nodes = vec![node(1, "solo", &["self-only"])];
    let single_group_self = document(
        vec![rule(&["tag:self-only"], &["tag:self-only"], &refs_single)],
        vec![],
        vec![],
    );
    let compiled = compile(&single_group_self, &solo_nodes, NOW)
        .expect("single-group self-only pair must not be rejected");
    assert!(compiled.allowed(node_id(1), node_id(1)).is_empty());

    // Multi-group slow path where `solo` is the only node in both its source
    // and destination equivalence classes, so its >256 combined ports apply
    // only to the self pair (solo -> solo), while non-self pairs stay <= 256.
    let nodes = vec![
        node(1, "solo", &["g1-src", "g1-dst", "g2-src", "g2-dst"]),
        node(2, "peer-a", &["g1-src"]),
        node(3, "peer-b", &["g2-dst"]),
    ];
    let ports_1 = non_adjacent_tcp_ports(1000, 150);
    let ports_2 = non_adjacent_tcp_ports(2000, 150);
    let refs_1: Vec<&str> = ports_1.iter().map(String::as_str).collect();
    let refs_2: Vec<&str> = ports_2.iter().map(String::as_str).collect();
    let multi_group_self = document(
        vec![
            rule(&["tag:g1-src"], &["tag:g1-dst"], &refs_1),
            rule(&["tag:g2-src"], &["tag:g2-dst"], &refs_2),
        ],
        vec![],
        vec![],
    );
    let compiled = compile(&multi_group_self, &nodes, NOW)
        .expect("multi-group singleton self-only class pair must not be rejected");
    assert!(compiled.allowed(node_id(1), node_id(1)).is_empty());
    assert_eq!(compiled.allowed(node_id(2), node_id(1)).len(), 150);
    assert_eq!(compiled.allowed(node_id(1), node_id(3)).len(), 150);
}

#[test]
fn scoped_foreign_destination_excluded_from_unscoped_bound() {
    let scope_ports = non_adjacent_tcp_ports(4000, 64);
    let scope = latchet_proto::policy::AllowList::canonicalise(
        scope_ports.iter().map(|p| port(p)).collect(),
    );
    let mut nodes: Vec<NodeInfo> = (0..6u32)
        .map(|i| node(i, &format!("n{i}"), &["app"]))
        .collect();
    nodes.push(NodeInfo::foreign(
        node_id(100),
        name("shared-nas"),
        scope.clone(),
    ));

    // Six distinct groups targeting the shared foreign node would sum to
    // 6 * 64 = 384 (> 256) if not excluded, plus an unscoped rule within bound.
    let mut rules: Vec<Rule> = (1..6u32)
        .map(|i| {
            rule(
                &["node:n0", &format!("node:n{i}")],
                &["shared:shared-nas"],
                &["*"],
            )
        })
        .collect();
    let local_ports = non_adjacent_tcp_ports(8000, 100);
    let local_refs: Vec<&str> = local_ports.iter().map(String::as_str).collect();
    rules.push(rule(&["tag:app"], &["tag:app"], &local_refs));

    let compiled = compile(&document(rules, vec![], vec![]), &nodes, NOW)
        .expect("scoped foreign destinations must be excluded from unscoped bound");
    assert_eq!(compiled.allowed(node_id(0), node_id(100)), scope);
    assert_eq!(compiled.allowed(node_id(0), node_id(1)).len(), 100);
}

#[test]
fn overflow_reports_lowest_deterministic_non_self_witness_pair() {
    // NodeIds are ordered by their little-endian index bytes in `node_id(index)`.
    // Construct two overflowing class pairs:
    // - Class pair A: src=[id(2), id(5)], dst=[id(2), id(4)] -> lowest non-self is (id(2), id(4))
    // - Class pair B: src=[id(3), id(6)], dst=[id(1), id(7)] -> lowest non-self is (id(3), id(1))
    // Globally, (id(2), id(4)) < (id(3), id(1)), even though id(1) is smaller
    // than id(2) on the destination side and nodes are passed in scrambled order.
    let nodes_order_1 = vec![
        node(7, "n7", &["b-dst"]),
        node(6, "n6", &["b-src"]),
        node(5, "n5", &["a-src"]),
        node(4, "n4", &["a-dst"]),
        node(3, "n3", &["b-src"]),
        node(2, "n2", &["a-src", "a-dst"]),
        node(1, "n1", &["b-dst"]),
        node(8, "extra-1", &["a-src-only"]),
        node(9, "extra-2", &["b-src-only"]),
    ];
    let mut nodes_order_2 = nodes_order_1.clone();
    nodes_order_2.reverse();

    let p1 = non_adjacent_tcp_ports(1000, 150);
    let p2 = non_adjacent_tcp_ports(2000, 150);
    let r1: Vec<&str> = p1.iter().map(String::as_str).collect();
    let r2: Vec<&str> = p2.iter().map(String::as_str).collect();

    // Two distinct groups for A and two distinct groups for B so none exceeds
    // 256 alone and the slow path evaluates equivalence classes.
    let policy = document(
        vec![
            rule(&["tag:a-src", "tag:a-src-only"], &["tag:a-dst"], &r1),
            rule(&["tag:a-src"], &["tag:a-dst"], &r2),
            rule(&["tag:b-src", "tag:b-src-only"], &["tag:b-dst"], &r1),
            rule(&["tag:b-src"], &["tag:b-dst"], &r2),
        ],
        vec![],
        vec![],
    );

    let expected =
        "n2 -> n4 compiles to more than 256 port ranges; merge the rules into larger ranges";
    for nodes in [&nodes_order_1, &nodes_order_2] {
        match compile(&policy, nodes, NOW) {
            Err(PolicyError::InvalidPolicy { message }) => assert_eq!(message, expected),
            other => panic!("expected deterministic witness error, got {other:?}"),
        }
    }
}

#[test]
fn diff_allows_replacing_an_over_limit_stored_policy() {
    let nodes = vec![
        node(1, "alpha", &["a"]),
        node(2, "beta", &["b"]),
        node(3, "other", &[]),
    ];
    let p0 = non_adjacent_tcp_ports(1000, 64);
    let p1 = non_adjacent_tcp_ports(2000, 64);
    let p2 = non_adjacent_tcp_ports(3000, 64);
    let p3 = non_adjacent_tcp_ports(4000, 64);
    let p4 = non_adjacent_tcp_ports(5000, 64);
    let r0: Vec<&str> = p0.iter().map(String::as_str).collect();
    let r1: Vec<&str> = p1.iter().map(String::as_str).collect();
    let r2: Vec<&str> = p2.iter().map(String::as_str).collect();
    let r3: Vec<&str> = p3.iter().map(String::as_str).collect();
    let r4: Vec<&str> = p4.iter().map(String::as_str).collect();

    // Three `* -> *` rules (192 ports) plus two `tag:a -> tag:b` rules (128
    // ports) give `alpha -> beta` 320 non-adjacent TCP ports. Earlier code
    // accepted this because it omitted the last overlapping group's ports.
    let over_limit = document(
        vec![
            rule(&["*"], &["*"], &r0),
            rule(&["*"], &["*"], &r1),
            rule(&["*"], &["*"], &r2),
            rule(&["tag:a"], &["tag:b"], &r3),
            rule(&["tag:a"], &["tag:b"], &r4),
        ],
        vec![],
        vec![],
    );
    assert!(validate_apply(&over_limit, &nodes, &PolicyLimits::default(), NOW).is_ok());
    assert!(matches!(
        compile(&over_limit, &nodes, NOW),
        Err(PolicyError::InvalidPolicy { .. })
    ));
    let applied = compile_applied(&over_limit, &nodes, NOW)
        .expect("compile_applied must compile an already-stored over-limit policy");
    assert_eq!(applied.allowed(nodes[0].id, nodes[1].id).len(), 320);
    assert_eq!(applied.allowed(nodes[2].id, nodes[0].id).len(), 192);

    // A corrected replacement policy can be diffed against the over-limit
    // stored policy so an operator is never locked out of proposing a fix.
    let narrowed = document(vec![rule(&["*"], &["*"], &r0)], vec![], vec![]);
    let difference = diff(&over_limit, &narrowed, &nodes, NOW)
        .expect("diff must allow replacing an over-limit stored policy");
    assert!(difference.added.is_empty());
    assert!(!difference.widening);
    // alpha -> beta loses 256 ports (320 - 64); the other 5 non-self pairs
    // each lose 128 ports (192 - 64), for 256 + 5 * 128 = 896 removed entries.
    assert_eq!(difference.removed.len(), 256 + 5 * 128);

    // Replacing with merged ranges also succeeds.
    let merged = document(
        vec![
            rule(
                &["*"],
                &["*"],
                &["tcp:1000-1126", "tcp:2000-2126", "tcp:3000-3126"],
            ),
            rule(&["tag:a"], &["tag:b"], &["tcp:4000-4126", "tcp:5000-5126"]),
        ],
        vec![],
        vec![],
    );
    assert!(diff(&over_limit, &merged, &nodes, NOW).is_ok());

    // Proposing the over-limit policy as the new target must still fail.
    assert!(matches!(
        diff(&narrowed, &over_limit, &nodes, NOW),
        Err(PolicyError::InvalidPolicy { .. })
    ));
}

#[test]
fn randomised_per_pair_port_limit_matches_brute_force_oracle() {
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn range(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }
    }

    let mut rng = Rng(0x5e7a_801e_3c59_48b1);
    let tags = ["a", "b", "c", "d"];
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut accepted_slow_path = 0usize;
    let mut accepted_merged_overlap = 0usize;

    for case in 0..400usize {
        let local_count = 4 + rng.range(5);
        let mut nodes: Vec<NodeInfo> = (0..local_count)
            .map(|i| {
                let mut node_tags = Vec::new();
                for &t in &tags {
                    if rng.range(3) == 0 {
                        node_tags.push(t);
                    }
                }
                node((i + 1) as u32, &format!("n{i}"), &node_tags)
            })
            .collect();
        let has_foreign = rng.range(4) == 0;
        if has_foreign {
            let scope = latchet_proto::policy::AllowList::canonicalise(vec![
                port("tcp:443"),
                port("tcp:8443"),
                port("udp:53"),
            ]);
            nodes.push(NodeInfo::foreign(node_id(999), name("ext"), scope));
        }

        let rule_count = 2 + rng.range(6);
        let mut rules = Vec::with_capacity(rule_count);
        for _ in 0..rule_count {
            let pick_selector = |rng: &mut Rng, allow_shared: bool| -> String {
                let kind = rng.range(if allow_shared { 5 } else { 4 });
                match kind {
                    0 => "*".to_owned(),
                    1 | 2 => format!("tag:{}", tags[rng.range(tags.len())]),
                    3 => format!("node:n{}", rng.range(local_count)),
                    _ => "shared:ext".to_owned(),
                }
            };
            let mut src = Vec::new();
            for _ in 0..(1 + rng.range(2)) {
                let s = pick_selector(&mut rng, false);
                if !src.contains(&s) {
                    src.push(s);
                }
            }
            let mut dst = Vec::new();
            for _ in 0..(1 + rng.range(2)) {
                let d = pick_selector(&mut rng, has_foreign);
                if !dst.contains(&d) {
                    dst.push(d);
                }
            }

            // Mix disjoint non-adjacent ports, overlapping bases, and adjacent
            // ports so cases exercise fast path, slow path, canonical merging,
            // and true >256 overflows.
            let stride: u16 = if rng.range(3) == 0 { 1 } else { 2 };
            let base: u16 = match rng.range(5) {
                0 => 1000,
                1 => 1040,
                2 => 1500,
                3 => 2000,
                _ => 3000 + (rng.range(4) as u16) * 400,
            };
            let count = match rng.range(4) {
                0 => 1 + rng.range(16),
                1 => 40 + rng.range(50),
                2 => 80 + rng.range(60),
                _ => 120 + rng.range(50),
            };
            let proto = if rng.range(5) == 0 { "udp" } else { "tcp" };
            let ports: Vec<String> = (0..count)
                .map(|k| format!("{proto}:{}", base + (k as u16) * stride))
                .collect();
            let src_refs: Vec<&str> = src.iter().map(String::as_str).collect();
            let dst_refs: Vec<&str> = dst.iter().map(String::as_str).collect();
            let port_refs: Vec<&str> = ports.iter().map(String::as_str).collect();
            rules.push(rule(&src_refs, &dst_refs, &port_refs));
        }
        let policy = document(rules, vec![], vec![]);

        // Brute-force oracle over all non-self local pairs.
        let selector_matches = |node: &NodeInfo, sel: &Selector| -> bool {
            match sel {
                Selector::Shared(n) => node.is_foreign() && node.name == *n,
                _ => {
                    !node.is_foreign()
                        && sel.matches(&latchet_proto::policy::NodeIdent {
                            name: &node.name,
                            tags: &node.tags,
                        })
                }
            }
        };
        let mut oracle_over_limit = std::collections::BTreeSet::new();
        let mut oracle_allowed = std::collections::BTreeMap::new();
        let mut any_merged_overlap = false;
        let mut raw_total_ports = 0usize;
        for r in &policy.rules {
            raw_total_ports += r.ports.len();
        }
        for src in nodes.iter().filter(|n| !n.is_foreign()) {
            for dst in nodes.iter().filter(|n| !n.is_foreign()) {
                if src.id == dst.id {
                    continue;
                }
                let mut specs = Vec::new();
                for r in &policy.rules {
                    if r.src.iter().any(|s| selector_matches(src, s))
                        && r.dst.iter().any(|d| selector_matches(dst, d))
                    {
                        specs.extend_from_slice(&r.ports);
                    }
                }
                let raw_len = specs.len();
                let canonical = latchet_proto::policy::AllowList::canonicalise(specs);
                if raw_len > latchet_proto::limits::MAX_ALLOW_ENTRIES
                    && canonical.len() <= latchet_proto::limits::MAX_ALLOW_ENTRIES
                {
                    any_merged_overlap = true;
                }
                if canonical.len() > latchet_proto::limits::MAX_ALLOW_ENTRIES {
                    oracle_over_limit.insert((src.name.as_str(), dst.name.as_str()));
                }
                oracle_allowed.insert((src.id, dst.id), canonical);
            }
        }

        match compile(&policy, &nodes, NOW) {
            Ok(compiled) => {
                assert!(
                    oracle_over_limit.is_empty(),
                    "case {case}: compile accepted a policy with over-limit pairs {oracle_over_limit:?}"
                );
                for ((src_id, dst_id), expected) in &oracle_allowed {
                    assert_eq!(
                        compiled.allowed(*src_id, *dst_id),
                        *expected,
                        "case {case}: allowed ports mismatch"
                    );
                }
                accepted += 1;
                if raw_total_ports > latchet_proto::limits::MAX_ALLOW_ENTRIES {
                    accepted_slow_path += 1;
                }
                if any_merged_overlap {
                    accepted_merged_overlap += 1;
                }
            }
            Err(PolicyError::InvalidPolicy { message }) => {
                assert!(
                    !oracle_over_limit.is_empty(),
                    "case {case}: compile rejected a policy within bound: {message}"
                );
                let pair_prefix = message
                    .split(" compiles to more than ")
                    .next()
                    .expect("over-limit error format");
                let (src_name, dst_name) = pair_prefix
                    .split_once(" -> ")
                    .expect("pair separator in error");
                assert!(
                    oracle_over_limit.contains(&(src_name, dst_name)),
                    "case {case}: reported pair ({src_name} -> {dst_name}) is not over limit in oracle {oracle_over_limit:?}"
                );
                rejected += 1;
            }
            Err(other) => panic!("case {case}: unexpected error {other:?}"),
        }
    }

    assert!(accepted > 0, "randomised test must cover accepted policies");
    assert!(rejected > 0, "randomised test must cover rejected policies");
    assert!(
        accepted_slow_path > 0,
        "randomised test must cover accepted slow-path policies"
    );
    assert!(
        accepted_merged_overlap > 0,
        "randomised test must cover overlapping rules merging within bound"
    );
}

#[test]
fn identical_port_lists_across_many_rules_deduplicate_in_bound_check() {
    // 500 nodes and 1000 rules sharing the same 64 non-adjacent TCP ports:
    // raw total is 64,000 > 256, but the distinct port-list total is 64 <= 256,
    // so compile must accept it without merging the same list per class pair.
    let nodes: Vec<NodeInfo> = (0..500usize)
        .map(|i| {
            let mut id = [0u8; 32];
            id[30] = (i >> 8) as u8;
            id[31] = (i & 0xff) as u8;
            let tag = format!("g{}", i % 25);
            NodeInfo {
                id: NodeId::from_bytes(id),
                name: NodeName::parse(&format!("node-{i:03}")).unwrap(),
                tags: vec![Tag::parse(&tag).unwrap()],
                scope: None,
            }
        })
        .collect();
    let shared_ports = non_adjacent_tcp_ports(1000, 64);
    let shared_refs: Vec<&str> = shared_ports.iter().map(String::as_str).collect();
    let mut rules = Vec::with_capacity(1000);
    for i in 0..1000usize {
        let src = format!("node-{:03}", i % 500);
        let dst = format!("node-{:03}", (i * 7 + 1) % 500);
        rules.push(rule(
            &[&format!("node:{src}")],
            &[&format!("node:{dst}")],
            &shared_refs,
        ));
    }
    let compiled = compile(&document(rules, vec![], vec![]), &nodes, NOW)
        .expect("1000 rules with identical 64 ports must compile");
    assert_eq!(compiled.allowed(nodes[0].id, nodes[1].id).len(), 64);

    // When distinct port lists exceed 256 in total (5 * 64 = 320), repeated
    // rules with identical port lists still deduplicate per class pair:
    // pairs hitting <= 4 distinct lists pass, while a pair hitting all 5 fails.
    let small_nodes = vec![
        node(1, "alpha", &["a"]),
        node(2, "beta", &["b"]),
        node(3, "gamma", &["c"]),
    ];
    let p0 = non_adjacent_tcp_ports(1000, 64);
    let p1 = non_adjacent_tcp_ports(2000, 64);
    let p2 = non_adjacent_tcp_ports(3000, 64);
    let p3 = non_adjacent_tcp_ports(4000, 64);
    let p4 = non_adjacent_tcp_ports(5000, 64);
    let r0: Vec<&str> = p0.iter().map(String::as_str).collect();
    let r1: Vec<&str> = p1.iter().map(String::as_str).collect();
    let r2: Vec<&str> = p2.iter().map(String::as_str).collect();
    let r3: Vec<&str> = p3.iter().map(String::as_str).collect();
    let r4: Vec<&str> = p4.iter().map(String::as_str).collect();

    // alpha -> beta hits r0 (repeated via * -> * and tag:a -> tag:b), r1, r2, r3 = 256 ports;
    // gamma -> beta hits r4 = 64 ports. Distinct total across policy is 320 > 256,
    // but no single pair exceeds 256.
    let within_bound = document(
        vec![
            rule(&["*"], &["*"], &r0),
            rule(&["tag:a"], &["tag:b"], &r0),
            rule(&["tag:a"], &["*"], &r1),
            rule(&["*"], &["tag:b"], &r2),
            rule(&["tag:a"], &["tag:b"], &r3),
            rule(&["tag:c"], &["tag:b"], &r4),
        ],
        vec![],
        vec![],
    );
    let compiled = compile(&within_bound, &small_nodes, NOW)
        .expect("repeated identical port lists on a pair must not double-count");
    assert_eq!(
        compiled.allowed(small_nodes[0].id, small_nodes[1].id).len(),
        256
    );
}

#[test]
fn a_document_may_keep_the_names_of_removed_nodes_but_not_add_unknown_ones() {
    let all = vec![
        node(1, "a", &[]),
        node(2, "b", &[]),
        node(3, "edge", &[GATEWAY_TAG]),
        node(4, "router", &[]),
    ];
    let current = PolicyDocument {
        rules: vec![
            rule(&["node:a"], &["node:b"], &["tcp:80"]),
            rule(&["node:router"], &["node:a"], &["tcp:81"]),
        ],
        tests: vec![PolicyTest {
            src: selector("node:a"),
            dst: selector("node:b"),
            port: port("tcp:22"),
            expect: Expect::Deny,
        }],
        endpoints: vec![ingress("web", "edge", 8443, "b", 80, &["0.0.0.0/0"], None)],
        routes: vec![route_spec(
            "db",
            "router",
            &["10.20.0.5"],
            &["tcp:5432"],
            &["node:a", "node:b"],
        )],
    };
    validate_apply(&current, &all, &PolicyLimits::default(), NOW).unwrap();

    let left = &all[..1];
    let refused = |policy: &PolicyDocument, limits: &PolicyLimits| {
        let error = validate_apply(policy, left, limits, NOW).unwrap_err();
        error.message().to_owned()
    };
    assert!(refused(&current, &PolicyLimits::default()).contains("not registered"));
    let mut limits = PolicyLimits::default();
    limits.keep_removed(&current, left);
    // Unchanged, and with any one of the entries taken out.
    let mut changed = vec![current.clone(); 6];
    changed[1].rules.remove(0);
    changed[2].rules.remove(1);
    changed[3].tests.clear();
    changed[4].endpoints.clear();
    changed[5].routes.clear();
    for policy in &changed {
        validate_apply(policy, left, &limits, NOW).unwrap();
        run_tests(policy, left).unwrap();
        assert_eq!(compile(policy, left, NOW).unwrap().group_count(), 0);
    }

    let mut typo = current.clone();
    typo.rules
        .push(rule(&["node:a"], &["node:bb"], &["tcp:80"]));
    assert!(refused(&typo, &limits).contains("node:bb"));
    // One name that is gone does not let another through in the same entry.
    let mut typo = current.clone();
    typo.endpoints[0].gateway = selector("node:edgy");
    assert!(refused(&typo, &limits).contains("edgy"));
    // What an entry says is checked although its nodes are gone.
    let mut open = current;
    open.endpoints[0].expires_at = Some(UtcTimestamp::from_unix(NOW - 1));
    assert!(refused(&open, &limits).contains("expired"));
}

#[test]
fn a_gateway_that_lost_its_tag_leaves_only_its_ingress_inactive() {
    let nodes = vec![node(1, "gw", &[]), node(2, "web", &[])];
    let policy = document(
        vec![rule(&["node:gw"], &["node:web"], &["tcp:80"])],
        vec![],
        vec![ingress(
            "demo",
            "gw",
            8443,
            "web",
            8000,
            &["0.0.0.0/0"],
            None,
        )],
    );
    let compiled = compile(&policy, &nodes, NOW).unwrap();
    assert!(!compiled.is_gateway(node_id(1)));
    assert_eq!(
        compiled.allowed(node_id(1), node_id(2)).as_slice(),
        &[PortSpec::tcp(80)]
    );
    diff(&policy, &agent_db_policy(), &nodes, NOW).expect("the policy can still be replaced");
    assert!(validate_apply(&policy, &nodes, &PolicyLimits::default(), NOW).is_err());
}

#[test]
fn naming_a_private_or_metadata_address_under_an_exit_route_is_widening() {
    let route = |targets: &[&str]| {
        route_document(vec![route_spec(
            "internet",
            "connector1",
            targets,
            &["tcp:443"],
            &["tag:saas"],
        )])
    };
    let widens = |old: &[&str], new: &[&str]| {
        diff(&route(old), &route(new), &route_nodes(), NOW)
            .unwrap()
            .widening
    };
    let exit = ["0.0.0.0/0"];
    assert!(widens(&exit, &["0.0.0.0/0", "10.0.0.0/8"]));
    assert!(widens(&exit, &["0.0.0.0/0", "169.254.169.254"]));
    assert!(widens(&exit, &["10.0.0.0/8"]));
    assert!(widens(&["169.0.0.0/8"], &["169.254.169.254"]));
    assert!(!widens(&exit, &["0.0.0.0/0", "203.0.113.0/24"]));
    assert!(!widens(&exit, &["203.0.113.0/24"]));
    assert!(!widens(&["0.0.0.0/0", "10.0.0.0/8"], &["10.1.0.0/16"]));
    assert!(!widens(&["10.0.0.0/8"], &["10.1.0.0/16"]));
}

#[test]
fn a_selector_that_only_future_nodes_match_is_widening() {
    let nodes = vec![node(1, "web1", &["web"]), node(2, "db", &[])];
    let rules = |rules: Vec<Rule>| document(rules, vec![], vec![]);
    let old = rules(vec![rule(&["node:web1"], &["node:db"], &["tcp:5432"])]);
    let widens = |old: &PolicyDocument, new: Vec<Rule>| {
        let difference = diff(old, &rules(new), &nodes, NOW).unwrap();
        if difference.widening {
            assert!(difference.widening_reason().is_some_and(|r| !r.is_empty()));
        }
        difference.widening
    };
    let mut added = old.rules.clone();
    added.push(rule(&["*"], &["tag:cache"], &["tcp:6379"]));
    assert!(widens(&old, added));
    assert!(widens(
        &old,
        vec![rule(&["tag:web"], &["node:db"], &["tcp:5432"])]
    ));
    assert!(widens(
        &old,
        vec![rule(&["*"], &["node:db"], &["tcp:5432"])]
    ));
    let tagged = rules(vec![rule(&["tag:web"], &["node:db"], &["tcp:5432"])]);
    assert!(!widens(&tagged, old.rules.clone()));
    let any = rules(vec![rule(&["*"], &["*"], &["*"])]);
    assert!(!widens(
        &any,
        vec![rule(&["tag:cache"], &["node:db"], &["tcp:6379"])]
    ));

    // A route source no node carries yet compiles to nothing on both sides.
    let route = |source: &str| {
        route_document(vec![route_spec(
            "crm",
            "web1",
            &["10.20.0.0/24"],
            &["tcp:5432"],
            &[source],
        )])
    };
    assert!(
        diff(&route("tag:a"), &route("tag:b"), &nodes, NOW)
            .unwrap()
            .widening
    );
}

#[test]
fn suggestions_split_a_busy_pair_into_rules_that_can_be_proposed() {
    let nodes = vec![node(1, "scanner", &[]), node(2, "db", &[])];
    let events: Vec<ObservedAccess> = (1000..1100)
        .map(|port| ObservedAccess {
            src: node_id(1),
            dst: node_id(2),
            proto: Proto::Tcp,
            port,
            result: EventResult::Allowed,
        })
        .collect();
    let draft = suggest(&document(vec![], vec![], vec![]), &nodes, &events);
    validate_draft(&draft, &nodes, &PolicyLimits::default(), NOW).unwrap();
    assert_eq!(
        draft
            .rules
            .iter()
            .map(|rule| rule.ports.len())
            .sum::<usize>(),
        100
    );
}
