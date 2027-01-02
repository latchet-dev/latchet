//! What this node can say about the policy from the network map.
//!
//! A node never receives the policy rules. The control plane compiles them into
//! one allow list per peer, and the network map carries only those lists. These
//! helpers therefore answer from what this node can observe: which peer may
//! reach which port, and what a draft would change for this node. They are
//! advisory by design; the authoritative validation and the reachability
//! difference over the whole network are computed by the control plane when a
//! proposal is created.

use latchet_core::node::Node;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::netmap::{Netmap, Peer};
use latchet_proto::policy::{
    AllowList, Expect, NodeIdent, PolicyDocument, PortSpec, Proto, Selector,
};
use serde::{Deserialize, Serialize};

use crate::daemon::view::{NetworkView, ServiceView};

/// Most entries the draft difference lists before it stops.
const MAX_DIFF_ENTRIES: usize = 256;

/// The answer of policy_explain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExplainView {
    /// Source as given.
    pub src: String,
    /// Destination as given.
    pub dst: String,
    /// Port as given.
    pub port: String,
    /// Whether the policy allows it, or null when this node cannot tell.
    pub allowed: Option<bool>,
    /// "out" from this node, "in" to this node, or absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Whether the destination publishes the port, when that is known here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published: Option<bool>,
    /// Why the answer is what it is.
    pub reason: String,
    /// Route name that covers the destination, when it is an off-network target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Router of that route, when one covers the destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// Version of the network map the answer used.
    pub map_version: u64,
    /// Network the answer was evaluated against, when the device is in several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkView>,
}

/// One self test of a draft.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftTestView {
    /// Position in the draft.
    pub index: usize,
    /// Source selector.
    pub src: String,
    /// Destination selector.
    pub dst: String,
    /// Tested port.
    pub port: String,
    /// allow or deny.
    pub expect: String,
    /// Whether the draft satisfies the expectation, or null when no visible
    /// node pair matched the test selectors.
    pub passed: Option<bool>,
    /// How many visible node pairs the query matched.
    pub pairs: usize,
    /// Extra detail, such as a selector no visible node matches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One source to destination change in the draft difference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffEntryView {
    /// Source node name.
    pub src: String,
    /// Destination node name.
    pub dst: String,
    /// Ports added or removed, as canonical ranges.
    pub ports: Vec<String>,
}

/// The difference the draft would make for this node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftDiffView {
    /// What the difference covers.
    pub scope: String,
    /// Relations the draft adds.
    pub added: Vec<DiffEntryView>,
    /// Relations the draft removes.
    pub removed: Vec<DiffEntryView>,
    /// True when the difference is larger than the entry cap.
    pub truncated: bool,
}

/// The answer of policy_draft_check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DraftCheckView {
    /// Whether the document parses, validates and passes its own tests.
    pub valid: bool,
    /// What is wrong with the document.
    pub errors: Vec<String>,
    /// The self tests and their outcome.
    pub tests: Vec<DraftTestView>,
    /// The reachability difference from this node's point of view.
    pub diff: DraftDiffView,
    /// True when this node observes added local access, or a declared route or
    /// public ingress that affects this node and is not already in force. Null
    /// (`unknown`) otherwise, including when a declared route or public ingress
    /// does not affect this node or is already in force.
    pub widening: Option<bool>,
    /// Routes the draft declares. Required, so that the answer of an older
    /// daemon, which reported unknown widening as false, is not accepted.
    pub routes: Vec<String>,
    /// Public ingress the draft declares.
    pub endpoints: Vec<String>,
    /// What the answer does and does not cover.
    pub notes: Vec<String>,
    /// Network the draft was evaluated against, when the device is in several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkView>,
}

/// Explains one access from this node's point of view.
pub fn explain(
    node: &Node,
    src: &str,
    dst: &str,
    port: &str,
    local_ports: &[ServiceView],
    in_all_tcp: impl Fn(u16) -> bool,
) -> Result<serde_json::Value, ErrorObject> {
    let query_port = parse_explain_port(port)?;
    let map = node.netmap().ok_or_else(no_netmap)?;
    if src.trim().parse::<std::net::Ipv4Addr>().is_ok() {
        return Err(address_not_a_node(src));
    }
    let source = resolve(&map, src);
    let destination = resolve(&map, dst);
    let (allowed, direction, published, reason) = match (&source, &destination) {
        (Some(Endpoint::SelfNode), Some(Endpoint::SelfNode)) => (
            None,
            None,
            None,
            String::from("Policy does not govern access from a node to itself."),
        ),
        (Some(Endpoint::Peer(peer)), Some(Endpoint::SelfNode)) => match query_port {
            ExplainPort::Icmp => (
                Some(false),
                Some(String::from("in")),
                None,
                String::from(
                    "icmp is only allowed in route ports for off-network targets; peer ping uses session ping.",
                ),
            ),
            ExplainPort::Port(proto, number) => {
                let allows = peer.allow_in.allows(proto, number);
                let listed = local_ports
                    .iter()
                    .any(|service| service.proto == proto.as_str() && service.port == number);
                let published = listed || (proto == Proto::Tcp && in_all_tcp(number));
                let mut reason = if peer.shared {
                    format!(
                        "{} is a node of another network, which {} reach this node on {port} through the share.",
                        peer.name,
                        if allows { "may" } else { "may not" }
                    )
                } else if allows {
                    format!(
                        "The network policy lets {} reach this node on {port}.",
                        peer.name
                    )
                } else {
                    format!(
                        "The network policy does not allow {} to reach this node on {port}; the default is to deny.",
                        peer.name
                    )
                };
                if allows && !published {
                    reason.push_str(
                        " This node does not publish that port, so the connection would still be refused.",
                    );
                }
                if allows && published && !listed {
                    reason.push_str(&format!(
                        " This node publishes all its TCP ports, so the connection works while a service answers on 127.0.0.1:{number}."
                    ));
                }
                (Some(allows), Some(String::from("in")), Some(published), reason)
            }
        },
        (Some(Endpoint::SelfNode), Some(Endpoint::Peer(peer))) => match query_port {
            ExplainPort::Icmp => (
                Some(false),
                Some(String::from("out")),
                None,
                String::from(
                    "icmp is only allowed in route ports for off-network targets; peer ping uses session ping.",
                ),
            ),
            ExplainPort::Port(proto, number) => {
                let allows = peer.allow_out.allows(proto, number);
                let published = peer
                    .services
                    .iter()
                    .any(|service| service.proto == proto && service.port == number);
                let mut reason = if allows {
                    format!(
                        "The network policy lets this node reach {} on {port}.",
                        peer.name
                    )
                } else {
                    let udp_flag = if proto == Proto::Udp { " --udp" } else { "" };
                    format!(
                        "The network policy does not allow this node to reach {} on {port}; the default is to deny. Run `latchet request {}:{number}{udp_flag} --reason \"...\"` to ask an administrator for access.",
                        peer.name, peer.name
                    )
                };
                if allows && !published {
                    reason.push_str(
                        " The destination does not publish that port, so the connection would still be refused.",
                    );
                }
                (Some(allows), Some(String::from("out")), Some(published), reason)
            }
        },
        (Some(Endpoint::Peer(_)), Some(Endpoint::Peer(_))) => (
            None,
            None,
            None,
            String::from(
                "This node only knows the access rules that involve itself; ask an administrator for accesses between two other nodes.",
            ),
        ),
        (None, _) | (_, None) => {
            // A destination that is not a node may be an off-network target a
            // route covers; that is the question an operator asks when a routed
            // service is unreachable.
            if destination.is_none() {
                if let Some(outcome) = route_for(&map, src, dst, query_port) {
                    let (allowed, route_name, via_name, reason) = match outcome {
                        RouteExplainOutcome::Allowed(route, via) => (
                            true,
                            Some(route.name.clone()),
                            Some(via.clone()),
                            format!(
                                "Route {} through {via} covers {dst} on {port}, so the connection is allowed when the router serves it.",
                                route.name
                            ),
                        ),
                        RouteExplainOutcome::MissingIcmp(route, via) => (
                            false,
                            Some(route.name.clone()),
                            Some(via.clone()),
                            format!(
                                "Route {} through {via} covers {dst}, but its ports list does not include icmp.",
                                route.name
                            ),
                        ),
                        RouteExplainOutcome::PortDenied(route, via) => (
                            false,
                            Some(route.name.clone()),
                            Some(via.clone()),
                            format!(
                                "Route {} through {via} covers {dst}, but its ports list does not include {port}.",
                                route.name
                            ),
                        ),
                        RouteExplainOutcome::OnlyRouteTargetDenied(route, via) => (
                            false,
                            Some(route.name.clone()),
                            Some(via.clone()),
                            format!(
                                "Route {} through {via} is the only route this node may use, but it does not allow {dst} on {port}.",
                                route.name
                            ),
                        ),
                        RouteExplainOutcome::NoMatchingRoute { names } => (
                            false,
                            None,
                            None,
                            format!(
                                "None of the {} routes this node may use ({}) covers {dst} on {port}.",
                                names.len(),
                                names.join(", ")
                            ),
                        ),
                    };
                    let view = ExplainView {
                        src: src.to_owned(),
                        dst: dst.to_owned(),
                        port: port.to_owned(),
                        allowed: Some(allowed),
                        direction: Some(String::from("route")),
                        published: None,
                        reason,
                        route: route_name,
                        via: via_name,
                        map_version: map.version,
                        network: None,
                    };
                    return Ok(serde_json::to_value(view).expect("explain view encodes"));
                }
            }
            let missing = match (&source, &destination) {
                (None, _) => src,
                (_, None) => dst,
                _ => unreachable!(),
            };
            if missing.trim().parse::<std::net::Ipv4Addr>().is_ok() {
                return Err(address_not_a_node(missing));
            }
            (
                Some(false),
                None,
                None,
                format!(
                    "{missing} is not in this node's network map and no route covers it, so the policy relates no access to it; the default is to deny."
                ),
            )
        }
    };
    Ok(serde_json::to_value(ExplainView {
        src: src.to_owned(),
        dst: dst.to_owned(),
        port: port.to_owned(),
        allowed,
        direction,
        published,
        reason,
        route: None,
        via: None,
        map_version: map.version,
        network: None,
    })
    .expect("explain view encodes"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExplainPort {
    Port(Proto, u16),
    Icmp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RouteExplainOutcome {
    Allowed(latchet_proto::routes::RouteOut, String),
    MissingIcmp(latchet_proto::routes::RouteOut, String),
    PortDenied(latchet_proto::routes::RouteOut, String),
    OnlyRouteTargetDenied(latchet_proto::routes::RouteOut, String),
    NoMatchingRoute { names: Vec<String> },
}

/// Finds the route that covers an off-network destination and whether it allows
/// the port.
///
/// The source must be this node: a node only knows the routes it may use. The
/// target is matched with the same checks the data path uses, so the answer
/// agrees with what a connection attempt would do.
fn route_for(map: &Netmap, src: &str, dst: &str, port: ExplainPort) -> Option<RouteExplainOutcome> {
    let target = latchet_proto::routes::ViaTarget::parse_text(dst).ok()?;
    if !matches!(resolve(map, src), Some(Endpoint::SelfNode)) {
        return None;
    }
    let routes = map.self_node.routes_out.as_deref().unwrap_or_default();
    let router_name = |via: NodeId| {
        map.peers
            .iter()
            .find(|peer| peer.key == via)
            .map(|peer| peer.name.as_str().to_owned())
            .unwrap_or_else(|| via.to_hex())
    };
    let mut target_only: Option<(latchet_proto::routes::RouteOut, String)> = None;
    for route in routes {
        let via = router_name(route.via);
        let covered = match (port, &target) {
            (ExplainPort::Port(proto, number), latchet_proto::routes::ViaTarget::Ip(ip)) => {
                latchet_proto::routes::check_ip_dial(
                    std::slice::from_ref(route),
                    route.via,
                    *ip,
                    proto,
                    number,
                )
                .is_ok()
            }
            (ExplainPort::Port(proto, number), latchet_proto::routes::ViaTarget::Host(host)) => {
                latchet_proto::routes::check_host_dial(
                    std::slice::from_ref(route),
                    route.via,
                    host,
                    proto,
                    number,
                )
                .is_ok()
            }
            (ExplainPort::Icmp, latchet_proto::routes::ViaTarget::Ip(ip)) => {
                latchet_proto::routes::check_ip_icmp_dial(
                    std::slice::from_ref(route),
                    route.via,
                    *ip,
                )
                .is_ok()
            }
            (ExplainPort::Icmp, latchet_proto::routes::ViaTarget::Host(host)) => {
                latchet_proto::routes::check_host_icmp_dial(
                    std::slice::from_ref(route),
                    route.via,
                    host,
                )
                .is_ok()
            }
        };
        if covered {
            return Some(RouteExplainOutcome::Allowed(route.clone(), via));
        }
        if target_only.is_none() {
            let target_matches = match &target {
                latchet_proto::routes::ViaTarget::Ip(ip) => {
                    route.targets.iter().any(|entry| entry.contains_ip(*ip))
                }
                latchet_proto::routes::ViaTarget::Host(host) => route.targets.iter().any(|entry| {
                    matches!(
                        entry,
                        latchet_proto::routes::RouteTarget::Host(pattern)
                            if pattern.matches(host.as_str())
                    )
                }),
            };
            if target_matches {
                target_only = Some((route.clone(), via));
            }
        }
    }
    if let Some((route, via)) = target_only {
        return Some(match port {
            ExplainPort::Icmp => RouteExplainOutcome::MissingIcmp(route, via),
            ExplainPort::Port(_, _) => RouteExplainOutcome::PortDenied(route, via),
        });
    }
    match routes {
        [] => None,
        [only] => Some(RouteExplainOutcome::OnlyRouteTargetDenied(
            only.clone(),
            router_name(only.via),
        )),
        many => Some(RouteExplainOutcome::NoMatchingRoute {
            names: many.iter().map(|route| route.name.clone()).collect(),
        }),
    }
}

/// One node fixture for offline `policy draft-check --offline --nodes`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineNode {
    /// Node name, validated with `NodeName`.
    pub name: NodeName,
    /// Optional tags granted to the node, validated with `Tag`.
    #[serde(default)]
    pub tags: Vec<Tag>,
}

/// Parses a JSON array of node fixtures for offline self tests.
pub fn parse_offline_nodes(bytes: &[u8]) -> Result<Vec<OfflineNode>, ErrorObject> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The offline nodes fixture input is empty.",
        )
        .with_hint("Pass a JSON array of node objects, such as [{\"name\": \"api\", \"tags\": [\"app\"]}]."));
    }
    let nodes: Vec<OfflineNode> = serde_json::from_slice(bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The offline nodes fixture is not valid: {error}."),
        )
        .with_hint(
            "Pass a JSON array of objects with `name` (lowercase DNS label) and optional `tags` (list of lowercase tag names).",
        )
    })?;
    let mut seen = std::collections::HashSet::with_capacity(nodes.len());
    for node in &nodes {
        if !seen.insert(node.name.as_str()) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "Duplicate node name `{}` in the offline nodes fixture.",
                    node.name
                ),
            )
            .with_hint("Give each fixture node a unique `name`."));
        }
    }
    Ok(nodes)
}

/// Validates a policy draft and diffs it against this node's view.
pub fn draft_check(
    node: &Node,
    draft: &serde_json::Value,
) -> Result<serde_json::Value, ErrorObject> {
    let bytes = serde_json::to_vec(draft).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The policy draft could not be read: {error}."),
        )
    })?;
    let mut errors = Vec::new();
    let document = match PolicyDocument::parse_json(&bytes) {
        Ok(document) => document,
        Err(error) => {
            errors.push(format!("{error}"));
            return Ok(serde_json::to_value(DraftCheckView {
                valid: false,
                errors,
                tests: Vec::new(),
                diff: DraftDiffView {
                    scope: String::from("this node's network map"),
                    added: Vec::new(),
                    removed: Vec::new(),
                    truncated: false,
                },
                widening: None,
                routes: Vec::new(),
                endpoints: Vec::new(),
                notes: vec![String::from(
                    "The document did not parse or validate, so no reachability difference was computed.",
                )],
                network: None,
            })
            .expect("draft view encodes"));
        }
    };

    let map = node.netmap().ok_or_else(no_netmap)?;
    let view = evaluate_draft(&document, &map);
    Ok(serde_json::to_value(view).expect("draft view encodes"))
}

/// Validates a policy draft locally without a running daemon or live network map.
///
/// Parses the raw JSON bytes with `PolicyDocument::parse_json` (rejecting
/// duplicate JSON keys and wire-profile violations the same way the server
/// does) and validates the document with `latchet-policy`.
pub fn draft_check_offline(
    bytes: &[u8],
    fixture_nodes: Option<&[OfflineNode]>,
) -> Result<DraftCheckView, ErrorObject> {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    draft_check_offline_at(bytes, fixture_nodes, now_unix)
}

fn draft_check_offline_at(
    bytes: &[u8],
    fixture_nodes: Option<&[OfflineNode]>,
    now_unix: u64,
) -> Result<DraftCheckView, ErrorObject> {
    let scope = offline_scope(fixture_nodes);
    let document = match PolicyDocument::parse_json(bytes) {
        Ok(document) => document,
        Err(error) => {
            let message = match error {
                latchet_proto::policy::PolicyError::InvalidJson => {
                    match latchet_proto::json::validate(bytes) {
                        Err(json_error) => {
                            format!("{}: {json_error}", latchet_policy::PolicyError::from(error))
                        }
                        Ok(()) => latchet_policy::PolicyError::from(error).to_string(),
                    }
                }
                other => latchet_policy::PolicyError::from(other).to_string(),
            };
            return Ok(DraftCheckView {
                valid: false,
                errors: vec![message],
                tests: Vec::new(),
                diff: DraftDiffView {
                    scope,
                    added: Vec::new(),
                    removed: Vec::new(),
                    truncated: false,
                },
                widening: None,
                routes: Vec::new(),
                endpoints: Vec::new(),
                notes: vec![
                    String::from(
                        "The document did not parse or validate, so no self tests were run and live netmap diffing was skipped.",
                    ),
                    default_endpoint_port_range_note(),
                ],
                network: None,
            });
        }
    };

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let limits = latchet_policy::PolicyLimits {
        inactive_shares: collect_shared_names(&document),
        ..Default::default()
    };
    let has_shared = !limits.inactive_shares.is_empty();
    if let Some(nodes) = fixture_nodes {
        let node_infos = offline_node_infos(nodes);
        match latchet_policy::validate_apply(&document, &node_infos, &limits, now_unix) {
            Ok(validation) => {
                warnings = validation.warnings;
                if let Err(error) = latchet_policy::compile(&document, &node_infos, now_unix) {
                    errors.push(error.to_string());
                }
            }
            Err(error) => errors.push(error.to_string()),
        }
    } else if let Err(error) =
        latchet_policy::validate_apply_without_nodes(&document, &limits, now_unix)
    {
        errors.push(error.to_string());
    }

    let visible: Vec<VisibleNode> = fixture_nodes
        .unwrap_or(&[])
        .iter()
        .map(|node| VisibleNode {
            name: node.name.clone(),
            tags: node.tags.clone(),
        })
        .collect();
    let unmatched_note = if fixture_nodes.is_some() {
        "No fixture node matches one of the selectors, so the test was not checked here."
    } else {
        "No fixture nodes were provided; pass --nodes <FILE> to run self tests offline."
    };
    let tests = evaluate_tests(&document, &visible, unmatched_note, &mut errors);
    let routes = summarize_routes(&document);
    let endpoints = summarize_endpoints(&document);
    let mut notes = vec![
        String::from(
            "Offline mode: syntax, schema, and policy rules were validated locally; live netmap diffing and widening checks were skipped.",
        ),
        default_endpoint_port_range_note(),
    ];
    let unmatched_tests = tests.iter().filter(|test| test.pairs == 0).count();
    if fixture_nodes.is_none() {
        notes.push(if unmatched_tests > 0 {
            String::from(
                "No --nodes fixture was provided, so node: selector existence, gateway tags, compiled per-pair limits, and self tests were not checked; pass --nodes <FILE> to check them offline.",
            )
        } else {
            String::from(
                "No --nodes fixture was provided, so node: selector existence, gateway tags, and compiled per-pair limits were not checked; pass --nodes <FILE> to check them offline.",
            )
        });
    } else if unmatched_tests > 0 {
        notes.push(if unmatched_tests == 1 {
            String::from("1 self test matched no fixture node pair and was not checked here.")
        } else {
            format!(
                "{unmatched_tests} self tests matched no fixture node pair and were not checked here."
            )
        });
    }
    if has_shared {
        notes.push(String::from(
            "Offline fixtures cannot describe shared machines, so shared: destinations were treated as inactive shares and were not checked against live shares.",
        ));
    }
    for warning in warnings {
        notes.push(warning.message);
    }
    if !routes.is_empty() {
        notes.push(String::from(
            "This draft declares routes; show it to a person before it is proposed.",
        ));
    }
    if !endpoints.is_empty() {
        notes.push(String::from(
            "This draft changes the public exposure of the network; show it to a person before it is proposed.",
        ));
    }
    Ok(DraftCheckView {
        valid: errors.is_empty(),
        errors,
        tests,
        diff: DraftDiffView {
            scope,
            added: Vec::new(),
            removed: Vec::new(),
            truncated: false,
        },
        widening: None,
        routes,
        endpoints,
        notes,
        network: None,
    })
}

fn collect_shared_names(document: &PolicyDocument) -> std::collections::BTreeSet<NodeName> {
    document
        .rules
        .iter()
        .flat_map(|rule| rule.dst.iter())
        .chain(document.tests.iter().map(|test| &test.dst))
        .filter_map(|selector| match selector {
            Selector::Shared(name) => Some(name.clone()),
            _ => None,
        })
        .collect()
}

fn default_endpoint_port_range_note() -> String {
    format!(
        "Endpoint listen ports are checked against the default range ({}..={}); a server may be configured with another range.",
        latchet_proto::policy::DEFAULT_INGRESS_PORT_MIN,
        latchet_proto::policy::DEFAULT_INGRESS_PORT_MAX,
    )
}

fn offline_node_infos(nodes: &[OfflineNode]) -> Vec<latchet_policy::NodeInfo> {
    nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&(index as u64).to_be_bytes());
            latchet_policy::NodeInfo::new(
                latchet_proto::identity::NodeId::from_bytes(raw),
                node.name.clone(),
                node.tags.clone(),
            )
        })
        .collect()
}

fn offline_scope(fixture_nodes: Option<&[OfflineNode]>) -> String {
    if fixture_nodes.is_some() {
        String::from("offline (fixture nodes; live netmap diff skipped)")
    } else {
        String::from("offline (no live netmap; diff skipped)")
    }
}

fn evaluate_tests(
    document: &PolicyDocument,
    nodes: &[VisibleNode],
    unmatched_note: &str,
    errors: &mut Vec<String>,
) -> Vec<DraftTestView> {
    let mut tests = Vec::new();
    for (index, test) in document.tests.iter().enumerate() {
        match run_test(document, nodes, index, test, unmatched_note) {
            Ok(view) => {
                if view.passed == Some(false) {
                    errors.push(format!(
                        "test {index} expected {} for {} -> {} {} but the draft does not satisfy it",
                        view.expect, view.src, view.dst, view.port
                    ));
                }
                tests.push(view);
            }
            Err(message) => errors.push(message),
        }
    }
    tests
}

fn summarize_routes(document: &PolicyDocument) -> Vec<String> {
    document
        .routes
        .iter()
        .map(|route| {
            let via = route
                .via
                .as_slice()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let src = route
                .src
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let targets = route
                .targets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let ports = route
                .ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "{}: via {via}, src [{src}], targets [{targets}], ports [{ports}]",
                route.name
            )
        })
        .collect()
}

fn summarize_endpoints(document: &PolicyDocument) -> Vec<String> {
    document
        .endpoints
        .iter()
        .map(|endpoint| {
            format!(
                "{}: gateway {} listens on {} and forwards to {} {}",
                endpoint.name, endpoint.gateway, endpoint.listen, endpoint.target, endpoint.port
            )
        })
        .collect()
}

fn evaluate_draft(document: &PolicyDocument, map: &Netmap) -> DraftCheckView {
    let mut errors = Vec::new();
    let nodes = visible_nodes(map);
    let tests = evaluate_tests(
        document,
        &nodes,
        "No visible node matches one of the selectors, so the test was not checked here.",
        &mut errors,
    );

    let diff = diff_against_netmap(document, map, &nodes);
    let routes = summarize_routes(document);
    let endpoints = summarize_endpoints(document);
    let route_widens = document
        .routes
        .iter()
        .any(|route| route_widens_for_self(route, map, &nodes));
    let endpoint_widens = document
        .endpoints
        .iter()
        .any(|endpoint| endpoint_widens_for_self(endpoint, map, &nodes));
    let widening = (!diff.added.is_empty() || route_widens || endpoint_widens).then_some(true);
    let mut notes = vec![
        String::from(
            "The difference covers only this node against peers already in its network map. Widening is unknown unless this node observes added access, or a declared route or public ingress that affects this node and is not already in force; a route or public ingress that does not affect this node or is already in force reports unknown.",
        ),
        String::from(
            "A new or widened route or public ingress declaration widens exposure and needs an administrator's approval.",
        ),
    ];
    let unmatched_tests = tests.iter().filter(|test| test.pairs == 0).count();
    if unmatched_tests > 0 {
        notes.push(if unmatched_tests == 1 {
            String::from("1 self test matched no visible node pair and was not checked here.")
        } else {
            format!(
                "{unmatched_tests} self tests matched no visible node pair and were not checked here."
            )
        });
    }
    if !routes.is_empty() {
        notes.push(String::from(
            "This draft declares routes; show it to a person before it is proposed.",
        ));
    }
    if !endpoints.is_empty() {
        notes.push(String::from(
            "This draft changes the public exposure of the network; show it to a person before it is proposed.",
        ));
    }
    DraftCheckView {
        valid: errors.is_empty(),
        errors,
        tests,
        diff,
        widening,
        routes,
        endpoints,
        notes,
        network: None,
    }
}

// --- draft evaluation -------------------------------------------------------

/// One node of the network map, as a selector can match it.
struct VisibleNode {
    name: NodeName,
    tags: Vec<Tag>,
}

impl VisibleNode {
    fn ident(&self) -> NodeIdent<'_> {
        NodeIdent {
            name: &self.name,
            tags: &self.tags,
        }
    }
}

/// The peers this network's policy is about. What a node of another network may
/// reach here is that network's policy within the ports this node shares.
fn own_peers(map: &Netmap) -> impl Iterator<Item = &Peer> {
    map.peers.iter().filter(|peer| !peer.shared)
}

fn visible_nodes(map: &Netmap) -> Vec<VisibleNode> {
    let mut nodes = Vec::with_capacity(map.peers.len() + 1);
    nodes.push(VisibleNode {
        name: map.self_node.name.clone(),
        tags: map.self_node.tags.clone(),
    });
    for peer in own_peers(map) {
        nodes.push(VisibleNode {
            name: peer.name.clone(),
            tags: peer.tags.clone(),
        });
    }
    nodes
}

fn run_test(
    document: &PolicyDocument,
    nodes: &[VisibleNode],
    index: usize,
    test: &latchet_proto::policy::PolicyTest,
    unmatched_note: &str,
) -> Result<DraftTestView, String> {
    let (proto, port) = single_port(&test.port.to_string()).map_err(|_| {
        format!(
            "test {index} port {} must be one tcp:<port> or udp:<port>",
            test.port
        )
    })?;
    let sources = resolve_selector(&test.src, nodes);
    let destinations = resolve_selector(&test.dst, nodes);
    let mut any_allowed = false;
    let mut all_allowed = true;
    let mut pairs = 0usize;
    for source in &sources {
        for destination in &destinations {
            if source == destination {
                continue;
            }
            pairs += 1;
            let allowed = document.allows(
                &nodes[*source].ident(),
                &nodes[*destination].ident(),
                proto,
                port,
            );
            any_allowed |= allowed;
            all_allowed &= allowed;
        }
    }
    let (passed, note) = if pairs == 0 {
        (None, Some(unmatched_note.to_owned()))
    } else {
        let actual = match test.expect {
            Expect::Allow => all_allowed,
            Expect::Deny => any_allowed,
        };
        let passed = match test.expect {
            Expect::Allow => actual,
            Expect::Deny => !actual,
        };
        (Some(passed), None)
    };
    Ok(DraftTestView {
        index,
        src: test.src.to_string(),
        dst: test.dst.to_string(),
        port: test.port.to_string(),
        expect: match test.expect {
            Expect::Allow => String::from("allow"),
            Expect::Deny => String::from("deny"),
        },
        passed,
        pairs,
        note,
    })
}

fn resolve_selector(selector: &Selector, nodes: &[VisibleNode]) -> Vec<usize> {
    nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| selector.matches(&node.ident()))
        .map(|(index, _)| index)
        .collect()
}

fn resolve_single_node_id(selector: &Selector, map: &Netmap) -> Option<NodeId> {
    let self_ident = NodeIdent {
        name: &map.self_node.name,
        tags: &map.self_node.tags,
    };
    if selector.matches(&self_ident) {
        return Some(map.self_node.key);
    }
    own_peers(map)
        .find(|peer| {
            selector.matches(&NodeIdent {
                name: &peer.name,
                tags: &peer.tags,
            })
        })
        .map(|peer| peer.key)
}

fn allow_list_covers(existing: &AllowList, wanted: &[PortSpec]) -> bool {
    let wanted_icmp = wanted.iter().any(|spec| matches!(spec, PortSpec::Icmp));
    if wanted_icmp && !existing.allows_icmp() {
        return false;
    }
    let wanted_ranges = normalise(ranges_of_specs(wanted));
    let existing_ranges = ranges_of_allow_list(existing);
    subtract(&wanted_ranges, &existing_ranges).is_empty()
}

fn cidr_covers(known: latchet_proto::ip::Ipv4Cidr, wanted: latchet_proto::ip::Ipv4Cidr) -> bool {
    known.prefix() <= wanted.prefix() && known.contains(wanted.network())
}

/// True when this node can observe that `route` is new or widens a route
/// already in force for this node (as source or as router).
fn route_widens_for_self(
    route: &latchet_proto::policy::RouteSpec,
    map: &Netmap,
    nodes: &[VisibleNode],
) -> bool {
    let self_ident = nodes[0].ident();
    let self_is_src = route
        .src
        .iter()
        .any(|selector| selector.matches(&self_ident));
    if self_is_src {
        let existing = map
            .self_node
            .routes_out
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|entry| entry.name == route.name);
        let Some(existing) = existing else {
            return true;
        };
        let all_routers_known = route.via.as_slice().iter().all(|selector| {
            resolve_single_node_id(selector, map)
                .is_some_and(|router_id| existing.served_by(router_id))
        });
        if !all_routers_known
            || !latchet_proto::routes::targets_cover(&existing.targets, &route.targets)
            || latchet_proto::routes::opens_more_addresses(&existing.targets, &route.targets)
            || !allow_list_covers(&existing.ports, &route.ports)
        {
            return true;
        }
    }

    let self_is_via = route
        .via
        .as_slice()
        .iter()
        .any(|selector| selector.matches(&self_ident));
    if self_is_via {
        let existing = map
            .self_node
            .routes_in
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|entry| entry.name == route.name);
        let Some(existing) = existing else {
            return true;
        };
        let all_visible_sources_known = own_peers(map).all(|peer| {
            let ident = NodeIdent {
                name: &peer.name,
                tags: &peer.tags,
            };
            let matches_draft = route.src.iter().any(|selector| selector.matches(&ident));
            !matches_draft || existing.src.contains(&peer.key)
        });
        if !all_visible_sources_known
            || !latchet_proto::routes::targets_cover(&existing.targets, &route.targets)
            || latchet_proto::routes::opens_more_addresses(&existing.targets, &route.targets)
            || !allow_list_covers(&existing.ports, &route.ports)
        {
            return true;
        }
    }

    false
}

/// True when this node is the gateway for `endpoint` and can observe that
/// `endpoint` is new or widens the ingress already in force on this gateway.
fn endpoint_widens_for_self(
    endpoint: &latchet_proto::policy::IngressEndpointSpec,
    map: &Netmap,
    nodes: &[VisibleNode],
) -> bool {
    let self_ident = nodes[0].ident();
    if !endpoint.gateway.matches(&self_ident) {
        return false;
    }
    let Some(existing) = map
        .endpoints
        .iter()
        .find(|entry| entry.name == endpoint.name.as_str())
    else {
        return true;
    };
    if existing.listen != endpoint.listen || existing.port != endpoint.port {
        return true;
    }
    if resolve_single_node_id(&endpoint.target, map) != Some(existing.target) {
        return true;
    }
    let cidrs_covered = endpoint.allow_cidrs.iter().all(|wanted| {
        existing
            .allow_cidrs
            .iter()
            .any(|known| cidr_covers(*known, *wanted))
    });
    if !cidrs_covered {
        return true;
    }
    match (existing.expires_at, endpoint.expires_at) {
        (None, _) => false,
        (Some(_), None) => true,
        (Some(current), Some(wanted)) => wanted.unix() > current,
    }
}

fn diff_against_netmap(
    document: &PolicyDocument,
    map: &Netmap,
    nodes: &[VisibleNode],
) -> DraftDiffView {
    let self_index = 0usize;
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut truncated = false;
    for (index, peer) in own_peers(map).enumerate() {
        let peer_index = index + 1;
        let peer_name = peer.name.as_str().to_owned();
        let self_name = map.self_node.name.as_str().to_owned();
        // Outbound: self -> peer.
        let drafted = draft_ports(
            document,
            &nodes[self_index].ident(),
            &nodes[peer_index].ident(),
        );
        let current = ranges_of_allow_list(&peer.allow_out);
        compare(
            &self_name,
            &peer_name,
            &drafted,
            &current,
            &mut added,
            &mut removed,
            &mut truncated,
        );
        // Inbound: peer -> self.
        let drafted = draft_ports(
            document,
            &nodes[peer_index].ident(),
            &nodes[self_index].ident(),
        );
        let current = ranges_of_allow_list(&peer.allow_in);
        compare(
            &peer_name,
            &self_name,
            &drafted,
            &current,
            &mut added,
            &mut removed,
            &mut truncated,
        );
        if added.len() + removed.len() > MAX_DIFF_ENTRIES {
            truncated = true;
            break;
        }
    }
    DraftDiffView {
        scope: String::from("this node's network map (this node against every visible peer)"),
        added,
        removed,
        truncated,
    }
}

#[allow(clippy::too_many_arguments)]
fn compare(
    src: &str,
    dst: &str,
    drafted: &[PortRange],
    current: &[PortRange],
    added: &mut Vec<DiffEntryView>,
    removed: &mut Vec<DiffEntryView>,
    truncated: &mut bool,
) {
    let new = subtract(drafted, current);
    let gone = subtract(current, drafted);
    if !new.is_empty() {
        added.push(DiffEntryView {
            src: src.to_owned(),
            dst: dst.to_owned(),
            ports: render(&new),
        });
    }
    if !gone.is_empty() {
        removed.push(DiffEntryView {
            src: src.to_owned(),
            dst: dst.to_owned(),
            ports: render(&gone),
        });
    }
    if added.len() + removed.len() > MAX_DIFF_ENTRIES {
        *truncated = true;
    }
}

fn draft_ports(
    document: &PolicyDocument,
    src: &NodeIdent<'_>,
    dst: &NodeIdent<'_>,
) -> Vec<PortRange> {
    let mut ranges = Vec::new();
    for rule in &document.rules {
        if rule.src.iter().any(|selector| selector.matches(src))
            && rule.dst.iter().any(|selector| selector.matches(dst))
        {
            ranges.extend(ranges_of_specs(&rule.ports));
        }
    }
    normalise(ranges)
}

/// A port range of one protocol.
type PortRange = (Proto, u16, u16);

fn ranges_of_allow_list(list: &AllowList) -> Vec<PortRange> {
    normalise(ranges_of_specs(list.as_slice()))
}

fn ranges_of_specs(specs: &[PortSpec]) -> Vec<PortRange> {
    let mut ranges = Vec::with_capacity(specs.len());
    for spec in specs {
        match spec {
            PortSpec::Any => {
                ranges.push((Proto::Tcp, 1, u16::MAX));
                ranges.push((Proto::Udp, 1, u16::MAX));
            }
            PortSpec::Tcp { lo, hi } => ranges.push((Proto::Tcp, *lo, *hi)),
            PortSpec::Udp { lo, hi } => ranges.push((Proto::Udp, *lo, *hi)),
            PortSpec::Icmp => {}
        }
    }
    ranges
}

fn normalise(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    ranges.sort_unstable();
    let mut merged: Vec<PortRange> = Vec::with_capacity(ranges.len());
    for (proto, lo, hi) in ranges {
        match merged.last_mut() {
            Some((last_proto, _, last_hi))
                if *last_proto == proto && lo <= last_hi.saturating_add(1) =>
            {
                *last_hi = (*last_hi).max(hi);
            }
            _ => merged.push((proto, lo, hi)),
        }
    }
    merged
}

fn subtract(from: &[PortRange], remove: &[PortRange]) -> Vec<PortRange> {
    let mut pieces = from.to_vec();
    for (proto, lo, hi) in remove {
        let mut next = Vec::with_capacity(pieces.len());
        for (piece_proto, piece_lo, piece_hi) in pieces {
            if piece_proto != *proto || *hi < piece_lo || *lo > piece_hi {
                next.push((piece_proto, piece_lo, piece_hi));
                continue;
            }
            if piece_lo < *lo {
                next.push((piece_proto, piece_lo, lo.saturating_sub(1)));
            }
            if piece_hi > *hi {
                next.push((piece_proto, hi.saturating_add(1), piece_hi));
            }
        }
        pieces = next;
    }
    normalise(pieces)
}

fn render(ranges: &[PortRange]) -> Vec<String> {
    let full = |proto: Proto| {
        ranges
            .iter()
            .any(|(range_proto, lo, hi)| *range_proto == proto && *lo == 1 && *hi == u16::MAX)
    };
    let covers_everything = full(Proto::Tcp) && full(Proto::Udp);
    let mut rendered = Vec::new();
    if covers_everything {
        rendered.push(String::from("*"));
        return rendered;
    }
    for (proto, lo, hi) in ranges {
        let protocol = proto.as_str();
        if lo == hi {
            rendered.push(format!("{protocol}:{lo}"));
        } else {
            rendered.push(format!("{protocol}:{lo}-{hi}"));
        }
    }
    rendered
}

fn single_port(text: &str) -> Result<(Proto, u16), ErrorObject> {
    match PortSpec::parse(text) {
        Ok(PortSpec::Tcp { lo, hi }) if lo == hi => Ok((Proto::Tcp, lo)),
        Ok(PortSpec::Udp { lo, hi }) if lo == hi => Ok((Proto::Udp, lo)),
        _ => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{text} is not a single tcp:<port> or udp:<port>."),
        )
        .with_hint("Write the port as tcp:8000 or udp:53.")),
    }
}

fn parse_explain_port(text: &str) -> Result<ExplainPort, ErrorObject> {
    match PortSpec::parse(text) {
        Ok(PortSpec::Tcp { lo, hi }) if lo == hi => Ok(ExplainPort::Port(Proto::Tcp, lo)),
        Ok(PortSpec::Udp { lo, hi }) if lo == hi => Ok(ExplainPort::Port(Proto::Udp, lo)),
        Ok(PortSpec::Icmp) => Ok(ExplainPort::Icmp),
        _ => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{text} is not a single tcp:<port>, udp:<port> or icmp."),
        )
        .with_hint("Write the port as tcp:8000, udp:53 or icmp.")),
    }
}

fn address_not_a_node(text: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("{text} is an IPv4 address, and nodes are not addressed by IPv4."),
    )
    .with_hint("Use the node's name, as shown by latchet peers.")
}

fn no_netmap() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "This node has no network map yet, so the policy cannot be explained.",
    )
    .with_hint("Check with latchet doctor that the node is registered, then retry.")
}

/// What one name in an explain query refers to.
enum Endpoint<'a> {
    SelfNode,
    Peer(&'a Peer),
}

fn resolve<'a>(map: &'a Netmap, text: &str) -> Option<Endpoint<'a>> {
    let trimmed = text.trim();
    if trimmed.eq_ignore_ascii_case("self") || trimmed.eq_ignore_ascii_case("this") {
        return Some(Endpoint::SelfNode);
    }
    if let Ok(key) = NodeId::from_hex(trimmed) {
        if key == map.self_node.key {
            return Some(Endpoint::SelfNode);
        }
        return map
            .peers
            .iter()
            .find(|peer| peer.key == key)
            .map(Endpoint::Peer);
    }
    let suffix = map.network.suffix.as_str();
    let plain = trimmed
        .strip_suffix(&format!(".{suffix}"))
        .unwrap_or(trimmed);
    if plain == map.self_node.name.as_str() {
        return Some(Endpoint::SelfNode);
    }
    map.peers
        .iter()
        .find(|peer| peer.name.as_str() == plain)
        .map(Endpoint::Peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjacent_ranges_merge_into_one() {
        let merged = normalise(vec![
            (Proto::Tcp, 200, 300),
            (Proto::Tcp, 100, 199),
            (Proto::Udp, 53, 53),
        ]);
        assert_eq!(merged, vec![(Proto::Tcp, 100, 300), (Proto::Udp, 53, 53)]);
    }

    /// `*` in a draft means the nodes of this network. A node this one is
    /// shared with is neither tested nor listed as a change.
    #[test]
    fn a_draft_says_nothing_about_nodes_of_other_networks() {
        let network = latchet_proto::identity::NetworkId::from_bytes([9u8; 16]);
        let peer = |seed: u8, name: &str, shared: bool| Peer {
            key: NodeId::from_bytes([seed; 32]),
            name: NodeName::parse(name).unwrap(),
            ip6: latchet_proto::names::node_ip6(&network, &NodeId::from_bytes([seed; 32])),
            tags: Vec::new(),
            online: true,
            paused: false,
            home_relay: None,
            endpoints: Vec::new(),
            services: Vec::new(),
            allow_in: AllowList::canonicalise(vec![PortSpec::tcp(5432)]),
            allow_out: AllowList::default(),
            lock: None,
            offers: Default::default(),
            shared,
        };
        let own = NodeId::from_bytes([1u8; 32]);
        let map = Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: network,
                suffix: String::from("latchet.internal"),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: own,
                name: NodeName::parse("db").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &own),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![peer(2, "app-lab", true), peer(3, "web", false)],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: String::new(),
                sig: String::new(),
            },
            server_time: 1_700_000_000,
            endpoints: Vec::new(),
            lock_policy: None,
            server_key_next: None,
            names: None,
            multihop_offers: None,
        };
        let document = PolicyDocument::parse_json(
            br#"{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:22"]}], "tests": [], "endpoints": [], "routes": []}"#,
        )
        .unwrap();
        let nodes = visible_nodes(&map);
        assert_eq!(nodes.len(), 2);
        let diff = diff_against_netmap(&document, &map, &nodes);
        let named = |entries: &[DiffEntryView]| {
            entries
                .iter()
                .map(|entry| format!("{} {}", entry.src, entry.dst))
                .collect::<Vec<_>>()
        };
        assert_eq!(named(&diff.added), ["db web", "web db"]);
        assert_eq!(named(&diff.removed), ["web db"]);
    }

    #[test]
    fn a_removed_range_splits_the_remaining_one() {
        let ranges = subtract(&[(Proto::Tcp, 8000, 8100)], &[(Proto::Tcp, 8050, 8060)]);
        assert_eq!(
            ranges,
            vec![(Proto::Tcp, 8000, 8049), (Proto::Tcp, 8061, 8100)]
        );
    }

    #[test]
    fn subtraction_keeps_the_other_protocol() {
        let ranges = subtract(
            &[(Proto::Tcp, 1, u16::MAX), (Proto::Udp, 1, u16::MAX)],
            &[(Proto::Tcp, 1, u16::MAX)],
        );
        assert_eq!(render(&ranges), vec!["udp:1-65535"]);
    }

    #[test]
    fn a_whole_range_renders_as_the_wildcard() {
        let ranges = normalise(vec![
            (Proto::Tcp, 1, 40000),
            (Proto::Tcp, 40001, u16::MAX),
            (Proto::Udp, 1, u16::MAX),
        ]);
        assert_eq!(render(&ranges), vec!["*"]);
    }

    #[test]
    fn one_port_and_one_range_render_readably() {
        assert_eq!(render(&[(Proto::Tcp, 8000, 8000)]), vec!["tcp:8000"]);
        assert_eq!(render(&[(Proto::Tcp, 8000, 8100)]), vec!["tcp:8000-8100"]);
        assert_eq!(render(&[(Proto::Udp, 53, 53)]), vec!["udp:53"]);
    }

    #[test]
    fn only_one_concrete_port_is_accepted_for_an_access_question() {
        assert_eq!(
            single_port("tcp:8000").expect("one port"),
            (Proto::Tcp, 8000)
        );
        assert_eq!(single_port("udp:53").expect("one port"), (Proto::Udp, 53));
        assert!(single_port("tcp:8000-8001").is_err());
        assert!(single_port("*").is_err());
        assert!(single_port("nonsense").is_err());
    }

    #[test]
    fn a_protocol_wildcard_expands_to_both_protocols() {
        let ranges = ranges_of_specs(&[PortSpec::Any]);
        assert_eq!(
            normalise(ranges),
            vec![(Proto::Tcp, 1, u16::MAX), (Proto::Udp, 1, u16::MAX)]
        );
    }

    #[test]
    fn explain_port_accepts_icmp_and_route_for_distinguishes_missing_icmp() {
        assert_eq!(
            parse_explain_port("icmp").expect("icmp port"),
            ExplainPort::Icmp
        );
        assert!(single_port("icmp").is_err());

        let self_key = NodeId::from_bytes([1u8; 32]);
        let router_key = NodeId::from_bytes([2u8; 32]);
        let make_map = |ports: Vec<PortSpec>| Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: latchet_proto::identity::NetworkId::from_bytes([9u8; 16]),
                suffix: String::from("latchet.internal"),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: self_key,
                name: NodeName::parse("client").unwrap(),
                ip6: latchet_proto::names::node_ip6(
                    &latchet_proto::identity::NetworkId::from_bytes([9u8; 16]),
                    &self_key,
                ),
                tags: Vec::new(),
                expires_at: None,
                routes_out: Some(vec![latchet_proto::routes::RouteOut {
                    name: String::from("exit"),
                    via: router_key,
                    targets: vec![latchet_proto::routes::RouteTarget::parse("0.0.0.0/0").unwrap()],
                    ports: AllowList::canonicalise(ports),
                    standby: Vec::new(),
                }]),
                routes_in: None,
            },
            peers: vec![Peer {
                key: router_key,
                name: NodeName::parse("router").unwrap(),
                ip6: latchet_proto::names::node_ip6(
                    &latchet_proto::identity::NetworkId::from_bytes([9u8; 16]),
                    &router_key,
                ),
                tags: Vec::new(),
                online: true,
                paused: false,
                home_relay: None,
                endpoints: Vec::new(),
                services: Vec::new(),
                allow_in: AllowList::default(),
                allow_out: AllowList::default(),
                lock: None,
                offers: Default::default(),
                shared: false,
            }],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: String::new(),
                sig: String::new(),
            },
            server_time: 1_700_000_000,
            endpoints: Vec::new(),
            lock_policy: None,
            server_key_next: None,
            names: None,
            multihop_offers: None,
        };

        let without_icmp = make_map(vec![PortSpec::tcp(443)]);
        let outcome =
            route_for(&without_icmp, "client", "203.0.113.9", ExplainPort::Icmp).expect("route");
        assert!(matches!(outcome, RouteExplainOutcome::MissingIcmp(_, _)));

        let with_wildcard_only = make_map(vec![PortSpec::Any]);
        let outcome = route_for(
            &with_wildcard_only,
            "client",
            "203.0.113.9",
            ExplainPort::Icmp,
        )
        .expect("route");
        assert!(
            matches!(outcome, RouteExplainOutcome::MissingIcmp(_, _)),
            "* must not allow icmp"
        );

        let with_icmp = make_map(vec![PortSpec::tcp(443), PortSpec::Icmp]);
        let outcome =
            route_for(&with_icmp, "client", "203.0.113.9", ExplainPort::Icmp).expect("route");
        assert!(matches!(outcome, RouteExplainOutcome::Allowed(_, _)));

        // Every spelling of this node the command accepts finds the route.
        for source in [self_key.to_hex().as_str(), "this", "SELF"] {
            assert!(route_for(&with_icmp, source, "203.0.113.9", ExplainPort::Icmp).is_some());
        }
    }

    #[test]
    fn route_for_distinguishes_single_and_multiple_unmatched_routes() {
        let network = latchet_proto::identity::NetworkId::from_bytes([9u8; 16]);
        let self_key = NodeId::from_bytes([1u8; 32]);
        let router_key = NodeId::from_bytes([2u8; 32]);
        let make_route = |name: &str, cidr: &str| latchet_proto::routes::RouteOut {
            name: String::from(name),
            via: router_key,
            targets: vec![latchet_proto::routes::RouteTarget::parse(cidr).unwrap()],
            ports: AllowList::canonicalise(vec![PortSpec::tcp(443)]),
            standby: Vec::new(),
        };
        let make_map = |routes_out: Vec<latchet_proto::routes::RouteOut>| Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: network,
                suffix: String::from("latchet.internal"),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: self_key,
                name: NodeName::parse("client").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &self_key),
                tags: Vec::new(),
                expires_at: None,
                routes_out: Some(routes_out),
                routes_in: None,
            },
            peers: vec![Peer {
                key: router_key,
                name: NodeName::parse("router").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &router_key),
                tags: Vec::new(),
                online: true,
                paused: false,
                home_relay: None,
                endpoints: Vec::new(),
                services: Vec::new(),
                allow_in: AllowList::default(),
                allow_out: AllowList::default(),
                lock: None,
                offers: Default::default(),
                shared: false,
            }],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: String::new(),
                sig: String::new(),
            },
            server_time: 1_700_000_000,
            endpoints: Vec::new(),
            lock_policy: None,
            server_key_next: None,
            names: None,
            multihop_offers: None,
        };

        let one = make_map(vec![make_route("corp", "10.0.0.0/8")]);
        let outcome = route_for(
            &one,
            "client",
            "203.0.113.9",
            ExplainPort::Port(Proto::Tcp, 443),
        )
        .expect("single route outcome");
        assert!(matches!(
            outcome,
            RouteExplainOutcome::OnlyRouteTargetDenied(ref route, ref via)
                if route.name == "corp" && via == "router"
        ));

        let two = make_map(vec![
            make_route("corp", "10.0.0.0/8"),
            make_route("staging", "192.0.2.0/24"),
        ]);
        let outcome = route_for(
            &two,
            "client",
            "203.0.113.9",
            ExplainPort::Port(Proto::Tcp, 443),
        )
        .expect("multi route outcome");
        assert_eq!(
            outcome,
            RouteExplainOutcome::NoMatchingRoute {
                names: vec![String::from("corp"), String::from("staging")],
            }
        );
    }

    #[test]
    fn draft_check_reports_unknown_widening_counts_routes_and_flags_unmatched_tests() {
        let network = latchet_proto::identity::NetworkId::from_bytes([9u8; 16]);
        let own = NodeId::from_bytes([1u8; 32]);
        let peer_key = NodeId::from_bytes([2u8; 32]);
        let map = Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: network,
                suffix: String::from("latchet.internal"),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: own,
                name: NodeName::parse("web").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &own),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![Peer {
                key: peer_key,
                name: NodeName::parse("api").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &peer_key),
                tags: Vec::new(),
                online: true,
                paused: false,
                home_relay: None,
                endpoints: Vec::new(),
                services: Vec::new(),
                allow_in: AllowList::default(),
                allow_out: AllowList::canonicalise(vec![PortSpec::tcp(8080)]),
                lock: None,
                offers: Default::default(),
                shared: false,
            }],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: String::new(),
                sig: String::new(),
            },
            server_time: 1_700_000_000,
            endpoints: Vec::new(),
            lock_policy: None,
            server_key_next: None,
            names: None,
            multihop_offers: None,
        };

        // Draft adds a rule between two nodes this node cannot compare, plus an
        // unmatched test: widening must be unknown (None), not false.
        let hidden_widening = PolicyDocument::parse_json(
            br#"{
                "rules": [
                    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8080"]},
                    {"src": ["node:api"], "dst": ["node:db"], "ports": ["tcp:5432"]}
                ],
                "tests": [
                    {"src": "node:api", "dst": "node:db", "port": "tcp:5432", "expect": "allow"}
                ],
                "endpoints": [],
                "routes": []
            }"#,
        )
        .unwrap();
        let view = evaluate_draft(&hidden_widening, &map);
        assert!(view.valid);
        assert_eq!(view.widening, None);
        assert!(view.routes.is_empty());
        assert_eq!(view.tests.len(), 1);
        assert_eq!(view.tests[0].pairs, 0);
        assert_eq!(view.tests[0].passed, None);
        assert!(view.tests[0].note.is_some());
        assert!(view
            .notes
            .iter()
            .any(|note| note.contains("matched no visible node pair")));

        // Draft declaring a route must count routes and report widening = Some(true).
        let with_route = PolicyDocument::parse_json(
            br#"{
                "rules": [
                    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8080"]}
                ],
                "tests": [],
                "endpoints": [],
                "routes": [
                    {
                        "name": "corp",
                        "via": "node:api",
                        "targets": ["10.0.0.0/8"],
                        "ports": ["tcp:443"],
                        "src": ["node:web"]
                    }
                ]
            }"#,
        )
        .unwrap();
        let route_view = evaluate_draft(&with_route, &map);
        assert!(route_view.valid);
        assert_eq!(route_view.widening, Some(true));
        assert_eq!(route_view.routes.len(), 1);
        assert!(route_view.routes[0].contains("corp"));
    }

    #[test]
    fn draft_check_does_not_mark_in_force_routes_and_endpoints_as_widening() {
        let network = latchet_proto::identity::NetworkId::from_bytes([9u8; 16]);
        let own = NodeId::from_bytes([1u8; 32]);
        let api_key = NodeId::from_bytes([2u8; 32]);
        let map = Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: network,
                suffix: String::from("latchet.internal"),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: own,
                name: NodeName::parse("web").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &own),
                tags: Vec::new(),
                expires_at: None,
                routes_out: Some(vec![latchet_proto::routes::RouteOut {
                    name: String::from("corp"),
                    via: api_key,
                    targets: vec![latchet_proto::routes::RouteTarget::parse("10.0.0.0/8").unwrap()],
                    ports: AllowList::canonicalise(vec![PortSpec::tcp(443)]),
                    standby: Vec::new(),
                }]),
                routes_in: None,
            },
            peers: vec![Peer {
                key: api_key,
                name: NodeName::parse("api").unwrap(),
                ip6: latchet_proto::names::node_ip6(&network, &api_key),
                tags: Vec::new(),
                online: true,
                paused: false,
                home_relay: None,
                endpoints: Vec::new(),
                services: Vec::new(),
                allow_in: AllowList::default(),
                allow_out: AllowList::canonicalise(vec![PortSpec::tcp(8080)]),
                lock: None,
                offers: Default::default(),
                shared: false,
            }],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: String::new(),
                sig: String::new(),
            },
            server_time: 1_700_000_000,
            endpoints: vec![latchet_proto::netmap::IngressEndpoint {
                name: String::from("public-api"),
                listen: PortSpec::tcp(8443),
                target: api_key,
                port: PortSpec::tcp(8080),
                allow_cidrs: vec![latchet_proto::ip::Ipv4Cidr::parse("203.0.113.0/24").unwrap()],
                expires_at: Some(
                    latchet_proto::policy::UtcTimestamp::parse("2030-03-18T00:00:00Z")
                        .unwrap()
                        .unix(),
                ),
            }],
            lock_policy: None,
            server_key_next: None,
            names: None,
            multihop_offers: None,
        };

        // Draft matches the route and public ingress already in force:
        // widening must be None (unknown), not Some(true) (yes).
        let in_force = PolicyDocument::parse_json(
            br#"{
                "rules": [
                    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8080"]}
                ],
                "tests": [],
                "endpoints": [
                    {
                        "name": "public-api",
                        "gateway": "node:web",
                        "listen": "tcp:8443",
                        "target": "node:api",
                        "port": "tcp:8080",
                        "allow_cidrs": ["203.0.113.0/24"],
                        "expires_at": "2030-03-18T00:00:00Z"
                    }
                ],
                "routes": [
                    {
                        "name": "corp",
                        "via": "node:api",
                        "targets": ["10.0.0.0/8"],
                        "ports": ["tcp:443"],
                        "src": ["node:web"]
                    }
                ]
            }"#,
        )
        .unwrap();
        let view = evaluate_draft(&in_force, &map);
        assert!(view.valid);
        assert_eq!(view.widening, None);
        assert_eq!(view.routes.len(), 1);
        assert_eq!(view.endpoints.len(), 1);

        // Adding a port to the existing route widens it -> widening = Some(true).
        let widened_route = PolicyDocument::parse_json(
            br#"{
                "rules": [
                    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8080"]}
                ],
                "tests": [],
                "endpoints": [],
                "routes": [
                    {
                        "name": "corp",
                        "via": "node:api",
                        "targets": ["10.0.0.0/8"],
                        "ports": ["tcp:443", "tcp:8443"],
                        "src": ["node:web"]
                    }
                ]
            }"#,
        )
        .unwrap();
        assert_eq!(evaluate_draft(&widened_route, &map).widening, Some(true));

        // Widening the existing endpoint's allow_cidrs -> widening = Some(true).
        let widened_endpoint = PolicyDocument::parse_json(
            br#"{
                "rules": [
                    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8080"]}
                ],
                "tests": [],
                "endpoints": [
                    {
                        "name": "public-api",
                        "gateway": "node:web",
                        "listen": "tcp:8443",
                        "target": "node:api",
                        "port": "tcp:8080",
                        "allow_cidrs": ["203.0.113.0/24", "198.51.100.0/24"],
                        "expires_at": "2030-03-18T00:00:00Z"
                    }
                ],
                "routes": []
            }"#,
        )
        .unwrap();
        assert_eq!(evaluate_draft(&widened_endpoint, &map).widening, Some(true));
    }

    #[test]
    fn draft_check_offline_validates_without_nodes_and_reports_unmatched_tests() {
        let draft = br#"{
            "rules": [
                {"src": ["node:api"], "dst": ["node:db"], "ports": ["tcp:5432"]}
            ],
            "tests": [
                {"src": "node:api", "dst": "node:db", "port": "tcp:5432", "expect": "allow"},
                {"src": "node:web", "dst": "node:db", "port": "tcp:5432", "expect": "deny"}
            ],
            "endpoints": [],
            "routes": [
                {
                    "name": "corp",
                    "via": "node:router",
                    "targets": ["10.0.0.0/8"],
                    "ports": ["tcp:443"],
                    "src": ["node:api"]
                }
            ]
        }"#;

        let view = draft_check_offline(draft, None).expect("offline view");
        assert!(view.valid);
        assert!(view.errors.is_empty());
        assert_eq!(view.widening, None);
        assert!(view.diff.added.is_empty());
        assert!(view.diff.removed.is_empty());
        assert!(!view.diff.truncated);
        assert!(view.diff.scope.contains("offline"), "{}", view.diff.scope);
        assert_eq!(view.routes.len(), 1);
        assert!(view.routes[0].contains("corp"));
        assert_eq!(view.tests.len(), 2);
        for test in &view.tests {
            assert_eq!(test.passed, None);
            assert_eq!(test.pairs, 0);
            assert!(
                test.note
                    .as_deref()
                    .is_some_and(|note| note.contains("--nodes")),
                "{:?}",
                test.note
            );
        }
        assert!(view
            .notes
            .iter()
            .any(|note| note.contains("live netmap diffing")));
        assert!(view.notes.iter().any(|note| note.contains("--nodes")));
        assert!(view
            .notes
            .iter()
            .any(|note| note.contains("default range (1024..=65535)")));
    }

    #[test]
    fn draft_check_offline_rejects_invalid_document_and_malformed_test_port() {
        let invalid_schema = br#"{
            "rules": [
                {"src": ["node:api"], "dst": ["node:db"], "ports": ["not-a-port"]}
            ],
            "tests": [],
            "endpoints": [],
            "routes": []
        }"#;
        let view = draft_check_offline(invalid_schema, None).expect("invalid view");
        assert!(!view.valid);
        assert!(!view.errors.is_empty());
        assert_eq!(view.widening, None);
        assert!(view.diff.scope.contains("offline"));

        let bad_test_port = br#"{
            "rules": [
                {"src": ["node:api"], "dst": ["node:db"], "ports": ["tcp:5432"]}
            ],
            "tests": [
                {"src": "node:api", "dst": "node:db", "port": "tcp:8000-8001", "expect": "deny"}
            ],
            "endpoints": [],
            "routes": []
        }"#;
        let bad_port_view = draft_check_offline(bad_test_port, None).expect("bad port view");
        assert!(!bad_port_view.valid);
        assert!(
            !bad_port_view.errors.is_empty(),
            "expected malformed test port error"
        );
    }

    #[test]
    fn draft_check_offline_runs_allow_and_deny_tests_with_fixture_nodes() {
        let nodes = parse_offline_nodes(
            br#"[
                {"name": "api", "tags": ["app"]},
                {"name": "web", "tags": ["frontend"]},
                {"name": "db", "tags": ["data"]}
            ]"#,
        )
        .expect("valid fixtures");

        let passing = br#"{
            "rules": [
                {"src": ["tag:app"], "dst": ["node:db"], "ports": ["tcp:5432"]}
            ],
            "tests": [
                {"src": "tag:app", "dst": "node:db", "port": "tcp:5432", "expect": "allow"},
                {"src": "tag:frontend", "dst": "node:db", "port": "tcp:5432", "expect": "deny"}
            ],
            "endpoints": [],
            "routes": []
        }"#;
        let pass_view = draft_check_offline(passing, Some(&nodes)).expect("passing offline");
        assert!(pass_view.valid);
        assert!(pass_view.errors.is_empty());
        assert_eq!(pass_view.widening, None);
        assert!(pass_view.diff.scope.contains("fixture nodes"));
        assert_eq!(pass_view.tests.len(), 2);
        assert_eq!(pass_view.tests[0].passed, Some(true));
        assert_eq!(pass_view.tests[0].pairs, 1);
        assert_eq!(pass_view.tests[1].passed, Some(true));
        assert_eq!(pass_view.tests[1].pairs, 1);

        let failing_deny = br#"{
            "rules": [
                {"src": ["*"], "dst": ["node:db"], "ports": ["tcp:5432"]}
            ],
            "tests": [
                {"src": "tag:frontend", "dst": "node:db", "port": "tcp:5432", "expect": "deny"}
            ],
            "endpoints": [],
            "routes": []
        }"#;
        let fail_view =
            draft_check_offline(failing_deny, Some(&nodes)).expect("failing deny offline");
        assert!(!fail_view.valid);
        assert_eq!(fail_view.tests[0].passed, Some(false));
        assert_eq!(fail_view.tests[0].pairs, 1);
        assert!(fail_view
            .errors
            .iter()
            .any(|err| err.contains("expected deny")));
    }

    #[test]
    fn draft_check_offline_rejects_expired_endpoint() {
        let expired = br#"{
            "rules": [],
            "tests": [],
            "endpoints": [
                {
                    "name": "public-api",
                    "gateway": "node:gw",
                    "listen": "tcp:8443",
                    "target": "node:api",
                    "port": "tcp:8080",
                    "allow_cidrs": ["203.0.113.0/24"],
                    "expires_at": "2020-01-01T00:00:00Z"
                }
            ],
            "routes": []
        }"#;
        let now = 1_760_000_000;

        let without_nodes =
            draft_check_offline_at(expired, None, now).expect("expired without nodes");
        assert!(!without_nodes.valid);
        assert!(
            without_nodes
                .errors
                .iter()
                .any(|err| err.contains("expired")),
            "{:?}",
            without_nodes.errors
        );

        let nodes = parse_offline_nodes(
            br#"[
                {"name": "gw", "tags": ["gateway"]},
                {"name": "api", "tags": ["app"]}
            ]"#,
        )
        .expect("valid fixtures");
        let with_nodes =
            draft_check_offline_at(expired, Some(&nodes), now).expect("expired with nodes");
        assert!(!with_nodes.valid);
        assert!(
            with_nodes.errors.iter().any(|err| err.contains("expired")),
            "{:?}",
            with_nodes.errors
        );
    }

    #[test]
    fn draft_check_offline_rejects_route_naming_own_router_as_src() {
        let looping_route = br#"{
            "rules": [],
            "tests": [],
            "endpoints": [],
            "routes": [
                {
                    "name": "corp",
                    "via": "node:router",
                    "targets": ["10.0.0.0/8"],
                    "ports": ["tcp:443"],
                    "src": ["node:router"]
                }
            ]
        }"#;
        let now = 1_760_000_000;

        let without_nodes =
            draft_check_offline_at(looping_route, None, now).expect("looping route without nodes");
        assert!(!without_nodes.valid);
        assert!(
            without_nodes
                .errors
                .iter()
                .any(|err| err.contains("through itself")),
            "{:?}",
            without_nodes.errors
        );

        let nodes =
            parse_offline_nodes(br#"[{"name": "router", "tags": []}]"#).expect("valid fixtures");
        let with_nodes = draft_check_offline_at(looping_route, Some(&nodes), now)
            .expect("looping route with nodes");
        assert!(!with_nodes.valid);
        assert!(
            with_nodes
                .errors
                .iter()
                .any(|err| err.contains("through itself")),
            "{:?}",
            with_nodes.errors
        );
    }

    #[test]
    fn draft_check_offline_rejects_duplicate_json_keys() {
        let duplicate_rules = br#"{
            "rules": [
                {"src": ["node:api"], "dst": ["node:db"], "ports": ["tcp:5432"]}
            ],
            "rules": [],
            "tests": [],
            "endpoints": []
        }"#;
        let view = draft_check_offline(duplicate_rules, None).expect("duplicate key view");
        assert!(!view.valid);
        assert!(
            view.errors
                .iter()
                .any(|err| err.contains("duplicate json member name")),
            "{:?}",
            view.errors
        );
    }

    #[test]
    fn draft_check_offline_with_nodes_rejects_unknown_node_and_missing_gateway_tag() {
        let nodes = parse_offline_nodes(
            br#"[
                {"name": "gw", "tags": ["edge"]},
                {"name": "api", "tags": ["app"]}
            ]"#,
        )
        .expect("valid fixtures");
        let now = 1_760_000_000;

        // Unknown node: selector in rule
        let unknown_node = br#"{
            "rules": [
                {"src": ["node:api"], "dst": ["node:missing"], "ports": ["tcp:5432"]}
            ],
            "tests": [],
            "endpoints": [],
            "routes": []
        }"#;
        let unknown_view =
            draft_check_offline_at(unknown_node, Some(&nodes), now).expect("unknown node view");
        assert!(!unknown_view.valid);
        assert!(
            unknown_view
                .errors
                .iter()
                .any(|err| err.contains("node:missing") && err.contains("not registered")),
            "{:?}",
            unknown_view.errors
        );

        // Endpoint gateway without the `gateway` tag
        let untagged_gateway = br#"{
            "rules": [],
            "tests": [],
            "endpoints": [
                {
                    "name": "public-api",
                    "gateway": "node:gw",
                    "listen": "tcp:8443",
                    "target": "node:api",
                    "port": "tcp:8080",
                    "allow_cidrs": ["203.0.113.0/24"]
                }
            ],
            "routes": []
        }"#;
        let untagged_view = draft_check_offline_at(untagged_gateway, Some(&nodes), now)
            .expect("untagged gateway view");
        assert!(!untagged_view.valid);
        assert!(
            untagged_view
                .errors
                .iter()
                .any(|err| err.contains("gateway tag")),
            "{:?}",
            untagged_view.errors
        );

        // Same endpoint passes once the gateway carries the `gateway` tag
        let tagged_nodes = parse_offline_nodes(
            br#"[
                {"name": "gw", "tags": ["gateway"]},
                {"name": "api", "tags": ["app"]}
            ]"#,
        )
        .expect("tagged fixtures");
        let tagged_view = draft_check_offline_at(untagged_gateway, Some(&tagged_nodes), now)
            .expect("tagged gateway view");
        assert!(tagged_view.valid, "{:?}", tagged_view.errors);
    }

    #[test]
    fn draft_check_offline_plural_unmatched_tests_note_uses_were() {
        let nodes =
            parse_offline_nodes(br#"[{"name": "api", "tags": ["app"]}]"#).expect("valid fixtures");
        let draft = br#"{
            "rules": [],
            "tests": [
                {"src": "tag:missing-a", "dst": "node:api", "port": "tcp:5432", "expect": "deny"},
                {"src": "tag:missing-b", "dst": "node:api", "port": "tcp:5432", "expect": "deny"}
            ],
            "endpoints": [],
            "routes": []
        }"#;
        let view = draft_check_offline(draft, Some(&nodes)).expect("unmatched tests view");
        assert!(view.valid, "{:?}", view.errors);
        assert!(
            view.notes.iter().any(|note| note
                .contains("2 self tests matched no fixture node pair and were not checked here.")),
            "{:?}",
            view.notes
        );
    }

    #[test]
    fn draft_check_offline_with_nodes_rejects_compiled_port_range_overflow() {
        let nodes = parse_offline_nodes(
            br#"[
                {"name": "api", "tags": ["app"]},
                {"name": "db", "tags": ["data"]}
            ]"#,
        )
        .expect("valid fixtures");

        // Five rules for the same source and destination, each with 64 separate
        // non-adjacent ports (320 distinct ranges > 256 MAX_ALLOW_ENTRIES).
        let rules: Vec<serde_json::Value> = (0..5)
            .map(|rule_idx| {
                let ports: Vec<String> = (0..64)
                    .map(|i| format!("tcp:{}", 1000 + (rule_idx * 64 + i) * 2))
                    .collect();
                serde_json::json!({
                    "src": ["node:api"],
                    "dst": ["node:db"],
                    "ports": ports,
                })
            })
            .collect();
        let draft = serde_json::to_vec(&serde_json::json!({
            "rules": rules,
            "tests": [],
            "endpoints": [],
            "routes": [],
        }))
        .expect("encode draft");

        let view = draft_check_offline_at(&draft, Some(&nodes), 1_760_000_000)
            .expect("compile overflow view");
        assert!(!view.valid, "expected >256 compiled ranges to fail");
        assert!(
            view.errors
                .iter()
                .any(|err| err.contains("more than 256 port ranges")),
            "{:?}",
            view.errors
        );
    }

    #[test]
    fn draft_check_offline_allows_shared_destinations_as_inactive_shares() {
        let nodes = parse_offline_nodes(
            br#"[
                {"name": "api", "tags": ["app"]}
            ]"#,
        )
        .expect("valid fixtures");
        let draft = br#"{
            "rules": [
                {"src": ["node:api"], "dst": ["shared:partner-db"], "ports": ["tcp:5432"]}
            ],
            "tests": [
                {"src": "node:api", "dst": "shared:partner-db", "port": "tcp:5432", "expect": "allow"}
            ],
            "endpoints": [],
            "routes": []
        }"#;

        let with_nodes = draft_check_offline_at(draft, Some(&nodes), 1_760_000_000)
            .expect("shared dst with nodes");
        assert!(with_nodes.valid, "{:?}", with_nodes.errors);
        assert!(with_nodes.errors.is_empty());
        assert_eq!(with_nodes.tests.len(), 1);
        assert_eq!(with_nodes.tests[0].passed, None);
        assert_eq!(with_nodes.tests[0].pairs, 0);
        assert!(
            with_nodes
                .notes
                .iter()
                .any(|note| note.contains("shared:") && note.contains("inactive shares")),
            "{:?}",
            with_nodes.notes
        );

        let without_nodes =
            draft_check_offline_at(draft, None, 1_760_000_000).expect("shared dst without nodes");
        assert!(without_nodes.valid, "{:?}", without_nodes.errors);
        assert!(
            without_nodes
                .notes
                .iter()
                .any(|note| note.contains("shared:") && note.contains("inactive shares")),
            "{:?}",
            without_nodes.notes
        );
    }

    #[test]
    fn parse_offline_nodes_rejects_invalid_fixture_schemas() {
        // Non-array JSON
        let err = parse_offline_nodes(br#"{"name": "api"}"#).expect_err("non-array");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // Empty input
        let err = parse_offline_nodes(b"   ").expect_err("empty");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // Unknown field
        let err = parse_offline_nodes(br#"[{"name": "api", "tag": ["app"]}]"#)
            .expect_err("unknown field");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // Invalid NodeName (uppercase)
        let err = parse_offline_nodes(br#"[{"name": "API", "tags": []}]"#)
            .expect_err("invalid node name");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // Invalid Tag (contains colon)
        let err = parse_offline_nodes(br#"[{"name": "api", "tags": ["tag:app"]}]"#)
            .expect_err("invalid tag");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        // Duplicate node names
        let err = parse_offline_nodes(br#"[{"name": "api"}, {"name": "api", "tags": ["app"]}]"#)
            .expect_err("duplicate node name");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }
}
