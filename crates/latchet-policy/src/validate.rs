//! Structural validation on top of what the wire document already enforces.
//!
//! The wire types reject a malformed document; this pass answers the questions
//! that need the registered node set and the server's configuration: do the
//! node: selectors name real nodes, does the gateway carry the gateway tag, is
//! the listen port inside the configured range, and are the limits that keep a
//! map bounded respected.
//!
//! Expiry is the one deliberate difference between a draft and an apply: a
//! draft reports an expired public ingress as a warning so an author can still
//! inspect it, while proposing and applying reject it, because an expired entry
//! must never reach the effective policy again.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use latchet_proto::identity::{NodeName, Tag};
use latchet_proto::limits::{
    MAX_INGRESS_PER_GATEWAY, MAX_POLICY_RULES, MAX_POLICY_TESTS, MAX_PORTS_PER_RULE, MAX_ROUTES,
    MAX_ROUTE_ROUTERS, MAX_ROUTE_SOURCES, MAX_SELECTORS_PER_RULE,
};
use latchet_proto::policy::{IngressEndpointSpec, PolicyDocument, PortSpec, Selector};

use crate::engine::refuse_router_as_source_names;
use crate::model::{NodeIndex, NodeInfo, PolicyLimits, PolicyWarning, Validation, GATEWAY_TAG};
use crate::PolicyError;

/// Validates a draft: an expired public ingress is reported, not rejected.
pub fn validate_draft(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    limits: &PolicyLimits,
    now_unix: u64,
) -> Result<Validation, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    validate(document, Some(&index), limits, now_unix, Expiry::Report)
}

/// Validates a document that is about to become effective: an expired public
/// ingress is an error.
pub fn validate_apply(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    limits: &PolicyLimits,
    now_unix: u64,
) -> Result<Validation, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    validate(document, Some(&index), limits, now_unix, Expiry::Reject)
}

/// Validates a document without a registered node list (for offline checks).
///
/// Enforces every apply-time rule that does not depend on registered nodes,
/// including endpoint expiry, route self-routing, ingress port range, and
/// structural limits. Node existence, gateway tags, shared nodes, and unused
/// tag warnings are skipped.
pub fn validate_apply_without_nodes(
    document: &PolicyDocument,
    limits: &PolicyLimits,
    now_unix: u64,
) -> Result<Validation, PolicyError> {
    validate(document, None, limits, now_unix, Expiry::Reject)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expiry {
    Report,
    Reject,
}

fn validate(
    document: &PolicyDocument,
    index: Option<&NodeIndex<'_>>,
    limits: &PolicyLimits,
    now_unix: u64,
    expiry: Expiry,
) -> Result<Validation, PolicyError> {
    document.validate_with_ingress_port_range(limits.ingress_port_min, limits.ingress_port_max)?;
    let mut warnings = Vec::new();
    let mut used_tags: BTreeSet<String> = BTreeSet::new();
    if let Some(index) = index {
        validate_shared(document, index, limits)?;
    }
    let known = |name: &NodeName| {
        index.is_none_or(|index| index.by_name(name).is_some())
            || limits.removed_nodes.contains(name)
    };
    validate_rules(document, &known, &mut used_tags)?;
    validate_tests(document, &known, &mut used_tags)?;
    validate_routes(document, &known, &mut used_tags)?;
    validate_endpoints(
        document,
        index,
        &known,
        limits,
        now_unix,
        expiry,
        &mut warnings,
    )?;
    if let Some(index) = index {
        validate_tags(index, &used_tags, &mut warnings);
    }
    Ok(Validation { warnings })
}

/// Rejects a `shared:` name that no share of this network ever had, which is a
/// typo. The wire validation already limits where the selector may appear.
fn validate_shared(
    document: &PolicyDocument,
    index: &NodeIndex<'_>,
    limits: &PolicyLimits,
) -> Result<(), PolicyError> {
    let rules = document
        .rules
        .iter()
        .enumerate()
        .flat_map(|(at, rule)| rule.dst.iter().map(move |selector| ("rule", at, selector)));
    let tests = document
        .tests
        .iter()
        .enumerate()
        .map(|(at, test)| ("test", at, &test.dst));
    for (place, at, selector) in rules.chain(tests) {
        if let Selector::Shared(name) = selector {
            if index.by_shared_name(name).is_none() && !limits.inactive_shares.contains(name) {
                return Err(PolicyError::invalid(format!(
                    "{place} {at} dst selector {selector} names no machine that was shared into this network"
                )));
            }
        }
    }
    Ok(())
}

fn validate_rules(
    document: &PolicyDocument,
    known: &dyn Fn(&NodeName) -> bool,
    used_tags: &mut BTreeSet<String>,
) -> Result<(), PolicyError> {
    for (rule_index, rule) in document.rules.iter().enumerate() {
        if rule.src.len() > MAX_SELECTORS_PER_RULE
            || rule.dst.len() > MAX_SELECTORS_PER_RULE
            || rule.ports.len() > MAX_PORTS_PER_RULE
        {
            // The wire validation already rejects these; belt and braces for a
            // document built in memory rather than parsed.
            return Err(PolicyError::invalid(format!(
                "rule {rule_index} exceeds the per-rule entry limits"
            )));
        }
        let mut seen = HashSet::new();
        for selector in &rule.src {
            if !seen.insert(selector) {
                return Err(PolicyError::invalid(format!(
                    "rule {rule_index} lists selector {selector} twice in src"
                )));
            }
            check_selector(selector, known, rule_index, "src", used_tags)?;
        }
        let mut seen = HashSet::new();
        for selector in &rule.dst {
            if !seen.insert(selector) {
                return Err(PolicyError::invalid(format!(
                    "rule {rule_index} lists selector {selector} twice in dst"
                )));
            }
            check_selector(selector, known, rule_index, "dst", used_tags)?;
        }
        let mut seen = HashSet::new();
        for port in &rule.ports {
            if matches!(port, PortSpec::Icmp) {
                return Err(PolicyError::invalid(format!(
                    "rule {rule_index} lists icmp, which is only valid in route ports"
                )));
            }
            if !seen.insert(*port) {
                return Err(PolicyError::invalid(format!(
                    "rule {rule_index} lists port {port} twice"
                )));
            }
        }
    }
    if document.rules.len() > MAX_POLICY_RULES {
        return Err(PolicyError::ResourceLimit {
            message: format!(
                "policy has {} rules, the limit is {MAX_POLICY_RULES}",
                document.rules.len()
            ),
        });
    }
    Ok(())
}

fn validate_tests(
    document: &PolicyDocument,
    known: &dyn Fn(&NodeName) -> bool,
    used_tags: &mut BTreeSet<String>,
) -> Result<(), PolicyError> {
    if document.tests.len() > MAX_POLICY_TESTS {
        return Err(PolicyError::ResourceLimit {
            message: format!(
                "policy has {} self tests, the limit is {MAX_POLICY_TESTS}",
                document.tests.len()
            ),
        });
    }
    for (test_index, test) in document.tests.iter().enumerate() {
        if !is_single_port(test.port) {
            return Err(PolicyError::invalid(format!(
                "test {test_index} port {} must be one tcp:<port> or udp:<port>, ranges and * are not allowed",
                test.port
            )));
        }
        check_test_selector(&test.src, known, test_index, "src", used_tags)?;
        check_test_selector(&test.dst, known, test_index, "dst", used_tags)?;
    }
    Ok(())
}

/// Validates the routes: the routers must be registered nodes, every selector
/// must name a real node, and a route must not name its own router as a source
/// or reuse a name.
fn validate_routes(
    document: &PolicyDocument,
    known: &dyn Fn(&NodeName) -> bool,
    used_tags: &mut BTreeSet<String>,
) -> Result<(), PolicyError> {
    if document.routes.len() > MAX_ROUTES {
        return Err(PolicyError::ResourceLimit {
            message: format!(
                "policy has {} routes, the limit is {MAX_ROUTES}",
                document.routes.len()
            ),
        });
    }
    let mut names: BTreeMap<&str, usize> = BTreeMap::new();
    for (route_index, route) in document.routes.iter().enumerate() {
        if let Some(first) = names.insert(route.name.as_str(), route_index) {
            return Err(PolicyError::invalid(format!(
                "routes {first} and {route_index} use the same name {}",
                route.name
            )));
        }
        if route.via.as_slice().is_empty() || route.via.as_slice().len() > MAX_ROUTE_ROUTERS {
            return Err(PolicyError::invalid(format!(
                "route {} via must name 1 to {MAX_ROUTE_ROUTERS} routers",
                route.name
            )));
        }
        let mut routers: Vec<&NodeName> = Vec::with_capacity(route.via.as_slice().len());
        for selector in route.via.as_slice() {
            let router = match selector {
                Selector::Node(name) => {
                    if !known(name) {
                        return Err(PolicyError::invalid(format!(
                            "route {} names a via node {name} that is not registered",
                            route.name
                        )));
                    }
                    name
                }
                _ => {
                    return Err(PolicyError::invalid(format!(
                        "route {} via must be a node:<name> selector",
                        route.name
                    )))
                }
            };
            if routers.contains(&router) {
                return Err(PolicyError::invalid(format!(
                    "route {} names router {} twice in via",
                    route.name, router
                )));
            }
            routers.push(router);
        }
        if route.src.len() > MAX_ROUTE_SOURCES || route.ports.len() > MAX_PORTS_PER_RULE {
            return Err(PolicyError::invalid(format!(
                "route {} exceeds the per-route entry limits",
                route.name
            )));
        }
        let mut seen = HashSet::new();
        for selector in &route.src {
            if !seen.insert(selector) {
                return Err(PolicyError::invalid(format!(
                    "route {} lists selector {selector} twice in src",
                    route.name
                )));
            }
            check_route_selector(selector, known, &route.name, used_tags)?;
        }
        let mut seen_ports = HashSet::new();
        for port in &route.ports {
            if !is_valid_port(*port) {
                return Err(PolicyError::invalid(format!(
                    "route {} has an invalid port specification {port}",
                    route.name
                )));
            }
            if !seen_ports.insert(*port) {
                return Err(PolicyError::invalid(format!(
                    "route {} lists port {port} twice",
                    route.name
                )));
            }
        }
        refuse_router_as_source_names(route, &routers)?;
    }
    Ok(())
}

/// One selector of a route src list: a node name must exist, a tag may not.
fn check_route_selector(
    selector: &Selector,
    known: &dyn Fn(&NodeName) -> bool,
    route: &str,
    used_tags: &mut BTreeSet<String>,
) -> Result<(), PolicyError> {
    match selector {
        Selector::Node(name) => {
            if !known(name) {
                return Err(PolicyError::invalid(format!(
                    "route {route} src names a node {name} that is not registered"
                )));
            }
        }
        Selector::Tag(tag) => {
            used_tags.insert(tag.to_string());
        }
        Selector::Any | Selector::Shared(_) => {}
    }
    Ok(())
}

fn is_valid_port(spec: PortSpec) -> bool {
    spec.is_valid()
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolvedIngress<'a> {
    pub(crate) gateway: &'a NodeInfo,
    pub(crate) target: &'a NodeInfo,
    pub(crate) listen: u16,
    pub(crate) port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MissingNode {
    Reject,
    Skip,
}

/// Validates and resolves the node selectors and single TCP ports of a public
/// ingress entry.
///
/// Validation rejects unknown nodes so typos fail before apply; compilation
/// skips them so a removed or expired node leaves an applied ingress inactive
/// instead of moving it or breaking map compilation.
pub(crate) fn resolve_ingress_endpoint<'a>(
    endpoint: &IngressEndpointSpec,
    index: &NodeIndex<'a>,
    missing: MissingNode,
) -> Result<Option<ResolvedIngress<'a>>, PolicyError> {
    let gateway = match &endpoint.gateway {
        Selector::Node(name) => match index.by_name(name) {
            Some(node) => node,
            None => match missing {
                MissingNode::Reject => {
                    return Err(PolicyError::endpoint(format!(
                        "public ingress {} names an unknown gateway node {name}",
                        endpoint.name
                    )))
                }
                MissingNode::Skip => return Ok(None),
            },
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
        Selector::Node(name) => match index.by_name(name) {
            Some(node) => node,
            None => match missing {
                MissingNode::Reject => {
                    return Err(PolicyError::endpoint(format!(
                        "public ingress {} names an unknown target node {name}",
                        endpoint.name
                    )))
                }
                MissingNode::Skip => return Ok(None),
            },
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
    Ok(Some(ResolvedIngress {
        gateway,
        target,
        listen,
        port,
    }))
}

fn validate_ingress_endpoint_without_nodes(
    endpoint: &IngressEndpointSpec,
) -> Result<&NodeName, PolicyError> {
    let gateway_name = match &endpoint.gateway {
        Selector::Node(name) => name,
        _ => {
            return Err(PolicyError::endpoint(format!(
                "public ingress {} gateway must be a node:<name> selector",
                endpoint.name
            )))
        }
    };
    let target_name = match &endpoint.target {
        Selector::Node(name) => name,
        _ => {
            return Err(PolicyError::endpoint(format!(
                "public ingress {} target must be a node:<name> selector",
                endpoint.name
            )))
        }
    };
    if gateway_name == target_name {
        return Err(PolicyError::endpoint(format!(
            "public ingress {} targets its own gateway node {}",
            endpoint.name, gateway_name
        )));
    }
    if single_tcp_port(endpoint.listen).is_none() {
        return Err(PolicyError::endpoint(format!(
            "public ingress {} listen must be one tcp:<port>",
            endpoint.name
        )));
    }
    if single_tcp_port(endpoint.port).is_none() {
        return Err(PolicyError::endpoint(format!(
            "public ingress {} port must be one tcp:<port>",
            endpoint.name
        )));
    }
    Ok(gateway_name)
}

fn validate_endpoints(
    document: &PolicyDocument,
    index: Option<&NodeIndex<'_>>,
    known: &dyn Fn(&NodeName) -> bool,
    limits: &PolicyLimits,
    now_unix: u64,
    expiry: Expiry,
    warnings: &mut Vec<PolicyWarning>,
) -> Result<(), PolicyError> {
    let mut per_gateway: BTreeMap<&str, usize> = BTreeMap::new();
    for endpoint in &document.endpoints {
        let gateway_name = if let Some(index) = index {
            let named = [&endpoint.gateway, &endpoint.target];
            let all_known = named
                .iter()
                .all(|selector| !matches!(selector, Selector::Node(name) if !known(name)));
            let missing = if all_known {
                MissingNode::Skip
            } else {
                MissingNode::Reject
            };
            match resolve_ingress_endpoint(endpoint, index, missing)? {
                Some(resolved) => &resolved.gateway.name,
                None => validate_ingress_endpoint_without_nodes(endpoint)?,
            }
        } else {
            validate_ingress_endpoint_without_nodes(endpoint)?
        };
        if endpoint.allow_cidrs.is_empty() {
            return Err(PolicyError::endpoint(format!(
                "public ingress {} must list at least one allow_cidrs entry",
                endpoint.name
            )));
        }
        let mut seen = HashSet::new();
        for cidr in &endpoint.allow_cidrs {
            if !seen.insert(*cidr) {
                return Err(PolicyError::endpoint(format!(
                    "public ingress {} lists {cidr} twice in allow_cidrs",
                    endpoint.name
                )));
            }
        }
        let count = per_gateway.entry(gateway_name.as_str()).or_insert(0);
        *count += 1;
        if *count > limits.max_ingress_per_gateway() {
            return Err(PolicyError::endpoint(format!(
                "gateway {} serves more than {} public ingress entries",
                gateway_name, MAX_INGRESS_PER_GATEWAY
            )));
        }
        if let Some(expires_at) = endpoint.expires_at {
            let expires = expires_at.unix();
            if expires <= now_unix {
                match expiry {
                    Expiry::Report => {
                        warnings.push(PolicyWarning::expired_ingress(&endpoint.name, expires));
                    }
                    Expiry::Reject => {
                        return Err(PolicyError::endpoint(format!(
                            "public ingress {} expired at {}",
                            endpoint.name, expires_at
                        )))
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_tags(
    index: &NodeIndex<'_>,
    used_tags: &BTreeSet<String>,
    warnings: &mut Vec<PolicyWarning>,
) {
    for tag in used_tags {
        let used = index.all().iter().any(|node| node.has_tag(tag));
        if !used {
            // A tag no node carries is allowed: a later join key can grant
            // it. Reporting it stops a typo from silently doing nothing.
            if let Ok(tag) = Tag::parse(tag) {
                warnings.push(PolicyWarning::unused_tag(&tag));
            }
        }
    }
}

fn check_selector(
    selector: &Selector,
    known: &dyn Fn(&NodeName) -> bool,
    rule_index: usize,
    field: &str,
    used_tags: &mut BTreeSet<String>,
) -> Result<(), PolicyError> {
    match selector {
        Selector::Node(name) => {
            if !known(name) {
                return Err(PolicyError::invalid(format!(
                        "rule {rule_index} {field} selector node:{name} names a node that is not registered"
                    )));
            }
        }
        Selector::Tag(tag) => {
            used_tags.insert(tag.as_str().to_owned());
        }
        Selector::Any | Selector::Shared(_) => {}
    }
    Ok(())
}

fn check_test_selector(
    selector: &Selector,
    known: &dyn Fn(&NodeName) -> bool,
    test_index: usize,
    field: &str,
    used_tags: &mut BTreeSet<String>,
) -> Result<(), PolicyError> {
    match selector {
        Selector::Node(name) => {
            if !known(name) {
                return Err(PolicyError::invalid(format!(
                        "test {test_index} {field} selector node:{name} names a node that is not registered"
                    )));
            }
        }
        Selector::Tag(tag) => {
            used_tags.insert(tag.as_str().to_owned());
        }
        Selector::Any | Selector::Shared(_) => {}
    }
    Ok(())
}

/// True for a port specification that names exactly one port of one protocol.
pub(crate) fn is_single_port(spec: PortSpec) -> bool {
    match spec {
        PortSpec::Tcp { lo, hi } | PortSpec::Udp { lo, hi } => lo == hi,
        PortSpec::Any | PortSpec::Icmp => false,
    }
}

/// Port number when the specification names exactly one TCP port.
fn single_tcp_port(spec: PortSpec) -> Option<u16> {
    match spec {
        PortSpec::Tcp { lo, hi } if lo == hi => Some(lo),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use latchet_proto::identity::{NodeId, NodeName, Tag};
    use latchet_proto::ip::Ipv4Cidr;
    use latchet_proto::policy::{IngressEndpointSpec, PortSpec, Selector};

    use super::{resolve_ingress_endpoint, MissingNode};
    use crate::model::{NodeIndex, NodeInfo, GATEWAY_TAG};

    fn node(id: u8, name: &str, tags: &[&str]) -> NodeInfo {
        NodeInfo::new(
            NodeId::from_bytes([id; 32]),
            NodeName::parse(name).unwrap(),
            tags.iter().map(|tag| Tag::parse(tag).unwrap()).collect(),
        )
    }

    fn endpoint(
        gateway: Selector,
        target: Selector,
        listen: PortSpec,
        port: PortSpec,
    ) -> IngressEndpointSpec {
        IngressEndpointSpec {
            name: NodeName::parse("demo").unwrap(),
            gateway,
            listen,
            target,
            port,
            allow_cidrs: vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
            expires_at: None,
        }
    }

    #[test]
    fn resolves_valid_ingress_endpoint() {
        let nodes = vec![node(1, "gw", &[GATEWAY_TAG]), node(2, "web", &[])];
        let index = NodeIndex::new(&nodes).unwrap();
        let spec = endpoint(
            Selector::Node(NodeName::parse("gw").unwrap()),
            Selector::Node(NodeName::parse("web").unwrap()),
            PortSpec::tcp(8443),
            PortSpec::tcp(8000),
        );

        let resolved = resolve_ingress_endpoint(&spec, &index, MissingNode::Reject)
            .unwrap()
            .expect("valid ingress should resolve");
        assert_eq!(resolved.gateway.id, nodes[0].id);
        assert_eq!(resolved.target.id, nodes[1].id);
        assert_eq!(resolved.listen, 8443);
        assert_eq!(resolved.port, 8000);
    }

    #[test]
    fn missing_gateway_or_target_rejects_or_skips() {
        let nodes = vec![node(1, "gw", &[GATEWAY_TAG]), node(2, "web", &[])];
        let index = NodeIndex::new(&nodes).unwrap();

        let unknown_gateway = endpoint(
            Selector::Node(NodeName::parse("ghost").unwrap()),
            Selector::Node(NodeName::parse("web").unwrap()),
            PortSpec::tcp(8443),
            PortSpec::tcp(8000),
        );
        let err =
            resolve_ingress_endpoint(&unknown_gateway, &index, MissingNode::Reject).unwrap_err();
        assert_eq!(
            err.message(),
            "public ingress demo names an unknown gateway node ghost"
        );
        assert!(
            resolve_ingress_endpoint(&unknown_gateway, &index, MissingNode::Skip)
                .unwrap()
                .is_none()
        );

        let unknown_target = endpoint(
            Selector::Node(NodeName::parse("gw").unwrap()),
            Selector::Node(NodeName::parse("ghost").unwrap()),
            PortSpec::tcp(8443),
            PortSpec::tcp(8000),
        );
        let err =
            resolve_ingress_endpoint(&unknown_target, &index, MissingNode::Reject).unwrap_err();
        assert_eq!(
            err.message(),
            "public ingress demo names an unknown target node ghost"
        );
        assert!(
            resolve_ingress_endpoint(&unknown_target, &index, MissingNode::Skip)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn shared_error_paths_preserve_messages_and_check_order() {
        let nodes = vec![
            node(1, "gw", &[GATEWAY_TAG]),
            node(2, "plain", &[]),
            node(3, "web", &[]),
        ];
        let index = NodeIndex::new(&nodes).unwrap();

        // 1. Non-node gateway selector (checked before everything else).
        let bad_gateway = endpoint(
            Selector::Tag(Tag::parse(GATEWAY_TAG).unwrap()),
            Selector::Any,
            PortSpec::Any,
            PortSpec::Any,
        );
        for mode in [MissingNode::Reject, MissingNode::Skip] {
            let err = resolve_ingress_endpoint(&bad_gateway, &index, mode).unwrap_err();
            assert_eq!(
                err.message(),
                "public ingress demo gateway must be a node:<name> selector"
            );
        }

        // 2. Gateway missing gateway tag (checked before target resolution).
        let untagged_gateway = endpoint(
            Selector::Node(NodeName::parse("plain").unwrap()),
            Selector::Node(NodeName::parse("ghost").unwrap()),
            PortSpec::Any,
            PortSpec::Any,
        );
        for mode in [MissingNode::Reject, MissingNode::Skip] {
            let err = resolve_ingress_endpoint(&untagged_gateway, &index, mode).unwrap_err();
            assert_eq!(
                err.message(),
                "public ingress demo gateway plain does not carry the gateway tag"
            );
        }

        // 3. Non-node target selector.
        let bad_target = endpoint(
            Selector::Node(NodeName::parse("gw").unwrap()),
            Selector::Tag(Tag::parse("web").unwrap()),
            PortSpec::Any,
            PortSpec::Any,
        );
        for mode in [MissingNode::Reject, MissingNode::Skip] {
            let err = resolve_ingress_endpoint(&bad_target, &index, mode).unwrap_err();
            assert_eq!(
                err.message(),
                "public ingress demo target must be a node:<name> selector"
            );
        }

        // 4. Self-target (checked before listen/port).
        let self_target = endpoint(
            Selector::Node(NodeName::parse("gw").unwrap()),
            Selector::Node(NodeName::parse("gw").unwrap()),
            PortSpec::Any,
            PortSpec::Any,
        );
        for mode in [MissingNode::Reject, MissingNode::Skip] {
            let err = resolve_ingress_endpoint(&self_target, &index, mode).unwrap_err();
            assert_eq!(
                err.message(),
                "public ingress demo targets its own gateway node gw"
            );
        }

        // 5a. Non-single-TCP listen port (checked before target port).
        let bad_listen = endpoint(
            Selector::Node(NodeName::parse("gw").unwrap()),
            Selector::Node(NodeName::parse("web").unwrap()),
            PortSpec::Tcp { lo: 8000, hi: 8001 },
            PortSpec::udp(8000),
        );
        for mode in [MissingNode::Reject, MissingNode::Skip] {
            let err = resolve_ingress_endpoint(&bad_listen, &index, mode).unwrap_err();
            assert_eq!(
                err.message(),
                "public ingress demo listen must be one tcp:<port>"
            );
        }

        // 5b. Non-single-TCP target port.
        let bad_port = endpoint(
            Selector::Node(NodeName::parse("gw").unwrap()),
            Selector::Node(NodeName::parse("web").unwrap()),
            PortSpec::tcp(8443),
            PortSpec::udp(8000),
        );
        for mode in [MissingNode::Reject, MissingNode::Skip] {
            let err = resolve_ingress_endpoint(&bad_port, &index, mode).unwrap_err();
            assert_eq!(
                err.message(),
                "public ingress demo port must be one tcp:<port>"
            );
        }
    }
}
