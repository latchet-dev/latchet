//! Why a source may or may not reach a destination port.
//!
//! The answer is read-only and deterministic: it names the first rule that
//! matches, or says that the default denial applies. Publication is a separate
//! gate the destination enforces, so the answer also says whether the port is
//! published when the caller can supply that fact from its own state.

use latchet_proto::identity::{NodeId, NodeName};
use latchet_proto::policy::{PolicyDocument, PortSpec, Proto, RouteSpec, Selector};
use latchet_proto::routes::ViaTarget;

use crate::model::{Explanation, NodeIndex, NodeInfo, RouteExplain};
use crate::PolicyError;

/// Explains one query against the policy rules.
pub fn explain(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    src: &str,
    dst: &str,
    port: &str,
) -> Result<Explanation, PolicyError> {
    explain_query(document, nodes, src, dst, port, None)
}

/// Explains one query and also reports whether the destination publishes the
/// port.
///
/// The closure answers for one node and port; it lets the caller use its own
/// node state without the policy engine depending on it.
pub fn explain_with_publication<F>(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    src: &str,
    dst: &str,
    port: &str,
    mut published: F,
) -> Result<Explanation, PolicyError>
where
    F: FnMut(&NodeInfo, Proto, u16) -> bool,
{
    explain_query(document, nodes, src, dst, port, Some(&mut published))
}

/// A caller supplied answer to whether one node publishes a port.
type PublishedCheck<'a> = &'a mut dyn FnMut(&NodeInfo, Proto, u16) -> bool;

fn explain_query(
    document: &PolicyDocument,
    nodes: &[NodeInfo],
    src: &str,
    dst: &str,
    port: &str,
    mut published: Option<PublishedCheck<'_>>,
) -> Result<Explanation, PolicyError> {
    let index = NodeIndex::new(nodes)?;
    let sources = resolve_side(src, &index, "source")?;
    let query = parse_port(port)?;
    let destinations = match resolve_side(dst, &index, "destination") {
        Ok(destinations) => destinations,
        Err(error) => {
            if let Some(explanation) = explain_routed_target(document, &sources, dst, query, port) {
                return Ok(explanation);
            }
            return Err(error);
        }
    };
    let (allowed, rule, published_value, routes, hint) = match query {
        QueryPort::Port(proto, port_number) => {
            let mut rule = None;
            'rules: for (rule_index, candidate) in document.rules.iter().enumerate() {
                if !candidate
                    .ports
                    .iter()
                    .any(|spec| spec.allows(proto, port_number))
                {
                    continue;
                }
                for source in &sources {
                    if !candidate
                        .src
                        .iter()
                        .any(|selector| source.matched_by(selector))
                    {
                        continue;
                    }
                    for destination in &destinations {
                        // Local access is outside policy, so a query whose sides are
                        // the same single node is not something a rule can allow.
                        if source.id == destination.id {
                            continue;
                        }
                        if candidate
                            .dst
                            .iter()
                            .any(|selector| destination.matched_by(selector))
                        {
                            rule = Some(rule_index);
                            break 'rules;
                        }
                    }
                }
            }
            // Only `shared:` names a shared node, so it is the only destination.
            // Outside the scope the answer stops there: whether the port is
            // published is not this network's to know.
            let shared = destinations
                .iter()
                .all(|node| scope_allows(node, proto, port_number));
            if !shared {
                rule = None;
            }
            let allowed = rule.is_some();
            let published_value = match published.as_mut() {
                Some(check) if shared && !destinations.is_empty() => Some(
                    destinations
                        .iter()
                        .any(|node| check(node, proto, port_number)),
                ),
                _ => None,
            };
            // Routes are a separate way a source reaches something, so they are reported
            // alongside the rule answer instead of being folded into it.
            let routes = routes_for(document, &sources, query);
            let hint = if !shared {
                "this port is not shared; only the network that shares the machine can add it"
                    .to_owned()
            } else if allowed {
                match published_value {
                    Some(false) => {
                        "the policy allows this, but the destination does not publish the port"
                            .to_owned()
                    }
                    _ => "the destination must also publish the port for the connection to succeed"
                        .to_owned(),
                }
            } else {
                "no rule matches; ask an administrator to allow this source, destination and port"
                    .to_owned()
            };
            (allowed, rule, published_value, routes, hint)
        }
        QueryPort::Icmp => {
            let routes = routes_for(document, &sources, query);
            let any_route_allows = routes.iter().any(|route| route.port_allowed);
            let hint = if any_route_allows {
                "routed ICMP echo is allowed on routes whose ports list includes icmp".to_owned()
            } else if !routes.is_empty() {
                "this route's ports list does not include icmp; add icmp to the route's ports to allow routed ping"
                    .to_owned()
            } else {
                "no route matches this source with icmp in its ports list".to_owned()
            };
            (false, None, None, routes, hint)
        }
    };
    Ok(Explanation {
        allowed,
        rule,
        published: published_value,
        routes,
        hint,
    })
}

/// True unless the node is shared into this network without this port.
fn scope_allows(node: &NodeInfo, proto: Proto, port: u16) -> bool {
    node.scope
        .as_ref()
        .is_none_or(|scope| scope.allows(proto, port))
}

/// Explains a query whose destination is an off-network IP address or host name
/// rather than a registered node.
fn explain_routed_target(
    document: &PolicyDocument,
    sources: &[&NodeInfo],
    dst: &str,
    query: QueryPort,
    port_text: &str,
) -> Option<Explanation> {
    let trimmed = dst.trim();
    if Selector::parse(trimmed).is_ok() {
        return None;
    }
    let target = ViaTarget::parse_text(trimmed).ok()?;
    let mut matching_routes = Vec::new();
    for route in &document.routes {
        let Some((via, standby)) = route_routers(route) else {
            continue;
        };
        if !route_serves(route, sources) {
            continue;
        }
        let target_matched = match &target {
            ViaTarget::Ip(ip) => route.targets.iter().any(|entry| entry.contains_ip(*ip)),
            ViaTarget::Host(host) => route.targets.iter().any(|entry| {
                matches!(
                    entry,
                    latchet_proto::routes::RouteTarget::Host(pattern)
                        if pattern.matches(host.as_str())
                )
            }),
        };
        if !target_matched {
            continue;
        }
        let port_allowed = match query {
            QueryPort::Port(proto, port) => route.ports.iter().any(|spec| spec.allows(proto, port)),
            QueryPort::Icmp => route.ports.iter().any(|spec| spec.allows_icmp()),
        };
        matching_routes.push(RouteExplain {
            name: route.name.clone(),
            via,
            standby,
            targets: route.targets.clone(),
            ports: route.ports.clone(),
            port_allowed,
        });
    }
    if matching_routes.is_empty() {
        // Only treat unambiguous off-network addresses (IPv4 or dotted hostnames)
        // as route-miss denials; bare unknown labels remain unknown node errors.
        if matches!(target, ViaTarget::Host(ref host) if !host.as_str().contains('.')) {
            return None;
        }
        return Some(Explanation {
            allowed: false,
            rule: None,
            published: None,
            routes: Vec::new(),
            hint: format!("no route covers {trimmed} for this source; the default is to deny"),
        });
    }
    if let Some(allowed_route) = matching_routes.iter().find(|route| route.port_allowed) {
        let hint = format!(
            "route {} through {} covers {trimmed} on {port_text}",
            allowed_route.name, allowed_route.via
        );
        return Some(Explanation {
            allowed: true,
            rule: None,
            published: None,
            routes: matching_routes,
            hint,
        });
    }
    let first = &matching_routes[0];
    let hint = match query {
        QueryPort::Icmp => format!(
            "route {} through {} covers {trimmed}, but its ports list does not include icmp; add icmp to the route's ports to allow routed ping",
            first.name, first.via
        ),
        QueryPort::Port(_, _) => format!(
            "route {} through {} covers {trimmed}, but its ports list does not include {port_text}",
            first.name, first.via
        ),
    };
    Some(Explanation {
        allowed: false,
        rule: None,
        published: None,
        routes: matching_routes,
        hint,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryPort {
    Port(Proto, u16),
    Icmp,
}

/// The preferred router and the standby routers of an authored route, or None
/// when a router is not a node selector.
fn route_routers(route: &RouteSpec) -> Option<(NodeName, Vec<NodeName>)> {
    let mut names = Vec::with_capacity(route.via.as_slice().len());
    for selector in route.via.as_slice() {
        let Selector::Node(name) = selector else {
            return None;
        };
        names.push(name.clone());
    }
    let via = names.first()?.clone();
    names.remove(0);
    Some((via, names))
}

/// True when one of the sources may use the route. A route's own routers may
/// not, even when `*` or a tag in `src` matches them.
fn route_serves(route: &RouteSpec, sources: &[&NodeInfo]) -> bool {
    sources.iter().any(|source| {
        route.src.iter().any(|selector| source.matched_by(selector))
            && !route
                .via
                .as_slice()
                .iter()
                .any(|router| source.matched_by(router))
    })
}

/// The routes whose src selectors match one of the queried sources.
fn routes_for(
    document: &PolicyDocument,
    sources: &[&NodeInfo],
    query: QueryPort,
) -> Vec<RouteExplain> {
    let mut routes = Vec::new();
    for route in &document.routes {
        let Some((via, standby)) = route_routers(route) else {
            continue;
        };
        if !route_serves(route, sources) {
            continue;
        }
        let port_allowed = match query {
            QueryPort::Port(proto, port) => route.ports.iter().any(|spec| spec.allows(proto, port)),
            QueryPort::Icmp => route.ports.iter().any(|spec| spec.allows_icmp()),
        };
        routes.push(RouteExplain {
            name: route.name.clone(),
            via,
            standby,
            targets: route.targets.clone(),
            ports: route.ports.clone(),
            port_allowed,
        });
    }
    routes
}

/// Resolves one side of the query: a selector, a bare node name or a node id.
fn resolve_side<'a>(
    text: &str,
    index: &NodeIndex<'a>,
    side: &str,
) -> Result<Vec<&'a NodeInfo>, PolicyError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(PolicyError::invalid(format!("the {side} is empty")));
    }
    if let Ok(selector) = Selector::parse(text) {
        return match selector {
            Selector::Node(name) => match index.by_name(&name) {
                Some(node) => Ok(vec![node]),
                None => Err(PolicyError::invalid(format!(
                    "no node named {name} is registered"
                ))),
            },
            Selector::Shared(name) => match index.by_shared_name(&name) {
                Some(node) => Ok(vec![node]),
                None => Err(PolicyError::invalid(format!(
                    "no machine named {name} is shared into this network now"
                ))),
            },
            other => index.resolve(&other),
        };
    }
    if let Ok(name) = NodeName::parse(text) {
        return match index.by_name(&name) {
            Some(node) => Ok(vec![node]),
            None => Err(PolicyError::invalid(format!(
                "no node named {name} is registered"
            ))),
        };
    }
    if let Ok(id) = NodeId::from_hex(text) {
        return match index.by_id(id) {
            Some(node) => Ok(vec![node]),
            None => Err(PolicyError::invalid(format!(
                "no node with id {id} is registered"
            ))),
        };
    }
    Err(PolicyError::invalid(format!(
        "the {side} must be *, tag:<tag>, node:<name>, a node name or a node id"
    )))
}

/// Parses a query port, which must name exactly one port of one protocol or `icmp`.
fn parse_port(text: &str) -> Result<QueryPort, PolicyError> {
    let spec = PortSpec::parse(text.trim())
        .map_err(|_| PolicyError::invalid("the port must be tcp:<port>, udp:<port> or icmp"))?;
    match spec {
        PortSpec::Tcp { lo, hi } if lo == hi => Ok(QueryPort::Port(Proto::Tcp, lo)),
        PortSpec::Udp { lo, hi } if lo == hi => Ok(QueryPort::Port(Proto::Udp, lo)),
        PortSpec::Icmp => Ok(QueryPort::Icmp),
        _ => Err(PolicyError::invalid(
            "the port must name exactly one port (for example tcp:5432) or icmp",
        )),
    }
}
