//! What `--local-proxy` lets through and what its port serves.
//!
//! The proxy itself is [latchet_core::local_proxy]. This module is the rule that
//! tells private destinations (through Latchet) from public ones (connected
//! directly) and the documents a browser or a proxy application reads from
//! the same port: an auto-configuration script and name lists in the formats of
//! the common proxy applications. Every document is built from the network map
//! of the moment, so a node that joins or a route that is approved shows up at
//! the next fetch.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use latchet_core::local_proxy::{Destination, Endpoint, LocalProxyHost};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::names::{lookup_name, NameEntry};
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteTarget;

use latchet_tun::networks::{Networks, View};

/// The documents of the local port: key in the JSON view, path, content type.
///
/// The one list the router, the view and the docs agree on.
pub const ENDPOINTS: &[(&str, &str, &str)] = &[
    (
        "pac",
        "/latchet/proxy.pac",
        "application/x-ns-proxy-autoconfig",
    ),
    (
        "rules_clash",
        "/latchet/rules/clash.yaml",
        "text/yaml; charset=utf-8",
    ),
    (
        "rules_sing_box",
        "/latchet/rules/sing-box.json",
        "application/json",
    ),
    (
        "rules_surge",
        "/latchet/rules/surge.list",
        "text/plain; charset=utf-8",
    ),
    (
        "rules_domains",
        "/latchet/rules/domains.txt",
        "text/plain; charset=utf-8",
    ),
    (
        "providers_clash",
        "/latchet/providers/clash.yaml",
        "text/yaml; charset=utf-8",
    ),
    (
        "providers_surge",
        "/latchet/providers/surge.list",
        "text/plain; charset=utf-8",
    ),
    (
        "dns_clash",
        "/latchet/dns/clash.yaml",
        "text/yaml; charset=utf-8",
    ),
    (
        "dns_sing_box",
        "/latchet/dns/sing-box.json",
        "application/json",
    ),
    (
        "dns_surge",
        "/latchet/dns/surge.conf",
        "text/plain; charset=utf-8",
    ),
];

/// The names and networks the private network consists of, as one proxy
/// application would write them in a rule.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivateNames {
    /// Suffixes whose every name belongs to the network: the network suffix.
    pub suffixes: Vec<String>,
    /// Single names: node names and the exact custom and route names.
    pub exact: Vec<String>,
    /// Patterns `*.name`: custom and route wildcards. The apex is not covered.
    pub wildcards: Vec<String>,
    /// Networks as `a.b.c.d/n`: the routed networks. Node addresses are not
    /// listed; nodes are reached by name.
    pub cidrs: Vec<String>,
}

impl PrivateNames {
    /// Reads the names from a network map.
    pub fn from_netmap(map: &Netmap) -> Self {
        let mut names = Self::default();
        // The text goes into rule files of other programs, so a suffix that is
        // not a plain domain is left out even if a map got past validation.
        if let Ok(suffix) = latchet_proto::names::parse_suffix(&map.network.suffix) {
            names.suffixes.push(suffix);
        }
        names
            .exact
            .push(map.self_node.name.as_str().to_ascii_lowercase());
        for peer in map.named_peers() {
            names.exact.push(peer.name.as_str().to_ascii_lowercase());
        }
        for entry in map.names.as_deref().unwrap_or_default() {
            names.add_pattern(&entry.name);
            if let Some((label, suffix)) = entry.name.split_once('.') {
                if suffix == map.network.suffix
                    && latchet_proto::identity::NodeName::parse(label).is_ok()
                {
                    names.exact.push(label.to_owned());
                }
            }
        }
        for route in map.self_node.routes_out.as_deref().unwrap_or_default() {
            for target in &route.targets {
                match target {
                    RouteTarget::Host(pattern) => names.add_pattern(pattern.as_str()),
                    RouteTarget::Ip(ip) => names.cidrs.push(format!("{ip}/32")),
                    // A route to everything would make the proxy an open one.
                    RouteTarget::Cidr(cidr) if cidr.prefix() > 0 => {
                        names.cidrs.push(cidr.to_string());
                    }
                    RouteTarget::Cidr(_) => {}
                }
            }
        }
        names.exact.retain(|name| name != LOCALHOST);
        names.sort();
        names
    }

    /// The names of every network, each only where it is in force on this
    /// device.
    pub fn from_view(view: &View) -> Self {
        let mut all = Self::default();
        for (network, map) in view.maps() {
            let names = Self::from_netmap(map);
            let ownership = view.ownership();
            // By the tables and not by looking each name up in the map, which
            // takes too long with thousands of them.
            let owned = |name: &String| {
                ownership.network_of_name(name) == Some(network)
                    || (network == 0 && !name.contains('.'))
            };
            all.suffixes.extend(
                names
                    .suffixes
                    .into_iter()
                    .filter(|_| ownership.holds_suffix(network)),
            );
            all.exact.extend(names.exact.into_iter().filter(owned));
            all.wildcards.extend(
                names
                    .wildcards
                    .into_iter()
                    .filter(|name| view.ownership().has_name(network, &format!("*.{name}"))),
            );
            all.cidrs.extend(names.cidrs.into_iter().filter(|cidr| {
                Ipv4Cidr::parse(cidr).is_ok_and(|cidr| view.ownership().holds_route(network, cidr))
            }));
        }
        for (network, claims) in view.away() {
            let ownership = view.ownership();
            if ownership.holds_suffix(network) {
                all.suffixes.push(claims.suffix.clone());
            }
            for name in &claims.names {
                if !ownership.has_name(network, name) {
                    continue;
                }
                match name.strip_prefix("*.") {
                    Some(base) => all.wildcards.push(base.to_owned()),
                    None => all.exact.push(name.clone()),
                }
            }
            all.cidrs.extend(
                claims
                    .routes
                    .iter()
                    .filter(|cidr| ownership.holds_route(network, **cidr))
                    .map(ToString::to_string),
            );
        }
        let short = view.away_short_names().into_iter();
        all.exact.extend(short.map(str::to_ascii_lowercase));
        all.sort();
        all
    }

    fn sort(&mut self) {
        for list in [
            &mut self.suffixes,
            &mut self.exact,
            &mut self.wildcards,
            &mut self.cidrs,
        ] {
            list.sort_unstable();
            list.dedup();
        }
    }

    fn add_pattern(&mut self, pattern: &str) {
        match pattern.strip_prefix("*.") {
            Some(rest) => self.wildcards.push(rest.to_owned()),
            None => self.exact.push(pattern.to_owned()),
        }
    }

    /// True when there is nothing to list.
    pub fn is_empty(&self) -> bool {
        self.suffixes.is_empty()
            && self.exact.is_empty()
            && self.wildcards.is_empty()
            && self.cidrs.is_empty()
    }
}

/// Always this machine, also when a node on the network has that name. The node
/// is reached by its full name.
const LOCALHOST: &str = "localhost";

/// True when `host` belongs to the private network of this network map and goes
/// through Latchet; the proxy connects every other host directly.
///
/// A host is an IP literal or a name, written the way the client sent it. The
/// private network is: the nodes the map shows (short name or name under the
/// suffix), the custom names, the host names and networks of the routes this
/// node may use, and every name under the network suffix. An IP literal matches only a
/// route target. The loopback and private ranges of this machine's own network
/// are not part of it.
pub fn is_private(map: &Netmap, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host == LOCALHOST {
        return false;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return ip_allowed(map, ip);
    }
    if host.contains(':') {
        return false;
    }
    let suffix = map.network.suffix.to_ascii_lowercase();
    // Every name under the network suffix belongs to the network: one that is
    // not a node is refused by the network, and is never asked of the public
    // DNS.
    if !suffix.is_empty() && (host == suffix || host.ends_with(&format!(".{suffix}"))) {
        return true;
    }
    let is_node = |name: &str| {
        let name = name.to_ascii_lowercase();
        host == name || (!suffix.is_empty() && host == format!("{name}.{suffix}"))
    };
    if is_node(map.self_node.name.as_str())
        || map.named_peers().any(|peer| is_node(peer.name.as_str()))
    {
        return true;
    }
    let custom: &[NameEntry] = map.names.as_deref().unwrap_or_default();
    if lookup_name(custom, &host).is_some()
        || (!host.contains('.')
            && custom
                .iter()
                .any(|n| n.name.split_once('.') == Some((host.as_str(), suffix.as_str()))))
    {
        return true;
    }
    map.self_node
        .routes_out
        .as_deref()
        .unwrap_or_default()
        .iter()
        .flat_map(|route| route.targets.iter())
        .any(|target| matches!(target, RouteTarget::Host(pattern) if pattern.matches(&host)))
}

/// The network `host` belongs to and is reached through, if any.
///
/// Short names are those of the first network only, as everywhere else.
///
/// An address of this machine or its local network never leads into a network
/// joined later, as it does not for other programs here. With several networks
/// the local block stays where it is whatever routes they have, so an address
/// in it is left to the TUN device, which knows whose it is.
pub fn private_network(view: &View, host: &str) -> Option<usize> {
    let owner = match host.trim_end_matches('.').parse::<Ipv4Addr>() {
        Ok(ip) => {
            if view.is_shared() && latchet_core::routes::is_own_address(ip.into()) {
                return None;
            }
            let owner = view.ownership().network_of_ipv4(ip);
            if owner.is_some_and(|owner| owner > 0) && latchet_core::egress::is_local(ip) {
                return None;
            }
            owner
        }
        Err(_) => {
            // A node of the first network, whatever a later one calls itself.
            let mut maps = view.maps();
            let first = maps.find(|(network, _)| *network == 0);
            let short = !host.trim_end_matches('.').contains('.');
            if short && first.is_some_and(|(_, map)| is_private(map, host)) {
                return Some(0);
            }
            view.ownership().network_of_name(host)
        }
    };
    // Not public while its network is away: the name would leak.
    // Only the host of its own control server goes out, or it could not return.
    let bare = host.trim_end_matches('.');
    if let Some(away) = owner.filter(|owner| view.maps().all(|(index, _)| index != *owner)) {
        let servers = view.control_servers();
        let own = servers.get(away).map(|(host, _)| host.as_str());
        return (!own.is_some_and(|host| host.eq_ignore_ascii_case(bare))).then_some(away);
    }
    let short = !bare.contains('.');
    let is_it = |name: &&str| name.eq_ignore_ascii_case(bare);
    if short && view.away_short_names().iter().any(is_it) {
        return Some(0);
    }
    view.maps()
        .filter(|(network, _)| owner == Some(*network) || (short && *network == 0))
        .find(|(_, map)| is_private(map, host))
        .map(|(network, _)| network)
}

fn ip_allowed(map: &Netmap, ip: Ipv4Addr) -> bool {
    map.self_node
        .routes_out
        .as_deref()
        .unwrap_or_default()
        .iter()
        .flat_map(|route| route.targets.iter())
        .any(|target| match target {
            RouteTarget::Ip(address) => *address == ip,
            RouteTarget::Cidr(cidr) => cidr.prefix() > 0 && cidr.contains(ip),
            RouteTarget::Host(_) => false,
        })
}

/// The host of the daemon's local proxy: the rule and the documents, both read
/// from the current maps.
pub struct DaemonLocalHost {
    networks: Arc<Networks>,
}

impl DaemonLocalHost {
    /// Builds the host for the networks this device is in.
    pub fn new(networks: Arc<Networks>) -> Arc<Self> {
        Arc::new(Self { networks })
    }
}

impl LocalProxyHost for DaemonLocalHost {
    fn destination(&self, host: &str) -> Destination {
        let view = self.networks.current();
        match private_network(&view, host) {
            None => Destination::Public,
            Some(network) => view
                .node(network)
                .map_or(Destination::Private, Destination::Through),
        }
    }

    fn endpoint(&self, path: &str, local: SocketAddr) -> Option<Endpoint> {
        let (_, _, content_type) = ENDPOINTS.iter().find(|(_, known, _)| *known == path)?;
        let names = PrivateNames::from_view(&self.networks.current());
        let body = render(path, &names, local)?;
        Some(Endpoint {
            content_type,
            body: body.into_bytes(),
        })
    }
}

/// Builds the document served at `path`, or none for an unknown path.
pub fn render(path: &str, names: &PrivateNames, local: SocketAddr) -> Option<String> {
    Some(match path {
        "/latchet/proxy.pac" => pac(names, local),
        "/latchet/rules/clash.yaml" => clash_rules(names, true),
        "/latchet/rules/sing-box.json" => sing_box_rules(names, true),
        "/latchet/rules/surge.list" => surge_rules(names),
        "/latchet/rules/domains.txt" => domains_txt(names),
        "/latchet/providers/clash.yaml" => clash_provider(local),
        "/latchet/providers/surge.list" => surge_provider(local),
        "/latchet/dns/clash.yaml" => clash_rules(names, false),
        "/latchet/dns/sing-box.json" => sing_box_rules(names, false),
        "/latchet/dns/surge.conf" => surge_hosts(names, local),
        _ => return None,
    })
}

/// The rule lines every list format shares, with the format's own keywords.
fn rule_lines(names: &PrivateNames, with_networks: bool) -> Vec<String> {
    let mut lines = Vec::new();
    lines.extend(names.suffixes.iter().map(|n| format!("DOMAIN-SUFFIX,{n}")));
    lines.extend(names.exact.iter().map(|n| format!("DOMAIN,{n}")));
    lines.extend(
        names
            .wildcards
            .iter()
            .map(|n| format!("DOMAIN-WILDCARD,*.{n}")),
    );
    if with_networks {
        lines.extend(
            names
                .cidrs
                .iter()
                .map(|n| format!("IP-CIDR,{n},no-resolve")),
        );
    }
    lines
}

fn clash_rules(names: &PrivateNames, with_networks: bool) -> String {
    let lines = rule_lines(names, with_networks);
    if lines.is_empty() {
        return String::from("payload: []\n");
    }
    let mut out = String::from("payload:\n");
    for line in lines {
        out.push_str(&format!("  - \"{line}\"\n"));
    }
    out
}

fn surge_rules(names: &PrivateNames) -> String {
    let mut out = rule_lines(names, true).join("\n");
    out.push('\n');
    out
}

fn sing_box_rules(names: &PrivateNames, with_networks: bool) -> String {
    let mut name_rule = serde_json::Map::new();
    if !names.exact.is_empty() {
        name_rule.insert("domain".into(), json_list(&names.exact));
    }
    if !names.suffixes.is_empty() {
        name_rule.insert("domain_suffix".into(), json_list(&names.suffixes));
    }
    if !names.wildcards.is_empty() {
        // One or more labels in front of the name, the apex excluded.
        let patterns: Vec<String> = names
            .wildcards
            .iter()
            .map(|n| format!("^.+\\.{}$", n.replace('.', "\\.")))
            .collect();
        name_rule.insert("domain_regex".into(), json_list(&patterns));
    }
    let mut rules = Vec::new();
    if !name_rule.is_empty() {
        rules.push(serde_json::Value::Object(name_rule));
    }
    // A separate rule: the fields of one rule are combined with AND.
    if with_networks && !names.cidrs.is_empty() {
        rules.push(serde_json::json!({ "ip_cidr": names.cidrs }));
    }
    let mut out =
        serde_json::to_string_pretty(&serde_json::json!({ "version": 1, "rules": rules }))
            .unwrap_or_default();
    out.push('\n');
    out
}

fn json_list(items: &[String]) -> serde_json::Value {
    serde_json::Value::Array(
        items
            .iter()
            .cloned()
            .map(serde_json::Value::String)
            .collect(),
    )
}

fn domains_txt(names: &PrivateNames) -> String {
    let mut out = String::new();
    for suffix in &names.suffixes {
        out.push_str(&format!("*.{suffix}\n"));
    }
    for name in &names.exact {
        out.push_str(&format!("{name}\n"));
    }
    for name in &names.wildcards {
        out.push_str(&format!("*.{name}\n"));
    }
    out
}

fn clash_provider(local: SocketAddr) -> String {
    format!(
        "proxies:\n  - name: Latchet\n    type: http\n    server: {}\n    port: {}\n",
        local.ip(),
        local.port()
    )
}

fn surge_provider(local: SocketAddr) -> String {
    format!("Latchet = http, {}, {}\n", local.ip(), local.port())
}

fn surge_hosts(names: &PrivateNames, local: SocketAddr) -> String {
    let server = format!("server:{local}");
    let mut out = String::new();
    for suffix in &names.suffixes {
        out.push_str(&format!("*.{suffix} = {server}\n"));
    }
    for name in &names.exact {
        out.push_str(&format!("{name} = {server}\n"));
    }
    for name in &names.wildcards {
        out.push_str(&format!("*.{name} = {server}\n"));
    }
    out
}

/// The auto-configuration script: private DNS names to the local proxy, the rest
/// direct.
///
/// A name that is not private is never sent to the proxy, which would refuse it.
/// A private name is never answered DIRECT either, since that would ask the
/// public DNS for it.
fn pac(names: &PrivateNames, local: SocketAddr) -> String {
    let list = |items: &[String]| serde_json::to_string(items).unwrap_or_else(|_| "[]".into());
    let networks: Vec<String> = names
        .cidrs
        .iter()
        .filter_map(|cidr| {
            let (address, prefix) = cidr.split_once('/')?;
            let prefix: u32 = prefix.parse().ok()?;
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Some(format!("{address}/{}", Ipv4Addr::from(mask)))
        })
        .collect();
    format!(
        r#"// Latchet: private DNS names go to the local proxy, everything else is direct.
var proxy = "PROXY {local}";
var network = {suffixes};
var exact = {exact};
var below = {below};
var networks = {networks};
function endsWith(host, tail) {{
  return host.length > tail.length && host.substring(host.length - tail.length) === tail;
}}
function FindProxyForURL(url, host) {{
  host = host.toLowerCase().replace(/\.+$/, "");
  var i;
  for (i = 0; i < network.length; i++) {{
    if (endsWith(host, "." + network[i])) return proxy;
  }}
  for (i = 0; i < exact.length; i++) {{
    if (host === exact[i]) return proxy;
  }}
  for (i = 0; i < below.length; i++) {{
    if (endsWith(host, "." + below[i])) return proxy;
  }}
  if (/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(host)) {{
    for (i = 0; i < networks.length; i++) {{
      var parts = networks[i].split("/");
      if (isInNet(host, parts[0], parts[1])) return proxy;
    }}
  }}
  return "DIRECT";
}}
"#,
        suffixes = list(&names.suffixes),
        exact = list(&names.exact),
        below = list(&names.wildcards),
        networks = list(&networks),
    )
}

#[cfg(test)]
mod tests;
