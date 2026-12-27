//! Route targets and the checks a router node performs.
//!
//! A route lets a source node reach an external target through a node that runs
//! with the router role. The authored target list is an IPv4 address, an IPv4
//! CIDR or a host name where only a leading "*." is a wildcard; the two compiled
//! forms (what a source receives, what the router receives) carry the same
//! target list so both sides agree on what a route covers.
//!
//! The checks are pure functions over the compiled route list. The control plane
//! uses them to explain a policy, and the router uses them on the data path, so
//! the two cannot drift apart. Name resolution and connection attempts are not
//! here: they belong to the node, which must resolve a host name exactly once.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::identity::NodeId;
use crate::ip::Ipv4Cidr;
use crate::limits::{
    MAX_ALLOW_ENTRIES, MAX_HOST_PATTERN_LEN, MAX_ROUTE_NAME_LEN, MAX_ROUTE_ROUTERS,
    MAX_ROUTE_SOURCE_NODES, MAX_ROUTE_TARGETS, MAX_VIA_TARGET_LEN,
};
use crate::policy::{AllowList, Proto};

/// Address ranges a router refuses unless the route names an address inside
/// them.
///
/// A wide range such as 0.0.0.0/0 does not count as naming these: reaching a
/// loopback address, the cloud metadata address or another node's overlay
/// address must be a visible, explicit decision. Private ranges are deliberately
/// not here: reaching a customer's private network is the intended use of a
/// route, and the exit-route rule covers the case where a catch-all route would
/// otherwise reach it.
pub const SPECIAL_RANGES: &[Ipv4Cidr] = &[
    Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4),
    Ipv4Cidr::new(Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Private ranges an exit route refuses unless another route names them.
///
/// The overlay range is also CGNAT; it is already in SPECIAL_RANGES, which is the
/// stricter rule.
pub const PRIVATE_RANGES: &[Ipv4Cidr] = &[
    Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
    Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// True when the address is inside one of SPECIAL_RANGES.
pub fn is_special(ip: Ipv4Addr) -> bool {
    SPECIAL_RANGES.iter().any(|range| range.contains(ip))
}

/// True when the address is inside one of PRIVATE_RANGES.
pub fn is_private(ip: Ipv4Addr) -> bool {
    PRIVATE_RANGES.iter().any(|range| range.contains(ip))
}

/// True when the address is inside `100.64.0.0/10`, the shared address space
/// that route targets may not claim.
pub fn is_shared_address_space(ip: Ipv4Addr) -> bool {
    Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10).contains(ip)
}

/// True when the target list is a catch-all exit route.
///
/// A route is an exit route when its address and range targets cover at least
/// half of the IPv4 space, not only when one target is written as 0.0.0.0/0.
/// Splitting the space into 0.0.0.0/1 and 128.0.0.0/1, or naming a lone
/// 0.0.0.0/1, reaches just as far; the lone lower half even contains every
/// private range, so the conservative reading of "more than half" is
/// "at least half": such a route must get the private-range refusal too.
pub fn is_exit_route(targets: &[RouteTarget]) -> bool {
    let mut covered: u64 = 0;
    for target in targets {
        if let RouteTarget::Cidr(cidr) = target {
            covered = covered.saturating_add(1u64 << (32 - cidr.prefix()));
            if covered >= (1u64 << 31) {
                return true;
            }
        }
    }
    false
}

/// A host name pattern: a name, or a name with a leading "*." wildcard.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostPattern(String);

impl HostPattern {
    /// Parses a host name or a "*.suffix" pattern.
    ///
    /// The name is lower-cased; only ASCII letters, digits, hyphens and dots are
    /// accepted, at most a leading "*." is a wildcard, and the total length is
    /// bounded. A text made only of digits and dots is rejected: it was meant to
    /// be an address and must not silently become a name.
    pub fn parse(text: &str) -> Result<Self, RouteTargetError> {
        if text.is_empty() || text.len() > MAX_HOST_PATTERN_LEN {
            return Err(RouteTargetError::HostName);
        }
        let lowered = text.to_ascii_lowercase();
        if lowered.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return Err(RouteTargetError::Address);
        }
        let name = match lowered.strip_prefix("*.") {
            Some(rest) => rest,
            None => lowered.as_str(),
        };
        if name.contains('*') {
            return Err(RouteTargetError::Wildcard);
        }
        validate_hostname(name)?;
        Ok(Self(lowered))
    }

    /// True when the text is a wildcard pattern.
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    /// The text form, lower-cased.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when this pattern matches the host name.
    ///
    /// The comparison is on the lower-cased text. A wildcard covers the suffix
    /// and everything below it, so "*.corp.internal" matches "db.corp.internal"
    /// and "a.db.corp.internal" but not "corp.internal".
    pub fn matches(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        match self.0.strip_prefix("*.") {
            Some(suffix) => {
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
            None => host == self.0,
        }
    }

    /// True when this pattern matches every host name the other one can match.
    pub fn covers(&self, other: &HostPattern) -> bool {
        match (self.0.strip_prefix("*."), other.0.strip_prefix("*.")) {
            (None, None) => self == other,
            (None, Some(_)) => false,
            (Some(suffix), None) => {
                let name = other.as_str();
                name.len() > suffix.len()
                    && name.ends_with(suffix)
                    && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
            }
            (Some(suffix), Some(other_suffix)) => {
                other_suffix == suffix
                    || (other_suffix.len() > suffix.len()
                        && other_suffix.ends_with(suffix)
                        && other_suffix.as_bytes()[other_suffix.len() - suffix.len() - 1] == b'.')
            }
        }
    }
}

fn validate_hostname(name: &str) -> Result<(), RouteTargetError> {
    if name.is_empty() || name.len() > MAX_HOST_PATTERN_LEN || name.ends_with('.') {
        return Err(RouteTargetError::HostName);
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(RouteTargetError::HostName);
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(RouteTargetError::HostName);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(RouteTargetError::HostName);
        }
    }
    Ok(())
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for HostPattern {
    type Err = RouteTargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        HostPattern::parse(s)
    }
}

impl Serialize for HostPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for HostPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PatternVisitor;

        impl Visitor<'_> for PatternVisitor {
            type Value = HostPattern;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a host name or a *.suffix pattern")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<HostPattern, E> {
                HostPattern::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(PatternVisitor)
    }
}

/// One element of a route's target list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RouteTarget {
    /// One address.
    Ip(Ipv4Addr),
    /// One network.
    Cidr(Ipv4Cidr),
    /// A host name, or a "*.suffix" pattern.
    Host(HostPattern),
}

impl RouteTarget {
    /// Parses one authored target.
    ///
    /// The form is decided by the text: a "*." prefix is a host pattern, a bare
    /// address is an address, anything with a "/" must be a CIDR, and the rest is
    /// a host name.
    pub fn parse(text: &str) -> Result<Self, RouteTargetError> {
        if text.is_empty() || text.len() > MAX_VIA_TARGET_LEN {
            return Err(RouteTargetError::Target);
        }
        if text.starts_with("*.") {
            if text.contains('/') {
                return Err(RouteTargetError::Target);
            }
            return HostPattern::parse(text).map(RouteTarget::Host);
        }
        if let Ok(ip) = text.parse::<Ipv4Addr>() {
            return Ok(RouteTarget::Ip(ip));
        }
        if text.contains('/') {
            return Ipv4Cidr::parse(text)
                .map(RouteTarget::Cidr)
                .map_err(|_| RouteTargetError::Cidr);
        }
        HostPattern::parse(text).map(RouteTarget::Host)
    }

    /// True for a catch-all network.
    pub fn is_exit(&self) -> bool {
        matches!(self, RouteTarget::Cidr(cidr) if cidr.prefix() == 0)
    }

    /// True when the address is inside this target.
    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        match self {
            RouteTarget::Ip(addr) => *addr == ip,
            RouteTarget::Cidr(cidr) => cidr.contains(ip),
            RouteTarget::Host(_) => false,
        }
    }

    /// True when this target covers every address or name the other one covers.
    pub fn covers(&self, other: &RouteTarget) -> bool {
        match (self, other) {
            (RouteTarget::Ip(left), RouteTarget::Ip(right)) => left == right,
            (RouteTarget::Ip(left), RouteTarget::Cidr(right)) => {
                right.prefix() == 32 && right.contains(*left)
            }
            (RouteTarget::Cidr(left), RouteTarget::Ip(right)) => left.contains(*right),
            (RouteTarget::Cidr(left), RouteTarget::Cidr(right)) => range_covers(left, right),
            (RouteTarget::Host(left), RouteTarget::Host(right)) => left.covers(right),
            _ => false,
        }
    }
}

/// True when the outer range contains the inner range.
fn range_covers(outer: &Ipv4Cidr, inner: &Ipv4Cidr) -> bool {
    outer.prefix() <= inner.prefix() && outer.contains(inner.network())
}

impl fmt::Display for RouteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteTarget::Ip(ip) => write!(f, "{ip}"),
            RouteTarget::Cidr(cidr) => write!(f, "{cidr}"),
            RouteTarget::Host(pattern) => f.write_str(pattern.as_str()),
        }
    }
}

impl FromStr for RouteTarget {
    type Err = RouteTargetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        RouteTarget::parse(s)
    }
}

impl Serialize for RouteTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RouteTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TargetVisitor;

        impl Visitor<'_> for TargetVisitor {
            type Value = RouteTarget;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an IPv4 address, an IPv4 CIDR or a host name pattern")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RouteTarget, E> {
                RouteTarget::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TargetVisitor)
    }
}

/// Why a target text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteTargetError {
    /// The text is empty, too long or has characters a target cannot carry.
    #[error("target must be an IPv4 address, an IPv4 CIDR or a host name")]
    Target,
    /// The text looks like an address but is not one.
    #[error("target looks like an IPv4 address but is not one")]
    Address,
    /// The CIDR part is invalid or has host bits set.
    #[error("target CIDR is not valid or has host bits set")]
    Cidr,
    /// The host name is not a valid DNS name.
    #[error("target host name is not a valid DNS name")]
    HostName,
    /// A wildcard appears somewhere other than as the leading "*.".
    #[error("only a leading *. is a wildcard in a host name target")]
    Wildcard,
    /// The stream header target is empty, too long or not UTF-8.
    #[error("stream header target is not a bounded UTF-8 host name or address")]
    WireTarget,
}

/// The destination a VIA stream header carries: an address or a host name.
///
/// A host name is not resolved by the sender: the router resolves it exactly
/// once and connects to the address it got, so a name cannot be re-bound between
/// the check and the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViaTarget {
    /// An IPv4 address literal.
    Ip(Ipv4Addr),
    /// A host name.
    Host(HostPattern),
}

impl ViaTarget {
    /// Parses the text a caller supplied.
    pub fn parse_text(text: &str) -> Result<Self, RouteTargetError> {
        match RouteTarget::parse(text)? {
            RouteTarget::Ip(ip) => Ok(ViaTarget::Ip(ip)),
            RouteTarget::Host(pattern) => {
                if pattern.is_wildcard() {
                    return Err(RouteTargetError::WireTarget);
                }
                Ok(ViaTarget::Host(pattern))
            }
            RouteTarget::Cidr(_) => Err(RouteTargetError::WireTarget),
        }
    }

    /// Parses the bytes of a stream header target.
    ///
    /// The bytes are bounded by the header format, must be ASCII and must not
    /// carry a control character: a name is ASCII by definition and an address is
    /// parsed strictly, so no other byte can be meaningful.
    pub fn parse_wire(bytes: &[u8]) -> Result<Self, RouteTargetError> {
        if bytes.is_empty() || bytes.len() > MAX_VIA_TARGET_LEN {
            return Err(RouteTargetError::WireTarget);
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control())
        {
            return Err(RouteTargetError::WireTarget);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| RouteTargetError::WireTarget)?;
        let target = Self::parse_text(text)?;
        // The wire form is canonical: host names are lower case. Accepting a
        // non-canonical spelling would make decode/encode disagree and let two
        // peers compare different bytes for the same target.
        if target.as_text() != text {
            return Err(RouteTargetError::WireTarget);
        }
        Ok(target)
    }

    /// The address, when the target is a literal.
    pub fn ip(&self) -> Option<Ipv4Addr> {
        match self {
            ViaTarget::Ip(ip) => Some(*ip),
            ViaTarget::Host(_) => None,
        }
    }

    /// The host name pattern, when the target is a name.
    pub fn host(&self) -> Option<&HostPattern> {
        match self {
            ViaTarget::Ip(_) => None,
            ViaTarget::Host(pattern) => Some(pattern),
        }
    }

    /// The text form carried on the wire.
    pub fn as_text(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for ViaTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ViaTarget::Ip(ip) => write!(f, "{ip}"),
            ViaTarget::Host(pattern) => f.write_str(pattern.as_str()),
        }
    }
}

/// A route as a source node receives it: where it may reach and through whom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteOut {
    /// Route name, unique in the network.
    pub name: String,
    /// Node that routes the connection, the most preferred router.
    pub via: NodeId,
    /// Targets this route covers, sorted and unique.
    pub targets: Vec<RouteTarget>,
    /// Ports this route allows, canonical and merged.
    pub ports: AllowList,
    /// The other routers of the route, in order of preference.
    ///
    /// Only a node that asked for them receives them: a release that does not
    /// know the member rejects a map carrying it, and keeps using `via` alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby: Vec<NodeId>,
}

impl RouteOut {
    /// Validates a compiled route from a network map.
    ///
    /// Every router must be one of the peers in the same map: a source cannot
    /// dial a router it does not see, so such a route would be unusable.
    pub fn validate_against(&self, peers: &[NodeId]) -> Result<(), RouteError> {
        self.validate_entry()?;
        if self.routers().any(|router| !peers.contains(&router)) {
            return Err(RouteError::UnknownVia {
                name: self.name.clone(),
            });
        }
        Ok(())
    }

    /// The routers of the route, the preferred one first.
    pub fn routers(&self) -> impl Iterator<Item = NodeId> + '_ {
        std::iter::once(self.via).chain(self.standby.iter().copied())
    }

    /// True when the router is one of the routers of this route.
    pub fn served_by(&self, router: NodeId) -> bool {
        self.via == router || self.standby.contains(&router)
    }

    /// True when the route allows this protocol and port.
    pub fn admits(&self, proto: Proto, port: u16) -> bool {
        self.ports.allows(proto, port)
    }

    /// True when the route explicitly allows ICMP echo.
    pub fn admits_icmp(&self) -> bool {
        self.ports.allows_icmp()
    }
}

/// A route as the router node receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteIn {
    /// Route name, unique in the network.
    pub name: String,
    /// Source nodes this route admits, sorted and unique.
    pub src: Vec<NodeId>,
    /// Targets this route covers, sorted and unique.
    pub targets: Vec<RouteTarget>,
    /// Ports this route allows, canonical and merged.
    pub ports: AllowList,
}

impl RouteIn {
    /// Validates a compiled route from a network map.
    pub fn validate(&self) -> Result<(), RouteError> {
        validate_route_name(&self.name)?;
        validate_targets(&self.name, &self.targets)?;
        validate_ports(&self.name, &self.ports)?;
        if self.src.is_empty() {
            return Err(RouteError::EmptySources {
                name: self.name.clone(),
            });
        }
        if self.src.len() > MAX_ROUTE_SOURCE_NODES {
            return Err(RouteError::TooManySources {
                name: self.name.clone(),
                limit: MAX_ROUTE_SOURCE_NODES,
                actual: self.src.len(),
            });
        }
        if self.src.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(RouteError::SourcesNotSorted);
        }
        Ok(())
    }

    /// True when the route admits this source on this protocol and port.
    pub fn admits(&self, src: NodeId, proto: Proto, port: u16) -> bool {
        self.ports.allows(proto, port) && self.src.contains(&src)
    }

    /// True when the route admits ICMP echo from this source.
    pub fn admits_icmp(&self, src: NodeId) -> bool {
        self.ports.allows_icmp() && self.src.contains(&src)
    }
}

fn validate_route_name(name: &str) -> Result<(), RouteError> {
    if name.is_empty() || name.len() > MAX_ROUTE_NAME_LEN {
        return Err(RouteError::Name);
    }
    // A route name follows the node name grammar so it can be shown and sorted
    // without escaping.
    crate::identity::NodeName::parse(name).map_err(|_| RouteError::Name)?;
    Ok(())
}

fn validate_targets(name: &str, targets: &[RouteTarget]) -> Result<(), RouteError> {
    if targets.is_empty() {
        return Err(RouteError::EmptyTargets {
            name: name.to_owned(),
        });
    }
    if targets.len() > MAX_ROUTE_TARGETS {
        return Err(RouteError::TooManyTargets {
            name: name.to_owned(),
            limit: MAX_ROUTE_TARGETS,
            actual: targets.len(),
        });
    }
    if targets.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(RouteError::TargetsNotSorted);
    }
    Ok(())
}

fn validate_ports(name: &str, ports: &AllowList) -> Result<(), RouteError> {
    if ports.is_empty() {
        return Err(RouteError::EmptyPorts {
            name: name.to_owned(),
        });
    }
    if ports.len() > MAX_ALLOW_ENTRIES {
        return Err(RouteError::TooManyPorts {
            name: name.to_owned(),
            limit: MAX_ALLOW_ENTRIES,
            actual: ports.len(),
        });
    }
    Ok(())
}

/// Validates a compiled route list of one node: bounded and sorted by name.
pub fn validate_route_list<T: RouteListEntry>(
    routes: &[T],
    limit: usize,
) -> Result<(), RouteError> {
    if routes.len() > limit {
        return Err(RouteError::TooManyRoutes {
            limit,
            actual: routes.len(),
        });
    }
    let mut previous: Option<&str> = None;
    for route in routes {
        if let Some(previous) = previous {
            if previous >= route.name() {
                return Err(RouteError::RoutesNotSorted);
            }
        }
        previous = Some(route.name());
        route.validate_entry()?;
    }
    Ok(())
}

/// One route in a compiled list, seen through its name.
pub trait RouteListEntry {
    /// The route name.
    fn name(&self) -> &str;

    /// Validates this entry.
    fn validate_entry(&self) -> Result<(), RouteError>;
}

impl RouteListEntry for RouteOut {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_entry(&self) -> Result<(), RouteError> {
        // The peer list is checked where the map is known; here only the route
        // itself is validated.
        validate_route_name(&self.name)?;
        validate_targets(&self.name, &self.targets)?;
        validate_ports(&self.name, &self.ports)?;
        if self.standby.len() >= MAX_ROUTE_ROUTERS
            || self
                .routers()
                .enumerate()
                .any(|(position, router)| self.routers().take(position).any(|seen| seen == router))
        {
            return Err(RouteError::Standby {
                name: self.name.clone(),
            });
        }
        Ok(())
    }
}

impl RouteListEntry for RouteIn {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_entry(&self) -> Result<(), RouteError> {
        self.validate()
    }
}

/// Why a compiled route was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// The route name is empty, too long or has invalid characters.
    #[error("route name must be 1..=63 lowercase letters, digits or hyphens")]
    Name,
    /// The target list is empty.
    #[error("route {name} has no targets")]
    EmptyTargets {
        /// Route name.
        name: String,
    },
    /// The target list is too long.
    #[error("route {name} has {actual} targets, the limit is {limit}")]
    TooManyTargets {
        /// Route name.
        name: String,
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// Targets are not sorted and unique.
    #[error("route targets are not sorted and unique")]
    TargetsNotSorted,
    /// The port list is empty.
    #[error("route {name} has no ports")]
    EmptyPorts {
        /// Route name.
        name: String,
    },
    /// The port list is too long.
    #[error("route {name} has {actual} port ranges, the limit is {limit}")]
    TooManyPorts {
        /// Route name.
        name: String,
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// The via node is not a visible peer.
    #[error("route {name} names a via node that is not a visible peer")]
    UnknownVia {
        /// Route name.
        name: String,
    },
    /// The standby routers repeat a router or are too many.
    #[error("route {name} lists a router twice or more than 8 routers")]
    Standby {
        /// Route name.
        name: String,
    },
    /// The source list is empty.
    #[error("route {name} admits no source nodes")]
    EmptySources {
        /// Route name.
        name: String,
    },
    /// The source list is too long.
    #[error("route {name} has {actual} source nodes, the limit is {limit}")]
    TooManySources {
        /// Route name.
        name: String,
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// Source nodes are not sorted and unique.
    #[error("route source nodes are not sorted and unique")]
    SourcesNotSorted,
    /// One node's route list is too long.
    #[error("a node has {actual} routes, the limit is {limit}")]
    TooManyRoutes {
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// Route lists are not sorted by name.
    #[error("route list is not sorted by name")]
    RoutesNotSorted,
}

/// Why a router refused a VIA request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRefusal {
    /// The peer is not a source of any route that allows this port.
    NoRoute,
    /// The target is outside every target the matching routes name.
    NotInTargets,
    /// The target is a special address no route explicitly names.
    SpecialAddress,
    /// The target is a private address an exit route may not reach.
    PrivateUnderExit,
}

impl RouteRefusal {
    /// The stable reason token for events and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            RouteRefusal::NoRoute => "no_route",
            RouteRefusal::NotInTargets => "not_in_targets",
            RouteRefusal::SpecialAddress => "special_address",
            RouteRefusal::PrivateUnderExit => "private_under_exit",
        }
    }
}

impl fmt::Display for RouteRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a host name target was matched, which decides the address rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMatch {
    /// A host name pattern of a matching route covers the name.
    Pattern,
    /// The route only names ranges, so the resolved address decides.
    Resolution,
}

/// The matching routes of the router, already filtered by source and port.
type MatchedTargets<'a> = Vec<&'a [RouteTarget]>;

fn collect_in<'a>(
    routes: &'a [RouteIn],
    src: NodeId,
    proto: Proto,
    port: u16,
) -> MatchedTargets<'a> {
    routes
        .iter()
        .filter(|route| route.admits(src, proto, port))
        .map(|route| route.targets.as_slice())
        .collect()
}

fn collect_out<'a>(
    routes: &'a [RouteOut],
    via: NodeId,
    proto: Proto,
    port: u16,
) -> MatchedTargets<'a> {
    routes
        .iter()
        .filter(|route| route.served_by(via) && route.admits(proto, port))
        .map(|route| route.targets.as_slice())
        .collect()
}

fn any_covers_ip(matched: &MatchedTargets<'_>, ip: Ipv4Addr) -> bool {
    matched
        .iter()
        .any(|targets| targets.iter().any(|target| target.contains_ip(ip)))
}

fn any_explicitly_names(matched: &MatchedTargets<'_>, ip: Ipv4Addr, ranges: &[Ipv4Cidr]) -> bool {
    matched
        .iter()
        .any(|targets| explicitly_names(targets, ip, ranges))
}

fn explicitly_names(targets: &[RouteTarget], ip: Ipv4Addr, ranges: &[Ipv4Cidr]) -> bool {
    targets.iter().any(|target| match target {
        RouteTarget::Ip(addr) => *addr == ip,
        RouteTarget::Cidr(cidr) => {
            ranges.iter().any(|range| range_covers(range, cidr)) && cidr.contains(ip)
        }
        RouteTarget::Host(_) => false,
    })
}

/// Check one address target: checks 2, 4 and 5 of the router, and check 1
/// through the source and port filter.
pub fn check_ip_target(
    routes: &[RouteIn],
    src: NodeId,
    ip: Ipv4Addr,
    proto: Proto,
    port: u16,
) -> Result<(), RouteRefusal> {
    check_ip_against(&collect_in(routes, src, proto, port), ip)
}

/// Check one address target against the routes this node may dial through.
///
/// The source node performs the same checks before it sends a request, so a
/// mistake is a local error instead of a round trip; the router repeats them
/// because the source is not the authority.
pub fn check_ip_dial(
    routes: &[RouteOut],
    via: NodeId,
    ip: Ipv4Addr,
    proto: Proto,
    port: u16,
) -> Result<(), RouteRefusal> {
    check_ip_against(&collect_out(routes, via, proto, port), ip)
}

fn check_ip_against(matched: &MatchedTargets<'_>, ip: Ipv4Addr) -> Result<(), RouteRefusal> {
    if matched.is_empty() {
        return Err(RouteRefusal::NoRoute);
    }
    if any_explicitly_names(matched, ip, SPECIAL_RANGES) {
        return Ok(());
    }
    if is_special(ip) {
        if any_covers_ip(matched, ip) {
            return Err(RouteRefusal::SpecialAddress);
        }
        return Err(RouteRefusal::NotInTargets);
    }
    if is_private(ip) && !any_explicitly_names(matched, ip, PRIVATE_RANGES) {
        let mut covered_by_exit = false;
        for targets in matched {
            if targets.iter().any(|target| target.contains_ip(ip)) {
                if is_exit_route(targets) {
                    covered_by_exit = true;
                } else {
                    return Ok(());
                }
            }
        }
        if covered_by_exit {
            return Err(RouteRefusal::PrivateUnderExit);
        }
        return Err(RouteRefusal::NotInTargets);
    }
    if any_covers_ip(matched, ip) {
        Ok(())
    } else {
        Err(RouteRefusal::NotInTargets)
    }
}

/// Check a host name target: check 2, with the resolution rules left to the
/// caller because only it may resolve the name (and only once).
pub fn check_host_target(
    routes: &[RouteIn],
    src: NodeId,
    host: &HostPattern,
    proto: Proto,
    port: u16,
) -> Result<HostMatch, RouteRefusal> {
    check_host_against(&collect_in(routes, src, proto, port), host)
}

/// The source node's check of a host name target before it sends a request.
pub fn check_host_dial(
    routes: &[RouteOut],
    via: NodeId,
    host: &HostPattern,
    proto: Proto,
    port: u16,
) -> Result<HostMatch, RouteRefusal> {
    check_host_against(&collect_out(routes, via, proto, port), host)
}

fn check_host_against(
    matched: &MatchedTargets<'_>,
    host: &HostPattern,
) -> Result<HostMatch, RouteRefusal> {
    if matched.is_empty() {
        return Err(RouteRefusal::NoRoute);
    }
    for targets in matched {
        for target in *targets {
            if let RouteTarget::Host(pattern) = target {
                if pattern.matches(host.as_str()) {
                    return Ok(HostMatch::Pattern);
                }
            }
        }
    }
    // A range target can only be checked after resolution: the name has to be
    // resolved into an address the range contains.
    if matched.iter().any(|targets| {
        targets
            .iter()
            .any(|target| matches!(target, RouteTarget::Cidr(_)))
    }) {
        return Ok(HostMatch::Resolution);
    }
    Err(RouteRefusal::NotInTargets)
}

/// Apply the address rules to one address a host name resolved to.
///
/// The caller resolves once, then calls this for every address it got and
/// connects to the first one that passes.
pub fn check_resolved_address(
    routes: &[RouteIn],
    src: NodeId,
    ip: Ipv4Addr,
    proto: Proto,
    port: u16,
    matched: HostMatch,
) -> Result<(), RouteRefusal> {
    check_resolved_against(&collect_in(routes, src, proto, port), ip, matched)
}

fn check_resolved_against(
    matched: &MatchedTargets<'_>,
    ip: Ipv4Addr,
    matched_kind: HostMatch,
) -> Result<(), RouteRefusal> {
    if matched.is_empty() {
        return Err(RouteRefusal::NoRoute);
    }
    match matched_kind {
        // No route named the host, so the address has to pass exactly what the
        // same address written as a literal has to pass.
        HostMatch::Resolution => check_ip_against(matched, ip),
        HostMatch::Pattern
            if is_special(ip) && !any_explicitly_names(matched, ip, SPECIAL_RANGES) =>
        {
            Err(RouteRefusal::SpecialAddress)
        }
        HostMatch::Pattern => Ok(()),
    }
}

/// True when the resolved address falls in a range some matching route names.
pub fn resolved_in_range(
    routes: &[RouteIn],
    src: NodeId,
    ip: Ipv4Addr,
    proto: Proto,
    port: u16,
) -> bool {
    any_covers_ip(&collect_in(routes, src, proto, port), ip)
}

fn collect_in_icmp<'a>(routes: &'a [RouteIn], src: NodeId) -> MatchedTargets<'a> {
    routes
        .iter()
        .filter(|route| route.admits_icmp(src))
        .map(|route| route.targets.as_slice())
        .collect()
}

fn collect_out_icmp<'a>(routes: &'a [RouteOut], via: NodeId) -> MatchedTargets<'a> {
    routes
        .iter()
        .filter(|route| route.served_by(via) && route.admits_icmp())
        .map(|route| route.targets.as_slice())
        .collect()
}

/// Checks whether a router may send an ICMP echo to `ip` on behalf of `src`.
pub fn check_ip_icmp_target(
    routes: &[RouteIn],
    src: NodeId,
    ip: Ipv4Addr,
) -> Result<(), RouteRefusal> {
    check_ip_against(&collect_in_icmp(routes, src), ip)
}

/// Checks whether a source node may send an ICMP echo to `ip` through `via`.
pub fn check_ip_icmp_dial(
    routes: &[RouteOut],
    via: NodeId,
    ip: Ipv4Addr,
) -> Result<(), RouteRefusal> {
    check_ip_against(&collect_out_icmp(routes, via), ip)
}

/// Checks whether a router may send an ICMP echo to `host` on behalf of `src`.
pub fn check_host_icmp_target(
    routes: &[RouteIn],
    src: NodeId,
    host: &HostPattern,
) -> Result<HostMatch, RouteRefusal> {
    check_host_against(&collect_in_icmp(routes, src), host)
}

/// Checks whether a source node may send an ICMP echo to `host` through `via`.
pub fn check_host_icmp_dial(
    routes: &[RouteOut],
    via: NodeId,
    host: &HostPattern,
) -> Result<HostMatch, RouteRefusal> {
    check_host_against(&collect_out_icmp(routes, via), host)
}

/// Applies the address rules to one address a host name resolved to for ICMP.
pub fn check_resolved_icmp_address(
    routes: &[RouteIn],
    src: NodeId,
    ip: Ipv4Addr,
    matched: HostMatch,
) -> Result<(), RouteRefusal> {
    check_resolved_against(&collect_in_icmp(routes, src), ip, matched)
}

/// True when the resolved address falls in a range some ICMP-enabled route names.
pub fn resolved_icmp_in_range(routes: &[RouteIn], src: NodeId, ip: Ipv4Addr) -> bool {
    any_covers_ip(&collect_in_icmp(routes, src), ip)
}

/// True when the existing targets cover every wanted target.
///
/// The control plane uses it to decide whether a changed route widens what was
/// allowed before.
pub fn targets_cover(existing: &[RouteTarget], wanted: &[RouteTarget]) -> bool {
    wanted
        .iter()
        .all(|wanted| existing.iter().any(|known| known.covers(wanted)))
}

/// Transport kind of an outside IPv4 flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowKind {
    /// TCP connection to `port`.
    Tcp(u16),
    /// UDP association to `port`.
    Udp(u16),
    /// ICMP echo request.
    Icmp,
}

/// How an outside IPv4 destination is routed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutsideRoute {
    /// Covered by a narrower (non-default) route. Carries only that route's
    /// own routers, stays open across exit changes, and does not fall back to
    /// the default route's routers.
    Specific(Vec<NodeId>),
    /// Default-route (`0.0.0.0/0`) traffic, which closes when the exit choice
    /// changes: the chosen router alone, or every exit router in turn when
    /// none is chosen.
    Exit(Vec<NodeId>),
}

impl OutsideRoute {
    /// Ordered router candidates for this flow.
    pub fn routers(&self) -> &[NodeId] {
        match self {
            Self::Specific(routers) | Self::Exit(routers) => routers,
        }
    }

    /// True when this flow uses the default exit route.
    pub fn is_exit(&self) -> bool {
        matches!(self, Self::Exit(_))
    }
}

/// True when `route` advertises the default `0.0.0.0/0` target.
pub fn is_default_route(route: &RouteOut) -> bool {
    route
        .targets
        .iter()
        .any(|target| matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
}

fn narrowed_route(route: &RouteOut) -> Option<RouteOut> {
    let targets: Vec<RouteTarget> = route
        .targets
        .iter()
        .filter(|target| !matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
        .cloned()
        .collect();
    if targets.is_empty() {
        return None;
    }
    let mut narrowed = route.clone();
    narrowed.targets = targets;
    Some(narrowed)
}

fn route_allows_outside(
    route: &RouteOut,
    router: NodeId,
    address: Ipv4Addr,
    kind: FlowKind,
) -> bool {
    let one = std::slice::from_ref(route);
    match kind {
        FlowKind::Tcp(port) => check_ip_dial(one, router, address, Proto::Tcp, port).is_ok(),
        FlowKind::Udp(port) => check_ip_dial(one, router, address, Proto::Udp, port).is_ok(),
        FlowKind::Icmp => check_ip_icmp_dial(one, router, address).is_ok(),
    }
}

/// Decides once per flow how an outside IPv4 destination is routed.
///
/// A narrower (non-default) route takes precedence when it allows the flow's
/// protocol and port, and carries only its own routers so it never fails over
/// to a default route's routers. Two such routes through different routers may
/// lead to different private networks that use the same addresses, so the flow
/// is refused instead of guessing. Every exit router reaches the same
/// internet, so with no exit chosen the default routes' routers are tried in
/// the order the network lists them. With an exit chosen, the flow uses only
/// that router (failing closed if unavailable or disallowed).
pub fn decide_outside_route(
    map: Option<&crate::netmap::Netmap>,
    routes: &[RouteOut],
    address: Ipv4Addr,
    kind: FlowKind,
    pinned: Option<NodeId>,
) -> Option<OutsideRoute> {
    let mut specific_primary: Option<NodeId> = None;
    let mut specific_routers: Vec<NodeId> = Vec::new();
    for route in routes {
        let Some(narrowed) = narrowed_route(route) else {
            continue;
        };
        if !route_allows_outside(&narrowed, narrowed.via, address, kind) {
            continue;
        }
        if specific_primary.is_some_and(|via| via != narrowed.via) {
            return None;
        }
        specific_primary = Some(narrowed.via);
        for router in narrowed.routers() {
            if !specific_routers.contains(&router) {
                specific_routers.push(router);
            }
        }
    }
    if specific_primary.is_some() {
        return Some(OutsideRoute::Specific(specific_routers));
    }

    let mut exits: Vec<NodeId> = Vec::new();
    for route in routes.iter().filter(|route| is_default_route(route)) {
        for router in route.routers() {
            if !exits.contains(&router) && route_allows_outside(route, router, address, kind) {
                exits.push(router);
            }
        }
    }
    if let Some(key) = pinned {
        let online = map
            .and_then(|map| map.peers.iter().find(|peer| peer.key == key))
            .is_some_and(|peer| peer.online && !peer.paused);
        exits.retain(|router| online && *router == key);
    }
    (!exits.is_empty()).then_some(OutsideRoute::Exit(exits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PortSpec;

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn parse_targets(items: &[&str]) -> Vec<RouteTarget> {
        items
            .iter()
            .map(|text| RouteTarget::parse(text).unwrap())
            .collect()
    }

    fn route_in(name: &str, src: u8, targets: &[&str], ports: &[&str]) -> RouteIn {
        RouteIn {
            name: name.to_owned(),
            src: vec![key(src)],
            targets: parse_targets(targets),
            ports: AllowList::canonicalise(
                ports
                    .iter()
                    .map(|text| PortSpec::parse(text).unwrap())
                    .collect(),
            ),
        }
    }

    #[test]
    fn targets_parse_and_match_their_forms() {
        let ip = RouteTarget::parse("10.20.0.5").unwrap();
        assert_eq!(ip, RouteTarget::Ip(Ipv4Addr::new(10, 20, 0, 5)));
        assert!(ip.contains_ip(Ipv4Addr::new(10, 20, 0, 5)));
        assert!(!ip.contains_ip(Ipv4Addr::new(10, 20, 0, 6)));

        let cidr = RouteTarget::parse("10.20.0.0/24").unwrap();
        assert!(cidr.contains_ip(Ipv4Addr::new(10, 20, 0, 200)));
        assert!(!cidr.contains_ip(Ipv4Addr::new(10, 20, 1, 1)));

        let host = RouteTarget::parse("*.corp.internal").unwrap();
        assert_eq!(host.to_string(), "*.corp.internal");
        assert!(host.covers(&RouteTarget::parse("*.db.corp.internal").unwrap()));
        assert!(host.covers(&RouteTarget::parse("db.corp.internal").unwrap()));
        assert!(!host.covers(&RouteTarget::parse("corp.internal").unwrap()));
        assert!(!host.covers(&RouteTarget::parse("*.other.internal").unwrap()));
    }

    #[test]
    fn target_parsing_rejects_ambiguous_and_invalid_forms() {
        for bad in [
            "",
            "10.0.0.999",
            "10.0.0.0/33",
            "10.0.0.5/24",
            "a..b",
            "-a.b",
            "a.b-",
            "*.a.*.b",
            "a.*.b",
            "*",
            "*.corp/internal",
        ] {
            assert!(RouteTarget::parse(bad).is_err(), "{bad} must be rejected");
        }
        // Text made only of digits and dots is an address typo, not a name.
        assert_eq!(
            RouteTarget::parse("10.0.0").unwrap_err(),
            RouteTargetError::Address
        );
    }

    #[test]
    fn host_patterns_normalise_case_and_match_below_the_suffix() {
        let pattern = HostPattern::parse("Corp.Internal").unwrap();
        assert_eq!(pattern.as_str(), "corp.internal");
        assert!(pattern.matches("CORP.internal"));
        assert!(!pattern.matches("x.corp.internal"));
        let wildcard = HostPattern::parse("*.Corp.Internal").unwrap();
        assert!(wildcard.matches("db.corp.internal"));
        assert!(wildcard.matches("a.b.corp.internal"));
        assert!(!wildcard.matches("corp.internal"));
        assert!(!wildcard.matches("notcorp.internal"));
    }

    #[test]
    fn via_targets_carry_addresses_and_names_only() {
        assert_eq!(
            ViaTarget::parse_text("10.0.0.1").unwrap(),
            ViaTarget::Ip(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            ViaTarget::parse_text("db.corp.internal")
                .unwrap()
                .to_string(),
            "db.corp.internal"
        );
        assert!(ViaTarget::parse_text("*.corp.internal").is_err());
        assert!(ViaTarget::parse_text("10.0.0.0/24").is_err());
        assert!(ViaTarget::parse_wire(&[0xff, 0xfe]).is_err());
        assert!(ViaTarget::parse_wire(&[b'a', 0x00]).is_err());
        assert!(ViaTarget::parse_wire(&[]).is_err());
        let long = vec![b'a'; MAX_VIA_TARGET_LEN + 1];
        assert!(ViaTarget::parse_wire(&long).is_err());
        assert_eq!(
            ViaTarget::parse_wire(b"10.0.0.1").unwrap(),
            ViaTarget::Ip(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn address_classes_cover_the_documented_ranges() {
        for ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(100, 64, 1, 1),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            assert!(is_special(ip), "{ip} must be special");
        }
        for ip in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(100, 64, 0, 1),
        ] {
            assert!(is_private(ip), "{ip} must be private");
        }
        assert!(!is_private(Ipv4Addr::new(203, 0, 113, 9)));
        assert!(!is_special(Ipv4Addr::new(203, 0, 113, 9)));
        assert!(is_shared_address_space(Ipv4Addr::new(100, 64, 0, 7)));
    }

    #[test]
    fn ip_checks_follow_targets_special_addresses_and_exit_routes() {
        let src = key(1);
        let route = route_in("crm", 1, &["10.20.0.0/24", "10.30.0.5"], &["tcp:5432"]);
        let routes = vec![route];
        assert_eq!(
            check_ip_target(&routes, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 5432),
            Ok(())
        );
        assert_eq!(
            check_ip_target(&routes, src, Ipv4Addr::new(10, 21, 0, 5), Proto::Tcp, 5432),
            Err(RouteRefusal::NotInTargets)
        );
        // Port and source are the first check.
        assert_eq!(
            check_ip_target(&routes, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 22),
            Err(RouteRefusal::NoRoute)
        );
        assert_eq!(
            check_ip_target(
                &routes,
                key(2),
                Ipv4Addr::new(10, 20, 0, 5),
                Proto::Tcp,
                5432
            ),
            Err(RouteRefusal::NoRoute)
        );
        // A wide target never makes a special address reachable.
        let exit = vec![route_in("exit", 1, &["0.0.0.0/0"], &["*"])];
        assert_eq!(
            check_ip_target(&exit, src, Ipv4Addr::new(127, 0, 0, 1), Proto::Tcp, 80),
            Err(RouteRefusal::SpecialAddress)
        );
        assert_eq!(
            check_ip_target(
                &exit,
                src,
                Ipv4Addr::new(169, 254, 169, 254),
                Proto::Tcp,
                80
            ),
            Err(RouteRefusal::SpecialAddress)
        );
        // An explicit range inside the special range is allowed.
        let loopback = vec![route_in("local", 1, &["127.0.0.0/8"], &["*"])];
        assert_eq!(
            check_ip_target(&loopback, src, Ipv4Addr::new(127, 0, 0, 1), Proto::Tcp, 80),
            Ok(())
        );
        // Private targets: fine through a specific route, refused under exit.
        assert_eq!(
            check_ip_target(&exit, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 80),
            Err(RouteRefusal::PrivateUnderExit)
        );
        assert_eq!(
            check_ip_target(&exit, src, Ipv4Addr::new(203, 0, 113, 9), Proto::Tcp, 80),
            Ok(())
        );
        // Another route that names the private range lifts the exit refusal.
        let both = vec![
            route_in("exit", 1, &["0.0.0.0/0"], &["*"]),
            route_in("crm", 1, &["10.20.0.0/16"], &["tcp:5432"]),
        ];
        assert_eq!(
            check_ip_target(&both, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 5432),
            Ok(())
        );
        assert_eq!(
            check_ip_target(&both, src, Ipv4Addr::new(10, 21, 0, 5), Proto::Tcp, 5432),
            Err(RouteRefusal::PrivateUnderExit)
        );
    }

    #[test]
    fn host_checks_match_patterns_and_leave_ranges_to_resolution() {
        let src = key(1);
        let routes = vec![route_in("crm", 1, &["*.corp.internal"], &["tcp:5432"])];
        let name = HostPattern::parse("db.corp.internal").unwrap();
        assert_eq!(
            check_host_target(&routes, src, &name, Proto::Tcp, 5432),
            Ok(HostMatch::Pattern)
        );
        let other = HostPattern::parse("db.example").unwrap();
        assert_eq!(
            check_host_target(&routes, src, &other, Proto::Tcp, 5432),
            Err(RouteRefusal::NotInTargets)
        );
        let by_range = vec![route_in("crm", 1, &["10.20.0.0/24"], &["tcp:5432"])];
        assert_eq!(
            check_host_target(&by_range, src, &other, Proto::Tcp, 5432),
            Ok(HostMatch::Resolution)
        );
        // A matched name that resolves to a special address is refused; one that
        // resolves to the customer's private address is fine.
        assert_eq!(
            check_resolved_address(
                &routes,
                src,
                Ipv4Addr::new(169, 254, 169, 254),
                Proto::Tcp,
                5432,
                HostMatch::Pattern
            ),
            Err(RouteRefusal::SpecialAddress)
        );
        assert_eq!(
            check_resolved_address(
                &routes,
                src,
                Ipv4Addr::new(10, 20, 0, 5),
                Proto::Tcp,
                5432,
                HostMatch::Pattern
            ),
            Ok(())
        );
        let exit = vec![route_in("exit", 1, &["0.0.0.0/0"], &["*"])];
        assert_eq!(
            check_resolved_address(
                &exit,
                src,
                Ipv4Addr::new(10, 20, 0, 5),
                Proto::Tcp,
                80,
                HostMatch::Resolution
            ),
            Err(RouteRefusal::PrivateUnderExit)
        );
        // A second route for the same port that has nothing to do with the
        // address does not lift the refusal; one that covers it does.
        for (second, answer) in [
            ("203.0.113.0/24", Err(RouteRefusal::PrivateUnderExit)),
            ("10.20.0.0/24", Ok(())),
        ] {
            let both = vec![
                route_in("exit", 1, &["0.0.0.0/0"], &["*"]),
                route_in("other", 1, &[second], &["tcp:80"]),
            ];
            let ip = Ipv4Addr::new(10, 20, 0, 5);
            assert_eq!(
                check_resolved_address(&both, src, ip, Proto::Tcp, 80, HostMatch::Resolution),
                answer,
                "{second}"
            );
            assert_eq!(
                check_ip_target(&both, src, ip, Proto::Tcp, 80),
                answer,
                "{second}"
            );
        }
        assert!(resolved_in_range(
            &exit,
            src,
            Ipv4Addr::new(10, 20, 0, 5),
            Proto::Tcp,
            80
        ));
    }

    #[test]
    fn compiled_routes_validate_and_reject_unknown_via_and_bad_order() {
        let peer = key(2);
        let route = RouteOut {
            name: "crm".to_owned(),
            via: peer,
            targets: parse_targets(&["10.20.0.0/24", "*.corp.internal"]),
            ports: AllowList::canonicalise(vec![PortSpec::tcp(5432)]),
            standby: Vec::new(),
        };
        route.validate_against(&[peer]).unwrap();
        // Standby routers must be visible, distinct and few.
        let standby = key(3);
        let mut backed = route.clone();
        backed.standby = vec![standby];
        backed.validate_against(&[peer, standby]).unwrap();
        assert_eq!(
            backed.routers().collect::<Vec<_>>(),
            vec![peer, standby],
            "the preferred router comes first"
        );
        assert!(backed.served_by(standby) && !route.served_by(standby));
        assert!(matches!(
            backed.validate_against(&[peer]),
            Err(RouteError::UnknownVia { .. })
        ));
        backed.standby = vec![peer];
        assert!(matches!(
            backed.validate_against(&[peer]),
            Err(RouteError::Standby { .. })
        ));
        backed.standby = (10..18).map(key).collect();
        let mut visible: Vec<NodeId> = backed.standby.clone();
        visible.push(peer);
        assert!(matches!(
            backed.validate_against(&visible),
            Err(RouteError::Standby { .. })
        ));
        // A map without the member parses as before, and the member is left
        // out again when it is empty.
        let text = serde_json::to_string(&route).unwrap();
        assert!(!text.contains("standby"));
        let mut one = route.clone();
        one.standby = vec![standby];
        let text = serde_json::to_string(&one).unwrap();
        assert_eq!(serde_json::from_str::<RouteOut>(&text).unwrap(), one);
        let mut bad = route.clone();
        bad.name = "Bad".to_owned();
        assert_eq!(bad.validate_against(&[peer]), Err(RouteError::Name));
        let mut bad = route.clone();
        bad.via = key(3);
        assert_eq!(
            bad.validate_against(&[peer]),
            Err(RouteError::UnknownVia {
                name: "crm".to_owned()
            })
        );
        let mut bad = route.clone();
        bad.targets.reverse();
        assert_eq!(
            bad.validate_against(&[peer]),
            Err(RouteError::TargetsNotSorted)
        );
        let mut bad = route.clone();
        bad.ports = AllowList::empty();
        assert_eq!(
            bad.validate_against(&[peer]),
            Err(RouteError::EmptyPorts {
                name: "crm".to_owned()
            })
        );
        let route_in = RouteIn {
            name: "crm".to_owned(),
            src: vec![key(1), key(2)],
            targets: route.targets.clone(),
            ports: route.ports.clone(),
        };
        route_in.validate().unwrap();
        let mut bad = route_in.clone();
        bad.src = vec![key(2), key(1)];
        assert_eq!(bad.validate(), Err(RouteError::SourcesNotSorted));
        let list = vec![
            route.clone(),
            RouteOut {
                name: "aaa".to_owned(),
                ..route
            },
        ];
        assert_eq!(
            validate_route_list(&list, 8),
            Err(RouteError::RoutesNotSorted)
        );
    }

    #[test]
    fn half_space_routes_count_as_exit_routes() {
        let src = key(1);
        // Two /1 prefixes together cover the whole IPv4 space; a lone /1 already
        // contains every RFC1918 range. Both are exit routes, so a private
        // address under them must be refused even though no target is 0.0.0.0/0.
        let split = vec![
            route_in("half-a", 1, &["0.0.0.0/1"], &["*"]),
            route_in("half-b", 1, &["128.0.0.0/1"], &["*"]),
        ];
        assert!(is_exit_route(&split[0].targets));
        assert!(is_exit_route(&split[1].targets));
        assert_eq!(
            check_ip_target(&split, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 80),
            Err(RouteRefusal::PrivateUnderExit)
        );
        let one = [route_in("half", 1, &["0.0.0.0/1"], &["*"])];
        assert!(is_exit_route(&one[0].targets));
        assert_eq!(
            check_ip_target(&one, src, Ipv4Addr::new(10, 20, 0, 5), Proto::Tcp, 80),
            Err(RouteRefusal::PrivateUnderExit)
        );
        // A route below half the space is not an exit route: one /2 prefix
        // covers a quarter of the addresses.
        let narrow = [route_in("narrow", 1, &["0.0.0.0/2"], &["*"])];
        assert!(!is_exit_route(&narrow[0].targets));
    }

    #[test]
    fn decide_outside_route_handles_auto_precedence_ambiguity_and_pinning() {
        let gw_a = key(1);
        let gw_b = key(2);
        let corp_gw = key(3);
        let other_corp_gw = key(4);

        let route_out =
            |name: &str, via: NodeId, standby: Vec<NodeId>, targets: &[&str], ports: &[&str]| {
                RouteOut {
                    name: name.to_owned(),
                    via,
                    standby,
                    targets: parse_targets(targets),
                    ports: AllowList::parse(
                        ports.iter().map(|p| PortSpec::parse(p).unwrap()).collect(),
                    )
                    .unwrap(),
                }
            };

        let routes = vec![
            route_out(
                "exit-a",
                gw_a,
                vec![],
                &["0.0.0.0/0"],
                &["tcp:443", "udp:53", "icmp"],
            ),
            route_out(
                "exit-b",
                gw_b,
                vec![],
                &["0.0.0.0/0"],
                &["tcp:443", "udp:53", "icmp"],
            ),
            route_out("corp", corp_gw, vec![], &["10.20.0.0/16"], &["tcp:5432"]),
            route_out(
                "public-override",
                corp_gw,
                vec![],
                &["198.51.100.0/24"],
                &["tcp:443"],
            ),
        ];

        let public = Ipv4Addr::new(1, 1, 1, 1);
        let corp = Ipv4Addr::new(10, 20, 1, 5);
        let override_ip = Ipv4Addr::new(198, 51, 100, 10);

        // Automatic mode: multiple 0.0.0.0/0 routes try routers in policy order.
        assert_eq!(
            decide_outside_route(None, &routes, public, FlowKind::Tcp(443), None),
            Some(OutsideRoute::Exit(vec![gw_a, gw_b]))
        );
        // Automatic mode: narrower route wins over 0.0.0.0/0 without failover to exit routers.
        assert_eq!(
            decide_outside_route(None, &routes, override_ip, FlowKind::Tcp(443), None),
            Some(OutsideRoute::Specific(vec![corp_gw]))
        );
        assert_eq!(
            decide_outside_route(None, &routes, corp, FlowKind::Tcp(5432), None),
            Some(OutsideRoute::Specific(vec![corp_gw]))
        );
        // Overlapping narrower routes through different routers remain ambiguous (None).
        let mut ambiguous_routes = routes.clone();
        ambiguous_routes.push(route_out(
            "corp-dup",
            other_corp_gw,
            vec![],
            &["10.20.1.0/24"],
            &["tcp:5432"],
        ));
        assert_eq!(
            decide_outside_route(None, &ambiguous_routes, corp, FlowKind::Tcp(5432), None),
            None
        );
    }
}
