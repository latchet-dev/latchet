//! Policy documents: selectors, port specifications and validation.
//!
//! The policy is authored by a human, validated on the admin side and compiled
//! by the control plane into the per-node allow lists carried in the network
//! map. This module owns the shape of the document and the small, deterministic
//! matching primitives that both sides must agree on. The engine that walks the
//! rules, runs the self tests and computes reachability sets lives with the
//! control plane.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserializer, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize, Serializer};

use crate::identity::{NodeName, Tag};
use crate::ip::Ipv4Cidr;
use crate::limits::{
    MAX_INGRESS_CIDRS, MAX_INGRESS_ENDPOINTS, MAX_INGRESS_PER_GATEWAY, MAX_POLICY_FILE_BYTES,
    MAX_POLICY_RULES, MAX_POLICY_TESTS, MAX_PORTS_PER_RULE, MAX_ROUTES, MAX_ROUTE_ROUTERS,
    MAX_ROUTE_SOURCES, MAX_ROUTE_TARGETS, MAX_SELECTORS_PER_RULE,
};
use crate::routes::RouteTarget;

/// Smallest port a public ingress endpoint may listen on by default.
pub const DEFAULT_INGRESS_PORT_MIN: u16 = 1024;
/// Largest port a public ingress endpoint may listen on by default.
pub const DEFAULT_INGRESS_PORT_MAX: u16 = 65535;

/// A transport protocol carried by the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// Transmission control protocol.
    Tcp,
    /// User datagram protocol.
    Udp,
}

impl Proto {
    /// The lower-case wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }

    /// Parses the wire string.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            _ => None,
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Proto {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Proto {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ProtoVisitor;

        impl Visitor<'_> for ProtoVisitor {
            type Value = Proto;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("tcp or udp")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Proto, E> {
                Proto::parse(value).ok_or_else(|| E::custom("protocol must be tcp or udp"))
            }
        }

        deserializer.deserialize_str(ProtoVisitor)
    }
}

/// A port specification: one port, a range, ICMP, or every TCP/UDP port.
///
/// The text form is the only form accepted in policy files and network maps:
/// "tcp:5432", "udp:53", "tcp:8000-8100", "icmp" or "*". Port 0 and inverted
/// ranges are rejected. "*" covers every TCP and UDP port and does not imply
/// ICMP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PortSpec {
    /// Every TCP and UDP port (does not include ICMP).
    Any,
    /// A TCP port or a closed TCP port range.
    Tcp {
        /// Inclusive lower bound.
        lo: u16,
        /// Inclusive upper bound.
        hi: u16,
    },
    /// A UDP port or a closed UDP port range.
    Udp {
        /// Inclusive lower bound.
        lo: u16,
        /// Inclusive upper bound.
        hi: u16,
    },
    /// ICMP echo on a route.
    Icmp,
}

impl PortSpec {
    /// A single TCP port.
    pub const fn tcp(port: u16) -> Self {
        PortSpec::Tcp { lo: port, hi: port }
    }

    /// A single UDP port.
    pub const fn udp(port: u16) -> Self {
        PortSpec::Udp { lo: port, hi: port }
    }

    /// A TCP range. Returns None for port 0 or an inverted range.
    pub fn tcp_range(lo: u16, hi: u16) -> Option<Self> {
        valid_range(lo, hi).then_some(PortSpec::Tcp { lo, hi })
    }

    /// A UDP range. Returns None for port 0 or an inverted range.
    pub fn udp_range(lo: u16, hi: u16) -> Option<Self> {
        valid_range(lo, hi).then_some(PortSpec::Udp { lo, hi })
    }

    /// Parses one of the documented text forms.
    pub fn parse(text: &str) -> Result<Self, PortSpecError> {
        if text == "*" {
            return Ok(PortSpec::Any);
        }
        if text == "icmp" {
            return Ok(PortSpec::Icmp);
        }
        let (proto, rest) = text.split_once(':').ok_or(PortSpecError::Syntax)?;
        let proto = Proto::parse(proto).ok_or(PortSpecError::UnknownProto)?;
        let (lo, hi) = match rest.split_once('-') {
            Some((lo, hi)) => (parse_port(lo)?, parse_port(hi)?),
            None => {
                let port = parse_port(rest)?;
                (port, port)
            }
        };
        if lo > hi {
            return Err(PortSpecError::InvertedRange);
        }
        Ok(match proto {
            Proto::Tcp => PortSpec::Tcp { lo, hi },
            Proto::Udp => PortSpec::Udp { lo, hi },
        })
    }

    /// The protocol, or None for the wildcard or ICMP.
    pub const fn proto(self) -> Option<Proto> {
        match self {
            PortSpec::Any | PortSpec::Icmp => None,
            PortSpec::Tcp { .. } => Some(Proto::Tcp),
            PortSpec::Udp { .. } => Some(Proto::Udp),
        }
    }

    /// The inclusive range, or None for the wildcard or ICMP.
    pub const fn range(self) -> Option<(u16, u16)> {
        match self {
            PortSpec::Any | PortSpec::Icmp => None,
            PortSpec::Tcp { lo, hi } | PortSpec::Udp { lo, hi } => Some((lo, hi)),
        }
    }

    /// True when this specification covers the given port of the given protocol.
    pub fn allows(self, proto: Proto, port: u16) -> bool {
        match self {
            PortSpec::Any => true,
            PortSpec::Tcp { lo, hi } => proto == Proto::Tcp && (lo..=hi).contains(&port),
            PortSpec::Udp { lo, hi } => proto == Proto::Udp && (lo..=hi).contains(&port),
            PortSpec::Icmp => false,
        }
    }

    /// True when this specification explicitly allows ICMP echo.
    ///
    /// Outbound ICMP is default-deny, so the wildcard `*` does not allow it.
    pub const fn allows_icmp(self) -> bool {
        matches!(self, PortSpec::Icmp)
    }

    /// True when the specification is in range: a wildcard, ICMP, or a non-empty
    /// range with the lower bound at least one.
    pub fn is_valid(self) -> bool {
        match self {
            PortSpec::Any | PortSpec::Icmp => true,
            PortSpec::Tcp { lo, hi } | PortSpec::Udp { lo, hi } => lo >= 1 && lo <= hi,
        }
    }

    /// True when this specification names exactly one port.
    pub fn is_single_port(self) -> bool {
        matches!(self, PortSpec::Tcp { .. } | PortSpec::Udp { .. }) && {
            let (lo, hi) = self.range().unwrap_or((0, 0));
            lo == hi
        }
    }
}

fn valid_range(lo: u16, hi: u16) -> bool {
    lo != 0 && lo <= hi
}

fn parse_port(text: &str) -> Result<u16, PortSpecError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PortSpecError::Syntax);
    }
    // A leading zero would give one port two spellings, so it is outside the
    // text form.
    if text.len() > 1 && text.starts_with('0') {
        return Err(PortSpecError::Syntax);
    }
    let port: u32 = text.parse().map_err(|_| PortSpecError::Syntax)?;
    if port == 0 || port > u16::MAX as u32 {
        return Err(PortSpecError::PortOutOfRange);
    }
    Ok(port as u16)
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortSpec::Any => f.write_str("*"),
            PortSpec::Icmp => f.write_str("icmp"),
            PortSpec::Tcp { lo, hi } | PortSpec::Udp { lo, hi } => {
                let proto = if matches!(self, PortSpec::Tcp { .. }) {
                    "tcp"
                } else {
                    "udp"
                };
                if lo == hi {
                    write!(f, "{proto}:{lo}")
                } else {
                    write!(f, "{proto}:{lo}-{hi}")
                }
            }
        }
    }
}

impl FromStr for PortSpec {
    type Err = PortSpecError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        PortSpec::parse(s)
    }
}

impl Serialize for PortSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PortVisitor;

        impl Visitor<'_> for PortVisitor {
            type Value = PortSpec;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a port specification such as tcp:5432 or *")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<PortSpec, E> {
                PortSpec::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(PortVisitor)
    }
}

/// Why a port specification was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PortSpecError {
    /// The text does not have the proto:port or proto:lo-hi shape.
    #[error("port specification must look like tcp:5432, tcp:8000-8100, udp:53 or *")]
    Syntax,
    /// The protocol part is not tcp or udp.
    #[error("port specification protocol must be tcp or udp")]
    UnknownProto,
    /// A bound is zero or above 65535.
    #[error("port must be between 1 and 65535")]
    PortOutOfRange,
    /// The lower bound is above the upper bound.
    #[error("port range lower bound is above its upper bound")]
    InvertedRange,
}

/// A selector names the nodes a rule applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Selector {
    /// Every node.
    Any,
    /// Every node carrying a tag.
    Tag(Tag),
    /// One named node.
    Node(NodeName),
    /// One node of another network that is shared into this one.
    ///
    /// Valid only as the destination of a rule or a test, because a shared
    /// node never opens connections into this network. The other selectors
    /// never match a shared node.
    Shared(NodeName),
}

impl Selector {
    /// Parses "*", "tag:name", "node:name" or "shared:name".
    pub fn parse(text: &str) -> Result<Self, SelectorError> {
        if text == "*" {
            return Ok(Selector::Any);
        }
        if let Some(tag) = text.strip_prefix("tag:") {
            return Tag::parse(tag)
                .map(Selector::Tag)
                .map_err(|_| SelectorError::InvalidTag);
        }
        if let Some(name) = text.strip_prefix("node:") {
            return NodeName::parse(name)
                .map(Selector::Node)
                .map_err(|_| SelectorError::InvalidNodeName);
        }
        if let Some(name) = text.strip_prefix("shared:") {
            return NodeName::parse(name)
                .map(Selector::Shared)
                .map_err(|_| SelectorError::InvalidNodeName);
        }
        Err(SelectorError::Syntax)
    }

    /// True when the selector applies to the identity of a node registered in
    /// this network, which a shared node is not.
    pub fn matches(&self, ident: &NodeIdent<'_>) -> bool {
        match self {
            Selector::Any => true,
            Selector::Tag(tag) => ident.tags.contains(tag),
            Selector::Node(name) => ident.name == name,
            Selector::Shared(_) => false,
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Selector::Any => f.write_str("*"),
            Selector::Tag(tag) => write!(f, "tag:{tag}"),
            Selector::Node(name) => write!(f, "node:{name}"),
            Selector::Shared(name) => write!(f, "shared:{name}"),
        }
    }
}

impl FromStr for Selector {
    type Err = SelectorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Selector::parse(s)
    }
}

impl Serialize for Selector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Selector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SelectorVisitor;

        impl Visitor<'_> for SelectorVisitor {
            type Value = Selector;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("*, tag:name, node:name or shared:name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Selector, E> {
                Selector::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(SelectorVisitor)
    }
}

/// Why a selector was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    /// The text does not have the *, tag:, node: or shared: shape.
    #[error("selector must be *, tag:<t>, node:<name> or shared:<name>")]
    Syntax,
    /// The tag part is not a valid tag.
    #[error("selector tag is not valid")]
    InvalidTag,
    /// The node part is not a valid node name.
    #[error("selector node name is not valid")]
    InvalidNodeName,
}

/// The parts of a node identity that selectors can match.
#[derive(Debug, Clone, Copy)]
pub struct NodeIdent<'a> {
    /// The node name.
    pub name: &'a NodeName,
    /// The tags granted by the join key.
    pub tags: &'a [Tag],
}

/// One allow rule: source, destination, and port selectors must all match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Source selectors.
    pub src: Vec<Selector>,
    /// Destination selectors.
    pub dst: Vec<Selector>,
    /// Port specifications.
    pub ports: Vec<PortSpec>,
}

impl Rule {
    /// True when the rule allows this source to reach the destination port.
    pub fn matches(
        &self,
        src: &NodeIdent<'_>,
        dst: &NodeIdent<'_>,
        proto: Proto,
        port: u16,
    ) -> bool {
        self.src.iter().any(|s| s.matches(src))
            && self.dst.iter().any(|s| s.matches(dst))
            && self.ports.iter().any(|p| p.allows(proto, port))
    }
}

/// The expectation of a policy self test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    /// The access must be allowed.
    Allow,
    /// The access must be denied.
    Deny,
}

/// A self test shipped with the policy document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTest {
    /// Source selector of the test.
    pub src: Selector,
    /// Destination selector of the test.
    pub dst: Selector,
    /// Port tested.
    pub port: PortSpec,
    /// Expected outcome.
    pub expect: Expect,
}

/// An RFC 3339 UTC timestamp without fractional seconds.
///
/// Policy files are written by humans, so they use the readable form; the
/// network map uses integer unix seconds. Only the exact form
/// YYYY-MM-DDTHH:MM:SSZ is accepted, which keeps equality and ordering exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp(u64);

impl UtcTimestamp {
    /// Parses the exact RFC 3339 UTC form.
    pub fn parse(text: &str) -> Result<Self, TimestampError> {
        let bytes = text.as_bytes();
        if bytes.len() != 20 {
            return Err(TimestampError::Format);
        }
        if bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
            || bytes[19] != b'Z'
        {
            return Err(TimestampError::Format);
        }
        let year = parse_digits(&bytes[0..4])? as i64;
        let month = parse_digits(&bytes[5..7])?;
        let day = parse_digits(&bytes[8..10])?;
        let hour = parse_digits(&bytes[11..13])?;
        let minute = parse_digits(&bytes[14..16])?;
        let second = parse_digits(&bytes[17..19])?;
        if !(1..=12).contains(&month) {
            return Err(TimestampError::Format);
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(TimestampError::Format);
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(TimestampError::Format);
        }
        let days = days_from_civil(year, month, day);
        if days < 0 {
            return Err(TimestampError::BeforeEpoch);
        }
        let secs = days as u64 * 86_400 + hour as u64 * 3_600 + minute as u64 * 60 + second as u64;
        Ok(Self(secs))
    }

    /// Wraps unix seconds.
    pub const fn from_unix(secs: u64) -> Self {
        Self(secs)
    }

    /// Unix seconds.
    pub const fn unix(self) -> u64 {
        self.0
    }
}

fn parse_digits(bytes: &[u8]) -> Result<u32, TimestampError> {
    let mut value = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(TimestampError::Format);
        }
        value = value * 10 + u32::from(b - b'0');
    }
    Ok(value)
}

fn is_leap_year(year: i64) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u64;
    let month_shifted = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * month_shifted as u64 + 2) / 5 + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0;
        let days = secs / 86_400;
        let rem = secs % 86_400;
        let (year, month, day) = civil_from_days(days as i64);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60
        )
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    if month <= 2 {
        year += 1;
    }
    (year, month, day)
}

impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TimestampVisitor;

        impl Visitor<'_> for TimestampVisitor {
            type Value = UtcTimestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 UTC timestamp such as 2026-12-01T00:00:00Z")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<UtcTimestamp, E> {
                UtcTimestamp::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TimestampVisitor)
    }
}

/// Why a timestamp was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TimestampError {
    /// The text is not in the exact YYYY-MM-DDTHH:MM:SSZ form.
    #[error("timestamp must be written as YYYY-MM-DDTHH:MM:SSZ")]
    Format,
    /// The timestamp is before the unix epoch.
    #[error("timestamp is before 1970-01-01T00:00:00Z")]
    BeforeEpoch,
}

/// A public ingress endpoint as authored in policy.json.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressEndpointSpec {
    /// Stable name shown in the admin output.
    pub name: NodeName,
    /// The gateway node; must be a node selector.
    pub gateway: Selector,
    /// The public address the gateway listens on; one TCP port.
    pub listen: PortSpec,
    /// The destination node; must be a node selector.
    pub target: Selector,
    /// The destination port; one TCP port.
    pub port: PortSpec,
    /// Source networks allowed to connect. Required and never implicit.
    pub allow_cidrs: Vec<Ipv4Cidr>,
    /// Optional expiry.
    #[serde(default)]
    pub expires_at: Option<UtcTimestamp>,
}

/// One route as authored in policy.json.
///
/// A route names external targets a source may reach through a router node. It
/// is proposed and approved like a rule, and a new or widened route is always
/// marked as a widening change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    /// Route name, unique in the network.
    pub name: String,
    /// The router nodes, most preferred first; each must be a node selector.
    pub via: RouteVia,
    /// Targets: IPv4 addresses, IPv4 CIDRs or host name patterns.
    pub targets: Vec<RouteTarget>,
    /// Ports the route allows, same syntax as a rule.
    pub ports: Vec<PortSpec>,
    /// Source nodes allowed to use the route, same syntax as a rule.
    pub src: Vec<Selector>,
}

/// The router nodes of one route, most preferred first.
///
/// Written as one selector, or as an array when the route has standby routers.
/// A route with one router is written back as a plain string, so a document
/// that names no standby keeps the form every earlier release reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteVia(Vec<Selector>);

impl RouteVia {
    /// A route through one router.
    pub fn one(router: Selector) -> Self {
        Self(vec![router])
    }

    /// The routers in order of preference; empty only for a list that failed
    /// to parse, which document validation rejects.
    pub fn new(routers: Vec<Selector>) -> Self {
        Self(routers)
    }

    /// The routers in order of preference.
    pub fn as_slice(&self) -> &[Selector] {
        &self.0
    }

    /// The preferred router.
    pub fn first(&self) -> Option<&Selector> {
        self.0.first()
    }
}

impl From<Selector> for RouteVia {
    fn from(router: Selector) -> Self {
        Self::one(router)
    }
}

impl fmt::Display for RouteVia {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, router) in self.0.iter().enumerate() {
            if position > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{router}")?;
        }
        Ok(())
    }
}

impl Serialize for RouteVia {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0.as_slice() {
            [one] => one.serialize(serializer),
            all => all.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RouteVia {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ViaVisitor;

        impl<'de> Visitor<'de> for ViaVisitor {
            type Value = RouteVia;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("node:name or an array of up to 8 node:name selectors")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RouteVia, E> {
                Selector::parse(value).map(RouteVia::one).map_err(E::custom)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<RouteVia, A::Error> {
                let mut routers = Vec::new();
                while let Some(router) = seq.next_element::<Selector>()? {
                    if routers.len() == MAX_ROUTE_ROUTERS {
                        return Err(de::Error::custom("a route names at most 8 routers"));
                    }
                    routers.push(router);
                }
                if routers.is_empty() {
                    return Err(de::Error::custom("a route names at least one router"));
                }
                Ok(RouteVia(routers))
            }
        }

        deserializer.deserialize_any(ViaVisitor)
    }
}

/// A compiled allow list for one node and one direction.
///
/// The elements are canonical: sorted by protocol and lower bound, disjoint,
/// merged and never adjacent; the wildcard replaces the whole list; an empty
/// list means no permission at all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AllowList(Vec<PortSpec>);

impl AllowList {
    /// An empty list: nothing is allowed.
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// Builds the canonical list from arbitrary specifications.
    pub fn canonicalise(mut specs: Vec<PortSpec>) -> Self {
        let has_icmp = specs.iter().any(|s| matches!(s, PortSpec::Icmp));
        if specs.iter().any(|s| matches!(s, PortSpec::Any)) {
            let mut out = vec![PortSpec::Any];
            if has_icmp {
                out.push(PortSpec::Icmp);
            }
            return Self(out);
        }
        // Expand to inclusive ranges per protocol, sort and merge.
        let mut tcp: Vec<(u16, u16)> = Vec::new();
        let mut udp: Vec<(u16, u16)> = Vec::new();
        for spec in specs.drain(..) {
            match spec {
                PortSpec::Any => unreachable!("handled above"),
                PortSpec::Tcp { lo, hi } => tcp.push((lo, hi)),
                PortSpec::Udp { lo, hi } => udp.push((lo, hi)),
                PortSpec::Icmp => {}
            }
        }
        let tcp_merged = merge_ranges(tcp);
        let udp_merged = merge_ranges(udp);
        let tcp_full = tcp_merged.as_slice() == [(1, u16::MAX)];
        let udp_full = udp_merged.as_slice() == [(1, u16::MAX)];
        if tcp_full && udp_full {
            let mut out = vec![PortSpec::Any];
            if has_icmp {
                out.push(PortSpec::Icmp);
            }
            return Self(out);
        }
        let mut out =
            Vec::with_capacity(tcp_merged.len() + udp_merged.len() + usize::from(has_icmp));
        out.extend(
            tcp_merged
                .into_iter()
                .map(|(lo, hi)| PortSpec::Tcp { lo, hi }),
        );
        out.extend(
            udp_merged
                .into_iter()
                .map(|(lo, hi)| PortSpec::Udp { lo, hi }),
        );
        if has_icmp {
            out.push(PortSpec::Icmp);
        }
        Self(out)
    }

    /// Validates that a decoded list is already canonical and stores it.
    pub fn parse(specs: Vec<PortSpec>) -> Result<Self, PolicyError> {
        let list = Self(specs);
        if list.is_canonical() {
            Ok(list)
        } else {
            Err(PolicyError::AllowListNotCanonical)
        }
    }

    /// True when the list is in the canonical form described on the type.
    fn is_canonical(&self) -> bool {
        if self.0.is_empty() {
            return true;
        }
        let body = match self.0.last() {
            Some(PortSpec::Icmp) => &self.0[..self.0.len() - 1],
            _ => &self.0[..],
        };
        if body.is_empty() {
            return true;
        }
        if body == [PortSpec::Any] {
            return true;
        }
        let mut prev: Option<PortSpec> = None;
        for spec in body {
            let (proto, lo, hi) = match *spec {
                PortSpec::Tcp { lo, hi } => (Proto::Tcp, lo, hi),
                PortSpec::Udp { lo, hi } => (Proto::Udp, lo, hi),
                PortSpec::Any | PortSpec::Icmp => return false,
            };
            if lo == 0 || lo > hi {
                return false;
            }
            if let Some(prev) = prev {
                let (prev_proto, prev_lo, prev_hi) = match prev {
                    PortSpec::Tcp { lo, hi } => (Proto::Tcp, lo, hi),
                    PortSpec::Udp { lo, hi } => (Proto::Udp, lo, hi),
                    PortSpec::Any | PortSpec::Icmp => unreachable!(),
                };
                if prev_proto == proto {
                    if lo <= prev_hi.saturating_add(1) {
                        return false;
                    }
                    if lo < prev_lo {
                        return false;
                    }
                } else if proto < prev_proto {
                    return false;
                }
            }
            prev = Some(*spec);
        }
        true
    }

    /// True when the list allows this protocol and port.
    pub fn allows(&self, proto: Proto, port: u16) -> bool {
        self.0.iter().any(|spec| spec.allows(proto, port))
    }

    /// True when the list explicitly allows ICMP echo.
    pub fn allows_icmp(&self) -> bool {
        self.0.iter().any(|spec| spec.allows_icmp())
    }

    /// Returns a canonical copy of this list with ICMP removed.
    pub fn without_icmp(&self) -> Self {
        Self(
            self.0
                .iter()
                .copied()
                .filter(|spec| !matches!(spec, PortSpec::Icmp))
                .collect(),
        )
    }

    /// True when nothing is allowed.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The canonical specifications.
    pub fn as_slice(&self) -> &[PortSpec] {
        &self.0
    }

    /// Number of specifications.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when the list allows every TCP and UDP port (and nothing else).
    pub fn is_any(&self) -> bool {
        matches!(self.0.as_slice(), [PortSpec::Any])
    }

    /// True when the list allows every TCP and UDP port (with or without ICMP).
    pub fn allows_all_tcp_udp(&self) -> bool {
        matches!(self.0.first(), Some(PortSpec::Any))
    }

    /// True when every port this list allows is also allowed by the other one.
    ///
    /// Used to tell a route that only narrows what it allowed before from one
    /// that widens it.
    pub fn is_subset_of(&self, other: &AllowList) -> bool {
        if self.is_empty() {
            return true;
        }
        if self.allows_icmp() && !other.allows_icmp() {
            return false;
        }
        if other.allows_all_tcp_udp() {
            return true;
        }
        if self.allows_all_tcp_udp() {
            return false;
        }
        for proto in [Proto::Tcp, Proto::Udp] {
            let mine = self.ranges(proto);
            if mine.is_empty() {
                continue;
            }
            let theirs = other.ranges(proto);
            if !ranges_cover(&theirs, &mine) {
                return false;
            }
        }
        true
    }

    /// The merged inclusive ranges of one protocol in this list.
    fn ranges(&self, proto: Proto) -> Vec<(u16, u16)> {
        let mut ranges: Vec<(u16, u16)> = self
            .0
            .iter()
            .filter_map(|spec| match (*spec, proto) {
                (PortSpec::Tcp { lo, hi }, Proto::Tcp) => Some((lo, hi)),
                (PortSpec::Udp { lo, hi }, Proto::Udp) => Some((lo, hi)),
                _ => None,
            })
            .collect();
        crate::sort::sort(&mut ranges);
        ranges
    }
}

/// True when the merged ranges cover every one of the wanted ranges.
fn ranges_cover(merged: &[(u16, u16)], wanted: &[(u16, u16)]) -> bool {
    wanted.iter().all(|&(lo, hi)| {
        let mut reach = lo;
        for &(start, end) in merged {
            if start > reach {
                return false;
            }
            if end >= hi {
                return true;
            }
            if end >= reach {
                reach = end.saturating_add(1);
            }
        }
        false
    })
}

/// Merges sorted inclusive ranges, joining overlapping and adjacent ones.
fn merge_ranges(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    crate::sort::sort(&mut ranges);
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (lo, hi) in ranges {
        match merged.last_mut() {
            Some((_, last_hi)) if lo <= last_hi.saturating_add(1) => {
                *last_hi = (*last_hi).max(hi);
            }
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

impl Serialize for AllowList {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for spec in &self.0 {
            seq.serialize_element(spec)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for AllowList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let specs = crate::bounded::list::<_, PortSpec, { crate::limits::MAX_ALLOW_ENTRIES }>(
            deserializer,
        )?;
        if specs.len() > crate::limits::MAX_ALLOW_ENTRIES {
            return Err(de::Error::custom("allow list is too long"));
        }
        AllowList::parse(specs).map_err(de::Error::custom)
    }
}

/// The compiled access view of one node towards one peer.
///
/// The control plane computes one of these per ordered node pair and flattens it
/// into the peer entry of the network map: "in" is what the peer may reach on
/// this node, "out" is what this node may reach on the peer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerAccess {
    /// Ports the peer may reach on this node.
    pub allow_in: AllowList,
    /// Ports this node may reach on the peer.
    pub allow_out: AllowList,
}

impl PeerAccess {
    /// True when neither direction allows anything, so the peer must not appear
    /// in the map at all (minimisation).
    pub fn is_empty(&self) -> bool {
        self.allow_in.is_empty() && self.allow_out.is_empty()
    }

    /// True when both directions are empty of permissions.
    pub fn allows_in(&self, proto: Proto, port: u16) -> bool {
        self.allow_in.allows(proto, port)
    }

    /// True when this node may reach the peer on the port.
    pub fn allows_out(&self, proto: Proto, port: u16) -> bool {
        self.allow_out.allows(proto, port)
    }
}

/// The policy document: rules, self tests, public ingress and routes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    /// Allow rules. There are no deny rules: anything not allowed is denied.
    pub rules: Vec<Rule>,
    /// Self tests run before a proposal is generated.
    pub tests: Vec<PolicyTest>,
    /// Public ingress endpoints declared in the same document.
    pub endpoints: Vec<IngressEndpointSpec>,
    /// Routes through a router node, optional so a document written for the
    /// previous format still parses and means the same thing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteSpec>,
}

impl PolicyDocument {
    /// Parses and validates a policy document against the default ingress port
    /// range.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, PolicyError> {
        Self::parse_json_with_ingress_port_range(
            bytes,
            DEFAULT_INGRESS_PORT_MIN,
            DEFAULT_INGRESS_PORT_MAX,
        )
    }

    /// Parses and validates a policy document, restricting public ingress
    /// listener ports to the servers configured range.
    pub fn parse_json_with_ingress_port_range(
        bytes: &[u8],
        ingress_port_min: u16,
        ingress_port_max: u16,
    ) -> Result<Self, PolicyError> {
        if bytes.len() > MAX_POLICY_FILE_BYTES {
            return Err(PolicyError::FileTooLarge {
                limit: MAX_POLICY_FILE_BYTES,
                actual: bytes.len(),
            });
        }
        let doc: PolicyDocument =
            crate::json::from_slice(bytes).map_err(|_| PolicyError::InvalidJson)?;
        doc.validate_with_ingress_port_range(ingress_port_min, ingress_port_max)?;
        Ok(doc)
    }

    /// Validates the document against the default ingress port range.
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.validate_with_ingress_port_range(DEFAULT_INGRESS_PORT_MIN, DEFAULT_INGRESS_PORT_MAX)
    }

    /// Validates the document, restricting public ingress listener ports to the
    /// given inclusive range.
    pub fn validate_with_ingress_port_range(
        &self,
        ingress_port_min: u16,
        ingress_port_max: u16,
    ) -> Result<(), PolicyError> {
        if self.rules.len() > MAX_POLICY_RULES {
            return Err(PolicyError::TooManyRules {
                limit: MAX_POLICY_RULES,
                actual: self.rules.len(),
            });
        }
        if self.tests.len() > MAX_POLICY_TESTS {
            return Err(PolicyError::TooManyTests {
                limit: MAX_POLICY_TESTS,
                actual: self.tests.len(),
            });
        }
        if self.endpoints.len() > MAX_INGRESS_ENDPOINTS {
            return Err(PolicyError::TooManyEndpoints {
                limit: MAX_INGRESS_ENDPOINTS,
                actual: self.endpoints.len(),
            });
        }
        if self.routes.len() > MAX_ROUTES {
            return Err(PolicyError::TooManyRoutes {
                limit: MAX_ROUTES,
                actual: self.routes.len(),
            });
        }
        let mut route_names: BTreeMap<&str, usize> = BTreeMap::new();
        for (index, route) in self.routes.iter().enumerate() {
            if NodeName::parse(&route.name).is_err() {
                return Err(PolicyError::RouteName { index });
            }
            if let Some(first) = route_names.insert(route.name.as_str(), index) {
                return Err(PolicyError::DuplicateRouteName {
                    first,
                    second: index,
                });
            }
            let routers = route.via.as_slice();
            if routers.is_empty()
                || routers.len() > MAX_ROUTE_ROUTERS
                || routers
                    .iter()
                    .any(|router| !matches!(router, Selector::Node(_)))
            {
                return Err(PolicyError::RouteVia { index });
            }
            if routers
                .iter()
                .enumerate()
                .any(|(position, router)| routers[..position].contains(router))
            {
                return Err(PolicyError::RouteRouterDuplicate { index });
            }
            if route.targets.is_empty() {
                return Err(PolicyError::RouteNoTargets { index });
            }
            if route.targets.len() > MAX_ROUTE_TARGETS {
                return Err(PolicyError::RouteTooManyTargets {
                    index,
                    limit: MAX_ROUTE_TARGETS,
                    actual: route.targets.len(),
                });
            }
            let mut seen_targets: Vec<&RouteTarget> = Vec::with_capacity(route.targets.len());
            for target in &route.targets {
                if seen_targets.contains(&target) {
                    return Err(PolicyError::RouteTargetDuplicate { index });
                }
                seen_targets.push(target);
            }
            if route.ports.is_empty() {
                return Err(PolicyError::RouteNoPorts { index });
            }
            if route.ports.len() > MAX_PORTS_PER_RULE {
                return Err(PolicyError::RouteTooManyPorts {
                    index,
                    limit: MAX_PORTS_PER_RULE,
                    actual: route.ports.len(),
                });
            }
            let mut seen_ports: Vec<PortSpec> = Vec::with_capacity(route.ports.len());
            for port in &route.ports {
                if !port.is_valid() {
                    return Err(PolicyError::RoutePortInvalid { index });
                }
                if seen_ports.contains(port) {
                    return Err(PolicyError::RoutePortDuplicate { index });
                }
                seen_ports.push(*port);
            }
            if route.src.is_empty() {
                return Err(PolicyError::RouteNoSources { index });
            }
            if route.src.len() > MAX_ROUTE_SOURCES {
                return Err(PolicyError::RouteTooManySources {
                    index,
                    limit: MAX_ROUTE_SOURCES,
                    actual: route.src.len(),
                });
            }
            let mut seen_sources: Vec<&Selector> = Vec::with_capacity(route.src.len());
            for selector in &route.src {
                if seen_sources.contains(&selector) {
                    return Err(PolicyError::RouteSourceDuplicate { index });
                }
                if matches!(selector, Selector::Shared(_)) {
                    return Err(PolicyError::SharedSelector {
                        place: "route",
                        index,
                    });
                }
                seen_sources.push(selector);
            }
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.src.is_empty() {
                return Err(PolicyError::EmptyList {
                    index,
                    field: "src",
                });
            }
            if rule.dst.is_empty() {
                return Err(PolicyError::EmptyList {
                    index,
                    field: "dst",
                });
            }
            if rule.ports.is_empty() {
                return Err(PolicyError::EmptyList {
                    index,
                    field: "ports",
                });
            }
            if rule.src.len() > MAX_SELECTORS_PER_RULE {
                return Err(PolicyError::ListTooLong {
                    index,
                    field: "src",
                    limit: MAX_SELECTORS_PER_RULE,
                    actual: rule.src.len(),
                });
            }
            if rule.dst.len() > MAX_SELECTORS_PER_RULE {
                return Err(PolicyError::ListTooLong {
                    index,
                    field: "dst",
                    limit: MAX_SELECTORS_PER_RULE,
                    actual: rule.dst.len(),
                });
            }
            if rule.ports.len() > MAX_PORTS_PER_RULE {
                return Err(PolicyError::ListTooLong {
                    index,
                    field: "ports",
                    limit: MAX_PORTS_PER_RULE,
                    actual: rule.ports.len(),
                });
            }
            for (field, list) in [("src", &rule.src), ("dst", &rule.dst)] {
                let mut seen: Vec<&Selector> = Vec::with_capacity(list.len());
                for selector in list {
                    if seen.contains(&selector) {
                        return Err(PolicyError::DuplicateEntry { index, field });
                    }
                    if field == "src" && matches!(selector, Selector::Shared(_)) {
                        return Err(PolicyError::SharedSelector {
                            place: "rule",
                            index,
                        });
                    }
                    seen.push(selector);
                }
            }
            let mut seen_ports: Vec<PortSpec> = Vec::with_capacity(rule.ports.len());
            for port in &rule.ports {
                if !port.is_valid() || matches!(port, PortSpec::Icmp) {
                    return Err(PolicyError::InvalidPortSpec {
                        index,
                        field: "ports",
                    });
                }
                if seen_ports.contains(port) {
                    return Err(PolicyError::DuplicateEntry {
                        index,
                        field: "ports",
                    });
                }
                seen_ports.push(*port);
            }
        }
        for (index, test) in self.tests.iter().enumerate() {
            if matches!(test.src, Selector::Shared(_)) {
                return Err(PolicyError::SharedSelector {
                    place: "test",
                    index,
                });
            }
            if !test.port.is_single_port() {
                return Err(PolicyError::TestPortNotSingle { index });
            }
            if !test.port.is_valid() {
                return Err(PolicyError::InvalidPortSpec {
                    index,
                    field: "tests",
                });
            }
        }
        let mut names: BTreeMap<&NodeName, usize> = BTreeMap::new();
        let mut listens: BTreeMap<(&NodeName, u16), usize> = BTreeMap::new();
        let mut gateway_counts: BTreeMap<&NodeName, usize> = BTreeMap::new();
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            if let Some(first) = names.insert(&endpoint.name, index) {
                return Err(PolicyError::DuplicateEndpointName {
                    first,
                    second: index,
                });
            }
            let gateway = match &endpoint.gateway {
                Selector::Node(name) => name,
                _ => return Err(PolicyError::EndpointGateway { index }),
            };
            let target = match &endpoint.target {
                Selector::Node(name) => name,
                _ => return Err(PolicyError::EndpointTarget { index }),
            };
            if gateway == target {
                return Err(PolicyError::EndpointSameGateway { index });
            }
            let listen_port = match endpoint.listen {
                PortSpec::Tcp { lo, hi } if lo == hi && lo >= 1 => lo,
                _ => return Err(PolicyError::EndpointListen { index }),
            };
            if !matches!(endpoint.port, PortSpec::Tcp { lo, hi } if lo == hi && lo >= 1) {
                return Err(PolicyError::EndpointPort { index });
            }
            if listen_port < ingress_port_min || listen_port > ingress_port_max {
                return Err(PolicyError::EndpointListenRange {
                    index,
                    min: ingress_port_min,
                    max: ingress_port_max,
                });
            }
            if endpoint.allow_cidrs.is_empty() {
                return Err(PolicyError::EndpointNoCidrs { index });
            }
            if endpoint.allow_cidrs.len() > MAX_INGRESS_CIDRS {
                return Err(PolicyError::EndpointCidrs {
                    index,
                    limit: MAX_INGRESS_CIDRS,
                    actual: endpoint.allow_cidrs.len(),
                });
            }
            let mut cidrs: Vec<&Ipv4Cidr> = Vec::with_capacity(endpoint.allow_cidrs.len());
            for cidr in &endpoint.allow_cidrs {
                if cidrs.contains(&cidr) {
                    return Err(PolicyError::EndpointCidrDuplicate { index });
                }
                cidrs.push(cidr);
            }
            if let Some(first) = listens.insert((gateway, listen_port), index) {
                return Err(PolicyError::EndpointListenConflict {
                    first,
                    second: index,
                });
            }
            let count = gateway_counts.entry(gateway).or_insert(0);
            *count += 1;
            if *count > MAX_INGRESS_PER_GATEWAY {
                return Err(PolicyError::TooManyIngressOnGateway { index });
            }
        }
        Ok(())
    }

    /// Validates the document and additionally rejects a public ingress whose
    /// expiry has already passed.
    pub fn validate_at(
        &self,
        now_unix: u64,
        ingress_port_min: u16,
        ingress_port_max: u16,
    ) -> Result<(), PolicyError> {
        self.validate_with_ingress_port_range(ingress_port_min, ingress_port_max)?;
        for (index, endpoint) in self.endpoints.iter().enumerate() {
            if let Some(expires_at) = endpoint.expires_at {
                if expires_at.unix() <= now_unix {
                    return Err(PolicyError::EndpointExpired { index });
                }
            }
        }
        Ok(())
    }

    /// True when at least one rule allows this access. The engine default is
    /// deny: no matching rule means false.
    pub fn allows(
        &self,
        src: &NodeIdent<'_>,
        dst: &NodeIdent<'_>,
        proto: Proto,
        port: u16,
    ) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.matches(src, dst, proto, port))
    }
}

/// Why a policy document was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The file is larger than the limit.
    #[error("policy file is {actual} bytes, limit is {limit}")]
    FileTooLarge {
        /// The limit.
        limit: usize,
        /// The observed size.
        actual: usize,
    },
    /// The JSON is malformed, has an unknown member or a member has an invalid
    /// value.
    #[error("policy is not valid json or a member is invalid")]
    InvalidJson,
    /// Too many rules.
    #[error("policy has {actual} rules, limit is {limit}")]
    TooManyRules {
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// Too many self tests.
    #[error("policy has {actual} tests, limit is {limit}")]
    TooManyTests {
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// Too many public ingress endpoints.
    #[error("policy has {actual} endpoints, limit is {limit}")]
    TooManyEndpoints {
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// A rule has an empty selector or port list.
    #[error("rule {index} has an empty {field} list")]
    EmptyList {
        /// Rule index.
        index: usize,
        /// Field name.
        field: &'static str,
    },
    /// A rule list is too long.
    #[error("rule {index} has {actual} {field} entries, limit is {limit}")]
    ListTooLong {
        /// Rule index.
        index: usize,
        /// Field name.
        field: &'static str,
        /// The limit.
        limit: usize,
        /// Observed length.
        actual: usize,
    },
    /// Two endpoints use the same name.
    #[error("endpoints {first} and {second} use the same name")]
    DuplicateEndpointName {
        /// First index.
        first: usize,
        /// Second index.
        second: usize,
    },
    /// The gateway is not a node selector.
    #[error("endpoint {index} gateway must be a node:<name> selector")]
    EndpointGateway {
        /// Endpoint index.
        index: usize,
    },
    /// The target is not a node selector.
    #[error("endpoint {index} target must be a node:<name> selector")]
    EndpointTarget {
        /// Endpoint index.
        index: usize,
    },
    /// The listen field is not one TCP port.
    #[error("endpoint {index} listen must be a single tcp:<port> specification")]
    EndpointListen {
        /// Endpoint index.
        index: usize,
    },
    /// The port field is not one TCP port.
    #[error("endpoint {index} port must be a single tcp:<port> specification")]
    EndpointPort {
        /// Endpoint index.
        index: usize,
    },
    /// The listen port is outside the allowed range.
    #[error("endpoint {index} listen port must be between {min} and {max}")]
    EndpointListenRange {
        /// Endpoint index.
        index: usize,
        /// Smallest allowed port.
        min: u16,
        /// Largest allowed port.
        max: u16,
    },
    /// The endpoint has no source networks.
    #[error("endpoint {index} must list at least one allow_cidrs entry")]
    EndpointNoCidrs {
        /// Endpoint index.
        index: usize,
    },
    /// The endpoint has too many source networks.
    #[error("endpoint {index} has {actual} allow_cidrs entries, limit is {limit}")]
    EndpointCidrs {
        /// Endpoint index.
        index: usize,
        /// The limit.
        limit: usize,
        /// Observed length.
        actual: usize,
    },
    /// Two endpoints listen on the same gateway and port.
    #[error("endpoints {first} and {second} listen on the same gateway port")]
    EndpointListenConflict {
        /// First index.
        first: usize,
        /// Second index.
        second: usize,
    },
    /// A port specification has a zero or inverted bound.
    #[error("rule {index} has an invalid port specification in its {field} list")]
    InvalidPortSpec {
        /// Rule or test index.
        index: usize,
        /// Field name.
        field: &'static str,
    },
    /// A selector or port appears twice in one rule list.
    #[error("rule {index} has a duplicate entry in its {field} list")]
    DuplicateEntry {
        /// Rule index.
        index: usize,
        /// Field name.
        field: &'static str,
    },
    /// A shared node is named as a source.
    #[error("{place} {index} uses a shared:<name> selector in src; a shared node can only be a destination")]
    SharedSelector {
        /// What kind of entry names it: rule, test or route.
        place: &'static str,
        /// Index of that entry.
        index: usize,
    },
    /// A self test uses a range or the wildcard instead of one port.
    #[error("test {index} port must be a single tcp:<port> or udp:<port>")]
    TestPortNotSingle {
        /// Test index.
        index: usize,
    },
    /// A public ingress targets its own gateway.
    #[error("endpoint {index} target must not be its own gateway")]
    EndpointSameGateway {
        /// Endpoint index.
        index: usize,
    },
    /// A public ingress lists the same source network twice.
    #[error("endpoint {index} lists the same allow_cidrs entry twice")]
    EndpointCidrDuplicate {
        /// Endpoint index.
        index: usize,
    },
    /// A public ingress expiry is not in the future.
    #[error("endpoint {index} expires_at is in the past")]
    EndpointExpired {
        /// Endpoint index.
        index: usize,
    },
    /// One gateway serves too many public ingress entries.
    #[error("endpoint {index} exceeds the 64 entries one gateway may serve")]
    TooManyIngressOnGateway {
        /// Endpoint index.
        index: usize,
    },
    /// A decoded allow list is not canonical.
    #[error("allow list is not in canonical merged form")]
    AllowListNotCanonical,
    /// Too many routes in the document.
    #[error("policy has {actual} routes, limit is {limit}")]
    TooManyRoutes {
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// A route name is not a valid route name.
    #[error("route {index} name must be 1..=63 lowercase letters, digits or hyphens")]
    RouteName {
        /// Route index.
        index: usize,
    },
    /// Two routes use the same name.
    #[error("routes {first} and {second} use the same name")]
    DuplicateRouteName {
        /// First index.
        first: usize,
        /// Second index.
        second: usize,
    },
    /// The via field is not a node selector or a list of 1 to 8 of them.
    #[error("route {index} via must be a node:<name> selector or a list of 1 to 8 of them")]
    RouteVia {
        /// Route index.
        index: usize,
    },
    /// A route names the same router twice.
    #[error("route {index} names the same router twice in via")]
    RouteRouterDuplicate {
        /// Route index.
        index: usize,
    },
    /// A route has no targets.
    #[error("route {index} must name at least one target")]
    RouteNoTargets {
        /// Route index.
        index: usize,
    },
    /// A route has too many targets.
    #[error("route {index} has {actual} targets, limit is {limit}")]
    RouteTooManyTargets {
        /// Route index.
        index: usize,
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// A route lists the same target twice.
    #[error("route {index} lists the same target twice")]
    RouteTargetDuplicate {
        /// Route index.
        index: usize,
    },
    /// A route has no ports.
    #[error("route {index} must name at least one port")]
    RouteNoPorts {
        /// Route index.
        index: usize,
    },
    /// A route has too many port specifications.
    #[error("route {index} has {actual} port specifications, limit is {limit}")]
    RouteTooManyPorts {
        /// Route index.
        index: usize,
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// A route port specification has a zero or inverted bound.
    #[error("route {index} has an invalid port specification")]
    RoutePortInvalid {
        /// Route index.
        index: usize,
    },
    /// A route lists the same port specification twice.
    #[error("route {index} lists the same port specification twice")]
    RoutePortDuplicate {
        /// Route index.
        index: usize,
    },
    /// A route has no sources.
    #[error("route {index} must name at least one source")]
    RouteNoSources {
        /// Route index.
        index: usize,
    },
    /// A route has too many sources.
    #[error("route {index} has {actual} source selectors, limit is {limit}")]
    RouteTooManySources {
        /// Route index.
        index: usize,
        /// The limit.
        limit: usize,
        /// Observed count.
        actual: usize,
    },
    /// A route lists the same source selector twice.
    #[error("route {index} lists the same source selector twice")]
    RouteSourceDuplicate {
        /// Route index.
        index: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident<'a>(name: &'a NodeName, tags: &'a [Tag]) -> NodeIdent<'a> {
        NodeIdent { name, tags }
    }

    #[test]
    fn port_spec_text_forms_round_trip() {
        for (text, spec) in [
            ("*", PortSpec::Any),
            ("tcp:5432", PortSpec::Tcp { lo: 5432, hi: 5432 }),
            ("tcp:8000-8100", PortSpec::Tcp { lo: 8000, hi: 8100 }),
            ("udp:53", PortSpec::Udp { lo: 53, hi: 53 }),
            ("udp:1-65535", PortSpec::Udp { lo: 1, hi: 65535 }),
        ] {
            assert_eq!(PortSpec::parse(text).unwrap(), spec, "{text}");
            assert_eq!(spec.to_string(), text);
            assert_eq!(serde_json::to_string(&spec).unwrap(), format!("\"{text}\""));
        }
        for bad in [
            "",
            "tcp",
            "tcp:",
            "tcp:0",
            "tcp:05432",
            "tcp:65536",
            "tcp:9000-8000",
            "sctp:1",
            "*:1",
            "tcp:1-",
        ] {
            assert!(PortSpec::parse(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn port_spec_allows_only_its_protocol_and_range() {
        let spec = PortSpec::Tcp { lo: 8000, hi: 8100 };
        assert!(spec.allows(Proto::Tcp, 8000));
        assert!(spec.allows(Proto::Tcp, 8100));
        assert!(!spec.allows(Proto::Tcp, 8101));
        assert!(!spec.allows(Proto::Udp, 8000));
        assert!(PortSpec::Any.allows(Proto::Udp, 53));
        assert!(!PortSpec::Udp { lo: 53, hi: 53 }.allows(Proto::Tcp, 53));
    }

    #[test]
    fn selectors_parse_and_match() {
        let tags = vec![Tag::parse("agent").unwrap(), Tag::parse("svc").unwrap()];
        let name = NodeName::parse("laptop").unwrap();
        let who = ident(&name, &tags);
        assert!(Selector::Any.matches(&who));
        assert!(Selector::parse("tag:agent").unwrap().matches(&who));
        assert!(!Selector::parse("tag:db").unwrap().matches(&who));
        assert!(Selector::parse("node:laptop").unwrap().matches(&who));
        assert!(!Selector::parse("node:db").unwrap().matches(&who));
        for bad in ["", "tag:", "node:", "tag:UPPER", "node:a.b", "other:1"] {
            assert!(Selector::parse(bad).is_err(), "{bad} must be rejected");
        }
        assert_eq!(
            Selector::parse("tag:agent").unwrap().to_string(),
            "tag:agent"
        );
        assert_eq!(Selector::parse("*").unwrap().to_string(), "*");
    }

    #[test]
    fn rule_matches_only_when_all_three_parts_match() {
        let src_tags = vec![Tag::parse("agent").unwrap()];
        let dst_tags = vec![Tag::parse("db").unwrap()];
        let src_name = NodeName::parse("laptop").unwrap();
        let dst_name = NodeName::parse("db1").unwrap();
        let rule: Rule = serde_json::from_value(serde_json::json!({
            "src": ["tag:agent"],
            "dst": ["tag:db"],
            "ports": ["tcp:5432"]
        }))
        .unwrap();
        assert!(rule.matches(
            &ident(&src_name, &src_tags),
            &ident(&dst_name, &dst_tags),
            Proto::Tcp,
            5432
        ));
        assert!(!rule.matches(
            &ident(&src_name, &src_tags),
            &ident(&dst_name, &dst_tags),
            Proto::Tcp,
            22
        ));
        assert!(!rule.matches(
            &ident(&src_name, &src_tags),
            &ident(&dst_name, &src_tags),
            Proto::Tcp,
            5432
        ));
    }

    #[test]
    fn plan_example_policy_round_trips() {
        let json = serde_json::json!({
            "rules": [
                {"src": ["tag:agent"], "dst": ["tag:db"], "ports": ["tcp:5432"]},
                {"src": ["node:laptop"], "dst": ["*"], "ports": ["*"]}
            ],
            "tests": [
                {"src": "tag:agent", "dst": "tag:db", "port": "tcp:5432", "expect": "allow"},
                {"src": "tag:agent", "dst": "tag:db", "port": "tcp:22", "expect": "deny"}
            ],
            "endpoints": [
                {"name": "demo", "gateway": "node:gw1", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000",
                 "allow_cidrs": ["0.0.0.0/0"], "expires_at": "2026-12-01T00:00:00Z"}
            ]
        });
        let bytes = serde_json::to_vec(&json).unwrap();
        let doc = PolicyDocument::parse_json(&bytes).unwrap();
        assert_eq!(doc.rules.len(), 2);
        assert_eq!(doc.tests.len(), 2);
        assert_eq!(doc.endpoints.len(), 1);
        assert_eq!(doc.endpoints[0].expires_at.unwrap().unix(), 1_796_083_200);
        let back = serde_json::to_value(&doc).unwrap();
        assert_eq!(back, json);
    }

    #[test]
    fn validation_rejects_clear_mistakes() {
        let bad = |value: serde_json::Value| {
            let bytes = serde_json::to_vec(&value).unwrap();
            PolicyDocument::parse_json(&bytes).unwrap_err()
        };
        // All three members are required.
        assert_eq!(
            bad(serde_json::json!({"rules": []})),
            PolicyError::InvalidJson
        );
        assert!(
            PolicyDocument::parse_json(b"{\"rules\": [], \"tests\": [], \"endpoints\": []}")
                .is_ok()
        );
        assert_eq!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [], "unknown": true})),
            PolicyError::InvalidJson
        );
        assert!(matches!(
            bad(serde_json::json!({"rules": [
                {"src": [], "dst": ["*"], "ports": ["*"]}
            ], "tests": [], "endpoints": []})),
            PolicyError::EmptyList { field: "src", .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [
                {"src": ["*"], "dst": ["*"], "ports": []}
            ], "tests": [], "endpoints": []})),
            PolicyError::EmptyList { field: "ports", .. }
        ));
        // A selector or port may appear only once per rule list.
        assert!(matches!(
            bad(serde_json::json!({"rules": [
                {"src": ["*", "*"], "dst": ["*"], "ports": ["*"]}
            ], "tests": [], "endpoints": []})),
            PolicyError::DuplicateEntry { field: "src", .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [
                {"src": ["*"], "dst": ["*"], "ports": ["tcp:80", "tcp:80"]}
            ], "tests": [], "endpoints": []})),
            PolicyError::DuplicateEntry { field: "ports", .. }
        ));
        // A test must name exactly one port.
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [
                {"src": "tag:a", "dst": "tag:b", "port": "tcp:1-2", "expect": "allow"}
            ], "endpoints": []})),
            PolicyError::TestPortNotSingle { .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "tag:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000", "allow_cidrs": ["0.0.0.0/0"]}
            ]})),
            PolicyError::EndpointGateway { .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:gw", "port": "tcp:8000", "allow_cidrs": ["0.0.0.0/0"]}
            ]})),
            PolicyError::EndpointSameGateway { .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000", "allow_cidrs": []}
            ]})),
            PolicyError::EndpointNoCidrs { .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "udp:8443",
                 "target": "node:web", "port": "tcp:8000", "allow_cidrs": ["0.0.0.0/0"]}
            ]})),
            PolicyError::EndpointListen { .. }
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "tcp:80",
                 "target": "node:web", "port": "tcp:8000", "allow_cidrs": ["0.0.0.0/0"]}
            ]})),
            PolicyError::EndpointListenRange { .. }
        ));
        // CIDRs must be canonical networks and appear only once.
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000",
                 "allow_cidrs": ["10.1.2.3/8"]}
            ]})),
            PolicyError::InvalidJson
        ));
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000",
                 "allow_cidrs": ["10.0.0.0/8", "10.0.0.0/8"]}
            ]})),
            PolicyError::EndpointCidrDuplicate { .. }
        ));
        // Two endpoints may not listen on the same gateway port.
        assert!(matches!(
            bad(serde_json::json!({"rules": [], "tests": [], "endpoints": [
                {"name": "a", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000", "allow_cidrs": ["0.0.0.0/0"]},
                {"name": "b", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8001", "allow_cidrs": ["0.0.0.0/0"]}
            ]})),
            PolicyError::EndpointListenConflict { .. }
        ));
        assert!(
            bad(serde_json::json!({
                "rules": [
                    {"src": ["*"], "dst": ["*"], "ports": ["*"], "extra": 1}
                ],
                "tests": [],
                "endpoints": []
            })) == PolicyError::InvalidJson
        );
    }

    #[test]
    fn validation_rejects_programmatically_built_invalid_ports() {
        // A port spec built directly can bypass the parser, so validation must
        // still reject port zero and inverted ranges.
        let doc = PolicyDocument {
            rules: vec![Rule {
                src: vec![Selector::Any],
                dst: vec![Selector::Any],
                ports: vec![PortSpec::Tcp { lo: 0, hi: 0 }],
            }],
            tests: vec![],
            endpoints: vec![],
            routes: vec![],
        };
        assert_eq!(
            doc.validate(),
            Err(PolicyError::InvalidPortSpec {
                index: 0,
                field: "ports"
            })
        );
        let doc = PolicyDocument {
            rules: vec![Rule {
                src: vec![Selector::Any],
                dst: vec![Selector::Any],
                ports: vec![PortSpec::Tcp { lo: 9000, hi: 8000 }],
            }],
            tests: vec![],
            endpoints: vec![],
            routes: vec![],
        };
        assert!(matches!(
            doc.validate(),
            Err(PolicyError::InvalidPortSpec { .. })
        ));
        assert!(PortSpec::Any.is_valid());
        assert!(PortSpec::tcp(1).is_valid());
        assert!(!PortSpec::Tcp { lo: 0, hi: 0 }.is_valid());
        assert!(!PortSpec::Udp { lo: 9, hi: 8 }.is_valid());
    }

    #[test]
    fn validation_rejects_expired_ingress_at_a_given_time() {
        let json = serde_json::json!({
            "rules": [],
            "tests": [],
            "endpoints": [
                {"name": "demo", "gateway": "node:gw", "listen": "tcp:8443",
                 "target": "node:web", "port": "tcp:8000",
                 "allow_cidrs": ["0.0.0.0/0"],
                 "expires_at": "2026-12-01T00:00:00Z"}
            ]
        });
        let doc = PolicyDocument::parse_json(&serde_json::to_vec(&json).unwrap()).unwrap();
        doc.validate_at(
            1_700_000_000,
            DEFAULT_INGRESS_PORT_MIN,
            DEFAULT_INGRESS_PORT_MAX,
        )
        .unwrap();
        assert_eq!(
            doc.validate_at(
                1_796_083_200,
                DEFAULT_INGRESS_PORT_MIN,
                DEFAULT_INGRESS_PORT_MAX
            ),
            Err(PolicyError::EndpointExpired { index: 0 })
        );
    }

    #[test]
    fn routes_are_optional_validated_and_round_trip() {
        // A document written for the previous format still parses.
        let old = serde_json::json!({"rules": [], "tests": [], "endpoints": []});
        let doc = PolicyDocument::parse_json(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(doc.routes.is_empty());
        assert_eq!(serde_json::to_value(&doc).unwrap(), old);

        let json = serde_json::json!({
            "rules": [],
            "tests": [],
            "endpoints": [],
            "routes": [
                {"name": "crm-db", "via": "node:connector1",
                 "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
                 "ports": ["tcp:5432"], "src": ["tag:saas"]}
            ]
        });
        let doc = PolicyDocument::parse_json(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(doc.routes.len(), 1);
        assert_eq!(doc.routes[0].name, "crm-db");
        assert_eq!(doc.routes[0].targets.len(), 3);
        assert_eq!(serde_json::to_value(&doc).unwrap(), json);

        let bad = |value: serde_json::Value| {
            PolicyDocument::parse_json(&serde_json::to_vec(&value).unwrap()).unwrap_err()
        };
        let base = |route: serde_json::Value| serde_json::json!({"rules": [], "tests": [], "endpoints": [], "routes": [route]});
        assert!(matches!(
            bad(base(
                serde_json::json!({"name": "Bad", "via": "node:r", "targets": ["10.0.0.1"], "ports": ["tcp:1"], "src": ["*"]})
            )),
            PolicyError::RouteName { .. }
        ));
        assert!(matches!(
            bad(base(
                serde_json::json!({"name": "r", "via": "tag:r", "targets": ["10.0.0.1"], "ports": ["tcp:1"], "src": ["*"]})
            )),
            PolicyError::RouteVia { .. }
        ));
        // Standby routers: an ordered array of distinct node selectors, one to
        // eight of them. One router written as an array reads the same as the
        // string and is written back as the string.
        let routed = |via: serde_json::Value| {
            base(
                serde_json::json!({"name": "r", "via": via, "targets": ["10.0.0.1"], "ports": ["tcp:1"], "src": ["*"]}),
            )
        };
        let doc = PolicyDocument::parse_json(
            &serde_json::to_vec(&routed(serde_json::json!(["node:r1", "node:r2"]))).unwrap(),
        )
        .unwrap();
        assert_eq!(doc.routes[0].via.as_slice().len(), 2);
        assert_eq!(doc.routes[0].via.to_string(), "node:r1, node:r2");
        assert_eq!(
            serde_json::to_value(&doc).unwrap(),
            routed(serde_json::json!(["node:r1", "node:r2"]))
        );
        let doc = PolicyDocument::parse_json(
            &serde_json::to_vec(&routed(serde_json::json!(["node:r1"]))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&doc).unwrap(),
            routed(serde_json::json!("node:r1"))
        );
        assert!(matches!(
            bad(routed(serde_json::json!([]))),
            PolicyError::InvalidJson
        ));
        let nine: Vec<String> = (1..=9).map(|n| format!("node:r{n}")).collect();
        assert!(matches!(
            bad(routed(serde_json::json!(nine))),
            PolicyError::InvalidJson
        ));
        assert!(matches!(
            bad(routed(serde_json::json!(["node:r1", "tag:r"]))),
            PolicyError::RouteVia { .. }
        ));
        assert!(matches!(
            bad(routed(serde_json::json!(["node:r1", "node:r1"]))),
            PolicyError::RouteRouterDuplicate { .. }
        ));
        assert!(matches!(
            bad(base(
                serde_json::json!({"name": "r", "via": "node:r", "targets": [], "ports": ["tcp:1"], "src": ["*"]})
            )),
            PolicyError::RouteNoTargets { .. }
        ));
        assert!(matches!(
            bad(base(
                serde_json::json!({"name": "r", "via": "node:r", "targets": ["10.0.0.1", "10.0.0.1"], "ports": ["tcp:1"], "src": ["*"]})
            )),
            PolicyError::RouteTargetDuplicate { .. }
        ));
        assert!(matches!(
            bad(base(
                serde_json::json!({"name": "r", "via": "node:r", "targets": ["10.0.0.1"], "ports": [], "src": ["*"]})
            )),
            PolicyError::RouteNoPorts { .. }
        ));
        assert!(matches!(
            bad(base(
                serde_json::json!({"name": "r", "via": "node:r", "targets": ["10.0.0.1"], "ports": ["tcp:1"], "src": []})
            )),
            PolicyError::RouteNoSources { .. }
        ));
        assert!(matches!(
            bad(
                serde_json::json!({"rules": [], "tests": [], "endpoints": [], "routes": [
                    {"name": "r", "via": "node:a", "targets": ["10.0.0.1"], "ports": ["tcp:1"], "src": ["*"]},
                    {"name": "r", "via": "node:b", "targets": ["10.0.0.2"], "ports": ["tcp:1"], "src": ["*"]}
                ]})
            ),
            PolicyError::DuplicateRouteName { .. }
        ));
        // A target must be one of the three documented forms.
        assert_eq!(
            bad(base(
                serde_json::json!({"name": "r", "via": "node:r", "targets": ["10.0.0.0/33"], "ports": ["tcp:1"], "src": ["*"]})
            )),
            PolicyError::InvalidJson
        );
    }

    #[test]
    fn allow_list_subset_detects_narrowing_and_widening() {
        let small = AllowList::canonicalise(vec![PortSpec::Tcp { lo: 8000, hi: 8100 }]);
        let merged = AllowList::canonicalise(vec![
            PortSpec::Tcp { lo: 8000, hi: 8050 },
            PortSpec::Tcp { lo: 8051, hi: 8100 },
        ]);
        let big = AllowList::canonicalise(vec![PortSpec::Tcp { lo: 7999, hi: 8101 }]);
        assert!(small.is_subset_of(&merged));
        assert!(merged.is_subset_of(&small));
        assert!(small.is_subset_of(&big));
        assert!(!big.is_subset_of(&small));
        assert!(AllowList::empty().is_subset_of(&small));
        assert!(small.is_subset_of(&AllowList::canonicalise(vec![PortSpec::Any])));
        assert!(!AllowList::canonicalise(vec![PortSpec::Any]).is_subset_of(&small));
        // A UDP range is not covered by a TCP one.
        let tcp = AllowList::canonicalise(vec![PortSpec::Tcp { lo: 1, hi: 100 }]);
        assert!(
            !AllowList::canonicalise(vec![PortSpec::Udp { lo: 1, hi: 100 }]).is_subset_of(&tcp)
        );
    }

    #[test]
    fn default_deny_with_no_matching_rule() {
        let doc = PolicyDocument {
            rules: vec![],
            tests: vec![],
            endpoints: vec![],
            routes: vec![],
        };
        let src_name = NodeName::parse("a").unwrap();
        let dst_name = NodeName::parse("b").unwrap();
        assert!(!doc.allows(
            &ident(&src_name, &[]),
            &ident(&dst_name, &[]),
            Proto::Tcp,
            1
        ));
    }

    #[test]
    fn peer_access_reports_both_directions_and_minimisation() {
        let access = PeerAccess {
            allow_in: AllowList::canonicalise(vec![PortSpec::tcp(8000)]),
            allow_out: AllowList::canonicalise(vec![PortSpec::tcp(5432)]),
        };
        assert!(access.allows_in(Proto::Tcp, 8000));
        assert!(!access.allows_in(Proto::Tcp, 5432));
        assert!(access.allows_out(Proto::Tcp, 5432));
        assert!(!access.allows_out(Proto::Tcp, 8000));
        assert!(!access.is_empty());
        assert!(PeerAccess::default().is_empty());
    }

    #[test]
    fn allow_list_canonicalises_and_rejects_non_canonical_input() {
        let list = AllowList::canonicalise(vec![
            PortSpec::Tcp { lo: 8000, hi: 8100 },
            PortSpec::Tcp { lo: 8101, hi: 8200 },
            PortSpec::Tcp { lo: 9000, hi: 9000 },
            PortSpec::Udp { lo: 53, hi: 53 },
        ]);
        assert_eq!(
            list.as_slice(),
            &[
                PortSpec::Tcp { lo: 8000, hi: 8200 },
                PortSpec::Tcp { lo: 9000, hi: 9000 },
                PortSpec::Udp { lo: 53, hi: 53 },
            ]
        );
        let json = serde_json::to_value(&list).unwrap();
        assert_eq!(
            json,
            serde_json::json!(["tcp:8000-8200", "tcp:9000", "udp:53"])
        );
        let back: AllowList = serde_json::from_value(json).unwrap();
        assert_eq!(back, list);
        // Not sorted, so not canonical.
        assert!(
            serde_json::from_value::<AllowList>(serde_json::json!(["udp:53", "tcp:9  "])).is_err()
        );
        assert!(
            serde_json::from_value::<AllowList>(serde_json::json!(["tcp:9000", "tcp:8000"]))
                .is_err()
        );
        // Adjacent ranges must be merged.
        assert!(serde_json::from_value::<AllowList>(serde_json::json!([
            "tcp:8000-8100",
            "tcp:8101-8200"
        ]))
        .is_err());
        // Wildcard replaces everything.
        assert_eq!(
            AllowList::canonicalise(vec![PortSpec::Any]).as_slice(),
            &[PortSpec::Any]
        );
        assert!(
            AllowList::canonicalise(vec![
                PortSpec::Tcp {
                    lo: 1,
                    hi: u16::MAX
                },
                PortSpec::Udp {
                    lo: 1,
                    hi: u16::MAX
                }
            ])
            .as_slice()
                == [PortSpec::Any]
        );
        assert!(AllowList::empty().is_empty());
    }

    #[test]
    fn timestamps_are_exact_and_round_trip() {
        let ts = UtcTimestamp::parse("2026-12-01T00:00:00Z").unwrap();
        assert_eq!(ts.unix(), 1_796_083_200);
        assert_eq!(ts.to_string(), "2026-12-01T00:00:00Z");
        assert_eq!(
            UtcTimestamp::parse("2024-02-29T12:34:56Z").unwrap().unix(),
            1_709_210_096
        );
        for bad in [
            "2026-12-01",
            "2026-12-01T00:00:00",
            "2026-12-01 00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2026-12-01T24:00:00Z",
            "1969-12-31T23:59:59Z",
            "2026-12-01T00:00:00+00:00",
        ] {
            assert!(UtcTimestamp::parse(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn icmp_port_spec_is_default_deny_and_route_only() {
        assert_eq!(PortSpec::parse("icmp").unwrap(), PortSpec::Icmp);
        assert_eq!(PortSpec::Icmp.to_string(), "icmp");
        assert!(PortSpec::Icmp.allows_icmp());
        assert!(!PortSpec::Any.allows_icmp());
        assert!(!PortSpec::Icmp.allows(Proto::Tcp, 80));
        assert!(!PortSpec::Icmp.is_single_port());
        assert!(PortSpec::parse("icmp:8").is_err());

        // Canonicalisation keeps icmp at the end and distinct from '*'.
        let any_only = AllowList::canonicalise(vec![PortSpec::Any]);
        assert!(!any_only.allows_icmp());
        let any_and_icmp = AllowList::canonicalise(vec![PortSpec::Icmp, PortSpec::Any]);
        assert_eq!(any_and_icmp.as_slice(), &[PortSpec::Any, PortSpec::Icmp]);
        assert!(any_and_icmp.allows_icmp());
        assert!(any_only.is_subset_of(&any_and_icmp));
        assert!(!any_and_icmp.is_subset_of(&any_only));

        let with_icmp = AllowList::canonicalise(vec![
            PortSpec::Icmp,
            PortSpec::tcp(443),
            PortSpec::Icmp,
            PortSpec::udp(53),
        ]);
        assert_eq!(
            with_icmp.as_slice(),
            &[PortSpec::tcp(443), PortSpec::udp(53), PortSpec::Icmp]
        );
        assert_eq!(
            with_icmp.without_icmp().as_slice(),
            &[PortSpec::tcp(443), PortSpec::udp(53)]
        );
        // Non-canonical order (icmp before tcp) is rejected.
        assert!(
            serde_json::from_value::<AllowList>(serde_json::json!(["icmp", "tcp:443"])).is_err()
        );
        assert!(
            serde_json::from_value::<AllowList>(serde_json::json!(["tcp:443", "icmp"])).is_ok()
        );

        // PolicyDocument allows icmp in routes[].ports but rejects it in rules[].ports.
        let route_doc = serde_json::json!({
            "rules": [],
            "tests": [],
            "endpoints": [],
            "routes": [{
                "name": "exit",
                "via": "node:gw",
                "targets": ["0.0.0.0/0"],
                "ports": ["tcp:443", "icmp"],
                "src": ["*"]
            }]
        });
        let doc: PolicyDocument = serde_json::from_value(route_doc).unwrap();
        assert!(doc.validate().is_ok());

        let rule_doc = serde_json::json!({
            "rules": [{
                "src": ["*"],
                "dst": ["*"],
                "ports": ["icmp"]
            }],
            "tests": [],
            "endpoints": [],
            "routes": []
        });
        let bad_doc: PolicyDocument = serde_json::from_value(rule_doc).unwrap();
        assert!(bad_doc.validate().is_err());
    }

    #[test]
    fn a_shared_node_is_only_ever_a_destination() {
        let shared = Selector::parse("shared:nas-acme").unwrap();
        assert_eq!(shared.to_string(), "shared:nas-acme");
        assert!(Selector::parse("shared:").is_err());
        assert!(Selector::parse("shared:Nas").is_err());
        let name = NodeName::parse("nas-acme").unwrap();
        assert!(!shared.matches(&NodeIdent {
            name: &name,
            tags: &[],
        }));

        let base = serde_json::json!({
            "rules": [{"src": ["*"], "dst": ["shared:nas-acme"], "ports": ["*"]}],
            "tests": [{"src": "*", "dst": "shared:nas-acme", "port": "tcp:1", "expect": "allow"}],
            "endpoints": [],
        });
        let parse = |value: &serde_json::Value| {
            PolicyDocument::parse_json(&serde_json::to_vec(value).unwrap())
        };
        assert!(parse(&base).is_ok());
        let mut bad = base.clone();
        bad["rules"][0]["src"] = serde_json::json!(["shared:nas-acme"]);
        assert!(matches!(
            parse(&bad),
            Err(PolicyError::SharedSelector {
                place: "rule",
                index: 0
            })
        ));
        let mut bad = base.clone();
        bad["tests"][0]["src"] = serde_json::json!("shared:nas-acme");
        assert!(matches!(
            parse(&bad),
            Err(PolicyError::SharedSelector {
                place: "test",
                index: 0
            })
        ));
        let route = |via: &str, src: &str| {
            serde_json::json!([{
                "name": "lan", "via": via, "targets": ["10.0.0.0/8"],
                "ports": ["tcp:443"], "src": [src],
            }])
        };
        let mut bad = base.clone();
        bad["routes"] = route("node:gw", "shared:nas-acme");
        assert!(matches!(
            parse(&bad),
            Err(PolicyError::SharedSelector {
                place: "route",
                index: 0
            })
        ));
        bad["routes"] = route("shared:nas-acme", "*");
        assert!(parse(&bad).is_err());
        for (gateway, target) in [
            ("shared:nas-acme", "node:web"),
            ("node:gw", "shared:nas-acme"),
        ] {
            let mut bad = base.clone();
            bad["endpoints"] = serde_json::json!([{
                "name": "web", "gateway": gateway, "listen": "tcp:443", "target": target,
                "port": "tcp:80", "allow_cidrs": ["0.0.0.0/0"], "expires_at": null,
            }]);
            assert!(parse(&bad).is_err());
        }
    }

    /// Minimal self-contained JSON Schema evaluator for drift-testing
    /// `docs/spec/policy.schema.json` without adding any runtime or dev crate.
    fn validate_against_schema(
        root: &serde_json::Value,
        schema: &serde_json::Value,
        value: &serde_json::Value,
        path: &str,
    ) -> Result<(), String> {
        let obj = schema
            .as_object()
            .ok_or_else(|| format!("{path}: schema node is not an object"))?;

        if let Some(ref_str) = obj.get("$ref").and_then(|v| v.as_str()) {
            let name = ref_str
                .strip_prefix("#/$defs/")
                .ok_or_else(|| format!("{path}: unsupported $ref {ref_str}"))?;
            let target = root
                .get("$defs")
                .and_then(|d| d.get(name))
                .ok_or_else(|| format!("{path}: unresolved $ref {ref_str}"))?;
            return validate_against_schema(root, target, value, path);
        }

        if let Some(one_of) = obj.get("oneOf").and_then(|v| v.as_array()) {
            let matches = one_of
                .iter()
                .filter(|sub| validate_against_schema(root, sub, value, path).is_ok())
                .count();
            if matches != 1 {
                return Err(format!(
                    "{path}: expected exactly 1 oneOf match, got {matches}"
                ));
            }
        }

        if let Some(any_of) = obj.get("anyOf").and_then(|v| v.as_array()) {
            let ok = any_of
                .iter()
                .any(|sub| validate_against_schema(root, sub, value, path).is_ok());
            if !ok {
                return Err(format!("{path}: matched none of anyOf"));
            }
        }

        if let Some(not_schema) = obj.get("not") {
            if validate_against_schema(root, not_schema, value, path).is_ok() {
                return Err(format!("{path}: matched forbidden `not` schema"));
            }
        }

        if let Some(expected_type) = obj.get("type").and_then(|v| v.as_str()) {
            let type_ok = match expected_type {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "null" => value.is_null(),
                "boolean" => value.is_boolean(),
                "integer" => value.is_i64() || value.is_u64(),
                other => return Err(format!("{path}: unsupported schema type {other}")),
            };
            if !type_ok {
                return Err(format!("{path}: expected type {expected_type}"));
            }
        }

        if let Some(enum_values) = obj.get("enum").and_then(|v| v.as_array()) {
            if !enum_values.contains(value) {
                return Err(format!("{path}: value {value} not in enum"));
            }
        }

        if let Some(s) = value.as_str() {
            if let Some(min_len) = obj.get("minLength").and_then(|v| v.as_u64()) {
                if (s.chars().count() as u64) < min_len {
                    return Err(format!("{path}: string shorter than {min_len}"));
                }
            }
            if let Some(max_len) = obj.get("maxLength").and_then(|v| v.as_u64()) {
                if (s.chars().count() as u64) > max_len {
                    return Err(format!("{path}: string longer than {max_len}"));
                }
            }
            if let Some(pattern) = obj.get("pattern").and_then(|v| v.as_str()) {
                if !schema_pattern_matches(pattern, s)? {
                    return Err(format!(
                        "{path}: string {s:?} does not match pattern {pattern}"
                    ));
                }
            }
        }

        if let Some(arr) = value.as_array() {
            if let Some(min_items) = obj.get("minItems").and_then(|v| v.as_u64()) {
                if (arr.len() as u64) < min_items {
                    return Err(format!("{path}: array has fewer than {min_items} items"));
                }
            }
            if let Some(max_items) = obj.get("maxItems").and_then(|v| v.as_u64()) {
                if (arr.len() as u64) > max_items {
                    return Err(format!("{path}: array has more than {max_items} items"));
                }
            }
            if obj.get("uniqueItems").and_then(|v| v.as_bool()) == Some(true) {
                for (i, item) in arr.iter().enumerate() {
                    if arr[..i].contains(item) {
                        return Err(format!("{path}[{i}]: duplicate item {item}"));
                    }
                }
            }
            if let Some(item_schema) = obj.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    validate_against_schema(root, item_schema, item, &format!("{path}[{i}]"))?;
                }
            }
        }

        if let Some(map) = value.as_object() {
            if let Some(required) = obj.get("required").and_then(|v| v.as_array()) {
                for req in required {
                    let key = req
                        .as_str()
                        .ok_or_else(|| format!("{path}: non-string required key"))?;
                    if !map.contains_key(key) {
                        return Err(format!("{path}: missing required field {key:?}"));
                    }
                }
            }
            let props = obj.get("properties").and_then(|v| v.as_object());
            let allow_additional = obj
                .get("additionalProperties")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            for (key, field_val) in map {
                if let Some(field_schema) = props.and_then(|p| p.get(key)) {
                    validate_against_schema(
                        root,
                        field_schema,
                        field_val,
                        &format!("{path}.{key}"),
                    )?;
                } else if !allow_additional {
                    return Err(format!("{path}: unknown field {key:?}"));
                }
            }
        }

        Ok(())
    }

    /// Evaluates the exact pattern definitions declared in `docs/spec/policy.schema.json`.
    /// Any change to a pattern string in the schema fails with an unknown-pattern error
    /// until the drift test is updated alongside it.
    fn schema_pattern_matches(pattern: &str, text: &str) -> Result<bool, String> {
        let valid_port_number = |s: &str| -> bool {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            if s.len() > 1 && s.starts_with('0') {
                return false;
            }
            s.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
        };
        let valid_ipv4_octet = |s: &str| -> bool {
            if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            if s.len() > 1 && s.starts_with('0') {
                return false;
            }
            s.parse::<u16>().is_ok_and(|n| n <= 255)
        };
        let valid_ipv4 = |s: &str| -> bool {
            let parts: Vec<&str> = s.split('.').collect();
            parts.len() == 4 && parts.into_iter().all(valid_ipv4_octet)
        };
        let valid_ipv4_cidr = |s: &str| -> bool {
            let Some((ip, prefix)) = s.split_once('/') else {
                return false;
            };
            if !valid_ipv4(ip) || prefix.is_empty() || prefix.len() > 2 {
                return false;
            }
            if prefix.len() > 1 && prefix.starts_with('0') {
                return false;
            }
            prefix.parse::<u8>().is_ok_and(|p| p <= 32)
        };
        let valid_port_range = |s: &str| -> bool {
            match s.split_once('-') {
                Some((lo, hi)) => valid_port_number(lo) && valid_port_number(hi),
                None => valid_port_number(s),
            }
        };

        let matched = match pattern {
            // NodeName
            "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$" => NodeName::parse(text).is_ok(),
            // SourceSelector
            "^(\\*|(?:tag|node):[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$" => {
                text == "*"
                    || text
                        .strip_prefix("tag:")
                        .is_some_and(|t| NodeName::parse(t).is_ok())
                    || text
                        .strip_prefix("node:")
                        .is_some_and(|n| NodeName::parse(n).is_ok())
            }
            // DestinationSelector
            "^(\\*|(?:tag|node|shared):[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)$" => {
                text == "*"
                    || text
                        .strip_prefix("tag:")
                        .is_some_and(|t| NodeName::parse(t).is_ok())
                    || text
                        .strip_prefix("node:")
                        .is_some_and(|n| NodeName::parse(n).is_ok())
                    || text
                        .strip_prefix("shared:")
                        .is_some_and(|n| NodeName::parse(n).is_ok())
            }
            // NodeSelector
            "^node:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$" => text
                .strip_prefix("node:")
                .is_some_and(|n| NodeName::parse(n).is_ok()),
            // RulePortSpec
            "^(\\*|(?:tcp|udp):(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])(?:-(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?)$" => {
                text == "*"
                    || text
                        .strip_prefix("tcp:")
                        .or_else(|| text.strip_prefix("udp:"))
                        .is_some_and(valid_port_range)
            }
            // RoutePortSpec
            "^(\\*|icmp|(?:tcp|udp):(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])(?:-(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?)$" => {
                text == "*"
                    || text == "icmp"
                    || text
                        .strip_prefix("tcp:")
                        .or_else(|| text.strip_prefix("udp:"))
                        .is_some_and(valid_port_range)
            }
            // SinglePortSpec
            "^(?:tcp|udp):(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$" => {
                text.strip_prefix("tcp:")
                    .or_else(|| text.strip_prefix("udp:"))
                    .is_some_and(valid_port_number)
            }
            // SingleTcpPortSpec
            "^tcp:(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$" => {
                text.strip_prefix("tcp:").is_some_and(valid_port_number)
            }
            // Ipv4Address
            "^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$" => {
                valid_ipv4(text)
            }
            // Ipv4Cidr
            "^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])/(?:3[0-2]|[12]?[0-9])$" => {
                valid_ipv4_cidr(text)
            }
            // HostPattern
            "^(?:\\*\\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$" => {
                let host = text.strip_prefix("*.").unwrap_or(text);
                !host.is_empty() && host.split('.').all(|label| NodeName::parse(label).is_ok())
            }
            // HostPattern `not` (all digits and dots)
            "^[0-9.]+$" => !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            // UtcTimestamp
            "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" => {
                let b = text.as_bytes();
                b.len() == 20
                    && b[4] == b'-'
                    && b[7] == b'-'
                    && b[10] == b'T'
                    && b[13] == b':'
                    && b[16] == b':'
                    && b[19] == b'Z'
                    && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
                        .into_iter()
                        .all(|i| b[i].is_ascii_digit())
            }
            other => return Err(format!("unrecognized pattern in policy.schema.json: {other}")),
        };
        Ok(matched)
    }

    #[test]
    fn checked_in_policy_schema_matches_policy_document_and_fixtures() {
        let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/spec/policy.schema.json");
        let schema_text = std::fs::read_to_string(&schema_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", schema_path.display()));
        let schema: serde_json::Value =
            serde_json::from_str(&schema_text).expect("policy.schema.json must be valid JSON");

        // Verify additionalProperties: false on root and every object definition.
        assert_eq!(schema["additionalProperties"], serde_json::json!(false));
        for def_name in ["Rule", "PolicyTest", "IngressEndpoint", "Route"] {
            assert_eq!(
                schema["$defs"][def_name]["additionalProperties"],
                serde_json::json!(false),
                "{def_name} must forbid unknown properties"
            );
        }

        // Verify serialized full PolicyDocument matches the schema (catches struct field drift).
        let full_doc = PolicyDocument {
            rules: vec![Rule {
                src: vec![Selector::parse("tag:agent").unwrap()],
                dst: vec![
                    Selector::parse("tag:db").unwrap(),
                    Selector::parse("shared:nas-acme").unwrap(),
                ],
                ports: vec![
                    PortSpec::parse("tcp:5432").unwrap(),
                    PortSpec::parse("udp:8000-8100").unwrap(),
                ],
            }],
            tests: vec![PolicyTest {
                src: Selector::parse("tag:agent").unwrap(),
                dst: Selector::parse("tag:db").unwrap(),
                port: PortSpec::parse("tcp:5432").unwrap(),
                expect: Expect::Allow,
            }],
            endpoints: vec![IngressEndpointSpec {
                name: NodeName::parse("public-api").unwrap(),
                gateway: Selector::parse("node:gw1").unwrap(),
                listen: PortSpec::parse("tcp:8443").unwrap(),
                target: Selector::parse("node:api").unwrap(),
                port: PortSpec::parse("tcp:8080").unwrap(),
                allow_cidrs: vec![Ipv4Cidr::parse("0.0.0.0/0").unwrap()],
                expires_at: Some(UtcTimestamp::parse("2030-01-01T00:00:00Z").unwrap()),
            }],
            routes: vec![
                RouteSpec {
                    name: "corp-lan".to_owned(),
                    via: RouteVia::one(Selector::parse("node:router1").unwrap()),
                    targets: vec![
                        RouteTarget::parse("10.0.0.0/8").unwrap(),
                        RouteTarget::parse("198.51.100.10").unwrap(),
                        RouteTarget::parse("*.corp.internal").unwrap(),
                    ],
                    ports: vec![PortSpec::parse("tcp:443").unwrap(), PortSpec::Icmp],
                    src: vec![Selector::Any],
                },
                RouteSpec {
                    name: "ha-route".to_owned(),
                    via: RouteVia::new(vec![
                        Selector::parse("node:router1").unwrap(),
                        Selector::parse("node:router2").unwrap(),
                    ]),
                    targets: vec![RouteTarget::parse("db.example.com").unwrap()],
                    ports: vec![PortSpec::Any],
                    src: vec![Selector::parse("tag:app").unwrap()],
                },
            ],
        };
        let serialized = serde_json::to_value(&full_doc).expect("serialize full PolicyDocument");
        assert!(
            PolicyDocument::parse_json(&serde_json::to_vec(&serialized).unwrap()).is_ok(),
            "full_doc must parse and validate"
        );
        if let Err(err) = validate_against_schema(&schema, &schema, &serialized, "$") {
            panic!("serialized PolicyDocument failed schema: {err}");
        }

        // Representative valid fixtures.
        let valid_fixtures = vec![
            (
                "minimal empty document without routes",
                serde_json::json!({
                    "rules": [],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "rules, tests, null expires_at, and routes",
                serde_json::json!({
                    "rules": [
                        {"src": ["node:laptop"], "dst": ["*"], "ports": ["*"]}
                    ],
                    "tests": [
                        {"src": "node:laptop", "dst": "tag:db", "port": "udp:53", "expect": "deny"}
                    ],
                    "endpoints": [
                        {
                            "name": "web",
                            "gateway": "node:gw1",
                            "listen": "tcp:8443",
                            "target": "node:app1",
                            "port": "tcp:8080",
                            "allow_cidrs": ["203.0.113.0/24"],
                            "expires_at": null
                        }
                    ],
                    "routes": []
                }),
            ),
        ];
        for (label, fixture) in valid_fixtures {
            assert!(
                PolicyDocument::parse_json(&serde_json::to_vec(&fixture).unwrap()).is_ok(),
                "valid fixture {label:?} should pass PolicyDocument::parse_json"
            );
            validate_against_schema(&schema, &schema, &fixture, "$")
                .unwrap_or_else(|e| panic!("valid fixture {label:?} failed schema: {e}"));
        }

        // Representative invalid fixtures: both PolicyDocument::parse_json and the schema must reject them.
        let invalid_fixtures = vec![
            (
                "unknown top-level $schema field",
                serde_json::json!({
                    "$schema": "https://docs.latchet.dev/spec/policy.schema.json",
                    "rules": [],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "unknown top-level typo field",
                serde_json::json!({
                    "rules": [],
                    "tests": [],
                    "endpoints": [],
                    "extra": true
                }),
            ),
            (
                "missing required endpoints array",
                serde_json::json!({
                    "rules": [],
                    "tests": []
                }),
            ),
            (
                "unknown field in rule",
                serde_json::json!({
                    "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"], "action": "allow"}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "empty src array in rule",
                serde_json::json!({
                    "rules": [{"src": [], "dst": ["*"], "ports": ["tcp:80"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "duplicate dst selector in rule",
                serde_json::json!({
                    "rules": [{"src": ["*"], "dst": ["tag:db", "tag:db"], "ports": ["tcp:5432"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "shared selector in rule src",
                serde_json::json!({
                    "rules": [{"src": ["shared:nas"], "dst": ["*"], "ports": ["tcp:80"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "icmp in rule ports",
                serde_json::json!({
                    "rules": [{"src": ["*"], "dst": ["*"], "ports": ["icmp"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "port zero in rule ports",
                serde_json::json!({
                    "rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:0"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "leading zero port in rule ports",
                serde_json::json!({
                    "rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:080"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "out of range port 65536",
                serde_json::json!({
                    "rules": [{"src": ["*"], "dst": ["*"], "ports": ["tcp:65536"]}],
                    "tests": [],
                    "endpoints": []
                }),
            ),
            (
                "wildcard port in self test",
                serde_json::json!({
                    "rules": [],
                    "tests": [{"src": "*", "dst": "tag:db", "port": "*", "expect": "allow"}],
                    "endpoints": []
                }),
            ),
            (
                "invalid expect enum in self test",
                serde_json::json!({
                    "rules": [],
                    "tests": [{"src": "*", "dst": "tag:db", "port": "tcp:80", "expect": "reject"}],
                    "endpoints": []
                }),
            ),
            (
                "non-node selector for endpoint gateway",
                serde_json::json!({
                    "rules": [],
                    "tests": [],
                    "endpoints": [{
                        "name": "web",
                        "gateway": "tag:gw",
                        "listen": "tcp:8443",
                        "target": "node:app",
                        "port": "tcp:8080",
                        "allow_cidrs": ["0.0.0.0/0"]
                    }]
                }),
            ),
            (
                "udp port in endpoint listen",
                serde_json::json!({
                    "rules": [],
                    "tests": [],
                    "endpoints": [{
                        "name": "web",
                        "gateway": "node:gw",
                        "listen": "udp:8443",
                        "target": "node:app",
                        "port": "tcp:8080",
                        "allow_cidrs": ["0.0.0.0/0"]
                    }]
                }),
            ),
            (
                "empty route via array",
                serde_json::json!({
                    "rules": [],
                    "tests": [],
                    "endpoints": [],
                    "routes": [{
                        "name": "lan",
                        "via": [],
                        "targets": ["10.0.0.0/8"],
                        "ports": ["tcp:443"],
                        "src": ["*"]
                    }]
                }),
            ),
            (
                "all-digits-and-dots route target",
                serde_json::json!({
                    "rules": [],
                    "tests": [],
                    "endpoints": [],
                    "routes": [{
                        "name": "lan",
                        "via": "node:gw",
                        "targets": ["999.999.999.999"],
                        "ports": ["tcp:443"],
                        "src": ["*"]
                    }]
                }),
            ),
        ];

        for (label, fixture) in invalid_fixtures {
            assert!(
                PolicyDocument::parse_json(&serde_json::to_vec(&fixture).unwrap()).is_err(),
                "invalid fixture {label:?} should fail PolicyDocument::parse_json"
            );
            assert!(
                validate_against_schema(&schema, &schema, &fixture, "$").is_err(),
                "invalid fixture {label:?} should fail policy.schema.json"
            );
        }
    }
}
