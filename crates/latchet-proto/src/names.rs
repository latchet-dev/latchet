//! Custom names and the IPv6 overlay address rules.
//!
//! Both are pure functions of data that is already in the network map, so the
//! server and every node compute the same answer and a node can check what the
//! server sent instead of trusting it.

use std::borrow::Cow;
use std::fmt;
use std::net::Ipv6Addr;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::identity::{NetworkId, NodeId, Tag};
use crate::routes::HostPattern;

/// Largest number of custom names one network may carry.
pub const MAX_NAMES: usize = 1024;

/// Largest number of targets one custom name may have.
pub const MAX_NAME_TARGETS: usize = 8;

/// Fewest labels a custom name needs: a name with one label would shadow the
/// short node names the search domain adds.
pub const MIN_NAME_LABELS: usize = 2;

/// What a custom name points at.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NameTarget {
    /// One node, by key.
    Node {
        /// The node's key.
        key: NodeId,
    },
}

impl Serialize for NameTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        match self {
            NameTarget::Node { key } => {
                map.serialize_entry("kind", "node")?;
                map.serialize_entry("key", key)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for NameTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Explicit map visitor keeps internally tagged strictness (`deny_unknown_fields`)
        // without instantiating serde's buffered `ContentDeserializer`.
        struct NameTargetVisitor;

        impl<'de> Visitor<'de> for NameTargetVisitor {
            type Value = NameTarget;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a custom name target object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NameTarget, A::Error> {
                let mut kind: Option<String> = None;
                let mut key: Option<NodeId> = None;
                while let Some(field) = map.next_key::<Cow<'de, str>>()? {
                    match field.as_ref() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "key" => {
                            if key.is_some() {
                                return Err(de::Error::duplicate_field("key"));
                            }
                            key = Some(map.next_value()?);
                        }
                        other => return Err(de::Error::unknown_field(other, &["kind", "key"])),
                    }
                }
                let Some(kind) = kind else {
                    return Err(de::Error::missing_field("kind"));
                };
                if kind != "node" {
                    return Err(de::Error::unknown_variant(&kind, &["node"]));
                }
                let Some(key) = key else {
                    return Err(de::Error::missing_field("key"));
                };
                Ok(NameTarget::Node { key })
            }
        }

        deserializer.deserialize_map(NameTargetVisitor)
    }
}

impl NameTarget {
    /// The node this target names.
    pub fn node(&self) -> NodeId {
        match self {
            NameTarget::Node { key } => *key,
        }
    }
}

/// What an administrator pointed a custom name at: a node, or every node that
/// carries a tag.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NameSource {
    /// One node, by key.
    Node {
        /// The node's key.
        key: NodeId,
    },
    /// Every node with this tag.
    Tag {
        /// The tag.
        tag: Tag,
    },
}

impl Serialize for NameSource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        match self {
            NameSource::Node { key } => {
                map.serialize_entry("kind", "node")?;
                map.serialize_entry("key", key)?;
            }
            NameSource::Tag { tag } => {
                map.serialize_entry("kind", "tag")?;
                map.serialize_entry("tag", tag)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for NameSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameSourceVisitor;

        impl<'de> Visitor<'de> for NameSourceVisitor {
            type Value = NameSource;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a custom name source object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<NameSource, A::Error> {
                let mut kind: Option<String> = None;
                let mut key: Option<NodeId> = None;
                let mut tag: Option<Tag> = None;
                while let Some(field) = map.next_key::<Cow<'de, str>>()? {
                    match field.as_ref() {
                        "kind" => {
                            if kind.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            kind = Some(map.next_value()?);
                        }
                        "key" => {
                            if key.is_some() {
                                return Err(de::Error::duplicate_field("key"));
                            }
                            key = Some(map.next_value()?);
                        }
                        "tag" => {
                            if tag.is_some() {
                                return Err(de::Error::duplicate_field("tag"));
                            }
                            tag = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["kind", "key", "tag"]))
                        }
                    }
                }
                let Some(kind) = kind else {
                    return Err(de::Error::missing_field("kind"));
                };
                match kind.as_str() {
                    "node" => {
                        if tag.is_some() {
                            return Err(de::Error::unknown_field("tag", &["kind", "key"]));
                        }
                        let Some(key) = key else {
                            return Err(de::Error::missing_field("key"));
                        };
                        Ok(NameSource::Node { key })
                    }
                    "tag" => {
                        if key.is_some() {
                            return Err(de::Error::unknown_field("key", &["kind", "tag"]));
                        }
                        let Some(tag) = tag else {
                            return Err(de::Error::missing_field("tag"));
                        };
                        Ok(NameSource::Tag { tag })
                    }
                    other => Err(de::Error::unknown_variant(other, &["node", "tag"])),
                }
            }
        }

        deserializer.deserialize_map(NameSourceVisitor)
    }
}

/// A custom name as the administrator stored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameDef {
    /// A DNS name, or a name with a leading `*.`; lower case.
    pub name: String,
    /// What it points at, 1..8 entries, sorted and unique.
    pub targets: Vec<NameSource>,
}

/// One custom name and the nodes behind it that the receiver can see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameEntry {
    /// A DNS name, or a name with a leading `*.`; lower case.
    pub name: String,
    /// The visible targets, sorted by key, unique, 1..8 entries.
    #[serde(deserialize_with = "crate::bounded::list::<_, _, MAX_NAME_TARGETS>")]
    pub targets: Vec<NameTarget>,
}

/// Why a name or a list of names was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// The name is not a lower case DNS name with at least two labels.
    #[error("a custom name must be a lower case DNS name with at least two labels, optionally starting with *.")]
    Syntax,
    /// A wildcard name needs at least two labels after the `*.`.
    #[error("a wildcard name needs at least two labels after *.")]
    WildcardTooBroad,
    /// More names than the limit.
    #[error("a network carries at most {MAX_NAMES} custom names")]
    TooMany,
    /// An entry has no targets or more than the limit.
    #[error("a custom name has 1..{MAX_NAME_TARGETS} targets")]
    Targets,
    /// The names are not sorted and unique.
    #[error("custom names must be sorted by name and unique")]
    Order,
    /// The targets of one name are not sorted and unique.
    #[error("the targets of a custom name must be sorted by key and unique")]
    TargetOrder,
}

/// Checks one name and returns its canonical (lower case) form.
pub fn parse_name(text: &str) -> Result<String, NameError> {
    let pattern = HostPattern::parse(text).map_err(|_| NameError::Syntax)?;
    let canonical = pattern.as_str();
    let body = canonical.strip_prefix("*.").unwrap_or(canonical);
    if body.split('.').count() < MIN_NAME_LABELS {
        return Err(if canonical.len() != body.len() {
            NameError::WildcardTooBroad
        } else {
            NameError::Syntax
        });
    }
    Ok(canonical.to_owned())
}

/// Checks a network suffix: a lower case DNS name without a wildcard that is
/// either two or more labels, or one label that contains a hyphen or a digit.
///
/// Every ASCII top-level domain is letters only, so a single label with a
/// hyphen or a digit can never be one, and a suffix like that cannot collide
/// with a name on the public internet.
pub fn parse_suffix(text: &str) -> Result<String, NameError> {
    if text.starts_with("*.") {
        return Err(NameError::Syntax);
    }
    let canonical = match parse_name(text) {
        Ok(canonical) => canonical,
        Err(error) => {
            let single = !text.contains('.');
            return match HostPattern::parse(text) {
                Ok(pattern) if single && is_safe_single_label(pattern.as_str()) => {
                    Ok(pattern.as_str().to_owned())
                }
                _ => Err(error),
            };
        }
    };
    Ok(canonical)
}

fn is_safe_single_label(label: &str) -> bool {
    label
        .bytes()
        .any(|byte| byte == b'-' || byte.is_ascii_digit())
}

/// Validates the list as the netmap carries it.
pub fn validate_names(entries: &[NameEntry]) -> Result<(), NameError> {
    if entries.len() > MAX_NAMES {
        return Err(NameError::TooMany);
    }
    let mut previous: Option<&str> = None;
    for entry in entries {
        if parse_name(&entry.name)? != entry.name {
            return Err(NameError::Syntax);
        }
        if previous.is_some_and(|previous| previous.as_bytes() >= entry.name.as_bytes()) {
            return Err(NameError::Order);
        }
        previous = Some(&entry.name);
        if entry.targets.is_empty() || entry.targets.len() > MAX_NAME_TARGETS {
            return Err(NameError::Targets);
        }
        if entry.targets.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(NameError::TargetOrder);
        }
    }
    Ok(())
}

/// The entry that answers a host name: an exact name first, otherwise the
/// wildcard with the longest suffix.
pub fn lookup_name<'a>(entries: &'a [NameEntry], host: &str) -> Option<&'a NameEntry> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(exact) = entries.iter().find(|entry| entry.name == host) {
        return Some(exact);
    }
    let mut best: Option<&NameEntry> = None;
    for entry in entries {
        let Some(suffix) = entry.name.strip_prefix("*.") else {
            continue;
        };
        let covers = host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.';
        if covers && best.is_none_or(|current| entry.name.len() > current.name.len()) {
            best = Some(entry);
        }
    }
    best
}

const NETWORK_PREFIX_DOMAIN: &[u8] = b"latchet overlay-ip6 network prefix v1";
const NODE_SUFFIX_DOMAIN: &[u8] = b"latchet overlay-ip6 node suffix v1";

fn sha256(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(domain);
    context.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(context.finish().as_ref());
    out
}

/// The /48 unique local prefix of a network: `fd` and the first 40 bits of
/// SHA-256 over the domain string and the network id.
pub fn network_prefix(network: &NetworkId) -> [u8; 6] {
    let hash = sha256(NETWORK_PREFIX_DOMAIN, network.as_bytes());
    let mut prefix = [0u8; 6];
    prefix[0] = 0xfd;
    prefix[1..].copy_from_slice(&hash[..5]);
    prefix
}

/// The IPv6 overlay address of a node: the network prefix followed by the first
/// 80 bits of SHA-256 over the domain string and the node key.
pub fn node_ip6(network: &NetworkId, node: &NodeId) -> Ipv6Addr {
    let prefix = network_prefix(network);
    let hash = sha256(NODE_SUFFIX_DOMAIN, node.as_bytes());
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&prefix);
    octets[6..].copy_from_slice(&hash[..10]);
    Ipv6Addr::from(octets)
}

/// A custom name may survive network lock only outside the managed namespace.
/// Wildcards above the suffix also cover every managed service.
pub fn outside_suffix(name: &str, suffix: &str) -> bool {
    fn under(name: &str, domain: &str) -> bool {
        name == domain
            || name
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }
    !under(name, suffix)
        && !name
            .strip_prefix("*.")
            .is_some_and(|domain| under(suffix, domain))
}

/// Signed destination tags reserve the corresponding service label. Never
/// infer membership from the spelling of an individual node's name.
pub fn signed_service_tags<'a>(
    document: &'a crate::policy::PolicyDocument,
    suffix: &str,
) -> Vec<(String, &'a Tag)> {
    let mut services = Vec::new();
    for rule in &document.rules {
        for selector in &rule.dst {
            let crate::policy::Selector::Tag(tag) = selector else {
                continue;
            };
            let Some(label) = tag
                .as_str()
                .strip_prefix("svc-")
                .filter(|s| !crate::identity::is_reserved_label(s))
                .and_then(|s| crate::identity::NodeName::parse(s).ok())
            else {
                continue;
            };
            let name = label.with_suffix(suffix);
            // Keep even an overlong FQDN: callers must reject the suffix
            // rather than silently releasing the signed service label.
            if let Err(i) = services.binary_search_by(|(n, _): &(String, &Tag)| n.cmp(&name)) {
                if services.len() <= MAX_NAMES {
                    services.insert(i, (name, tag));
                }
            }
        }
    }
    services
}

/// Name definitions for the control plane, derived from the signed policy.
pub fn signed_services(document: &crate::policy::PolicyDocument, suffix: &str) -> Vec<NameDef> {
    signed_service_tags(document, suffix)
        .into_iter()
        .map(|(name, tag)| NameDef {
            name,
            targets: vec![NameSource::Tag { tag: tag.clone() }],
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    fn entry(name: &str, targets: &[u8]) -> NameEntry {
        NameEntry {
            name: name.to_owned(),
            targets: targets
                .iter()
                .map(|byte| NameTarget::Node { key: key(*byte) })
                .collect(),
        }
    }

    #[test]
    fn name_syntax() {
        assert_eq!(parse_name("API.Example.com").unwrap(), "api.example.com");
        assert_eq!(
            parse_name("*.dev.example.com").unwrap(),
            "*.dev.example.com"
        );
        assert_eq!(
            parse_name("postgres.latchet.internal").unwrap(),
            "postgres.latchet.internal"
        );
        for bad in [
            "", "db", "*.com", "a.*.com", "*", "a..b", "-a.b", "a.b-", "1.2.3.4", "a_b.c", ".a.b",
            "a.b.", "*.*.a.b", "a b.c",
        ] {
            assert!(parse_name(bad).is_err(), "{bad} must be rejected");
        }
        let long = format!("{}.com", "a".repeat(64));
        assert!(parse_name(&long).is_err());
        assert!(parse_suffix("int.example.com").is_ok());
        assert!(parse_suffix("internal").is_err());
        assert!(parse_suffix("com").is_err());
        assert_eq!(parse_suffix("acme-net").unwrap(), "acme-net");
        assert_eq!(parse_suffix("net1").unwrap(), "net1");
        assert_eq!(parse_suffix("Acme-Net").unwrap(), "acme-net");
        assert!(parse_suffix("-net").is_err());
        assert!(parse_suffix("*.acme-net").is_err());
        assert!(parse_suffix("acme_net").is_err());
        assert!(parse_suffix("*.example.com").is_err());
    }

    #[test]
    fn exact_beats_wildcard_and_longest_wildcard_wins() {
        let entries = vec![
            entry("*.dev.example.com", &[1]),
            entry("*.example.com", &[2]),
            entry("api.dev.example.com", &[3]),
        ];
        let node = |host: &str| lookup_name(&entries, host).map(|e| e.targets[0].node());
        assert_eq!(node("api.dev.example.com"), Some(key(3)));
        assert_eq!(node("API.DEV.example.com."), Some(key(3)));
        assert_eq!(node("x.dev.example.com"), Some(key(1)));
        assert_eq!(node("a.b.dev.example.com"), Some(key(1)));
        assert_eq!(node("www.example.com"), Some(key(2)));
        assert_eq!(node("dev.example.com"), Some(key(2)));
        assert_eq!(node("example.com"), None);
        assert_eq!(node("notexample.com"), None);
    }

    #[test]
    fn list_rules() {
        assert_eq!(validate_names(&[entry("a.example.com", &[1, 2])]), Ok(()));
        assert_eq!(
            validate_names(&[entry("b.example.com", &[1]), entry("a.example.com", &[1])]),
            Err(NameError::Order)
        );
        assert_eq!(
            validate_names(&[entry("a.example.com", &[1]), entry("a.example.com", &[1])]),
            Err(NameError::Order)
        );
        assert_eq!(
            validate_names(&[entry("a.example.com", &[])]),
            Err(NameError::Targets)
        );
        assert_eq!(
            validate_names(&[entry("a.example.com", &[1, 2, 3, 4, 5, 6, 7, 8, 9])]),
            Err(NameError::Targets)
        );
        assert_eq!(
            validate_names(&[entry("a.example.com", &[2, 1])]),
            Err(NameError::TargetOrder)
        );
        assert_eq!(
            validate_names(&[entry("A.example.com", &[1])]),
            Err(NameError::Syntax)
        );
        let many: Vec<NameEntry> = (0..=MAX_NAMES)
            .map(|index| entry(&format!("n{index:05}.example.com"), &[1]))
            .collect();
        assert_eq!(validate_names(&many), Err(NameError::TooMany));
    }

    #[test]
    fn wire_shape_is_strict() {
        let text = r#"[{"name":"api.example.com","targets":[{"kind":"node","key":"0101010101010101010101010101010101010101010101010101010101010101"}]}]"#;
        let parsed: Vec<NameEntry> = serde_json::from_str(text).unwrap();
        assert_eq!(parsed, vec![entry("api.example.com", &[1])]);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), text);
        let reordered = r#"[{"targets":[{"key":"0101010101010101010101010101010101010101010101010101010101010101","kind":"node"}],"name":"api.example.com"}]"#;
        assert_eq!(
            serde_json::from_str::<Vec<NameEntry>>(reordered).unwrap(),
            parsed
        );
        let other_kind = text.replace("\"node\"", "\"route\"");
        assert!(serde_json::from_str::<Vec<NameEntry>>(&other_kind).is_err());
        let extra = text.replace("\"kind\"", "\"x\":1,\"kind\"");
        assert!(serde_json::from_str::<Vec<NameEntry>>(&extra).is_err());
        let dup = text.replace("\"kind\"", "\"kind\":\"node\",\"kind\"");
        assert!(serde_json::from_str::<Vec<NameEntry>>(&dup).is_err());

        let node_src: NameSource = serde_json::from_str(
            r#"{"key":"0101010101010101010101010101010101010101010101010101010101010101","kind":"node"}"#,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&node_src).unwrap(),
            r#"{"kind":"node","key":"0101010101010101010101010101010101010101010101010101010101010101"}"#
        );
        let tag_src: NameSource = serde_json::from_str(r#"{"tag":"api","kind":"tag"}"#).unwrap();
        // Owned keys (a stored JSON value) and escaped keys cannot be borrowed.
        let owned: NameSource =
            serde_json::from_value(serde_json::json!({"kind": "tag", "tag": "api"})).unwrap();
        assert_eq!(owned, tag_src);
        let escaped: NameSource =
            serde_json::from_str(r#"{"t\u0061g":"api","kind":"tag"}"#).unwrap();
        assert_eq!(escaped, tag_src);
        let target: NameTarget =
            serde_json::from_value(serde_json::to_value(NameTarget::Node { key: key(7) }).unwrap())
                .unwrap();
        assert_eq!(target, NameTarget::Node { key: key(7) });
        assert_eq!(
            serde_json::to_string(&tag_src).unwrap(),
            r#"{"kind":"tag","tag":"api"}"#
        );
        assert!(serde_json::from_str::<NameSource>(r#"{"kind":"node","tag":"api"}"#).is_err());
        assert!(serde_json::from_str::<NameSource>(
            r#"{"kind":"tag","key":"0101010101010101010101010101010101010101010101010101010101010101"}"#
        )
        .is_err());
    }

    #[test]
    fn ip6_fixed_vectors() {
        // The vectors come from an independent SHA-256 implementation.
        let network = NetworkId::from_bytes([7u8; 16]);
        assert_eq!(hex::encode(network_prefix(&network)), VECTOR_PREFIX);
        assert_eq!(node_ip6(&network, &key(1)).to_string(), VECTOR_NODE_1);
        assert_eq!(node_ip6(&network, &key(2)).to_string(), VECTOR_NODE_2);
        let other = NetworkId::from_bytes([8u8; 16]);
        assert_eq!(
            node_ip6(&other, &key(1)).to_string(),
            VECTOR_OTHER_NET_NODE_1
        );
        // The host part depends on the key only; the prefix on the network only.
        assert_eq!(
            node_ip6(&network, &key(1)).octets()[6..],
            node_ip6(&other, &key(1)).octets()[6..]
        );
        assert_eq!(
            node_ip6(&network, &key(1)).octets()[..6],
            node_ip6(&network, &key(2)).octets()[..6]
        );
        assert_eq!(node_ip6(&network, &key(1)).octets()[0], 0xfd);
    }

    const VECTOR_PREFIX: &str = "fd88833a6602";
    const VECTOR_NODE_1: &str = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128";
    const VECTOR_NODE_2: &str = "fd88:833a:6602:ed53:8f7b:d3f9:387f:220e";
    const VECTOR_OTHER_NET_NODE_1: &str = "fdc6:6759:36ab:7b4e:61b8:69b4:5cb:a128";
}
