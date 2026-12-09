//! Identities: node ids, node names, tags, join keys and overlay addresses.
//!
//! A node identity is an ed25519 public key. Everything a peer or a user sees is
//! derived from it, and every text form is canonical: one key has exactly one
//! spelling, so comparing text and comparing keys is the same operation.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::b64;
use crate::ip::Ipv4Cidr;
use crate::limits::{
    MAX_HOSTNAME_LEN, MAX_JOIN_SECRET_LEN, MAX_JOIN_TOKEN_ENDPOINTS, MAX_JOIN_TOKEN_LEN,
    MAX_JOIN_TOKEN_PAYLOAD, MAX_NODE_NAME_LEN, MAX_TAG_LEN, MIN_JOIN_SECRET_LEN,
};
use crate::naming;

/// Length of a node id in bytes.
pub const NODE_ID_LEN: usize = 32;
/// Length of the canonical hexadecimal text form of a node id.
pub const NODE_ID_TEXT_LEN: usize = 64;
/// Number of hexadecimal characters used by the short display form.
pub const NODE_ID_SHORT_LEN: usize = 10;

/// Why a text identity value was rejected.
///
/// The variants carry no attacker-controlled text beyond a single offending
/// character, so an error can be shown to the user without leaking a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// The node id text is not exactly 64 lowercase hex characters.
    #[error("node id must be exactly 64 lowercase hexadecimal characters")]
    InvalidNodeId,
    /// The node name is empty.
    #[error("node name must not be empty")]
    EmptyName,
    /// The node name is longer than one DNS label.
    #[error("node name must be at most 63 characters")]
    NameTooLong,
    /// The node name contains a character outside the allowed set.
    #[error("node name contains an invalid character")]
    NameInvalidChar,
    /// The node name starts or ends with a hyphen.
    #[error("node name must not start or end with a hyphen")]
    NameHyphen,
    /// The tag is empty.
    #[error("tag must not be empty")]
    EmptyTag,
    /// The tag is longer than the limit.
    #[error("tag must be at most 63 characters")]
    TagTooLong,
    /// The tag contains a character outside the allowed set.
    #[error("tag contains an invalid character")]
    TagInvalidChar,
    /// The join key is shorter than the minimum.
    #[error("join key is too short")]
    SecretTooShort,
    /// The join key is longer than the maximum.
    #[error("join key is too long")]
    SecretTooLong,
    /// The join key contains a character outside base64url.
    #[error("join key must be unpadded base64url")]
    SecretAlphabet,
    /// The join key does not start with the expected prefix.
    #[error("join key must start with the documented prefix")]
    TokenPrefix,
    /// The join key is longer than the limit.
    #[error("join key is too long")]
    TokenTooLong,
    /// The encoded part of the join key is not canonical base64url.
    #[error("join key is not canonical unpadded base64url")]
    TokenEncoding,
    /// The decoded join key is not the documented JSON object.
    #[error("join key does not contain the documented fields")]
    TokenSchema,
    /// The join key endpoint is not "host:port".
    #[error("join key endpoint must be host:port")]
    EndpointText,
    /// The join key host name is not valid.
    #[error("join key host is not a valid name or IPv4 address")]
    EndpointHost,
    /// The join key port is zero or out of range.
    #[error("join key port must be between 1 and 65535")]
    EndpointPort,
    /// The overlay address is outside the configured range.
    #[error("address is outside the overlay range")]
    OverlayOutOfRange,
    /// The network id is not 22 base64url characters decoding to 16 bytes.
    #[error("network id must be 22 base64url characters decoding to 16 bytes")]
    InvalidNetworkId,
}

/// An ed25519 public key that identifies a node.
///
/// The canonical text form is 64 lowercase hexadecimal characters. The short
/// display form is the first ten of them, which is what logs and status output
/// show so that keys cannot be confused with each other at a glance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; NODE_ID_LEN]);

impl NodeId {
    /// Wraps 32 public key bytes that the caller already validated through the
    /// TLS handshake or a signature.
    pub const fn from_bytes(bytes: [u8; NODE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies a byte slice, rejecting any length other than 32.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        let bytes: [u8; NODE_ID_LEN] =
            bytes.try_into().map_err(|_| IdentityError::InvalidNodeId)?;
        Ok(Self(bytes))
    }

    /// The raw public key bytes.
    pub const fn as_bytes(&self) -> &[u8; NODE_ID_LEN] {
        &self.0
    }

    /// Parses the canonical 64 lowercase hexadecimal text form.
    ///
    /// Uppercase is rejected: accepting it would give one key two spellings and
    /// make text equality differ from key equality.
    pub fn from_hex(text: &str) -> Result<Self, IdentityError> {
        if text.len() != NODE_ID_TEXT_LEN {
            return Err(IdentityError::InvalidNodeId);
        }
        let mut out = [0u8; NODE_ID_LEN];
        for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
            let hi = lower_hex_digit(pair[0]).ok_or(IdentityError::InvalidNodeId)?;
            let lo = lower_hex_digit(pair[1]).ok_or(IdentityError::InvalidNodeId)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// The canonical 64 character text form.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(NODE_ID_TEXT_LEN);
        for byte in self.0 {
            out.push(lower_hex_char(byte >> 4));
            out.push(lower_hex_char(byte & 0x0f));
        }
        out
    }

    /// The short display form: the first ten hexadecimal characters.
    pub fn short(&self) -> String {
        self.to_hex()[..NODE_ID_SHORT_LEN].to_owned()
    }
}

fn lower_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn lower_hex_char(nibble: u8) -> char {
    char::from(if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + nibble - 10
    })
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.to_hex())
    }
}

impl FromStr for NodeId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        NodeId::from_hex(s)
    }
}

impl Serialize for NodeId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for NodeId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(NodeIdVisitor)
    }
}

struct NodeIdVisitor;

impl Visitor<'_> for NodeIdVisitor {
    type Value = NodeId;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("64 lowercase hexadecimal characters")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<NodeId, E> {
        NodeId::from_hex(value).map_err(E::custom)
    }
}

/// Length of the network id text form.
pub const NETWORK_ID_TEXT_LEN: usize = 22;
/// Length of a network id in bytes.
pub const NETWORK_ID_LEN: usize = 16;

/// The identifier of one network.
///
/// It is 16 random bytes shown as 22 unpadded base64url characters. The text
/// form is canonical, so a network id that round-trips is the same network.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetworkId([u8; NETWORK_ID_LEN]);

impl NetworkId {
    /// Wraps the raw bytes.
    pub const fn from_bytes(bytes: [u8; NETWORK_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Copies a byte slice, rejecting any length other than 16.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        let bytes: [u8; NETWORK_ID_LEN] = bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidNetworkId)?;
        Ok(Self(bytes))
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; NETWORK_ID_LEN] {
        &self.0
    }

    /// Parses the canonical 22 character base64url text form.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        if text.len() != NETWORK_ID_TEXT_LEN {
            return Err(IdentityError::InvalidNetworkId);
        }
        let bytes =
            b64::decode(text, NETWORK_ID_LEN).map_err(|_| IdentityError::InvalidNetworkId)?;
        Self::from_slice(&bytes)
    }

    /// The canonical 22 character text form.
    pub fn to_text(&self) -> String {
        b64::encode(&self.0)
    }
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkId({})", self.to_text())
    }
}

impl FromStr for NetworkId {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        NetworkId::parse(s)
    }
}

impl Serialize for NetworkId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for NetworkId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NetworkIdVisitor;

        impl Visitor<'_> for NetworkIdVisitor {
            type Value = NetworkId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("22 base64url characters")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<NetworkId, E> {
                NetworkId::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(NetworkIdVisitor)
    }
}

/// Labels no node or service may take. Windows asks for `wpad` (proxy
/// auto-discovery) and `isatap` (IPv6 transition) under every DNS suffix it
/// knows; a peer that owned either name could answer those queries and steer a
/// machine's proxy settings.
pub const RESERVED_LABELS: [&str; 2] = ["wpad", "isatap"];

/// Whether `label` is one of [`RESERVED_LABELS`].
pub fn is_reserved_label(label: &str) -> bool {
    RESERVED_LABELS
        .iter()
        .any(|reserved| label.eq_ignore_ascii_case(reserved))
}

/// A node name: one DNS label, unique inside a network.
///
/// Lowercase letters, digits and hyphens only. A name may not start or end with
/// a hyphen because it is also used as the first label of a managed host name
/// for the optional TUN mode.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeName(String);

impl NodeName {
    /// Validates and stores a node name.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        if text.is_empty() {
            return Err(IdentityError::EmptyName);
        }
        if text.len() > MAX_NODE_NAME_LEN {
            return Err(IdentityError::NameTooLong);
        }
        if text.starts_with('-') || text.ends_with('-') {
            return Err(IdentityError::NameHyphen);
        }
        for byte in text.bytes() {
            if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-') {
                return Err(IdentityError::NameInvalidChar);
            }
        }
        Ok(Self(text.to_owned()))
    }

    /// The validated name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The fully qualified name as used by the managed hosts block.
    pub fn with_suffix(&self, suffix: &str) -> String {
        format!("{}.{}", self.0, suffix)
    }
}

impl fmt::Display for NodeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for NodeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeName({})", self.0)
    }
}

impl FromStr for NodeName {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        NodeName::parse(s)
    }
}

impl Serialize for NodeName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for NodeName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NameVisitor;

        impl Visitor<'_> for NameVisitor {
            type Value = NodeName;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a node name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<NodeName, E> {
                NodeName::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(NameVisitor)
    }
}

/// A tag granted by a join key. Nodes cannot grant tags to themselves.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tag(String);

impl Tag {
    /// Validates and stores a tag.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        if text.is_empty() {
            return Err(IdentityError::EmptyTag);
        }
        if text.len() > MAX_TAG_LEN {
            return Err(IdentityError::TagTooLong);
        }
        if text.starts_with('-') || text.ends_with('-') {
            return Err(IdentityError::TagInvalidChar);
        }
        for byte in text.bytes() {
            if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-') {
                return Err(IdentityError::TagInvalidChar);
            }
        }
        Ok(Self(text.to_owned()))
    }

    /// The validated tag.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag({})", self.0)
    }
}

impl FromStr for Tag {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Tag::parse(s)
    }
}

impl Serialize for Tag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Tag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TagVisitor;

        impl Visitor<'_> for TagVisitor {
            type Value = Tag;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a tag")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Tag, E> {
                Tag::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(TagVisitor)
    }
}

/// The join key inside a join key.
///
/// The secret is only ever printed redacted. Callers compare it by hashing the
/// decoded bytes, never by logging the text.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinSecret(String);

impl JoinSecret {
    /// Validates the canonical unpadded base64url text form.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        if text.len() < MIN_JOIN_SECRET_LEN {
            return Err(IdentityError::SecretTooShort);
        }
        if text.len() > MAX_JOIN_SECRET_LEN {
            return Err(IdentityError::SecretTooLong);
        }
        for byte in text.bytes() {
            let ok = byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
            if !ok {
                return Err(IdentityError::SecretAlphabet);
            }
        }
        // The text must be the canonical encoding of its bytes, so a secret has
        // exactly one spelling.
        b64::decode(text, MAX_JOIN_SECRET_LEN * 3 / 4)
            .map_err(|_| IdentityError::SecretAlphabet)?;
        Ok(Self(text.to_owned()))
    }

    /// The canonical text form. Only use it to hand the token to another
    /// component, never in logs.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The decoded secret bytes. Length is bounded by the text limit.
    pub fn decoded(&self) -> Result<Vec<u8>, IdentityError> {
        let limit = MAX_JOIN_SECRET_LEN * 3 / 4;
        b64::decode(&self.0, limit).map_err(|_| IdentityError::SecretAlphabet)
    }
}

impl fmt::Display for JoinSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Debug for JoinSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinSecret(<redacted>)")
    }
}

impl Serialize for JoinSecret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The wire form carries the secret itself; only the human facing
        // formatting is redacted.
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for JoinSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SecretVisitor;

        impl Visitor<'_> for SecretVisitor {
            type Value = JoinSecret;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an unpadded base64url join key")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<JoinSecret, E> {
                JoinSecret::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(SecretVisitor)
    }
}

/// The control plane address in a join key: "host:port".
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ControlEndpoint {
    host: String,
    port: u16,
}

impl ControlEndpoint {
    /// Parses "host:port". The host is a host name, a dotted IPv4 address or a
    /// bracketed IPv6 literal.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        if text.contains(' ') {
            return Err(IdentityError::EndpointText);
        }
        // An IPv6 literal is written in brackets, exactly as a URL or a socket
        // address writes it.
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, tail) = rest.split_once(']').ok_or(IdentityError::EndpointText)?;
            let port = tail.strip_prefix(':').ok_or(IdentityError::EndpointText)?;
            if host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(IdentityError::EndpointHost);
            }
            (host, port)
        } else {
            if text.contains('[') || text.contains(']') {
                return Err(IdentityError::EndpointText);
            }
            let (host, port) = text.rsplit_once(':').ok_or(IdentityError::EndpointText)?;
            if host.contains(':') || host.is_empty() {
                return Err(IdentityError::EndpointText);
            }
            validate_host(host)?;
            (host, port)
        };
        let port: u16 = port.parse().map_err(|_| IdentityError::EndpointPort)?;
        if port == 0 {
            return Err(IdentityError::EndpointPort);
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// The host name, dotted IPv4 literal or bare IPv6 literal.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

fn validate_host(host: &str) -> Result<(), IdentityError> {
    if host.is_empty() || host.len() > MAX_HOSTNAME_LEN {
        return Err(IdentityError::EndpointHost);
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(IdentityError::EndpointHost);
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(IdentityError::EndpointHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(IdentityError::EndpointHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(IdentityError::EndpointHost);
        }
    }
    Ok(())
}

impl fmt::Display for ControlEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.parse::<std::net::Ipv6Addr>().is_ok() {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl fmt::Debug for ControlEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for ControlEndpoint {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ControlEndpoint::parse(s)
    }
}

/// The JSON object carried inside a join key.
///
/// Decoding is strict: whitespace, reordered keys, extra members and duplicate
/// keys are outside the format, so every join key has exactly one encoding.
///
/// The optional `m` member names up to four additional control endpoints the
/// node tries after `u`: a network can be reachable through more than one
/// address and a token that carries only one of them stops working when that
/// address does. Every endpoint follows the same grammar as `u`.
///
/// The optional lock members carry the network lock material: `n` pins the
/// network key the node must verify every lock object with, `g` is the
/// admission grant signed by that network key and `a` is the admission private
/// key the node signs its own member declaration with. The grant is base64url of
/// the deterministic encoding from the lock module and the key is base64url of
/// its canonical PKCS#8 document. A token without them joins an unlocked
/// network exactly as before.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenJson {
    u: String,
    k: String,
    s: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    m: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    g: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    a: Option<String>,
}

/// A complete join key handed to a user or injected as LATCHET_JOIN.
///
/// The token itself contains the join key, so neither Debug nor Display ever
/// print it. Use [JoinToken::redacted] for a log-safe description.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinToken {
    endpoint: ControlEndpoint,
    /// Other control endpoints to try, in the token's order.
    ///
    /// Empty for a token that names one address; the primary endpoint above is
    /// always tried first when there is no remembered address.
    additional_endpoints: Vec<ControlEndpoint>,
    server_key: NodeId,
    secret: JoinSecret,
    lock: Option<LockMaterial>,
}

/// The network lock material a join key of a locked network carries.
///
/// The network key is public and the grant is a signed statement, but the
/// admission key is secret: it signs the member declaration that binds this
/// node's key to the grant, and an ephemeral node drops it after that signature.
/// What makes the lock work is that the node pins the network key and never
/// accepts a replacement.
#[derive(Clone, PartialEq, Eq)]
pub struct LockMaterial {
    /// The network key: the public key every lock object is verified with.
    pub network_key: NodeId,
    /// The admission grant, already signed by the network key.
    pub grant: crate::lock::Grant,
    /// The network-key signature over the grant.
    pub grant_signature: [u8; crate::lock::SIGNATURE_LEN],
    /// The admission key's PKCS#8 document.
    ///
    /// The node signs its member declaration with it at join time and then
    /// discards it, so a stolen token cannot admit a second node once the first
    /// one has joined under a one-use key.
    pub admission_key: Vec<u8>,
}

impl fmt::Debug for LockMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockMaterial")
            .field("network_key", &self.network_key.short())
            .field("grant_id", &crate::b64::encode(&self.grant.id))
            .finish_non_exhaustive()
    }
}

impl JoinToken {
    /// Builds a token from its validated parts.
    pub fn new(endpoint: ControlEndpoint, server_key: NodeId, secret: JoinSecret) -> Self {
        Self {
            endpoint,
            additional_endpoints: Vec::new(),
            server_key,
            secret,
            lock: None,
        }
    }

    /// Builds a token of a locked network.
    ///
    /// The grant must already carry the network-key signature and the member
    /// declaration the grant-key signature, because the token carries them as
    /// signed objects, not as fields to sign later.
    pub fn new_locked(
        endpoint: ControlEndpoint,
        server_key: NodeId,
        secret: JoinSecret,
        lock: LockMaterial,
    ) -> Self {
        Self {
            endpoint,
            additional_endpoints: Vec::new(),
            server_key,
            secret,
            lock: Some(lock),
        }
    }

    /// Parses and validates a token. Surrounding whitespace is ignored because
    /// tokens are often pasted or read from an environment variable.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        let text = text.trim();
        if text.len() > MAX_JOIN_TOKEN_LEN {
            return Err(IdentityError::TokenTooLong);
        }
        let payload = text
            .strip_prefix(naming::JOIN_TOKEN_PREFIX)
            .ok_or(IdentityError::TokenPrefix)?;
        if payload.is_empty() {
            return Err(IdentityError::TokenSchema);
        }
        let decoded = b64::decode(payload, MAX_JOIN_TOKEN_PAYLOAD)
            .map_err(|_| IdentityError::TokenEncoding)?;
        let json: TokenJson =
            crate::json::from_slice(&decoded).map_err(|_| IdentityError::TokenSchema)?;
        let endpoint = ControlEndpoint::parse(&json.u)?;
        let additional_endpoints = match json.m {
            None => Vec::new(),
            Some(texts) => {
                // A present but empty or oversized list is not a token this
                // format ever produces; the count bound keeps the node's dial
                // attempts bounded too.
                if texts.is_empty() || texts.len() > MAX_JOIN_TOKEN_ENDPOINTS {
                    return Err(IdentityError::TokenSchema);
                }
                texts
                    .iter()
                    .map(|text| ControlEndpoint::parse(text))
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        let server_key = NodeId::from_hex(&json.k).map_err(|_| IdentityError::TokenSchema)?;
        let secret = JoinSecret::parse(&json.s).map_err(|_| IdentityError::TokenSchema)?;
        let lock = match (json.n, json.g, json.a) {
            (None, None, None) => None,
            (Some(network_key), Some(grant), Some(admission_key)) => {
                let network_key =
                    NodeId::from_hex(&network_key).map_err(|_| IdentityError::TokenSchema)?;
                let grant_bytes = b64::decode(&grant, crate::limits::MAX_LOCK_GRANT_BYTES)
                    .map_err(|_| IdentityError::TokenSchema)?;
                let admission_key =
                    b64::decode(&admission_key, crate::limits::MAX_LOCK_ADMISSION_KEY_BYTES)
                        .map_err(|_| IdentityError::TokenSchema)?;
                let (grant, grant_signature) = crate::lock::Grant::decode_signed(&grant_bytes)
                    .map_err(|_| IdentityError::TokenSchema)?;
                Some(LockMaterial {
                    network_key,
                    grant,
                    grant_signature,
                    admission_key,
                })
            }
            // A partially locked token is a malformed token: the three members
            // exist together or not at all.
            _ => return Err(IdentityError::TokenSchema),
        };
        Ok(Self {
            endpoint,
            additional_endpoints,
            server_key,
            secret,
            lock,
        })
    }

    /// Encodes the canonical text form.
    pub fn encode(&self) -> String {
        let json = TokenJson {
            u: self.endpoint.to_string(),
            k: self.server_key.to_hex(),
            s: self.secret.as_str().to_owned(),
            m: (!self.additional_endpoints.is_empty()).then(|| {
                self.additional_endpoints
                    .iter()
                    .map(|endpoint| endpoint.to_string())
                    .collect()
            }),
            n: self.lock.as_ref().map(|lock| lock.network_key.to_hex()),
            g: self
                .lock
                .as_ref()
                .map(|lock| b64::encode(&lock.grant.encode_signed(&lock.grant_signature))),
            a: self
                .lock
                .as_ref()
                .map(|lock| b64::encode(&lock.admission_key)),
        };
        let bytes = serde_json::to_vec(&json).expect("join key fields always serialise");
        format!("{}{}", naming::JOIN_TOKEN_PREFIX, b64::encode(&bytes))
    }

    /// The control plane address.
    pub fn endpoint(&self) -> &ControlEndpoint {
        &self.endpoint
    }

    /// The other control endpoints the token names, in its order.
    ///
    /// Empty when the token names one address.
    pub fn additional_endpoints(&self) -> &[ControlEndpoint] {
        &self.additional_endpoints
    }

    /// Every control endpoint the token names: the primary one first.
    pub fn endpoints(&self) -> Vec<ControlEndpoint> {
        std::iter::once(self.endpoint.clone())
            .chain(self.additional_endpoints.iter().cloned())
            .collect()
    }

    /// Attaches the additional control endpoints of a multi-address token.
    ///
    /// The builder that creates tokens calls this; a parsed token accepts at
    /// most [MAX_JOIN_TOKEN_ENDPOINTS] of them, so a caller that adds more is
    /// building a token this format cannot encode and reads back.
    pub fn with_additional_endpoints(mut self, endpoints: Vec<ControlEndpoint>) -> Self {
        self.additional_endpoints = endpoints;
        self
    }

    /// The server key the control channel certificate must match.
    pub fn server_key(&self) -> NodeId {
        self.server_key
    }

    /// The join key.
    pub fn secret(&self) -> &JoinSecret {
        &self.secret
    }

    /// The network lock material, when the token belongs to a locked network.
    ///
    /// A node that receives one pins everything in it and then verifies every
    /// lock object against the pinned network key for its whole lifetime.
    pub fn lock(&self) -> Option<&LockMaterial> {
        self.lock.as_ref()
    }

    /// Attaches the lock material of a locked network.
    ///
    /// The admin tooling that signs the grant also holds the admission key, so
    /// it builds the complete token locally and never hands the key to the
    /// server.
    pub fn with_lock_material(mut self, lock: LockMaterial) -> Self {
        self.lock = Some(lock);
        self
    }

    /// A copy of this token without its lock material.
    ///
    /// A node keeps this after it has signed its member declaration, so the
    /// admission key does not stay in memory for the node's whole lifetime.
    pub fn without_lock_material(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            additional_endpoints: self.additional_endpoints.clone(),
            server_key: self.server_key,
            secret: self.secret.clone(),
            lock: None,
        }
    }

    /// A log-safe description: the endpoint and the server key prefix only.
    pub fn redacted(&self) -> String {
        let lock = self
            .lock
            .as_ref()
            .map(|lock| format!(", network_key={}", lock.network_key.short()))
            .unwrap_or_default();
        format!(
            "{}{{endpoint={}, server_key={}{}}}",
            naming::JOIN_TOKEN_PREFIX,
            self.endpoint,
            self.server_key.short(),
            lock
        )
    }
}

impl fmt::Display for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl FromStr for JoinToken {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        JoinToken::parse(s)
    }
}

const OVERLAY_CIDR_FALLBACK: Ipv4Cidr = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);

/// The overlay address range.
pub fn overlay_cidr() -> Ipv4Cidr {
    Ipv4Cidr::parse(naming::OVERLAY_IPV4_CIDR).unwrap_or(OVERLAY_CIDR_FALLBACK)
}

/// An address allocated from the overlay range.
///
/// Only the optional TUN mode and the managed hosts block use it; SDK mode does
/// not depend on it and never routes by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OverlayIpv4(Ipv4Addr);

impl OverlayIpv4 {
    /// Validates an address against the default overlay range.
    pub fn new(addr: Ipv4Addr) -> Result<Self, IdentityError> {
        Self::new_in(overlay_cidr(), addr)
    }

    /// Validates an address against a network's configured overlay range.
    pub fn new_in(cidr: Ipv4Cidr, addr: Ipv4Addr) -> Result<Self, IdentityError> {
        if cidr.contains(addr) {
            Ok(Self(addr))
        } else {
            Err(IdentityError::OverlayOutOfRange)
        }
    }

    /// Parses the dotted text form and validates the range.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        let addr: Ipv4Addr = text.parse().map_err(|_| IdentityError::OverlayOutOfRange)?;
        Self::new(addr)
    }

    /// The raw address.
    pub const fn addr(self) -> Ipv4Addr {
        self.0
    }
}

impl fmt::Display for OverlayIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl FromStr for OverlayIpv4 {
    type Err = IdentityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        OverlayIpv4::parse(s)
    }
}

impl Serialize for OverlayIpv4 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for OverlayIpv4 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OverlayVisitor;

        impl Visitor<'_> for OverlayVisitor {
            type Value = OverlayIpv4;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an overlay IPv4 address")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<OverlayIpv4, E> {
                OverlayIpv4::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(OverlayVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn key() -> NodeId {
        NodeId::from_hex(KEY_HEX).unwrap()
    }

    /// The decoded JSON text of a token, so a test can assert on members.
    fn payload_json(token: &JoinToken) -> String {
        let text = token.encode();
        let payload = text
            .strip_prefix(crate::naming::JOIN_TOKEN_PREFIX)
            .expect("a token carries the prefix");
        String::from_utf8(b64::decode(payload, MAX_JOIN_TOKEN_PAYLOAD).expect("payload"))
            .expect("json is utf8")
    }

    #[test]
    fn node_id_text_form_round_trips_and_is_strict() {
        assert_eq!(key().to_hex(), KEY_HEX);
        assert_eq!(key().to_string(), KEY_HEX);
        assert_eq!(key().short(), "0102030405");
        assert_eq!(
            NodeId::from_slice(&[0u8; 32]).unwrap().to_hex(),
            "0".repeat(64)
        );
        assert_eq!(
            NodeId::from_hex(&KEY_HEX.to_uppercase()).unwrap_err(),
            IdentityError::InvalidNodeId
        );
        assert_eq!(
            NodeId::from_hex(&KEY_HEX[..62]).unwrap_err(),
            IdentityError::InvalidNodeId
        );
        assert_eq!(
            NodeId::from_slice(&[0u8; 31]).unwrap_err(),
            IdentityError::InvalidNodeId
        );
        let json = serde_json::to_string(&key()).unwrap();
        assert_eq!(json, format!("\"{KEY_HEX}\""));
        assert_eq!(serde_json::from_str::<NodeId>(&json).unwrap(), key());
        assert!(serde_json::from_str::<NodeId>("\"ABC\"").is_err());
    }

    #[test]
    fn node_names_follow_dns_label_rules() {
        for ok in ["api", "db-1", "a", "x--y", "0abc", &"a".repeat(63)] {
            assert!(NodeName::parse(ok).is_ok(), "{ok} must be accepted");
        }
        for bad in ["", "-api", "api-", "API", "a_b", "api.db", &"a".repeat(64)] {
            assert!(NodeName::parse(bad).is_err(), "{bad} must be rejected");
        }
        assert_eq!(
            NodeName::parse("api")
                .unwrap()
                .with_suffix("latchet.internal"),
            "api.latchet.internal"
        );
    }

    #[test]
    fn tags_follow_the_documented_pattern() {
        assert!(Tag::parse("svc").is_ok());
        assert!(Tag::parse("my-tag-1").is_ok());
        assert!(Tag::parse(&"t".repeat(63)).is_ok());
        assert!(Tag::parse("").is_err());
        assert!(Tag::parse("Upper").is_err());
        assert!(Tag::parse("with_space").is_err());
        assert!(Tag::parse("-lead").is_err());
        assert!(Tag::parse("trail-").is_err());
        assert!(Tag::parse(&"t".repeat(64)).is_err());
    }

    #[test]
    fn join_token_known_vector() {
        // The example from the identity specification.
        let text = "latchet1.eyJ1IjoiY29udHJvbC5leGFtcGxlLm5ldDo3MzAwIiwiayI6IjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWYiLCJzIjoiWWszcFE3clQxbVo5eFcydkI0bkM2ZEU4ZkcwaEo1a0w3bU4xb1AzcVI1cyJ9";
        let token = JoinToken::new(
            ControlEndpoint::parse("control.example.net:7300").unwrap(),
            NodeId::from_slice(&[0x9f; 32]).unwrap(),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").unwrap(),
        );
        assert_eq!(token.encode(), text);
        assert_eq!(text.len(), 213);
        let parsed = JoinToken::parse(text).unwrap();
        assert_eq!(parsed, token);
        assert_eq!(parsed.endpoint().to_string(), "control.example.net:7300");
        assert_eq!(parsed.server_key().to_hex(), "9f".repeat(32));
        assert_eq!(
            parsed.secret().as_str(),
            "Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s"
        );
    }

    #[test]
    fn the_specification_join_token_example_is_the_real_vector() {
        // Reads the published chapter so the example cannot drift from the code.
        // The file is absent when this crate is built outside the full repository.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/identity.md");
        let Ok(chapter) = std::fs::read_to_string(path) else {
            return;
        };
        let text = chapter
            .lines()
            .find(|line| line.starts_with("latchet1.eyJ"))
            .expect("the chapter shows a full join key");
        let token = JoinToken::parse(text).expect("the example parses");
        assert_eq!(token.encode(), text);
        assert_eq!(text.len(), 213);
        assert!(chapter.contains("encodes to the 213-character token"));
        let payload = b64::decode(text.strip_prefix("latchet1.").unwrap(), 2560).unwrap();
        assert_eq!(payload.len(), 153);
        assert!(chapter.contains("decoded 153-byte payload"));
        assert_eq!(token.server_key().to_hex(), "9f".repeat(32));
        assert!(chapter.contains(&String::from_utf8(payload).unwrap()));
    }

    #[test]
    fn a_locked_token_round_trips_and_pins_its_material() {
        use crate::lock::{Grant, GRANT_ID_LEN, SIGNATURE_LEN};
        let grant = Grant {
            id: [9; GRANT_ID_LEN],
            tags: vec![Tag::parse("agent").unwrap()],
            ephemeral: false,
            admit_until: Some(1_900_000_000),
            max_members: 1,
            grant_pub: NodeId::from_slice(&[0x22; 32]).unwrap(),
            policy_version: 1,
            name: None,
        };
        let material = crate::identity::LockMaterial {
            network_key: NodeId::from_slice(&[0x99; 32]).unwrap(),
            grant,
            grant_signature: [0x44; SIGNATURE_LEN],
            admission_key: vec![0x55; 48],
        };
        let token = JoinToken::new_locked(
            ControlEndpoint::parse("control.example.net:7300").unwrap(),
            NodeId::from_slice(&[0x9f; 32]).unwrap(),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").unwrap(),
            material,
        );
        let text = token.encode();
        let parsed = JoinToken::parse(&text).unwrap();
        assert_eq!(parsed, token);
        let lock = parsed.lock().expect("the lock material survives");
        assert_eq!(lock.network_key, NodeId::from_slice(&[0x99; 32]).unwrap());
        assert_eq!(lock.grant.id, [9; GRANT_ID_LEN]);
        assert_eq!(lock.admission_key, vec![0x55; 48]);
        // The redacted form never names the admission key.
        assert!(!token.redacted().contains(&crate::b64::encode(&[0x55; 48])));
        // A v0.1 token stays exactly what it was.
        assert!(JoinToken::parse(
            "latchet1.eyJ1IjoiY29udHJvbC5leGFtcGxlLm5ldDo3MzAwIiwiayI6IjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWYiLCJzIjoiWWszcFE3clQxbVo5eFcydkI0bkM2ZEU4ZkcwaEo1a0w3bU4xb1AzcVI1cyJ9"
        )
        .unwrap()
        .lock()
        .is_none());
        // A partially locked token is not a token.
        let json = serde_json::json!({"u":"h:1","k":KEY_HEX,"s":"abcdefghijklmnopqrstuvwx","n":&"11".repeat(32),"g":"AAAA"});
        let bytes = serde_json::to_vec(&json).unwrap();
        let partial = format!("latchet1.{}", b64::encode(&bytes));
        assert_eq!(
            JoinToken::parse(&partial).unwrap_err(),
            IdentityError::TokenSchema
        );
        // The redacted form names the network key but never the secret.
        assert!(token.redacted().contains("network_key="));
        assert!(!token.redacted().contains("Yk3pQ7rT"));
    }

    #[test]
    fn network_id_text_form_round_trips() {
        let id = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap();
        assert_eq!(id.to_text(), "u7Ql2mYb9Xe4Tz1pRc3aBw");
        assert_eq!(id.as_bytes().len(), 16);
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"u7Ql2mYb9Xe4Tz1pRc3aBw\""
        );
        assert_eq!(
            serde_json::from_str::<NetworkId>("\"u7Ql2mYb9Xe4Tz1pRc3aBw\"").unwrap(),
            id
        );
        for bad in [
            "",
            "short",
            "u7Ql2mYb9Xe4Tz1pRc3aBw=",
            "u7Ql2mYb9Xe4Tz1pRc3aBx",
        ] {
            assert!(NetworkId::parse(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn a_token_with_additional_endpoints_is_accepted_and_kept() {
        // The `m` member names the control plane's other addresses. The fixture
        // is raw JSON so this check does not depend on the token builder.
        let json = format!(
            r#"{{"u":"control.example.net:7300","k":"{KEY_HEX}","s":"abcdefghijklmnopqrstuvwx","m":["198.51.100.7:7300","backup.example.net:7300"]}}"#
        );
        let text = format!("latchet1.{}", b64::encode(json.as_bytes()));
        let parsed = JoinToken::parse(&text).expect("a token with additional endpoints is valid");
        // Re-encoding must keep every member, byte for byte.
        assert_eq!(parsed.encode(), text);
        assert_eq!(parsed.endpoint().to_string(), "control.example.net:7300");
        assert_eq!(
            parsed
                .additional_endpoints()
                .iter()
                .map(|endpoint| endpoint.to_string())
                .collect::<Vec<_>>(),
            vec!["198.51.100.7:7300", "backup.example.net:7300"]
        );
        // The ordered list a node dials starts with the primary address.
        assert_eq!(parsed.endpoints().len(), 3);
        assert_eq!(
            parsed.endpoints()[0].to_string(),
            "control.example.net:7300"
        );
    }

    #[test]
    fn the_builder_and_the_parser_agree_on_additional_endpoints() {
        let secret = JoinSecret::parse("abcdefghijklmnopqrstuvwx").unwrap();
        let plain = JoinToken::new(
            ControlEndpoint::parse("control.example.net:7300").unwrap(),
            key(),
            secret.clone(),
        );
        // A token with one address is the version 1 form exactly: no `m` member.
        assert!(plain.additional_endpoints().is_empty());
        assert!(!payload_json(&plain).contains("\"m\""));
        assert_eq!(plain.endpoints(), vec![plain.endpoint().clone()]);

        let multi = plain.clone().with_additional_endpoints(vec![
            ControlEndpoint::parse("198.51.100.7:7300").unwrap(),
            ControlEndpoint::parse("[2001:db8::5]:7300").unwrap(),
        ]);
        let text = multi.encode();
        assert!(payload_json(&multi).contains("\"m\""));
        let parsed = JoinToken::parse(&text).expect("the multi-address token parses");
        assert_eq!(parsed, multi);
        assert_eq!(parsed.endpoints().len(), 3);
        // Dropping the lock material keeps the addresses: a node keeps the
        // tokens it reconnects with, and the addresses are not secret.
        assert_eq!(
            multi.without_lock_material().additional_endpoints(),
            multi.additional_endpoints()
        );
    }

    #[test]
    fn additional_endpoints_are_validated_like_the_primary_one() {
        let build = |m: serde_json::Value| {
            let json = serde_json::json!({
                "u": "control.example.net:7300",
                "k": KEY_HEX,
                "s": "abcdefghijklmnopqrstuvwx",
                "m": m,
            });
            let bytes = serde_json::to_vec(&json).unwrap();
            format!("latchet1.{}", b64::encode(&bytes))
        };
        // A present list needs at least one entry and at most four.
        assert_eq!(
            JoinToken::parse(&build(serde_json::json!([]))).unwrap_err(),
            IdentityError::TokenSchema
        );
        let five = serde_json::json!([
            "198.51.100.1:7300",
            "198.51.100.2:7300",
            "198.51.100.3:7300",
            "198.51.100.4:7300",
            "198.51.100.5:7300"
        ]);
        assert_eq!(
            JoinToken::parse(&build(five)).unwrap_err(),
            IdentityError::TokenSchema
        );
        // Every entry follows the grammar of `u`.
        for bad in [
            "198.51.100.1",
            "198.51.100.1:0",
            "http://198.51.100.1:7300",
            "ctl example:7300",
        ] {
            let token = build(serde_json::json!([bad]));
            assert!(JoinToken::parse(&token).is_err(), "{bad} must be rejected");
        }
        // A non-string entry is not an endpoint either.
        assert!(JoinToken::parse(&build(serde_json::json!([7300]))).is_err());
        // Four entries are accepted.
        let four = serde_json::json!([
            "198.51.100.1:7300",
            "198.51.100.2:7300",
            "198.51.100.3:7300",
            "198.51.100.4:7300"
        ]);
        assert_eq!(
            JoinToken::parse(&build(four))
                .expect("four additional endpoints are allowed")
                .additional_endpoints()
                .len(),
            4
        );
    }

    #[test]
    fn the_largest_multi_address_token_fits_the_limits() {
        // The token ceilings have to cover the worst accepted multi-address
        // form, otherwise the encoder produces a token the parser rejects.
        // A 253 character host name: the DNS maximum, split into labels.
        let host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(63),
            "a".repeat(MAX_HOSTNAME_LEN - 3 * 63 - 3)
        );
        assert_eq!(host.len(), MAX_HOSTNAME_LEN);
        let endpoint = ControlEndpoint::parse(&format!("{host}:65535")).unwrap();
        let secret = JoinSecret::parse(&"A".repeat(MAX_JOIN_SECRET_LEN)).unwrap();
        let token = JoinToken::new(endpoint.clone(), key(), secret).with_additional_endpoints(
            (0..MAX_JOIN_TOKEN_ENDPOINTS)
                .map(|_| endpoint.clone())
                .collect(),
        );
        let text = token.encode();
        assert!(
            text.len() <= MAX_JOIN_TOKEN_LEN,
            "the encoded token is {} characters, over the {MAX_JOIN_TOKEN_LEN} ceiling",
            text.len()
        );
        let payload = text
            .strip_prefix(crate::naming::JOIN_TOKEN_PREFIX)
            .expect("prefix");
        let decoded =
            b64::decode(payload, MAX_JOIN_TOKEN_PAYLOAD).expect("within the payload ceiling");
        assert!(decoded.len() <= MAX_JOIN_TOKEN_PAYLOAD);
        assert_eq!(JoinToken::parse(&text).expect("round trip"), token);
    }

    #[test]
    fn join_token_rejects_malformed_input() {
        assert_eq!(
            JoinToken::parse("nope").unwrap_err(),
            IdentityError::TokenPrefix
        );
        assert_eq!(
            JoinToken::parse("latchet1.!!!").unwrap_err(),
            IdentityError::TokenEncoding
        );
        let json = serde_json::json!({"u":"h:1","k":KEY_HEX,"s":"abcdefghijklmnop","x":1});
        let bytes = serde_json::to_vec(&json).unwrap();
        let token = format!("latchet1.{}", b64::encode(&bytes));
        assert_eq!(
            JoinToken::parse(&token).unwrap_err(),
            IdentityError::TokenSchema
        );
        let json = serde_json::json!({"u":"::1:7300","k":KEY_HEX,"s":"abcdefghijklmnop"});
        let bytes = serde_json::to_vec(&json).unwrap();
        let token = format!("latchet1.{}", b64::encode(&bytes));
        assert!(JoinToken::parse(&token).is_err());
    }

    #[test]
    fn join_token_never_prints_the_secret() {
        let secret = "abcdefghijklmnopqrstuvwx";
        let token = JoinToken::new(
            ControlEndpoint::parse("198.51.100.1:7300").unwrap(),
            key(),
            JoinSecret::parse(secret).unwrap(),
        );
        assert!(!format!("{token}").contains(secret));
        assert!(!format!("{token:?}").contains(secret));
        assert!(!format!("{}", token.secret()).contains(secret));
        assert!(!format!("{:?}", token.secret()).contains(secret));
        assert!(token.redacted().contains("198.51.100.1:7300"));
        assert!(token.redacted().contains(&key().short()));
    }

    #[test]
    fn control_endpoint_validation() {
        assert!(ControlEndpoint::parse("vpn.example.com:7300").is_ok());
        assert!(ControlEndpoint::parse("203.0.113.1:7300").is_ok());
        assert!(ControlEndpoint::parse("localhost:1").is_ok());
        assert_eq!(
            ControlEndpoint::parse("vpn.example.com").unwrap_err(),
            IdentityError::EndpointText
        );
        // An IPv6 control plane is written in brackets and round trips.
        let v6 = ControlEndpoint::parse("[2001:db8::1]:7300").expect("ipv6 endpoint");
        assert_eq!(v6.host(), "2001:db8::1");
        assert_eq!(v6.to_string(), "[2001:db8::1]:7300");
        assert_eq!(
            ControlEndpoint::parse("[2001:db8::1]").unwrap_err(),
            IdentityError::EndpointText
        );
        assert_eq!(
            ControlEndpoint::parse("[not-v6]:7300").unwrap_err(),
            IdentityError::EndpointHost
        );
        assert_eq!(
            ControlEndpoint::parse("2001:db8::1:7300").unwrap_err(),
            IdentityError::EndpointText
        );
        assert_eq!(
            ControlEndpoint::parse("vpn.example.com:0").unwrap_err(),
            IdentityError::EndpointPort
        );
        assert_eq!(
            ControlEndpoint::parse("vpn.example.com:65536").unwrap_err(),
            IdentityError::EndpointPort
        );
        // A dotted host that is not an IPv4 literal is still a valid DNS name.
        assert!(ControlEndpoint::parse("999.1.1.1:7300").is_ok());
        assert_eq!(
            ControlEndpoint::parse("bad_host:7300").unwrap_err(),
            IdentityError::EndpointHost
        );
        assert_eq!(
            ControlEndpoint::parse("bad_host:7300").unwrap_err(),
            IdentityError::EndpointHost
        );
    }

    #[test]
    fn overlay_addresses_are_range_checked() {
        assert_eq!(
            OverlayIpv4::parse("100.64.0.5").unwrap().to_string(),
            "100.64.0.5"
        );
        assert_eq!(
            OverlayIpv4::parse("10.0.0.1").unwrap_err(),
            IdentityError::OverlayOutOfRange
        );
        assert_eq!(
            OverlayIpv4::parse("100.128.0.1").unwrap_err(),
            IdentityError::OverlayOutOfRange
        );
        assert_eq!(
            Ipv4Cidr::parse(naming::OVERLAY_IPV4_CIDR).unwrap(),
            OVERLAY_CIDR_FALLBACK
        );
    }
}
