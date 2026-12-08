//! Short join keys and the signed discovery document they point at.
//!
//! A short join key carries the join key, a fingerprint of the server key
//! and a domain. The node downloads the control endpoints and the full server
//! key from that domain and trusts them only because the key matches the
//! fingerprint and the key signed the document; the transport adds nothing to
//! that trust, so this module is all the verification there is.

use std::fmt;
use std::str::FromStr;

use ring::digest;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

use crate::b64;
use crate::errors::ErrorCode;
use crate::identity::{ControlEndpoint, JoinSecret, JoinToken, NodeId};
use crate::limits::{
    MAX_DISCOVERY_DOMAIN_LEN, MAX_DISCOVERY_PAYLOAD, MAX_JOIN_TOKEN_ENDPOINTS,
    MAX_SHORT_JOIN_KEY_LEN,
};
use crate::naming::SHORT_JOIN_KEY_PREFIX;
use crate::sign::join_discovery_signing_input;

/// Bytes of join key a short key carries.
pub const SHORT_SECRET_BYTES: usize = 16;
/// Bytes of the server key fingerprint.
pub const FINGERPRINT_BYTES: usize = 16;
/// Base32 characters of a 16 byte value.
const BASE32_16_LEN: usize = 26;
/// Version of the discovery document payload.
pub const DOCUMENT_VERSION: u64 = 1;
/// Length of an ed25519 signature.
const SIGNATURE_LEN: usize = 64;

/// Why a short join key or a discovery document was rejected.
///
/// No variant carries any part of the input, so an error never repeats the
/// secret back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// The short key is longer than the limit.
    #[error("the short join key is too long")]
    KeyTooLong,
    /// The short key does not start with the documented prefix.
    #[error("the short join key must start with the documented prefix")]
    KeyPrefix,
    /// The short key is not secret, fingerprint and domain separated by dots.
    #[error("the short join key is not secret.fingerprint.domain")]
    KeyLayout,
    /// The secret or the fingerprint is not canonical lowercase base32.
    #[error("the short join key secret or fingerprint is not canonical lowercase base32")]
    KeyEncoding,
    /// The discovery domain is not an accepted DNS name.
    #[error("the discovery domain is not a valid lowercase DNS name")]
    KeyDomain,
    /// The document is not the documented JSON shape.
    #[error("the discovery document is not valid")]
    DocumentInvalid,
    /// The document's server key does not match the key's fingerprint.
    #[error("the discovery document names a different server key")]
    KeyMismatch,
    /// The document's signature does not verify under its server key.
    #[error("the discovery document signature is not valid")]
    SignatureInvalid,
}

impl DiscoveryError {
    /// The stable error code a caller reports for this failure.
    pub fn code(self) -> ErrorCode {
        match self {
            Self::KeyTooLong
            | Self::KeyPrefix
            | Self::KeyLayout
            | Self::KeyEncoding
            | Self::KeyDomain => ErrorCode::InvalidJoinToken,
            Self::DocumentInvalid => ErrorCode::DiscoveryInvalid,
            Self::KeyMismatch => ErrorCode::DiscoveryKeyMismatch,
            Self::SignatureInvalid => ErrorCode::DiscoverySignatureInvalid,
        }
    }
}

/// The first 16 bytes of SHA-256 over the 32 server key bytes.
pub fn server_key_fingerprint(key: &NodeId) -> [u8; FINGERPRINT_BYTES] {
    let hash = digest::digest(&digest::SHA256, key.as_bytes());
    let mut out = [0u8; FINGERPRINT_BYTES];
    out.copy_from_slice(&hash.as_ref()[..FINGERPRINT_BYTES]);
    out
}

/// The domain that serves a network's discovery document.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DiscoveryDomain(String);

impl DiscoveryDomain {
    /// Validates a lowercase DNS name with at least two labels.
    ///
    /// Only one spelling is accepted (no uppercase, no trailing dot) so that a
    /// key has exactly one text form, and the last label may not be numeric so
    /// that an IPv4 literal is never mistaken for a name.
    pub fn parse(text: &str) -> Result<Self, DiscoveryError> {
        if text.is_empty() || text.len() > MAX_DISCOVERY_DOMAIN_LEN {
            return Err(DiscoveryError::KeyDomain);
        }
        let mut labels = 0usize;
        let mut last = "";
        for label in text.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DiscoveryError::KeyDomain);
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DiscoveryError::KeyDomain);
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(DiscoveryError::KeyDomain);
            }
            labels += 1;
            last = label;
        }
        if labels < 2 || last.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DiscoveryError::KeyDomain);
        }
        Ok(Self(text.to_owned()))
    }

    /// The validated name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DiscoveryDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for DiscoveryDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DiscoveryDomain({})", self.0)
    }
}

/// A short join key: `latchet1_<secret>.<fingerprint>.<domain>`.
///
/// It carries the join key, so neither Debug nor Display print it.
#[derive(Clone, PartialEq, Eq)]
pub struct ShortJoinKey {
    secret: [u8; SHORT_SECRET_BYTES],
    fingerprint: [u8; FINGERPRINT_BYTES],
    domain: DiscoveryDomain,
}

impl ShortJoinKey {
    /// Builds a key from its parts.
    pub fn new(
        secret: [u8; SHORT_SECRET_BYTES],
        server_key: &NodeId,
        domain: DiscoveryDomain,
    ) -> Self {
        Self {
            secret,
            fingerprint: server_key_fingerprint(server_key),
            domain,
        }
    }

    /// Parses the text form. Surrounding whitespace is ignored, as for a full
    /// join key.
    pub fn parse(text: &str) -> Result<Self, DiscoveryError> {
        let text = text.trim();
        if text.len() > MAX_SHORT_JOIN_KEY_LEN {
            return Err(DiscoveryError::KeyTooLong);
        }
        let rest = text
            .strip_prefix(SHORT_JOIN_KEY_PREFIX)
            .ok_or(DiscoveryError::KeyPrefix)?;
        // Fixed positions: the two base32 values have one length each, so the
        // layout is checked without searching for separators.
        let bytes = rest.as_bytes();
        let fingerprint_start = BASE32_16_LEN + 1;
        let domain_start = fingerprint_start + BASE32_16_LEN + 1;
        if bytes.len() <= domain_start
            || bytes[BASE32_16_LEN] != b'.'
            || bytes[fingerprint_start + BASE32_16_LEN] != b'.'
        {
            return Err(DiscoveryError::KeyLayout);
        }
        let secret = base32_decode_16(&rest[..BASE32_16_LEN])?;
        let fingerprint =
            base32_decode_16(&rest[fingerprint_start..fingerprint_start + BASE32_16_LEN])?;
        let domain = DiscoveryDomain::parse(&rest[domain_start..])?;
        Ok(Self {
            secret,
            fingerprint,
            domain,
        })
    }

    /// The canonical text form. It contains the secret; never log it.
    pub fn encode(&self) -> String {
        format!(
            "{}{}.{}.{}",
            SHORT_JOIN_KEY_PREFIX,
            base32_encode_16(&self.secret),
            base32_encode_16(&self.fingerprint),
            self.domain
        )
    }

    /// The server key fingerprint.
    pub fn fingerprint(&self) -> &[u8; FINGERPRINT_BYTES] {
        &self.fingerprint
    }

    /// True when `key` is the server key this short key pins.
    pub fn pins(&self, key: &NodeId) -> bool {
        server_key_fingerprint(key) == self.fingerprint
    }

    /// The discovery domain.
    pub fn domain(&self) -> &DiscoveryDomain {
        &self.domain
    }

    /// The join key as `register` sends it.
    pub fn join_secret(&self) -> JoinSecret {
        JoinSecret::parse(&b64::encode(&self.secret))
            .expect("16 bytes always encode to a valid join key")
    }

    /// A log-safe description: the domain and the fingerprint only.
    pub fn redacted(&self) -> String {
        format!(
            "{}{{domain={}, fingerprint={}}}",
            SHORT_JOIN_KEY_PREFIX,
            self.domain,
            &base32_encode_16(&self.fingerprint)[..10]
        )
    }
}

impl fmt::Display for ShortJoinKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl fmt::Debug for ShortJoinKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

impl FromStr for ShortJoinKey {
    type Err = DiscoveryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ShortJoinKey::parse(s)
    }
}

/// Either text form a user can hand to a node.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum JoinCredential {
    /// The full join key, usable as it is.
    Token(Box<JoinToken>),
    /// A short key whose discovery document still has to be fetched.
    Short(ShortJoinKey),
}

impl JoinCredential {
    /// Parses either form; the prefix decides which one.
    pub fn parse(text: &str) -> Result<Self, ErrorCode> {
        if text.trim_start().starts_with(SHORT_JOIN_KEY_PREFIX) {
            ShortJoinKey::parse(text)
                .map(Self::Short)
                .map_err(DiscoveryError::code)
        } else {
            JoinToken::parse(text)
                .map(|token| Self::Token(Box::new(token)))
                .map_err(|_| ErrorCode::InvalidJoinToken)
        }
    }
}

/// The outer JSON object served at the discovery path.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentJson {
    payload: String,
    signature: String,
}

/// The signed payload.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadJson {
    v: u64,
    k: String,
    u: Vec<String>,
}

/// The public facts a short key resolves to: the server key and the control
/// endpoints in dial order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DiscoveryDocument {
    server_key: NodeId,
    endpoints: Vec<ControlEndpoint>,
}

impl DiscoveryDocument {
    /// Builds a document. `endpoints` must hold 1 to 5 entries.
    pub fn new(server_key: NodeId, endpoints: Vec<ControlEndpoint>) -> Self {
        Self {
            server_key,
            endpoints,
        }
    }

    /// The server key.
    pub fn server_key(&self) -> NodeId {
        self.server_key
    }

    /// The control endpoints in dial order.
    pub fn endpoints(&self) -> &[ControlEndpoint] {
        &self.endpoints
    }

    /// The exact payload bytes the server key signs.
    pub fn payload(&self) -> Vec<u8> {
        let json = PayloadJson {
            v: DOCUMENT_VERSION,
            k: self.server_key.to_hex(),
            u: self.endpoints.iter().map(ToString::to_string).collect(),
        };
        serde_json::to_vec(&json).expect("discovery payload always serialises")
    }

    /// The document text to publish, signed by `sign` (the server key).
    pub fn encode_signed(&self, sign: impl FnOnce(&[u8]) -> [u8; SIGNATURE_LEN]) -> String {
        let payload = self.payload();
        let signature = sign(&join_discovery_signing_input(&payload));
        let json = DocumentJson {
            payload: b64::encode(&payload),
            signature: b64::encode(&signature),
        };
        serde_json::to_string(&json).expect("discovery document always serialises")
    }

    /// Parses a downloaded document and verifies it against a short key.
    ///
    /// The fingerprint is checked before the signature, so a document for
    /// another server is reported as such rather than as tampering.
    pub fn verify(body: &[u8], key: &ShortJoinKey) -> Result<Self, DiscoveryError> {
        let outer: DocumentJson =
            crate::json::from_slice(body).map_err(|_| DiscoveryError::DocumentInvalid)?;
        let payload = b64::decode(&outer.payload, MAX_DISCOVERY_PAYLOAD)
            .map_err(|_| DiscoveryError::DocumentInvalid)?;
        let signature = b64::decode(&outer.signature, SIGNATURE_LEN)
            .map_err(|_| DiscoveryError::DocumentInvalid)?;
        if signature.len() != SIGNATURE_LEN {
            return Err(DiscoveryError::DocumentInvalid);
        }
        let json: PayloadJson =
            crate::json::from_slice(&payload).map_err(|_| DiscoveryError::DocumentInvalid)?;
        if json.v != DOCUMENT_VERSION
            || json.u.is_empty()
            || json.u.len() > 1 + MAX_JOIN_TOKEN_ENDPOINTS
        {
            return Err(DiscoveryError::DocumentInvalid);
        }
        let server_key = NodeId::from_hex(&json.k).map_err(|_| DiscoveryError::DocumentInvalid)?;
        let endpoints = json
            .u
            .iter()
            .map(|text| ControlEndpoint::parse(text))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DiscoveryError::DocumentInvalid)?;
        if !key.pins(&server_key) {
            return Err(DiscoveryError::KeyMismatch);
        }
        UnparsedPublicKey::new(&ED25519, server_key.as_bytes())
            .verify(&join_discovery_signing_input(&payload), &signature)
            .map_err(|_| DiscoveryError::SignatureInvalid)?;
        Ok(Self {
            server_key,
            endpoints,
        })
    }

    /// The full join key a verified document and its short key amount to.
    pub fn join_token(&self, key: &ShortJoinKey) -> JoinToken {
        let (primary, additional) = self
            .endpoints
            .split_first()
            .expect("a verified document names at least one endpoint");
        JoinToken::new(primary.clone(), self.server_key, key.join_secret())
            .with_additional_endpoints(additional.to_vec())
    }
}

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_encode_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(BASE32_16_LEN);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(
                BASE32_ALPHABET[((buffer >> bits) & 31) as usize],
            ));
        }
    }
    if bits > 0 {
        out.push(char::from(
            BASE32_ALPHABET[((buffer << (5 - bits)) & 31) as usize],
        ));
    }
    out
}

/// Decodes 26 lowercase base32 characters into 16 bytes, rejecting anything
/// but the canonical spelling.
fn base32_decode_16(text: &str) -> Result<[u8; 16], DiscoveryError> {
    if text.len() != BASE32_16_LEN {
        return Err(DiscoveryError::KeyEncoding);
    }
    let mut out = [0u8; 16];
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut index = 0usize;
    for byte in text.bytes() {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return Err(DiscoveryError::KeyEncoding),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[index] = (buffer >> bits) as u8;
            index += 1;
        }
        buffer &= (1 << bits) - 1;
    }
    // 26 characters carry 130 bits; the last two must be zero.
    if buffer != 0 {
        return Err(DiscoveryError::KeyEncoding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const SPEC_EXAMPLE: &str =
        "latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.join.example.com";

    fn secret() -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = i as u8 + 1;
        }
        out
    }

    fn signer(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("seed")
    }

    fn node_id(pair: &Ed25519KeyPair) -> NodeId {
        NodeId::from_slice(pair.public_key().as_ref()).expect("key")
    }

    fn sign_with(pair: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> [u8; 64] + '_ {
        move |input| {
            let mut out = [0u8; 64];
            out.copy_from_slice(pair.sign(input).as_ref());
            out
        }
    }

    fn endpoint(text: &str) -> ControlEndpoint {
        ControlEndpoint::parse(text).expect("endpoint")
    }

    fn key_for(pair: &Ed25519KeyPair) -> ShortJoinKey {
        ShortJoinKey::new(
            secret(),
            &node_id(pair),
            DiscoveryDomain::parse("join.example.com").expect("domain"),
        )
    }

    #[test]
    fn the_spec_example_parses_and_round_trips() {
        let server = NodeId::from_bytes([0x9f; 32]);
        let key = ShortJoinKey::parse(SPEC_EXAMPLE).expect("spec example");
        assert!(key.pins(&server));
        assert_eq!(key.domain().as_str(), "join.example.com");
        assert_eq!(key.join_secret().as_str(), "AQIDBAUGBwgJCgsMDQ4PEA");
        assert_eq!(key.encode(), SPEC_EXAMPLE);
        assert_eq!(SPEC_EXAMPLE.len(), 79);
        let built = ShortJoinKey::new(
            secret(),
            &server,
            DiscoveryDomain::parse("join.example.com").expect("domain"),
        );
        assert_eq!(built, key);
        assert_eq!(
            ShortJoinKey::parse(&format!("  {SPEC_EXAMPLE}\n")).expect("trimmed"),
            key
        );
    }

    #[test]
    fn the_redacted_form_never_contains_the_secret() {
        let key = ShortJoinKey::parse(SPEC_EXAMPLE).expect("key");
        for text in [format!("{key}"), format!("{key:?}"), key.redacted()] {
            assert!(!text.contains("aebagbafaydqqcikbmga2dqpca"), "{text}");
            assert!(text.contains("join.example.com"));
        }
    }

    #[test]
    fn a_short_key_longer_than_the_limit_is_rejected_first() {
        let long = format!(
            "latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.{}.example.com",
            "a".repeat(60)
        );
        assert!(long.len() > MAX_SHORT_JOIN_KEY_LEN);
        assert_eq!(ShortJoinKey::parse(&long), Err(DiscoveryError::KeyTooLong));
        // Over the limit wins even when the prefix is wrong too.
        assert_eq!(
            ShortJoinKey::parse(&"x".repeat(MAX_SHORT_JOIN_KEY_LEN + 1)),
            Err(DiscoveryError::KeyTooLong)
        );
    }

    #[test]
    fn a_wrong_prefix_is_rejected() {
        for text in [
            SPEC_EXAMPLE.replacen("latchet1_", "latchet2_", 1),
            SPEC_EXAMPLE.replacen("latchet1_", "latchet1.", 1),
            SPEC_EXAMPLE.replacen("latchet1_", "LATCHET1_", 1),
            SPEC_EXAMPLE.replacen("latchet1_", "", 1),
        ] {
            assert_eq!(
                ShortJoinKey::parse(&text),
                Err(DiscoveryError::KeyPrefix),
                "{text}"
            );
        }
    }

    #[test]
    fn bad_base32_is_rejected() {
        let cases = [
            // Uppercase is another spelling of the same bytes.
            SPEC_EXAMPLE.replacen("aebagbafay", "AEBAGBAFAY", 1),
            // 0, 1, 8 and 9 are not in the alphabet.
            SPEC_EXAMPLE.replacen("aebagbafay", "aebagbafa1", 1),
            SPEC_EXAMPLE.replacen("lropxugvof", "lropxugvo8", 1),
            // Non-zero trailing bits: "b" instead of "a" as the last secret
            // character decodes to the same 16 bytes with a spare bit set.
            SPEC_EXAMPLE.replacen("2dqpca.", "2dqpcb.", 1),
            SPEC_EXAMPLE.replacen("u5pmde.", "u5pmdf.", 1),
        ];
        for text in cases {
            assert_eq!(
                ShortJoinKey::parse(&text),
                Err(DiscoveryError::KeyEncoding),
                "{text}"
            );
        }
    }

    #[test]
    fn a_wrong_layout_is_rejected() {
        let cases = [
            // Secret one character short.
            "latchet1_aebagbafaydqqcikbmga2dqpc.lropxugvofkmpwcqqufmu5pmde.join.example.com",
            // Padding.
            "latchet1_aebagbafaydqqcikbmga2dqpca==.lropxugvofkmpwcqqufmu5pmde.join.example.com",
            // No domain.
            "latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.",
            "latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde",
            "latchet1_",
        ];
        for text in cases {
            assert_eq!(
                ShortJoinKey::parse(text),
                Err(DiscoveryError::KeyLayout),
                "{text}"
            );
        }
    }

    #[test]
    fn a_bad_domain_is_rejected() {
        let base = "latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.";
        for domain in [
            "localhost",
            "Join.example.com",
            "join.example.com.",
            "join..example.com",
            "-join.example.com",
            "join-.example.com",
            "join.example.com:443",
            "join.example.com/x",
            "join_x.example.com",
            "10.0.0.1",
            "[::1]",
            "join example.com",
        ] {
            assert_eq!(
                ShortJoinKey::parse(&format!("{base}{domain}")),
                Err(DiscoveryError::KeyDomain),
                "{domain}"
            );
        }
        assert!(ShortJoinKey::parse(&format!("{base}a.b")).is_ok());
        assert!(ShortJoinKey::parse(&format!("{base}join.lab.test")).is_ok());
    }

    #[test]
    fn the_credential_parser_picks_the_form_by_prefix() {
        let token = JoinToken::new(
            endpoint("control.example.net:7300"),
            NodeId::from_bytes([0x9f; 32]),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
        );
        assert_eq!(
            JoinCredential::parse(&token.encode()),
            Ok(JoinCredential::Token(Box::new(token)))
        );
        assert!(matches!(
            JoinCredential::parse(SPEC_EXAMPLE),
            Ok(JoinCredential::Short(_))
        ));
        assert_eq!(
            JoinCredential::parse("latchet1_nope"),
            Err(ErrorCode::InvalidJoinToken)
        );
        assert_eq!(
            JoinCredential::parse("nope"),
            Err(ErrorCode::InvalidJoinToken)
        );
    }

    #[test]
    fn a_signed_document_verifies_and_resolves_to_the_full_token() {
        let pair = signer(3);
        let key = key_for(&pair);
        let document = DiscoveryDocument::new(
            node_id(&pair),
            vec![
                endpoint("control.example.net:7300"),
                endpoint("10.0.0.1:7300"),
            ],
        );
        let text = document.encode_signed(sign_with(&pair));
        let verified = DiscoveryDocument::verify(text.as_bytes(), &key).expect("verifies");
        assert_eq!(verified, document);
        let token = verified.join_token(&key);
        assert_eq!(token.endpoint(), &endpoint("control.example.net:7300"));
        assert_eq!(token.additional_endpoints(), &[endpoint("10.0.0.1:7300")]);
        assert_eq!(token.server_key(), node_id(&pair));
        assert_eq!(token.secret(), &key.join_secret());
        // A trailing newline from publishing the file is fine.
        assert!(DiscoveryDocument::verify(format!("{text}\n").as_bytes(), &key).is_ok());
    }

    #[test]
    fn a_document_for_another_server_key_is_a_fingerprint_mismatch() {
        let ours = signer(3);
        let theirs = signer(4);
        let document =
            DiscoveryDocument::new(node_id(&theirs), vec![endpoint("control.example.net:7300")]);
        let text = document.encode_signed(sign_with(&theirs));
        assert_eq!(
            DiscoveryDocument::verify(text.as_bytes(), &key_for(&ours)),
            Err(DiscoveryError::KeyMismatch)
        );
        assert_eq!(
            DiscoveryError::KeyMismatch.code(),
            ErrorCode::DiscoveryKeyMismatch
        );
    }

    #[test]
    fn a_changed_payload_or_a_foreign_signature_is_rejected() {
        let pair = signer(3);
        let key = key_for(&pair);
        let document =
            DiscoveryDocument::new(node_id(&pair), vec![endpoint("control.example.net:7300")]);
        let text = document.encode_signed(sign_with(&pair));
        let outer: serde_json::Value = serde_json::from_str(&text).expect("json");

        // Another control endpoint, same signature.
        let tampered_payload =
            DiscoveryDocument::new(node_id(&pair), vec![endpoint("evil.example.net:7300")])
                .payload();
        let tampered = serde_json::json!({
            "payload": b64::encode(&tampered_payload),
            "signature": outer["signature"],
        })
        .to_string();
        assert_eq!(
            DiscoveryDocument::verify(tampered.as_bytes(), &key),
            Err(DiscoveryError::SignatureInvalid)
        );

        // The right key in the payload, signed by another key.
        let forged = document.encode_signed(sign_with(&signer(4)));
        assert_eq!(
            DiscoveryDocument::verify(forged.as_bytes(), &key),
            Err(DiscoveryError::SignatureInvalid)
        );

        // A signature over the payload without the purpose tag.
        let untagged = serde_json::json!({
            "payload": outer["payload"],
            "signature": b64::encode(pair.sign(&document.payload()).as_ref()),
        })
        .to_string();
        assert_eq!(
            DiscoveryDocument::verify(untagged.as_bytes(), &key),
            Err(DiscoveryError::SignatureInvalid)
        );
    }

    #[test]
    fn malformed_documents_are_invalid() {
        let pair = signer(3);
        let key = key_for(&pair);
        let sign = |payload: &serde_json::Value| -> String {
            let bytes = serde_json::to_vec(payload).expect("json");
            let mut signature = [0u8; 64];
            signature.copy_from_slice(pair.sign(&join_discovery_signing_input(&bytes)).as_ref());
            serde_json::json!({
                "payload": b64::encode(&bytes),
                "signature": b64::encode(&signature),
            })
            .to_string()
        };
        let k = node_id(&pair).to_hex();
        let six: Vec<String> = (1..=6).map(|i| format!("10.0.0.{i}:7300")).collect();
        let cases = [
            String::new(),
            String::from("[]"),
            String::from("{\"payload\":\"\",\"signature\":\"\"}"),
            String::from("{\"payload\":\"!!\",\"signature\":\"AA\"}"),
            sign(&serde_json::json!({"v": 2, "k": k, "u": ["a.example:1"]})),
            sign(&serde_json::json!({"v": 1, "k": k, "u": []})),
            sign(&serde_json::json!({"v": 1, "k": k, "u": six})),
            sign(&serde_json::json!({"v": 1, "k": k, "u": ["no-port"]})),
            sign(&serde_json::json!({"v": 1, "k": k.to_uppercase(), "u": ["a.example:1"]})),
            sign(&serde_json::json!({"v": 1, "k": k, "u": ["a.example:1"], "x": 1})),
            sign(&serde_json::json!({"v": 1, "u": ["a.example:1"]})),
        ];
        for text in cases {
            assert_eq!(
                DiscoveryDocument::verify(text.as_bytes(), &key),
                Err(DiscoveryError::DocumentInvalid),
                "{text}"
            );
        }
        // An extra outer member is outside the format too.
        let document =
            DiscoveryDocument::new(node_id(&pair), vec![endpoint("control.example.net:7300")]);
        let mut outer: serde_json::Value =
            serde_json::from_str(&document.encode_signed(sign_with(&pair))).expect("json");
        outer["extra"] = serde_json::json!(1);
        assert_eq!(
            DiscoveryDocument::verify(outer.to_string().as_bytes(), &key),
            Err(DiscoveryError::DocumentInvalid)
        );
        // A payload over the decoded limit is refused before it is parsed.
        let huge = serde_json::json!({
            "payload": b64::encode(&vec![b' '; MAX_DISCOVERY_PAYLOAD + 1]),
            "signature": b64::encode(&[0u8; 64]),
        })
        .to_string();
        assert_eq!(
            DiscoveryDocument::verify(huge.as_bytes(), &key),
            Err(DiscoveryError::DocumentInvalid)
        );
    }

    #[test]
    fn base32_round_trips_every_byte_value() {
        for seed in 0..=255u8 {
            let mut bytes = [0u8; 16];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = seed.wrapping_mul(31).wrapping_add(i as u8 * 17);
            }
            let text = base32_encode_16(&bytes);
            assert_eq!(text.len(), BASE32_16_LEN);
            assert_eq!(base32_decode_16(&text), Ok(bytes));
        }
    }
}
