//! The cross-organization authorization: two signatures over one set of bytes.
//!
//! A customer grants a vendor's named node keys access to exact customer
//! hosts: the customer's offline authorization key and the vendor's offline
//! authorization key both sign the same body, so neither side can widen,
//! lengthen or replace what the other signed, and either side can revoke its
//! own grant alone. The objects are public, self-verifying files that travel
//! through the customer's own file channel; no wire message, control method or
//! SDK surface creates, widens or renews one.
//!
//! The encodings follow the same deterministic rules as the network lock
//! ([crate::lock]): a type prefix, big-endian fixed-width integers, lists in
//! signed (sorted) order and no trailing bytes, so a signature covers exactly
//! one byte string and a decoder rejects every re-encoding attempt. Whether a
//! signature is genuine is the caller's check; the decoders here are only
//! structurally strict.

use crate::codec::{CodecError, Reader, Writer};
use crate::identity::{NetworkId, NodeId};
use crate::naming::{
    CROSS_ORG_AUTHORIZATION_FILE_SUFFIX, CROSS_ORG_AUTHORIZATION_TYPE_PREFIX,
    CROSS_ORG_REVOCATION_FILE_SUFFIX, CROSS_ORG_REVOCATION_TYPE_PREFIX,
};

/// Length of an ed25519 signature.
pub const SIGNATURE_LEN: usize = crate::lock::SIGNATURE_LEN;
/// Length of an authorization id.
pub const AUTHORIZATION_ID_LEN: usize = 16;

/// Largest number of vendor node keys one authorization may name as subjects.
pub const MAX_SUBJECTS: usize = crate::limits::MAX_CROSS_ORG_SUBJECTS;
/// Largest number of service targets one authorization may list.
pub const MAX_SERVICES: usize = crate::limits::MAX_CROSS_ORG_SERVICES;
/// Largest number of entries one revocation object may carry.
pub const MAX_REVOCATION_ENTRIES: usize = crate::limits::MAX_CROSS_ORG_REVOCATION_ENTRIES;
/// Longest lifetime one authorization may grant, in seconds.
pub const MAX_TTL_SECS: u64 = crate::limits::MAX_CROSS_ORG_TTL_SECS;
/// Largest complete authorization object, in bytes.
pub const MAX_AUTHORIZATION_BYTES: usize = crate::limits::MAX_CROSS_ORG_AUTHORIZATION_BYTES;
/// Largest complete revocation object, in bytes.
pub const MAX_REVOCATION_BYTES: usize = crate::limits::MAX_CROSS_ORG_REVOCATION_BYTES;
/// Largest number of concurrent streams one authorization may allow.
pub const MAX_STREAMS: u32 = crate::limits::MAX_CROSS_ORG_STREAMS;
/// Largest number of new streams per second one authorization may allow.
pub const MAX_NEW_STREAMS_PER_SEC: u16 = crate::limits::MAX_CROSS_ORG_NEW_STREAMS_PER_SEC;

/// Why a cross-organization object was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CrossOrgError {
    /// The bytes did not start with the type prefix of the expected object.
    #[error("the object does not carry the expected type prefix")]
    TypePrefix,
    /// The input ended before the object was complete.
    #[error("the object is truncated")]
    Truncated,
    /// The input continued after the object ended.
    #[error("the object has trailing bytes")]
    Trailing,
    /// The object is larger than its limit.
    #[error("the object is too large")]
    ObjectTooLarge,
    /// A list is too long.
    #[error("a list in the object is too long")]
    TooMany,
    /// A list is not in signed (sorted) order or contains a duplicate.
    #[error("a list in the object is not sorted and free of duplicates")]
    NotSorted,
    /// A version field is zero.
    #[error("a version field must be at least one")]
    BadVersion,
    /// The validity window is empty, inverted or longer than the limit.
    #[error("the validity window must satisfy not_before < not_after and span at most 30 days")]
    BadValidityWindow,
    /// A service target is not an exact IPv4 address or an exact host name.
    #[error("a service target is not an exact IPv4 address or host name")]
    BadTarget,
    /// A service target name is not a valid DNS name.
    #[error("a service target host name is not a valid name")]
    BadHostName,
    /// A service port is zero.
    #[error("a service port must be between 1 and 65535")]
    BadPort,
    /// A revocation entry kind is not one of the defined kinds.
    #[error("the revocation entry kind is not defined")]
    UnknownKind,
    /// A revocation entry names a kind its publisher may never issue.
    #[error("the revocation entry kind is not the publisher's to issue")]
    KindNotAllowed,
    /// A limit or count field is zero or above its cap, which no valid
    /// object carries.
    #[error("a count field must be within its range")]
    BadCount,
    /// The bytes were not valid UTF-8 where a host name was expected.
    #[error("the object contains invalid utf-8")]
    Utf8,
}

impl From<CodecError> for CrossOrgError {
    fn from(error: CodecError) -> Self {
        match error {
            CodecError::TrailingBytes(_) => CrossOrgError::Trailing,
            CodecError::Utf8 => CrossOrgError::Utf8,
            _ => CrossOrgError::Truncated,
        }
    }
}

/// Which side of the grant an object belongs to.
///
/// The customer signs the body first and the vendor signs the same body; a
/// revocation is signed by exactly one side, and each side may issue only its
/// own entry kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The customer side, holder of the customer authorization key.
    Customer,
    /// The vendor side, holder of the vendor authorization key.
    Vendor,
}

impl Role {
    /// The text form output and logs use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Customer => "customer",
            Role::Vendor => "vendor",
        }
    }

    /// Parses the text form of the role.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "customer" => Some(Role::Customer),
            "vendor" => Some(Role::Vendor),
            _ => None,
        }
    }
}

/// True when every byte is zero: the "no signature in this slot yet" value.
pub fn signature_is_zero(signature: &[u8; SIGNATURE_LEN]) -> bool {
    signature.iter().all(|byte| *byte == 0)
}

/// One exact service target of an authorization.
///
/// The first version allows only an exact IPv4 address or an exact host name,
/// always one TCP port. A CIDR, a wildcard name, a port range and UDP are not
/// expressible: an authorization is a list of narrow, individually auditable
/// grants, not a network range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServiceTarget {
    /// One exact IPv4 address.
    Address(std::net::Ipv4Addr),
    /// One exact host name, stored lower-cased.
    HostName(String),
}

impl ServiceTarget {
    /// The kind byte the wire encoding and the canonical order use.
    fn kind_byte(&self) -> u8 {
        match self {
            ServiceTarget::Address(_) => 1,
            ServiceTarget::HostName(_) => 2,
        }
    }

    /// Encodes the target body the way it appears inside a service entry.
    ///
    /// A host name is validated on the way out: an invalid name must fail the
    /// signer, not just the reader on the other side.
    fn encode_body(&self, w: &mut Writer) -> Result<(), CrossOrgError> {
        match self {
            ServiceTarget::Address(ip) => {
                w.bytes(&ip.octets());
            }
            ServiceTarget::HostName(name) => {
                let name = parse_host_name(name)?;
                // A validated host name is at most 253 bytes, so the u8
                // length always fits.
                w.u8(name.len() as u8);
                w.bytes(name.as_bytes());
            }
        }
        Ok(())
    }
}

/// One service entry of an authorization: one target, one TCP port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceEntry {
    /// The exact host the vendor may reach.
    pub target: ServiceTarget,
    /// The one TCP port, 1..=65535.
    pub port: u16,
}

/// The body both sides sign: who may reach what, until when, at what rate.
///
/// The body binds the two networks and the one connector the grant is for, so
/// an authorization captured in one deployment cannot be replayed against
/// another network pair or another connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgAuthorization {
    /// Random identifier, unique between the two networks; revocations cite it.
    pub id: [u8; AUTHORIZATION_ID_LEN],
    /// Monotonic version of this authorization id, at least one. A connector
    /// accepts only a version higher than the one it already holds.
    pub version: u64,
    /// The customer network the targets live in.
    pub customer_network_id: NetworkId,
    /// The vendor network the subjects join.
    pub vendor_network_id: NetworkId,
    /// The connector node's public key in the vendor network. One connector,
    /// one authorization: the grant is bound to this key.
    pub connector_vendor_key: NodeId,
    /// UNIX seconds before which the authorization is not in force.
    pub not_before: u64,
    /// UNIX seconds at and after which the authorization is expired.
    pub not_after: u64,
    /// Vendor node keys allowed to use this authorization, sorted, unique.
    pub subjects: Vec<NodeId>,
    /// The exact services the subjects may reach, in canonical order.
    pub services: Vec<ServiceEntry>,
    /// Largest number of bridged streams that may exist at the same time.
    pub max_streams: u32,
    /// Largest number of new streams the authorization may open per second.
    pub max_new_streams_per_sec: u16,
}

/// Validates and returns the subjects of a decoded authorization body.
fn decode_subjects(r: &mut Reader<'_>) -> Result<Vec<NodeId>, CrossOrgError> {
    let count = r.u16_be()? as usize;
    if count == 0 || count > MAX_SUBJECTS {
        return Err(CrossOrgError::TooMany);
    }
    let mut subjects = Vec::with_capacity(count);
    for _ in 0..count {
        subjects.push(NodeId::from_bytes(
            r.array::<{ crate::identity::NODE_ID_LEN }>()?,
        ));
    }
    // Subjects are signed sorted with no duplicates: any other order is a
    // re-encoding of a different object than the one both keys signed.
    let mut sorted = subjects.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if subjects != sorted {
        return Err(CrossOrgError::NotSorted);
    }
    Ok(subjects)
}

/// Validates and returns the service entries of a decoded authorization body.
fn decode_services(r: &mut Reader<'_>) -> Result<Vec<ServiceEntry>, CrossOrgError> {
    let count = r.u16_be()? as usize;
    if count == 0 || count > MAX_SERVICES {
        return Err(CrossOrgError::TooMany);
    }
    let mut services = Vec::with_capacity(count);
    for _ in 0..count {
        let target = match r.u8()? {
            1 => ServiceTarget::Address(std::net::Ipv4Addr::from(r.array::<4>()?)),
            2 => {
                let len = r.u8()? as usize;
                let bytes = r.take_limited(len, crate::limits::MAX_HOSTNAME_LEN)?;
                let text = std::str::from_utf8(bytes).map_err(|_| CrossOrgError::Utf8)?;
                ServiceTarget::HostName(parse_host_name(text)?)
            }
            _ => return Err(CrossOrgError::BadTarget),
        };
        // Only TCP exists in this version; the byte is checked literally so
        // the encoding cannot grow a second transport without a new format.
        if r.u8()? != 1 {
            return Err(CrossOrgError::BadTarget);
        }
        let port = r.u16_be()?;
        if port == 0 {
            return Err(CrossOrgError::BadPort);
        }
        services.push(ServiceEntry { target, port });
    }
    let mut sorted = services.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if services != sorted {
        return Err(CrossOrgError::NotSorted);
    }
    Ok(services)
}

/// Validates one exact host name: lowercase letters, digits, hyphens and
/// dots, no wildcard, no trailing dot, labels bounded as DNS labels are.
///
/// An address-shaped text is rejected: it was meant to be an address and must
/// not silently become a name.
fn parse_host_name(text: &str) -> Result<String, CrossOrgError> {
    if text.is_empty() || text.len() > crate::limits::MAX_HOSTNAME_LEN {
        return Err(CrossOrgError::BadHostName);
    }
    if !text.is_ascii() {
        return Err(CrossOrgError::BadHostName);
    }
    if text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(CrossOrgError::BadTarget);
    }
    if text.contains('*') || text.ends_with('.') {
        return Err(CrossOrgError::BadHostName);
    }
    for label in text.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CrossOrgError::BadHostName);
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_digit() && !bytes[0].is_ascii_lowercase() {
            return Err(CrossOrgError::BadHostName);
        }
        let last = bytes[bytes.len() - 1];
        if !last.is_ascii_digit() && !last.is_ascii_lowercase() {
            return Err(CrossOrgError::BadHostName);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(CrossOrgError::BadHostName);
        }
    }
    Ok(text.to_owned())
}

impl CrossOrgAuthorization {
    /// The bytes both signatures cover: the type prefix, then every field in
    /// a fixed order.
    pub fn sign_bytes(&self) -> Result<Vec<u8>, CrossOrgError> {
        let mut w = Writer::new();
        encode_authorization_body(self, &mut w)?;
        Ok(w.finish())
    }

    /// Encodes the object with the customer signature first, then the vendor
    /// signature, in that fixed order.
    ///
    /// The two signatures cover the same body bytes; either side can verify
    /// its own half before the other side has signed.
    pub fn encode_signed(
        &self,
        customer_signature: &[u8; SIGNATURE_LEN],
        vendor_signature: &[u8; SIGNATURE_LEN],
    ) -> Result<Vec<u8>, CrossOrgError> {
        let mut out = self.sign_bytes()?;
        out.extend_from_slice(customer_signature);
        out.extend_from_slice(vendor_signature);
        Ok(out)
    }

    /// Decodes an object and both signatures, enforcing every structural rule
    /// before anything depends on the input.
    ///
    /// The returned signatures are the raw 64-byte halves: whether the
    /// customer one verifies under the pinned customer authorization key and
    /// the vendor one under the pinned vendor key is the caller's check.
    pub fn decode_signed(
        bytes: &[u8],
    ) -> Result<(Self, [u8; SIGNATURE_LEN], [u8; SIGNATURE_LEN]), CrossOrgError> {
        if bytes.len() > MAX_AUTHORIZATION_BYTES {
            return Err(CrossOrgError::ObjectTooLarge);
        }
        let mut r = Reader::new(bytes);
        let prefix = r.take(CROSS_ORG_AUTHORIZATION_TYPE_PREFIX.len())?;
        if prefix != CROSS_ORG_AUTHORIZATION_TYPE_PREFIX {
            return Err(CrossOrgError::TypePrefix);
        }
        let id = r.array::<AUTHORIZATION_ID_LEN>()?;
        let version = r.u64_be()?;
        if version == 0 {
            return Err(CrossOrgError::BadVersion);
        }
        let customer_network_id =
            NetworkId::from_bytes(r.array::<{ crate::identity::NETWORK_ID_LEN }>()?);
        let vendor_network_id =
            NetworkId::from_bytes(r.array::<{ crate::identity::NETWORK_ID_LEN }>()?);
        let connector_vendor_key =
            NodeId::from_bytes(r.array::<{ crate::identity::NODE_ID_LEN }>()?);
        let not_before = r.u64_be()?;
        let not_after = r.u64_be()?;
        if not_after <= not_before || not_after - not_before > MAX_TTL_SECS {
            return Err(CrossOrgError::BadValidityWindow);
        }
        let subjects = decode_subjects(&mut r)?;
        let services = decode_services(&mut r)?;
        let max_streams = r.u32_be()?;
        if max_streams == 0 || max_streams > MAX_STREAMS {
            return Err(CrossOrgError::BadCount);
        }
        let max_new_streams_per_sec = r.u16_be()?;
        if max_new_streams_per_sec == 0 || max_new_streams_per_sec > MAX_NEW_STREAMS_PER_SEC {
            return Err(CrossOrgError::BadCount);
        }
        let customer_signature = r.array::<SIGNATURE_LEN>()?;
        let vendor_signature = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok((
            Self {
                id,
                version,
                customer_network_id,
                vendor_network_id,
                connector_vendor_key,
                not_before,
                not_after,
                subjects,
                services,
                max_streams,
                max_new_streams_per_sec,
            },
            customer_signature,
            vendor_signature,
        ))
    }
}

/// Encodes the shared fields of an authorization body.
fn encode_authorization_body(
    auth: &CrossOrgAuthorization,
    w: &mut Writer,
) -> Result<(), CrossOrgError> {
    let invalid = auth.subjects.is_empty()
        || auth.subjects.len() > MAX_SUBJECTS
        || auth.services.is_empty()
        || auth.services.len() > MAX_SERVICES
        || auth.max_streams == 0
        || auth.max_streams > MAX_STREAMS
        || auth.max_new_streams_per_sec == 0
        || auth.max_new_streams_per_sec > MAX_NEW_STREAMS_PER_SEC;
    if invalid {
        return Err(CrossOrgError::BadCount);
    }
    if auth.not_after <= auth.not_before || auth.not_after - auth.not_before > MAX_TTL_SECS {
        return Err(CrossOrgError::BadValidityWindow);
    }
    w.bytes(CROSS_ORG_AUTHORIZATION_TYPE_PREFIX);
    w.bytes(&auth.id);
    w.u64_be(auth.version);
    w.bytes(auth.customer_network_id.as_bytes());
    w.bytes(auth.vendor_network_id.as_bytes());
    w.bytes(auth.connector_vendor_key.as_bytes());
    w.u64_be(auth.not_before);
    w.u64_be(auth.not_after);
    w.u16_be(auth.subjects.len() as u16);
    for subject in &auth.subjects {
        w.bytes(subject.as_bytes());
    }
    w.u16_be(auth.services.len() as u16);
    for service in &auth.services {
        w.u8(service.target.kind_byte());
        service.target.encode_body(w)?;
        w.u8(1);
        w.u16_be(service.port);
    }
    w.u32_be(auth.max_streams);
    w.u16_be(auth.max_new_streams_per_sec);
    Ok(())
}

/// One revocation entry.
///
/// Only two kinds exist. Kind 1 revokes a whole authorization and either side
/// may issue it; kind 2 removes one vendor node key from every authorization
/// and only the vendor may issue it: the vendor knows its own nodes best, and
/// a narrower grant is reached by revoking the whole authorization and
/// signing a new one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RevocationEntry {
    /// Kind 1: the authorization with this id is revoked in full.
    Authorization([u8; AUTHORIZATION_ID_LEN]),
    /// Kind 2: this vendor node key may no longer use any authorization.
    VendorSubject(NodeId),
}

impl RevocationEntry {
    /// The kind byte the wire encoding and the canonical order use.
    fn kind_byte(&self) -> u8 {
        match self {
            RevocationEntry::Authorization(_) => 1,
            RevocationEntry::VendorSubject(_) => 2,
        }
    }
}

/// A signed, monotonic revocation object published by exactly one side.
///
/// The lists are cumulative by version: a connector keeps the highest version
/// it accepted per publisher, so a replayed old list cannot bring revoked
/// access back. A revocation takes effect when its file reaches the
/// connector; expiry is the connector's own clock. There is no grace window
/// and no rule that revokes everything when the feed looks stale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgRevocation {
    /// Monotonic version of this publisher's list, at least one.
    pub list_version: u64,
    /// The publisher's network id.
    pub network_id: NetworkId,
    /// UNIX seconds when the publisher issued the list. Informational: the
    /// connector enforces from the moment the file arrives, on its own clock.
    pub issued_at: u64,
    /// The revoked ids or keys, in canonical order.
    pub entries: Vec<RevocationEntry>,
}

impl CrossOrgRevocation {
    /// The entry kinds this role may publish: kind 1 for both sides, kind 2
    /// for the vendor alone.
    fn allowed_kinds(role: Role) -> &'static [u8] {
        match role {
            Role::Customer => &[1],
            Role::Vendor => &[1, 2],
        }
    }

    /// The deterministic bytes the publisher's signature covers.
    pub fn sign_bytes(&self) -> Result<Vec<u8>, CrossOrgError> {
        if self.entries.len() > MAX_REVOCATION_ENTRIES {
            return Err(CrossOrgError::TooMany);
        }
        let mut w = Writer::new();
        w.bytes(CROSS_ORG_REVOCATION_TYPE_PREFIX);
        w.u64_be(self.list_version);
        w.bytes(self.network_id.as_bytes());
        w.u64_be(self.issued_at);
        w.u32_be(self.entries.len() as u32);
        for entry in &self.entries {
            w.u8(entry.kind_byte());
            match entry {
                RevocationEntry::Authorization(id) => {
                    w.bytes(id);
                }
                RevocationEntry::VendorSubject(key) => {
                    w.bytes(key.as_bytes());
                }
            }
        }
        Ok(w.finish())
    }

    /// Encodes the object with its publisher's signature appended.
    pub fn encode_signed(&self, signature: &[u8; SIGNATURE_LEN]) -> Result<Vec<u8>, CrossOrgError> {
        let mut out = self.sign_bytes()?;
        out.extend_from_slice(signature);
        Ok(out)
    }

    /// Decodes an object and its publisher's signature.
    ///
    /// `role` is the side whose key the caller will verify the signature
    /// against; an entry kind that role may never issue fails the decode, so
    /// a list that would reshape the other side's state is rejected whole
    /// instead of applied in part.
    pub fn decode_signed_for_role(
        bytes: &[u8],
        role: Role,
    ) -> Result<(Self, [u8; SIGNATURE_LEN]), CrossOrgError> {
        if bytes.len() > MAX_REVOCATION_BYTES {
            return Err(CrossOrgError::ObjectTooLarge);
        }
        let mut r = Reader::new(bytes);
        let prefix = r.take(CROSS_ORG_REVOCATION_TYPE_PREFIX.len())?;
        if prefix != CROSS_ORG_REVOCATION_TYPE_PREFIX {
            return Err(CrossOrgError::TypePrefix);
        }
        let list_version = r.u64_be()?;
        if list_version == 0 {
            return Err(CrossOrgError::BadVersion);
        }
        let network_id = NetworkId::from_bytes(r.array::<{ crate::identity::NETWORK_ID_LEN }>()?);
        let issued_at = r.u64_be()?;
        let count = r.u32_be()? as usize;
        if count > MAX_REVOCATION_ENTRIES {
            return Err(CrossOrgError::TooMany);
        }
        let mut entries = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let entry = match r.u8()? {
                1 => RevocationEntry::Authorization(r.array::<AUTHORIZATION_ID_LEN>()?),
                2 => RevocationEntry::VendorSubject(NodeId::from_bytes(
                    r.array::<{ crate::identity::NODE_ID_LEN }>()?,
                )),
                _ => return Err(CrossOrgError::UnknownKind),
            };
            if !Self::allowed_kinds(role).contains(&entry.kind_byte()) {
                return Err(CrossOrgError::KindNotAllowed);
            }
            entries.push(entry);
        }
        let mut sorted = entries.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if entries != sorted {
            return Err(CrossOrgError::NotSorted);
        }
        let signature = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok((
            Self {
                list_version,
                network_id,
                issued_at,
                entries,
            },
            signature,
        ))
    }
}

/// Verifies the customer signature of an authorization.
///
/// The cryptographic check itself is the caller's \`verify\` closure, the same
/// shape the lock uses: one implementation of ed25519 shared by the connector
/// and the offline tooling.
pub fn verify_customer_signature(
    auth: &CrossOrgAuthorization,
    customer_signature: &[u8; SIGNATURE_LEN],
    customer_authorization_key: &NodeId,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<bool, CrossOrgError> {
    Ok(verify(
        &auth.sign_bytes()?,
        customer_signature,
        customer_authorization_key.as_bytes(),
    ))
}

/// Verifies the vendor signature of an authorization.
pub fn verify_vendor_signature(
    auth: &CrossOrgAuthorization,
    vendor_signature: &[u8; SIGNATURE_LEN],
    vendor_authorization_key: &NodeId,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<bool, CrossOrgError> {
    Ok(verify(
        &auth.sign_bytes()?,
        vendor_signature,
        vendor_authorization_key.as_bytes(),
    ))
}

/// Verifies a revocation object with its publisher's key.
pub fn verify_revocation_signature(
    revocation: &CrossOrgRevocation,
    signature: &[u8; SIGNATURE_LEN],
    publisher_key: &NodeId,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> Result<bool, CrossOrgError> {
    Ok(verify(
        &revocation.sign_bytes()?,
        signature,
        publisher_key.as_bytes(),
    ))
}

/// The canonical file name stem for one authorization object: the id and the
/// version, so two versions of one id can sit beside each other on disk.
pub fn authorization_file_stem(id: &[u8; AUTHORIZATION_ID_LEN], version: u64) -> String {
    format!(
        "{}-{}.{}",
        hex::encode(id),
        version,
        CROSS_ORG_AUTHORIZATION_FILE_SUFFIX
    )
}

/// The canonical file name stem for one revocation object: the publisher's
/// network id and the list version.
pub fn revocation_file_stem(network_id: &NetworkId, list_version: u64) -> String {
    format!(
        "{}-{}.{}",
        network_id.to_text(),
        list_version,
        CROSS_ORG_REVOCATION_FILE_SUFFIX
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; crate::identity::NODE_ID_LEN])
    }

    fn customer_network() -> NetworkId {
        NetworkId::from_bytes([0xAA; crate::identity::NETWORK_ID_LEN])
    }

    fn vendor_network() -> NetworkId {
        NetworkId::from_bytes([0xBB; crate::identity::NETWORK_ID_LEN])
    }

    fn now() -> u64 {
        1_800_000_000
    }

    fn service(ip: [u8; 4], port: u16) -> ServiceEntry {
        ServiceEntry {
            target: ServiceTarget::Address(std::net::Ipv4Addr::from(ip)),
            port,
        }
    }

    fn auth() -> CrossOrgAuthorization {
        CrossOrgAuthorization {
            id: [7; AUTHORIZATION_ID_LEN],
            version: 3,
            customer_network_id: customer_network(),
            vendor_network_id: vendor_network(),
            connector_vendor_key: node(0x42),
            not_before: now(),
            not_after: now() + 7 * 24 * 60 * 60,
            subjects: vec![node(0x11), node(0x22)],
            services: vec![
                service([10, 20, 0, 5], 5432),
                ServiceEntry {
                    target: ServiceTarget::HostName("db.corp.internal".to_owned()),
                    port: 5432,
                },
            ],
            max_streams: 256,
            max_new_streams_per_sec: 50,
        }
    }

    fn revocation(entries: Vec<RevocationEntry>) -> CrossOrgRevocation {
        CrossOrgRevocation {
            list_version: 2,
            network_id: vendor_network(),
            issued_at: now(),
            entries,
        }
    }

    fn sorted_auth(mut auth: CrossOrgAuthorization) -> CrossOrgAuthorization {
        auth.subjects.sort();
        auth.services.sort();
        auth
    }

    #[test]
    fn an_authorization_round_trips_through_its_deterministic_encoding() {
        let a = sorted_auth(auth());
        let bytes = a
            .encode_signed(&[0x44; SIGNATURE_LEN], &[0x55; SIGNATURE_LEN])
            .unwrap();
        let (decoded, customer, vendor) = CrossOrgAuthorization::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, a);
        assert_eq!(customer, [0x44; SIGNATURE_LEN]);
        assert_eq!(vendor, [0x55; SIGNATURE_LEN]);
        assert_eq!(decoded.sign_bytes().unwrap(), a.sign_bytes().unwrap());
    }

    #[test]
    fn an_authorization_rejects_any_other_type_prefix() {
        let a = sorted_auth(auth());
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes[..24]),
            Err(CrossOrgError::Truncated)
        );
        // Flip the prefix: the object must not decode as an authorization.
        let mut wrong = bytes.clone();
        wrong[0] ^= 0xff;
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&wrong),
            Err(CrossOrgError::TypePrefix)
        );
        // The revocation prefix is a different object and never decodes here.
        let mut swapped = bytes.clone();
        swapped[..CROSS_ORG_REVOCATION_TYPE_PREFIX.len()]
            .copy_from_slice(CROSS_ORG_REVOCATION_TYPE_PREFIX);
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&swapped),
            Err(CrossOrgError::TypePrefix)
        );
    }

    #[test]
    fn an_authorization_rejects_trailing_bytes_and_truncation() {
        let a = sorted_auth(auth());
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&trailing),
            Err(CrossOrgError::Trailing)
        );
        for cut in [
            1,
            bytes.len() - SIGNATURE_LEN,
            bytes.len() - 2 * SIGNATURE_LEN,
            bytes.len() - 2 * SIGNATURE_LEN - 1,
        ] {
            assert_eq!(
                CrossOrgAuthorization::decode_signed(&bytes[..cut]),
                Err(CrossOrgError::Truncated),
                "a cut at {cut} must be a truncation"
            );
        }
    }

    #[test]
    fn an_authorization_rejects_an_oversized_object() {
        let big = vec![0u8; MAX_AUTHORIZATION_BYTES + 1];
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&big),
            Err(CrossOrgError::ObjectTooLarge)
        );
        // Exactly at the limit passes the size gate (it fails later on the
        // body, which is fine: the gate under test is the size one).
        let at_limit = vec![0u8; MAX_AUTHORIZATION_BYTES];
        assert_ne!(
            CrossOrgAuthorization::decode_signed(&at_limit),
            Err(CrossOrgError::ObjectTooLarge)
        );
    }

    #[test]
    fn subjects_reject_unsorted_duplicate_and_oversized_lists() {
        let mut a = sorted_auth(auth());

        // Unsorted subjects are a different object than the signed one.
        a.subjects = vec![node(0x22), node(0x11)];
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::NotSorted)
        );

        // So are duplicates.
        a.subjects = vec![node(0x11), node(0x11)];
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::NotSorted)
        );

        // An empty list or one above the limit is not encodable at all.
        a.subjects = vec![];
        assert_eq!(a.sign_bytes(), Err(CrossOrgError::BadCount));
        a.subjects = vec![node(1); MAX_SUBJECTS + 1];
        assert_eq!(a.sign_bytes(), Err(CrossOrgError::BadCount));
    }

    #[test]
    fn services_reject_unsorted_duplicate_and_oversized_lists() {
        let mut a = sorted_auth(auth());

        // The canonical order is kind first, then target bytes, then port:
        // an address (kind 1) sorts before any host name (kind 2).
        a.services = vec![
            ServiceEntry {
                target: ServiceTarget::HostName("db.corp.internal".to_owned()),
                port: 5432,
            },
            service([10, 20, 0, 5], 5432),
        ];
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::NotSorted)
        );

        // A duplicate entry is rejected the same way.
        a.services = vec![service([10, 20, 0, 5], 5432), service([10, 20, 0, 5], 5432)];
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::NotSorted)
        );

        // An empty list or one above the limit is not encodable.
        a.services = vec![];
        assert_eq!(a.sign_bytes(), Err(CrossOrgError::BadCount));
        a.services = (0..MAX_SERVICES + 1)
            .map(|i| service([10, 0, 0, i as u8], (i as u16) + 1))
            .collect();
        assert_eq!(a.sign_bytes(), Err(CrossOrgError::BadCount));
    }

    #[test]
    fn a_service_entry_rejects_unknown_kinds_ports_and_names() {
        let mut a = sorted_auth(auth());

        // Rewriting the first entry's kind byte to 3 (the removed CIDR form)
        // is a structural rejection.
        let mut bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let body = a.sign_bytes().unwrap();
        let subjects_end = CROSS_ORG_AUTHORIZATION_TYPE_PREFIX.len()
            + AUTHORIZATION_ID_LEN
            + 8
            + 2 * crate::identity::NETWORK_ID_LEN
            + crate::identity::NODE_ID_LEN
            + 8
            + 8
            + 2
            + 2 * crate::identity::NODE_ID_LEN
            + 2;
        assert_eq!(
            body[subjects_end], 1,
            "the first kind byte is the address kind"
        );
        bytes[subjects_end] = 3;
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::BadTarget)
        );

        // Port zero is never valid.
        a.services = vec![service([10, 20, 0, 5], 0)];
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::BadPort)
        );

        // A wildcard host name is not an exact target.
        a.services = vec![ServiceEntry {
            target: ServiceTarget::HostName("*.corp.internal".to_owned()),
            port: 443,
        }];
        assert_eq!(
            a.encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN]),
            Err(CrossOrgError::BadHostName)
        );

        // An address-shaped text is rejected as a target, not parsed as a name.
        a.services = vec![ServiceEntry {
            target: ServiceTarget::HostName("10.20.0.5".to_owned()),
            port: 443,
        }];
        assert_eq!(
            a.encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN]),
            Err(CrossOrgError::BadTarget)
        );

        // Upper-case, empty-label and hyphen-edge names never become names.
        for text in [
            "DB.corp.internal",
            "-db.corp.internal",
            "db..internal",
            "db-.corp.internal",
            "db.corp.internal.",
        ] {
            a.services = vec![ServiceEntry {
                target: ServiceTarget::HostName(text.to_owned()),
                port: 443,
            }];
            assert_eq!(
                a.encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN]),
                Err(CrossOrgError::BadHostName),
                "{text} must not be a valid host name"
            );
        }

        // A host name at the maximum total length round trips.
        let long_name = format!("{}.{}", "a".repeat(63), "b".repeat(63));
        let long_name = format!("{}.corp.internal", long_name.as_str());
        a.services = vec![ServiceEntry {
            target: ServiceTarget::HostName(long_name.clone()),
            port: 443,
        }];
        let bytes = a
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let (decoded, _, _) = CrossOrgAuthorization::decode_signed(&bytes).unwrap();
        assert_eq!(
            decoded.services[0].target,
            ServiceTarget::HostName(long_name)
        );
    }

    #[test]
    fn limits_reject_zero_and_accept_the_boundary_values() {
        let mut a = sorted_auth(auth());

        // Both stream limits must be at least one.
        a.max_streams = 0;
        assert_eq!(
            a.encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN]),
            Err(CrossOrgError::BadCount)
        );
        a.max_streams = 1;
        a.max_new_streams_per_sec = 0;
        assert_eq!(
            a.encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN]),
            Err(CrossOrgError::BadCount)
        );

        // The caps are the upper boundary: the encoder refuses anything above
        // them, and a wire object forced past them is rejected too.
        let good = sorted_auth(auth());
        let bytes = good
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let streams_at = bytes.len() - 2 * SIGNATURE_LEN - 2 - 4;
        let mut over = bytes.clone();
        over[streams_at..streams_at + 4].copy_from_slice(&(MAX_STREAMS + 1).to_be_bytes());
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&over),
            Err(CrossOrgError::BadCount)
        );
        let mut over = bytes.clone();
        let rate_at = streams_at + 4;
        over[rate_at..rate_at + 2].copy_from_slice(&(MAX_NEW_STREAMS_PER_SEC + 1).to_be_bytes());
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&over),
            Err(CrossOrgError::BadCount)
        );
        // A wire object the encoder never produces gets the same caps.
        let mut raw = bytes.clone();
        raw[streams_at..streams_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&raw),
            Err(CrossOrgError::BadCount)
        );

        // The boundary values round trip.
        let mut top = sorted_auth(auth());
        top.max_streams = MAX_STREAMS;
        top.max_new_streams_per_sec = MAX_NEW_STREAMS_PER_SEC;
        let bytes = top
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let (decoded, _, _) = CrossOrgAuthorization::decode_signed(&bytes).unwrap();
        assert_eq!(decoded.max_streams, MAX_STREAMS);
        assert_eq!(decoded.max_new_streams_per_sec, MAX_NEW_STREAMS_PER_SEC);

        // A full authorization at the subject and service limits round trips.
        let mut full = sorted_auth(auth());
        full.subjects = (0..=u8::MAX).map(node).collect();
        full.services = (0..MAX_SERVICES)
            .map(|i| service([10, 0, 0, i as u8], (i as u16) + 1))
            .collect();
        let bytes = full
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let (decoded, _, _) = CrossOrgAuthorization::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, full);
    }

    #[test]
    fn the_validity_window_rejects_empty_inverted_and_overlong_spans() {
        let mut a = sorted_auth(auth());

        // not_after must be strictly after not_before.
        a.not_after = a.not_before;
        assert_eq!(a.sign_bytes(), Err(CrossOrgError::BadValidityWindow));
        a.not_after = a.not_before - 1;
        assert_eq!(a.sign_bytes(), Err(CrossOrgError::BadValidityWindow));

        // The span is capped at 30 days; the boundary decodes, one second
        // more is rejected.
        let mut edge = sorted_auth(auth());
        edge.not_after = edge.not_before + MAX_TTL_SECS;
        let bytes = edge
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let (decoded, _, _) = CrossOrgAuthorization::decode_signed(&bytes).unwrap();
        assert_eq!(decoded.not_after, edge.not_before + MAX_TTL_SECS);
        let mut over = sorted_auth(auth());
        over.not_after = over.not_before + MAX_TTL_SECS + 1;
        assert_eq!(over.sign_bytes(), Err(CrossOrgError::BadValidityWindow));

        // A wire object that was not produced by the encoder gets the same
        // rule from the decoder: build one with an inverted window by hand.
        let good = sorted_auth(auth());
        let bytes = good
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        let not_before_at = CROSS_ORG_AUTHORIZATION_TYPE_PREFIX.len()
            + AUTHORIZATION_ID_LEN
            + 8
            + 2 * crate::identity::NETWORK_ID_LEN
            + crate::identity::NODE_ID_LEN;
        let mut raw = bytes.clone();
        raw[not_before_at..not_before_at + 8].copy_from_slice(&good.not_after.to_be_bytes());
        raw[not_before_at + 8..not_before_at + 16].copy_from_slice(&good.not_before.to_be_bytes());
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&raw),
            Err(CrossOrgError::BadValidityWindow)
        );

        // Version zero is not a version.
        let mut zero = sorted_auth(auth());
        zero.version = 0;
        let bytes = zero
            .encode_signed(&[0; SIGNATURE_LEN], &[0; SIGNATURE_LEN])
            .unwrap();
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&bytes),
            Err(CrossOrgError::BadVersion)
        );
    }

    #[test]
    fn a_revocation_round_trips_through_its_deterministic_encoding() {
        let rv = revocation(vec![
            RevocationEntry::Authorization([9; AUTHORIZATION_ID_LEN]),
            RevocationEntry::VendorSubject(node(0x33)),
        ]);
        let bytes = rv.encode_signed(&[0x66; SIGNATURE_LEN]).unwrap();
        let (decoded, signature) =
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Vendor).unwrap();
        assert_eq!(decoded, rv);
        assert_eq!(signature, [0x66; SIGNATURE_LEN]);
        assert_eq!(decoded.sign_bytes().unwrap(), rv.sign_bytes().unwrap());

        // A customer-published kind 1 list round trips under the customer
        // role too.
        let customer_rv = revocation(vec![RevocationEntry::Authorization(
            [1; AUTHORIZATION_ID_LEN],
        )]);
        let bytes = customer_rv.encode_signed(&[0x77; SIGNATURE_LEN]).unwrap();
        let (decoded, _) =
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Customer).unwrap();
        assert_eq!(decoded, customer_rv);
    }

    #[test]
    fn a_revocation_rejects_wrong_prefix_truncation_and_trailing_bytes() {
        let rv = revocation(vec![RevocationEntry::Authorization(
            [9; AUTHORIZATION_ID_LEN],
        )]);
        let bytes = rv.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&bytes[..4], Role::Vendor),
            Err(CrossOrgError::Truncated)
        );
        let mut wrong = bytes.clone();
        wrong[0] ^= 0xff;
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&wrong, Role::Vendor),
            Err(CrossOrgError::TypePrefix)
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&trailing, Role::Vendor),
            Err(CrossOrgError::Trailing)
        );
        let mut swapped = bytes.clone();
        swapped[..CROSS_ORG_AUTHORIZATION_TYPE_PREFIX.len()]
            .copy_from_slice(CROSS_ORG_AUTHORIZATION_TYPE_PREFIX);
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&swapped, Role::Vendor),
            Err(CrossOrgError::TypePrefix)
        );
    }

    #[test]
    fn a_revocation_rejects_unknown_and_disallowed_kinds() {
        // Kind 3, the removed per-service narrowing, is not defined any more.
        let mut w = Writer::new();
        w.bytes(CROSS_ORG_REVOCATION_TYPE_PREFIX);
        w.u64_be(1);
        w.bytes(vendor_network().as_bytes());
        w.u64_be(now());
        w.u32_be(1);
        w.u8(3);
        let mut bytes = w.finish();
        bytes.extend_from_slice(&[0; SIGNATURE_LEN]);
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Customer),
            Err(CrossOrgError::UnknownKind)
        );

        // A kind 2 entry in a customer-published list fails whole: the
        // customer may not shape the vendor's subject list.
        let vendor_only = revocation(vec![RevocationEntry::VendorSubject(node(0x33))]);
        let bytes = vendor_only.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Customer),
            Err(CrossOrgError::KindNotAllowed)
        );
        // The same list is fine when the vendor signed it.
        assert!(CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Vendor).is_ok());
    }

    #[test]
    fn a_revocation_rejects_unsorted_duplicate_and_oversized_lists_and_zero_versions() {
        // Unsorted entries.
        let rv = revocation(vec![
            RevocationEntry::VendorSubject(node(0x33)),
            RevocationEntry::Authorization([9; AUTHORIZATION_ID_LEN]),
        ]);
        let bytes = rv.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Vendor),
            Err(CrossOrgError::NotSorted)
        );

        // Duplicates.
        let rv = revocation(vec![
            RevocationEntry::Authorization([9; AUTHORIZATION_ID_LEN]),
            RevocationEntry::Authorization([9; AUTHORIZATION_ID_LEN]),
        ]);
        let bytes = rv.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Vendor),
            Err(CrossOrgError::NotSorted)
        );

        // Above the entry limit is not encodable.
        let rv = revocation(vec![
            RevocationEntry::Authorization(
                [9; AUTHORIZATION_ID_LEN]
            );
            MAX_REVOCATION_ENTRIES + 1
        ]);
        assert_eq!(rv.sign_bytes(), Err(CrossOrgError::TooMany));

        // The limit itself is encodable and decodes.
        let mut ids: Vec<[u8; AUTHORIZATION_ID_LEN]> = (0..MAX_REVOCATION_ENTRIES as u64)
            .map(|i| {
                let mut id = [0u8; AUTHORIZATION_ID_LEN];
                id[..8].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect();
        ids.sort();
        let rv = revocation(
            ids.into_iter()
                .map(RevocationEntry::Authorization)
                .collect(),
        );
        let bytes = rv.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        let (decoded, _) =
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Vendor).unwrap();
        assert_eq!(decoded.entries.len(), MAX_REVOCATION_ENTRIES);

        // A zero list version is rejected on the wire even though the
        // encoder never produces it.
        let mut w = Writer::new();
        w.bytes(CROSS_ORG_REVOCATION_TYPE_PREFIX);
        w.u64_be(0);
        w.bytes(vendor_network().as_bytes());
        w.u64_be(now());
        w.u32_be(0);
        let mut bytes = w.finish();
        bytes.extend_from_slice(&[0; SIGNATURE_LEN]);
        assert_eq!(
            CrossOrgRevocation::decode_signed_for_role(&bytes, Role::Vendor),
            Err(CrossOrgError::BadVersion)
        );
    }

    #[test]
    fn signature_order_is_fixed_and_length_checked() {
        let a = sorted_auth(auth());
        let customer_first = a
            .encode_signed(&[0xAA; SIGNATURE_LEN], &[0xBB; SIGNATURE_LEN])
            .unwrap();
        let vendor_first = a
            .encode_signed(&[0xBB; SIGNATURE_LEN], &[0xAA; SIGNATURE_LEN])
            .unwrap();
        // The customer signature is the first 64-byte block: swapping the
        // halves produces different bytes, so the fixed order is part of the
        // object.
        assert_ne!(customer_first, vendor_first);
        let customer_start = customer_first.len() - 2 * SIGNATURE_LEN;
        assert_eq!(
            &customer_first[customer_start..customer_start + 8],
            &[0xAA; 8]
        );

        // A truncated signature block is a truncation, not a silent success.
        assert_eq!(
            CrossOrgAuthorization::decode_signed(&customer_first[..customer_first.len() - 1]),
            Err(CrossOrgError::Truncated)
        );
    }

    #[test]
    fn signature_verification_uses_the_exact_signed_bytes() {
        let always_true = |_: &[u8], _: &[u8], _: &[u8]| true;
        let always_false = |_: &[u8], _: &[u8], _: &[u8]| false;
        let a = sorted_auth(auth());
        let customer_key = node(0xC1);
        let vendor_key = node(0xC2);
        let rv = revocation(vec![RevocationEntry::Authorization(
            [9; AUTHORIZATION_ID_LEN],
        )]);

        assert!(
            verify_customer_signature(&a, &[0; SIGNATURE_LEN], &customer_key, always_true).unwrap()
        );
        assert!(
            verify_vendor_signature(&a, &[0; SIGNATURE_LEN], &vendor_key, always_true).unwrap()
        );
        assert!(
            verify_revocation_signature(&rv, &[0; SIGNATURE_LEN], &vendor_key, always_true)
                .unwrap()
        );
        assert!(
            !verify_customer_signature(&a, &[0; SIGNATURE_LEN], &customer_key, always_false)
                .unwrap()
        );
        assert!(
            !verify_vendor_signature(&a, &[0; SIGNATURE_LEN], &vendor_key, always_false).unwrap()
        );
        assert!(
            !verify_revocation_signature(&rv, &[0; SIGNATURE_LEN], &vendor_key, always_false)
                .unwrap()
        );
    }

    #[test]
    fn file_names_come_from_the_naming_constants() {
        let stem = authorization_file_stem(&[0xAB; AUTHORIZATION_ID_LEN], 12);
        assert_eq!(
            stem,
            format!(
                "{}-12.{}",
                hex::encode([0xAB; AUTHORIZATION_ID_LEN]),
                CROSS_ORG_AUTHORIZATION_FILE_SUFFIX
            )
        );
        let stem = revocation_file_stem(&vendor_network(), 3);
        assert_eq!(
            stem,
            format!(
                "{}-3.{}",
                vendor_network().to_text(),
                CROSS_ORG_REVOCATION_FILE_SUFFIX
            )
        );
    }
}
