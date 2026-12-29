//! The network lock: signed membership and policy objects.
//!
//! A network with the lock enabled no longer trusts the control plane for the
//! identity of other nodes or for the policy in force. Instead, every
//! membership fact and every policy change is signed by a network key that only
//! the operator holds, and each node verifies those signatures against the key
//! pinned in its join key.
//!
//! The three object kinds are:
//!
//! * a **grant** G: what a join key may admit, signed by the network key;
//! * a **member declaration** M: the node key behind one grant, signed by the
//!   grant key at join time;
//! * a **signed policy** P: the effective policy, its monotonic version and the
//!   revocation lists, signed by the network key.
//!
//! All three use the deterministic binary encodings of this module, never a
//! signature over a JSON document: a JSON text has many spellings of one value,
//! so signing it would leave room for parser-difference attacks between the
//! signer and the verifiers. Every encoding starts with its own type prefix so a
//! signature over one kind can never be replayed as another.
//!
//! The verification of the chain itself (that a peer's grant is signed by the
//! pinned network key, that the peer's declaration is signed by the grant key
//! and names the peer's own key) is the same operation on the server and on
//! every node, so it lives here in full: one implementation, used by both.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::codec::{CodecError, Reader, Writer};
use crate::identity::{NodeId, NodeName, Tag};
use crate::policy::{AllowList, NodeIdent, PolicyDocument, PortSpec, Selector};

/// Type prefix of a grant: the first bytes of its signing input.
///
/// A grant signed under any other prefix is rejected.
pub const GRANT_TYPE_PREFIX: &[u8] = b"latchet-lock-grant-3";
/// Type prefix of a member declaration, which carries the signed node name:
/// names are part of the identity inside a locked network. A declaration
/// signed under any other prefix is rejected.
pub const MEMBER_TYPE_PREFIX: &[u8] = b"latchet-lock-member-2";
/// Type prefix of a signed policy.
pub const POLICY_TYPE_PREFIX: &[u8] = b"latchet-lock-policy-1";
/// Type prefix of the network key proof, which init writes next to the key.
pub const NETWORK_KEY_TYPE_PREFIX: &[u8] = b"latchet-lock-network-key-1";

/// Length of an ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;
/// Length of a grant id.
pub const GRANT_ID_LEN: usize = 16;
/// Largest number of tags one grant may carry.
pub const MAX_GRANT_TAGS: usize = crate::limits::MAX_TAGS_PER_NODE;
/// Largest policy document a signed policy may embed, in bytes.
pub const MAX_SIGNED_POLICY_BYTES: usize = crate::limits::MAX_POLICY_FILE_BYTES;
/// Largest number of revoked grants one signed policy may list.
pub const MAX_REVOKED_GRANTS: usize = 4096;
/// Largest number of revoked nodes one signed policy may list.
pub const MAX_REVOKED_NODES: usize = 4096;
/// Largest complete signed policy object, in bytes.
///
/// The object is carried inside a control frame, so it must stay far below the
/// frame limit even with both revocation lists full.
pub const MAX_SIGNED_POLICY_OBJECT: usize = MAX_SIGNED_POLICY_BYTES
    + 1024
    + MAX_REVOKED_GRANTS * GRANT_ID_LEN
    + MAX_REVOKED_NODES * crate::identity::NODE_ID_LEN;

/// An admission grant: what one join key may admit into the network.
///
/// The operator creates it with the network key. The grant is the only source
/// of a node's tags in a locked network: whatever the control plane later says
/// about a node, the tags are the ones its grant carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Random identifier, unique in the network.
    pub id: [u8; GRANT_ID_LEN],
    /// Tags the nodes admitted by this grant carry.
    pub tags: Vec<Tag>,
    /// Whether the admitted nodes are ephemeral.
    pub ephemeral: bool,
    /// UNIX seconds after which the grant no longer admits nodes, or never.
    pub admit_until: Option<u64>,
    /// Maximum distinct node keys this grant may admit.
    pub max_members: u16,
    /// The public key of the admission key that signs member declarations.
    pub grant_pub: NodeId,
    /// The signed-policy version in force when the grant was issued.
    ///
    /// A node that joins with this grant uses it as the lowest policy version it
    /// accepts, so a control plane cannot roll a fresh node back to an older,
    /// wider policy signed before the node was admitted.
    pub policy_version: u64,
    /// The name every node admitted by this grant must sign, if it fixes one.
    ///
    /// An unset name leaves the choice to whoever holds the admission key; a
    /// fixed name makes the name part of what the network key signed, so a
    /// compromised control plane cannot pair this join key with a name a policy
    /// uses. Only the declaration's name is checked against it: the fixed name
    /// itself does not make a node visible under that name.
    pub name: Option<NodeName>,
}

impl Grant {
    /// The deterministic bytes a signature covers: prefix, then every field in
    /// a fixed order with fixed-width integers and counted byte strings.
    pub fn sign_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(GRANT_TYPE_PREFIX);
        w.bytes(&self.id);
        w.u8(self.tags.len() as u8);
        for tag in &self.tags {
            // Tag text is validated to at most 63 bytes, so the length always
            // fits the counted form used here.
            w.u8(tag.as_str().len() as u8);
            w.bytes(tag.as_str().as_bytes());
        }
        w.u8(u8::from(self.ephemeral));
        write_deadline(&mut w, self.admit_until);
        w.u16_be(self.max_members);
        w.bytes(self.grant_pub.as_bytes());
        w.u64_be(self.policy_version);
        // The fixed name, when the grant carries one, after every other field
        // that existed before it; the counted form matches the member
        // declaration's name, and an absent name is a bare zero length.
        w.u8(self
            .name
            .as_ref()
            .map_or(0, |name| name.as_str().len() as u8));
        if let Some(name) = &self.name {
            w.bytes(name.as_str().as_bytes());
        }
        w.finish()
    }

    /// Encodes the grant together with its network-key signature.
    pub fn encode_signed(&self, signature: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
        let mut out = self.sign_bytes();
        out.extend_from_slice(signature);
        out
    }

    /// Decodes a grant and its signature, enforcing every length limit before
    /// any allocation depends on the input.
    pub fn decode_signed(bytes: &[u8]) -> Result<(Self, [u8; SIGNATURE_LEN]), LockError> {
        let mut r = Reader::new(bytes);
        let prefix = r.take(GRANT_TYPE_PREFIX.len())?;
        if prefix != GRANT_TYPE_PREFIX {
            return Err(LockError::TypePrefix);
        }
        let id = r.array::<GRANT_ID_LEN>()?;
        let tag_count = r.u8()? as usize;
        if tag_count > MAX_GRANT_TAGS {
            return Err(LockError::TooManyTags);
        }
        let mut tags = Vec::with_capacity(tag_count);
        for _ in 0..tag_count {
            let len = r.u8()? as usize;
            let text = std::str::from_utf8(r.take_limited(len, crate::limits::MAX_TAG_LEN)?)
                .map_err(|_| LockError::Utf8)?;
            tags.push(Tag::parse(text)?);
        }
        // Tags are signed in sorted order, so any other order is a re-encoding
        // attempt rather than the bytes the network key signed.
        if !tags.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(LockError::TagsNotSorted);
        }
        // A bool is exactly one of two byte values; anything else is a
        // non-canonical object the network key never signed.
        let ephemeral = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(LockError::BadOption),
        };
        let admit_until = read_deadline(&mut r)?;
        let max_members = r.u16_be()?;
        if max_members == 0 {
            return Err(LockError::BadMemberLimit);
        }
        let grant_pub = NodeId::from_bytes(r.array::<{ crate::identity::NODE_ID_LEN }>()?);
        let policy_version = r.u64_be()?;
        if policy_version == 0 {
            return Err(LockError::BadVersion);
        }
        let name_len = r.u8()? as usize;
        let name = if name_len == 0 {
            None
        } else {
            let text =
                std::str::from_utf8(r.take_limited(name_len, crate::limits::MAX_NODE_NAME_LEN)?)
                    .map_err(|_| LockError::Utf8)?;
            Some(NodeName::parse(text).map_err(|_| LockError::InvalidName)?)
        };
        let signature = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok((
            Self {
                id,
                tags,
                ephemeral,
                admit_until,
                max_members,
                grant_pub,
                policy_version,
                name,
            },
            signature,
        ))
    }
}

/// A member declaration: the proof that one node key was admitted by one grant.
///
/// The node signs it with the grant's admission key at join time, so the
/// control plane sees it but cannot forge it. The full proof chain of a peer is
/// the network key over the grant, and the grant key over the declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberDeclaration {
    /// The node's public key.
    pub node_key: NodeId,
    /// The grant that admitted the node.
    pub grant_id: [u8; GRANT_ID_LEN],
    /// The name the node is admitted under.
    ///
    /// Names matter inside a locked network: `node:` selectors, route `via` and
    /// the ingress gateway and target are matched by name. Signing the name is
    /// what stops the control plane from renaming a member to redirect access.
    pub name: NodeName,
    /// UNIX seconds when the declaration was signed.
    pub issued_at: u64,
    /// UNIX second at which membership ends, if any.
    pub member_until: Option<u64>,
}

impl MemberDeclaration {
    /// The deterministic bytes a signature covers.
    pub fn sign_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(MEMBER_TYPE_PREFIX);
        w.bytes(self.node_key.as_bytes());
        w.bytes(&self.grant_id);
        // Node names are at most 63 bytes, so the counted byte form is enough.
        w.u8(self.name.as_str().len() as u8);
        w.bytes(self.name.as_str().as_bytes());
        w.u64_be(self.issued_at);
        write_deadline(&mut w, self.member_until);
        w.finish()
    }

    /// Encodes the declaration together with its grant-key signature.
    pub fn encode_signed(&self, signature: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
        let mut out = self.sign_bytes();
        out.extend_from_slice(signature);
        out
    }

    /// Decodes a declaration and its signature.
    pub fn decode_signed(bytes: &[u8]) -> Result<(Self, [u8; SIGNATURE_LEN]), LockError> {
        let mut r = Reader::new(bytes);
        let prefix = r.take(MEMBER_TYPE_PREFIX.len())?;
        if prefix != MEMBER_TYPE_PREFIX {
            return Err(LockError::TypePrefix);
        }
        let node_key = NodeId::from_bytes(r.array::<{ crate::identity::NODE_ID_LEN }>()?);
        let grant_id = r.array::<GRANT_ID_LEN>()?;
        let name_len = r.u8()? as usize;
        let name_text =
            std::str::from_utf8(r.take_limited(name_len, crate::limits::MAX_NODE_NAME_LEN)?)
                .map_err(|_| LockError::Utf8)?;
        let name = NodeName::parse(name_text).map_err(|_| LockError::InvalidName)?;
        let issued_at = r.u64_be()?;
        let member_until = read_deadline(&mut r)?;
        let signature = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok((
            Self {
                node_key,
                grant_id,
                name,
                issued_at,
                member_until,
            },
            signature,
        ))
    }
}

/// The signed policy: the effective policy document plus its revocation state.
///
/// The version is chosen by the operator's tooling and must increase with every
/// applied policy, so a compromised control plane cannot replay an older, wider
/// document after a narrowing one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPolicy {
    /// Monotonic version, at least one.
    pub version: u64,
    /// The exact policy document bytes that were signed.
    pub policy_bytes: Vec<u8>,
    /// Grants that no longer admit nodes, sorted.
    pub revoked_grants: Vec<[u8; GRANT_ID_LEN]>,
    /// Node keys that were removed from the network, sorted.
    pub revoked_nodes: Vec<NodeId>,
    /// UNIX second at which this policy stops authorizing new sessions.
    pub not_after: Option<u64>,
    /// Declarations issued strictly before this UNIX second are revoked.
    pub revoked_before: u64,
}

impl SignedPolicy {
    /// Parses the embedded policy document.
    ///
    /// A node that verifies the signature first can still fail here, so the
    /// caller must treat a parse failure exactly like a signature failure.
    pub fn policy(&self) -> Result<PolicyDocument, LockError> {
        PolicyDocument::parse_json(&self.policy_bytes).map_err(|_| LockError::PolicyBytes)
    }

    /// The deterministic bytes a signature covers.
    pub fn sign_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(POLICY_TYPE_PREFIX);
        w.u64_be(self.version);
        w.u32_be(self.policy_bytes.len() as u32);
        w.bytes(&self.policy_bytes);
        w.u32_be(self.revoked_grants.len() as u32);
        for grant in &self.revoked_grants {
            w.bytes(grant);
        }
        w.u32_be(self.revoked_nodes.len() as u32);
        for node in &self.revoked_nodes {
            w.bytes(node.as_bytes());
        }
        write_deadline(&mut w, self.not_after);
        w.u64_be(self.revoked_before);
        w.finish()
    }

    /// Encodes the policy together with its network-key signature.
    pub fn encode_signed(&self, signature: &[u8; SIGNATURE_LEN]) -> Result<Vec<u8>, LockError> {
        if self.policy_bytes.len() > MAX_SIGNED_POLICY_BYTES {
            return Err(LockError::PolicyTooLarge);
        }
        let mut out = self.sign_bytes();
        out.extend_from_slice(signature);
        Ok(out)
    }

    /// Decodes a signed policy and its signature.
    pub fn decode_signed(bytes: &[u8]) -> Result<(Self, [u8; SIGNATURE_LEN]), LockError> {
        if bytes.len() > MAX_SIGNED_POLICY_OBJECT {
            return Err(LockError::ObjectTooLarge);
        }
        let mut r = Reader::new(bytes);
        let prefix = r.take(POLICY_TYPE_PREFIX.len())?;
        if prefix != POLICY_TYPE_PREFIX {
            return Err(LockError::TypePrefix);
        }
        let version = r.u64_be()?;
        if version == 0 {
            return Err(LockError::BadVersion);
        }
        let policy_len = r.u32_be()? as usize;
        if policy_len > MAX_SIGNED_POLICY_BYTES || policy_len == 0 {
            return Err(LockError::PolicyTooLarge);
        }
        let policy_bytes = r.take(policy_len)?.to_vec();
        let grants_len = r.u32_be()? as usize;
        if grants_len > MAX_REVOKED_GRANTS {
            return Err(LockError::TooManyRevoked);
        }
        let mut revoked_grants = Vec::with_capacity(grants_len);
        for _ in 0..grants_len {
            revoked_grants.push(r.array::<GRANT_ID_LEN>()?);
        }
        let nodes_len = r.u32_be()? as usize;
        if nodes_len > MAX_REVOKED_NODES {
            return Err(LockError::TooManyRevoked);
        }
        let mut revoked_nodes = Vec::with_capacity(nodes_len);
        for _ in 0..nodes_len {
            revoked_nodes.push(NodeId::from_bytes(
                r.array::<{ crate::identity::NODE_ID_LEN }>()?,
            ));
        }
        let not_after = read_deadline(&mut r)?;
        let revoked_before = r.u64_be()?;
        let signature = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        // Both revocation lists are signed in sorted order; anything else is a
        // different object than the one the network key signed.
        if !revoked_grants.windows(2).all(|pair| pair[0] < pair[1])
            || !revoked_nodes.windows(2).all(|pair| pair[0] < pair[1])
        {
            return Err(LockError::RevocationsNotSorted);
        }
        Ok((
            Self {
                version,
                policy_bytes,
                revoked_grants,
                revoked_nodes,
                not_after,
                revoked_before,
            },
            signature,
        ))
    }
}

fn write_deadline(w: &mut Writer, deadline: Option<u64>) {
    w.u8(u8::from(deadline.is_some()));
    if let Some(deadline) = deadline {
        w.u64_be(deadline);
    }
}

fn read_deadline(r: &mut Reader<'_>) -> Result<Option<u64>, LockError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.u64_be()?)),
        _ => Err(LockError::BadOption),
    }
}

/// The proof that a network key file belongs to this network: the network id.
///
/// Init writes this next to the private key so an operator can tell which
/// network a key file belongs to before using it, without opening the network's
/// state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkKeyProof {
    /// The network the key belongs to.
    pub network: crate::identity::NetworkId,
}

impl NetworkKeyProof {
    /// The deterministic bytes a signature covers.
    pub fn sign_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(NETWORK_KEY_TYPE_PREFIX);
        w.bytes(self.network.as_bytes());
        w.finish()
    }

    /// Encodes the proof together with the network-key signature over it.
    pub fn encode_signed(&self, signature: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
        let mut out = self.sign_bytes();
        out.extend_from_slice(signature);
        out
    }

    /// Decodes a proof and its signature.
    pub fn decode_signed(bytes: &[u8]) -> Result<(Self, [u8; SIGNATURE_LEN]), LockError> {
        let mut r = Reader::new(bytes);
        let prefix = r.take(NETWORK_KEY_TYPE_PREFIX.len())?;
        if prefix != NETWORK_KEY_TYPE_PREFIX {
            return Err(LockError::TypePrefix);
        }
        let network = crate::identity::NetworkId::from_bytes(
            r.array::<{ crate::identity::NETWORK_ID_LEN }>()?,
        );
        let signature = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok((Self { network }, signature))
    }
}

/// Why a lock object was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LockError {
    /// The bytes did not start with the type prefix of the expected object.
    #[error("the object does not carry the expected type prefix")]
    TypePrefix,
    /// A tag is invalid.
    #[error("a tag in the object is not valid")]
    InvalidTag,
    /// A node name is invalid.
    #[error("a node name in the object is not valid")]
    InvalidName,
    /// The tag list is unsorted or too long.
    #[error("the tag list is not sorted and bounded")]
    TooManyTags,
    /// The tag list is not in signed order.
    #[error("the tag list is not sorted")]
    TagsNotSorted,
    /// An optional field carried a selector byte other than zero or one.
    #[error("an optional field has an invalid present marker")]
    BadOption,
    /// A revocation list is unsorted or too long.
    #[error("a revocation list is not sorted and bounded")]
    TooManyRevoked,
    /// A revocation list is not in signed order.
    #[error("a revocation list is not sorted")]
    RevocationsNotSorted,
    /// The embedded policy document is too large or empty.
    #[error("the embedded policy document is empty or too large")]
    PolicyTooLarge,
    /// The embedded policy document is not valid.
    #[error("the embedded policy document is not valid")]
    PolicyBytes,
    /// The grant permits no members.
    #[error("an admission grant must permit at least one member")]
    BadMemberLimit,
    /// The version is zero.
    #[error("a signed policy must have a version of at least one")]
    BadVersion,
    /// The whole object is too large.
    #[error("the object is too large")]
    ObjectTooLarge,
    /// The input ended before the object was complete.
    #[error("the object is truncated")]
    Truncated,
    /// The input continued after the object ended.
    #[error("the object has trailing bytes")]
    Trailing,
    /// The bytes were not valid UTF-8 where text was expected.
    #[error("the object contains invalid utf-8")]
    Utf8,
}

impl From<CodecError> for LockError {
    fn from(error: CodecError) -> Self {
        match error {
            CodecError::Truncated { .. } => LockError::Truncated,
            CodecError::TrailingBytes(_) => LockError::Trailing,
            CodecError::Utf8 => LockError::Utf8,
            _ => LockError::Truncated,
        }
    }
}

impl From<crate::identity::IdentityError> for LockError {
    fn from(_: crate::identity::IdentityError) -> Self {
        LockError::InvalidTag
    }
}

/// One verified member of a locked network, as a peer entry carries it.
///
/// This is what the node side of the lock derives for every peer in the map:
/// the tags come from the grant, never from the map itself, and the identity
/// fields come from the map only for addressing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMember {
    /// The node's public key.
    pub node_key: NodeId,
    /// The name the member declaration signed.
    pub name: NodeName,
    /// The grant that admitted it.
    pub grant_id: [u8; GRANT_ID_LEN],
    /// The tags of the grant; in a locked network these are the node's tags.
    pub tags: Vec<Tag>,
    /// The member declaration’s session deadline.
    pub member_until: Option<u64>,
    /// The admitting grant’s maximum number of distinct nodes.
    pub max_members: u16,
    /// Whether the grant described an ephemeral node.
    pub ephemeral: bool,
    /// The name the grant fixed, when it fixed one.
    ///
    /// It equals `name` on every chain that verifies: the check is part of
    /// `verify_chain`, so a caller never has to compare them itself.
    pub fixed_name: Option<NodeName>,
}

/// The verification outcome of one peer's proof chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStatus {
    /// The chain verifies and the grant is not expired or revoked.
    Valid(VerifiedMember),
    /// Verification failed; the peer must be ignored.
    Invalid,
}

/// Verifies a grant signature with the pinned network key.
///
/// The signature check is exact-bytes: any re-encoding of the same fields is a
/// different object and fails.
pub fn verify_grant(
    grant: &Grant,
    signature: &[u8; SIGNATURE_LEN],
    network_key: &NodeId,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> bool {
    verify(&grant.sign_bytes(), signature, network_key.as_bytes())
}

/// Verifies a member declaration against the grant that admitted the node.
pub fn verify_member(
    member: &MemberDeclaration,
    signature: &[u8; SIGNATURE_LEN],
    grant: &Grant,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> bool {
    if member.grant_id != grant.id {
        return false;
    }
    verify(&member.sign_bytes(), signature, grant.grant_pub.as_bytes())
}

/// Verifies a signed policy with the pinned network key.
pub fn verify_policy(
    policy: &SignedPolicy,
    signature: &[u8; SIGNATURE_LEN],
    network_key: &NodeId,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> bool {
    verify(&policy.sign_bytes(), signature, network_key.as_bytes())
}

/// Verifies a network key proof.
pub fn verify_network_key_proof(
    proof: &NetworkKeyProof,
    signature: &[u8; SIGNATURE_LEN],
    network_key: &NodeId,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> bool {
    verify(&proof.sign_bytes(), signature, network_key.as_bytes())
}

/// Everything the chain verification of one peer needs.
///
/// One struct instead of a long argument list keeps the call sites explicit: a
/// mixed-up argument order here would be a security bug, not a compile error.
#[derive(Debug, Clone, Copy)]
pub struct ChainCheck<'a> {
    /// The grant the peer claims to have been admitted by.
    pub grant: &'a Grant,
    /// The network-key signature over the grant.
    pub grant_signature: &'a [u8; SIGNATURE_LEN],
    /// The member declaration binding the node key to the grant.
    pub member: &'a MemberDeclaration,
    /// The grant-key signature over the member declaration.
    pub member_signature: &'a [u8; SIGNATURE_LEN],
    /// The pinned network key.
    pub network_key: &'a NodeId,
    /// The current time, for expiry checks.
    pub now: u64,
    /// Grants the current signed policy revoked, sorted.
    pub revoked_grants: &'a [[u8; GRANT_ID_LEN]],
    /// Nodes the current signed policy revoked, sorted.
    pub revoked_nodes: &'a [NodeId],
    /// Declarations issued strictly before this time are revoked.
    pub revoked_before: u64,
}

/// Verifies the full chain of one peer: network key over the grant, grant key
/// over the member declaration, expiry and revocation state.
///
/// This one function is the whole membership decision of a locked network, so
/// the server's registration path and every node's map verification make the
/// identical call with the identical inputs.
pub fn verify_chain(
    check: &ChainCheck<'_>,
    verify: impl Fn(&[u8], &[u8], &[u8]) -> bool,
) -> ChainStatus {
    if !verify_grant(
        check.grant,
        check.grant_signature,
        check.network_key,
        &verify,
    ) {
        return ChainStatus::Invalid;
    }
    if !verify_member(check.member, check.member_signature, check.grant, &verify) {
        return ChainStatus::Invalid;
    }
    check_chain_claims(check)
}

/// Checks the membership claims after both signatures have been verified.
/// Callers reusing a signature result must still check these claims on every map.
pub fn check_chain_claims(check: &ChainCheck<'_>) -> ChainStatus {
    if check.member.issued_at < check.revoked_before
        || check.grant.max_members == 0
        || check
            .grant
            .admit_until
            .is_some_and(|until| check.member.issued_at >= until)
        || check
            .member
            .member_until
            .is_some_and(|until| check.now >= until || check.member.issued_at >= until)
    {
        return ChainStatus::Invalid;
    }
    if check.revoked_grants.binary_search(&check.grant.id).is_ok() {
        return ChainStatus::Invalid;
    }
    if check
        .revoked_nodes
        .binary_search(&check.member.node_key)
        .is_ok()
    {
        return ChainStatus::Invalid;
    }
    // A grant that fixes a name pins it: the declaration must have signed
    // exactly that name, or the chain is about a member the network key never
    // described.
    if let Some(fixed) = &check.grant.name {
        if fixed != &check.member.name {
            return ChainStatus::Invalid;
        }
    }
    ChainStatus::Valid(VerifiedMember {
        node_key: check.member.node_key,
        name: check.member.name.clone(),
        grant_id: check.grant.id,
        tags: check.grant.tags.clone(),
        member_until: check.member.member_until,
        max_members: check.grant.max_members,
        ephemeral: check.grant.ephemeral,
        fixed_name: check.grant.name.clone(),
    })
}

/// Returns the grant IDs whose verified members exceed their signed limit.
pub fn overcommitted_grants(
    members: impl IntoIterator<Item = ([u8; GRANT_ID_LEN], NodeId, u16)>,
) -> BTreeSet<[u8; GRANT_ID_LEN]> {
    let mut grants = BTreeMap::new();
    for (id, key, max_members) in members {
        let (keys, limit) = grants
            .entry(id)
            .or_insert_with(|| (BTreeSet::new(), max_members));
        keys.insert(key);
        *limit = (*limit).min(max_members);
    }
    // Inserted, not collected: collecting a set compiles in a stable sort.
    let mut overcommitted = BTreeSet::new();
    for (id, (keys, limit)) in grants {
        if keys.len() > usize::from(limit) {
            overcommitted.insert(id);
        }
    }
    overcommitted
}

/// Computes the ports one node may reach on each of its peers under a
/// verified policy.
///
/// This is the shared policy engine entry point for the lock: a locked node
/// evaluates the verified policy document against the verified member
/// identities and reaches the same decision the control plane compiled into the
/// map, without trusting the map's compiled fields. Public ingress contributes
/// its implicit permission the same way the control plane adds it, so a gateway
/// keeps reaching its targets.
pub fn local_allow_out<'a, I>(
    policy: &PolicyDocument,
    self_ident: &NodeIdent<'_>,
    peers: I,
) -> AllowTable
where
    I: IntoIterator<Item = (NodeId, NodeIdent<'a>)>,
{
    local_allow_out_with(policy, self_ident, peers, &Default::default())
}

/// [local_allow_out] with the names that resolve to no one.
///
/// A poisoned name matches no peer as a `node:` selector, in either direction.
/// The caller computes the set: two or more verified members that signed the
/// same name, or a peer that signed this node's own name, make a name unusable
/// for addressing because no signature distinguishes the holders.
pub fn local_allow_out_with<'a, I>(
    policy: &PolicyDocument,
    self_ident: &NodeIdent<'_>,
    peers: I,
    poisoned: &std::collections::BTreeSet<NodeName>,
) -> AllowTable
where
    I: IntoIterator<Item = (NodeId, NodeIdent<'a>)>,
{
    let self_matcher = SelfMatcher::new(self_ident, poisoned);
    let mut out_builder = AllowBucketBuilder::default();
    for rule in &policy.rules {
        if rule.ports.is_empty() || !self_matcher.matches_any(&rule.src) {
            continue;
        }
        out_builder.add_selectors(&rule.dst, &rule.ports, poisoned);
    }
    let out_buckets = out_builder.finish();
    let mut table = AllowTable::new();
    if out_buckets.is_empty() {
        return table;
    }
    for (id, peer) in peers {
        let list = out_buckets.evaluate(&peer);
        if !list.is_empty() {
            table.insert(id, list);
        }
    }
    table
}

/// Computes both outbound (`self` -> peer) and inbound (peer -> `self`) allow
/// tables in a single scan of the policy rules.
///
/// Pre-filtering `policy.rules` once against `self_ident` and bucketing target
/// selectors by wildcard, tag, and non-poisoned node name avoids the quadratic
/// `O(P * R)` cross-product when evaluating large locked networks.
pub fn local_allow_tables_with<'a, I>(
    policy: &PolicyDocument,
    self_ident: &NodeIdent<'_>,
    peers: I,
    poisoned: &std::collections::BTreeSet<NodeName>,
) -> (AllowTable, AllowTable)
where
    I: IntoIterator<Item = (NodeId, NodeIdent<'a>)>,
{
    let self_matcher = SelfMatcher::new(self_ident, poisoned);
    let mut out_builder = AllowBucketBuilder::default();
    let mut in_builder = AllowBucketBuilder::default();
    for rule in &policy.rules {
        if rule.ports.is_empty() {
            continue;
        }
        if self_matcher.matches_any(&rule.src) {
            out_builder.add_selectors(&rule.dst, &rule.ports, poisoned);
        }
        if self_matcher.matches_any(&rule.dst) {
            in_builder.add_selectors(&rule.src, &rule.ports, poisoned);
        }
    }
    let out_buckets = out_builder.finish();
    let in_buckets = in_builder.finish();
    let mut allow_out = AllowTable::new();
    let mut allow_in = AllowTable::new();
    if out_buckets.is_empty() && in_buckets.is_empty() {
        return (allow_out, allow_in);
    }
    for (id, peer) in peers {
        if !out_buckets.is_empty() {
            let list = out_buckets.evaluate(&peer);
            if !list.is_empty() {
                allow_out.insert(id, list);
            }
        }
        if !in_buckets.is_empty() {
            let list = in_buckets.evaluate(&peer);
            if !list.is_empty() {
                allow_in.insert(id, list);
            }
        }
    }
    (allow_out, allow_in)
}

struct SelfMatcher<'a> {
    name: &'a NodeName,
    name_poisoned: bool,
    tags: HashSet<&'a Tag>,
}

impl<'a> SelfMatcher<'a> {
    fn new(ident: &NodeIdent<'a>, poisoned: &BTreeSet<NodeName>) -> Self {
        Self {
            name: ident.name,
            name_poisoned: poisoned.contains(ident.name),
            tags: ident.tags.iter().collect(),
        }
    }

    fn matches_any(&self, selectors: &[Selector]) -> bool {
        selectors.iter().any(|selector| match selector {
            Selector::Any => true,
            Selector::Tag(tag) => self.tags.contains(tag),
            Selector::Node(name) => !self.name_poisoned && self.name == name,
            Selector::Shared(_) => false,
        })
    }
}

#[derive(Default)]
struct AllowBucketBuilder<'a> {
    any: Vec<PortSpec>,
    by_tag: HashMap<&'a Tag, Vec<PortSpec>>,
    by_node: HashMap<&'a NodeName, Vec<PortSpec>>,
}

impl<'a> AllowBucketBuilder<'a> {
    fn add_selectors(
        &mut self,
        selectors: &'a [Selector],
        ports: &[PortSpec],
        poisoned: &BTreeSet<NodeName>,
    ) {
        // A wildcard covers every peer, so individual tag/node buckets need no
        // duplicate copy of the same rule's ports.
        if selectors.iter().any(|s| matches!(s, Selector::Any)) {
            self.any.extend_from_slice(ports);
            return;
        }
        for selector in selectors {
            match selector {
                Selector::Tag(tag) => self.by_tag.entry(tag).or_default().extend_from_slice(ports),
                // Poisoned names are excluded here so per-peer lookup does not
                // need to re-check the poisoned set.
                Selector::Node(name) if !poisoned.contains(name) => self
                    .by_node
                    .entry(name)
                    .or_default()
                    .extend_from_slice(ports),
                Selector::Node(_) | Selector::Shared(_) | Selector::Any => {}
            }
        }
    }

    fn finish(self) -> AllowBuckets<'a> {
        let any = AllowList::canonicalise(self.any);
        let mut by_tag = HashMap::with_capacity(self.by_tag.len());
        for (tag, specs) in self.by_tag {
            let list = AllowList::canonicalise(specs);
            if !list.is_empty() {
                by_tag.insert(tag, list);
            }
        }
        let mut by_node = HashMap::with_capacity(self.by_node.len());
        for (name, specs) in self.by_node {
            let list = AllowList::canonicalise(specs);
            if !list.is_empty() {
                by_node.insert(name, list);
            }
        }
        AllowBuckets {
            any,
            by_tag,
            by_node,
        }
    }
}

struct AllowBuckets<'a> {
    any: AllowList,
    by_tag: HashMap<&'a Tag, AllowList>,
    by_node: HashMap<&'a NodeName, AllowList>,
}

impl AllowBuckets<'_> {
    fn is_empty(&self) -> bool {
        self.any.is_empty() && self.by_tag.is_empty() && self.by_node.is_empty()
    }

    fn evaluate(&self, peer: &NodeIdent<'_>) -> AllowList {
        fn push<'b>(
            first: &mut Option<&'b AllowList>,
            merged: &mut Vec<PortSpec>,
            list: &'b AllowList,
        ) {
            if merged.is_empty() {
                if let Some(prev) = first.take() {
                    merged.reserve(prev.as_slice().len() + list.as_slice().len());
                    merged.extend_from_slice(prev.as_slice());
                    merged.extend_from_slice(list.as_slice());
                } else {
                    *first = Some(list);
                }
            } else {
                merged.extend_from_slice(list.as_slice());
            }
        }
        let mut first: Option<&AllowList> = None;
        let mut merged: Vec<PortSpec> = Vec::new();
        if !self.any.is_empty() {
            push(&mut first, &mut merged, &self.any);
        }
        if !self.by_node.is_empty() {
            if let Some(list) = self.by_node.get(peer.name) {
                push(&mut first, &mut merged, list);
            }
        }
        if !self.by_tag.is_empty() {
            for tag in peer.tags {
                if let Some(list) = self.by_tag.get(tag) {
                    push(&mut first, &mut merged, list);
                }
            }
        }
        if !merged.is_empty() {
            AllowList::canonicalise(merged)
        } else if let Some(list) = first {
            list.clone()
        } else {
            AllowList::default()
        }
    }
}

/// Selector matching with poisoned names: a `node:` selector on a poisoned
/// name matches nothing, while tag selectors are unaffected.
pub fn matches_selector(
    selector: &Selector,
    ident: &NodeIdent<'_>,
    poisoned: &std::collections::BTreeSet<NodeName>,
) -> bool {
    match selector {
        Selector::Node(name) => ident.name == name && !poisoned.contains(name),
        other => other.matches(ident),
    }
}

/// The allow lists a locked node computed itself: peer key to ports.
pub type AllowTable = std::collections::BTreeMap<NodeId, AllowList>;

#[cfg(test)]
mod tests {
    use super::*;

    fn node(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn grant() -> Grant {
        Grant {
            id: [7; GRANT_ID_LEN],
            tags: vec![Tag::parse("agent").unwrap(), Tag::parse("svc").unwrap()],
            ephemeral: true,
            admit_until: Some(1_900_000_000),
            max_members: 1,
            grant_pub: node(0x22),
            policy_version: 1,
            name: None,
        }
    }

    fn policy_document() -> Vec<u8> {
        br#"{"rules":[],"tests":[],"endpoints":[]}"#.to_vec()
    }

    fn always_true() -> impl Fn(&[u8], &[u8], &[u8]) -> bool {
        |_: &[u8], _: &[u8], _: &[u8]| true
    }

    fn always_false() -> impl Fn(&[u8], &[u8], &[u8]) -> bool {
        |_: &[u8], _: &[u8], _: &[u8]| false
    }

    #[test]
    fn grant_round_trips_through_its_deterministic_encoding() {
        let g = grant();
        let bytes = g.encode_signed(&[0x44; SIGNATURE_LEN]);
        let (decoded, signature) = Grant::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, g);
        assert_eq!(signature, [0x44; SIGNATURE_LEN]);
        assert_eq!(decoded.sign_bytes(), g.sign_bytes());
    }

    #[test]
    fn a_grant_rejects_any_other_type_prefix_and_bad_orders() {
        let g = grant();
        let bytes = g.encode_signed(&[0; SIGNATURE_LEN]);
        assert_eq!(
            Grant::decode_signed(&bytes[..20]),
            Err(LockError::Truncated)
        );
        // Flip the prefix: the object must not decode as a grant.
        let mut wrong = bytes.clone();
        wrong[0] ^= 0xff;
        assert_eq!(Grant::decode_signed(&wrong), Err(LockError::TypePrefix));

        // Unsorted tags are a different object than the signed one.
        let mut unsorted = grant();
        unsorted.tags = vec![Tag::parse("svc").unwrap(), Tag::parse("agent").unwrap()];
        let bytes = unsorted.encode_signed(&[0; SIGNATURE_LEN]);
        assert_eq!(Grant::decode_signed(&bytes), Err(LockError::TagsNotSorted));

        // A bad optional marker is rejected.
        let mut w = Writer::new();
        w.bytes(GRANT_TYPE_PREFIX);
        w.bytes(&[7; GRANT_ID_LEN]);
        w.u8(0);
        w.u8(0);
        w.u8(7);
        w.bytes(node(0x22).as_bytes());
        w.u64_be(1);
        w.u8(0);
        w.bytes(&[0; SIGNATURE_LEN]);
        assert_eq!(Grant::decode_signed(&w.finish()), Err(LockError::BadOption));

        // So is a bool byte that is neither zero nor one: it would otherwise
        // decode into a canonical object the signer never produced.
        let mut w = Writer::new();
        w.bytes(GRANT_TYPE_PREFIX);
        w.bytes(&[7; GRANT_ID_LEN]);
        w.u8(0);
        w.u8(2);
        w.u8(0);
        w.bytes(node(0x22).as_bytes());
        w.u64_be(1);
        w.u8(0);
        w.bytes(&[0; SIGNATURE_LEN]);
        assert_eq!(Grant::decode_signed(&w.finish()), Err(LockError::BadOption));
    }

    #[test]
    fn a_grant_may_fix_a_name_and_rejects_the_older_prefix() {
        let mut fixed = grant();
        fixed.name = Some(NodeName::parse("api").unwrap());
        let bytes = fixed.encode_signed(&[0x11; SIGNATURE_LEN]);
        let (decoded, signature) = Grant::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, fixed);
        assert_eq!(signature, [0x11; SIGNATURE_LEN]);
        assert_eq!(decoded.sign_bytes(), fixed.sign_bytes());

        // The longest name a grant may fix round trips too.
        let mut long = grant();
        long.name = Some(NodeName::parse(&"a".repeat(63)).unwrap());
        let bytes = long.encode_signed(&[0; SIGNATURE_LEN]);
        let (decoded, _) = Grant::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, long);

        // A name that is not a DNS label is not a name the key signed.
        let mut bad = grant();
        bad.name = Some(NodeName::parse("api").unwrap());
        let bytes = bad.encode_signed(&[0; SIGNATURE_LEN]);
        let mut tampered = bytes.clone();
        let name_len_at = bytes.len() - SIGNATURE_LEN - 1 - "api".len();
        tampered[name_len_at] = 63;
        tampered.splice(
            name_len_at + 1..name_len_at + 1 + 3,
            "Api".bytes().chain(std::iter::repeat_n(b'a', 60)),
        );
        assert_eq!(Grant::decode_signed(&tampered), Err(LockError::InvalidName));

        // Another prefix is a different object and never decodes.
        let mut old = fixed.encode_signed(&[0x11; SIGNATURE_LEN]);
        old[0] = b'2';
        assert_eq!(Grant::decode_signed(&old), Err(LockError::TypePrefix));
    }

    #[test]
    fn a_member_declaration_round_trips_and_binds_to_its_grant() {
        let member = MemberDeclaration {
            node_key: node(0x11),
            grant_id: [7; GRANT_ID_LEN],
            name: NodeName::parse("api").unwrap(),
            issued_at: 1_760_000_000,
            member_until: None,
        };
        let bytes = member.encode_signed(&[0x55; SIGNATURE_LEN]);
        let (decoded, signature) = MemberDeclaration::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, member);
        assert_eq!(signature, [0x55; SIGNATURE_LEN]);

        // A declaration for another grant does not verify against this one.
        let mut other = grant();
        other.id = [8; GRANT_ID_LEN];
        assert!(!verify_member(
            &member,
            &[0; SIGNATURE_LEN],
            &other,
            always_true()
        ));

        // The same grant and a failing verifier fails.
        assert!(!verify_member(
            &member,
            &[0; SIGNATURE_LEN],
            &grant(),
            always_false()
        ));
        assert!(verify_member(
            &member,
            &[0; SIGNATURE_LEN],
            &grant(),
            always_true()
        ));
    }

    #[test]
    fn a_signed_policy_round_trips_and_keeps_its_bytes_exact() {
        let p = SignedPolicy {
            version: 3,
            policy_bytes: policy_document(),
            revoked_grants: vec![[1; GRANT_ID_LEN], [2; GRANT_ID_LEN]],
            revoked_nodes: vec![node(0x31), node(0x32)],
            not_after: None,
            revoked_before: 0,
        };
        let bytes = p.encode_signed(&[0x66; SIGNATURE_LEN]).unwrap();
        let (decoded, signature) = SignedPolicy::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, p);
        assert_eq!(signature, [0x66; SIGNATURE_LEN]);
        assert_eq!(decoded.sign_bytes(), p.sign_bytes());
        assert_eq!(decoded.policy().unwrap(), decoded.policy().unwrap());

        // One byte changed in the document is a different object.
        let mut tampered = bytes.clone();
        let doc_start = POLICY_TYPE_PREFIX.len() + 8 + 4;
        tampered[doc_start] ^= 0x01;
        assert!(SignedPolicy::decode_signed(&tampered).is_ok());
        let (other, _) = SignedPolicy::decode_signed(&tampered).unwrap();
        assert_ne!(other.sign_bytes(), p.sign_bytes());
    }

    #[test]
    fn a_signed_policy_rejects_bad_versions_sizes_and_orders() {
        let make = |version: u64, bytes: Vec<u8>, grants: Vec<[u8; GRANT_ID_LEN]>| SignedPolicy {
            version,
            policy_bytes: bytes,
            revoked_grants: grants,
            revoked_nodes: vec![],
            not_after: None,
            revoked_before: 0,
        };
        // Version zero is not a policy version.
        let p = make(0, policy_document(), vec![]);
        let bytes = p.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        assert_eq!(
            SignedPolicy::decode_signed(&bytes),
            Err(LockError::BadVersion)
        );
        // Unsorted revocation lists are rejected.
        let p = make(
            1,
            policy_document(),
            vec![[9; GRANT_ID_LEN], [1; GRANT_ID_LEN]],
        );
        let bytes = p.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        assert_eq!(
            SignedPolicy::decode_signed(&bytes),
            Err(LockError::RevocationsNotSorted)
        );
        // A document above the limit is refused at encode time.
        let p = make(1, vec![0u8; MAX_SIGNED_POLICY_BYTES + 1], vec![]);
        assert_eq!(
            p.encode_signed(&[0; SIGNATURE_LEN]),
            Err(LockError::PolicyTooLarge)
        );
        // An unparsable document decodes but reports the parse failure.
        let p = make(1, b"{}".to_vec(), vec![]);
        let bytes = p.encode_signed(&[0; SIGNATURE_LEN]).unwrap();
        let (decoded, _) = SignedPolicy::decode_signed(&bytes).unwrap();
        assert_eq!(decoded.policy(), Err(LockError::PolicyBytes));
    }

    #[test]
    fn limits_count_distinct_keys_and_have_strict_wire_encodings() {
        let mut g = grant();
        let id = g.id;
        assert!(overcommitted_grants([(id, node(1), 1), (id, node(1), 1)]).is_empty());
        assert!(overcommitted_grants([(id, node(1), 2), (id, node(2), 2)]).is_empty());
        assert_eq!(
            overcommitted_grants([(id, node(1), 1), (id, node(2), 1)]),
            BTreeSet::from([id])
        );
        g.max_members = 0;
        assert_eq!(
            Grant::decode_signed(&g.encode_signed(&[0; SIGNATURE_LEN])),
            Err(LockError::BadMemberLimit)
        );
    }

    #[test]
    fn grant_admission_member_expiry_and_policy_cutoff_are_independent() {
        let mut g = grant();
        g.admit_until = Some(100);
        let member = MemberDeclaration {
            node_key: node(1),
            grant_id: g.id,
            name: NodeName::parse("test").unwrap(),
            issued_at: 99,
            member_until: Some(200),
        };
        let signature = [0; SIGNATURE_LEN];
        let network_key = node(2);
        let check = ChainCheck {
            grant: &g,
            grant_signature: &signature,
            member: &member,
            member_signature: &signature,
            network_key: &network_key,
            now: 199,
            revoked_grants: &[],
            revoked_nodes: &[],
            revoked_before: 99,
        };
        assert!(matches!(check_chain_claims(&check), ChainStatus::Valid(_)));
        assert_eq!(
            check_chain_claims(&ChainCheck { now: 200, ..check }),
            ChainStatus::Invalid
        );
        assert_eq!(
            check_chain_claims(&ChainCheck {
                revoked_before: 100,
                ..check
            }),
            ChainStatus::Invalid
        );
        let late = MemberDeclaration {
            issued_at: 100,
            ..member.clone()
        };
        assert_eq!(
            check_chain_claims(&ChainCheck {
                member: &late,
                ..check
            }),
            ChainStatus::Invalid
        );
    }

    #[test]
    fn the_full_chain_checks_every_link() {
        let g = grant();
        let member = MemberDeclaration {
            node_key: node(0x11),
            grant_id: g.id,
            name: NodeName::parse("api").unwrap(),
            issued_at: 1_760_000_000,
            member_until: None,
        };
        let network_key = node(0x99);
        let now = 1_800_000_000;

        // Every link verifying gives a valid member with the grant's tags.
        let status = verify_chain(
            &ChainCheck {
                grant: &g,
                grant_signature: &[0; SIGNATURE_LEN],
                member: &member,
                member_signature: &[0; SIGNATURE_LEN],
                network_key: &network_key,
                now,
                revoked_grants: &[],
                revoked_nodes: &[],
                revoked_before: 0,
            },
            always_true(),
        );
        let ChainStatus::Valid(verified) = status else {
            panic!("the chain must verify");
        };
        assert_eq!(verified.node_key, node(0x11));
        assert_eq!(verified.tags, g.tags);
        assert_eq!(verified.fixed_name, None);

        // A grant signature failure fails the chain.
        assert_eq!(
            verify_chain(
                &ChainCheck {
                    grant: &g,
                    grant_signature: &[0; SIGNATURE_LEN],
                    member: &member,
                    member_signature: &[0; SIGNATURE_LEN],
                    network_key: &network_key,
                    now,
                    revoked_grants: &[],
                    revoked_nodes: &[],
                    revoked_before: 0,
                },
                always_false(),
            ),
            ChainStatus::Invalid
        );

        // An expired grant no longer admits.
        let mut expired = g.clone();
        expired.admit_until = Some(member.issued_at);
        assert_eq!(
            verify_chain(
                &ChainCheck {
                    grant: &expired,
                    grant_signature: &[0; SIGNATURE_LEN],
                    member: &member,
                    member_signature: &[0; SIGNATURE_LEN],
                    network_key: &network_key,
                    now,
                    revoked_grants: &[],
                    revoked_nodes: &[],
                    revoked_before: 0,
                },
                always_true(),
            ),
            ChainStatus::Invalid
        );

        // A revoked grant or node fails.
        assert_eq!(
            verify_chain(
                &ChainCheck {
                    grant: &g,
                    grant_signature: &[0; SIGNATURE_LEN],
                    member: &member,
                    member_signature: &[0; SIGNATURE_LEN],
                    network_key: &network_key,
                    now,
                    revoked_grants: &[g.id],
                    revoked_nodes: &[],
                    revoked_before: 0,
                },
                always_true(),
            ),
            ChainStatus::Invalid
        );
        assert_eq!(
            verify_chain(
                &ChainCheck {
                    grant: &g,
                    grant_signature: &[0; SIGNATURE_LEN],
                    member: &member,
                    member_signature: &[0; SIGNATURE_LEN],
                    network_key: &network_key,
                    now,
                    revoked_grants: &[],
                    revoked_nodes: &[node(0x11)],
                    revoked_before: 0,
                },
                always_true(),
            ),
            ChainStatus::Invalid
        );
    }

    #[test]
    fn a_fixed_name_grant_rejects_a_declaration_of_another_name() {
        let g = grant();
        let member = MemberDeclaration {
            node_key: node(0x11),
            grant_id: g.id,
            name: NodeName::parse("api").unwrap(),
            issued_at: 1_760_000_000,
            member_until: None,
        };
        let network_key = node(0x99);
        let now = 1_800_000_000;
        let check = |grant: &Grant| {
            verify_chain(
                &ChainCheck {
                    grant,
                    grant_signature: &[0; SIGNATURE_LEN],
                    member: &member,
                    member_signature: &[0; SIGNATURE_LEN],
                    network_key: &network_key,
                    now,
                    revoked_grants: &[],
                    revoked_nodes: &[],
                    revoked_before: 0,
                },
                always_true(),
            )
        };

        // The grant fixes the exact name the declaration signed: the chain
        // verifies and reports the fixed name.
        let mut fixed = g.clone();
        fixed.name = Some(NodeName::parse("api").unwrap());
        let ChainStatus::Valid(verified) = check(&fixed) else {
            panic!("a matching fixed name must verify");
        };
        assert_eq!(verified.name.as_str(), "api");
        assert_eq!(verified.fixed_name.as_ref(), Some(&verified.name));

        // Any other signed name fails the whole chain, even though every
        // signature on its own is genuine.
        let mut other = g.clone();
        other.name = Some(NodeName::parse("admin").unwrap());
        assert_eq!(check(&other), ChainStatus::Invalid);

        // A grant that fixes nothing keeps accepting whatever was signed.
        assert!(matches!(check(&g), ChainStatus::Valid(_)));
    }

    #[test]
    fn the_network_key_proof_round_trips() {
        let proof = NetworkKeyProof {
            network: crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
        };
        let bytes = proof.encode_signed(&[0x77; SIGNATURE_LEN]);
        let (decoded, signature) = NetworkKeyProof::decode_signed(&bytes).unwrap();
        assert_eq!(decoded, proof);
        assert_eq!(signature, [0x77; SIGNATURE_LEN]);
    }

    #[test]
    fn indexed_allow_tables_match_reference_scan() {
        let policy: PolicyDocument = serde_json::from_str(
            r#"{
                "rules": [
                    {"src": ["tag:api"], "dst": ["*"], "ports": ["tcp:443"]},
                    {"src": ["node:self-node"], "dst": ["node:db", "node:dup", "tag:cache"], "ports": ["tcp:5432", "udp:53"]},
                    {"src": ["*"], "dst": ["node:self-node"], "ports": ["icmp"]},
                    {"src": ["tag:worker", "node:dup"], "dst": ["tag:api"], "ports": ["tcp:8080-8082"]},
                    {"src": ["node:db"], "dst": ["tag:api", "node:self-node"], "ports": ["tcp:8082-8090"]},
                    {"src": ["tag:unrelated"], "dst": ["*"], "ports": ["tcp:9999"]},
                    {"src": ["tag:api"], "dst": ["shared:partner"], "ports": ["tcp:1234"]}
                ],
                "tests": [],
                "endpoints": []
            }"#,
        )
        .unwrap();

        let reference = |src: &NodeIdent<'_>,
                         peers: &[(NodeId, NodeIdent<'_>)],
                         poisoned: &BTreeSet<NodeName>| {
            let mut table = AllowTable::new();
            for (id, peer) in peers {
                let mut specs = Vec::new();
                for rule in &policy.rules {
                    let s = rule
                        .src
                        .iter()
                        .any(|sel| matches_selector(sel, src, poisoned));
                    let d = rule
                        .dst
                        .iter()
                        .any(|sel| matches_selector(sel, peer, poisoned));
                    if s && d {
                        specs.extend_from_slice(&rule.ports);
                    }
                }
                let list = AllowList::canonicalise(specs);
                if !list.is_empty() {
                    table.insert(*id, list);
                }
            }
            table
        };

        let self_name = NodeName::parse("self-node").unwrap();
        let self_tags = vec![Tag::parse("api").unwrap()];
        let self_ident = NodeIdent {
            name: &self_name,
            tags: &self_tags,
        };
        let db_name = NodeName::parse("db").unwrap();
        let dup_name = NodeName::parse("dup").unwrap();
        let cache_name = NodeName::parse("cache").unwrap();
        let db_tags = vec![Tag::parse("db").unwrap()];
        let dup_tags = vec![Tag::parse("worker").unwrap()];
        let cache_tags = vec![Tag::parse("cache").unwrap(), Tag::parse("worker").unwrap()];
        let peers = vec![
            (
                node(0x11),
                NodeIdent {
                    name: &db_name,
                    tags: &db_tags,
                },
            ),
            (
                node(0x22),
                NodeIdent {
                    name: &dup_name,
                    tags: &dup_tags,
                },
            ),
            (
                node(0x33),
                NodeIdent {
                    name: &cache_name,
                    tags: &cache_tags,
                },
            ),
        ];

        for poison_self in [false, true] {
            let mut poisoned = BTreeSet::from([dup_name.clone()]);
            if poison_self {
                poisoned.insert(self_name.clone());
            }

            let expected_out = reference(&self_ident, &peers, &poisoned);
            let mut expected_in = AllowTable::new();
            for (id, ident) in &peers {
                let t = reference(ident, &[(node(0x01), self_ident)], &poisoned);
                if let Some(list) = t.get(&node(0x01)) {
                    expected_in.insert(*id, list.clone());
                }
            }

            let got_out_only =
                local_allow_out_with(&policy, &self_ident, peers.iter().copied(), &poisoned);
            let (got_out, got_in) =
                local_allow_tables_with(&policy, &self_ident, peers.iter().copied(), &poisoned);

            assert_eq!(got_out_only, expected_out);
            assert_eq!(got_out, expected_out);
            assert_eq!(got_in, expected_in);
        }
    }
}
