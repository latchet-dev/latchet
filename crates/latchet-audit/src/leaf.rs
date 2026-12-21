// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! One approval log entry.
//!
//! An entry is a small type-prefixed binary record. Five kinds share one log:
//! the policy apply record, the cross-organization approval record, the
//! cross-organization revocation record, the node tags record and the
//! persistent child record. Each kind carries its own type prefix,
//! so a decoder tells them apart before it reads a field and a hash over one
//! kind can never be replayed as another. Entries never record key material,
//! join keys, or tickets. The binary form is used instead of JSON
//! so that two encoders cannot disagree about whitespace inside the bytes an
//! auditor hashes.

use crate::error::LogError;

/// Type prefix of the policy apply entry.
pub const LEAF_TYPE_PREFIX: &[u8] = b"latchet-approval-log-leaf-1";
/// Type prefix of a cross-organization approval entry.
pub const CROSS_ORG_APPROVAL_TYPE_PREFIX: &[u8] = b"latchet-cross-org-approval-leaf-1";
/// Type prefix of a cross-organization revocation entry.
pub const CROSS_ORG_REVOCATION_TYPE_PREFIX: &[u8] = b"latchet-cross-org-revocation-leaf-1";
/// Type prefix of a node tags entry.
pub const NODE_TAGS_TYPE_PREFIX: &[u8] = b"latchet-node-tags-leaf-1";
/// Type prefix of a persistent child entry.
pub const PERSISTENT_CHILD_TYPE_PREFIX: &[u8] = b"latchet-persistent-child-leaf-1";
/// The operator uid of an entry that a node caused over its control channel,
/// where no local administrator ran a command.
pub const NODE_OPERATOR_UID: u32 = u32::MAX;
/// Largest accepted entry.
pub const MAX_LEAF_BYTES: usize = 256;
/// Length of the SHA-256 policy digest.
pub const POLICY_DIGEST_LEN: usize = 32;

/// Which side of a cross-organization grant recorded an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The customer side, holder of the customer authorization key.
    Customer,
    /// The vendor side, holder of the vendor authorization key.
    Vendor,
}

impl Role {
    /// The wire byte of the role.
    pub const fn byte(self) -> u8 {
        match self {
            Role::Customer => 1,
            Role::Vendor => 2,
        }
    }

    /// The role from its wire byte; any other byte is not a role.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Role::Customer),
            2 => Some(Role::Vendor),
            _ => None,
        }
    }

    /// The text form the list command and the JSON output use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Customer => "customer",
            Role::Vendor => "vendor",
        }
    }
}

/// One policy record in the approval log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leaf {
    /// Version of the effective policy after this apply; the initial policy of
    /// a network is version 1 and every successful apply adds one.
    pub policy_version: u64,
    /// SHA-256 of the policy document, or of the signing input for locked policies.
    pub policy_sha256: [u8; POLICY_DIGEST_LEN],
    /// Id of the proposal the operator approved.
    pub proposal_id: u64,
    /// UNIX seconds when the policy took effect.
    pub applied_at: u64,
    /// UID of the local admin socket peer that ran the apply.
    pub operator_uid: u32,
}

/// A cross-organization approval entry: both sides signed one authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgApprovalLeaf {
    /// The authorization id the entry is about.
    pub authorization_id: [u8; 16],
    /// SHA-256 of the canonical body bytes both signatures cover.
    pub body_sha256: [u8; POLICY_DIGEST_LEN],
    /// The authorization version the entry records.
    pub authorization_version: u64,
    /// The side that recorded this approval.
    pub role: Role,
    /// The public key whose signature was verified.
    pub signer_key: [u8; 32],
    /// UID of the local admin socket peer that ran the record command.
    pub operator_uid: u32,
    /// UNIX seconds when the entry was recorded.
    pub recorded_at: u64,
}

/// A cross-organization revocation entry: a publisher signed one revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossOrgRevocationLeaf {
    /// SHA-256 of the canonical body bytes the publisher signed.
    pub body_sha256: [u8; POLICY_DIGEST_LEN],
    /// The revocation list version the entry records.
    pub list_version: u64,
    /// The publisher's network id.
    pub network_id: [u8; 16],
    /// The side that published the list.
    pub role: Role,
    /// The public key whose signature was verified.
    pub signer_key: [u8; 32],
    /// UID of the local admin socket peer that ran the record command.
    pub operator_uid: u32,
    /// UNIX seconds when the entry was recorded.
    pub recorded_at: u64,
}

/// A node tags entry: an administrator changed the tags of a registered node.
///
/// Tags select the nodes a policy rule or route applies to, so changing them
/// widens or narrows reachability the same way a policy change does. The entry
/// carries digests of the tag sets, not the tags: an auditor compares them with
/// the node list the operator shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTagsLeaf {
    /// The node whose tags changed.
    pub node: [u8; 32],
    /// SHA-256 of the sorted tags before the change, joined by newlines.
    pub before_sha256: [u8; POLICY_DIGEST_LEN],
    /// SHA-256 of the sorted tags after the change, joined by newlines.
    pub after_sha256: [u8; POLICY_DIGEST_LEN],
    /// UID of the local admin socket peer that ran the change.
    pub operator_uid: u32,
    /// UNIX seconds when the change was recorded.
    pub recorded_at: u64,
}

/// What happened to a persistent child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildEvent {
    /// The parent minted a join key that admits one persistent child.
    KeyMinted,
    /// An administrator removed a persistent child, directly or with its parent.
    Removed,
}

impl ChildEvent {
    /// The wire byte of the event.
    pub fn byte(self) -> u8 {
        match self {
            Self::KeyMinted => 1,
            Self::Removed => 2,
        }
    }

    /// The event for a wire byte, if it is one.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::KeyMinted),
            2 => Some(Self::Removed),
            _ => None,
        }
    }
}

/// A persistent child entry.
///
/// A persistent child is a member that a delegating node admitted without a
/// further administrator decision and that stays until it is removed, so its
/// admission and its removal are recorded like an administrative change. The
/// entry carries a digest of the tags, not the tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentChildLeaf {
    /// What happened.
    pub event: ChildEvent,
    /// The node that minted the child's join key.
    pub parent: [u8; 32],
    /// The child node; all zero for a minted key that admitted nobody yet.
    pub child: [u8; 32],
    /// Numeric id of the child's join key.
    pub key_id: u64,
    /// SHA-256 of the sorted tags the key grants, joined by newlines.
    pub tags_sha256: [u8; POLICY_DIGEST_LEN],
    /// UID of the local admin socket peer, or [`NODE_OPERATOR_UID`].
    pub operator_uid: u32,
    /// UNIX seconds when the entry was recorded.
    pub recorded_at: u64,
}

/// Any of the five entry kinds one log may hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafKind {
    /// A policy apply.
    Policy(Leaf),
    /// A cross-organization approval.
    CrossOrgApproval(CrossOrgApprovalLeaf),
    /// A cross-organization revocation.
    CrossOrgRevocation(CrossOrgRevocationLeaf),
    /// A change of a node's tags.
    NodeTags(NodeTagsLeaf),
    /// A persistent child admitted or removed.
    PersistentChild(PersistentChildLeaf),
}

/// Reads one big-endian u64 and advances the offset.
fn read_u64(bytes: &[u8], offset: &mut usize) -> u64 {
    let value = u64::from_be_bytes(
        bytes[*offset..*offset + 8]
            .try_into()
            .expect("eight bytes in range"),
    );
    *offset += 8;
    value
}

/// Reads the SHA-256 digest and advances the offset.
fn read_digest(bytes: &[u8], offset: &mut usize) -> [u8; POLICY_DIGEST_LEN] {
    let mut digest = [0u8; POLICY_DIGEST_LEN];
    digest.copy_from_slice(&bytes[*offset..*offset + POLICY_DIGEST_LEN]);
    *offset += POLICY_DIGEST_LEN;
    digest
}

/// Reads one role byte; anything but 1 or 2 is a record no key signed.
fn read_role(bytes: &[u8], offset: &mut usize) -> Result<Role, LogError> {
    let byte = bytes[*offset];
    *offset += 1;
    Role::from_byte(byte).ok_or(LogError::LeavesMalformed)
}

/// Reads 16 bytes and advances the offset.
fn read_id16(bytes: &[u8], offset: &mut usize) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[*offset..*offset + 16]);
    *offset += 16;
    id
}

/// Reads 32 bytes and advances the offset.
fn read_key(bytes: &[u8], offset: &mut usize) -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[*offset..*offset + 32]);
    *offset += 32;
    key
}

/// Reads the operator uid and advances the offset.
fn read_uid(bytes: &[u8], offset: &mut usize) -> u32 {
    let uid = u32::from_be_bytes(
        bytes[*offset..*offset + 4]
            .try_into()
            .expect("four bytes in range"),
    );
    *offset += 4;
    uid
}

impl Leaf {
    /// Encodes the record in its canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(LEAF_TYPE_PREFIX.len() + 8 + POLICY_DIGEST_LEN + 8 + 8 + 4);
        bytes.extend_from_slice(LEAF_TYPE_PREFIX);
        bytes.extend_from_slice(&self.policy_version.to_be_bytes());
        bytes.extend_from_slice(&self.policy_sha256);
        bytes.extend_from_slice(&self.proposal_id.to_be_bytes());
        bytes.extend_from_slice(&self.applied_at.to_be_bytes());
        bytes.extend_from_slice(&self.operator_uid.to_be_bytes());
        bytes
    }

    /// Decodes one policy record, rejecting a wrong prefix, truncation or
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, LogError> {
        let expected = LEAF_TYPE_PREFIX.len() + 8 + POLICY_DIGEST_LEN + 8 + 8 + 4;
        if bytes.len() != expected || bytes.len() > MAX_LEAF_BYTES {
            return Err(LogError::LeavesMalformed);
        }
        if !bytes.starts_with(LEAF_TYPE_PREFIX) {
            return Err(LogError::LeavesHeader);
        }
        let mut offset = LEAF_TYPE_PREFIX.len();
        let policy_version = read_u64(bytes, &mut offset);
        let policy_sha256 = read_digest(bytes, &mut offset);
        let proposal_id = read_u64(bytes, &mut offset);
        let applied_at = read_u64(bytes, &mut offset);
        let operator_uid = read_uid(bytes, &mut offset);
        Ok(Self {
            policy_version,
            policy_sha256,
            proposal_id,
            applied_at,
            operator_uid,
        })
    }

    /// Decodes one entry of any kind.
    ///
    /// The prefix decides the kind before any field is read; a prefix this
    /// version does not know is a rejected entry, not a guess.
    pub fn decode_kind(bytes: &[u8]) -> Result<LeafKind, LogError> {
        if bytes.starts_with(LEAF_TYPE_PREFIX) {
            return Leaf::decode(bytes).map(LeafKind::Policy);
        }
        if bytes.starts_with(CROSS_ORG_APPROVAL_TYPE_PREFIX) {
            return CrossOrgApprovalLeaf::decode(bytes).map(LeafKind::CrossOrgApproval);
        }
        if bytes.starts_with(CROSS_ORG_REVOCATION_TYPE_PREFIX) {
            return CrossOrgRevocationLeaf::decode(bytes).map(LeafKind::CrossOrgRevocation);
        }
        if bytes.starts_with(NODE_TAGS_TYPE_PREFIX) {
            return NodeTagsLeaf::decode(bytes).map(LeafKind::NodeTags);
        }
        if bytes.starts_with(PERSISTENT_CHILD_TYPE_PREFIX) {
            return PersistentChildLeaf::decode(bytes).map(LeafKind::PersistentChild);
        }
        Err(LogError::LeavesHeader)
    }
}

/// The exact length of one node tags entry.
const NODE_TAGS_LEN: usize = NODE_TAGS_TYPE_PREFIX.len() + 32 + 2 * POLICY_DIGEST_LEN + 4 + 8;

impl NodeTagsLeaf {
    /// Encodes the record in its canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(NODE_TAGS_LEN);
        bytes.extend_from_slice(NODE_TAGS_TYPE_PREFIX);
        bytes.extend_from_slice(&self.node);
        bytes.extend_from_slice(&self.before_sha256);
        bytes.extend_from_slice(&self.after_sha256);
        bytes.extend_from_slice(&self.operator_uid.to_be_bytes());
        bytes.extend_from_slice(&self.recorded_at.to_be_bytes());
        bytes
    }

    /// Decodes one node tags record, rejecting a wrong prefix, truncation or
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, LogError> {
        if bytes.len() != NODE_TAGS_LEN || bytes.len() > MAX_LEAF_BYTES {
            return Err(LogError::LeavesMalformed);
        }
        if !bytes.starts_with(NODE_TAGS_TYPE_PREFIX) {
            return Err(LogError::LeavesHeader);
        }
        let mut offset = NODE_TAGS_TYPE_PREFIX.len();
        let node = read_key(bytes, &mut offset);
        let before_sha256 = read_digest(bytes, &mut offset);
        let after_sha256 = read_digest(bytes, &mut offset);
        let operator_uid = read_uid(bytes, &mut offset);
        let recorded_at = read_u64(bytes, &mut offset);
        Ok(Self {
            node,
            before_sha256,
            after_sha256,
            operator_uid,
            recorded_at,
        })
    }
}

/// The exact length of one persistent child entry.
const PERSISTENT_CHILD_LEN: usize =
    PERSISTENT_CHILD_TYPE_PREFIX.len() + 1 + 32 + 32 + 8 + POLICY_DIGEST_LEN + 4 + 8;

impl PersistentChildLeaf {
    /// Encodes the record in its canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PERSISTENT_CHILD_LEN);
        bytes.extend_from_slice(PERSISTENT_CHILD_TYPE_PREFIX);
        bytes.push(self.event.byte());
        bytes.extend_from_slice(&self.parent);
        bytes.extend_from_slice(&self.child);
        bytes.extend_from_slice(&self.key_id.to_be_bytes());
        bytes.extend_from_slice(&self.tags_sha256);
        bytes.extend_from_slice(&self.operator_uid.to_be_bytes());
        bytes.extend_from_slice(&self.recorded_at.to_be_bytes());
        bytes
    }

    /// Decodes one persistent child record, rejecting a wrong prefix,
    /// truncation, trailing bytes or an unknown event byte.
    pub fn decode(bytes: &[u8]) -> Result<Self, LogError> {
        if bytes.len() != PERSISTENT_CHILD_LEN || bytes.len() > MAX_LEAF_BYTES {
            return Err(LogError::LeavesMalformed);
        }
        if !bytes.starts_with(PERSISTENT_CHILD_TYPE_PREFIX) {
            return Err(LogError::LeavesHeader);
        }
        let mut offset = PERSISTENT_CHILD_TYPE_PREFIX.len();
        let event = ChildEvent::from_byte(bytes[offset]).ok_or(LogError::LeavesMalformed)?;
        offset += 1;
        let parent = read_key(bytes, &mut offset);
        let child = read_key(bytes, &mut offset);
        let key_id = read_u64(bytes, &mut offset);
        let tags_sha256 = read_digest(bytes, &mut offset);
        let operator_uid = read_uid(bytes, &mut offset);
        let recorded_at = read_u64(bytes, &mut offset);
        Ok(Self {
            event,
            parent,
            child,
            key_id,
            tags_sha256,
            operator_uid,
            recorded_at,
        })
    }
}

/// The exact length of one cross-organization approval entry.
const CROSS_ORG_APPROVAL_LEN: usize =
    CROSS_ORG_APPROVAL_TYPE_PREFIX.len() + 16 + POLICY_DIGEST_LEN + 8 + 1 + 32 + 4 + 8;

/// The exact length of one cross-organization revocation entry.
const CROSS_ORG_REVOCATION_LEN: usize =
    CROSS_ORG_REVOCATION_TYPE_PREFIX.len() + POLICY_DIGEST_LEN + 8 + 16 + 1 + 32 + 4 + 8;

impl CrossOrgApprovalLeaf {
    /// Encodes the record in its canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CROSS_ORG_APPROVAL_LEN);
        bytes.extend_from_slice(CROSS_ORG_APPROVAL_TYPE_PREFIX);
        bytes.extend_from_slice(&self.authorization_id);
        bytes.extend_from_slice(&self.body_sha256);
        bytes.extend_from_slice(&self.authorization_version.to_be_bytes());
        bytes.push(self.role.byte());
        bytes.extend_from_slice(&self.signer_key);
        bytes.extend_from_slice(&self.operator_uid.to_be_bytes());
        bytes.extend_from_slice(&self.recorded_at.to_be_bytes());
        bytes
    }

    /// Decodes one approval record, rejecting a wrong prefix, truncation,
    /// trailing bytes or a role byte that is neither customer nor vendor.
    pub fn decode(bytes: &[u8]) -> Result<Self, LogError> {
        if bytes.len() != CROSS_ORG_APPROVAL_LEN || bytes.len() > MAX_LEAF_BYTES {
            return Err(LogError::LeavesMalformed);
        }
        if !bytes.starts_with(CROSS_ORG_APPROVAL_TYPE_PREFIX) {
            return Err(LogError::LeavesHeader);
        }
        let mut offset = CROSS_ORG_APPROVAL_TYPE_PREFIX.len();
        let authorization_id = read_id16(bytes, &mut offset);
        let body_sha256 = read_digest(bytes, &mut offset);
        let authorization_version = read_u64(bytes, &mut offset);
        let role = read_role(bytes, &mut offset)?;
        let signer_key = read_key(bytes, &mut offset);
        let operator_uid = read_uid(bytes, &mut offset);
        let recorded_at = read_u64(bytes, &mut offset);
        Ok(Self {
            authorization_id,
            body_sha256,
            authorization_version,
            role,
            signer_key,
            operator_uid,
            recorded_at,
        })
    }
}

impl CrossOrgRevocationLeaf {
    /// Encodes the record in its canonical form.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CROSS_ORG_REVOCATION_LEN);
        bytes.extend_from_slice(CROSS_ORG_REVOCATION_TYPE_PREFIX);
        bytes.extend_from_slice(&self.body_sha256);
        bytes.extend_from_slice(&self.list_version.to_be_bytes());
        bytes.extend_from_slice(&self.network_id);
        bytes.push(self.role.byte());
        bytes.extend_from_slice(&self.signer_key);
        bytes.extend_from_slice(&self.operator_uid.to_be_bytes());
        bytes.extend_from_slice(&self.recorded_at.to_be_bytes());
        bytes
    }

    /// Decodes one revocation record, rejecting a wrong prefix, truncation,
    /// trailing bytes or a role byte that is neither customer nor vendor.
    pub fn decode(bytes: &[u8]) -> Result<Self, LogError> {
        if bytes.len() != CROSS_ORG_REVOCATION_LEN || bytes.len() > MAX_LEAF_BYTES {
            return Err(LogError::LeavesMalformed);
        }
        if !bytes.starts_with(CROSS_ORG_REVOCATION_TYPE_PREFIX) {
            return Err(LogError::LeavesHeader);
        }
        let mut offset = CROSS_ORG_REVOCATION_TYPE_PREFIX.len();
        let body_sha256 = read_digest(bytes, &mut offset);
        let list_version = read_u64(bytes, &mut offset);
        let network_id = read_id16(bytes, &mut offset);
        let role = read_role(bytes, &mut offset)?;
        let signer_key = read_key(bytes, &mut offset);
        let operator_uid = read_uid(bytes, &mut offset);
        let recorded_at = read_u64(bytes, &mut offset);
        Ok(Self {
            body_sha256,
            list_version,
            network_id,
            role,
            signer_key,
            operator_uid,
            recorded_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval() -> CrossOrgApprovalLeaf {
        CrossOrgApprovalLeaf {
            authorization_id: [1; 16],
            body_sha256: [2; POLICY_DIGEST_LEN],
            authorization_version: 3,
            role: Role::Customer,
            signer_key: [4; 32],
            operator_uid: 0,
            recorded_at: 1_800_000_000,
        }
    }

    fn revocation() -> CrossOrgRevocationLeaf {
        CrossOrgRevocationLeaf {
            body_sha256: [5; POLICY_DIGEST_LEN],
            list_version: 7,
            network_id: [6; 16],
            role: Role::Vendor,
            signer_key: [8; 32],
            operator_uid: 1000,
            recorded_at: 1_800_000_001,
        }
    }

    #[test]
    fn a_policy_leaf_round_trips_unchanged() {
        let leaf = Leaf {
            policy_version: 4,
            policy_sha256: [9; POLICY_DIGEST_LEN],
            proposal_id: 12,
            applied_at: 1_760_000_000,
            operator_uid: 1000,
        };
        let bytes = leaf.encode();
        assert_eq!(Leaf::decode(&bytes).unwrap(), leaf);
        assert_eq!(Leaf::decode_kind(&bytes).unwrap(), LeafKind::Policy(leaf));
    }

    #[test]
    fn cross_org_leaves_round_trip_and_stay_within_the_leaf_limit() {
        let approval = approval();
        let bytes = approval.encode();
        assert!(bytes.len() <= MAX_LEAF_BYTES);
        assert_eq!(CrossOrgApprovalLeaf::decode(&bytes).unwrap(), approval);
        assert_eq!(
            Leaf::decode_kind(&bytes).unwrap(),
            LeafKind::CrossOrgApproval(approval)
        );

        let revocation = revocation();
        let bytes = revocation.encode();
        assert!(bytes.len() <= MAX_LEAF_BYTES);
        assert_eq!(CrossOrgRevocationLeaf::decode(&bytes).unwrap(), revocation);
        assert_eq!(
            Leaf::decode_kind(&bytes).unwrap(),
            LeafKind::CrossOrgRevocation(revocation)
        );
    }

    #[test]
    fn cross_org_leaves_reject_wrong_prefix_truncation_and_bad_roles() {
        let approval = approval();
        let bytes = approval.encode();
        // Truncation is a malformed record.
        assert!(CrossOrgApprovalLeaf::decode(&bytes[..bytes.len() - 1]).is_err());
        // A trailing byte is a malformed record.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(CrossOrgApprovalLeaf::decode(&trailing).is_err());
        // The policy prefix never decodes as an approval and vice versa: the
        // prefix decides the kind and each decoder enforces its own.
        let mut swapped = bytes.clone();
        swapped[..LEAF_TYPE_PREFIX.len()].copy_from_slice(LEAF_TYPE_PREFIX);
        assert!(CrossOrgApprovalLeaf::decode(&swapped).is_err());
        assert!(Leaf::decode(&bytes).is_err());

        // A role byte that is neither customer nor vendor is refused.
        let role_at = bytes.len() - 1 - 32 - 4 - 8;
        let mut bad_role = bytes.clone();
        bad_role[role_at] = 3;
        assert!(CrossOrgApprovalLeaf::decode(&bad_role).is_err());

        let revocation = revocation();
        let bytes = revocation.encode();
        assert!(CrossOrgRevocationLeaf::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut swapped = bytes.clone();
        swapped[..CROSS_ORG_APPROVAL_TYPE_PREFIX.len()]
            .copy_from_slice(CROSS_ORG_APPROVAL_TYPE_PREFIX);
        assert!(CrossOrgRevocationLeaf::decode(&swapped).is_err());
        let role_at = bytes.len() - 1 - 32 - 4 - 8;
        let mut bad_role = bytes.clone();
        bad_role[role_at] = 0;
        assert!(CrossOrgRevocationLeaf::decode(&bad_role).is_err());
    }

    #[test]
    fn a_node_tags_entry_round_trips_and_rejects_damage() {
        let leaf = NodeTagsLeaf {
            node: [9; 32],
            before_sha256: [1; POLICY_DIGEST_LEN],
            after_sha256: [2; POLICY_DIGEST_LEN],
            operator_uid: 1000,
            recorded_at: 1_800_000_002,
        };
        let bytes = leaf.encode();
        assert_eq!(NodeTagsLeaf::decode(&bytes).unwrap(), leaf);
        assert_eq!(Leaf::decode_kind(&bytes).unwrap(), LeafKind::NodeTags(leaf));
        assert!(NodeTagsLeaf::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(NodeTagsLeaf::decode(&trailing).is_err());
        let mut other_prefix = bytes;
        other_prefix[..NODE_TAGS_TYPE_PREFIX.len()].fill(b'x');
        assert!(NodeTagsLeaf::decode(&other_prefix).is_err());
    }

    #[test]
    fn a_persistent_child_leaf_round_trips_and_rejects_bad_records() {
        let leaf = PersistentChildLeaf {
            event: ChildEvent::Removed,
            parent: [3; 32],
            child: [4; 32],
            key_id: 7,
            tags_sha256: [5; POLICY_DIGEST_LEN],
            operator_uid: 1000,
            recorded_at: 1_800_000_000,
        };
        let bytes = leaf.encode();
        assert_eq!(bytes.len(), 148);
        assert!(bytes.len() <= MAX_LEAF_BYTES);
        assert_eq!(PersistentChildLeaf::decode(&bytes).unwrap(), leaf);
        assert_eq!(
            Leaf::decode_kind(&bytes).unwrap(),
            LeafKind::PersistentChild(leaf)
        );
        assert!(PersistentChildLeaf::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(PersistentChildLeaf::decode(&trailing).is_err());
        // An event byte this version does not define is not a guess.
        let mut unknown = bytes.clone();
        unknown[PERSISTENT_CHILD_TYPE_PREFIX.len()] = 3;
        assert!(PersistentChildLeaf::decode(&unknown).is_err());
        let mut other_prefix = bytes;
        other_prefix[..PERSISTENT_CHILD_TYPE_PREFIX.len()].fill(b'x');
        assert!(Leaf::decode_kind(&other_prefix).is_err());
    }

    #[test]
    fn an_unknown_prefix_is_never_a_kind() {
        let unknown = b"latchet-something-else-1";
        assert!(Leaf::decode_kind(unknown).is_err());
    }
}
