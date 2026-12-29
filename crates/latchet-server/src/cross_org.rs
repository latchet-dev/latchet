// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Recording cross-organization objects in the approval log.
//!
//! `admin cross-org record` appends one entry to the existing approval log
//! after verifying the object under the pinned authorization keys;
//! `admin cross-org list` reads the recorded entries back. The control plane
//! is never the grantor: it can only record what both sides signed, and an
//! object whose signatures do not verify is refused instead of logged.
//! The pinned keys live in the data directory as hex files, the same place
//! and shape the approval log key uses; replacing one is a deliberate
//! operator act, exactly like replacing a network key.

use std::fs;
use std::path::Path;

use latchet_audit::{CrossOrgApprovalLeaf, CrossOrgRevocationLeaf, Leaf, LeafKind, Role};
use latchet_proto::cross_org::{
    signature_is_zero, CrossOrgAuthorization, CrossOrgRevocation, Role as WireRole,
    MAX_AUTHORIZATION_BYTES, MAX_REVOCATION_BYTES,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use ring::signature::{UnparsedPublicKey, ED25519};

/// The pinned public keys a record command verifies against.
pub struct PinnedKeys {
    /// The customer authorization key's public half.
    pub customer: [u8; 32],
    /// The vendor authorization key's public half.
    pub vendor: [u8; 32],
}

impl PinnedKeys {
    /// Reads the two pinned keys from the data directory.
    ///
    /// Each file holds 64 lowercase hex characters and nothing else. A
    /// missing or malformed file fails the command: recording with the wrong
    /// key pinned would put an unverifiable entry into an append-only log.
    pub fn load(data_dir: &Path) -> Result<Self, ErrorObject> {
        let customer = read_pinned(data_dir, naming::CROSS_ORG_CUSTOMER_KEY_FILE)?;
        let vendor = read_pinned(data_dir, naming::CROSS_ORG_VENDOR_KEY_FILE)?;
        Ok(Self { customer, vendor })
    }

    /// The key one role signs with.
    fn of(&self, role: WireRole) -> [u8; 32] {
        match role {
            WireRole::Customer => self.customer,
            WireRole::Vendor => self.vendor,
        }
    }
}

fn read_pinned(data_dir: &Path, file: &str) -> Result<[u8; 32], ErrorObject> {
    let path = data_dir.join(file);
    let text = fs::read_to_string(&path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The pinned authorization key could not be read: {error}."),
        )
        .with_hint(format!(
            "Write the key's 64 hex characters to {} first.",
            path.display()
        ))
    })?;
    let text = text.trim();
    if text.len() != 64 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The pinned key in {} is not 64 hex characters.",
                path.display()
            ),
        )
        .with_hint("Write exactly the public half, 64 lowercase hex characters, nothing else."));
    }
    let mut key = [0u8; 32];
    hex_decode_into(text, &mut key).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The pinned key in {} is not hexadecimal.", path.display()),
        )
    })?;
    Ok(key)
}

fn hex_decode_into(text: &str, out: &mut [u8]) -> Result<(), ()> {
    if text.len() != out.len() * 2 {
        return Err(());
    }
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16).ok_or(())? as u8;
        let low = (pair[1] as char).to_digit(16).ok_or(())? as u8;
        out[index] = (high << 4) | low;
    }
    Ok(())
}

/// Verifies one ed25519 signature over the message with the pinned key.
fn verify(message: &[u8], signature: &[u8], public: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public)
        .verify(message, signature)
        .is_ok()
}

/// One recorded entry, as `admin cross-org list` reports it.
#[derive(Debug, Clone)]
pub enum RecordedEntry {
    /// A cross-organization approval.
    Approval(CrossOrgApprovalLeaf),
    /// A cross-organization revocation.
    Revocation(CrossOrgRevocationLeaf),
    /// A policy apply, listed so the log stays one readable history.
    Policy(latchet_audit::Leaf),
}

impl RecordedEntry {
    /// The UNIX seconds the entry was recorded at.
    pub fn recorded_at(&self) -> u64 {
        match self {
            RecordedEntry::Approval(entry) => entry.recorded_at,
            RecordedEntry::Revocation(entry) => entry.recorded_at,
            RecordedEntry::Policy(entry) => entry.applied_at,
        }
    }

    /// The stable name of the entry kind.
    pub fn kind(&self) -> &'static str {
        match self {
            RecordedEntry::Approval(_) => "cross_org_approval",
            RecordedEntry::Revocation(_) => "cross_org_revocation",
            RecordedEntry::Policy(_) => "policy_apply",
        }
    }
}

/// Decodes and verifies one authorization object for recording.
///
/// Everything is checked before the log is touched: the structure, both
/// signatures under the pinned keys, the slot order (customer first) and the
/// completeness. An object the other side has not signed yet is refused:
/// recording a half-signed authorization would make the log say both sides
/// approved when one did not.
pub fn verify_authorization(
    bytes: &[u8],
    keys: &PinnedKeys,
    recorded_by: WireRole,
    operator_uid: u32,
    recorded_at: u64,
) -> Result<(CrossOrgAuthorization, CrossOrgApprovalLeaf), ErrorObject> {
    if bytes.len() > MAX_AUTHORIZATION_BYTES {
        return Err(object_invalid("The object is larger than the limit."));
    }
    let (auth, customer, vendor) = CrossOrgAuthorization::decode_signed(bytes)
        .map_err(|_| object_invalid("The object does not decode as an authorization."))?;
    if bytes
        != auth
            .encode_signed(&customer, &vendor)
            .map_err(|_| object_invalid("The object is not in canonical form."))?
    {
        return Err(object_invalid("The object is not in canonical form."));
    }
    for (role, signature) in [(WireRole::Customer, &customer), (WireRole::Vendor, &vendor)] {
        if signature_is_zero(signature) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The {} signature is missing.", role.as_str()),
            )
            .with_hint("Record the object only after both sides have signed it."));
        }
        let key = keys.of(role);
        if !verify(
            &auth
                .sign_bytes()
                .map_err(|_| object_invalid("The object cannot be hashed."))?,
            signature,
            &key,
        ) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The {} signature does not verify under the pinned key.", role.as_str()),
            )
            .with_hint("Compare the pinned key file with the key the other side published, and have the object signed again."));
        }
    }
    // The entry records the recording side's own view: which control plane
    // wrote it (role), whose key it verified the signer under (signer_key of
    // the recorded-by side is the recorder's own pinned key; the leaf's
    // signer_key is the key of the side that RECORDED, i.e. its own pinned
    // authorization key).
    let leaf = CrossOrgApprovalLeaf {
        authorization_id: auth.id,
        body_sha256: sha256(
            &auth
                .sign_bytes()
                .map_err(|_| object_invalid("The object cannot be hashed."))?,
        ),
        authorization_version: auth.version,
        role: match recorded_by {
            WireRole::Customer => Role::Customer,
            WireRole::Vendor => Role::Vendor,
        },
        signer_key: keys.of(recorded_by),
        operator_uid,
        recorded_at,
    };
    Ok((auth, leaf))
}

/// Decodes and verifies one revocation object for recording.
pub fn verify_revocation(
    bytes: &[u8],
    role: WireRole,
    keys: &PinnedKeys,
    operator_uid: u32,
    recorded_at: u64,
) -> Result<(CrossOrgRevocation, CrossOrgRevocationLeaf), ErrorObject> {
    if bytes.len() > MAX_REVOCATION_BYTES {
        return Err(object_invalid("The object is larger than the limit."));
    }
    let (revocation, signature) = CrossOrgRevocation::decode_signed_for_role(bytes, role)
        .map_err(|_| object_invalid("The object does not decode as a revocation of this role."))?;
    if bytes
        != revocation
            .encode_signed(&signature)
            .map_err(|_| object_invalid("The object is not in canonical form."))?
    {
        return Err(object_invalid("The object is not in canonical form."));
    }
    let key = keys.of(role);
    if !verify(
        &revocation
            .sign_bytes()
            .map_err(|_| object_invalid("The object cannot be hashed."))?,
        &signature,
        &key,
    ) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The signature does not verify under the pinned key.",
        )
        .with_hint("Compare the pinned key file with the key the publisher published."));
    }
    let leaf = CrossOrgRevocationLeaf {
        body_sha256: sha256(
            &revocation
                .sign_bytes()
                .map_err(|_| object_invalid("The object cannot be hashed."))?,
        ),
        list_version: revocation.list_version,
        network_id: *revocation.network_id.as_bytes(),
        role: match role {
            WireRole::Customer => Role::Customer,
            WireRole::Vendor => Role::Vendor,
        },
        signer_key: key,
        operator_uid,
        recorded_at,
    };
    Ok((revocation, leaf))
}

/// What recording an approval reports.
#[derive(Debug, Clone)]
pub struct ApprovalRecord {
    /// The authorization id that was recorded.
    pub authorization_id: [u8; 16],
    /// SHA-256 of the body both signatures cover.
    pub body_sha256: [u8; 32],
    /// The authorization version recorded.
    pub version: u64,
    /// UNIX seconds of the record.
    pub recorded_at: u64,
}

/// What recording a revocation reports.
#[derive(Debug, Clone)]
pub struct RevocationRecord {
    /// The publisher's network id.
    pub network_id: [u8; 16],
    /// The revocation list version recorded.
    pub list_version: u64,
    /// SHA-256 of the body the publisher signed.
    pub body_sha256: [u8; 32],
    /// UNIX seconds of the record.
    pub recorded_at: u64,
}

/// Every recorded entry of the log, in log order.
pub fn recorded_entries(encoded: &[Vec<u8>]) -> Vec<RecordedEntry> {
    encoded
        .iter()
        .filter_map(|entry| match Leaf::decode_kind(entry) {
            Ok(LeafKind::CrossOrgApproval(leaf)) => Some(RecordedEntry::Approval(leaf)),
            Ok(LeafKind::CrossOrgRevocation(leaf)) => Some(RecordedEntry::Revocation(leaf)),
            Ok(LeafKind::Policy(leaf)) => Some(RecordedEntry::Policy(leaf)),
            Ok(LeafKind::NodeTags(_) | LeafKind::PersistentChild(_)) | Err(_) => None,
        })
        .collect()
}

fn object_invalid(message: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::InvalidArgument, message.to_owned()).with_hint(
        "Record only objects signed with the offline tooling; check the file and re-sign if needed.",
    )
}

/// SHA-256 of the body bytes, the digest both sides' audit checks match on.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    use ring::digest;
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hex_pinned_key_parses() {
        let text = "ab".repeat(32);
        let mut out = [0u8; 32];
        hex_decode_into(&text, &mut out).expect("hex");
        assert_eq!(out[0], 0xab);
        assert_eq!(out[31], 0xab);
        assert!(hex_decode_into("zz", &mut [0u8; 1]).is_err());
    }

    #[test]
    fn sha256_matches_the_known_answer() {
        let digest = sha256(b"abc");
        assert_eq!(
            hex_encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
