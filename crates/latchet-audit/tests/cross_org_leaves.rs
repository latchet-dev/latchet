// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! The extended approval log: policy leaves and cross-organization leaves in
//! one log. An export that mixes the kinds verifies, an old log with only
//! policy leaves still verifies, a tampered leaf and an unknown leaf kind are
//! rejected, and the checkpoint machinery is untouched.

use ring::signature::{Ed25519KeyPair, KeyPair};

use latchet_audit::{
    encode_leaves_file, leaf_entry, leaf_hash, root_hash, sign_checkpoint, verify_export,
    CrossOrgApprovalLeaf, CrossOrgRevocationLeaf, Leaf, LeafKind, Role, LEAF_TYPE_PREFIX,
};

const ORIGIN: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw/latchet-approvals";

fn log_key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).expect("seed")
}

fn log_key_hex() -> String {
    log_key()
        .public_key()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn policy_leaf(index: u64) -> Leaf {
    Leaf {
        policy_version: index + 1,
        policy_sha256: [index as u8; 32],
        proposal_id: index + 100,
        applied_at: 1_760_000_000 + index,
        operator_uid: 0,
    }
}

fn approval_leaf() -> CrossOrgApprovalLeaf {
    CrossOrgApprovalLeaf {
        authorization_id: [0x11; 16],
        body_sha256: [0x22; 32],
        authorization_version: 2,
        role: Role::Customer,
        signer_key: [0x33; 32],
        operator_uid: 1000,
        recorded_at: 1_800_000_000,
    }
}

fn revocation_leaf() -> CrossOrgRevocationLeaf {
    CrossOrgRevocationLeaf {
        body_sha256: [0x44; 32],
        list_version: 5,
        network_id: [0x55; 16],
        role: Role::Vendor,
        signer_key: [0x66; 32],
        operator_uid: 1000,
        recorded_at: 1_800_000_100,
    }
}

fn checkpoint_for(entries: &[Vec<u8>]) -> Vec<u8> {
    let hashes: Vec<[u8; 32]> = entries.iter().map(|entry| leaf_hash(entry)).collect();
    sign_checkpoint(
        &log_key(),
        ORIGIN,
        entries.len() as u64,
        &root_hash(&hashes),
    )
    .expect("checkpoint")
}

#[test]
fn an_export_mixing_all_three_kinds_verifies() {
    let entries = vec![
        policy_leaf(0).encode(),
        approval_leaf().encode(),
        policy_leaf(1).encode(),
        revocation_leaf().encode(),
    ];
    let leaves = encode_leaves_file(&entries).expect("leaves");
    let checkpoint = checkpoint_for(&entries);
    let report = verify_export(&leaves, &checkpoint, &log_key_hex(), None).expect("verify");
    assert_eq!(report.size, 4);
    assert_eq!(report.origin, ORIGIN);
}

#[test]
fn a_log_with_only_policy_leaves_still_verifies() {
    let entries: Vec<Vec<u8>> = (0..3).map(|index| policy_leaf(index).encode()).collect();
    let leaves = encode_leaves_file(&entries).expect("leaves");
    let checkpoint = checkpoint_for(&entries);
    verify_export(&leaves, &checkpoint, &log_key_hex(), None).expect("verify");
}

#[test]
fn a_tampered_cross_org_leaf_fails_the_export() {
    let entries = vec![policy_leaf(0).encode(), approval_leaf().encode()];
    let mut tampered: Vec<Vec<u8>> = entries.clone();
    let last = tampered.last_mut().expect("non-empty");
    let mid = last.len() / 2;
    last[mid] ^= 0xff;
    // The flip changes the entry bytes, so the tree head no longer matches.
    let leaves = encode_leaves_file(&entries).expect("leaves");
    let checkpoint = checkpoint_for(&tampered);
    let error = verify_export(&leaves, &checkpoint, &log_key_hex(), None)
        .expect_err("tampered leaf must fail the root check");
    assert!(matches!(
        error,
        latchet_audit::LogError::CheckpointRoot | latchet_audit::LogError::CheckpointSize { .. }
    ));
}

#[test]
fn an_unknown_leaf_kind_fails_the_export() {
    let mut unknown = LEAF_TYPE_PREFIX.to_vec();
    unknown[0] = b'X';
    unknown.extend_from_slice(&[0u8; 60]);
    let entries = vec![policy_leaf(0).encode(), unknown];
    let leaves = encode_leaves_file(&entries).expect("leaves");
    let checkpoint = checkpoint_for(&entries);
    let error = verify_export(&leaves, &checkpoint, &log_key_hex(), None)
        .expect_err("an unknown kind must fail");
    assert_eq!(error, latchet_audit::LogError::LeafInvalid { index: 1 });
}

#[test]
fn consistency_between_mixed_logs_still_holds() {
    let early = vec![policy_leaf(0).encode()];
    let grown = vec![
        policy_leaf(0).encode(),
        approval_leaf().encode(),
        revocation_leaf().encode(),
    ];
    let leaves = encode_leaves_file(&grown).expect("leaves");
    let previous = checkpoint_for(&early);
    let current = checkpoint_for(&grown);
    let report = verify_export(&leaves, &current, &log_key_hex(), Some(&previous))
        .expect("consistency across kinds");
    assert_eq!(report.previous.expect("previous").size, 1);
}

#[test]
fn the_kind_decoder_reports_each_kind() {
    let policy = policy_leaf(9).encode();
    let approval = approval_leaf().encode();
    let revocation = revocation_leaf().encode();
    assert!(matches!(
        Leaf::decode_kind(&policy),
        Ok(LeafKind::Policy(_))
    ));
    assert!(matches!(
        Leaf::decode_kind(&approval),
        Ok(LeafKind::CrossOrgApproval(_))
    ));
    assert!(matches!(
        Leaf::decode_kind(&revocation),
        Ok(LeafKind::CrossOrgRevocation(_))
    ));
    // A leaf entry of an approval records its own size; the framing helper
    // accepts it, which is what the leaves file stores.
    assert!(leaf_entry(&approval).is_ok());
}
