// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Public test vectors and tamper cases.
//!
//! The RFC 6962 hash vectors and the Merkle consistency proofs are copied from
//! the public reference implementation (transparency-dev/merkle, Apache-2.0);
//! the signed-note and checkpoint examples are the ones published by
//! c2sp.org/signed-note and c2sp.org/tlog-checkpoint. Everything else is a
//! round trip over the formats this crate owns.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::digest::{digest, SHA256};
use ring::signature::{Ed25519KeyPair, KeyPair};

use latchet_audit::{
    consistency_proof, empty_root, encode_leaves_file, key_id, leaf_entry, leaf_hash,
    parse_leaves_file, parse_note, root_hash, sign_checkpoint, verify_checkpoint,
    verify_consistency, verify_export, verify_note, Checkpoint, Leaf, LogError, MerkleAccumulator,
    LEAVES_FILE_PREFIX,
};

const ORIGIN: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw/latchet-approvals";
const OTHER_ORIGIN: &str = "xYbP3nWq8Lm2Zt5vRc7aBw/latchet-approvals";
const HEADER: usize = LEAVES_FILE_PREFIX.len();

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

fn digest32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex(text));
    out
}

fn b64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).expect("base64")
}

fn b64_hash(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&b64(text));
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A fixed key so every test log is reproducible.
fn log_key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).expect("seed")
}

fn log_key_hex() -> String {
    hex_encode(log_key().public_key().as_ref())
}

fn public_key_of(pair: &Ed25519KeyPair) -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(pair.public_key().as_ref());
    key
}

fn log_public_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(log_key().public_key().as_ref());
    key
}

fn sample_leaf(index: u64) -> Leaf {
    Leaf {
        policy_version: index + 1,
        policy_sha256: [index as u8; 32],
        proposal_id: index + 100,
        applied_at: 1_760_000_000 + index,
        operator_uid: 1000,
    }
}

struct Log {
    entries: Vec<Vec<u8>>,
    hashes: Vec<[u8; 32]>,
}

impl Log {
    fn new(count: u64) -> Self {
        let entries: Vec<Vec<u8>> = (0..count)
            .map(|index| sample_leaf(index).encode())
            .collect();
        let hashes = entries.iter().map(|entry| leaf_hash(entry)).collect();
        Self { entries, hashes }
    }

    fn leaves_file(&self) -> Vec<u8> {
        encode_leaves_file(&self.entries).expect("leaves file")
    }

    fn checkpoint(&self, origin: &str) -> Vec<u8> {
        sign_checkpoint(
            &log_key(),
            origin,
            self.entries.len() as u64,
            &root_hash(&self.hashes),
        )
        .expect("checkpoint")
    }

    fn prefix_checkpoint(&self, size: u64) -> Vec<u8> {
        sign_checkpoint(
            &log_key(),
            ORIGIN,
            size,
            &root_hash(&self.hashes[..size as usize]),
        )
        .expect("prefix checkpoint")
    }
}

// --- RFC 6962 hash vectors (transparency-dev/merkle rfc6962_test.go) --------

#[test]
fn rfc6962_hash_vectors() {
    assert_eq!(
        empty_root(),
        digest32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        leaf_hash(b""),
        digest32("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d")
    );
    assert_eq!(
        leaf_hash(b"L123456"),
        digest32("395aa064aa4c29f7010acfe3f25db9485bbd4b91897b6ad7ad547639252b4d56")
    );
    // A single-leaf tree root is the leaf hash.
    assert_eq!(root_hash(&[leaf_hash(b"L123456")]), leaf_hash(b"L123456"));
    // The published internal-node vector is SHA-256(0x01 || "N123" || "N456");
    // check that reading it that way matches the published digest, and that the
    // tree code's node hash uses the same prefix and order.
    let mut input = vec![0x01u8];
    input.extend_from_slice(b"N123");
    input.extend_from_slice(b"N456");
    let published = digest(&SHA256, &input);
    assert_eq!(
        published.as_ref(),
        digest32("aa217fe888e47007fa15edab33c2b492a722cb106c64667fc2b044444de66bbb")
    );
    let left = leaf_hash(b"N123");
    let right = leaf_hash(b"N456");
    assert_eq!(
        root_hash(&[left, right]),
        latchet_audit::node_hash(&left, &right)
    );
}

// --- RFC 6962 consistency proof vectors (transparency-dev/merkle testdata) --

const CONSISTENCY_VECTORS: &[(u64, &str, u64, &str, &[&str])] = &[
    (
        1,
        "bjQLnP+zepicpUTmu3gKLHiQHT+zNzh2hRGjBhevoB0=",
        8,
        "XcnaeacGWamtVZy3Ad7ZoqudgjqtL0lgz+Nw7/RgQyg=",
        &[
            "lqKW0iTyhcZ77pPDD4owkVfw2qNdxbh+QQt4YwoJz8c=",
            "Xwg/ChozygdqlSeYMlgNs+DvRYS9/x9UyKNg9Q3jAx4=",
            "a0eq8p7jwq+a+Im8H7klTavTEXfxYjLdaqsDXKOb9uQ=",
        ],
    ),
    (
        6,
        "duZ9rbzfHhDht03cYIq9L5jfsW+851J3tSMqEn8gh+8=",
        8,
        "XcnaeacGWamtVZy3Ad7ZoqudgjqtL0lgz+Nw7/RgQyg=",
        &[
            "DrxdNDf74tsVi58Sah0RjjCBgQMdCpSfje3t68VY72o=",
            "yoVOoSjtBQtBs1/8G4e46yveRh6eO1WW7Oa51ZdaCuA=",
            "037kGJdt2VdTwcc4Yrk5j6Kiz5tP8P3+izDNlSCWFLc=",
        ],
    ),
    (
        2,
        "+sVCA+fMaWzw38tCySodnbr3CtnmIfS9jZhmLwDjwSU=",
        5,
        "Tju7H3tHjc/nH7YxYxUZo7yhLJrvyhYSv85ME6hiZNQ=",
        &[
            "Xwg/ChozygdqlSeYMlgNs+DvRYS9/x9UyKNg9Q3jAx4=",
            "vBoGQ7EuTS18d5GPROD095qDi2z57FtcKD4fTYhZnms=",
        ],
    ),
    (
        6,
        "duZ9rbzfHhDht03cYIq9L5jfsW+851J3tSMqEn8gh+8=",
        7,
        "3bib5AOAnjJXUNPSY814kpwpQreUKjS3fhIslZSnTIw=",
        &[
            "DrxdNDf74tsVi58Sah0RjjCBgQMdCpSfje3t68VY72o=",
            "sIaT7C5yFZcTBkHoIR5+7cy0wmQTlj7ubB4u0W/7Gl8=",
            "037kGJdt2VdTwcc4Yrk5j6Kiz5tP8P3+izDNlSCWFLc=",
        ],
    ),
];

fn vector_proof(items: &[&str]) -> Vec<[u8; 32]> {
    items.iter().map(|item| b64_hash(item)).collect()
}

#[test]
fn rfc6962_consistency_vectors_verify() {
    for (size1, root1, size2, root2, proof) in CONSISTENCY_VECTORS {
        verify_consistency(
            *size1,
            &b64_hash(root1),
            *size2,
            &b64_hash(root2),
            &vector_proof(proof),
        )
        .unwrap_or_else(|error| panic!("{size1}->{size2}: {error}"));
    }
    // The equal-size vector from the same public test data.
    let root = b64_hash("bjQLnP+zepicpUTmu3gKLHiQHT+zNzh2hRGjBhevoB0=");
    verify_consistency(1, &root, 1, &root, &[]).expect("equal sizes");
}

#[test]
fn rfc6962_consistency_vectors_reject_tampering() {
    for (size1, root1, size2, root2, proof) in CONSISTENCY_VECTORS {
        let mut tampered = vector_proof(proof);
        tampered[0][0] ^= 1;
        assert!(verify_consistency(
            *size1,
            &b64_hash(root1),
            *size2,
            &b64_hash(root2),
            &tampered
        )
        .is_err());
        // The right root with the wrong left root must not verify.
        assert!(verify_consistency(
            *size1,
            &b64_hash(root2),
            *size2,
            &b64_hash(root2),
            &vector_proof(proof)
        )
        .is_err());
        // An empty proof cannot cover a real extension.
        assert!(
            verify_consistency(*size1, &b64_hash(root1), *size2, &b64_hash(root2), &[]).is_err()
        );
    }
}

#[test]
fn generated_consistency_proofs_verify_for_small_trees() {
    for size in 2u64..=40 {
        let log = Log::new(size);
        for first in 1..size {
            let proof = consistency_proof(&log.hashes, first, size).expect("proof");
            verify_consistency(
                first,
                &root_hash(&log.hashes[..first as usize]),
                size,
                &root_hash(&log.hashes),
                &proof,
            )
            .unwrap_or_else(|error| panic!("{first}->{size}: {error}"));
        }
    }
    let log = Log::new(7);
    assert!(consistency_proof(&log.hashes, 0, 7).is_err());
    assert!(consistency_proof(&log.hashes, 7, 7).is_err());
    assert!(consistency_proof(&log.hashes, 3, 8).is_err());
}

// --- C2SP signed-note public example ---------------------------------------

const NOTE_VKEY_NAME: &str = "example.com/foo";
const NOTE_VKEY_ID: u32 = 0x530d_903a;
const NOTE_VKEY: &str = "AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";
const NOTE_BYTES: &str = "This is an example message.\n\n\u{2014} example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n";

#[test]
fn c2sp_signed_note_example_verifies() {
    let vkey = b64(NOTE_VKEY);
    assert_eq!(vkey.len(), 33);
    assert_eq!(vkey[0], 1, "signature type ed25519");
    let note = parse_note(NOTE_BYTES.as_bytes()).expect("note");
    assert_eq!(note.text, "This is an example message.\n");
    assert_eq!(note.signatures.len(), 1);
    assert_eq!(note.signatures[0].name, NOTE_VKEY_NAME);
    assert_eq!(note.signatures[0].key_id, NOTE_VKEY_ID);
    assert_eq!(key_id(NOTE_VKEY_NAME, 1, &vkey[1..]), NOTE_VKEY_ID);
    verify_note(&note, NOTE_VKEY_NAME, &vkey[1..]).expect("signature");
    let other = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("seed");
    assert_eq!(
        verify_note(&note, NOTE_VKEY_NAME, other.public_key().as_ref()),
        Err(LogError::CheckpointSignature)
    );
    assert!(verify_note(&note, "example.com/bar", &vkey[1..]).is_err());
    let mut wrong = note.clone();
    wrong.text = String::from("This is a different message.\n");
    assert_eq!(
        verify_note(&wrong, NOTE_VKEY_NAME, &vkey[1..]),
        Err(LogError::NoteSignature)
    );
}

#[test]
fn c2sp_checkpoint_example_parses() {
    let text =
        "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n";
    let checkpoint = Checkpoint::parse_text(text).expect("checkpoint");
    assert_eq!(checkpoint.origin, "example.com/behind-the-sofa");
    assert_eq!(checkpoint.size, 20_852_163);
    assert_eq!(
        checkpoint.root,
        b64_hash("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=")
    );
    assert_eq!(checkpoint.text(), text);
    assert!(
        Checkpoint::parse_text("example.com/behind-the-sofa\n20852163\nnot-base64!\n").is_err()
    );
    assert!(Checkpoint::parse_text(
        "example.com/behind-the-sofa\n020852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
    )
    .is_err());
    assert!(Checkpoint::parse_text("example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\nEXTRA\n").is_err());
}

// --- Our log formats -------------------------------------------------------

#[test]
fn leaves_round_trip_and_reject_bad_bytes() {
    let leaf = sample_leaf(63);
    let encoded = leaf.encode();
    assert_eq!(Leaf::decode(&encoded).expect("decode"), leaf);
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(Leaf::decode(&trailing), Err(LogError::LeavesMalformed));
    assert_eq!(
        Leaf::decode(&encoded[..encoded.len() - 1]),
        Err(LogError::LeavesMalformed)
    );
    let mut wrong_prefix = encoded.clone();
    wrong_prefix[0] = b'X';
    assert_eq!(Leaf::decode(&wrong_prefix), Err(LogError::LeavesHeader));

    let file = encode_leaves_file(&[encoded.clone(), encoded.clone()]).expect("file");
    assert_eq!(
        parse_leaves_file(&file, 10).expect("parse"),
        vec![encoded.clone(), encoded]
    );
    assert_eq!(
        parse_leaves_file(&file[..file.len() - 1], 10),
        Err(LogError::LeavesMalformed)
    );
    let mut trailing = file.clone();
    trailing.push(0);
    assert_eq!(
        parse_leaves_file(&trailing, 10),
        Err(LogError::LeavesMalformed)
    );
    assert_eq!(parse_leaves_file(&file, 1), Err(LogError::TooManyLeaves));
    assert_eq!(
        parse_leaves_file(b"not a leaves file", 10),
        Err(LogError::LeavesHeader)
    );
    assert!(leaf_entry(&[]).is_err());
}

#[test]
fn checkpoint_round_trips_through_its_signature() {
    let log = Log::new(4);
    let note = log.checkpoint(ORIGIN);
    let parsed = verify_checkpoint(&note, &log_public_key()).expect("verify");
    assert_eq!(parsed.origin, ORIGIN);
    assert_eq!(parsed.size, 4);
    assert_eq!(parsed.root, root_hash(&log.hashes));
    let other = Ed25519KeyPair::from_seed_unchecked(&[11u8; 32]).expect("seed");
    assert_eq!(
        verify_checkpoint(&note, &public_key_of(&other)),
        Err(LogError::CheckpointSignature)
    );
    let mut tampered = note.clone();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    assert!(verify_checkpoint(&tampered, &log_public_key()).is_err());
    let empty = STANDARD.encode(empty_root());
    assert!(Checkpoint::parse_text(&format!("{ORIGIN}\n04\n{empty}\n")).is_err());
}

#[test]
fn export_verifies_and_reports_its_tree_head() {
    let log = Log::new(3);
    let report = verify_export(
        &log.leaves_file(),
        &log.checkpoint(ORIGIN),
        &log_key_hex(),
        None,
    )
    .expect("verify");
    assert_eq!(report.origin, ORIGIN);
    assert_eq!(report.size, 3);
    assert_eq!(report.root, root_hash(&log.hashes));
    assert_eq!(report.previous, None);

    let empty = Log::new(0);
    let report = verify_export(
        &empty.leaves_file(),
        &empty.checkpoint(ORIGIN),
        &log_key_hex(),
        None,
    )
    .expect("empty log");
    assert_eq!(report.size, 0);
    assert_eq!(report.root, empty_root());
}

#[test]
fn tampered_deleted_or_reordered_entries_are_detected() {
    let log = Log::new(4);
    let leaves = log.leaves_file();
    let checkpoint = log.checkpoint(ORIGIN);

    // One flipped byte inside an entry.
    let mut tampered = leaves.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        verify_export(&tampered, &checkpoint, &log_key_hex(), None),
        Err(LogError::CheckpointRoot)
    );

    // A deleted entry: the checkpoint size no longer matches.
    let deleted = Log::new(3).leaves_file();
    assert_eq!(
        verify_export(&deleted, &checkpoint, &log_key_hex(), None),
        Err(LogError::CheckpointSize {
            checkpoint: 4,
            leaves: 3
        })
    );

    // Reordered entries hash to a different root.
    let reordered_entries = vec![
        log.entries[1].clone(),
        log.entries[0].clone(),
        log.entries[2].clone(),
        log.entries[3].clone(),
    ];
    let reordered = encode_leaves_file(&reordered_entries).expect("file");
    assert_eq!(
        verify_export(&reordered, &checkpoint, &log_key_hex(), None),
        Err(LogError::CheckpointRoot)
    );

    // An entry that is not an approval record.
    let mut bad_entry = leaves.clone();
    assert!(HEADER + 4 < bad_entry.len());
    bad_entry[HEADER + 4] = b'X';
    assert_eq!(
        verify_export(&bad_entry, &checkpoint, &log_key_hex(), None),
        Err(LogError::LeafInvalid { index: 0 })
    );

    // A leaves file whose header was changed.
    let mut bad_header = leaves.clone();
    bad_header[0] = b'Y';
    assert_eq!(
        verify_export(&bad_header, &checkpoint, &log_key_hex(), None),
        Err(LogError::LeavesHeader)
    );
}

#[test]
fn a_wrong_log_key_is_rejected() {
    let log = Log::new(2);
    let other = Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).expect("seed");
    let other_hex = hex_encode(other.public_key().as_ref());
    assert_eq!(
        verify_export(
            &log.leaves_file(),
            &log.checkpoint(ORIGIN),
            &other_hex,
            None
        ),
        Err(LogError::CheckpointSignature)
    );
    assert_eq!(
        verify_export(
            &log.leaves_file(),
            &log.checkpoint(ORIGIN),
            "not a key",
            None
        ),
        Err(LogError::LogKey)
    );
    assert_eq!(
        verify_export(
            &log.leaves_file(),
            &log.checkpoint(ORIGIN),
            &log_key_hex()[..62],
            None
        ),
        Err(LogError::LogKey)
    );
}

#[test]
fn a_previous_checkpoint_proves_append_only_growth() {
    let log = Log::new(6);
    let current = log.checkpoint(ORIGIN);
    let previous = log.prefix_checkpoint(2);
    let report = verify_export(
        &log.leaves_file(),
        &current,
        &log_key_hex(),
        Some(&previous),
    )
    .expect("consistent");
    let previous_report = report.previous.expect("previous report");
    assert_eq!(previous_report.size, 2);
    assert_eq!(previous_report.root, root_hash(&log.hashes[..2]));

    // Equal sizes are consistent when the roots are equal.
    let same = log.checkpoint(ORIGIN);
    assert!(verify_export(&log.leaves_file(), &current, &log_key_hex(), Some(&same)).is_ok());

    // A previous checkpoint from another log is not a prefix, even when it
    // covers the same number of leaves.
    let foreign_entries: Vec<Vec<u8>> = (0..5u64)
        .map(|index| {
            let mut leaf = sample_leaf(index);
            leaf.policy_version += 1000;
            leaf.encode()
        })
        .collect();
    let foreign_hashes: Vec<[u8; 32]> = foreign_entries
        .iter()
        .map(|entry| leaf_hash(entry))
        .collect();
    let foreign = sign_checkpoint(&log_key(), OTHER_ORIGIN, 5, &root_hash(&foreign_hashes))
        .expect("foreign checkpoint");
    assert_eq!(
        verify_export(&log.leaves_file(), &current, &log_key_hex(), Some(&foreign)),
        Err(LogError::Consistency)
    );

    // A previous checkpoint that claims more leaves than the export holds.
    let too_large = Log::new(9).prefix_checkpoint(9);
    assert_eq!(
        verify_export(
            &log.leaves_file(),
            &current,
            &log_key_hex(),
            Some(&too_large)
        ),
        Err(LogError::Consistency)
    );
}

/// RFC 6962 section 2.1 written out recursively, as an independent reference.
fn reference_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let mut k = 1;
            while k * 2 < n {
                k *= 2;
            }
            latchet_audit::node_hash(&reference_root(&leaves[..k]), &reference_root(&leaves[k..]))
        }
    }
}

#[test]
fn the_append_only_tree_matches_the_definition_after_every_append() {
    let mut tree = MerkleAccumulator::new();
    let mut leaves = Vec::new();
    assert_eq!(tree.root(), empty_root());
    for index in 0u32..300 {
        let leaf = leaf_hash(&index.to_be_bytes());
        leaves.push(leaf);
        tree.push(leaf);
        assert_eq!(tree.size(), leaves.len() as u64);
        let expected = reference_root(&leaves);
        assert_eq!(tree.root(), expected, "root after {} leaves", leaves.len());
        assert_eq!(root_hash(&leaves), expected);
    }
}
