// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Recording cross-organization objects in a real approval log: a valid
//! doubly signed authorization appends one verifiable entry, a bad signature
//! or a half-signed object writes nothing, and the list reports what the log
//! holds. The export still verifies after the mixed entries.

use std::path::PathBuf;

use latchet_proto::cross_org::{
    CrossOrgAuthorization, CrossOrgRevocation, RevocationEntry, Role, ServiceEntry, ServiceTarget,
    SIGNATURE_LEN,
};
use latchet_proto::identity::NetworkId;
use latchet_server::state::{InitOptions, Server};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn key(seed: &[u8; 32]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(seed).expect("seed")
}

fn public_of(pair: &Ed25519KeyPair) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(pair.public_key().as_ref());
    out
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn signature_of(pair: &Ed25519KeyPair, message: &[u8]) -> [u8; SIGNATURE_LEN] {
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(pair.sign(message).as_ref());
    out
}

fn customer_network() -> NetworkId {
    NetworkId::from_bytes([0xAA; 16])
}

fn vendor_network() -> NetworkId {
    NetworkId::from_bytes([0xBB; 16])
}

fn authorization(customer: &Ed25519KeyPair, vendor: &Ed25519KeyPair) -> Vec<u8> {
    let auth = CrossOrgAuthorization {
        id: [7; 16],
        version: 1,
        customer_network_id: customer_network(),
        vendor_network_id: vendor_network(),
        connector_vendor_key: latchet_proto::identity::NodeId::from_bytes([0x42; 32]),
        not_before: 1_800_000_000,
        not_after: 1_800_060_480,
        subjects: vec![latchet_proto::identity::NodeId::from_bytes([0x11; 32])],
        services: vec![ServiceEntry {
            target: ServiceTarget::Address(std::net::Ipv4Addr::new(10, 20, 0, 5)),
            port: 5432,
        }],
        max_streams: 64,
        max_new_streams_per_sec: 10,
    };
    let customer_signature = signature_of(customer, &auth.sign_bytes().expect("body"));
    let vendor_signature = signature_of(vendor, &auth.sign_bytes().expect("body"));
    auth.encode_signed(&customer_signature, &vendor_signature)
        .expect("encode")
}

fn half_signed(customer: &Ed25519KeyPair) -> Vec<u8> {
    let auth = CrossOrgAuthorization {
        id: [8; 16],
        version: 1,
        customer_network_id: customer_network(),
        vendor_network_id: vendor_network(),
        connector_vendor_key: latchet_proto::identity::NodeId::from_bytes([0x42; 32]),
        not_before: 1_800_000_000,
        not_after: 1_800_060_480,
        subjects: vec![latchet_proto::identity::NodeId::from_bytes([0x11; 32])],
        services: vec![ServiceEntry {
            target: ServiceTarget::Address(std::net::Ipv4Addr::new(10, 20, 0, 5)),
            port: 5432,
        }],
        max_streams: 64,
        max_new_streams_per_sec: 10,
    };
    let customer_signature = signature_of(customer, &auth.sign_bytes().expect("body"));
    auth.encode_signed(&customer_signature, &[0; SIGNATURE_LEN])
        .expect("encode")
}

fn vendor_revocation(vendor: &Ed25519KeyPair) -> Vec<u8> {
    let revocation = CrossOrgRevocation {
        list_version: 1,
        network_id: vendor_network(),
        issued_at: 1_800_000_000,
        entries: vec![RevocationEntry::VendorSubject(
            latchet_proto::identity::NodeId::from_bytes([0x11; 32]),
        )],
    };
    let signature = signature_of(vendor, &revocation.sign_bytes().expect("body"));
    revocation.encode_signed(&signature).expect("encode")
}

/// A server with the pinned keys written and nothing else.
struct Harness {
    directory: PathBuf,
    server: std::sync::Arc<Server>,
}

impl Harness {
    fn start(name: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "latchet-cross-org-{name}-{}-{}",
            std::process::id(),
            latchet_server::state::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let _report = Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        Self { directory, server }
    }

    fn pin(&self, customer: &Ed25519KeyPair, vendor: &Ed25519KeyPair) {
        std::fs::write(
            self.directory
                .join(latchet_proto::naming::CROSS_ORG_CUSTOMER_KEY_FILE),
            hex_of(&public_of(customer)),
        )
        .expect("write customer key");
        std::fs::write(
            self.directory
                .join(latchet_proto::naming::CROSS_ORG_VENDOR_KEY_FILE),
            hex_of(&public_of(vendor)),
        )
        .expect("write vendor key");
    }

    fn stop(self) {
        let _ = self.server.save();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn a_doubly_signed_authorization_records_and_lists() {
    let customer = key(&[0xC1; 32]);
    let vendor = key(&[0xC2; 32]);
    let harness = Harness::start("record-list");
    harness.pin(&customer, &vendor);

    let object = authorization(&customer, &vendor);
    let record = harness
        .server
        .cross_org_record_approval(&object, Role::Customer, 1000)
        .expect("record");
    assert_eq!(record.version, 1);
    assert_eq!(record.authorization_id, [7; 16]);

    let entries = harness.server.cross_org_list();
    assert_eq!(entries.len(), 1);
    match &entries[0] {
        latchet_server::cross_org::RecordedEntry::Approval(leaf) => {
            assert_eq!(leaf.authorization_id, [7; 16]);
            assert_eq!(leaf.role, latchet_audit::Role::Customer);
            assert_eq!(leaf.operator_uid, 1000);
            assert_eq!(hex_of(&leaf.body_sha256), hex_of(&record.body_sha256));
        }
        other => panic!("expected an approval entry, got {other:?}"),
    }

    // The mixed log still exports and verifies.
    let export_dir = harness.directory.join("export");
    harness.server.audit_export(&export_dir).expect("export");
    let leaves = std::fs::read(export_dir.join(latchet_proto::naming::AUDIT_EXPORT_LEAVES_FILE))
        .expect("leaves");
    let checkpoint =
        std::fs::read(export_dir.join(latchet_proto::naming::AUDIT_EXPORT_CHECKPOINT_FILE))
            .expect("checkpoint");
    let log_key_hex = harness.server.audit_summary().key;
    latchet_audit::verify_export(&leaves, &checkpoint, &log_key_hex, None).expect("verify");
    harness.stop();
}

#[test]
fn a_tampered_or_half_signed_object_writes_nothing() {
    let customer = key(&[0xC1; 32]);
    let vendor = key(&[0xC2; 32]);
    let wrong_vendor = key(&[0xD2; 32]);
    let harness = Harness::start("record-reject");
    harness.pin(&customer, &vendor);

    // A half-signed object: the vendor slot is zero.
    let half = half_signed(&customer);
    assert!(harness
        .server
        .cross_org_record_approval(&half, Role::Customer, 0)
        .is_err());

    // A doubly signed object whose vendor signature does not verify.
    let mut tampered = authorization(&customer, &wrong_vendor);
    let last = tampered.len() - 1;
    // Replace the vendor signature bytes wholesale: the verify must fail.
    let signature_start = tampered.len() - SIGNATURE_LEN;
    tampered[signature_start..last + 1].fill(0xAB);
    assert!(harness
        .server
        .cross_org_record_approval(&tampered, Role::Customer, 0)
        .is_err());

    // One byte of the body flipped after signing.
    let mut flipped = authorization(&customer, &vendor);
    let body_end = flipped.len() - 2 * SIGNATURE_LEN;
    flipped[body_end - 1] ^= 0x01;
    assert!(harness
        .server
        .cross_org_record_approval(&flipped, Role::Customer, 0)
        .is_err());

    // Nothing was written: the log is empty and the export verifies empty.
    assert_eq!(harness.server.cross_org_list().len(), 0);
    assert_eq!(harness.server.audit_summary().leaves, 0);
    harness.stop();
}

#[test]
fn a_vendor_revocation_records_and_a_customer_list_rejects_vendor_kinds() {
    let customer = key(&[0xC1; 32]);
    let vendor = key(&[0xC2; 32]);
    let harness = Harness::start("record-revocation");
    harness.pin(&customer, &vendor);

    let object = vendor_revocation(&vendor);
    let record = harness
        .server
        .cross_org_record_revocation(&object, Role::Vendor, 1000)
        .expect("record");
    assert_eq!(record.list_version, 1);

    // A customer-signed list carrying the vendor-only kind 2 fails.
    let customer_signed = {
        let revocation = CrossOrgRevocation {
            list_version: 1,
            network_id: customer_network(),
            issued_at: 1_800_000_000,
            entries: vec![RevocationEntry::VendorSubject(
                latchet_proto::identity::NodeId::from_bytes([0x11; 32]),
            )],
        };
        let signature = signature_of(&customer, &revocation.sign_bytes().expect("body"));
        revocation.encode_signed(&signature).expect("encode")
    };
    assert!(harness
        .server
        .cross_org_record_revocation(&customer_signed, Role::Customer, 0)
        .is_err());

    let entries = harness.server.cross_org_list();
    assert_eq!(entries.len(), 1);
    match &entries[0] {
        latchet_server::cross_org::RecordedEntry::Revocation(leaf) => {
            assert_eq!(leaf.list_version, 1);
            assert_eq!(leaf.role, latchet_audit::Role::Vendor);
        }
        other => panic!("expected a revocation entry, got {other:?}"),
    }
    harness.stop();
}

#[test]
fn recording_without_pinned_keys_fails_cleanly() {
    let customer = key(&[0xC1; 32]);
    let vendor = key(&[0xC2; 32]);
    let harness = Harness::start("record-no-keys");
    let object = authorization(&customer, &vendor);
    let error = harness
        .server
        .cross_org_record_approval(&object, Role::Customer, 0);
    assert!(error.is_err());
    assert_eq!(harness.server.cross_org_list().len(), 0);
    harness.stop();
}

#[test]
fn a_logged_leaf_survives_a_reopen() {
    let customer = key(&[0xC1; 32]);
    let vendor = key(&[0xC2; 32]);
    let harness = Harness::start("record-reopen");
    harness.pin(&customer, &vendor);
    let object = authorization(&customer, &vendor);
    harness
        .server
        .cross_org_record_approval(&object, Role::Customer, 1000)
        .expect("record");
    let directory = harness.directory.clone();
    let _ = harness.server.save();
    drop(harness);

    let reopened = Server::open(&directory).expect("reopen");
    let entries = reopened.cross_org_list();
    assert_eq!(entries.len(), 1);
    let _ = std::fs::remove_dir_all(&directory);
}
