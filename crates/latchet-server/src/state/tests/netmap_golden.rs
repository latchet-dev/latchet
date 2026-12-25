// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors

use super::*;
use latchet_proto::lock::{Grant, MemberDeclaration, SignedPolicy};
use ring::signature::{Ed25519KeyPair, KeyPair};

fn sign(key: &Ed25519KeyPair, bytes: &[u8]) -> [u8; 64] {
    key.sign(bytes).as_ref().try_into().expect("signature")
}

fn public(key: &Ed25519KeyPair) -> NodeId {
    NodeId::from_slice(key.public_key().as_ref()).expect("public key")
}

#[test]
fn full_and_delta_wire_bytes_for_each_node() {
    const NOW: u64 = 1_800_000_000;
    const POLICY: &[u8] = br#"{"rules":[{"src":["tag:client"],"dst":["tag:api"],"ports":["tcp:8080","udp:5353"]}],"tests":[],"endpoints":[]}"#;
    let network_key = Ed25519KeyPair::from_seed_unchecked(&[90; 32]).expect("network key");
    let admission_key = Ed25519KeyPair::from_seed_unchecked(&[91; 32]).expect("admission key");
    let signed = SignedPolicy {
        version: 1,
        policy_bytes: POLICY.to_vec(),
        revoked_grants: Vec::new(),
        revoked_nodes: Vec::new(),
        not_after: None,
        revoked_before: 0,
    };
    let mut lock = crate::lock::LockState {
        network_key: public(&network_key),
        signed_policy: latchet_proto::b64::encode(
            &signed
                .encode_signed(&sign(&network_key, &signed.sign_bytes()))
                .expect("signed policy"),
        ),
        members: Vec::new(),
        revoked_grants: Vec::new(),
        revoked_nodes: Vec::new(),
        checked: Default::default(),
    };
    let relay_id = RelayId::parse("west").expect("relay id");
    let mut nodes = Vec::new();
    for (number, name, tag) in [
        (1, "web", "client"),
        (2, "api", "api"),
        (3, "plain", "client"),
    ] {
        let mut node = test_node_record([number; 32], name);
        node.tags = vec![Tag::parse(tag).expect("tag")];
        node.home_relay = Some(relay_id.clone());
        node.services = vec![Service {
            proto: latchet_proto::policy::Proto::Tcp,
            port: 8080,
            available: Some(number == 2),
        }];
        let grant = Grant {
            id: [number; latchet_proto::lock::GRANT_ID_LEN],
            tags: node.tags.clone(),
            ephemeral: false,
            admit_until: None,
            max_members: 1,
            grant_pub: public(&admission_key),
            policy_version: 1,
            name: Some(node.name.clone()),
        };
        let member = MemberDeclaration {
            node_key: node.id,
            grant_id: grant.id,
            name: node.name.clone(),
            issued_at: NOW - 1,
            member_until: None,
        };
        lock.members.push(crate::lock::MemberProof {
            node: node.id,
            grant: latchet_proto::b64::encode(
                &grant.encode_signed(&sign(&network_key, &grant.sign_bytes())),
            ),
            member: latchet_proto::b64::encode(
                &member.encode_signed(&sign(&admission_key, &member.sign_bytes())),
            ),
        });
        nodes.push(Arc::new(node));
    }
    let infos = nodes
        .iter()
        .map(|node| NodeInfo::new(node.id, node.name.clone(), node.tags.clone()))
        .collect::<Vec<_>>();
    let compiled = Arc::new(
        policy::compile(
            &PolicyDocument::parse_json(POLICY).expect("policy"),
            &infos,
            NOW,
        )
        .expect("compile"),
    );
    let lock_index = lock_member_index(Some(&lock));
    let snapshot = NetmapSnapshot {
        version: 42,
        index: nodes
            .iter()
            .enumerate()
            .map(|(i, node)| (node.id, i))
            .collect(),
        nodes,
        relays: vec![Relay {
            id: relay_id,
            key: NodeId::from_bytes([16; 32]),
            udp: vec![
                "192.0.2.8:7331".parse().expect("IPv4"),
                "[2001:db8::8]:7331".parse().expect("IPv6"),
            ],
            tcp: Vec::new(),
            region: "west".to_owned(),
            shared: false,
        }],
        network: Network {
            id: NetworkId::from_slice(&[11; 16]).expect("network id"),
            suffix: latchet_proto::naming::DOMAIN_SUFFIX.to_owned(),
        },
        compiled,
        keys: Arc::new(keys::ServerKeys::single(
            keys::ServerKey::from_seed(&[92; 32]).expect("server key"),
        )),
        lock: Some(lock),
        lock_index,
        ticket_lifetime_secs: keys::TICKET_LIFETIME_SECS,
        now: NOW,
        built_at: Instant::now(),
        shared: SharedPeers::new(),
        valid_second: None,
        policy_generation: 1,
        key_switch: None,
        names: Vec::new(),
    };
    let mut bytes = Vec::new();
    for node in &snapshot.nodes {
        let mut log = ChangeLog::new();
        for (base, version, changed, removed) in [
            (40, 41, vec![], vec![]),
            (
                41,
                42,
                vec![NodeId::from_bytes(
                    [if node.id == NodeId::from_bytes([2; 32]) {
                        1
                    } else {
                        2
                    }; 32],
                )],
                vec![NodeId::from_bytes([4; 32])],
            ),
        ] {
            log.record(NetmapChange {
                base,
                base_now: NOW - 1,
                version,
                changed,
                removed,
                full: false,
                now: NOW,
            });
        }
        let full = snapshot.push_full(node.id, true).expect("full map");
        bytes.extend_from_slice(&full.frames[0]);
        let delta = snapshot
            .context()
            .delta_since(node.id, 41, &log, snapshot.ticket_lifetime_secs)
            .expect("delta");
        let push = netmap::try_push_delta(&delta)
            .expect("frame the delta")
            .expect("delta fits");
        bytes.extend_from_slice(&push.frames[0]);
    }
    if std::env::var_os("LATCHET_WRITE_NETMAP_GOLDEN").is_some() {
        fs::write(
            concat!(env!("CARGO_MANIFEST_DIR"), "/test-data/netmap.golden.hex"),
            bytes
                .chunks(64)
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join("\n")
                + "\n",
        )
        .expect("write golden frames");
    } else {
        let expected = include_str!("../../../test-data/netmap.golden.hex")
            .lines()
            .flat_map(|line| hex::decode(line).expect("golden frame hex"))
            .collect::<Vec<_>>();
        assert!(
            bytes == expected,
            "full/delta frames differ from the golden bytes"
        );
    }
}
