//! Wall-clock latency benchmark for `NetworkLock::apply_to_map` on large locked
//! netmaps (5,000-10,000 peers and 1,000-4,096 policy rules).

use std::time::Instant;

use latchet_core::lock::NetworkLock;
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId, NodeName, Tag,
};
use latchet_proto::lock::{Grant, MemberDeclaration, SignedPolicy, GRANT_ID_LEN, SIGNATURE_LEN};
use latchet_proto::names::{node_ip6, NameEntry, NameTarget};
use latchet_proto::netmap::{Netmap, Network, Peer, PeerLock, RelayTicket, SelfNode};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

fn key_pair() -> (Vec<u8>, NodeId) {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("parse");
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(pair.public_key().as_ref());
    (doc.as_ref().to_vec(), NodeId::from_bytes(bytes))
}

fn sign_with(doc: &[u8], msg: &[u8]) -> [u8; SIGNATURE_LEN] {
    let pair = Ed25519KeyPair::from_pkcs8(doc).expect("parse");
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(pair.sign(msg).as_ref());
    out
}

fn build_fixture(peer_count: usize, rule_count: usize) -> (NetworkLock, Netmap, u64) {
    let now = 1_760_000_000u64;
    let (net_doc, net_key) = key_pair();
    let (admit_doc, admit_key) = key_pair();
    let self_key = NodeId::from_bytes([0x03; 32]);
    let self_name = NodeName::parse("self-node").expect("name");

    let self_grant = Grant {
        id: [0x01; GRANT_ID_LEN],
        tags: vec![
            Tag::parse("agent").expect("tag"),
            Tag::parse("api").expect("tag"),
        ],
        ephemeral: false,
        admit_until: None,
        max_members: 1,
        grant_pub: admit_key,
        policy_version: 1,
        name: None,
    };
    let self_grant_sig = sign_with(&net_doc, &self_grant.sign_bytes());
    let token = JoinToken::new_locked(
        ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
        NodeId::from_bytes([0x9f; 32]),
        JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
        latchet_proto::identity::LockMaterial {
            network_key: net_key,
            grant: self_grant,
            grant_signature: self_grant_sig,
            admission_key: admit_doc.clone(),
        },
    );
    let lock = NetworkLock::from_token(&token, self_key, self_name.clone(), now)
        .expect("token")
        .expect("locked");

    let cohorts = 16usize;
    let mut cohort_grants = Vec::with_capacity(cohorts);
    for c in 0..cohorts {
        let grant = Grant {
            id: [(0x10 + c) as u8; GRANT_ID_LEN],
            tags: vec![
                Tag::parse(&format!("svc-s{}", c % 8)).expect("tag"),
                Tag::parse(&format!("tier-{c}")).expect("tag"),
            ],
            ephemeral: false,
            admit_until: None,
            max_members: peer_count as u16,
            grant_pub: admit_key,
            policy_version: 1,
            name: None,
        };
        let sig = sign_with(&net_doc, &grant.sign_bytes());
        let encoded = grant.encode_signed(&sig);
        cohort_grants.push((grant.id, encoded));
    }

    let net_id = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("net");
    let mut peers = Vec::with_capacity(peer_count);
    for i in 0..peer_count {
        let mut raw = [0u8; 32];
        raw[0] = (i >> 8) as u8;
        raw[1] = i as u8;
        raw[2] = 0x55;
        let key = NodeId::from_bytes(raw);
        let name = NodeName::parse(&format!("peer-{i:05}")).expect("name");
        let c = i % cohorts;
        let (grant_id, ref encoded_grant) = cohort_grants[c];
        let member = MemberDeclaration {
            node_key: key,
            grant_id,
            name: name.clone(),
            issued_at: now,
            member_until: None,
        };
        let member_sig = sign_with(&admit_doc, &member.sign_bytes());
        let proof = PeerLock::new(encoded_grant, &member.encode_signed(&member_sig));
        peers.push(Peer {
            ip6: node_ip6(&net_id, &key),
            key,
            name,
            tags: vec![],
            online: true,
            paused: false,
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            allow_out: Default::default(),
            allow_in: Default::default(),
            lock: Some(proof),
            offers: Default::default(),
            shared: false,
        });
    }

    let mut rules = Vec::with_capacity(rule_count);
    for i in 0..rule_count {
        let c = (i / 4) % cohorts;
        let rule = match i % 4 {
            0 => serde_json::json!({
                "src": ["tag:agent"],
                "dst": [format!("tag:tier-{c}"), format!("tag:svc-s{}", c % 8)],
                "ports": [format!("tcp:{}", 8000 + (i % 100))]
            }),
            1 => serde_json::json!({
                "src": [format!("tag:tier-{c}")],
                "dst": ["tag:api"],
                "ports": ["tcp:443"]
            }),
            2 => serde_json::json!({
                "src": [format!("node:peer-{:05}", i % peer_count)],
                "dst": ["node:self-node"],
                "ports": ["tcp:9000"]
            }),
            _ => serde_json::json!({
                "src": ["tag:unrelated"],
                "dst": [format!("tag:tier-{c}")],
                "ports": ["tcp:80"]
            }),
        };
        rules.push(rule);
    }

    let mut endpoints = Vec::with_capacity(16);
    for i in 0..16 {
        endpoints.push(serde_json::json!({
            "name": format!("ep-{i:02}"),
            "gateway": "node:self-node",
            "listen": format!("tcp:{}", 10000 + i),
            "target": format!("node:peer-{i:05}"),
            "port": "tcp:8080",
            "allow_cidrs": ["10.0.0.0/8"],
            "expires_at": null
        }));
    }

    let routes = serde_json::json!([
        {
            "name": "rt-out",
            "via": ["node:peer-00001"],
            "targets": ["10.20.0.0/16"],
            "ports": ["tcp:443"],
            "src": ["tag:agent"]
        },
        {
            "name": "rt-in",
            "via": ["node:self-node"],
            "targets": ["10.30.0.0/16"],
            "ports": ["tcp:443"],
            "src": ["tag:tier-0", "tag:tier-1"]
        }
    ]);

    let doc = serde_json::json!({
        "rules": rules,
        "tests": [],
        "endpoints": endpoints,
        "routes": routes
    });
    let policy_bytes = serde_json::to_vec(&doc).expect("json");
    let signed_policy = SignedPolicy {
        version: 1,
        policy_bytes,
        revoked_grants: vec![],
        revoked_nodes: vec![],
        revoked_before: 0,
        not_after: None,
    };
    let policy_sig = sign_with(&net_doc, &signed_policy.sign_bytes());
    let lock_policy =
        latchet_proto::b64::encode(&signed_policy.encode_signed(&policy_sig).expect("encode"));

    let mut custom_names = Vec::with_capacity(32);
    for i in 0..32 {
        custom_names.push(NameEntry {
            name: format!("ext-{i:02}.example.com"),
            targets: vec![
                NameTarget::Node { key: peers[i].key },
                NameTarget::Node {
                    key: peers[(i + 100) % peer_count].key,
                },
            ],
        });
    }

    let map = Netmap {
        version: 1,
        network: Network {
            id: net_id,
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: self_key,
            name: self_name,
            tags: vec![],
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: node_ip6(&net_id, &self_key),
        },
        peers,
        relays: vec![],
        relay_ticket: RelayTicket::from_raw(
            br#"{"node":"0303030303030303030303030303030303030303030303030303030303030303","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1760003600}"#,
            &[0x44; 64],
        ),
        endpoints: vec![],
        server_time: now,
        server_key_next: None,
        lock_policy: Some(lock_policy),
        names: Some(custom_names),
        multihop_offers: None,
    };

    (lock, map, now)
}

fn run_case(label: &str, peer_count: usize, rule_count: usize, iters: usize) {
    let (mut lock, template, now) = build_fixture(peer_count, rule_count);
    let mut warmup = template.clone();
    lock.apply_to_map(&mut warmup, now).expect("warmup");
    assert_eq!(
        warmup.peers.len(),
        peer_count,
        "all peers should verify and remain in map"
    );

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let mut map = template.clone();
        let start = Instant::now();
        lock.apply_to_map(&mut map, now).expect("apply_to_map");
        samples.push(start.elapsed());
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    println!(
        "{label}: peers={peer_count} rules={rule_count} iters={iters} median={:.3}ms min={:.3}ms max={:.3}ms",
        median.as_secs_f64() * 1000.0,
        samples[0].as_secs_f64() * 1000.0,
        samples[samples.len() - 1].as_secs_f64() * 1000.0,
    );
}

fn main() {
    run_case("5k_peers_1k_rules", 5_000, 1_000, 3);
    run_case("10k_peers_4k_rules", 10_000, 4_096, 1);
}
