//! Cross-language Rust/Go security test vector verification for network lock codecs
//! and policy parsing.
//!
//! Reads the shared JSON vectors at `bindings/go/internal/wire/testdata/lock_vectors.json`
//! and verifies every binary codec, signature, chain check, policy document parse rule,
//! and local policy evaluation against `latchet-proto` and `latchet-core::lock::verify`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use latchet_core::lock::{sha256_hex, verify};
use latchet_proto::b64;
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::limits::{MAX_LOCK_GRANT_BYTES, MAX_LOCK_MEMBER_BYTES, MAX_LOCK_POLICY_OBJECT};
use latchet_proto::lock::{
    local_allow_out_with, verify_chain, verify_grant, verify_member, verify_policy, ChainCheck,
    ChainStatus, Grant, MemberDeclaration, SignedPolicy, GRANT_ID_LEN,
};
use latchet_proto::policy::{NodeIdent, PolicyDocument};
use serde::Deserialize;

#[derive(Deserialize)]
struct LockVectorFile {
    grants: Vec<GrantVector>,
    members: Vec<MemberVector>,
    policies: Vec<PolicyVector>,
    chains: Vec<ChainVector>,
    policy_docs: Vec<PolicyDocVector>,
    policy_eval: Vec<PolicyEvalVector>,
}

#[derive(Deserialize)]
struct GrantVector {
    name: String,
    network_key_hex: String,
    encoded_b64: String,
    want_decode: bool,
    want_verify: bool,
}

#[derive(Deserialize)]
struct MemberVector {
    name: String,
    grant_pub_hex: String,
    grant_id_hex: String,
    encoded_b64: String,
    want_decode: bool,
    want_verify: bool,
}

#[derive(Deserialize)]
struct PolicyVector {
    name: String,
    network_key_hex: String,
    encoded_b64: String,
    sign_sha256_hex: String,
    want_decode: bool,
    want_verify: bool,
}

#[derive(Deserialize)]
struct ChainVector {
    name: String,
    network_key_hex: String,
    grant_b64: String,
    member_b64: String,
    now: u64,
    #[serde(default)]
    revoked_grants_hex: Option<Vec<String>>,
    #[serde(default)]
    revoked_nodes_hex: Option<Vec<String>>,
    revoked_before: u64,
    want_valid: bool,
}

#[derive(Deserialize)]
struct PolicyDocVector {
    name: String,
    document_json: String,
    want_valid: bool,
}

#[derive(Deserialize)]
struct PolicyEvalPeer {
    key_hex: String,
    name: String,
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct PolicyEvalVector {
    name: String,
    document_json: String,
    self_name: String,
    self_tags: Vec<String>,
    peers: Vec<PolicyEvalPeer>,
    poisoned: Vec<String>,
    want_allow_out: BTreeMap<String, Vec<String>>,
}

fn parse_node_id(hex_str: &str) -> NodeId {
    let bytes = hex::decode(hex_str).expect("valid hex node id");
    let arr: [u8; 32] = bytes.try_into().expect("32-byte node id");
    NodeId::from_bytes(arr)
}

fn parse_grant_id(hex_str: &str) -> [u8; GRANT_ID_LEN] {
    let bytes = hex::decode(hex_str).expect("valid hex grant id");
    bytes.try_into().expect("16-byte grant id")
}

#[test]
fn shared_lock_vectors_match_go() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vector_path = manifest_dir
        .join("..")
        .join("..")
        .join("bindings/go/internal/wire/testdata/lock_vectors.json");
    let raw = std::fs::read_to_string(&vector_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", vector_path.display()));
    let vec: LockVectorFile = serde_json::from_str(&raw).expect("valid vector json");

    // 1. Grant vectors.
    for gv in &vec.grants {
        let bytes = b64::decode(&gv.encoded_b64, MAX_LOCK_GRANT_BYTES).expect("valid b64");
        let decoded = Grant::decode_signed(&bytes);
        assert_eq!(decoded.is_ok(), gv.want_decode, "grant {}", gv.name);
        if let Ok((grant, sig)) = decoded {
            let nk = parse_node_id(&gv.network_key_hex);
            assert_eq!(
                verify_grant(&grant, &sig, &nk, verify),
                gv.want_verify,
                "grant verify {}",
                gv.name
            );
        }
    }

    // 2. Member vectors.
    for mv in &vec.members {
        let bytes = b64::decode(&mv.encoded_b64, MAX_LOCK_MEMBER_BYTES).expect("valid b64");
        let decoded = MemberDeclaration::decode_signed(&bytes);
        assert_eq!(decoded.is_ok(), mv.want_decode, "member {}", mv.name);
        if let Ok((member, sig)) = decoded {
            let gp = parse_node_id(&mv.grant_pub_hex);
            let gid = parse_grant_id(&mv.grant_id_hex);
            let grant = Grant {
                id: gid,
                tags: vec![],
                ephemeral: false,
                admit_until: None,
                max_members: 1,
                grant_pub: gp,
                policy_version: 1,
                name: None,
            };
            assert_eq!(
                verify_member(&member, &sig, &grant, verify),
                mv.want_verify,
                "member verify {}",
                mv.name
            );
        }
    }

    // 3. Policy vectors.
    for pv in &vec.policies {
        let bytes = b64::decode(&pv.encoded_b64, MAX_LOCK_POLICY_OBJECT).expect("valid b64");
        assert!(bytes.len() <= MAX_LOCK_POLICY_OBJECT);
        let decoded = SignedPolicy::decode_signed(&bytes);
        assert_eq!(decoded.is_ok(), pv.want_decode, "policy {}", pv.name);
        if let Ok((policy, sig)) = decoded {
            assert_eq!(
                sha256_hex(&policy.sign_bytes()),
                pv.sign_sha256_hex,
                "policy sha256 {}",
                pv.name
            );
            let nk = parse_node_id(&pv.network_key_hex);
            assert_eq!(
                verify_policy(&policy, &sig, &nk, verify),
                pv.want_verify,
                "policy verify {}",
                pv.name
            );
        }
    }

    // 4. Chain vectors.
    for cv in &vec.chains {
        let nk = parse_node_id(&cv.network_key_hex);
        let g_bytes = b64::decode(&cv.grant_b64, MAX_LOCK_GRANT_BYTES).expect("grant b64");
        let m_bytes = b64::decode(&cv.member_b64, MAX_LOCK_MEMBER_BYTES).expect("member b64");
        let (grant, grant_sig) = Grant::decode_signed(&g_bytes).expect("valid grant");
        let (member, member_sig) =
            MemberDeclaration::decode_signed(&m_bytes).expect("valid member");
        let rev_grants: Vec<[u8; GRANT_ID_LEN]> = cv
            .revoked_grants_hex
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|h| parse_grant_id(h))
            .collect();
        let rev_nodes: Vec<NodeId> = cv
            .revoked_nodes_hex
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|h| parse_node_id(h))
            .collect();
        let status = verify_chain(
            &ChainCheck {
                grant: &grant,
                grant_signature: &grant_sig,
                member: &member,
                member_signature: &member_sig,
                network_key: &nk,
                now: cv.now,
                revoked_grants: &rev_grants,
                revoked_nodes: &rev_nodes,
                revoked_before: cv.revoked_before,
            },
            verify,
        );
        assert_eq!(
            matches!(status, ChainStatus::Valid(_)),
            cv.want_valid,
            "chain {}",
            cv.name
        );
    }

    // 5. Policy document parse vectors.
    for dv in &vec.policy_docs {
        let parsed = PolicyDocument::parse_json(dv.document_json.as_bytes());
        assert_eq!(parsed.is_ok(), dv.want_valid, "policy_doc {}", dv.name);
    }

    // 6. Local policy evaluation vectors.
    for ev in &vec.policy_eval {
        let doc =
            PolicyDocument::parse_json(ev.document_json.as_bytes()).expect("valid policy doc");
        let self_name = NodeName::parse(&ev.self_name).expect("self name");
        let self_tags: Vec<Tag> = ev
            .self_tags
            .iter()
            .map(|t| Tag::parse(t).expect("tag"))
            .collect();
        let self_ident = NodeIdent {
            name: &self_name,
            tags: &self_tags,
        };
        let poisoned: BTreeSet<NodeName> = ev
            .poisoned
            .iter()
            .map(|n| NodeName::parse(n).expect("poisoned name"))
            .collect();
        let parsed_peers: Vec<(NodeId, NodeName, Vec<Tag>)> = ev
            .peers
            .iter()
            .map(|p| {
                (
                    parse_node_id(&p.key_hex),
                    NodeName::parse(&p.name).expect("peer name"),
                    p.tags.iter().map(|t| Tag::parse(t).expect("tag")).collect(),
                )
            })
            .collect();
        let peer_idents: Vec<(NodeId, NodeIdent<'_>)> = parsed_peers
            .iter()
            .map(|(k, name, tags)| (*k, NodeIdent { name, tags }))
            .collect();
        let table = local_allow_out_with(&doc, &self_ident, peer_idents, &poisoned);
        assert_eq!(
            table.len(),
            ev.want_allow_out.len(),
            "policy_eval {}",
            ev.name
        );
        for (k_hex, want_ports) in &ev.want_allow_out {
            let key = parse_node_id(k_hex);
            let got_ports: Vec<String> = table
                .get(&key)
                .expect("peer present")
                .as_slice()
                .iter()
                .map(|p| p.to_string())
                .collect();
            assert_eq!(
                &got_ports, want_ports,
                "policy_eval {} peer {}",
                ev.name, k_hex
            );
        }
    }
}
