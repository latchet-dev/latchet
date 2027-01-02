// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The server side of the network lock.
//!
//! A locked network keeps its trust root outside the server: the network key's
//! private half is written to an operator file at init and never enters this
//! process. What the server holds is the public half, the signed policy the
//! operator applied, and each member's verified proof chain. Everything here
//! exists only when the network was initialised with `--lock`.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use ring::signature::KeyPair;
use serde::{Deserialize, Serialize};

use latchet_core::sys::write_atomic_private;
use latchet_proto::control::RegisterLock;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
use latchet_proto::lock::{
    self, ChainCheck, ChainStatus, Grant, LockError, NetworkKeyProof, SignedPolicy, GRANT_ID_LEN,
    SIGNATURE_LEN,
};

use crate::keys::KeyError;

/// Creates the key pair of a locked network and writes both halves.
///
/// The private half goes to the operator's file only; the caller then builds
/// the state from the returned public half and proof, and this process keeps
/// nothing else. The proof ties the key to the network id so an operator can
/// tell which network a key file belongs to.
pub fn generate_network_key(network: NetworkId, private_out: &Path) -> Result<NodeId, ErrorObject> {
    let rng = ring::rand::SystemRandom::new();
    let document = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| key_error("The network key could not be generated."))?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(document.as_ref())
        .map_err(|_| key_error("The network key could not be parsed after generation."))?;
    let public = public_key_of(&pair);
    // Private key: the operator's file, exactly the PKCS#8 document. Nothing
    // else is written into it, so it can be used with any PKCS#8 tool.
    if let Some(parent) = private_out.parent() {
        fs::create_dir_all(parent).map_err(|error| io_error("create", private_out, error))?;
    }
    write_atomic_private(private_out, document.as_ref())
        .map_err(|error| io_error("write", private_out, error))?;
    // The proof goes next to the key, not inside it: it lets an operator tell
    // which network a key file belongs to without touching the data directory.
    let proof = NetworkKeyProof { network };
    let signature = pair.sign(&proof.sign_bytes());
    let mut signature_bytes = [0u8; SIGNATURE_LEN];
    signature_bytes.copy_from_slice(signature.as_ref());
    let proof_path = proof_path(private_out);
    write_atomic_private(&proof_path, &proof.encode_signed(&signature_bytes))
        .map_err(|error| io_error("write", &proof_path, error))?;
    Ok(public)
}

/// The file the network key proof is written to, next to the key file.
pub fn proof_path(key_file: &Path) -> std::path::PathBuf {
    let mut name = key_file.as_os_str().to_os_string();
    name.push(".proof");
    std::path::PathBuf::from(name)
}

/// A fresh admission grant and the key material a locked token needs.
pub struct NewGrant {
    /// Public half of the exact key that signed this grant.
    pub network_key: NodeId,
    /// The grant to put in a join key record.
    pub grant: Grant,
    /// The network-key signature over it.
    pub grant_signature: [u8; SIGNATURE_LEN],
    /// The admission key's PKCS#8 document; it goes into the token only.
    pub admission_key: Vec<u8>,
}

/// Creates an admission key and the network-key-signed grant over it.
///
/// The admission private half never leaves the caller: the operator's tooling
/// writes it into the join key, and the server stores only the signed grant.
/// A `name` fixes the one name the grant admits, which turns the name into
/// something the network key signed instead of something the key holder chose.
pub fn new_grant(
    network_key_file: &Path,
    tags: Vec<Tag>,
    ephemeral: bool,
    admit_until: Option<u64>,
    max_members: u16,
    policy_version: u64,
    name: Option<NodeName>,
) -> Result<NewGrant, ErrorObject> {
    if max_members == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A grant must permit at least one member.",
        ));
    }
    if policy_version == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A grant needs the signed-policy version it was issued at.",
        )
        .with_hint(
            "Read the current policy version from the control plane and sign the grant at it.",
        ));
    }
    use ring::rand::SecureRandom;
    let rng = ring::rand::SystemRandom::new();
    let document = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| key_error("The admission key could not be generated."))?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(document.as_ref())
        .map_err(|_| key_error("The admission key could not be parsed after generation."))?;
    let mut id = [0u8; GRANT_ID_LEN];
    rng.fill(&mut id)
        .map_err(|_| key_error("The grant id could not be generated."))?;
    let mut tags = tags;
    tags.sort();
    tags.dedup();
    let grant = Grant {
        id,
        tags,
        ephemeral,
        admit_until,
        max_members,
        grant_pub: public_key_of(&pair),
        policy_version,
        name,
    };
    let (network_key, grant_signature) = with_key(network_key_file, |pair| {
        (
            public_key_of(pair),
            signature_to_array(&pair.sign(&grant.sign_bytes())),
        )
    })?;
    Ok(NewGrant {
        network_key,
        grant,
        grant_signature,
        admission_key: document.as_ref().to_vec(),
    })
}

/// The grant id carried by a base64url signed grant.
pub fn grant_id(encoded: &str) -> Result<[u8; GRANT_ID_LEN], ErrorObject> {
    let bytes = latchet_proto::b64::decode(encoded, latchet_proto::limits::MAX_LOCK_GRANT_BYTES)
        .map_err(|_| corrupt_lock())?;
    let (grant, _) = Grant::decode_signed(&bytes).map_err(|_| corrupt_lock())?;
    Ok(grant.id)
}

/// Loads a network key pair from an operator file and returns the public half.
///
/// The admin tooling uses this to sign grants and policies on the operator's
/// machine; the server itself never calls it.
pub fn load_network_key_public(path: &Path) -> Result<NodeId, ErrorObject> {
    let bytes = fs::read(path).map_err(|error| io_error("read", path, error))?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| bad_key(path))?;
    Ok(public_key_of(&pair))
}

/// Signs a grant with the network key from an operator file.
pub fn sign_grant(path: &Path, grant: &Grant) -> Result<[u8; SIGNATURE_LEN], ErrorObject> {
    with_key(path, |pair| {
        signature_to_array(&pair.sign(&grant.sign_bytes()))
    })
}

/// Signs the policy with the network key from an operator file.
pub fn sign_policy(path: &Path, policy: &SignedPolicy) -> Result<[u8; SIGNATURE_LEN], ErrorObject> {
    with_key(path, |pair| {
        signature_to_array(&pair.sign(&policy.sign_bytes()))
    })
}

/// Holds the signing lock across review, confirmation, and signing.
pub struct PolicySigner {
    key: ring::signature::Ed25519KeyPair,
    path: std::path::PathBuf,
    state: SignerState,
    _guard: File,
}

#[derive(Serialize, Deserialize)]
struct SignerState {
    active: String,
    latest: String,
}

fn signer_path(key: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = key.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

/// Saves the initial trusted policy next to the key on the operator machine.
pub(crate) fn init_policy_signer(key_file: &Path, initial: &str) -> Result<(), ErrorObject> {
    write_signer_state(
        &signer_path(key_file, ".policy"),
        &SignerState {
            active: initial.into(),
            latest: initial.into(),
        },
    )
}

fn write_signer_state(path: &Path, state: &SignerState) -> Result<(), ErrorObject> {
    let bytes = serde_json::to_vec(state).map_err(|_| corrupt_lock())?;
    write_atomic_private(path, &bytes).map_err(|error| io_error("write", path, error))
}

fn signer_state_error() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::StateCorrupt,
        "The operator's policy signing state is missing or invalid.",
    )
    .with_hint("Restore the current policy signing state next to the network key.")
}

/// The exact policy and local comparison shown before signing.
pub struct PolicyReview {
    policy: SignedPolicy,
    active: String,
    /// SHA-256 of the canonical bytes that will be signed.
    pub digest: String,
    /// Locally computed changes presented to the operator.
    pub changes: serde_json::Value,
}

impl PolicySigner {
    /// Opens the issuer state without allowing another process to allocate a version.
    pub fn open(key_file: &Path) -> Result<Self, ErrorObject> {
        let guard_path = signer_path(key_file, ".policy.lock");
        let guard = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&guard_path)
            .map_err(|error| io_error("open", &guard_path, error))?;
        match guard.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(ErrorObject::new(
                    ErrorCode::AlreadyRunning,
                    "Another operator is reviewing a policy with this key.",
                )
                .with_hint("Finish the other review and try again."));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(io_error("lock", &guard_path, error))
            }
        }
        let path = signer_path(key_file, ".policy");
        let bytes = fs::read(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                signer_state_error()
            } else {
                io_error("read", &path, error)
            }
        })?;
        let state = serde_json::from_slice(&bytes).map_err(|_| signer_state_error())?;
        let bytes = fs::read(key_file).map_err(|error| io_error("read", key_file, error))?;
        let key =
            ring::signature::Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| bad_key(key_file))?;
        Ok(Self {
            key,
            path,
            state,
            _guard: guard,
        })
    }

    fn verified(&self, encoded: &str) -> Result<SignedPolicy, ErrorObject> {
        let bytes =
            latchet_proto::b64::decode(encoded, latchet_proto::limits::MAX_LOCK_POLICY_OBJECT)
                .map_err(|_| signer_state_error())?;
        let (policy, signature) =
            SignedPolicy::decode_signed(&bytes).map_err(|_| signer_state_error())?;
        if !lock::verify_policy(&policy, &signature, &public_key_of(&self.key), verify) {
            return Err(signer_state_error());
        }
        Ok(policy)
    }

    /// Takes the server's policy as the active one when it is an older one this
    /// key signed, as after a restored backup. The nodes already hold the newer
    /// one, so signing has to go on above it.
    pub fn accept_restored(&mut self, active: &str) -> Result<(), ErrorObject> {
        let latest = self.verified(&self.state.latest)?;
        if self
            .verified(active)
            .is_ok_and(|policy| policy.version < latest.version)
        {
            self.state.active = active.to_owned();
        }
        Ok(())
    }

    /// Allocates a candidate version and computes changes from the locally signed policy.
    pub fn review(
        &self,
        active_digest: &str,
        mut policy: SignedPolicy,
        body_digest: &str,
    ) -> Result<PolicyReview, ErrorObject> {
        let latest = self.verified(&self.state.latest)?;
        let saved_active = self.verified(&self.state.active)?;
        let (active, current) = if active_digest == crate::state::sha256_hex(&latest.sign_bytes()) {
            (&self.state.latest, &latest)
        } else if active_digest == crate::state::sha256_hex(&saved_active.sign_bytes()) {
            (&self.state.active, &saved_active)
        } else {
            return Err(ErrorObject::new(
                ErrorCode::InvalidRequest,
                "The active policy does not match the operator's signing state.",
            )
            .with_hint("Use the signing state that last signed a policy for this network."));
        };
        if current.version > latest.version
            || crate::state::sha256_hex(&policy.policy_bytes) != body_digest
        {
            return Err(ErrorObject::new(
                ErrorCode::InvalidRequest,
                "The policy body digest does not match the proposal.",
            )
            .with_hint("Fetch the proposal again before signing."));
        }
        // What was once signed as revoked stays revoked, also when the server
        // was restored to a time before it heard of it.
        policy.revoked_grants.extend(&latest.revoked_grants);
        policy.revoked_grants.sort_unstable();
        policy.revoked_grants.dedup();
        if policy.revoked_before <= latest.revoked_before {
            policy.revoked_before = latest.revoked_before;
            policy.revoked_nodes.extend(&latest.revoked_nodes);
            policy.revoked_nodes.sort_unstable();
            policy.revoked_nodes.dedup();
        }
        policy.version = latest.version;
        if policy != latest || current.version == latest.version {
            policy.version = latest
                .version
                .checked_add(1)
                .ok_or_else(signer_state_error)?;
        }
        let sign_bytes = policy.sign_bytes();
        let mut encoded = sign_bytes.clone();
        encoded.extend_from_slice(&[0; SIGNATURE_LEN]);
        SignedPolicy::decode_signed(&encoded).map_err(|_| corrupt_lock())?;
        let changes = serde_json::json!({
            "version": policy.version,
            "active": policy_changes(current, &policy)?,
            "last_signed": if current != &latest { Some(policy_changes(&latest, &policy)?) } else { None },
        });
        Ok(PolicyReview {
            policy,
            active: active.clone(),
            digest: crate::state::sha256_hex(&sign_bytes),
            changes,
        })
    }

    /// Signs only the reviewed object and saves its version before releasing the signature.
    pub fn sign(
        self,
        review: PolicyReview,
        approved_digest: &str,
    ) -> Result<(String, File), ErrorObject> {
        let bytes = review.policy.sign_bytes();
        if crate::state::sha256_hex(&bytes) != approved_digest {
            return Err(ErrorObject::from_code(ErrorCode::ConfirmationRequired));
        }
        let signature = signature_to_array(&self.key.sign(&bytes));
        let encoded = encode_signed_policy(&review.policy, &signature)?;
        let state = SignerState {
            active: review.active,
            latest: encoded.clone(),
        };
        write_signer_state(&self.path, &state)?;
        Ok((encoded, self._guard))
    }
}

fn policy_changes(
    before: &SignedPolicy,
    after: &SignedPolicy,
) -> Result<serde_json::Value, ErrorObject> {
    fn difference<T: PartialEq + Serialize>(before: &[T], after: &[T]) -> serde_json::Value {
        serde_json::json!({
            "added": after.iter().filter(|item| !before.contains(item)).collect::<Vec<_>>(),
            "removed": before.iter().filter(|item| !after.contains(item)).collect::<Vec<_>>(),
        })
    }
    let old = before.policy().map_err(|_| corrupt_lock())?;
    let new = after.policy().map_err(|_| corrupt_lock())?;
    Ok(serde_json::json!({
        "from_version": before.version,
        "rules": difference(&old.rules, &new.rules),
        "routes": difference(&old.routes, &new.routes),
        "ingress": difference(&old.endpoints, &new.endpoints),
        "revoked_grants": difference(
            &before.revoked_grants.iter().map(hex::encode).collect::<Vec<_>>(),
            &after.revoked_grants.iter().map(hex::encode).collect::<Vec<_>>(),
        ),
        "revoked_nodes": difference(&before.revoked_nodes, &after.revoked_nodes),
        "not_after": after.not_after,
        "revoked_before": after.revoked_before,
    }))
}

/// Verifies a signature with ring's ed25519 implementation.
///
/// One closure, used by the server and offered to the node side through the
/// protocol crate, so both ends run the same verification primitive.
pub fn verify(message: &[u8], signature: &[u8], public: &[u8]) -> bool {
    use ring::signature::UnparsedPublicKey;
    let key = UnparsedPublicKey::new(&ring::signature::ED25519, public);
    key.verify(message, signature).is_ok()
}

fn with_key<T>(
    path: &Path,
    action: impl FnOnce(&ring::signature::Ed25519KeyPair) -> T,
) -> Result<T, ErrorObject> {
    let bytes = fs::read(path).map_err(|error| io_error("read", path, error))?;
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| bad_key(path))?;
    Ok(action(&pair))
}

/// The public key of an ed25519 key pair as a node key.
fn public_key_of(pair: &ring::signature::Ed25519KeyPair) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(pair.public_key().as_ref());
    NodeId::from_bytes(bytes)
}

fn signature_to_array(signature: &ring::signature::Signature) -> [u8; SIGNATURE_LEN] {
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(signature.as_ref());
    out
}

/// The lock state a locked network persists.
///
/// Everything here is public data: the network key's public half, the current
/// signed policy and each member's proof. The private half of nothing is ever
/// stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockState {
    /// The public half of the network key.
    pub network_key: NodeId,
    /// The signed policy currently in force, base64url of the whole object.
    pub signed_policy: String,
    /// The proof chain of every member, keyed by node id.
    pub members: Vec<MemberProof>,
    /// Grants revoked by the operator but not yet part of a signed policy.
    ///
    /// Revoking a key or removing a node under a lock is only final once the
    /// operator applies a signed policy that lists it; until then the server
    /// also refuses to admit the grant or node, and the next signed policy must
    /// carry these entries.
    pub revoked_grants: Vec<[u8; GRANT_ID_LEN]>,
    /// Nodes revoked by the operator but not yet part of a signed policy.
    pub revoked_nodes: Vec<NodeId>,
    /// Proofs whose signatures this process already checked.
    #[serde(skip)]
    pub checked: CheckedSignatures,
}

/// Remembers which proofs carry good signatures.
///
/// A registration counts every member its grant admitted, and checking their
/// signatures again each time would let one node keep the server busy. Only the
/// signatures are remembered: expiry and revocation are checked on every use.
/// Copies of the state share it, because a good signature stays good.
#[derive(Debug, Clone, Default)]
pub struct CheckedSignatures(Arc<Mutex<HashSet<[u8; 32]>>>);

/// Not part of what the state says, so it never makes two states differ.
impl PartialEq for CheckedSignatures {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for CheckedSignatures {}

impl CheckedSignatures {
    /// Twice the members a network can have, so a full network fits.
    const MAX: usize = 2 * crate::state::MAX_NODES;

    /// Whether `proof` carries good signatures under `network_key`; `check`
    /// runs only when that is not known yet.
    fn check(
        &self,
        network_key: &NodeId,
        proof: &RegisterLock,
        check: impl FnOnce() -> bool,
    ) -> bool {
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        digest.update(network_key.as_bytes());
        digest.update(&(proof.grant.len() as u64).to_be_bytes());
        digest.update(proof.grant.as_bytes());
        digest.update(proof.member.as_bytes());
        let mut id = [0u8; 32];
        id.copy_from_slice(digest.finish().as_ref());
        if self.lock().contains(&id) {
            return true;
        }
        if !check() {
            return false;
        }
        let mut known = self.lock();
        if known.len() >= Self::MAX {
            known.clear();
        }
        known.insert(id);
        true
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<[u8; 32]>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub use latchet_control::netmap::MemberProof;

impl LockState {
    pub(crate) fn netmap_material(&self) -> latchet_control::netmap::LockMaterial<'_> {
        latchet_control::netmap::LockMaterial {
            network_key: self.network_key,
            signed_policy: &self.signed_policy,
            members: &self.members,
            revoked_grants: &self.revoked_grants,
            revoked_nodes: &self.revoked_nodes,
        }
    }

    /// The signed policy currently in force, after checking its signature.
    ///
    /// Every path that reads the policy goes through here, so a state file that
    /// was edited behind the server's back cannot widen a locked network: the
    /// signature check fails and the server refuses to start or to serve a map.
    pub fn verified_policy(&self) -> Result<SignedPolicy, ErrorObject> {
        let (policy, signature) = self.decode_policy()?;
        if !lock::verify_policy(&policy, &signature, &self.network_key, verify) {
            return Err(corrupt_lock());
        }
        Ok(policy)
    }

    /// The version of the signed policy currently in force.
    pub fn policy_version(&self) -> Result<u64, ErrorObject> {
        Ok(self.verified_policy()?.version)
    }

    /// The revocation lists a newly signed policy must carry: everything the
    /// current signed policy revoked plus everything the operator revoked since.
    pub fn pending_revocations(
        &self,
    ) -> Result<(Vec<[u8; GRANT_ID_LEN]>, Vec<NodeId>), ErrorObject> {
        let policy = self.verified_policy()?;
        Ok(self.revocations_with_pending(&policy))
    }

    fn revocations_with_pending(
        &self,
        policy: &SignedPolicy,
    ) -> (Vec<[u8; GRANT_ID_LEN]>, Vec<NodeId>) {
        let mut grants = policy.revoked_grants.clone();
        grants.extend_from_slice(&self.revoked_grants);
        grants.sort();
        grants.dedup();
        let mut nodes = policy.revoked_nodes.clone();
        nodes.extend_from_slice(&self.revoked_nodes);
        nodes.sort();
        nodes.dedup();
        (grants, nodes)
    }

    /// Records that an operator revoked one grant or node outside a policy.
    pub fn revoke_grant(&mut self, grant: [u8; GRANT_ID_LEN]) {
        self.revoked_grants.push(grant);
        self.revoked_grants.sort();
        self.revoked_grants.dedup();
    }

    /// Records that an operator removed one node outside a policy.
    pub fn revoke_node(&mut self, node: NodeId) {
        self.revoked_nodes.push(node);
        self.revoked_nodes.sort();
        self.revoked_nodes.dedup();
    }

    /// Checks and decodes the chain a joining node sends.
    pub fn verify_proof(
        &self,
        proof: &crate::lock::RegisterLock,
        node: NodeId,
        now: u64,
    ) -> Result<VerifiedMemberData, ErrorObject> {
        let policy = self.verified_policy()?;
        let (revoked_grants, revoked_nodes) = self.revocations_with_pending(&policy);
        let verified = self.verify_one(
            proof,
            node,
            now,
            &revoked_grants,
            &revoked_nodes,
            policy.revoked_before,
        )?;
        let mut members = vec![(verified.grant_id, node, verified.max_members)];
        for stored in self.members.iter().filter(|stored| stored.node != node) {
            if grant_id(&stored.grant)? != verified.grant_id {
                continue;
            }
            let proof = RegisterLock {
                grant: stored.grant.clone(),
                member: stored.member.clone(),
            };
            if let Ok(other) = self.verify_one(
                &proof,
                stored.node,
                now,
                &revoked_grants,
                &revoked_nodes,
                policy.revoked_before,
            ) {
                members.push((other.grant_id, stored.node, other.max_members));
            }
        }
        if lock::overcommitted_grants(members).contains(&verified.grant_id) {
            return Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid));
        }
        Ok(verified)
    }

    fn verify_one(
        &self,
        proof: &RegisterLock,
        node: NodeId,
        now: u64,
        revoked_grants: &[[u8; GRANT_ID_LEN]],
        revoked_nodes: &[NodeId],
        revoked_before: u64,
    ) -> Result<VerifiedMemberData, ErrorObject> {
        let (grant, grant_signature, member, member_signature) = proof.decode()?;
        if member.node_key != node {
            return Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid));
        }
        let check = ChainCheck {
            grant: &grant,
            grant_signature: &grant_signature,
            member: &member,
            member_signature: &member_signature,
            network_key: &self.network_key,
            now,
            revoked_grants,
            revoked_nodes,
            revoked_before,
        };
        let signed = self.checked.check(&self.network_key, proof, || {
            lock::verify_grant(&grant, &grant_signature, &self.network_key, verify)
                && lock::verify_member(&member, &member_signature, &grant, verify)
        });
        if !signed {
            return Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid));
        }
        match lock::check_chain_claims(&check) {
            ChainStatus::Valid(data) => Ok(VerifiedMemberData {
                name: data.name,
                fixed_name: grant.name.is_some(),
                grant_id: data.grant_id,
                tags: data.tags,
                ephemeral: data.ephemeral,
                member_until: data.member_until,
                admit_until: grant.admit_until,
                max_members: data.max_members,
            }),
            ChainStatus::Invalid => Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid)),
        }
    }

    /// The proof chain stored for one member, when it joined.
    pub fn member(&self, node: NodeId) -> Option<&MemberProof> {
        self.members.iter().find(|proof| proof.node == node)
    }

    /// Decodes a signed policy object a caller offers, after verification.
    pub fn verified_policy_bytes(&self, encoded: &str) -> Result<SignedPolicy, ErrorObject> {
        let bytes =
            latchet_proto::b64::decode(encoded, latchet_proto::limits::MAX_LOCK_POLICY_OBJECT)
                .map_err(|_| corrupt_lock())?;
        let (policy, signature) =
            SignedPolicy::decode_signed(&bytes).map_err(|_| corrupt_lock())?;
        if !lock::verify_policy(&policy, &signature, &self.network_key, verify) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The signed policy does not verify under the network key.",
            )
            .with_hint("Sign the proposal with the same network key file the network was initialised with."));
        }
        Ok(policy)
    }

    /// Decodes the signed policy object with its signature.
    pub fn decode_policy(&self) -> Result<(SignedPolicy, [u8; SIGNATURE_LEN]), ErrorObject> {
        let bytes = latchet_proto::b64::decode(
            &self.signed_policy,
            latchet_proto::limits::MAX_LOCK_POLICY_OBJECT,
        )
        .map_err(|_| corrupt_lock())?;
        SignedPolicy::decode_signed(&bytes).map_err(|_| corrupt_lock())
    }

    /// The grant ids the current policy revoked, sorted.
    pub fn revoked_grants(&self) -> Vec<[u8; GRANT_ID_LEN]> {
        self.decode_policy()
            .map(|(policy, _)| policy.revoked_grants)
            .unwrap_or_default()
    }

    /// The node keys the current policy revoked, sorted.
    pub fn revoked_nodes(&self) -> Vec<NodeId> {
        self.decode_policy()
            .map(|(policy, _)| policy.revoked_nodes)
            .unwrap_or_default()
    }

    /// Verifies one member's stored chain against the network key.
    pub fn verify_member(&self, node: NodeId, now: u64) -> Result<VerifiedMemberData, ErrorObject> {
        let proof = self
            .member(node)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::JoinSecretInvalid))?;
        let proof = RegisterLock {
            grant: proof.grant.clone(),
            member: proof.member.clone(),
        };
        self.verify_proof(&proof, node, now)
    }
}

/// What a verified member's grant says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMemberData {
    /// The name the member declaration signed.
    pub name: latchet_proto::identity::NodeName,
    /// Whether the grant itself names it, rather than the holder of the grant.
    pub fixed_name: bool,
    /// The grant that admitted the node.
    pub grant_id: [u8; GRANT_ID_LEN],
    /// The grant's tags; in a locked network these are the node's tags.
    pub tags: Vec<Tag>,
    /// Whether the grant described an ephemeral node.
    pub ephemeral: bool,
    /// The last second excluded from admission.
    pub admit_until: Option<u64>,
    /// The member declaration's session deadline.
    pub member_until: Option<u64>,
    max_members: u16,
}

/// Builds the base64 text of a signed policy for storage and the map.
pub fn encode_signed_policy(
    policy: &SignedPolicy,
    signature: &[u8; SIGNATURE_LEN],
) -> Result<String, ErrorObject> {
    let bytes = policy
        .encode_signed(signature)
        .map_err(|_error: LockError| corrupt_lock())?;
    Ok(latchet_proto::b64::encode(&bytes))
}

fn corrupt_lock() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::StateCorrupt,
        "The network lock state is not readable.",
    )
    .with_hint(
        "The stored lock objects failed to decode. Restore the data directory from backup, or re-initialise the network.",
    )
}

fn bad_key(path: &Path) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("{} is not a network key file.", path.display()),
    )
    .with_hint(
        "Pass the file written by init --lock --network-key-out, not the data directory's public key.",
    )
}

fn io_error(what: &str, path: &Path, error: std::io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not {what} {}: {error}.", path.display()),
    )
}

fn key_error(message: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, message.to_owned())
}

impl From<KeyError> for ErrorObject {
    fn from(error: KeyError) -> Self {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("A key operation failed: {error}."),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn directory(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "latchet-lock-{name}-{}-{}",
            std::process::id(),
            crate::state::unix_now()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create");
        path
    }

    fn key_file(dir: &Path) -> PathBuf {
        dir.join("network.key")
    }

    #[test]
    fn a_generated_key_never_leaves_its_private_bytes_in_the_data_dir() {
        let dir = directory("generate");
        let network = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network");
        let public = generate_network_key(network, &key_file(&dir)).expect("generate");
        // The private file is exactly the PKCS#8 document; the proof lives next
        // to it and verifies under the public half.
        let bytes = fs::read(key_file(&dir)).expect("read");
        assert!(bytes.len() >= 48);
        let proof_file = proof_path(&key_file(&dir));
        let proof_bytes = fs::read(&proof_file).expect("proof file");
        let (proof, signature) = NetworkKeyProof::decode_signed(&proof_bytes).expect("proof");
        assert_eq!(proof.network, network);
        assert!(verify(&proof.sign_bytes(), &signature, public.as_bytes()));
        // Loading the public half from the file gives the same key, and the key
        // file never carries the proof's bytes.
        assert_eq!(load_network_key_public(&key_file(&dir)).unwrap(), public);
        assert!(!bytes
            .windows(proof_bytes.len())
            .any(|window| window == proof_bytes));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_review_binds_changes_and_persists_assigned_versions() {
        let dir = directory("policy-review");
        let path = key_file(&dir);
        let network = NetworkId::from_bytes([3; 16]);
        let public = generate_network_key(network, &path).unwrap();
        let initial = SignedPolicy {
            version: 1,
            policy_bytes: br#"{"rules":[],"tests":[],"endpoints":[]}"#.to_vec(),
            revoked_grants: Vec::new(),
            revoked_nodes: Vec::new(),
            not_after: None,
            revoked_before: 0,
        };
        let encoded =
            encode_signed_policy(&initial, &sign_policy(&path, &initial).unwrap()).unwrap();
        init_policy_signer(&path, &encoded).unwrap();
        let active = crate::state::sha256_hex(&initial.sign_bytes());
        let proposed = SignedPolicy {
            policy_bytes: br#"{"rules":[{"src":["tag:app"],"dst":["tag:svc"],"ports":["tcp:8080"]}],"tests":[],"endpoints":[]}"#.to_vec(),
            revoked_nodes: vec![NodeId::from_bytes([1; 32])],
            ..initial.clone()
        };
        let body = crate::state::sha256_hex(&proposed.policy_bytes);
        let signer = PolicySigner::open(&path).unwrap();
        assert!(PolicySigner::open(&path).is_err());
        assert!(signer
            .review(&active, proposed.clone(), "wrong digest")
            .is_err());
        let review = signer.review(&active, proposed.clone(), &body).unwrap();
        assert_eq!(
            review.changes["active"]["rules"]["added"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            review.changes["active"]["revoked_nodes"]["added"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let approved = review.digest.clone();

        let mut changed = proposed.clone();
        changed.revoked_nodes.push(NodeId::from_bytes([2; 32]));
        let changed_review = signer.review(&active, changed.clone(), &body).unwrap();
        assert_eq!(
            signer.sign(changed_review, &approved).err().unwrap().code,
            ErrorCode::ConfirmationRequired
        );

        let signer = PolicySigner::open(&path).unwrap();
        let review = signer.review(&active, proposed.clone(), &body).unwrap();
        let (encoded, guard) = signer.sign(review, &approved).unwrap();
        let bytes =
            latchet_proto::b64::decode(&encoded, latchet_proto::limits::MAX_LOCK_POLICY_OBJECT)
                .unwrap();
        let (signed, signature) = SignedPolicy::decode_signed(&bytes).unwrap();
        assert!(lock::verify_policy(&signed, &signature, &public, verify));
        assert_eq!(signed.version, 2);
        assert!(PolicySigner::open(&path).is_err());
        drop(guard);

        let signer = PolicySigner::open(&path).unwrap();
        assert_eq!(
            signer.review(&active, proposed, &body).unwrap().digest,
            approved
        );
        let review = signer.review(&active, changed, &body).unwrap();
        assert_eq!(review.changes["version"], 3);
        assert_ne!(review.digest, approved);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restored_server_can_be_signed_for_again() {
        let dir = directory("signer-restored");
        let path = key_file(&dir);
        let network = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network");
        generate_network_key(network, &path).expect("generate");
        let initial = SignedPolicy {
            version: 1,
            policy_bytes: br#"{"rules":[],"tests":[],"endpoints":[]}"#.to_vec(),
            revoked_grants: Vec::new(),
            revoked_nodes: Vec::new(),
            not_after: None,
            revoked_before: 0,
        };
        let restored =
            encode_signed_policy(&initial, &sign_policy(&path, &initial).unwrap()).unwrap();
        init_policy_signer(&path, &restored).unwrap();
        let body = crate::state::sha256_hex(&initial.policy_bytes);
        let mut digest = crate::state::sha256_hex(&initial.sign_bytes());
        let removed = NodeId::from_bytes([1; 32]);
        // Two later policies, the first of which removes a node.
        for revoked_nodes in [vec![removed], vec![removed, NodeId::from_bytes([2; 32])]] {
            let signer = PolicySigner::open(&path).unwrap();
            let next = SignedPolicy {
                revoked_nodes,
                ..initial.clone()
            };
            let review = signer.review(&digest, next, &body).unwrap();
            digest = review.digest.clone();
            signer.sign(review, &digest).unwrap();
        }

        let mut signer = PolicySigner::open(&path).unwrap();
        signer.accept_restored(&restored).unwrap();
        let old = crate::state::sha256_hex(&initial.sign_bytes());
        let next = SignedPolicy {
            not_after: Some(u64::from(u32::MAX)),
            ..initial
        };
        let review = signer.review(&old, next, &body).unwrap();
        assert_eq!(review.policy.version, 4);
        assert_eq!(review.policy.revoked_nodes.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_grant_with_a_fixed_name_signs_and_verifies() {
        let dir = directory("fixed-name");
        let network = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network");
        let public = generate_network_key(network, &key_file(&dir)).expect("generate");
        let new_grant = new_grant(
            &key_file(&dir),
            vec![Tag::parse("svc").expect("tag")],
            false,
            None,
            1,
            1,
            Some(NodeName::parse("db").expect("name")),
        )
        .expect("grant");
        assert_eq!(new_grant.network_key, public);
        assert_eq!(
            new_grant.grant.name.as_ref().map(NodeName::as_str),
            Some("db")
        );
        assert!(verify(
            &new_grant.grant.sign_bytes(),
            &new_grant.grant_signature,
            public.as_bytes()
        ));
        // The signed object decodes back to the same grant, fixed name and all.
        let bytes = new_grant.grant.encode_signed(&new_grant.grant_signature);
        let (decoded, _) = Grant::decode_signed(&bytes).expect("decode");
        assert_eq!(decoded, new_grant.grant);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grants_and_policies_sign_and_verify_through_the_operator_file() {
        let dir = directory("sign");
        let network = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network");
        let public = generate_network_key(network, &key_file(&dir)).expect("generate");
        let grant = Grant {
            id: [3; GRANT_ID_LEN],
            tags: vec![Tag::parse("agent").expect("tag")],
            ephemeral: false,
            admit_until: Some(1_900_000_000),
            max_members: 1,
            grant_pub: NodeId::from_slice(&[0x22; 32]).expect("key"),
            policy_version: 1,
            name: None,
        };
        let signature = sign_grant(&key_file(&dir), &grant).expect("sign");
        assert!(verify(&grant.sign_bytes(), &signature, public.as_bytes()));
        // A wrong key fails.
        assert!(!verify(&grant.sign_bytes(), &signature, &[0x99; 32]));

        let policy = SignedPolicy {
            version: 1,
            policy_bytes: br#"{"rules":[],"tests":[],"endpoints":[]}"#.to_vec(),
            revoked_grants: vec![],
            revoked_nodes: vec![],
            not_after: None,
            revoked_before: 0,
        };
        let signature = sign_policy(&key_file(&dir), &policy).expect("sign");
        assert!(verify(&policy.sign_bytes(), &signature, public.as_bytes()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_member_is_checked_once_but_revocation_and_expiry_always() {
        use latchet_proto::lock::MemberDeclaration;
        let pair = |seed: u8| {
            ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("key")
        };
        let sign = |key: &ring::signature::Ed25519KeyPair, message: &[u8]| {
            signature_to_array(&key.sign(message))
        };
        let (network, admission) = (pair(1), pair(2));
        let grant = Grant {
            id: [3; GRANT_ID_LEN],
            tags: vec![Tag::parse("agent").expect("tag")],
            ephemeral: false,
            admit_until: None,
            max_members: 8,
            grant_pub: public_key_of(&admission),
            policy_version: 1,
            name: None,
        };
        let policy = SignedPolicy {
            version: 1,
            policy_bytes: br#"{"rules":[],"tests":[],"endpoints":[]}"#.to_vec(),
            revoked_grants: vec![],
            revoked_nodes: vec![],
            not_after: None,
            revoked_before: 0,
        };
        let proof = |seed: u8, signer: &ring::signature::Ed25519KeyPair| {
            let member = MemberDeclaration {
                node_key: public_key_of(&pair(seed)),
                name: NodeName::parse(&format!("node{seed}")).expect("name"),
                grant_id: grant.id,
                issued_at: 100,
                member_until: Some(1000),
            };
            RegisterLock::new(
                &grant.encode_signed(&sign(&network, &grant.sign_bytes())),
                &member.encode_signed(&sign(signer, &member.sign_bytes())),
            )
        };
        let node = |seed: u8| public_key_of(&pair(seed));
        let mut state = LockState {
            network_key: public_key_of(&network),
            signed_policy: encode_signed_policy(&policy, &sign(&network, &policy.sign_bytes()))
                .expect("policy"),
            members: (10..13)
                .map(|seed| {
                    let proof = proof(seed, &admission);
                    MemberProof {
                        node: node(seed),
                        grant: proof.grant,
                        member: proof.member,
                    }
                })
                .collect(),
            revoked_grants: Vec::new(),
            revoked_nodes: Vec::new(),
            checked: CheckedSignatures::default(),
        };

        state.verify_member(node(10), 200).expect("valid");
        assert_eq!(state.checked.lock().len(), 3);
        let known = |proof: &RegisterLock| {
            let mut ran = false;
            state.checked.check(&state.network_key, proof, || {
                ran = true;
                false
            });
            !ran
        };
        assert!(known(&proof(11, &admission)));

        // A bad signature is refused every time and never remembered.
        let forged = proof(13, &pair(9));
        for _ in 0..2 {
            assert!(state.verify_proof(&forged, node(13), 200).is_err());
        }
        assert!(!known(&forged));

        // A remembered signature does not outlive its deadline or a revocation.
        assert!(state.verify_member(node(10), 1000).is_err());
        state.revoke_node(node(10));
        assert!(state.verify_member(node(10), 200).is_err());
        state.verify_member(node(11), 200).expect("still valid");
    }
}
