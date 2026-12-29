//! The node side of the network lock.
//!
//! A node that joined a locked network pins the network key from its join
//! token and verifies every membership and policy claim the control plane
//! makes. This module holds that verification state: the pinned key, the
//! highest signed-policy version the node has accepted, and the derived
//! per-peer tag set the local policy pass uses instead of the map's tags.
//!
//! An unlocked node has none of this: the node runtime builds this state only
//! when the token carried lock material, and every check below is a no-op
//! without it.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ring::signature::{Ed25519KeyPair, KeyPair};

use latchet_proto::control::RegisterLock;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinToken, NodeId, NodeName, Tag};
use latchet_proto::lock::{self, ChainCheck, ChainStatus, MemberDeclaration, SignedPolicy};
use latchet_proto::netmap::{IngressEndpoint, Netmap};
use latchet_proto::policy::{AllowList, NodeIdent, PolicyDocument, PortSpec, Selector};
use latchet_proto::routes::{RouteIn, RouteOut};
use latchet_proto::sort::{sort, sort_by};

/// File the pinned lock material and the highest accepted policy version are
/// persisted to.
pub const LOCK_STATE_FILE: &str = "lock.json";

/// What a locked node persists about its lock.
///
/// The proof and the pinned network key let a node stay locked across a restart
/// that has no join key to read them from; the policy version is the floor
/// that stops a restart from being rolled back to an older signed policy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LockStateFile {
    /// Whether the identity requires a network lock.
    pub required: bool,
    /// Minimum acceptable signed-policy version.
    pub policy_version: u64,
    /// SHA-256 of the signed policy at the floor, or empty until first binding.
    pub policy_sha256: String,
    /// Revocations accepted under an earlier or current policy.
    pub revoked_grants: Vec<[u8; lock::GRANT_ID_LEN]>,
    /// Node revocations accepted under an earlier or current policy.
    pub revoked_nodes: Vec<NodeId>,
    /// Declarations issued before this time are revoked.
    pub revoked_before: u64,
    /// The pinned network key, base64url-free hex through NodeId's serde form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_key: Option<NodeId>,
    /// base64url of the signed grant the node was admitted by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<String>,
    /// base64url of the node's signed member declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

pub(crate) struct VerifiedJoinGrant<'a>(&'a latchet_proto::identity::LockMaterial);

/// The pinned lock state of a locked node.
pub struct NetworkLock {
    node_key: NodeId,
    network_key: NodeId,
    /// The node's own grant and declaration, sent at registration.
    proof: RegisterLock,
    /// The name this node signed into its member declaration.
    name: NodeName,
    /// The tags of this node's own grant; a locked node's tags are never taken
    /// from the map.
    own_tags: Vec<Tag>,
    own_not_after: Option<u64>,
    policy_not_after: Option<u64>,
    warned_policy_version: Option<u64>,
    /// The highest accepted policy version, persisted when a directory exists.
    policy_version: u64,
    policy_sha256: String,
    revoked_grants: Vec<[u8; lock::GRANT_ID_LEN]>,
    revoked_nodes: Vec<NodeId>,
    revoked_before: u64,
    state_path: Option<PathBuf>,
    // A map must reestablish durable state after an unconfirmed write.
    state_needs_commit: bool,
    /// The verified tags of each peer, from the last verified map.
    verified: BTreeMap<NodeId, VerifiedPeer>,
    poisoned: std::collections::BTreeSet<NodeName>,
    /// Digests of proof chains with verified signatures under this network key.
    verified_cache: HashSet<[u8; 32]>,
    #[cfg(test)]
    peer_sig_verifications: usize,
}

/// How many verified signature pairs one node keeps.
///
/// Sized above `MAX_NETMAP_PEERS` (10,000) so steady-state updates in a
/// maximum-size locked network stay warm without re-verifying Ed25519 chains.
const VERIFIED_CACHE_LIMIT: usize = 16_384;

/// Digest of one peer's proof chain, the cache key for a repeated map.
///
/// The digest covers exactly the two signed objects, so a chain that changed in
/// any way is verified again instead of inheriting an earlier answer.
fn proof_digest(grant: &str, member: &str) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(grant.as_bytes());
    // A separator stops two different splits of the same bytes from colliding.
    context.update(&[0]);
    context.update(member.as_bytes());
    let mut digest = [0u8; 32];
    digest.copy_from_slice(context.finish().as_ref());
    digest
}

/// What a verified peer carries into the local policy pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeer {
    /// Tags from the peer's verified grant; never the map's tags.
    pub tags: Vec<Tag>,
    /// The peer's name, for node selectors.
    pub name: NodeName,
    not_after: Option<u64>,
    grant_id: [u8; lock::GRANT_ID_LEN],
}

/// Why a map was rejected by the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockReject {
    /// The signed policy member is missing from a locked network's map.
    NoPolicy,
    /// The signature failed or the object is malformed.
    BadPolicy,
    /// The version is below the highest already accepted.
    OldPolicy {
        /// The version the map carried.
        offered: u64,
        /// The highest version this node accepted.
        accepted: u64,
    },
    /// The embedded policy document is not valid.
    BadPolicyDocument,
    /// The version is already bound to a different policy.
    PolicyChanged,
    /// The signed policy expired.
    PolicyExpired,
    /// This node no longer has valid signed membership.
    OwnMembershipRevoked,
    /// The offered policy omits a previously accepted revocation.
    MissingRevocations,
    /// The policy could not be saved before activation.
    PersistPolicy(ErrorObject),
    /// The map assigns this node a name other than the one it signed.
    NameMismatch {
        /// The name this node signed into its member declaration.
        signed: NodeName,
        /// The name the map assigned.
        assigned: NodeName,
    },
    /// The local view computed from the signed policy is not a valid map.
    UnusableMap,
    /// The grant in the join key fixes a name other than the node's own.
    GrantNameMismatch {
        /// The name the grant fixes.
        fixed: NodeName,
        /// The name this node would sign into its member declaration.
        requested: NodeName,
    },
}

impl LockReject {
    /// The error object the node reports for this rejection.
    pub fn to_error(&self) -> ErrorObject {
        match self {
            LockReject::NoPolicy => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "A locked network's map arrived without a signed policy.",
            )
            .with_hint(
                "The control plane did not send the signed policy. The last verified policy stays in force.",
            ),
            LockReject::BadPolicy => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "The signed policy failed verification under the pinned network key.",
            )
            .with_hint(
                "The signature check failed or the object is malformed. The last verified policy stays in force.",
            ),
            LockReject::OldPolicy { offered, accepted } => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                format!("The offered policy version {offered} is older than the applied {accepted}."),
            )
            .with_hint(
                "A signed policy may only move forward. The last verified policy stays in force.",
            ),
            LockReject::PolicyChanged => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "The signed policy differs from the policy already accepted at this version.",
            )
            .with_hint("Publish the policy under a new version."),
            LockReject::PolicyExpired => ErrorObject::new(
                ErrorCode::NetmapInvalid, "The signed policy expired.",
            ).with_hint("Publish a newer signed policy to resume new sessions."),
            LockReject::OwnMembershipRevoked => ErrorObject::new(
                ErrorCode::NetmapInvalid, "This node no longer has valid signed membership.",
            ).with_hint("Ask the network operator for a new admission grant."),
            LockReject::MissingRevocations => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "The signed policy omits a previously accepted revocation.",
            )
            .with_hint("Publish a signed policy with all prior revocations."),
            LockReject::PersistPolicy(error) => error.clone(),
            LockReject::UnusableMap => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "The policy's local view is not a valid network map.",
            )
            .with_hint(
                "The signed policy produced a map this node cannot use. The last verified map stays in force.",
            ),
            LockReject::BadPolicyDocument => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                "The signed policy's document is not a valid policy.",
            )
            .with_hint(
                "The signature verified but the document inside is not usable. The last verified policy stays in force.",
            ),
            LockReject::NameMismatch { signed, assigned } => ErrorObject::new(
                ErrorCode::NetmapInvalid,
                format!(
                    "A locked network's map assigns the name {assigned} to a node that signed the name {signed}."
                ),
            )
            .with_hint(
                "The control plane changed the name this node is admitted under. The last verified map stays in force.",
            ),
            LockReject::GrantNameMismatch { fixed, requested } => ErrorObject::new(
                ErrorCode::JoinSecretInvalid,
                format!(
                    "The join key's grant fixes the name {fixed}, but this node would join as {requested}."
                ),
            )
            .with_hint(
                "The grant names the one member it admits. Start the node with --name {fixed}, or ask for a join key whose grant does not fix a name.",
            ),
        }
    }
}

impl NetworkLock {
    /// Builds the lock state from a locked join key.
    ///
    /// The token is the only source of the network key, and it is pinned here:
    /// nothing later in the node's life can change it. This is also the one
    /// moment the admission key is used: it signs the member declaration that
    /// binds this node's key to the grant, and only the signature is kept.
    pub fn from_token(
        token: &JoinToken,
        node_key: NodeId,
        name: NodeName,
        now: u64,
    ) -> Result<Option<Self>, ErrorObject> {
        Self::verify_join_grant(token)?
            .map(|grant| Self::from_verified_grant(grant, node_key, name, now))
            .transpose()
    }

    pub(crate) fn verify_join_grant(
        token: &JoinToken,
    ) -> Result<Option<VerifiedJoinGrant<'_>>, ErrorObject> {
        let Some(material) = token.lock() else {
            return Ok(None);
        };
        if !lock::verify_grant(
            &material.grant,
            &material.grant_signature,
            &material.network_key,
            verify,
        ) {
            return Err(ErrorObject::new(
                ErrorCode::JoinSecretInvalid,
                "The join key's grant failed verification.",
            )
            .with_hint("Ask for a new join key."));
        }
        Ok(Some(VerifiedJoinGrant(material)))
    }

    pub(crate) fn from_verified_grant(
        verified: VerifiedJoinGrant<'_>,
        node_key: NodeId,
        name: NodeName,
        now: u64,
    ) -> Result<Self, ErrorObject> {
        let material = verified.0;
        if material.grant.admit_until.is_some_and(|until| now >= until) {
            return Err(ErrorObject::new(
                ErrorCode::JoinSecretInvalid,
                "The admission grant expired.",
            )
            .with_hint("Ask for a new join key."));
        }
        let pair = Ed25519KeyPair::from_pkcs8(&material.admission_key).map_err(|_| {
            ErrorObject::new(
                ErrorCode::JoinSecretInvalid,
                "The join key's admission key is not usable.",
            )
            .with_hint("The join key was truncated or edited. Ask for a new one.")
        })?;
        // The token's admission key has to be the key the signed grant names;
        // otherwise the declaration this node would send could never verify.
        if public_key_of(&pair) != material.grant.grant_pub {
            return Err(ErrorObject::new(
                ErrorCode::JoinSecretInvalid,
                "The join key's admission key does not match its grant.",
            )
            .with_hint("The join key was edited or built for another grant. Ask for a new one."));
        }
        // A grant that fixes a name pins it: this node may join under that name
        // and no other, so the check happens before anything is signed.
        if let Some(fixed) = &material.grant.name {
            if fixed != &name {
                return Err(LockReject::GrantNameMismatch {
                    fixed: fixed.clone(),
                    requested: name.clone(),
                }
                .to_error());
            }
        }
        let member = MemberDeclaration {
            node_key,
            grant_id: material.grant.id,
            name: name.clone(),
            issued_at: now,
            member_until: None,
        };
        let signature = pair.sign(&member.sign_bytes());
        let mut member_signature = [0u8; lock::SIGNATURE_LEN];
        member_signature.copy_from_slice(signature.as_ref());
        let proof = RegisterLock::new(
            &material.grant.encode_signed(&material.grant_signature),
            &member.encode_signed(&member_signature),
        );
        let own_tags = sorted_tags(&material.grant.tags);
        Ok(Self {
            node_key,
            network_key: material.network_key,
            proof,
            name,
            own_tags,
            own_not_after: member.member_until,
            policy_not_after: None,
            warned_policy_version: None,
            // The grant was signed at some policy version; a fresh node treats
            // it as the lowest version it will accept.
            policy_version: material.grant.policy_version,
            policy_sha256: String::new(),
            revoked_grants: Vec::new(),
            revoked_nodes: Vec::new(),
            revoked_before: 0,
            state_path: None,
            state_needs_commit: false,
            verified: BTreeMap::new(),
            poisoned: Default::default(),
            verified_cache: HashSet::new(),
            #[cfg(test)]
            peer_sig_verifications: 0,
        })
    }

    /// Loads the persisted version floor and writes the pinned material.
    ///
    /// A node without a directory (an ephemeral node) has no rollback
    /// protection, which the documentation states plainly; the verification
    /// itself still runs.
    pub fn with_state_dir(mut self, dir: &Path) -> Result<Self, ErrorObject> {
        let path = dir.join(LOCK_STATE_FILE);
        if let Some(saved) = read_state(&path)? {
            if saved.network_key != Some(self.network_key) {
                return Err(corrupt_state());
            }
            let (_, declaration) = load_proof(&saved)?;
            if declaration.name != self.name || declaration.node_key != self.node_key {
                return Err(corrupt_state());
            }
            if saved.policy_version >= self.policy_version {
                self.policy_version = saved.policy_version;
                self.policy_sha256 = saved.policy_sha256;
            }
            self.revoked_grants = saved.revoked_grants;
            self.revoked_nodes = saved.revoked_nodes;
            self.revoked_before = saved.revoked_before;
        }
        self.state_path = Some(path);
        self.persist(
            self.policy_version,
            &self.policy_sha256,
            &self.revoked_grants,
            &self.revoked_nodes,
            self.revoked_before,
        )?;
        Ok(self)
    }

    /// Whether a state directory already pins a lock.
    pub fn state_pins_lock(dir: &Path) -> Result<bool, ErrorObject> {
        Ok(read_state(&dir.join(LOCK_STATE_FILE))?.is_some())
    }

    /// Rebuilds the lock state of a node that restarts without a join key.
    pub fn from_state_dir(dir: &Path, node_key: NodeId) -> Result<Option<Self>, ErrorObject> {
        let path = dir.join(LOCK_STATE_FILE);
        let Some(saved) = read_state(&path)? else {
            return Ok(None);
        };
        let (grant_object, declaration) = load_proof(&saved)?;
        if declaration.node_key != node_key {
            return Err(corrupt_state());
        }
        Ok(Some(Self {
            node_key,
            network_key: saved.network_key.ok_or_else(corrupt_state)?,
            proof: RegisterLock {
                grant: saved.grant.ok_or_else(corrupt_state)?,
                member: saved.member.ok_or_else(corrupt_state)?,
            },
            name: declaration.name,
            own_tags: sorted_tags(&grant_object.tags),
            own_not_after: declaration.member_until,
            policy_not_after: None,
            warned_policy_version: None,
            policy_version: saved.policy_version,
            policy_sha256: saved.policy_sha256,
            revoked_grants: saved.revoked_grants,
            revoked_nodes: saved.revoked_nodes,
            revoked_before: saved.revoked_before,
            state_path: Some(path),
            state_needs_commit: false,
            verified: BTreeMap::new(),
            poisoned: Default::default(),
            verified_cache: HashSet::new(),
            #[cfg(test)]
            peer_sig_verifications: 0,
        }))
    }

    /// The pinned network key.
    pub fn network_key(&self) -> NodeId {
        self.network_key
    }

    /// The name this node signed into its member declaration.
    pub fn name(&self) -> &NodeName {
        &self.name
    }

    /// The tags of this node's own grant.
    pub fn own_tags(&self) -> &[Tag] {
        &self.own_tags
    }

    pub(crate) fn own_not_after(&self) -> Option<u64> {
        self.own_not_after
    }

    pub(crate) fn policy_not_after(&self) -> Option<u64> {
        self.policy_not_after
    }

    pub(crate) fn peer_session_deadlines(&self) -> BTreeMap<NodeId, u64> {
        // Inserted, not collected: collecting a map compiles in a stable sort.
        let mut deadlines = BTreeMap::new();
        for (&key, peer) in &self.verified {
            if let Some(deadline) = peer.not_after {
                deadlines.insert(key, deadline);
            }
        }
        deadlines
    }

    /// The proof this node sends with its first registration.
    pub fn proof(&self) -> &RegisterLock {
        &self.proof
    }

    /// The highest accepted signed-policy version.
    pub fn policy_version(&self) -> u64 {
        self.policy_version
    }

    /// The verified tags of one peer, if the last map verified it.
    pub fn verified_tags(&self, peer: NodeId) -> Option<&[Tag]> {
        self.verified.get(&peer).map(|entry| entry.tags.as_slice())
    }

    pub(crate) fn own_name_is_ambiguous(&self) -> bool {
        self.poisoned.contains(&self.name)
    }

    /// Returns the signed name of an unambiguous member in the last verified map.
    pub(crate) fn dial_name(&self, peer: NodeId) -> Option<&NodeName> {
        let name = &self.verified.get(&peer)?.name;
        (!self.poisoned.contains(name)).then_some(name)
    }

    /// Verifies a map: the signed policy, then every peer's chain.
    ///
    /// Returns the verified policy document and the per-peer verified tags the
    /// local policy pass consumes. A map that fails the policy check is
    /// rejected whole; a peer whose chain fails is dropped from the result,
    /// which makes the node ignore it (blocking sessions, dials, and accepts).
    fn verify_map(
        &mut self,
        map: &Netmap,
        now: u64,
    ) -> Result<
        (
            PolicyDocument,
            BTreeMap<NodeId, VerifiedPeer>,
            SignedPolicy,
            String,
        ),
        LockReject,
    > {
        // The name is part of the signed identity: a map that renames this node
        // cannot be the map the node signed for, so it is refused whole.
        if map.self_node.name != self.name {
            return Err(LockReject::NameMismatch {
                signed: self.name.clone(),
                assigned: map.self_node.name.clone(),
            });
        }
        let encoded = map.lock_policy.as_deref().ok_or(LockReject::NoPolicy)?;
        let bytes =
            latchet_proto::b64::decode(encoded, latchet_proto::limits::MAX_LOCK_POLICY_OBJECT)
                .map_err(|_| LockReject::BadPolicy)?;
        let (policy, signature) =
            SignedPolicy::decode_signed(&bytes).map_err(|_| LockReject::BadPolicy)?;
        if !lock::verify_policy(&policy, &signature, &self.network_key, verify) {
            return Err(LockReject::BadPolicy);
        }
        if policy.version < self.policy_version {
            return Err(LockReject::OldPolicy {
                offered: policy.version,
                accepted: self.policy_version,
            });
        }
        let digest = sha256_hex(&policy.sign_bytes());
        if policy.version == self.policy_version
            && !self.policy_sha256.is_empty()
            && self.policy_sha256 != digest
        {
            return Err(LockReject::PolicyChanged);
        }
        if policy.not_after.is_some_and(|until| now >= until) {
            return Err(LockReject::PolicyExpired);
        }
        if policy.revoked_before < self.revoked_before
            || self
                .revoked_grants
                .iter()
                .any(|id| policy.revoked_grants.binary_search(id).is_err())
            || (policy.revoked_before == self.revoked_before
                && self
                    .revoked_nodes
                    .iter()
                    .any(|key| policy.revoked_nodes.binary_search(key).is_err()))
        {
            return Err(LockReject::MissingRevocations);
        }
        let document = policy.policy().map_err(|_| LockReject::BadPolicyDocument)?;

        // Every peer's chain, against the freshly verified revocation lists.
        let (own_grant, grant_signature, own_member, member_signature) = self
            .proof
            .decode()
            .map_err(|_| LockReject::OwnMembershipRevoked)?;
        let own_check = ChainCheck {
            grant: &own_grant,
            grant_signature: &grant_signature,
            member: &own_member,
            member_signature: &member_signature,
            network_key: &self.network_key,
            now,
            revoked_grants: &policy.revoked_grants,
            revoked_nodes: &policy.revoked_nodes,
            revoked_before: policy.revoked_before,
        };
        if matches!(lock::check_chain_claims(&own_check), ChainStatus::Invalid) {
            self.commit_policy(&policy, &digest)?;
            return Err(LockReject::OwnMembershipRevoked);
        }
        let mut members = vec![(own_grant.id, self.node_key, own_grant.max_members)];
        let mut verified = BTreeMap::new();
        let mut name_mismatches = 0;
        let track_active =
            self.verified_cache.len().saturating_add(map.peers.len()) > VERIFIED_CACHE_LIMIT;
        let mut active_proofs = if track_active {
            Vec::with_capacity(map.peers.len())
        } else {
            Vec::new()
        };
        let mut overflow_proofs: HashSet<[u8; 32]> = HashSet::new();
        for peer in &map.peers {
            let Some(encoded) = peer.lock.as_ref() else {
                tracing::warn!(
                    peer = %peer.key.short(),
                    "a peer of a locked network arrived without a proof chain and was ignored"
                );
                continue;
            };
            // A malformed chain costs that peer its place, not the whole map:
            // one bad peer entry must not be able to deny service by forcing
            // the node to keep an older map.
            let Ok((grant, grant_signature, member, member_signature)) = encoded.decode() else {
                tracing::warn!(
                    peer = %peer.key.short(),
                    "a peer's proof chain could not be decoded and was ignored"
                );
                continue;
            };
            let proof = proof_digest(&encoded.grant, &encoded.member);
            if !self.verified_cache.contains(&proof) && !overflow_proofs.contains(&proof) {
                #[cfg(test)]
                {
                    self.peer_sig_verifications += 1;
                }
                if !lock::verify_grant(&grant, &grant_signature, &self.network_key, verify)
                    || !lock::verify_member(&member, &member_signature, &grant, verify)
                {
                    tracing::warn!(peer = %peer.key.short(), "a peer's proof signatures failed verification and were ignored");
                    continue;
                }
                if self.verified_cache.len() < VERIFIED_CACHE_LIMIT {
                    self.verified_cache.insert(proof);
                } else if overflow_proofs.len() < VERIFIED_CACHE_LIMIT {
                    overflow_proofs.insert(proof);
                }
            }
            if track_active {
                active_proofs.push(proof);
            }
            let check = ChainCheck {
                grant: &grant,
                grant_signature: &grant_signature,
                member: &member,
                member_signature: &member_signature,
                network_key: &self.network_key,
                now,
                revoked_grants: &policy.revoked_grants,
                revoked_nodes: &policy.revoked_nodes,
                revoked_before: policy.revoked_before,
            };
            match lock::check_chain_claims(&check) {
                // A valid chain proves membership only for the key the member
                // declaration names. Without this comparison the control plane
                // could copy another member's published proof onto a key it
                // holds and inherit that member's grant tags.
                ChainStatus::Valid(data) if data.node_key != peer.key => tracing::warn!(
                    peer = %peer.key.short(),
                    "a peer's proof chain names a different node key and was ignored"
                ),
                ChainStatus::Valid(data) if data.name != peer.name => {
                    name_mismatches += 1;
                    tracing::warn!(
                        peer = %peer.key.short(),
                        signed = %data.name,
                        assigned = %peer.name,
                        "a peer's proof chain names a different node name and was ignored"
                    );
                }
                ChainStatus::Valid(data) => {
                    members.push((data.grant_id, data.node_key, data.max_members));
                    verified.insert(
                        peer.key,
                        VerifiedPeer {
                            tags: data.tags,
                            name: data.name,
                            not_after: data.member_until,
                            grant_id: data.grant_id,
                        },
                    );
                }
                ChainStatus::Invalid => tracing::warn!(
                    peer = %peer.key.short(),
                    "a peer's proof chain failed verification and was ignored"
                ),
            }
        }
        if !overflow_proofs.is_empty() {
            // Prune stale digests to the active map's verified proofs before
            // admitting overflow entries so active peers stay cached without
            // clearing the whole table mid-pass.
            let active_set: HashSet<[u8; 32]> = active_proofs.into_iter().collect();
            self.verified_cache
                .retain(|digest| active_set.contains(digest));
            for proof in overflow_proofs {
                if self.verified_cache.len() >= VERIFIED_CACHE_LIMIT {
                    break;
                }
                self.verified_cache.insert(proof);
            }
        }
        let overcommitted = lock::overcommitted_grants(members);
        if overcommitted.contains(&own_grant.id) {
            return Err(LockReject::OwnMembershipRevoked);
        }
        verified.retain(|_, peer| !overcommitted.contains(&peer.grant_id));
        if name_mismatches > 0 {
            tracing::warn!(
                version = map.version,
                name_mismatches,
                "ignored peers with mismatched names"
            );
        }
        Ok((document, verified, policy, digest))
    }

    /// The names this node must not resolve to any peer.
    ///
    /// A name two or more verified members signed is ambiguous: no proof
    /// distinguishes them, so the name matches nothing. A name a peer signed
    /// that is also this node's own signed name is the same ambiguity seen from
    /// the other side, and is poisoned the same way, including for `node:`
    /// selectors that name this node itself: every peer that sees the duplicate
    /// refuses the name, so keeping it on this end alone would only make the two
    /// ends of a rule disagree. Route `via` and ingress entries that name this
    /// node still resolve to it, because the map that renamed the node itself is
    /// refused whole before this point.
    pub(crate) fn poisoned_names(
        &self,
        verified: &BTreeMap<NodeId, VerifiedPeer>,
    ) -> std::collections::BTreeSet<NodeName> {
        let mut seen = std::collections::BTreeMap::new();
        for peer in verified.values() {
            *seen.entry(peer.name.clone()).or_insert(0u32) += 1;
        }
        let mut poisoned = std::collections::BTreeSet::new();
        for (name, count) in seen {
            if count > 1 {
                tracing::warn!(
                    name = %name,
                    members = count,
                    "two or more verified members signed the same name, so it resolves to nothing here"
                );
                poisoned.insert(name);
            }
        }
        if verified.values().any(|peer| peer.name == self.name) {
            tracing::warn!(
                name = %self.name,
                "a verified peer signed this node's own name, so it resolves to nothing here"
            );
            poisoned.insert(self.name.clone());
        }
        poisoned
    }

    /// Computes the ports this node may reach on each verified peer.
    ///
    /// The map's compiled allow_out is ignored: the verified policy document is
    /// evaluated over this node's identity and the verified member identities,
    /// which is the whole point of the lock.
    pub fn local_allow_out(
        &self,
        document: &PolicyDocument,
        self_name: &NodeName,
        self_tags: &[Tag],
    ) -> lock::AllowTable {
        let self_ident = NodeIdent {
            name: self_name,
            tags: self_tags,
        };
        let peers = self.verified.iter().map(|(key, peer)| {
            (
                *key,
                NodeIdent {
                    name: &peer.name,
                    tags: &peer.tags,
                },
            )
        });
        lock::local_allow_out(document, &self_ident, peers)
    }

    /// Verifies a map and rewrites it into this node's local view.
    ///
    /// The signed policy and the verified peer chains replace the parts of the
    /// map the control plane compiled: the peer set, every peer's tags and the
    /// two allow lists, the routes this node uses or serves, and the public
    /// ingress it serves. The map's own values are never used for an access
    /// decision after this call; a map that fails verification is not rewritten
    /// and must not be applied.
    pub fn apply_to_map(&mut self, map: &mut Netmap, now: u64) -> Result<(), LockReject> {
        let (document, verified, policy, digest) = self.verify_map(map, now)?;
        let self_key = map.self_node.key;
        // verify_map refused any map that renames this node, so this is the name
        // the node signed and the one every node: selector resolves against.
        let self_name = self.name.clone();
        let own_tags = sorted_tags(&self.own_tags);
        let self_ident = NodeIdent {
            name: &self_name,
            tags: &own_tags,
        };
        let peer_idents: Vec<(NodeId, NodeIdent<'_>)> = verified
            .iter()
            .map(|(key, peer)| {
                (
                    *key,
                    NodeIdent {
                        name: &peer.name,
                        tags: &peer.tags,
                    },
                )
            })
            .collect();
        // Names that must not resolve to anyone: the duplicate-name rule. It
        // applies to node: selectors, route via, and ingress gateway and
        // target alike, while tag rules keep working untouched.
        let poisoned = self.poisoned_names(&verified);
        // Transient per-map name indexes built from the verified peer set.
        let mut name_to_key: HashMap<&NodeName, NodeId> = HashMap::with_capacity(verified.len());
        let mut verified_names: HashSet<&str> = HashSet::with_capacity(verified.len());
        for (key, peer) in &verified {
            verified_names.insert(peer.name.as_str());
            if !poisoned.contains(&peer.name) {
                name_to_key.insert(&peer.name, *key);
            }
        }
        // Both directions of every pair, evaluated in a single policy pass.
        let (mut allow_out, mut allow_in) = lock::local_allow_tables_with(
            &document,
            &self_ident,
            peer_idents.iter().copied(),
            &poisoned,
        );
        // Public ingress adds exactly one implicit permission per active entry,
        // the same one the control plane adds: gateway to target on the target
        // port. A node that skipped this would diverge from the policy it
        // verified.
        for endpoint in &document.endpoints {
            let expires = endpoint.expires_at.map(|timestamp| timestamp.unix());
            if expires.is_some_and(|expires| expires <= now) {
                continue;
            }
            let (Selector::Node(gateway), Selector::Node(target)) =
                (&endpoint.gateway, &endpoint.target)
            else {
                continue;
            };
            let Some(port) = single_tcp_port(&endpoint.port) else {
                continue;
            };
            let gateway_key = if gateway == &self_name {
                Some(self_key)
            } else {
                name_to_key.get(gateway).copied()
            };
            let target_key = if target == &self_name {
                Some(self_key)
            } else {
                name_to_key.get(target).copied()
            };
            let (Some(gateway_key), Some(target_key)) = (gateway_key, target_key) else {
                continue;
            };
            if gateway_key == target_key {
                continue;
            }
            let spec = PortSpec::tcp(port);
            if gateway_key == self_key {
                append_port(&mut allow_out, target_key, spec);
            }
            if target_key == self_key {
                append_port(&mut allow_in, gateway_key, spec);
            }
        }
        let (routes_out, routes_in) = local_routes(
            &document,
            &self_name,
            &self_ident,
            &verified,
            &name_to_key,
            &poisoned,
        );
        let endpoints = local_ingress(&document, &self_name, now, &name_to_key);
        // Route partners stay visible even when neither direction allows a
        // port: a source must be able to open a session to its router.
        // Extended, not collected: collecting a set compiles in a stable sort.
        let mut route_related = std::collections::BTreeSet::new();
        for route in &routes_out {
            route_related.extend(route.routers());
        }
        for route in &routes_in {
            route_related.extend(&route.src);
        }
        map.peers.retain(|peer| {
            verified
                .get(&peer.key)
                .is_some_and(|entry| entry.name == peer.name)
        });
        for peer in &mut map.peers {
            let Some(verified_peer) = verified.get(&peer.key) else {
                continue;
            };
            peer.tags = sorted_tags(&verified_peer.tags);
            peer.allow_out = allow_out.remove(&peer.key).unwrap_or_default();
            peer.allow_in = allow_in.remove(&peer.key).unwrap_or_default();
            // The proof did its job when the chain verified; keeping it in the
            // applied map would only copy it into every sink.
            peer.lock = None;
        }
        map.peers.retain(|peer| {
            !peer.allow_out.is_empty()
                || !peer.allow_in.is_empty()
                || route_related.contains(&peer.key)
        });
        map.self_node.name = self_name.clone();
        map.self_node.tags = own_tags;
        map.self_node.routes_out = (!routes_out.is_empty()).then_some(routes_out);
        map.self_node.routes_in = (!routes_in.is_empty()).then_some(routes_in);
        map.endpoints = endpoints;
        // The server may withhold peers but cannot choose the binding.
        use latchet_proto::names::{signed_service_tags, NameEntry, NameTarget, MAX_NAME_TARGETS};
        let mut names = Vec::new();
        let services = signed_service_tags(&document, &map.network.suffix);
        if services.len() > latchet_proto::names::MAX_NAMES {
            return Err(LockReject::UnusableMap);
        }
        let raw_custom_names = map.names.take().unwrap_or_default();
        let need_outbound_by_tag = !services.is_empty();
        let need_outbound_peers = !raw_custom_names.is_empty();
        let mut outbound_by_tag: HashMap<&Tag, Vec<NodeId>> = HashMap::new();
        let mut outbound_peers: HashSet<NodeId> = if need_outbound_peers {
            HashSet::with_capacity(map.peers.len())
        } else {
            HashSet::new()
        };
        if need_outbound_by_tag || need_outbound_peers {
            for peer in &map.peers {
                if peer.allow_out.is_empty() {
                    continue;
                }
                if need_outbound_peers {
                    outbound_peers.insert(peer.key);
                }
                if need_outbound_by_tag {
                    for tag in &peer.tags {
                        outbound_by_tag.entry(tag).or_default().push(peer.key);
                    }
                }
            }
        }
        for (name, tag) in services {
            if latchet_proto::names::parse_name(&name).is_err() {
                return Err(LockReject::UnusableMap);
            }
            // A valid, unscoped grant can sign a node name, but it cannot
            // override a service label reserved by the signed policy.
            let label = name.split('.').next().unwrap_or_default();
            if self_name.as_str() == label || verified_names.contains(label) {
                return Err(LockReject::UnusableMap);
            }
            let mut keys = outbound_by_tag.get(tag).cloned().unwrap_or_default();
            if map.self_node.tags.contains(tag) {
                keys.push(map.self_node.key);
            }
            sort(&mut keys);
            if !keys.is_empty() {
                names.push(NameEntry {
                    name,
                    targets: keys
                        .into_iter()
                        .take(MAX_NAME_TARGETS)
                        .map(|key| NameTarget::Node { key })
                        .collect(),
                });
            }
        }
        for mut entry in raw_custom_names {
            if !latchet_proto::names::outside_suffix(&entry.name, &map.network.suffix) {
                continue;
            }
            entry
                .targets
                .retain(|t| t.node() == map.self_node.key || outbound_peers.contains(&t.node()));
            if !entry.targets.is_empty() {
                names.push(entry);
            }
        }
        sort_by(&mut names, |a, b| a.name.cmp(&b.name));
        map.names = (!names.is_empty()).then_some(names);
        map.validate().map_err(|_| LockReject::UnusableMap)?;
        self.commit_policy(&policy, &digest)?;
        self.policy_not_after = policy.not_after;
        self.warn_if_policy_expiring(now);
        self.verified = verified;
        self.poisoned = poisoned;
        Ok(())
    }

    pub(crate) fn warn_if_policy_expiring(&mut self, now: u64) {
        if let Some(until) = self
            .policy_not_after
            .filter(|&until| policy_expiry_warning(now, until))
        {
            if self.warned_policy_version != Some(self.policy_version) {
                tracing::warn!(policy_version = self.policy_version, not_after = until,
                    "The signed policy expires soon. Publish a newer signed policy before it expires.");
                self.warned_policy_version = Some(self.policy_version);
            }
        }
    }

    fn commit_policy(&mut self, policy: &SignedPolicy, digest: &str) -> Result<(), LockReject> {
        if self.state_needs_commit
            || policy.version > self.policy_version
            || self.policy_sha256.is_empty()
            || self.revoked_grants != policy.revoked_grants
            || self.revoked_nodes != policy.revoked_nodes
            || self.revoked_before != policy.revoked_before
        {
            if let Err(error) = self.persist(
                policy.version,
                digest,
                &policy.revoked_grants,
                &policy.revoked_nodes,
                policy.revoked_before,
            ) {
                self.state_needs_commit = true;
                return Err(LockReject::PersistPolicy(error));
            }
            self.state_needs_commit = false;
            self.policy_version = policy.version;
            self.policy_sha256 = digest.to_owned();
            self.revoked_grants.clone_from(&policy.revoked_grants);
            self.revoked_nodes.clone_from(&policy.revoked_nodes);
            self.revoked_before = policy.revoked_before;
        }
        Ok(())
    }

    fn persist(
        &self,
        policy_version: u64,
        policy_sha256: &str,
        revoked_grants: &[[u8; lock::GRANT_ID_LEN]],
        revoked_nodes: &[NodeId],
        revoked_before: u64,
    ) -> Result<(), ErrorObject> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let saved = LockStateFile {
            required: true,
            policy_version,
            policy_sha256: policy_sha256.to_owned(),
            revoked_grants: revoked_grants.to_vec(),
            revoked_nodes: revoked_nodes.to_vec(),
            revoked_before,
            network_key: Some(self.network_key),
            grant: Some(self.proof.grant.clone()),
            member: Some(self.proof.member.clone()),
        };
        let bytes = serde_json::to_vec(&saved).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The network lock state could not be encoded.",
            )
        })?;
        crate::sys::write_atomic_private(path, &bytes).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The network lock state could not be saved: {error}."),
            )
            .with_hint("Check the state directory and available disk space.")
        })
    }
}

fn policy_expiry_warning(now: u64, until: u64) -> bool {
    now < until && until - now <= 7 * 24 * 60 * 60
}

fn read_state(path: &Path) -> Result<Option<LockStateFile>, ErrorObject> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                format!("The saved lock state could not be read: {error}."),
            )
            .with_hint("Check the state directory permissions."))
        }
    };
    let saved: LockStateFile = serde_json::from_slice(&bytes).map_err(|_| corrupt_state())?;
    if !saved.required
        || saved.policy_version == 0
        || saved.network_key.is_none()
        || saved.grant.is_none()
        || saved.member.is_none()
        || (!saved.policy_sha256.is_empty()
            && (saved.policy_sha256.len() != 64
                || !saved
                    .policy_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))))
        || saved.revoked_grants.len() > lock::MAX_REVOKED_GRANTS
        || saved.revoked_nodes.len() > lock::MAX_REVOKED_NODES
        || !saved
            .revoked_grants
            .windows(2)
            .all(|pair| pair[0] < pair[1])
        || !saved.revoked_nodes.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err(corrupt_state());
    }
    Ok(Some(saved))
}

fn load_proof(saved: &LockStateFile) -> Result<(lock::Grant, MemberDeclaration), ErrorObject> {
    let chain = latchet_proto::netmap::PeerLock {
        grant: saved.grant.clone().ok_or_else(corrupt_state)?,
        member: saved.member.clone().ok_or_else(corrupt_state)?,
    };
    let (grant, grant_signature, member, member_signature) =
        chain.decode().map_err(|_| corrupt_state())?;
    let network_key = saved.network_key.ok_or_else(corrupt_state)?;
    if saved.policy_version < grant.policy_version
        || !lock::verify_grant(&grant, &grant_signature, &network_key, verify)
        || !lock::verify_member(&member, &member_signature, &grant, verify)
        || grant
            .name
            .as_ref()
            .is_some_and(|fixed| fixed != &member.name)
    {
        return Err(corrupt_state());
    }
    Ok((grant, member))
}

/// Sorted, deduplicated tags, the form a map carries.
fn sorted_tags(tags: &[Tag]) -> Vec<Tag> {
    let mut out = tags.to_vec();
    sort(&mut out);
    out.dedup();
    out
}

/// The port of a one-port TCP specification, or None for anything else.
fn single_tcp_port(spec: &PortSpec) -> Option<u16> {
    match spec {
        PortSpec::Tcp { lo, hi } if lo == hi && *lo >= 1 => Some(*lo),
        _ => None,
    }
}

/// Adds one port specification to a peer's locally computed allow list.
fn append_port(table: &mut lock::AllowTable, key: NodeId, spec: PortSpec) {
    let mut specs = table
        .get(&key)
        .map(|list| list.as_slice().to_vec())
        .unwrap_or_default();
    specs.push(spec);
    let list = AllowList::canonicalise(specs);
    if list.is_empty() {
        table.remove(&key);
    } else {
        table.insert(key, list);
    }
}

/// The routes this node may use and the routes it serves, from the verified
/// policy and the verified members.
fn local_routes(
    document: &PolicyDocument,
    self_name: &NodeName,
    self_ident: &NodeIdent<'_>,
    verified: &BTreeMap<NodeId, VerifiedPeer>,
    name_to_key: &HashMap<&NodeName, NodeId>,
    poisoned: &std::collections::BTreeSet<NodeName>,
) -> (Vec<RouteOut>, Vec<RouteIn>) {
    let mut out = Vec::new();
    let mut incoming = Vec::new();
    let mut tag_to_peers: Option<HashMap<&Tag, Vec<(NodeId, &NodeName)>>> = None;
    for route in &document.routes {
        let mut router_names = Vec::with_capacity(route.via.as_slice().len());
        for selector in route.via.as_slice() {
            if let Selector::Node(name) = selector {
                router_names.push(name);
            }
        }
        if router_names.len() != route.via.as_slice().len() {
            continue;
        }
        let serves = router_names.contains(&self_name);
        let ports = AllowList::canonicalise(route.ports.clone());
        if ports.is_empty() {
            continue;
        }
        let mut targets = route.targets.clone();
        sort(&mut targets);
        targets.dedup();
        if route
            .src
            .iter()
            .any(|selector| lock::matches_selector(selector, self_ident, poisoned))
            && !serves
        {
            let mut routers = router_names
                .iter()
                .filter_map(|name| name_to_key.get(*name).copied());
            if let Some(via) = routers.next() {
                out.push(RouteOut {
                    name: route.name.clone(),
                    via,
                    targets: targets.clone(),
                    ports: ports.clone(),
                    standby: routers.collect(),
                });
            }
        }
        if serves {
            let has_any = route.src.iter().any(|s| matches!(s, Selector::Any));
            let src: Vec<NodeId> = if has_any {
                // `verified` is keyed by NodeId, so this is already sorted and unique.
                verified
                    .iter()
                    .filter(|(_, peer)| !router_names.contains(&&peer.name))
                    .map(|(key, _)| *key)
                    .collect()
            } else {
                let mut matched = Vec::new();
                for selector in &route.src {
                    match selector {
                        Selector::Tag(tag) => {
                            let index = tag_to_peers.get_or_insert_with(|| {
                                let mut by_tag: HashMap<&Tag, Vec<(NodeId, &NodeName)>> =
                                    HashMap::new();
                                for (key, peer) in verified {
                                    for t in &peer.tags {
                                        by_tag.entry(t).or_default().push((*key, &peer.name));
                                    }
                                }
                                by_tag
                            });
                            if let Some(entries) = index.get(tag) {
                                for &(key, name) in entries {
                                    if !router_names.contains(&name) {
                                        matched.push(key);
                                    }
                                }
                            }
                        }
                        Selector::Node(name) => {
                            if !router_names.contains(&name) {
                                if let Some(&key) = name_to_key.get(name) {
                                    matched.push(key);
                                }
                            }
                        }
                        Selector::Any | Selector::Shared(_) => {}
                    }
                }
                sort(&mut matched);
                matched.dedup();
                matched
            };
            if !src.is_empty() {
                incoming.push(RouteIn {
                    name: route.name.clone(),
                    src,
                    targets,
                    ports,
                });
            }
        }
    }
    sort_by(&mut out, |left, right| left.name.cmp(&right.name));
    sort_by(&mut incoming, |left, right| left.name.cmp(&right.name));
    (out, incoming)
}

/// The public ingress this node serves as a gateway, from the verified policy.
fn local_ingress(
    document: &PolicyDocument,
    self_name: &NodeName,
    now: u64,
    name_to_key: &HashMap<&NodeName, NodeId>,
) -> Vec<IngressEndpoint> {
    let mut out = Vec::new();
    for endpoint in &document.endpoints {
        let expires_at = endpoint.expires_at.map(|timestamp| timestamp.unix());
        if expires_at.is_some_and(|expires| expires <= now) {
            continue;
        }
        let Selector::Node(gateway) = &endpoint.gateway else {
            continue;
        };
        if gateway != self_name {
            continue;
        }
        let Selector::Node(target) = &endpoint.target else {
            continue;
        };
        let Some(&target_key) = name_to_key.get(target) else {
            continue;
        };
        let (Some(listen), Some(port)) = (
            single_tcp_port(&endpoint.listen),
            single_tcp_port(&endpoint.port),
        ) else {
            continue;
        };
        out.push(IngressEndpoint {
            name: endpoint.name.as_str().to_owned(),
            listen: PortSpec::Tcp {
                lo: listen,
                hi: listen,
            },
            target: target_key,
            port: PortSpec::Tcp { lo: port, hi: port },
            allow_cidrs: endpoint.allow_cidrs.clone(),
            expires_at,
        });
    }
    sort_by(&mut out, |left, right| left.name.cmp(&right.name));
    out
}

/// The error a node reports when its saved lock state is not usable.
fn corrupt_state() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::StateCorrupt,
        "The saved lock state does not describe this node.",
    )
    .with_hint("Remove the state directory and join the network again with a join key.")
}

/// The public key of an ed25519 key pair as a node key.
fn public_key_of(pair: &Ed25519KeyPair) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(pair.public_key().as_ref());
    NodeId::from_bytes(bytes)
}

/// The one ed25519 verification the node performs, shared with the server.
pub fn verify(message: &[u8], signature: &[u8], public: &[u8]) -> bool {
    use ring::signature::UnparsedPublicKey;
    let key = UnparsedPublicKey::new(&ring::signature::ED25519, public);
    key.verify(message, signature).is_ok()
}

/// SHA-256 of a byte slice, lowercase hexadecimal, for state bookkeeping.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    hex::encode(digest.as_ref())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn locked_session_fixture(
        own_not_after: Option<u64>,
        peer_not_after: Option<u64>,
        policy_not_after: Option<u64>,
    ) -> (NetworkLock, Netmap, NodeId) {
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token_with(&admission, &network, admission_key, 1, None, None);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .unwrap()
        .unwrap();
        let (own_grant, own_grant_sig, mut own_member, _) = lock.proof.decode().unwrap();
        own_member.member_until = own_not_after;
        lock.own_not_after = own_not_after;
        lock.proof = RegisterLock::new(
            &own_grant.encode_signed(&own_grant_sig),
            &own_member.encode_signed(&sign_with(&admission, &own_member.sign_bytes())),
        );
        let key = NodeId::from_bytes([0x22; 32]);
        let proof = peer_lock(&network, &admission, key, "db", &["db"], 9);
        let (grant, grant_signature, mut member, _) = proof.decode().unwrap();
        member.member_until = peer_not_after;
        let member_signature = sign_with(&admission, &member.sign_bytes());
        let proof = latchet_proto::netmap::PeerLock::new(
            &grant.encode_signed(&grant_signature),
            &member.encode_signed(&member_signature),
        );
        let policy = SignedPolicy {
            version: 1,
            policy_bytes: policy_json("db", "agent", 80),
            revoked_grants: vec![],
            revoked_nodes: vec![],
            revoked_before: 0,
            not_after: policy_not_after,
        };
        let signature = sign_with(&network, &policy.sign_bytes());
        let map = test_map(
            latchet_proto::b64::encode(&policy.encode_signed(&signature).unwrap()),
            vec![peer_entry(0x22, "db", &[], Some(proof))],
        );
        (lock, map, key)
    }
    use latchet_proto::identity::{ControlEndpoint, JoinSecret};
    use latchet_proto::lock::{verify_chain, Grant, GRANT_ID_LEN};
    use ring::rand::SystemRandom;

    fn key_pair() -> (Vec<u8>, NodeId) {
        let rng = SystemRandom::new();
        let document = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate");
        let pair = Ed25519KeyPair::from_pkcs8(document.as_ref()).expect("parse");
        (document.as_ref().to_vec(), public_key_of(&pair))
    }

    fn test_name() -> NodeName {
        NodeName::parse("api").expect("name")
    }

    fn sign_with(document: &[u8], bytes: &[u8]) -> [u8; lock::SIGNATURE_LEN] {
        let pair = Ed25519KeyPair::from_pkcs8(document).expect("parse");
        let mut out = [0u8; lock::SIGNATURE_LEN];
        out.copy_from_slice(pair.sign(bytes).as_ref());
        out
    }

    fn locked_token(
        admission_document: &[u8],
        network_document: &[u8],
        grant_pub: NodeId,
    ) -> JoinToken {
        locked_token_with_policy(admission_document, network_document, grant_pub, 1)
    }

    fn locked_token_with_policy(
        admission_document: &[u8],
        network_document: &[u8],
        grant_pub: NodeId,
        policy_version: u64,
    ) -> JoinToken {
        locked_token_with(
            admission_document,
            network_document,
            grant_pub,
            policy_version,
            None,
            None,
        )
    }

    fn locked_token_with(
        admission_document: &[u8],
        network_document: &[u8],
        grant_pub: NodeId,
        policy_version: u64,
        fixed_name: Option<&str>,
        not_after: Option<u64>,
    ) -> JoinToken {
        let network_key =
            public_key_of(&Ed25519KeyPair::from_pkcs8(network_document).expect("parse"));
        let grant = Grant {
            id: [7; GRANT_ID_LEN],
            tags: vec![Tag::parse("agent").expect("tag")],
            ephemeral: false,
            admit_until: not_after,
            max_members: 1,
            grant_pub,
            policy_version,
            name: fixed_name.map(|text| NodeName::parse(text).expect("name")),
        };
        let grant_signature = sign_with(network_document, &grant.sign_bytes());
        JoinToken::new_locked(
            ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
            NodeId::from_bytes([0x9f; 32]),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
            latchet_proto::identity::LockMaterial {
                network_key,
                grant,
                grant_signature,
                admission_key: admission_document.to_vec(),
            },
        )
    }

    #[test]
    fn a_locked_token_signs_the_nodes_own_member_declaration() {
        let (admission_document, admission_key) = key_pair();
        let (network_document, network_key) = key_pair();
        let token = locked_token(&admission_document, &network_document, admission_key);
        let node_key = NodeId::from_bytes([0x11; 32]);
        let lock = NetworkLock::from_token(&token, node_key, test_name(), 1_760_000_000)
            .expect("the token is usable")
            .expect("the token is locked");
        assert_eq!(lock.network_key(), network_key);
        // The token's grant was issued at policy version 1, so the node accepts
        // no older signed policy.
        assert_eq!(lock.policy_version(), 1);

        // The proof the node will send verifies as a full NK -> G -> M chain,
        // and the member declaration names this node's key and the grant.
        let (grant, grant_signature, member, member_signature) =
            lock.proof().decode().expect("proof decodes");
        assert_eq!(member.node_key, node_key);
        assert_eq!(member.issued_at, 1_760_000_000);
        assert_eq!(member.grant_id, grant.id);
        let status = verify_chain(
            &ChainCheck {
                grant: &grant,
                grant_signature: &grant_signature,
                member: &member,
                member_signature: &member_signature,
                network_key: &network_key,
                now: 1_760_000_001,
                revoked_grants: &[],
                revoked_nodes: &[],
                revoked_before: 0,
            },
            verify,
        );
        let ChainStatus::Valid(verified) = status else {
            panic!("the node's own proof must verify");
        };
        assert_eq!(verified.tags, grant.tags);

        // The stored copy of the token no longer carries the admission key.
        let stripped = token.without_lock_material();
        assert!(stripped.lock().is_none());
    }

    #[test]
    fn an_admission_key_that_is_not_the_grants_key_is_rejected() {
        let (admission_document, _) = key_pair();
        let (_, other_key) = key_pair();
        let (network_document, _) = key_pair();
        // The grant names one admission key while the token carries another.
        let token = locked_token(&admission_document, &network_document, other_key);
        let error = match NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        ) {
            Ok(_) => panic!("a mismatched admission key must fail the start"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::JoinSecretInvalid);
    }

    fn peer_lock(
        network_document: &[u8],
        admission_document: &[u8],
        node_key: NodeId,
        name: &str,
        tags: &[&str],
        id: u8,
    ) -> latchet_proto::netmap::PeerLock {
        peer_lock_fixed(
            network_document,
            admission_document,
            node_key,
            name,
            tags,
            id,
            None,
        )
    }

    fn peer_lock_fixed(
        network_document: &[u8],
        admission_document: &[u8],
        node_key: NodeId,
        name: &str,
        tags: &[&str],
        id: u8,
        fixed: Option<&str>,
    ) -> latchet_proto::netmap::PeerLock {
        let admission = Ed25519KeyPair::from_pkcs8(admission_document).expect("admission");
        let grant = Grant {
            id: [id; GRANT_ID_LEN],
            tags: tags
                .iter()
                .map(|tag| Tag::parse(tag).expect("tag"))
                .collect(),
            ephemeral: false,
            admit_until: None,
            max_members: 1,
            grant_pub: public_key_of(&admission),
            policy_version: 1,
            name: fixed.map(|text| NodeName::parse(text).expect("name")),
        };
        let grant_signature = sign_with(network_document, &grant.sign_bytes());
        let member = MemberDeclaration {
            node_key,
            grant_id: grant.id,
            name: NodeName::parse(name).expect("name"),
            issued_at: 1_760_000_000,
            member_until: None,
        };
        let member_signature = sign_with(admission_document, &member.sign_bytes());
        latchet_proto::netmap::PeerLock::new(
            &grant.encode_signed(&grant_signature),
            &member.encode_signed(&member_signature),
        )
    }

    fn signed_policy(network_document: &[u8], version: u64, bytes: Vec<u8>) -> String {
        let policy = SignedPolicy {
            version,
            policy_bytes: bytes,
            revoked_grants: vec![],
            revoked_nodes: vec![],
            not_after: None,
            revoked_before: 0,
        };
        let signature = sign_with(network_document, &policy.sign_bytes());
        latchet_proto::b64::encode(&policy.encode_signed(&signature).expect("encode"))
    }

    #[test]
    fn a_grant_at_capacity_keeps_members_and_an_overcommitted_grant_drops_them_all() {
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token(&admission, &network, admission_key);
        let now = 1_760_000_001;
        let mut lock =
            NetworkLock::from_token(&token, NodeId::from_bytes([0x11; 32]), test_name(), now)
                .unwrap()
                .unwrap();
        let first = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x22; 32]),
            "db",
            &["db"],
            9,
        );
        let second = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x23; 32]),
            "db2",
            &["db"],
            9,
        );
        let base = signed_policy(&network, 1, policy_json("db", "agent", 80));
        let mut at_limit = test_map(
            base.clone(),
            vec![peer_entry(0x22, "db", &[], Some(first.clone()))],
        );
        lock.apply_to_map(&mut at_limit, now).unwrap();
        assert_eq!(at_limit.peers.len(), 1);
        let mut over_limit = test_map(
            base,
            vec![
                peer_entry(0x22, "db", &[], Some(first)),
                peer_entry(0x23, "db2", &[], Some(second)),
            ],
        );
        lock.apply_to_map(&mut over_limit, now).unwrap();
        assert!(over_limit.peers.is_empty());
    }

    #[test]
    fn armed_policy_expiry_warns_before_the_deadline_and_rejects_expired_maps() {
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token(&admission, &network, admission_key);
        let start = 1_760_000_000;
        let until = start + 30 * 24 * 60 * 60;
        let mut lock =
            NetworkLock::from_token(&token, NodeId::from_bytes([0x11; 32]), test_name(), start)
                .unwrap()
                .unwrap();
        let default = signed_policy(&network, 1, policy_json("db", "agent", 80));
        lock.apply_to_map(&mut test_map(default, vec![]), start)
            .unwrap();
        assert_eq!(lock.policy_not_after(), None);
        let policy = SignedPolicy {
            version: 2,
            policy_bytes: policy_json("db", "agent", 80),
            revoked_nodes: vec![],
            revoked_grants: vec![],
            not_after: Some(until),
            revoked_before: 0,
        };
        let signature = sign_with(&network, &policy.sign_bytes());
        let mut map = test_map(
            latchet_proto::b64::encode(&policy.encode_signed(&signature).unwrap()),
            vec![],
        );
        lock.apply_to_map(&mut map.clone(), start).unwrap();
        assert_eq!(lock.policy_not_after(), Some(until));
        assert_eq!(lock.warned_policy_version, None);
        lock.warn_if_policy_expiring(until - 7 * 24 * 60 * 60);
        assert_eq!(lock.warned_policy_version, Some(2));
        assert_eq!(
            lock.apply_to_map(&mut map, until),
            Err(LockReject::PolicyExpired)
        );
    }

    fn policy_json(src: &str, dst: &str, port: u16) -> Vec<u8> {
        format!(
            r#"{{"rules":[{{"src":["tag:{src}"],"dst":["tag:{dst}"],"ports":["tcp:{port}"]}}],"tests":[],"endpoints":[]}}"#
        )
        .into_bytes()
    }

    fn peer_entry(
        byte: u8,
        name: &str,
        tags: &[&str],
        proof: Option<latchet_proto::netmap::PeerLock>,
    ) -> latchet_proto::netmap::Peer {
        use latchet_proto::netmap::Peer;
        use latchet_proto::policy::AllowList;
        Peer {
            ip6: latchet_proto::names::node_ip6(
                &latchet_proto::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("net"),
                &NodeId::from_bytes([byte; 32]),
            ),
            key: NodeId::from_bytes([byte; 32]),
            name: NodeName::parse(name).expect("name"),
            tags: tags
                .iter()
                .map(|tag| Tag::parse(tag).expect("tag"))
                .collect(),
            online: true,
            paused: false,
            endpoints: vec![],
            home_relay: None,
            services: vec![],
            allow_in: AllowList::canonicalise(vec![PortSpec::Any]),
            allow_out: AllowList::canonicalise(vec![PortSpec::Any]),
            lock: proof,
            offers: Default::default(),
            shared: false,
        }
    }

    fn test_map(policy: String, peers: Vec<latchet_proto::netmap::Peer>) -> Netmap {
        use latchet_proto::netmap::{Network, RelayTicket, SelfNode};
        Netmap {
            version: 7,
            network: Network {
                id: latchet_proto::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("net"),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: SelfNode {
                key: NodeId::from_bytes([0x11; 32]),
                name: NodeName::parse("api").expect("name"),
                // Hostile tags: a locked node must replace them with its grant's.
                tags: vec![Tag::parse("admin").expect("tag")],
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&latchet_proto::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("net"), &NodeId::from_bytes([0x11; 32])),},
            peers,
            relays: vec![],
            relay_ticket: RelayTicket::from_raw(
                br#"{"node":"1111111111111111111111111111111111111111111111111111111111111111","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1760003600}"#,
                &[0x44; 64],
            ),
            endpoints: vec![],
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: Some(policy),
            names: None,
            multihop_offers: None,
        }
    }

    #[test]
    fn signed_services_skip_system_names() {
        for tag in ["svc-wpad", "svc-isatap"] {
            let policy = serde_json::from_slice(&policy_json("agent", tag, 80)).unwrap();
            assert!(latchet_proto::names::signed_service_tags(&policy, "example").is_empty());
        }
    }

    #[test]
    fn service_bindings_come_only_from_signed_destinations_and_verified_tags() {
        use latchet_proto::names::{NameEntry, NameTarget};
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token(&admission, &network, admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .unwrap()
        .unwrap();
        let real = NodeId::from_bytes([0x22; 32]);
        let fake = NodeId::from_bytes([0x33; 32]);
        let mut map = test_map(
            signed_policy(&network, 1, policy_json("agent", "svc-web", 80)),
            vec![
                peer_entry(
                    0x22,
                    "a",
                    &[],
                    Some(peer_lock(&network, &admission, real, "a", &["svc-web"], 9)),
                ),
                peer_entry(
                    0x33,
                    "b",
                    &["svc-web"],
                    Some(peer_lock(&network, &admission, fake, "b", &["other"], 10)),
                ),
            ],
        );
        let mut oversized = map.clone();
        oversized.network.suffix = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(60),
        ]
        .join(".");
        assert!(matches!(
            lock.apply_to_map(&mut oversized, 1_760_000_001),
            Err(LockReject::UnusableMap)
        ));
        let mut collision = map.clone();
        collision.peers[1] = peer_entry(
            0x33,
            "web",
            &[],
            Some(peer_lock(&network, &admission, fake, "web", &["other"], 10)),
        );
        assert!(matches!(
            lock.apply_to_map(&mut collision, 1_760_000_001),
            Err(LockReject::UnusableMap)
        ));
        let name = "web.latchet.internal".to_owned();
        let external = NameEntry {
            name: "www.example.org".to_owned(),
            targets: vec![NameTarget::Node { key: real }],
        };
        map.names = Some(vec![
            NameEntry {
                name: "*.internal".to_owned(),
                targets: vec![NameTarget::Node { key: real }],
            },
            NameEntry {
                name: name.clone(),
                targets: vec![NameTarget::Node { key: fake }],
            },
            external.clone(),
        ]);
        lock.apply_to_map(&mut map, 1_760_000_001).unwrap();
        assert_eq!(
            map.names.unwrap(),
            vec![
                NameEntry {
                    name,
                    targets: vec![NameTarget::Node { key: real }]
                },
                external
            ]
        );
    }

    #[test]
    fn cached_signatures_do_not_admit_a_different_map_name() {
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token(&admission, &network, admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .unwrap()
        .unwrap();
        let peer_key = NodeId::from_bytes([0x22; 32]);
        let proof = peer_lock(&network, &admission, peer_key, "db", &["db"], 9);
        let original = test_map(
            signed_policy(&network, 1, policy_json("agent", "db", 5432)),
            vec![peer_entry(0x22, "db", &[], Some(proof))],
        );
        let mut first = original.clone();
        lock.apply_to_map(&mut first, 1_760_000_001).unwrap();
        assert_eq!(lock.dial_name(peer_key).unwrap().as_str(), "db");

        let mut mismatched = original.clone();
        mismatched.version += 1;
        mismatched.peers[0].name = NodeName::parse("other").unwrap();
        lock.apply_to_map(&mut mismatched, 1_760_000_001).unwrap();
        assert!(mismatched.peers.is_empty());
        assert!(lock.dial_name(peer_key).is_none());

        let mut corrected = original;
        corrected.version += 2;
        lock.apply_to_map(&mut corrected, 1_760_000_001).unwrap();
        assert_eq!(lock.dial_name(peer_key).unwrap().as_str(), "db");
    }

    #[test]
    fn failed_policy_write_preserves_the_floor_and_first_binding_survives_restart() {
        let dir = std::env::temp_dir().join(format!("latchet-lock-bind-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token(&admission, &network, admission_key);
        let node_key = NodeId::from_bytes([0x11; 32]);
        let mut lock = NetworkLock::from_token(&token, node_key, test_name(), 1_760_000_000)
            .unwrap()
            .unwrap()
            .with_state_dir(&dir)
            .unwrap();
        let file = dir.join(LOCK_STATE_FILE);
        let saved = dir.join("original");
        std::fs::rename(&file, &saved).unwrap();
        std::fs::create_dir(&file).unwrap();
        let document = policy_json("agent", "db", 5432);
        let mut newer = test_map(signed_policy(&network, 2, document.clone()), vec![]);
        assert!(matches!(
            lock.apply_to_map(&mut newer, 1_760_000_001),
            Err(LockReject::PersistPolicy(_))
        ));
        let mut at_floor = test_map(signed_policy(&network, 1, document), vec![]);
        assert!(matches!(
            lock.apply_to_map(&mut at_floor.clone(), 1_760_000_001),
            Err(LockReject::PersistPolicy(_))
        ));
        std::fs::remove_dir(&file).unwrap();
        std::fs::rename(&saved, &file).unwrap();
        lock.apply_to_map(&mut at_floor, 1_760_000_001).unwrap();

        let mut restored = NetworkLock::from_state_dir(&dir, node_key)
            .unwrap()
            .unwrap();
        let mut changed = test_map(
            signed_policy(&network, 1, policy_json("agent", "db", 22)),
            vec![],
        );
        assert_eq!(
            restored.apply_to_map(&mut changed, 1_760_000_001),
            Err(LockReject::PolicyChanged)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_rejects_a_higher_policy_that_omits_a_revocation() {
        let dir = std::env::temp_dir().join(format!("latchet-lock-revoked-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let token = locked_token(&admission, &network, admission_key);
        let node_key = NodeId::from_bytes([0x11; 32]);
        let mut lock = NetworkLock::from_token(&token, node_key, test_name(), 1_760_000_000)
            .unwrap()
            .unwrap()
            .with_state_dir(&dir)
            .unwrap();
        let document = policy_json("agent", "db", 5432);
        let policy = SignedPolicy {
            version: 1,
            policy_bytes: document.clone(),
            revoked_grants: vec![[9; GRANT_ID_LEN]],
            revoked_nodes: vec![NodeId::from_bytes([0x22; 32])],
            not_after: None,
            revoked_before: 0,
        };
        let signature = sign_with(&network, &policy.sign_bytes());
        let mut map = test_map(
            latchet_proto::b64::encode(&policy.encode_signed(&signature).unwrap()),
            vec![],
        );
        lock.apply_to_map(&mut map, 1_760_000_001).unwrap();
        let mut restored = NetworkLock::from_state_dir(&dir, node_key)
            .unwrap()
            .unwrap();
        let mut omitted = test_map(signed_policy(&network, 2, document), vec![]);
        assert_eq!(
            restored.apply_to_map(&mut omitted, 1_760_000_001),
            Err(LockReject::MissingRevocations)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_locked_node_replaces_the_controls_compiled_view() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let (peer_admission, _) = key_pair();
        let (shadow_admission, shadow_key) = key_pair();
        // A correctly formed proof whose grant signature was tampered with: the
        // chain must fail even though every field decodes.
        let valid = peer_lock(
            &network_document,
            &shadow_admission,
            shadow_key,
            "shadow",
            &["db"],
            8,
        );
        let mut tampered_grant = valid.grant_bytes().expect("decode");
        // Flip a byte of the appended ed25519 signature, not the type prefix:
        // the object still decodes and only verification fails.
        let last = tampered_grant.len() - 1;
        tampered_grant[last] ^= 0xff;
        let forged = latchet_proto::netmap::PeerLock::new(
            &tampered_grant,
            &valid.member_bytes().expect("decode"),
        );
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let document = policy_json("agent", "db", 5432);
        let policy = signed_policy(&network_document, 1, document);
        // The map carries a legitimate peer, a peer with a valid chain the
        // control plane gave hostile tags and any-port access to, and an
        // injected peer with no proof at all.
        let mut map = test_map(
            policy,
            vec![
                peer_entry(
                    0x22,
                    "db",
                    &["admin"],
                    Some(peer_lock(
                        &network_document,
                        &peer_admission,
                        NodeId::from_bytes([0x22; 32]),
                        "db",
                        &["db"],
                        9,
                    )),
                ),
                peer_entry(0x44, "shadow", &["db"], None),
                peer_entry(0x55, "forged", &["db"], Some(forged)),
            ],
        );
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("the map must verify");
        // Only the peer whose chain verified survives; its tags are the
        // grant's, and its allow lists are the locally computed ones.
        assert_eq!(map.peers.len(), 1);
        let db = &map.peers[0];
        assert_eq!(db.name.as_str(), "db");
        assert_eq!(db.tags, vec![Tag::parse("db").expect("tag")]);
        assert!(db.allow_out.allows(latchet_proto::policy::Proto::Tcp, 5432));
        assert!(!db.allow_out.allows(latchet_proto::policy::Proto::Tcp, 22));
        assert!(db.allow_in.is_empty());
        assert!(db.lock.is_none());
        // The node's own tags are its grant's, not the map's.
        assert_eq!(map.self_node.tags, vec![Tag::parse("agent").expect("tag")]);
        assert_eq!(lock.policy_version(), 1);
    }

    #[test]
    fn a_locked_node_ignores_a_proof_copied_onto_another_key() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let (admin_admission, _) = key_pair();
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        // The admin member's genuine proof, as every map publishes it.
        let admin_proof = peer_lock(
            &network_document,
            &admin_admission,
            NodeId::from_bytes([0x22; 32]),
            "admin",
            &["admin"],
            7,
        );
        let policy = signed_policy(&network_document, 1, policy_json("admin", "agent", 22));
        // The control plane attaches that proof to a key it holds.
        let mut map = test_map(
            policy,
            vec![peer_entry(0x66, "evil", &["admin"], Some(admin_proof))],
        );
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("the map must verify");
        assert!(
            map.peers.is_empty(),
            "a transplanted proof must not admit the key it was copied onto"
        );
    }

    #[test]
    fn a_locked_node_rejects_a_replayed_or_unsigned_policy() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let document = policy_json("agent", "db", 5432);
        let good = signed_policy(&network_document, 3, document.clone());
        let mut map = test_map(good, vec![]);
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("first map");
        // An older signed policy cannot roll the node back.
        let (other_document, _) = key_pair();
        let replay = signed_policy(&network_document, 2, document.clone());
        let mut older = test_map(replay, vec![]);
        older.version = 8;
        assert_eq!(
            lock.apply_to_map(&mut older, 1_760_000_001),
            Err(LockReject::OldPolicy {
                offered: 2,
                accepted: 3
            })
        );
        // A policy signed by anything but the pinned network key is refused.
        let forged = signed_policy(&other_document, 4, document);
        let mut forged_map = test_map(forged, vec![]);
        forged_map.version = 9;
        assert_eq!(
            lock.apply_to_map(&mut forged_map, 1_760_000_001),
            Err(LockReject::BadPolicy)
        );
        // A map without any signed policy is refused too.
        let mut unsigned = test_map(String::new(), vec![]);
        unsigned.version = 10;
        unsigned.lock_policy = None;
        assert_eq!(
            lock.apply_to_map(&mut unsigned, 1_760_000_001),
            Err(LockReject::NoPolicy)
        );
    }

    #[test]
    fn a_restart_without_a_token_reads_the_pinned_material_back() {
        let directory = std::env::temp_dir().join(format!(
            "latchet-lock-state-{}-{}",
            std::process::id(),
            crate::node::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create");
        let (admission_document, admission_key) = key_pair();
        let (network_document, network_key) = key_pair();
        let token = locked_token(&admission_document, &network_document, admission_key);
        let node_key = NodeId::from_bytes([0x11; 32]);
        let lock = NetworkLock::from_token(&token, node_key, test_name(), 1_760_000_000)
            .expect("token")
            .expect("locked")
            .with_state_dir(&directory)
            .expect("state dir");
        assert!(directory.join(LOCK_STATE_FILE).exists());
        drop(lock);

        let restored = NetworkLock::from_state_dir(&directory, node_key)
            .expect("load")
            .expect("the directory pins a lock");
        assert_eq!(restored.network_key(), network_key);
        assert_eq!(
            restored.own_tags(),
            token.lock().expect("material").grant.tags.as_slice()
        );
        // The proof survived and still names this node.
        let (_, _, member, _) = restored.proof().decode().expect("proof");
        assert_eq!(member.node_key, node_key);
        // Another identity may not adopt the directory.
        assert!(NetworkLock::from_state_dir(&directory, NodeId::from_bytes([0x12; 32])).is_err());
        // A directory without lock material belongs to an unlocked network.
        let empty = std::env::temp_dir().join(format!(
            "latchet-lock-empty-{}-{}",
            std::process::id(),
            crate::node::unix_now()
        ));
        std::fs::create_dir_all(&empty).expect("create");
        assert!(NetworkLock::from_state_dir(&empty, node_key)
            .expect("load")
            .is_none());
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn an_unlocked_token_leaves_the_node_unlocked() {
        let token = JoinToken::new(
            ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
            NodeId::from_bytes([0x9f; 32]),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
        );
        let lock = NetworkLock::from_token(&token, NodeId::from_bytes([0x11; 32]), test_name(), 0)
            .expect("an unlocked token is not an error");
        assert!(lock.is_none());
    }

    #[test]
    fn a_peer_renamed_in_the_map_is_ignored() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let (peer_admission, _) = key_pair();
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        // The declaration signs "db" and its grant carries tag db, so the
        // policy would allow it on port 5432 if the peer were trusted. The map
        // claims the same key is "admin": the mismatch must drop it.
        let proof = peer_lock(
            &network_document,
            &peer_admission,
            NodeId::from_bytes([0x22; 32]),
            "db",
            &["db"],
            9,
        );
        let policy = signed_policy(&network_document, 1, policy_json("agent", "db", 5432));
        let mut map = test_map(
            policy,
            vec![peer_entry(0x22, "admin", &["db"], Some(proof))],
        );
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("the map's policy verifies");
        assert!(
            map.peers.is_empty(),
            "a peer whose map name differs from the name it signed must be ignored"
        );
    }

    #[test]
    fn one_undecodable_peer_chain_does_not_reject_the_whole_map() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let (peer_admission, _) = key_pair();
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let good = peer_lock(
            &network_document,
            &peer_admission,
            NodeId::from_bytes([0x22; 32]),
            "db",
            &["db"],
            9,
        );
        let broken = latchet_proto::netmap::PeerLock::new(b"not a grant", b"not a member");
        let policy = signed_policy(&network_document, 1, policy_json("agent", "db", 5432));
        let mut map = test_map(
            policy,
            vec![
                peer_entry(0x22, "db", &["db"], Some(good)),
                peer_entry(0x33, "broken", &["db"], Some(broken)),
            ],
        );
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("one malformed peer must not take the map down");
        assert_eq!(map.peers.len(), 1);
        assert_eq!(map.peers[0].name.as_str(), "db");
        assert!(map.peers.iter().all(|peer| peer.name.as_str() != "broken"));
    }

    #[test]
    fn a_map_that_renames_the_node_is_refused() {
        let (admission, admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let token = locked_token(&admission, &network_document, admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let policy = signed_policy(&network_document, 1, policy_json("agent", "db", 5432));
        let mut map = test_map(policy, vec![]);
        map.self_node.name = NodeName::parse("other").expect("name");
        assert_eq!(
            lock.apply_to_map(&mut map, 1_760_000_001),
            Err(LockReject::NameMismatch {
                signed: test_name(),
                assigned: NodeName::parse("other").expect("name"),
            })
        );
    }

    #[test]
    fn the_grants_policy_version_is_the_first_join_floor() {
        let (admission, admission_key) = key_pair();
        let (network_document, _) = key_pair();
        // The key was created when the network was at policy version 3.
        let token = locked_token_with_policy(&admission, &network_document, admission_key, 3);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let policy = signed_policy(&network_document, 2, policy_json("agent", "db", 5432));
        let mut map = test_map(policy, vec![]);
        assert_eq!(
            lock.apply_to_map(&mut map, 1_760_000_001),
            Err(LockReject::OldPolicy {
                offered: 2,
                accepted: 3
            })
        );
        // A policy at the floor or later still applies.
        let fresh = signed_policy(&network_document, 3, policy_json("agent", "db", 5432));
        let mut map = test_map(fresh, vec![]);
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("the floor version applies");
        assert_eq!(lock.policy_version(), 3);
    }

    #[test]
    fn a_token_for_another_network_does_not_adopt_a_pinned_directory() {
        let directory = std::env::temp_dir().join(format!(
            "latchet-lock-network-{}-{}",
            std::process::id(),
            crate::node::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create");
        let (first_admission, first_key) = key_pair();
        let (first_network, _) = key_pair();
        let first = locked_token(&first_admission, &first_network, first_key);
        NetworkLock::from_token(
            &first,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked")
        .with_state_dir(&directory)
        .expect("pins the directory");
        // A token for a different locked network must not overwrite it.
        let (second_admission, second_key) = key_pair();
        let (second_network, _) = key_pair();
        let second = locked_token(&second_admission, &second_network, second_key);
        let lock = NetworkLock::from_token(
            &second,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let error = match lock.with_state_dir(&directory) {
            Ok(_) => panic!("a different network must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(std::fs::metadata(directory.join(LOCK_STATE_FILE)).is_ok());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_directory_pins_a_lock_only_when_it_has_lock_material() {
        let directory = std::env::temp_dir().join(format!(
            "latchet-lock-pinned-{}-{}",
            std::process::id(),
            crate::node::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create");
        assert!(!NetworkLock::state_pins_lock(&directory).expect("empty"));
        let (admission, admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let token = locked_token(&admission, &network_document, admission_key);
        NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked")
        .with_state_dir(&directory)
        .expect("pins");
        assert!(NetworkLock::state_pins_lock(&directory).expect("pinned"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_pinned_directory_refuses_an_unlocked_token() {
        use crate::node::{Node, NodeConfig};
        use crate::state::StateLocation;
        let directory = std::env::temp_dir().join(format!(
            "latchet-lock-start-{}-{}",
            std::process::id(),
            crate::node::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create");
        let (admission, admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let token = locked_token(&admission, &network_document, admission_key);
        NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked")
        .with_state_dir(&directory)
        .expect("pins");
        let unlocked = JoinToken::new(
            ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
            NodeId::from_bytes([0x9f; 32]),
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
        );
        let config =
            NodeConfig::new(StateLocation::Directory(directory.clone())).with_token(unlocked);
        let error = match Node::start(config).await {
            Ok(_) => panic!("a pinned node must not unlock"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_join_token_with_a_fixed_name_rejects_any_other_name() {
        let (admission, admission_key) = key_pair();
        let (network_document, _) = key_pair();
        // The grant fixes "api"; the node asks for "worker".
        let token = locked_token_with(
            &admission,
            &network_document,
            admission_key,
            1,
            Some("api"),
            None,
        );
        let error = match NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            NodeName::parse("worker").expect("name"),
            1_760_000_000,
        ) {
            Ok(_) => panic!("a name the grant does not fix must fail the join"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::JoinSecretInvalid);
        // The error says what happened and what to do, per the error rules.
        assert!(error.message.contains("api"));
        assert!(!error.hint.is_empty());

        // The fixed name itself joins.
        let lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            NodeName::parse("api").expect("name"),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        assert_eq!(lock.name().as_str(), "api");
    }

    #[test]
    fn a_peer_whose_grant_fixes_another_name_is_ignored() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let (peer_admission, _) = key_pair();
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        // A grant that fixes "admin" while the declaration signs "db": the
        // chain verifies nowhere, so the peer must vanish from the local view.
        let proof = peer_lock_fixed(
            &network_document,
            &peer_admission,
            NodeId::from_bytes([0x22; 32]),
            "db",
            &["db"],
            9,
            Some("admin"),
        );
        let policy = signed_policy(&network_document, 1, policy_json("agent", "db", 5432));
        let mut map = test_map(policy, vec![peer_entry(0x22, "db", &["db"], Some(proof))]);
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("the map's policy verifies");
        assert!(
            map.peers.is_empty(),
            "a peer whose grant fixes another name must be ignored"
        );
    }

    #[test]
    fn two_verified_members_with_the_same_name_resolve_to_nothing() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        // Two verified members that both signed "db". The wire map cannot
        // carry two peers under one name, but the rule is checked on the
        // verified identities themselves, so it holds even for a map that
        // arrived by another path.
        let verified = BTreeMap::from([
            (
                NodeId::from_bytes([0x22; 32]),
                VerifiedPeer {
                    name: NodeName::parse("db").expect("name"),
                    tags: vec![Tag::parse("db").expect("tag")],
                    not_after: None,
                    grant_id: [0; lock::GRANT_ID_LEN],
                },
            ),
            (
                NodeId::from_bytes([0x33; 32]),
                VerifiedPeer {
                    name: NodeName::parse("db").expect("name"),
                    tags: vec![Tag::parse("db").expect("tag")],
                    not_after: None,
                    grant_id: [0; lock::GRANT_ID_LEN],
                },
            ),
        ]);
        let poisoned = lock.poisoned_names(&verified);
        assert_eq!(poisoned.len(), 1);
        assert!(poisoned.contains(&NodeName::parse("db").expect("name")));

        // A node: selector on the duplicated name matches nothing in either
        // direction, while a tag rule on the same peers still allows the port.
        let document: PolicyDocument =
            serde_json::from_str(
                r#"{"rules":[{"src":["tag:agent"],"dst":["node:db"],"ports":["tcp:5432"]},{"src":["tag:agent"],"dst":["tag:db"],"ports":["tcp:9999"]}],"tests":[],"endpoints":[]}"#,
            )
            .expect("policy");
        let self_ident = NodeIdent {
            name: lock.name(),
            tags: lock.own_tags(),
        };
        let peers = verified
            .iter()
            .map(|(key, peer)| {
                (
                    *key,
                    NodeIdent {
                        name: &peer.name,
                        tags: &peer.tags,
                    },
                )
            })
            .collect::<Vec<_>>();
        let table =
            lock::local_allow_out_with(&document, &self_ident, peers.iter().copied(), &poisoned);
        // The node: rule's port never appears; the tag rule's port does, which
        // is the specified split: the name resolves to nothing, tags still do.
        assert!(
            table
                .values()
                .all(|list| !list.allows(latchet_proto::policy::Proto::Tcp, 5432)),
            "a node: selector on a name two members signed must allow nothing"
        );
        assert!(table
            .values()
            .all(|list| list.allows(latchet_proto::policy::Proto::Tcp, 9999)));
        // The tag rule is unaffected by the poisoned name: it allows the port
        // to both members, so a duplicate name never widens or narrows tags.
        let tag_document: PolicyDocument =
            serde_json::from_str(
                r#"{"rules":[{"src":["tag:agent"],"dst":["tag:db"],"ports":["tcp:5432"]}],"tests":[],"endpoints":[]}"#,
            )
            .expect("policy");
        let table = lock::local_allow_out_with(
            &tag_document,
            &self_ident,
            peers.iter().copied(),
            &poisoned,
        );
        assert_eq!(table.len(), 2);
        assert!(table
            .values()
            .all(|list| list.allows(latchet_proto::policy::Proto::Tcp, 5432)));
    }

    #[test]
    fn a_route_does_not_serve_a_name_two_members_signed() {
        let member = |byte: u8, name: &str| {
            (
                NodeId::from_bytes([byte; 32]),
                VerifiedPeer {
                    name: NodeName::parse(name).expect("name"),
                    tags: vec![Tag::parse("staff").expect("tag")],
                    not_after: None,
                    grant_id: [0; lock::GRANT_ID_LEN],
                },
            )
        };
        let verified = BTreeMap::from([
            member(0x22, "laptop"),
            member(0x33, "laptop"),
            member(0x44, "desk"),
        ]);
        let poisoned = std::collections::BTreeSet::from([NodeName::parse("laptop").expect("name")]);
        let name_to_key: HashMap<&NodeName, NodeId> = verified
            .iter()
            .filter(|(_, peer)| !poisoned.contains(&peer.name))
            .map(|(key, peer)| (&peer.name, *key))
            .collect();
        let router = NodeName::parse("router").expect("name");
        let sources = |src: &str| {
            let document: PolicyDocument = serde_json::from_str(&format!(
                r#"{{"rules":[],"tests":[],"endpoints":[],"routes":[{{"name":"lan","src":["{src}"],"via":"node:router","targets":["10.20.0.0/24"],"ports":["tcp:80"]}}]}}"#
            ))
            .expect("policy");
            let ident = NodeIdent {
                name: &router,
                tags: &[],
            };
            let (_, incoming) = local_routes(
                &document,
                &router,
                &ident,
                &verified,
                &name_to_key,
                &poisoned,
            );
            incoming.into_iter().flat_map(|route| route.src).count()
        };
        assert_eq!(sources("node:laptop"), 0);
        assert_eq!(sources("node:desk"), 1);
        assert_eq!(sources("tag:staff"), 3);
        // The other router of the same route is not a source of it.
        let document: PolicyDocument = serde_json::from_str(
            r#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"lan","src":["*"],"via":["node:router","node:desk"],"targets":["10.20.0.0/24"],"ports":["tcp:80"]}]}"#,
        )
        .expect("policy");
        let ident = NodeIdent {
            name: &router,
            tags: &[],
        };
        let (_, incoming) = local_routes(
            &document,
            &router,
            &ident,
            &verified,
            &name_to_key,
            &poisoned,
        );
        assert!(!incoming[0].src.contains(&NodeId::from_bytes([0x44; 32])));
        assert_eq!(incoming[0].src.len(), 2);
    }

    #[test]
    fn a_peer_signing_this_nodes_own_name_resolves_to_nothing() {
        let (self_admission, self_admission_key) = key_pair();
        let (network_document, _) = key_pair();
        let (peer_admission, _) = key_pair();
        // This node is "api"; a peer also signed "api".
        let token = locked_token(&self_admission, &network_document, self_admission_key);
        let mut lock = NetworkLock::from_token(
            &token,
            NodeId::from_bytes([0x11; 32]),
            test_name(),
            1_760_000_000,
        )
        .expect("token")
        .expect("locked");
        let proof = peer_lock(
            &network_document,
            &peer_admission,
            NodeId::from_bytes([0x22; 32]),
            "api",
            &["db"],
            9,
        );
        let policy = signed_policy(
            &network_document,
            1,
            br#"{"rules":[{"src":["node:api"],"dst":["tag:db"],"ports":["tcp:5432"]}],"tests":[],"endpoints":[]}"#.to_vec(),
        );
        let mut map = test_map(policy, vec![peer_entry(0x22, "api", &["db"], Some(proof))]);
        lock.apply_to_map(&mut map, 1_760_000_001)
            .expect("the map's policy verifies");
        // The peer signed this node's own name: node:api resolves to nothing
        // here in either direction, so neither the peer nor this node gains a
        // port from the rule, and the node keeps its own name (the map never
        // renamed it, so it was not refused).
        for peer in &map.peers {
            assert!(
                peer.allow_in.is_empty(),
                "a selector naming this node must not reach a peer that stole its name"
            );
            assert!(
                peer.allow_out.is_empty(),
                "a node: selector on a duplicated own name must not open this node's side either"
            );
        }
        assert_eq!(map.self_node.name, test_name());
    }

    #[test]
    fn indexed_apply_to_map_matches_reference_evaluator() {
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let now = 1_760_000_001;
        let token = locked_token(&admission, &network, admission_key);
        let self_key = NodeId::from_bytes([0x11; 32]);
        let mut lock = NetworkLock::from_token(&token, self_key, test_name(), now)
            .unwrap()
            .unwrap();

        let p_client = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x25; 32]),
            "client",
            &["client"],
            14,
        );
        let p_db = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x21; 32]),
            "db",
            &["db", "svc-web"],
            10,
        );
        let p_dup1 = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x22; 32]),
            "dup",
            &["worker"],
            11,
        );
        let p_dup2 = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x23; 32]),
            "dup",
            &["other"],
            12,
        );
        let p_router = peer_lock(
            &network,
            &admission,
            NodeId::from_bytes([0x24; 32]),
            "gw",
            &["router"],
            13,
        );

        let doc_json = br#"{
            "rules": [
                {"src": ["tag:agent"], "dst": ["tag:svc-web"], "ports": ["tcp:443"]},
                {"src": ["node:api"], "dst": ["node:db", "node:dup"], "ports": ["tcp:5432"]},
                {"src": ["tag:client"], "dst": ["tag:agent"], "ports": ["tcp:8080"]},
                {"src": ["tag:worker"], "dst": ["*"], "ports": ["udp:53"]}
            ],
            "tests": [],
            "endpoints": [
                {"name": "pub-db", "gateway": "node:api", "listen": "tcp:8443", "target": "node:db", "port": "tcp:5432", "allow_cidrs": ["10.0.0.0/8"], "expires_at": null},
                {"name": "pub-dup", "gateway": "node:api", "listen": "tcp:8444", "target": "node:dup", "port": "tcp:80", "allow_cidrs": ["10.0.0.0/8"], "expires_at": null},
                {"name": "pub-in", "gateway": "node:gw", "listen": "tcp:8445", "target": "node:api", "port": "tcp:9090", "allow_cidrs": ["10.0.0.0/8"], "expires_at": null}
            ],
            "routes": [
                {"name": "egress", "via": ["node:gw", "node:dup"], "targets": ["10.20.0.0/16"], "ports": ["tcp:443"], "src": ["tag:agent"]},
                {"name": "served-tag", "via": ["node:api", "node:gw"], "targets": ["10.30.0.0/16"], "ports": ["tcp:80"], "src": ["tag:worker", "node:db", "node:dup"]}
            ]
        }"#;
        let policy = signed_policy(&network, 1, doc_json.to_vec());
        let mut map = test_map(
            policy,
            vec![
                peer_entry(0x25, "client", &[], Some(p_client)),
                peer_entry(0x21, "db", &[], Some(p_db)),
                peer_entry(0x22, "dup", &[], Some(p_dup1)),
                peer_entry(0x23, "dup", &[], Some(p_dup2)),
                peer_entry(0x24, "gw", &[], Some(p_router)),
            ],
        );
        map.names = Some(vec![
            latchet_proto::names::NameEntry {
                name: "ext.example.com".to_owned(),
                targets: vec![
                    latchet_proto::names::NameTarget::Node { key: self_key },
                    latchet_proto::names::NameTarget::Node {
                        key: NodeId::from_bytes([0x21; 32]),
                    },
                    latchet_proto::names::NameTarget::Node {
                        key: NodeId::from_bytes([0x25; 32]),
                    },
                ],
            },
            latchet_proto::names::NameEntry {
                name: "inside.latchet.internal".to_owned(),
                targets: vec![latchet_proto::names::NameTarget::Node {
                    key: NodeId::from_bytes([0x21; 32]),
                }],
            },
        ]);

        lock.apply_to_map(&mut map, now).expect("apply_to_map");

        // db: allow_out tcp:443 + tcp:5432 (and implicit ingress tcp:5432).
        let db = map
            .peers
            .iter()
            .find(|p| p.key == NodeId::from_bytes([0x21; 32]))
            .expect("db kept");
        assert_eq!(
            db.allow_out,
            AllowList::canonicalise(vec![PortSpec::tcp(443), PortSpec::tcp(5432)])
        );
        assert!(db.allow_in.is_empty());

        // dup1 (worker): poisoned name blocks node:dup, wildcard inbound udp:53 still works.
        let dup1 = map
            .peers
            .iter()
            .find(|p| p.key == NodeId::from_bytes([0x22; 32]))
            .expect("dup1 kept");
        assert!(dup1.allow_out.is_empty());
        assert_eq!(
            dup1.allow_in,
            AllowList::canonicalise(vec![PortSpec::udp(53)])
        );

        // dup2 (other): poisoned name blocks node:dup and no tag rule matches, so dropped.
        assert!(map
            .peers
            .iter()
            .all(|p| p.key != NodeId::from_bytes([0x23; 32])));

        // gw: implicit ingress pub-in grants allow_in tcp:9090.
        let gw = map
            .peers
            .iter()
            .find(|p| p.key == NodeId::from_bytes([0x24; 32]))
            .expect("gw kept");
        assert!(gw.allow_out.is_empty());
        assert_eq!(
            gw.allow_in,
            AllowList::canonicalise(vec![PortSpec::tcp(9090)])
        );

        // Ingress served by self: pub-db kept, pub-dup skipped because dup is poisoned.
        assert_eq!(map.endpoints.len(), 1);
        assert_eq!(map.endpoints[0].name, "pub-db");
        assert_eq!(map.endpoints[0].target, NodeId::from_bytes([0x21; 32]));

        // Routes: egress uses gw (poisoned standby dup omitted); served-tag matches db + dup1.
        let routes_out = map.self_node.routes_out.as_ref().expect("routes_out");
        assert_eq!(routes_out.len(), 1);
        assert_eq!(routes_out[0].via, NodeId::from_bytes([0x24; 32]));
        assert!(routes_out[0].standby.is_empty());

        let routes_in = map.self_node.routes_in.as_ref().expect("routes_in");
        assert_eq!(routes_in.len(), 1);
        assert_eq!(routes_in[0].name, "served-tag");
        assert_eq!(
            routes_in[0].src,
            vec![
                NodeId::from_bytes([0x21; 32]),
                NodeId::from_bytes([0x22; 32])
            ]
        );

        // Names: ext.example.com keeps self + db (not inbound-only client); web.latchet.internal has db.
        let names = map.names.as_ref().expect("names");
        assert_eq!(names.len(), 2);
        assert_eq!(names[0].name, "ext.example.com");
        assert_eq!(
            names[0].targets,
            vec![
                latchet_proto::names::NameTarget::Node { key: self_key },
                latchet_proto::names::NameTarget::Node {
                    key: NodeId::from_bytes([0x21; 32])
                },
            ]
        );
        assert_eq!(names[1].name, "web.latchet.internal");
        assert_eq!(
            names[1].targets,
            vec![latchet_proto::names::NameTarget::Node {
                key: NodeId::from_bytes([0x21; 32])
            }]
        );
    }

    #[test]
    fn verified_cache_avoids_reverification_above_4096_peers_and_prunes_on_overflow() {
        let (admission, admission_key) = key_pair();
        let (network, _) = key_pair();
        let now = 1_760_000_001;
        let token = locked_token(&admission, &network, admission_key);
        let self_key = NodeId::from_bytes([0x11; 32]);
        let mut lock = NetworkLock::from_token(&token, self_key, test_name(), now)
            .unwrap()
            .unwrap();

        let peer_count = 5_000usize;
        let grant = Grant {
            id: [0x55; GRANT_ID_LEN],
            tags: vec![Tag::parse("worker").unwrap()],
            ephemeral: false,
            admit_until: None,
            max_members: peer_count as u16,
            grant_pub: admission_key,
            policy_version: 1,
            name: None,
        };
        let grant_sig = sign_with(&network, &grant.sign_bytes());
        let encoded_grant = grant.encode_signed(&grant_sig);
        let net_id = latchet_proto::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap();

        let mut peers = Vec::with_capacity(peer_count);
        for i in 0..peer_count {
            let mut raw = [0u8; 32];
            raw[0] = (i >> 8) as u8;
            raw[1] = i as u8;
            raw[2] = 0x77;
            let key = NodeId::from_bytes(raw);
            let name = NodeName::parse(&format!("n-{i:05}")).unwrap();
            let member = MemberDeclaration {
                node_key: key,
                grant_id: grant.id,
                name: name.clone(),
                issued_at: now - 1,
                member_until: None,
            };
            let member_sig = sign_with(&admission, &member.sign_bytes());
            let proof = latchet_proto::netmap::PeerLock::new(
                &encoded_grant,
                &member.encode_signed(&member_sig),
            );
            let mut entry = peer_entry(0x22, "placeholder", &[], Some(proof));
            entry.key = key;
            entry.name = name;
            entry.ip6 = latchet_proto::names::node_ip6(&net_id, &key);
            peers.push(entry);
        }

        let policy = signed_policy(&network, 1, policy_json("agent", "worker", 443));
        let template = test_map(policy, peers);

        // First apply populates the cache for all 5,000 peers (> 4,096).
        let mut first = template.clone();
        lock.apply_to_map(&mut first, now).expect("first apply");
        assert_eq!(first.peers.len(), peer_count);
        assert_eq!(lock.peer_sig_verifications, peer_count);
        assert_eq!(lock.verified_cache.len(), peer_count);

        // Second identical apply must hit the cache for every peer (0 Ed25519 verifications).
        let mut second = template.clone();
        lock.apply_to_map(&mut second, now).expect("second apply");
        assert_eq!(second.peers.len(), peer_count);
        assert_eq!(
            lock.peer_sig_verifications, peer_count,
            "second identical map update above 4,096 peers must trigger zero Ed25519 peer verifications"
        );

        // Fill cache with stale digests up to VERIFIED_CACHE_LIMIT and add one
        // new peer to trigger overflow pruning: active peers must stay cached.
        let mut stale_idx = 0u64;
        while lock.verified_cache.len() < VERIFIED_CACHE_LIMIT {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&stale_idx.to_le_bytes());
            digest[31] = 0xfe;
            lock.verified_cache.insert(digest);
            stale_idx += 1;
        }
        let extra_key = NodeId::from_bytes([0xee; 32]);
        let extra_proof = peer_lock(
            &network,
            &admission,
            extra_key,
            "z-extra",
            &["worker"],
            0x66,
        );
        let mut with_extra = template.clone();
        with_extra
            .peers
            .push(peer_entry(0xee, "z-extra", &[], Some(extra_proof)));
        lock.apply_to_map(&mut with_extra, now)
            .expect("overflow apply");
        assert_eq!(with_extra.peers.len(), peer_count + 1);
        assert!(lock.verified_cache.len() <= VERIFIED_CACHE_LIMIT);
        assert_eq!(lock.peer_sig_verifications, peer_count + 1);

        // A follow-up apply of the same 5,001-peer map must still trigger 0 verifications.
        let mut after_prune = template;
        let extra_proof_again = peer_lock(
            &network,
            &admission,
            extra_key,
            "z-extra",
            &["worker"],
            0x66,
        );
        after_prune
            .peers
            .push(peer_entry(0xee, "z-extra", &[], Some(extra_proof_again)));
        lock.apply_to_map(&mut after_prune, now)
            .expect("after prune apply");
        assert_eq!(
            lock.peer_sig_verifications,
            peer_count + 1,
            "active peers must remain cached after overflow pruning"
        );
    }
}
