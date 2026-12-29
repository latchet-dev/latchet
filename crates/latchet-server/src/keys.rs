// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Join keys and the server's long lived key.
//!
//! A join key is generated here and only the SHA-256 digest of its decoded
//! bytes is stored, so a copy of the data directory cannot be used to join the
//! network. The server key is loaded from the data directory and is the single
//! key behind the control channel certificate, the relay ticket signature and
//! the server key member of every join key.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, RwLock};

use latchet_core::tls::{Identity, TlsError};
use latchet_proto::b64;
use latchet_proto::discovery::{DiscoveryDocument, SHORT_SECRET_BYTES};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId, NodeName, Tag,
};
use latchet_proto::limits::{MAX_DELEGATED_CHILDREN, MAX_MINT_TTL_SECS, MAX_TAGS_PER_NODE};
use latchet_proto::netmap::{
    PeerRelayTicketPayload, RelayTicket, RelayTicketPayload, ServerKeyNext,
};
use latchet_proto::sign::{peer_relay_ticket_signing_input, relay_ticket_signing_input};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Number of random bytes in a generated join key.
///
/// Thirty-two bytes encode to forty-three base64url characters, which the
/// protocol accepts and which leaves almost no room for guessing.
pub const SECRET_BYTES: usize = 32;
pub use latchet_control::netmap::{
    ticket_refresh_seconds, TICKET_LIFETIME_SECS, TICKET_REFRESH_SECS,
};

/// File name of the server key inside the data directory.
pub const SERVER_KEY_FILE: &str = "server.key";
/// File name of the announced next server key inside the data directory.
///
/// The file holds the next key's seed and the switch time, so a restart after
/// the switch presents the next key without operator action. It is written only
/// by `admin server-key rotate` and is never touched by a plain start.
pub const SERVER_KEY_NEXT_FILE: &str = "server.key.next";
/// Largest accepted next-key file.
const MAX_NEXT_KEY_FILE: u64 = 1024;
/// How long after the switch the previous server key stays trusted.
pub const OLD_KEY_TRUST_SECS: u64 = 7 * 24 * 60 * 60;
/// Smallest lead time a rotation may have before it switches, in seconds.
///
/// The next key must be announced at least an hour ahead so a node that
/// reconnects only occasionally still has a chance to learn it. A server that
/// was initialised with a shorter lead (a lab) validates against its own value.
pub const MIN_ROTATION_LEAD_SECS: u64 = 60 * 60;

/// Why key material could not be produced, stored or loaded.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// The operating system random number generator failed.
    #[error("the system random number generator is unavailable")]
    Random,
    /// A generated secret did not match the documented secret format.
    #[error("the generated join key is not in the documented format")]
    Secret,
    /// The server key file does not contain a canonical 32 byte seed.
    #[error("the server key file does not contain a 32 byte hexadecimal seed")]
    InvalidServerKey,
    /// A file operation failed.
    #[error("the server key file could not be read or written: {0}")]
    Io(#[from] io::Error),
    /// The TLS identity could not be built from the key.
    #[error("the server key could not be turned into a TLS identity: {0}")]
    Tls(#[from] TlsError),
    /// The announced next key file is unreadable or not the documented shape.
    #[error("the announced next server key file is not usable: {0}")]
    NextKey(String),
    /// A rotation is already recorded for this data directory.
    #[error("this data directory already has an announced next server key")]
    RotationDeclared,
}

/// The server's long lived ed25519 key.
///
/// The seed is the only persisted secret. The identity built from it presents
/// the control channel certificate and the same key signs relay tickets, so a
/// node that pins the key from its join key can verify both.
pub struct ServerKey {
    identity: Arc<Identity>,
    signing: Ed25519KeyPair,
}

impl ServerKey {
    /// Generates a new key from the operating system random number generator.
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *seed)
            .map_err(|_| KeyError::Random)?;
        Self::from_seed(&seed)
    }

    /// Rebuilds the key from its 32 byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, KeyError> {
        let identity = Arc::new(Identity::from_seed(seed)?);
        let signing =
            Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| KeyError::InvalidServerKey)?;
        // The identity and the signing key must describe the same key; if they
        // ever disagree the network would hand out tickets it cannot verify.
        if identity.node_key() != public_key_bytes(&signing) {
            return Err(KeyError::InvalidServerKey);
        }
        Ok(Self { identity, signing })
    }

    /// Loads the key from the data directory.
    pub fn load(data_dir: &Path) -> Result<Self, KeyError> {
        let path = data_dir.join(SERVER_KEY_FILE);
        let text = Zeroizing::new(fs::read_to_string(&path)?);
        let seed = parse_seed(&text)?;
        Self::from_seed(&seed)
    }

    /// Writes the key to the data directory with owner-only permissions.
    pub fn save(&self, data_dir: &Path) -> Result<(), KeyError> {
        let seed = self.identity.to_seed();
        let text = encode_seed_hex(&seed, true);
        let path = data_dir.join(SERVER_KEY_FILE);
        let temporary = data_dir.join(format!("{SERVER_KEY_FILE}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &path)?;
        // The rename keeps the permissions of the temporary file, but setting
        // them again documents the requirement and repairs a pre-existing file.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        sync_directory(data_dir)?;
        Ok(())
    }

    /// The identity presented on the control channel.
    pub fn identity(&self) -> Arc<Identity> {
        Arc::clone(&self.identity)
    }

    /// The public key, as it appears in join keys.
    pub fn node_id(&self) -> NodeId {
        NodeId::from_bytes(self.identity.node_key())
    }

    /// Signs a message with the server key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signature = self.signing.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(signature.as_ref());
        out
    }

    /// Issues a relay ticket valid for `lifetime_secs` from `now`.
    ///
    /// The lifetime is a server configuration value so a lab run can shorten it
    /// to observe expiry; the default is the protocol value.
    pub fn relay_ticket(
        &self,
        node: NodeId,
        network: NetworkId,
        now: u64,
        lifetime_secs: u64,
    ) -> Result<RelayTicket, KeyError> {
        let payload =
            RelayTicketPayload::new(node, network, now.saturating_add(lifetime_secs.max(1)));
        let bytes = serde_json::to_vec(&payload).map_err(|_| KeyError::InvalidServerKey)?;
        let signature = self.sign(&relay_ticket_signing_input(&bytes));
        Ok(RelayTicket::from_raw(&bytes, &signature))
    }

    /// Issues a domain-separated `peer-relay-ticket/1` scoped to one client, network, and peer relay.
    pub fn peer_relay_ticket(
        &self,
        node: NodeId,
        network: NetworkId,
        relay: NodeId,
        now: u64,
        lifetime_secs: u64,
    ) -> Result<RelayTicket, KeyError> {
        let payload = PeerRelayTicketPayload::new(
            node,
            network,
            relay,
            now.saturating_add(lifetime_secs.max(1)),
        );
        let bytes = payload.encode().map_err(|_| KeyError::InvalidServerKey)?;
        let signature = self.sign(&peer_relay_ticket_signing_input(&bytes));
        Ok(RelayTicket::from_raw(&bytes, &signature))
    }
}

impl fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKey")
            .field("public_key", &self.node_id().short())
            .finish_non_exhaustive()
    }
}

/// The announced next key and the time it takes over.
struct NextServerKey {
    key: Arc<ServerKey>,
    at: u64,
}

/// The current server key and the announced next one.
///
/// The current key is the one in `server.key`; a rotation writes the next key to
/// `server.key.next` together with its switch time. Before the switch the
/// current key signs the control channel certificate, every relay ticket and the
/// announcement of the next key; from the switch time the next key does all
/// three. Both stay loaded so the embedded relay keeps trusting the old key for
/// the seven days the protocol allows.
pub struct ServerKeys {
    current: Arc<ServerKey>,
    next: RwLock<Option<NextServerKey>>,
    /// The announcement of `next`, signed once by the current key.
    ///
    /// Every network map for a node that can verify the announcement carries
    /// it, and a busy control plane builds thousands of maps; signing once keeps
    /// that cost out of the map path. Ed25519 signatures are deterministic, so
    /// the cached value is the same one a fresh signature would produce.
    announcement: RwLock<Option<ServerKeyNext>>,
}

impl ServerKeys {
    /// Loads the current key and, when a rotation is recorded, the next one.
    pub fn load(data_dir: &Path) -> Result<Self, KeyError> {
        let current = Arc::new(ServerKey::load(data_dir)?);
        let next = read_next_key(data_dir)?;
        let announcement = next.as_ref().map(|next| sign_announcement(&current, next));
        Ok(Self {
            current,
            next: RwLock::new(next),
            announcement: RwLock::new(announcement),
        })
    }

    /// The key that is the server identity right now.
    fn active(&self, now: u64) -> Arc<ServerKey> {
        let next = next_guard(&self.next);
        match &*next {
            Some(next) if now >= next.at => Arc::clone(&next.key),
            _ => Arc::clone(&self.current),
        }
    }

    /// The server identity presented on the control channel right now.
    pub fn identity(&self, now: u64) -> Arc<Identity> {
        self.active(now).identity()
    }

    /// The server key that new join keys carry right now.
    pub fn node_id(&self, now: u64) -> NodeId {
        self.active(now).node_id()
    }

    /// The announced next key and its switch time, whether or not the switch
    /// already happened.
    pub fn switch(&self) -> Option<(NodeId, u64)> {
        next_guard(&self.next)
            .as_ref()
            .map(|next| (next.key.node_id(), next.at))
    }

    /// The next key, when it is not the active one yet.
    pub fn next_key(&self) -> Option<NodeId> {
        self.switch().map(|(key, _)| key)
    }

    /// Builds the keys of a server that has no recorded rotation.
    ///
    /// Used by tests and by the embedded relay checks that only need the current
    /// key; a running server always goes through [ServerKeys::load].
    pub fn single(current: ServerKey) -> Self {
        Self {
            current: Arc::new(current),
            next: RwLock::new(None),
            announcement: RwLock::new(None),
        }
    }

    /// Installs a generated next key that `rotate` already wrote to disk.
    pub fn set_next(&self, key: ServerKey, at: u64) {
        let next = NextServerKey {
            key: Arc::new(key),
            at,
        };
        let announcement = sign_announcement(&self.current, &next);
        *write(&self.announcement) = Some(announcement);
        *write(&self.next) = Some(next);
    }

    /// Signs a discovery document with the key new join keys carry right
    /// now, so the document and the short keys printed with it agree.
    pub fn discovery_document(&self, now: u64, endpoints: Vec<ControlEndpoint>) -> String {
        let key = self.active(now);
        DiscoveryDocument::new(key.node_id(), endpoints).encode_signed(|input| key.sign(input))
    }

    /// Signs a relay ticket with the current key, or the next one after the
    /// switch.
    pub fn relay_ticket(
        &self,
        node: NodeId,
        network: NetworkId,
        now: u64,
        lifetime_secs: u64,
    ) -> Result<RelayTicket, KeyError> {
        self.active(now)
            .relay_ticket(node, network, now, lifetime_secs)
    }

    /// Signs a `peer-relay-ticket/1` with the active server key.
    pub fn peer_relay_ticket(
        &self,
        node: NodeId,
        network: NetworkId,
        relay: NodeId,
        now: u64,
        lifetime_secs: u64,
    ) -> Result<RelayTicket, KeyError> {
        self.active(now)
            .peer_relay_ticket(node, network, relay, now, lifetime_secs)
    }

    /// The announcement a node that can verify it receives before the switch.
    ///
    /// It is signed by the current key, which is exactly the key those nodes
    /// pin, and covers the next key and the switch time.
    pub fn announcement(&self, now: u64) -> Option<ServerKeyNext> {
        let at = next_guard(&self.next).as_ref().map(|next| next.at)?;
        if now >= at {
            return None;
        }
        announce_guard(&self.announcement).clone()
    }
}

/// Signs the announcement of `next` with the key nodes currently pin.
fn sign_announcement(current: &ServerKey, next: &NextServerKey) -> ServerKeyNext {
    let key = next.key.node_id();
    let input = ServerKeyNext::signing_input(key, next.at);
    let sig = current.sign(&input);
    ServerKeyNext {
        key,
        at: next.at,
        sig: hex::encode(sig),
    }
}

impl ServerKeys {
    /// The server keys a relay must trust right now: the active one first, then
    /// the other side of the rotation while it is still within its window.
    ///
    /// Before the switch that is the current key and the announced next one;
    /// after the switch it is the next key and the previous one, which tickets
    /// issued just before the switch are still signed with; seven days after the
    /// switch the previous key is dropped.
    pub fn relay_keys(&self, now: u64) -> Vec<NodeId> {
        let current = self.current.node_id();
        let Some((next, at)) = self.switch() else {
            return vec![current];
        };
        if now >= at.saturating_add(OLD_KEY_TRUST_SECS) {
            vec![next]
        } else if now >= at {
            vec![next, current]
        } else {
            vec![current, next]
        }
    }
}

impl fmt::Debug for ServerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerKeys")
            .field("current", &self.current.node_id().short())
            .field("next", &self.switch())
            .finish_non_exhaustive()
    }
}

/// Reads the recorded rotation, when there is one.
fn read_next_key(data_dir: &Path) -> Result<Option<NextServerKey>, KeyError> {
    let path = data_dir.join(SERVER_KEY_NEXT_FILE);
    let bytes = Zeroizing::new(match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(KeyError::Io(error)),
    });
    if bytes.len() as u64 > MAX_NEXT_KEY_FILE {
        return Err(KeyError::NextKey(
            "the file is larger than the limit".to_owned(),
        ));
    }
    #[derive(Deserialize, ZeroizeOnDrop)]
    #[serde(deny_unknown_fields)]
    struct RotationFile {
        at: u64,
        seed: String,
    }
    let file: RotationFile = serde_json::from_slice(&bytes)
        .map_err(|error| KeyError::NextKey(format!("it is not valid JSON: {error}")))?;
    if file.at == 0 {
        return Err(KeyError::NextKey(
            "the recorded switch time is zero".to_owned(),
        ));
    }
    let seed = parse_seed(&file.seed).map_err(|_| {
        KeyError::NextKey(
            "the recorded key seed is not 64 lowercase hexadecimal characters".to_owned(),
        )
    })?;
    Ok(Some(NextServerKey {
        key: Arc::new(ServerKey::from_seed(&seed)?),
        at: file.at,
    }))
}

/// Generates a next server key, records it with its switch time and returns it.
///
/// The key file is written with owner-only permissions before it is installed in
/// the running process, and it is refused when a rotation is already recorded:
/// one rotation per data directory, so both keys stay unambiguous.
pub fn write_rotation(data_dir: &Path, at: u64) -> Result<ServerKey, KeyError> {
    if data_dir.join(SERVER_KEY_NEXT_FILE).exists() {
        return Err(KeyError::RotationDeclared);
    }
    let key = ServerKey::generate()?;
    let seed = key.identity.to_seed();
    #[derive(Serialize)]
    struct RotationDocument {
        at: u64,
        #[serde(serialize_with = "serialize_zeroizing_str")]
        seed: Zeroizing<String>,
    }
    let document = RotationDocument {
        at,
        seed: encode_seed_hex(&seed, false),
    };
    let bytes =
        Zeroizing::new(serde_json::to_vec(&document).map_err(|_| KeyError::InvalidServerKey)?);
    let path = data_dir.join(SERVER_KEY_NEXT_FILE);
    let temporary = data_dir.join(format!("{SERVER_KEY_NEXT_FILE}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, &path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    sync_directory(data_dir)?;
    Ok(key)
}

fn next_guard(
    lock: &RwLock<Option<NextServerKey>>,
) -> std::sync::RwLockReadGuard<'_, Option<NextServerKey>> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn announce_guard(
    lock: &RwLock<Option<ServerKeyNext>>,
) -> std::sync::RwLockReadGuard<'_, Option<ServerKeyNext>> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn public_key_bytes(signing: &Ed25519KeyPair) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(signing.public_key().as_ref());
    out
}

/// Encodes a 32-byte seed as lowercase hexadecimal directly inside a zeroizing
/// buffer so no unzeroized intermediate string is allocated.
fn encode_seed_hex(seed: &[u8; 32], trailing_newline: bool) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(64 + usize::from(trailing_newline)));
    for &byte in seed {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    if trailing_newline {
        out.push('\n');
    }
    out
}

fn serialize_zeroizing_str<S>(value: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(value.as_str())
}

/// Parses the key file: sixty-four lowercase hex characters plus a newline.
fn parse_seed(text: &str) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.len() != 64 {
        return Err(KeyError::InvalidServerKey);
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(KeyError::InvalidServerKey);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or(KeyError::InvalidServerKey)?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or(KeyError::InvalidServerKey)?;
        seed[index] = ((hi << 4) | lo) as u8;
    }
    Ok(seed)
}

/// Flushes one directory so a rename survives a crash.
fn sync_directory(path: &Path) -> io::Result<()> {
    let directory = File::open(path)?;
    directory.sync_all()
}

/// Generates a new join key from the operating system random generator.
pub fn generate_secret() -> Result<JoinSecret, KeyError> {
    let mut bytes = [0u8; SECRET_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| KeyError::Random)?;
    let text = b64::encode(&bytes);
    JoinSecret::parse(&text).map_err(|_| KeyError::Secret)
}

/// Generates the 16 byte secret of a short join key.
pub fn generate_short_secret() -> Result<[u8; SHORT_SECRET_BYTES], KeyError> {
    let mut bytes = [0u8; SHORT_SECRET_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| KeyError::Random)?;
    Ok(bytes)
}

/// The digest the server stores for a join key.
pub fn secret_digest(secret: &JoinSecret) -> Result<[u8; 32], KeyError> {
    let decoded = secret.decoded().map_err(|_| KeyError::Secret)?;
    let digest = digest::digest(&digest::SHA256, &decoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

/// The lowercase hexadecimal text form of a digest.
pub fn digest_hex(digest: &[u8; 32]) -> String {
    hex::encode(digest)
}

/// Compares a stored digest with a candidate secret in constant time.
///
/// Both operands are SHA-256 digests of fixed length, so the loop always visits
/// every byte and accumulates the difference instead of returning early. The
/// ring helper that does this is deprecated for external use, and no other
/// dependency of this crate provides one.
pub fn digest_matches(stored_hex: &str, secret: &JoinSecret) -> bool {
    let Ok(computed) = secret_digest(secret) else {
        return false;
    };
    let Ok(stored) = hex::decode(stored_hex) else {
        return false;
    };
    if stored.len() != computed.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left, right) in stored.iter().zip(computed.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

/// The scope a delegable join key hands to the node that joins with it.
///
/// The node may mint child keys, but only inside these limits: the tags a child
/// may carry, the longest lifetime one may have and how many live children the
/// node may hold at the same time. Only a human at the admin side can set it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegableScope {
    /// Tags a minted child key may carry; a request must be a non-empty subset.
    pub tags: Vec<Tag>,
    /// Longest lifetime in seconds a minted child key may have.
    pub max_ttl: u64,
    /// Largest number of live child nodes the holder may have.
    pub max_children: u32,
    /// Whether the holder may also mint persistent children.
    ///
    /// A persistent child stays a member until an administrator removes it or
    /// its parent, so a gateway can stand in for devices across restarts. A
    /// scope without it keeps every child ephemeral.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persistent: bool,
}

impl DelegableScope {
    /// Rejects a scope that would weaken the administrative limits.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        if self.tags.is_empty() || self.tags.len() > MAX_TAGS_PER_NODE {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("A delegable scope needs between 1 and {MAX_TAGS_PER_NODE} tags."),
            ));
        }
        let mut seen = Vec::with_capacity(self.tags.len());
        for tag in &self.tags {
            if seen.contains(tag) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "The delegable tag list contains a duplicate.",
                ));
            }
            seen.push(tag.clone());
        }
        if self.max_ttl == 0 || self.max_ttl > MAX_MINT_TTL_SECS {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "A delegable lifetime must be between 1 second and {MAX_MINT_TTL_SECS} seconds."
                ),
            ));
        }
        if self.max_children == 0 || self.max_children > MAX_DELEGATED_CHILDREN {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("A child limit must be between 1 and {MAX_DELEGATED_CHILDREN}."),
            ));
        }
        Ok(())
    }

    /// True when every requested tag is inside the scope and none is empty.
    pub fn allows(&self, tags: &[Tag]) -> bool {
        !tags.is_empty() && tags.iter().all(|tag| self.tags.contains(tag))
    }
}

/// The attributes a new join key is created with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinKeyRequest {
    /// Tags granted to nodes that register with the key.
    pub tags: Vec<Tag>,
    /// Whether nodes created with the key are ephemeral.
    pub ephemeral: bool,
    /// Whether the key may admit more than one node.
    pub reusable: bool,
    /// Optional lifetime in seconds, measured from creation.
    pub ttl_secs: Option<u64>,
    /// Optional cap on admitted nodes; ignored when the key is not reusable.
    pub max_uses: Option<u32>,
    /// Delegation scope handed to the node that joins with this key.
    pub delegable: Option<DelegableScope>,
}

/// What the server stores about one join key.
///
/// Only the digest of the secret is stored, so revoking the key and losing the
/// file both keep the plaintext out of the data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinKeyRecord {
    /// Numeric identifier behind the operator-visible "k1" form.
    pub id: u64,
    /// SHA-256 of the decoded secret, lowercase hexadecimal.
    pub secret_sha256: String,
    /// Tags granted to nodes admitted by this key.
    pub tags: Vec<Tag>,
    /// Whether the admitted nodes are ephemeral.
    pub ephemeral: bool,
    /// Whether the key may admit more than one node.
    pub reusable: bool,
    /// UNIX seconds when the key was created.
    pub created_at: u64,
    /// UNIX seconds when the key stops admitting nodes, if it does.
    pub expires_at: Option<u64>,
    /// Lifetime in seconds, reused as the node expiry offset.
    pub ttl_secs: Option<u64>,
    /// Maximum number of admitted nodes, when the key is reusable.
    pub max_uses: Option<u32>,
    /// Number of nodes admitted so far.
    pub uses: u32,
    /// Whether an operator revoked the key.
    pub revoked: bool,
    /// Delegation scope granted to the node that joins with this key.
    #[serde(default)]
    pub delegable: Option<DelegableScope>,
    /// Node that minted this key, for a key created by delegation.
    #[serde(default)]
    pub parent: Option<NodeId>,
    /// Absolute expiry for nodes admitted by this key.
    ///
    /// A delegated key sets it, so a child node never outlives the parent that
    /// minted it. An operator key leaves it empty and keeps the default rule:
    /// the node expires a full lifetime after it registers.
    #[serde(default)]
    pub node_expiry_at: Option<u64>,
    /// Whether the key admits a persistent child of `parent`.
    ///
    /// Such a node is not ephemeral, and its only expiry is the parent's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persistent_child: bool,
    /// The signed admission grant of a locked network, base64url.
    ///
    /// Present only for a key created with a network key. The server verifies
    /// it against the pinned network key before storing it, and it is what a
    /// joining node's proof chain must name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_grant: Option<String>,
    /// Single-use opt-in: when set, a registration matching this exact name may
    /// replace an existing node with the same name in an unlocked network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_name: Option<NodeName>,
}

impl JoinKeyRecord {
    /// The operator-visible identifier.
    pub fn display_id(&self) -> String {
        format!("k{}", self.id)
    }

    /// Parses an operator-visible identifier such as "k12".
    pub fn parse_id(text: &str) -> Option<u64> {
        let digits = text.strip_prefix('k')?;
        if digits.is_empty()
            || digits.len() > 9
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        digits.parse().ok().filter(|id| *id > 0)
    }

    /// The number of nodes this key may still admit.
    pub fn effective_max_uses(&self) -> Option<u32> {
        if !self.reusable {
            Some(1)
        } else {
            self.max_uses
        }
    }

    /// Whether the key still admits a new node.
    ///
    /// Revocation, expiry and exhausted uses are reported with the distinct
    /// errors the registration path must return.
    pub fn check(&self, now: u64) -> Result<(), ErrorObject> {
        if self.revoked {
            return Err(ErrorObject::from_code(ErrorCode::JoinSecretRevoked));
        }
        if let Some(expires_at) = self.expires_at {
            if now >= expires_at {
                return Err(ErrorObject::from_code(ErrorCode::JoinSecretExpired));
            }
        }
        if let Some(max_uses) = self.effective_max_uses() {
            if self.uses >= max_uses {
                return Err(ErrorObject::from_code(ErrorCode::JoinSecretExhausted));
            }
        }
        Ok(())
    }

    /// Records that one node was admitted.
    pub fn consume(&mut self) {
        self.uses = self.uses.saturating_add(1);
    }

    /// The expiry of a node admitted now, if the key has a lifetime.
    ///
    /// A delegated key carries an absolute expiry that is already capped by the
    /// parent node's expiry, so a child never outlives its parent.
    pub fn node_expiry(&self, registered_at: u64) -> Option<u64> {
        // The key's lifetime only bounds when it may be used; the child itself
        // lives as long as its parent.
        if self.persistent_child {
            return self.node_expiry_at;
        }
        if let Some(expires_at) = self.node_expiry_at {
            return Some(expires_at);
        }
        self.ttl_secs.map(|ttl| registered_at.saturating_add(ttl))
    }

    /// The number of uses left, for operator output.
    pub fn remaining_uses(&self) -> Option<u32> {
        self.effective_max_uses()
            .map(|max_uses| max_uses.saturating_sub(self.uses))
    }
}

/// Builds a join key record and the matching plaintext secret.
///
/// The plaintext is returned once and never stored by the server.
pub fn create_join_key(
    id: u64,
    request: JoinKeyRequest,
    now: u64,
) -> Result<(JoinKeyRecord, JoinSecret), ErrorObject> {
    let secret = generate_secret().map_err(|_| {
        ErrorObject::new(
            ErrorCode::Internal,
            "The system random number generator is unavailable.",
        )
    })?;
    create_join_key_with_secret(id, request, now, secret)
}

/// Builds a join key record for a secret the caller generated.
///
/// A short join key carries a shorter secret than [generate_secret] makes;
/// everything else about the key is the same.
pub fn create_join_key_with_secret(
    id: u64,
    request: JoinKeyRequest,
    now: u64,
    secret: JoinSecret,
) -> Result<(JoinKeyRecord, JoinSecret), ErrorObject> {
    if request.tags.len() > MAX_TAGS_PER_NODE {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("A join key may grant at most {MAX_TAGS_PER_NODE} tags."),
        ));
    }
    let requested_tags = request.tags.len();
    let mut tags = request.tags;
    tags.sort();
    tags.dedup();
    if tags.len() != requested_tags {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The tag list contains a duplicate.".to_owned(),
        ));
    }
    if request.ttl_secs == Some(0) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A join key lifetime must be at least one second.".to_owned(),
        ));
    }
    if request.max_uses == Some(0) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A join key use limit must be at least one.".to_owned(),
        ));
    }
    let digest = secret_digest(&secret).map_err(|_| {
        ErrorObject::new(
            ErrorCode::Internal,
            "The generated join key could not be hashed.",
        )
    })?;
    if let Some(delegable) = &request.delegable {
        delegable.validate()?;
        // An ephemeral node is deleted soon after it disconnects, and its
        // children with it.
        if delegable.persistent && request.ephemeral {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "An ephemeral node cannot have persistent children, because it takes them along when it disconnects.",
            )
            .with_hint("Create the key without --ephemeral or without --delegable-persistent."));
        }
    }
    let record = JoinKeyRecord {
        id,
        secret_sha256: digest_hex(&digest),
        tags,
        ephemeral: request.ephemeral,
        reusable: request.reusable,
        created_at: now,
        expires_at: request.ttl_secs.map(|ttl| now.saturating_add(ttl)),
        ttl_secs: request.ttl_secs,
        max_uses: request.max_uses,
        uses: 0,
        revoked: false,
        delegable: request.delegable,
        parent: None,
        node_expiry_at: None,
        persistent_child: false,
        lock_grant: None,
        replace_name: None,
    };
    Ok((record, secret))
}

/// The limits of one minted child key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildKeyRequest {
    /// Tags of the child node; already checked against the parent's scope.
    pub tags: Vec<Tag>,
    /// Lifetime of the child node in seconds.
    pub ttl_secs: u64,
    /// Number of nodes the token may admit.
    pub max_uses: u32,
    /// Whether the token admits a persistent child; then `ttl_secs` only
    /// bounds how long the token may wait to be used.
    pub persistent: bool,
}

/// Builds a child join key from a parent's delegation.
///
/// The key is ephemeral unless it is a persistent child key, and single level:
/// it carries no delegation scope of its own, so a node admitted by it cannot
/// delegate further. Its node expiry is the
/// minted lifetime capped by the parent's own expiry, so a child never outlives
/// the parent.
pub fn create_child_key(
    id: u64,
    parent: NodeId,
    request: ChildKeyRequest,
    now: u64,
    parent_expires_at: Option<u64>,
) -> Result<(JoinKeyRecord, JoinSecret), ErrorObject> {
    let lifetime_expiry = now.saturating_add(request.ttl_secs);
    let node_expiry_at = match (request.persistent, parent_expires_at) {
        (true, parent_expires_at) => parent_expires_at,
        (false, Some(parent_expires_at)) => Some(lifetime_expiry.min(parent_expires_at)),
        (false, None) => Some(lifetime_expiry),
    };
    let (mut record, secret) = create_join_key(
        id,
        JoinKeyRequest {
            tags: request.tags,
            ephemeral: !request.persistent,
            reusable: request.max_uses > 1,
            ttl_secs: Some(request.ttl_secs),
            max_uses: Some(request.max_uses),
            delegable: None,
        },
        now,
    )?;
    record.parent = Some(parent);
    record.node_expiry_at = node_expiry_at;
    record.persistent_child = request.persistent;
    Ok((record, secret))
}

/// Builds the join key a user pastes into their client.
///
/// The first endpoint is the token's primary address and the rest are its
/// additional addresses, so a network reachable through more than one control
/// address hands out all of them.
pub fn join_token(
    endpoints: &[ControlEndpoint],
    server_key: NodeId,
    secret: &JoinSecret,
) -> JoinToken {
    let (primary, additional) = endpoints
        .split_first()
        .expect("a network advertises at least one control endpoint");
    JoinToken::new(primary.clone(), server_key, secret.clone())
        .with_additional_endpoints(additional.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::unix_now;
    use std::path::PathBuf;

    #[test]
    fn the_default_ticket_lifetime_and_refresh_cadence_are_unchanged() {
        // The short lifetime exists only for an explicit lab configuration: the
        // default must keep issuing one hour tickets and refreshing after 1500
        // seconds, exactly as before.
        assert_eq!(TICKET_LIFETIME_SECS, 3600);
        assert_eq!(ticket_refresh_seconds(TICKET_LIFETIME_SECS), 1500);
        // A shortened lifetime still refreshes well before expiry.
        assert_eq!(ticket_refresh_seconds(120), 40);
        assert!(ticket_refresh_seconds(120) < 120);
    }
    fn endpoint() -> ControlEndpoint {
        ControlEndpoint::parse("control.example.net:7300").expect("endpoint")
    }

    fn request() -> JoinKeyRequest {
        JoinKeyRequest {
            tags: vec![Tag::parse("svc").expect("tag")],
            ephemeral: false,
            reusable: true,
            ttl_secs: Some(86_400),
            max_uses: Some(2),
            delegable: None,
        }
    }

    #[test]
    fn generated_secrets_are_43_base64url_characters() {
        let secret = generate_secret().expect("secret");
        assert_eq!(secret.as_str().len(), 43);
        assert!(secret
            .as_str()
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        assert_eq!(secret.decoded().expect("decode").len(), SECRET_BYTES);
        // Two generations must never repeat.
        assert_ne!(secret, generate_secret().expect("secret"));
    }

    #[test]
    fn only_the_digest_is_kept_and_it_matches_the_secret() {
        let (record, secret) = create_join_key(1, request(), 1_760_000_000).expect("key");
        assert_eq!(record.secret_sha256.len(), 64);
        assert!(!record.secret_sha256.contains(secret.as_str()));
        assert!(digest_matches(&record.secret_sha256, &secret));
        let other = generate_secret().expect("other");
        assert!(!digest_matches(&record.secret_sha256, &other));
        assert!(!digest_matches("not-hex", &secret));
    }

    #[test]
    fn join_keys_enforce_revocation_expiry_and_uses() {
        let (mut record, _secret) = create_join_key(1, request(), 1_000).expect("key");
        assert_eq!(record.created_at, 1_000);
        assert_eq!(record.expires_at, Some(87_400));
        record.check(1_000).expect("fresh key");
        record.consume();
        record.check(1_001).expect("one use left");
        record.consume();
        assert_eq!(
            record.check(1_002).expect_err("exhausted").code,
            ErrorCode::JoinSecretExhausted
        );

        let (record, _) = create_join_key(2, request(), 1_000).expect("key");
        assert_eq!(
            record.check(87_400).expect_err("expired").code,
            ErrorCode::JoinSecretExpired
        );

        let (mut record, _) = create_join_key(3, request(), 1_000).expect("key");
        record.revoked = true;
        assert_eq!(
            record.check(1_001).expect_err("revoked").code,
            ErrorCode::JoinSecretRevoked
        );
    }

    #[test]
    fn a_non_reusable_key_admits_exactly_one_node() {
        let mut request = request();
        request.reusable = false;
        request.max_uses = Some(5);
        let (mut record, _) = create_join_key(1, request, 1_000).expect("key");
        assert_eq!(record.effective_max_uses(), Some(1));
        assert_eq!(record.remaining_uses(), Some(1));
        record.check(1_000).expect("unused");
        record.consume();
        assert_eq!(
            record.check(1_000).expect_err("exhausted").code,
            ErrorCode::JoinSecretExhausted
        );
        assert_eq!(record.remaining_uses(), Some(0));
    }

    #[test]
    fn an_unlimited_reusable_key_never_exhausts() {
        let mut request = request();
        request.max_uses = None;
        let (mut record, _) = create_join_key(1, request, 1_000).expect("key");
        record.consume();
        record.consume();
        record.check(1_000).expect("still usable");
        assert_eq!(record.remaining_uses(), None);
    }

    #[test]
    fn the_node_expiry_comes_from_the_key_lifetime() {
        let (record, _) = create_join_key(1, request(), 1_000).expect("key");
        assert_eq!(record.node_expiry(2_000), Some(88_400));
        let mut request = request();
        request.ttl_secs = None;
        let (record, _) = create_join_key(2, request, 1_000).expect("key");
        assert_eq!(record.node_expiry(2_000), None);
    }

    #[test]
    fn invalid_creation_parameters_are_rejected() {
        let mut bad = request();
        bad.ttl_secs = Some(0);
        assert_eq!(
            create_join_key(1, bad, 1_000).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let mut bad = request();
        bad.max_uses = Some(0);
        assert_eq!(
            create_join_key(1, bad, 1_000).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let mut bad = request();
        bad.tags = vec![Tag::parse("a").unwrap(), Tag::parse("a").unwrap()];
        assert_eq!(
            create_join_key(1, bad, 1_000).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        let mut bad = request();
        bad.tags = (0..17)
            .map(|index| Tag::parse(&format!("t{index}")).expect("tag"))
            .collect();
        assert_eq!(
            create_join_key(1, bad, 1_000).unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn key_identifiers_round_trip_for_operators() {
        let (record, _) = create_join_key(7, request(), 1_000).expect("key");
        assert_eq!(record.display_id(), "k7");
        assert_eq!(JoinKeyRecord::parse_id("k7"), Some(7));
        assert_eq!(JoinKeyRecord::parse_id("7"), None);
        assert_eq!(JoinKeyRecord::parse_id("k0"), None);
        assert_eq!(JoinKeyRecord::parse_id("k1234567890"), None);
        assert_eq!(JoinKeyRecord::parse_id("kx"), None);
    }

    #[test]
    fn the_server_key_round_trips_through_its_file() {
        let directory = test_directory("server-key");
        let key = ServerKey::generate().expect("key");
        key.save(&directory).expect("save");
        let text = fs::read_to_string(directory.join(SERVER_KEY_FILE)).expect("read");
        assert_eq!(text.len(), 65);
        assert!(text.ends_with('\n'));
        let metadata = fs::metadata(directory.join(SERVER_KEY_FILE)).expect("metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let loaded = ServerKey::load(&directory).expect("load");
        assert_eq!(loaded.node_id(), key.node_id());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_corrupt_or_wrong_length_server_key_file_is_rejected() {
        let directory = test_directory("bad-server-key");
        for text in [
            "",
            "zz",
            &"0".repeat(63),
            &"0".repeat(65),
            &"G".repeat(64),
            &format!("{}z", "0".repeat(64)),
        ] {
            fs::write(directory.join(SERVER_KEY_FILE), text).expect("write");
            assert!(
                ServerKey::load(&directory).is_err(),
                "{text:?} must be rejected"
            );
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_ticket_payload_is_signed_with_the_server_key() {
        let key = ServerKey::generate().expect("key");
        let node = NodeId::from_slice(&[3u8; 32]).expect("node");
        let network = NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network");
        let ticket = key
            .relay_ticket(node, network, 1_760_000_000, TICKET_LIFETIME_SECS)
            .expect("ticket");
        let payload = ticket.decoded_payload().expect("payload");
        assert_eq!(payload.node, node);
        assert_eq!(payload.net, network);
        assert_eq!(payload.exp, 1_760_000_000 + TICKET_LIFETIME_SECS);
        assert_eq!((payload.aud, payload.mh, payload.cp), (None, None, None));
        let bytes = ticket.payload_bytes().expect("payload bytes");
        let signature = ticket.signature().expect("signature");
        let public = key.node_id();
        let verifier =
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public.as_bytes());
        let input = [b"relay-ticket/1\x00", bytes.as_slice()].concat();
        verifier
            .verify(&input, &signature)
            .expect("signature verifies");
    }

    #[test]
    fn a_join_token_uses_the_network_prefix_and_the_server_key() {
        let secret = generate_secret().expect("secret");
        let key = ServerKey::generate().expect("key");
        let token = join_token(&[endpoint()], key.node_id(), &secret);
        let text = token.encode();
        assert!(text.starts_with("latchet1."));
        let parsed = JoinToken::parse(&text).expect("token");
        assert_eq!(parsed.secret(), &secret);
        assert_eq!(parsed.server_key(), key.node_id());
        assert_eq!(parsed.endpoint().to_string(), "control.example.net:7300");
        // The token must never be printable through Debug.
        assert!(!format!("{token:?}").contains(secret.as_str()));
    }

    #[test]
    fn a_delegable_scope_rejects_limits_that_would_weaken_the_admin_bounds() {
        let tag = |text: &str| Tag::parse(text).expect("tag");
        let good = DelegableScope {
            tags: vec![tag("agent"), tag("sandbox")],
            max_ttl: 900,
            max_children: 50,
            persistent: false,
        };
        good.validate().expect("a valid scope");
        assert!(good.allows(&[tag("agent")]));
        assert!(good.allows(&[tag("sandbox"), tag("agent")]));
        assert!(!good.allows(&[]));
        assert!(!good.allows(&[tag("db")]));
        for scope in [
            DelegableScope {
                tags: vec![],
                ..good.clone()
            },
            DelegableScope {
                tags: vec![tag("agent"), tag("agent")],
                ..good.clone()
            },
            DelegableScope {
                max_ttl: 0,
                ..good.clone()
            },
            DelegableScope {
                max_ttl: MAX_MINT_TTL_SECS + 1,
                ..good.clone()
            },
            DelegableScope {
                max_children: 0,
                ..good.clone()
            },
            DelegableScope {
                max_children: MAX_DELEGATED_CHILDREN + 1,
                ..good.clone()
            },
        ] {
            assert_eq!(
                scope.validate().unwrap_err().code,
                ErrorCode::InvalidArgument
            );
        }
    }

    #[test]
    fn a_child_key_lives_no_longer_than_its_parent() {
        let parent = NodeId::from_slice(&[0x11; 32]).expect("parent");
        let request = ChildKeyRequest {
            tags: vec![Tag::parse("agent").expect("tag")],
            ttl_secs: 900,
            max_uses: 1,
            persistent: false,
        };
        // The parent expires before the requested lifetime, so the child is
        // capped at the parent's expiry.
        let (record, secret) =
            create_child_key(2, parent, request.clone(), 1_000, Some(1_500)).expect("child");
        assert_eq!(record.parent, Some(parent));
        assert_eq!(record.expires_at, Some(1_900));
        assert_eq!(record.node_expiry_at, Some(1_500));
        assert_eq!(record.node_expiry(1_200), Some(1_500));
        assert!(record.ephemeral);
        assert!(record.delegable.is_none());
        assert_eq!(record.effective_max_uses(), Some(1));
        assert!(digest_matches(&record.secret_sha256, &secret));

        // A parent without an expiry leaves the minted lifetime in force.
        let (record, _) = create_child_key(3, parent, request, 1_000, None).expect("child");
        assert_eq!(record.node_expiry(1_000), Some(1_900));
    }

    fn test_directory(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-keys-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&directory).expect("create");
        directory
    }

    // --- server key rotation --------------------------------------------

    fn rotation_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-rotation-{name}-{}-{}",
            std::process::id(),
            crate::state::unix_now()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("temp directory");
        directory
    }

    fn verify_with(key: &ServerKey, message: &[u8], signature: &[u8; 64]) -> bool {
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key.node_id().as_bytes())
            .verify(message, signature)
            .is_ok()
    }

    #[test]
    fn a_rotation_records_the_next_key_and_the_switch_time() {
        let directory = rotation_directory("record");
        ServerKey::generate()
            .expect("key")
            .save(&directory)
            .expect("save");
        let now = unix_now();
        write_rotation(&directory, now + 3600).expect("rotation");
        // The file is owner only: it holds a private key.
        let mode = fs::metadata(directory.join(SERVER_KEY_NEXT_FILE))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // A second rotation for the same directory is refused.
        assert!(matches!(
            write_rotation(&directory, now + 7200),
            Err(KeyError::RotationDeclared)
        ));
        let keys = ServerKeys::load(&directory).expect("load");
        let (next, at) = keys.switch().expect("a recorded rotation");
        assert_eq!(at, now + 3600);
        // Before the switch the current key is the identity; after it the next.
        assert_ne!(keys.node_id(now), next);
        assert_eq!(keys.node_id(at), next);
        assert_eq!(keys.node_id(at + 10), next);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_announcement_is_signed_by_the_pinned_key_and_stops_at_the_switch() {
        let directory = rotation_directory("announce");
        ServerKey::generate()
            .expect("key")
            .save(&directory)
            .expect("save");
        let now = unix_now();
        let at = now + 3600;
        let next = write_rotation(&directory, at).expect("rotation");
        let keys = ServerKeys::load(&directory).expect("load");
        let announcement = keys.announcement(now).expect("an announcement");
        assert_eq!(announcement.key, next.node_id());
        assert_eq!(announcement.at, at);
        let signature = announcement.signature_bytes().expect("signature");
        let input = ServerKeyNext::signing_input(announcement.key, announcement.at);
        assert!(
            verify_with(keys.current.as_ref(), &input, &signature),
            "the current key must sign the announcement"
        );
        // A signature over another switch time does not verify.
        let other_input = ServerKeyNext::signing_input(announcement.key, at + 1);
        assert!(!verify_with(
            keys.current.as_ref(),
            &other_input,
            &signature
        ));
        // After the switch there is nothing left to announce.
        assert!(keys.announcement(at).is_none());
        assert!(keys.announcement(at + 10).is_none());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_relay_trusts_both_keys_until_the_grace_period_ends() {
        let directory = rotation_directory("relay-keys");
        ServerKey::generate()
            .expect("key")
            .save(&directory)
            .expect("save");
        let now = unix_now();
        let at = now + 3600;
        let next = write_rotation(&directory, at).expect("rotation");
        let keys = ServerKeys::load(&directory).expect("load");
        let current = keys.current.node_id();
        // Before the switch: current first, next second.
        assert_eq!(keys.relay_keys(now), vec![current, next.node_id()]);
        // After the switch: next first, previous second.
        assert_eq!(keys.relay_keys(at), vec![next.node_id(), current]);
        // Seven days after the switch only the new key remains.
        let after = at + OLD_KEY_TRUST_SECS;
        assert_eq!(keys.relay_keys(after), vec![next.node_id()]);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn after_the_switch_relay_tickets_are_signed_with_the_new_key() {
        let directory = rotation_directory("relay-ticket-rotation");
        ServerKey::generate()
            .expect("key")
            .save(&directory)
            .expect("save");
        let now = unix_now();
        let at = now + 3600;
        let next = write_rotation(&directory, at).expect("rotation");
        let keys = ServerKeys::load(&directory).expect("load");
        let network = NetworkId::from_bytes([0x11u8; 16]);
        let node = NodeId::from_bytes([0x42u8; 32]);
        let check = |when: u64, key: &ServerKey| {
            let ticket = keys
                .relay_ticket(node, network, when, 600)
                .expect("relay ticket");
            let input = relay_ticket_signing_input(&ticket.payload_bytes().expect("payload"));
            let signature = ticket.signature().expect("signature");
            assert!(
                verify_with(key, &input, &signature),
                "a ticket built at {when} must be signed by the expected key"
            );
            // The other key of the rotation must not verify it, so this check
            // really proves which key signed.
            let other = if std::ptr::eq(key, keys.current.as_ref()) {
                &next
            } else {
                keys.current.as_ref()
            };
            assert!(!verify_with(other, &input, &signature));
        };
        check(now, keys.current.as_ref());
        check(at, &next);
        check(at + 1, &next);
        // The relay trusts the new key at the switch and keeps the old one for
        // the tickets issued before it.
        assert_eq!(
            keys.relay_keys(at),
            vec![next.node_id(), keys.current.node_id()]
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_damaged_rotation_record_is_refused_at_startup() {
        let directory = rotation_directory("damaged");
        ServerKey::generate()
            .expect("key")
            .save(&directory)
            .expect("save");
        fs::write(
            directory.join(SERVER_KEY_NEXT_FILE),
            br#"{"at": 0, "seed": "00"}"#,
        )
        .expect("write");
        assert!(matches!(
            ServerKeys::load(&directory),
            Err(KeyError::NextKey(_))
        ));
        fs::write(
            directory.join(SERVER_KEY_NEXT_FILE),
            br#"{"at": 4102444800, "seed": "not hex"}"#,
        )
        .expect("write");
        assert!(matches!(
            ServerKeys::load(&directory),
            Err(KeyError::NextKey(_))
        ));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_restart_after_the_switch_presents_the_next_key() {
        let directory = rotation_directory("restart");
        ServerKey::generate()
            .expect("key")
            .save(&directory)
            .expect("save");
        let now = unix_now();
        let at = now + 60;
        let next = write_rotation(&directory, at).expect("rotation");
        let keys = ServerKeys::load(&directory).expect("load");
        assert_eq!(keys.identity(at + 1).node_key(), next.identity().node_key());
        assert_eq!(keys.node_id(at + 1), next.node_id());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn parse_seed_accepts_canonical_hex_and_rejects_invalid_inputs() {
        let mut expected = [0u8; 32];
        for (index, byte) in expected.iter_mut().enumerate() {
            *byte = index as u8;
        }
        let hex_seed = hex::encode(expected);
        assert_eq!(*parse_seed(&hex_seed).expect("bare hex"), expected);
        assert_eq!(
            *parse_seed(&format!("{hex_seed}\n")).expect("with newline"),
            expected
        );

        let uppercase = hex_seed.to_ascii_uppercase();
        for invalid in [
            "",
            "\n",
            &hex_seed[..63],
            &format!("{hex_seed}0"),
            &format!("{hex_seed}\n\n"),
            &format!("{hex_seed}\r\n"),
            &uppercase,
            &format!("{}g", &hex_seed[..63]),
            &format!(" {hex_seed}"),
        ] {
            assert!(
                matches!(parse_seed(invalid), Err(KeyError::InvalidServerKey)),
                "{invalid:?} must be rejected"
            );
        }
    }

    #[test]
    fn server_key_save_and_load_round_trip_preserves_seed_and_signing() {
        let directory = test_directory("server-key-round-trip");
        let key = ServerKey::generate().expect("key");
        let expected_seed = key.identity().to_seed();
        key.save(&directory).expect("save");

        let raw = fs::read_to_string(directory.join(SERVER_KEY_FILE)).expect("read");
        assert_eq!(raw, format!("{}\n", hex::encode(expected_seed.as_slice())));

        let loaded = ServerKey::load(&directory).expect("load");
        assert_eq!(loaded.node_id(), key.node_id());
        assert_eq!(*loaded.identity().to_seed(), *expected_seed);

        let message = b"round-trip signature check";
        let sig = loaded.sign(message);
        assert!(verify_with(&key, message, &sig));

        let missing_dir = test_directory("server-key-missing");
        assert!(matches!(
            ServerKey::load(&missing_dir),
            Err(KeyError::Io(_))
        ));

        let _ = fs::remove_dir_all(&directory);
        let _ = fs::remove_dir_all(&missing_dir);
    }

    #[test]
    fn write_rotation_and_read_next_key_round_trip_and_reject_invalid_files() {
        let directory = test_directory("next-key-round-trip");
        assert!(read_next_key(&directory).expect("missing file").is_none());

        let at = 1_900_000_000;
        let written = write_rotation(&directory, at).expect("write rotation");
        let raw = fs::read(directory.join(SERVER_KEY_NEXT_FILE)).expect("read");
        let parsed_json: serde_json::Value = serde_json::from_slice(&raw).expect("valid json");
        assert_eq!(parsed_json["at"], serde_json::json!(at));
        let seed_str = parsed_json["seed"].as_str().expect("seed string");
        assert_eq!(seed_str.len(), 64);
        assert_eq!(
            seed_str,
            hex::encode(written.identity().to_seed().as_slice())
        );

        let loaded = read_next_key(&directory)
            .expect("read next key")
            .expect("present");
        assert_eq!(loaded.at, at);
        assert_eq!(loaded.key.node_id(), written.node_id());

        // Oversized file.
        let oversized = vec![b' '; (MAX_NEXT_KEY_FILE as usize) + 1];
        fs::write(directory.join(SERVER_KEY_NEXT_FILE), &oversized).expect("write oversized");
        assert!(matches!(
            read_next_key(&directory),
            Err(KeyError::NextKey(_))
        ));

        // Invalid JSON, unknown field, zero switch time, and malformed seeds.
        let valid_seed = "ab".repeat(32);
        let uppercase_seed = "AB".repeat(32);
        for payload in [
            "not json".to_owned(),
            format!(r#"{{"at":{at},"seed":"{valid_seed}","extra":1}}"#),
            format!(r#"{{"at":0,"seed":"{valid_seed}"}}"#),
            format!(r#"{{"at":{at},"seed":"{uppercase_seed}"}}"#),
            format!(r#"{{"at":{at},"seed":"short"}}"#),
        ] {
            fs::write(directory.join(SERVER_KEY_NEXT_FILE), &payload).expect("write bad payload");
            assert!(
                matches!(read_next_key(&directory), Err(KeyError::NextKey(_))),
                "payload {payload:?} must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&directory);
    }
}
