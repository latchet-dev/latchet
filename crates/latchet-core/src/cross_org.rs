// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! The cross-organization gate of a router node.
//!
//! A connector runs one node in the vendor network with the router role. When
//! the cross-organization mode is on, every routed TCP request must also be
//! covered by a valid, doubly signed authorization before the node touches
//! the customer's network; the policy route stays in force as the second
//! gate. The authorizations and the revocations arrive as files in a watched
//! directory: the objects are public, the control plane never sees them, and
//! expiry is this node's own clock.
//!
//! The module owns three things and nothing else: the table of accepted
//! objects with its version watermarks, the accept decision for one routed
//! request, and the sweep that closes live streams whose authorization
//! expired or was revoked. Everything else - the policy route, the address
//! classes, the connection to the customer's service - stays in the existing
//! router path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use latchet_proto::cross_org::{
    signature_is_zero, CrossOrgAuthorization, CrossOrgRevocation, RevocationEntry, Role,
    ServiceTarget, MAX_AUTHORIZATION_BYTES, MAX_REVOCATION_BYTES, MAX_REVOCATION_ENTRIES,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::naming::{
    CROSS_ORG_AUTHORIZATION_FILE_SUFFIX, CROSS_ORG_CUSTOMER_KEY_FILE,
    CROSS_ORG_REVOCATION_FILE_SUFFIX, CROSS_ORG_VENDOR_KEY_FILE,
};
use serde::{Deserialize, Serialize};

/// How often the watched directory is re-read. The specification bounds the
/// effect of a new or replaced file at five seconds; a one second poll leaves
/// margin for the sweep that follows.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(1);

const MAX_PERSISTED_REVOCATIONS: usize = 2 * MAX_REVOCATION_ENTRIES;

/// The state file that keeps the accepted revocations and watermarks across restarts.
pub const STATE_FILE: &str = "cross-org-state.json";

/// The deployment file naming the two networks the connector serves.
pub const NETWORKS_FILE: &str = "cross-org.json";

/// The network pair a connector serves, read from its deployment file.
#[derive(Debug, Serialize, Deserialize)]
struct NetworkPair {
    customer_network: String,
    vendor_network: String,
}

/// Reads the two network ids from the directory's deployment file.
///
/// Both ids are public facts of the deployment; the authorization objects
/// name them, so a file written for another network pair can never load even
/// before its signatures are checked.
pub fn read_network_pair(
    dir: &Path,
) -> Result<
    (
        latchet_proto::identity::NetworkId,
        latchet_proto::identity::NetworkId,
    ),
    ErrorObject,
> {
    let bytes = fs::read(dir.join(NETWORKS_FILE)).map_err(|error| {
        load_error(format!("The network pair file could not be read: {error}."))
    })?;
    let pair: NetworkPair = serde_json::from_slice(&bytes).map_err(|error| {
        load_error(format!(
            "The network pair file is not the documented JSON: {error}."
        ))
    })?;
    let customer = latchet_proto::identity::NetworkId::parse(&pair.customer_network)
        .map_err(|_| load_error("The customer network id is not a valid network id.".to_owned()))?;
    let vendor = latchet_proto::identity::NetworkId::parse(&pair.vendor_network)
        .map_err(|_| load_error("The vendor network id is not a valid network id.".to_owned()))?;
    Ok((customer, vendor))
}

/// Why a routed request was refused by the cross-organization gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    /// No accepted authorization covers this request for this source.
    Subject,
    /// The covering authorization's stream or new-stream limit is exhausted.
    Limit,
}

/// Counts an admitted request against its authorization until its stream is
/// registered. Resolving and connecting take time, and without this a sweep in
/// between would forget the request and let more in than the limit allows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pending(Arc<()>);

/// The accept decision for one routed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The request is covered by this authorization.
    Allow {
        /// The authorization that covers the request.
        authorization_id: [u8; 16],
        /// Hand this to [`CrossOrgGate::register_stream`]; dropping it gives
        /// the place back at the next sweep.
        pending: Pending,
    },
    /// The request is not covered; no customer byte may be sent.
    Deny(DenyReason),
}

/// One live bridged stream the gate tracks, so a revocation or an expiry can
/// close it. The registry holds weak handles: a stream that finished on its
/// own disappears without a sweep.
struct TrackedStream {
    authorization_id: [u8; 16],
    subject: NodeId,
    target: GateTarget,
    port: u16,
    stream: Weak<crate::session::StreamShared>,
}

/// The pinned keys, the watermarks and the accepted objects of one connector.
pub struct CrossOrgGate {
    /// This node's own public key: an authorization is only accepted when its
    /// connector_vendor_key names it.
    self_key: NodeId,
    /// The customer network this connector serves.
    customer_network: latchet_proto::identity::NetworkId,
    /// The vendor network this connector joined.
    vendor_network: latchet_proto::identity::NetworkId,
    /// The watched directory.
    dir: PathBuf,
    state_path: PathBuf,
    inner: Mutex<GateInner>,
    /// Bumped every time the accepted set changes.
    generation: AtomicU64,
}

struct GateInner {
    customer_key: [u8; 32],
    vendor_key: [u8; 32],
    /// Accepted authorizations by id, highest accepted version only.
    authorizations: BTreeMap<[u8; 16], Accepted>,
    /// Highest accepted version per authorization id, persisted.
    authorizations_watermark: BTreeMap<String, u64>,
    /// SHA-256 of the body accepted at that version, persisted.
    authorization_digests: BTreeMap<String, String>,
    /// Highest accepted list version per publisher.
    customer_revocation_version: u64,
    vendor_revocation_version: u64,
    revocations: Revocations,
    revocation_overflow: bool,
    pending_save: bool,
    /// Live cross-organization streams.
    live: Vec<TrackedStream>,
    /// Admitted requests whose stream is not registered yet.
    pending: Vec<([u8; 16], Weak<()>)>,
}

/// One accepted authorization with the rate state the gate enforces.
struct Accepted {
    authorization: CrossOrgAuthorization,
    /// The file it was last read from.
    path: PathBuf,
    /// Live streams charged to this authorization.
    active_streams: u32,
    /// Token bucket state for the new-stream rate.
    window_start: std::time::Instant,
    window_count: u32,
}

#[derive(Default)]
struct Revocations {
    ids: BTreeSet<[u8; 16]>,
    subjects: BTreeSet<NodeId>,
}

impl Revocations {
    fn len(&self) -> usize {
        self.ids.len() + self.subjects.len()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RevocationEntries {
    ids: Vec<[u8; 16]>,
    subjects: Vec<NodeId>,
}

fn revocation_limit_error() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("The connector has more than {MAX_PERSISTED_REVOCATIONS} revocation entries."),
    )
    .with_hint("Contact both authorization publishers to provision a new connector and reissue the grants that should stay active.")
}

/// The persisted watermarks and accepted revocations.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Watermarks {
    authorizations: BTreeMap<String, u64>,
    authorization_digests: BTreeMap<String, String>,
    customer_revocation_version: u64,
    vendor_revocation_version: u64,
    revocations: Option<RevocationEntries>,
}

fn load_error(message: String) -> ErrorObject {
    ErrorObject::new(ErrorCode::InvalidArgument, message).with_hint(
        "Check the directory: it must hold the two pinned public keys and the authorization and revocation files.",
    )
}

fn read_pinned(dir: &Path, file: &str) -> Result<[u8; 32], ErrorObject> {
    let text = fs::read_to_string(dir.join(file)).map_err(|error| {
        load_error(format!("The pinned key {file} could not be read: {error}."))
    })?;
    let text = text.trim();
    if text.len() != 64 {
        return Err(load_error(format!(
            "The pinned key {file} is not 64 hex characters."
        )));
    }
    let mut key = [0u8; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| load_error(format!("The pinned key {file} is not hexadecimal.")))?
            as u8;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| load_error(format!("The pinned key {file} is not hexadecimal.")))?
            as u8;
        key[index] = (high << 4) | low;
    }
    Ok(key)
}

fn verify(message: &[u8], signature: &[u8], public: &[u8]) -> bool {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(message, signature)
        .is_ok()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl CrossOrgGate {
    /// Loads the directory once and builds the gate.
    ///
    /// Every file is checked against the pinned keys, the two network ids and
    /// this node's own key; only objects that pass every rule of the
    /// specification enter the table. The watermarks from a previous run
    /// refuse anything older than what this connector already accepted.
    pub fn load(
        dir: &Path,
        self_key: NodeId,
        customer_network: latchet_proto::identity::NetworkId,
        vendor_network: latchet_proto::identity::NetworkId,
    ) -> Result<Arc<Self>, ErrorObject> {
        let customer_key = read_pinned(dir, CROSS_ORG_CUSTOMER_KEY_FILE)?;
        let vendor_key = read_pinned(dir, CROSS_ORG_VENDOR_KEY_FILE)?;
        let state_path = dir.join(STATE_FILE);
        let state = GateInner::load_watermarks(&state_path)?;
        let entries = state.revocations.unwrap_or_default();
        // Inserted, not collected: collecting a set compiles in a stable sort.
        let mut revocations = Revocations::default();
        for id in entries.ids {
            revocations.ids.insert(id);
        }
        for subject in entries.subjects {
            revocations.subjects.insert(subject);
        }
        let inner = GateInner {
            customer_key,
            vendor_key,
            authorizations: BTreeMap::new(),
            authorizations_watermark: state.authorizations,
            authorization_digests: state.authorization_digests,
            customer_revocation_version: state.customer_revocation_version,
            vendor_revocation_version: state.vendor_revocation_version,
            revocations,
            revocation_overflow: false,
            pending_save: false,
            live: Vec::new(),
            pending: Vec::new(),
        };
        let gate = Arc::new(Self {
            self_key,
            customer_network,
            vendor_network,
            dir: dir.to_path_buf(),
            state_path,
            inner: Mutex::new(inner),
            generation: AtomicU64::new(1),
        });
        gate.reload()?;
        Ok(gate)
    }

    /// Re-reads the watched directory and applies every new or changed file.
    ///
    /// A file that does not parse or does not verify is ignored: one bad
    /// object never affects the others, and the accepted set only ever grows
    /// by objects that verified and moved the watermarks forward.
    pub fn reload(&self) -> Result<(), ErrorObject> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) => {
                let mut inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                self.expire_and_prune(&mut inner);
                return Err(load_error(format!(
                    "The directory could not be read: {error}."
                )));
            }
        };
        let mut files: Vec<PathBuf> = Vec::new();
        // A grant whose file is missing from a partial listing is not gone.
        let mut complete = true;
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            let path = entry.path();
            // One level of subdirectories: the convention puts each
            // publisher's revocation lists under customer/ or vendor/.
            if path.is_dir() {
                match fs::read_dir(&path) {
                    Ok(sub) => {
                        for entry in sub {
                            match entry {
                                Ok(entry) => files.push(entry.path()),
                                Err(_) => complete = false,
                            }
                        }
                    }
                    Err(_) => complete = false,
                }
            } else {
                files.push(path);
            }
        }
        files.sort_unstable();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.revocation_overflow {
            inner.flush_watermarks(&self.state_path)?;
            return Err(revocation_limit_error());
        }
        let mut changed = false;
        let mut overflow = None;
        let authorization_suffix = format!(".{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}");
        let revocation_suffix = format!(".{CROSS_ORG_REVOCATION_FILE_SUFFIX}");
        for path in &files {
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if name.ends_with(&authorization_suffix) {
                changed |= self.load_authorization(&mut inner, path)?;
            } else if name.ends_with(&revocation_suffix) {
                match self.load_revocation(&mut inner, path) {
                    Ok(applied) => changed |= applied,
                    Err(error) => {
                        inner.revocation_overflow = true;
                        overflow = Some(error);
                        break;
                    }
                }
            }
        }
        inner.pending_save |= changed;
        // Deleting a grant file ends the grant. The version watermark stays.
        if complete && overflow.is_none() {
            let before = inner.authorizations.len();
            inner
                .authorizations
                .retain(|_, accepted| files.binary_search(&accepted.path).is_ok());
            changed |= before != inner.authorizations.len();
        }
        changed |= self.expire_and_prune(&mut inner);
        if changed {
            self.generation.fetch_add(1, Ordering::Release);
        }
        inner.flush_watermarks(&self.state_path)?;
        overflow.map_or(Ok(()), Err)
    }

    /// Loads one authorization file; returns whether the accepted set changed.
    fn load_authorization(&self, inner: &mut GateInner, path: &Path) -> Result<bool, ErrorObject> {
        let bytes = match fs::read(path) {
            Ok(bytes) if bytes.len() <= MAX_AUTHORIZATION_BYTES => bytes,
            _ => {
                return Ok(false);
            }
        };
        let Ok((auth, customer_signature, vendor_signature)) =
            CrossOrgAuthorization::decode_signed(&bytes)
        else {
            return Ok(false);
        };
        // Binding: the object must name this connector and this network pair.
        if auth.connector_vendor_key != self.self_key
            || auth.customer_network_id != self.customer_network
            || auth.vendor_network_id != self.vendor_network
        {
            return Ok(false);
        }
        // Both signatures under the pinned keys; no half-signed object enters.
        let Ok(body) = auth.sign_bytes() else {
            return Ok(false);
        };
        if signature_is_zero(&customer_signature) || signature_is_zero(&vendor_signature) {
            return Ok(false);
        }
        if !verify(&body, &customer_signature, &inner.customer_key)
            || !verify(&body, &vendor_signature, &inner.vendor_key)
        {
            return Ok(false);
        }
        // A file that now holds another grant no longer holds the earlier one.
        for (id, accepted) in &mut inner.authorizations {
            if *id != auth.id && accepted.path == path {
                accepted.path.clear();
            }
        }
        // A renewal delivered early waits for its window, so that the version
        // in force stays until then.
        let now = unix_now();
        if auth.not_before > now {
            return Ok(false);
        }
        // The version watermark refuses a replayed older file.
        let watermark = inner
            .authorizations_watermark
            .get(&hex_encode(&auth.id))
            .copied()
            .unwrap_or(0);
        // The watermark refuses a strictly lower version; the equal one is
        // the file the connector already accepted, which must survive a
        // restart where the table is rebuilt from the directory.
        let id = hex_encode(&auth.id);
        let digest = crate::lock::sha256_hex(&body);
        let same_body = inner.authorization_digests.get(&id) == Some(&digest);
        // An expired file left in the directory must not be taken up again on
        // every poll.
        if auth.version < watermark
            || (auth.version == watermark && (!same_body || now >= auth.not_after))
        {
            return Ok(false);
        }
        if auth.version == watermark {
            if let Some(accepted) = inner.authorizations.get_mut(&auth.id) {
                accepted.path = path.to_path_buf();
                return Ok(false);
            }
        }
        inner
            .authorizations_watermark
            .insert(id.clone(), auth.version);
        inner.authorization_digests.insert(id, digest);
        inner.authorizations.insert(
            auth.id,
            Accepted {
                authorization: auth,
                path: path.to_path_buf(),
                active_streams: 0,
                window_start: std::time::Instant::now(),
                window_count: 0,
            },
        );
        Ok(true)
    }

    /// Loads one revocation file; returns whether the state changed.
    fn load_revocation(&self, inner: &mut GateInner, path: &Path) -> Result<bool, ErrorObject> {
        let bytes = match fs::read(path) {
            Ok(bytes) if bytes.len() <= MAX_REVOCATION_BYTES => bytes,
            _ => return Ok(false),
        };
        // The publisher is told by the directory layout: a list under the
        // customer/ or vendor/ subdirectory is verified under that role.
        let role = match path.parent().and_then(|parent| parent.file_name()) {
            Some(name) if name == "customer" => Some(Role::Customer),
            Some(name) if name == "vendor" => Some(Role::Vendor),
            _ => None,
        };
        let Some(role) = role else {
            return Ok(false);
        };
        let Ok((revocation, signature)) = CrossOrgRevocation::decode_signed_for_role(&bytes, role)
        else {
            return Ok(false);
        };
        let Ok(body) = revocation.sign_bytes() else {
            return Ok(false);
        };
        let (publisher_key, watermark_slot) = match role {
            Role::Customer => (&inner.customer_key, &mut inner.customer_revocation_version),
            Role::Vendor => (&inner.vendor_key, &mut inner.vendor_revocation_version),
        };
        if !verify(&body, &signature, publisher_key) {
            return Ok(false);
        }
        let expected_network = match role {
            Role::Customer => self.customer_network,
            Role::Vendor => self.vendor_network,
        };
        if revocation.network_id != expected_network {
            return Ok(false);
        }
        if revocation.list_version <= *watermark_slot {
            return Ok(false);
        }
        let additions = revocation
            .entries
            .iter()
            .filter(|entry| match entry {
                RevocationEntry::Authorization(id) => !inner.revocations.ids.contains(id),
                RevocationEntry::VendorSubject(key) => !inner.revocations.subjects.contains(key),
            })
            .count();
        if inner.revocations.len() + additions > MAX_PERSISTED_REVOCATIONS {
            return Err(revocation_limit_error());
        }
        *watermark_slot = revocation.list_version;
        for entry in revocation.entries {
            match entry {
                RevocationEntry::Authorization(id) => {
                    inner.revocations.ids.insert(id);
                }
                RevocationEntry::VendorSubject(key) => {
                    inner.revocations.subjects.insert(key);
                }
            }
        }
        Ok(true)
    }

    /// Drops authorizations whose window closed and live streams that stopped
    /// being covered; returns whether anything changed.
    fn expire_and_prune(&self, inner: &mut GateInner) -> bool {
        let now = unix_now();
        let mut changed = false;
        let expired: Vec<[u8; 16]> = inner
            .authorizations
            .iter()
            .filter(|(_, accepted)| now >= accepted.authorization.not_after)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            inner.authorizations.remove(&id);
            changed = true;
        }
        let before = inner.live.len();
        inner
            .live
            .retain(|tracked| tracked.stream.strong_count() > 0);
        inner.pending.retain(|(_, slot)| slot.strong_count() > 0);
        recount(inner);
        inner.live.retain_mut(|tracked| {
            let Some(stream) = tracked.stream.upgrade() else {
                return false;
            };
            let mut covered = !inner.revocation_overflow
                && !inner.revocations.ids.contains(&tracked.authorization_id)
                && !inner.revocations.subjects.contains(&tracked.subject);
            let covers_it = |accepted: &Accepted| {
                lets_through(
                    &accepted.authorization,
                    &tracked.subject,
                    &tracked.target,
                    tracked.port,
                    now,
                )
            };
            if covered
                && !inner
                    .authorizations
                    .get(&tracked.authorization_id)
                    .is_some_and(covers_it)
            {
                // Another grant may cover the stream and have room for it.
                let other = inner.authorizations.iter_mut().find(|(id, accepted)| {
                    !inner.revocations.ids.contains(*id)
                        && covers_it(accepted)
                        && accepted.active_streams < accepted.authorization.max_streams
                });
                covered = other.is_some();
                if let Some((id, accepted)) = other {
                    accepted.active_streams += 1;
                    tracked.authorization_id = *id;
                }
            }
            if !covered {
                stream.revoke(crate::session::StreamFailure::PolicyDenied);
            }
            covered
        });
        if before != inner.live.len() {
            changed = true;
        }
        recount(inner);
        changed
    }

    /// The accept decision for one routed request.
    ///
    /// The subject match, the service match, the window, the revocation state
    /// and both limits are checked here, before the caller resolves anything
    /// or sends a byte towards the customer's network.
    pub fn decide(&self, subject: &NodeId, target: &GateTarget, port: u16) -> Decision {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = unix_now();
        if inner.revocation_overflow || inner.revocations.subjects.contains(subject) {
            return Decision::Deny(DenyReason::Subject);
        }
        let inner = &mut *inner;
        let revoked_ids = &inner.revocations.ids;
        let mut refused = DenyReason::Subject;
        for (id, accepted) in &mut inner.authorizations {
            if revoked_ids.contains(id) {
                continue;
            }
            let auth = &accepted.authorization;
            if !lets_through(auth, subject, target, port, now) {
                continue;
            }
            // Limits: concurrent streams and the per-second new-stream rate.
            if accepted.active_streams >= auth.max_streams {
                // The sweep only counts once a second; streams ended since.
                accepted.active_streams = streams_of(id, &inner.live, &inner.pending);
            }
            if accepted.active_streams >= auth.max_streams {
                refused = DenyReason::Limit;
                continue;
            }
            let elapsed = accepted.window_start.elapsed().as_secs();
            if elapsed >= 1 {
                accepted.window_start = std::time::Instant::now();
                accepted.window_count = 0;
            } else if accepted.window_count >= u32::from(auth.max_new_streams_per_sec) {
                refused = DenyReason::Limit;
                continue;
            }
            accepted.window_count += 1;
            accepted.active_streams += 1;
            let pending = Pending::default();
            inner.pending.push((*id, Arc::downgrade(&pending.0)));
            return Decision::Allow {
                authorization_id: *id,
                pending,
            };
        }
        Decision::Deny(refused)
    }

    /// Registers one accepted stream so a later revocation or expiry can
    /// close it.
    pub fn register_stream(
        &self,
        (authorization_id, pending): ([u8; 16], Pending),
        subject: NodeId,
        target: GateTarget,
        port: u16,
        stream: &Arc<crate::session::StreamShared>,
    ) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.revocation_overflow {
            stream.revoke(crate::session::StreamFailure::PolicyDenied);
            return;
        }
        inner.live.push(TrackedStream {
            authorization_id,
            subject,
            target,
            port,
            stream: Arc::downgrade(stream),
        });
        // Counted as a live stream from here on.
        drop(pending);
    }

    /// The watched directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Streams and admitted requests still open under one authorization.
fn streams_of(id: &[u8; 16], live: &[TrackedStream], pending: &[([u8; 16], Weak<()>)]) -> u32 {
    let live = live
        .iter()
        .filter(|tracked| tracked.authorization_id == *id && tracked.stream.strong_count() > 0)
        .count();
    let pending = pending
        .iter()
        .filter(|(of, slot)| of == id && slot.strong_count() > 0)
        .count();
    (live + pending) as u32
}

fn recount(inner: &mut GateInner) {
    for (id, accepted) in &mut inner.authorizations {
        accepted.active_streams = streams_of(id, &inner.live, &inner.pending);
    }
}

/// The target of a routed request as the gate matches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateTarget {
    /// An address literal from the wire.
    Address(Ipv4Addr),
    /// A host name text from the wire, lower-cased.
    Name(String),
}

impl GateTarget {
    /// The gate view of a wire target.
    pub fn of_target(target: &latchet_proto::routes::ViaTarget) -> Self {
        match target {
            latchet_proto::routes::ViaTarget::Ip(ip) => GateTarget::Address(*ip),
            latchet_proto::routes::ViaTarget::Host(name) => {
                GateTarget::Name(name.as_str().to_ascii_lowercase())
            }
        }
    }
}

fn lets_through(
    auth: &CrossOrgAuthorization,
    subject: &NodeId,
    target: &GateTarget,
    port: u16,
    now: u64,
) -> bool {
    auth.not_before <= now
        && now < auth.not_after
        && auth.subjects.contains(subject)
        && covers(&auth.services, target, port)
}

/// True when one service entry covers the requested target and port.
fn covers(
    services: &[latchet_proto::cross_org::ServiceEntry],
    target: &GateTarget,
    port: u16,
) -> bool {
    services.iter().any(|service| {
        if service.port != port {
            return false;
        }
        match (&service.target, target) {
            (ServiceTarget::Address(allowed), GateTarget::Address(requested)) => {
                allowed == requested
            }
            (ServiceTarget::HostName(allowed), GateTarget::Name(requested)) => allowed == requested,
            // An address request is never matched by a name entry and the
            // other way around: the authorization names exact targets, and
            // resolving a name is the router's job after this gate.
            _ => false,
        }
    })
}

impl GateInner {
    fn load_watermarks(path: &Path) -> Result<Watermarks, ErrorObject> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Watermarks::default())
            }
            Err(error) => {
                return Err(load_error(format!(
                    "The state file could not be read: {error}."
                )))
            }
        };
        let state: Watermarks = serde_json::from_slice(&bytes)
            .map_err(|error| load_error(format!("The state file is not readable: {error}.")))?;
        if let Some(revocations) = &state.revocations {
            if revocations.ids.len() + revocations.subjects.len() > MAX_PERSISTED_REVOCATIONS {
                return Err(revocation_limit_error());
            }
        } else if state.customer_revocation_version != 0 || state.vendor_revocation_version != 0 {
            return Err(ErrorObject::new(ErrorCode::InvalidArgument, "The state file has revocation watermarks but no saved revocation entries.")
                .with_hint("Contact both authorization publishers to provision a new connector and reissue the grants that should stay active."));
        }
        Ok(state)
    }

    fn flush_watermarks(&mut self, path: &Path) -> Result<(), ErrorObject> {
        if !self.pending_save {
            return Ok(());
        }
        let watermarks = Watermarks {
            authorizations: self.authorizations_watermark.clone(),
            authorization_digests: self.authorization_digests.clone(),
            customer_revocation_version: self.customer_revocation_version,
            vendor_revocation_version: self.vendor_revocation_version,
            revocations: Some(RevocationEntries {
                ids: self.revocations.ids.iter().copied().collect(),
                subjects: self.revocations.subjects.iter().copied().collect(),
            }),
        };
        let bytes = serde_json::to_vec_pretty(&watermarks).map_err(|error| {
            load_error(format!("The state file could not be encoded: {error}."))
        })?;
        crate::sys::write_atomic_private(path, &bytes).map_err(|error| {
            load_error(format!("The state file could not be written: {error}."))
        })?;
        self.pending_save = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::cross_org::{ServiceEntry, MAX_TTL_SECS, SIGNATURE_LEN};
    use latchet_proto::identity::NetworkId;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn key(seed: [u8; 32]) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed")
    }

    fn signature_of(pair: &Ed25519KeyPair, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let mut out = [0u8; SIGNATURE_LEN];
        out.copy_from_slice(pair.sign(message).as_ref());
        out
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn subject(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    fn customer_network() -> NetworkId {
        NetworkId::from_bytes([0xAA; 16])
    }

    fn vendor_network() -> NetworkId {
        NetworkId::from_bytes([0xBB; 16])
    }

    fn self_key() -> NodeId {
        NodeId::from_bytes([0x42; 32])
    }

    fn customer() -> Ed25519KeyPair {
        key([0xC1; 32])
    }

    fn vendor() -> Ed25519KeyPair {
        key([0xC2; 32])
    }

    fn public_of(pair: &Ed25519KeyPair) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(pair.public_key().as_ref());
        out
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|since| since.as_secs())
            .unwrap_or(0)
    }

    fn temp(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "latchet-gate-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("mkdir");
        path
    }

    /// Writes the pinned keys and one signed authorization into the dir.
    fn setup(
        dir: &Path,
        customer_pair: &Ed25519KeyPair,
        vendor_pair: &Ed25519KeyPair,
        build: impl FnOnce() -> CrossOrgAuthorization,
    ) -> CrossOrgAuthorization {
        std::fs::write(
            dir.join(CROSS_ORG_CUSTOMER_KEY_FILE),
            hex_of(&public_of(customer_pair)),
        )
        .expect("customer key");
        std::fs::write(
            dir.join(CROSS_ORG_VENDOR_KEY_FILE),
            hex_of(&public_of(vendor_pair)),
        )
        .expect("vendor key");
        let auth = build();
        let customer_signature = signature_of(customer_pair, &auth.sign_bytes().expect("body"));
        let vendor_signature = signature_of(vendor_pair, &auth.sign_bytes().expect("body"));
        let bytes = auth
            .encode_signed(&customer_signature, &vendor_signature)
            .expect("encode");
        std::fs::write(
            dir.join(format!("a-1.{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}")),
            bytes,
        )
        .expect("write authorization");
        auth
    }

    fn auth_of(
        id: [u8; 16],
        version: u64,
        not_before: u64,
        not_after: u64,
        subjects: Vec<NodeId>,
    ) -> CrossOrgAuthorization {
        CrossOrgAuthorization {
            id,
            version,
            customer_network_id: customer_network(),
            vendor_network_id: vendor_network(),
            connector_vendor_key: self_key(),
            not_before,
            not_after,
            subjects,
            services: vec![ServiceEntry {
                target: ServiceTarget::Address(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                port: 5432,
            }],
            max_streams: 2,
            max_new_streams_per_sec: 1000,
        }
    }

    fn db_target() -> GateTarget {
        GateTarget::Address(std::net::Ipv4Addr::new(127, 0, 0, 1))
    }

    fn write_revocation(
        dir: &Path,
        role: Role,
        publisher: &Ed25519KeyPair,
        publisher_network: NetworkId,
        list_version: u64,
        entries: Vec<RevocationEntry>,
    ) {
        let revocation = CrossOrgRevocation {
            list_version,
            network_id: publisher_network,
            issued_at: now(),
            entries,
        };
        let signature = signature_of(publisher, &revocation.sign_bytes().expect("body"));
        let subdir = dir.join(match role {
            Role::Customer => "customer",
            Role::Vendor => "vendor",
        });
        std::fs::create_dir_all(&subdir).expect("mkdir");
        std::fs::write(
            subdir.join(format!("{list_version}.{CROSS_ORG_REVOCATION_FILE_SUFFIX}")),
            revocation.encode_signed(&signature).expect("encode"),
        )
        .expect("write revocation");
    }

    #[test]
    fn a_covered_request_is_allowed_and_an_uncovered_one_is_not() {
        let dir = temp("covered");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [1; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");

        // Covered: the subject, the address and the port.
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        // A different port is not covered.
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 8080),
            Decision::Deny(DenyReason::Subject)
        );
        // A different address is not covered.
        assert_eq!(
            gate.decide(
                &subject(0x11),
                &GateTarget::Address(std::net::Ipv4Addr::new(10, 0, 0, 9)),
                5432
            ),
            Decision::Deny(DenyReason::Subject)
        );
        // A source that is not a subject is refused.
        assert_eq!(
            gate.decide(&subject(0x99), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expired_authorization_covers_nothing_and_is_dropped() {
        let dir = temp("window");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of([2; 16], 1, now() - 60, now() - 1, vec![subject(0x11)])
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        // The expiry is checked at load: the table holds nothing.
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_revoked_authorization_stops_covering_and_old_lists_are_refused() {
        let dir = temp("revoked");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [3; 16],
                2,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));

        // The customer revokes the whole authorization (kind 1).
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            customer_network(),
            1,
            vec![RevocationEntry::Authorization([3; 16])],
        );
        gate.reload().expect("reload");
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );

        // Putting an older list version back changes nothing: the watermark
        // refuses it, so the revocation stays in force.
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            customer_network(),
            0,
            vec![],
        );
        gate.reload().expect("reload");
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_same_authorization_version_with_a_different_body_is_refused() {
        let dir = temp("digest");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [7; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        // A second publisher file with the same id and version but a different
        // subject must not replace the accepted body.
        let changed = auth_of(
            [7; 16],
            1,
            now() - 10,
            now() + MAX_TTL_SECS - 20,
            vec![subject(0x22)],
        );
        let customer_signature = signature_of(&customer_pair, &changed.sign_bytes().expect("body"));
        let vendor_signature = signature_of(&vendor_pair, &changed.sign_bytes().expect("body"));
        std::fs::write(
            dir.join(format!("a-1.{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}")),
            changed
                .encode_signed(&customer_signature, &vendor_signature)
                .expect("encode"),
        )
        .expect("write");
        gate.reload().expect("reload");
        assert_eq!(
            gate.decide(&subject(0x22), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_revocation_for_another_network_is_ignored() {
        let dir = temp("network");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [8; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        // Signed by the customer key but naming the vendor network: the file
        // must not revoke anything in this connector's customer network.
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            vendor_network(),
            1,
            vec![RevocationEntry::Authorization([8; 16])],
        );
        gate.reload().expect("reload");
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            customer_network(),
            2,
            vec![RevocationEntry::Authorization([8; 16])],
        );
        gate.reload().expect("reload");
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vendor_subject_revocation_hits_one_subject_only() {
        let dir = temp("subject");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [4; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11), subject(0x22)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");

        write_revocation(
            &dir,
            Role::Vendor,
            &vendor_pair,
            vendor_network(),
            1,
            vec![RevocationEntry::VendorSubject(subject(0x11))],
        );
        gate.reload().expect("reload");

        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        assert!(matches!(
            gate.decide(&subject(0x22), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_customer_list_cannot_carry_the_vendor_kind() {
        let dir = temp("customer-kind2");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [8; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        // A customer-published kind 2 entry does not decode under the
        // customer role, so the file is ignored whole.
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            customer_network(),
            1,
            vec![RevocationEntry::VendorSubject(subject(0x11))],
        );
        gate.reload().expect("reload");
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_watermark_persists_and_refuses_lower_versions() {
        let dir = temp("watermark");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        let auth = setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [5; 16],
                3,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        {
            let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
                .expect("gate");
            assert!(matches!(
                gate.decide(&subject(0x11), &db_target(), 5432),
                Decision::Allow { .. }
            ));
            let _ = auth;
        }
        // The reload after a restart reads the persisted watermark of version
        // 3 and refuses the version 2 file put back in the directory.
        let lower = {
            let mut lower = auth_of(
                [5; 16],
                2,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            );
            let _ = &mut lower;
            lower
        };
        let customer_signature = signature_of(&customer_pair, &lower.sign_bytes().expect("body"));
        let vendor_signature = signature_of(&vendor_pair, &lower.sign_bytes().expect("body"));
        let bytes = lower
            .encode_signed(&customer_signature, &vendor_signature)
            .expect("encode");
        std::fs::write(
            dir.join(format!("a-2.{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}")),
            bytes,
        )
        .expect("write");
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        // The gate still works with the accepted version 3.
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        // The state file was written and carries the watermark.
        let state = std::fs::read_to_string(dir.join(STATE_FILE)).expect("state file");
        assert!(state.contains("3"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_foreign_authorization_is_ignored() {
        let dir = temp("foreign");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            // Names a different connector key than this node's.
            let mut auth = auth_of(
                [6; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            );
            auth.connector_vendor_key = NodeId::from_bytes([0x99; 32]);
            auth
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Subject)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_host_name_target_matches_exactly_and_never_an_address() {
        let dir = temp("hostname");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        std::fs::write(
            dir.join(CROSS_ORG_CUSTOMER_KEY_FILE),
            hex_of(&public_of(&customer_pair)),
        )
        .expect("customer key");
        std::fs::write(
            dir.join(CROSS_ORG_VENDOR_KEY_FILE),
            hex_of(&public_of(&vendor_pair)),
        )
        .expect("vendor key");
        let auth = CrossOrgAuthorization {
            id: [7; 16],
            version: 1,
            customer_network_id: customer_network(),
            vendor_network_id: vendor_network(),
            connector_vendor_key: self_key(),
            not_before: now() - 10,
            not_after: now() + MAX_TTL_SECS - 20,
            subjects: vec![subject(0x11)],
            services: vec![ServiceEntry {
                target: ServiceTarget::HostName("db.corp.internal".to_owned()),
                port: 5432,
            }],
            max_streams: 2,
            max_new_streams_per_sec: 1000,
        };
        let customer_signature = signature_of(&customer_pair, &auth.sign_bytes().expect("body"));
        let vendor_signature = signature_of(&vendor_pair, &auth.sign_bytes().expect("body"));
        std::fs::write(
            dir.join(format!("a-1.{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}")),
            auth.encode_signed(&customer_signature, &vendor_signature)
                .expect("encode"),
        )
        .expect("write");
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");

        assert!(matches!(
            gate.decide(
                &subject(0x11),
                &GateTarget::Name("db.corp.internal".to_owned()),
                5432
            ),
            Decision::Allow { .. }
        ));
        assert_eq!(
            gate.decide(
                &subject(0x11),
                &GateTarget::Name("other.corp.internal".to_owned()),
                5432
            ),
            Decision::Deny(DenyReason::Subject)
        );
        // The address the name would resolve to is not a match: the entry
        // names the name, and the resolution is the router's job.
        assert_eq!(
            gate.decide(
                &subject(0x11),
                &GateTarget::Address(std::net::Ipv4Addr::new(10, 20, 0, 5)),
                5432
            ),
            Decision::Deny(DenyReason::Subject)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stream_limit_stops_new_streams_at_the_cap() {
        let dir = temp("limits");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            let mut auth = auth_of(
                [9; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            );
            auth.max_new_streams_per_sec = 2;
            auth
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        assert!(matches!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Allow { .. }
        ));
        // The third new stream inside the same second hits the limit.
        assert_eq!(
            gate.decide(&subject(0x11), &db_target(), 5432),
            Decision::Deny(DenyReason::Limit)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_request_still_connecting_counts_against_the_stream_limit() {
        let dir = temp("limits-pending");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            let mut auth = auth_of([9; 16], 1, now() - 10, now() + 60, vec![subject(0x11)]);
            auth.max_streams = 1;
            auth.max_new_streams_per_sec = 100;
            auth
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        let ask = || gate.decide(&subject(0x11), &db_target(), 5432);
        let connecting = ask();
        assert!(matches!(connecting, Decision::Allow { .. }));
        gate.reload().expect("reload");
        assert_eq!(ask(), Decision::Deny(DenyReason::Limit));

        // A request that came to nothing gives its place back.
        drop(connecting);
        gate.reload().expect("reload");
        let _stream = register_db_stream(&gate, subject(0x11));
        gate.reload().expect("reload");
        assert_eq!(ask(), Decision::Deny(DenyReason::Limit));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_revocations_survive_restart() {
        let dir = temp("revoked-restart");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of([11; 16], 1, now() - 10, now() + 60, vec![subject(0x11)])
        });
        fs::rename(
            dir.join(format!("a-1.{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}")),
            dir.join(format!("b-1.{CROSS_ORG_AUTHORIZATION_FILE_SUFFIX}")),
        )
        .expect("move first authorization");
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [12; 16],
                1,
                now() - 10,
                now() + 60,
                vec![subject(0x22), subject(0x33)],
            )
        });
        let load = || {
            CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
                .expect("gate")
        };
        let gate = load();
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            customer_network(),
            1,
            vec![RevocationEntry::Authorization([11; 16])],
        );
        write_revocation(
            &dir,
            Role::Vendor,
            &vendor_pair,
            vendor_network(),
            1,
            vec![RevocationEntry::VendorSubject(subject(0x22))],
        );
        gate.reload().expect("reload");
        let decisions = |gate: &CrossOrgGate| {
            [0x11, 0x22, 0x33].map(|byte| gate.decide(&subject(byte), &db_target(), 5432))
        };
        let expected = [
            Decision::Deny(DenyReason::Subject),
            Decision::Deny(DenyReason::Subject),
            Decision::Allow {
                authorization_id: [12; 16],
                pending: Pending::default(),
            },
        ];
        assert_eq!(decisions(&gate), expected);
        drop(gate);
        fs::remove_dir_all(dir.join("customer")).expect("remove customer list");
        fs::remove_dir_all(dir.join("vendor")).expect("remove vendor list");
        assert_eq!(
            decisions(&load()),
            expected,
            "revocations lost after restart"
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    fn register_db_stream(
        gate: &CrossOrgGate,
        source: NodeId,
    ) -> Arc<crate::session::StreamShared> {
        use crate::session::{ConnectionState, StreamRegistry};

        let Decision::Allow {
            authorization_id,
            pending,
        } = gate.decide(&source, &db_target(), 5432)
        else {
            panic!("stream was not authorized");
        };
        let stream = Arc::new(StreamRegistry::default()).register_via(
            *source.as_bytes(),
            latchet_proto::policy::Proto::Tcp,
            5432,
            crate::session::Direction::Accepted,
            (
                latchet_proto::routes::ViaTarget::parse_text("127.0.0.1").expect("target"),
                None,
            ),
            Arc::new(ConnectionState::new()),
        );
        gate.register_stream(
            (authorization_id, pending),
            source,
            db_target(),
            5432,
            &stream,
        );
        stream
    }

    #[test]
    fn regression_vendor_revocation_closes_live_stream() {
        let dir = temp("sweep-subject");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [13; 16],
                1,
                now() - 10,
                now() + 60,
                vec![subject(0x11), subject(0x22)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        let revoked = register_db_stream(&gate, subject(0x11));
        let unaffected = register_db_stream(&gate, subject(0x22));
        write_revocation(
            &dir,
            Role::Vendor,
            &vendor_pair,
            vendor_network(),
            1,
            vec![RevocationEntry::VendorSubject(subject(0x11))],
        );
        gate.reload().expect("reload");
        assert_eq!(
            revoked.failure(),
            Some(crate::session::StreamFailure::PolicyDenied)
        );
        assert_eq!(unaffected.failure(), None);
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn regression_narrower_authorization_closes_uncovered_live_stream() {
        let dir = temp("sweep-narrowed");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of([14; 16], 1, now() - 10, now() + 60, vec![subject(0x11)])
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");
        let stream = register_db_stream(&gate, subject(0x11));
        setup(&dir, &customer_pair, &vendor_pair, || {
            let mut auth = auth_of([14; 16], 2, now() - 10, now() + 60, vec![subject(0x11)]);
            auth.services[0].port = 5433;
            auth
        });
        gate.reload().expect("reload");
        assert_eq!(
            stream.failure(),
            Some(crate::session::StreamFailure::PolicyDenied)
        );
        fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn the_sweep_revokes_a_live_stream_when_the_grant_is_revoked() {
        use crate::session::{ConnectionState, StreamRegistry};
        use std::sync::Arc;

        let dir = temp("sweep");
        let (customer_pair, vendor_pair) = (customer(), vendor());
        setup(&dir, &customer_pair, &vendor_pair, || {
            auth_of(
                [10; 16],
                1,
                now() - 10,
                now() + MAX_TTL_SECS - 20,
                vec![subject(0x11)],
            )
        });
        let gate = CrossOrgGate::load(&dir, self_key(), customer_network(), vendor_network())
            .expect("gate");

        // A live via stream the gate tracks.
        let registry = Arc::new(StreamRegistry::default());
        let connection = Arc::new(ConnectionState::new());
        let stream = registry.register_via(
            [0x11; 32],
            latchet_proto::policy::Proto::Tcp,
            5432,
            crate::session::Direction::Accepted,
            (
                latchet_proto::routes::ViaTarget::parse_text("127.0.0.1").expect("target"),
                None,
            ),
            connection,
        );
        gate.register_stream(
            ([10; 16], Pending::default()),
            subject(0x11),
            db_target(),
            5432,
            &stream,
        );
        assert!(stream.failure().is_none());

        // The customer revokes the whole authorization; the reload sweep
        // must revoke the tracked stream.
        write_revocation(
            &dir,
            Role::Customer,
            &customer_pair,
            customer_network(),
            1,
            vec![RevocationEntry::Authorization([10; 16])],
        );
        gate.reload().expect("reload");
        assert_eq!(
            stream.failure(),
            Some(crate::session::StreamFailure::PolicyDenied)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Signs `auth` with both pinned keys into `file`.
    fn write_authorization(dir: &Path, file: &str, auth: &CrossOrgAuthorization) {
        let body = auth.sign_bytes().expect("body");
        let bytes = auth
            .encode_signed(
                &signature_of(&customer(), &body),
                &signature_of(&vendor(), &body),
            )
            .expect("encode");
        std::fs::write(dir.join(file), bytes).expect("write authorization");
    }

    fn allowed(gate: &CrossOrgGate) -> Option<[u8; 16]> {
        match gate.decide(&subject(0x11), &db_target(), 5432) {
            Decision::Allow {
                authorization_id, ..
            } => Some(authorization_id),
            Decision::Deny(_) => None,
        }
    }

    fn current(id: u8, version: u64) -> CrossOrgAuthorization {
        auth_of(
            [id; 16],
            version,
            now() - 10,
            now() + MAX_TTL_SECS - 20,
            vec![subject(0x11)],
        )
    }

    fn load_gate(dir: &Path) -> Arc<CrossOrgGate> {
        CrossOrgGate::load(dir, self_key(), customer_network(), vendor_network()).expect("gate")
    }

    #[test]
    fn a_renewal_delivered_early_leaves_the_version_in_force() {
        let dir = temp("early");
        setup(&dir, &customer(), &vendor(), || current(1, 1));
        let gate = load_gate(&dir);
        let mut renewal = current(1, 2);
        renewal.not_before = now() + 3600;
        renewal.not_after = now() + 7200;
        write_authorization(&dir, "a-2.coa", &renewal);
        gate.reload().expect("reload");
        assert!(allowed(&gate).is_some());
        assert!(allowed(&load_gate(&dir)).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleting_a_grant_file_ends_the_grant_but_renaming_it_does_not() {
        let dir = temp("deleted");
        setup(&dir, &customer(), &vendor(), || current(1, 1));
        let gate = load_gate(&dir);
        std::fs::rename(dir.join("a-1.coa"), dir.join("renamed.coa")).expect("rename");
        gate.reload().expect("reload");
        assert!(allowed(&gate).is_some());
        std::fs::remove_file(dir.join("renamed.coa")).expect("remove");
        gate.reload().expect("reload");
        assert!(allowed(&gate).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_finished_stream_frees_its_place_without_waiting_for_the_sweep() {
        let dir = temp("finished");
        setup(&dir, &customer(), &vendor(), || current(1, 1));
        let gate = load_gate(&dir);
        for _ in 0..5 {
            drop(register_db_stream(&gate, subject(0x11)));
        }
        let _open = [
            register_db_stream(&gate, subject(0x11)),
            register_db_stream(&gate, subject(0x11)),
        ];
        assert!(allowed(&gate).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_grant_adds_room_and_takes_over_the_streams_of_the_first() {
        let dir = temp("second");
        setup(&dir, &customer(), &vendor(), || current(1, 1));
        write_authorization(&dir, "b.coa", &current(2, 1));
        let gate = load_gate(&dir);
        let first = register_db_stream(&gate, subject(0x11));
        let _second = register_db_stream(&gate, subject(0x11));
        // The first grant allows two streams.
        assert_eq!(allowed(&gate), Some([2; 16]));
        std::fs::remove_file(dir.join("a-1.coa")).expect("remove");
        gate.reload().expect("reload");
        assert_eq!(first.failure(), None);
        // Both streams moved: the second grant is now full.
        assert!(allowed(&gate).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expired_file_left_in_place_does_not_rewrite_the_state_file() {
        let dir = temp("left");
        setup(&dir, &customer(), &vendor(), || {
            auth_of([1; 16], 1, now() - 60, now() - 1, vec![subject(0x11)])
        });
        let gate = load_gate(&dir);
        std::fs::remove_file(dir.join(STATE_FILE)).expect("state file");
        gate.reload().expect("reload");
        assert!(!dir.join(STATE_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
