// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Offline cross-organization key, drafting, inspection, signing, and revocation tooling.
//!
//! `cross-org keygen` creates an authorization key pair on the operator's own
//! machine: the private half is a PKCS#8 ed25519 document written to the file
//! the operator chose and nothing else, so it stays usable with any PKCS#8
//! tool. `cross-org draft` encodes a JSON authorization draft into canonical
//! `.coa` body bytes. `cross-org inspect` decodes `.coa` and `.corev` files and
//! optionally verifies their Ed25519 signatures. `cross-org sign` reads a body
//! or a partially signed object, keeps every existing byte exactly as they are,
//! and fills one signature slot. `cross-org revoke` builds and signs a `.corev`
//! revocation list from a JSON draft or direct flags. None of these commands
//! touch a network, an admin socket, or any node state; the only thing they
//! write is their output file.

use std::fs;
use std::io::Read as _;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use latchet_proto::cross_org::{
    signature_is_zero, CrossOrgAuthorization, CrossOrgError, CrossOrgRevocation, RevocationEntry,
    Role, ServiceEntry, ServiceTarget, AUTHORIZATION_ID_LEN, MAX_AUTHORIZATION_BYTES,
    MAX_NEW_STREAMS_PER_SEC, MAX_REVOCATION_BYTES, MAX_REVOCATION_ENTRIES, MAX_SERVICES,
    MAX_STREAMS, MAX_SUBJECTS, MAX_TTL_SECS, SIGNATURE_LEN,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId, NODE_ID_LEN};
use latchet_proto::naming::{
    CROSS_ORG_AUTHORIZATION_TYPE_PREFIX, CROSS_ORG_REVOCATION_TYPE_PREFIX,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde_json::Value;
use zeroize::Zeroizing;

/// Largest JSON draft file or stdin payload accepted by `draft` and `revoke`.
const MAX_DRAFT_JSON_BYTES: usize = 1024 * 1024;
/// Default concurrent stream limit when omitted from a JSON authorization draft.
const DEFAULT_MAX_STREAMS: u32 = 64;
/// Default new-streams-per-second limit when omitted from a JSON authorization draft.
const DEFAULT_MAX_NEW_STREAMS_PER_SEC: u16 = 50;

/// Generates an ed25519 authorization key pair and writes the private half.
///
/// The file holds exactly the PKCS#8 document, written with mode 0600. The
/// returned hex string is the public half; it is the only thing the other
/// side, the connector and the recording control planes ever see.
pub fn keygen(out: &Path) -> Result<String, ErrorObject> {
    let rng = SystemRandom::new();
    let document = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| internal("The key pair could not be generated."))?;
    let pair = Ed25519KeyPair::from_pkcs8(document.as_ref())
        .map_err(|_| internal("The generated key document could not be parsed."))?;
    create_key_file(out, document.as_ref())?;
    Ok(hex_encode(pair.public_key().as_ref()))
}

/// Writes a new private key. An existing file is never replaced, because the
/// key in it cannot be made again; creating it exclusively leaves no window
/// between the check and the write.
fn create_key_file(out: &Path, document: &[u8]) -> Result<(), ErrorObject> {
    create_parent(out)?;
    crate::sys::private_file::write_new(out, document).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{} already exists, so no key was written and the file is unchanged.",
                    out.display()
                ),
            )
            .with_hint("Pass a path that does not exist yet with --out.")
        } else {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The output file could not be written: {error}."),
            )
        }
    })
}

fn create_parent(path: &Path) -> Result<(), ErrorObject> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("The output directory could not be created: {error}."),
                )
            })?;
        }
    }
    Ok(())
}

/// What the sign command reports.
#[derive(Debug)]
pub struct SignedReport {
    /// The authorization id that was signed.
    pub authorization_id: [u8; 16],
    /// The authorization version the body carries.
    pub version: u64,
    /// The role whose signature this command added.
    pub signed_by: Role,
    /// Whether both signature slots are now filled.
    pub complete: bool,
}

/// Signs or co-signs one cross-organization authorization.
///
/// The input is one of two things:
///
/// * a bare body — exactly the bytes both signatures cover, starting with the
///   authorization type prefix and carrying no signature yet — which receives
///   the first signature; the other slot stays zero until the other side signs;
/// * a partially signed object — body, one signature, and a zero slot — where
///   the zero slot belongs to the requesting role.
///
/// Every existing byte is checked before anything is written: the structure
/// decodes, the object re-encodes to the same bytes, and the signature slot
/// that already belongs to a role is preserved verbatim, so a body edited
/// between the two signatures can never pass.
pub fn sign(
    key_file: &Path,
    input: &Path,
    out: &Path,
    role: Role,
    peer_key: Option<&Path>,
) -> Result<SignedReport, ErrorObject> {
    let bytes = fs::read(input).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The input could not be read: {error}."),
        )
        .with_hint("Pass --input with the body you built or the object the other side signed.")
    })?;
    let pair = load_key(key_file)?;
    // A bare body also starts with the type prefix; the discriminator is
    // whether the decode as a complete object succeeds. An object decodes
    // only when both signature slots are present, so a body falls through to
    // the first-signature branch, and anything that is neither fails when
    // the finished object must decode before it is written.
    let as_object = CrossOrgAuthorization::decode_signed(&bytes).ok();
    // Both signatures cover the body only: a co-signer must not sign the
    // object bytes it received or its signature would cover the other side's
    // signature too.
    let body_len = if as_object.is_some() {
        bytes.len() - 2 * SIGNATURE_LEN
    } else {
        bytes.len()
    };
    let signature = signature_array(&pair.sign(&bytes[..body_len]));

    let mut object = bytes.clone();
    let authorization = if let Some((auth, existing_customer, existing_vendor)) = as_object {
        // An object: both slots exist. This role's slot must be empty, the
        // other side's slot must be filled, and the whole thing must decode
        // and re-encode byte for byte.
        if bytes
            != auth
                .encode_signed(&existing_customer, &existing_vendor)
                .map_err(reject)?
        {
            return Err(bad_object());
        }
        let (mine, theirs) = match role {
            Role::Customer => (&existing_customer, &existing_vendor),
            Role::Vendor => (&existing_vendor, &existing_customer),
        };
        // A body edited between the two signatures changes the bytes the
        // existing signature covers. The co-signer cannot see that from the
        // structure alone, so the peer's public key is required here and the
        // existing signature is verified before this side's key is used.
        let peer = peer_key.ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Co-signing needs the other side's public key to check its signature.".to_owned(),
            )
            .with_hint("Pass --peer-key with the hex public half the other side printed at keygen.")
        })?;
        verify_peer(&bytes[..body_len], theirs, peer)?;
        if !signature_is_zero(mine) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "This role has already signed the object.",
            )
            .with_hint(
                "Both slots are fixed by the body; a second signature by one side is not an authorization. Build a new body and start over.",
            ));
        }
        if signature_is_zero(theirs) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The object carries no signature yet.",
            )
            .with_hint(
                "Sign the bare body first; an object whose both slots are zero is not a form to fill in.",
            ));
        }
        // Overwrite this role's zero slot with the new signature; the other
        // side's signed bytes stay exactly as they arrived.
        let slot_start = bytes.len() - 2 * SIGNATURE_LEN;
        let mine_start = match role {
            Role::Customer => slot_start,
            Role::Vendor => slot_start + SIGNATURE_LEN,
        };
        object[mine_start..mine_start + SIGNATURE_LEN].copy_from_slice(&signature);
        auth
    } else {
        // A bare body: the first signature. The other slot stays zero so the
        // other side's tool can find its slot.
        let (auth, customer, vendor) = match role {
            Role::Customer => {
                object.extend_from_slice(&signature);
                object.extend_from_slice(&[0u8; SIGNATURE_LEN]);
                let (auth, customer, _) = unpack(&object)?;
                (auth, Some(customer), None)
            }
            Role::Vendor => {
                object.extend_from_slice(&[0u8; SIGNATURE_LEN]);
                object.extend_from_slice(&signature);
                let (auth, _, vendor) = unpack(&object)?;
                (auth, None, Some(vendor))
            }
        };
        let _ = (customer, vendor);
        auth
    };

    // Never write an object this tool cannot itself decode.
    let (auth, customer, vendor) = unpack(&object)?;
    let complete = !signature_is_zero(&customer) && !signature_is_zero(&vendor);
    CrossOrgAuthorization::decode_signed(&auth.encode_signed(&customer, &vendor).map_err(reject)?)
        .map_err(reject)?;
    write_file(out, &object)?;
    Ok(SignedReport {
        authorization_id: authorization.id,
        version: authorization.version,
        signed_by: role,
        complete,
    })
}

/// Decodes an object and splits it into its parts.
fn unpack(
    object: &[u8],
) -> Result<
    (
        CrossOrgAuthorization,
        [u8; SIGNATURE_LEN],
        [u8; SIGNATURE_LEN],
    ),
    ErrorObject,
> {
    CrossOrgAuthorization::decode_signed(object).map_err(reject)
}

fn signature_array(signature: &ring::signature::Signature) -> [u8; SIGNATURE_LEN] {
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(signature.as_ref());
    out
}

fn load_key(path: &Path) -> Result<Ed25519KeyPair, ErrorObject> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The key file could not be read: {error}."),
        )
        .with_hint("Generate a key with latchet cross-org keygen --out FILE first.")
    })?);
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The key file is not a PKCS#8 ed25519 private key.",
        )
        .with_hint("Pass the file latchet cross-org keygen wrote; it holds nothing but the key.")
    })
}

/// Verifies the existing signature with the peer's public key.
///
/// The peer key file holds 64 hex characters, the same text keygen prints.
fn verify_peer(
    object: &[u8],
    signature: &[u8; SIGNATURE_LEN],
    peer: &Path,
) -> Result<(), ErrorObject> {
    let key = load_public_key(peer, "peer", "--peer-key")?;
    let public = UnparsedPublicKey::new(&ED25519, &key);
    public.verify(object, signature).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The existing signature does not verify under the peer's key.".to_owned(),
        )
        .with_hint(
            "The object was edited after the other side signed it, or the peer key is not theirs. Ask the other side to sign the agreed body again.",
        )
    })
}

/// Reads a 64-character hex Ed25519 public key from a file.
fn load_public_key(path: &Path, label: &str, flag: &str) -> Result<[u8; NODE_ID_LEN], ErrorObject> {
    let text = fs::read_to_string(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The {label} key could not be read: {error}."),
        )
        .with_hint(format!(
            "Pass {flag} with the file holding the 64 hex characters printed by keygen."
        ))
    })?;
    decode_hex_array::<NODE_ID_LEN>(text.trim(), &format!("{label} key"))
}

/// What `draft` reports after writing canonical `.coa` body bytes.
#[derive(Debug)]
pub struct DraftReport {
    /// The authorization id carried by the body.
    pub authorization_id: [u8; AUTHORIZATION_ID_LEN],
    /// The monotonic authorization version.
    pub version: u64,
    /// Length of the written canonical body in bytes.
    pub bytes: usize,
    /// Number of vendor subject keys.
    pub subjects: usize,
    /// Number of exact service entries.
    pub services: usize,
    /// UNIX seconds when the validity window begins.
    pub not_before: u64,
    /// UNIX seconds when the validity window ends.
    pub not_after: u64,
}

/// Encodes a JSON authorization draft (from a file or `-` for stdin) into
/// canonical `.coa` body bytes and writes them to `out`.
pub fn draft(draft_path: &Path, out: &Path) -> Result<DraftReport, ErrorObject> {
    let text = read_text_input(draft_path, "authorization draft")?;
    draft_from_str(&text, out)
}

/// Encodes a JSON authorization draft string into canonical `.coa` body bytes
/// and writes them to `out`.
pub fn draft_from_str(draft_json: &str, out: &Path) -> Result<DraftReport, ErrorObject> {
    let (auth, body) = build_authorization_body(draft_json)?;
    write_file(out, &body)?;
    Ok(DraftReport {
        authorization_id: auth.id,
        version: auth.version,
        bytes: body.len(),
        subjects: auth.subjects.len(),
        services: auth.services.len(),
        not_before: auth.not_before,
        not_after: auth.not_after,
    })
}

/// Parses a JSON authorization draft, encodes canonical body bytes, and
/// validates every protocol rule via round-trip decode.
fn build_authorization_body(
    draft_json: &str,
) -> Result<(CrossOrgAuthorization, Vec<u8>), ErrorObject> {
    let value: Value = serde_json::from_str(draft_json).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The authorization draft is not valid JSON: {error}."),
        )
        .with_hint("Pass a valid JSON object describing the cross-organization authorization.")
    })?;
    let obj = value.as_object().ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The authorization draft must be a JSON object.",
        )
        .with_hint("Wrap the authorization fields in a top-level JSON object.")
    })?;
    reject_unknown_fields(
        obj,
        &[
            "authorization_id",
            "version",
            "customer_network_id",
            "vendor_network_id",
            "connector_vendor_key",
            "not_before",
            "not_after",
            "subjects",
            "services",
            "max_streams",
            "max_new_streams_per_sec",
        ],
        "authorization draft",
    )?;

    let id_text = required_str(obj, "authorization_id")?;
    let id = decode_hex_array::<AUTHORIZATION_ID_LEN>(id_text, "authorization_id")?;
    let version = required_u64(obj, "version")?;
    let customer_network_id =
        NetworkId::parse(required_str(obj, "customer_network_id")?).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("customer_network_id is not a valid network id: {error}."),
            )
            .with_hint("Copy the customer network id from `latchet status --json` or the panel.")
        })?;
    let vendor_network_id =
        NetworkId::parse(required_str(obj, "vendor_network_id")?).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("vendor_network_id is not a valid network id: {error}."),
            )
            .with_hint("Copy the vendor network id from `latchet status --json` or the panel.")
        })?;
    let connector_vendor_key = NodeId::from_bytes(decode_hex_array::<NODE_ID_LEN>(
        required_str(obj, "connector_vendor_key")?,
        "connector_vendor_key",
    )?);

    let not_before = optional_u64(obj, "not_before", 0)?;
    let not_after = required_u64(obj, "not_after")?;

    let subjects_raw = obj
        .get("subjects")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The draft is missing a subjects array.",
            )
            .with_hint("Provide at least one 64-hex vendor node public key.")
        })?;
    let mut subjects = Vec::with_capacity(subjects_raw.len());
    for (index, item) in subjects_raw.iter().enumerate() {
        let text = item.as_str().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("subjects[{index}] must be a 64-character hex string."),
            )
            .with_hint("Each subject must be a vendor node public key in lowercase hex.")
        })?;
        let key = decode_hex_array::<NODE_ID_LEN>(text, &format!("subjects[{index}]"))?;
        subjects.push(NodeId::from_bytes(key));
    }
    subjects.sort_unstable();
    if subjects.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The draft contains duplicate entries in subjects.",
        )
        .with_hint("Remove duplicate vendor node public keys from subjects."));
    }

    let services_raw = obj
        .get("services")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The draft is missing a services array.",
            )
            .with_hint(
                "Provide at least one exact IPv4 address or host name service with a TCP port.",
            )
        })?;
    let mut services = Vec::with_capacity(services_raw.len());
    for (index, item) in services_raw.iter().enumerate() {
        let svc = item.as_object().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("services[{index}] must be a JSON object."),
            )
            .with_hint("Specify {\"kind\": 1, \"address\": \"...\", \"port\": ...} or {\"kind\": 2, \"host\": \"...\", \"port\": ...}.")
        })?;
        let port_u64 = required_u64(svc, "port").map_err(|err| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("services[{index}]: {}", err.message),
            )
            .with_hint("Specify a TCP port between 1 and 65535.")
        })?;
        let port = u16::try_from(port_u64)
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("services[{index}].port ({port_u64}) must be between 1 and 65535."),
                )
                .with_hint("Specify a valid TCP port in 1..=65535.")
            })?;
        let kind = match svc.get("kind") {
            Some(v) => v.as_u64().ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("services[{index}].kind must be 1 (IPv4 address) or 2 (host name)."),
                )
                .with_hint("Use kind 1 with \"address\" or kind 2 with \"host\".")
            })?,
            None => {
                if svc.contains_key("host") && !svc.contains_key("address") {
                    2
                } else {
                    1
                }
            }
        };
        let target = match kind {
            1 => {
                reject_unknown_fields(
                    svc,
                    &["kind", "address", "port"],
                    &format!("services[{index}]"),
                )?;
                let addr_str = svc.get("address").and_then(Value::as_str).ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("services[{index}] (kind 1) is missing an address string."),
                    )
                    .with_hint("Provide an exact IPv4 address such as \"10.20.0.5\".")
                })?;
                let ip = addr_str.parse::<Ipv4Addr>().map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("services[{index}].address is not a valid IPv4 address: {error}."),
                    )
                    .with_hint("Provide an exact IPv4 address without CIDR masks or ports.")
                })?;
                ServiceTarget::Address(ip)
            }
            2 => {
                reject_unknown_fields(
                    svc,
                    &["kind", "host", "port"],
                    &format!("services[{index}]"),
                )?;
                let host = svc.get("host").and_then(Value::as_str).ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("services[{index}] (kind 2) is missing a host string."),
                    )
                    .with_hint("Provide an exact lowercase DNS host name without wildcards.")
                })?;
                ServiceTarget::HostName(host.to_owned())
            }
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("services[{index}].kind ({other}) is not supported."),
                )
                .with_hint(
                    "Use kind 1 for an exact IPv4 address or kind 2 for an exact host name.",
                ));
            }
        };
        services.push(ServiceEntry { target, port });
    }
    services.sort_unstable();
    if services.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The draft contains duplicate entries in services.",
        )
        .with_hint("Remove duplicate service target and port entries from services."));
    }

    let max_streams_u64 = optional_u64(obj, "max_streams", u64::from(DEFAULT_MAX_STREAMS))?;
    let max_streams = u32::try_from(max_streams_u64)
        .ok()
        .filter(|&v| v > 0 && v <= MAX_STREAMS)
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("max_streams ({max_streams_u64}) must be between 1 and {MAX_STREAMS}."),
            )
            .with_hint(format!(
                "Set max_streams to a value between 1 and {MAX_STREAMS}."
            ))
        })?;

    let max_new_u64 = optional_u64(
        obj,
        "max_new_streams_per_sec",
        u64::from(DEFAULT_MAX_NEW_STREAMS_PER_SEC),
    )?;
    let max_new_streams_per_sec = u16::try_from(max_new_u64)
        .ok()
        .filter(|&v| v > 0 && v <= MAX_NEW_STREAMS_PER_SEC)
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "max_new_streams_per_sec ({max_new_u64}) must be between 1 and {MAX_NEW_STREAMS_PER_SEC}."
                ),
            )
            .with_hint(format!(
                "Set max_new_streams_per_sec to a value between 1 and {MAX_NEW_STREAMS_PER_SEC}."
            ))
        })?;

    let auth = CrossOrgAuthorization {
        id,
        version,
        customer_network_id,
        vendor_network_id,
        connector_vendor_key,
        not_before,
        not_after,
        subjects,
        services,
        max_streams,
        max_new_streams_per_sec,
    };

    let body = auth.sign_bytes().map_err(explain_cross_org_error)?;
    // Round-trip through decode_signed with zero signature slots so every
    // structural rule (version >= 1, sorted unique subjects and services,
    // host names, ports, validity window, and MAX_AUTHORIZATION_BYTES) is
    // enforced before anything is written.
    let mut probe = body.clone();
    probe.extend_from_slice(&[0u8; SIGNATURE_LEN * 2]);
    let (decoded, _, _) =
        CrossOrgAuthorization::decode_signed(&probe).map_err(explain_cross_org_error)?;
    if decoded != auth || decoded.sign_bytes().map_err(explain_cross_org_error)? != body {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The authorization draft did not round-trip to canonical bytes.",
        )
        .with_hint("Ensure host names are lowercase and lists are sorted without duplicates."));
    }
    Ok((auth, body))
}

/// Lifecycle state of an inspected `.coa` authorization file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationState {
    /// Canonical body bytes only, with no signature slots appended.
    BareBody,
    /// Both signature slots are present, but both are all-zero.
    UnsignedSlots,
    /// Exactly one signature slot is filled.
    PartiallySigned,
    /// Both customer and vendor signature slots are filled.
    FullySigned,
}

impl AuthorizationState {
    /// Stable text representation for `--json` output.
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthorizationState::BareBody => "bare_body",
            AuthorizationState::UnsignedSlots => "unsigned_slots",
            AuthorizationState::PartiallySigned => "partially_signed",
            AuthorizationState::FullySigned => "fully_signed",
        }
    }

    /// Plain-language label for human-readable CLI output.
    pub const fn human_label(self) -> &'static str {
        match self {
            AuthorizationState::BareBody => "unsigned body",
            AuthorizationState::UnsignedSlots => "unsigned (empty slots)",
            AuthorizationState::PartiallySigned => "partially signed",
            AuthorizationState::FullySigned => "fully signed",
        }
    }
}

/// Verification status of one signature slot during `inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureSlotStatus {
    /// Slot is empty and no key was supplied to check it.
    Empty,
    /// Slot is populated, but no key was supplied to verify it.
    Present,
    /// Slot is populated and verified under the supplied public key.
    Valid,
    /// Slot is populated, but did not verify under the supplied public key.
    Invalid,
    /// A key was supplied to verify this slot, but the slot is empty.
    Missing,
}

impl SignatureSlotStatus {
    /// Stable text representation for `--json` output.
    pub const fn as_str(self) -> &'static str {
        match self {
            SignatureSlotStatus::Empty => "empty",
            SignatureSlotStatus::Present => "present",
            SignatureSlotStatus::Valid => "valid",
            SignatureSlotStatus::Invalid => "invalid",
            SignatureSlotStatus::Missing => "missing",
        }
    }

    /// Plain-language label for human-readable CLI output.
    pub const fn human_label(self) -> &'static str {
        match self {
            SignatureSlotStatus::Empty => "not signed",
            SignatureSlotStatus::Present => "present (not verified)",
            SignatureSlotStatus::Valid => "valid",
            SignatureSlotStatus::Invalid => "invalid",
            SignatureSlotStatus::Missing => "missing",
        }
    }
}

/// Verification status of one candidate publisher key for a `.corev` revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationKeyCheck {
    /// No key was supplied for this role.
    Unchecked,
    /// Signature verified under this key and all entries are allowed for this role.
    Valid,
    /// Signature did not verify under this key.
    Invalid,
    /// Signature verified under this key, but the list carries entries this role may not issue.
    RoleNotAllowed,
    /// The revocation carries an all-zero signature.
    Missing,
}

impl RevocationKeyCheck {
    /// Stable text representation for `--json` output.
    pub const fn as_str(self) -> &'static str {
        match self {
            RevocationKeyCheck::Unchecked => "unchecked",
            RevocationKeyCheck::Valid => "valid",
            RevocationKeyCheck::Invalid => "invalid",
            RevocationKeyCheck::RoleNotAllowed => "role_not_allowed",
            RevocationKeyCheck::Missing => "missing",
        }
    }

    /// Plain-language label for human-readable CLI output.
    pub const fn human_label(self) -> &'static str {
        match self {
            RevocationKeyCheck::Unchecked => "not checked",
            RevocationKeyCheck::Valid => "valid",
            RevocationKeyCheck::Invalid => "invalid",
            RevocationKeyCheck::RoleNotAllowed => "role not allowed",
            RevocationKeyCheck::Missing => "missing",
        }
    }
}

/// Decoded details of an inspected `.coa` authorization file.
#[derive(Debug)]
pub struct InspectedAuthorization {
    /// The decoded authorization body.
    pub authorization: CrossOrgAuthorization,
    /// Whether this file is a bare body, partially signed, or fully signed.
    pub state: AuthorizationState,
    /// Whether the customer signature slot is non-zero.
    pub customer_present: bool,
    /// Whether the vendor signature slot is non-zero.
    pub vendor_present: bool,
    /// Verification status of the customer signature slot.
    pub customer_status: SignatureSlotStatus,
    /// Verification status of the vendor signature slot.
    pub vendor_status: SignatureSlotStatus,
}

/// Decoded details of an inspected `.corev` revocation list.
#[derive(Debug)]
pub struct InspectedRevocation {
    /// The decoded revocation list.
    pub revocation: CrossOrgRevocation,
    /// Whether the signature slot is non-zero.
    pub signature_present: bool,
    /// The role whose supplied key verified this revocation, if any.
    pub verified_by: Option<Role>,
    /// Verification result against `--customer-key`, if supplied.
    pub customer_check: RevocationKeyCheck,
    /// Verification result against `--vendor-key`, if supplied.
    pub vendor_check: RevocationKeyCheck,
}

/// Decoded cross-organization object returned by `inspect`.
#[derive(Debug)]
pub enum InspectedObject {
    /// A `.coa` authorization (bare body, partially signed, or fully signed).
    Authorization(InspectedAuthorization),
    /// A `.corev` signed revocation list.
    Revocation(InspectedRevocation),
}

/// Result of `latchet cross-org inspect`.
#[derive(Debug)]
pub struct InspectReport {
    /// The decoded object and per-signature verification statuses.
    pub object: InspectedObject,
    /// True when no verification keys were supplied or all requested checks passed.
    pub verified_ok: bool,
}

impl InspectReport {
    /// Builds a structured CLI error and recovery hint when signature verification fails.
    pub fn verification_error(&self) -> Option<ErrorObject> {
        if self.verified_ok {
            return None;
        }
        match &self.object {
            InspectedObject::Authorization(info) => Some(authorization_verification_error(info)),
            InspectedObject::Revocation(info) => Some(revocation_verification_error(info)),
        }
    }
}

fn authorization_verification_error(info: &InspectedAuthorization) -> ErrorObject {
    use SignatureSlotStatus::{Invalid, Missing};

    match (info.customer_status, info.vendor_status) {
        (Invalid, Invalid) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Both customer and vendor signatures failed verification.",
        )
        .with_hint(
            "Check that --customer-key and --vendor-key match the signing keys and that the file was not edited after signing. If needed, ask both sides to sign the agreed body again.",
        ),
        (Missing, Missing) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Both customer and vendor signatures are missing.",
        )
        .with_hint(
            "Have both sides sign the authorization body with `latchet cross-org sign`, or omit --customer-key and --vendor-key to inspect without verifying.",
        ),
        (Invalid, Missing) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The customer signature failed verification and the vendor signature is missing.",
        )
        .with_hint(
            "Check that --customer-key matches the customer's public key and that the file was not edited after signing, then have the vendor sign with `latchet cross-org sign --role vendor`.",
        ),
        (Missing, Invalid) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The customer signature is missing and the vendor signature failed verification.",
        )
        .with_hint(
            "Check that --vendor-key matches the vendor's public key and that the file was not edited after signing, then have the customer sign with `latchet cross-org sign --role customer`.",
        ),
        (Invalid, _) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The customer signature failed verification.",
        )
        .with_hint(
            "Check that --customer-key matches the customer's public key and that the file was not edited after signing. If needed, ask the customer to sign the agreed body again.",
        ),
        (_, Invalid) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The vendor signature failed verification.",
        )
        .with_hint(
            "Check that --vendor-key matches the vendor's public key and that the file was not edited after signing. If needed, ask the vendor to sign the agreed body again.",
        ),
        (Missing, _) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The customer signature is missing.",
        )
        .with_hint(
            "Have the customer sign this file with `latchet cross-org sign --role customer`, or omit --customer-key to inspect without verifying that slot.",
        ),
        (_, Missing) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The vendor signature is missing.",
        )
        .with_hint(
            "Have the vendor sign this file with `latchet cross-org sign --role vendor`, or omit --vendor-key to inspect without verifying that slot.",
        ),
        _ => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Authorization signature verification failed.",
        )
        .with_hint("Check the public keys passed with --customer-key and --vendor-key."),
    }
}

fn revocation_verification_error(info: &InspectedRevocation) -> ErrorObject {
    use RevocationKeyCheck::{Invalid, Missing, RoleNotAllowed};

    if matches!(info.customer_check, Missing) || matches!(info.vendor_check, Missing) {
        return ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation list has no signature.",
        )
        .with_hint(
            "Sign the revocation list with `latchet cross-org revoke` before verifying it.",
        );
    }

    match (info.customer_check, info.vendor_check) {
        (RoleNotAllowed, Invalid) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation list was signed by the customer key (which may not revoke vendor subjects) and did not verify under the vendor key.",
        )
        .with_hint(
            "Re-issue vendor-subject revocations with `latchet cross-org revoke --role vendor`, or pass the vendor key that signed this list with --vendor-key.",
        ),
        (RoleNotAllowed, _) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation list was signed by the customer key, but contains vendor-subject entries that only the vendor may revoke.",
        )
        .with_hint(
            "Re-issue vendor-subject revocations with `latchet cross-org revoke --role vendor`, or revoke the whole authorization with the customer key.",
        ),
        (Invalid, Invalid) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation signature did not verify under either the customer or vendor key.",
        )
        .with_hint(
            "Check that --customer-key and --vendor-key match the publisher's public key and that the .corev file was not modified.",
        ),
        (Invalid, _) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation signature did not verify under the customer key.",
        )
        .with_hint(
            "Check that --customer-key matches the customer's public key, or pass --vendor-key if the vendor signed this revocation list.",
        ),
        (_, Invalid) => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation signature did not verify under the vendor key.",
        )
        .with_hint(
            "Check that --vendor-key matches the vendor's public key, or pass --customer-key if the customer signed this revocation list.",
        ),
        _ => ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Revocation signature verification failed.",
        )
        .with_hint("Check the public keys passed with --customer-key and --vendor-key."),
    }
}

/// Decodes a bare `.coa` body, partially signed `.coa`, fully signed `.coa`, or
/// signed `.corev` file, and optionally verifies signatures against public keys.
pub fn inspect(
    input: &Path,
    customer_key: Option<&Path>,
    vendor_key: Option<&Path>,
) -> Result<InspectReport, ErrorObject> {
    let bytes = read_binary_input(input, MAX_REVOCATION_BYTES, "cross-organization object")?;
    let customer_pub = match customer_key {
        Some(path) => Some(load_public_key(path, "customer", "--customer-key")?),
        None => None,
    };
    let vendor_pub = match vendor_key {
        Some(path) => Some(load_public_key(path, "vendor", "--vendor-key")?),
        None => None,
    };

    if bytes.starts_with(CROSS_ORG_AUTHORIZATION_TYPE_PREFIX) {
        inspect_authorization(&bytes, customer_pub.as_ref(), vendor_pub.as_ref())
    } else if bytes.starts_with(CROSS_ORG_REVOCATION_TYPE_PREFIX) {
        inspect_revocation(&bytes, customer_pub.as_ref(), vendor_pub.as_ref())
    } else {
        Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The input is not a cross-organization authorization or revocation file.",
        )
        .with_hint("Pass --input with a .coa body, a signed .coa object, or a signed .corev revocation list."))
    }
}

fn inspect_authorization(
    bytes: &[u8],
    customer_pub: Option<&[u8; NODE_ID_LEN]>,
    vendor_pub: Option<&[u8; NODE_ID_LEN]>,
) -> Result<InspectReport, ErrorObject> {
    let (auth, body_bytes, state, customer_sig, vendor_sig) =
        match CrossOrgAuthorization::decode_signed(bytes) {
            Ok((auth, customer_sig, vendor_sig)) => {
                if bytes
                    != auth
                        .encode_signed(&customer_sig, &vendor_sig)
                        .map_err(explain_cross_org_error)?
                {
                    return Err(bad_object());
                }
                let customer_present = !signature_is_zero(&customer_sig);
                let vendor_present = !signature_is_zero(&vendor_sig);
                let state = match (customer_present, vendor_present) {
                    (true, true) => AuthorizationState::FullySigned,
                    (true, false) | (false, true) => AuthorizationState::PartiallySigned,
                    (false, false) => AuthorizationState::UnsignedSlots,
                };
                let body_len = bytes.len() - 2 * SIGNATURE_LEN;
                (
                    auth,
                    &bytes[..body_len],
                    state,
                    Some(customer_sig),
                    Some(vendor_sig),
                )
            }
            Err(signed_err) => {
                if bytes.len() > MAX_AUTHORIZATION_BYTES {
                    return Err(explain_cross_org_error(signed_err));
                }
                let mut probe = bytes.to_vec();
                probe.extend_from_slice(&[0u8; SIGNATURE_LEN * 2]);
                let (auth, _, _) = CrossOrgAuthorization::decode_signed(&probe)
                    .map_err(explain_cross_org_error)?;
                if bytes != auth.sign_bytes().map_err(explain_cross_org_error)? {
                    return Err(bad_object());
                }
                (auth, bytes, AuthorizationState::BareBody, None, None)
            }
        };

    let customer_present = customer_sig
        .as_ref()
        .is_some_and(|sig| !signature_is_zero(sig));
    let vendor_present = vendor_sig
        .as_ref()
        .is_some_and(|sig| !signature_is_zero(sig));

    let customer_status = verify_slot(body_bytes, customer_sig.as_ref(), customer_pub);
    let vendor_status = verify_slot(body_bytes, vendor_sig.as_ref(), vendor_pub);

    let verified_ok = !matches!(
        customer_status,
        SignatureSlotStatus::Invalid | SignatureSlotStatus::Missing
    ) && !matches!(
        vendor_status,
        SignatureSlotStatus::Invalid | SignatureSlotStatus::Missing
    );

    Ok(InspectReport {
        object: InspectedObject::Authorization(InspectedAuthorization {
            authorization: auth,
            state,
            customer_present,
            vendor_present,
            customer_status,
            vendor_status,
        }),
        verified_ok,
    })
}

fn verify_slot(
    body_bytes: &[u8],
    sig: Option<&[u8; SIGNATURE_LEN]>,
    pub_key: Option<&[u8; NODE_ID_LEN]>,
) -> SignatureSlotStatus {
    let present = sig.is_some_and(|s| !signature_is_zero(s));
    match (present, pub_key) {
        (false, None) => SignatureSlotStatus::Empty,
        (true, None) => SignatureSlotStatus::Present,
        (false, Some(_)) => SignatureSlotStatus::Missing,
        (true, Some(key)) => {
            let sig = sig.expect("checked present");
            if UnparsedPublicKey::new(&ED25519, key)
                .verify(body_bytes, sig)
                .is_ok()
            {
                SignatureSlotStatus::Valid
            } else {
                SignatureSlotStatus::Invalid
            }
        }
    }
}

fn inspect_revocation(
    bytes: &[u8],
    customer_pub: Option<&[u8; NODE_ID_LEN]>,
    vendor_pub: Option<&[u8; NODE_ID_LEN]>,
) -> Result<InspectReport, ErrorObject> {
    // Decode with Role::Vendor so both kind 1 and kind 2 entries are parsed.
    let (revocation, signature) = CrossOrgRevocation::decode_signed_for_role(bytes, Role::Vendor)
        .map_err(explain_cross_org_error)?;
    if bytes
        != revocation
            .encode_signed(&signature)
            .map_err(explain_cross_org_error)?
    {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The input is not a canonical cross-organization revocation object.",
        )
        .with_hint("Pass a .corev file written by `latchet cross-org revoke`."));
    }

    let body_bytes = &bytes[..bytes.len() - SIGNATURE_LEN];
    let signature_present = !signature_is_zero(&signature);
    let customer_allowed =
        CrossOrgRevocation::decode_signed_for_role(bytes, Role::Customer).is_ok();

    let customer_check = match customer_pub {
        None => RevocationKeyCheck::Unchecked,
        Some(_) if !signature_present => RevocationKeyCheck::Missing,
        Some(key) => {
            if UnparsedPublicKey::new(&ED25519, key)
                .verify(body_bytes, &signature)
                .is_ok()
            {
                if customer_allowed {
                    RevocationKeyCheck::Valid
                } else {
                    RevocationKeyCheck::RoleNotAllowed
                }
            } else {
                RevocationKeyCheck::Invalid
            }
        }
    };

    let vendor_check = match vendor_pub {
        None => RevocationKeyCheck::Unchecked,
        Some(_) if !signature_present => RevocationKeyCheck::Missing,
        Some(key) => {
            if UnparsedPublicKey::new(&ED25519, key)
                .verify(body_bytes, &signature)
                .is_ok()
            {
                RevocationKeyCheck::Valid
            } else {
                RevocationKeyCheck::Invalid
            }
        }
    };

    let verified_by = if customer_check == RevocationKeyCheck::Valid {
        Some(Role::Customer)
    } else if vendor_check == RevocationKeyCheck::Valid {
        Some(Role::Vendor)
    } else {
        None
    };

    let verified_ok = match (customer_pub.is_some(), vendor_pub.is_some()) {
        (false, false) => true,
        (true, false) => customer_check == RevocationKeyCheck::Valid,
        (false, true) => vendor_check == RevocationKeyCheck::Valid,
        (true, true) => verified_by.is_some(),
    };

    Ok(InspectReport {
        object: InspectedObject::Revocation(InspectedRevocation {
            revocation,
            signature_present,
            verified_by,
            customer_check,
            vendor_check,
        }),
        verified_ok,
    })
}

/// Inputs for `latchet cross-org revoke`.
pub struct RevokeRequest<'a> {
    /// The publisher's PKCS#8 Ed25519 private key file.
    pub key: &'a Path,
    /// The publisher's role (`customer` or `vendor`).
    pub role: Role,
    /// Output path for the signed `.corev` file.
    pub out: &'a Path,
    /// Optional JSON revocation draft file (or `-` for stdin).
    pub draft: Option<&'a Path>,
    /// Monotonic list version when using direct CLI flags.
    pub list_version: Option<u64>,
    /// Publisher's network ID when using direct CLI flags.
    pub network_id: Option<&'a str>,
    /// Kind 1 authorization IDs (32 hex chars each) when using direct CLI flags.
    pub authorization_ids: &'a [String],
    /// Kind 2 vendor subject public keys (64 hex chars each) when using direct CLI flags.
    pub vendor_subjects: &'a [String],
}

/// What `revoke` reports after signing and writing a `.corev` file.
#[derive(Debug)]
pub struct RevokeReport {
    /// Monotonic list version.
    pub list_version: u64,
    /// Publisher's network ID.
    pub network_id: NetworkId,
    /// Publisher's role.
    pub role: Role,
    /// Number of revocation entries.
    pub entries: usize,
    /// UNIX seconds recorded in the list.
    pub issued_at: u64,
    /// Length of the written signed `.corev` file in bytes.
    pub bytes: usize,
}

/// Builds, role-validates, and signs one `.corev` revocation list from either
/// a JSON draft or direct CLI flags.
pub fn revoke(request: RevokeRequest<'_>) -> Result<RevokeReport, ErrorObject> {
    let has_direct_flags = request.list_version.is_some()
        || request.network_id.is_some()
        || !request.authorization_ids.is_empty()
        || !request.vendor_subjects.is_empty();

    let revocation = match (request.draft, has_direct_flags) {
        (Some(_), true) => {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Cannot combine --draft with direct revocation flags.",
            )
            .with_hint(
                "Pass either --draft FILE or direct flags (--list-version, --network-id, --authorization-id, --vendor-subject).",
            ));
        }
        (Some(draft_path), false) => {
            let text = read_text_input(draft_path, "revocation draft")?;
            parse_revocation_draft(&text)?
        }
        (None, _) => build_revocation_from_flags(
            request.list_version,
            request.network_id,
            request.authorization_ids,
            request.vendor_subjects,
        )?,
    };

    sign_and_write_revocation(revocation, request.key, request.role, request.out)
}

fn parse_revocation_draft(draft_json: &str) -> Result<CrossOrgRevocation, ErrorObject> {
    let value: Value = serde_json::from_str(draft_json).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The revocation draft is not valid JSON: {error}."),
        )
        .with_hint("Pass a valid JSON object with list_version, network_id, and entries.")
    })?;
    let obj = value.as_object().ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation draft must be a JSON object.",
        )
        .with_hint("Wrap list_version, network_id, and entries in a top-level JSON object.")
    })?;
    reject_unknown_fields(
        obj,
        &["list_version", "network_id", "issued_at", "entries"],
        "revocation draft",
    )?;

    let list_version = required_u64(obj, "list_version")?;
    let network_id = NetworkId::parse(required_str(obj, "network_id")?).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("network_id is not a valid network id: {error}."),
        )
        .with_hint("Copy the publisher's network id from `latchet status --json` or the panel.")
    })?;
    let issued_at = match obj.get("issued_at") {
        Some(v) => v.as_u64().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "issued_at must be a non-negative integer UNIX timestamp.",
            )
            .with_hint("Omit issued_at to use the current UTC time, or pass UNIX seconds.")
        })?,
        None => now_unix_secs(),
    };

    let entries_raw = obj
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The revocation draft is missing an entries array.",
            )
            .with_hint("Provide an entries array of kind 1 (authorization_id) or kind 2 (subject) objects.")
        })?;
    let mut entries = Vec::with_capacity(entries_raw.len().min(1024));
    for (index, item) in entries_raw.iter().enumerate() {
        let entry_obj = item.as_object().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("entries[{index}] must be a JSON object."),
            )
            .with_hint("Specify {\"kind\": 1, \"authorization_id\": \"...\"} or {\"kind\": 2, \"subject\": \"...\"}.")
        })?;
        let kind = match entry_obj.get("kind") {
            Some(v) => v.as_u64().ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("entries[{index}].kind must be 1 or 2."),
                )
                .with_hint("Use kind 1 for an authorization id or kind 2 for a vendor subject key.")
            })?,
            None => {
                if entry_obj.contains_key("subject") && !entry_obj.contains_key("authorization_id")
                {
                    2
                } else {
                    1
                }
            }
        };
        let entry = match kind {
            1 => {
                reject_unknown_fields(
                    entry_obj,
                    &["kind", "authorization_id"],
                    &format!("entries[{index}]"),
                )?;
                let text = entry_obj
                    .get("authorization_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            format!("entries[{index}] (kind 1) is missing authorization_id."),
                        )
                        .with_hint("Provide a 32-character hex authorization id.")
                    })?;
                let id = decode_hex_array::<AUTHORIZATION_ID_LEN>(
                    text,
                    &format!("entries[{index}].authorization_id"),
                )?;
                RevocationEntry::Authorization(id)
            }
            2 => {
                reject_unknown_fields(
                    entry_obj,
                    &["kind", "subject"],
                    &format!("entries[{index}]"),
                )?;
                let text = entry_obj
                    .get("subject")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            format!("entries[{index}] (kind 2) is missing subject."),
                        )
                        .with_hint("Provide a 64-character hex vendor node public key.")
                    })?;
                let key =
                    decode_hex_array::<NODE_ID_LEN>(text, &format!("entries[{index}].subject"))?;
                RevocationEntry::VendorSubject(NodeId::from_bytes(key))
            }
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("entries[{index}].kind ({other}) is not defined."),
                )
                .with_hint("Use kind 1 (authorization) or kind 2 (vendor subject)."));
            }
        };
        entries.push(entry);
    }
    entries.sort_unstable();
    if entries.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The revocation draft contains duplicate items in entries.",
        )
        .with_hint("Remove duplicate authorization ids or vendor subjects from entries."));
    }

    Ok(CrossOrgRevocation {
        list_version,
        network_id,
        issued_at,
        entries,
    })
}

fn build_revocation_from_flags(
    list_version: Option<u64>,
    network_id: Option<&str>,
    authorization_ids: &[String],
    vendor_subjects: &[String],
) -> Result<CrossOrgRevocation, ErrorObject> {
    let list_version = list_version.ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Missing --list-version for revocation.",
        )
        .with_hint("Pass --list-version N (>= 1) and --network-id ID, or pass --draft FILE.")
    })?;
    let network_id_text = network_id.ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Missing --network-id for revocation.",
        )
        .with_hint("Pass --network-id with the publisher's network id, or pass --draft FILE.")
    })?;
    let network_id = NetworkId::parse(network_id_text).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("--network-id is not a valid network id: {error}."),
        )
        .with_hint("Copy the publisher's network id from `latchet status --json` or the panel.")
    })?;

    let mut entries = Vec::with_capacity(authorization_ids.len() + vendor_subjects.len());
    for (index, text) in authorization_ids.iter().enumerate() {
        let id = decode_hex_array::<AUTHORIZATION_ID_LEN>(
            text.trim(),
            &format!("--authorization-id[{index}]"),
        )?;
        entries.push(RevocationEntry::Authorization(id));
    }
    for (index, text) in vendor_subjects.iter().enumerate() {
        let key =
            decode_hex_array::<NODE_ID_LEN>(text.trim(), &format!("--vendor-subject[{index}]"))?;
        entries.push(RevocationEntry::VendorSubject(NodeId::from_bytes(key)));
    }
    // Canonicalize flag-provided entries so emergency CLI invocations do not
    // require manual sorting.
    entries.sort_unstable();
    entries.dedup();

    Ok(CrossOrgRevocation {
        list_version,
        network_id,
        issued_at: now_unix_secs(),
        entries,
    })
}

fn sign_and_write_revocation(
    revocation: CrossOrgRevocation,
    key_file: &Path,
    role: Role,
    out: &Path,
) -> Result<RevokeReport, ErrorObject> {
    if revocation.entries.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "Refusing to sign an empty revocation list.",
        )
        .with_hint(
            "Provide at least one entry via --draft, --authorization-id, or --vendor-subject.",
        ));
    }
    let body = revocation.sign_bytes().map_err(explain_cross_org_error)?;
    // Validate role permissions and every structural rule locally before
    // loading or using the private signing key.
    let mut probe = body.clone();
    probe.extend_from_slice(&[0u8; SIGNATURE_LEN]);
    CrossOrgRevocation::decode_signed_for_role(&probe, role)
        .map_err(|err| explain_revocation_error(err, role))?;

    let pair = load_key(key_file)?;
    let signature = signature_array(&pair.sign(&body));
    let signed = revocation
        .encode_signed(&signature)
        .map_err(explain_cross_org_error)?;
    CrossOrgRevocation::decode_signed_for_role(&signed, role)
        .map_err(|err| explain_revocation_error(err, role))?;

    write_file(out, &signed)?;
    Ok(RevokeReport {
        list_version: revocation.list_version,
        network_id: revocation.network_id,
        role,
        entries: revocation.entries.len(),
        issued_at: revocation.issued_at,
        bytes: signed.len(),
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

fn read_text_input(path: &Path, label: &str) -> Result<String, ErrorObject> {
    let limit = (MAX_DRAFT_JSON_BYTES as u64) + 1;
    let mut bytes = Vec::new();
    if path == Path::new("-") {
        std::io::stdin()
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read {label} from standard input: {error}."),
                )
                .with_hint(
                    "Pipe a valid JSON file on standard input or pass a file path with --draft.",
                )
            })?;
    } else {
        let handle = fs::File::open(path).map_err(|error| {
            ErrorObject::new(
                ErrorCode::NotFound,
                format!("Could not open {label} {}: {error}.", path.display()),
            )
            .with_hint("Check the file path and permissions, or pass `-` to read from stdin.")
        })?;
        handle
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read {label} {}: {error}.", path.display()),
                )
                .with_hint("Check that the path is a readable file.")
            })?;
    }
    if bytes.len() > MAX_DRAFT_JSON_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The {label} exceeds the {MAX_DRAFT_JSON_BYTES} byte limit."),
        )
        .with_hint("Pass a smaller JSON draft document."));
    }
    String::from_utf8(bytes).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The {label} is not valid UTF-8."),
        )
        .with_hint("Save the JSON draft as UTF-8 text.")
    })
}

fn read_binary_input(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, ErrorObject> {
    let limit = (max_bytes as u64) + 1;
    let handle = fs::File::open(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The {label} could not be read: {error}."),
        )
        .with_hint("Pass --input with an existing .coa or .corev file.")
    })?;
    let mut bytes = Vec::new();
    handle
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The {label} could not be read: {error}."),
            )
            .with_hint("Check that the path is a readable file.")
        })?;
    if bytes.len() > max_bytes {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The {label} exceeds the {max_bytes} byte protocol limit."),
        )
        .with_hint("Pass a valid .coa or .corev file within the protocol size limit."));
    }
    Ok(bytes)
}

fn reject_unknown_fields(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ErrorObject> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Unknown field \"{key}\" in {context}."),
            )
            .with_hint(format!(
                "Allowed fields in {context} are: {}.",
                allowed.join(", ")
            )));
        }
    }
    Ok(())
}

fn required_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    field: &str,
) -> Result<&'a str, ErrorObject> {
    obj.get(field).and_then(Value::as_str).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The draft is missing a string field \"{field}\"."),
        )
        .with_hint(format!("Add \"{field}\" to the JSON draft."))
    })
}

fn required_u64(obj: &serde_json::Map<String, Value>, field: &str) -> Result<u64, ErrorObject> {
    obj.get(field).and_then(Value::as_u64).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The draft is missing an integer field \"{field}\"."),
        )
        .with_hint(format!(
            "Add \"{field}\" as a non-negative integer in the JSON draft."
        ))
    })
}

fn optional_u64(
    obj: &serde_json::Map<String, Value>,
    field: &str,
    default: u64,
) -> Result<u64, ErrorObject> {
    match obj.get(field) {
        None => Ok(default),
        Some(value) => value.as_u64().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("\"{field}\" must be a non-negative integer."),
            )
            .with_hint(format!(
                "Set \"{field}\" to a non-negative integer or omit it to use the default."
            ))
        }),
    }
}

fn decode_hex_array<const N: usize>(text: &str, field: &str) -> Result<[u8; N], ErrorObject> {
    let expected_chars = N * 2;
    if text.len() != expected_chars {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "{field} must be exactly {expected_chars} hex characters, got {}.",
                text.len()
            ),
        )
        .with_hint(format!(
            "Provide {expected_chars} hexadecimal characters ({N} bytes) for {field}."
        )));
    }
    let mut out = [0u8; N];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16).ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{field} contains non-hexadecimal characters."),
            )
            .with_hint(format!(
                "Provide {expected_chars} hexadecimal characters (0-9, a-f) for {field}."
            ))
        })? as u8;
        let low = (pair[1] as char).to_digit(16).ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{field} contains non-hexadecimal characters."),
            )
            .with_hint(format!(
                "Provide {expected_chars} hexadecimal characters (0-9, a-f) for {field}."
            ))
        })? as u8;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn explain_cross_org_error(error: CrossOrgError) -> ErrorObject {
    let hint: String = match error {
        CrossOrgError::TypePrefix => {
            "Pass a valid .coa authorization or .corev revocation file.".to_owned()
        }
        CrossOrgError::Truncated => {
            "The file ended unexpectedly; re-export or re-build the object.".to_owned()
        }
        CrossOrgError::Trailing => {
            "The file has unexpected trailing bytes; re-build without extra data.".to_owned()
        }
        CrossOrgError::ObjectTooLarge => {
            "Reduce the number of subjects, services, or revocation entries so the object fits within the protocol size limit.".to_owned()
        }
        CrossOrgError::TooMany => format!(
            "Ensure subjects (1..={MAX_SUBJECTS}), services (1..={MAX_SERVICES}), and revocation entries (<= {MAX_REVOCATION_ENTRIES}) stay within protocol bounds."
        ),
        CrossOrgError::NotSorted => {
            "Sort subjects, services, and revocation entries in canonical ascending order with no duplicates.".to_owned()
        }
        CrossOrgError::BadVersion => "Set version / list_version to 1 or higher.".to_owned(),
        CrossOrgError::BadValidityWindow => format!(
            "Set not_before < not_after with a validity window of at most 30 days ({MAX_TTL_SECS} seconds)."
        ),
        CrossOrgError::BadTarget => {
            "Use an exact IPv4 address (kind 1) or exact lowercase DNS host name (kind 2); CIDRs and IP-shaped host names are not allowed.".to_owned()
        }
        CrossOrgError::BadHostName => {
            "Use an exact lowercase ASCII DNS host name without wildcards or trailing dots.".to_owned()
        }
        CrossOrgError::BadPort => "Use a TCP port between 1 and 65535.".to_owned(),
        CrossOrgError::UnknownKind => {
            "Use revocation entry kind 1 (authorization) or kind 2 (vendor subject).".to_owned()
        }
        CrossOrgError::KindNotAllowed => {
            "Customer revocations may only contain kind 1 (authorization) entries; kind 2 (vendor subject) requires --role vendor.".to_owned()
        }
        CrossOrgError::BadCount => {
            "Ensure subjects, services, max_streams, and max_new_streams_per_sec are non-zero and within protocol caps.".to_owned()
        }
        CrossOrgError::Utf8 => "Ensure host names are valid ASCII/UTF-8.".to_owned(),
    };
    let mut message = format!("{error}.");
    if let Some(first) = message.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    ErrorObject::new(ErrorCode::InvalidArgument, message).with_hint(hint)
}

fn explain_revocation_error(error: CrossOrgError, role: Role) -> ErrorObject {
    if error == CrossOrgError::KindNotAllowed {
        return ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "Role \"{}\" may not issue kind 2 (vendor subject) revocation entries.",
                role.as_str()
            ),
        )
        .with_hint(
            "Use --role vendor for vendor subject revocations, or revoke the whole authorization with kind 1.",
        );
    }
    explain_cross_org_error(error)
}

fn bad_object() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        "The input is not a valid cross-organization authorization object.",
    )
    .with_hint(
        "Sign the exact body bytes first, or pass the object the other side returned; the tool does not repair or re-encode objects.",
    )
}

fn reject(_: CrossOrgError) -> ErrorObject {
    bad_object()
}

fn internal(message: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, message.to_owned())
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Refuses to overwrite an existing PKCS#8 Ed25519 private key file with `--out`.
fn refuse_existing_key_file(out: &Path) -> Result<(), ErrorObject> {
    let Ok(handle) = fs::File::open(out) else {
        return Ok(());
    };
    let mut existing = Zeroizing::new(Vec::new());
    if handle.take(4096).read_to_end(&mut existing).is_ok()
        && Ed25519KeyPair::from_pkcs8(&existing).is_ok()
    {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "{} is an existing private key file, so nothing was written and the file is unchanged.",
                out.display()
            ),
        )
        .with_hint("Pass a different path with --out; private key files are never overwritten."));
    }
    Ok(())
}

pub(crate) fn write_file(path: &Path, bytes: &[u8]) -> Result<(), ErrorObject> {
    use std::io::Write;

    refuse_existing_key_file(path)?;
    create_parent(path)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The output file could not be written: {error}."),
            )
        })?;
    file.write_all(bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("The output file could not be written: {error}."),
        )
    })?;
    file.sync_all().map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("The output file could not be flushed: {error}."),
        )
    })?;
    drop(file);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "latchet-cross-org-cli-{name}-{}-{}",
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

    /// Writes the peer's public half as keygen prints it: 64 hex chars.
    fn public_of_key(key_file: &Path) -> String {
        let bytes = std::fs::read(key_file).expect("read key");
        let pair = Ed25519KeyPair::from_pkcs8(&bytes).expect("parse key");
        hex_encode(pair.public_key().as_ref())
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).expect("hex"))
            .collect()
    }

    fn body() -> Vec<u8> {
        use latchet_proto::cross_org::{ServiceEntry, ServiceTarget};
        let auth = CrossOrgAuthorization {
            id: [9; 16],
            version: 1,
            customer_network_id: latchet_proto::identity::NetworkId::from_bytes([0xAA; 16]),
            vendor_network_id: latchet_proto::identity::NetworkId::from_bytes([0xBB; 16]),
            connector_vendor_key: latchet_proto::identity::NodeId::from_bytes([0x42; 32]),
            not_before: 1_800_000_000,
            not_after: 1_800_060_480,
            subjects: vec![latchet_proto::identity::NodeId::from_bytes([0x11; 32])],
            services: vec![ServiceEntry {
                target: ServiceTarget::Address(std::net::Ipv4Addr::new(10, 20, 0, 5)),
                port: 5432,
            }],
            max_streams: 8,
            max_new_streams_per_sec: 4,
        };
        auth.sign_bytes().expect("body")
    }

    #[test]
    fn keygen_writes_0600_and_prints_the_public_half() {
        let dir = temp_dir("keygen");
        let out = dir.join("sub").join("cak.pem");
        let public = keygen(&out).expect("keygen");
        assert_eq!(public.len(), 64);
        assert!(public.chars().all(|c| c.is_ascii_hexdigit()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).expect("file").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // The file parses back as a key pair whose public half matches.
        let bytes = std::fs::read(&out).expect("read");
        let pair = Ed25519KeyPair::from_pkcs8(&bytes).expect("parse");
        assert_eq!(hex_encode(pair.public_key().as_ref()), public);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keygen_refuses_an_existing_file_and_leaves_it_alone() {
        let dir = temp_dir("keygen-twice");
        let out = dir.join("cak.pem");
        keygen(&out).expect("first key");
        let before = std::fs::read(&out).expect("read");
        let error = keygen(&out).expect_err("the key must not be replaced");
        assert!(
            error.message.contains("already exists"),
            "{}",
            error.message
        );
        assert!(error.hint.contains("--out"), "{}", error.hint);
        assert_eq!(std::fs::read(&out).expect("read"), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sign_takes_two_roles_in_order_and_fills_both_slots() {
        let dir = temp_dir("two-roles");
        let customer_key = dir.join("cak.pem");
        let vendor_key = dir.join("vak.pem");
        keygen(&customer_key).expect("customer key");
        keygen(&vendor_key).expect("vendor key");

        let body_file = dir.join("body.coa");
        std::fs::write(&body_file, body()).expect("body");

        // First signature: customer signs the bare body.
        let first = dir.join("first.coa");
        let report = sign(&customer_key, &body_file, &first, Role::Customer, None).expect("sign");
        assert_eq!(report.signed_by, Role::Customer);
        assert!(!report.complete);

        // The customer cannot sign the same slot twice.
        assert!(sign(
            &customer_key,
            &first,
            &dir.join("y.coa"),
            Role::Customer,
            None
        )
        .is_err());

        // Co-signing without the peer key is refused: the tool could not
        // tell an edited body from the agreed one.
        assert!(sign(&vendor_key, &first, &dir.join("x.coa"), Role::Vendor, None).is_err());

        // Send the file and the customer's public key to the vendor; the
        // vendor co-signs after checking the customer signature.
        let peer_file = dir.join("cak.pub");
        std::fs::write(&peer_file, public_of_key(&customer_key)).expect("peer key file");
        let complete = dir.join("complete.coa");
        let report = sign(
            &vendor_key,
            &first,
            &complete,
            Role::Vendor,
            Some(&peer_file),
        )
        .expect("co-sign");
        assert_eq!(report.signed_by, Role::Vendor);
        assert!(report.complete);

        // The finished object decodes and keeps the customer signature bytes.
        let bytes = std::fs::read(&complete).expect("read");
        let (auth, customer, vendor) =
            CrossOrgAuthorization::decode_signed(&bytes).expect("decode");
        assert_eq!(auth.id, [9; 16]);
        assert!(!signature_is_zero(&customer) && !signature_is_zero(&vendor));
        // Both signatures cover the body only, so both verify against the
        // public halves the keygen printed.
        use ring::signature::{UnparsedPublicKey, ED25519};
        let body_bytes = body();
        let cak = unhex(&public_of_key(&customer_key));
        let vak = unhex(&public_of_key(&vendor_key));
        UnparsedPublicKey::new(&ED25519, &cak)
            .verify(&body_bytes, &customer)
            .expect("the customer signature covers the body");
        UnparsedPublicKey::new(&ED25519, &vak)
            .verify(&body_bytes, &vendor)
            .expect("the vendor signature covers the body");

        // A third signature attempt is refused: both slots are taken.
        assert!(sign(
            &customer_key,
            &complete,
            &dir.join("z.coa"),
            Role::Customer,
            Some(&peer_file)
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_edited_body_never_survives_signing() {
        let dir = temp_dir("tamper");
        let customer_key = dir.join("cak.pem");
        let vendor_key = dir.join("vak.pem");
        keygen(&customer_key).expect("customer key");
        keygen(&vendor_key).expect("vendor key");

        let first = dir.join("first.coa");
        let body_file = dir.join("body.coa");
        std::fs::write(&body_file, body()).expect("body");
        sign(&customer_key, &body_file, &first, Role::Customer, None).expect("sign");

        // Edit one body byte of the signed object: the vendor tool refuses
        // to co-sign it, because the customer signature no longer covers
        // these bytes.
        let mut edited = std::fs::read(&first).expect("read");
        let body_end = edited.len() - 2 * SIGNATURE_LEN;
        edited[body_end - 1] ^= 0x01;
        let edited_file = dir.join("edited.coa");
        std::fs::write(&edited_file, &edited).expect("write");

        let peer_file = dir.join("cak.pub");
        std::fs::write(&peer_file, public_of_key(&customer_key)).expect("peer key file");
        assert!(sign(
            &vendor_key,
            &edited_file,
            &dir.join("out.coa"),
            Role::Vendor,
            Some(&peer_file)
        )
        .is_err());

        // Wrong magic: a file that starts with another prefix and does not
        // decode is not an authorization body or object.
        let wrong_file = dir.join("wrong.coa");
        std::fs::write(&wrong_file, b"latchet-something-else-1payload").expect("write");
        assert!(sign(
            &vendor_key,
            &wrong_file,
            &dir.join("out.coa"),
            Role::Vendor,
            None
        )
        .is_err());

        // A malformed body (truncated) is refused on the first signature.
        let truncated_file = dir.join("truncated.coa");
        let full_body = body();
        std::fs::write(&truncated_file, &full_body[..full_body.len() - 8]).expect("write");
        assert!(sign(
            &customer_key,
            &truncated_file,
            &dir.join("out.coa"),
            Role::Customer,
            None
        )
        .is_err());

        // A missing key file is a clean error, not a panic.
        assert!(sign(
            &dir.join("missing.pem"),
            &body_file,
            &dir.join("out.coa"),
            Role::Customer,
            None
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vendor_cannot_be_the_first_signature_on_an_object_flow() {
        // The vendor starting from a bare body produces an object whose
        // customer slot is zero. That object is exactly what the flow
        // expects: the customer's tool fills its own slot next. Both
        // directions of first-signature work; what never works is signing
        // the same slot twice, covered above.
        let dir = temp_dir("vendor-first");
        let customer_key = dir.join("cak.pem");
        let vendor_key = dir.join("vak.pem");
        keygen(&customer_key).expect("customer key");
        keygen(&vendor_key).expect("vendor key");
        let body_file = dir.join("body.coa");
        std::fs::write(&body_file, body()).expect("body");

        let first = dir.join("first.coa");
        sign(&vendor_key, &body_file, &first, Role::Vendor, None).expect("vendor signs first");
        let peer_file = dir.join("vak.pub");
        std::fs::write(&peer_file, public_of_key(&vendor_key)).expect("peer key file");
        let complete = dir.join("complete.coa");
        let report = sign(
            &customer_key,
            &first,
            &complete,
            Role::Customer,
            Some(&peer_file),
        )
        .expect("customer co-signs");
        assert!(report.complete);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_draft_json(
        customer_net: &NetworkId,
        vendor_net: &NetworkId,
        not_before: u64,
        not_after: u64,
    ) -> String {
        serde_json::json!({
            "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
            "version": 1,
            "customer_network_id": customer_net.to_text(),
            "vendor_network_id": vendor_net.to_text(),
            "connector_vendor_key": "42".repeat(32),
            "not_before": not_before,
            "not_after": not_after,
            "subjects": ["11".repeat(32), "22".repeat(32)],
            "services": [
                {"kind": 1, "address": "10.20.0.5", "port": 5432},
                {"kind": 2, "host": "api.internal", "port": 443}
            ],
            "max_streams": 16,
            "max_new_streams_per_sec": 8
        })
        .to_string()
    }

    #[test]
    fn draft_builds_canonical_body_and_round_trips() {
        let dir = temp_dir("draft-happy");
        let customer_net = NetworkId::from_bytes([0xAA; 16]);
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);
        let draft_file = dir.join("auth.json");
        let out_file = dir.join("body.coa");
        std::fs::write(
            &draft_file,
            sample_draft_json(&customer_net, &vendor_net, 1_800_000_000, 1_800_086_400),
        )
        .expect("write draft");

        let report = draft(&draft_file, &out_file).expect("draft");
        assert_eq!(report.version, 1);
        assert_eq!(report.subjects, 2);
        assert_eq!(report.services, 2);
        assert!(report.bytes > 0);

        let inspected = inspect(&out_file, None, None).expect("inspect bare body");
        assert!(inspected.verified_ok);
        match inspected.object {
            InspectedObject::Authorization(info) => {
                assert_eq!(info.state, AuthorizationState::BareBody);
                assert_eq!(info.authorization.version, 1);
                assert_eq!(info.authorization.subjects.len(), 2);
                assert_eq!(info.authorization.services.len(), 2);
                assert_eq!(info.customer_status, SignatureSlotStatus::Empty);
                assert_eq!(info.vendor_status, SignatureSlotStatus::Empty);
            }
            InspectedObject::Revocation(_) => panic!("expected authorization"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn draft_rejects_bad_hex_limits_validity_and_duplicates() {
        let dir = temp_dir("draft-errors");
        let customer_net = NetworkId::from_bytes([0xAA; 16]);
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);
        let out_file = dir.join("body.coa");

        // Short authorization_id hex.
        let mut bad_hex: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        bad_hex["authorization_id"] = Value::String("0a1b2c".to_owned());
        let err = draft_from_str(&bad_hex.to_string(), &out_file).expect_err("short hex");
        assert!(err.message.contains("32 hex"), "{}", err.message);
        assert!(!err.hint.is_empty());

        // Non-hex subject.
        let mut bad_subject: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        bad_subject["subjects"] = serde_json::json!(["zz".repeat(32)]);
        let err = draft_from_str(&bad_subject.to_string(), &out_file).expect_err("non-hex");
        assert!(err.message.contains("non-hex"), "{}", err.message);

        // Validity window > 30 days.
        let long_window = sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_000_000 + MAX_TTL_SECS + 1,
        );
        let err = draft_from_str(&long_window, &out_file).expect_err("over 30 days");
        assert!(err.hint.contains("30 days"), "{}", err.hint);

        // Out-of-range max_streams.
        let mut bad_limit: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        bad_limit["max_streams"] = serde_json::json!(u64::from(MAX_STREAMS) + 1);
        let err = draft_from_str(&bad_limit.to_string(), &out_file).expect_err("over max_streams");
        assert!(err.message.contains("max_streams"), "{}", err.message);

        // Duplicate subjects.
        let mut dup_subjects: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        dup_subjects["subjects"] =
            serde_json::json!(["22".repeat(32), "11".repeat(32), "22".repeat(32)]);
        let err =
            draft_from_str(&dup_subjects.to_string(), &out_file).expect_err("duplicate subjects");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("subjects"), "{}", err.message);
        assert!(err.hint.contains("subjects"), "{}", err.hint);

        // Duplicate services.
        let mut dup_services: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        dup_services["services"] = serde_json::json!([
            {"kind": 2, "host": "api.internal", "port": 443},
            {"kind": 1, "address": "10.20.0.5", "port": 5432},
            {"address": "10.20.0.5", "port": 5432}
        ]);
        let err =
            draft_from_str(&dup_services.to_string(), &out_file).expect_err("duplicate services");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("services"), "{}", err.message);
        assert!(err.hint.contains("services"), "{}", err.hint);

        // Version 0.
        let mut zero_ver: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        zero_ver["version"] = serde_json::json!(0);
        let err = draft_from_str(&zero_ver.to_string(), &out_file).expect_err("version 0");
        assert!(err.hint.contains("1 or higher"), "{}", err.hint);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn draft_auto_sorts_subjects_and_mixed_services_canonically() {
        let dir = temp_dir("draft-autosort");
        let customer_net = NetworkId::from_bytes([0xAA; 16]);
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);

        let sorted_json = serde_json::json!({
            "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
            "version": 1,
            "customer_network_id": customer_net.to_text(),
            "vendor_network_id": vendor_net.to_text(),
            "connector_vendor_key": "42".repeat(32),
            "not_before": 1_800_000_000,
            "not_after": 1_800_086_400,
            "subjects": ["11".repeat(32), "22".repeat(32), "33".repeat(32)],
            "services": [
                {"kind": 1, "address": "10.20.0.5", "port": 80},
                {"kind": 1, "address": "10.20.0.5", "port": 5432},
                {"kind": 1, "address": "10.20.0.9", "port": 443},
                {"kind": 2, "host": "api.internal", "port": 443},
                {"kind": 2, "host": "db.internal", "port": 5432}
            ],
            "max_streams": 16,
            "max_new_streams_per_sec": 8
        })
        .to_string();

        let unsorted_json = serde_json::json!({
            "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
            "version": 1,
            "customer_network_id": customer_net.to_text(),
            "vendor_network_id": vendor_net.to_text(),
            "connector_vendor_key": "42".repeat(32),
            "not_before": 1_800_000_000,
            "not_after": 1_800_086_400,
            "subjects": ["33".repeat(32), "11".repeat(32), "22".repeat(32)],
            "services": [
                {"kind": 2, "host": "db.internal", "port": 5432},
                {"kind": 1, "address": "10.20.0.9", "port": 443},
                {"kind": 2, "host": "api.internal", "port": 443},
                {"kind": 1, "address": "10.20.0.5", "port": 5432},
                {"kind": 1, "address": "10.20.0.5", "port": 80}
            ],
            "max_streams": 16,
            "max_new_streams_per_sec": 8
        })
        .to_string();

        let sorted_out = dir.join("sorted.coa");
        let unsorted_out = dir.join("unsorted.coa");
        draft_from_str(&sorted_json, &sorted_out).expect("sorted draft");
        draft_from_str(&unsorted_json, &unsorted_out).expect("unsorted draft");

        assert_eq!(
            std::fs::read(&sorted_out).expect("read sorted"),
            std::fs::read(&unsorted_out).expect("read unsorted"),
            "unsorted authorization draft must produce identical canonical .coa bytes"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_draft_auto_sorts_mixed_entries_and_rejects_duplicates() {
        let dir = temp_dir("revoke-autosort");
        let vendor_key = dir.join("vak.pem");
        keygen(&vendor_key).expect("vak");
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);

        let auth_a = "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d";
        let auth_b = "ff1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d";
        let subj_a = "11".repeat(32);
        let subj_b = "22".repeat(32);

        let sorted_draft_path = dir.join("sorted-rev.json");
        std::fs::write(
            &sorted_draft_path,
            serde_json::json!({
                "list_version": 4,
                "network_id": vendor_net.to_text(),
                "issued_at": 1_800_000_000,
                "entries": [
                    {"kind": 1, "authorization_id": auth_a},
                    {"kind": 1, "authorization_id": auth_b},
                    {"kind": 2, "subject": subj_a},
                    {"kind": 2, "subject": subj_b}
                ]
            })
            .to_string(),
        )
        .expect("write sorted rev draft");

        let unsorted_draft_path = dir.join("unsorted-rev.json");
        std::fs::write(
            &unsorted_draft_path,
            serde_json::json!({
                "list_version": 4,
                "network_id": vendor_net.to_text(),
                "issued_at": 1_800_000_000,
                "entries": [
                    {"kind": 2, "subject": subj_b},
                    {"kind": 1, "authorization_id": auth_b},
                    {"kind": 2, "subject": subj_a},
                    {"kind": 1, "authorization_id": auth_a}
                ]
            })
            .to_string(),
        )
        .expect("write unsorted rev draft");

        let sorted_out = dir.join("sorted.corev");
        let unsorted_out = dir.join("unsorted.corev");
        revoke(RevokeRequest {
            key: &vendor_key,
            role: Role::Vendor,
            out: &sorted_out,
            draft: Some(&sorted_draft_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect("sorted revoke");
        revoke(RevokeRequest {
            key: &vendor_key,
            role: Role::Vendor,
            out: &unsorted_out,
            draft: Some(&unsorted_draft_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect("unsorted revoke");

        assert_eq!(
            std::fs::read(&sorted_out).expect("read sorted corev"),
            std::fs::read(&unsorted_out).expect("read unsorted corev"),
            "unsorted revocation draft must produce identical canonical .corev bytes"
        );

        // Duplicate entries must fail cleanly instead of being dropped silently.
        let dup_draft_path = dir.join("dup-rev.json");
        std::fs::write(
            &dup_draft_path,
            serde_json::json!({
                "list_version": 4,
                "network_id": vendor_net.to_text(),
                "issued_at": 1_800_000_000,
                "entries": [
                    {"kind": 2, "subject": subj_a},
                    {"kind": 1, "authorization_id": auth_a},
                    {"subject": subj_a}
                ]
            })
            .to_string(),
        )
        .expect("write dup rev draft");
        let err = revoke(RevokeRequest {
            key: &vendor_key,
            role: Role::Vendor,
            out: &dir.join("dup.corev"),
            draft: Some(&dup_draft_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect_err("duplicate revocation entries");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("entries"), "{}", err.message);
        assert!(err.hint.contains("entries"), "{}", err.hint);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_verifies_half_signed_full_and_detects_tampering() {
        let dir = temp_dir("inspect-coa");
        let customer_key = dir.join("cak.pem");
        let vendor_key = dir.join("vak.pem");
        let cak_pub = dir.join("cak.pub");
        let vak_pub = dir.join("vak.pub");
        std::fs::write(&cak_pub, keygen(&customer_key).expect("cak")).expect("write cak.pub");
        std::fs::write(&vak_pub, keygen(&vendor_key).expect("vak")).expect("write vak.pub");

        let body_file = dir.join("body.coa");
        std::fs::write(&body_file, body()).expect("body");

        // Half-signed by customer.
        let half = dir.join("half.coa");
        sign(&customer_key, &body_file, &half, Role::Customer, None).expect("sign customer");

        let report = inspect(&half, Some(&cak_pub), None).expect("inspect half with cak");
        assert!(report.verified_ok);
        match report.object {
            InspectedObject::Authorization(info) => {
                assert_eq!(info.state, AuthorizationState::PartiallySigned);
                assert_eq!(info.customer_status, SignatureSlotStatus::Valid);
                assert_eq!(info.vendor_status, SignatureSlotStatus::Empty);
            }
            InspectedObject::Revocation(_) => panic!("expected authorization"),
        }

        // Checking vendor key on half-signed file reports missing and verified_ok = false.
        let report_missing =
            inspect(&half, Some(&cak_pub), Some(&vak_pub)).expect("inspect half with both keys");
        assert!(!report_missing.verified_ok);
        match report_missing.object {
            InspectedObject::Authorization(info) => {
                assert_eq!(info.customer_status, SignatureSlotStatus::Valid);
                assert_eq!(info.vendor_status, SignatureSlotStatus::Missing);
            }
            InspectedObject::Revocation(_) => panic!("expected authorization"),
        }

        // Fully signed.
        let full = dir.join("full.coa");
        sign(&vendor_key, &half, &full, Role::Vendor, Some(&cak_pub)).expect("co-sign");
        let report_full =
            inspect(&full, Some(&cak_pub), Some(&vak_pub)).expect("inspect full with both keys");
        assert!(report_full.verified_ok);
        match report_full.object {
            InspectedObject::Authorization(info) => {
                assert_eq!(info.state, AuthorizationState::FullySigned);
                assert_eq!(info.customer_status, SignatureSlotStatus::Valid);
                assert_eq!(info.vendor_status, SignatureSlotStatus::Valid);
            }
            InspectedObject::Revocation(_) => panic!("expected authorization"),
        }

        // Tamper one byte in the body of the fully signed file: both signatures fail.
        let mut tampered = std::fs::read(&full).expect("read full");
        let body_end = tampered.len() - 2 * SIGNATURE_LEN;
        tampered[body_end - 1] ^= 0x01;
        let tampered_file = dir.join("tampered.coa");
        std::fs::write(&tampered_file, &tampered).expect("write tampered");

        let report_tampered =
            inspect(&tampered_file, Some(&cak_pub), Some(&vak_pub)).expect("inspect tampered");
        assert!(!report_tampered.verified_ok);
        match report_tampered.object {
            InspectedObject::Authorization(info) => {
                assert_eq!(info.customer_status, SignatureSlotStatus::Invalid);
                assert_eq!(info.vendor_status, SignatureSlotStatus::Invalid);
            }
            InspectedObject::Revocation(_) => panic!("expected authorization"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_supports_draft_and_flags_and_enforces_roles() {
        let dir = temp_dir("revoke");
        let customer_key = dir.join("cak.pem");
        let vendor_key = dir.join("vak.pem");
        let cak_pub = dir.join("cak.pub");
        let vak_pub = dir.join("vak.pub");
        std::fs::write(&cak_pub, keygen(&customer_key).expect("cak")).expect("write cak.pub");
        std::fs::write(&vak_pub, keygen(&vendor_key).expect("vak")).expect("write vak.pub");

        let customer_net = NetworkId::from_bytes([0xAA; 16]);
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);
        let auth_id = "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d";
        let subject_hex = "33".repeat(32);

        // Customer revokes authorization via direct flags.
        let cust_corev = dir.join("cust.corev");
        let rep = revoke(RevokeRequest {
            key: &customer_key,
            role: Role::Customer,
            out: &cust_corev,
            draft: None,
            list_version: Some(1),
            network_id: Some(&customer_net.to_text()),
            authorization_ids: &[auth_id.to_owned()],
            vendor_subjects: &[],
        })
        .expect("customer revoke");
        assert_eq!(rep.list_version, 1);
        assert_eq!(rep.entries, 1);
        assert_eq!(rep.role, Role::Customer);

        // Inspect verifies customer signature and rejects vendor key.
        let inspected = inspect(&cust_corev, Some(&cak_pub), None).expect("inspect cust corev");
        assert!(inspected.verified_ok);
        match inspected.object {
            InspectedObject::Revocation(info) => {
                assert_eq!(info.verified_by, Some(Role::Customer));
                assert_eq!(info.customer_check, RevocationKeyCheck::Valid);
                assert_eq!(info.revocation.entries.len(), 1);
            }
            InspectedObject::Authorization(_) => panic!("expected revocation"),
        }
        let wrong_key = inspect(&cust_corev, None, Some(&vak_pub)).expect("inspect wrong key");
        assert!(!wrong_key.verified_ok);

        // Customer MUST be refused kind 2 vendor-subject via direct flags.
        let err = revoke(RevokeRequest {
            key: &customer_key,
            role: Role::Customer,
            out: &dir.join("bad-cust.corev"),
            draft: None,
            list_version: Some(2),
            network_id: Some(&customer_net.to_text()),
            authorization_ids: &[],
            vendor_subjects: std::slice::from_ref(&subject_hex),
        })
        .expect_err("customer cannot issue kind 2");
        assert!(err.message.contains("kind 2"), "{}", err.message);

        // Customer MUST also be refused kind 2 via JSON draft.
        let kind2_draft = serde_json::json!({
            "list_version": 2,
            "network_id": customer_net.to_text(),
            "entries": [{"kind": 2, "subject": subject_hex}]
        })
        .to_string();
        let kind2_draft_path = dir.join("kind2-draft.json");
        std::fs::write(&kind2_draft_path, &kind2_draft).expect("write kind2 draft");
        let err = revoke(RevokeRequest {
            key: &customer_key,
            role: Role::Customer,
            out: &dir.join("bad-cust-draft.corev"),
            draft: Some(&kind2_draft_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect_err("customer draft cannot issue kind 2");
        assert!(err.message.contains("kind 2"), "{}", err.message);

        // Vendor revokes kind 2 via JSON draft and connector decoder accepts it.
        let vendor_draft = serde_json::json!({
            "list_version": 1,
            "network_id": vendor_net.to_text(),
            "entries": [{"kind": 2, "subject": subject_hex}]
        })
        .to_string();
        let vendor_draft_path = dir.join("vendor-draft.json");
        std::fs::write(&vendor_draft_path, &vendor_draft).expect("write vendor draft");
        let vendor_corev = dir.join("vendor.corev");
        let rep = revoke(RevokeRequest {
            key: &vendor_key,
            role: Role::Vendor,
            out: &vendor_corev,
            draft: Some(&vendor_draft_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect("vendor revoke");
        assert_eq!(rep.entries, 1);
        let raw = std::fs::read(&vendor_corev).expect("read vendor corev");
        let (decoded, _) =
            CrossOrgRevocation::decode_signed_for_role(&raw, Role::Vendor).expect("decode vendor");
        assert_eq!(decoded.entries.len(), 1);

        // Inspect with both keys identifies vendor as the valid signer.
        let inspected_vendor =
            inspect(&vendor_corev, Some(&cak_pub), Some(&vak_pub)).expect("inspect vendor corev");
        assert!(inspected_vendor.verified_ok);
        match inspected_vendor.object {
            InspectedObject::Revocation(info) => {
                assert_eq!(info.verified_by, Some(Role::Vendor));
                assert_eq!(info.vendor_check, RevocationKeyCheck::Valid);
            }
            InspectedObject::Authorization(_) => panic!("expected revocation"),
        }

        // Mixing --draft and direct flags is refused.
        let draft_path = dir.join("rev.json");
        std::fs::write(&draft_path, &vendor_draft).expect("write rev.json");
        assert!(revoke(RevokeRequest {
            key: &vendor_key,
            role: Role::Vendor,
            out: &dir.join("mixed.corev"),
            draft: Some(&draft_path),
            list_version: Some(1),
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .is_err());

        // Empty revocation lists are refused both via direct flags and via JSON draft.
        let err = revoke(RevokeRequest {
            key: &customer_key,
            role: Role::Customer,
            out: &dir.join("empty-flags.corev"),
            draft: None,
            list_version: Some(3),
            network_id: Some(&customer_net.to_text()),
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect_err("empty flag revocation must be refused");
        assert!(err.message.contains("empty"), "{}", err.message);

        let empty_draft_path = dir.join("empty-rev.json");
        std::fs::write(
            &empty_draft_path,
            serde_json::json!({
                "list_version": 3,
                "network_id": customer_net.to_text(),
                "entries": []
            })
            .to_string(),
        )
        .expect("write empty rev draft");
        let err = revoke(RevokeRequest {
            key: &customer_key,
            role: Role::Customer,
            out: &dir.join("empty-draft.corev"),
            draft: Some(&empty_draft_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect_err("empty draft revocation must be refused");
        assert!(err.message.contains("empty"), "{}", err.message);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drafts_reject_unknown_fields() {
        let dir = temp_dir("unknown-fields");
        let customer_net = NetworkId::from_bytes([0xAA; 16]);
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);
        let out_file = dir.join("body.coa");

        // Typo like "max_stream" instead of "max_streams" must be rejected, not silently defaulted.
        let mut typo_auth: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        typo_auth.as_object_mut().unwrap().remove("max_streams");
        typo_auth["max_stream"] = serde_json::json!(1);
        let err = draft_from_str(&typo_auth.to_string(), &out_file)
            .expect_err("unknown top-level field must fail");
        assert!(err.message.contains("max_stream"), "{}", err.message);

        // Unknown field inside services[0].
        let mut typo_svc: Value = serde_json::from_str(&sample_draft_json(
            &customer_net,
            &vendor_net,
            1_800_000_000,
            1_800_086_400,
        ))
        .unwrap();
        typo_svc["services"][0]["extra"] = serde_json::json!(true);
        let err = draft_from_str(&typo_svc.to_string(), &out_file)
            .expect_err("unknown service field must fail");
        assert!(err.message.contains("extra"), "{}", err.message);

        // Unknown field in revocation draft top-level and entry.
        let key_file = dir.join("cak.pem");
        keygen(&key_file).expect("keygen");
        let bad_rev_path = dir.join("bad-rev.json");
        std::fs::write(
            &bad_rev_path,
            serde_json::json!({
                "list_version": 1,
                "network_id": customer_net.to_text(),
                "entries": [{"kind": 1, "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d"}],
                "unexpected": 1
            })
            .to_string(),
        )
        .expect("write bad rev");
        let err = revoke(RevokeRequest {
            key: &key_file,
            role: Role::Customer,
            out: &dir.join("rev.corev"),
            draft: Some(&bad_rev_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect_err("unknown revocation field must fail");
        assert!(err.message.contains("unexpected"), "{}", err.message);

        let bad_entry_path = dir.join("bad-entry-rev.json");
        std::fs::write(
            &bad_entry_path,
            serde_json::json!({
                "list_version": 1,
                "network_id": customer_net.to_text(),
                "entries": [{"kind": 1, "authorization_id": "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d", "subject": "11".repeat(32)}]
            })
            .to_string(),
        )
        .expect("write bad entry rev");
        let err = revoke(RevokeRequest {
            key: &key_file,
            role: Role::Customer,
            out: &dir.join("rev2.corev"),
            draft: Some(&bad_entry_path),
            list_version: None,
            network_id: None,
            authorization_ids: &[],
            vendor_subjects: &[],
        })
        .expect_err("unknown revocation entry field must fail");
        assert!(err.message.contains("subject"), "{}", err.message);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_refuses_to_overwrite_existing_key_file() {
        let dir = temp_dir("protect-key-out");
        let key_file = dir.join("cak.pem");
        keygen(&key_file).expect("keygen");
        let original_key = std::fs::read(&key_file).expect("read key");

        let customer_net = NetworkId::from_bytes([0xAA; 16]);
        let vendor_net = NetworkId::from_bytes([0xBB; 16]);

        // draft --out <existing key> must refuse and leave key untouched.
        let err = draft_from_str(
            &sample_draft_json(&customer_net, &vendor_net, 1_800_000_000, 1_800_086_400),
            &key_file,
        )
        .expect_err("draft must not overwrite key");
        assert!(err.message.contains("private key"), "{}", err.message);
        assert_eq!(std::fs::read(&key_file).expect("read key"), original_key);

        // sign --out <existing key> must refuse and leave key untouched.
        let body_file = dir.join("body.coa");
        std::fs::write(&body_file, body()).expect("body");
        let err = sign(&key_file, &body_file, &key_file, Role::Customer, None)
            .expect_err("sign must not overwrite key");
        assert!(err.message.contains("private key"), "{}", err.message);
        assert_eq!(std::fs::read(&key_file).expect("read key"), original_key);

        // revoke --out <existing key> must refuse and leave key untouched.
        let err = revoke(RevokeRequest {
            key: &key_file,
            role: Role::Customer,
            out: &key_file,
            draft: None,
            list_version: Some(1),
            network_id: Some(&customer_net.to_text()),
            authorization_ids: &["0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d".to_owned()],
            vendor_subjects: &[],
        })
        .expect_err("revoke must not overwrite key");
        assert!(err.message.contains("private key"), "{}", err.message);
        assert_eq!(std::fs::read(&key_file).expect("read key"), original_key);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_many_hint_matches_protocol_limits() {
        let err = explain_cross_org_error(CrossOrgError::TooMany);
        assert!(err.hint.contains("1..=256"), "{}", err.hint);
        assert!(err.hint.contains("1..=64"), "{}", err.hint);
        assert!(err.hint.contains("4096"), "{}", err.hint);
    }

    #[test]
    fn enum_as_str_stays_stable_and_human_labels_are_plain_english() {
        let auth_states = [
            (AuthorizationState::BareBody, "bare_body", "unsigned body"),
            (
                AuthorizationState::UnsignedSlots,
                "unsigned_slots",
                "unsigned (empty slots)",
            ),
            (
                AuthorizationState::PartiallySigned,
                "partially_signed",
                "partially signed",
            ),
            (
                AuthorizationState::FullySigned,
                "fully_signed",
                "fully signed",
            ),
        ];
        for (state, json_token, label) in auth_states {
            assert_eq!(state.as_str(), json_token);
            assert_eq!(state.human_label(), label);
            assert!(!state.human_label().contains('_'));
        }

        let slot_statuses = [
            (SignatureSlotStatus::Empty, "empty", "not signed"),
            (
                SignatureSlotStatus::Present,
                "present",
                "present (not verified)",
            ),
            (SignatureSlotStatus::Valid, "valid", "valid"),
            (SignatureSlotStatus::Invalid, "invalid", "invalid"),
            (SignatureSlotStatus::Missing, "missing", "missing"),
        ];
        for (status, json_token, label) in slot_statuses {
            assert_eq!(status.as_str(), json_token);
            assert_eq!(status.human_label(), label);
            assert!(!status.human_label().contains('_'));
        }

        let rev_checks = [
            (RevocationKeyCheck::Unchecked, "unchecked", "not checked"),
            (RevocationKeyCheck::Valid, "valid", "valid"),
            (RevocationKeyCheck::Invalid, "invalid", "invalid"),
            (
                RevocationKeyCheck::RoleNotAllowed,
                "role_not_allowed",
                "role not allowed",
            ),
            (RevocationKeyCheck::Missing, "missing", "missing"),
        ];
        for (check, json_token, label) in rev_checks {
            assert_eq!(check.as_str(), json_token);
            assert_eq!(check.human_label(), label);
            assert!(!check.human_label().contains('_'));
        }
    }

    #[test]
    fn verification_error_covers_every_authorization_and_revocation_failure() {
        let auth = CrossOrgAuthorization {
            version: 1,
            id: [0x11; 16],
            customer_network_id: NetworkId::from_bytes([0x22; 16]),
            vendor_network_id: NetworkId::from_bytes([0x33; 16]),
            connector_vendor_key: NodeId::from_bytes([0x44; 32]),
            not_before: 1_700_000_000,
            not_after: 1_700_086_400,
            max_streams: 64,
            max_new_streams_per_sec: 50,
            subjects: Vec::new(),
            services: Vec::new(),
        };
        let make_auth_report = |customer_status, vendor_status, verified_ok| InspectReport {
            object: InspectedObject::Authorization(InspectedAuthorization {
                authorization: auth.clone(),
                state: AuthorizationState::PartiallySigned,
                customer_present: matches!(
                    customer_status,
                    SignatureSlotStatus::Present
                        | SignatureSlotStatus::Valid
                        | SignatureSlotStatus::Invalid
                ),
                vendor_present: matches!(
                    vendor_status,
                    SignatureSlotStatus::Present
                        | SignatureSlotStatus::Valid
                        | SignatureSlotStatus::Invalid
                ),
                customer_status,
                vendor_status,
            }),
            verified_ok,
        };

        // Passing report produces no error.
        assert!(
            make_auth_report(SignatureSlotStatus::Valid, SignatureSlotStatus::Empty, true)
                .verification_error()
                .is_none()
        );

        let auth_cases = [
            (
                SignatureSlotStatus::Invalid,
                SignatureSlotStatus::Invalid,
                &["customer", "vendor", "failed"][..],
                &["--customer-key", "--vendor-key"][..],
            ),
            (
                SignatureSlotStatus::Missing,
                SignatureSlotStatus::Missing,
                &["customer", "vendor", "missing"][..],
                &["latchet cross-org sign"][..],
            ),
            (
                SignatureSlotStatus::Invalid,
                SignatureSlotStatus::Missing,
                &["customer", "failed", "vendor", "missing"][..],
                &["--customer-key", "--role vendor"][..],
            ),
            (
                SignatureSlotStatus::Missing,
                SignatureSlotStatus::Invalid,
                &["customer", "missing", "vendor", "failed"][..],
                &["--vendor-key", "--role customer"][..],
            ),
            (
                SignatureSlotStatus::Invalid,
                SignatureSlotStatus::Valid,
                &["customer", "failed"][..],
                &["--customer-key"][..],
            ),
            (
                SignatureSlotStatus::Valid,
                SignatureSlotStatus::Invalid,
                &["vendor", "failed"][..],
                &["--vendor-key"][..],
            ),
            (
                SignatureSlotStatus::Missing,
                SignatureSlotStatus::Valid,
                &["customer", "missing"][..],
                &["--role customer", "--customer-key"][..],
            ),
            (
                SignatureSlotStatus::Valid,
                SignatureSlotStatus::Missing,
                &["vendor", "missing"][..],
                &["--role vendor", "--vendor-key"][..],
            ),
        ];
        for (cust, vend, msg_parts, hint_parts) in auth_cases {
            let err = make_auth_report(cust, vend, false)
                .verification_error()
                .expect("failed auth report must produce error");
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            for part in msg_parts {
                assert!(
                    err.message.contains(part),
                    "expected {part:?} in message: {}",
                    err.message
                );
            }
            for part in hint_parts {
                assert!(
                    err.hint.contains(part),
                    "expected {part:?} in hint: {}",
                    err.hint
                );
            }
        }

        let rev = CrossOrgRevocation {
            list_version: 1,
            network_id: NetworkId::from_bytes([0xAA; 16]),
            issued_at: 1_700_000_000,
            entries: vec![RevocationEntry::Authorization([0x11; 16])],
        };
        let make_rev_report =
            |customer_check, vendor_check, signature_present, verified_ok| InspectReport {
                object: InspectedObject::Revocation(InspectedRevocation {
                    revocation: rev.clone(),
                    signature_present,
                    verified_by: if verified_ok && customer_check == RevocationKeyCheck::Valid {
                        Some(Role::Customer)
                    } else {
                        None
                    },
                    customer_check,
                    vendor_check,
                }),
                verified_ok,
            };

        assert!(make_rev_report(
            RevocationKeyCheck::Valid,
            RevocationKeyCheck::Unchecked,
            true,
            true
        )
        .verification_error()
        .is_none());

        let rev_cases = [
            (
                RevocationKeyCheck::Missing,
                RevocationKeyCheck::Unchecked,
                false,
                &["no signature"][..],
                &["latchet cross-org revoke"][..],
            ),
            (
                RevocationKeyCheck::RoleNotAllowed,
                RevocationKeyCheck::Unchecked,
                true,
                &["customer", "vendor-subject"][..],
                &["--role vendor"][..],
            ),
            (
                RevocationKeyCheck::RoleNotAllowed,
                RevocationKeyCheck::Invalid,
                true,
                &["customer", "vendor"][..],
                &["--role vendor", "--vendor-key"][..],
            ),
            (
                RevocationKeyCheck::Invalid,
                RevocationKeyCheck::Invalid,
                true,
                &["customer", "vendor"][..],
                &["--customer-key", "--vendor-key"][..],
            ),
            (
                RevocationKeyCheck::Invalid,
                RevocationKeyCheck::Unchecked,
                true,
                &["customer"][..],
                &["--customer-key", "--vendor-key"][..],
            ),
            (
                RevocationKeyCheck::Unchecked,
                RevocationKeyCheck::Invalid,
                true,
                &["vendor"][..],
                &["--vendor-key", "--customer-key"][..],
            ),
        ];
        for (cust, vend, present, msg_parts, hint_parts) in rev_cases {
            let err = make_rev_report(cust, vend, present, false)
                .verification_error()
                .expect("failed revocation report must produce error");
            assert_eq!(err.code, ErrorCode::InvalidArgument);
            for part in msg_parts {
                assert!(
                    err.message.contains(part),
                    "expected {part:?} in message: {}",
                    err.message
                );
            }
            for part in hint_parts {
                assert!(
                    err.hint.contains(part),
                    "expected {part:?} in hint: {}",
                    err.hint
                );
            }
        }
    }
}
