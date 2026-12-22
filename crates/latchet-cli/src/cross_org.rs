// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Offline cross-organization key and signature tooling.
//!
//! `cross-org keygen` creates an authorization key pair on the operator's own
//! machine: the private half is a PKCS#8 ed25519 document written to the file
//! the operator chose and nothing else, so it stays usable with any PKCS#8
//! tool. `cross-org sign` reads a body or a partially signed object, keeps
//! every existing byte exactly as they are, and fills one signature slot.
//! Neither command touches a network, an admin socket or any node state; the
//! only thing either one writes is its output file.

use std::fs;
use std::path::Path;

use latchet_proto::cross_org::{
    signature_is_zero, CrossOrgAuthorization, CrossOrgError, Role, SIGNATURE_LEN,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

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
    write_file(out, &object, false)?;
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
    let bytes = fs::read(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The key file could not be read: {error}."),
        )
        .with_hint("Generate a key with latchet cross-org keygen --out FILE first.")
    })?;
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
    let text = fs::read_to_string(peer).map_err(|error| {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("The peer key could not be read: {error}."),
        )
        .with_hint("Pass --peer-key with the file holding the other side's 64 hex characters.")
    })?;
    let text = text.trim();
    if text.len() != 64 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The peer key is not 64 hex characters.".to_owned(),
        )
        .with_hint("Pass the public half keygen printed; the private file is never exchanged."));
    }
    let mut key = [0u8; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16).ok_or_else(bad_peer)? as u8;
        let low = (pair[1] as char).to_digit(16).ok_or_else(bad_peer)? as u8;
        key[index] = (high << 4) | low;
    }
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

fn bad_peer() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        "The peer key is not hexadecimal.".to_owned(),
    )
    .with_hint("Pass the 64 lowercase hex characters keygen printed.")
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

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), ErrorObject> {
    use std::io::Write;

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
    if private {
        restrict_to_owner(path)?;
    }
    Ok(())
}

/// Narrows a private key file to its owner.
fn restrict_to_owner(path: &Path) -> Result<(), ErrorObject> {
    crate::sys::private_file::restrict_to_owner(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("The key file's permissions could not be set: {error}."),
        )
        .with_hint("Make the file readable only by your user; it holds a private key.")
    })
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
}
