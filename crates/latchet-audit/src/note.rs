// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! C2SP signed-note encoding and ed25519 signatures.
//!
//! A note is UTF-8 text ending in a newline, a blank line, and one or more
//! signature lines of the form `em dash, space, key name, space, base64`. The
//! signature bytes are a big-endian 32-bit key id followed by the ed25519
//! signature over the note text (C2SP signed-note, signature type `0x01`).
//! Both the base64 alphabet and the length limits are enforced here so every
//! parser in the repository rejects the same inputs.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::digest::{digest, SHA256};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

use crate::error::LogError;

/// Signature type identifier of an ed25519 signature (C2SP signed-note).
pub const SIGNATURE_TYPE_ED25519: u8 = 0x01;
/// Largest note accepted, including the text and all signature lines.
pub const NOTE_MAX_BYTES: usize = 4096;
/// Largest number of signature lines accepted on one note.
pub const MAX_SIGNATURES: usize = 16;
/// The em dash that starts every signature line, encoded in UTF-8.
const SIGNATURE_PREFIX: &str = "\u{2014} ";

/// One signature line of a note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature {
    /// Key name the signature claims.
    pub name: String,
    /// Big-endian 32-bit key id.
    pub key_id: u32,
    /// Raw signature bytes (64 for ed25519).
    pub signature: Vec<u8>,
}

/// A parsed note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// Note text, including its final newline.
    pub text: String,
    /// Signatures, in the order they appear.
    pub signatures: Vec<NoteSignature>,
}

/// The C2SP signed-note key id: `SHA-256(name || 0x0A || type || public key)[:4]`.
pub fn key_id(name: &str, signature_type: u8, public_key: &[u8]) -> u32 {
    let mut input = Vec::with_capacity(name.len() + 2 + public_key.len());
    input.extend_from_slice(name.as_bytes());
    input.push(b'\n');
    input.push(signature_type);
    input.extend_from_slice(public_key);
    let digest = digest(&SHA256, &input);
    u32::from_be_bytes([
        digest.as_ref()[0],
        digest.as_ref()[1],
        digest.as_ref()[2],
        digest.as_ref()[3],
    ])
}

/// Parses one signed note.
pub fn parse_note(bytes: &[u8]) -> Result<Note, LogError> {
    if bytes.is_empty() || bytes.len() > NOTE_MAX_BYTES {
        return Err(LogError::NoteMalformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| LogError::NoteMalformed)?;
    if !text.ends_with('\n') {
        return Err(LogError::NoteMalformed);
    }
    for character in text.chars() {
        if character != '\n' && (character as u32) < 0x20 {
            return Err(LogError::NoteMalformed);
        }
    }
    // The note text is separated from the signatures by the last blank line.
    let separator = text.rfind("\n\n").ok_or(LogError::NoteMalformed)?;
    let body = &text[..separator + 1];
    let signature_block = &text[separator + 2..];
    if signature_block.is_empty() || !signature_block.ends_with('\n') {
        return Err(LogError::NoteMalformed);
    }
    let mut signatures = Vec::new();
    for line in signature_block.split_inclusive('\n') {
        let line = line.strip_suffix('\n').ok_or(LogError::NoteMalformed)?;
        if !line.starts_with(SIGNATURE_PREFIX) {
            return Err(LogError::SignatureLine);
        }
        let rest = &line[SIGNATURE_PREFIX.len()..];
        let (name, encoded) = rest.split_once(' ').ok_or(LogError::SignatureLine)?;
        if name.is_empty() || name.contains('+') || name.chars().any(char::is_whitespace) {
            return Err(LogError::SignatureLine);
        }
        let raw = decode_std(encoded, 4 + 64)?;
        if raw.len() != 4 + 64 {
            return Err(LogError::SignatureLine);
        }
        let key_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let signature = raw[4..].to_vec();
        signatures.push(NoteSignature {
            name: name.to_owned(),
            key_id,
            signature,
        });
        if signatures.len() > MAX_SIGNATURES {
            return Err(LogError::NoteMalformed);
        }
    }
    Ok(Note {
        text: body.to_owned(),
        signatures,
    })
}

/// Signs `text` with one ed25519 key and returns the complete note bytes.
pub fn sign_note(text: &str, name: &str, key_pair: &Ed25519KeyPair) -> Result<Vec<u8>, LogError> {
    if !text.ends_with('\n') || text.len() > NOTE_MAX_BYTES {
        return Err(LogError::NoteMalformed);
    }
    if name.is_empty() || name.contains('+') || name.chars().any(char::is_whitespace) {
        return Err(LogError::NoteMalformed);
    }
    let id = key_id(name, SIGNATURE_TYPE_ED25519, key_pair.public_key().as_ref());
    let mut blob = Vec::with_capacity(4 + 64);
    blob.extend_from_slice(&id.to_be_bytes());
    blob.extend_from_slice(key_pair.sign(text.as_bytes()).as_ref());
    let mut note =
        Vec::with_capacity(text.len() + 1 + SIGNATURE_PREFIX.len() + name.len() + 1 + 88 + 1);
    note.extend_from_slice(text.as_bytes());
    note.push(b'\n');
    note.extend_from_slice(SIGNATURE_PREFIX.as_bytes());
    note.extend_from_slice(name.as_bytes());
    note.push(b' ');
    note.extend_from_slice(STANDARD.encode(&blob).as_bytes());
    note.push(b'\n');
    Ok(note)
}

/// Verifies that `note` carries a valid signature from `name` and `public_key`.
pub fn verify_note(note: &Note, name: &str, public_key: &[u8]) -> Result<(), LogError> {
    if public_key.len() != 32 {
        return Err(LogError::LogKey);
    }
    let expected_id = key_id(name, SIGNATURE_TYPE_ED25519, public_key);
    for signature in &note.signatures {
        if signature.name != name || signature.key_id != expected_id {
            continue;
        }
        if signature.signature.len() != 64 {
            continue;
        }
        let key = UnparsedPublicKey::new(&ED25519, public_key);
        return key
            .verify(note.text.as_bytes(), &signature.signature)
            .map_err(|_| LogError::NoteSignature);
    }
    Err(LogError::CheckpointSignature)
}

/// Encodes bytes as canonical standard base64 (RFC 4648 section 4, padded).
pub fn encode_std(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes canonical standard base64, rejecting non-canonical spellings.
pub fn decode_std(text: &str, expected_max: usize) -> Result<Vec<u8>, LogError> {
    // A canonical encoding is the one the encoder would produce; anything else
    // (unpadded, non-canonical trailing bits, whitespace) is rejected.
    let decoded = STANDARD
        .decode(text.as_bytes())
        .map_err(|_| LogError::NoteMalformed)?;
    if decoded.len() > expected_max {
        return Err(LogError::NoteMalformed);
    }
    if STANDARD.encode(&decoded) != text {
        return Err(LogError::NoteMalformed);
    }
    Ok(decoded)
}
