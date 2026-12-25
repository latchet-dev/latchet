//! Cryptographic verification for `latchet update`.
//!
//! Parses pinned OpenSSH `allowed_signers` keys, verifies OpenSSH `SSHSIG`
//! signatures over `SHA256SUMS` in the `latchet-release` namespace using
//! `ring::signature::ED25519`, and checks archive SHA-256 digests using
//! `ring::digest::SHA256`.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use base64::Engine as _;
use ring::digest;
use ring::signature;

/// OpenSSH signature namespace used by `scripts/build-release.sh`.
pub const RELEASE_NAMESPACE: &str = "latchet-release";

/// Maximum accepted size of a PEM-armored `SHA256SUMS.sig` file.
pub const MAX_SIGNATURE_BYTES: usize = 16 * 1024;

/// Default pinned release signing keys embedded at build time (matching `docs/verify.md`).
///
/// Multiple keys are supported for hardware key rotation; a valid signature
/// from any pinned key is accepted.
pub const DEFAULT_RELEASE_SIGNERS: &str = concat!(
    "release@latchet.dev namespaces=\"latchet-release\" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIdP+lZJ55K4bDkvR9MRfmr0QooNqyuVJqs027wbepfbAAAAE3NzaDpsYXRjaGV0LXJlbGVhc2U=\n",
    "release@latchet.dev namespaces=\"latchet-release\" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK3f6ZovNmjW93a8EudhEaou9r/pnFWNfrS4Nq46NhnJAAAAE3NzaDpsYXRjaGV0LXJlbGVhc2U=\n",
);

const SSHSIG_MAGIC: &[u8; 6] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;
const KEY_TYPE_ED25519: &str = "ssh-ed25519";
const KEY_TYPE_SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
/// FIDO2 authenticator flag bit indicating user presence (touch).
const FIDO_FLAG_USER_PRESENCE: u8 = 0x01;

/// One pinned Ed25519 release signing public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseKey {
    /// Standard OpenSSH `ssh-ed25519` public key.
    Ed25519 { public_key: [u8; 32] },
    /// Hardware-backed OpenSSH `sk-ssh-ed25519@openssh.com` public key.
    SkEd25519 {
        public_key: [u8; 32],
        application: Vec<u8>,
    },
}

/// Returns the release signing keys embedded into this binary at build time.
///
/// Uses `LATCHET_RELEASE_SIGNERS` when set at compile time (newline- or
/// `~`-separated `allowed_signers` lines), otherwise falls back to
/// `DEFAULT_RELEASE_SIGNERS`.
pub fn embedded_release_keys() -> Result<Vec<ReleaseKey>, String> {
    let raw = option_env!("LATCHET_RELEASE_SIGNERS")
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(DEFAULT_RELEASE_SIGNERS);
    parse_allowed_signers(raw)
}

/// Parses OpenSSH `allowed_signers` text into pinned Ed25519 release keys.
///
/// Accepts lines separated by `\n` or `~` (the separator used by
/// `scripts/build-release.sh`). Each non-comment line has the form:
/// `<principal> [options] <key-type> <base64-blob>`.
pub fn parse_allowed_signers(text: &str) -> Result<Vec<ReleaseKey>, String> {
    let mut keys = Vec::new();
    for raw_line in text.split(['\n', '~']) {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            return Err("malformed allowed_signers entry".to_owned());
        }
        // Options may appear between the principal and the key type.
        let mut idx = 1;
        let mut namespace_ok = true;
        while idx < tokens.len()
            && tokens[idx] != KEY_TYPE_ED25519
            && tokens[idx] != KEY_TYPE_SK_ED25519
        {
            if let Some(ns_list) = parse_namespaces_option(tokens[idx]) {
                namespace_ok = ns_list
                    .split(',')
                    .any(|pattern| pattern == RELEASE_NAMESPACE || pattern == "*");
            }
            idx += 1;
        }
        if idx + 1 >= tokens.len() {
            return Err(
                "allowed_signers entry does not contain a supported Ed25519 key".to_owned(),
            );
        }
        if !namespace_ok {
            continue;
        }
        let key_type = tokens[idx];
        let key_b64 = tokens[idx + 1];
        let blob = base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .map_err(|_| "invalid base64 in allowed_signers key".to_owned())?;
        let key = parse_ssh_public_key_blob(&blob)?;
        match (&key, key_type) {
            (ReleaseKey::Ed25519 { .. }, KEY_TYPE_ED25519)
            | (ReleaseKey::SkEd25519 { .. }, KEY_TYPE_SK_ED25519) => {}
            _ => return Err("allowed_signers key type does not match key blob".to_owned()),
        }
        keys.push(key);
    }
    if keys.is_empty() {
        return Err("no pinned release signing keys are configured".to_owned());
    }
    Ok(keys)
}

fn parse_namespaces_option(option_token: &str) -> Option<&str> {
    for part in option_token.split(',') {
        if let Some(rest) = part.strip_prefix("namespaces=") {
            return Some(rest.trim_matches('"'));
        }
    }
    None
}

/// Verifies an OpenSSH `SSHSIG` PEM signature over `message` against `keys`
/// in the `latchet-release` namespace.
pub fn verify_sshsig(message: &[u8], sig_pem: &str, keys: &[ReleaseKey]) -> Result<(), String> {
    if keys.is_empty() {
        return Err("no pinned release signing keys are configured".to_owned());
    }
    if sig_pem.len() > MAX_SIGNATURE_BYTES {
        return Err("the release signature is too large".to_owned());
    }
    let raw = decode_sshsig_pem(sig_pem)?;
    let mut reader = SshReader::new(&raw);

    let magic = reader.read_fixed::<6>()?;
    if &magic != SSHSIG_MAGIC {
        return Err("the release signature is not a valid SSHSIG blob".to_owned());
    }
    let version = reader.read_u32()?;
    if version != SSHSIG_VERSION {
        return Err(format!("unsupported SSHSIG version {version}"));
    }
    let pubkey_blob = reader.read_bytes()?;
    let namespace = reader.read_str()?;
    let reserved = reader.read_bytes()?;
    let hash_alg = reader.read_str()?;
    let sig_blob = reader.read_bytes()?;
    reader.ensure_eof()?;

    if namespace != RELEASE_NAMESPACE {
        return Err(format!(
            "unexpected signature namespace {namespace:?}; expected {RELEASE_NAMESPACE:?}"
        ));
    }

    let signer_key = parse_ssh_public_key_blob(pubkey_blob)?;
    if !keys.contains(&signer_key) {
        return Err("the release was signed by an unrecognized key".to_owned());
    }

    let message_digest = match hash_alg {
        "sha256" => digest::digest(&digest::SHA256, message),
        "sha512" => digest::digest(&digest::SHA512, message),
        _ => return Err(format!("unsupported SSHSIG hash algorithm {hash_alg:?}")),
    };

    // OpenSSH PROTOCOL.sshsig signed data wrapper:
    // "SSHSIG" || string(namespace) || string(reserved) || string(hash_alg) || string(H(message))
    let mut signed_wrapper = Vec::with_capacity(
        6 + 4
            + namespace.len()
            + 4
            + reserved.len()
            + 4
            + hash_alg.len()
            + 4
            + message_digest.as_ref().len(),
    );
    signed_wrapper.extend_from_slice(SSHSIG_MAGIC);
    write_ssh_bytes(&mut signed_wrapper, namespace.as_bytes());
    write_ssh_bytes(&mut signed_wrapper, reserved);
    write_ssh_bytes(&mut signed_wrapper, hash_alg.as_bytes());
    write_ssh_bytes(&mut signed_wrapper, message_digest.as_ref());

    let mut sig_reader = SshReader::new(sig_blob);
    let sig_alg = sig_reader.read_str()?;
    let sig_bytes = sig_reader.read_bytes()?;
    if sig_bytes.len() != 64 {
        return Err("invalid Ed25519 signature length".to_owned());
    }

    match (&signer_key, sig_alg) {
        (ReleaseKey::Ed25519 { public_key }, KEY_TYPE_ED25519) => {
            sig_reader.ensure_eof()?;
            let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
            verifier
                .verify(&signed_wrapper, sig_bytes)
                .map_err(|_| "the release signature did not match".to_owned())
        }
        (
            ReleaseKey::SkEd25519 {
                public_key,
                application,
            },
            KEY_TYPE_SK_ED25519,
        ) => {
            let flags = sig_reader.read_u8()?;
            let counter = sig_reader.read_u32()?;
            sig_reader.ensure_eof()?;
            if (flags & FIDO_FLAG_USER_PRESENCE) == 0 {
                return Err("the hardware key signature is missing user presence".to_owned());
            }
            // OpenSSH PROTOCOL.u2f signed payload for sk-ssh-ed25519@openssh.com:
            // SHA256(application) || flags (u8) || counter (be32) || SHA256(signed_wrapper)
            let app_hash = digest::digest(&digest::SHA256, application);
            let msg_hash = digest::digest(&digest::SHA256, &signed_wrapper);
            let mut fido_payload = [0u8; 32 + 1 + 4 + 32];
            fido_payload[..32].copy_from_slice(app_hash.as_ref());
            fido_payload[32] = flags;
            fido_payload[33..37].copy_from_slice(&counter.to_be_bytes());
            fido_payload[37..69].copy_from_slice(msg_hash.as_ref());

            let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, public_key);
            verifier
                .verify(&fido_payload, sig_bytes)
                .map_err(|_| "the release signature did not match".to_owned())
        }
        _ => Err("signature algorithm does not match the signing key".to_owned()),
    }
}

/// Extracts the expected 32-byte SHA-256 digest for `archive_name` from an
/// already-authenticated `SHA256SUMS` file.
pub fn expected_sha256(sums_text: &str, archive_name: &str) -> Result<[u8; 32], String> {
    let mut matched: Option<[u8; 32]> = None;
    for raw_line in sums_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        // Standard sha256sum format: "<64-hex>  <file>" or "<64-hex> *<file>".
        let Some((hex_part, rest)) = line.split_once(' ') else {
            continue;
        };
        let file_part = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .unwrap_or(rest);
        if file_part != archive_name {
            continue;
        }
        let digest_bytes = decode_hex_32(hex_part)
            .ok_or_else(|| format!("invalid SHA-256 checksum for {archive_name}"))?;
        if matched.replace(digest_bytes).is_some() {
            return Err(format!(
                "SHA256SUMS contains multiple entries for {archive_name}"
            ));
        }
    }
    matched.ok_or_else(|| format!("SHA256SUMS has no entry for {archive_name}"))
}

/// Computes the SHA-256 digest of a file on disk using `ring::digest::SHA256`
/// and checks it against `expected`.
pub fn verify_file_sha256(path: &Path, expected: &[u8; 32]) -> Result<(), String> {
    let mut file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let actual = ctx.finish();
    if actual.as_ref() != expected {
        return Err("the downloaded archive did not match its SHA-256 checksum".to_owned());
    }
    Ok(())
}

/// Formats a 32-byte digest as lowercase hex (used in diagnostics and tests).
#[cfg(test)]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_sshsig_pem(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
    const END: &str = "-----END SSH SIGNATURE-----";

    let mut in_body = false;
    let mut found_end = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if !in_body {
            if line == BEGIN {
                in_body = true;
            }
            continue;
        }
        if line == END {
            found_end = true;
            break;
        }
        b64.push_str(line);
    }
    if !in_body || !found_end || b64.is_empty() {
        return Err("the release signature is not a valid PEM-armored SSH signature".to_owned());
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| "the release signature contains invalid base64".to_owned())
}

fn parse_ssh_public_key_blob(blob: &[u8]) -> Result<ReleaseKey, String> {
    let mut reader = SshReader::new(blob);
    let key_type = reader.read_str()?;
    match key_type {
        KEY_TYPE_ED25519 => {
            let pk = reader.read_bytes()?;
            reader.ensure_eof()?;
            let public_key: [u8; 32] = pk
                .try_into()
                .map_err(|_| "invalid Ed25519 public key length".to_owned())?;
            Ok(ReleaseKey::Ed25519 { public_key })
        }
        KEY_TYPE_SK_ED25519 => {
            let pk = reader.read_bytes()?;
            let app = reader.read_bytes()?;
            reader.ensure_eof()?;
            if app.is_empty() {
                return Err("sk-ssh-ed25519 key is missing application string".to_owned());
            }
            let public_key: [u8; 32] = pk
                .try_into()
                .map_err(|_| "invalid sk-ssh-ed25519 public key length".to_owned())?;
            Ok(ReleaseKey::SkEd25519 {
                public_key,
                application: app.to_vec(),
            })
        }
        other => Err(format!("unsupported signing key type {other:?}")),
    }
}

fn write_ssh_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("SSHSIG field exceeds u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

struct SshReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SshReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "truncated SSH wire data".to_owned())?;
        if end > self.buf.len() {
            return Err("truncated SSH wire data".to_owned());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let slice = self.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_u32()? as usize;
        self.read_exact(len)
    }

    fn read_str(&mut self) -> Result<&'a str, String> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 in SSH wire string".to_owned())
    }

    fn ensure_eof(&self) -> Result<(), String> {
        if self.pos != self.buf.len() {
            return Err("unexpected trailing bytes in SSH wire data".to_owned());
        }
        Ok(())
    }
}

/// Computes the SHA-256 digest of `bytes` (helper for tests and callers).
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Helper to stream-verify bytes from any reader.
#[allow(dead_code)]
pub fn verify_reader_sha256<R: Read>(mut reader: R, expected: &[u8; 32]) -> io::Result<bool> {
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(ctx.finish().as_ref() == expected)
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    /// Generates an ephemeral `ssh-ed25519` keypair and signs `message` in
    /// OpenSSH `SSHSIG` v1 PEM format using `ring`.
    pub fn sign_ed25519_sshsig(
        keypair: &Ed25519KeyPair,
        message: &[u8],
        namespace: &str,
        hash_alg: &str,
    ) -> (ReleaseKey, String) {
        let pk_bytes: [u8; 32] = keypair.public_key().as_ref().try_into().expect("32 bytes");
        let mut pubkey_blob = Vec::new();
        write_ssh_bytes(&mut pubkey_blob, KEY_TYPE_ED25519.as_bytes());
        write_ssh_bytes(&mut pubkey_blob, &pk_bytes);

        let msg_digest = match hash_alg {
            "sha256" => digest::digest(&digest::SHA256, message),
            _ => digest::digest(&digest::SHA512, message),
        };
        let mut signed_wrapper = Vec::new();
        signed_wrapper.extend_from_slice(SSHSIG_MAGIC);
        write_ssh_bytes(&mut signed_wrapper, namespace.as_bytes());
        write_ssh_bytes(&mut signed_wrapper, b"");
        write_ssh_bytes(&mut signed_wrapper, hash_alg.as_bytes());
        write_ssh_bytes(&mut signed_wrapper, msg_digest.as_ref());

        let sig = keypair.sign(&signed_wrapper);
        let mut sig_blob = Vec::new();
        write_ssh_bytes(&mut sig_blob, KEY_TYPE_ED25519.as_bytes());
        write_ssh_bytes(&mut sig_blob, sig.as_ref());

        let pem = encode_sshsig_pem(&pubkey_blob, namespace, hash_alg, &sig_blob);
        (
            ReleaseKey::Ed25519 {
                public_key: pk_bytes,
            },
            pem,
        )
    }

    /// Generates a synthetic `sk-ssh-ed25519@openssh.com` SSHSIG v1 PEM signature
    /// using `ring` so we can verify hardware-key signatures in offline tests
    /// and cross-check against real `ssh-keygen -Y verify`.
    pub fn sign_sk_ed25519_sshsig(
        keypair: &Ed25519KeyPair,
        application: &[u8],
        flags: u8,
        counter: u32,
        message: &[u8],
        namespace: &str,
        hash_alg: &str,
    ) -> (ReleaseKey, String, String) {
        let pk_bytes: [u8; 32] = keypair.public_key().as_ref().try_into().expect("32 bytes");
        let mut pubkey_blob = Vec::new();
        write_ssh_bytes(&mut pubkey_blob, KEY_TYPE_SK_ED25519.as_bytes());
        write_ssh_bytes(&mut pubkey_blob, &pk_bytes);
        write_ssh_bytes(&mut pubkey_blob, application);

        let msg_digest = match hash_alg {
            "sha256" => digest::digest(&digest::SHA256, message),
            _ => digest::digest(&digest::SHA512, message),
        };
        let mut signed_wrapper = Vec::new();
        signed_wrapper.extend_from_slice(SSHSIG_MAGIC);
        write_ssh_bytes(&mut signed_wrapper, namespace.as_bytes());
        write_ssh_bytes(&mut signed_wrapper, b"");
        write_ssh_bytes(&mut signed_wrapper, hash_alg.as_bytes());
        write_ssh_bytes(&mut signed_wrapper, msg_digest.as_ref());

        let app_hash = digest::digest(&digest::SHA256, application);
        let msg_hash = digest::digest(&digest::SHA256, &signed_wrapper);
        let mut fido_payload = [0u8; 69];
        fido_payload[..32].copy_from_slice(app_hash.as_ref());
        fido_payload[32] = flags;
        fido_payload[33..37].copy_from_slice(&counter.to_be_bytes());
        fido_payload[37..69].copy_from_slice(msg_hash.as_ref());

        let sig = keypair.sign(&fido_payload);
        let mut sig_blob = Vec::new();
        write_ssh_bytes(&mut sig_blob, KEY_TYPE_SK_ED25519.as_bytes());
        write_ssh_bytes(&mut sig_blob, sig.as_ref());
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let pem = encode_sshsig_pem(&pubkey_blob, namespace, hash_alg, &sig_blob);
        let allowed_signer = format!(
            "release@latchet.dev namespaces=\"{RELEASE_NAMESPACE}\" {KEY_TYPE_SK_ED25519} {}",
            base64::engine::general_purpose::STANDARD.encode(&pubkey_blob)
        );
        (
            ReleaseKey::SkEd25519 {
                public_key: pk_bytes,
                application: application.to_vec(),
            },
            pem,
            allowed_signer,
        )
    }

    pub fn random_ed25519_keypair() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse keypair")
    }

    fn encode_sshsig_pem(
        pubkey_blob: &[u8],
        namespace: &str,
        hash_alg: &str,
        sig_blob: &[u8],
    ) -> String {
        let mut body = Vec::new();
        body.extend_from_slice(SSHSIG_MAGIC);
        body.extend_from_slice(&SSHSIG_VERSION.to_be_bytes());
        write_ssh_bytes(&mut body, pubkey_blob);
        write_ssh_bytes(&mut body, namespace.as_bytes());
        write_ssh_bytes(&mut body, b"");
        write_ssh_bytes(&mut body, hash_alg.as_bytes());
        write_ssh_bytes(&mut body, sig_blob);

        let b64 = base64::engine::general_purpose::STANDARD.encode(&body);
        let mut pem = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(chunk).expect("ascii"));
            pem.push('\n');
        }
        pem.push_str("-----END SSH SIGNATURE-----\n");
        pem
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::*;
    use super::*;

    #[test]
    fn default_embedded_release_keys_parse_both_hardware_signers() {
        let keys = parse_allowed_signers(DEFAULT_RELEASE_SIGNERS).expect("default keys");
        assert_eq!(keys.len(), 2);
        for key in &keys {
            match key {
                ReleaseKey::SkEd25519 { application, .. } => {
                    assert_eq!(application, b"ssh:latchet-release");
                }
                ReleaseKey::Ed25519 { .. } => panic!("expected sk-ssh-ed25519"),
            }
        }
        assert_ne!(keys[0], keys[1]);
    }

    #[test]
    fn ed25519_sshsig_verifies_and_rejects_tampering_or_unknown_key() {
        let kp1 = random_ed25519_keypair();
        let kp2 = random_ed25519_keypair();
        let kp_unknown = random_ed25519_keypair();

        let sums = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  latchet-linux-amd64.tar.gz\n";
        let (k1, sig1) = sign_ed25519_sshsig(&kp1, sums, RELEASE_NAMESPACE, "sha512");
        let (k2, sig2) = sign_ed25519_sshsig(&kp2, sums, RELEASE_NAMESPACE, "sha256");
        let (_k_unknown, sig_unknown) =
            sign_ed25519_sshsig(&kp_unknown, sums, RELEASE_NAMESPACE, "sha512");

        // Key rotation: either pinned key is accepted.
        let pinned = vec![k1.clone(), k2.clone()];
        verify_sshsig(sums, &sig1, &pinned).expect("key 1 valid");
        verify_sshsig(sums, &sig2, &pinned).expect("key 2 valid");

        // Unknown signing key is rejected.
        let err = verify_sshsig(sums, &sig_unknown, &pinned).expect_err("unknown key");
        assert!(err.contains("unrecognized key"), "{err}");

        // Tampered message is rejected.
        let mut tampered = sums.to_vec();
        tampered[0] = b'f';
        assert!(verify_sshsig(&tampered, &sig1, &pinned).is_err());

        // Wrong namespace is rejected.
        let (_k1_ns, sig_wrong_ns) = sign_ed25519_sshsig(&kp1, sums, "other-ns", "sha512");
        let err = verify_sshsig(sums, &sig_wrong_ns, &pinned).expect_err("wrong namespace");
        assert!(err.contains("namespace"), "{err}");
    }

    #[test]
    fn sk_ed25519_sshsig_verifies_and_requires_user_presence() {
        let kp = random_ed25519_keypair();
        let sums = b"deadbeef\n";
        let (key, sig_pem, allowed_signer) = sign_sk_ed25519_sshsig(
            &kp,
            b"ssh:latchet-release",
            FIDO_FLAG_USER_PRESENCE,
            42,
            sums,
            RELEASE_NAMESPACE,
            "sha512",
        );

        let parsed = parse_allowed_signers(&allowed_signer).expect("parse sk signer");
        assert_eq!(parsed, vec![key.clone()]);
        verify_sshsig(sums, &sig_pem, &parsed).expect("valid sk signature");

        // Missing user presence flag must fail.
        let (_key2, sig_no_up, _) = sign_sk_ed25519_sshsig(
            &kp,
            b"ssh:latchet-release",
            0x00,
            42,
            sums,
            RELEASE_NAMESPACE,
            "sha512",
        );
        let err = verify_sshsig(sums, &sig_no_up, &parsed).expect_err("missing UP");
        assert!(err.contains("user presence"), "{err}");

        // Cross-check our sk-ssh-ed25519@openssh.com format against real ssh-keygen if available.
        if let Ok(status) = std::process::Command::new("ssh-keygen")
            .arg("-Y")
            .arg("verify")
            .arg("-f")
            .arg("/dev/null")
            .arg("-I")
            .arg("probe")
            .arg("-n")
            .arg("probe")
            .arg("-s")
            .arg("/dev/null")
            .output()
        {
            let stderr = String::from_utf8_lossy(&status.stderr);
            if !stderr.contains("unknown option") && !stderr.contains("invalid option") {
                let dir =
                    std::env::temp_dir().join(format!("latchet-sk-verify-{}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).expect("dir");
                let signers_path = dir.join("allowed_signers");
                let sig_path = dir.join("SHA256SUMS.sig");
                let sums_path = dir.join("SHA256SUMS");
                std::fs::write(&signers_path, format!("{allowed_signer}\n")).expect("signers");
                std::fs::write(&sig_path, &sig_pem).expect("sig");
                std::fs::write(&sums_path, sums).expect("sums");
                let out = std::process::Command::new("ssh-keygen")
                    .args([
                        "-Y",
                        "verify",
                        "-f",
                        signers_path.to_str().unwrap(),
                        "-I",
                        "release@latchet.dev",
                        "-n",
                        RELEASE_NAMESPACE,
                        "-s",
                        sig_path.to_str().unwrap(),
                    ])
                    .stdin(std::fs::File::open(&sums_path).expect("open sums"))
                    .output()
                    .expect("run ssh-keygen");
                let _ = std::fs::remove_dir_all(&dir);
                assert!(
                    out.status.success(),
                    "real ssh-keygen rejected our sk-ssh-ed25519 signature: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn real_ssh_keygen_signature_verifies_in_rust() {
        let dir = std::env::temp_dir().join(format!("latchet-ssh-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let key_path = dir.join("release.key");
        let gen = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status();
        let Ok(gen_status) = gen else {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        };
        if !gen_status.success() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let sums_path = dir.join("SHA256SUMS");
        let sums = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  latchet-linux-amd64.tar.gz\n";
        std::fs::write(&sums_path, sums).expect("write sums");
        let sign_status = std::process::Command::new("ssh-keygen")
            .args(["-Y", "sign", "-q", "-f"])
            .arg(&key_path)
            .args(["-n", RELEASE_NAMESPACE])
            .arg(&sums_path)
            .status()
            .expect("sign");
        assert!(sign_status.success());

        let pub_line = std::fs::read_to_string(dir.join("release.key.pub")).expect("pub");
        let parts: Vec<&str> = pub_line.split_whitespace().collect();
        let allowed = format!(
            "release@latchet.dev namespaces=\"{RELEASE_NAMESPACE}\" {} {}\n",
            parts[0], parts[1]
        );
        let sig_pem = std::fs::read_to_string(dir.join("SHA256SUMS.sig")).expect("sig");
        let _ = std::fs::remove_dir_all(&dir);

        let keys = parse_allowed_signers(&allowed).expect("parse allowed_signers");
        verify_sshsig(sums, &sig_pem, &keys).expect("verify real ssh-keygen signature");
    }

    #[test]
    fn sha256sums_lookup_requires_unique_valid_entry() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sums =
            format!("{hash}  latchet-linux-amd64.tar.gz\n{hash} *latchet-windows-amd64.zip\n");
        let got = expected_sha256(&sums, "latchet-linux-amd64.tar.gz").expect("linux");
        assert_eq!(encode_hex(&got), hash);
        let got_win = expected_sha256(&sums, "latchet-windows-amd64.zip").expect("win");
        assert_eq!(encode_hex(&got_win), hash);

        assert!(expected_sha256(&sums, "latchet-darwin-arm64.tar.gz").is_err());

        let dup = format!("{hash}  a.tar.gz\n{hash}  a.tar.gz\n");
        assert!(expected_sha256(&dup, "a.tar.gz").is_err());

        assert!(expected_sha256("not-a-hash  a.tar.gz\n", "a.tar.gz").is_err());
    }
}
