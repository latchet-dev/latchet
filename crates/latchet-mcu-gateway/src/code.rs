//! Claim codes and fingerprints: 80 bits of SHA-256 in base32.

use ring::digest::{digest, Context, SHA256};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The code a person compares between the device and the gateway.
pub fn claim_code(device_spki: &[u8], gateway_spki: &[u8]) -> String {
    let mut context = Context::new(&SHA256);
    context.update(device_spki);
    context.update(gateway_spki);
    grouped(context.finish().as_ref())
}

/// The fingerprint of one public key.
pub fn fingerprint(spki: &[u8]) -> String {
    grouped(digest(&SHA256, spki).as_ref())
}

/// Bytes of the hash that a code shows.
const CODE_BYTES: usize = 10;
/// Characters of a code, shown in groups of four.
const CODE_CHARS: usize = 16;

/// The first 80 bits as `XXXX-XXXX-XXXX-XXXX`.
fn grouped(hash: &[u8]) -> String {
    let bits = hash[..CODE_BYTES]
        .iter()
        .fold(0u128, |bits, byte| (bits << 8) | u128::from(*byte));
    dashed((0..CODE_CHARS).map(|index| {
        let shift = 5 * (CODE_CHARS - 1 - index);
        char::from(ALPHABET[(bits >> shift) as usize & 31])
    }))
}

fn dashed(characters: impl Iterator<Item = char>) -> String {
    let mut text = String::with_capacity(CODE_CHARS + 3);
    for (index, character) in characters.enumerate() {
        if index > 0 && index % 4 == 0 {
            text.push('-');
        }
        text.push(character);
    }
    text
}

/// A code as a person may type it: with or without separators, any case.
pub fn normalize(code: &str) -> Option<String> {
    let plain: Vec<u8> = code
        .bytes()
        .filter(|byte| *byte != b'-')
        .map(|byte| byte.to_ascii_uppercase())
        .collect();
    if plain.len() != CODE_CHARS || !plain.iter().all(|byte| ALPHABET.contains(byte)) {
        return None;
    }
    Some(dashed(plain.into_iter().map(char::from)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The expected values come from Python, not from this code:
    //   import hashlib, base64
    //   f = lambda b: base64.b32encode(hashlib.sha256(b).digest()[:10]).decode()
    //   f(b"device" + b"gateway"), f(b"device")
    #[test]
    fn known_answers() {
        assert_eq!(claim_code(b"device", b"gateway"), "U2AK-SLFX-DEAU-EI7N");
        assert_eq!(fingerprint(b"device"), "EY5E-3PSB-JCH3-Q4QU");
        assert_ne!(
            claim_code(b"device", b"gateway"),
            claim_code(b"device", b"gatewaz")
        );
    }

    #[test]
    fn a_code_is_accepted_with_or_without_separators_and_in_any_case() {
        for text in [
            "ABCD-EFGH-JKLM-NPQR",
            "abcdefghjklmnpqr",
            "AbCd-EfGhJkLm-npqr",
        ] {
            assert_eq!(normalize(text).as_deref(), Some("ABCD-EFGH-JKLM-NPQR"));
        }
        for text in [
            "",
            "ABCD-EFGH",
            "ABCD-EFGH-JKLM-NPQ",
            "ABCD-EFGH-JKLM-NPQRS",
            "ABCD-EFGH-JKLM-0189",
            "ABCD EFGH JKLM NPQR",
        ] {
            assert_eq!(normalize(text), None, "{text}");
        }
    }
}
