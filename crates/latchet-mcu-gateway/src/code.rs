//! Claim codes and fingerprints: 40 bits of SHA-256 in base32.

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

/// The first 40 bits as `XXXX-XXXX`.
fn grouped(hash: &[u8]) -> String {
    let bits = hash[..5]
        .iter()
        .fold(0u64, |bits, byte| (bits << 8) | u64::from(*byte));
    let mut text = String::with_capacity(9);
    for index in 0..8 {
        if index == 4 {
            text.push('-');
        }
        text.push(char::from(
            ALPHABET[(bits >> (35 - 5 * index)) as usize & 31],
        ));
    }
    text
}

/// A code as a person may type it: with or without the separator, any case.
pub fn normalize(code: &str) -> Option<String> {
    let plain: Vec<u8> = code
        .bytes()
        .filter(|byte| *byte != b'-')
        .map(|byte| byte.to_ascii_uppercase())
        .collect();
    if plain.len() != 8 || !plain.iter().all(|byte| ALPHABET.contains(byte)) {
        return None;
    }
    let text = String::from_utf8(plain).ok()?;
    Some(format!("{}-{}", &text[..4], &text[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The expected values come from Python, not from this code:
    //   import hashlib, base64
    //   f = lambda b: base64.b32encode(hashlib.sha256(b).digest()[:5]).decode()
    //   f(b"device" + b"gateway"), f(b"device")
    #[test]
    fn known_answers() {
        assert_eq!(claim_code(b"device", b"gateway"), "U2AK-SLFX");
        assert_eq!(fingerprint(b"device"), "EY5E-3PSB");
        assert_ne!(
            claim_code(b"device", b"gateway"),
            claim_code(b"device", b"gatewaz")
        );
    }

    #[test]
    fn a_code_is_accepted_with_or_without_the_separator_and_in_any_case() {
        for text in ["ABCD-2345", "abcd2345", "AbCd-2345"] {
            assert_eq!(normalize(text).as_deref(), Some("ABCD-2345"));
        }
        for text in ["", "ABCD-234", "ABCD-23456", "ABCD-0189", "ABCD 2345"] {
            assert_eq!(normalize(text), None, "{text}");
        }
    }
}
