//! Unpadded base64url as used by join keys and relay tickets.
//!
//! The decoder is strict: padding, standard-alphabet characters and
//! non-canonical trailing bits are rejected, so one token has exactly one
//! encoding on the wire.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

/// Why a base64url text was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Base64Error {
    /// The text is not canonical unpadded base64url.
    #[error("not canonical unpadded base64url")]
    BadEncoding,
    /// The decoded value exceeds the caller's limit.
    #[error("decoded value exceeds the {0} byte limit")]
    TooLong(usize),
}

/// Encodes bytes as canonical unpadded base64url.
pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded base64url, rejecting anything longer than limit bytes.
pub fn decode(text: &str, limit: usize) -> Result<Vec<u8>, Base64Error> {
    // Reject before allocating: the decoded size is at most 3/4 of the input.
    if text.len().saturating_mul(3) / 4 > limit {
        return Err(Base64Error::TooLong(limit));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Base64Error::BadEncoding)?;
    if bytes.len() > limit {
        return Err(Base64Error::TooLong(limit));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_known_vector() {
        let bytes = [0x01, 0x02, 0x03, 0x04, 0x05];
        assert_eq!(encode(&bytes), "AQIDBAU");
        assert_eq!(decode("AQIDBAU", 16).unwrap(), bytes);
        assert_eq!(decode("", 16).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn rejects_padding_standard_alphabet_and_non_canonical_bits() {
        // "AQIDBAU=" has padding.
        assert!(decode("AQIDBAU=", 16).is_err());
        // "+/" is the standard alphabet, not the url-safe one.
        assert!(decode("++//", 16).is_err());
        // "AQ" would decode to one byte with non-zero trailing bits.
        assert!(decode("AR", 16).is_err());
    }

    #[test]
    fn rejects_oversized_decoded_value_before_allocating() {
        assert_eq!(
            decode(&"A".repeat(100), 8).unwrap_err(),
            Base64Error::TooLong(8)
        );
    }
}
