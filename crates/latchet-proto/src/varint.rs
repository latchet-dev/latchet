//! QUIC variable-length integers (RFC 9000 section 16).
//!
//! The UDP flow id in a session datagram uses this encoding. Decoding rejects a
//! value written in a longer form than its magnitude needs, so one value has
//! exactly one encoding on the wire.

use crate::codec::CodecError;

/// Largest value a varint can carry: 2^62 - 1.
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Number of bytes the shortest encoding of this value needs.
pub fn encoded_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Appends the shortest encoding of a value.
pub fn encode(value: u64, out: &mut Vec<u8>) -> Result<(), CodecError> {
    if value > MAX_VARINT {
        return Err(CodecError::Invalid("varint value exceeds 2^62-1"));
    }
    match encoded_len(value) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(0x4000u16 | value as u16).to_be_bytes()),
        4 => out.extend_from_slice(&(0x8000_0000u32 | value as u32).to_be_bytes()),
        _ => out.extend_from_slice(&(0xc000_0000_0000_0000u64 | value).to_be_bytes()),
    }
    Ok(())
}

/// Encodes a value into a new buffer.
pub fn encode_to_vec(value: u64) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(encoded_len(value));
    encode(value, &mut out)?;
    Ok(out)
}

/// Decodes a varint, returning the value and the number of bytes consumed.
pub fn decode(input: &[u8]) -> Result<(u64, usize), CodecError> {
    let first = *input
        .first()
        .ok_or(CodecError::Truncated { need: 1, have: 0 })?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    if input.len() < len {
        return Err(CodecError::Truncated {
            need: len,
            have: input.len(),
        });
    }
    let value = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first, input[1]]) & 0x3fff),
        4 => u64::from(u32::from_be_bytes([first, input[1], input[2], input[3]]) & 0x3fff_ffff),
        _ => {
            u64::from_be_bytes([
                first, input[1], input[2], input[3], input[4], input[5], input[6], input[7],
            ]) & 0x3fff_ffff_ffff_ffff
        }
    };
    if encoded_len(value) != len {
        return Err(CodecError::NonCanonicalVarint);
    }
    Ok((value, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        for (value, hex) in [
            (0u64, "00"),
            (1, "01"),
            (63, "3f"),
            (64, "4040"),
            (16_383, "7fff"),
            (16_384, "80004000"),
            (1_073_741_823, "bfffffff"),
            (1_073_741_824, "c000000040000000"),
            (MAX_VARINT, "ffffffffffffffff"),
        ] {
            let encoded = encode_to_vec(value).unwrap();
            assert_eq!(hex::encode(&encoded), hex, "encoding {value}");
            let (decoded, len) = decode(&encoded).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(len, encoded.len());
        }
    }

    #[test]
    fn rejects_non_canonical_and_truncated_input() {
        // 1 encoded in two bytes.
        assert_eq!(
            decode(&[0x40, 0x01]).unwrap_err(),
            CodecError::NonCanonicalVarint
        );
        // 0 encoded in four bytes.
        assert_eq!(
            decode(&[0x80, 0x00, 0x00, 0x00]).unwrap_err(),
            CodecError::NonCanonicalVarint
        );
        assert!(matches!(
            decode(&[0x40]).unwrap_err(),
            CodecError::Truncated { need: 2, have: 1 }
        ));
        assert!(matches!(
            decode(&[]).unwrap_err(),
            CodecError::Truncated { .. }
        ));
        assert!(encode(u64::MAX, &mut Vec::new()).is_err());
    }
}
