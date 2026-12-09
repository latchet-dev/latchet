#![no_main]
//! Decodes QUIC variable-length integers, including the non-canonical forms.

use latchet_proto::varint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while !rest.is_empty() {
        match varint::decode(rest) {
            Ok((value, used)) => {
                let encoded = varint::encode_to_vec(value).expect("decoded varint re-encodes");
                assert_eq!(encoded.len(), used);
                rest = &rest[used..];
            }
            Err(_) => break,
        }
    }
});
