#![no_main]
//! Parses a signed grant from an untrusted join key or network map.

use latchet_proto::lock::Grant;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((grant, signature)) = Grant::decode_signed(data) {
        // Whatever decodes must re-encode to the exact same bytes.
        assert_eq!(grant.encode_signed(&signature), data);
    }
});
