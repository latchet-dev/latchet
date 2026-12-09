#![no_main]
//! Parses a signed member declaration from an untrusted join key or map.

use latchet_proto::lock::MemberDeclaration;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((member, signature)) = MemberDeclaration::decode_signed(data) {
        assert_eq!(member.encode_signed(&signature), data);
    }
});
