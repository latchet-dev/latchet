#![no_main]
//! Parses a signed policy object carried in a network map.

use latchet_proto::lock::SignedPolicy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((policy, signature)) = SignedPolicy::decode_signed(data) {
        if let Ok(encoded) = policy.encode_signed(&signature) {
            assert_eq!(encoded, data);
        }
        let _ = policy.policy();
    }
});
