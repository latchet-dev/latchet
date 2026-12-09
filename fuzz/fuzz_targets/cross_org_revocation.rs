#![no_main]
//! Parses a signed cross-organization revocation from untrusted bytes.

use latchet_proto::cross_org::{CrossOrgRevocation, Role};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The two roles accept different entry kinds; both decode paths are
    // exercised, and whatever decodes must re-encode to the exact bytes.
    for role in [Role::Customer, Role::Vendor] {
        if let Ok((revocation, signature)) = CrossOrgRevocation::decode_signed_for_role(data, role)
        {
            if let Ok(encoded) = revocation.encode_signed(&signature) {
                assert_eq!(encoded, data);
            }
        }
    }
});
