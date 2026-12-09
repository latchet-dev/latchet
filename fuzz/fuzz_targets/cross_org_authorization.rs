#![no_main]
//! Parses a signed cross-organization authorization from untrusted bytes.

use latchet_proto::cross_org::{CrossOrgAuthorization, Role};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((auth, customer, vendor)) = CrossOrgAuthorization::decode_signed(data) {
        // Whatever decodes must re-encode to the exact same bytes: the two
        // signatures sit last, customer first.
        if let Ok(encoded) = auth.encode_signed(&customer, &vendor) {
            assert_eq!(encoded, data);
        }
        // A customer-signed list role check does not apply here, but the
        // decode path must never panic on the same bytes twice.
        let _ = CrossOrgAuthorization::decode_signed(data);
        let _ = Role::Customer;
    }
});
