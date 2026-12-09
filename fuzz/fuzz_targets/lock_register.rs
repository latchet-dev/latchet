#![no_main]
//! Parses the lock proof carried in a registration request.

use latchet_proto::control::RegisterLock;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (grant, member) = data.split_at(data.len() / 2);
    let proof = RegisterLock {
        grant: latchet_proto::b64::encode(grant),
        member: latchet_proto::b64::encode(member),
    };
    let _ = proof.decode();
});
