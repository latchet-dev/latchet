#![no_main]
//! Parses the network key proof stored next to an operator's key file.

use latchet_proto::lock::NetworkKeyProof;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((proof, signature)) = NetworkKeyProof::decode_signed(data) {
        assert_eq!(proof.encode_signed(&signature), data);
    }
});
