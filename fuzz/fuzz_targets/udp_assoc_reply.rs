#![no_main]
//! Decodes the status byte and flow id reply of a UDP association.

use latchet_proto::session::UdpAssocReply;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(reply) = UdpAssocReply::decode(data) {
        let encoded = reply.encode().expect("decoded reply re-encodes");
        assert_eq!(
            UdpAssocReply::decode(&encoded).expect("re-encoded reply decodes"),
            reply
        );
    }
});
