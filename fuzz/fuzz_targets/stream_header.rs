#![no_main]
//! Decodes the header at the start of a session stream, and the answer to a
//! name lookup.

use latchet_proto::session::{LookupReply, StreamHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((header, used)) = StreamHeader::decode(data) {
        let encoded = header.encode();
        assert_eq!(encoded.len(), header.wire_len());
        assert_eq!(&encoded[..], &data[..used]);
        assert_eq!(
            StreamHeader::decode_exact(&encoded).expect("re-decode"),
            header
        );
    }
    let _ = StreamHeader::decode_exact(data);
    if let Ok(reply) = LookupReply::decode(data) {
        let encoded = reply.encode().expect("re-encode");
        assert_eq!(LookupReply::decode(&encoded).expect("re-decode"), reply);
    }
});
