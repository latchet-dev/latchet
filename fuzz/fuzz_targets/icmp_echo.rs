#![no_main]
//! Decodes routed ICMP echo requests and replies.

use latchet_proto::session::{IcmpEchoReply, IcmpEchoRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = IcmpEchoRequest::decode(data) {
        let encoded = req.encode().expect("re-encode request");
        assert_eq!(encoded, data);
        assert_eq!(IcmpEchoRequest::decode(&encoded).expect("re-decode"), req);
    }
    if let Ok(reply) = IcmpEchoReply::decode(data) {
        let encoded = reply.encode().expect("re-encode reply");
        assert_eq!(
            IcmpEchoReply::decode(&encoded).expect("re-decode reply"),
            reply
        );
    }
});
