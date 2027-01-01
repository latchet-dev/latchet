#![no_main]
//! Decodes `STREAM_DNS_QUERY_VIA` request/reply frames and exercises exit-node
//! DNS question parsing, local-only suffix detection, NXDOMAIN synthesis, and
//! response address filtering on arbitrary untrusted wire bytes.

use latchet_core::dns_exit::{
    filter_response_addresses, is_local_only_name, parse_dns_question, synthesize_nxdomain,
};
use latchet_proto::identity::NodeId;
use latchet_proto::session::{DnsQueryReply, DnsQueryRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = DnsQueryRequest::decode(data) {
        let encoded = req.encode().expect("re-encode request");
        assert_eq!(encoded, data);
        assert_eq!(DnsQueryRequest::decode(&encoded).expect("re-decode"), req);
    }
    if let Ok(reply) = DnsQueryReply::decode(data) {
        let encoded = reply.encode().expect("re-encode reply");
        assert_eq!(encoded, data);
        assert_eq!(DnsQueryReply::decode(&encoded).expect("re-decode"), reply);
    }
    if let Some(q) = parse_dns_question(data) {
        let _ = is_local_only_name(&q.name);
        let _ = synthesize_nxdomain(data);
    }
    let _ = filter_response_addresses(&[], NodeId::from_bytes([1; 32]), data, data.to_vec());
});
