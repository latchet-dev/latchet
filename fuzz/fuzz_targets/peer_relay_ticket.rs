#![no_main]
//! Decodes `peer-relay-ticket/1` payloads directly and inside `RelayTicket` envelopes.

use latchet_proto::netmap::{PeerRelayTicketPayload, RelayTicket};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(payload) = PeerRelayTicketPayload::decode(data) {
        let encoded = payload.encode().expect("valid peer-relay ticket re-encodes");
        let again = PeerRelayTicketPayload::decode(&encoded).expect("re-encoded ticket decodes");
        assert_eq!(again, payload);
    }
    if let Ok(ticket) = serde_json::from_slice::<RelayTicket>(data) {
        let _ = ticket.signature();
        if let Ok(payload) = ticket.decoded_peer_relay_payload() {
            let _ = payload.encode();
        }
    }
});
