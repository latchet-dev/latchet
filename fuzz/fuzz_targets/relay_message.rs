#![no_main]
//! Decodes every relay message type and the TCP fallback framing.

use latchet_proto::relay::{RelayMessage, TcpFrameDecoder};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = RelayMessage::decode(data) {
        if let RelayMessage::Auth(auth) = &message {
            let _ = auth.decode_ticket_payload();
            let _ = auth.decode_peer_relay_ticket_payload();
        }
        let encoded = message.encode().expect("decoded relay message re-encodes");
        assert_eq!(RelayMessage::decode(&encoded).expect("re-decode"), message);
    }
    let mut decoder = TcpFrameDecoder::new();
    if decoder.push(data).is_ok() {
        while let Ok(Some(frame)) = decoder.next_message() {
            if let Ok(message) = RelayMessage::decode(&frame) {
                let _ = message.encode();
            }
        }
    }
});
