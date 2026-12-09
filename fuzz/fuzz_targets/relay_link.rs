#![no_main]

use latchet_proto::relay::{LinkProbeAck, RelayLinkMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = RelayLinkMessage::decode(data) {
        let encoded = message.encode().expect("decoded link message re-encodes");
        assert_eq!(
            RelayLinkMessage::decode(&encoded).expect("re-decode"),
            message
        );
        if let RelayLinkMessage::Probe(probe) = message {
            let ack = LinkProbeAck::reply_to(&probe, 0);
            let ack_bytes = RelayLinkMessage::ProbeAck(ack)
                .encode()
                .expect("probe ack encodes");
            assert!(ack_bytes.len() <= encoded.len());
            assert_eq!(
                RelayLinkMessage::decode(&ack_bytes).expect("re-decode ack"),
                RelayLinkMessage::ProbeAck(ack)
            );
        }
    }
});
