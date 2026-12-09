#![no_main]

use latchet_proto::relay::MultihopMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = MultihopMessage::decode(data) {
        let _ = message.check_destination([0; 8]);
        if let Ok(bytes) = message.encode() {
            assert_eq!(MultihopMessage::decode(&bytes).unwrap(), message);
        }
    }
});
