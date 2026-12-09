#![no_main]
//! Decodes a path PONG message.

use latchet_proto::path::{PathMessage, Pong};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(pong) = Pong::decode(data) {
        let encoded = pong.encode();
        assert_eq!(Pong::decode(&encoded).expect("re-decode"), pong);
        assert_eq!(
            PathMessage::decode(&encoded).expect("path dispatch"),
            PathMessage::Pong(pong)
        );
    }
    let _ = PathMessage::decode(data);
});
