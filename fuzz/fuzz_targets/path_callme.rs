#![no_main]
//! Decodes a path CALLME message.

use latchet_proto::path::{Callme, PathMessage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(callme) = Callme::decode(data) {
        let encoded = callme.encode().expect("decoded CALLME re-encodes");
        assert_eq!(Callme::decode(&encoded).expect("re-decode"), callme);
        assert_eq!(
            PathMessage::decode(&encoded).expect("path dispatch"),
            PathMessage::Callme(callme)
        );
    }
    let _ = PathMessage::decode(data);
});
