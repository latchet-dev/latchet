#![no_main]
//! Decodes a path PING message.

use latchet_proto::path::{PathMessage, Ping};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ping) = Ping::decode(data) {
        let encoded = ping.encode();
        assert_eq!(Ping::decode(&encoded).expect("re-decode"), ping);
        assert_eq!(
            PathMessage::decode(&encoded).expect("path dispatch"),
            PathMessage::Ping(ping)
        );
    }
    let _ = PathMessage::decode(data);
});
