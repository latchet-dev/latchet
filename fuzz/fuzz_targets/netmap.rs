#![no_main]
//! Parses and validates a network map.

use latchet_proto::netmap::Netmap;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(map) = Netmap::decode(data) {
        let encoded = map.encode();
        let again = Netmap::decode(&encoded).expect("re-encoded netmap validates");
        assert_eq!(again, map);
    }
});
