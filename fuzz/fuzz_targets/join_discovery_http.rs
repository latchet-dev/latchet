#![no_main]
//! Parses the HTTP answer a discovery domain sends back.

use latchet_core::discovery::{parse_response, MAX_BODY_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for complete in [false, true] {
        if let Ok(body) = parse_response(data, complete) {
            assert!(body.len() <= MAX_BODY_BYTES);
            assert!(body.len() <= data.len());
        }
    }
});
