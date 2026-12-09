#![no_main]
//! Parses the HTTP/1.1 response head the sign-in client reads from the login server.
//!
//! The answer crosses a trust boundary, and the head parser is hand written. Whatever
//! the bytes are, the parser must not panic, and a response it accepts must keep a
//! status in range and a body within the size cap.

use latchet_cli::login::http::{parse_response, MAX_RESPONSE_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(MAX_RESPONSE_BYTES + 1024)];
    if let Ok(response) = parse_response(data) {
        assert!((100..=599).contains(&response.status));
        assert!(response.body.len() <= MAX_RESPONSE_BYTES);
        assert!(response.body.len() <= data.len());
    }
});
