#![no_main]
//! Decodes the chunked body of a login server answer.
//!
//! The fuzz input is placed after a fixed chunked response head, so the chunk-size
//! lines, chunk extensions and the size caps in the decoder see arbitrary bytes. A
//! decoded body never exceeds the cap or the bytes received.

use latchet_cli::login::http::{parse_response, MAX_RESPONSE_BYTES};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(MAX_RESPONSE_BYTES + 1024)];
    let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    raw.extend_from_slice(data);
    if let Ok(response) = parse_response(&raw) {
        assert!(response.body.len() <= MAX_RESPONSE_BYTES);
        assert!(response.body.len() <= data.len());
    }
});
