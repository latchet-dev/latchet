#![no_main]
//! The outbound proxy's HTTP CONNECT answer reader.
//!
//! Both halves of the reader (status line and header block) parse bytes the
//! proxy chooses, so they are fuzzed directly: no panic, no unbounded read.

use latchet_core::proxy::{parse_http_header_block, parse_http_status_line};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_http_status_line(data);
    let _ = parse_http_header_block(data);

    if let Some(newline) = data.iter().position(|byte| *byte == b'\n') {
        let (status, rest) = data.split_at(newline);
        let rest = &rest[1..];
        let _ = parse_http_status_line(status);
        let _ = parse_http_header_block(rest);
    }
});
