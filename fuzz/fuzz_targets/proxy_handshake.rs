#![no_main]
//! Parses the loopback proxy handshakes: HTTP CONNECT and SOCKS5.
//!
//! The proxy listens on the loopback interface only, but a local process is
//! still untrusted input: these parsers decide which target a tunnel may reach
//! and answer a malformed request, so every one of them is fuzzed here. The
//! fuzz workspace is separate from the shipped workspace, as the protocol
//! decoders are: libfuzzer must never enter a released dependency closure.

use latchet_core::services::{
    parse_http_connect, parse_socks5_auth, parse_socks5_greeting, parse_socks5_request,
    PROXY_HEADER_LIMIT,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // A handshake never carries a valid token, so the parsers walk the full
    // request before refusing it; the boundary case one byte above the limit
    // checks the size gate.
    let test_token = format!("{:032x}", 0x4c_u64);
    let token = test_token.as_str();
    let head = &data[..data.len().min(PROXY_HEADER_LIMIT + 1)];
    if let Ok(target) = parse_http_connect(head, token) {
        assert!(!target.host.is_empty());
        assert!(!target.host.starts_with('['));
        assert!(target.host.len() <= 253);
        assert!(target.port != 0);
    }
    if let Ok(method) = parse_socks5_greeting(data) {
        assert_eq!(method, 2);
    }
    if let Ok(target) = parse_socks5_request(data) {
        // The address length is a single byte on the wire.
        assert!(!target.host.is_empty());
        assert!(target.host.len() <= 255);
    }
    let _ = parse_socks5_auth(data, token);
});
