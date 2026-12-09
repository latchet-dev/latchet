// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
#![no_main]
//! First-packet recognition on the single-port listener.
//!
//! The listener reads the client hello, looks for the relay ALPN in it and sends
//! the connection to the relay fallback profile when it finds it; everything
//! else, including a client that offers no ALPN at all, goes to the control
//! profile. The hello is parsed by rustls; this target drives our decision with
//! arbitrary ALPN protocol lists, read here as length-prefixed items.

use latchet_server::single_port::wants_relay_alpn;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut protocols: Vec<&[u8]> = Vec::new();
    let mut rest = data;
    while let Some(&length) = rest.first() {
        if length == 0 {
            protocols.push(&[]);
            rest = &rest[1..];
            continue;
        }
        let length = length as usize;
        if rest.len() < 1 + length {
            protocols.push(&rest[1..]);
            break;
        }
        protocols.push(&rest[1..1 + length]);
        rest = &rest[1 + length..];
    }
    let _ = wants_relay_alpn(protocols.iter().copied());
});
