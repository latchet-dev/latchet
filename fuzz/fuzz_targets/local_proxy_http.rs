#![no_main]
//! Parses the request heads the no-credential local proxy accepts.
//!
//! The local proxy takes no password, so the head parser is what decides whether a
//! request becomes a tunnel to a target, a rewritten request for another host
//! or a read of a loopback document. Any local process can send it anything.
//! A head the parser accepts must name a target the proxy can dial, must not
//! carry a line break into the request it forwards, and must keep to one
//! request per connection. The Host check that guards the documents is part of
//! the same parser.

use std::net::SocketAddr;

use latchet_core::local_proxy::{host_header_allowed, parse_local_request, LocalRequest};
use latchet_core::services::PROXY_HEADER_LIMIT;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let bound: SocketAddr = "127.0.0.1:7378".parse().unwrap();
    // One byte above the limit exercises the size gate.
    let head = &data[..data.len().min(PROXY_HEADER_LIMIT + 1)];
    match parse_local_request(head, bound) {
        Ok(LocalRequest::Connect(target)) => {
            assert!(!target.host.is_empty() && target.host.len() <= 253);
            assert!(!target.host.starts_with('['));
            assert!(target.port != 0);
        }
        Ok(LocalRequest::Forward { target, head: out }) => {
            assert!(!target.host.is_empty() && target.host.len() <= 253);
            assert!(target.port != 0);
            assert!(!target
                .host
                .bytes()
                .any(|b| b < 0x21 || b == 0x7f || b == b'@' || b == b'/'));
            // The rewritten head is one request: it ends at its first empty
            // line and holds no bare line break.
            assert!(out.ends_with(b"\r\n\r\n"));
            let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert_eq!(end, out.len());
            assert!(!out.windows(2).any(|w| w == b"\n\n"));
            assert!(out.len() <= 2 * PROXY_HEADER_LIMIT);
        }
        Ok(LocalRequest::Endpoint { path }) => {
            assert!(path.starts_with('/'));
            assert!(!path.contains('?'));
            // A document is only ever read with a Host naming the listener.
            let text = String::from_utf8_lossy(head);
            assert!(text.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("host") && host_header_allowed(value, bound)
                })
            }));
        }
        Err(reject) => assert!(reject.reply().len() <= 256),
    }
    let _ = host_header_allowed(&String::from_utf8_lossy(head), bound);
});
