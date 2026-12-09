#![no_main]
//! Parses the SOCKS5 messages of the no-credential local proxy.
//!
//! The greeting must select "no authentication" only when the client offered it,
//! and the request parser (shared with the token protected proxy) must return
//! only targets it can dial. Neither may read past the bytes it was given.

use latchet_core::local_proxy::parse_socks5_greeting_open;
use latchet_core::services::parse_socks5_request;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match parse_socks5_greeting_open(data) {
        Ok(method) => {
            assert_eq!(method, 0);
            // The method is only chosen when the client listed it.
            let count = data[1] as usize;
            assert!(data[2..2 + count].contains(&0));
        }
        Err(reject) => assert_eq!(reject.reply().len(), 2),
    }
    if let Ok(target) = parse_socks5_request(data) {
        assert!(!target.host.is_empty() && target.host.len() <= 255);
    }
});
