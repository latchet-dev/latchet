#![no_main]
//! The certificate a microcontroller presents to the MCU gateway.

use latchet_mcu_gateway::cert::{subject_public_key, SPKI_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(spki) = subject_public_key(data) {
        assert_eq!(spki.len(), SPKI_LEN);
    }
});
