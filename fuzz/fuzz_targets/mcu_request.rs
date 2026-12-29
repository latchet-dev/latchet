#![no_main]
//! The request a microcontroller sends the MCU gateway after its handshake.

use latchet_mcu_gateway::request::{parse, Parsed};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The reader asks for exactly what `Need` says, so it has to grow and stay
    // inside the longest request.
    let mut have = 0;
    loop {
        match parse(&data[..have]) {
            Ok(Parsed::Need(total)) => {
                assert!(total > have && total <= latchet_mcu_gateway::limits::MAX_REQUEST_LEN);
                if total > data.len() {
                    return;
                }
                have = total;
            }
            Ok(Parsed::Done(_)) | Err(_) => return,
        }
    }
});
