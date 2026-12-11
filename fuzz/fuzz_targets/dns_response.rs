#![no_main]
//! The DNS answerer that runs on the reserved overlay address.
//!
//! The target feeds arbitrary bytes as a UDP payload, which is what the stack
//! hands the answerer, and checks the two properties that matter for a local
//! listener: it never panics on a malformed message, and a reply is never larger
//! than the DNS message limit. The responder is rebuilt for every input, so a
//! crashing input can be reproduced on its own; the clock is fixed, so the
//! mapping table's allocation is deterministic. Every input goes to both the
//! answerer on the fixed overlay range and the one on a local block.

use latchet_tun::dns::{answer_with_block_fixture, answer_with_fixture, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(answer) = answer_with_fixture(data, 1_000) {
        assert!(answer.len() <= MAX_MESSAGE);
    }
    if let Some(answer) = answer_with_block_fixture(data, 1_000) {
        assert!(answer.len() <= MAX_MESSAGE);
    }
});
