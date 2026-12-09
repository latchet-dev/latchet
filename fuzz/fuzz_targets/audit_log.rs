#![no_main]
//! Verifies a byte blob as an exported approval log: leaves file, checkpoint
//! and, when the input carries one, a previous checkpoint. Every parser on the
//! verification path (leaves file, log entry, signed note, checkpoint, base64,
//! consistency proof) is reached from here.

use latchet_audit::verify_export;
use libfuzzer_sys::fuzz_target;

/// Fixed log public key the fuzzer verifies against; the point is the parsers,
/// not the key.
const LOG_KEY: &str = "0707070707070707070707070707070707070707070707070707070707070707";

fn take<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    if input.len() < 2 {
        return None;
    }
    let length = u16::from_be_bytes([input[0], input[1]]) as usize;
    *input = &input[2..];
    if input.len() < length {
        return None;
    }
    let (head, rest) = input.split_at(length);
    *input = rest;
    Some(head)
}

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    let Some(leaves) = take(&mut input) else {
        return;
    };
    let Some(checkpoint) = take(&mut input) else {
        return;
    };
    let previous = take(&mut input);
    let _ = verify_export(leaves, checkpoint, LOG_KEY, previous);
});
