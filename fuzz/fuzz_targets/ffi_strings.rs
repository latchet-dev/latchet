#![no_main]
//! Feeds arbitrary strings to the C ABI entry points.
//!
//! The ABI has no length arguments, so every string entry point must bound what
//! it reads: a string longer than the cap or without a NUL inside it has to be
//! refused instead of scanned without a bound. This target feeds oversized and
//! unterminated buffers, invalid UTF-8 and interior NUL bytes. The same input
//! also chooses the size the options structure claims, so a shorter and a
//! longer structure than the library knows are both explored.

use std::ffi::c_char;
use std::ptr;

use latchet_ffi::{
    latchet_mint_join_token, latchet_node_free, latchet_string_free, latchet_up, LatchetNode,
    LatchetOptions,
};
use libfuzzer_sys::fuzz_target;

/// The longest buffer the target sends; the ABI cap is 64 KiB.
const MAX_INPUT: usize = 256 * 1024;

/// The options followed by room for the fields of a newer header.
#[repr(C)]
struct Padded {
    options: LatchetOptions,
    extra: [u8; 64],
}

fuzz_target!(|data: &[u8]| {
    let mut buffer = data.to_vec();
    if buffer.len() > MAX_INPUT {
        buffer.truncate(MAX_INPUT);
    }
    // Terminate the buffer so a legal string is reachable; all other shapes are
    // still explored through the bytes the input already contains.
    buffer.push(0);
    let pointer = buffer.as_ptr().cast::<c_char>();
    let mut token: *mut c_char = ptr::null_mut();
    let mut error: *mut c_char = ptr::null_mut();
    let mut node = LatchetNode::from_raw(0);

    // The same bytes as a join key, a state directory and a name. An unknown
    // flag value guarantees the call is rejected after the string arguments
    // are read, so the target never joins a network.
    let mut padded = Padded {
        options: LatchetOptions::zeroed(),
        extra: [0u8; 64],
    };
    padded.options.join_token = pointer;
    padded.options.state_dir = pointer;
    padded.options.name = pointer;
    padded.options.flags = 0x7fff_ffff;
    padded.options.timeout_ms = 1;
    // The claimed size stays inside the padded structure, and the padding
    // takes input bytes so a set unknown field is explored as well.
    let claimed = usize::from(data.first().copied().unwrap_or(0)) % std::mem::size_of::<Padded>();
    padded.options.size = claimed as u32;
    for (slot, byte) in padded.extra.iter_mut().zip(data.iter().skip(1)) {
        *slot = *byte;
    }

    // SAFETY: the buffer is readable for the length the ABI may scan (it has a
    // NUL at or before the cap, or the call must refuse it), the options are
    // readable for the size they claim, and every other pointer is null or
    // points to a live local.
    unsafe {
        let _ = latchet_mint_join_token(
            LatchetNode::from_raw(1),
            pointer,
            60,
            1,
            1,
            &mut token,
            &mut error,
        );
        latchet_string_free(token);
        latchet_string_free(error);
        error = ptr::null_mut();

        let _ = latchet_up(&padded.options, &mut node, &mut error);
        latchet_node_free(node);
        latchet_string_free(error);
    }
});
