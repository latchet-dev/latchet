#![no_main]
//! Calls the C ABI with handles it never returned.
//!
//! Handle values are opaque integers, so a wrong value has to resolve to
//! "unknown handle" rather than to an object; this target explores stale,
//! invented and repeated handles to prove they cannot reach freed memory. The
//! free functions take the same values and must ignore them.

use std::ffi::c_char;
use std::ptr;

use latchet_ffi::{
    latchet_accept, latchet_dial, latchet_expose, latchet_forward, latchet_listen,
    latchet_listener_free, latchet_mint_join_token, latchet_node_free, latchet_proxy,
    latchet_service_free, latchet_shutdown, latchet_status_json, latchet_stream_free,
    latchet_stream_end, latchet_stream_wait_closed, latchet_string_free, latchet_up, latchet_whois, LatchetListener,
    LatchetNode, LatchetOptions, LatchetService, LatchetStream,
};
use libfuzzer_sys::fuzz_target;

/// Builds a handle value out of the fuzz input.
fn handle(bytes: &[u8]) -> u64 {
    let mut buffer = [0u8; 8];
    let length = bytes.len().min(buffer.len());
    buffer[..length].copy_from_slice(&bytes[..length]);
    u64::from_le_bytes(buffer)
}

/// Gives back the error object of the last call and clears the slot.
///
/// # Safety
///
/// The slot must hold null or a string the library wrote.
unsafe fn discard(error: &mut *mut c_char) {
    // SAFETY: the caller guarantees the pointer came from the library.
    unsafe { latchet_string_free(*error) };
    *error = ptr::null_mut();
}

fuzz_target!(|data: &[u8]| {
    let node = LatchetNode::from_raw(handle(data));
    let listener = LatchetListener::from_raw(handle(data.get(8..).unwrap_or(&[])));
    let service = LatchetService::from_raw(handle(data.get(16..).unwrap_or(&[])));
    let stream = LatchetStream::from_raw(handle(data.get(24..).unwrap_or(&[])));
    let mut created_node = LatchetNode::from_raw(0);
    let mut created_listener = LatchetListener::from_raw(0);
    let mut created_service = LatchetService::from_raw(0);
    let mut created_stream = LatchetStream::from_raw(0);
    let mut descriptor = 0i32;
    let mut local_port = 0u16;
    let mut text: *mut c_char = ptr::null_mut();
    let mut peer: *mut c_char = ptr::null_mut();
    let mut error: *mut c_char = ptr::null_mut();
    // An unknown flag is rejected after the options were read, so this
    // exercises the builder path without touching the network.
    let mut options = LatchetOptions::zeroed();
    options.flags = u32::MAX;
    options.timeout_ms = 1;
    // SAFETY: every pointer is null or points to a live local, and the handles
    // are arbitrary values, which is what the target explores.
    unsafe {
        let _ = latchet_dial(
            node,
            ptr::null(),
            1,
            1,
            &mut created_stream,
            &mut descriptor,
            &mut error,
        );
        discard(&mut error);
        let _ = latchet_listen(node, 1, 1, &mut created_listener, &mut error);
        discard(&mut error);
        let _ = latchet_accept(
            listener,
            1,
            &mut created_stream,
            &mut descriptor,
            &mut peer,
            &mut error,
        );
        discard(&mut error);
        let _ = latchet_expose(node, 1, ptr::null(), 1, &mut created_service, &mut error);
        discard(&mut error);
        let _ = latchet_forward(
            node,
            0,
            ptr::null(),
            1,
            1,
            &mut created_service,
            &mut local_port,
            &mut error,
        );
        discard(&mut error);
        let _ = latchet_proxy(
            node,
            1,
            &mut created_service,
            &mut text,
            &mut peer,
            &mut error,
        );
        discard(&mut error);
        let _ = latchet_whois(node, ptr::null(), &mut peer, &mut error);
        discard(&mut error);
        let _ = latchet_status_json(node, &mut text, &mut error);
        discard(&mut error);
        let _ = latchet_mint_join_token(node, ptr::null(), 1, 1, 1, &mut text, &mut error);
        discard(&mut error);
        let _ = latchet_shutdown(node, 1, &mut error);
        discard(&mut error);
        let _ = latchet_stream_wait_closed(stream, 1, &mut error);
        discard(&mut error);
        let _ = latchet_stream_end(stream, &mut error);
        discard(&mut error);
        let _ = latchet_up(&options, &mut created_node, &mut error);
        discard(&mut error);

        latchet_listener_free(listener);
        latchet_listener_free(listener);
        latchet_service_free(service);
        latchet_service_free(service);
        latchet_stream_free(stream);
        latchet_stream_free(stream);
        latchet_node_free(node);
        latchet_node_free(node);
        latchet_string_free(text);
        latchet_string_free(peer);
    }
});
