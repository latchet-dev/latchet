#![no_main]
//! Passes null pointers to every C ABI entry point.
//!
//! Out parameters and string arguments are checked, so a null pointer has to be
//! reported as an invalid argument instead of being written through or read.
//! The handles in this target are valid-looking values that the library never
//! returned, which keeps the functions on their error paths. The error slot
//! is null on some iterations and live on others, since both are allowed.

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

/// Status zero is success; every call in this target must report a failure.
const STATUS_OK: i32 = 0;

/// Gives back whatever the last call wrote into the error slot.
///
/// # Safety
///
/// `error` must be null or point to a slot that holds null or a string the
/// library wrote.
unsafe fn discard(error: *mut *mut c_char) {
    if error.is_null() {
        return;
    }
    // SAFETY: the caller guarantees the slot and its content.
    unsafe {
        latchet_string_free(*error);
        *error = ptr::null_mut();
    }
}

fuzz_target!(|data: &[u8]| {
    let node = LatchetNode::from_raw(u64::from(data.first().copied().unwrap_or(1)).max(1));
    let listener = LatchetListener::from_raw(u64::from(data.get(1).copied().unwrap_or(2)).max(1));
    let service = LatchetService::from_raw(u64::from(data.get(2).copied().unwrap_or(3)).max(1));
    let stream = LatchetStream::from_raw(u64::from(data.get(3).copied().unwrap_or(4)).max(1));
    let mut slot: *mut c_char = ptr::null_mut();
    // Whether this iteration asks for the error object.
    let wants_error = data.get(4).copied().unwrap_or(0) & 1 == 1;
    let error: *mut *mut c_char = if wants_error { &mut slot } else { ptr::null_mut() };
    let options = LatchetOptions::zeroed();
    // SAFETY: every pointer is null or points to a live local; the handles are
    // values the library never returned.
    unsafe {
        assert_ne!(
            latchet_dial(node, ptr::null(), 0, 1, ptr::null_mut(), ptr::null_mut(), error),
            STATUS_OK
        );
        discard(error);
        assert_ne!(latchet_listen(node, 0, 1, ptr::null_mut(), error), STATUS_OK);
        discard(error);
        assert_ne!(
            latchet_accept(
                listener,
                1,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                error
            ),
            STATUS_OK
        );
        discard(error);
        assert_ne!(
            latchet_expose(node, 0, ptr::null(), 1, ptr::null_mut(), error),
            STATUS_OK
        );
        discard(error);
        assert_ne!(
            latchet_forward(
                node,
                0,
                ptr::null(),
                0,
                1,
                ptr::null_mut(),
                ptr::null_mut(),
                error
            ),
            STATUS_OK
        );
        discard(error);
        assert_ne!(
            latchet_proxy(
                node,
                1,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                error
            ),
            STATUS_OK
        );
        discard(error);
        assert_ne!(
            latchet_whois(node, ptr::null(), ptr::null_mut(), error),
            STATUS_OK
        );
        discard(error);
        assert_ne!(latchet_status_json(node, ptr::null_mut(), error), STATUS_OK);
        discard(error);
        assert_ne!(
            latchet_mint_join_token(node, ptr::null(), 1, 1, 1, ptr::null_mut(), error),
            STATUS_OK
        );
        discard(error);
        assert_ne!(latchet_shutdown(node, 1, error), STATUS_OK);
        discard(error);
        assert_ne!(latchet_stream_wait_closed(stream, 1, error), STATUS_OK);
        discard(error);
        assert_ne!(latchet_stream_end(stream, error), STATUS_OK);
        discard(error);
        // Null options, and options that are complete but have nowhere to put
        // the node.
        assert_ne!(latchet_up(ptr::null(), ptr::null_mut(), error), STATUS_OK);
        discard(error);
        assert_ne!(latchet_up(&options, ptr::null_mut(), error), STATUS_OK);
        discard(error);
        latchet_listener_free(listener);
        latchet_service_free(service);
        latchet_stream_free(stream);
        latchet_node_free(node);
    }
});
