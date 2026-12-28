use std::os::raw::c_char;

use super::*;

/// A caller that passes a null string is told what to pass instead.
#[test]
fn a_null_string_is_rejected() {
    // SAFETY: passing null is explicitly allowed and is what is tested.
    let error = unsafe { string_in(std::ptr::null(), "target") }.expect_err("null is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
    assert_eq!(error.object().code.as_str(), "invalid_argument");
}

/// An optional parameter accepts null and yields no value.
#[test]
fn an_optional_null_string_is_no_value() {
    // SAFETY: passing null is explicitly allowed and is what is tested.
    let value = unsafe { optional_string_in(std::ptr::null(), "name") }.expect("null is allowed");
    assert!(value.is_none());
}

/// A string without a NUL inside the cap is refused instead of scanned
/// without a bound.
#[test]
fn an_oversized_string_is_rejected() {
    let bytes = vec![b'x'; MAX_C_STRING + 8];
    // SAFETY: the buffer is readable for its whole length and the test
    // relies on the absence of a NUL inside it.
    let error = unsafe { string_in(bytes.as_ptr().cast(), "target") }
        .expect_err("an unterminated string is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
}

/// Invalid UTF-8 is a caller mistake, reported instead of assumed.
#[test]
fn invalid_utf8_is_rejected() {
    let bytes = [0xffu8, 0xfe, 0];
    // SAFETY: the slice is NUL terminated and readable.
    let error = unsafe { string_in(bytes.as_ptr().cast(), "target") }
        .expect_err("invalid UTF-8 is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
}

/// A valid string is copied up to its NUL, and bytes after the NUL are not
/// part of it.
#[test]
fn a_valid_string_stops_at_the_nul() {
    let bytes = [b'o', b'k', 0, b'x'];
    // SAFETY: the slice is NUL terminated and readable.
    let value = unsafe { string_in(bytes.as_ptr().cast(), "target") }.expect("valid UTF-8");
    assert_eq!(value, "ok");
}

/// Out parameters are checked, so a caller that forgets one gets an error
/// instead of a write through a null pointer.
#[test]
fn a_null_out_parameter_is_rejected() {
    // SAFETY: passing a null out pointer is what is tested.
    let error = unsafe { write_out(std::ptr::null_mut::<u64>(), 1, "handle") }
        .expect_err("a null out pointer is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
    // SAFETY: same as above for the string variant.
    let error = unsafe { write_string_out(std::ptr::null_mut::<*mut c_char>(), "text", "json") }
        .expect_err("a null out pointer is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
}

/// A string handed out and released again does not leak or double free.
#[test]
fn a_returned_string_is_released_once() {
    let mut slot: *mut c_char = std::ptr::null_mut();
    // SAFETY: the slot is live and the pointer it receives is released.
    unsafe {
        write_string_out(&mut slot, "hello", "json").expect("the write succeeds");
        let text = std::ffi::CStr::from_ptr(slot).to_str().expect("UTF-8");
        assert_eq!(text, "hello");
        free_string(slot);
        free_string(std::ptr::null_mut());
    }
}

/// A payload over the protocol limit is refused before the bytes are read.
#[test]
fn an_oversized_datagram_is_rejected_without_reading_it() {
    // SAFETY: the null pointer is never read, which is what the test proves:
    // the length check happens first.
    let error = unsafe { datagram_in(std::ptr::null(), MAX_UDP_PAYLOAD + 1, "data") }
        .expect_err("an oversized datagram is refused");
    assert_eq!(error.status(), crate::error::STATUS_ERROR);
    assert_eq!(error.object().code.as_str(), "frame_too_large");
    assert!(!error.object().hint.is_empty());
}

/// A payload pointer is required for a payload that has bytes.
#[test]
fn a_datagram_without_a_pointer_is_rejected() {
    // SAFETY: passing null with a nonzero length is exactly what is tested.
    let error =
        unsafe { datagram_in(std::ptr::null(), 4, "data") }.expect_err("a null payload is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
}

/// An empty datagram is legal, including with a null pointer.
#[test]
fn an_empty_datagram_needs_no_pointer() {
    // SAFETY: null is allowed when the length is zero.
    let data = unsafe { datagram_in(std::ptr::null(), 0, "data") }.expect("empty is allowed");
    assert!(data.is_empty());
}

/// A datagram is copied out, and a buffer that is too small is refused.
#[test]
fn a_datagram_is_copied_out_within_the_buffer() {
    let mut buffer = [0u8; 8];
    let data = b"ping";
    // SAFETY: the buffer is writable for its whole length.
    let written = unsafe { datagram_out(buffer.as_mut_ptr(), buffer.len(), data, "buffer") }
        .expect("the datagram fits");
    assert_eq!(written, 4);
    assert_eq!(&buffer[..4], data);

    // SAFETY: the buffer is live; its capacity is what the test checks.
    let error = unsafe { datagram_out(buffer.as_mut_ptr(), 2, data, "buffer") }
        .expect_err("a small buffer is refused");
    assert_eq!(error.status(), crate::error::STATUS_INVALID_ARGUMENT);
}

/// The owned C string replaces a NUL with a space rather than truncating.
#[test]
fn a_nul_inside_the_text_does_not_truncate() {
    let owned = crate::error::into_c_string("a\0b");
    assert_eq!(owned.to_str().expect("UTF-8"), "a b");
}
