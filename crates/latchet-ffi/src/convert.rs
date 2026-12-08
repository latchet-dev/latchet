//! Pointer conversion helpers shared by the exported functions.
//!
//! Every raw pointer the ABI takes is handled here so the unsafe argument is
//! written down once instead of in every export.

use std::ffi::CString;
use std::os::raw::c_char;

use latchet_proto::limits::MAX_UDP_PAYLOAD;

use crate::error::FfiError;

/// Longest string accepted from the caller.
///
/// Every entry point of the library needs an upper bound, and a C ABI has no
/// length argument, so a string that is not NUL terminated within this many
/// bytes is refused. The value is far above the longest legal input (a join
/// token is a few hundred bytes) and small enough that a caller cannot make the
/// library scan an arbitrary amount of memory.
pub(crate) const MAX_C_STRING: usize = 64 * 1024;

/// Copies a NUL terminated UTF-8 string from the caller.
///
/// # Safety
///
/// `pointer` must be null or point to a readable, NUL terminated byte sequence
/// of at most [MAX_C_STRING] bytes.
pub(crate) unsafe fn string_in(pointer: *const c_char, what: &str) -> Result<String, FfiError> {
    if pointer.is_null() {
        return Err(missing(what));
    }
    // SAFETY: the caller guarantees the pointer is readable and NUL terminated
    // within the cap.
    let length = unsafe { bounded_length(pointer)? };
    // SAFETY: the length was just checked to lie inside the same allocation and
    // to end at a NUL, so the bytes are readable.
    let bytes = unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), length) };
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => Err(FfiError::argument(
            format!("{what} is not valid UTF-8."),
            "Pass text encoded as UTF-8.",
        )),
    }
}

/// Copies an optional NUL terminated UTF-8 string from the caller.
///
/// # Safety
///
/// Same contract as [string_in]; this one also accepts a null pointer and
/// returns `None` for it.
pub(crate) unsafe fn optional_string_in(
    pointer: *const c_char,
    what: &str,
) -> Result<Option<String>, FfiError> {
    if pointer.is_null() {
        return Ok(None);
    }
    // SAFETY: the caller guarantees the same contract as string_in.
    unsafe { string_in(pointer, what) }.map(Some)
}

/// The length of a NUL terminated string up to the cap.
///
/// # Safety
///
/// `pointer` must point to a readable, NUL terminated byte sequence of at most
/// [MAX_C_STRING] bytes.
unsafe fn bounded_length(pointer: *const c_char) -> Result<usize, FfiError> {
    let mut length = 0usize;
    while length < MAX_C_STRING {
        // SAFETY: the loop condition keeps the offset inside the cap, which the
        // caller guarantees is readable.
        let byte = unsafe { *pointer.cast::<u8>().add(length) };
        if byte == 0 {
            return Ok(length);
        }
        length += 1;
    }
    Err(FfiError::argument(
        format!("A string argument is longer than {MAX_C_STRING} bytes."),
        "Pass a shorter string; a join key, name or address is far below that limit.",
    ))
}

/// Refuses a null out parameter before the operation starts.
///
/// An export checks its out parameters first: an operation that succeeded and
/// could then not hand its result over would leave a node, a port or a
/// descriptor behind with nobody owning it.
pub(crate) fn require_out<T>(slot: *mut T, what: &str) -> Result<(), FfiError> {
    if slot.is_null() {
        return Err(FfiError::argument(
            format!("{what} out parameter must not be null."),
            "Pass the address of a variable for every out parameter.",
        ));
    }
    Ok(())
}

/// Writes a non-nullable out parameter.
///
/// # Safety
///
/// `slot` must be null or point to writable memory for one `T`.
pub(crate) unsafe fn write_out<T>(slot: *mut T, value: T, what: &str) -> Result<(), FfiError> {
    if slot.is_null() {
        return Err(FfiError::argument(
            format!("{what} out parameter must not be null."),
            "Pass the address of a variable for every out parameter.",
        ));
    }
    // SAFETY: the caller guarantees the pointer is writable for one T.
    unsafe { slot.write(value) };
    Ok(())
}

/// Hands an owned string to the caller through an out parameter.
///
/// # Safety
///
/// `slot` must be null or point to writable memory for one `char *`. The
/// caller must release the returned pointer with `latchet_string_free`.
pub(crate) unsafe fn write_string_out(
    slot: *mut *mut c_char,
    text: &str,
    what: &str,
) -> Result<(), FfiError> {
    if slot.is_null() {
        return Err(FfiError::argument(
            format!("{what} out parameter must not be null."),
            "Pass the address of a variable for every out parameter.",
        ));
    }
    let owned = crate::error::into_c_string(text).into_raw();
    // SAFETY: the caller guarantees the pointer is writable for one char *.
    unsafe { slot.write(owned) };
    Ok(())
}

/// Copies one datagram payload from the caller.
///
/// The protocol carries at most [MAX_UDP_PAYLOAD] bytes in one datagram; a
/// longer buffer would be dropped by the SDK, so it is refused before anything
/// is read or sent.
///
/// # Safety
///
/// `pointer` must be null or point to `length` readable bytes.
pub(crate) unsafe fn datagram_in(
    pointer: *const u8,
    length: usize,
    what: &str,
) -> Result<Vec<u8>, FfiError> {
    if length > MAX_UDP_PAYLOAD {
        return Err(FfiError::frame_too_large(length, MAX_UDP_PAYLOAD));
    }
    if length == 0 {
        return Ok(Vec::new());
    }
    if pointer.is_null() {
        return Err(FfiError::argument(
            format!("{what} must not be null when its length is {length}."),
            "Pass the address of the datagram bytes, and zero for an empty datagram.",
        ));
    }
    // SAFETY: the caller guarantees the pointer is readable for the length that
    // was just checked against the protocol limit.
    Ok(unsafe { std::slice::from_raw_parts(pointer, length) }.to_vec())
}

/// Copies one datagram into the caller's buffer and reports its length.
///
/// # Safety
///
/// `buffer` must be null or point to writable memory for `capacity` bytes.
pub(crate) unsafe fn datagram_out(
    buffer: *mut u8,
    capacity: usize,
    data: &[u8],
    what: &str,
) -> Result<usize, FfiError> {
    if data.len() > capacity {
        return Err(FfiError::argument(
            format!(
                "{what} holds {capacity} bytes but the datagram is {} bytes.",
                data.len()
            ),
            format!("Pass a buffer of at least {MAX_UDP_PAYLOAD} bytes for one datagram."),
        ));
    }
    if data.is_empty() {
        return Ok(0);
    }
    if buffer.is_null() {
        return Err(FfiError::argument(
            format!("{what} must not be null when a datagram arrives."),
            format!("Pass a buffer of at least {MAX_UDP_PAYLOAD} bytes for one datagram."),
        ));
    }
    // SAFETY: the caller guarantees the buffer is writable for its capacity,
    // which was just checked against the datagram length.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buffer, data.len()) };
    Ok(data.len())
}

/// Releases a string this library returned.
///
/// # Safety
///
/// `pointer` must be null or a pointer returned by this library that has not
/// been released yet. Passing the same pointer twice is undefined.
pub(crate) unsafe fn free_string(pointer: *mut c_char) {
    if pointer.is_null() {
        return;
    }
    // SAFETY: the caller guarantees this pointer came from CString::into_raw in
    // this library and is released once.
    drop(unsafe { CString::from_raw(pointer) });
}

fn missing(what: &str) -> FfiError {
    FfiError::argument(
        format!("{what} must not be null."),
        "Pass the value as a NUL terminated UTF-8 string.",
    )
}
#[cfg(test)]
mod tests {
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
        let value =
            unsafe { optional_string_in(std::ptr::null(), "name") }.expect("null is allowed");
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
        let error =
            unsafe { write_string_out(std::ptr::null_mut::<*mut c_char>(), "text", "json") }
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
        let error = unsafe { datagram_in(std::ptr::null(), 4, "data") }
            .expect_err("a null payload is refused");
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
}
