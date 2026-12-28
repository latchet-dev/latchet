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
#[path = "tests/convert.rs"]
mod tests;
