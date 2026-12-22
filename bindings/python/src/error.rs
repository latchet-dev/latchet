//! The single exception type every Latchet failure is reported as.
//!
//! The protocol already defines an error object with a stable machine readable
//! code and a hint that says what to do next. Both are attached to the exception
//! so a program can branch on `code` instead of parsing the message text.

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

use latchet::Error;

// Named for the public module, so a traceback shows `latchet.LatchetError`.
create_exception!(
    latchet,
    LatchetError,
    PyException,
    "A failure reported by the network."
);

/// Converts a protocol error object into the Python exception.
pub fn from_error(error: Error) -> PyErr {
    attach_fields(error.message, error.code.as_str(), &error.hint)
}

/// Builds an exception for a failure of the binding itself.
///
/// Local failures (a closed listener, a full write buffer) do not come from the
/// network, but they use the same exception so a caller only has one type to
/// handle.
pub fn local_error(code: &'static str, message: impl Into<String>, hint: &str) -> PyErr {
    attach_fields(message.into(), code, hint)
}

fn attach_fields(message: String, code: &str, hint: &str) -> PyErr {
    Python::attach(|py| {
        let value = LatchetError::new_err(message.clone()).value(py).clone();
        // Failing to set an attribute would mean the exception class changed;
        // the error itself is still raised below, so ignoring this is safe.
        let _ = value.setattr("code", code);
        let _ = value.setattr("message", message);
        let _ = value.setattr("hint", hint);
        PyErr::from_value(value.into_any())
    })
}
