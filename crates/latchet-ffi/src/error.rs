//! Status codes and the error object.
//!
//! Every exported function that can fail returns one of the status codes
//! below and, when the status is not success, hands the caller the protocol
//! error object as JSON through its `out_error` parameter: a stable code, a
//! sentence about what happened and a hint about what to do next.

use std::ffi::CString;

use latchet::{Error, ErrorCode};

/// The call succeeded.
pub(crate) const STATUS_OK: i32 = 0;
/// The operation failed; the protocol error object describes why.
pub(crate) const STATUS_ERROR: i32 = 1;
/// The call itself was used incorrectly: a null pointer, invalid UTF-8, an
/// unknown handle or an unknown flag. This is a programming error in the
/// caller, not a network or policy outcome.
pub(crate) const STATUS_INVALID_ARGUMENT: i32 = 2;
/// The operation did not finish within the deadline the caller passed.
pub(crate) const STATUS_TIMEOUT: i32 = 3;
/// This build cannot do that operation, for example a data plane call on a
/// platform that has no descriptor passing.
pub(crate) const STATUS_UNSUPPORTED: i32 = 4;

/// An error on its way back to the caller: a status code and the protocol
/// error object that describes it.
#[derive(Debug, Clone)]
pub(crate) struct FfiError {
    status: i32,
    object: Error,
}

impl FfiError {
    /// The status code for this error.
    pub(crate) fn status(&self) -> i32 {
        self.status
    }

    /// The protocol error object.
    #[cfg(test)]
    pub(crate) fn object(&self) -> &Error {
        &self.object
    }

    /// The error object as the JSON text handed to the caller.
    pub(crate) fn json(&self) -> String {
        serde_json::to_string(&error_json(&self.object)).unwrap_or_else(|_| {
            r#"{"code":"internal","message":"Error encoding failed.","hint":""}"#.to_owned()
        })
    }

    /// The caller passed something this ABI cannot accept.
    pub(crate) fn argument(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            status: STATUS_INVALID_ARGUMENT,
            object: Error::new(ErrorCode::InvalidArgument, message).with_hint(hint),
        }
    }

    /// The operation failed with an error from the SDK.
    pub(crate) fn protocol(error: Error) -> Self {
        let status = match error.code {
            ErrorCode::InvalidArgument => STATUS_INVALID_ARGUMENT,
            ErrorCode::Timeout => STATUS_TIMEOUT,
            ErrorCode::Unsupported => STATUS_UNSUPPORTED,
            _ => STATUS_ERROR,
        };
        Self {
            status,
            object: error,
        }
    }

    /// The operation ran past its deadline.
    pub(crate) fn timeout(what: &str, millis: u64) -> Self {
        Self {
            status: STATUS_TIMEOUT,
            object: Error::new(
                ErrorCode::Timeout,
                format!("{what} did not finish within {millis} milliseconds."),
            )
            .with_hint(
                "Check connectivity to the network, or pass a longer timeout if the network is slow.",
            ),
        }
    }

    /// This build has no implementation for the operation.
    pub(crate) fn unsupported(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            status: STATUS_UNSUPPORTED,
            object: Error::new(ErrorCode::Unsupported, message).with_hint(hint),
        }
    }

    /// A bounded resource of the library is full.
    ///
    /// The call was refused instead of waiting or growing a queue, so the caller
    /// can drop the work it was about to hand over.
    #[cfg(feature = "packet")]
    pub(crate) fn full(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            status: STATUS_ERROR,
            object: Error::new(ErrorCode::ResourceLimit, message).with_hint(hint),
        }
    }

    /// A UDP payload larger than the protocol can carry.
    ///
    /// UDP allows loss, so the Rust SDK drops such a payload; an SDK caller gets
    /// the clearer answer instead, before anything reaches the wire, exactly as
    /// the Python and Node.js SDKs report it.
    pub(crate) fn frame_too_large(length: usize, limit: usize) -> Self {
        Self {
            status: STATUS_ERROR,
            object: Error::new(
                ErrorCode::FrameTooLarge,
                format!("The datagram is {length} bytes, over the {limit} byte protocol limit."),
            )
            .with_hint(format!(
                "Send at most {limit} bytes per datagram; the limit is in the protocol reference."
            )),
        }
    }

    /// An unexpected failure inside this library.
    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self {
            status: STATUS_ERROR,
            object: Error::new(ErrorCode::Internal, message).with_hint(
                "Retry once; if it keeps failing, report the problem with the operation that failed.",
            ),
        }
    }
}

/// The error object as the JSON text handed to the caller.
pub(crate) struct ErrorJson<'a> {
    pub(crate) code: &'a str,
    pub(crate) message: &'a str,
    pub(crate) hint: &'a str,
}

impl<'a> serde::Serialize for ErrorJson<'a> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("ErrorJson", 3)?;
        s.serialize_field("code", self.code)?;
        s.serialize_field("message", self.message)?;
        s.serialize_field("hint", self.hint)?;
        s.end()
    }
}

pub(crate) fn error_json<'a>(object: &'a Error) -> ErrorJson<'a> {
    ErrorJson {
        code: object.code.as_str(),
        message: &object.message,
        hint: &object.hint,
    }
}

/// Turns a Rust string into an owned C string for the caller.
///
/// A NUL inside the text is replaced because a C string cannot carry one; no
/// value this library produces contains one, so this only guards against a
/// future mistake turning into a truncated string.
pub(crate) fn into_c_string(text: &str) -> CString {
    CString::new(text.replace('\0', " ")).unwrap_or_default()
}
