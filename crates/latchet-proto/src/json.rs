//! Validation for JSON that arrives from the network.
//!
//! The serializers are boring, but deserializers must enforce the JSON profile
//! the specification defines and that serde_json does not: duplicate member names
//! are rejected instead of silently keeping one, nesting depth is capped at 32,
//! numbers must be integers in the IEEE-754 safe range, and a decoded string
//! cannot be longer than the control frame that carries it. Doing this before
//! serde parses the document keeps every later decode simple and cheap.

use std::collections::HashSet;

use serde::de::DeserializeOwned;

/// Deepest object or array nesting the wire JSON profile allows.
pub const MAX_JSON_DEPTH: usize = 32;
/// Largest decoded JSON string the profile allows, in bytes.
///
/// The transport bounds the document already: every caller passes bytes that
/// arrived inside one control frame (or one reassembled map event, which is
/// bounded by its own reassembly limit), and unescaping never expands a string
/// past that input. A fixed small bound would instead make a legitimate member
/// impossible: a sharded map carries a base64 slice of up to 700000 bytes in one
/// string. The frame bound is therefore the string bound, and field-specific
/// limits stay in charge of everything smaller.
pub const MAX_JSON_STRING_BYTES: usize = crate::limits::MAX_CONTROL_FRAME;
/// Largest absolute integer value the wire JSON profile allows.
pub const MAX_JSON_SAFE_INT: i64 = (1 << 53) - 1;

/// Why a JSON document was rejected before serde saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JsonError {
    /// The text is not syntactically valid JSON.
    #[error("not valid json")]
    Syntax,
    /// The document is not a single object at the top level.
    #[error("the top level value must be a json object")]
    NotObject,
    /// The document nests deeper than the profile allows.
    #[error("json nesting is deeper than 32 levels")]
    TooDeep,
    /// Two members of one object have the same name.
    #[error("duplicate json member name")]
    DuplicateMember,
    /// A number is a float or carries an exponent.
    #[error("json numbers must be integers without fraction or exponent")]
    NotInteger,
    /// An integer is outside the safe range.
    #[error("json integer is outside the safe range")]
    IntegerRange,
    /// A string is longer than the profile allows.
    #[error("json string exceeds the frame limit")]
    StringTooLong,
    /// A string contains invalid UTF-8 or an invalid escape.
    #[error("json string is not valid utf-8 or contains an invalid escape")]
    BadString,
    /// The document does not match the Rust type it is decoded into.
    #[error("json document does not match the expected schema")]
    Schema,
}

/// Parses a JSON value, enforcing the wire JSON profile, then deserialises it.
///
/// The caller is responsible for applying the transport size limit before
/// calling this function; every caller in this crate does so with a named limit.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, JsonError> {
    validate(bytes)?;
    serde_json::from_slice(bytes).map_err(|_| JsonError::Schema)
}

/// Parses a JSON string as `serde_json::Value` through one non-inlined
/// `serde_json::from_str::<Value>` instantiation so peer-relay decoders share
/// a single parser instead of monomorphizing per-struct serde visitors.
#[inline(never)]
pub(crate) fn parse_value_str(text: &str) -> Option<serde_json::Value> {
    serde_json::from_str(text).ok()
}

#[inline(never)]
pub(crate) fn map_str<'a>(
    m: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<&'a str> {
    m.get(key)?.as_str()
}

#[inline(never)]
pub(crate) fn map_node_id(
    m: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<crate::identity::NodeId> {
    crate::identity::NodeId::from_hex(map_str(m, key)?).ok()
}

#[inline(never)]
pub(crate) fn has_only_keys(
    m: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
) -> bool {
    m.keys().all(|k| allowed.contains(&k.as_str()))
}

/// Enforces the wire JSON profile on an already parsed document.
///
/// Useful when a document is examined generically before being decoded into its
/// typed form.
pub fn validate(bytes: &[u8]) -> Result<(), JsonError> {
    let mut parser = Parser {
        bytes,
        pos: 0,
        depth: 0,
    };
    parser.skip_whitespace();
    if parser.peek() != Some(b'{') {
        return Err(JsonError::NotObject);
    }
    parser.parse_value()?;
    parser.skip_whitespace();
    if parser.pos != bytes.len() {
        return Err(JsonError::Syntax);
    }
    Ok(())
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<(), JsonError> {
        self.skip_whitespace();
        match self.peek().ok_or(JsonError::Syntax)? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => {
                self.parse_string()?;
                Ok(())
            }
            b't' => self.parse_literal(b"true"),
            b'f' => self.parse_literal(b"false"),
            b'n' => self.parse_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError::Syntax),
        }
    }

    fn parse_literal(&mut self, literal: &[u8]) -> Result<(), JsonError> {
        let end = self.pos + literal.len();
        if self.bytes.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn enter(&mut self) -> Result<(), JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(JsonError::TooDeep);
        }
        Ok(())
    }

    fn parse_object(&mut self) -> Result<(), JsonError> {
        self.enter()?;
        self.pos += 1; // '{'
                       // A set keeps the duplicate check linear: one frame can carry over a
                       // hundred thousand members.
        let mut keys: HashSet<Vec<u8>> = HashSet::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(JsonError::Syntax);
            }
            let key = self.parse_string()?;
            if !keys.insert(key) {
                return Err(JsonError::DuplicateMember);
            }
            self.skip_whitespace();
            if self.bump() != Some(b':') {
                return Err(JsonError::Syntax);
            }
            self.parse_value()?;
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(JsonError::Syntax),
            }
        }
        self.depth -= 1;
        Ok(())
    }

    fn parse_array(&mut self) -> Result<(), JsonError> {
        self.enter()?;
        self.pos += 1; // '['
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err(JsonError::Syntax),
            }
        }
        self.depth -= 1;
        Ok(())
    }

    /// Parses a string and returns its decoded UTF-8 bytes.
    fn parse_string(&mut self) -> Result<Vec<u8>, JsonError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            match self.bump().ok_or(JsonError::Syntax)? {
                b'"' => break,
                b'\\' => self.parse_escape(&mut out)?,
                0x00..=0x1f => return Err(JsonError::Syntax),
                byte => out.push(byte),
            }
            if out.len() > MAX_JSON_STRING_BYTES {
                return Err(JsonError::StringTooLong);
            }
        }
        std::str::from_utf8(&out).map_err(|_| JsonError::BadString)?;
        Ok(out)
    }

    fn parse_escape(&mut self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        match self.bump().ok_or(JsonError::Syntax)? {
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'/' => out.push(b'/'),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let first = self.parse_hex4()?;
                let scalar = if (0xd800..0xdc00).contains(&first) {
                    // A high surrogate must be followed by a low surrogate.
                    if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                        return Err(JsonError::BadString);
                    }
                    let second = self.parse_hex4()?;
                    if !(0xdc00..0xe000).contains(&second) {
                        return Err(JsonError::BadString);
                    }
                    let combined = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                    char::from_u32(combined).ok_or(JsonError::BadString)?
                } else if (0xdc00..0xe000).contains(&first) {
                    return Err(JsonError::BadString);
                } else {
                    char::from_u32(first).ok_or(JsonError::BadString)?
                };
                let mut buf = [0u8; 4];
                out.extend_from_slice(scalar.encode_utf8(&mut buf).as_bytes());
            }
            _ => return Err(JsonError::BadString),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = self.bump().ok_or(JsonError::Syntax)?;
            let digit = match byte {
                b'0'..=b'9' => u32::from(byte - b'0'),
                b'a'..=b'f' => u32::from(byte - b'a' + 10),
                b'A'..=b'F' => u32::from(byte - b'A' + 10),
                _ => return Err(JsonError::BadString),
            };
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<(), JsonError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        // Integer part: 0 or a non-zero digit followed by digits.
        match self.peek() {
            Some(b'0') => {
                // Reject -0: serde_json decodes it as f64(-0.0) and re-encodes
                // it as -0.0, which violates the integer-only wire JSON profile.
                if negative {
                    return Err(JsonError::NotInteger);
                }
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::Syntax),
        }
        match self.peek() {
            Some(b'.') | Some(b'e') | Some(b'E') => return Err(JsonError::NotInteger),
            _ => {}
        }
        let text =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| JsonError::Syntax)?;
        let value: i64 = text.parse().map_err(|_| JsonError::IntegerRange)?;
        if value.abs() > MAX_JSON_SAFE_INT {
            return Err(JsonError::IntegerRange);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_normal_object() {
        assert!(validate(br#"{"a": 1, "b": ["x", true, null], "c": {"d": -2}}"#).is_ok());
    }

    #[test]
    fn rejects_duplicate_members_even_with_escapes() {
        assert_eq!(
            validate(br#"{"a": 1, "a": 2}"#).unwrap_err(),
            JsonError::DuplicateMember
        );
        assert_eq!(
            validate(br#"{"a": 1, "\u0061": 2}"#).unwrap_err(),
            JsonError::DuplicateMember
        );
        // Same name in different objects is fine.
        assert!(validate(br#"{"x": {"a": 1}, "y": {"a": 2}}"#).is_ok());
    }

    #[test]
    fn rejects_floats_and_large_integers() {
        assert_eq!(
            validate(br#"{"a": 1.5}"#).unwrap_err(),
            JsonError::NotInteger
        );
        assert_eq!(
            validate(br#"{"a": 1e3}"#).unwrap_err(),
            JsonError::NotInteger
        );
        assert_eq!(
            validate(br#"{"a": -0}"#).unwrap_err(),
            JsonError::NotInteger
        );
        assert!(validate(br#"{"a": 0}"#).is_ok());
        assert_eq!(
            validate(br#"{"a": 9007199254740992}"#).unwrap_err(),
            JsonError::IntegerRange
        );
        assert!(validate(br#"{"a": 9007199254740991}"#).is_ok());
        assert!(validate(br#"{"a": -9007199254740991}"#).is_ok());
    }

    #[test]
    fn rejects_deep_nesting_and_bad_top_level() {
        assert_eq!(validate(br#"[1, 2]"#).unwrap_err(), JsonError::NotObject);
        assert_eq!(validate(br#"{"a": }"#).unwrap_err(), JsonError::Syntax);
        assert_eq!(
            validate(br#"{"a": 1} trailing"#).unwrap_err(),
            JsonError::Syntax
        );
        let mut deep = String::from("{\"a\":");
        for _ in 0..40 {
            deep.push('[');
        }
        for _ in 0..40 {
            deep.push(']');
        }
        deep.push('}');
        assert_eq!(validate(deep.as_bytes()).unwrap_err(), JsonError::TooDeep);
    }

    #[test]
    fn rejects_oversized_and_invalid_strings() {
        let big = format!("{{\"a\": \"{}\"}}", "x".repeat(MAX_JSON_STRING_BYTES + 1));
        assert_eq!(
            validate(big.as_bytes()).unwrap_err(),
            JsonError::StringTooLong
        );
        assert_eq!(
            validate(br#"{"a": "\ud800"}"#).unwrap_err(),
            JsonError::BadString
        );
        assert!(validate("{\"a\": \"\\ud83d\\ude00\"}".as_bytes()).is_ok());
    }

    #[test]
    fn from_slice_validates_then_deserialises() {
        #[derive(serde::Deserialize, Debug, PartialEq)]
        #[serde(deny_unknown_fields)]
        struct Pair {
            a: u8,
        }
        assert_eq!(from_slice::<Pair>(br#"{"a": 3}"#).unwrap(), Pair { a: 3 });
        assert_eq!(
            from_slice::<Pair>(br#"{"a": 3, "b": 4}"#).unwrap_err(),
            JsonError::Schema
        );
        assert_eq!(
            from_slice::<Pair>(br#"{"a": 1, "a": 2}"#).unwrap_err(),
            JsonError::DuplicateMember
        );
    }

    #[test]
    fn an_object_filling_a_frame_with_members_is_checked_quickly() {
        let mut text = String::from("{");
        let mut index = 0u32;
        while text.len() < MAX_JSON_STRING_BYTES - 16 {
            text.push_str(&format!("\"{index:x}\":0,"));
            index += 1;
        }
        text.push_str("\"end\":0}");
        let started = std::time::Instant::now();
        assert!(validate(text.as_bytes()).is_ok());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{index} members took {:?}",
            started.elapsed()
        );
    }
}
