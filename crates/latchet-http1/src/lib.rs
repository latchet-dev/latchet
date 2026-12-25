#![forbid(unsafe_code)]

//! Zero-dependency HTTP/1.1 response framing parser and bounded chunked transfer decoder.

use std::fmt;

/// Typed errors returned when parsing an HTTP/1.1 response or decoding a chunked body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The input did not contain the `\r\n\r\n` header terminator.
    IncompleteResponse,
    /// The header block contained invalid UTF-8 bytes.
    NonUtf8Headers,
    /// The status line was missing or did not contain a valid `u16` status code.
    InvalidStatusLine,
    /// A header line did not contain a `:` separator.
    MalformedHeader,
    /// A chunked body ended before the next `\r\n` chunk-size terminator.
    TruncatedChunkedBody,
    /// A chunk-size line contained invalid UTF-8 bytes.
    NonUtf8ChunkSize,
    /// A chunk-size line was not a valid hexadecimal `usize`.
    InvalidChunkSize,
    /// A chunk body was truncated or missing its trailing `\r\n`.
    MalformedChunkBody,
    /// The plain or decoded chunked body exceeded the caller's byte limit.
    ResponseTooLarge {
        /// Maximum allowed body size in bytes.
        max_bytes: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompleteResponse => f.write_str("incomplete HTTP response"),
            Self::NonUtf8Headers => f.write_str("non-UTF-8 HTTP headers"),
            Self::InvalidStatusLine => f.write_str("unreadable HTTP status line"),
            Self::MalformedHeader => f.write_str("malformed HTTP header"),
            Self::TruncatedChunkedBody => f.write_str("truncated chunked HTTP response"),
            Self::NonUtf8ChunkSize => f.write_str("invalid chunk size in HTTP response"),
            Self::InvalidChunkSize => f.write_str("unreadable chunk size in HTTP response"),
            Self::MalformedChunkBody => f.write_str("malformed chunk body in HTTP response"),
            Self::ResponseTooLarge { max_bytes } => {
                write!(f, "HTTP response exceeded {max_bytes} bytes")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Parsed HTTP/1.1 response head paired with the raw, un-decoded body slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead<'a> {
    /// HTTP version token from the status line (for example `"HTTP/1.1"`).
    pub version: &'a str,
    /// Numeric HTTP status code.
    pub status: u16,
    /// Trimmed `(name, value)` header pairs in wire order.
    pub headers: Vec<(&'a str, &'a str)>,
    /// Raw bytes following the `\r\n\r\n` header terminator.
    pub body: &'a [u8],
}

impl ResponseHead<'_> {
    /// Returns `true` if any `Transfer-Encoding` header mentions `chunked` (case-insensitively).
    pub fn is_chunked(&self) -> bool {
        self.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
        })
    }
}

/// Parsed HTTP/1.1 response with a bounded, decoded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response<'a> {
    /// HTTP version token from the status line (for example `"HTTP/1.1"`).
    pub version: &'a str,
    /// Numeric HTTP status code.
    pub status: u16,
    /// Trimmed `(name, value)` header pairs in wire order.
    pub headers: Vec<(&'a str, &'a str)>,
    /// Decoded response body bytes, bounded by `max_bytes`.
    pub body: Vec<u8>,
}

/// Splits and validates the HTTP/1.1 status line and headers without decoding the body.
pub fn parse_response_head(raw: &[u8]) -> Result<ResponseHead<'_>, Error> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::IncompleteResponse)?;
    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| Error::NonUtf8Headers)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(Error::InvalidStatusLine)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(Error::InvalidStatusLine)?;
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(Error::InvalidStatusLine)?;

    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Error::MalformedHeader)?;
        headers.push((name.trim(), value.trim()));
    }

    Ok(ResponseHead {
        version,
        status,
        headers,
        body: &raw[header_end + 4..],
    })
}

/// Parses an HTTP/1.1 response and decodes its plain or chunked body within `max_bytes`.
pub fn parse_response(raw: &[u8], max_bytes: usize) -> Result<Response<'_>, Error> {
    let head = parse_response_head(raw)?;
    let body = if head.is_chunked() {
        decode_chunked_bounded(head.body, max_bytes)?
    } else {
        if head.body.len() > max_bytes {
            return Err(Error::ResponseTooLarge { max_bytes });
        }
        head.body.to_vec()
    };

    Ok(Response {
        version: head.version,
        status: head.status,
        headers: head.headers,
        body,
    })
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` payload bounded by `max_bytes`.
pub fn decode_chunked_bounded(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(Error::TruncatedChunkedBody);
        };
        let size_line = std::str::from_utf8(&input[..crlf]).map_err(|_| Error::NonUtf8ChunkSize)?;
        let hex_size = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex_size, 16).map_err(|_| Error::InvalidChunkSize)?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        // Check the remaining budget before adding the trailing CRLF length: a
        // chunk size near usize::MAX would otherwise overflow `size + 2`.
        if size > max_bytes - out.len() {
            return Err(Error::ResponseTooLarge { max_bytes });
        }
        let Some(chunk_end) = size.checked_add(2) else {
            return Err(Error::MalformedChunkBody);
        };
        if input.len() < chunk_end || &input[size..chunk_end] != b"\r\n" {
            return Err(Error::MalformedChunkBody);
        }
        out.extend_from_slice(&input[..size]);
        input = &input[chunk_end..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_response_and_exposes_headers() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Test:  value \r\n\r\n{\"ok\":true}";
        let resp = parse_response(raw, 1024).expect("parse plain response");
        assert_eq!(resp.version, "HTTP/1.1");
        assert_eq!(resp.status, 200);
        assert_eq!(
            resp.headers,
            vec![("Content-Type", "application/json"), ("X-Test", "value")]
        );
        assert_eq!(resp.body, br#"{"ok":true}"#);
    }

    #[test]
    fn parses_chunked_response_with_extensions() {
        let raw = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4;ext=1\r\nabcd\r\n2\r\nef\r\n0\r\n\r\n";
        let resp = parse_response(raw, 1024).expect("parse chunked response");
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, b"abcdef");
    }

    #[test]
    fn rejects_incomplete_non_utf8_and_malformed_heads() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\n", 1024),
            Err(Error::IncompleteResponse)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 \xff\r\n\r\n", 1024),
            Err(Error::NonUtf8Headers)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 abc\r\n\r\n", 1024),
            Err(Error::InvalidStatusLine)
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\nbroken-header\r\n\r\n", 1024),
            Err(Error::MalformedHeader)
        );
    }

    #[test]
    fn rejects_plain_body_over_max_bytes() {
        let raw = b"HTTP/1.1 200 OK\r\n\r\n12345";
        assert_eq!(
            parse_response(raw, 4),
            Err(Error::ResponseTooLarge { max_bytes: 4 })
        );
        assert_eq!(parse_response(raw, 5).expect("exact fit").body, b"12345");
    }

    #[test]
    fn chunked_decoder_enforces_overflow_safe_bounds() {
        let max_size = format!("{:x}", usize::MAX);
        let max_minus_one = format!("{:x}", usize::MAX - 1);
        for size in [max_size.as_str(), max_minus_one.as_str(), "100"] {
            let body = format!("{size}\r\nab\r\n0\r\n\r\n");
            assert_eq!(
                decode_chunked_bounded(body.as_bytes(), 16),
                Err(Error::ResponseTooLarge { max_bytes: 16 }),
                "{size}"
            );
        }

        // Cumulative chunk size across multiple chunks must be rejected before extending.
        let cumulative = b"4\r\nabcd\r\n3\r\nefg\r\n0\r\n\r\n";
        assert_eq!(
            decode_chunked_bounded(cumulative, 6),
            Err(Error::ResponseTooLarge { max_bytes: 6 })
        );
        assert_eq!(
            decode_chunked_bounded(cumulative, 7).expect("exact cumulative fit"),
            b"abcdefg"
        );
    }

    #[test]
    fn chunked_decoder_rejects_missing_or_corrupt_trailing_crlf_and_malformed_chunks() {
        assert_eq!(
            decode_chunked_bounded(b"4\r\nabcdXX0\r\n\r\n", 64),
            Err(Error::MalformedChunkBody)
        );
        assert_eq!(
            decode_chunked_bounded(b"4\r\nabcd", 64),
            Err(Error::MalformedChunkBody)
        );
        assert_eq!(
            decode_chunked_bounded(b"4\r\nabc\r\n0\r\n\r\n", 64),
            Err(Error::MalformedChunkBody)
        );
        assert_eq!(
            decode_chunked_bounded(b"4\r\nabcd\r\n", 64),
            Err(Error::TruncatedChunkedBody)
        );
        assert_eq!(
            decode_chunked_bounded(b"\xff\r\n", 64),
            Err(Error::NonUtf8ChunkSize)
        );
        assert_eq!(
            decode_chunked_bounded(b"zz\r\n", 64),
            Err(Error::InvalidChunkSize)
        );
    }
}
