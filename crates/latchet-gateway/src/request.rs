//! The one request a device sends after the handshake.

/// Protocol version byte.
pub const VERSION: u8 = 1;
const KIND_DIAL: u8 = 1;
const KIND_ACCEPT: u8 = 2;
const KIND_CLAIM: u8 = 3;

/// A complete request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Open a stream to `port` of `target`.
    Dial { port: u16, target: String },
    /// Wait for one inbound stream to a published port.
    Accept { port: u16 },
    /// Ask to be enrolled.
    Claim,
}

/// What the bytes read so far amount to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    /// The request is not complete; this is the total length known so far.
    Need(usize),
    /// The request is complete and used the whole input.
    Done(Request),
}

/// A request that closes the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    Version,
    Kind,
    Port,
    Target,
}

/// Parses the start of a request.
///
/// The caller reads exactly up to the length in [Parsed::Need], so no byte of
/// the stream that follows the request is ever consumed here.
pub fn parse(input: &[u8]) -> Result<Parsed, RequestError> {
    let Some(&version) = input.first() else {
        return Ok(Parsed::Need(2));
    };
    if version != VERSION {
        return Err(RequestError::Version);
    }
    let Some(&kind) = input.get(1) else {
        return Ok(Parsed::Need(2));
    };
    match kind {
        KIND_CLAIM => Ok(Parsed::Done(Request::Claim)),
        KIND_ACCEPT => match input.get(2..4) {
            Some(bytes) => Ok(Parsed::Done(Request::Accept { port: port(bytes)? })),
            None => Ok(Parsed::Need(4)),
        },
        KIND_DIAL => {
            let Some(header) = input.get(2..5) else {
                return Ok(Parsed::Need(5));
            };
            let port = port(&header[..2])?;
            let length = usize::from(header[2]);
            if length == 0 || length > MAX_NAME_LEN {
                return Err(RequestError::Target);
            }
            let Some(target) = input.get(5..5 + length) else {
                return Ok(Parsed::Need(5 + length));
            };
            if !is_name(target) {
                return Err(RequestError::Target);
            }
            Ok(Parsed::Done(Request::Dial {
                port,
                target: String::from_utf8_lossy(target).into_owned(),
            }))
        }
        _ => Err(RequestError::Kind),
    }
}

/// Longest name in a request or an answer.
pub const MAX_NAME_LEN: usize = 253;

/// True for a name as the link carries it: 1 to 253 bytes of printable ASCII
/// without spaces.
pub fn is_name(name: &[u8]) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic)
}

fn port(bytes: &[u8]) -> Result<u16, RequestError> {
    match u16::from_be_bytes([bytes[0], bytes[1]]) {
        0 => Err(RequestError::Port),
        port => Ok(port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::MAX_REQUEST_LEN;

    fn dial(target: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1, 1, 0x1f, 0x40, target.len() as u8];
        bytes.extend_from_slice(target);
        bytes
    }

    #[test]
    fn every_split_point_asks_for_more_and_then_completes() {
        for bytes in [vec![1, 3], vec![1, 2, 0, 80], dial(b"db.latchet.internal")] {
            for split in 0..bytes.len() {
                match parse(&bytes[..split]) {
                    Ok(Parsed::Need(total)) => {
                        assert!(total > split && total <= bytes.len(), "{split} {total}");
                    }
                    other => panic!("{split}: {other:?}"),
                }
            }
            assert!(matches!(parse(&bytes), Ok(Parsed::Done(_))));
        }
        assert_eq!(
            parse(&dial(b"db")),
            Ok(Parsed::Done(Request::Dial {
                port: 8000,
                target: "db".to_owned()
            }))
        );
    }

    #[test]
    fn every_other_version_and_kind_is_refused() {
        for byte in 0..=255u8 {
            if byte != 1 {
                assert_eq!(parse(&[byte]), Err(RequestError::Version));
                assert_eq!(parse(&[byte, 3]), Err(RequestError::Version));
            }
            if !(1..=3).contains(&byte) {
                assert_eq!(parse(&[1, byte]), Err(RequestError::Kind));
            }
        }
    }

    #[test]
    fn every_invalid_target_byte_length_and_port_is_refused() {
        for byte in 0..=255u8 {
            let parsed = parse(&dial(&[b'a', byte, b'b']));
            assert_eq!(parsed.is_ok(), byte.is_ascii_graphic(), "byte {byte}");
        }
        assert_eq!(parse(&[1, 1, 0, 80, 0]), Err(RequestError::Target));
        assert_eq!(parse(&[1, 1, 0, 80, 254]), Err(RequestError::Target));
        assert_eq!(parse(&[1, 1, 0, 80, 255]), Err(RequestError::Target));
        assert_eq!(parse(&[1, 1, 0, 0, 1]), Err(RequestError::Port));
        assert_eq!(parse(&[1, 2, 0, 0]), Err(RequestError::Port));
    }

    #[test]
    fn a_name_is_printable_and_within_its_length() {
        assert!(is_name(b"a") && is_name(&[b'a'; MAX_NAME_LEN]));
        for name in [
            &b""[..],
            &[b'a'; MAX_NAME_LEN + 1],
            b"a b",
            b"a\n",
            b"\xc3\xa9",
        ] {
            assert!(!is_name(name), "{name:?}");
        }
    }

    #[test]
    fn the_longest_request_is_the_limit() {
        let longest = dial(&[b'a'; 253]);
        assert_eq!(longest.len(), MAX_REQUEST_LEN);
        assert!(matches!(parse(&longest), Ok(Parsed::Done(_))));
    }
}
