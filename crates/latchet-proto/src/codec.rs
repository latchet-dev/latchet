//! Byte-level reading and writing primitives shared by every binary codec.
//!
//! Decoders are driven by the network, so the reader never trusts a length: it
//! checks the remaining buffer before returning a slice, and it reports errors
//! instead of panicking. The writer centralises the canonical encodings (big
//! endian integers, family-tagged addresses) so that each message codec cannot
//! drift from the specification.

use crate::ip::EndpointAddr;

/// Family byte of an IPv4 endpoint address embedded in a binary message.
pub const ADDR_FAMILY_IPV4: u8 = 4;

/// Family byte of an IPv6 endpoint address embedded in a binary message.
///
/// A decoder rejects any other family byte instead of reinterpreting the
/// address.
pub const ADDR_FAMILY_IPV6: u8 = 6;

/// Why a byte sequence was rejected by a decoder.
///
/// This type is deliberately not part of the control channel error codes: it
/// describes a malformed local decode, which is always answered by dropping the
/// datagram or closing the stream. The variants never carry attacker data
/// beyond a bounded, numeric description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The buffer ended before a field was complete.
    #[error("truncated input: needed {need} bytes, {have} available")]
    Truncated {
        /// Number of bytes the field required.
        need: usize,
        /// Number of bytes that were actually available.
        have: usize,
    },
    /// The message was longer than its encoding allows.
    #[error("trailing bytes after message: {0}")]
    TrailingBytes(usize),
    /// A type byte that no message or stream type uses.
    #[error("unknown type byte 0x{0:02x}")]
    UnknownType(u8),
    /// A status byte outside the defined range.
    #[error("unknown status byte 0x{0:02x}")]
    UnknownStatus(u8),
    /// A message exceeded a named limit from the limits module.
    #[error("limit exceeded: {limit} bytes allowed, {actual} present")]
    LimitExceeded {
        /// The limit that was violated.
        limit: usize,
        /// The length that was requested or observed.
        actual: usize,
    },
    /// A QUIC variable-length integer used a longer form than its value needs.
    #[error("non-canonical varint encoding")]
    NonCanonicalVarint,
    /// A structurally valid field carried a value the protocol forbids.
    #[error("invalid value: {0}")]
    Invalid(&'static str),
    /// The bytes were not valid UTF-8.
    #[error("invalid utf-8")]
    Utf8,
    /// A JSON document did not match the expected shape.
    #[error("invalid json")]
    Json,
    /// The address family byte was not the IPv4 family.
    #[error("unsupported address family 0x{0:02x}")]
    UnsupportedAddressFamily(u8),
    /// The endpoint carried port zero, which no service or peer can use.
    #[error("invalid port 0")]
    InvalidPort,
}

impl From<std::str::Utf8Error> for CodecError {
    fn from(_: std::str::Utf8Error) -> Self {
        CodecError::Utf8
    }
}

/// A bounds-checked cursor over a byte slice.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wraps a slice for decoding.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes not yet consumed.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// True when every byte was consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Consumes exactly one byte.
    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    /// Consumes a big-endian u16.
    pub fn u16_be(&mut self) -> Result<u16, CodecError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// Consumes a big-endian u32.
    pub fn u32_be(&mut self) -> Result<u32, CodecError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Consumes a big-endian u64.
    pub fn u64_be(&mut self) -> Result<u64, CodecError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Consumes exactly n bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::Truncated {
            need: n,
            have: self.remaining(),
        })?;
        if end > self.buf.len() {
            return Err(CodecError::Truncated {
                need: n,
                have: self.remaining(),
            });
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// Consumes a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Consumes the rest of the buffer.
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Consumes n bytes, rejecting a length above the caller's limit before the
    /// buffer is inspected, so an attacker cannot make the caller allocate from
    /// a claimed length.
    pub fn take_limited(&mut self, n: usize, limit: usize) -> Result<&'a [u8], CodecError> {
        if n > limit {
            return Err(CodecError::LimitExceeded { limit, actual: n });
        }
        self.take(n)
    }

    /// Consumes a family-tagged endpoint address.
    ///
    /// The all-zero IPv4 address with port zero means "no address observed"
    /// and decodes to [EndpointAddr::unspecified]. Any other address with port
    /// zero is rejected.
    pub fn endpoint_addr(&mut self) -> Result<EndpointAddr, CodecError> {
        let family = self.u8()?;
        let ip = match family {
            ADDR_FAMILY_IPV4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(self.array::<4>()?)),
            ADDR_FAMILY_IPV6 => std::net::IpAddr::V6(std::net::Ipv6Addr::from(self.array::<16>()?)),
            other => return Err(CodecError::UnsupportedAddressFamily(other)),
        };
        let port = self.u16_be()?;
        if port == 0 {
            if ip.is_unspecified() {
                return Ok(EndpointAddr::unspecified());
            }
            return Err(CodecError::InvalidPort);
        }
        EndpointAddr::from_ip(ip, port).ok_or(CodecError::InvalidPort)
    }

    /// Rejects trailing bytes; every complete message decoder calls this.
    pub fn finish(&self) -> Result<(), CodecError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(CodecError::TrailingBytes(self.remaining()))
        }
    }
}

/// A byte buffer with the canonical encodings the protocol uses.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Starts an empty message.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Starts a message with its type byte, the first field of every message.
    pub fn with_type(type_byte: u8) -> Self {
        let mut w = Self::new();
        w.u8(type_byte);
        w
    }

    /// Appends one byte.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// Appends a big-endian u16.
    pub fn u16_be(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a big-endian u32.
    pub fn u32_be(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a big-endian u64.
    pub fn u64_be(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends raw bytes.
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// Appends a byte string prefixed with its length as a u16 big-endian.
    ///
    /// The limit is checked before anything is written, so a caller cannot
    /// produce a frame whose length prefix overflows.
    pub fn u16_prefixed(&mut self, v: &[u8], limit: usize) -> Result<&mut Self, CodecError> {
        if v.len() > limit || v.len() > u16::MAX as usize {
            return Err(CodecError::LimitExceeded {
                limit: limit.min(u16::MAX as usize),
                actual: v.len(),
            });
        }
        self.u16_be(v.len() as u16);
        self.buf.extend_from_slice(v);
        Ok(self)
    }

    /// Reads a u16 length prefix and then that many bytes, bounded by limit.
    pub fn read_u16_prefixed<'a>(
        reader: &mut Reader<'a>,
        limit: usize,
    ) -> Result<&'a [u8], CodecError> {
        let len = reader.u16_be()? as usize;
        reader.take_limited(len, limit)
    }

    /// Appends a family-tagged endpoint address.
    ///
    /// An IPv4 address is written with its four bytes, including the
    /// unspecified address.
    pub fn endpoint_addr(&mut self, addr: EndpointAddr) -> &mut Self {
        match addr.ip() {
            std::net::IpAddr::V4(ip) => {
                self.u8(ADDR_FAMILY_IPV4);
                self.bytes(&ip.octets());
            }
            std::net::IpAddr::V6(ip) => {
                self.u8(ADDR_FAMILY_IPV6);
                self.bytes(&ip.octets());
            }
        }
        self.u16_be(addr.port());
        self
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// True when nothing was written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns the encoded message.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the encoded message by reference.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_never_reads_past_the_end() {
        let mut r = Reader::new(&[0x01, 0x02]);
        assert_eq!(r.u16_be().unwrap(), 0x0102);
        assert!(matches!(r.u8(), Err(CodecError::Truncated { .. })));
    }

    #[test]
    fn reader_rejects_oversized_length_before_reading() {
        let mut r = Reader::new(&[0xff, 0xff]);
        // Two u16 length bytes claim 65535 bytes with no payload behind them.
        let len = r.u16_be().unwrap() as usize;
        assert!(matches!(
            r.take_limited(len, 100),
            Err(CodecError::LimitExceeded { limit: 100, .. })
        ));
    }

    #[test]
    fn endpoint_addr_round_trips() {
        let addr = EndpointAddr::parse("198.51.100.7:7301").unwrap();
        let mut w = Writer::new();
        w.endpoint_addr(addr);
        let bytes = w.finish();
        assert_eq!(bytes, [4, 198, 51, 100, 7, 0x1c, 0x85]);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.endpoint_addr().unwrap(), addr);
        r.finish().unwrap();
    }

    #[test]
    fn endpoint_addr_round_trips_ipv6() {
        // The IPv4 encoding is unchanged; the IPv6 one uses family 6 and a
        // sixteen byte address.
        let addr = EndpointAddr::parse("[2001:db8::1]:7301").unwrap();
        let mut w = Writer::new();
        w.endpoint_addr(addr);
        let bytes = w.finish();
        assert_eq!(bytes.len(), 1 + 16 + 2);
        assert_eq!(bytes[0], ADDR_FAMILY_IPV6);
        let mut r = Reader::new(&bytes);
        assert_eq!(r.endpoint_addr().unwrap(), addr);
        r.finish().unwrap();
    }

    #[test]
    fn endpoint_addr_rejects_unknown_families_and_port_zero() {
        let mut r = Reader::new(&[5, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            r.endpoint_addr(),
            Err(CodecError::UnsupportedAddressFamily(5))
        ));
        let mut r = Reader::new(&[4, 127, 0, 0, 1, 0, 0]);
        assert!(matches!(r.endpoint_addr(), Err(CodecError::InvalidPort)));
        // The all-zero IPv4 address with port zero is the "no address
        // observed" value, which is not an error.
        let mut r = Reader::new(&[4, 0, 0, 0, 0, 0, 0]);
        assert_eq!(r.endpoint_addr().unwrap(), EndpointAddr::unspecified());
    }
}
