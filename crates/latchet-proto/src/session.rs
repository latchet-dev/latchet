//! Peer sessions: stream headers, status bytes and UDP datagram framing.
//!
//! Each application connection is one QUIC bidirectional stream that starts with
//! a short header. The accepter reads at most three bytes before deciding what the
//! stream is, so the header is deliberately tiny and fully described here.

use crate::codec::{CodecError, Reader};
use crate::errors::ErrorCode;
#[cfg(feature = "daemon")]
use crate::limits::{MAX_ICMP_ECHO_PAYLOAD, MAX_LOOKUP_ADDRESSES, MAX_LOOKUP_NAME_LEN};
use crate::limits::{MAX_UDP_FLOWS, MAX_UDP_PAYLOAD, MAX_VIA_TARGET_LEN};
use crate::routes::ViaTarget;
use crate::varint;

/// Stream type of an application TCP connection.
pub const STREAM_TCP_CONNECT: u8 = 0x01;
/// Stream type of a cheap session ping.
pub const STREAM_PING: u8 = 0x02;
/// Stream type of a UDP association.
pub const STREAM_UDP_ASSOC: u8 = 0x03;
/// Stream type of a TCP connection routed through another node.
pub const STREAM_TCP_CONNECT_VIA: u8 = 0x04;
/// Stream type of a UDP association routed through another node.
pub const STREAM_UDP_ASSOC_VIA: u8 = 0x05;
/// Stream type of an ICMP echo request routed through another node.
pub const STREAM_ICMP_ECHO_VIA: u8 = 0x06;
/// Stream type of a name lookup on an exit node.
#[cfg(feature = "daemon")]
pub const STREAM_LOOKUP: u8 = 0x07;
/// Stream type reserved for L3 tunnelling; version 1 rejects it.
pub const STREAM_RESERVED_L3: u8 = 0x10;

/// Largest encoded routed ICMP echo request body, in bytes (`id || seq || ttl || len || payload`).
#[cfg(feature = "daemon")]
pub const MAX_ICMP_ECHO_REQUEST_LEN: usize = 2 + 2 + 1 + 2 + MAX_ICMP_ECHO_PAYLOAD;
/// Largest encoded routed ICMP echo reply, in bytes.
#[cfg(feature = "daemon")]
pub const MAX_ICMP_ECHO_REPLY_LEN: usize = 1 + 4 + 2 + MAX_ICMP_ECHO_PAYLOAD;
/// Tag byte inside [IcmpEchoReply] indicating an intermediate router replied ICMP Time Exceeded.
#[cfg(feature = "daemon")]
pub const ICMP_ECHO_REPLY_TIME_EXCEEDED: u8 = 0x05;

/// The record type of a lookup that asks for IPv4 addresses, as in DNS.
#[cfg(feature = "daemon")]
pub const LOOKUP_TYPE_A: u16 = 1;
/// Largest encoded answer to a name lookup, in bytes.
#[cfg(feature = "daemon")]
pub const MAX_LOOKUP_REPLY_LEN: usize = 2 + 4 * MAX_LOOKUP_ADDRESSES;

/// Number of random bytes a PING stream carries.
pub const PING_NONCE_LEN: usize = 8;
/// Longest stream header, in bytes.
///
/// A routed header carries a port, a one byte length and the target text; a PING
/// header is the other, longer fixed shape.
pub const MAX_STREAM_HEADER_LEN: usize = 1 + 2 + 1 + crate::limits::MAX_VIA_TARGET_LEN;

/// Largest UDP flow id; the flow id is a varint.
pub const MAX_UDP_FLOW_ID: u64 = varint::MAX_VARINT;
/// Largest number of concurrent UDP associations on one connection.
pub const MAX_UDP_ASSOCIATIONS: usize = MAX_UDP_FLOWS;

/// QUIC application stream error: unknown leading type byte.
pub const STREAM_ERROR_UNKNOWN_STREAM_TYPE: u32 = 0x01;
/// QUIC application stream error: header length does not match the type.
pub const STREAM_ERROR_MALFORMED_HEADER: u32 = 0x02;
/// QUIC application stream error: no new UDP flow id is available.
pub const STREAM_ERROR_FLOW_ID_EXHAUSTED: u32 = 0x03;
/// QUIC application stream error: a UDP payload exceeded the limit.
pub const STREAM_ERROR_UDP_PAYLOAD_TOO_LARGE: u32 = 0x04;
/// QUIC application stream error: the access check no longer permits the stream.
pub const STREAM_ERROR_NOT_ALLOWED: u32 = 0x05;

/// QUIC application connection close: normal shutdown.
pub const CLOSE_NO_ERROR: u32 = 0x00;
/// QUIC application connection close: the peer is not in the network map.
pub const CLOSE_PEER_UNKNOWN: u32 = 0x01;
/// QUIC application connection close: a second connection was kept instead.
pub const CLOSE_DUPLICATE_CONNECTION: u32 = 0x02;
/// QUIC application connection close: the peer violated the specification.
pub const CLOSE_PROTOCOL_VIOLATION: u32 = 0x03;
/// QUIC application connection close: a configured limit was exhausted.
pub const CLOSE_TOO_MANY_STREAMS: u32 = 0x04;
/// QUIC application connection close: the certificate key did not match.
pub const CLOSE_IDENTITY_MISMATCH: u32 = 0x05;

/// The stream type of a session stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamType {
    /// An application TCP connection.
    TcpConnect,
    /// An application UDP association.
    UdpAssoc,
    /// A TCP connection to an external target routed through another node.
    TcpConnectVia,
    /// A UDP association to an external target routed through another node.
    UdpAssocVia,
    /// An ICMP echo request to an external target routed through another node.
    IcmpEchoVia,
    /// A name lookup on an exit node.
    #[cfg(feature = "daemon")]
    Lookup,
    /// A cheap session ping.
    Ping,
    /// The reserved L3 type, answered with status 4.
    ReservedL3,
}

impl StreamType {
    /// The wire byte.
    pub const fn as_byte(self) -> u8 {
        match self {
            StreamType::TcpConnect => STREAM_TCP_CONNECT,
            StreamType::Ping => STREAM_PING,
            StreamType::UdpAssoc => STREAM_UDP_ASSOC,
            StreamType::TcpConnectVia => STREAM_TCP_CONNECT_VIA,
            StreamType::UdpAssocVia => STREAM_UDP_ASSOC_VIA,
            StreamType::IcmpEchoVia => STREAM_ICMP_ECHO_VIA,
            #[cfg(feature = "daemon")]
            StreamType::Lookup => STREAM_LOOKUP,
            StreamType::ReservedL3 => STREAM_RESERVED_L3,
        }
    }

    /// Parses a wire byte, returning None for an undefined type.
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            STREAM_TCP_CONNECT => Some(StreamType::TcpConnect),
            STREAM_PING => Some(StreamType::Ping),
            STREAM_UDP_ASSOC => Some(StreamType::UdpAssoc),
            STREAM_TCP_CONNECT_VIA => Some(StreamType::TcpConnectVia),
            STREAM_UDP_ASSOC_VIA => Some(StreamType::UdpAssocVia),
            STREAM_ICMP_ECHO_VIA => Some(StreamType::IcmpEchoVia),
            #[cfg(feature = "daemon")]
            STREAM_LOOKUP => Some(StreamType::Lookup),
            STREAM_RESERVED_L3 => Some(StreamType::ReservedL3),
            _ => None,
        }
    }
}

/// The header at the start of a session stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamHeader {
    /// TCP_CONNECT to a destination port.
    TcpConnect {
        /// Destination port on the accepter.
        port: u16,
    },
    /// PING with eight random bytes echoed verbatim.
    Ping {
        /// The bytes to echo.
        nonce: [u8; PING_NONCE_LEN],
    },
    /// UDP_ASSOC to a destination port.
    UdpAssoc {
        /// Destination port on the accepter.
        port: u16,
    },
    /// TCP_CONNECT_VIA through a router node to an external target.
    TcpConnectVia {
        /// Destination port on the target.
        port: u16,
        /// Target address or host name, never a wildcard.
        target: ViaTarget,
    },
    /// UDP_ASSOC_VIA through a router node to an external target.
    UdpAssocVia {
        /// Destination port on the target.
        port: u16,
        /// Target address or host name, never a wildcard.
        target: ViaTarget,
    },
    /// ICMP_ECHO_VIA through a router node to an external target.
    IcmpEchoVia {
        /// Target address or host name, never a wildcard.
        target: ViaTarget,
    },
    /// A name lookup on an exit node.
    #[cfg(feature = "daemon")]
    Lookup {
        /// The record type, numbered as in DNS. Only [LOOKUP_TYPE_A] is served.
        record: u16,
        /// The name to look up.
        name: LookupName,
    },
    /// The reserved L3 stream type.
    ReservedL3,
}

impl StreamHeader {
    /// The stream type of this header.
    pub const fn stream_type(&self) -> StreamType {
        match self {
            StreamHeader::TcpConnect { .. } => StreamType::TcpConnect,
            StreamHeader::Ping { .. } => StreamType::Ping,
            StreamHeader::UdpAssoc { .. } => StreamType::UdpAssoc,
            StreamHeader::TcpConnectVia { .. } => StreamType::TcpConnectVia,
            StreamHeader::UdpAssocVia { .. } => StreamType::UdpAssocVia,
            StreamHeader::IcmpEchoVia { .. } => StreamType::IcmpEchoVia,
            #[cfg(feature = "daemon")]
            StreamHeader::Lookup { .. } => StreamType::Lookup,
            StreamHeader::ReservedL3 => StreamType::ReservedL3,
        }
    }

    /// Number of bytes this header occupies on the wire.
    pub fn wire_len(&self) -> usize {
        match self {
            StreamHeader::TcpConnect { .. } | StreamHeader::UdpAssoc { .. } => 3,
            StreamHeader::TcpConnectVia { target, .. }
            | StreamHeader::UdpAssocVia { target, .. } => 4 + target.as_text().len(),
            StreamHeader::IcmpEchoVia { target } => 2 + target.as_text().len(),
            #[cfg(feature = "daemon")]
            StreamHeader::Lookup { name, .. } => 4 + name.as_str().len(),
            StreamHeader::Ping { .. } => 9,
            StreamHeader::ReservedL3 => 1,
        }
    }

    /// Encodes the header.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        out.push(self.stream_type().as_byte());
        match self {
            StreamHeader::TcpConnect { port } | StreamHeader::UdpAssoc { port } => {
                out.extend_from_slice(&port.to_be_bytes());
            }
            StreamHeader::TcpConnectVia { port, target }
            | StreamHeader::UdpAssocVia { port, target } => {
                out.extend_from_slice(&port.to_be_bytes());
                let text = target.as_text();
                out.push(text.len() as u8);
                out.extend_from_slice(text.as_bytes());
            }
            StreamHeader::IcmpEchoVia { target } => {
                let text = target.as_text();
                out.push(text.len() as u8);
                out.extend_from_slice(text.as_bytes());
            }
            #[cfg(feature = "daemon")]
            StreamHeader::Lookup { record, name } => {
                out.extend_from_slice(&record.to_be_bytes());
                out.push(name.as_str().len() as u8);
                out.extend_from_slice(name.as_str().as_bytes());
            }
            StreamHeader::Ping { nonce } => out.extend_from_slice(nonce),
            StreamHeader::ReservedL3 => {}
        }
        out
    }

    /// Decodes a header from a prefix of the stream, returning the header and the
    /// number of bytes it used.
    ///
    /// An unknown type byte is reported as [CodecError::UnknownType] and must be
    /// answered with a stream reset, not a status byte.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), CodecError> {
        let mut reader = Reader::new(bytes);
        let type_byte = reader.u8()?;
        let header = match type_byte {
            STREAM_TCP_CONNECT => StreamHeader::TcpConnect {
                port: decode_port(&mut reader)?,
            },
            STREAM_PING => StreamHeader::Ping {
                nonce: reader.array::<PING_NONCE_LEN>()?,
            },
            STREAM_UDP_ASSOC => StreamHeader::UdpAssoc {
                port: decode_port(&mut reader)?,
            },
            STREAM_TCP_CONNECT_VIA => StreamHeader::TcpConnectVia {
                port: decode_port(&mut reader)?,
                target: decode_via_target(&mut reader)?,
            },
            STREAM_UDP_ASSOC_VIA => StreamHeader::UdpAssocVia {
                port: decode_port(&mut reader)?,
                target: decode_via_target(&mut reader)?,
            },
            STREAM_ICMP_ECHO_VIA => StreamHeader::IcmpEchoVia {
                target: decode_via_target(&mut reader)?,
            },
            #[cfg(feature = "daemon")]
            STREAM_LOOKUP => StreamHeader::Lookup {
                record: reader.u16_be()?,
                name: decode_lookup_name(&mut reader)?,
            },
            STREAM_RESERVED_L3 => StreamHeader::ReservedL3,
            other => return Err(CodecError::UnknownType(other)),
        };
        Ok((header, bytes.len() - reader.remaining()))
    }

    /// Decodes a header that must be the entire slice.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, CodecError> {
        let (header, used) = Self::decode(bytes)?;
        if used != bytes.len() {
            return Err(CodecError::TrailingBytes(bytes.len() - used));
        }
        Ok(header)
    }
}

fn decode_port(reader: &mut Reader<'_>) -> Result<u16, CodecError> {
    let port = reader.u16_be()?;
    if port == 0 {
        return Err(CodecError::InvalidPort);
    }
    Ok(port)
}

fn decode_via_target(reader: &mut Reader<'_>) -> Result<ViaTarget, CodecError> {
    let length = reader.u8()? as usize;
    if length == 0 {
        return Err(CodecError::Invalid("a routed stream header has no target"));
    }
    let bytes = reader.take_limited(length, MAX_VIA_TARGET_LEN)?;
    ViaTarget::parse_wire(bytes).map_err(|_| {
        CodecError::Invalid("a routed stream target is not a host name or IPv4 address")
    })
}

#[cfg(feature = "daemon")]
fn decode_lookup_name(reader: &mut Reader<'_>) -> Result<LookupName, CodecError> {
    let length = reader.u8()? as usize;
    let bytes = reader.take_limited(length, MAX_LOOKUP_NAME_LEN)?;
    std::str::from_utf8(bytes)
        .ok()
        .and_then(LookupName::parse)
        .ok_or(CodecError::Invalid("a name lookup carries no host name"))
}

/// The name of a lookup on an exit node: lower-cased labels without a trailing
/// dot.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupName(String);

#[cfg(feature = "daemon")]
impl LookupName {
    /// Checks a lower-cased name. Besides letters, digits and hyphens a label
    /// may hold an underscore, which names that hosting services make up have.
    pub fn parse(name: &str) -> Option<Self> {
        let valid = name.len() <= MAX_LOOKUP_NAME_LEN
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
            });
        valid.then(|| Self(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the public DNS can know the name. It knows no single word, no
    /// address and nothing under the domains that are set aside for private
    /// networks, which is also where Latchet's own names are. Nobody is asked
    /// for those: the question alone would tell of them.
    pub fn is_public(&self) -> bool {
        let Some((_, last)) = self.0.rsplit_once('.') else {
            return false;
        };
        // No top-level domain starts with a digit, and the system would take
        // such a name for an address.
        !last.starts_with(|first: char| first.is_ascii_digit())
            && !matches!(last, "local" | "internal" | "localhost")
    }
}

/// The answer to a [StreamHeader::Lookup].
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupReply {
    /// The name exists and has these addresses, which can be none.
    Found(Vec<std::net::Ipv4Addr>),
    /// There is no such name.
    NoSuchName,
    /// The exit node did not look the name up.
    Refused {
        /// Why not.
        status: StreamStatus,
    },
}

#[cfg(feature = "daemon")]
impl LookupReply {
    /// Encodes `status || rcode || addresses`, or the status alone.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let success = StreamStatus::Success.as_byte();
        match self {
            LookupReply::Found(addresses) => {
                if addresses.len() > MAX_LOOKUP_ADDRESSES {
                    return Err(CodecError::LimitExceeded {
                        limit: MAX_LOOKUP_ADDRESSES,
                        actual: addresses.len(),
                    });
                }
                let mut out = vec![success, 0];
                out.extend(addresses.iter().flat_map(|address| address.octets()));
                Ok(out)
            }
            LookupReply::NoSuchName => Ok(vec![success, 3]),
            LookupReply::Refused { status } if status.is_success() => Err(CodecError::Invalid(
                "a refused name lookup cannot carry the success status",
            )),
            LookupReply::Refused { status } => Ok(vec![status.as_byte()]),
        }
    }

    /// Decodes one whole answer.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_LOOKUP_REPLY_LEN {
            return Err(CodecError::LimitExceeded {
                limit: MAX_LOOKUP_REPLY_LEN,
                actual: bytes.len(),
            });
        }
        let mut reader = Reader::new(bytes);
        let status = StreamStatus::from_byte(reader.u8()?);
        let reply = if !status.is_success() {
            LookupReply::Refused { status }
        } else {
            match reader.u8()? {
                0 => {
                    let mut addresses = Vec::with_capacity(reader.remaining() / 4);
                    while reader.remaining() > 0 {
                        addresses.push(reader.array::<4>()?.into());
                    }
                    LookupReply::Found(addresses)
                }
                3 => LookupReply::NoSuchName,
                _ => return Err(CodecError::Invalid("unknown result of a name lookup")),
            }
        };
        match reader.remaining() {
            0 => Ok(reply),
            rest => Err(CodecError::TrailingBytes(rest)),
        }
    }
}

/// The status byte that answers a TCP_CONNECT, UDP_ASSOC or reserved L3 stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamStatus {
    /// The connection or association is usable.
    Success,
    /// The sender may not reach this port on this node.
    PolicyDenied,
    /// The node does not publish this port.
    PortNotPublished,
    /// Local delivery failed after the stream was accepted.
    TargetUnreachable,
    /// This version does not implement that stream type.
    Unsupported,
}

impl StreamStatus {
    /// The wire byte.
    pub const fn as_byte(self) -> u8 {
        match self {
            StreamStatus::Success => 0x00,
            StreamStatus::PolicyDenied => 0x01,
            StreamStatus::PortNotPublished => 0x02,
            StreamStatus::TargetUnreachable => 0x03,
            StreamStatus::Unsupported => 0x04,
        }
    }

    /// Parses a status byte. Values 5..255 are treated as unsupported for
    /// forward compatibility; callers that must record the raw value keep the
    /// original byte.
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x00 => StreamStatus::Success,
            0x01 => StreamStatus::PolicyDenied,
            0x02 => StreamStatus::PortNotPublished,
            0x03 => StreamStatus::TargetUnreachable,
            _ => StreamStatus::Unsupported,
        }
    }

    /// Parses a status byte, returning None for an undefined value.
    pub const fn from_known_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(StreamStatus::Success),
            0x01 => Some(StreamStatus::PolicyDenied),
            0x02 => Some(StreamStatus::PortNotPublished),
            0x03 => Some(StreamStatus::TargetUnreachable),
            0x04 => Some(StreamStatus::Unsupported),
            _ => None,
        }
    }

    /// True only for [StreamStatus::Success]; no other value allows data flow.
    pub const fn is_success(self) -> bool {
        matches!(self, StreamStatus::Success)
    }

    /// The error code reported to the local application, if the status is a
    /// failure.
    pub const fn error_code(self) -> Option<ErrorCode> {
        match self {
            StreamStatus::Success => None,
            StreamStatus::PolicyDenied => Some(ErrorCode::PolicyDenied),
            StreamStatus::PortNotPublished => Some(ErrorCode::PortNotPublished),
            StreamStatus::TargetUnreachable => Some(ErrorCode::PeerUnreachable),
            StreamStatus::Unsupported => Some(ErrorCode::Unsupported),
        }
    }
}

/// Encodes the single status byte for a TCP_CONNECT or reserved L3 stream.
pub fn encode_status(status: StreamStatus) -> [u8; 1] {
    [status.as_byte()]
}

/// Decodes the single status byte, rejecting a reply of any other length.
pub fn decode_status(bytes: &[u8]) -> Result<StreamStatus, CodecError> {
    if bytes.len() != 1 {
        return Err(CodecError::TrailingBytes(bytes.len().saturating_sub(1)));
    }
    Ok(StreamStatus::from_byte(bytes[0]))
}

/// The reply to a UDP_ASSOC stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpAssocReply {
    /// The association was accepted and carries the given flow id.
    Accepted {
        /// Flow id that multiplexes the datagrams of this association.
        flow_id: u64,
    },
    /// The association was refused; the stream is closed right after.
    Refused {
        /// Why it was refused.
        status: StreamStatus,
    },
}

impl UdpAssocReply {
    /// Encodes the reply: one status byte, then a varint flow id only on success.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            UdpAssocReply::Accepted { flow_id } => {
                let mut out = vec![StreamStatus::Success.as_byte()];
                varint::encode(*flow_id, &mut out)?;
                Ok(out)
            }
            UdpAssocReply::Refused { status } => {
                if status.is_success() {
                    return Err(CodecError::Invalid(
                        "a refused UDP association cannot carry the success status",
                    ));
                }
                Ok(vec![status.as_byte()])
            }
        }
    }

    /// Decodes the reply, rejecting trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let status = *bytes
            .first()
            .ok_or(CodecError::Truncated { need: 1, have: 0 })?;
        if status == StreamStatus::Success.as_byte() {
            let (flow_id, used) = varint::decode(&bytes[1..])?;
            if 1 + used != bytes.len() {
                return Err(CodecError::TrailingBytes(bytes.len() - 1 - used));
            }
            return Ok(UdpAssocReply::Accepted { flow_id });
        }
        if bytes.len() != 1 {
            return Err(CodecError::TrailingBytes(bytes.len() - 1));
        }
        Ok(UdpAssocReply::Refused {
            status: StreamStatus::from_byte(status),
        })
    }
}

/// Request body sent immediately after a [StreamHeader::IcmpEchoVia] header.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpEchoRequest {
    /// ICMP echo identifier chosen by the sender.
    pub id: u16,
    /// ICMP echo sequence number.
    pub seq: u16,
    /// Optional explicit IPv4 TTL (`1..=255`) for traceroute probes; `None` uses the OS default.
    pub ttl: Option<u8>,
    /// Echo payload, at most [MAX_ICMP_ECHO_PAYLOAD] bytes.
    pub payload: Vec<u8>,
}

#[cfg(feature = "daemon")]
impl IcmpEchoRequest {
    /// Encodes `id || seq || ttl || payload_len || payload` in big-endian byte order.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        if self.ttl == Some(0) {
            return Err(CodecError::Invalid("icmp echo ttl must be 1..=255"));
        }
        if self.payload.len() > MAX_ICMP_ECHO_PAYLOAD {
            return Err(CodecError::LimitExceeded {
                limit: MAX_ICMP_ECHO_PAYLOAD,
                actual: self.payload.len(),
            });
        }
        let mut out = Vec::with_capacity(7 + self.payload.len());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(self.ttl.unwrap_or(0));
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes one request body, rejecting oversized payloads and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_ICMP_ECHO_REQUEST_LEN {
            return Err(CodecError::LimitExceeded {
                limit: MAX_ICMP_ECHO_REQUEST_LEN,
                actual: bytes.len(),
            });
        }
        let mut reader = Reader::new(bytes);
        let id = reader.u16_be()?;
        let seq = reader.u16_be()?;
        let ttl = match reader.u8()? {
            0 => None,
            n => Some(n),
        };
        let length = reader.u16_be()? as usize;
        let payload = reader.take_limited(length, MAX_ICMP_ECHO_PAYLOAD)?.to_vec();
        if reader.remaining() != 0 {
            return Err(CodecError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            id,
            seq,
            ttl,
            payload,
        })
    }
}

/// The reply to an `ICMP_ECHO_VIA` stream.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcmpEchoReply {
    /// The target answered with an ICMP echo reply.
    Reply {
        /// Round-trip time measured by the exit node, in microseconds.
        rtt_us: u32,
        /// Echo payload returned by the target, at most [MAX_ICMP_ECHO_PAYLOAD] bytes.
        payload: Vec<u8>,
    },
    /// An intermediate router after the exit node returned ICMP Time Exceeded.
    TimeExceeded {
        /// IPv4 address of the intermediate router that sent Time Exceeded.
        hop: std::net::Ipv4Addr,
        /// Round-trip time measured by the exit node, in microseconds.
        rtt_us: u32,
    },
    /// The request was refused, unsupported, or timed out.
    Refused {
        /// Non-zero stream status explaining why no echo reply was returned.
        status: StreamStatus,
    },
}

#[cfg(feature = "daemon")]
impl IcmpEchoReply {
    /// Encodes the reply:
    /// - `0x00 || rtt_us || payload_len || payload` for a destination reply;
    /// - `0x05 || hop_ipv4 || rtt_us` for an intermediate Time Exceeded;
    /// - one non-zero status byte for refusal/timeout/unsupported.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            IcmpEchoReply::Reply { rtt_us, payload } => {
                if payload.len() > MAX_ICMP_ECHO_PAYLOAD {
                    return Err(CodecError::LimitExceeded {
                        limit: MAX_ICMP_ECHO_PAYLOAD,
                        actual: payload.len(),
                    });
                }
                let mut out = Vec::with_capacity(7 + payload.len());
                out.push(StreamStatus::Success.as_byte());
                out.extend_from_slice(&rtt_us.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                Ok(out)
            }
            IcmpEchoReply::TimeExceeded { hop, rtt_us } => {
                let mut out = Vec::with_capacity(9);
                out.push(ICMP_ECHO_REPLY_TIME_EXCEEDED);
                out.extend_from_slice(&hop.octets());
                out.extend_from_slice(&rtt_us.to_be_bytes());
                Ok(out)
            }
            IcmpEchoReply::Refused { status } => {
                if status.is_success() || status.as_byte() == ICMP_ECHO_REPLY_TIME_EXCEEDED {
                    return Err(CodecError::Invalid(
                        "a refused ICMP echo reply cannot use the success or time-exceeded tag",
                    ));
                }
                Ok(vec![status.as_byte()])
            }
        }
    }

    /// Decodes the reply, rejecting oversized payloads and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_ICMP_ECHO_REPLY_LEN {
            return Err(CodecError::LimitExceeded {
                limit: MAX_ICMP_ECHO_REPLY_LEN,
                actual: bytes.len(),
            });
        }
        let mut reader = Reader::new(bytes);
        let status = reader.u8()?;
        if status == StreamStatus::Success.as_byte() {
            let rtt_us = reader.u32_be()?;
            let length = reader.u16_be()? as usize;
            let payload = reader.take_limited(length, MAX_ICMP_ECHO_PAYLOAD)?.to_vec();
            if reader.remaining() != 0 {
                return Err(CodecError::TrailingBytes(reader.remaining()));
            }
            return Ok(IcmpEchoReply::Reply { rtt_us, payload });
        }
        if status == ICMP_ECHO_REPLY_TIME_EXCEEDED {
            let hop_bytes: [u8; 4] = reader.array()?;
            let rtt_us = reader.u32_be()?;
            if reader.remaining() != 0 {
                return Err(CodecError::TrailingBytes(reader.remaining()));
            }
            return Ok(IcmpEchoReply::TimeExceeded {
                hop: std::net::Ipv4Addr::from(hop_bytes),
                rtt_us,
            });
        }
        if reader.remaining() != 0 {
            return Err(CodecError::TrailingBytes(reader.remaining()));
        }
        Ok(IcmpEchoReply::Refused {
            status: StreamStatus::from_byte(status),
        })
    }
}

/// One fragment of a UDP packet that does not fit in one QUIC DATAGRAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpFragment {
    /// Packet number within the sending direction of this flow.
    pub packet: u64,
    /// Offset in the original payload.
    pub offset: u16,
    /// Length of the original payload.
    pub total: u16,
}

/// One QUIC DATAGRAM on a UDP association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    flow_id: u64,
    to_initiator: bool,
    fragment: Option<UdpFragment>,
    payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    const TAG: u8 = 0xd0;
    const FRAGMENT_HEADER_LEN: usize = 12;

    /// Header bytes to subtract from the connection's current DATAGRAM size.
    pub fn header_len(flow_id: u64, fragmented: bool) -> usize {
        1 + varint::encoded_len(flow_id) + usize::from(fragmented) * Self::FRAGMENT_HEADER_LEN
    }

    /// Creates a datagram with a valid payload or fragment range.
    pub fn new(
        flow_id: u64,
        to_initiator: bool,
        fragment: Option<UdpFragment>,
        payload: &'a [u8],
    ) -> Result<Self, CodecError> {
        let datagram = Self {
            flow_id,
            to_initiator,
            fragment,
            payload,
        };
        datagram.validate()?;
        Ok(datagram)
    }

    /// Association ID chosen by the accepter.
    pub const fn flow_id(&self) -> u64 {
        self.flow_id
    }
    /// Whether the destination opened the association.
    pub const fn to_initiator(&self) -> bool {
        self.to_initiator
    }
    /// Fragment metadata, when this frame carries part of a packet.
    pub const fn fragment(&self) -> Option<UdpFragment> {
        self.fragment
    }
    /// Bytes carried by this frame.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    fn validate(&self) -> Result<(), CodecError> {
        if self.payload.len() > MAX_UDP_PAYLOAD {
            return Err(CodecError::LimitExceeded {
                limit: MAX_UDP_PAYLOAD,
                actual: self.payload.len(),
            });
        }
        if let Some(frag) = self.fragment {
            let len = self.payload.len();
            let total = usize::from(frag.total);
            if total > MAX_UDP_PAYLOAD
                || len == 0
                || len >= total
                || usize::from(frag.offset) + len > total
            {
                return Err(CodecError::Invalid("invalid UDP fragment range"));
            }
        }
        Ok(())
    }

    /// Decodes a datagram payload.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or(CodecError::Truncated { need: 1, have: 0 })?;
        if tag & !3 != Self::TAG {
            return Err(CodecError::Invalid("invalid UDP datagram tag"));
        }
        let (flow_id, used) = varint::decode(rest)?;
        let rest = &rest[used..];
        let (fragment, payload) = if tag & 2 != 0 {
            let (header, payload) =
                rest.split_at_checked(Self::FRAGMENT_HEADER_LEN)
                    .ok_or(CodecError::Truncated {
                        need: Self::FRAGMENT_HEADER_LEN,
                        have: rest.len(),
                    })?;
            let packet = u64::from_be_bytes(
                header[..8]
                    .try_into()
                    .expect("packet number is eight bytes"),
            );
            let offset = u16::from_be_bytes([header[8], header[9]]);
            let total = u16::from_be_bytes([header[10], header[11]]);
            (
                Some(UdpFragment {
                    packet,
                    offset,
                    total,
                }),
                payload,
            )
        } else {
            (None, rest)
        };
        Self::new(flow_id, tag & 1 != 0, fragment, payload)
    }

    /// Encodes the datagram payload.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            Self::header_len(self.flow_id, self.fragment.is_some()) + self.payload.len(),
        );
        out.push(
            Self::TAG | u8::from(self.to_initiator) | (u8::from(self.fragment.is_some()) << 1),
        );
        varint::encode(self.flow_id, &mut out)?;
        if let Some(fragment) = self.fragment {
            out.extend_from_slice(&fragment.packet.to_be_bytes());
            out.extend_from_slice(&fragment.offset.to_be_bytes());
            out.extend_from_slice(&fragment.total.to_be_bytes());
        }
        out.extend_from_slice(self.payload);
        Ok(out)
    }
}

/// Maps a QUIC application connection close code to the error code the caller
/// reports, as specified by the error table.
pub fn close_code_error_code(code: u32) -> Option<ErrorCode> {
    match code {
        CLOSE_NO_ERROR => None,
        CLOSE_PEER_UNKNOWN => Some(ErrorCode::PeerUnreachable),
        CLOSE_DUPLICATE_CONNECTION => Some(ErrorCode::Cancelled),
        CLOSE_PROTOCOL_VIOLATION => Some(ErrorCode::InvalidRequest),
        CLOSE_TOO_MANY_STREAMS => Some(ErrorCode::ResourceLimit),
        CLOSE_IDENTITY_MISMATCH => Some(ErrorCode::TlsInvalid),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_header_known_answers() {
        let cases = [
            (StreamHeader::TcpConnect { port: 5432 }, "011538", 3),
            (StreamHeader::UdpAssoc { port: 53 }, "030035", 3),
            (
                StreamHeader::Ping {
                    nonce: [0, 1, 2, 3, 4, 5, 6, 7],
                },
                "020001020304050607",
                9,
            ),
            (StreamHeader::ReservedL3, "10", 1),
        ];
        for (header, hex, len) in cases {
            let bytes = header.encode();
            assert_eq!(hex::encode(&bytes), hex);
            assert_eq!(bytes.len(), len);
            assert_eq!(StreamHeader::decode_exact(&bytes).unwrap(), header);
            let (decoded, used) = StreamHeader::decode(&bytes).unwrap();
            assert_eq!(decoded, header);
            assert_eq!(used, len);
        }
    }

    #[test]
    fn stream_header_rejects_unknown_types_and_bad_lengths() {
        assert_eq!(
            StreamHeader::decode(&[0x08]).unwrap_err(),
            CodecError::UnknownType(0x08)
        );
        assert_eq!(
            StreamHeader::decode(&[0x11, 0, 0]).unwrap_err(),
            CodecError::UnknownType(0x11)
        );
        assert!(matches!(
            StreamHeader::decode(&[0x01, 0x15]).unwrap_err(),
            CodecError::Truncated { need: 2, have: 1 }
        ));
        assert!(matches!(
            StreamHeader::decode(&[0x01, 0x00, 0x00]).unwrap_err(),
            CodecError::InvalidPort
        ));
        // A PING header with extra bytes is malformed.
        let mut ping = vec![0x02];
        ping.extend_from_slice(&[0u8; 9]);
        assert_eq!(
            StreamHeader::decode_exact(&ping).unwrap_err(),
            CodecError::TrailingBytes(1)
        );
    }

    #[test]
    fn routed_stream_headers_carry_a_port_and_a_bounded_target() {
        let ip = StreamHeader::TcpConnectVia {
            port: 5432,
            target: ViaTarget::parse_text("10.20.0.5").unwrap(),
        };
        let bytes = ip.encode();
        assert_eq!(
            hex::encode(&bytes),
            "0415380931302e32302e302e35",
            "type, port, length, then the address text"
        );
        assert_eq!(StreamHeader::decode_exact(&bytes).unwrap(), ip);
        assert_eq!(ip.wire_len(), bytes.len());

        let host = StreamHeader::UdpAssocVia {
            port: 53,
            target: ViaTarget::parse_text("Db.Corp.Internal").unwrap(),
        };
        let bytes = host.encode();
        assert_eq!(&bytes[..4], &[0x05, 0x00, 0x35, 16]);
        assert_eq!(
            StreamHeader::decode_exact(&bytes).unwrap(),
            StreamHeader::UdpAssocVia {
                port: 53,
                target: ViaTarget::parse_text("db.corp.internal").unwrap(),
            }
        );

        // A zero length or malformed target is a malformed header, not an unknown
        // type, so the peer is told the header was wrong.
        assert!(matches!(
            StreamHeader::decode(&[0x04, 0x15, 0x38, 0x00]).unwrap_err(),
            CodecError::Invalid(_)
        ));
        assert!(matches!(
            StreamHeader::decode(&[0x04, 0x15, 0x38, 0x03, b'a', b'*', b'b']).unwrap_err(),
            CodecError::Invalid(_)
        ));
        // The wire form is canonical: an upper-case host name decodes to a
        // different byte string on re-encode, so it is a malformed header.
        let non_canonical = [0x05, 0x00, 0x35, 0x02, b'T', b'T'];
        assert!(StreamHeader::decode_exact(&non_canonical).is_err());
        assert!(ViaTarget::parse_wire(b"TT").is_err());
        assert!(ViaTarget::parse_wire(b"tt").is_ok());
        // A target longer than the header allows is a length error.
        let mut too_long = vec![0x04, 0x15, 0x38, 0xff];
        too_long.extend_from_slice(&[b'a'; 255]);
        assert!(StreamHeader::decode(&too_long).is_err());
    }

    #[test]
    fn status_bytes_have_the_documented_meaning() {
        for (status, byte, code) in [
            (StreamStatus::Success, 0u8, None),
            (StreamStatus::PolicyDenied, 1, Some(ErrorCode::PolicyDenied)),
            (
                StreamStatus::PortNotPublished,
                2,
                Some(ErrorCode::PortNotPublished),
            ),
            (
                StreamStatus::TargetUnreachable,
                3,
                Some(ErrorCode::PeerUnreachable),
            ),
            (StreamStatus::Unsupported, 4, Some(ErrorCode::Unsupported)),
        ] {
            assert_eq!(status.as_byte(), byte);
            assert_eq!(StreamStatus::from_byte(byte), status);
            assert_eq!(StreamStatus::from_known_byte(byte), Some(status));
            assert_eq!(status.error_code(), code);
            assert_eq!(decode_status(&encode_status(status)).unwrap(), status);
        }
        // 5..255 are accepted and treated as unsupported.
        for raw in [5u8, 42, 255] {
            assert_eq!(StreamStatus::from_byte(raw), StreamStatus::Unsupported);
            assert_eq!(StreamStatus::from_known_byte(raw), None);
        }
        assert!(decode_status(&[]).is_err());
        assert!(decode_status(&[0, 0]).is_err());
    }

    #[test]
    fn udp_assoc_reply_known_answers() {
        let accepted = UdpAssocReply::Accepted { flow_id: 7 };
        assert_eq!(hex::encode(accepted.encode().unwrap()), "0007");
        assert_eq!(UdpAssocReply::decode(&[0, 7]).unwrap(), accepted);
        let big = UdpAssocReply::Accepted { flow_id: 1000 };
        assert_eq!(hex::encode(big.encode().unwrap()), "0043e8");
        assert_eq!(UdpAssocReply::decode(&[0, 0x43, 0xe8]).unwrap(), big);
        let refused = UdpAssocReply::Refused {
            status: StreamStatus::PolicyDenied,
        };
        assert_eq!(refused.encode().unwrap(), vec![1]);
        assert_eq!(UdpAssocReply::decode(&[1]).unwrap(), refused);
        assert!(UdpAssocReply::decode(&[1, 0]).is_err());
        assert!(UdpAssocReply::decode(&[0]).is_err());
        assert!(UdpAssocReply::decode(&[0, 7, 9]).is_err());
        assert!(UdpAssocReply::Refused {
            status: StreamStatus::Success
        }
        .encode()
        .is_err());
    }

    #[test]
    fn udp_datagram_known_answer_and_limits() {
        let whole = UdpDatagram {
            flow_id: 0,
            to_initiator: false,
            fragment: None,
            payload: &[0xde, 0xad],
        };
        assert_eq!(hex::encode(whole.encode().unwrap()), "d000dead");
        let fragment = UdpDatagram {
            flow_id: 200,
            to_initiator: true,
            fragment: Some(UdpFragment {
                packet: 9,
                offset: 3,
                total: 7,
            }),
            payload: &[0x01, 0x02],
        };
        assert_eq!(
            hex::encode(fragment.encode().unwrap()),
            "d340c80000000000000009000300070102"
        );
        assert_eq!(
            UdpDatagram::decode(&fragment.encode().unwrap()).unwrap(),
            fragment
        );
        assert!(UdpDatagram::decode(&[0, 0xde, 0xad]).is_err());
        assert!(UdpDatagram::decode(&[0xd0, 0]).unwrap().payload.is_empty());
        let big = vec![0u8; MAX_UDP_PAYLOAD + 1];
        assert!((UdpDatagram {
            payload: &big,
            ..whole
        })
        .encode()
        .is_err());
        assert!((UdpDatagram {
            payload: &[1, 2, 3, 4, 5],
            ..fragment
        })
        .encode()
        .is_err());
    }

    #[test]
    fn close_codes_map_to_error_codes() {
        for (code, expected) in [
            (CLOSE_NO_ERROR, None),
            (CLOSE_PEER_UNKNOWN, Some(ErrorCode::PeerUnreachable)),
            (CLOSE_DUPLICATE_CONNECTION, Some(ErrorCode::Cancelled)),
            (CLOSE_PROTOCOL_VIOLATION, Some(ErrorCode::InvalidRequest)),
            (CLOSE_TOO_MANY_STREAMS, Some(ErrorCode::ResourceLimit)),
            (CLOSE_IDENTITY_MISMATCH, Some(ErrorCode::TlsInvalid)),
            (0x99, None),
        ] {
            assert_eq!(close_code_error_code(code), expected, "code {code}");
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn icmp_echo_via_header_request_and_reply_roundtrip_and_bounds() {
        let target = ViaTarget::parse_text("203.0.113.9").unwrap();
        let header = StreamHeader::IcmpEchoVia {
            target: target.clone(),
        };
        let encoded_hdr = header.encode();
        assert_eq!(encoded_hdr.len(), header.wire_len());
        assert_eq!(encoded_hdr[0], STREAM_ICMP_ECHO_VIA);
        assert_eq!(StreamHeader::decode_exact(&encoded_hdr).unwrap(), header);

        let request = IcmpEchoRequest {
            id: 0x1234,
            seq: 7,
            ttl: None,
            payload: vec![0xab; MAX_ICMP_ECHO_PAYLOAD],
        };
        let encoded_req = request.encode().unwrap();
        assert_eq!(encoded_req.len(), MAX_ICMP_ECHO_REQUEST_LEN);
        assert_eq!(IcmpEchoRequest::decode(&encoded_req).unwrap(), request);

        let ttl_req = IcmpEchoRequest {
            id: 0x5678,
            seq: 3,
            ttl: Some(4),
            payload: b"trace".to_vec(),
        };
        let encoded_ttl = ttl_req.encode().unwrap();
        assert_eq!(IcmpEchoRequest::decode(&encoded_ttl).unwrap(), ttl_req);
        assert!(IcmpEchoRequest {
            id: 1,
            seq: 1,
            ttl: Some(0),
            payload: Vec::new(),
        }
        .encode()
        .is_err());

        // Oversized payload is rejected on both encode and decode.
        let too_big = IcmpEchoRequest {
            id: 1,
            seq: 2,
            ttl: None,
            payload: vec![0; MAX_ICMP_ECHO_PAYLOAD + 1],
        };
        assert!(too_big.encode().is_err());
        let mut bad_req = vec![0, 1, 0, 2, 0, 0x04, 0x01];
        bad_req.extend(std::iter::repeat_n(0u8, MAX_ICMP_ECHO_PAYLOAD + 1));
        assert!(IcmpEchoRequest::decode(&bad_req).is_err());
        let mut trailing = encoded_req.clone();
        trailing.push(0);
        assert!(IcmpEchoRequest::decode(&trailing).is_err());

        // Reply, TimeExceeded, and refusal checks.
        let reply = IcmpEchoReply::Reply {
            rtt_us: 12_345,
            payload: b"hello".to_vec(),
        };
        let encoded_rep = reply.encode().unwrap();
        assert_eq!(IcmpEchoReply::decode(&encoded_rep).unwrap(), reply);

        let hop_reply = IcmpEchoReply::TimeExceeded {
            hop: std::net::Ipv4Addr::new(198, 51, 100, 2),
            rtt_us: 8_500,
        };
        let encoded_hop = hop_reply.encode().unwrap();
        assert_eq!(encoded_hop.len(), 9);
        assert_eq!(IcmpEchoReply::decode(&encoded_hop).unwrap(), hop_reply);
        assert!(IcmpEchoReply::decode(&encoded_hop[..8]).is_err());
        let mut hop_trailing = encoded_hop.clone();
        hop_trailing.push(0);
        assert!(IcmpEchoReply::decode(&hop_trailing).is_err());

        let refused = IcmpEchoReply::Refused {
            status: StreamStatus::PolicyDenied,
        };
        assert_eq!(refused.encode().unwrap(), vec![1]);
        assert_eq!(IcmpEchoReply::decode(&[1]).unwrap(), refused);
        assert!(IcmpEchoReply::decode(&[1, 0]).is_err());
        assert!(IcmpEchoReply::decode(&[0]).is_err());
        assert!(IcmpEchoReply::Refused {
            status: StreamStatus::Success
        }
        .encode()
        .is_err());
        assert!(StreamStatus::from_known_byte(ICMP_ECHO_REPLY_TIME_EXCEEDED).is_none());
        assert!(IcmpEchoReply::decode(&[ICMP_ECHO_REPLY_TIME_EXCEEDED]).is_err());
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_lookup_header_has_its_fixed_shape_and_bounded_names() {
        let header = StreamHeader::Lookup {
            record: LOOKUP_TYPE_A,
            name: LookupName::parse("example.com").unwrap(),
        };
        let encoded = header.encode();
        assert_eq!(encoded, b"\x07\x00\x01\x0bexample.com");
        assert_eq!(encoded.len(), header.wire_len());
        assert_eq!(StreamHeader::decode_exact(&encoded).unwrap(), header);
        // A later record type is another question, not a malformed one.
        let later = b"\x07\x00\x1c\x0bexample.com";
        assert!(StreamHeader::decode_exact(later).is_ok());

        let longest = [&"a".repeat(63)[..]; 4].join(".")[..253].to_owned();
        let header = StreamHeader::Lookup {
            record: LOOKUP_TYPE_A,
            name: LookupName::parse(&longest).unwrap(),
        };
        assert!(header.wire_len() <= MAX_STREAM_HEADER_LEN);
        for name in [
            format!("{longest}a"),
            format!("{}.com", "a".repeat(64)),
            String::new(),
            String::from("example.com."),
            String::from(".example.com"),
            String::from("a..b"),
            String::from("Example.com"),
            String::from("a b.com"),
            String::from("a%eth0.com"),
            String::from("a\0.com"),
        ] {
            assert_eq!(LookupName::parse(&name), None, "{name:?}");
            let mut raw = vec![STREAM_LOOKUP, 0, 1, name.len() as u8];
            raw.extend_from_slice(name.as_bytes());
            assert!(StreamHeader::decode_exact(&raw).is_err(), "{name:?}");
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn only_names_the_public_dns_can_know_are_public() {
        let public = |name: &str| LookupName::parse(name).unwrap().is_public();
        for name in ["example.com", "my_bucket.example.com", "xn--p1ai.xn--p1ai"] {
            assert!(public(name), "{name}");
        }
        for name in [
            "nas",
            "printer.local",
            "db.corp.internal",
            "app.localhost",
            "10.1.2.3",
            "127.1",
            "0x7f.0x1",
        ] {
            assert!(!public(name), "{name}");
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn a_lookup_reply_has_its_fixed_shape_and_bounds() {
        let address = std::net::Ipv4Addr::new(192, 0, 2, 7);
        for (reply, wire) in [
            (LookupReply::Found(vec![address]), &[0, 0, 192, 0, 2, 7][..]),
            (LookupReply::Found(Vec::new()), &[0, 0]),
            (LookupReply::NoSuchName, &[0, 3]),
            (
                LookupReply::Refused {
                    status: StreamStatus::Unsupported,
                },
                &[4],
            ),
        ] {
            assert_eq!(reply.encode().unwrap(), wire);
            assert_eq!(LookupReply::decode(wire).unwrap(), reply);
        }
        let most = LookupReply::Found(vec![address; MAX_LOOKUP_ADDRESSES]);
        assert_eq!(most.encode().unwrap().len(), MAX_LOOKUP_REPLY_LEN);
        assert!(LookupReply::Found(vec![address; MAX_LOOKUP_ADDRESSES + 1])
            .encode()
            .is_err());
        assert!(LookupReply::decode(&[0; MAX_LOOKUP_REPLY_LEN + 4]).is_err());
        for wire in [
            &[][..],
            &[0],
            &[0, 2],
            &[0, 0, 1, 2, 3],
            &[0, 3, 1],
            &[1, 0],
        ] {
            assert!(LookupReply::decode(wire).is_err(), "{wire:?}");
        }
    }
}
