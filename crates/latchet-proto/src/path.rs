//! The path layer: UDP demultiplexing and the three signed control messages.
//!
//! The path layer sits under QUIC. It carries opaque QUIC packets and its own
//! small signed messages; every field it exchanges is public (keys, timestamps,
//! addresses). Signatures cover exactly the bytes that precede the signature
//! field, including the leading type byte.

use crate::codec::{CodecError, Reader, Writer};
use crate::identity::NodeId;
use crate::ip::EndpointAddr;
use crate::limits::{MAX_PATH_CANDIDATES, MAX_PATH_MESSAGE};
use crate::netmap::EndpointKind;

/// Path control message: PING.
pub const PATH_PING: u8 = 0x01;
/// Path control message: PONG.
pub const PATH_PONG: u8 = 0x02;
/// Path control message: CALLME.
pub const PATH_CALLME: u8 = 0x03;

/// Length of a path transaction id, in bytes.
pub const TX_ID_LEN: usize = 12;
/// Length of an ed25519 signature, in bytes.
pub const SIGNATURE_LEN: usize = 64;
/// First byte value at which a UDP payload is a QUIC packet, not a path message.
pub const QUIC_FIRST_BYTE_MIN: u8 = 0x40;

/// Kind byte of a host candidate.
pub const CANDIDATE_KIND_HOST: u8 = 0x01;
/// Kind byte of a reflexive candidate.
pub const CANDIDATE_KIND_REFLEXIVE: u8 = 0x02;
/// Kind byte of a manual candidate.
pub const CANDIDATE_KIND_MANUAL: u8 = 0x03;
/// Kind byte of a host candidate reached over IPv6.
///
/// The IPv4 kind bytes carry a four-byte address; the IPv6 ones carry a
/// sixteen-byte address.
pub const CANDIDATE_KIND_HOST_IPV6: u8 = 0x04;
/// Kind byte of a reflexive candidate reached over IPv6.
pub const CANDIDATE_KIND_REFLEXIVE_IPV6: u8 = 0x05;
/// Kind byte of a manual candidate reached over IPv6.
pub const CANDIDATE_KIND_MANUAL_IPV6: u8 = 0x06;

/// What a UDP datagram carries, decided by its first byte alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramClass {
    /// A QUIC packet for the peer the source address maps to.
    Quic,
    /// A path PING.
    Ping,
    /// A path PONG.
    Pong,
    /// A path CALLME.
    Callme,
    /// A reserved path control type; dropped.
    ReservedPathControl,
    /// A relay message; accepted only from a known relay address.
    Relay,
    /// Anything else; dropped.
    Unknown,
}

/// Classifies a datagram by its first byte.
pub fn classify(first_byte: u8) -> DatagramClass {
    match first_byte {
        0x40..=0xff => DatagramClass::Quic,
        0x01 => DatagramClass::Ping,
        0x02 => DatagramClass::Pong,
        0x03 => DatagramClass::Callme,
        0x04..=0x0f => DatagramClass::ReservedPathControl,
        0x20..=0x2f => DatagramClass::Relay,
        _ => DatagramClass::Unknown,
    }
}

/// The wire byte of an endpoint kind used in a CALLME candidate.
pub const fn endpoint_kind_byte(kind: EndpointKind) -> u8 {
    match kind {
        EndpointKind::Host => CANDIDATE_KIND_HOST,
        EndpointKind::Reflexive => CANDIDATE_KIND_REFLEXIVE,
        EndpointKind::Manual => CANDIDATE_KIND_MANUAL,
    }
}

/// The wire byte of an IPv6 endpoint kind used in a CALLME candidate.
pub const fn endpoint_kind_v6_byte(kind: EndpointKind) -> u8 {
    match kind {
        EndpointKind::Host => CANDIDATE_KIND_HOST_IPV6,
        EndpointKind::Reflexive => CANDIDATE_KIND_REFLEXIVE_IPV6,
        EndpointKind::Manual => CANDIDATE_KIND_MANUAL_IPV6,
    }
}

/// Parses a candidate kind byte.
pub const fn endpoint_kind_from_byte(byte: u8) -> Option<EndpointKind> {
    match byte {
        CANDIDATE_KIND_HOST => Some(EndpointKind::Host),
        CANDIDATE_KIND_REFLEXIVE => Some(EndpointKind::Reflexive),
        CANDIDATE_KIND_MANUAL => Some(EndpointKind::Manual),
        _ => None,
    }
}

/// Parses an IPv6 candidate kind byte.
pub const fn endpoint_kind_from_v6_byte(byte: u8) -> Option<EndpointKind> {
    match byte {
        CANDIDATE_KIND_HOST_IPV6 => Some(EndpointKind::Host),
        CANDIDATE_KIND_REFLEXIVE_IPV6 => Some(EndpointKind::Reflexive),
        CANDIDATE_KIND_MANUAL_IPV6 => Some(EndpointKind::Manual),
        _ => None,
    }
}

/// Wire length of one CALLME candidate, including its kind byte.
fn candidate_wire_len(addr: EndpointAddr) -> usize {
    match addr.ip() {
        std::net::IpAddr::V4(_) => 1 + 4 + 2,
        std::net::IpAddr::V6(_) => 1 + 16 + 2,
    }
}

/// A path PING.
///
/// The sender asks whether the recipient can hear it at a given address and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ping {
    /// Random transaction id, echoed by the PONG.
    pub tx_id: [u8; TX_ID_LEN],
    /// Sender.
    pub from: NodeId,
    /// Recipient.
    pub to: NodeId,
    /// UNIX seconds when the message was created.
    pub ts: u64,
    /// Destination address the sender is probing.
    pub target_addr: EndpointAddr,
    /// Sender signature over the preceding bytes.
    pub sig: [u8; SIGNATURE_LEN],
}

impl Ping {
    /// Exact wire length when the target is IPv4.
    pub const WIRE_LEN: usize = 156;
    /// Exact wire length when the target is IPv6.
    pub const WIRE_LEN_IPV6: usize = 168;

    /// Builds a PING with a zero signature; fill [Ping::sig] after signing.
    pub fn new(
        tx_id: [u8; TX_ID_LEN],
        from: NodeId,
        to: NodeId,
        ts: u64,
        target_addr: EndpointAddr,
    ) -> Self {
        Self {
            tx_id,
            from,
            to,
            ts,
            target_addr,
            sig: [0u8; SIGNATURE_LEN],
        }
    }

    /// The bytes the sender signs: everything before the signature field.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_type(PATH_PING);
        w.bytes(&self.tx_id);
        w.bytes(self.from.as_bytes());
        w.bytes(self.to.as_bytes());
        w.u64_be(self.ts);
        w.endpoint_addr(self.target_addr);
        w.finish()
    }

    /// Encodes the complete message.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.signing_bytes();
        bytes.extend_from_slice(&self.sig);
        bytes
    }

    /// Decodes a complete PING, whose wire length depends on the target family.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PATH_PING {
            return Err(CodecError::Invalid("not a PING message"));
        }
        let tx_id = r.array::<TX_ID_LEN>()?;
        let from = NodeId::from_slice(r.take(32)?).map_err(|_| CodecError::Invalid("bad key"))?;
        let to = NodeId::from_slice(r.take(32)?).map_err(|_| CodecError::Invalid("bad key"))?;
        let ts = r.u64_be()?;
        let target_addr = r.endpoint_addr()?;
        if target_addr.is_unspecified() {
            return Err(CodecError::Invalid("unspecified PING target"));
        }
        let sig = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok(Self {
            tx_id,
            from,
            to,
            ts,
            target_addr,
            sig,
        })
    }
}

/// A path PONG: the answer to a PING, carrying the observed source address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pong {
    /// Transaction id copied from the PING.
    pub tx_id: [u8; TX_ID_LEN],
    /// Sender of the PONG.
    pub from: NodeId,
    /// Recipient of the PONG.
    pub to: NodeId,
    /// The source address the PONG sender saw for the PING.
    pub observed_addr: EndpointAddr,
    /// Sender signature over the preceding bytes.
    pub sig: [u8; SIGNATURE_LEN],
}

impl Pong {
    /// Exact wire length when the observed address is IPv4.
    pub const WIRE_LEN: usize = 148;
    /// Exact wire length when the observed address is IPv6.
    pub const WIRE_LEN_IPV6: usize = 160;

    /// Exact wire length for this message.
    pub fn wire_len(&self) -> usize {
        match self.observed_addr.ip() {
            std::net::IpAddr::V4(_) => Self::WIRE_LEN,
            std::net::IpAddr::V6(_) => Self::WIRE_LEN_IPV6,
        }
    }

    /// Builds a PONG with a zero signature; fill [Pong::sig] after signing.
    pub fn new(
        tx_id: [u8; TX_ID_LEN],
        from: NodeId,
        to: NodeId,
        observed_addr: EndpointAddr,
    ) -> Self {
        Self {
            tx_id,
            from,
            to,
            observed_addr,
            sig: [0u8; SIGNATURE_LEN],
        }
    }

    /// The bytes the sender signs: everything before the signature field.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_type(PATH_PONG);
        w.bytes(&self.tx_id);
        w.bytes(self.from.as_bytes());
        w.bytes(self.to.as_bytes());
        w.endpoint_addr(self.observed_addr);
        w.finish()
    }

    /// Encodes the complete message.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.signing_bytes();
        bytes.extend_from_slice(&self.sig);
        bytes
    }

    /// Decodes a complete PONG.
    ///
    /// The length depends on the address family of the observed address, so the
    /// fields are read in order and trailing bytes are rejected afterwards.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PATH_PONG {
            return Err(CodecError::Invalid("not a PONG message"));
        }
        let tx_id = r.array::<TX_ID_LEN>()?;
        let from = NodeId::from_slice(r.take(32)?).map_err(|_| CodecError::Invalid("bad key"))?;
        let to = NodeId::from_slice(r.take(32)?).map_err(|_| CodecError::Invalid("bad key"))?;
        let observed_addr = r.endpoint_addr()?;
        let sig = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok(Self {
            tx_id,
            from,
            to,
            observed_addr,
            sig,
        })
    }
}

/// One address inside a CALLME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Where the address came from.
    pub kind: EndpointKind,
    /// The address.
    pub addr: EndpointAddr,
}

/// A path CALLME: "try to reach me at these addresses".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callme {
    /// Sender.
    pub from: NodeId,
    /// Recipient.
    pub to: NodeId,
    /// UNIX seconds when the message was created.
    pub ts: u64,
    /// Between 1 and 16 unique candidates.
    pub candidates: Vec<Candidate>,
    /// Sender signature over the preceding bytes.
    pub sig: [u8; SIGNATURE_LEN],
}

impl Callme {
    /// Length of the message including the signature but excluding candidates.
    pub const BASE_LEN: usize = 138;

    /// Builds a CALLME with a zero signature; fill [Callme::sig] after signing.
    pub fn new(from: NodeId, to: NodeId, ts: u64, candidates: Vec<Candidate>) -> Self {
        Self {
            from,
            to,
            ts,
            candidates,
            sig: [0u8; SIGNATURE_LEN],
        }
    }

    /// Exact wire length for this candidate list.
    pub fn wire_len(&self) -> usize {
        Self::BASE_LEN
            + self
                .candidates
                .iter()
                .map(|candidate| candidate_wire_len(candidate.addr))
                .sum::<usize>()
    }

    /// Rejects an unusable candidate list.
    fn validate(&self) -> Result<(), CodecError> {
        if self.candidates.is_empty() || self.candidates.len() > MAX_PATH_CANDIDATES {
            return Err(CodecError::Invalid("CALLME needs 1 to 16 candidates"));
        }
        for (index, candidate) in self.candidates.iter().enumerate() {
            if self.candidates[..index]
                .iter()
                .any(|other| other.addr == candidate.addr)
            {
                return Err(CodecError::Invalid("duplicate CALLME candidate"));
            }
        }
        Ok(())
    }

    /// The bytes the sender signs: everything before the signature field.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CodecError> {
        self.validate()?;
        let mut w = Writer::with_type(PATH_CALLME);
        w.bytes(self.from.as_bytes());
        w.bytes(self.to.as_bytes());
        w.u64_be(self.ts);
        w.u8(self.candidates.len() as u8);
        for candidate in &self.candidates {
            match candidate.addr.ip() {
                std::net::IpAddr::V4(ip) => {
                    w.u8(endpoint_kind_byte(candidate.kind));
                    w.bytes(&ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    w.u8(endpoint_kind_v6_byte(candidate.kind));
                    w.bytes(&ip.octets());
                }
            }
            w.u16_be(candidate.addr.port());
        }
        Ok(w.finish())
    }

    /// Encodes the complete message.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut bytes = self.signing_bytes()?;
        bytes.extend_from_slice(&self.sig);
        Ok(bytes)
    }

    /// Decodes a complete CALLME message.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PATH_CALLME {
            return Err(CodecError::Invalid("not a CALLME message"));
        }
        let from = NodeId::from_slice(r.take(32)?).map_err(|_| CodecError::Invalid("bad key"))?;
        let to = NodeId::from_slice(r.take(32)?).map_err(|_| CodecError::Invalid("bad key"))?;
        let ts = r.u64_be()?;
        let count = r.u8()? as usize;
        if !(1..=MAX_PATH_CANDIDATES).contains(&count) {
            return Err(CodecError::Invalid("CALLME candidate count out of range"));
        }
        let mut candidates = Vec::with_capacity(count);
        for _ in 0..count {
            let kind_byte = r.u8()?;
            let (kind, addr) = if let Some(kind) = endpoint_kind_from_byte(kind_byte) {
                let ip = std::net::Ipv4Addr::from(r.array::<4>()?);
                let port = r.u16_be()?;
                let addr = EndpointAddr::try_new(ip, port).ok_or(CodecError::InvalidPort)?;
                (kind, addr)
            } else if let Some(kind) = endpoint_kind_from_v6_byte(kind_byte) {
                let ip = std::net::Ipv6Addr::from(r.array::<16>()?);
                let port = r.u16_be()?;
                let addr = EndpointAddr::from_ip(std::net::IpAddr::V6(ip), port)
                    .ok_or(CodecError::InvalidPort)?;
                (kind, addr)
            } else {
                return Err(CodecError::Invalid("unknown CALLME candidate kind"));
            };
            if candidates.iter().any(|c: &Candidate| c.addr == addr) {
                return Err(CodecError::Invalid("duplicate CALLME candidate"));
            }
            candidates.push(Candidate { kind, addr });
        }
        let sig = r.array::<SIGNATURE_LEN>()?;
        r.finish()?;
        Ok(Self {
            from,
            to,
            ts,
            candidates,
            sig,
        })
    }
}

/// A path control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathMessage {
    /// A PING.
    Ping(Ping),
    /// A PONG.
    Pong(Pong),
    /// A CALLME.
    Callme(Callme),
}

impl PathMessage {
    /// The message type byte.
    pub const fn message_type(&self) -> u8 {
        match self {
            PathMessage::Ping(_) => PATH_PING,
            PathMessage::Pong(_) => PATH_PONG,
            PathMessage::Callme(_) => PATH_CALLME,
        }
    }

    /// The bytes covered by the signature.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            PathMessage::Ping(ping) => Ok(ping.signing_bytes()),
            PathMessage::Pong(pong) => Ok(pong.signing_bytes()),
            PathMessage::Callme(callme) => callme.signing_bytes(),
        }
    }

    /// Encodes the complete message.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            PathMessage::Ping(ping) => Ok(ping.encode()),
            PathMessage::Pong(pong) => Ok(pong.encode()),
            PathMessage::Callme(callme) => callme.encode(),
        }
    }

    /// Decodes a complete message, dispatching on the type byte.
    ///
    /// A message longer than the path message limit is rejected before its type
    /// is inspected; a message whose length does not match its type is rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_PATH_MESSAGE {
            return Err(CodecError::LimitExceeded {
                limit: MAX_PATH_MESSAGE,
                actual: bytes.len(),
            });
        }
        match bytes.first().copied() {
            Some(PATH_PING) => Ping::decode(bytes).map(PathMessage::Ping),
            Some(PATH_PONG) => Pong::decode(bytes).map(PathMessage::Pong),
            Some(PATH_CALLME) => Callme::decode(bytes).map(PathMessage::Callme),
            Some(other) => Err(CodecError::UnknownType(other)),
            None => Err(CodecError::Truncated { need: 1, have: 0 }),
        }
    }

    /// The signature carried by the message.
    pub fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        match self {
            PathMessage::Ping(ping) => &ping.sig,
            PathMessage::Pong(pong) => &pong.sig,
            PathMessage::Callme(callme) => &callme.sig,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX_ID: [u8; TX_ID_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const TS: u64 = 1_760_000_000;

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn addr(text: &str) -> EndpointAddr {
        EndpointAddr::parse(text).unwrap()
    }

    #[test]
    fn ping_known_answers() {
        for (target, address_hex, wire_len) in [
            ("203.0.113.9:40000", "04cb0071099c40", 156),
            (
                "[2001:db8::9]:40000",
                "0620010db80000000000000000000000099c40",
                168,
            ),
        ] {
            let mut ping = Ping::new(TX_ID, key(0x11), key(0x22), TS, addr(target));
            ping.sig = [0xaa; SIGNATURE_LEN];
            let expected = format!(
                "01000102030405060708090a0b{}{}0000000068e77800{address_hex}{}",
                "11".repeat(32),
                "22".repeat(32),
                "aa".repeat(64)
            );
            let bytes = hex::decode(expected).unwrap();
            assert_eq!(bytes.len(), wire_len);
            assert_eq!(ping.encode(), bytes);
            assert_eq!(ping.signing_bytes(), bytes[..wire_len - 64]);
            assert_eq!(Ping::decode(&bytes).unwrap(), ping);
        }
    }

    #[test]
    fn pong_known_answer() {
        let mut pong = Pong::new(TX_ID, key(0x11), key(0x22), addr("203.0.113.9:40000"));
        pong.sig = [0xaa; SIGNATURE_LEN];
        let expected = "02000102030405060708090a0b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222204cb0071099c40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(hex::encode(pong.encode()), expected);
        assert_eq!(pong.signing_bytes().len(), 84);
        assert_eq!(Pong::decode(&hex::decode(expected).unwrap()).unwrap(), pong);
    }

    #[test]
    fn ipv6_pong_known_answer() {
        let mut pong = Pong::new(TX_ID, key(0x11), key(0x22), addr("[2001:db8::9]:40000"));
        pong.sig = [0xaa; SIGNATURE_LEN];
        let expected = format!(
            "02000102030405060708090a0b{}{}0620010db80000000000000000000000099c40{}",
            "11".repeat(32),
            "22".repeat(32),
            "aa".repeat(64)
        );
        let bytes = hex::decode(expected).unwrap();
        assert_eq!(bytes.len(), 160);
        assert_eq!(pong.encode(), bytes);
        assert_eq!(Pong::decode(&bytes).unwrap(), pong);
    }

    #[test]
    fn callme_known_answer() {
        let mut callme = Callme::new(
            key(0x11),
            key(0x22),
            TS,
            vec![
                Candidate {
                    kind: EndpointKind::Host,
                    addr: addr("198.51.100.1:7301"),
                },
                Candidate {
                    kind: EndpointKind::Reflexive,
                    addr: addr("203.0.113.9:40000"),
                },
            ],
        );
        callme.sig = [0xaa; SIGNATURE_LEN];
        let expected = "03111111111111111111111111111111111111111111111111111111111111111122222222222222222222222222222222222222222222222222222222222222220000000068e778000201c63364011c8502cb0071099c40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert_eq!(hex::encode(callme.encode().unwrap()), expected);
        assert_eq!(callme.wire_len(), 152);
        assert_eq!(callme.signing_bytes().unwrap().len(), 88);
        assert_eq!(
            Callme::decode(&hex::decode(expected).unwrap()).unwrap(),
            callme
        );
    }

    #[test]
    fn mixed_family_callme_known_answer() {
        let mut callme = Callme::new(
            key(0x11),
            key(0x22),
            TS,
            vec![
                Candidate {
                    kind: EndpointKind::Host,
                    addr: addr("198.51.100.1:7301"),
                },
                Candidate {
                    kind: EndpointKind::Reflexive,
                    addr: addr("[2001:db8::9]:40000"),
                },
            ],
        );
        callme.sig = [0xaa; SIGNATURE_LEN];
        let expected = format!(
            "03{}{}0000000068e778000201c63364011c850520010db80000000000000000000000099c40{}",
            "11".repeat(32),
            "22".repeat(32),
            "aa".repeat(64)
        );
        let bytes = hex::decode(expected).unwrap();
        assert_eq!(bytes.len(), 138 + 7 + 19);
        assert_eq!(callme.wire_len(), bytes.len());
        assert_eq!(callme.encode().unwrap(), bytes);
        assert_eq!(Callme::decode(&bytes).unwrap(), callme);
    }

    #[test]
    fn callme_rejects_bad_candidate_lists() {
        let candidate = Candidate {
            kind: EndpointKind::Host,
            addr: addr("198.51.100.1:7301"),
        };
        let duplicate = Callme::new(key(1), key(2), TS, vec![candidate, candidate]);
        assert!(matches!(
            duplicate.encode().unwrap_err(),
            CodecError::Invalid(_)
        ));

        // 0 candidates and 17 candidates are rejected.
        assert!(Callme::new(key(1), key(2), TS, vec![]).encode().is_err());
        let too_many: Vec<Candidate> = (0..17)
            .map(|i| Candidate {
                kind: EndpointKind::Host,
                addr: EndpointAddr::new(std::net::Ipv4Addr::new(198, 51, 100, 1), 1000 + i),
            })
            .collect();
        assert!(Callme::new(key(1), key(2), TS, too_many).encode().is_err());

        // A wire message with an unknown kind byte is rejected.
        let mut bytes = Callme::new(key(1), key(2), TS, vec![candidate])
            .encode()
            .unwrap();
        bytes[74] = 0x09;
        assert!(Callme::decode(&bytes).is_err());

        // A wire message whose count does not match its length is rejected.
        let mut bytes = Callme::new(key(1), key(2), TS, vec![candidate])
            .encode()
            .unwrap();
        bytes[73] = 2;
        assert!(Callme::decode(&bytes).is_err());
    }

    #[test]
    fn wrong_lengths_and_types_are_rejected() {
        let ping = Ping::new(TX_ID, key(1), key(2), TS, addr("203.0.113.9:40000")).encode();
        assert!(Ping::decode(&ping[..ping.len() - 1]).is_err());
        let mut long = ping.clone();
        long.push(0);
        assert_eq!(
            Ping::decode(&long).unwrap_err(),
            CodecError::TrailingBytes(1)
        );
        assert!(matches!(
            PathMessage::decode(&vec![0u8; MAX_PATH_MESSAGE + 1]).unwrap_err(),
            CodecError::LimitExceeded { .. }
        ));
        assert_eq!(
            PathMessage::decode(&[0x07]).unwrap_err(),
            CodecError::UnknownType(0x07)
        );
        assert_eq!(
            PathMessage::decode(&[]).unwrap_err(),
            CodecError::Truncated { need: 1, have: 0 }
        );
        // A PING type byte with a PONG length is not a valid message.
        let mut forged = ping.clone();
        forged[0] = PATH_PONG;
        assert!(PathMessage::decode(&forged).is_err());
    }

    #[test]
    fn datagram_classification_follows_the_first_byte_table() {
        assert_eq!(classify(0x40), DatagramClass::Quic);
        assert_eq!(classify(0x80), DatagramClass::Quic);
        assert_eq!(classify(0xff), DatagramClass::Quic);
        assert_eq!(classify(0x01), DatagramClass::Ping);
        assert_eq!(classify(0x02), DatagramClass::Pong);
        assert_eq!(classify(0x03), DatagramClass::Callme);
        for byte in 0x04..=0x0f {
            assert_eq!(classify(byte), DatagramClass::ReservedPathControl);
        }
        for byte in 0x20..=0x2f {
            assert_eq!(classify(byte), DatagramClass::Relay);
        }
        for byte in [0x00, 0x10, 0x11, 0x1f, 0x30, 0x3f] {
            assert_eq!(classify(byte), DatagramClass::Unknown, "{byte}");
        }
    }

    #[test]
    fn candidate_kind_bytes_round_trip() {
        for kind in [
            EndpointKind::Host,
            EndpointKind::Reflexive,
            EndpointKind::Manual,
        ] {
            assert_eq!(
                endpoint_kind_from_byte(endpoint_kind_byte(kind)),
                Some(kind)
            );
        }
        assert_eq!(endpoint_kind_from_byte(0x00), None);
        assert_eq!(endpoint_kind_from_byte(0x04), None);
    }
}
