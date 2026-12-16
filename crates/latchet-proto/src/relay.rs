//! Relay messages: the node to relay protocol on UDP and on the TCP fallback.
//!
//! A relay forwards opaque payloads between nodes. It sees NodeIds, network ids,
//! source addresses, sizes and timing, never plaintext. Before a successful AUTH
//! a relay keeps no per-client state and answers only with messages that are not
//! larger than the request.

use crate::codec::{CodecError, Reader, Writer};
use crate::errors::ErrorCode;
use crate::identity::{NetworkId, NodeId};
use crate::ip::EndpointAddr;
use crate::limits::{
    LINK_MTU_PROBE_LEN, MAX_LINK_PROBE_LEN, MAX_MULTIHOP_SHARE, MAX_RELAY_DATAGRAM,
    MAX_RELAY_PAYLOAD, MAX_RELAY_TCP_MESSAGE, MAX_TICKET_PAYLOAD, MIN_LINK_PROBE_LEN,
    MIN_TICKET_PAYLOAD,
};
use crate::naming;
use crate::netmap::{PeerRelayTicketPayload, RelayTicketPayload};
use crate::sign::{relay_link_auth_signing_input, relay_link_ok_signing_input};

/// Relay message: HELLO, node to relay.
pub const RELAY_HELLO: u8 = 0x20;
/// Relay message: CHALLENGE, relay to node.
pub const RELAY_CHALLENGE: u8 = 0x21;
/// Relay message: AUTH, node to relay.
pub const RELAY_AUTH: u8 = 0x23;
/// Relay message: AUTH_OK, relay to node.
pub const RELAY_AUTH_OK: u8 = 0x24;
/// Relay message: AUTH_ERR, relay to node.
pub const RELAY_AUTH_ERR: u8 = 0x25;
/// Relay message: SEND, node to relay.
pub const RELAY_SEND: u8 = 0x26;
/// Relay message: RECV, relay to node.
pub const RELAY_RECV: u8 = 0x27;
/// Relay message: PEER_GONE, relay to node.
pub const RELAY_PEER_GONE: u8 = 0x28;
/// Relay message: KEEPALIVE, node to relay.
pub const RELAY_KEEPALIVE: u8 = 0x29;
/// Relay message: KEEPALIVE_ACK, relay to node.
pub const RELAY_KEEPALIVE_ACK: u8 = 0x2a;
/// Multihop SEND, from a node to its entry relay.
pub const RELAY_MULTIHOP_SEND: u8 = 0x2b;
/// Encapsulated payload, between relays.
pub const RELAY_TRANSIT: u8 = 0x2c;
/// Relay message: NAT_PROBE, node to relay.
pub const RELAY_NAT_PROBE: u8 = 0x2d;
/// Relay message: NAT_PROBE_ECHO, relay to a probe socket of the node.
pub const RELAY_NAT_PROBE_ECHO: u8 = 0x2e;
/// Inter-relay link message: LINK_HELLO, initiator to responder.
pub const RELAY_LINK_HELLO: u8 = 0x30;
/// Inter-relay link message: LINK_CHALLENGE, responder to initiator.
pub const RELAY_LINK_CHALLENGE: u8 = 0x31;
/// Inter-relay link message: LINK_AUTH, initiator to responder.
pub const RELAY_LINK_AUTH: u8 = 0x32;
/// Inter-relay link message: LINK_AUTH_OK, responder to initiator.
pub const RELAY_LINK_AUTH_OK: u8 = 0x33;
/// Inter-relay link message: LINK_PROBE, authenticated peer to peer.
pub const RELAY_LINK_PROBE: u8 = 0x34;
/// Inter-relay link message: LINK_PROBE_ACK, authenticated peer to peer.
pub const RELAY_LINK_PROBE_ACK: u8 = 0x35;

/// Relay identifiers are prefixes of their public keys.
pub type RelayWireId = [u8; 8];
/// Network identifiers on transit frames are prefixes of SHA-256 digests.
pub type RelayNetworkId = [u8; 8];
/// Most relays on a path, including entry and exit.
pub const MAX_PATH_RELAYS: u8 = 3;
/// Highest remaining hop count the entry relay can set.
pub const MAX_REMAINING_RELAY_HOPS: u8 = MAX_PATH_RELAYS - 1;
/// The transit header is replaced at each hop and does not stack.
pub const RELAY_TRANSIT_HEADER: usize = 1 + 4 + 1 + 8 + 8 + 32 + 32;
/// Maximum relay-to-relay message size, independent of the node transport limit.
pub const MAX_RELAY_TRANSIT_MESSAGE: usize = RELAY_TRANSIT_HEADER + MAX_RELAY_PAYLOAD;

/// Derives the destination identifier from the raw Ed25519 public key.
pub fn relay_wire_id(key: NodeId) -> RelayWireId {
    std::array::from_fn(|i| key.as_bytes()[i])
}

/// Hashes the raw network ID bytes for use in the transit envelope.
pub fn relay_network_id(net: NetworkId) -> RelayNetworkId {
    let digest = ring::digest::digest(&ring::digest::SHA256, net.as_bytes());
    std::array::from_fn(|i| digest.as_ref()[i])
}

/// Evaluates whether a network is eligible for a multihop entry offer whose
/// open fraction in thousandths is `share` (`0..=1000`).
pub fn multihop_eligible(
    sender_network: RelayNetworkId,
    entry: RelayWireId,
    exit: RelayWireId,
    share: u16,
) -> bool {
    if share == 0 {
        return false;
    }
    if share >= MAX_MULTIHOP_SHARE {
        return true;
    }
    let mut input = [0u8; 24];
    input[..8].copy_from_slice(&sender_network);
    input[8..16].copy_from_slice(&entry);
    input[16..24].copy_from_slice(&exit);
    let digest = ring::digest::digest(&ring::digest::SHA256, &input);
    let sample = u64::from_be_bytes(
        digest.as_ref()[..8]
            .try_into()
            .expect("SHA-256 digest is 32 bytes"),
    );
    (sample % u64::from(MAX_MULTIHOP_SHARE)) < u64::from(share)
}

/// Borrowed multihop envelopes. A node cannot supply a path tag or a source identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultihopMessage<'a> {
    /// Node to entry relay.
    Send {
        /// Intended exit relay.
        destination: RelayWireId,
        /// Destination node.
        dst: NodeId,
        /// Opaque packet.
        payload: &'a [u8],
    },
    /// Relay to relay.
    Transit {
        /// Entry-selected route label.
        path_tag: u32,
        /// Hops remaining, including the link carrying this envelope.
        remaining_hops: u8,
        /// Network derived from the sender's authenticated session.
        sender_network: RelayNetworkId,
        /// Intended exit relay.
        destination: RelayWireId,
        /// Node authenticated by the entry relay.
        src: NodeId,
        /// Destination node.
        dst: NodeId,
        /// Opaque packet.
        payload: &'a [u8],
    },
}

/// Why a relay rejected a parsed multihop envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultihopDrop {
    /// A transit frame arrived with zero remaining hops.
    HopsExhausted,
    /// The declared hop count exceeds the path limit.
    HopLimitExceeded,
    /// This relay is not the intended destination.
    Unsupported,
}

impl<'a> MultihopMessage<'a> {
    /// Decodes either wire envelope without allocating or interpreting the payload.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(bytes);
        let kind = r.u8()?;
        let limit = match kind {
            RELAY_MULTIHOP_SEND => MAX_RELAY_DATAGRAM,
            RELAY_TRANSIT => MAX_RELAY_TRANSIT_MESSAGE,
            other => return Err(CodecError::UnknownType(other)),
        };
        if bytes.len() > limit {
            return Err(CodecError::LimitExceeded {
                limit,
                actual: bytes.len(),
            });
        }
        let message = if kind == RELAY_MULTIHOP_SEND {
            Self::Send {
                destination: r.array()?,
                dst: read_node(&mut r)?,
                payload: r.rest(),
            }
        } else {
            Self::Transit {
                path_tag: r.u32_be()?,
                remaining_hops: r.u8()?,
                sender_network: r.array()?,
                destination: r.array()?,
                src: read_node(&mut r)?,
                dst: read_node(&mut r)?,
                payload: r.rest(),
            }
        };
        check_payload(match message {
            Self::Send { payload, .. } | Self::Transit { payload, .. } => payload,
        })?;
        Ok(message)
    }

    /// Encodes a multihop envelope with the same payload ceiling as SEND.
    pub fn encode(self) -> Result<Vec<u8>, CodecError> {
        let mut w;
        let payload = match self {
            Self::Send {
                destination,
                dst,
                payload,
            } => {
                w = Writer::with_type(RELAY_MULTIHOP_SEND);
                w.bytes(&destination).bytes(dst.as_bytes());
                payload
            }
            Self::Transit {
                path_tag,
                remaining_hops,
                sender_network,
                destination,
                src,
                dst,
                payload,
            } => {
                if !(1..=MAX_REMAINING_RELAY_HOPS).contains(&remaining_hops) {
                    return Err(CodecError::Invalid("remaining relay hops out of range"));
                }
                w = Writer::with_type(RELAY_TRANSIT);
                w.u32_be(path_tag)
                    .u8(remaining_hops)
                    .bytes(&sender_network)
                    .bytes(&destination)
                    .bytes(src.as_bytes())
                    .bytes(dst.as_bytes());
                payload
            }
        };
        check_payload(payload)?;
        w.bytes(payload);
        Ok(w.finish())
    }

    /// Classifies valid envelopes at a relay that does not yet forward transit traffic.
    pub fn check_destination(self, local: RelayWireId) -> Result<(), MultihopDrop> {
        let destination = match self {
            Self::Send { destination, .. } => destination,
            Self::Transit {
                destination,
                remaining_hops,
                ..
            } => match remaining_hops {
                0 => return Err(MultihopDrop::HopsExhausted),
                1..=MAX_REMAINING_RELAY_HOPS => destination,
                _ => return Err(MultihopDrop::HopLimitExceeded),
            },
        };
        if destination != local {
            return Err(MultihopDrop::Unsupported);
        }
        Ok(())
    }
}

/// A freshly generated client request nonce.
pub type Nonce = [u8; NONCE_LEN];
/// Length of a request nonce, in bytes.
pub const NONCE_LEN: usize = 16;
const HELLO_PADDING: [u8; 3] = [0; 3];
const KEEPALIVE_PADDING: [u8; 19] = [0; 19];
/// Header preceding an outgoing SEND payload.
pub const SEND_HEADER_LEN: usize = 1 + NONCE_LEN + 32;

/// Length of a cookie, in bytes.
pub const COOKIE_LEN: usize = 16;
/// Length of an ed25519 signature, in bytes.
pub const SIGNATURE_LEN: usize = 64;
/// Exact length of a HELLO message.
pub const HELLO_LEN: usize = 1 + NONCE_LEN + 32 + HELLO_PADDING.len();
/// Length of a CHALLENGE carrying an IPv4 address.
pub const CHALLENGE_LEN: usize = 1 + NONCE_LEN + COOKIE_LEN + 7;
/// Length of a CHALLENGE carrying an IPv6 address.
pub const CHALLENGE_LEN_IPV6: usize = 1 + NONCE_LEN + COOKIE_LEN + 19;
/// Shortest AUTH message: one byte of ticket payload.
pub const AUTH_MIN_LEN: usize =
    1 + NONCE_LEN + 32 + COOKIE_LEN + 2 + MIN_TICKET_PAYLOAD + 2 * SIGNATURE_LEN;
/// Longest AUTH message.
pub const AUTH_MAX_LEN: usize =
    1 + NONCE_LEN + 32 + COOKIE_LEN + 2 + MAX_TICKET_PAYLOAD + 2 * SIGNATURE_LEN;
/// Exact length of an AUTH_OK message whose observed address is IPv4.
pub const AUTH_OK_LEN: usize = 1 + NONCE_LEN + 2 + 7 + SIGNATURE_LEN;
/// Exact length of an AUTH_OK message whose observed address is IPv6.
pub const AUTH_OK_LEN_IPV6: usize = 1 + NONCE_LEN + 2 + 19 + SIGNATURE_LEN;
/// Exact length of an AUTH_ERR message.
pub const AUTH_ERR_LEN: usize = 1 + NONCE_LEN + 1;
/// Exact length of a PEER_GONE message.
pub const PEER_GONE_LEN: usize = 1 + NONCE_LEN + 32;
/// Exact length of a KEEPALIVE message.
pub const KEEPALIVE_LEN: usize = 1 + NONCE_LEN + KEEPALIVE_PADDING.len();
/// Exact length of a KEEPALIVE_ACK message whose observed address is IPv4.
pub const KEEPALIVE_ACK_LEN: usize = 1 + NONCE_LEN + 7;
/// Exact length of a KEEPALIVE_ACK message whose observed address is IPv6.
pub const KEEPALIVE_ACK_LEN_IPV6: usize = 1 + NONCE_LEN + 19;
/// Exact length of a NAT_PROBE message whose target is IPv4.
pub const NAT_PROBE_LEN: usize = 1 + NONCE_LEN + 2 + 7;
/// Exact length of a NAT_PROBE message whose target is IPv6.
pub const NAT_PROBE_LEN_IPV6: usize = 1 + NONCE_LEN + 2 + 19;
/// Exact length of a NAT_PROBE_ECHO message.
pub const NAT_PROBE_ECHO_LEN: usize = 1 + NONCE_LEN + 2;
/// Longest delay a NAT_PROBE may ask for, in seconds.
pub const MAX_NAT_PROBE_DELAY_SECS: u16 = 300;
/// Exact length of an inter-relay `LINK_HELLO` message.
pub const LINK_HELLO_LEN: usize = 1 + NONCE_LEN + 32 + 32;
/// Length of an inter-relay `LINK_CHALLENGE` carrying an IPv4 address.
pub const LINK_CHALLENGE_LEN: usize = 1 + NONCE_LEN + COOKIE_LEN + 7;
/// Length of an inter-relay `LINK_CHALLENGE` carrying an IPv6 address.
pub const LINK_CHALLENGE_LEN_IPV6: usize = 1 + NONCE_LEN + COOKIE_LEN + 19;
/// Exact length of an inter-relay `LINK_AUTH` message.
pub const LINK_AUTH_LEN: usize = 1 + NONCE_LEN + 32 + 32 + COOKIE_LEN + SIGNATURE_LEN;
/// Length of an inter-relay `LINK_AUTH_OK` carrying an IPv4 address.
pub const LINK_AUTH_OK_LEN: usize = 1 + NONCE_LEN + 7 + SIGNATURE_LEN;
/// Length of an inter-relay `LINK_AUTH_OK` carrying an IPv6 address.
pub const LINK_AUTH_OK_LEN_IPV6: usize = 1 + NONCE_LEN + 19 + SIGNATURE_LEN;
/// Fixed header length before zero padding in `LINK_PROBE`.
pub const LINK_PROBE_HEADER_LEN: usize = 1 + 8 + 8;
/// Fixed header length before zero padding in `LINK_PROBE_ACK`.
pub const LINK_PROBE_ACK_HEADER_LEN: usize = 1 + 8 + 8 + 8;
// The delayed answer is never larger than the request that caused it.
const _: () = assert!(NAT_PROBE_ECHO_LEN <= NAT_PROBE_LEN);
// Pre-auth inter-relay replies never exceed the requests that caused them.
const _: () = assert!(LINK_CHALLENGE_LEN_IPV6 <= LINK_HELLO_LEN);
const _: () = assert!(LINK_AUTH_OK_LEN_IPV6 <= LINK_AUTH_LEN);
const _: () = assert!(LINK_PROBE_ACK_HEADER_LEN <= MIN_LINK_PROBE_LEN);

/// Default keepalive interval the relay announces, in seconds.
pub const DEFAULT_KEEPALIVE_SECS: u16 = 5;
/// Smallest keepalive interval a relay may announce, in seconds.
pub const MIN_KEEPALIVE_SECS: u16 = 1;
/// Largest keepalive interval a relay may announce, in seconds.
pub const MAX_KEEPALIVE_SECS: u16 = 60;
/// Cookie validity window, in seconds (two time slices).
pub const COOKIE_LIFETIME_SECS: u64 = 60;
/// Cookie time slice, in seconds.
pub const COOKIE_TIME_SLICE_SECS: u64 = 30;

/// The signature context of relay authentication, as a byte slice.
pub const AUTH_CONTEXT: &[u8] = naming::RELAY_AUTH_CONTEXT;

/// Why a relay authentication attempt was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthErrCode {
    /// The cookie is missing, malformed or outside the accepted time slices.
    BadCookie,
    /// The ticket signature is invalid or the payload is malformed.
    TicketInvalid,
    /// The ticket has expired.
    TicketExpired,
    /// The ticket belongs to another node.
    NodeMismatch,
    /// The node signature does not verify.
    NodeSigInvalid,
    /// A capacity or rate limit was hit.
    RateLimited,
    /// A relay-side failure; nodes treat it as a generic authentication failure.
    Internal,
}

impl AuthErrCode {
    /// The wire byte.
    pub const fn as_byte(self) -> u8 {
        match self {
            AuthErrCode::BadCookie => 0x01,
            AuthErrCode::TicketInvalid => 0x02,
            AuthErrCode::TicketExpired => 0x03,
            AuthErrCode::NodeMismatch => 0x04,
            AuthErrCode::NodeSigInvalid => 0x05,
            AuthErrCode::RateLimited => 0x06,
            AuthErrCode::Internal => 0x07,
        }
    }

    /// Parses a wire byte; reserved values are treated as [AuthErrCode::Internal].
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0x01 => AuthErrCode::BadCookie,
            0x02 => AuthErrCode::TicketInvalid,
            0x03 => AuthErrCode::TicketExpired,
            0x04 => AuthErrCode::NodeMismatch,
            0x05 => AuthErrCode::NodeSigInvalid,
            0x06 => AuthErrCode::RateLimited,
            _ => AuthErrCode::Internal,
        }
    }

    /// The name used in logs and metrics.
    pub const fn name(self) -> &'static str {
        match self {
            AuthErrCode::BadCookie => "bad_cookie",
            AuthErrCode::TicketInvalid => "ticket_invalid",
            AuthErrCode::TicketExpired => "ticket_expired",
            AuthErrCode::NodeMismatch => "node_mismatch",
            AuthErrCode::NodeSigInvalid => "node_sig_invalid",
            AuthErrCode::RateLimited => "rate_limited",
            AuthErrCode::Internal => "internal",
        }
    }

    /// The error code the node reports to its caller.
    pub const fn error_code(self) -> ErrorCode {
        match self {
            AuthErrCode::BadCookie | AuthErrCode::NodeSigInvalid => ErrorCode::RelayAuthFailed,
            AuthErrCode::TicketInvalid | AuthErrCode::NodeMismatch => ErrorCode::TicketInvalid,
            AuthErrCode::TicketExpired => ErrorCode::TicketExpired,
            AuthErrCode::RateLimited => ErrorCode::RateLimited,
            AuthErrCode::Internal => ErrorCode::Internal,
        }
    }
}

/// HELLO: a node asks for a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    /// Client request nonce.
    pub nonce: Nonce,
    /// The node that wants to authenticate.
    pub node: NodeId,
}

/// CHALLENGE: the relay's stateless cookie and the observed source address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    /// Client request nonce echoed by the relay.
    pub nonce: Nonce,
    /// Cookie to echo in the AUTH message.
    pub cookie: [u8; COOKIE_LEN],
    /// Source address the relay saw.
    pub observed_addr: EndpointAddr,
}

/// AUTH: the cookie, the relay ticket and both signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    /// Client request nonce.
    pub nonce: Nonce,
    /// The authenticating node.
    pub node: NodeId,
    /// Cookie from the challenge.
    pub cookie: [u8; COOKIE_LEN],
    /// Exact ticket payload bytes the server signed.
    pub ticket_payload: Vec<u8>,
    /// Server signature over the ticket payload bytes.
    pub ticket_sig: [u8; SIGNATURE_LEN],
    /// Node signature over the authentication context.
    pub node_sig: [u8; SIGNATURE_LEN],
}

/// AUTH_OK: the session is established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthOk {
    /// Client request nonce echoed by the relay.
    pub nonce: Nonce,
    /// Keepalive interval the relay expects, in seconds.
    pub keepalive_secs: u16,
    /// Relay signature over the authentication reply.
    pub signature: [u8; SIGNATURE_LEN],
    /// Source address the relay saw.
    pub observed_addr: EndpointAddr,
}

/// AUTH_ERR: the authentication was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthErr {
    /// Client request nonce echoed by the relay.
    pub nonce: Nonce,
    /// Why it was refused.
    pub code: AuthErrCode,
}

impl Auth {
    /// Parses the ticket payload as the strict ticket object.
    ///
    /// The signature over the ticket payload is verified by the relay with the
    /// configured server key; this function only checks the object shape.
    pub fn decode_ticket_payload(&self) -> Result<RelayTicketPayload, CodecError> {
        RelayTicketPayload::decode(&self.ticket_payload)
            .map_err(|_| CodecError::Invalid("ticket payload is not the documented object"))
    }

    /// Parses the ticket payload as the strict peer-relay ticket object (`peer-relay-ticket/1`).
    pub fn decode_peer_relay_ticket_payload(&self) -> Result<PeerRelayTicketPayload, CodecError> {
        PeerRelayTicketPayload::decode(&self.ticket_payload)
            .map_err(|_| CodecError::Invalid("peer-relay ticket payload is not valid"))
    }
}

/// SEND: forward an opaque payload to another node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Send {
    /// Client request nonce.
    pub nonce: Nonce,
    /// Destination node.
    pub dst: NodeId,
    /// Opaque payload: a QUIC packet or a path message.
    pub payload: Vec<u8>,
}

impl Send {
    /// Parses a SEND without copying its opaque payload.
    pub fn decode_parts(bytes: &[u8]) -> Result<(Nonce, NodeId, &[u8]), CodecError> {
        let mut r = Reader::new(bytes);
        let kind = r.u8()?;
        if kind != RELAY_SEND {
            return Err(CodecError::UnknownType(kind));
        }
        let nonce = r.array()?;
        let dst = read_node(&mut r)?;
        let payload = r.rest();
        check_payload(payload)?;
        Ok((nonce, dst, payload))
    }

    /// Encodes a SEND message from its parts into one new buffer.
    ///
    /// A sender that hands the datagram to a relay client does not need the
    /// owned message: building the wire bytes once, from the borrowed payload,
    /// saves a copy and an allocation per datagram compared with wrapping the
    /// payload in a `Send` and encoding that. The byte layout is the one
    /// `RelayMessage::encode` uses, because both call this.
    pub fn encode_parts(nonce: Nonce, dst: &NodeId, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
        check_payload(payload)?;
        let mut w = Writer::with_type(RELAY_SEND);
        w.bytes(&nonce);
        w.bytes(dst.as_bytes());
        w.bytes(payload);
        Ok(w.finish())
    }
}

/// RECV: an opaque payload from another node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recv {
    /// Source node.
    pub src: NodeId,
    /// Opaque payload.
    pub payload: Vec<u8>,
}

/// PEER_GONE: the destination has no session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerGone {
    /// Client request nonce echoed by the relay.
    pub nonce: Nonce,
    /// Destination that was not reachable.
    pub dst: NodeId,
}

/// KEEPALIVE_ACK: the relay's answer to a keepalive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepaliveAck {
    /// Client request nonce echoed by the relay.
    pub nonce: Nonce,
    /// Source address the relay saw.
    pub observed_addr: EndpointAddr,
}

/// NAT_PROBE: asks the relay to send one NAT_PROBE_ECHO to `target` after
/// `delay_secs`, so the node can learn how long its NAT keeps an idle mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatProbe {
    /// Client request nonce, copied into the echo.
    pub nonce: Nonce,
    /// Seconds to wait before echoing, 1..=300.
    pub delay_secs: u16,
    /// Where the echo goes: an address the relay saw from the node's own
    /// public IP.
    pub target: EndpointAddr,
}

/// NAT_PROBE_ECHO: the delayed answer to a NAT_PROBE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatProbeEcho {
    /// Nonce of the NAT_PROBE this answers.
    pub nonce: Nonce,
    /// Seconds an idle session lives on this relay.
    pub session_idle_secs: u16,
}

/// One relay message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMessage {
    /// HELLO.
    Hello(Hello),
    /// CHALLENGE.
    Challenge(Challenge),
    /// AUTH.
    Auth(Auth),
    /// AUTH_OK.
    AuthOk(AuthOk),
    /// AUTH_ERR.
    AuthErr(AuthErr),
    /// SEND.
    Send(Send),
    /// RECV.
    Recv(Recv),
    /// PEER_GONE.
    PeerGone(PeerGone),
    /// KEEPALIVE.
    Keepalive(Nonce),
    /// KEEPALIVE_ACK.
    KeepaliveAck(KeepaliveAck),
    /// NAT_PROBE.
    NatProbe(NatProbe),
    /// NAT_PROBE_ECHO.
    NatProbeEcho(NatProbeEcho),
}

impl RelayMessage {
    /// The message type byte.
    pub const fn message_type(&self) -> u8 {
        match self {
            RelayMessage::Hello(_) => RELAY_HELLO,
            RelayMessage::Challenge(_) => RELAY_CHALLENGE,
            RelayMessage::Auth(_) => RELAY_AUTH,
            RelayMessage::AuthOk(_) => RELAY_AUTH_OK,
            RelayMessage::AuthErr(_) => RELAY_AUTH_ERR,
            RelayMessage::Send(_) => RELAY_SEND,
            RelayMessage::Recv(_) => RELAY_RECV,
            RelayMessage::PeerGone(_) => RELAY_PEER_GONE,
            RelayMessage::Keepalive(_) => RELAY_KEEPALIVE,
            RelayMessage::KeepaliveAck(_) => RELAY_KEEPALIVE_ACK,
            RelayMessage::NatProbe(_) => RELAY_NAT_PROBE,
            RelayMessage::NatProbeEcho(_) => RELAY_NAT_PROBE_ECHO,
        }
    }

    /// Encodes the message.
    ///
    /// Payload sizes, the ticket payload size and the keepalive interval are
    /// checked here so a relay or node cannot emit a message the receiver must
    /// drop.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            RelayMessage::Hello(hello) => {
                let mut w = Writer::with_type(RELAY_HELLO);
                w.bytes(&hello.nonce);
                w.bytes(hello.node.as_bytes());
                w.bytes(&HELLO_PADDING);
                Ok(w.finish())
            }
            RelayMessage::Challenge(challenge) => Ok(encode_challenge(challenge)),
            RelayMessage::Auth(auth) => encode_auth(auth),
            RelayMessage::AuthOk(ok) => {
                if !(MIN_KEEPALIVE_SECS..=MAX_KEEPALIVE_SECS).contains(&ok.keepalive_secs) {
                    return Err(CodecError::Invalid("keepalive interval out of range"));
                }
                let mut w = Writer::with_type(RELAY_AUTH_OK);
                w.bytes(&ok.nonce);
                w.u16_be(ok.keepalive_secs);
                w.endpoint_addr(ok.observed_addr);
                w.bytes(&ok.signature);
                Ok(w.finish())
            }
            RelayMessage::AuthErr(err) => {
                let mut w = Writer::with_type(RELAY_AUTH_ERR);
                w.bytes(&err.nonce).u8(err.code.as_byte());
                Ok(w.finish())
            }
            RelayMessage::Send(send) => Send::encode_parts(send.nonce, &send.dst, &send.payload),
            RelayMessage::Recv(recv) => {
                check_payload(&recv.payload)?;
                let mut w = Writer::with_type(RELAY_RECV);
                w.bytes(recv.src.as_bytes());
                w.bytes(&recv.payload);
                Ok(w.finish())
            }
            RelayMessage::PeerGone(gone) => {
                let mut w = Writer::with_type(RELAY_PEER_GONE);
                w.bytes(&gone.nonce).bytes(gone.dst.as_bytes());
                Ok(w.finish())
            }
            RelayMessage::Keepalive(nonce) => {
                let mut w = Writer::with_type(RELAY_KEEPALIVE);
                w.bytes(nonce).bytes(&KEEPALIVE_PADDING);
                Ok(w.finish())
            }
            RelayMessage::KeepaliveAck(ack) => {
                let mut w = Writer::with_type(RELAY_KEEPALIVE_ACK);
                w.bytes(&ack.nonce).endpoint_addr(ack.observed_addr);
                Ok(w.finish())
            }
            RelayMessage::NatProbe(probe) => {
                if !(1..=MAX_NAT_PROBE_DELAY_SECS).contains(&probe.delay_secs) {
                    return Err(CodecError::Invalid("NAT probe delay out of range"));
                }
                let mut w = Writer::with_type(RELAY_NAT_PROBE);
                w.bytes(&probe.nonce)
                    .u16_be(probe.delay_secs)
                    .endpoint_addr(probe.target);
                Ok(w.finish())
            }
            RelayMessage::NatProbeEcho(echo) => {
                let mut w = Writer::with_type(RELAY_NAT_PROBE_ECHO);
                w.bytes(&echo.nonce).u16_be(echo.session_idle_secs);
                Ok(w.finish())
            }
        }
    }

    /// Decodes one relay message, bounded by the relay datagram limit.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_RELAY_DATAGRAM {
            return Err(CodecError::LimitExceeded {
                limit: MAX_RELAY_DATAGRAM,
                actual: bytes.len(),
            });
        }
        let type_byte = *bytes
            .first()
            .ok_or(CodecError::Truncated { need: 1, have: 0 })?;
        match type_byte {
            RELAY_HELLO => {
                check_exact_len(bytes, HELLO_LEN)?;
                let mut r = Reader::new(bytes);
                r.u8()?;
                let nonce = r.array()?;
                let node = read_node(&mut r)?;
                check_padding(r.rest())?;
                Ok(RelayMessage::Hello(Hello { nonce, node }))
            }
            RELAY_CHALLENGE => {
                let mut r = Reader::new(bytes);
                r.u8()?;
                let challenge = Challenge {
                    nonce: r.array()?,
                    cookie: r.array()?,
                    observed_addr: r.endpoint_addr()?,
                };
                r.finish()?;
                Ok(RelayMessage::Challenge(challenge))
            }
            RELAY_AUTH => decode_auth(bytes).map(RelayMessage::Auth),
            RELAY_AUTH_OK => {
                let mut r = Reader::new(bytes);
                r.u8()?;
                let nonce = r.array()?;
                let keepalive_secs = r.u16_be()?;
                if !(MIN_KEEPALIVE_SECS..=MAX_KEEPALIVE_SECS).contains(&keepalive_secs) {
                    return Err(CodecError::Invalid("keepalive interval out of range"));
                }
                let observed_addr = r.endpoint_addr()?;
                let signature = r.array()?;
                r.finish()?;
                Ok(RelayMessage::AuthOk(AuthOk {
                    nonce,
                    signature,
                    keepalive_secs,
                    observed_addr,
                }))
            }
            RELAY_AUTH_ERR => {
                check_exact_len(bytes, AUTH_ERR_LEN)?;
                Ok(RelayMessage::AuthErr(AuthErr {
                    nonce: bytes[1..1 + NONCE_LEN]
                        .try_into()
                        .expect("checked AUTH_ERR length"),
                    code: AuthErrCode::from_byte(bytes[1 + NONCE_LEN]),
                }))
            }
            RELAY_SEND => {
                let (nonce, dst, payload) = Send::decode_parts(bytes)?;
                Ok(RelayMessage::Send(Send {
                    nonce,
                    dst,
                    payload: payload.to_vec(),
                }))
            }
            RELAY_RECV => {
                let (src, payload) = decode_forward(bytes)?;
                Ok(RelayMessage::Recv(Recv { src, payload }))
            }
            RELAY_PEER_GONE => {
                check_exact_len(bytes, PEER_GONE_LEN)?;
                let mut r = Reader::new(bytes);
                r.u8()?;
                Ok(RelayMessage::PeerGone(PeerGone {
                    nonce: r.array()?,
                    dst: read_node(&mut r)?,
                }))
            }
            RELAY_KEEPALIVE => {
                check_exact_len(bytes, KEEPALIVE_LEN)?;
                let mut r = Reader::new(&bytes[1..]);
                let nonce = r.array()?;
                check_padding(r.rest())?;
                Ok(RelayMessage::Keepalive(nonce))
            }
            RELAY_KEEPALIVE_ACK => {
                let mut r = Reader::new(bytes);
                r.u8()?;
                let nonce = r.array()?;
                let observed_addr = r.endpoint_addr()?;
                r.finish()?;
                Ok(RelayMessage::KeepaliveAck(KeepaliveAck {
                    nonce,
                    observed_addr,
                }))
            }
            RELAY_NAT_PROBE => {
                let mut r = Reader::new(bytes);
                r.u8()?;
                let nonce = r.array()?;
                let delay_secs = r.u16_be()?;
                if !(1..=MAX_NAT_PROBE_DELAY_SECS).contains(&delay_secs) {
                    return Err(CodecError::Invalid("NAT probe delay out of range"));
                }
                let target = r.endpoint_addr()?;
                r.finish()?;
                Ok(RelayMessage::NatProbe(NatProbe {
                    nonce,
                    delay_secs,
                    target,
                }))
            }
            RELAY_NAT_PROBE_ECHO => {
                check_exact_len(bytes, NAT_PROBE_ECHO_LEN)?;
                let mut r = Reader::new(&bytes[1..]);
                Ok(RelayMessage::NatProbeEcho(NatProbeEcho {
                    nonce: r.array()?,
                    session_idle_secs: r.u16_be()?,
                }))
            }
            other => Err(CodecError::UnknownType(other)),
        }
    }
}

fn check_padding(bytes: &[u8]) -> Result<(), CodecError> {
    if bytes.iter().any(|&byte| byte != 0) {
        return Err(CodecError::Invalid("nonzero relay request padding"));
    }
    Ok(())
}

fn read_node(reader: &mut Reader<'_>) -> Result<NodeId, CodecError> {
    NodeId::from_slice(reader.take(32)?).map_err(|_| CodecError::Invalid("bad node id"))
}

fn check_payload(payload: &[u8]) -> Result<(), CodecError> {
    if payload.is_empty() || payload.len() > MAX_RELAY_PAYLOAD {
        return Err(CodecError::LimitExceeded {
            limit: MAX_RELAY_PAYLOAD,
            actual: payload.len(),
        });
    }
    Ok(())
}

fn check_exact_len(bytes: &[u8], expected: usize) -> Result<(), CodecError> {
    if bytes.len() < expected {
        return Err(CodecError::Truncated {
            need: expected,
            have: bytes.len(),
        });
    }
    if bytes.len() > expected {
        return Err(CodecError::TrailingBytes(bytes.len() - expected));
    }
    Ok(())
}

fn encode_challenge(challenge: &Challenge) -> Vec<u8> {
    let mut w = Writer::with_type(RELAY_CHALLENGE);
    w.bytes(&challenge.nonce);
    w.bytes(&challenge.cookie);
    w.endpoint_addr(challenge.observed_addr);
    w.finish()
}

fn encode_auth(auth: &Auth) -> Result<Vec<u8>, CodecError> {
    if auth.ticket_payload.is_empty() || auth.ticket_payload.len() > MAX_TICKET_PAYLOAD {
        return Err(CodecError::LimitExceeded {
            limit: MAX_TICKET_PAYLOAD,
            actual: auth.ticket_payload.len(),
        });
    }
    let mut w = Writer::with_type(RELAY_AUTH);
    w.bytes(&auth.nonce);
    w.bytes(auth.node.as_bytes());
    w.bytes(&auth.cookie);
    w.u16_prefixed(&auth.ticket_payload, MAX_TICKET_PAYLOAD)?;
    w.bytes(&auth.ticket_sig);
    w.bytes(&auth.node_sig);
    Ok(w.finish())
}

fn decode_auth(bytes: &[u8]) -> Result<Auth, CodecError> {
    if bytes.len() < AUTH_MIN_LEN || bytes.len() > AUTH_MAX_LEN {
        return Err(CodecError::Invalid("AUTH length out of range"));
    }
    let mut r = Reader::new(bytes);
    r.u8()?;
    let nonce = r.array()?;
    let node = read_node(&mut r)?;
    let cookie = r.array::<COOKIE_LEN>()?;
    let payload_len = r.u16_be()? as usize;
    if !(MIN_TICKET_PAYLOAD..=MAX_TICKET_PAYLOAD).contains(&payload_len) {
        return Err(CodecError::Invalid("ticket payload length out of range"));
    }
    let ticket_payload = r.take(payload_len)?.to_vec();
    let ticket_sig = r.array::<SIGNATURE_LEN>()?;
    let node_sig = r.array::<SIGNATURE_LEN>()?;
    r.finish()?;
    Ok(Auth {
        nonce,
        node,
        cookie,
        ticket_payload,
        ticket_sig,
        node_sig,
    })
}

fn decode_forward(bytes: &[u8]) -> Result<(NodeId, Vec<u8>), CodecError> {
    if bytes.len() < 1 + 32 + 1 {
        return Err(CodecError::Truncated {
            need: 1 + 32 + 1,
            have: bytes.len(),
        });
    }
    let mut r = Reader::new(bytes);
    r.u8()?;
    let node = read_node(&mut r)?;
    let payload = r.rest();
    check_payload(payload)?;
    Ok((node, payload.to_vec()))
}

/// The bytes a node signs to authenticate to a relay:
/// the context string, the cookie, the relay public key and the request nonce.
pub fn auth_signing_input(cookie: &[u8; COOKIE_LEN], relay_key: NodeId, nonce: Nonce) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTH_CONTEXT.len() + COOKIE_LEN + 32 + NONCE_LEN);
    out.extend_from_slice(AUTH_CONTEXT);
    out.extend_from_slice(cookie);
    out.extend_from_slice(relay_key.as_bytes());
    out.extend_from_slice(&nonce);
    out
}

/// The exact bytes the relay signs to prove its identity and the observation.
pub fn auth_ok_signing_input(
    nonce: Nonce,
    node: NodeId,
    relay: NodeId,
    observed_addr: EndpointAddr,
    keepalive_secs: u16,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(naming::RELAY_AUTH_OK_CONTEXT)
        .bytes(&nonce)
        .bytes(node.as_bytes())
        .bytes(relay.as_bytes())
        .endpoint_addr(observed_addr)
        .u16_be(keepalive_secs);
    w.finish()
}

/// The bytes a relay hashes into a cookie: source IP, source port, node and time
/// slice, all in network byte order.
pub fn cookie_input(src: EndpointAddr, node: NodeId, time_slice: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 2 + 32 + 4);
    push_cookie_addr(&mut out, src);
    out.extend_from_slice(node.as_bytes());
    out.extend_from_slice(&time_slice.to_be_bytes());
    out
}

/// The bytes a peer relay hashes into a stateless cookie for a client attached
/// through a platform relay (`0x00 || platform_relay[32] || peer[32] || time_slice u32_be`).
///
/// The leading `0x00` domain-separates chained cookies from IPv4 (`0x04`) and
/// IPv6 (`0x06`) address-bound cookies.
pub fn chained_cookie_input(
    platform_relay: NodeId,
    peer: NodeId,
    time_slice: u32,
) -> [u8; 1 + 32 + 32 + 4] {
    let mut out = [0u8; 1 + 32 + 32 + 4];
    out[0] = 0x00;
    out[1..33].copy_from_slice(platform_relay.as_bytes());
    out[33..65].copy_from_slice(peer.as_bytes());
    out[65..69].copy_from_slice(&time_slice.to_be_bytes());
    out
}

/// The bytes a relay hashes into a stateless inter-relay link cookie: source
/// IP, source port, initiator relay key, responder relay key, and time slice.
pub fn link_cookie_input(
    src: EndpointAddr,
    src_relay: NodeId,
    dst_relay: NodeId,
    time_slice: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 2 + 32 + 32 + 4);
    push_cookie_addr(&mut out, src);
    out.extend_from_slice(src_relay.as_bytes());
    out.extend_from_slice(dst_relay.as_bytes());
    out.extend_from_slice(&time_slice.to_be_bytes());
    out
}

/// The exact domain-separated bytes signed by `src_relay` in `LINK_AUTH`.
pub fn link_auth_signing_input(
    cookie: &[u8; COOKIE_LEN],
    src_relay: NodeId,
    dst_relay: NodeId,
    nonce: Nonce,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(COOKIE_LEN + 32 + 32 + NONCE_LEN);
    body.extend_from_slice(cookie);
    body.extend_from_slice(src_relay.as_bytes());
    body.extend_from_slice(dst_relay.as_bytes());
    body.extend_from_slice(&nonce);
    relay_link_auth_signing_input(&body)
}

/// The exact domain-separated bytes signed by `dst_relay` in `LINK_AUTH_OK`.
pub fn link_auth_ok_signing_input(
    nonce: Nonce,
    src_relay: NodeId,
    dst_relay: NodeId,
    observed_addr: EndpointAddr,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&nonce)
        .bytes(src_relay.as_bytes())
        .bytes(dst_relay.as_bytes())
        .endpoint_addr(observed_addr);
    relay_link_ok_signing_input(&w.finish())
}

fn push_cookie_addr(out: &mut Vec<u8>, src: EndpointAddr) {
    // The family byte keeps an IPv4 address from hashing to the same bytes as
    // an IPv6 one that happens to share a prefix.
    match src.ip() {
        std::net::IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
}

/// LINK_HELLO: an initiator relay asks a pinned neighbor for a cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkHello {
    /// Initiator request nonce.
    pub nonce: Nonce,
    /// Initiating relay public key.
    pub src_relay: NodeId,
    /// Intended responding relay public key.
    pub dst_relay: NodeId,
}

/// LINK_CHALLENGE: stateless cookie and observed UDP endpoint for a link peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkChallenge {
    /// Request nonce echoed from `LINK_HELLO`.
    pub nonce: Nonce,
    /// Stateless cookie bound to source address and both relay keys.
    pub cookie: [u8; COOKIE_LEN],
    /// Source address the responder observed.
    pub observed_addr: EndpointAddr,
}

/// LINK_AUTH: initiator proves possession of `src_relay` and returns the cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkAuth {
    /// Request nonce bound inside the signature.
    pub nonce: Nonce,
    /// Initiating relay public key.
    pub src_relay: NodeId,
    /// Intended responding relay public key.
    pub dst_relay: NodeId,
    /// Stateless cookie echoed from `LINK_CHALLENGE`.
    pub cookie: [u8; COOKIE_LEN],
    /// Ed25519 signature over [`link_auth_signing_input`].
    pub signature: [u8; SIGNATURE_LEN],
}

/// LINK_AUTH_OK: responder confirms bidirectional authentication of the neighbor link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkAuthOk {
    /// Request nonce echoed from `LINK_AUTH`.
    pub nonce: Nonce,
    /// Source address the responder observed.
    pub observed_addr: EndpointAddr,
    /// Ed25519 signature over [`link_auth_ok_signing_input`].
    pub signature: [u8; SIGNATURE_LEN],
}

/// LINK_PROBE: authenticated neighbor RTT/loss/MTU probe with zero padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProbe {
    /// Monotonic probe sequence number.
    pub seq: u64,
    /// Sender monotonic timestamp in microseconds.
    pub sent_at_us: u64,
    /// Total wire datagram length in `64..=1452` bytes (padded with zero bytes).
    pub total_len: usize,
}

impl LinkProbe {
    /// Constructs a standard 64-byte periodic RTT/loss probe.
    pub const fn new(seq: u64, sent_at_us: u64) -> Self {
        Self {
            seq,
            sent_at_us,
            total_len: MIN_LINK_PROBE_LEN,
        }
    }

    /// Constructs a padded MTU probe capable of validating a full `TRANSIT` datagram.
    pub const fn mtu(seq: u64, sent_at_us: u64) -> Self {
        Self {
            seq,
            sent_at_us,
            total_len: LINK_MTU_PROBE_LEN,
        }
    }
}

/// LINK_PROBE_ACK: authenticated probe reply matching the probe's total byte length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkProbeAck {
    /// Echoed sequence number from `LINK_PROBE`.
    pub seq: u64,
    /// Echoed `sent_at_us` timestamp from `LINK_PROBE`.
    pub echoed_sent_at_us: u64,
    /// Responder monotonic receive timestamp in microseconds.
    pub peer_rx_at_us: u64,
    /// Total wire datagram length matching the request (`64..=1452` bytes).
    pub total_len: usize,
}

impl LinkProbeAck {
    /// Constructs an acknowledgement with the same wire size as `probe` (no amplification).
    pub const fn reply_to(probe: &LinkProbe, peer_rx_at_us: u64) -> Self {
        Self {
            seq: probe.seq,
            echoed_sent_at_us: probe.sent_at_us,
            peer_rx_at_us,
            total_len: probe.total_len,
        }
    }
}

/// Authenticated and pre-auth inter-relay link messages (`0x30`..`0x35`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayLinkMessage {
    /// `0x30` LINK_HELLO.
    Hello(LinkHello),
    /// `0x31` LINK_CHALLENGE.
    Challenge(LinkChallenge),
    /// `0x32` LINK_AUTH.
    Auth(LinkAuth),
    /// `0x33` LINK_AUTH_OK.
    AuthOk(LinkAuthOk),
    /// `0x34` LINK_PROBE.
    Probe(LinkProbe),
    /// `0x35` LINK_PROBE_ACK.
    ProbeAck(LinkProbeAck),
}

impl RelayLinkMessage {
    /// The wire message type byte (`0x30..=0x35`).
    pub const fn message_type(&self) -> u8 {
        match self {
            Self::Hello(_) => RELAY_LINK_HELLO,
            Self::Challenge(_) => RELAY_LINK_CHALLENGE,
            Self::Auth(_) => RELAY_LINK_AUTH,
            Self::AuthOk(_) => RELAY_LINK_AUTH_OK,
            Self::Probe(_) => RELAY_LINK_PROBE,
            Self::ProbeAck(_) => RELAY_LINK_PROBE_ACK,
        }
    }

    /// Encodes an inter-relay link message, enforcing self-key and probe-size invariants.
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        match self {
            Self::Hello(h) => {
                check_distinct_relays(h.src_relay, h.dst_relay)?;
                let mut w = Writer::with_type(RELAY_LINK_HELLO);
                w.bytes(&h.nonce)
                    .bytes(h.src_relay.as_bytes())
                    .bytes(h.dst_relay.as_bytes());
                Ok(w.finish())
            }
            Self::Challenge(c) => {
                let mut w = Writer::with_type(RELAY_LINK_CHALLENGE);
                w.bytes(&c.nonce)
                    .bytes(&c.cookie)
                    .endpoint_addr(c.observed_addr);
                Ok(w.finish())
            }
            Self::Auth(a) => {
                check_distinct_relays(a.src_relay, a.dst_relay)?;
                let mut w = Writer::with_type(RELAY_LINK_AUTH);
                w.bytes(&a.nonce)
                    .bytes(a.src_relay.as_bytes())
                    .bytes(a.dst_relay.as_bytes())
                    .bytes(&a.cookie)
                    .bytes(&a.signature);
                Ok(w.finish())
            }
            Self::AuthOk(ok) => {
                let mut w = Writer::with_type(RELAY_LINK_AUTH_OK);
                w.bytes(&ok.nonce)
                    .endpoint_addr(ok.observed_addr)
                    .bytes(&ok.signature);
                Ok(w.finish())
            }
            Self::Probe(p) => {
                check_probe_len(p.total_len)?;
                let mut w = Writer::with_type(RELAY_LINK_PROBE);
                w.u64_be(p.seq).u64_be(p.sent_at_us);
                let mut out = w.finish();
                out.resize(p.total_len, 0);
                Ok(out)
            }
            Self::ProbeAck(ack) => {
                check_probe_len(ack.total_len)?;
                let mut w = Writer::with_type(RELAY_LINK_PROBE_ACK);
                w.u64_be(ack.seq)
                    .u64_be(ack.echoed_sent_at_us)
                    .u64_be(ack.peer_rx_at_us);
                let mut out = w.finish();
                out.resize(ack.total_len, 0);
                Ok(out)
            }
        }
    }

    /// Decodes an inter-relay link datagram (`0x30..=0x35`), enforcing bounds and zero padding.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() > MAX_LINK_PROBE_LEN {
            return Err(CodecError::LimitExceeded {
                limit: MAX_LINK_PROBE_LEN,
                actual: bytes.len(),
            });
        }
        let kind = *bytes
            .first()
            .ok_or(CodecError::Truncated { need: 1, have: 0 })?;
        match kind {
            RELAY_LINK_HELLO => {
                check_exact_len(bytes, LINK_HELLO_LEN)?;
                let mut r = Reader::new(&bytes[1..]);
                let nonce = r.array()?;
                let src_relay = read_node(&mut r)?;
                let dst_relay = read_node(&mut r)?;
                check_distinct_relays(src_relay, dst_relay)?;
                Ok(Self::Hello(LinkHello {
                    nonce,
                    src_relay,
                    dst_relay,
                }))
            }
            RELAY_LINK_CHALLENGE => {
                let mut r = Reader::new(&bytes[1..]);
                let challenge = LinkChallenge {
                    nonce: r.array()?,
                    cookie: r.array()?,
                    observed_addr: r.endpoint_addr()?,
                };
                r.finish()?;
                Ok(Self::Challenge(challenge))
            }
            RELAY_LINK_AUTH => {
                check_exact_len(bytes, LINK_AUTH_LEN)?;
                let mut r = Reader::new(&bytes[1..]);
                let nonce = r.array()?;
                let src_relay = read_node(&mut r)?;
                let dst_relay = read_node(&mut r)?;
                check_distinct_relays(src_relay, dst_relay)?;
                let cookie = r.array()?;
                let signature = r.array()?;
                Ok(Self::Auth(LinkAuth {
                    nonce,
                    src_relay,
                    dst_relay,
                    cookie,
                    signature,
                }))
            }
            RELAY_LINK_AUTH_OK => {
                let mut r = Reader::new(&bytes[1..]);
                let ok = LinkAuthOk {
                    nonce: r.array()?,
                    observed_addr: r.endpoint_addr()?,
                    signature: r.array()?,
                };
                r.finish()?;
                Ok(Self::AuthOk(ok))
            }
            RELAY_LINK_PROBE => {
                check_probe_len(bytes.len())?;
                let mut r = Reader::new(&bytes[1..]);
                let seq = r.u64_be()?;
                let sent_at_us = r.u64_be()?;
                check_padding(r.rest())?;
                Ok(Self::Probe(LinkProbe {
                    seq,
                    sent_at_us,
                    total_len: bytes.len(),
                }))
            }
            RELAY_LINK_PROBE_ACK => {
                check_probe_len(bytes.len())?;
                let mut r = Reader::new(&bytes[1..]);
                let seq = r.u64_be()?;
                let echoed_sent_at_us = r.u64_be()?;
                let peer_rx_at_us = r.u64_be()?;
                check_padding(r.rest())?;
                Ok(Self::ProbeAck(LinkProbeAck {
                    seq,
                    echoed_sent_at_us,
                    peer_rx_at_us,
                    total_len: bytes.len(),
                }))
            }
            other => Err(CodecError::UnknownType(other)),
        }
    }
}

fn check_distinct_relays(src: NodeId, dst: NodeId) -> Result<(), CodecError> {
    if src == dst {
        return Err(CodecError::Invalid(
            "source and destination relay keys match",
        ));
    }
    Ok(())
}

fn check_probe_len(len: usize) -> Result<(), CodecError> {
    if len < MIN_LINK_PROBE_LEN {
        return Err(CodecError::Truncated {
            need: MIN_LINK_PROBE_LEN,
            have: len,
        });
    }
    if len > MAX_LINK_PROBE_LEN {
        return Err(CodecError::LimitExceeded {
            limit: MAX_LINK_PROBE_LEN,
            actual: len,
        });
    }
    Ok(())
}

/// The cookie time slice that contains the given UNIX time.
pub fn cookie_time_slice(unix_secs: u64) -> u32 {
    (unix_secs / COOKIE_TIME_SLICE_SECS).min(u64::from(u32::MAX)) as u32
}

/// Wraps a relay message in the TCP fallback framing: u16 length, then bytes.
pub fn encode_tcp_frame(message: &[u8]) -> Result<Vec<u8>, CodecError> {
    if message.is_empty() || message.len() > MAX_RELAY_TCP_MESSAGE {
        return Err(CodecError::LimitExceeded {
            limit: MAX_RELAY_TCP_MESSAGE,
            actual: message.len(),
        });
    }
    let mut out = Vec::with_capacity(2 + message.len());
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// Capacity above which an emptied TCP relay decoder drops its buffer.
const TCP_DECODER_SHRINK_THRESHOLD: usize = 2048;

/// An incremental decoder for the TCP fallback framing.
#[derive(Debug, Default)]
pub struct TcpFrameDecoder {
    buffer: Vec<u8>,
}

impl TcpFrameDecoder {
    /// Creates an empty decoder.
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Appends bytes read from the TLS stream.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), CodecError> {
        if self.buffer.len() + chunk.len() > 2 * MAX_RELAY_TCP_MESSAGE + 2 {
            return Err(CodecError::LimitExceeded {
                limit: 2 * MAX_RELAY_TCP_MESSAGE + 2,
                actual: self.buffer.len() + chunk.len(),
            });
        }
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns the next complete message, if one is buffered.
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, CodecError> {
        if self.buffer.len() < 2 {
            return Ok(None);
        }
        let declared = u16::from_be_bytes([self.buffer[0], self.buffer[1]]) as usize;
        if declared == 0 || declared > MAX_RELAY_TCP_MESSAGE {
            return Err(CodecError::Invalid("tcp relay frame length out of range"));
        }
        let end = 2 + declared;
        if self.buffer.len() < end {
            return Ok(None);
        }
        let message = self.buffer[2..end].to_vec();
        self.buffer.drain(..end);
        if self.buffer.is_empty() && self.buffer.capacity() > TCP_DECODER_SHRINK_THRESHOLD {
            self.buffer = Vec::new();
        }
        Ok(Some(message))
    }

    /// Bytes buffered but not yet returned.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netmap::{RelayTicket, RelayTicketPayload};

    const NODE: u8 = 0x11;
    const DST: u8 = 0x22;
    const COOKIE: [u8; COOKIE_LEN] = [0x33; COOKIE_LEN];

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    #[test]
    fn multihop_node_envelope_fits_the_existing_transport_limit() {
        let payload = [0xa5; 1350];
        let message = MultihopMessage::Send {
            destination: [0x17; 8],
            dst: key(DST),
            payload: &payload,
        };
        let bytes = message.encode().unwrap();
        assert_eq!(bytes.len(), 1391);
        assert_eq!(bytes[0], 0x2b);
        assert_eq!(bytes[1..9], [0x17; 8]);
        assert_eq!(bytes[9..41], [DST; 32]);
        assert_eq!(bytes[41..], payload);
        assert_eq!(MultihopMessage::decode(&bytes).unwrap(), message);
        assert_eq!(message.check_destination([0x17; 8]), Ok(()));
        assert_eq!(
            message.check_destination([0x18; 8]),
            Err(MultihopDrop::Unsupported)
        );
        let mut oversized = bytes;
        oversized.push(0);
        assert!(MultihopMessage::decode(&oversized).is_err());
    }

    #[test]
    fn transit_wire_vector_has_a_separate_ceiling() {
        let payload = [0xa5; 1350];
        let message = MultihopMessage::Transit {
            path_tag: 0x12345678,
            remaining_hops: MAX_REMAINING_RELAY_HOPS,
            sender_network: [0xa1; 8],
            destination: [0xb2; 8],
            src: key(NODE),
            dst: key(DST),
            payload: &payload,
        };
        let mut bytes = message.encode().unwrap();
        assert_eq!(MAX_RELAY_TRANSIT_MESSAGE, 1436);
        assert_eq!(bytes.len(), 1436);
        assert_eq!(bytes[..6], [0x2c, 0x12, 0x34, 0x56, 0x78, 2]);
        assert_eq!(bytes[6..14], [0xa1; 8]);
        assert_eq!(bytes[14..22], [0xb2; 8]);
        assert_eq!(bytes[22..54], [NODE; 32]);
        assert_eq!(bytes[54..86], [DST; 32]);
        assert_eq!(bytes[86..], payload);
        assert_eq!(MultihopMessage::decode(&bytes).unwrap(), message);
        assert_eq!(message.check_destination([0xb2; 8]), Ok(()));
        assert_eq!(
            message.check_destination([0xb1; 8]),
            Err(MultihopDrop::Unsupported)
        );
        for (hops, reason) in [
            (0, MultihopDrop::HopsExhausted),
            (3, MultihopDrop::HopLimitExceeded),
        ] {
            bytes[5] = hops;
            assert_eq!(
                MultihopMessage::decode(&bytes)
                    .unwrap()
                    .check_destination([0xb2; 8]),
                Err(reason)
            );
        }
        bytes[5] = 1;
        bytes.push(0);
        assert!(MultihopMessage::decode(&bytes).is_err());
        assert!(MultihopMessage::decode(&bytes[..86]).is_err());
    }

    #[test]
    fn transit_identifiers_are_derived_from_raw_bytes() {
        let raw = std::array::from_fn(|i| i as u8);
        assert_eq!(
            relay_wire_id(NodeId::from_bytes(raw)),
            [0, 1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(
            relay_network_id(NetworkId::from_bytes([0; 16])),
            [0x37, 0x47, 0x08, 0xff, 0xf7, 0x71, 0x9d, 0xd5]
        );
    }

    const NONCE: Nonce = [0x66; 16];

    fn addr(text: &str) -> EndpointAddr {
        EndpointAddr::parse(text).unwrap()
    }

    fn decode_hex(hex_text: &str) -> Vec<u8> {
        hex::decode(hex_text).unwrap()
    }

    #[test]
    fn hello_challenge_and_keepalive_known_answers() {
        let hello = RelayMessage::Hello(Hello {
            nonce: NONCE,
            node: key(NODE),
        });
        assert_eq!(
            hex::encode(hello.encode().unwrap()),
            "20666666666666666666666666666666661111111111111111111111111111111111111111111111111111111111111111000000"
        );
        let challenge = RelayMessage::Challenge(Challenge {
            nonce: NONCE,
            cookie: COOKIE,
            observed_addr: addr("203.0.113.9:7301"),
        });
        assert_eq!(
            hex::encode(challenge.encode().unwrap()),
            "21666666666666666666666666666666663333333333333333333333333333333304cb0071091c85"
        );
        assert_eq!(
            hex::encode(RelayMessage::Keepalive(NONCE).encode().unwrap()),
            "296666666666666666666666666666666600000000000000000000000000000000000000"
        );
        assert_eq!(
            hex::encode(
                RelayMessage::KeepaliveAck(KeepaliveAck {
                    nonce: NONCE,
                    observed_addr: addr("203.0.113.9:7301")
                })
                .encode()
                .unwrap()
            ),
            "2a6666666666666666666666666666666604cb0071091c85"
        );
        for message in [hello, challenge, RelayMessage::Keepalive(NONCE)] {
            let bytes = message.encode().unwrap();
            assert_eq!(RelayMessage::decode(&bytes).unwrap(), message);
        }
    }

    #[test]
    fn auth_and_auth_ok_known_answers() {
        let auth = RelayMessage::Auth(Auth {
            nonce: NONCE,
            node: key(NODE),
            cookie: COOKIE,
            ticket_payload: b"{}".to_vec(),
            ticket_sig: [0x44; SIGNATURE_LEN],
            node_sig: [0x55; SIGNATURE_LEN],
        });
        let expected = "236666666666666666666666666666666611111111111111111111111111111111111111111111111111111111111111113333333333333333333333333333333300027b7d4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444455555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555555";
        assert_eq!(hex::encode(auth.encode().unwrap()), expected);
        assert_eq!(RelayMessage::decode(&decode_hex(expected)).unwrap(), auth);
        assert_eq!(decode_hex(expected).len(), 197);

        let ok = RelayMessage::AuthOk(AuthOk {
            nonce: NONCE,
            signature: [0x77; 64],
            keepalive_secs: DEFAULT_KEEPALIVE_SECS,
            observed_addr: addr("203.0.113.9:7301"),
        });
        assert_eq!(hex::encode(ok.encode().unwrap()), "2466666666666666666666666666666666000504cb0071091c8577777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777");
        assert_eq!(
            RelayMessage::decode(&decode_hex("2466666666666666666666666666666666000504cb0071091c8577777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777777")).unwrap(),
            ok
        );
        let err = RelayMessage::AuthErr(AuthErr {
            nonce: NONCE,
            code: AuthErrCode::TicketInvalid,
        });
        assert_eq!(
            hex::encode(err.encode().unwrap()),
            "256666666666666666666666666666666602"
        );
        assert_eq!(
            RelayMessage::decode(&decode_hex("256666666666666666666666666666666602")).unwrap(),
            err
        );
    }

    #[test]
    fn send_recv_and_peer_gone_known_answers() {
        let send = RelayMessage::Send(Send {
            nonce: NONCE,
            dst: key(DST),
            payload: vec![0x01, 0x02, 0x03],
        });
        assert_eq!(
            hex::encode(send.encode().unwrap()),
            "26666666666666666666666666666666662222222222222222222222222222222222222222222222222222222222222222010203"
        );
        assert_eq!(
            RelayMessage::decode(&decode_hex(
                "26666666666666666666666666666666662222222222222222222222222222222222222222222222222222222222222222010203"
            ))
            .unwrap(),
            send
        );
        let recv = RelayMessage::Recv(Recv {
            src: key(DST),
            payload: vec![0x01, 0x02, 0x03],
        });
        assert_eq!(
            hex::encode(recv.encode().unwrap()),
            "272222222222222222222222222222222222222222222222222222222222222222010203"
        );
        assert_eq!(
            RelayMessage::decode(&decode_hex(
                "272222222222222222222222222222222222222222222222222222222222222222010203"
            ))
            .unwrap(),
            recv
        );
        let gone = RelayMessage::PeerGone(PeerGone {
            nonce: NONCE,
            dst: key(DST),
        });
        assert_eq!(
            hex::encode(gone.encode().unwrap()),
            "28666666666666666666666666666666662222222222222222222222222222222222222222222222222222222222222222"
        );
        assert_eq!(
            RelayMessage::decode(&decode_hex(
                "28666666666666666666666666666666662222222222222222222222222222222222222222222222222222222222222222"
            ))
            .unwrap(),
            gone
        );
    }

    #[test]
    fn encoding_a_send_from_its_parts_matches_the_message_encoding() {
        let dst = key(DST);
        let payload = vec![0x01u8; MAX_RELAY_PAYLOAD];
        let message = RelayMessage::Send(Send {
            nonce: NONCE,
            dst,
            payload: payload.clone(),
        });
        assert_eq!(
            Send::encode_parts(NONCE, &dst, &payload).unwrap(),
            message.encode().unwrap()
        );
        // The decoding side is unchanged: the bytes are a RECV-able SEND.
        let decoded =
            RelayMessage::decode(&Send::encode_parts(NONCE, &dst, &payload).unwrap()).unwrap();
        assert_eq!(decoded, message);
        // An oversized payload is refused exactly like the message encoder.
        let oversized = vec![0u8; MAX_RELAY_PAYLOAD + 1];
        assert!(Send::encode_parts(NONCE, &dst, &oversized).is_err());
        assert!(RelayMessage::Send(Send {
            nonce: NONCE,
            dst,
            payload: oversized
        })
        .encode()
        .is_err());
    }

    #[test]
    fn padded_requests_fit_ipv6_replies_and_require_exact_zero_padding() {
        let addr = addr("[2001:db8::1]:7301");
        let vectors = [
            (
                RelayMessage::Hello(Hello {
                    nonce: NONCE,
                    node: key(NODE),
                }),
                RelayMessage::Challenge(Challenge {
                    nonce: NONCE,
                    cookie: COOKIE,
                    observed_addr: addr,
                }),
            ),
            (
                RelayMessage::Keepalive(NONCE),
                RelayMessage::KeepaliveAck(KeepaliveAck {
                    nonce: NONCE,
                    observed_addr: addr,
                }),
            ),
        ];
        for (request, reply) in vectors {
            let mut bytes = request.encode().unwrap();
            let response = reply.encode().unwrap();
            assert_eq!(response.len(), bytes.len());
            assert_eq!(RelayMessage::decode(&response).unwrap(), reply);
            assert!(RelayMessage::decode(&bytes[..bytes.len() - 1]).is_err());
            bytes.push(0);
            assert!(RelayMessage::decode(&bytes).is_err());
            bytes.pop();
            *bytes.last_mut().unwrap() = 1;
            assert!(RelayMessage::decode(&bytes).is_err());
        }
    }

    #[test]
    fn auth_ok_signing_input_known_answer() {
        let input = auth_ok_signing_input(NONCE, key(NODE), key(DST), addr("203.0.113.9:7301"), 5);
        assert_eq!(
            hex::encode(input),
            concat!(
                "6c6174636865742d72656c61792d6f6b2f31",
                "66666666666666666666666666666666",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "2222222222222222222222222222222222222222222222222222222222222222",
                "04cb0071091c850005",
            )
        );
    }

    #[test]
    fn sizes_match_the_specification() {
        assert_eq!(HELLO_LEN, 52);
        assert_eq!(CHALLENGE_LEN, 40);
        assert_eq!(AUTH_MIN_LEN, 196);
        assert_eq!(AUTH_MAX_LEN, 707);
        assert_eq!(AUTH_OK_LEN, 90);
        assert_eq!(AUTH_ERR_LEN, 18);
        assert_eq!(PEER_GONE_LEN, 49);
        assert_eq!(KEEPALIVE_LEN, 36);
        assert_eq!(KEEPALIVE_ACK_LEN, 24);

        // The amplification rule: no pre-auth reply is larger than its request.
        // Values are compared at runtime so the check survives optimisation.
        let reply_fits = |reply: usize, request: usize| reply <= request;
        assert!(reply_fits(CHALLENGE_LEN_IPV6, HELLO_LEN));
        assert!(reply_fits(AUTH_OK_LEN_IPV6, AUTH_MIN_LEN));
        assert!(reply_fits(AUTH_ERR_LEN, AUTH_MIN_LEN));
        assert!(reply_fits(KEEPALIVE_ACK_LEN_IPV6, KEEPALIVE_LEN));
    }

    #[test]
    fn rejects_wrong_lengths_unknown_types_and_oversized_forwarding() {
        assert_eq!(
            RelayMessage::decode(&[]).unwrap_err(),
            CodecError::Truncated { need: 1, have: 0 }
        );
        assert_eq!(
            RelayMessage::decode(&[0x22; 33]).unwrap_err(),
            CodecError::UnknownType(0x22)
        );
        assert!(matches!(
            RelayMessage::decode(&vec![0x20u8; MAX_RELAY_DATAGRAM + 1]).unwrap_err(),
            CodecError::LimitExceeded { .. }
        ));
        // HELLO with a trailing byte.
        let mut hello = RelayMessage::Hello(Hello {
            nonce: NONCE,
            node: key(NODE),
        })
        .encode()
        .unwrap();
        hello.push(0);
        assert_eq!(
            RelayMessage::decode(&hello).unwrap_err(),
            CodecError::TrailingBytes(1)
        );
        // SEND without a payload and SEND above the payload limit.
        let mut empty = vec![RELAY_SEND];
        empty.extend_from_slice(&[0x22; 32]);
        assert!(RelayMessage::decode(&empty).is_err());
        let oversize = vec![0u8; MAX_RELAY_PAYLOAD + 1];
        assert!(RelayMessage::Send(Send {
            nonce: NONCE,
            dst: key(DST),
            payload: oversize
        })
        .encode()
        .is_err());
        // AUTH with a payload length above the ticket limit.
        let mut bad = vec![RELAY_AUTH];
        bad.extend_from_slice(&NONCE);
        bad.extend_from_slice(&[0x11; 32]);
        bad.extend_from_slice(&COOKIE);
        bad.extend_from_slice(&[0x02, 0x01]); // 513 bytes
        bad.extend_from_slice(&[0u8; 128]);
        assert!(RelayMessage::decode(&bad).is_err());
        // AUTH_OK with a keepalive interval outside 1..60.
        assert!(RelayMessage::AuthOk(AuthOk {
            nonce: NONCE,
            signature: [0x77; 64],
            keepalive_secs: 0,
            observed_addr: addr("203.0.113.9:7301")
        })
        .encode()
        .is_err());
        assert!(RelayMessage::AuthOk(AuthOk {
            nonce: NONCE,
            signature: [0x77; 64],
            keepalive_secs: 61,
            observed_addr: addr("203.0.113.9:7301")
        })
        .encode()
        .is_err());
        let mut bad_ok = vec![RELAY_AUTH_OK, 0x00, 0x3d];
        bad_ok.extend_from_slice(&[0x04, 203, 0, 113, 9, 0x1c, 0x85]);
        assert!(RelayMessage::decode(&bad_ok).is_err());
    }

    #[test]
    fn decoding_forward_messages_keeps_the_payload() {
        let mut bytes = vec![RELAY_RECV];
        bytes.extend_from_slice(&[0x22; 32]);
        bytes.extend_from_slice(&[0xaa, 0xbb]);
        match RelayMessage::decode(&bytes).unwrap() {
            RelayMessage::Recv(recv) => {
                assert_eq!(recv.payload, vec![0xaa, 0xbb]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn auth_signing_input_known_answer() {
        let expected = "6c6174636865742d72656c61792d6175746833333333333333333333333333333333111111111111111111111111111111111111111111111111111111111111111166666666666666666666666666666666";
        assert_eq!(
            hex::encode(auth_signing_input(&COOKIE, key(NODE), NONCE)),
            expected
        );
        assert_eq!(AUTH_CONTEXT, b"latchet-relay-auth");
        assert_eq!(auth_signing_input(&COOKIE, key(NODE), NONCE).len(), 82);
    }

    #[test]
    fn cookie_input_and_time_slice() {
        // The family byte keeps address families apart in the hash input.
        let expected =
            "04cb0071091c85111111111111111111111111111111111111111111111111111111111111111100000007";
        assert_eq!(
            hex::encode(cookie_input(addr("203.0.113.9:7301"), key(NODE), 7)),
            expected
        );
        assert_eq!(
            cookie_input(addr("203.0.113.9:7301"), key(NODE), 7).len(),
            43
        );
        assert_eq!(
            cookie_input(addr("[2001:db8::1]:7301"), key(NODE), 7).len(),
            55
        );
        assert_eq!(cookie_time_slice(0), 0);
        assert_eq!(cookie_time_slice(29), 0);
        assert_eq!(cookie_time_slice(30), 1);
        assert_eq!(cookie_time_slice(59), 1);
        assert_eq!(cookie_time_slice(60), 2);
    }

    #[test]
    fn tcp_framing_round_trips_and_checks_the_limit() {
        let message = RelayMessage::Keepalive(NONCE).encode().unwrap();
        let framed = encode_tcp_frame(&message).unwrap();
        assert_eq!(
            hex::encode(&framed),
            "0024296666666666666666666666666666666600000000000000000000000000000000000000"
        );
        assert!(encode_tcp_frame(&[]).is_err());
        assert!(encode_tcp_frame(&vec![0u8; MAX_RELAY_TCP_MESSAGE + 1]).is_err());
        let mut decoder = TcpFrameDecoder::new();
        decoder.push(&framed).unwrap();
        assert_eq!(decoder.next_message().unwrap().unwrap(), message);
        assert_eq!(decoder.buffered(), 0);
        // Incremental delivery.
        let mut decoder = TcpFrameDecoder::new();
        for byte in framed {
            decoder.push(&[byte]).unwrap();
        }
        assert_eq!(decoder.next_message().unwrap().unwrap(), message);
        // Zero length is a protocol violation.
        let mut decoder = TcpFrameDecoder::new();
        decoder.push(&[0x00, 0x00]).unwrap();
        assert!(decoder.next_message().is_err());
    }

    #[test]
    fn auth_error_codes_map_to_error_codes() {
        for (byte, code, expected) in [
            (0x01, AuthErrCode::BadCookie, ErrorCode::RelayAuthFailed),
            (0x02, AuthErrCode::TicketInvalid, ErrorCode::TicketInvalid),
            (0x03, AuthErrCode::TicketExpired, ErrorCode::TicketExpired),
            (0x04, AuthErrCode::NodeMismatch, ErrorCode::TicketInvalid),
            (
                0x05,
                AuthErrCode::NodeSigInvalid,
                ErrorCode::RelayAuthFailed,
            ),
            (0x06, AuthErrCode::RateLimited, ErrorCode::RateLimited),
            (0x07, AuthErrCode::Internal, ErrorCode::Internal),
        ] {
            assert_eq!(AuthErrCode::from_byte(byte), code);
            assert_eq!(code.as_byte(), byte);
            assert_eq!(code.error_code(), expected);
            assert!(!code.name().is_empty());
        }
        // Reserved values are treated as internal.
        assert_eq!(AuthErrCode::from_byte(0x08), AuthErrCode::Internal);
        assert_eq!(AuthErrCode::from_byte(0xff), AuthErrCode::Internal);
    }

    #[test]
    fn ticket_claim_vectors_fit_auth_on_udp_and_tls() {
        let node = key(NODE);
        let net = crate::identity::NetworkId::from_bytes([0x31; 16]);
        let base = format!(r#"{{"node":"{node}","net":"{net}","exp":9007199254740991"#);
        let pools = ["a", "b", "c", "d"].map(|c| c.repeat(32));
        let aud = serde_json::to_string(&pools).unwrap();
        for (claims, expected_len) in [
            (String::new(), 324),
            (format!(r#","aud":{aud}"#), 472),
            (r#","mh":false"#.to_owned(), 335),
            (r#","mh":true"#.to_owned(), 334),
            (format!(r#","aud":{aud},"mh":true,"cp":255"#), 491),
        ] {
            let bytes = format!("{base}{claims}}}").into_bytes();
            let ticket = RelayTicket::from_raw(&bytes, &[0x44; SIGNATURE_LEN]);
            let parsed = ticket.decoded_payload().unwrap();
            assert_eq!(serde_json::to_vec(&parsed).unwrap(), bytes);
            let mut auth = Auth {
                nonce: NONCE,
                node,
                cookie: COOKIE,
                ticket_payload: bytes,
                ticket_sig: [0x44; SIGNATURE_LEN],
                node_sig: [0x55; SIGNATURE_LEN],
            };
            let wire = RelayMessage::Auth(auth.clone()).encode().unwrap();
            assert_eq!(wire.len(), expected_len);
            let mut tcp = TcpFrameDecoder::new();
            tcp.push(&encode_tcp_frame(&wire).unwrap()).unwrap();
            for wire in [wire, tcp.next_message().unwrap().unwrap()] {
                let RelayMessage::Auth(decoded) = RelayMessage::decode(&wire).unwrap() else {
                    panic!("expected AUTH");
                };
                assert_eq!(decoded.decode_ticket_payload().unwrap(), parsed);
            }
            auth.ticket_payload.resize(MAX_TICKET_PAYLOAD, b' ');
            let frame = RelayMessage::Auth(auth.clone()).encode().unwrap();
            assert_eq!(frame.len(), AUTH_MAX_LEN);
            assert!(RelayMessage::decode(&frame).is_ok());
            assert!(auth.decode_ticket_payload().is_ok());
            auth.ticket_payload.push(b' ');
            assert!(auth.decode_ticket_payload().is_err());
            assert!(RelayMessage::Auth(auth).encode().is_err());
        }
    }

    #[test]
    fn invalid_ticket_claims_are_rejected_by_both_readers() {
        let node = key(NODE);
        let net = crate::identity::NetworkId::from_bytes([0x31; 16]);
        let base = format!(r#"{{"node":"{node}","net":"{net}","exp":1760003600"#);
        let long = "a".repeat(33);
        let oversized = format!(r#","aud":["{long}"]"#);
        for suffix in [
            r#","aud":[]"#,
            r#","aud":["a","b","c","d","e"]"#,
            r#","aud":[""]"#,
            r#","aud":["Aa"]"#,
            r#","aud":["a_b"]"#,
            r#","aud":["é"]"#,
            r#","aud":[1]"#,
            r#","aud":"shared""#,
            r#","aud":null"#,
            &oversized,
            r#","mh":null"#,
            r#","mh":1"#,
            r#","cp":1"#,
            r#","mh":false,"cp":1"#,
            r#","mh":true,"cp":null"#,
            r#","mh":true,"cp":256"#,
            r#","mh":true,"cp":-1"#,
            r#","mh":true,"cp":1.0"#,
            r#","mh":true,"cp":"1""#,
            r#","mh":true,"mh":false"#,
            r#","iss":"other""#,
        ] {
            let bytes = format!("{base}{suffix}}}").into_bytes();
            let netmap = RelayTicket::from_raw(&bytes, &[0x44; SIGNATURE_LEN]);
            assert!(netmap.decoded_payload().is_err());
            let auth = Auth {
                nonce: NONCE,
                node,
                cookie: COOKIE,
                ticket_payload: bytes,
                ticket_sig: [0x44; SIGNATURE_LEN],
                node_sig: [0x55; SIGNATURE_LEN],
            };
            assert!(auth.decode_ticket_payload().is_err());
        }
    }

    #[test]
    fn auth_ticket_payload_decodes_strictly() {
        let payload = RelayTicketPayload::new(
            key(NODE),
            crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
            1_760_003_600,
        );
        let auth = Auth {
            nonce: NONCE,
            node: key(NODE),
            cookie: COOKIE,
            ticket_payload: serde_json::to_vec(&payload).unwrap(),
            ticket_sig: [0x44; SIGNATURE_LEN],
            node_sig: [0x55; SIGNATURE_LEN],
        };
        assert_eq!(auth.decode_ticket_payload().unwrap(), payload);
        let mut bad = auth.clone();
        bad.ticket_payload = br#"{"node":"x"}"#.to_vec();
        assert!(bad.decode_ticket_payload().is_err());
    }

    #[test]
    fn ticket_payload_helpers_agree_with_the_netmap_types() {
        let payload = RelayTicketPayload::new(
            key(NODE),
            crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
            1_760_003_600,
        );
        let bytes = serde_json::to_vec(&payload).unwrap();
        let ticket = RelayTicket::from_raw(&bytes, &[0x44; SIGNATURE_LEN]);
        assert_eq!(ticket.decoded_payload().unwrap(), payload);
        assert!(ticket.signature().is_ok());
    }

    #[test]
    fn nat_probe_and_echo_known_answers_and_bounds() {
        let probe = RelayMessage::NatProbe(NatProbe {
            nonce: NONCE,
            delay_secs: 30,
            target: addr("203.0.113.9:7301"),
        });
        let bytes = probe.encode().unwrap();
        assert_eq!(
            hex::encode(&bytes),
            "2d66666666666666666666666666666666001e04cb0071091c85"
        );
        assert_eq!(bytes.len(), NAT_PROBE_LEN);
        assert_eq!(RelayMessage::decode(&bytes).unwrap(), probe);
        let echo = RelayMessage::NatProbeEcho(NatProbeEcho {
            nonce: NONCE,
            session_idle_secs: 60,
        });
        let echo_bytes = echo.encode().unwrap();
        assert_eq!(
            hex::encode(&echo_bytes),
            "2e66666666666666666666666666666666003c"
        );
        assert_eq!(echo_bytes.len(), NAT_PROBE_ECHO_LEN);
        assert_eq!(RelayMessage::decode(&echo_bytes).unwrap(), echo);

        for delay in [0u16, MAX_NAT_PROBE_DELAY_SECS + 1] {
            let mut wrong = bytes.clone();
            wrong[17..19].copy_from_slice(&delay.to_be_bytes());
            assert!(RelayMessage::decode(&wrong).is_err());
            let message = RelayMessage::NatProbe(NatProbe {
                nonce: NONCE,
                delay_secs: delay,
                target: addr("203.0.113.9:7301"),
            });
            assert!(message.encode().is_err());
        }
        let mut long = bytes.clone();
        long.push(0);
        assert!(RelayMessage::decode(&long).is_err());
        assert!(RelayMessage::decode(&echo_bytes[..NAT_PROBE_ECHO_LEN - 1]).is_err());
    }

    #[test]
    fn multihop_eligibility_is_network_scoped_and_matches_vector() {
        let net_bytes = relay_network_id(crate::identity::NetworkId::from_bytes([0x11; 16]));
        let entry = [0x04; 8];
        let exit = [0x06; 8];
        assert!(!multihop_eligible(net_bytes, entry, exit, 0));
        assert!(multihop_eligible(net_bytes, entry, exit, 1000));

        let mut input = [0u8; 24];
        input[..8].copy_from_slice(&net_bytes);
        input[8..16].copy_from_slice(&entry);
        input[16..24].copy_from_slice(&exit);
        let digest = ring::digest::digest(&ring::digest::SHA256, &input);
        let permille = (u64::from_be_bytes(digest.as_ref()[..8].try_into().unwrap()) % 1000) as u16;
        assert!(!multihop_eligible(net_bytes, entry, exit, permille));
        assert!(multihop_eligible(net_bytes, entry, exit, permille + 1));
    }

    #[test]
    fn relay_link_messages_round_trip_with_known_answers() {
        let src = key(0x04);
        let dst = key(0x05);
        let sig = [0x88; SIGNATURE_LEN];
        let observed = addr("203.0.113.9:7301");
        let observed6 = addr("[2001:db8::1]:7301");

        let hello = RelayLinkMessage::Hello(LinkHello {
            nonce: NONCE,
            src_relay: src,
            dst_relay: dst,
        });
        let hello_bytes = hello.encode().unwrap();
        assert_eq!(hello_bytes.len(), LINK_HELLO_LEN);
        assert_eq!(
            hex::encode(&hello_bytes),
            format!(
                "30{}{}{}",
                "66".repeat(16),
                "04".repeat(32),
                "05".repeat(32)
            )
        );
        assert_eq!(RelayLinkMessage::decode(&hello_bytes).unwrap(), hello);

        let challenge = RelayLinkMessage::Challenge(LinkChallenge {
            nonce: NONCE,
            cookie: COOKIE,
            observed_addr: observed,
        });
        let ch_bytes = challenge.encode().unwrap();
        assert_eq!(ch_bytes.len(), LINK_CHALLENGE_LEN);
        assert_eq!(
            hex::encode(&ch_bytes),
            "31666666666666666666666666666666663333333333333333333333333333333304cb0071091c85"
        );
        assert_eq!(RelayLinkMessage::decode(&ch_bytes).unwrap(), challenge);

        let challenge6 = RelayLinkMessage::Challenge(LinkChallenge {
            nonce: NONCE,
            cookie: COOKIE,
            observed_addr: observed6,
        });
        let ch6_bytes = challenge6.encode().unwrap();
        assert_eq!(ch6_bytes.len(), LINK_CHALLENGE_LEN_IPV6);
        assert!(ch6_bytes.len() <= hello_bytes.len());
        assert_eq!(RelayLinkMessage::decode(&ch6_bytes).unwrap(), challenge6);

        let auth = RelayLinkMessage::Auth(LinkAuth {
            nonce: NONCE,
            src_relay: src,
            dst_relay: dst,
            cookie: COOKIE,
            signature: sig,
        });
        let auth_bytes = auth.encode().unwrap();
        assert_eq!(auth_bytes.len(), LINK_AUTH_LEN);
        assert_eq!(RelayLinkMessage::decode(&auth_bytes).unwrap(), auth);

        let ok4 = RelayLinkMessage::AuthOk(LinkAuthOk {
            nonce: NONCE,
            observed_addr: observed,
            signature: sig,
        });
        let ok4_bytes = ok4.encode().unwrap();
        assert_eq!(ok4_bytes.len(), LINK_AUTH_OK_LEN);
        assert_eq!(RelayLinkMessage::decode(&ok4_bytes).unwrap(), ok4);

        let ok6 = RelayLinkMessage::AuthOk(LinkAuthOk {
            nonce: NONCE,
            observed_addr: observed6,
            signature: sig,
        });
        let ok6_bytes = ok6.encode().unwrap();
        assert_eq!(ok6_bytes.len(), LINK_AUTH_OK_LEN_IPV6);
        assert!(ok6_bytes.len() <= auth_bytes.len());
        assert_eq!(RelayLinkMessage::decode(&ok6_bytes).unwrap(), ok6);

        let probe = LinkProbe::new(7, 1_000_000);
        let probe_bytes = RelayLinkMessage::Probe(probe).encode().unwrap();
        assert_eq!(probe_bytes.len(), MIN_LINK_PROBE_LEN);
        assert_eq!(
            RelayLinkMessage::decode(&probe_bytes).unwrap(),
            RelayLinkMessage::Probe(probe)
        );

        let mtu_probe = LinkProbe::mtu(8, 2_000_000);
        let mtu_bytes = RelayLinkMessage::Probe(mtu_probe).encode().unwrap();
        assert_eq!(mtu_bytes.len(), LINK_MTU_PROBE_LEN);
        let ack = LinkProbeAck::reply_to(&mtu_probe, 2_005_000);
        let ack_bytes = RelayLinkMessage::ProbeAck(ack).encode().unwrap();
        assert_eq!(ack_bytes.len(), mtu_bytes.len());
        assert_eq!(
            RelayLinkMessage::decode(&ack_bytes).unwrap(),
            RelayLinkMessage::ProbeAck(ack)
        );
    }

    #[test]
    fn relay_link_rejects_bad_lengths_self_keys_and_nonzero_padding() {
        let src = key(0x04);
        assert!(RelayLinkMessage::Hello(LinkHello {
            nonce: NONCE,
            src_relay: src,
            dst_relay: src,
        })
        .encode()
        .is_err());

        let mut self_hello = RelayLinkMessage::Hello(LinkHello {
            nonce: NONCE,
            src_relay: src,
            dst_relay: key(0x05),
        })
        .encode()
        .unwrap();
        self_hello[17..49].copy_from_slice(&[0x05; 32]);
        assert!(RelayLinkMessage::decode(&self_hello).is_err());

        let mut probe_bytes = RelayLinkMessage::Probe(LinkProbe::new(1, 2))
            .encode()
            .unwrap();
        *probe_bytes.last_mut().unwrap() = 0xff;
        assert!(RelayLinkMessage::decode(&probe_bytes).is_err());
        assert!(RelayLinkMessage::decode(&probe_bytes[..MIN_LINK_PROBE_LEN - 1]).is_err());
        probe_bytes = vec![RELAY_LINK_PROBE; MAX_LINK_PROBE_LEN + 1];
        assert!(RelayLinkMessage::decode(&probe_bytes).is_err());

        // Separation between node-to-relay (0x20..=0x2E) and link messages (0x30..=0x35).
        assert!(matches!(
            RelayMessage::decode(&self_hello),
            Err(CodecError::UnknownType(RELAY_LINK_HELLO))
        ));
        let node_hello = RelayMessage::Hello(Hello {
            nonce: NONCE,
            node: src,
        })
        .encode()
        .unwrap();
        assert!(matches!(
            RelayLinkMessage::decode(&node_hello),
            Err(CodecError::UnknownType(RELAY_HELLO))
        ));

        let cookie_in = link_cookie_input(addr("203.0.113.9:7301"), src, key(0x05), 7);
        assert_eq!(cookie_in.len(), 1 + 4 + 2 + 32 + 32 + 4);
        assert_eq!(
            link_auth_signing_input(&COOKIE, src, key(0x05), NONCE).len(),
            b"relay-link-auth/1\0".len() + COOKIE_LEN + 32 + 32 + NONCE_LEN
        );
        assert_eq!(
            link_auth_ok_signing_input(NONCE, src, key(0x05), addr("203.0.113.9:7301")).len(),
            b"relay-link-ok/1\0".len() + NONCE_LEN + 32 + 32 + 7
        );
    }

    #[test]
    fn tcp_frame_decoder_releases_oversized_buffer_when_drained() {
        let mut decoder = TcpFrameDecoder::new();
        let big = vec![0x29u8; MAX_RELAY_TCP_MESSAGE - 4];
        // Push two frames so the Vec grows past TCP_DECODER_SHRINK_THRESHOLD
        // while staying within the two-frame push limit.
        let mut framed = encode_tcp_frame(&big).unwrap();
        framed.extend_from_slice(&encode_tcp_frame(&big).unwrap());
        decoder.push(&framed).unwrap();
        assert!(decoder.buffer.capacity() > TCP_DECODER_SHRINK_THRESHOLD);
        assert_eq!(decoder.next_message().unwrap(), Some(big.clone()));
        assert!(decoder.buffer.capacity() > TCP_DECODER_SHRINK_THRESHOLD);
        assert_eq!(decoder.next_message().unwrap(), Some(big));
        assert_eq!(decoder.buffered(), 0);
        assert_eq!(decoder.buffer.capacity(), 0);
    }
}
