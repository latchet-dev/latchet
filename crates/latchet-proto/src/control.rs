//! The control channel: framing, envelopes, methods and version negotiation.
//!
//! A node holds one mTLS connection to the server and exchanges length-prefixed
//! JSON frames on it. Every frame is bounded by [crate::limits::MAX_CONTROL_FRAME]
//! and every payload must satisfy the wire JSON profile before it is decoded, so
//! a peer cannot make this module allocate from an unbounded length or smuggle
//! duplicate members past a strict schema.

use std::borrow::Cow;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::de::{self, DeserializeOwned, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_json::Value;

use crate::errors::{ErrorCode, ErrorObject};
use crate::identity::{JoinSecret, NodeId, NodeName, Tag};
use crate::ip::EndpointAddr;
use crate::json::{self, JsonError, MAX_JSON_SAFE_INT};
use crate::limits::{
    MAX_ACCESS_REQUESTS_LIST, MAX_ACCESS_REQUEST_ID_LEN, MAX_ACCESS_REQUEST_NOTE_LEN,
    MAX_ACCESS_REQUEST_REASON_LEN, MAX_ACCESS_REQUEST_TARGET_LEN, MAX_CLIENT_VERSION_LEN,
    MAX_CONTROL_FRAME, MAX_DIRECT_PATH_PEERS, MAX_ENDPOINTS_PER_PEER, MAX_EVENTS_PER_BATCH,
    MAX_HOSTNAME_LEN, MAX_MINT_TTL_SECS, MAX_MINT_USES, MAX_PEER_RELAYS_EVENT,
    MAX_PEER_RELAY_SCOPED_PEERS, MAX_PEER_RELAY_UDP_ADDRS, MAX_SERVICES_PER_NODE,
    MAX_TAGS_PER_NODE,
};
use crate::naming;
use crate::netmap::{
    peer_relay_id, Endpoint, Netmap, NetmapDelta, NetmapPart, Network, Offers, RelayId,
    RelayTicket, Service,
};
use crate::policy::Proto;
use crate::relay::{Nonce, NONCE_LEN};

/// Size of the length prefix in front of every frame, in bytes.
pub const LENGTH_PREFIX_LEN: usize = 4;
/// Smallest legal frame payload, in bytes: an empty JSON object.
pub const MIN_FRAME_LEN: usize = 2;

/// Why a frame could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The declared payload length is outside the allowed range.
    #[error("frame payload length {0} is outside 2..=1048576")]
    BadLength(usize),
    /// The JSON payload is not a valid wire JSON object.
    #[error("frame payload is not a valid json object")]
    Json,
    /// The payload decoded but does not match the expected message shape.
    #[error("frame payload does not match the expected message")]
    Schema,
}

impl From<JsonError> for FrameError {
    fn from(_: JsonError) -> Self {
        FrameError::Json
    }
}

/// Wraps a JSON payload in a control frame.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if !(MIN_FRAME_LEN..=MAX_CONTROL_FRAME).contains(&payload.len()) {
        return Err(FrameError::BadLength(payload.len()));
    }
    let mut out = Vec::with_capacity(LENGTH_PREFIX_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Serialises a value and wraps it in a control frame.
pub fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, FrameError> {
    let payload = serde_json::to_vec(value).map_err(|_| FrameError::Json)?;
    encode_frame(&payload)
}

/// Decodes a frame payload as a wire JSON object of type T.
pub fn decode_json_body<T: DeserializeOwned>(payload: &[u8]) -> Result<T, FrameError> {
    json::from_slice(payload).map_err(FrameError::from)
}

/// Capacity above which an emptied frame decoder drops its burst allocation.
const DECODER_SHRINK_THRESHOLD: usize = 8192;

/// An incremental frame decoder.
///
/// The caller pushes bytes read from the socket and pulls complete frames. A
/// declared length is checked against the limit before any body byte is
/// buffered, so a peer cannot make the decoder wait for or store an oversized
/// frame.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    /// Creates an empty decoder.
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    /// Appends bytes read from the connection.
    ///
    /// The buffer is bounded by two maximum frames: the caller is expected to
    /// drain complete frames between reads, and this cap only catches a caller
    /// that does not.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), FrameError> {
        if self.buffer.len() + chunk.len() > 2 * MAX_CONTROL_FRAME + LENGTH_PREFIX_LEN {
            return Err(FrameError::BadLength(self.buffer.len() + chunk.len()));
        }
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    /// Returns the next complete frame payload, if one is buffered.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        if self.buffer.len() < LENGTH_PREFIX_LEN {
            return Ok(None);
        }
        let declared = u32::from_be_bytes([
            self.buffer[0],
            self.buffer[1],
            self.buffer[2],
            self.buffer[3],
        ]) as usize;
        if !(MIN_FRAME_LEN..=MAX_CONTROL_FRAME).contains(&declared) {
            return Err(FrameError::BadLength(declared));
        }
        let end = LENGTH_PREFIX_LEN + declared;
        if self.buffer.len() < end {
            return Ok(None);
        }
        let payload = self.buffer[LENGTH_PREFIX_LEN..end].to_vec();
        self.buffer.drain(..end);
        // Large control pushes (such as an initial network map) grow this buffer
        // transiently; release the backing allocation once the stream catches up.
        if self.buffer.is_empty() && self.buffer.capacity() > DECODER_SHRINK_THRESHOLD {
            self.buffer = Vec::new();
        }
        Ok(Some(payload))
    }

    /// The payload length the next frame announces, once its prefix is in, so
    /// a caller can apply a tighter limit before the body is buffered.
    pub fn declared_len(&self) -> Option<usize> {
        let prefix = self.buffer.first_chunk::<LENGTH_PREFIX_LEN>()?;
        Some(u32::from_be_bytes(*prefix) as usize)
    }

    /// Bytes buffered but not yet returned as a frame.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

/// A control channel method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// Register this node and learn its identity attributes.
    Register,
    /// Subscribe to network map pushes.
    WatchNetmap,
    /// Publish reachability candidates and the chosen relay.
    SetEndpoints,
    /// Publish the ports this node accepts.
    SetServices,
    /// Liveness check.
    Ping,
    /// Report a batch of connection events.
    ReportEvents,
    /// Pause connections in silent power mode while keeping registration and membership.
    Pause,
    /// Leave the network.
    Logout,
    /// Mint a narrower, shorter lived join key for a child node.
    MintChildKey,
    /// Revoke an unused child join key minted by this node.
    RevokeChildKey,
    /// Ask for a whole network map after a delta or a part sequence was rejected.
    NetmapResync,
    /// Ask an administrator to allow outbound access to a target and port.
    RequestAccess,
    /// Query this node's own access requests and their current status.
    ListAccessRequests,
    /// Advertise peer-relay capability and local hosting consent.
    SetPeerRelay,
    /// Report verified direct peer paths and platform UDP relay reachability.
    ReportPaths,
    /// Request NAT hole punching on a peer relay and/or wake a peer to authenticate on it.
    PeerRelayWake,
    /// Ask for the standby routers of each route in the maps of this connection.
    AcceptRouteStandby,
    /// Say that this node understands peers and relays of other networks, so
    /// it can be shared.
    AcceptSharedPeers,
}

impl Method {
    /// Every method, in the order of the specification.
    pub const ALL: &'static [Method] = &[
        Method::Register,
        Method::WatchNetmap,
        Method::SetEndpoints,
        Method::SetServices,
        Method::Ping,
        Method::ReportEvents,
        Method::Pause,
        Method::Logout,
        Method::MintChildKey,
        Method::RevokeChildKey,
        Method::NetmapResync,
        Method::RequestAccess,
        Method::ListAccessRequests,
        Method::SetPeerRelay,
        Method::ReportPaths,
        Method::PeerRelayWake,
        Method::AcceptRouteStandby,
        Method::AcceptSharedPeers,
    ];

    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Register => "register",
            Method::WatchNetmap => "watch_netmap",
            Method::SetEndpoints => "set_endpoints",
            Method::SetServices => "set_services",
            Method::Ping => "ping",
            Method::ReportEvents => "report_events",
            Method::Pause => "pause",
            Method::Logout => "logout",
            Method::MintChildKey => "mint_child_key",
            Method::RevokeChildKey => "revoke_child_key",
            Method::NetmapResync => "netmap_resync",
            Method::RequestAccess => "request_access",
            Method::ListAccessRequests => "list_access_requests",
            Method::SetPeerRelay => "set_peer_relay",
            Method::ReportPaths => "report_paths",
            Method::PeerRelayWake => "peer_relay_wake",
            Method::AcceptRouteStandby => "accept_route_standby",
            Method::AcceptSharedPeers => "accept_shared_peers",
        }
    }

    /// Parses a wire name.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "register" => Some(Method::Register),
            "watch_netmap" => Some(Method::WatchNetmap),
            "set_endpoints" => Some(Method::SetEndpoints),
            "set_services" => Some(Method::SetServices),
            "ping" => Some(Method::Ping),
            "report_events" => Some(Method::ReportEvents),
            "pause" => Some(Method::Pause),
            "logout" => Some(Method::Logout),
            "mint_child_key" => Some(Method::MintChildKey),
            "revoke_child_key" => Some(Method::RevokeChildKey),
            "netmap_resync" => Some(Method::NetmapResync),
            "request_access" => Some(Method::RequestAccess),
            "list_access_requests" => Some(Method::ListAccessRequests),
            "set_peer_relay" => Some(Method::SetPeerRelay),
            "report_paths" => Some(Method::ReportPaths),
            "peer_relay_wake" => Some(Method::PeerRelayWake),
            "accept_route_standby" => Some(Method::AcceptRouteStandby),
            "accept_shared_peers" => Some(Method::AcceptSharedPeers),
            _ => None,
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Method {
    type Err = FrameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Method::parse(s).ok_or(FrameError::Schema)
    }
}

impl Serialize for Method {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Method {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MethodVisitor;

        impl Visitor<'_> for MethodVisitor {
            type Value = Method;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a control channel method name")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Method, E> {
                Method::parse(value).ok_or_else(|| E::custom("unknown control method"))
            }
        }

        deserializer.deserialize_str(MethodVisitor)
    }
}

/// Why a request envelope was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The envelope is not the strict three-member object.
    #[error("request is not a well formed request object")]
    InvalidRequest,
    /// The method name is not implemented by this version.
    #[error("unknown method")]
    UnknownMethod,
}

impl RequestError {
    /// The error object the server answers with.
    pub fn to_error_object(self) -> ErrorObject {
        match self {
            RequestError::InvalidRequest => ErrorObject::from_code(ErrorCode::InvalidRequest),
            RequestError::UnknownMethod => ErrorObject::from_code(ErrorCode::UnknownMethod),
        }
    }
}

/// A request envelope.
///
/// The parameter object may carry a join key, so the derived Debug output is
/// replaced by one that never prints it.
#[derive(Clone, PartialEq, Serialize)]
pub struct Request {
    /// Request id, unique among the sender's in-flight requests.
    pub id: u64,
    /// Method name.
    pub method: Method,
    /// Parameters object.
    pub params: Value,
}

impl Request {
    /// Builds a request with typed parameters.
    pub fn new<T: Serialize>(id: u64, method: Method, params: &T) -> Result<Self, FrameError> {
        validate_id(id).map_err(|_| FrameError::Schema)?;
        let params = serde_json::to_value(params).map_err(|_| FrameError::Json)?;
        Ok(Self { id, method, params })
    }

    /// Builds a request whose method takes no parameters.
    pub fn empty(id: u64, method: Method) -> Result<Self, FrameError> {
        Self::new(id, method, &EmptyParams {})
    }

    /// Decodes and validates the strict request envelope.
    ///
    /// The method name is resolved to a [Method] when it is known; an unknown
    /// name is reported as [RequestError::UnknownMethod] so the server can answer
    /// with the matching error code without closing the connection.
    pub fn decode(payload: &[u8]) -> Result<Self, RequestError> {
        let value: Value = json::from_slice(payload).map_err(|_| RequestError::InvalidRequest)?;
        let object = value.as_object().ok_or(RequestError::InvalidRequest)?;
        if object.len() != 3
            || !object.contains_key("id")
            || !object.contains_key("method")
            || !object.contains_key("params")
        {
            return Err(RequestError::InvalidRequest);
        }
        let id = object
            .get("id")
            .and_then(Value::as_u64)
            .filter(|&id| validate_id(id).is_ok())
            .ok_or(RequestError::InvalidRequest)?;
        let method_text = object
            .get("method")
            .and_then(Value::as_str)
            .ok_or(RequestError::InvalidRequest)?;
        let method = Method::parse(method_text).ok_or(RequestError::UnknownMethod)?;
        let params = object
            .get("params")
            .filter(|value| value.is_object())
            .ok_or(RequestError::InvalidRequest)?
            .clone();
        Ok(Self { id, method, params })
    }

    /// Decodes the typed parameters of this request.
    ///
    /// Unknown members produce [ErrorCode::InvalidParams], as required by the
    /// strict params schema.
    pub fn decode_params<T: DeserializeOwned>(&self) -> Result<T, ErrorObject> {
        let bytes = serde_json::to_vec(&self.params).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidParams,
                "the parameter object is not decodable",
            )
        })?;
        json::from_slice(&bytes).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidParams,
                "the parameter object is missing a member or contains an unknown one",
            )
        })
    }

    /// Encodes the request as a frame payload.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        let payload = serde_json::to_vec(self).map_err(|_| FrameError::Json)?;
        if payload.len() > MAX_CONTROL_FRAME {
            return Err(FrameError::BadLength(payload.len()));
        }
        Ok(payload)
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("params", &"<redacted>")
            .finish()
    }
}

fn validate_id(id: u64) -> Result<(), ()> {
    if id == 0 || id > MAX_JSON_SAFE_INT as u64 {
        Err(())
    } else {
        Ok(())
    }
}

/// A response envelope.
#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    /// A successful response.
    Ok {
        /// Id of the request this answers.
        id: u64,
        /// Result object.
        result: Value,
    },
    /// A failed response.
    Err {
        /// Id of the request this answers.
        id: u64,
        /// Error object.
        error: ErrorObject,
    },
}

impl Response {
    /// A success response with an empty result object.
    pub fn ok(id: u64) -> Self {
        Response::Ok {
            id,
            result: Value::Object(Default::default()),
        }
    }

    /// A success response with typed result members.
    pub fn ok_with<T: Serialize>(id: u64, result: &T) -> Result<Self, FrameError> {
        let result = serde_json::to_value(result).map_err(|_| FrameError::Json)?;
        if !result.is_object() {
            return Err(FrameError::Schema);
        }
        Ok(Response::Ok { id, result })
    }

    /// An error response.
    pub fn err(id: u64, error: ErrorObject) -> Self {
        Response::Err { id, error }
    }

    /// The request id this response answers.
    pub fn id(&self) -> u64 {
        match self {
            Response::Ok { id, .. } | Response::Err { id, .. } => *id,
        }
    }

    /// Decodes a response payload.
    ///
    /// The envelope is lenient about unknown members, so a later release of
    /// this protocol version can add one, but exactly one of result and error
    /// must be present.
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        let value: Value = json::from_slice(payload).map_err(FrameError::from)?;
        let object = value.as_object().ok_or(FrameError::Schema)?;
        let id = object
            .get("id")
            .and_then(Value::as_u64)
            .filter(|&id| validate_id(id).is_ok())
            .ok_or(FrameError::Schema)?;
        match (object.get("result"), object.get("error")) {
            (Some(result), None) if result.is_object() => Ok(Response::Ok {
                id,
                result: result.clone(),
            }),
            (None, Some(error)) => {
                let error: ErrorObject =
                    serde_json::from_value(error.clone()).map_err(|_| FrameError::Schema)?;
                Ok(Response::Err {
                    id,
                    error: error.normalised(),
                })
            }
            _ => Err(FrameError::Schema),
        }
    }

    /// Encodes the response as a frame payload.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        #[derive(Serialize)]
        struct OkBody<'a> {
            id: u64,
            result: &'a Value,
        }
        #[derive(Serialize)]
        struct ErrBody<'a> {
            id: u64,
            error: &'a ErrorObject,
        }
        let payload = match self {
            Response::Ok { id, result } => serde_json::to_vec(&OkBody { id: *id, result }),
            Response::Err { id, error } => serde_json::to_vec(&ErrBody { id: *id, error }),
        }
        .map_err(|_| FrameError::Json)?;
        if payload.len() > MAX_CONTROL_FRAME {
            return Err(FrameError::BadLength(payload.len()));
        }
        Ok(payload)
    }

    /// Extracts a typed result, turning a peer error into the same error object.
    pub fn into_result<T: DeserializeOwned>(self) -> Result<T, ErrorObject> {
        match self {
            Response::Ok { result, .. } => serde_json::from_value(result).map_err(|_| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    "the server result does not match the documented result object",
                )
            }),
            Response::Err { error, .. } => Err(error),
        }
    }
}

/// A server push event.
///
/// The map is boxed because a map is large compared with every other control
/// message, and a client keeps only the most recent one.
#[derive(Debug, Clone, PartialEq)]
pub enum PushEvent {
    /// A complete network map.
    Netmap(Box<Netmap>),
    /// The server cannot build this node's map and says why.
    ///
    /// An older receiver treats the unknown event name as [PushEvent::Unknown]
    /// and ignores it, which is why a new error kind can be added without a
    /// capability negotiation.
    MapError {
        /// The error the node would otherwise never see (for example a map that
        /// cannot fit one control frame).
        error: ErrorObject,
    },
    /// A change to the network map, applied on top of the version it names.
    ///
    /// Only sent to a connection that advertised `netmap-delta`.
    Delta(Box<NetmapDelta>),
    /// One slice of a map event that did not fit one control frame.
    ///
    /// Only sent to a connection that advertised `netmap-parts`.
    Part(Box<NetmapPart>),
    /// Decision notification for an access request submitted by this node.
    AccessRequestUpdate(Box<AccessRequestUpdate>),
    /// Peer-relay hosting permission and assigned peer-relay candidates with tickets.
    PeerRelays(Box<PeerRelaysEvent>),
    /// Control-coordinated peer-relay NAT hole punch (`punch`) or client wake (`wake`).
    PeerRelayPunch(Box<PeerRelayPunchEvent>),
    /// An event type this version does not implement; the receiver ignores it.
    Unknown {
        /// The event name as sent.
        event: String,
    },
}

impl PushEvent {
    /// The event name.
    pub fn event_name(&self) -> &str {
        match self {
            PushEvent::Netmap(_) => "netmap",
            PushEvent::MapError { .. } => "map_error",
            PushEvent::Delta(_) => "netmap_delta",
            PushEvent::Part(_) => "netmap_part",
            PushEvent::AccessRequestUpdate(_) => "access_request_update",
            PushEvent::PeerRelays(_) => "peer_relays",
            PushEvent::PeerRelayPunch(_) => "peer_relay_punch",
            PushEvent::Unknown { event } => event,
        }
    }

    /// Decodes an event payload.
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        json::validate(payload).map_err(FrameError::from)?;
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow, default)]
            event: Option<Cow<'a, str>>,
            #[serde(borrow, default, deserialize_with = "present_raw")]
            data: Option<&'a RawValue>,
        }
        let env: Envelope<'_> = serde_json::from_slice(payload).map_err(|_| FrameError::Schema)?;
        let event = env.event.ok_or(FrameError::Schema)?;
        let data = env.data.ok_or(FrameError::Schema)?;
        Self::from_parts(&event, data.get())
    }

    fn from_parts(event: &str, data: &str) -> Result<Self, FrameError> {
        if event == "map_error" {
            let error: ErrorObject = serde_json::from_str(data).map_err(|_| FrameError::Schema)?;
            if error.code == ErrorCode::Unknown {
                return Err(FrameError::Schema);
            }
            return Ok(PushEvent::MapError { error });
        }
        if event == "netmap_delta" {
            let delta: NetmapDelta = serde_json::from_str(data).map_err(|_| FrameError::Schema)?;
            delta.validate().map_err(|_| FrameError::Schema)?;
            return Ok(PushEvent::Delta(Box::new(delta)));
        }
        if event == "netmap_part" {
            let part: NetmapPart = serde_json::from_str(data).map_err(|_| FrameError::Schema)?;
            part.validate().map_err(|_| FrameError::Schema)?;
            return Ok(PushEvent::Part(Box::new(part)));
        }
        if event == "access_request_update" {
            let update: AccessRequestUpdate =
                serde_json::from_str(data).map_err(|_| FrameError::Schema)?;
            update.validate().map_err(|_| FrameError::Schema)?;
            return Ok(PushEvent::AccessRequestUpdate(Box::new(update)));
        }
        if event == "peer_relays" {
            // Layered decoding: an invalid peer_relays event is discarded without
            // tearing down the control connection, and an invalid entry in relays[]
            // never blocks applying host_allowed: false.
            return Ok(match PeerRelaysEvent::decode_layered(data) {
                Some(ev) => PushEvent::PeerRelays(Box::new(ev)),
                None => PushEvent::Unknown {
                    event: event.to_owned(),
                },
            });
        }
        if event == "peer_relay_punch" {
            // Invalid peer_relay_punch events are dropped silently without
            // tearing down the control connection.
            return Ok(match PeerRelayPunchEvent::decode_str_strict(data) {
                Ok(ev) => PushEvent::PeerRelayPunch(Box::new(ev)),
                Err(_) => PushEvent::Unknown {
                    event: event.to_owned(),
                },
            });
        }
        if event != "netmap" {
            return Ok(PushEvent::Unknown {
                event: event.to_owned(),
            });
        }
        let map: Netmap = serde_json::from_str(data).map_err(|_| FrameError::Schema)?;
        map.validate().map_err(|_| FrameError::Schema)?;
        Ok(PushEvent::Netmap(Box::new(map)))
    }

    /// Encodes the event as a frame payload.
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        #[derive(Serialize)]
        struct Body<'a> {
            event: &'a str,
            data: Value,
        }
        let data = match self {
            PushEvent::Netmap(map) => serde_json::to_value(map).map_err(|_| FrameError::Json)?,
            PushEvent::MapError { error } => {
                serde_json::to_value(error).map_err(|_| FrameError::Json)?
            }
            PushEvent::Delta(delta) => serde_json::to_value(delta).map_err(|_| FrameError::Json)?,
            PushEvent::Part(part) => serde_json::to_value(part).map_err(|_| FrameError::Json)?,
            PushEvent::AccessRequestUpdate(update) => {
                serde_json::to_value(update).map_err(|_| FrameError::Json)?
            }
            PushEvent::PeerRelays(ev) => serde_json::to_value(ev).map_err(|_| FrameError::Json)?,
            PushEvent::PeerRelayPunch(ev) => {
                serde_json::to_value(ev).map_err(|_| FrameError::Json)?
            }
            PushEvent::Unknown { .. } => Value::Object(Default::default()),
        };
        let payload = serde_json::to_vec(&Body {
            event: self.event_name(),
            data,
        })
        .map_err(|_| FrameError::Json)?;
        if payload.len() > MAX_CONTROL_FRAME {
            return Err(FrameError::BadLength(payload.len()));
        }
        Ok(payload)
    }
}

fn present_raw<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(deserializer).map(Some)
}

/// Anything a client can receive on the control channel.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerMessage {
    /// A response to a request.
    Response(Response),
    /// A server push event.
    Event(PushEvent),
}

impl ServerMessage {
    /// Decodes one frame payload into a response or an event.
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        let value: Value = json::from_slice(payload).map_err(FrameError::from)?;
        let object = value.as_object().ok_or(FrameError::Schema)?;
        if object.contains_key("id") {
            Response::decode(payload).map(ServerMessage::Response)
        } else if object.contains_key("event") {
            PushEvent::decode(payload).map(ServerMessage::Event)
        } else {
            Err(FrameError::Schema)
        }
    }
}

/// Zero-DOM server frame used by node control clients.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub enum ServerFrame {
    /// A successful response carrying its raw JSON object result slice.
    ResponseOk {
        /// Request id.
        id: u64,
        /// Raw JSON object slice (`{...}`).
        result: Box<RawValue>,
    },
    /// An error response.
    ResponseErr {
        /// Request id.
        id: u64,
        /// Structured error object.
        error: ErrorObject,
    },
    /// A decoded server push event.
    Event(PushEvent),
}

impl ServerFrame {
    /// Decodes one control frame payload in a single pass without building a DOM tree.
    pub fn decode(payload: &[u8]) -> Result<Self, FrameError> {
        json::validate(payload).map_err(FrameError::from)?;
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow, default, deserialize_with = "present_raw")]
            id: Option<&'a RawValue>,
            #[serde(borrow, default, deserialize_with = "present_raw")]
            result: Option<&'a RawValue>,
            #[serde(borrow, default, deserialize_with = "present_raw")]
            error: Option<&'a RawValue>,
            #[serde(borrow, default, deserialize_with = "present_raw")]
            event: Option<&'a RawValue>,
            #[serde(borrow, default, deserialize_with = "present_raw")]
            data: Option<&'a RawValue>,
        }
        let env: Envelope<'_> = serde_json::from_slice(payload).map_err(|_| FrameError::Schema)?;
        if let Some(raw_id) = env.id {
            let id: u64 = serde_json::from_str(raw_id.get()).map_err(|_| FrameError::Schema)?;
            validate_id(id).map_err(|_| FrameError::Schema)?;
            match (env.result, env.error) {
                (Some(result), None) if result.get().trim_start().starts_with('{') => {
                    Ok(ServerFrame::ResponseOk {
                        id,
                        result: result.to_owned(),
                    })
                }
                (None, Some(error)) => {
                    let error: ErrorObject =
                        serde_json::from_str(error.get()).map_err(|_| FrameError::Schema)?;
                    Ok(ServerFrame::ResponseErr {
                        id,
                        error: error.normalised(),
                    })
                }
                _ => Err(FrameError::Schema),
            }
        } else if let Some(raw_event) = env.event {
            let event: Cow<'_, str> =
                serde_json::from_str(raw_event.get()).map_err(|_| FrameError::Schema)?;
            let data = env.data.ok_or(FrameError::Schema)?;
            PushEvent::from_parts(&event, data.get()).map(ServerFrame::Event)
        } else {
            Err(FrameError::Schema)
        }
    }
}

/// Encodes one request directly into a length-prefixed frame without intermediate Value trees.
#[doc(hidden)]
pub fn encode_request_frame<T: Serialize + ?Sized>(
    id: u64,
    method: Method,
    params: &T,
) -> Result<Vec<u8>, FrameError> {
    validate_id(id).map_err(|_| FrameError::Schema)?;
    #[derive(Serialize)]
    struct Wire<'a, P: ?Sized> {
        id: u64,
        method: Method,
        params: &'a P,
    }
    let payload = serde_json::to_vec(&Wire { id, method, params }).map_err(|_| FrameError::Json)?;
    encode_frame(&payload)
}

/// Empty parameters and results: the object with no members.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyParams {}

/// An empty result object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyResult {}

/// The lock proof a node sends with its registration in a locked network.
///
/// Both strings are base64url of the signed objects from the lock module, and
/// both are byte-identical to what the node's join key carried: the proof is
/// the token's `g` and `m` members, re-sent to the server so it can verify
/// the chain before admitting the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterLock {
    /// base64url of the signed grant object.
    pub grant: String,
    /// base64url of the signed member declaration.
    pub member: String,
}

impl RegisterLock {
    /// Builds the proof from the signed objects.
    pub fn new(grant: &[u8], member: &[u8]) -> Self {
        Self {
            grant: crate::b64::encode(grant),
            member: crate::b64::encode(member),
        }
    }

    /// Decodes both objects with their signatures.
    pub fn decode(
        &self,
    ) -> Result<
        (
            crate::lock::Grant,
            [u8; crate::lock::SIGNATURE_LEN],
            crate::lock::MemberDeclaration,
            [u8; crate::lock::SIGNATURE_LEN],
        ),
        crate::errors::ErrorObject,
    > {
        use crate::errors::{ErrorCode, ErrorObject};
        let grant_bytes = crate::b64::decode(&self.grant, crate::limits::MAX_LOCK_GRANT_BYTES)
            .map_err(|_| ErrorObject::from_code(ErrorCode::JoinSecretInvalid))?;
        let member_bytes = crate::b64::decode(&self.member, crate::limits::MAX_LOCK_MEMBER_BYTES)
            .map_err(|_| ErrorObject::from_code(ErrorCode::JoinSecretInvalid))?;
        let (grant, grant_signature) = crate::lock::Grant::decode_signed(&grant_bytes)
            .map_err(|_| ErrorObject::from_code(ErrorCode::JoinSecretInvalid))?;
        let (member, member_signature) =
            crate::lock::MemberDeclaration::decode_signed(&member_bytes)
                .map_err(|_| ErrorObject::from_code(ErrorCode::JoinSecretInvalid))?;
        Ok((grant, grant_signature, member, member_signature))
    }
}

/// Parameters of the register method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterParams {
    /// Join key, required for a new or removed NodeId.
    #[serde(default)]
    pub join_secret: Option<JoinSecret>,
    /// Requested node name.
    #[serde(default)]
    pub name: Option<NodeName>,
    /// Operating system host name.
    pub hostname: String,
    /// Operating system family.
    pub os: String,
    /// CPU architecture.
    pub arch: String,
    /// Client software version.
    pub version: String,
    /// Advisory ephemerality flag.
    #[serde(default)]
    pub ephemeral: Option<bool>,
    /// The protocol version the client speaks.
    pub protocol: u16,
    /// The network lock proof of this node, present only in a locked network.
    ///
    /// Carries the grant with the network-key signature and the member
    /// declaration with the grant-key signature, exactly as the join key
    /// carried them. The server verifies the chain before it admits the node;
    /// a locked network has no other admission path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<RegisterLock>,
}

impl RegisterParams {
    /// Validates the string lengths and the protocol version.
    ///
    /// The server checks the protocol version earlier, on the raw parameters,
    /// with [check_register_protocol].
    pub fn validate(&self) -> Result<(), ErrorObject> {
        let invalid = |message: &str| ErrorObject::new(ErrorCode::InvalidParams, message);
        if self.hostname.is_empty()
            || self.hostname.len() > MAX_HOSTNAME_LEN
            || !self.hostname.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(invalid(
                "hostname must be 1 to 253 printable ASCII characters",
            ));
        }
        if !matches!(self.os.as_str(), "linux" | "macos" | "windows" | "other")
            || self.os.len() > 32
        {
            return Err(invalid("os must be linux, macos, windows or other"));
        }
        if !matches!(
            self.arch.as_str(),
            "x86_64" | "aarch64" | "armv7" | "x86" | "other"
        ) || self.arch.len() > 16
        {
            return Err(invalid("arch must be x86_64, aarch64, armv7, x86 or other"));
        }
        if self.version.is_empty()
            || self.version.len() > MAX_CLIENT_VERSION_LEN
            || !self.version.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(invalid(
                "version must be 1 to 32 printable ASCII characters",
            ));
        }
        if self.protocol != naming::PROTOCOL_VERSION {
            return Err(protocol_mismatch(
                Some(self.protocol),
                Some(&self.version),
                naming::PROTOCOL_VERSION,
                naming::PRODUCT_VERSION,
            ));
        }
        Ok(())
    }
}

/// Result of the register method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegisterResult {
    /// Assigned node name.
    pub name: NodeName,
    /// Tags granted by the join key.
    pub tags: Vec<Tag>,
    /// The network.
    #[serde(deserialize_with = "Network::read_lenient")]
    pub network: Network,
    /// UNIX seconds when this node expires, or null.
    pub expires_at: Option<u64>,
    /// A line for the person running the node, such as a version that will stop
    /// being supported. Absent when the server has nothing to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// The control endpoints (`host:port`) a node should keep for reconnecting,
    /// in the order to try them. Absent when the server does not change them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_endpoints: Option<Vec<String>>,
    /// What people call the network, which can differ from its domain suffix.
    /// Absent when the server keeps no such name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_name: Option<String>,
    /// The release the control plane suggests its nodes run. Absent when it
    /// suggests none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
}

/// Whether `text` is a release number such as `0.2.7` or `0.2.7-rc.1`: safe to
/// print and to pass to an installer.
pub fn is_release_version(text: &str) -> bool {
    text.len() <= MAX_CLIENT_VERSION_LEN && release_parts(text).is_some()
}

/// The three numbers of a release and whether it is a pre-release.
fn release_parts(text: &str) -> Option<([u32; 3], bool)> {
    let (numbers, pre) = match text.split_once('-') {
        Some((numbers, pre)) => (numbers, Some(pre)),
        None => (text, None),
    };
    if pre.is_some_and(|pre| {
        pre.is_empty() || !pre.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    }) {
        return None;
    }
    let mut parts = [0; 3];
    let mut fields = numbers.split('.');
    for part in &mut parts {
        let field = fields.next()?;
        if !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *part = field.parse().ok()?;
    }
    fields.next().is_none().then_some((parts, pre.is_some()))
}

/// Whether `candidate` is a release to move to from `current`. A pre-release
/// is never one, and a full release follows its own pre-releases.
pub fn is_newer_release(candidate: &str, current: &str) -> bool {
    match (release_parts(candidate), release_parts(current)) {
        (Some((new, false)), Some((old, pre))) => new > old || (new == old && pre),
        _ => false,
    }
}

/// Server text a person may be shown: dropped whole when it is empty, over
/// `max` bytes, or holds a control character, because a terminal interprets it.
fn display_text(text: Option<&str>, max: usize) -> Option<String> {
    let text = text?.trim();
    let allowed = !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control);
    allowed.then(|| text.to_owned())
}

impl RegisterResult {
    /// The control endpoints the server asks the node to keep.
    ///
    /// `None` when the server sent none, or when the list is empty, longer than
    /// the endpoints a join key can carry, or holds an entry that is not a valid
    /// `host:port`: a list the node cannot trust whole is not used in part.
    pub fn control_endpoint_list(&self) -> Option<Vec<crate::identity::ControlEndpoint>> {
        let list = self.control_endpoints.as_ref()?;
        if list.is_empty() || list.len() > crate::limits::MAX_JOIN_TOKEN_ENDPOINTS + 1 {
            return None;
        }
        list.iter()
            .map(|text| crate::identity::ControlEndpoint::parse(text).ok())
            .collect()
    }

    /// The notice, when it may be shown.
    ///
    /// A notice over [`crate::limits::MAX_NOTICE_LEN`] bytes, or with a control
    /// character in it (a line break, an escape sequence), is dropped whole: a
    /// terminal interprets what the server controls, and a cut or cleaned-up
    /// text would still say something the server did not write.
    pub fn display_notice(&self) -> Option<String> {
        display_text(self.notice.as_deref(), crate::limits::MAX_NOTICE_LEN)
    }

    /// The network's name, when it may be shown; checked like the notice.
    pub fn display_network_name(&self) -> Option<String> {
        display_text(
            self.network_name.as_deref(),
            crate::limits::MAX_NETWORK_NAME_LEN,
        )
    }

    /// The suggested release, when it is newer than `current`.
    pub fn newer_version(&self, current: &str) -> Option<String> {
        self.latest_version
            .as_deref()
            .filter(|latest| is_release_version(latest) && is_newer_release(latest, current))
            .map(str::to_owned)
    }
}

/// Parameters of the set_endpoints method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetEndpointsParams {
    /// Candidate addresses, at most 16.
    pub candidates: Vec<Endpoint>,
    /// Chosen relay, or null when none is chosen yet.
    pub home_relay: Option<RelayId>,
}

impl SetEndpointsParams {
    /// Validates the candidate count, uniqueness and address usability.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        if self.candidates.len() > MAX_ENDPOINTS_PER_PEER {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "no more than 16 candidate addresses may be reported",
            ));
        }
        for candidate in &self.candidates {
            let ip = candidate.addr.ip();
            if ip.is_unspecified() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
                return Err(ErrorObject::new(
                    ErrorCode::AddressInvalid,
                    "a candidate address must be a unicast IPv4 address of a local interface",
                ));
            }
        }
        let mut seen = Vec::with_capacity(self.candidates.len());
        for candidate in &self.candidates {
            if seen.contains(&candidate.addr) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidEndpoint,
                    "the same candidate address was reported twice",
                ));
            }
            seen.push(candidate.addr);
        }
        Ok(())
    }
}

/// Parameters of the set_services method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetServicesParams {
    /// Published services, at most 256.
    pub services: Vec<Service>,
    /// Roles this node is willing to play; the complete list, so an absent
    /// member withdraws every offer.
    #[serde(default, skip_serializing_if = "Offers::is_empty")]
    pub offers: Offers,
}

impl SetServicesParams {
    /// Validates the count and rejects duplicate or port-zero services.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        if !self.offers.is_canonical() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "the offers must be sorted, unique and no more than 8",
            ));
        }
        if self.services.len() > MAX_SERVICES_PER_NODE {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "no more than 256 services may be published",
            ));
        }
        let mut seen: Vec<(Proto, u16)> = Vec::with_capacity(self.services.len());
        for service in &self.services {
            if service.port == 0 {
                return Err(ErrorObject::new(
                    ErrorCode::ServiceInvalid,
                    "a published service needs a port between 1 and 65535",
                ));
            }
            if service.proto == Proto::Udp && service.available.is_some() {
                return Err(ErrorObject::new(
                    ErrorCode::ServiceInvalid,
                    "a UDP service cannot carry reachability: only a TCP probe reports it",
                ));
            }
            let key = (service.proto, service.port);
            if seen.contains(&key) {
                return Err(ErrorObject::new(
                    ErrorCode::ServiceInvalid,
                    "the same protocol and port was published twice",
                ));
            }
            seen.push(key);
        }
        Ok(())
    }
}

/// The outcome of one connection attempt, as reported to the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventResult {
    /// The access was allowed and the connection was established.
    Allowed,
    /// The policy denied the access.
    Denied,
    /// The destination did not publish the port.
    NotPublished,
}

/// Which side of the connection a node reports from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDirection {
    /// The reporting node opened the connection.
    #[default]
    Outbound,
    /// The peer opened the connection to the reporting node.
    Inbound,
}

impl EventDirection {
    fn is_outbound(&self) -> bool {
        *self == EventDirection::Outbound
    }
}

/// One connection event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionEvent {
    /// The other node.
    pub peer: NodeId,
    /// Who opened the connection. Absent means the reporting node did.
    #[serde(default, skip_serializing_if = "EventDirection::is_outbound")]
    pub dir: EventDirection,
    /// Transport protocol.
    pub proto: Proto,
    /// Port.
    pub port: u16,
    /// Outcome.
    pub result: EventResult,
    /// UNIX seconds when the attempt happened.
    pub ts: u64,
}

/// Parameters of the report_events method.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportEventsParams {
    /// Between 1 and 500 events.
    pub events: Vec<ConnectionEvent>,
}

impl ReportEventsParams {
    /// Validates the batch size and the event fields.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        if self.events.is_empty() || self.events.len() > MAX_EVENTS_PER_BATCH {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "an event batch must contain between 1 and 500 events",
            ));
        }
        for event in &self.events {
            if event.port == 0 {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "an event port must be between 1 and 65535",
                ));
            }
        }
        Ok(())
    }
}

/// Default number of nodes a minted token admits.
pub const DEFAULT_MINT_MAX_USES: u32 = 1;

/// Parameters of the mint_child_key method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintChildKeyParams {
    /// Tags for the child node: a non-empty subset of the delegation scope.
    pub tags: Vec<Tag>,
    /// Lifetime of the child node, in seconds.
    pub ttl: u64,
    /// How many nodes the returned token may admit.
    #[serde(default = "default_mint_max_uses")]
    pub max_uses: u32,
    /// Whether the token admits a persistent child instead of an ephemeral one.
    ///
    /// Leaving it out keeps the request a 0.2 node sends, so an older server
    /// that does not know the member never sees it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persistent: bool,
}

fn default_mint_max_uses() -> u32 {
    DEFAULT_MINT_MAX_USES
}

impl MintChildKeyParams {
    /// Validates the tag list, the lifetime and the use limit.
    ///
    /// The values are checked against the protocol bounds here; whether they fit
    /// the delegation scope of the calling node is a server decision.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        let invalid = |message: &str| ErrorObject::new(ErrorCode::InvalidParams, message);
        if self.tags.is_empty() {
            return Err(invalid("at least one tag is required"));
        }
        if self.tags.len() > MAX_TAGS_PER_NODE {
            return Err(invalid("too many tags"));
        }
        let mut seen = Vec::with_capacity(self.tags.len());
        for tag in &self.tags {
            if seen.contains(tag) {
                return Err(invalid("the tag list contains a duplicate"));
            }
            seen.push(tag.clone());
        }
        if self.ttl == 0 || self.ttl > MAX_MINT_TTL_SECS {
            return Err(invalid("the lifetime is outside the allowed range"));
        }
        if self.max_uses == 0 || self.max_uses > MAX_MINT_USES {
            return Err(invalid("the use limit is outside the allowed range"));
        }
        // One token per persistent child keeps every admission tied to one
        // approval on the delegating node and one audit entry.
        if self.persistent && self.max_uses != 1 {
            return Err(invalid("a persistent child token admits exactly one node"));
        }
        Ok(())
    }
}

/// Result of the mint_child_key method.
///
/// The token is a credential: it is shown to the caller once and never stored by
/// the server, and the derived Debug output never prints it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintChildKeyResult {
    /// The complete join key for the child node.
    pub token: String,
    /// UNIX seconds when the child node expires, or null when it does not.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Parent-scoped identifier for the minted child join key (e.g. `"k42"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

impl fmt::Debug for MintChildKeyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintChildKeyResult")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// Parameters of the `revoke_child_key` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeChildKeyParams {
    /// Identifier of the child join key returned by `mint_child_key` (e.g. `"k42"`).
    pub key_id: String,
}

impl RevokeChildKeyParams {
    /// Validates and parses the child key identifier (`k<u64>`).
    pub fn parse_id(&self) -> Result<u64, ErrorObject> {
        let invalid = || ErrorObject::new(ErrorCode::InvalidParams, "invalid child key identifier");
        if self.key_id.len() > 24 {
            return Err(invalid());
        }
        let digits = self.key_id.strip_prefix('k').ok_or_else(invalid)?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        digits.parse::<u64>().map_err(|_| invalid())
    }

    /// Validates the parameters against the wire bounds.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        self.parse_id().map(|_| ())
    }
}

/// Lifecycle state of an access request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestStatus {
    /// Waiting for an administrator decision.
    Pending,
    /// Approved by an administrator into a policy proposal (not yet applied).
    Approved,
    /// Denied by an administrator.
    Denied,
    /// Expired without a decision.
    Expired,
}

impl AccessRequestStatus {
    /// Wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            AccessRequestStatus::Pending => "pending",
            AccessRequestStatus::Approved => "approved",
            AccessRequestStatus::Denied => "denied",
            AccessRequestStatus::Expired => "expired",
        }
    }
}

impl fmt::Display for AccessRequestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// True for characters disallowed in wire reason and note strings: Unicode Cc
/// controls, line/paragraph separators, and Unicode Bidi_Control code points.
pub fn is_disallowed_access_request_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Validates a wire access request target: a node name, a lowercase DNS/custom
/// name (not all-numeric or ending in an all-digit label), or a 64-hex NodeId.
pub fn validate_access_request_target(target: &str) -> Result<(), ErrorObject> {
    let invalid = |message: &str| ErrorObject::new(ErrorCode::InvalidParams, message);
    if target.is_empty() || target.len() > MAX_ACCESS_REQUEST_TARGET_LEN || !target.is_ascii() {
        return Err(invalid(
            "target must be a 1 to 253 character lowercase node name, custom name, or NodeId",
        ));
    }
    if target.len() == 64 && target.parse::<NodeId>().is_ok() {
        return Ok(());
    }
    if !target.contains('.') {
        NodeName::parse(target).map_err(|_| {
            invalid("target must be a lowercase node name, custom name, or 64-character hex NodeId")
        })?;
        return Ok(());
    }
    if target.starts_with('.') || target.ends_with('.') {
        return Err(invalid("target must not start or end with a dot"));
    }
    if target.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(invalid(
            "target must be a node or custom name, not an IP address",
        ));
    }
    let mut last_label = "";
    for label in target.split('.') {
        NodeName::parse(label).map_err(|_| {
            invalid("each target DNS label must be 1 to 63 lowercase letters, digits, or hyphens")
        })?;
        last_label = label;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("the final target DNS label must not be all digits"));
    }
    Ok(())
}

/// Validates an opaque server-assigned access request identifier.
pub fn validate_access_request_id(id: &str) -> Result<(), ErrorObject> {
    if id.is_empty()
        || id.len() > MAX_ACCESS_REQUEST_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ErrorObject::new(
            ErrorCode::InvalidParams,
            "request id must be 1 to 64 ASCII letters, digits, underscores, or hyphens",
        ));
    }
    Ok(())
}

/// Validates a human-readable access request reason or administrator note.
pub fn validate_access_request_text(
    text: &str,
    max_bytes: usize,
    field: &str,
) -> Result<(), ErrorObject> {
    if text.is_empty() || text.len() > max_bytes || text.trim().is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidParams,
            format!("{field} must be 1 to {max_bytes} non-empty UTF-8 bytes"),
        ));
    }
    if text.chars().any(is_disallowed_access_request_char) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidParams,
            format!("{field} must not contain control, line-separator, or bidi characters"),
        ));
    }
    Ok(())
}

fn validate_access_request_timestamps(
    created_at: u64,
    expires_at: u64,
    status: AccessRequestStatus,
    decided_at: Option<u64>,
) -> Result<(), ErrorObject> {
    if expires_at < created_at {
        return Err(ErrorObject::new(
            ErrorCode::InvalidParams,
            "expires_at must not precede created_at",
        ));
    }
    let needs_decided = matches!(
        status,
        AccessRequestStatus::Approved | AccessRequestStatus::Denied
    );
    if needs_decided != decided_at.is_some() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidParams,
            "decided_at is required for approved and denied requests and omitted otherwise",
        ));
    }
    Ok(())
}

/// Parameters of the `request_access` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestAccessParams {
    /// Requested destination: node name, lowercase DNS/custom name, or NodeId.
    pub target: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: Proto,
    /// Destination port (`1..=65535`).
    pub port: u16,
    /// Human-readable reason (`1..=512` UTF-8 bytes).
    pub reason: String,
}

impl RequestAccessParams {
    /// Validates every field against the wire specification.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        validate_access_request_target(&self.target)?;
        if self.port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "port must be between 1 and 65535",
            ));
        }
        validate_access_request_text(&self.reason, MAX_ACCESS_REQUEST_REASON_LEN, "reason")?;
        Ok(())
    }
}

/// Result of the `request_access` method.
///
/// Lenient about unknown fields so newer servers can add optional metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestAccessResult {
    /// Server-assigned request identifier.
    pub id: String,
    /// Always `pending`.
    pub status: AccessRequestStatus,
    /// True when an active matching pending request already existed.
    pub deduplicated: bool,
    /// UNIX seconds when the request was first created.
    pub created_at: u64,
    /// UNIX seconds when an undecided request expires.
    pub expires_at: u64,
}

impl RequestAccessResult {
    /// Validates the server response fields per control spec §6.11.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        validate_access_request_id(&self.id).map_err(|_| {
            ErrorObject::new(ErrorCode::Internal, "request_access result id is invalid")
        })?;
        if self.status != AccessRequestStatus::Pending {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "request_access result status must be pending",
            ));
        }
        if self.expires_at < self.created_at {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "request_access result expires_at precedes created_at",
            ));
        }
        Ok(())
    }
}

/// One access request entry returned by `list_access_requests`.
///
/// Lenient about unknown fields because it lives inside a response `result`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessRequestRecord {
    /// Request identifier.
    pub id: String,
    /// Requested destination as submitted.
    pub target: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: Proto,
    /// Destination port (`1..=65535`).
    pub port: u16,
    /// Submitted reason.
    pub reason: String,
    /// Current status.
    pub status: AccessRequestStatus,
    /// Optional administrator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// UNIX seconds when submitted.
    pub created_at: u64,
    /// UNIX seconds when the request expires.
    pub expires_at: u64,
    /// UNIX seconds when approved or denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

impl AccessRequestRecord {
    /// Validates every field per control spec §6.12.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        validate_access_request_id(&self.id)?;
        validate_access_request_target(&self.target)?;
        if self.port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "port must be between 1 and 65535",
            ));
        }
        validate_access_request_text(&self.reason, MAX_ACCESS_REQUEST_REASON_LEN, "reason")?;
        if let Some(note) = &self.note {
            validate_access_request_text(note, MAX_ACCESS_REQUEST_NOTE_LEN, "note")?;
        }
        validate_access_request_timestamps(
            self.created_at,
            self.expires_at,
            self.status,
            self.decided_at,
        )?;
        Ok(())
    }
}

/// Result of the `list_access_requests` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListAccessRequestsResult {
    /// At most 32 access request records for this node, newest first.
    pub requests: Vec<AccessRequestRecord>,
}

impl ListAccessRequestsResult {
    /// Validates the list cap and every entry per control spec §6.12.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        if self.requests.len() > MAX_ACCESS_REQUESTS_LIST {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "list_access_requests returned more than 32 entries",
            ));
        }
        for record in &self.requests {
            record.validate().map_err(|_| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    "list_access_requests returned an invalid request record",
                )
            })?;
        }
        Ok(())
    }
}

/// Payload of the `access_request_update` server push event.
///
/// Strict schema per control spec §3.3 and §7.4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestUpdate {
    /// Request identifier.
    pub id: String,
    /// Requested destination as submitted.
    pub target: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: Proto,
    /// Destination port (`1..=65535`).
    pub port: u16,
    /// Terminal status (`approved`, `denied`, or `expired`).
    pub status: AccessRequestStatus,
    /// Optional administrator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// UNIX seconds when submitted.
    pub created_at: u64,
    /// UNIX seconds when the request expires.
    pub expires_at: u64,
    /// UNIX seconds when approved or denied (omitted for expired).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<u64>,
}

impl AccessRequestUpdate {
    /// Validates every field per control spec §7.4.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        validate_access_request_id(&self.id)?;
        validate_access_request_target(&self.target)?;
        if self.port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "port must be between 1 and 65535",
            ));
        }
        if self.status == AccessRequestStatus::Pending {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "access_request_update status must not be pending",
            ));
        }
        if let Some(note) = &self.note {
            validate_access_request_text(note, MAX_ACCESS_REQUEST_NOTE_LEN, "note")?;
        }
        validate_access_request_timestamps(
            self.created_at,
            self.expires_at,
            self.status,
            self.decided_at,
        )?;
        Ok(())
    }
}

/// Parameters of the `set_peer_relay` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetPeerRelayParams {
    /// Must be `true`; indicates the node understands `peer_relays` and `peer_relay_punch`.
    pub capable: bool,
    /// `true` only for non-mobile daemon nodes with local relay setting `on`.
    pub offer_host: bool,
}

impl SetPeerRelayParams {
    /// Validates the `set_peer_relay` parameters against the protocol rules.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        if !self.capable {
            return Err(ErrorObject::new(
                ErrorCode::InvalidParams,
                "set_peer_relay requires capable to be true",
            ));
        }
        Ok(())
    }
}

/// One verified direct UDP peer path entry reported by `report_paths`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectPeerPath {
    /// Peer node identity (64 lowercase hex).
    pub peer: NodeId,
    /// Measured direct smoothed RTT in milliseconds (`0..=65535`).
    pub rtt_ms: u16,
}

/// Parameters of the `report_paths` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportPathsParams {
    /// Verified direct UDP peer paths, sorted strictly ascending by `peer`, unique (`0..=256`).
    pub direct_peers: Vec<DirectPeerPath>,
    /// True when the node currently holds at least one authenticated UDP session to a platform relay.
    pub udp_relay_ok: bool,
}

impl ReportPathsParams {
    /// Validates count, ascending sort order, and uniqueness of `direct_peers`.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        let invalid = |msg: &str| ErrorObject::new(ErrorCode::InvalidParams, msg);
        if self.direct_peers.len() > MAX_DIRECT_PATH_PEERS {
            return Err(invalid("direct_peers exceeds the maximum of 256 entries"));
        }
        for pair in self.direct_peers.windows(2) {
            if pair[0].peer.as_bytes() >= pair[1].peer.as_bytes() {
                return Err(invalid(
                    "direct_peers must be sorted strictly ascending by peer without duplicates",
                ));
            }
        }
        Ok(())
    }
}

/// Decodes a 32-character lowercase hexadecimal 16-byte nonce.
pub fn parse_hex_nonce(text: &str) -> Option<Nonce> {
    let bytes = text.as_bytes();
    if bytes.len() != NONCE_LEN * 2 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; NONCE_LEN];
    for i in 0..NONCE_LEN {
        let hi = nibble(bytes[i * 2])?;
        let lo = nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Parameters of the `peer_relay_wake` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelayWakeParams {
    /// Peer-relay NodeId currently assigned to the caller.
    pub relay: NodeId,
    /// Target peer NodeId in the caller's `peers[]`.
    pub peer: NodeId,
    /// 32 lowercase hex chars (16-byte `HELLO` nonce for stateless `CHALLENGE`).
    pub nonce: String,
    /// The caller sends to `peer` over `relay`, and does not only measure it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_use: bool,
}

impl PeerRelayWakeParams {
    /// Validates `relay != peer` and strict 32-char lowercase hex `nonce`.
    pub fn validate(&self) -> Result<(), ErrorObject> {
        let invalid = |msg: &str| ErrorObject::new(ErrorCode::InvalidParams, msg);
        if self.relay == self.peer {
            return Err(invalid("relay and peer must be distinct nodes"));
        }
        if parse_hex_nonce(&self.nonce).is_none() {
            return Err(invalid("nonce must be 32 lowercase hexadecimal characters"));
        }
        Ok(())
    }

    /// Decodes the 16-byte nonce after validation.
    pub fn decode_nonce(&self) -> Option<Nonce> {
        parse_hex_nonce(&self.nonce)
    }
}

/// One peer-relay candidate delivered inside a `peer_relays` push event.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelayCandidate {
    /// Stable display/path identifier: `"pr-"` + first 16 lowercase hex chars of `key`.
    pub id: RelayId,
    /// Peer-relay host NodeId.
    pub key: NodeId,
    /// Validated unicast UDP candidates (`1..=4`, unique).
    pub udp: Vec<EndpointAddr>,
    /// Platform relay ID where the peer relay is reachable for chaining, or `None`.
    #[serde(default)]
    pub home_relay: Option<RelayId>,
    /// Optional scoping hint listing `peer_relay_capable` peer keys (`0..=256`, sorted unique).
    #[serde(default)]
    pub peers: Vec<NodeId>,
    /// Control-plane-signed `peer-relay-ticket/1` ticket.
    pub ticket: RelayTicket,
}

impl fmt::Debug for PeerRelayCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerRelayCandidate")
            .field("id", &self.id)
            .field("key", &self.key.short())
            .field("udp", &self.udp)
            .field("home_relay", &self.home_relay)
            .field("peers_len", &self.peers.len())
            .field("ticket", &"<redacted>")
            .finish()
    }
}

impl PeerRelayCandidate {
    /// Validates candidate id, UDP addresses, and peers list order/uniqueness (without decoding ticket).
    #[inline(never)]
    pub fn validate_fields(&self) -> Result<(), FrameError> {
        if self.id != peer_relay_id(self.key) || !validate_udp_addrs(&self.udp) {
            return Err(FrameError::Schema);
        }
        if self.peers.len() > MAX_PEER_RELAY_SCOPED_PEERS {
            return Err(FrameError::Schema);
        }
        for pair in self.peers.windows(2) {
            if pair[0].as_bytes() >= pair[1].as_bytes() {
                return Err(FrameError::Schema);
            }
        }
        Ok(())
    }

    /// Validates candidate id, UDP addresses, peers list order/uniqueness, and ticket shape.
    pub fn validate(&self) -> Result<(), FrameError> {
        self.validate_fields()?;
        if self.ticket.signature().is_err() || self.ticket.decoded_peer_relay_payload().is_err() {
            return Err(FrameError::Schema);
        }
        Ok(())
    }
}

#[inline(never)]
fn validate_udp_addrs(addrs: &[EndpointAddr]) -> bool {
    if addrs.is_empty() || addrs.len() > MAX_PEER_RELAY_UDP_ADDRS {
        return false;
    }
    for (i, addr) in addrs.iter().enumerate() {
        if !addr.is_valid_unicast_endpoint() || addrs[..i].contains(addr) {
            return false;
        }
    }
    true
}

#[inline(never)]
fn parse_udp_addrs(arr: &[Value]) -> Option<Vec<EndpointAddr>> {
    if arr.len() > MAX_PEER_RELAY_UDP_ADDRS {
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(EndpointAddr::parse(item.as_str()?).ok()?);
    }
    Some(out)
}

/// Data payload of the `peer_relays` server push event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelaysEvent {
    /// Monotonic per-connection revision (`1..=2^53-1`).
    pub version: u64,
    /// True iff the control plane permits this node to host peer relaying.
    pub host_allowed: bool,
    /// Assigned peer-relay candidates (`0..=8`, sorted strictly ascending by `key`).
    pub relays: Vec<PeerRelayCandidate>,
}

impl PeerRelaysEvent {
    /// Validates strict top-level fields and every candidate entry.
    pub fn validate(&self) -> Result<(), FrameError> {
        if self.version == 0 || self.version > MAX_JSON_SAFE_INT as u64 {
            return Err(FrameError::Schema);
        }
        if self.relays.len() > MAX_PEER_RELAYS_EVENT {
            return Err(FrameError::Schema);
        }
        for pair in self.relays.windows(2) {
            if pair[0].key.as_bytes() >= pair[1].key.as_bytes() {
                return Err(FrameError::Schema);
            }
        }
        for candidate in &self.relays {
            candidate.validate()?;
        }
        Ok(())
    }

    /// Strict bounded decode of a standalone `peer_relays` data JSON object.
    pub fn decode_strict(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() > MAX_CONTROL_FRAME {
            return Err(FrameError::BadLength(bytes.len()));
        }
        json::validate(bytes).map_err(FrameError::from)?;
        let text = std::str::from_utf8(bytes).map_err(|_| FrameError::Schema)?;
        let val = json::parse_value_str(text).ok_or(FrameError::Schema)?;
        let obj = val.as_object().ok_or(FrameError::Schema)?;
        if obj.len() != 3 {
            return Err(FrameError::Schema);
        }
        let version = obj
            .get("version")
            .and_then(Value::as_u64)
            .ok_or(FrameError::Schema)?;
        let host_allowed = obj
            .get("host_allowed")
            .and_then(Value::as_bool)
            .ok_or(FrameError::Schema)?;
        let relays_arr = obj
            .get("relays")
            .and_then(Value::as_array)
            .ok_or(FrameError::Schema)?;
        if relays_arr.len() > MAX_PEER_RELAYS_EVENT {
            return Err(FrameError::Schema);
        }
        let mut relays = Vec::with_capacity(relays_arr.len());
        for raw in relays_arr {
            relays.push(parse_peer_relay_candidate(raw).ok_or(FrameError::Schema)?);
        }
        let ev = Self {
            version,
            host_allowed,
            relays,
        };
        ev.validate()?;
        Ok(ev)
    }

    /// Layered decode used by `PushEvent`: validates strict top-level schema and
    /// key ordering, then decodes and validates each candidate entry independently
    /// so a malformed entry cannot block `host_allowed: false` revocation.
    #[inline(never)]
    pub fn decode_layered(data: &str) -> Option<Self> {
        if data.len() > MAX_CONTROL_FRAME {
            return None;
        }
        json::validate(data.as_bytes()).ok()?;
        let val = json::parse_value_str(data)?;
        let obj = val.as_object()?;
        if obj.len() != 3 {
            return None;
        }
        let version = obj.get("version")?.as_u64()?;
        let host_allowed = obj.get("host_allowed")?.as_bool()?;
        let relays_arr = obj.get("relays")?.as_array()?;
        if version == 0
            || version > MAX_JSON_SAFE_INT as u64
            || relays_arr.len() > MAX_PEER_RELAYS_EVENT
        {
            return None;
        }
        let mut prev_key: Option<NodeId> = None;
        let mut valid_relays = Vec::with_capacity(relays_arr.len());
        for raw in relays_arr {
            // Check top-level unique ascending key order across entries that carry a key.
            if let Some(key) = raw.as_object().and_then(|m| json::map_node_id(m, "key")) {
                if let Some(prev) = prev_key {
                    if prev.as_bytes() >= key.as_bytes() {
                        return None;
                    }
                }
                prev_key = Some(key);
            }
            if let Some(candidate) = parse_peer_relay_candidate(raw) {
                if candidate.validate_fields().is_ok()
                    && candidate.ticket.signature().is_ok()
                    && candidate.ticket.decoded_peer_relay_payload().is_ok()
                {
                    valid_relays.push(candidate);
                }
            }
        }
        Some(Self {
            version,
            host_allowed,
            relays: valid_relays,
        })
    }
}

fn parse_peer_relay_candidate(val: &Value) -> Option<PeerRelayCandidate> {
    let m = val.as_object()?;
    if !json::has_only_keys(m, &["id", "key", "udp", "home_relay", "peers", "ticket"]) {
        return None;
    }
    let id = RelayId::parse(json::map_str(m, "id")?).ok()?;
    let key = json::map_node_id(m, "key")?;
    let udp = parse_udp_addrs(m.get("udp")?.as_array()?)?;
    let home_relay = match m.get("home_relay") {
        None | Some(Value::Null) => None,
        Some(v) => Some(RelayId::parse(v.as_str()?).ok()?),
    };
    let peers = match m.get("peers") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array()?;
            if arr.len() > MAX_PEER_RELAY_SCOPED_PEERS {
                return None;
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(NodeId::from_hex(item.as_str()?).ok()?);
            }
            out
        }
    };
    let t = m.get("ticket")?.as_object()?;
    if t.len() != 2 {
        return None;
    }
    let ticket = RelayTicket {
        payload: json::map_str(t, "payload")?.to_owned(),
        sig: json::map_str(t, "sig")?.to_owned(),
    };
    Some(PeerRelayCandidate {
        id,
        key,
        udp,
        home_relay,
        peers,
        ticket,
    })
}

/// Kind of a `peer_relay_punch` server push event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRelayPunchKind {
    /// Instructs a peer-relay host `R` to emit stateless `CHALLENGE` pinhole openers.
    Punch,
    /// Instructs a peer `B` to authenticate on peer relay `R`.
    Wake,
}

/// Data payload of the `peer_relay_punch` server push event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRelayPunchEvent {
    /// `"punch"` or `"wake"`.
    pub kind: PeerRelayPunchKind,
    /// Requesting client NodeId (`A`).
    pub node: NodeId,
    /// Peer-relay NodeId (`R`).
    pub relay: NodeId,
    /// Required 32-char lowercase hex nonce for `"punch"`; omitted for `"wake"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Required `1..=4` validated unicast UDP endpoints for `"punch"`; omitted for `"wake"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addrs: Option<Vec<EndpointAddr>>,
}

impl PeerRelayPunchEvent {
    /// Validates kind-specific required/forbidden fields, nonce hex, and unicast addresses.
    pub fn validate(&self) -> Result<(), FrameError> {
        if self.node == self.relay {
            return Err(FrameError::Schema);
        }
        match self.kind {
            PeerRelayPunchKind::Punch => {
                let nonce = self.nonce.as_deref().ok_or(FrameError::Schema)?;
                if parse_hex_nonce(nonce).is_none() {
                    return Err(FrameError::Schema);
                }
                let addrs = self.addrs.as_ref().ok_or(FrameError::Schema)?;
                if !validate_udp_addrs(addrs) {
                    return Err(FrameError::Schema);
                }
            }
            PeerRelayPunchKind::Wake => {
                if self.nonce.is_some() || self.addrs.is_some() {
                    return Err(FrameError::Schema);
                }
            }
        }
        Ok(())
    }

    /// Decodes the 16-byte punch nonce when present and valid.
    pub fn decode_nonce(&self) -> Option<Nonce> {
        self.nonce.as_deref().and_then(parse_hex_nonce)
    }

    /// Strict bounded decode of a standalone `peer_relay_punch` data JSON object.
    pub fn decode_strict(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() > MAX_CONTROL_FRAME {
            return Err(FrameError::BadLength(bytes.len()));
        }
        json::validate(bytes).map_err(FrameError::from)?;
        let text = std::str::from_utf8(bytes).map_err(|_| FrameError::Schema)?;
        Self::decode_str_strict(text)
    }

    #[inline(never)]
    fn decode_str_strict(data: &str) -> Result<Self, FrameError> {
        if data.len() > MAX_CONTROL_FRAME {
            return Err(FrameError::BadLength(data.len()));
        }
        let val = json::parse_value_str(data).ok_or(FrameError::Schema)?;
        let obj = val.as_object().ok_or(FrameError::Schema)?;
        if !json::has_only_keys(obj, &["kind", "node", "relay", "nonce", "addrs"]) {
            return Err(FrameError::Schema);
        }
        let kind = match json::map_str(obj, "kind") {
            Some("punch") => PeerRelayPunchKind::Punch,
            Some("wake") => PeerRelayPunchKind::Wake,
            _ => return Err(FrameError::Schema),
        };
        let node = json::map_node_id(obj, "node").ok_or(FrameError::Schema)?;
        let relay = json::map_node_id(obj, "relay").ok_or(FrameError::Schema)?;
        if node == relay {
            return Err(FrameError::Schema);
        }
        let (nonce, addrs) = match kind {
            PeerRelayPunchKind::Punch => {
                let n = json::map_str(obj, "nonce").ok_or(FrameError::Schema)?;
                if parse_hex_nonce(n).is_none() {
                    return Err(FrameError::Schema);
                }
                let a = parse_udp_addrs(
                    obj.get("addrs")
                        .and_then(Value::as_array)
                        .ok_or(FrameError::Schema)?,
                )
                .ok_or(FrameError::Schema)?;
                if !validate_udp_addrs(&a) {
                    return Err(FrameError::Schema);
                }
                (Some(n.to_owned()), Some(a))
            }
            PeerRelayPunchKind::Wake => {
                if !matches!(obj.get("nonce"), None | Some(Value::Null))
                    || !matches!(obj.get("addrs"), None | Some(Value::Null))
                {
                    return Err(FrameError::Schema);
                }
                (None, None)
            }
        };
        Ok(Self {
            kind,
            node,
            relay,
            nonce,
            addrs,
        })
    }
}

/// The members of `register` that every protocol version keeps in the same
/// place, read before the strict parameter schema.
///
/// A client of another version may send members this version does not know,
/// and the strict schema would reject them as invalid parameters. Reading the
/// protocol version first is what lets the server answer with the one error
/// that says which side to upgrade.
#[derive(Debug, Clone, Default, Deserialize)]
struct RegisterVersion {
    #[serde(default)]
    protocol: Option<serde_json::Value>,
    #[serde(default)]
    version: Option<serde_json::Value>,
}

/// Checks the protocol version of a `register` request before its parameters
/// are decoded; `params` is the raw parameter object.
///
/// The error is the exact object the server sends before it closes the
/// connection.
pub fn check_register_protocol(params: &serde_json::Value) -> Result<(), ErrorObject> {
    check_register_protocol_with(params, &Sites::default())
}

/// [check_register_protocol] for a control plane configured with its own
/// download and documentation addresses.
pub fn check_register_protocol_with(
    params: &serde_json::Value,
    sites: &Sites,
) -> Result<(), ErrorObject> {
    let seen = RegisterVersion::deserialize(params).unwrap_or_default();
    let protocol = seen
        .protocol
        .as_ref()
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u16::try_from(value).ok());
    if protocol == Some(naming::PROTOCOL_VERSION) {
        return Ok(());
    }
    let version = seen.version.as_ref().and_then(serde_json::Value::as_str);
    Err(protocol_mismatch_with(
        protocol,
        version,
        naming::PROTOCOL_VERSION,
        naming::PRODUCT_VERSION,
        sites,
    ))
}

/// Where the control plane sends people to install and to read: the download
/// site and the documentation site it is configured with.
///
/// A staging control plane points at the staging sites, where its release is;
/// the production addresses are only the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sites {
    download: String,
    docs: String,
}

impl Default for Sites {
    /// The addresses this build was made with (see `naming::download_base`).
    fn default() -> Self {
        Self {
            download: naming::download_base().to_owned(),
            docs: naming::docs_base().to_owned(),
        }
    }
}

impl Sites {
    /// The configured addresses; an unset one keeps its default. A value has to
    /// be an `http(s)` address of printable characters without spaces, at most
    /// 200 long, because it is repeated to every node that registers.
    pub fn new(download: Option<&str>, docs: Option<&str>) -> Result<Self, String> {
        let mut sites = Self::default();
        if let Some(url) = download {
            sites.download = Self::clean(url, "download address")?;
        }
        if let Some(url) = docs {
            sites.docs = Self::clean(url, "documentation address")?;
        }
        Ok(sites)
    }

    fn clean(url: &str, what: &str) -> Result<String, String> {
        let url = url.trim_end_matches('/');
        let printable = url.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !(url.starts_with("https://") || url.starts_with("http://"))
            || url.len() > 200
            || !printable
        {
            return Err(format!(
                "The {what} has to be an http or https address without spaces."
            ));
        }
        Ok(url.to_owned())
    }

    /// The command that installs `release` on a node.
    fn install_command(&self, release: &str) -> String {
        format!(
            "curl -fsSL {} | sh -s -- --version {release}",
            self.download
        )
    }
}

/// The `version_unsupported` error for a node that speaks `node_protocol`
/// (absent when it did not say) and a control plane that speaks
/// `server_protocol`.
///
/// It names both releases (the control plane's with its build, so two builds
/// of one version can be told apart) and tells the operator which side to
/// upgrade to which release, with the command or the page that does it: the
/// older side moves to the release of the newer one.
pub fn protocol_mismatch(
    node_protocol: Option<u16>,
    node_version: Option<&str>,
    server_protocol: u16,
    server_version: &str,
) -> ErrorObject {
    protocol_mismatch_with(
        node_protocol,
        node_version,
        server_protocol,
        server_version,
        &Sites::default(),
    )
}

/// [protocol_mismatch] with the download and documentation addresses the
/// control plane is configured with.
pub fn protocol_mismatch_with(
    node_protocol: Option<u16>,
    node_version: Option<&str>,
    server_protocol: u16,
    server_version: &str,
    sites: &Sites,
) -> ErrorObject {
    // The node's version string comes from the wire: only a short printable
    // one is repeated back.
    let node_version = node_version.filter(|text| {
        !text.is_empty()
            && text.len() <= MAX_CLIENT_VERSION_LEN
            && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
    });
    let node_release = node_version.map_or_else(
        || "an unknown Latchet release".to_owned(),
        |version| format!("Latchet {version}"),
    );
    let server_build = match naming::BUILD_COMMIT {
        "" | "unknown" => String::new(),
        commit => format!("build {commit}, "),
    };
    let server_release =
        format!("Latchet {server_version} ({server_build}protocol {server_protocol})");
    let (message, hint) = match node_protocol {
        Some(protocol) if protocol > server_protocol => (
            format!(
                "This node runs {node_release} (protocol {protocol}). \
                 The control plane runs {server_release}. \
                 The control plane is older than this node."
            ),
            // The reader may not run the control plane, so the hint says what
            // it needs before it says where to read about doing it.
            match node_version {
                Some(version) => format!(
                    "The control plane needs Latchet {version} to work with this node. \
                     If you run the control plane yourself, see {}/operator/server for the steps.",
                    sites.docs
                ),
                None => format!(
                    "The control plane needs the release this node runs to work with it. \
                     If you run the control plane yourself, see {}/operator/server for the steps.",
                    sites.docs
                ),
            },
        ),
        older => {
            let protocol = older.map_or_else(String::new, |p| format!(" (protocol {p})"));
            let reason = match (node_version, older) {
                (Some(version), _) if version == server_version => {
                    format!("Both are version {version}, but they are different builds.")
                }
                (_, Some(_)) => "Their protocols differ.".to_owned(),
                (_, None) => {
                    "This node is too old to speak the control plane's protocol.".to_owned()
                }
            };
            (
                format!(
                    "This node runs {node_release}{protocol}. \
                     The control plane runs {server_release}. {reason}"
                ),
                format!(
                    "Upgrade this node to Latchet {server_version}, the release the control plane runs. \
                     See {}/operator/install for the steps, or run: {}",
                    sites.docs,
                    sites.install_command(server_version)
                ),
            )
        }
    };
    ErrorObject::new(ErrorCode::VersionUnsupported, message).with_hint(hint)
}

#[cfg(test)]
mod tests;
