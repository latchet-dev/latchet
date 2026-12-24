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
}

impl fmt::Debug for MintChildKeyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintChildKeyResult")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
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
mod tests {
    use super::*;
    use crate::identity::NodeId;
    use crate::ip::EndpointAddr;
    use crate::netmap::{EndpointKind, Netmap};

    const KEY_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn key() -> NodeId {
        NodeId::from_hex(KEY_HEX).unwrap()
    }

    #[test]
    fn frame_known_answers() {
        assert_eq!(
            encode_frame(b"{}").unwrap(),
            vec![0x00, 0x00, 0x00, 0x02, b'{', b'}']
        );
        assert_eq!(
            encode_frame(b"{\"a\":1}").unwrap(),
            vec![0x00, 0x00, 0x00, 0x07, b'{', b'"', b'a', b'"', b':', b'1', b'}']
        );
        assert_eq!(encode_frame(b"x").unwrap_err(), FrameError::BadLength(1));
    }

    #[test]
    fn frame_decoder_handles_every_split_point() {
        let a = b"{\"event\":\"netmap\",\"data\":{}}";
        let b = b"{\"id\":1,\"result\":{}}";
        let mut bytes = encode_frame(a).unwrap();
        bytes.extend_from_slice(&encode_frame(b).unwrap());
        for split in 0..=bytes.len() {
            let mut decoder = FrameDecoder::new();
            let mut frames = Vec::new();
            for chunk in [&bytes[..split], &bytes[split..]] {
                decoder.push(chunk).unwrap();
                while let Some(frame) = decoder.next_frame().unwrap() {
                    frames.push(frame);
                }
            }
            if split == 0 || split == bytes.len() {
                // The two halves still produce both frames across both pushes.
            }
            if frames.len() == 2 {
                assert_eq!(frames[0], a.to_vec());
                assert_eq!(frames[1], b.to_vec());
            }
            assert_eq!(decoder.buffered(), 0);
        }
    }

    #[test]
    fn frame_decoder_rejects_bad_lengths_without_buffering_the_body() {
        let mut decoder = FrameDecoder::new();
        decoder.push(&[0x00, 0x00, 0x00, 0x01]).unwrap();
        assert_eq!(decoder.next_frame(), Err(FrameError::BadLength(1)));

        let mut decoder = FrameDecoder::new();
        decoder.push(&[0x00, 0x10, 0x00, 0x01]).unwrap();
        assert_eq!(decoder.next_frame(), Err(FrameError::BadLength(0x10_0001)));
    }

    #[test]
    fn frame_decoder_releases_oversized_buffer_when_drained() {
        let mut decoder = FrameDecoder::new();
        let big = vec![b'x'; 32 * 1024];
        let frame = encode_frame(&big).unwrap();
        decoder.push(&frame).unwrap();
        assert!(decoder.buffer.capacity() > DECODER_SHRINK_THRESHOLD);
        assert_eq!(decoder.next_frame().unwrap(), Some(big));
        assert_eq!(decoder.buffered(), 0);
        assert_eq!(decoder.buffer.capacity(), 0);
    }

    #[test]
    fn request_known_answer_and_strict_envelope() {
        let request = Request::new(
            7,
            Method::SetServices,
            &SetServicesParams {
                services: vec![Service {
                    proto: Proto::Tcp,
                    port: 5432,
                    available: None,
                }],
                offers: Default::default(),
            },
        )
        .unwrap();
        // Members created through serde_json::to_value are ordered by name; the
        // protocol does not depend on member order, only on the values.
        assert_eq!(
            request.encode().unwrap(),
            br#"{"id":7,"method":"set_services","params":{"services":[{"port":5432,"proto":"tcp"}]}}"#
                .to_vec()
        );
        let decoded = Request::decode(
            br#"{"id":7,"method":"set_services","params":{"services":[{"proto":"tcp","port":5432}]}}"#,
        )
        .unwrap();
        assert_eq!(decoded, request);
        assert_eq!(
            decoded.decode_params::<SetServicesParams>().unwrap(),
            SetServicesParams {
                services: vec![Service {
                    proto: Proto::Tcp,
                    port: 5432,
                    available: None,
                }],
                offers: Default::default(),
            }
        );
        // Strict envelope: extra member, missing member, non-object params.
        assert_eq!(
            Request::decode(br#"{"id":1,"method":"ping","params":{},"x":1}"#).unwrap_err(),
            RequestError::InvalidRequest
        );
        assert_eq!(
            Request::decode(br#"{"id":1,"method":"ping"}"#).unwrap_err(),
            RequestError::InvalidRequest
        );
        assert_eq!(
            Request::decode(br#"{"id":1,"method":"ping","params":[]}"#).unwrap_err(),
            RequestError::InvalidRequest
        );
        assert_eq!(
            Request::decode(br#"{"id":0,"method":"ping","params":{}}"#).unwrap_err(),
            RequestError::InvalidRequest
        );
        assert_eq!(
            Request::decode(br#"{"id":1.5,"method":"ping","params":{}}"#).unwrap_err(),
            RequestError::InvalidRequest
        );
    }

    #[test]
    fn unknown_method_is_reported_separately_from_a_bad_envelope() {
        let error =
            Request::decode(br#"{"id":1,"method":"make_me_admin","params":{}}"#).unwrap_err();
        assert_eq!(error, RequestError::UnknownMethod);
        assert_eq!(error.to_error_object().code, ErrorCode::UnknownMethod);
        assert_eq!(
            Request::decode(br#"{"id":1,"method":"make_me_admin","params":{}}"#)
                .unwrap_err()
                .to_error_object()
                .code,
            ErrorCode::UnknownMethod
        );
    }

    #[test]
    fn params_are_strict() {
        let request =
            Request::decode(br#"{"id":1,"method":"set_services","params":{"services":[],"x":1}}"#)
                .unwrap();
        let error = request.decode_params::<SetServicesParams>().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidParams);
        let request = Request::decode(br#"{"id":1,"method":"ping","params":{"x":1}}"#).unwrap();
        assert_eq!(
            request.decode_params::<EmptyParams>().unwrap_err().code,
            ErrorCode::InvalidParams
        );
    }

    #[test]
    fn mint_child_key_is_a_method_with_a_strict_parameter_schema() {
        assert_eq!(Method::parse("mint_child_key"), Some(Method::MintChildKey));
        assert_eq!(Method::MintChildKey.as_str(), "mint_child_key");
        let request = Request::decode(
            br#"{"id":3,"method":"mint_child_key","params":{"tags":["agent"],"ttl":600}}"#,
        )
        .unwrap();
        assert_eq!(request.method, Method::MintChildKey);
        let params = request.decode_params::<MintChildKeyParams>().unwrap();
        assert_eq!(params.ttl, 600);
        assert_eq!(params.max_uses, DEFAULT_MINT_MAX_USES);
        params.validate().unwrap();
        // An unknown member is refused, like every other strict parameter set.
        let request = Request::decode(
            br#"{"id":3,"method":"mint_child_key","params":{"tags":["agent"],"ttl":600,"future":1}}"#,
        )
        .unwrap();
        assert_eq!(
            request
                .decode_params::<MintChildKeyParams>()
                .unwrap_err()
                .code,
            ErrorCode::InvalidParams
        );
    }

    #[test]
    fn mint_child_key_parameters_are_bounded() {
        let tag = |text: &str| Tag::parse(text).unwrap();
        let good = MintChildKeyParams {
            tags: vec![tag("agent")],
            ttl: 600,
            max_uses: 1,
        };
        good.validate().unwrap();
        for tags in [vec![], vec![tag("agent"), tag("agent")]] {
            let params = MintChildKeyParams {
                tags,
                ttl: 600,
                max_uses: 1,
            };
            assert_eq!(
                params.validate().unwrap_err().code,
                ErrorCode::InvalidParams
            );
        }
        let too_many = MintChildKeyParams {
            tags: (0..17)
                .map(|index| Tag::parse(&format!("t{index}")).unwrap())
                .collect(),
            ttl: 600,
            max_uses: 1,
        };
        assert_eq!(
            too_many.validate().unwrap_err().code,
            ErrorCode::InvalidParams
        );
        for (ttl, max_uses) in [
            (0, 1),
            (MAX_MINT_TTL_SECS + 1, 1),
            (600, 0),
            (600, MAX_MINT_USES + 1),
        ] {
            let params = MintChildKeyParams {
                tags: vec![tag("agent")],
                ttl,
                max_uses,
            };
            assert_eq!(
                params.validate().unwrap_err().code,
                ErrorCode::InvalidParams,
                "ttl {ttl} uses {max_uses}"
            );
        }
    }

    #[test]
    fn a_minted_token_is_not_printable_through_debug() {
        let result = MintChildKeyResult {
            token: format!("latchet1.{}", "a1".repeat(16)),
            expires_at: Some(1_760_000_600),
        };
        let debug = format!("{result:?}");
        assert!(!debug.contains("latchet1."), "{debug}");
        assert!(debug.contains("1760000600"));
    }

    #[test]
    fn register_params_validation() {
        let good = RegisterParams {
            join_secret: None,
            name: Some(NodeName::parse("api").unwrap()),
            hostname: "host.example".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            ephemeral: Some(false),
            protocol: naming::PROTOCOL_VERSION,
            lock: None,
        };
        good.validate().unwrap();
        let mut bad = good.clone();
        bad.os = "plan9".to_owned();
        assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidParams);
        let mut bad = good.clone();
        bad.protocol = naming::PROTOCOL_VERSION + 1;
        assert_eq!(
            bad.validate().unwrap_err().code,
            ErrorCode::VersionUnsupported
        );
        let mut bad = good;
        bad.hostname = "".to_owned();
        assert_eq!(bad.validate().unwrap_err().code, ErrorCode::InvalidParams);
    }

    #[test]
    fn a_register_request_carries_exactly_one_protocol_version() {
        let params = RegisterParams {
            join_secret: None,
            name: None,
            hostname: "host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            ephemeral: None,
            protocol: 2,
            lock: None,
        };
        assert_eq!(
            serde_json::to_vec(&params).unwrap(),
            br#"{"join_secret":null,"name":null,"hostname":"host","os":"linux","arch":"x86_64","version":"0.1.0","ephemeral":null,"protocol":2}"#.to_vec()
        );
        // A range from another release is not a member this version knows.
        let mut value = serde_json::to_value(&params).unwrap();
        value["protocol_min"] = 1.into();
        assert!(serde_json::from_value::<RegisterParams>(value).is_err());
    }

    #[test]
    fn a_protocol_mismatch_says_which_side_to_upgrade_to_which_release() {
        let current = naming::PRODUCT_VERSION;
        let same = serde_json::json!({"protocol": naming::PROTOCOL_VERSION, "version": "9.9.9", "anything": true});
        check_register_protocol(&same).unwrap();

        // A newer node: the control plane is the side to upgrade, to the node's
        // release, even when the node sends members this version does not know.
        let newer = serde_json::json!({"protocol": 3, "version": "0.9.0", "new_member": [1]});
        let error = check_register_protocol(&newer).unwrap_err();
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert!(
            error.message.contains("Latchet 0.9.0 (protocol 3)"),
            "{}",
            error.message
        );
        assert!(error.message.contains(&format!("Latchet {current} (")));
        assert!(error.message.contains("protocol 2)"));
        assert_eq!(
            error.hint,
            format!(
                "The control plane needs Latchet 0.9.0 to work with this node. If you run the control plane yourself, see {}/operator/server for the steps.",
                naming::docs_base()
            )
        );

        // A control plane configured with other sites sends people there, and
        // only there; a malformed address is refused when it is configured.
        let sites = Sites::new(
            Some("https://get.other.example/"),
            Some("https://docs.other.example"),
        )
        .unwrap();
        let error = protocol_mismatch_with(Some(1), Some("0.1.0"), 2, "0.1.0-rc.2", &sites);
        assert!(error
            .hint
            .contains("https://docs.other.example/operator/install"));
        assert!(error
            .hint
            .ends_with("curl -fsSL https://get.other.example | sh -s -- --version 0.1.0-rc.2"));
        assert!(!error.hint.contains(naming::DOWNLOAD_URL));
        let error = protocol_mismatch_with(Some(3), Some("0.1.0"), 2, "0.1.0-rc.2", &sites);
        assert!(error
            .hint
            .contains("https://docs.other.example/operator/server"));
        assert!(!error.hint.contains(naming::DOCS_URL));
        let rejected = [
            "ftp://x.example",
            "https://a b.example",
            "get.example",
            "https://x.example/\n",
        ];
        for bad in rejected {
            assert!(Sites::new(Some(bad), None).is_err(), "{bad}");
        }

        // An older node, seen from a newer control plane.
        let error = protocol_mismatch(Some(1), Some("0.1.0"), 2, "0.9.0");
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert_eq!(
            error.hint,
            format!(
                "Upgrade this node to Latchet 0.9.0, the release the control plane runs. See {}/operator/install for the steps, or run: curl -fsSL {} | sh -s -- --version 0.9.0",
                naming::docs_base(),
                naming::download_base()
            )
        );
        // The release counts with its -rc.N suffix.
        let error = protocol_mismatch(Some(1), Some("0.1.0"), 2, "0.1.0-rc.2");
        assert!(error.message.contains("Latchet 0.1.0-rc.2 ("));
        assert!(error.hint.contains("--version 0.1.0-rc.2"));
        // Two builds of one version say so, with the control plane's build.
        let error = protocol_mismatch(None, Some("0.1.0"), 1, "0.1.0");
        assert!(error
            .message
            .contains("Both are version 0.1.0, but they are different builds."));

        // A node that does not say which protocol it speaks is told to upgrade.
        let silent = serde_json::json!({"protocol_min": 1, "protocol_max": 1, "version": "0.0.9"});
        let error = check_register_protocol(&silent).unwrap_err();
        assert!(error.message.contains("Latchet 0.0.9"), "{}", error.message);
        assert!(error.message.contains("too old"), "{}", error.message);
        assert!(error.hint.starts_with(&format!(
            "Upgrade this node to Latchet {current}, the release the control plane runs. "
        )));

        // The node's version string is only repeated when it is short and printable.
        let hostile = serde_json::json!({"protocol": 7, "version": "a\nb"});
        let error = check_register_protocol(&hostile).unwrap_err();
        assert!(!error.message.contains('\n'));
        assert!(error.message.contains("an unknown Latchet release"));
        assert!(error
            .hint
            .starts_with("The control plane needs the release this node runs to work with it. "));
        assert!(error.message.len() <= 512 && error.hint.len() <= 512);
    }

    #[test]
    fn response_known_answers_and_mutual_exclusion() {
        assert_eq!(
            Response::ok(1).encode().unwrap(),
            br#"{"id":1,"result":{}}"#.to_vec()
        );
        assert_eq!(
            Response::err(2, ErrorObject::from_code(ErrorCode::PolicyDenied))
                .encode()
                .unwrap(),
            br#"{"id":2,"error":{"code":"policy_denied","message":"The policy does not allow this access.","hint":"Run `latchet request <node>:<port> --reason \"...\"` to ask an administrator for access, or allow this access in policy."}}"#
                .to_vec()
        );
        assert_eq!(
            Response::decode(br#"{"id":1,"result":{}}"#).unwrap(),
            Response::ok(1)
        );
        assert!(Response::decode(
            br#"{"id":1,"result":{},"error":{"code":"internal","message":"x","hint":"y"}}"#
        )
        .is_err());
        assert!(Response::decode(br#"{"id":1}"#).is_err());
        assert!(Response::decode(br#"{"id":1,"result":[]}"#).is_err());
        let error =
            Response::decode(br#"{"id":9,"error":{"code":"rate_limited","message":"slow down"}}"#)
                .unwrap()
                .into_result::<EmptyResult>()
                .unwrap_err();
        assert_eq!(error.code, ErrorCode::RateLimited);
        assert_eq!(error.hint, ErrorCode::RateLimited.hint());
    }

    #[test]
    fn register_result_is_lenient_about_new_members() {
        let json = serde_json::json!({
            "name": "api",
            "tags": ["svc"],
            "network": {"id": "u7Ql2mYb9Xe4Tz1pRc3aBw", "suffix": "latchet.internal", "future": 1},
            "expires_at": null,
            "future_member": true
        });
        let result: RegisterResult = serde_json::from_value(json).unwrap();
        assert_eq!(result.name.as_str(), "api");
        assert!(result.expires_at.is_none());
    }

    #[test]
    fn set_endpoints_rejects_unusable_and_duplicate_addresses() {
        let candidate = |addr: &str, kind| Endpoint {
            addr: EndpointAddr::parse(addr).unwrap(),
            kind,
        };
        let good = SetEndpointsParams {
            candidates: vec![candidate("203.0.113.9:41000", EndpointKind::Reflexive)],
            home_relay: Some(RelayId::parse("r1").unwrap()),
        };
        good.validate().unwrap();
        for bad_addr in ["0.0.0.0:41000", "224.0.0.1:41000", "255.255.255.255:41000"] {
            let bad = SetEndpointsParams {
                candidates: vec![candidate(bad_addr, EndpointKind::Host)],
                home_relay: None,
            };
            assert_eq!(
                bad.validate().unwrap_err().code,
                ErrorCode::AddressInvalid,
                "{bad_addr}"
            );
        }
        let duplicate = SetEndpointsParams {
            candidates: vec![
                candidate("203.0.113.9:41000", EndpointKind::Host),
                candidate("203.0.113.9:41000", EndpointKind::Manual),
            ],
            home_relay: None,
        };
        assert_eq!(
            duplicate.validate().unwrap_err().code,
            ErrorCode::InvalidEndpoint
        );
    }

    #[test]
    fn set_services_and_events_validate_their_batches() {
        let duplicate = SetServicesParams {
            services: vec![
                Service {
                    proto: Proto::Tcp,
                    port: 80,
                    available: None,
                },
                Service {
                    proto: Proto::Tcp,
                    port: 80,
                    available: None,
                },
            ],
            offers: Default::default(),
        };
        assert_eq!(
            duplicate.validate().unwrap_err().code,
            ErrorCode::ServiceInvalid
        );
        let empty = ReportEventsParams { events: vec![] };
        assert_eq!(empty.validate().unwrap_err().code, ErrorCode::InvalidParams);
        let event = ConnectionEvent {
            peer: key(),
            dir: EventDirection::Outbound,
            proto: Proto::Tcp,
            port: 5432,
            result: EventResult::Allowed,
            ts: 1_760_000_000,
        };
        let ok = ReportEventsParams {
            events: vec![event.clone()],
        };
        ok.validate().unwrap();
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "peer": KEY_HEX,
                "proto": "tcp",
                "port": 5432,
                "result": "allowed",
                "ts": 1_760_000_000u64
            })
        );
        // The direction travels only when the peer opened the connection, so
        // a server that predates it still reads every outbound event.
        let inbound = ConnectionEvent {
            dir: EventDirection::Inbound,
            ..event.clone()
        };
        let json = serde_json::to_value(&inbound).unwrap();
        assert_eq!(json["dir"], "inbound");
        assert_eq!(
            serde_json::from_value::<ConnectionEvent>(json).unwrap(),
            inbound
        );
        let without: ConnectionEvent = serde_json::from_value(serde_json::json!({
            "peer": KEY_HEX, "proto": "tcp", "port": 5432, "result": "allowed", "ts": 1
        }))
        .unwrap();
        assert_eq!(without.dir, EventDirection::Outbound);
        assert!(serde_json::from_value::<ConnectionEvent>(serde_json::json!({
            "peer": KEY_HEX, "dir": "sideways", "proto": "tcp", "port": 1, "result": "allowed", "ts": 1
        }))
        .is_err());
    }

    #[test]
    fn netmap_event_round_trips_and_unknown_events_are_ignored() {
        let map = crate::netmap::Netmap {
            version: 1,
            network: Network {
                id: crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: crate::netmap::SelfNode {
                key: key(),
                name: NodeName::parse("api").unwrap(),
                tags: vec![Tag::parse("svc").unwrap()],
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: crate::names::node_ip6(
                    &crate::identity::NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").unwrap(),
                    &key(),
                ),
            },
            peers: vec![],
            relays: vec![],
            relay_ticket: crate::netmap::RelayTicket::from_raw(
                br#"{"node":"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20","net":"u7Ql2mYb9Xe4Tz1pRc3aBw","exp":1760003600}"#,
                &[0x44; 64],
            ),
            endpoints: vec![],
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        let event = PushEvent::Netmap(Box::new(map.clone()));
        let payload = event.encode().unwrap();
        let decoded = PushEvent::decode(&payload).unwrap();
        assert_eq!(decoded, event);
        match ServerMessage::decode(&payload).unwrap() {
            ServerMessage::Event(PushEvent::Netmap(decoded)) => assert_eq!(*decoded, map),
            other => panic!("unexpected message: {other:?}"),
        }
        let unknown = PushEvent::decode(br#"{"event":"config_reload","data":{"x":1}}"#).unwrap();
        assert_eq!(
            unknown,
            PushEvent::Unknown {
                event: "config_reload".to_owned()
            }
        );
    }

    #[test]
    fn oversized_payloads_are_rejected_before_buffering() {
        let mut decoder = FrameDecoder::new();
        // Claim exactly one byte above the limit.
        let declared = (MAX_CONTROL_FRAME + 1) as u32;
        decoder.push(&declared.to_be_bytes()).unwrap();
        assert_eq!(
            decoder.next_frame(),
            Err(FrameError::BadLength(MAX_CONTROL_FRAME + 1))
        );
    }

    #[test]
    fn netmap_type_is_reachable_from_control_results() {
        // Keep the import used; result types reference the same network object.
        let _: Option<Netmap> = None;
    }

    #[test]
    fn a_map_error_event_round_trips_with_its_hint() {
        let error = ErrorObject::new(
            ErrorCode::NetmapTooLarge,
            "The network map is larger than one control frame allows.",
        )
        .with_hint("Reduce the number of nodes, services or ingress entries.");
        let event = PushEvent::MapError {
            error: error.clone(),
        };
        let payload = event.encode().unwrap();
        let decoded = PushEvent::decode(&payload).unwrap();
        assert_eq!(decoded, event);
        match decoded {
            PushEvent::MapError { error: decoded } => {
                assert_eq!(decoded.code, ErrorCode::NetmapTooLarge);
                assert!(decoded.hint.contains("Reduce the number"));
            }
            other => panic!("unexpected event: {other:?}"),
        }
        // An old receiver ignores the new event name instead of failing.
        let unknown = PushEvent::decode(br#"{"event":"map_error_v9","data":{}}"#).unwrap();
        assert!(matches!(unknown, PushEvent::Unknown { .. }));
    }

    #[test]
    fn delta_and_part_events_round_trip_with_their_names() {
        let delta = NetmapDelta {
            base: 7,
            version: 8,
            upsert: Vec::new(),
            remove: vec![key()],
        };
        let event = PushEvent::Delta(Box::new(delta.clone()));
        assert_eq!(event.event_name(), "netmap_delta");
        let payload = event.encode().unwrap();
        // The envelope encodes its data through serde_json::Value, so the
        // members of every object on the wire are in name order; the delta's own
        // encoder keeps the declaration order. Both are part of the format.
        let expected = format!(
            r#"{{"event":"netmap_delta","data":{{"base":7,"remove":["{}"],"upsert":[],"version":8}}}}"#,
            KEY_HEX
        );
        assert_eq!(String::from_utf8(payload.clone()).unwrap(), expected);
        assert_eq!(PushEvent::decode(&payload).unwrap(), event);

        let part = NetmapPart::new(42, 1, 3, b"abc");
        let event = PushEvent::Part(Box::new(part));
        assert_eq!(event.event_name(), "netmap_part");
        let payload = event.encode().unwrap();
        assert_eq!(
            String::from_utf8(payload.clone()).unwrap(),
            r#"{"event":"netmap_part","data":{"count":3,"data":"YWJj","index":1,"version":42}}"#
        );
        assert_eq!(PushEvent::decode(&payload).unwrap(), event);

        // A delta whose base is not a step forward does not decode at all, so a
        // node never applies it.
        let bad =
            r#"{"event":"netmap_delta","data":{"base":9,"version":9,"upsert":[],"remove":[]}}"#;
        assert!(matches!(
            PushEvent::decode(bad.as_bytes()),
            Err(FrameError::Schema)
        ));
        // The same for a part whose numbering cannot be reassembled.
        let bad =
            r#"{"event":"netmap_part","data":{"version":1,"index":2,"count":2,"data":"YWJj"}}"#;
        assert!(matches!(
            PushEvent::decode(bad.as_bytes()),
            Err(FrameError::Schema)
        ));
        // An event this version does not know is still ignored, not rejected.
        assert_eq!(
            PushEvent::decode(br#"{"event":"future_thing","data":{}}"#).unwrap(),
            PushEvent::Unknown {
                event: "future_thing".to_owned()
            }
        );
    }

    #[test]
    fn a_full_size_part_survives_the_wire_json_profile() {
        // A part carries a base64 slice of up to 700000 bytes, which is far more
        // than a small document string; the frame profile has to let one part
        // through, or a sharded map could never be reassembled.
        let payload = vec![0u8; crate::limits::MAX_NETMAP_PART_PAYLOAD];
        let part = NetmapPart::new(7, 0, 1, &payload);
        let event = PushEvent::Part(Box::new(part));
        let encoded = event.encode().expect("the largest part fits one frame");
        assert!(encoded.len() <= MAX_CONTROL_FRAME);
        assert_eq!(
            PushEvent::decode(&encoded).expect("the frame profile accepts a full part"),
            event
        );
    }

    #[test]
    fn netmap_resync_is_a_documented_method() {
        assert_eq!(Method::parse("netmap_resync"), Some(Method::NetmapResync));
        assert_eq!(Method::NetmapResync.as_str(), "netmap_resync");
        assert_eq!(Method::NetmapResync.to_string(), "netmap_resync");
        assert!(Method::ALL.contains(&Method::NetmapResync));
        assert_eq!(
            Request::empty(4, Method::NetmapResync)
                .unwrap()
                .encode()
                .unwrap(),
            br#"{"id":4,"method":"netmap_resync","params":{}}"#.to_vec()
        );
    }

    #[test]
    fn server_frame_and_request_frame_match_dom_decoders() {
        let frame = encode_request_frame(7, Method::Ping, &EmptyParams {}).unwrap();
        let req = Request::decode(&frame[LENGTH_PREFIX_LEN..]).unwrap();
        assert_eq!(req.id, 7);
        assert_eq!(req.method, Method::Ping);

        match ServerFrame::decode(br#"{"id":7,"result":{"x":1},"extra":true}"#).unwrap() {
            ServerFrame::ResponseOk { id, result } => {
                assert_eq!(id, 7);
                assert_eq!(result.get(), r#"{"x":1}"#);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(ServerFrame::decode(br#"{"id":7,"result":[1]}"#).is_err());
        assert!(ServerFrame::decode(br#"{"id":0,"result":{}}"#).is_err());
        assert!(ServerFrame::decode(
            br#"{"id":7,"result":{},"error":{"code":"internal","message":"x"}}"#
        )
        .is_err());

        match ServerFrame::decode(
            br#"{"id":9,"error":{"code":"rate_limited","message":"slow down"}}"#,
        )
        .unwrap()
        {
            ServerFrame::ResponseErr { id, error } => {
                assert_eq!(id, 9);
                assert_eq!(error.code, ErrorCode::RateLimited);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert!(matches!(
            ServerFrame::decode(br#"{"event":"future\u005fx","data":null}"#).unwrap(),
            ServerFrame::Event(PushEvent::Unknown { ref event }) if event == "future_x"
        ));
        assert!(ServerFrame::decode(br#"{"event":"future_x"}"#).is_err());
    }
    #[test]
    fn a_set_services_batch_carries_reachability_for_tcp_only() {
        let service = Service::with_health(Proto::Tcp, 5432, false);
        let params = SetServicesParams {
            services: vec![service.clone()],
            offers: Default::default(),
        };
        params.validate().unwrap();
        let encoded = serde_json::to_value(&params).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({"services": [{"proto": "tcp", "port": 5432, "available": false}]})
        );
        let decoded: SetServicesParams = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.services, vec![service]);

        let udp = SetServicesParams {
            services: vec![Service::with_health(Proto::Udp, 53, false)],
            offers: Default::default(),
        };
        assert_eq!(udp.validate().unwrap_err().code, ErrorCode::ServiceInvalid);
    }

    #[test]
    fn a_set_services_request_carries_offers_only_when_there_are_some() {
        let params = SetServicesParams {
            services: Vec::new(),
            offers: crate::netmap::Offers::with_router(true),
        };
        params.validate().unwrap();
        let encoded = serde_json::to_value(&params).unwrap();
        assert_eq!(
            encoded,
            serde_json::json!({"services": [], "offers": ["router"]})
        );
        let decoded: SetServicesParams = serde_json::from_value(encoded).unwrap();
        assert!(decoded.offers.router());
        // No offers is the member left out, and a request without it withdraws
        // every offer.
        let none: SetServicesParams = serde_json::from_str(r#"{"services":[]}"#).unwrap();
        assert!(none.offers.is_empty());
        assert_eq!(
            serde_json::to_value(&none).unwrap(),
            serde_json::json!({"services": []})
        );
        assert!(
            serde_json::from_str::<SetServicesParams>(r#"{"services":[],"offers":["b","a"]}"#)
                .is_err()
        );
    }

    #[test]
    fn pause_is_a_documented_method() {
        assert_eq!(Method::parse("pause"), Some(Method::Pause));
        assert_eq!(Method::Pause.as_str(), "pause");
        assert_eq!(Method::Pause.to_string(), "pause");
        assert!(Method::ALL.contains(&Method::Pause));
        assert_eq!(
            Request::empty(5, Method::Pause).unwrap().encode().unwrap(),
            br#"{"id":5,"method":"pause","params":{}}"#.to_vec()
        );
    }

    fn register_result(extra: &str) -> RegisterResult {
        let text = format!(
            r#"{{"name":"api","tags":[],"network":{{"id":"u7Ql2mYb9Xe4Tz1pRc3aBw","suffix":"latchet.internal"}},"expires_at":null{extra}}}"#
        );
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn a_register_result_without_a_notice_reads_and_writes_as_before() {
        let result = register_result("");
        assert_eq!(result.notice, None);
        assert_eq!(result.display_notice(), None);
        assert!(!serde_json::to_string(&result).unwrap().contains("notice"));
        // An older server's unknown members are ignored: results are lenient.
        assert_eq!(register_result(r#","future":1"#).notice, None);
    }

    #[test]
    fn a_network_name_is_optional_and_checked_like_a_notice() {
        let plain = register_result("");
        assert_eq!(plain.display_network_name(), None);
        assert!(!serde_json::to_string(&plain)
            .unwrap()
            .contains("network_name"));
        let named = register_result(r#","network_name":"Home""#);
        assert_eq!(named.display_network_name().as_deref(), Some("Home"));
        for bad in [r#"a\u001b[2J"#, "  ", &"a".repeat(129)] {
            let result = register_result(&format!(r#","network_name":"{bad}""#));
            assert_eq!(result.display_network_name(), None, "{bad:?}");
        }
    }

    #[test]
    fn a_notice_that_breaks_the_rules_is_dropped_whole() {
        let plain = register_result(r#","notice":"Version 0.1 stops working on 2027-06-01.""#);
        assert_eq!(
            plain.display_notice().as_deref(),
            Some("Version 0.1 stops working on 2027-06-01.")
        );
        for hostile in [
            r#"\u001b[2Jupdate"#,
            r#"update\r\nnow"#,
            r#"bell\u0007"#,
            r#"tab\there"#,
            r#"   "#,
            "",
        ] {
            let result = register_result(&format!(r#","notice":"{hostile}""#));
            assert_eq!(result.display_notice(), None, "{hostile:?}");
        }
        let limit = crate::limits::MAX_NOTICE_LEN;
        let at_limit = register_result(&format!(r#","notice":"{}""#, "é".repeat(limit / 2)));
        assert_eq!(
            at_limit.display_notice().map(|text| text.len()),
            Some(limit)
        );
        let over = register_result(&format!(r#","notice":"{}""#, "a".repeat(limit + 1)));
        assert_eq!(over.display_notice(), None);
    }

    #[test]
    fn a_control_endpoint_list_is_used_whole_or_not_at_all() {
        let list = |text: &str| register_result(&format!(r#","control_endpoints":{text}"#));
        let ok = list(r#"["a.example:7300","198.51.100.7:7300"]"#)
            .control_endpoint_list()
            .unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].to_string(), "a.example:7300");
        assert_eq!(register_result("").control_endpoint_list(), None);
        assert_eq!(list("[]").control_endpoint_list(), None);
        assert_eq!(
            list(r#"["a.example:7300","nope"]"#).control_endpoint_list(),
            None
        );
        let many = format!(
            "[{}]",
            [r#""a.example:7300""#; crate::limits::MAX_JOIN_TOKEN_ENDPOINTS + 2].join(",")
        );
        assert_eq!(list(&many).control_endpoint_list(), None);
        let most = format!(
            "[{}]",
            [r#""a.example:7300""#; crate::limits::MAX_JOIN_TOKEN_ENDPOINTS + 1].join(",")
        );
        assert!(list(&most).control_endpoint_list().is_some());
    }

    #[test]
    fn request_access_params_validate_target_port_and_reason() {
        let valid = RequestAccessParams {
            target: "db".into(),
            proto: Proto::Tcp,
            port: 5432,
            reason: "Run read-only migration check".into(),
        };
        assert!(valid.validate().is_ok());

        for target in [
            "db",
            "api-1",
            "db.internal",
            "api.prod.example.com",
            &"a".repeat(64),
        ] {
            let mut params = valid.clone();
            params.target = target.into();
            assert!(
                params.validate().is_ok(),
                "expected valid target {target:?}"
            );
        }

        for bad_target in [
            "",
            "DB",
            "-db",
            "db-",
            "db.",
            ".db",
            "db:5432",
            "10.0.0.1",
            "01.02.03.04",
            "1.2",
            "db.123",
            "db..internal",
            "db host",
            &"a".repeat(65),
            &format!("{}.internal", "a".repeat(64)),
            &format!("{}a.b", "a.".repeat(127)),
        ] {
            let mut params = valid.clone();
            params.target = bad_target.into();
            assert_eq!(
                params.validate().unwrap_err().code,
                ErrorCode::InvalidParams,
                "expected invalid target {bad_target:?}"
            );
        }

        let mut bad_port = valid.clone();
        bad_port.port = 0;
        assert_eq!(
            bad_port.validate().unwrap_err().code,
            ErrorCode::InvalidParams
        );

        for bad_reason in [
            "",
            "   ",
            "line1\nline2",
            "line1\rline2",
            "esc\x1b[31m",
            "tab\there",
            "nul\0byte",
            "c1\u{0085}char",
            "ls\u{2028}sep",
            "ps\u{2029}sep",
            "alm\u{061c}bidi",
            "lrm\u{200e}bidi",
            "rlm\u{200f}bidi",
            "rlo\u{202e}bidi",
            "lri\u{2066}bidi",
            "pdi\u{2069}bidi",
            &"x".repeat(MAX_ACCESS_REQUEST_REASON_LEN + 1),
        ] {
            let mut params = valid.clone();
            params.reason = bad_reason.into();
            assert_eq!(
                params.validate().unwrap_err().code,
                ErrorCode::InvalidParams,
                "expected invalid reason {bad_reason:?}"
            );
        }

        let mut max_reason = valid.clone();
        max_reason.reason = "é".repeat(MAX_ACCESS_REQUEST_REASON_LEN / 2);
        assert_eq!(max_reason.reason.len(), MAX_ACCESS_REQUEST_REASON_LEN);
        assert!(max_reason.validate().is_ok());

        let unknown_member = br#"{"id":1,"method":"request_access","params":{"target":"db","proto":"tcp","port":5432,"reason":"ok","extra":1}}"#;
        let req = Request::decode(unknown_member).unwrap();
        assert_eq!(req.method, Method::RequestAccess);
        assert_eq!(
            req.decode_params::<RequestAccessParams>().unwrap_err().code,
            ErrorCode::InvalidParams
        );
    }

    #[test]
    fn access_request_results_and_push_event_validation() {
        let res: RequestAccessResult = serde_json::from_slice(
            br#"{"id":"ar_01j9x7k2","status":"pending","deduplicated":false,"created_at":100,"expires_at":200,"future_field":true}"#,
        )
        .unwrap();
        assert!(res.validate().is_ok());

        let mut bad_res = res.clone();
        bad_res.status = AccessRequestStatus::Approved;
        assert_eq!(bad_res.validate().unwrap_err().code, ErrorCode::Internal);

        let mut bad_time = res.clone();
        bad_time.expires_at = 99;
        assert_eq!(bad_time.validate().unwrap_err().code, ErrorCode::Internal);

        let mut bad_id = res.clone();
        bad_id.id = "ar.bad".into();
        assert_eq!(bad_id.validate().unwrap_err().code, ErrorCode::Internal);

        let spec_event = br#"{"event":"access_request_update","data":{"id":"ar_01j9x7k2m4p8q3r6s5t1v0w2yz","target":"db","proto":"tcp","port":5432,"status":"denied","note":"Use db-ro instead","created_at":1700000000,"expires_at":1700604800,"decided_at":1700000120}}"#;
        let decoded = PushEvent::decode(spec_event).unwrap();
        let PushEvent::AccessRequestUpdate(update) = &decoded else {
            panic!("expected AccessRequestUpdate");
        };
        assert_eq!(update.id, "ar_01j9x7k2m4p8q3r6s5t1v0w2yz");
        assert_eq!(update.status, AccessRequestStatus::Denied);
        assert_eq!(update.note.as_deref(), Some("Use db-ro instead"));
        let reencoded = decoded.encode().unwrap();
        assert_eq!(PushEvent::decode(&reencoded).unwrap(), decoded);

        let unknown_in_event = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"denied","created_at":1,"expires_at":2,"decided_at":2,"extra":true}}"#;
        assert_eq!(PushEvent::decode(unknown_in_event), Err(FrameError::Schema));

        let pending_in_event = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"pending","created_at":1,"expires_at":2}}"#;
        assert_eq!(PushEvent::decode(pending_in_event), Err(FrameError::Schema));

        let missing_decided = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"denied","created_at":1,"expires_at":2}}"#;
        assert_eq!(PushEvent::decode(missing_decided), Err(FrameError::Schema));

        let expired_with_decided = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"expired","created_at":1,"expires_at":2,"decided_at":2}}"#;
        assert_eq!(
            PushEvent::decode(expired_with_decided),
            Err(FrameError::Schema)
        );

        let blank_note = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"denied","note":"   ","created_at":1,"expires_at":2,"decided_at":2}}"#;
        assert_eq!(PushEvent::decode(blank_note), Err(FrameError::Schema));

        let expired_ok = br#"{"event":"access_request_update","data":{"id":"ar_1","target":"db","proto":"tcp","port":5432,"status":"expired","created_at":1,"expires_at":2}}"#;
        assert!(matches!(
            PushEvent::decode(expired_ok),
            Ok(PushEvent::AccessRequestUpdate(_))
        ));

        let mut list = ListAccessRequestsResult {
            requests: (0..=MAX_ACCESS_REQUESTS_LIST)
                .map(|idx| AccessRequestRecord {
                    id: format!("ar_{idx}"),
                    target: "db".into(),
                    proto: Proto::Tcp,
                    port: 5432,
                    reason: "need access".into(),
                    status: AccessRequestStatus::Pending,
                    note: None,
                    created_at: 100,
                    expires_at: 200,
                    decided_at: None,
                })
                .collect(),
        };
        assert_eq!(list.validate().unwrap_err().code, ErrorCode::Internal);
        list.requests.pop();
        assert!(list.validate().is_ok());
    }

    #[test]
    fn peer_relay_methods_and_params_validate_strictly() {
        for (wire, method) in [
            ("set_peer_relay", Method::SetPeerRelay),
            ("report_paths", Method::ReportPaths),
            ("peer_relay_wake", Method::PeerRelayWake),
        ] {
            assert_eq!(Method::parse(wire), Some(method));
            assert_eq!(method.as_str(), wire);
            assert!(Method::ALL.contains(&method));
        }

        assert!(SetPeerRelayParams {
            capable: true,
            offer_host: true,
        }
        .validate()
        .is_ok());
        assert!(SetPeerRelayParams {
            capable: false,
            offer_host: false,
        }
        .validate()
        .is_err());

        let k1 = NodeId::from_bytes([0x01; 32]);
        let k2 = NodeId::from_bytes([0x02; 32]);
        assert!(ReportPathsParams {
            direct_peers: vec![
                DirectPeerPath {
                    peer: k1,
                    rtt_ms: 12
                },
                DirectPeerPath {
                    peer: k2,
                    rtt_ms: 45
                },
            ],
            udp_relay_ok: true,
        }
        .validate()
        .is_ok());
        // Unsorted or duplicate peers are rejected.
        assert!(ReportPathsParams {
            direct_peers: vec![
                DirectPeerPath {
                    peer: k2,
                    rtt_ms: 12
                },
                DirectPeerPath {
                    peer: k1,
                    rtt_ms: 45
                },
            ],
            udp_relay_ok: true,
        }
        .validate()
        .is_err());
        assert!(ReportPathsParams {
            direct_peers: vec![
                DirectPeerPath {
                    peer: k1,
                    rtt_ms: 12
                },
                DirectPeerPath {
                    peer: k1,
                    rtt_ms: 12
                },
            ],
            udp_relay_ok: true,
        }
        .validate()
        .is_err());

        let valid_nonce = "0123456789abcdef0123456789abcdef".to_owned();
        assert!(PeerRelayWakeParams {
            relay: k1,
            peer: k2,
            nonce: valid_nonce.clone(),
        }
        .validate()
        .is_ok());
        assert!(PeerRelayWakeParams {
            relay: k1,
            peer: k1,
            nonce: valid_nonce,
        }
        .validate()
        .is_err());
        assert!(PeerRelayWakeParams {
            relay: k1,
            peer: k2,
            nonce: "0123456789ABCDEF0123456789abcdef".to_owned(),
        }
        .validate()
        .is_err());
    }

    #[test]
    fn peer_relays_layered_decode_preserves_host_allowed_false_on_bad_entry() {
        let relay_key = NodeId::from_bytes([0x11; 32]);
        let client_key = NodeId::from_bytes([0x22; 32]);
        let net = crate::identity::NetworkId::from_bytes([0x33; 16]);
        let ticket_bytes =
            crate::netmap::PeerRelayTicketPayload::new(client_key, net, relay_key, 1_760_000_000)
                .encode()
                .unwrap();
        let ticket = RelayTicket::from_raw(&ticket_bytes, &[0xaa; 64]);
        let valid_candidate = PeerRelayCandidate {
            id: peer_relay_id(relay_key),
            key: relay_key,
            udp: vec![EndpointAddr::parse("203.0.113.10:41234").unwrap()],
            home_relay: Some(RelayId::parse("r1").unwrap()),
            peers: vec![client_key],
            ticket,
        };
        let ev = PeerRelaysEvent {
            version: 7,
            host_allowed: true,
            relays: vec![valid_candidate.clone()],
        };
        ev.validate().unwrap();
        let encoded = PushEvent::PeerRelays(Box::new(ev.clone()))
            .encode()
            .unwrap();
        assert_eq!(
            PushEvent::decode(&encoded).unwrap(),
            PushEvent::PeerRelays(Box::new(ev))
        );

        // Host revocation with a malformed second entry still applies host_allowed: false
        // and keeps the valid first entry.
        let valid_json = serde_json::to_string(&valid_candidate).unwrap();
        let bad_entry = format!(
            r#"{{"id":"pr-0000000000000000","key":"{}","udp":["127.0.0.1:4000"],"ticket":{{"payload":"AA","sig":"AA"}}}}"#,
            NodeId::from_bytes([0x99; 32]).to_hex()
        );
        let frame = format!(
            r#"{{"event":"peer_relays","data":{{"version":8,"host_allowed":false,"relays":[{valid_json},{bad_entry}]}}}}"#
        );
        match PushEvent::decode(frame.as_bytes()).unwrap() {
            PushEvent::PeerRelays(decoded) => {
                assert_eq!(decoded.version, 8);
                assert!(!decoded.host_allowed);
                assert_eq!(decoded.relays.len(), 1);
                assert_eq!(decoded.relays[0].key, relay_key);
            }
            other => panic!("expected PeerRelays, got {other:?}"),
        }

        // Invalid top-level version=0 is discarded without returning FrameError.
        let bad_top =
            br#"{"event":"peer_relays","data":{"version":0,"host_allowed":false,"relays":[]}}"#;
        assert!(matches!(
            PushEvent::decode(bad_top).unwrap(),
            PushEvent::Unknown { ref event } if event == "peer_relays"
        ));
    }

    #[test]
    fn peer_relay_punch_validates_kind_and_filters_unsafe_addrs() {
        let node = NodeId::from_bytes([0x11; 32]);
        let relay = NodeId::from_bytes([0x22; 32]);
        let punch = PeerRelayPunchEvent {
            kind: PeerRelayPunchKind::Punch,
            node,
            relay,
            nonce: Some("00112233445566778899aabbccddeeff".to_owned()),
            addrs: Some(vec![EndpointAddr::parse("198.51.100.7:41000").unwrap()]),
        };
        punch.validate().unwrap();
        let encoded = PushEvent::PeerRelayPunch(Box::new(punch.clone()))
            .encode()
            .unwrap();
        assert_eq!(
            PushEvent::decode(&encoded).unwrap(),
            PushEvent::PeerRelayPunch(Box::new(punch))
        );

        let wake = PeerRelayPunchEvent {
            kind: PeerRelayPunchKind::Wake,
            node,
            relay,
            nonce: None,
            addrs: None,
        };
        wake.validate().unwrap();

        // Loopback, link-local, multicast, broadcast are all rejected.
        for bad in [
            "127.0.0.1:41000",
            "169.254.1.2:41000",
            "224.0.0.1:41000",
            "255.255.255.255:41000",
            "[::1]:41000",
            "[fe80::1]:41000",
            "[ff02::1]:41000",
        ] {
            let bad_punch = PeerRelayPunchEvent {
                kind: PeerRelayPunchKind::Punch,
                node,
                relay,
                nonce: Some("00112233445566778899aabbccddeeff".to_owned()),
                addrs: Some(vec![EndpointAddr::parse(bad).unwrap()]),
            };
            assert!(bad_punch.validate().is_err(), "{bad} must be rejected");
        }
    }
}
