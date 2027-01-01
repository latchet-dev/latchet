//! Node.js bindings for Latchet.
//!
//! The addon is a thin adapter: every operation is one call into the Rust SDK in
//! `crates/latchet`, so the JavaScript API and the Rust API keep the same
//! behaviour and the same error codes. The JavaScript layer in `index.js` turns
//! the native calls into the package's public API (promises, Node.js streams and
//! an async event iterator); this file only moves values across the boundary.
//!
//! Every failure crosses the boundary as a JavaScript `Error` whose message
//! carries the protocol error object as three fields separated by U+001F
//! (unit separator): the stable code, the sentence describing what happened and
//! the hint that says what to do next. The JavaScript layer unpacks them into a
//! `LatchetError` with `code` and `hint` properties. The separator is a control
//! character, so it cannot appear in a message the protocol produced.
//!
//! This crate contains no hand-written `unsafe`. The Node-API entry points that
//! the `#[napi]` macros generate do, so the crate cannot forbid unsafe code as
//! a whole; every unsafe block in the built addon comes from the binding
//! generator, not from this file.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};

use napi::bindgen_prelude::{Buffer, BufferSlice, Env, PromiseRaw};
use napi::{Error, Status};
use napi_derive::module_init;
use napi_derive::napi;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{watch, Mutex};

use latchet::{
    ConnectionState, EventStream, NodeEvent, NodeId, PeerInfo, PeerStatus, Target, TcpListener,
    TcpStream, UdpListener, UdpSocket, MAX_UDP_PAYLOAD,
};

#[cfg(feature = "track-alloc")]
#[path = "../../../crates/latchet-ffi/src/track_alloc.rs"]
mod track_alloc;

#[cfg(feature = "track-alloc")]
#[global_allocator]
static TRACK_ALLOC: track_alloc::TrackAlloc = track_alloc::TrackAlloc;

/// Separates the three fields of a protocol error in a JavaScript error message.
const ERROR_SEPARATOR: char = '\u{1f}';
/// Most bytes one read pulls out of the network at a time.
///
/// The bytes are copied into a Node.js Buffer when returned to JavaScript so Rust
/// stream storage can be freed immediately without waiting for JS GC.
const READ_CHUNK: usize = 64 * 1024;

fn protocol_error(error: &latchet::Error) -> Error {
    Error::new(
        Status::GenericFailure,
        format!(
            "{}{ERROR_SEPARATOR}{}{ERROR_SEPARATOR}{}",
            error.code, error.message, error.hint
        ),
    )
}

fn argument_error(message: &str, hint: &str) -> Error {
    Error::new(
        Status::InvalidArg,
        format!(
            "{}{ERROR_SEPARATOR}{}{ERROR_SEPARATOR}{}",
            latchet::ErrorCode::InvalidArgument,
            message,
            hint
        ),
    )
}

fn stream_error_from_ack(ack: &latchet::SendAck) -> Option<Error> {
    let code = ack.error_code()?;
    // The two codes a caller can act on. Whatever else the transport saw
    // means the same to it: the rest of the answer is not coming.
    let (code, message, hint) = if code == latchet::ErrorCode::PolicyDenied {
        (
            latchet::ErrorCode::PolicyDenied,
            "The permission for this connection was withdrawn.",
            "Ask an administrator to allow this access in the network policy.",
        )
    } else {
        (
            latchet::ErrorCode::PeerUnreachable,
            "The connection broke off before the peer finished sending.",
            "Treat what arrived as incomplete and connect again.",
        )
    };
    Some(protocol_error(
        &latchet::Error::new(code, message).with_hint(hint),
    ))
}

fn stream_io_error(ack: &latchet::SendAck, action: &str, error: std::io::Error) -> Error {
    if let Some(mapped) = stream_error_from_ack(ack) {
        return mapped;
    }
    protocol_error(
        &latchet::Error::new(
            latchet::ErrorCode::IoError,
            format!("Could not {action}: {error}."),
        )
        .with_hint("The connection was closed or the network path failed. Dial again to retry."),
    )
}

fn closed_error() -> Error {
    protocol_error(
        &latchet::Error::new(
            latchet::ErrorCode::Cancelled,
            "The stream is already closed.",
        )
        .with_hint("Dial the peer again to open a new stream."),
    )
}

fn port_error(port: u16) -> Error {
    argument_error(
        &format!("{port} is not a usable port."),
        "Use a port between 1 and 65535.",
    )
}

fn check_port(port: u16) -> Result<(), Error> {
    if port == 0 {
        return Err(port_error(port));
    }
    Ok(())
}

/// What a node needs to start.
///
/// The join key is only used the first time a key registers; a node with a
/// saved state directory reconnects without it.
#[napi(object)]
pub struct NodeOptions {
    /// Join key; defaults to the LATCHET_JOIN environment variable.
    pub join: Option<String>,
    /// Node name to request at the first registration.
    pub name: Option<String>,
    /// Keep the node key in memory instead of a state directory.
    pub ephemeral: Option<bool>,
    /// Directory that keeps the node key and the assigned identity.
    pub state_dir: Option<String>,
    /// How long shutdown() waits for in-flight data, in milliseconds.
    pub shutdown_timeout_ms: Option<f64>,
    /// Serve routed requests to external targets when the network policy approves routes through this node.
    pub router: Option<bool>,
}

#[napi(object)]
pub struct NetworkObject {
    pub id: String,
    pub suffix: String,
}

#[napi(object)]
pub struct PeerObject {
    /// The peer's node key, 64 lowercase hexadecimal characters.
    pub key: String,
    /// The peer's name in the network.
    pub name: String,
    /// Tags the network granted the peer.
    pub tags: Vec<String>,
    /// The peer's network address (IPv6), for display only.
    pub ip6: String,
    /// True when the peer is a node of another network that this node is
    /// shared with. Check this instead of the name.
    pub shared: bool,
}

#[napi(object)]
pub struct PeerServiceObject {
    /// Transport protocol: "tcp" or "udp".
    pub proto: String,
    /// Published port number, 1..65535.
    pub port: u16,
    /// Whether the peer's local health probe currently reaches the service, when reported.
    pub available: Option<bool>,
}

#[napi(object)]
pub struct PeerStatusObject {
    pub peer: PeerObject,
    pub online: bool,
    pub paused: bool,
    /// "direct", "relay:<id>", "relay-tcp:<id>", "peer-relay:<id>", "peer-relay-chained:<id>", or absent without a path.
    pub path: Option<String>,
    pub rtt_ms: Option<u32>,
    /// Ports the peer published to the network, in netmap order.
    pub services: Vec<PeerServiceObject>,
}

#[napi(object)]
pub struct NodeStatusObject {
    /// "connecting", "registered", "reconnecting", "paused", "failed" or "stopped".
    pub state: String,
    pub node_id: String,
    pub name: Option<String>,
    /// The name asked for, when the network assigned another one.
    pub renamed_from: Option<String>,
    pub ip6: Option<String>,
    pub network: Option<NetworkObject>,
    /// Network map version in force, as a JavaScript number.
    pub map_version: f64,
    pub peers: Vec<PeerStatusObject>,
}

/// A delegated child join key minted by a parent node.
#[napi(object)]
pub struct ChildKeyObject {
    pub token: String,
    pub key_id: Option<String>,
    pub expires_at: Option<f64>,
}

/// UDP drop counters since the node started.
#[napi(object)]
pub struct NodeStatsObject {
    pub udp_reassembly_timeout: f64,
    pub udp_reassembly_limit: f64,
    pub udp_invalid_fragment: f64,
    pub udp_send_dropped: f64,
    pub udp_receive_dropped: f64,
}

/// One event from the node's event stream.
///
/// The object is flat because Node-API objects cannot carry a Rust enum; the
/// JavaScript layer turns it into the discriminated union the type declarations
/// describe.
#[napi(object)]
pub struct EventObject {
    /// "netmap_applied", "netmap_rejected", "control", "path_changed",
    /// "connection", "udp_drop", "ingress", "shutdown_incomplete" or "lagged".
    pub kind: String,
    /// Network map version, for netmap_applied.
    pub version: Option<f64>,
    /// "connecting", "registered", "reconnecting", "paused", "failed" or "stopped",
    /// for control.
    pub state: Option<String>,
    pub attempt: Option<u32>,
    pub delay_ms: Option<f64>,
    /// Error code, message and hint for netmap_rejected, a failed or
    /// reconnecting control state, or a connection event.
    pub code: Option<String>,
    pub message: Option<String>,
    pub hint: Option<String>,
    /// Peer key, for path_changed and connection.
    pub peer: Option<String>,
    /// Path text for path_changed: "direct", "relay:<id>", "relay-tcp:<id>",
    /// "peer-relay:<id>" or "peer-relay-chained:<id>".
    pub path: Option<String>,
    pub rtt_ms: Option<u32>,
    /// Why traffic is using a relay instead of a direct UDP path, for path_changed.
    pub fallback_reason: Option<String>,
    /// "tcp" or "udp", for connection.
    pub proto: Option<String>,
    pub port: Option<u16>,
    /// Drop reason, for udp_drop.
    pub reason: Option<String>,
    /// "allowed", "denied", "not_published", "expired" or "unreachable", for
    /// connection and ingress.
    pub result: Option<String>,
    /// UNIX seconds, for connection and ingress.
    pub ts: Option<f64>,
    /// Ingress name, for an ingress event.
    pub ingress: Option<String>,
    /// Public source address, for an ingress event.
    pub source: Option<String>,
    /// Target node key, for an ingress event.
    pub target: Option<String>,
    /// Bytes the peer never acknowledged, for shutdown_incomplete.
    pub undelivered_bytes: Option<f64>,
    /// Streams still unacknowledged, for shutdown_incomplete.
    pub streams: Option<f64>,
    /// Events the iterator lost because it fell behind, for lagged.
    pub missed: Option<f64>,
}

/// One route this node may use.
///
/// The route is compiled by the control plane from the policy: a node sees only
/// the routes that name it as a source, and the via field is the router that
/// carries the connection. Targets and ports are the protocol's text forms.
#[napi(object)]
pub struct RouteObject {
    pub name: String,
    pub via: String,
    pub targets: Vec<String>,
    pub ports: Vec<String>,
}

fn peer_object(peer: &PeerInfo) -> PeerObject {
    PeerObject {
        key: peer.key.to_hex(),
        name: peer.name.as_str().to_owned(),
        tags: peer
            .tags
            .iter()
            .map(|tag| tag.as_str().to_owned())
            .collect(),
        ip6: peer.ip6.to_string(),
        shared: peer.shared,
    }
}

fn state_text(state: &ConnectionState) -> &'static str {
    state.as_str()
}

fn event_object(event: NodeEvent) -> EventObject {
    match event {
        NodeEvent::NetmapApplied { version, .. } => EventObject {
            kind: "netmap_applied".to_owned(),
            version: Some(version as f64),
            ..empty_event()
        },
        NodeEvent::NetmapRejected(error) => EventObject {
            kind: "netmap_rejected".to_owned(),
            code: Some(error.code.to_string()),
            message: Some(error.message),
            hint: Some(error.hint),
            ..empty_event()
        },
        NodeEvent::Control(state) => match state {
            ConnectionState::Reconnecting {
                attempt,
                delay_ms,
                code,
                ..
            } => EventObject {
                kind: "control".to_owned(),
                state: Some("reconnecting".to_owned()),
                attempt: Some(attempt),
                delay_ms: Some(delay_ms as f64),
                code: code.map(|code| code.to_string()),
                ..empty_event()
            },
            ConnectionState::Failed(error) => EventObject {
                kind: "control".to_owned(),
                state: Some("failed".to_owned()),
                code: Some(error.code.to_string()),
                message: Some(error.message),
                hint: Some(error.hint),
                ..empty_event()
            },
            other => EventObject {
                kind: "control".to_owned(),
                state: Some(state_text(&other).to_owned()),
                ..empty_event()
            },
        },
        NodeEvent::PathChanged {
            peer,
            path,
            rtt_ms,
            fallback_reason,
            ..
        } => EventObject {
            kind: "path_changed".to_owned(),
            peer: Some(peer.to_hex()),
            path: path.map(|path| path.to_string()),
            rtt_ms,
            fallback_reason: fallback_reason.map(|reason| reason.as_str().to_owned()),
            ..empty_event()
        },
        NodeEvent::Ingress(connection) => EventObject {
            kind: "ingress".to_owned(),
            ingress: Some(connection.ingress),
            source: Some(connection.source.to_string()),
            target: Some(connection.target.to_hex()),
            port: Some(connection.port),
            result: Some(connection.result.as_str().to_owned()),
            ts: Some(connection.ts as f64),
            ..empty_event()
        },
        NodeEvent::UdpDrop {
            reason,
            peer,
            port,
            ts,
            ..
        } => EventObject {
            kind: "udp_drop".to_owned(),
            reason: Some(reason.as_str().to_owned()),
            peer: peer.map(|peer| peer.to_hex()),
            port,
            ts: Some(ts as f64),
            ..empty_event()
        },
        NodeEvent::ShutdownIncomplete {
            undelivered_bytes,
            streams,
            ..
        } => EventObject {
            kind: "shutdown_incomplete".to_owned(),
            undelivered_bytes: Some(undelivered_bytes as f64),
            streams: Some(streams as f64),
            ..empty_event()
        },
        NodeEvent::Connection(event) => EventObject {
            kind: "connection".to_owned(),
            peer: Some(event.peer.to_hex()),
            proto: Some(event.proto.as_str().to_owned()),
            port: Some(event.port),
            result: Some(event.result.as_str().to_owned()),
            ts: Some(event.ts as f64),
            ..empty_event()
        },
        NodeEvent::Lagged { missed, .. } => EventObject {
            kind: "lagged".to_owned(),
            missed: Some(missed as f64),
            ..empty_event()
        },
        // A kind this addon does not map is a defect in the addon; the
        // JavaScript layer reports it instead of dropping the event.
        _ => EventObject {
            kind: "unknown".to_owned(),
            ..empty_event()
        },
    }
}

fn empty_event() -> EventObject {
    EventObject {
        kind: String::new(),
        version: None,
        state: None,
        attempt: None,
        delay_ms: None,
        code: None,
        message: None,
        hint: None,
        peer: None,
        path: None,
        rtt_ms: None,
        fallback_reason: None,
        proto: None,
        port: None,
        reason: None,
        result: None,
        ts: None,
        ingress: None,
        source: None,
        target: None,
        undelivered_bytes: None,
        streams: None,
        missed: None,
    }
}

fn status_object(status: latchet::Status) -> NodeStatusObject {
    NodeStatusObject {
        state: state_text(&status.state).to_owned(),
        node_id: status.node_id.to_hex(),
        name: status.name.as_ref().map(|name| name.as_str().to_owned()),
        renamed_from: status.renamed_from,
        ip6: status.ip6.map(|ip| ip.to_string()),
        network: status.network.map(|network| NetworkObject {
            id: network.id.to_string(),
            suffix: network.suffix,
        }),
        map_version: status.map_version as f64,
        peers: status.peers.into_iter().map(peer_status_object).collect(),
    }
}

fn peer_status_object(status: PeerStatus) -> PeerStatusObject {
    PeerStatusObject {
        peer: peer_object(&status.peer),
        online: status.online,
        paused: status.paused,
        path: status.path.as_ref().map(|path| path.kind.to_string()),
        rtt_ms: status.path.as_ref().and_then(|path| path.rtt_ms),
        services: status
            .services
            .into_iter()
            .map(|service| PeerServiceObject {
                proto: service.proto.as_str().to_owned(),
                port: service.port,
                available: service.available,
            })
            .collect(),
    }
}

/// A running node.
#[napi]
pub struct NativeNode {
    node: latchet::Node,
}

#[napi]
impl NativeNode {
    /// Starts a node and waits until it is registered.
    #[napi]
    pub async fn start(options: NodeOptions) -> napi::Result<NativeNode> {
        let state_dir = options.state_dir;
        let shutdown_timeout = match options.shutdown_timeout_ms {
            Some(milliseconds) if !milliseconds.is_finite() || milliseconds <= 0.0 => {
                return Err(argument_error(
                    "shutdownTimeoutMs must be a positive number of milliseconds.",
                    "Pass the milliseconds to wait for the peer to acknowledge in-flight data, for example 2000.",
                ))
            }
            Some(milliseconds) => {
                let duration =
                    std::time::Duration::try_from_secs_f64(milliseconds / 1000.0).map_err(|_| {
                        argument_error(
                            "shutdownTimeoutMs is out of range.",
                            "Pass a reasonable number of milliseconds, for example 2000.",
                        )
                    })?;
                Some(duration)
            }
            None => None,
        };
        let ephemeral = match (options.ephemeral, state_dir.is_some()) {
            (Some(true), true) => {
                return Err(argument_error(
                    "A node is either ephemeral or keeps a state directory, not both.",
                    "Pass stateDir, or ephemeral: true to keep the key in memory.",
                ))
            }
            // The node has to be told where its key lives. Starting an
            // ephemeral node by default would give a service that forgot
            // stateDir a new identity on every restart without saying so.
            (Some(false) | None, false) => {
                return Err(argument_error(
                    "The node has no state directory and was not made ephemeral.",
                    "Pass a state directory, or choose ephemeral explicitly.",
                ))
            }
            (Some(true), false) => true,
            (Some(false) | None, true) => false,
        };
        let mut builder = latchet::Node::builder();
        builder = match options.join {
            Some(join) => builder.join_token(join),
            None => builder.join_from_env(),
        };
        if let Some(name) = options.name {
            builder = builder.name(&name);
        }
        if ephemeral {
            builder = builder.ephemeral();
        }
        if let Some(dir) = state_dir {
            builder = builder.state_dir(dir);
        }
        if let Some(timeout) = shutdown_timeout {
            builder = builder.shutdown_timeout(timeout);
        }
        if options.router == Some(true) {
            builder = builder.router(true);
        }
        let node = builder
            .build()
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeNode { node })
    }

    /// This node's NodeId as 64 lowercase hexadecimal characters.
    #[napi(getter)]
    pub fn node_id(&self) -> String {
        self.node.node_id().to_hex()
    }

    /// The name the network assigned, once registered.
    #[napi(getter)]
    pub fn name(&self) -> Option<String> {
        self.node.name().map(|name| name.as_str().to_owned())
    }

    /// The network this node joined, once registered.
    #[napi(getter)]
    pub fn network(&self) -> Option<NetworkObject> {
        self.node.network().map(|network| NetworkObject {
            id: network.id.to_string(),
            suffix: network.suffix,
        })
    }

    /// Publishes a TCP port and returns a listener for it.
    #[napi]
    pub async fn listen(&self, port: u16) -> napi::Result<NativeListener> {
        check_port(port)?;
        let listener = self
            .node
            .listen(port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeListener::new(listener))
    }

    /// Opens an encrypted TCP stream to a service another node published.
    #[napi]
    pub async fn dial(&self, target: String, port: u16) -> napi::Result<NativeStream> {
        check_port(port)?;
        let target = Target::from(target);
        let stream = self
            .node
            .dial(target, port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeStream::new(stream, None))
    }

    /// Publishes an overlay port and forwards its connections to a local service.
    #[napi]
    pub async fn expose(&self, port: u16, local: String) -> napi::Result<NativeService> {
        check_port(port)?;
        let handle = self
            .node
            .expose(port, local)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeService::new(
            Some(port),
            handle.local().to_string(),
            Service::Expose(handle),
        ))
    }

    /// Listens on a local loopback port and forwards every connection into the network.
    #[napi]
    pub async fn forward(
        &self,
        port: u16,
        target: String,
        target_port: u16,
    ) -> napi::Result<NativeService> {
        check_port(port)?;
        check_port(target_port)?;
        let listen = format!("127.0.0.1:{port}");
        let handle = self
            .node
            .forward(listen, Target::from(target), target_port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeService::new(
            Some(port),
            handle.local_addr().to_string(),
            Service::Forward(handle),
        ))
    }

    /// Starts the loopback proxy and returns the handle that owns its lifetime.
    #[napi]
    pub async fn proxy(&self) -> napi::Result<NativeProxy> {
        let proxy = self
            .node
            .proxy()
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeProxy {
            inner: StdMutex::new(Some(proxy)),
        })
    }

    /// Maps a local source address of an exposed connection back to the peer.
    #[napi]
    pub fn whois(
        &self,
        host: String,
        port: u16,
        local_host: Option<String>,
        local_port: Option<u16>,
    ) -> napi::Result<PeerObject> {
        let parse = |host: String, port: u16| -> napi::Result<SocketAddr> {
            if port == 0 {
                return Err(port_error(port));
            }
            host.parse::<std::net::IpAddr>()
                .map(|ip| SocketAddr::new(ip, port))
                .or_else(|_| format!("{host}:{port}").parse())
                .map_err(|_| {
                    argument_error(
                        &format!("{host}:{port} is not a usable address."),
                        "Pass the source address the local service saw, for example 127.0.0.1 and 53122.",
                    )
                })
        };
        let address = parse(host, port)?;
        let peer = match local_host.zip(local_port) {
            Some((host, port)) => self.node.whois_on(address, parse(host, port)?),
            None => self.node.whois(address),
        }
        .map_err(|error| protocol_error(&error))?;
        Ok(peer_object(&peer))
    }

    /// Publishes a UDP port and returns a listener for its datagrams.
    #[napi]
    pub async fn bind_udp(&self, port: u16) -> napi::Result<NativeUdpListener> {
        check_port(port)?;
        let listener = self
            .node
            .bind_udp(port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeUdpListener { listener })
    }

    /// Opens a UDP association to a published port on another node.
    #[napi]
    pub async fn dial_udp(&self, target: String, port: u16) -> napi::Result<NativeUdpSocket> {
        check_port(port)?;
        let socket = self
            .node
            .dial_udp(Target::from(target), port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeUdpSocket { socket })
    }

    /// Opens a TCP stream to an external target through a router node.
    ///
    /// The call fails locally, before any stream is opened, when this node's
    /// compiled routes do not cover the target; the router resolves a host name once and
    /// enforces the same route checks.
    #[napi]
    pub async fn dial_via(
        &self,
        router: String,
        target: String,
        port: u16,
    ) -> napi::Result<NativeStream> {
        check_port(port)?;
        let stream = self
            .node
            .dial_via(Target::from(router), &target, port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeStream::new(stream, None))
    }

    /// Opens a UDP association to an external target through a router node.
    ///
    /// The router applies the same route checks as for TCP and filters the
    /// addresses a host name resolves to. Datagrams stay unreliable.
    #[napi]
    pub async fn dial_udp_via(
        &self,
        router: String,
        target: String,
        port: u16,
    ) -> napi::Result<NativeUdpSocket> {
        check_port(port)?;
        let socket = self
            .node
            .dial_udp_via(Target::from(router), &target, port)
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(NativeUdpSocket { socket })
    }

    /// The routes this node may use, as the network map compiled them.
    ///
    /// A node that no route names sees an empty list. The router is reported by
    /// name when it is visible in the network map, and by NodeId otherwise.
    #[napi]
    pub fn routes(&self) -> Vec<RouteObject> {
        let peers = self.node.peers();
        self.node
            .routes()
            .into_iter()
            .map(|route| {
                let via = peers
                    .iter()
                    .find(|peer| peer.key == route.via)
                    .map(|peer| peer.name.as_str().to_owned())
                    .unwrap_or_else(|| route.via.to_hex());
                RouteObject {
                    name: route.name,
                    via,
                    targets: route.targets.iter().map(ToString::to_string).collect(),
                    ports: route
                        .ports
                        .as_slice()
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                }
            })
            .collect()
    }

    /// True when this node currently has the router role enabled.
    #[napi]
    pub fn is_router(&self) -> bool {
        self.node.is_router()
    }

    /// Switches the router role on or off while the node runs.
    #[napi]
    pub fn set_router(&self, enabled: bool) -> napi::Result<()> {
        self.node
            .set_router(enabled)
            .map_err(|error| protocol_error(&error))
    }

    /// The peers this node can see, in network map order.
    #[napi]
    pub fn peers(&self) -> Vec<PeerObject> {
        self.node.peers().iter().map(peer_object).collect()
    }

    /// Mints a narrower, shorter lived join key for a child node and returns
    /// its token, optional `key_id`, and optional `expires_at`.
    #[napi]
    pub async fn mint_child_key(
        &self,
        tags: Vec<String>,
        ttl_secs: u32,
        max_uses: Option<u32>,
    ) -> napi::Result<ChildKeyObject> {
        let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
        let key = self
            .node
            .mint_child_key(
                &tags,
                std::time::Duration::from_secs(u64::from(ttl_secs)),
                max_uses.unwrap_or(1),
            )
            .await
            .map_err(|error| protocol_error(&error))?;
        Ok(ChildKeyObject {
            token: key.token,
            key_id: key.key_id,
            expires_at: key.expires_at.map(|ts| ts as f64),
        })
    }

    /// Mints a narrower, shorter lived join key for a child node.
    #[napi]
    pub async fn mint_join_token(
        &self,
        tags: Vec<String>,
        ttl_secs: u32,
        max_uses: Option<u32>,
    ) -> napi::Result<String> {
        self.mint_child_key(tags, ttl_secs, max_uses)
            .await
            .map(|key| key.token)
    }

    /// Revokes an unused child join key previously minted by this node.
    #[napi]
    pub async fn revoke_child_key(&self, key_id: String) -> napi::Result<()> {
        self.node
            .revoke_child_key(&key_id)
            .await
            .map_err(|error| protocol_error(&error))
    }

    /// A snapshot of the node and its peers.
    #[napi]
    pub fn status(&self) -> NodeStatusObject {
        status_object(self.node.status())
    }

    /// Round trips a small encrypted message to another member.
    #[napi]
    pub async fn ping(&self, target: String) -> napi::Result<()> {
        self.node
            .ping(Target::from(target))
            .await
            .map_err(|error| protocol_error(&error))
    }

    /// A snapshot of UDP drops since the node started.
    #[napi]
    pub fn stats(&self) -> NodeStatsObject {
        let stats = self.node.stats();
        NodeStatsObject {
            udp_reassembly_timeout: stats.udp_reassembly_timeout as f64,
            udp_reassembly_limit: stats.udp_reassembly_limit as f64,
            udp_invalid_fragment: stats.udp_invalid_fragment as f64,
            udp_send_dropped: stats.udp_send_dropped as f64,
            udp_receive_dropped: stats.udp_receive_dropped as f64,
        }
    }

    /// Subscribes to the node's event stream.
    #[napi]
    pub fn events(&self) -> NativeEvents {
        NativeEvents::new(self.node.events())
    }

    /// Leaves the network and stops the node.
    #[napi]
    pub async fn shutdown(&self) -> napi::Result<()> {
        self.node
            .shutdown()
            .await
            .map_err(|error| protocol_error(&error))
    }
}

/// A published TCP port.
#[napi]
pub struct NativeListener {
    port: u16,
    inner: Mutex<Option<TcpListener>>,
    closed: watch::Sender<bool>,
}

#[napi]
impl NativeListener {
    fn new(listener: TcpListener) -> Self {
        Self {
            port: listener.port(),
            inner: Mutex::new(Some(listener)),
            closed: watch::channel(false).0,
        }
    }

    /// The published port.
    #[napi(getter)]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits for the next connection, or returns null once the listener is closed.
    #[napi]
    pub async fn accept(&self) -> napi::Result<Option<NativeStream>> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Ok(None);
        }
        let mut guard = self.inner.lock().await;
        if *closed.borrow() {
            *guard = None;
            return Ok(None);
        }
        let Some(listener) = guard.as_mut() else {
            return Ok(None);
        };
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted.map(Some),
            _ = closed.changed() => Ok(None),
        };
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(error) if error.code == latchet::ErrorCode::Cancelled => None,
            Err(error) => return Err(protocol_error(&error)),
        };
        match accepted {
            Some((stream, peer)) => Ok(Some(NativeStream::new(stream, Some(peer)))),
            None => {
                *guard = None;
                Ok(None)
            }
        }
    }

    /// Stops publishing the port and wakes a pending accept.
    #[napi]
    pub async fn close(&self) {
        self.closed.send_replace(true);
        let mut guard = self.inner.lock().await;
        *guard = None;
    }
}

/// One accepted or dialled encrypted byte stream.
#[napi]
pub struct NativeStream {
    reader: Arc<Mutex<Option<ReadHalf<TcpStream>>>>,
    writer: Mutex<Option<WriteHalf<TcpStream>>>,
    /// Tracks the send side across the split so waitClosed() can wait for the
    /// peer's acknowledgement.
    ack: latchet::SendAck,
    peer: Option<PeerInfo>,
    closed: watch::Sender<bool>,
}

#[napi]
impl NativeStream {
    fn new(stream: TcpStream, peer: Option<PeerInfo>) -> Self {
        let stream = stream.reset_unless_finished();
        let ack = stream.send_ack();
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Arc::new(Mutex::new(Some(reader))),
            writer: Mutex::new(Some(writer)),
            ack,
            peer,
            closed: watch::channel(false).0,
        }
    }

    /// The peer behind an accepted stream, or null for a dialled one.
    #[napi(getter)]
    pub fn peer(&self) -> Option<PeerObject> {
        self.peer.as_ref().map(peer_object)
    }

    /// Reads the next chunk, or null at the end of the stream.
    #[napi]
    pub fn read<'env>(
        &self,
        env: &'env Env,
    ) -> napi::Result<PromiseRaw<'env, Option<BufferSlice<'env>>>> {
        let reader = Arc::clone(&self.reader);
        let ack = self.ack.clone();
        let mut closed = self.closed.subscribe();
        env.spawn_future_with_callback(
            async move {
                if *closed.borrow() {
                    return Ok(None);
                }
                let mut guard = reader.lock().await;
                if *closed.borrow() {
                    *guard = None;
                    return Ok(None);
                }
                let Some(reader) = guard.as_mut() else {
                    return Ok(None);
                };
                let mut buffer = vec![0u8; READ_CHUNK];
                let read = tokio::select! {
                    read = reader.read(&mut buffer) => read,
                    _ = closed.changed() => {
                        *guard = None;
                        return Ok(None);
                    }
                };
                match read {
                    Ok(0) => {
                        *guard = None;
                        Ok(None)
                    }
                    Ok(count) => {
                        buffer.truncate(count);
                        Ok(Some(buffer))
                    }
                    Err(error) => {
                        *guard = None;
                        Err(stream_io_error(&ack, "read from the stream", error))
                    }
                }
            },
            |env, data| match data {
                Some(bytes) => Ok(Some(BufferSlice::copy_from(env, &bytes)?)),
                None => Ok(None),
            },
        )
    }

    /// Writes one chunk and reports how many bytes were written.
    #[napi]
    pub async fn write(&self, data: Buffer) -> napi::Result<u32> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Err(closed_error());
        }
        let mut guard = self.writer.lock().await;
        let Some(writer) = guard.as_mut() else {
            return Err(closed_error());
        };
        let written = tokio::select! {
            written = writer.write_all(&data) => written,
            _ = closed.changed() => Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "the stream is closed")),
        };
        written.map_err(|error| stream_io_error(&self.ack, "write to the stream", error))?;
        Ok(data.len() as u32)
    }

    /// Half-closes the sending direction; the reading direction keeps working.
    #[napi]
    pub async fn shutdown_write(&self) -> napi::Result<()> {
        let mut guard = self.writer.lock().await;
        let Some(writer) = guard.as_mut() else {
            return Ok(());
        };
        writer
            .shutdown()
            .await
            .map_err(|error| stream_io_error(&self.ack, "close the stream for writing", error))
    }

    /// Waits until the peer has acknowledged everything written to the stream.
    ///
    /// `shutdownWrite()` (or end()) only queues the FIN; this waits for the
    /// peer's transport to confirm it received the data. Await it after ending
    /// the stream to know the peer got everything.
    #[napi]
    pub async fn wait_closed(&self) -> napi::Result<()> {
        self.ack.wait().await.map_err(|error| {
            if let Some(mapped) = stream_error_from_ack(&self.ack) {
                return mapped;
            }
            protocol_error(&latchet::Error::new(
                error.code,
                format!("the peer did not acknowledge the connection: {error}"),
            ))
        })
    }

    /// Closes both directions and wakes a pending read or write.
    #[napi]
    pub async fn close(&self) {
        self.closed.send_replace(true);
        let mut reader = self.reader.lock().await;
        *reader = None;
        let mut writer = self.writer.lock().await;
        *writer = None;
    }
}

/// An exposed or forwarded local service.
#[napi]
pub struct NativeService {
    port: Option<u16>,
    local: String,
    inner: StdMutex<Option<Service>>,
}

/// A service handle the JavaScript layer owns.
///
/// The handles are never read: dropping one stops the service and unpublishes
/// the port, which is the only reason to keep it alive.
#[allow(dead_code)]
enum Service {
    Expose(latchet::ExposeHandle),
    Forward(latchet::ForwardHandle),
}

#[napi]
impl NativeService {
    fn new(port: Option<u16>, local: String, service: Service) -> Self {
        Self {
            port,
            local,
            inner: StdMutex::new(Some(service)),
        }
    }

    /// The overlay port an expose handle publishes, or the local port of a forward.
    #[napi(getter)]
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// The address the service forwards to (expose) or listens on (forward).
    #[napi(getter)]
    pub fn local(&self) -> String {
        self.local.clone()
    }

    /// Stops the service; connections that are already open run to completion.
    #[napi]
    pub fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        *guard = None;
    }
}

/// The loopback proxy and its lifetime.
#[napi]
pub struct NativeProxy {
    inner: StdMutex<Option<latchet::ProxyUrl>>,
}

#[napi]
impl NativeProxy {
    /// The HTTP CONNECT proxy URL, including the access token.
    #[napi(getter)]
    pub fn http_url(&self) -> Option<String> {
        self.with(|proxy| proxy.http_url().to_owned())
    }

    /// The same proxy expressed for SOCKS5 clients.
    #[napi(getter)]
    pub fn socks5_url(&self) -> Option<String> {
        self.with(|proxy| proxy.socks5_url().to_owned())
    }

    /// The loopback port the proxy listens on.
    #[napi(getter)]
    pub fn port(&self) -> Option<u16> {
        self.with(|proxy| proxy.port())
    }

    /// Stops the proxy.
    #[napi]
    pub fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        *guard = None;
    }

    fn with<T>(&self, read: impl FnOnce(&latchet::ProxyUrl) -> T) -> Option<T> {
        let guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        guard.as_ref().map(read)
    }
}

/// The node's event stream.
#[napi]
pub struct NativeEvents {
    inner: Mutex<Option<EventStream>>,
    closed: watch::Sender<bool>,
}

#[napi]
impl NativeEvents {
    fn new(events: EventStream) -> Self {
        Self {
            inner: Mutex::new(Some(events)),
            closed: watch::channel(false).0,
        }
    }

    /// The next event, or null once the stream ends.
    #[napi]
    pub async fn next(&self) -> Option<EventObject> {
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return None;
        }
        let mut guard = self.inner.lock().await;
        let events = guard.as_mut()?;
        let event = tokio::select! {
            event = events.recv() => event,
            _ = closed.changed() => {
                *guard = None;
                return None;
            }
        };
        event.map(event_object)
    }

    /// Stops the subscription.
    #[napi]
    pub async fn close(&self) {
        self.closed.send_replace(true);
        let mut guard = self.inner.lock().await;
        *guard = None;
    }
}

/// One datagram received on a published UDP port.
#[napi(object)]
pub struct DatagramObject {
    pub data: Buffer,
    pub peer: PeerObject,
}

/// A payload larger than the protocol limit, reported instead of dropped.
///
/// The Rust SDK drops an oversized datagram silently because the wire protocol
/// allows loss; the binding reports it so an application that builds a datagram
/// too large finds out at the call instead of wondering where it went.
fn datagram_too_large(len: usize) -> Error {
    // frame_too_large is the client-side code for a value over a documented
    // protocol frame limit; the wire silently drops such a datagram, so the SDK
    // reports it here instead.
    protocol_error(
        &latchet::Error::new(
            latchet::ErrorCode::FrameTooLarge,
            format!(
                "The datagram is {len} bytes, more than the {MAX_UDP_PAYLOAD} byte protocol limit."
            ),
        )
        .with_hint(format!(
            "Send at most {MAX_UDP_PAYLOAD} bytes per datagram."
        )),
    )
}

/// A published UDP port.
///
/// The SDK's listener receives and sends on the same handle, so the addon can
/// keep it as it is: a pending receive does not block a reply.
#[napi]
pub struct NativeUdpListener {
    listener: UdpListener,
}

#[napi]
impl NativeUdpListener {
    /// The published port.
    #[napi(getter)]
    pub fn port(&self) -> u16 {
        self.listener.port()
    }

    /// Waits for the next datagram, or returns null once the listener is closed.
    #[napi]
    pub async fn recv_from(&self) -> napi::Result<Option<DatagramObject>> {
        match self.listener.recv_from().await {
            Ok(datagram) => Ok(Some(DatagramObject {
                data: Buffer::from(datagram.data),
                peer: peer_object(&datagram.peer),
            })),
            Err(error) if error.code == latchet::ErrorCode::Cancelled => Ok(None),
            Err(error) => Err(protocol_error(&error)),
        }
    }

    /// Sends one datagram back to a peer that has an association with this port.
    ///
    /// A datagram that does not fit the association's send queue is dropped
    /// silently, as the protocol prescribes for congestion; a payload over the
    /// protocol limit is reported instead.
    #[napi]
    pub fn send_to(&self, peer: String, data: Buffer) -> napi::Result<()> {
        if data.len() > MAX_UDP_PAYLOAD {
            return Err(datagram_too_large(data.len()));
        }
        let peer = NodeId::from_hex(&peer).map_err(|_| {
            argument_error(
                &format!("{peer} is not a NodeId."),
                "Pass the peer key from a received datagram, which is a 64 character hexadecimal NodeId.",
            )
        })?;
        self.listener
            .send_to(peer, &data)
            .map_err(|error| protocol_error(&error))
    }

    /// Stops accepting datagrams and closes every association on the port.
    #[napi]
    pub fn close(&self) {
        self.listener.close();
    }
}

/// A UDP association this node opened to a peer port.
#[napi]
pub struct NativeUdpSocket {
    socket: UdpSocket,
}

#[napi]
impl NativeUdpSocket {
    /// The peer key behind this association.
    #[napi(getter)]
    pub fn peer(&self) -> String {
        self.socket.peer().to_hex()
    }

    /// The flow id the association uses on the wire.
    #[napi(getter)]
    pub fn flow_id(&self) -> f64 {
        self.socket.flow_id() as f64
    }

    /// Sends one datagram on the association.
    #[napi]
    pub fn send(&self, data: Buffer) -> napi::Result<()> {
        if data.len() > MAX_UDP_PAYLOAD {
            return Err(datagram_too_large(data.len()));
        }
        self.socket
            .send(&data)
            .map_err(|error| protocol_error(&error))
    }

    /// Waits for the next datagram, or returns null once the association ended.
    #[napi]
    pub async fn recv(&self) -> napi::Result<Option<Buffer>> {
        Ok(self.socket.recv().await.map(Buffer::from))
    }

    /// Releases the association.
    #[napi]
    pub fn close(&self) {
        self.socket.close();
    }
}

/// The largest UDP payload the protocol carries in one datagram, in bytes.
#[napi]
pub fn max_udp_payload() -> u32 {
    MAX_UDP_PAYLOAD as u32
}

/// The version of the native addon.
#[napi]
pub fn addon_version() -> &'static str {
    latchet::version()
}

/// The short git commit identifier of this build.
#[napi]
pub fn addon_commit() -> &'static str {
    latchet::commit()
}

/// Default worker count for the addon's shared tokio runtime, overridable with
/// `LATCHET_WORKER_THREADS`. The runtime is built on
/// first use, so reading the environment at registration time is early enough.
/// The addon workspace deliberately carries no dependency on `latchet-core`, so
/// the same parsing lives as a tiny local function (see that helper's tests
/// for the accepted shapes). Two workers keep idle RSS and allocator arenas
/// small while the data-plane thread owns QUIC I/O.
const DEFAULT_WORKER_THREADS: usize = 2;

/// Reads LATCHET_WORKER_THREADS: a positive integer overrides, anything else
/// keeps `default`.
fn worker_threads_from_env(default: usize) -> usize {
    match std::env::var("LATCHET_WORKER_THREADS") {
        Ok(text) => text
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
            .unwrap_or(default),
        Err(_) => default,
    }
}

#[cfg(test)]
mod worker_env_tests {
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn the_variable_overrides_and_bad_values_keep_the_default() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::remove_var("LATCHET_WORKER_THREADS");
        assert_eq!(super::worker_threads_from_env(2), 2);
        std::env::set_var("LATCHET_WORKER_THREADS", "3");
        assert_eq!(super::worker_threads_from_env(2), 3);
        std::env::set_var("LATCHET_WORKER_THREADS", "bogus");
        assert_eq!(super::worker_threads_from_env(2), 2);
        std::env::set_var("LATCHET_WORKER_THREADS", "0");
        assert_eq!(super::worker_threads_from_env(2), 2);
        std::env::remove_var("LATCHET_WORKER_THREADS");
    }
}

/// Installs the runtime the generated async entry points drive. Registering it
/// here keeps the addon's runtime shape in one place next to the measured
/// default instead of inside the generated bindings.
#[module_init]
fn init() {
    #[cfg(feature = "track-alloc")]
    track_alloc::init_from_env();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime
        .worker_threads(worker_threads_from_env(DEFAULT_WORKER_THREADS))
        .enable_all();
    napi::bindgen_prelude::create_custom_tokio_runtime(
        runtime.build().expect("the addon runtime could not start"),
    );
}
