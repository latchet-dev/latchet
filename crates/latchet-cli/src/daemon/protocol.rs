//! The request and response framing between the CLI and the daemon.
//!
//! The transport is the local control socket of the state directory. Both sides
//! exchange one frame per request: a 32 bit big endian length followed by that
//! many bytes of UTF-8 JSON. A request looks like
//! {"v":1,"id":1,"method":"status","params":{}} and the daemon answers with
//! {"v":1,"id":1,"result":...} or
//! {"v":1,"id":1,"error":{"code":"...","message":"...","hint":"..."}}.
//!
//! "v" is the version of this protocol, [LOCAL_PROTOCOL_VERSION]. The command
//! line and the daemon are one program started twice, but they can come from
//! two releases: the daemon keeps running while the binary is upgraded. Each
//! side states its version in every frame and checks the other's before it
//! reads anything else, so a mismatch is reported as such, with the way out,
//! instead of as a malformed request or a missing field.
//!
//! The method set is deliberately small and contains no administration. Policy
//! changes, public ingress, join keys and node removal exist only on the
//! server's admin socket; this socket has no method for them and unknown
//! methods are refused instead of being forwarded anywhere. `set_router` is a
//! node's own consent to forward routed requests, which opens nothing until an
//! administrator approves a route through the node, and the socket is reachable
//! only by the local user that owns the state directory.

use std::io;
use std::path::Path;

use latchet_proto::errors::{ErrorCode, ErrorObject};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::sys::socket;

/// The version of the protocol between the command line and the daemon.
///
/// It changes whenever a method, a parameter or an answer changes in a way the
/// other side could misread. The two sides have to agree exactly: there is no
/// negotiation, because both are the same program and the fix for a mismatch
/// is to restart the daemon with the installed binary.
pub const LOCAL_PROTOCOL_VERSION: u32 = 3;

/// Largest payload carried in a single chunk on an upgraded IPC stream.
pub const MAX_STREAM_CHUNK: usize = 64 * 1024;

/// Largest frame either side accepts. The daemon refuses a larger frame and
/// closes the connection instead of allocating what the length claims.
pub const MAX_FRAME: usize = 1024 * 1024;
/// How long one request may take to arrive before the daemon gives up on it.
pub const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long the client waits for the answer to one request.
pub const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Most ports one `expose` or `forward` command may name.
pub const MAX_PORTS_PER_COMMAND: usize = 64;

/// Checks the port list of a multi-port command.
///
/// The command line and the daemon both call it, so a request that bypasses the
/// command line is refused the same way.
pub fn check_port_list(ports: &[u16]) -> Result<(), ErrorObject> {
    if ports.is_empty() {
        return Err(
            ErrorObject::new(ErrorCode::InvalidArgument, "No ports were given.")
                .with_hint("Write ports as 47984,47989 or 47998-48000."),
        );
    }
    if ports.len() > MAX_PORTS_PER_COMMAND {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "{} ports were given, and one command takes at most {MAX_PORTS_PER_COMMAND}.",
                ports.len()
            ),
        )
        .with_hint("Split the ports over several commands."));
    }
    let mut seen = std::collections::HashSet::new();
    for &port in ports {
        if port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Port 0 is not a valid port.",
            )
            .with_hint("Use ports from 1 to 65535."));
        }
        if !seen.insert(port) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Port {port} appears more than once."),
            )
            .with_hint("List each port once; a range already includes every port in it."));
        }
    }
    Ok(())
}

/// One method the daemon serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Node status snapshot.
    Status,
    /// Visible peers.
    Peers,
    /// Published ports and local service helpers.
    Services,
    /// UDP drop counters since the node started.
    Stats,
    /// Recent local events.
    Events,
    /// Publish an overlay port and forward it to a local service.
    Expose,
    /// Publish several overlay ports of one protocol, all or none.
    ExposePorts,
    /// Publish every TCP port, or stop doing so.
    ExposeAll,
    /// Stop publishing ports that `expose` published.
    Unexpose,
    /// Forward a loopback port into the network.
    Forward,
    /// Stop forwards that `forward` started.
    Unforward,
    /// Forward several loopback ports to one node, all or none.
    ForwardPorts,
    /// Forward a loopback port to an external target through a router node.
    ForwardVia,
    /// The routes this node may use.
    Routes,
    /// Approved `0.0.0.0/0` exit routers and current exit selection state.
    ExitNodes,
    /// Change one saved setting of this node.
    Set,
    /// The saved settings of this node, what declares them, and the last
    /// change that could not be applied.
    Settings,
    /// The loopback proxy of this node.
    Proxy,
    /// The local proxy for browsers and proxy applications, and what it serves.
    LocalProxy,
    /// Round trip a session ping to a peer.
    Ping,
    /// Stop the daemon.
    Down,
    /// Everything the doctor needs about this node.
    Doctor,
    /// Try one peer and port and classify the result.
    DialCheck,
    /// Open a raw TCP stream to a peer port and upgrade the IPC connection.
    Dial,
    /// Explain one access from this node's point of view.
    PolicyExplain,
    /// Validate a policy draft and diff it against this node's view.
    PolicyDraftCheck,
    /// Submit an access request to the control plane for administrator review.
    RequestAccess,
    /// List this node's submitted access requests and their current status.
    ListAccessRequests,
    /// The networks this device is in.
    Networks,
    /// Join a further network with a join key.
    Join,
    /// Leave one network and stay in the others.
    Leave,
}

impl Method {
    /// The wire name of the method.
    pub const fn as_str(self) -> &'static str {
        match self {
            Method::Status => "status",
            Method::Stats => "stats",
            Method::Peers => "peers",
            Method::Services => "services",
            Method::Events => "events",
            Method::Expose => "expose",
            Method::ExposePorts => "expose_ports",
            Method::ExposeAll => "expose_all",
            Method::Unexpose => "unexpose",
            Method::Forward => "forward",
            Method::Unforward => "unforward",
            Method::ForwardPorts => "forward_ports",
            Method::ForwardVia => "forward_via",
            Method::Routes => "routes",
            Method::ExitNodes => "exit_nodes",
            Method::Set => "set",
            Method::Settings => "settings",
            Method::Proxy => "proxy",
            Method::LocalProxy => "local_proxy",
            Method::Ping => "ping",
            Method::Down => "down",
            Method::Doctor => "doctor",
            Method::DialCheck => "dial_check",
            Method::Dial => "dial",
            Method::PolicyExplain => "policy_explain",
            Method::PolicyDraftCheck => "policy_draft_check",
            Method::RequestAccess => "request_access",
            Method::ListAccessRequests => "list_access_requests",
            Method::Networks => "networks",
            Method::Join => "join",
            Method::Leave => "leave",
        }
    }

    /// Parses a wire name.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "status" => Method::Status,
            "stats" => Method::Stats,
            "peers" => Method::Peers,
            "services" => Method::Services,
            "events" => Method::Events,
            "expose" => Method::Expose,
            "expose_ports" => Method::ExposePorts,
            "expose_all" => Method::ExposeAll,
            "unexpose" => Method::Unexpose,
            "forward" => Method::Forward,
            "unforward" => Method::Unforward,
            "forward_ports" => Method::ForwardPorts,
            "forward_via" => Method::ForwardVia,
            "routes" => Method::Routes,
            "exit_nodes" => Method::ExitNodes,
            "set" => Method::Set,
            "settings" => Method::Settings,
            "proxy" => Method::Proxy,
            "local_proxy" => Method::LocalProxy,
            "ping" => Method::Ping,
            "down" => Method::Down,
            "doctor" => Method::Doctor,
            "dial_check" => Method::DialCheck,
            "dial" => Method::Dial,
            "policy_explain" => Method::PolicyExplain,
            "policy_draft_check" => Method::PolicyDraftCheck,
            "request_access" => Method::RequestAccess,
            "list_access_requests" => Method::ListAccessRequests,
            "networks" => Method::Networks,
            "join" => Method::Join,
            "leave" => Method::Leave,
            _ => return None,
        })
    }
}

/// The part of any frame that is read before the rest: the sender's version.
///
/// It is decoded on its own and ignores every other member, so a frame from
/// another version is recognised even when its shape has changed.
#[derive(Debug, Deserialize)]
struct Versioned {
    #[serde(default)]
    v: Option<u32>,
}

/// The frame is not a JSON object, so it has no version to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAFrame;

/// The protocol version a frame states, or `None` when it states none.
///
/// A body that is not a JSON object at all is not a frame of any version; it
/// is reported separately so garbage is called garbage, not "another release".
pub fn frame_version(body: &[u8]) -> Result<Option<u32>, NotAFrame> {
    serde_json::from_slice::<Versioned>(body)
        .map(|frame| frame.v)
        .map_err(|_| NotAFrame)
}

const RESTART_DAEMON_HINT: &str = "Restart the daemon so it runs the installed release: restart its service (with systemd: systemctl restart latchet), or end the old latchet process and start it again with latchet up. Running the installer again does this too.";

/// The error for a peer that speaks another version of the local protocol.
///
/// `peer` is what the other side is, as the reader of the message sees it.
pub fn version_mismatch(peer: &str, theirs: Option<u32>) -> ErrorObject {
    let theirs = match theirs {
        Some(version) => format!("version {version}"),
        None => "an unknown version".to_owned(),
    };
    ErrorObject::new(
        ErrorCode::VersionUnsupported,
        format!(
            "{peer} speaks {theirs} of the local protocol, and this latchet {} speaks version {LOCAL_PROTOCOL_VERSION}. The daemon and the command are from different releases.",
            env!("CARGO_PKG_VERSION")
        ),
    )
    .with_hint(RESTART_DAEMON_HINT)
}

/// A request frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The sender's [LOCAL_PROTOCOL_VERSION].
    pub v: u32,
    /// Correlation id, echoed in the response.
    pub id: u64,
    /// Method name.
    pub method: String,
    /// Method parameters.
    #[serde(default)]
    pub params: Value,
}

/// A response frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    /// The sender's [LOCAL_PROTOCOL_VERSION].
    pub v: u32,
    /// Correlation id of the request.
    pub id: u64,
    /// The result of a successful call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// The error of a failed call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObject>,
}

/// Writes one length prefixed frame.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the frame is larger than the limit",
        ));
    }
    writer
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// Reads one length prefixed frame.
///
/// The length is validated before anything is allocated for it.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if !(2..=MAX_FRAME).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the frame length is out of range",
        ));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Writes one or more length-prefixed data chunks to an upgraded IPC stream.
///
/// Upgraded streams use 4-byte big-endian chunk lengths with a zero-length
/// frame signalling write-half EOF, so half-close works identically on Unix
/// domain sockets and Windows named pipes.
pub async fn write_stream_chunk<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
) -> io::Result<()> {
    for slice in data.chunks(MAX_STREAM_CHUNK) {
        writer
            .write_all(&(slice.len() as u32).to_be_bytes())
            .await?;
        writer.write_all(slice).await?;
    }
    writer.flush().await
}

/// Writes a zero-length EOF frame to signal clean write-half closure on an
/// upgraded IPC stream.
pub async fn write_stream_eof<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    writer.write_all(&0u32.to_be_bytes()).await?;
    writer.flush().await
}

/// Reads one chunk from an upgraded IPC stream.
///
/// Returns `Ok(None)` when the peer sends the zero-length EOF frame, or
/// `Ok(Some(len))` after reading `len` bytes into `buf`.
pub async fn read_stream_chunk<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Ok(None);
    }
    if length > MAX_STREAM_CHUNK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the upgraded stream chunk length is out of range",
        ));
    }
    buf.resize(length, 0);
    reader.read_exact(buf).await?;
    Ok(Some(length))
}

/// The oldest version whose daemon still understands a request to stop. A new
/// release has to be able to stop the daemon it replaces.
const OLDEST_THAT_STOPS: u32 = 2;

/// A client for the daemon socket of one state directory.
pub struct Client {
    stream: socket::Stream,
    next_id: u64,
}

impl Client {
    /// Connects to the daemon of a state directory.
    pub async fn connect(state_dir: &Path) -> Result<Self, ErrorObject> {
        // A daemon that is starting has bound the socket before it serves it,
        // so connect can succeed while the first answer is still pending; the
        // per call timeout covers that window.
        let stream = socket::connect(state_dir)
            .await
            .map_err(|error| connect_error(state_dir, error))?;
        Ok(Self { stream, next_id: 1 })
    }

    /// Sends one request and waits for its answer.
    pub async fn call(&mut self, method: Method, params: Value) -> Result<Value, ErrorObject> {
        self.call_as(LOCAL_PROTOCOL_VERSION, method, params, CALL_TIMEOUT)
            .await
    }

    /// Sends one request and waits up to `timeout` for its answer.
    pub async fn call_with_timeout(
        &mut self,
        method: Method,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value, ErrorObject> {
        self.call_as(LOCAL_PROTOCOL_VERSION, method, params, timeout)
            .await
    }

    async fn call_as(
        &mut self,
        version: u32,
        method: Method,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<Value, ErrorObject> {
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            v: version,
            id,
            method: method.as_str().to_owned(),
            params,
        };
        let payload = serde_json::to_vec(&request).map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The request could not be encoded: {error}."),
            )
        })?;
        let call = async {
            write_frame(&mut self.stream, &payload).await?;
            read_frame(&mut self.stream).await
        };
        let response =
            match tokio::time::timeout(timeout, call).await {
                Ok(Ok(body)) => decode_response(version, &body)?,
                Ok(Err(error)) => return Err(io_error(error)),
                Err(_) => return Err(ErrorObject::new(
                    ErrorCode::Timeout,
                    "The daemon did not answer in time.",
                )
                .with_hint(
                    "Run latchet status to check the daemon, inspect the daemon log, and retry.",
                )),
            };
        if response.id != id {
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                "The daemon answered a different request id.",
            ));
        }
        if let Some(error) = response.error {
            return Err(error.normalised());
        }
        response.result.ok_or_else(|| {
            ErrorObject::new(ErrorCode::IoError, "The daemon answered without a result.")
        })
    }

    /// Calls the daemon, decodes the answer and closes the connection.
    pub async fn call_typed<T: serde::de::DeserializeOwned>(
        &mut self,
        method: Method,
        params: Value,
    ) -> Result<T, ErrorObject> {
        let value = self.call(method, params).await?;
        decode_answer(value)
    }

    /// Calls the daemon with an explicit timeout and decodes the answer.
    pub async fn call_typed_with_timeout<T: serde::de::DeserializeOwned>(
        &mut self,
        method: Method,
        params: Value,
        timeout: std::time::Duration,
    ) -> Result<T, ErrorObject> {
        let value = self.call_with_timeout(method, params, timeout).await?;
        decode_answer(value)
    }
}

/// Reads the result of a call as the shape this command expects.
///
/// Both sides are one program, so an answer in this protocol version that does
/// not fit comes from a daemon of another release.
fn decode_answer<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ErrorObject> {
    serde_json::from_value(value).map_err(|error| {
        ErrorObject::new(
            ErrorCode::VersionUnsupported,
            format!(
                "The running daemon is from another release, and this latchet {} cannot read its answer: {error}.",
                env!("CARGO_PKG_VERSION")
            ),
        )
        .with_hint(RESTART_DAEMON_HINT)
    })
}

/// One call on a fresh connection, for commands that need a single answer.
pub async fn call_once(
    state_dir: &Path,
    method: Method,
    params: Value,
) -> Result<Value, ErrorObject> {
    let mut client = Client::connect(state_dir).await?;
    if method != Method::Down {
        return client.call(method, params).await;
    }
    match client.call(method, params.clone()).await {
        Err(error) if error.code == ErrorCode::VersionUnsupported => {
            let mut client = Client::connect(state_dir).await?;
            // It knows one network, and refuses what it does not know.
            let mut params = params;
            if let Some(params) = params.as_object_mut() {
                params.remove("all");
            }
            // Its own words when it is not of that version either.
            client
                .call_as(OLDEST_THAT_STOPS, method, params, CALL_TIMEOUT)
                .await
                .map_err(|again| match again.code {
                    ErrorCode::VersionUnsupported => error,
                    _ => again,
                })
        }
        answer => answer,
    }
}

/// One typed call on a fresh connection.
pub async fn call_typed_once<T: serde::de::DeserializeOwned>(
    state_dir: &Path,
    method: Method,
    params: Value,
) -> Result<T, ErrorObject> {
    let mut client = Client::connect(state_dir).await?;
    client.call_typed(method, params).await
}

/// One typed call on a fresh connection with an explicit IPC timeout.
pub async fn call_typed_once_with_timeout<T: serde::de::DeserializeOwned>(
    state_dir: &Path,
    method: Method,
    params: Value,
    timeout: std::time::Duration,
) -> Result<T, ErrorObject> {
    let mut client = Client::connect(state_dir).await?;
    client
        .call_typed_with_timeout(method, params, timeout)
        .await
}

/// Builds the JSON parameters for a `dial` RPC request, omitting `"network"`
/// when unset so older daemons continue to accept default requests.
pub(crate) fn build_dial_params(node: &str, port: u16, network: Option<&str>) -> Value {
    crate::network_report::for_network(serde_json::json!({ "node": node, "port": port }), network)
}

/// Connects to the daemon, sends a `dial` request, validates the single JSON
/// response frame, and returns the upgraded IPC stream on success.
pub async fn dial_stream(
    state_dir: &Path,
    node: &str,
    port: u16,
    network: Option<&str>,
) -> Result<(Value, socket::Stream), ErrorObject> {
    let mut client = Client::connect(state_dir).await?;
    let result = client
        .call(Method::Dial, build_dial_params(node, port, network))
        .await
        .map_err(|error| {
            if error.code == ErrorCode::UnknownMethod {
                ErrorObject::new(
                    ErrorCode::VersionUnsupported,
                    format!(
                        "The running daemon is from an older release and does not support latchet nc (this latchet is {}). Restart or update the daemon.",
                        env!("CARGO_PKG_VERSION")
                    ),
                )
                .with_hint(RESTART_DAEMON_HINT)
            } else {
                error
            }
        })?;
    Ok((result, client.stream))
}

/// Decodes the daemon's answer, checking its version before its shape.
///
/// A daemon of another version that noticed the mismatch itself answers with
/// its own explanation, which is passed on. One that did not (it answered in
/// a shape this side may not be able to read) is reported from here.
fn decode_response(version: u32, body: &[u8]) -> Result<Response, ErrorObject> {
    let unreadable = || {
        ErrorObject::new(
            ErrorCode::IoError,
            "The daemon sent an answer this command could not read.",
        )
    };
    let theirs = frame_version(body).map_err(|_| unreadable())?;
    if theirs != Some(version) {
        if let Ok(response) = serde_json::from_slice::<Response>(body) {
            if let Some(error) = response.error {
                if error.code == ErrorCode::VersionUnsupported {
                    return Err(error.normalised());
                }
            }
        }
        return Err(version_mismatch("The running daemon", theirs));
    }
    serde_json::from_slice(body).map_err(|_| unreadable())
}

/// Explains that the state directory path leaves no room for the socket file.
pub fn path_too_long_error(code: ErrorCode, state_dir: &Path, limit: usize) -> ErrorObject {
    ErrorObject::new(
        code,
        format!(
            "The state directory path {} is too long for the daemon socket (the limit is {limit} bytes including the socket file name).",
            state_dir.display()
        ),
    )
    .with_hint("Use a shorter --state-dir, for example one directly under your home directory.")
}

fn connect_error(state_dir: &Path, error: io::Error) -> ErrorObject {
    if let Some(limit) = socket::path_over_limit(state_dir) {
        return path_too_long_error(ErrorCode::NotRunning, state_dir, limit);
    }
    let system_dir = crate::sys::state_dir::system_state_dir();
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            not_running_error(state_dir, system_dir.as_deref())
        }
        io::ErrorKind::PermissionDenied => {
            permission_denied_error(state_dir, system_dir.as_deref())
        }
        _ => io_error(error),
    }
}

fn permission_denied_error(state_dir: &Path, system_dir: Option<&Path>) -> ErrorObject {
    if system_dir == Some(state_dir) {
        ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!(
                "Cannot access the system daemon at {}.",
                state_dir.display()
            ),
        )
        .with_hint(crate::sys::state_dir::system_permission_hint())
    } else {
        ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!(
                "Cannot access the daemon socket in {}.",
                state_dir.display()
            ),
        )
        .with_hint("Run as the user that owns that state directory.")
    }
}

/// A connecting 0.2.0 daemon replies only `stopped`. A completed logout
/// removes the saved registration before the reply.
pub(crate) fn logout_completed(state_dir: &Path, reply: &Value) -> bool {
    reply["logged_out"]
        .as_bool()
        .unwrap_or_else(|| !crate::sys::state_dir::has_registration(state_dir))
}

/// What CLI operation failed because an embedded SDK process owns the state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SdkCliAction {
    Inspect,
    Stop,
    Doctor,
    Logout,
    Login,
}

/// Builds a clear error when no CLI daemon socket is present, while an
/// embedded SDK process actively holds `state_dir`.
pub(crate) fn sdk_process_running_error(
    state_dir: &Path,
    sdk: &latchet_core::state::ActiveSdkProcess,
    action: SdkCliAction,
) -> ErrorObject {
    let pid_text = sdk
        .pid
        .map(|pid| format!(" (pid {pid})"))
        .unwrap_or_default();
    let message = format!(
        "No CLI daemon is running for {}; an SDK process{pid_text} is running with this state directory.",
        state_dir.display()
    );
    let (code, hint) = match action {
        SdkCliAction::Inspect => (
            ErrorCode::NotRunning,
            String::from(
                "SDK nodes run inside your application and do not open a CLI daemon socket. Inspect the node through the SDK (node.status() or node.peers()) instead of the CLI, and do not start latchet up on the same state directory.",
            ),
        ),
        SdkCliAction::Stop => (
            ErrorCode::NotRunning,
            match sdk.pid {
                Some(pid) => format!(
                    "latchet down only stops a CLI daemon. Stop the SDK node by calling shutdown() in your application or stopping process {pid}."
                ),
                None => String::from(
                    "latchet down only stops a CLI daemon. Stop the SDK node by calling shutdown() in your application or stopping that process.",
                ),
            },
        ),
        SdkCliAction::Doctor => (
            ErrorCode::NotRunning,
            String::from(
                "SDK nodes run inside your application and do not open a CLI daemon socket, so latchet doctor cannot query the live SDK node or reuse its saved key safely. Inspect the node through the SDK (node.status(), node.peers(), node.events()), or run latchet doctor with a separate state directory and join key to test network reachability.",
            ),
        ),
        SdkCliAction::Logout => (
            ErrorCode::AlreadyRunning,
            match sdk.pid {
                Some(pid) => format!(
                    "Stop the SDK node (call shutdown() in your application or stop process {pid}) before running latchet logout on this state directory."
                ),
                None => String::from(
                    "Stop the SDK node before running latchet logout on this state directory.",
                ),
            },
        ),
        SdkCliAction::Login => (
            ErrorCode::AlreadyRunning,
            match sdk.pid {
                Some(pid) => format!(
                    "Stop the SDK node (process {pid}) before signing in on this state directory, or pass a different --state-dir."
                ),
                None => String::from(
                    "Stop the SDK node before signing in on this state directory, or pass a different --state-dir.",
                ),
            },
        ),
    };
    ErrorObject::new(code, message).with_hint(hint)
}

pub(crate) fn not_running_error(state_dir: &Path, system_dir: Option<&Path>) -> ErrorObject {
    if let Some(sdk) = latchet_core::state::active_sdk_process(state_dir) {
        return sdk_process_running_error(state_dir, &sdk, SdkCliAction::Inspect);
    }
    let user_installer_dir = crate::sys::state_dir::user_installer_state_dir();
    let system_service = crate::sys::state_dir::system_service_installed();
    let user_service = crate::sys::state_dir::user_service_installed();
    let has_registration = crate::sys::state_dir::has_registration(state_dir);
    let has_saved_state = crate::sys::state_dir::has_saved_state(state_dir);
    let system_daemon =
        system_dir.is_some_and(|dir| socket::probe(dir) != socket::DaemonProbe::NotRunning);
    not_running_error_with(
        state_dir,
        system_dir,
        system_service,
        user_installer_dir.as_deref(),
        user_service,
        has_registration,
        has_saved_state,
        system_daemon,
        state_dir.join("latchet.log").exists(),
        crate::sys::state_dir::removal_reason(state_dir).as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn not_running_error_with(
    state_dir: &Path,
    system_dir: Option<&Path>,
    system_service: bool,
    user_installer_dir: Option<&Path>,
    user_service: bool,
    has_registration: bool,
    has_saved_state: bool,
    system_daemon: bool,
    background_log: bool,
    removal: Option<&str>,
) -> ErrorObject {
    use crate::sys::state_dir::{rejoin_hint, InstalledScope};
    let system = system_dir == Some(state_dir) && (system_service || background_log);
    let user = user_service && user_installer_dir == Some(state_dir);
    let scope = if system {
        Some(InstalledScope::System)
    } else if user {
        Some(InstalledScope::User)
    } else {
        None
    };
    if let Some(removal) = removal.filter(|_| !has_registration) {
        return ErrorObject::new(
            ErrorCode::NotRunning,
            format!("{removal} This machine is not logged in."),
        )
        .with_hint(rejoin_hint(scope, state_dir));
    }
    if system && !system_service {
        if !has_registration {
            return ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "The Latchet daemon in {} is not running and this machine is not logged in.",
                    state_dir.display()
                ),
            )
            .with_hint(rejoin_hint(scope, state_dir));
        }
        return ErrorObject::new(
            ErrorCode::NotRunning,
            format!(
                "The Latchet daemon in {} is not running.",
                state_dir.display()
            ),
        )
        .with_hint(crate::sys::state_dir::system_stopped_hint());
    }
    if system {
        let start_cmd = crate::sys::state_dir::system_start_command();
        if !has_registration {
            return ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "The Latchet system service is installed at {}, but it is not running and this machine is not logged in.",
                    state_dir.display()
                ),
            )
            .with_hint(rejoin_hint(scope, state_dir));
        }
        return ErrorObject::new(
            ErrorCode::NotRunning,
            format!(
                "The Latchet system service is installed at {}, but it is not running.",
                state_dir.display()
            ),
        )
        .with_hint(format!("Start it with {start_cmd}."));
    }
    if user_service && user_installer_dir == Some(state_dir) {
        let start_cmd = crate::sys::state_dir::user_start_command(true, state_dir);
        if !has_registration {
            return ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "The Latchet user service is installed at {}, but it is not running and this machine is not logged in.",
                    state_dir.display()
                ),
            )
            .with_hint(rejoin_hint(scope, state_dir));
        }
        return ErrorObject::new(
            ErrorCode::NotRunning,
            format!(
                "The Latchet user service is installed at {}, but it is not running.",
                state_dir.display()
            ),
        )
        .with_hint(format!("Start it with {start_cmd}."));
    }
    let message = format!("No daemon is running for {}.", state_dir.display());
    let hint = match system_dir {
        Some(sys) if state_dir != sys && system_daemon => format!(
            "Start one with latchet up, or omit --state-dir to use the system daemon at {}.",
            sys.display()
        ),
        _ if !has_saved_state => String::from(
            "Run latchet login to sign in and start the node, or latchet up if you already have a join key.",
        ),
        _ => ErrorCode::NotRunning.hint().to_owned(),
    };
    ErrorObject::new(ErrorCode::NotRunning, message).with_hint(hint)
}

fn io_error(error: io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("The local control socket failed: {error}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ephemeral node can run from a directory that still holds an older
    /// persistent registration; its logout reply must not be read as "the
    /// daemon only stopped", or the CLI goes on to log out the saved node too.
    #[test]
    fn an_explicit_logout_reply_wins_over_a_saved_registration() {
        let dir = std::env::temp_dir().join(format!("latchet-logout-reply-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join(latchet_proto::naming::STATE_FILE), b"{}").expect("state");
        let explicit = logout_completed(
            &dir,
            &serde_json::json!({ "stopped": true, "logged_out": true }),
        );
        let stop_only = logout_completed(&dir, &serde_json::json!({ "stopped": true }));
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert!(explicit);
        assert!(!stop_only);
    }

    /// A daemon of another release answers in its own version. The command
    /// used to try to read that answer as its own shape and report a
    /// malformed response; it now says that the two are different releases
    /// and how to fix it.
    #[test]
    fn an_answer_in_another_version_is_reported_as_a_version_mismatch() {
        let next = LOCAL_PROTOCOL_VERSION + 1;
        let body = format!(r#"{{"v":{next},"id":1,"result":{{"new_shape":true}},"extra":1}}"#);
        let error = decode_response(LOCAL_PROTOCOL_VERSION, body.as_bytes())
            .expect_err("another version must be refused");
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert!(
            error.message.contains(&format!("version {next}")),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains(&format!("version {LOCAL_PROTOCOL_VERSION}")),
            "{}",
            error.message
        );
        // The newer command cannot stop an older daemon, so the hint must not
        // send the user to `latchet down`.
        assert!(
            error.hint.contains("systemctl restart latchet"),
            "{}",
            error.hint
        );
        assert!(!error.hint.contains("latchet down"), "{}", error.hint);
    }

    /// Daemons up to 0.2.6 answered `policy_draft_check` with `widening: false`
    /// where nothing was known, and did not list the declared routes. That
    /// answer must be refused, not shown as "not widening".
    #[test]
    fn a_draft_check_answer_of_an_older_daemon_is_refused() {
        let mut answer = serde_json::json!({
            "valid": true, "errors": [], "tests": [],
            "diff": { "scope": "map", "added": [], "removed": [], "truncated": false },
            "widening": false, "endpoints": [], "notes": [],
        });
        let error = decode_answer::<crate::policy::DraftCheckView>(answer.clone())
            .expect_err("an answer without the routes is refused");
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert!(error.hint.contains("systemctl restart latchet"));

        answer["widening"] = Value::Null;
        answer["routes"] = serde_json::json!([]);
        decode_answer::<crate::policy::DraftCheckView>(answer).expect("a current answer is read");
    }

    /// A daemon from before the version was stated answers without one.
    #[test]
    fn an_answer_without_a_version_is_reported_as_a_version_mismatch() {
        let body = br#"{"id":1,"result":{}}"#;
        let error = decode_response(LOCAL_PROTOCOL_VERSION, body)
            .expect_err("a missing version must be refused");
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert!(error.hint.contains("latchet up"));
    }

    /// The daemon's own explanation of a mismatch reaches the user unchanged.
    #[test]
    fn the_daemons_own_mismatch_error_is_passed_on() {
        let theirs = Response {
            v: LOCAL_PROTOCOL_VERSION + 1,
            id: 1,
            result: None,
            error: Some(version_mismatch(
                "The latchet command",
                Some(LOCAL_PROTOCOL_VERSION),
            )),
        };
        let body = serde_json::to_vec(&theirs).expect("encode");
        let error = decode_response(LOCAL_PROTOCOL_VERSION, &body).expect_err("the daemon refused");
        assert_eq!(error.code, ErrorCode::VersionUnsupported);
        assert!(error.message.starts_with("The latchet command"));
    }

    /// The same version is read as before.
    #[test]
    fn an_answer_in_this_version_is_decoded() {
        let ours = Response {
            v: LOCAL_PROTOCOL_VERSION,
            id: 7,
            result: Some(serde_json::json!({"ok": true})),
            error: None,
        };
        let body = serde_json::to_vec(&ours).expect("encode");
        let response = decode_response(LOCAL_PROTOCOL_VERSION, &body).expect("decode");
        assert_eq!(response.id, 7);
        assert_eq!(frame_version(br#"{"id":1}"#), Ok(None));
        assert_eq!(frame_version(br#"{"v":3}"#), Ok(Some(3)));
        // Garbage is not a frame of another version.
        assert_eq!(frame_version(b"not json"), Err(NotAFrame));
        assert_eq!(frame_version(br#"[1,2]"#), Err(NotAFrame));
        assert_eq!(
            decode_response(LOCAL_PROTOCOL_VERSION, b"not json")
                .expect_err("garbage")
                .code,
            ErrorCode::IoError
        );
    }

    #[tokio::test]
    async fn not_running_error_names_checked_dir_and_mentions_a_running_system_daemon() {
        let checked = std::env::temp_dir().join(format!(
            "latchet-not-running-checked-{}",
            std::process::id()
        ));
        let sys_dir =
            std::env::temp_dir().join(format!("latchet-not-running-sys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sys_dir);
        std::fs::create_dir_all(&sys_dir).expect("create fake system state dir");

        // What an uninstall leaves behind is not a running daemon.
        std::fs::write(sys_dir.join(latchet_proto::naming::STATE_FILE), b"{}").expect("write");
        let without_sock = not_running_error(&checked, Some(&sys_dir));
        assert_eq!(without_sock.code, ErrorCode::NotRunning);
        assert!(without_sock
            .message
            .contains(&checked.display().to_string()));
        assert!(!without_sock.hint.contains("omit --state-dir"));

        let _listener = socket::Listener::bind(&sys_dir).expect("bind");

        let with_sock = not_running_error(&checked, Some(&sys_dir));
        assert_eq!(with_sock.code, ErrorCode::NotRunning);
        assert!(with_sock.message.contains(&checked.display().to_string()));
        assert!(
            with_sock.hint.contains("omit --state-dir"),
            "unexpected hint: {}",
            with_sock.hint
        );
        assert!(with_sock.hint.contains(&sys_dir.display().to_string()));

        let _ = std::fs::remove_dir_all(&sys_dir);
    }

    #[test]
    fn permission_denied_error_distinguishes_system_and_custom_state_dirs() {
        let sys_dir = Path::new("/var/lib/latchet");
        let system_error = permission_denied_error(sys_dir, Some(sys_dir));
        assert_eq!(system_error.code, ErrorCode::PermissionDenied);
        assert!(system_error.message.contains("/var/lib/latchet"));
        assert_eq!(
            system_error.hint,
            crate::sys::state_dir::system_permission_hint()
        );

        let other_dir = Path::new("/tmp/other-user-state");
        let other_error = permission_denied_error(other_dir, Some(sys_dir));
        assert_eq!(other_error.code, ErrorCode::PermissionDenied);
        assert!(other_error.message.contains("/tmp/other-user-state"));
        assert!(other_error.hint.contains("owns that state directory"));
    }

    #[test]
    fn not_running_error_reports_stopped_unjoined_system_and_user_services() {
        let sys_dir = Path::new("/var/lib/latchet");
        let user_dir = Path::new("/home/u/.latchet");

        let sys_unjoined = not_running_error_with(
            sys_dir,
            Some(sys_dir),
            true,
            Some(user_dir),
            false,
            false,
            false,
            false,
            false,
            None,
        );
        assert_eq!(sys_unjoined.code, ErrorCode::NotRunning);
        assert!(sys_unjoined.message.contains("/var/lib/latchet"));
        assert!(sys_unjoined.message.contains("not logged in"));
        assert!(sys_unjoined.hint.contains("latchet login"));
        assert!(!sys_unjoined.hint.contains("latchet up"));
        #[cfg(unix)]
        assert!(
            sys_unjoined.hint.contains("LATCHET_JOIN=KEY sh"),
            "{}",
            sys_unjoined.hint
        );

        let sys_joined = not_running_error_with(
            sys_dir,
            Some(sys_dir),
            true,
            Some(user_dir),
            false,
            true,
            true,
            false,
            false,
            None,
        );
        assert_eq!(sys_joined.code, ErrorCode::NotRunning);
        assert!(sys_joined.message.contains("/var/lib/latchet"));
        assert!(!sys_joined.message.contains("not logged in"));
        assert!(sys_joined
            .hint
            .contains(&crate::sys::state_dir::system_start_command()));
        // On macOS `sudo latchet up` is that command; a bare `latchet up` would
        // start a second node as the caller.
        assert!(!sys_joined
            .hint
            .replace("sudo latchet up", "")
            .contains("latchet up"));

        let user_unjoined = not_running_error_with(
            user_dir,
            Some(sys_dir),
            false,
            Some(user_dir),
            true,
            false,
            false,
            false,
            false,
            None,
        );
        assert_eq!(user_unjoined.code, ErrorCode::NotRunning);
        assert!(user_unjoined.message.contains("/home/u/.latchet"));
        assert!(user_unjoined.message.contains("not logged in"));
        assert!(user_unjoined.hint.contains("latchet login"));
        #[cfg(unix)]
        assert!(user_unjoined.hint.ends_with("sh -s -- --user"));
    }

    /// The daemon of a removed node has exited, and a system without a service
    /// manager has no unit: later commands still say what happened and how to
    /// join again.
    #[test]
    fn a_removed_node_is_reported_after_its_daemon_exited() {
        let sys_dir = Path::new("/var/lib/latchet");
        let reason = "An administrator removed this node from the network.";
        let removed = not_running_error_with(
            sys_dir,
            Some(sys_dir),
            false,
            None,
            false,
            false,
            true,
            false,
            true,
            Some(reason),
        );
        assert!(removed.message.starts_with(reason), "{}", removed.message);
        assert!(removed.hint.contains("latchet login"), "{}", removed.hint);
        #[cfg(unix)]
        assert!(
            removed.hint.ends_with("LATCHET_JOIN=KEY sh"),
            "{}",
            removed.hint
        );

        // Joined again since: the saved reason is stale.
        let joined = not_running_error_with(
            sys_dir,
            Some(sys_dir),
            false,
            None,
            false,
            true,
            true,
            false,
            true,
            Some(reason),
        );
        assert!(!joined.message.contains(reason), "{}", joined.message);
        assert_eq!(joined.hint, crate::sys::state_dir::system_stopped_hint());
    }

    #[tokio::test]
    async fn call_typed_once_with_timeout_honors_short_timeout() {
        // Short on purpose: a socket path is limited to about 100 bytes, and the
        // temporary directory on macOS already takes half of that.
        let dir = std::env::temp_dir().join(format!("lt{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create state dir");
        let mut listener = socket::Listener::bind(&dir).expect("bind test socket");
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("accept");
            let _ = read_frame(&mut stream).await;
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });

        let started = std::time::Instant::now();
        let error = call_typed_once_with_timeout::<Value>(
            &dir,
            Method::Ping,
            serde_json::json!({ "node": "db" }),
            std::time::Duration::from_millis(50),
        )
        .await
        .expect_err("stalled server must trigger timeout");

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(error.code, ErrorCode::Timeout);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "custom timeout took too long: {:?}",
            started.elapsed()
        );
    }
}
