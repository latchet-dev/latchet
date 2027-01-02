// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Local admin socket: the only way to change network policy or state.
//!
//! The socket is a Unix domain socket inside the data directory, reachable only
//! by the user that owns that directory. It speaks the same kind of framing as
//! the control channel (a big-endian length followed by one JSON object) but a
//! different message set: everything that changes policy, creates join keys,
//! removes nodes or publishes a public ingress exists here and nowhere else.
//!
//! The command line runs these commands from the same host, so the listening
//! process never reads a policy file from the network or from a client: the
//! command sends the document bytes and the server validates them.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::discovery::{DiscoveryDomain, ShortJoinKey};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinSecret, NodeId, NodeName, Tag};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_CONTROL_FRAME;
use latchet_proto::naming;
use latchet_proto::netmap::{Relay, RelayId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::keys::{DelegableScope, JoinKeyRequest};
use crate::state::{unix_now, PolicyCheck, ProposalDiffReport, Server};

/// Largest accepted admin request payload, in bytes.
pub const MAX_ADMIN_FRAME: usize = MAX_CONTROL_FRAME;
/// Largest answer. Lists of every node or event and the diff of a broad rule
/// are far past a request in a network within its limits, and only the owner
/// of the data directory can ask.
const MAX_ADMIN_RESPONSE: usize = 64 * MAX_ADMIN_FRAME;
/// Deadline for one admin request and its answer.
pub const ADMIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Reads one length prefixed JSON payload from an async stream.
async fn read_frame<R: AsyncReadExt + Unpin>(stream: &mut R) -> io::Result<Option<Value>> {
    let mut prefix = [0u8; 4];
    match stream.read_exact(&mut prefix).await {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u32::from_be_bytes(prefix) as usize;
    if !(2..=MAX_ADMIN_FRAME).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "admin frame length is outside the allowed range",
        ));
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await?;
    let value: Value = serde_json::from_slice(&payload)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "admin frame is not JSON"))?;
    Ok(Some(value))
}

/// Writes one answer to an async stream.
///
/// One that is too large is replaced by an error that says so, because a closed
/// socket tells the operator nothing.
async fn write_frame<W: AsyncWriteExt + Unpin>(stream: &mut W, value: &Value) -> io::Result<()> {
    let encode = |value: &Value| {
        serde_json::to_vec(value)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "admin frame is not encodable"))
    };
    let mut payload = encode(value)?;
    if payload.len() > MAX_ADMIN_RESPONSE {
        let error = ErrorObject::new(
            ErrorCode::ResourceLimit,
            "The answer is too large for the admin socket.",
        )
        .with_hint("Ask for less, such as one node or a smaller policy change.");
        let id = value.get("id").and_then(Value::as_u64).unwrap_or(0);
        payload = encode(&error_response(id, error))?;
    }
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&payload).await?;
    stream.flush().await
}

/// The socket path of a data directory.
pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(naming::ADMIN_SOCKET_FILE)
}

/// Binds the admin socket of a data directory.
///
/// A socket file left behind by a crashed server is replaced; the file of a
/// server that is still running is not, because removing it would take the
/// admin interface away from the live process and let a second server start on
/// the same data directory.
pub fn bind_admin_socket(data_dir: &Path) -> io::Result<UnixListener> {
    let path = socket_path(data_dir);
    if path.exists() {
        // Connect first: a socket that answers belongs to a running server and
        // must not be unlinked, while the file left by a crash is free to
        // replace.
        if StdUnixStream::connect(&path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another server is already serving this data directory",
            ));
        }
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Serves admin requests until shutdown.
pub async fn serve(server: Arc<Server>, mut shutdown: watch::Receiver<bool>) -> io::Result<()> {
    let path = socket_path(server.data_dir());
    let listener = bind_admin_socket(server.data_dir())?;
    info!(path = %path.display(), "admin socket ready");
    loop {
        let accepted = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok((stream, _address)) => {
                let server = Arc::clone(&server);
                tokio::spawn(async move {
                    if let Err(error) = handle_connection(server, stream).await {
                        debug!(%error, "admin connection ended");
                    }
                });
            }
            Err(error) => {
                warn!(%error, "admin accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    let _ = std::fs::remove_file(&path);
    info!("admin socket stopped");
    Ok(())
}

async fn handle_connection(server: Arc<Server>, mut stream: UnixStream) -> io::Result<()> {
    // The operator uid is taken from the socket peer credential, never from the
    // request: the approval log records who actually ran the apply.
    let operator_uid = stream
        .peer_cred()
        .map(|credentials| credentials.uid())
        .unwrap_or(u32::MAX);
    loop {
        let request = match read_frame(&mut stream).await? {
            Some(request) => request,
            None => return Ok(()),
        };
        let response = dispatch_request(&server, request, operator_uid).await;
        write_frame(&mut stream, &response).await?;
    }
}

/// Handles one admin request object.
async fn dispatch_request(server: &Arc<Server>, request: Value, operator_uid: u32) -> Value {
    let Some(object) = request.as_object() else {
        return error_response(0, ErrorObject::from_code(ErrorCode::InvalidRequest));
    };
    let id = object.get("id").and_then(Value::as_u64).unwrap_or(0);
    let Some(command) = object.get("command").and_then(Value::as_str) else {
        return error_response(id, ErrorObject::from_code(ErrorCode::InvalidRequest));
    };
    let Some(params) = object.get("params").filter(|value| value.is_object()) else {
        return error_response(id, ErrorObject::from_code(ErrorCode::InvalidRequest));
    };
    if object.len() != 3 {
        return error_response(id, ErrorObject::from_code(ErrorCode::InvalidRequest));
    }
    match dispatch(server, command, params.clone(), operator_uid).await {
        Ok(result) => serde_json::json!({ "id": id, "result": result }),
        Err(error) => error_response(id, error),
    }
}

fn error_response(id: u64, error: ErrorObject) -> Value {
    serde_json::json!({ "id": id, "error": error })
}

async fn run_blocking<F>(server: &Arc<Server>, work: F) -> Result<Value, ErrorObject>
where
    F: FnOnce(&Server) -> Result<Value, ErrorObject> + Send + 'static,
{
    let server = Arc::clone(server);
    tokio::task::spawn_blocking(move || work(&server))
        .await
        .map_err(|_| internal())?
}

/// Executes one admin command.
async fn dispatch(
    server: &Arc<Server>,
    command: &str,
    params: Value,
    operator_uid: u32,
) -> Result<Value, ErrorObject> {
    match command {
        "status" => status(server),
        "stats" => stats(server),
        "events.export" => events_export(server, params),
        "lock.status" => lock_status(server, params),
        "key.create" => run_blocking(server, move |server| key_create(server, params)).await,
        "key.list" => key_list(server, params),
        "key.revoke" => run_blocking(server, move |server| key_revoke(server, params)).await,
        "node.list" => node_list(server, params),
        "node.remove" => {
            run_blocking(server, move |server| {
                node_remove(server, params, false, operator_uid)
            })
            .await
        }
        "node.expire" => {
            run_blocking(server, move |server| {
                node_remove(server, params, true, operator_uid)
            })
            .await
        }
        "node.tags" => {
            run_blocking(server, move |server| {
                node_tags(server, params, operator_uid)
            })
            .await
        }
        "node.peer_relay" => {
            run_blocking(server, move |server| node_peer_relay(server, params)).await
        }
        "route.list" => route_list(server),
        "policy.show" => policy_show(server, params),
        "policy.check" => policy_check(server, params),
        "policy.explain" => policy_explain(server, params),
        "policy.suggest" => policy_suggest(server, params),
        "policy.propose" => {
            run_blocking(server, move |server| policy_propose(server, params)).await
        }
        "policy.proposals" => policy_proposals(server, params),
        "policy.diff" => policy_diff(server, params),
        "policy.signable" => policy_signable(server, params),
        "policy.apply" => {
            run_blocking(server, move |server| {
                policy_apply(server, params, operator_uid)
            })
            .await
        }
        "policy.reject" => run_blocking(server, move |server| policy_reject(server, params)).await,
        "requests.list" => requests_list(server, params),
        "requests.approve" => {
            run_blocking(server, move |server| {
                requests_approve(server, params, operator_uid)
            })
            .await
        }
        "requests.deny" => {
            run_blocking(server, move |server| {
                requests_deny(server, params, operator_uid)
            })
            .await
        }
        "audit.key" => audit_key(server),
        "audit.export" => run_blocking(server, move |server| audit_export(server, params)).await,
        "cross-org.record" => {
            run_blocking(server, move |server| {
                cross_org_record(server, params, operator_uid)
            })
            .await
        }
        "cross-org.list" => cross_org_list(server),
        "backup" => run_blocking(server, move |server| backup(server, params)).await,
        "endpoint.list" => endpoint_list(server, params),
        "server-key.rotate" => {
            run_blocking(server, move |server| server_key_rotate(server, params)).await
        }
        "relay.add" => relay_add(server, params).await,
        "relay.remove" => run_blocking(server, move |server| relay_remove(server, params)).await,
        "relay.list" => relay_list(server, params),
        "relay.peer_relay" => {
            run_blocking(server, move |server| relay_peer_relay(server, params)).await
        }
        "name.add" => run_blocking(server, move |server| name_add(server, params)).await,
        "name.remove" => run_blocking(server, move |server| name_remove(server, params)).await,
        "name.list" => name_list(server),
        "suffix.show" => Ok(serde_json::json!({ "suffix": server.suffix() })),
        "suffix.set" => run_blocking(server, move |server| suffix_set(server, params)).await,
        other => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("There is no admin command named {other}."),
        )),
    }
}

/// The read-only server status, including how close the largest map is to the
/// frame limit.
fn status(server: &Server) -> Result<Value, ErrorObject> {
    Ok(server.status_summary())
}

/// The read-only statistics an operator takes numbers from: the status figures
/// plus the registration queue, the map build percentiles, the embedded relay,
/// the state file and the process.
fn stats(server: &Server) -> Result<Value, ErrorObject> {
    Ok(server.stats_summary())
}

/// The parameters of events.export.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsExportParams {
    /// Only events whose latest attempt is at or after this UNIX second.
    #[serde(default)]
    since: u64,
}

/// Returns the aggregated connection events, filtered by their latest time.
fn events_export(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: EventsExportParams = decode(params)?;
    let events = server.event_summaries_since(params.since);
    Ok(serde_json::json!({
        "since": params.since,
        "events": events,
    }))
}

fn decode<T: for<'de> Deserialize<'de>>(params: Value) -> Result<T, ErrorObject> {
    serde_json::from_value(params).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The command arguments are not valid: {error}."),
        )
    })
}

// --- key commands --------------------------------------------------------

/// Parameters of key.create.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCreateParams {
    /// Tags granted to nodes admitted by the key.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether admitted nodes are ephemeral.
    #[serde(default)]
    pub ephemeral: bool,
    /// Whether the key may admit more than one node.
    #[serde(default)]
    pub reusable: bool,
    /// Lifetime in seconds.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// Optional cap on admitted nodes.
    #[serde(default)]
    pub max_uses: Option<u32>,
    /// Delegation scope handed to the node that joins with the key.
    #[serde(default)]
    pub delegable: Option<DelegableParams>,
    /// The network-key-signed admission grant, base64url, in a locked network.
    ///
    /// The admin tooling creates the admission key and signs the grant on the
    /// operator's machine, then sends only the signed grant here. The admission
    /// private key goes into the join key and never reaches the server.
    #[serde(default)]
    pub lock_grant: Option<String>,
    /// Print a short join key that points at this discovery domain.
    ///
    /// The answer then carries the signed discovery document the operator
    /// publishes at the domain; the server itself serves nothing new.
    #[serde(default)]
    pub discovery_domain: Option<String>,
    /// Optional exact node name that this single-use key may replace on join.
    #[serde(default)]
    pub replace_name: Option<String>,
}

/// The delegation scope requested by the operator.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegableParams {
    /// Tags a child key may carry.
    pub tags: Vec<String>,
    /// Longest lifetime in seconds a child key may have.
    pub max_ttl: u64,
    /// Largest number of live child nodes the holder may have.
    pub max_children: u32,
    /// Whether the holder may also mint persistent children.
    #[serde(default)]
    pub persistent: bool,
}

/// The one-time answer of key.create.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyCreateResult {
    /// Operator-visible key id.
    pub id: String,
    /// The complete join key; it is shown once and never stored.
    pub token: String,
    /// Tags granted by the key.
    pub tags: Vec<String>,
    /// Whether admitted nodes are ephemeral.
    pub ephemeral: bool,
    /// Whether the key is reusable.
    pub reusable: bool,
    /// Lifetime in seconds.
    pub ttl_secs: Option<u64>,
    /// Optional cap on admitted nodes.
    pub max_uses: Option<u32>,
    /// UNIX seconds when the key stops admitting nodes.
    pub expires_at: Option<u64>,
    /// UNIX seconds when the key was created.
    pub created_at: u64,
    /// Delegation scope granted to the node that joins with the key.
    pub delegable: Option<DelegableScope>,
    /// The pinned network key of a locked network, hex, for the admin tooling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_key: Option<String>,
    /// The document to publish for a short join key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DiscoveryPublication>,
}

/// Where and what to publish so a short join key resolves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryPublication {
    /// The URL nodes fetch.
    pub url: String,
    /// The signed document, to be served unchanged at the URL.
    pub document: Value,
}

fn key_create(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: KeyCreateParams = decode(params)?;
    let mut tags = Vec::with_capacity(params.tags.len());
    for text in &params.tags {
        tags.push(Tag::parse(text).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The tag {text:?} is not valid: {error}."),
            )
        })?);
    }
    let has_delegable = params.delegable.is_some();
    let delegable = match params.delegable {
        Some(delegable) => {
            let mut scope_tags = Vec::with_capacity(delegable.tags.len());
            for text in &delegable.tags {
                scope_tags.push(Tag::parse(text).map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("The delegable tag {text:?} is not valid: {error}."),
                    )
                })?);
            }
            Some(DelegableScope {
                tags: scope_tags,
                max_ttl: delegable.max_ttl,
                max_children: delegable.max_children,
                persistent: delegable.persistent,
            })
        }
        None => None,
    };
    let request = JoinKeyRequest {
        tags,
        ephemeral: params.ephemeral,
        reusable: params.reusable,
        ttl_secs: params.ttl_secs,
        max_uses: params.max_uses,
        delegable,
    };
    let replace_name = match params.replace_name.as_deref() {
        Some(text) => Some(NodeName::parse(text).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The replace_name {text:?} is not valid: {error}."),
            )
        })?),
        None => None,
    };
    let locked = params.lock_grant.is_some();
    if replace_name.is_some() && (locked || server.lock_state().is_some()) {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            "A locked network does not support --replace-name join keys.",
        ));
    }
    let discovery_domain = match params.discovery_domain.as_deref() {
        Some(text) => Some(DiscoveryDomain::parse(text).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The discovery domain {text:?} is not valid: {error}."),
            )
            .with_hint("Use a lowercase DNS name with at least one dot and at most 64 characters, such as join.example.com.")
        })?),
        None => None,
    };
    // A locked network's join key carries a per-key admission private key,
    // which cannot go into a public document.
    if discovery_domain.is_some() && (locked || server.lock_state().is_some()) {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            "A locked network does not support short join keys.",
        )
        .with_hint(
            "Create the key without --short; the full join key carries the lock material.",
        ));
    }
    if replace_name.is_some() && discovery_domain.is_some() {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            "Short join keys do not support --replace-name.",
        ));
    }
    if locked && has_delegable {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            "A locked network does not support delegated keys.",
        )
        .with_hint("Create the key with the network key file instead of a delegation scope."));
    }
    let network_lock = server.lock_state();
    let mut short_secret = None;
    let (record, secret) = match params.lock_grant {
        Some(lock_grant) => server.create_locked_join_key(request, lock_grant)?,
        None if network_lock.is_some() => {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A locked network only creates keys signed by its network key.",
            )
            .with_hint("Pass --network-key FILE; the key's grant is signed on this machine."));
        }
        None => match discovery_domain {
            Some(_) => {
                let bytes = crate::keys::generate_short_secret().map_err(|_| {
                    ErrorObject::new(
                        ErrorCode::Internal,
                        "The system random number generator is unavailable.",
                    )
                })?;
                short_secret = Some(bytes);
                let secret = JoinSecret::parse(&latchet_proto::b64::encode(&bytes))
                    .map_err(|_| internal())?;
                server.create_join_key_with_secret(request, secret)?
            }
            None => server.create_join_key_replacing(request, replace_name)?,
        },
    };
    let config = server.config();
    // A token created here names every control address the network advertises,
    // exactly like the token init prints.
    let endpoints = crate::state::control_endpoints(&config)
        .map_err(|message| ErrorObject::new(ErrorCode::InvalidArgument, message))?;
    let now = unix_now();
    let server_key = server.keys().node_id(now);
    let (token, discovery) = match (short_secret, discovery_domain) {
        (Some(bytes), Some(domain)) => {
            let document = server.keys().discovery_document(now, endpoints.clone());
            let publication = DiscoveryPublication {
                url: format!("https://{domain}{}", naming::JOIN_DISCOVERY_PATH),
                document: serde_json::from_str(&document).map_err(|_| internal())?,
            };
            (
                ShortJoinKey::new(bytes, &server_key, domain).encode(),
                Some(publication),
            )
        }
        _ => (
            crate::keys::join_token(&endpoints, server_key, &secret).encode(),
            None,
        ),
    };
    let result = KeyCreateResult {
        id: record.display_id(),
        token,
        tags: record
            .tags
            .iter()
            .map(|tag| tag.as_str().to_owned())
            .collect(),
        ephemeral: record.ephemeral,
        reusable: record.reusable,
        ttl_secs: record.ttl_secs,
        max_uses: record.max_uses,
        expires_at: record.expires_at,
        created_at: record.created_at,
        delegable: record.delegable,
        network_key: network_lock.map(|lock| lock.network_key.to_hex()),
        discovery,
    };
    serde_json::to_value(result).map_err(|_| internal())
}

/// Reports the lock state an operator tool needs before signing a grant.
fn lock_status(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    match server.lock_state() {
        Some(lock) => Ok(serde_json::json!({
            "locked": true,
            "network_key": lock.network_key.to_hex(),
            "policy_version": lock.policy_version()?,
        })),
        None => Ok(serde_json::json!({
            "locked": false,
            "network_key": serde_json::Value::Null,
            "policy_version": serde_json::Value::Null,
        })),
    }
}

fn key_list(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    // After a server key rotation, a token printed for a key created before the
    // switch carries the old server key and admits no new node. The list says so
    // per key and names the switch time once, so an operator can find the keys
    // that need replacing.
    let switch = server.keys().switch();
    let keys: Vec<Value> = server
        .list_join_keys()
        .into_iter()
        .map(|record| {
            let server_key_changed = switch.is_some_and(|(_, at)| record.created_at < at);
            serde_json::json!({
                "id": record.display_id(),
                "tags": record.tags,
                "ephemeral": record.ephemeral,
                "reusable": record.reusable,
                "created_at": record.created_at,
                "expires_at": record.expires_at,
                "ttl_secs": record.ttl_secs,
                "max_uses": record.effective_max_uses(),
                "uses": record.uses,
                "remaining_uses": record.remaining_uses(),
                "revoked": record.revoked,
                "delegable": record.delegable,
                "parent": record.parent,
                "server_key_changed": server_key_changed,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "keys": keys,
        "server_key_next": switch.map(|(key, _)| key.to_hex()),
        "server_key_switch_at": switch.map(|(_, at)| at),
    }))
}

/// Parameters of server-key.rotate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerKeyRotateParams {
    /// UNIX seconds when the announced next key takes over.
    pub at: u64,
}

/// Announces the next server key.
///
/// This exists only on the local administration socket. The control channel,
/// the node-side commands and every SDK deliberately have no equivalent: a node must
/// never be able to ask the server to change its identity.
fn server_key_rotate(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: ServerKeyRotateParams = decode(params)?;
    server.rotate_server_key(params.at)
}

/// Parameters of key.revoke and the node commands.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdParams {
    /// Operator-visible key id, for example "k2".
    pub id: String,
}

fn key_revoke(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: IdParams = decode(params)?;
    let id = crate::keys::JoinKeyRecord::parse_id(&params.id).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A join key id looks like k2.".to_owned(),
        )
    })?;
    let record = server.revoke_join_key(id)?;
    Ok(serde_json::json!({ "id": record.display_id(), "revoked": true }))
}

// --- node commands -------------------------------------------------------

fn node_list(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    let state = server.snapshot();
    let now = unix_now();
    let mut nodes: Vec<&crate::state::NodeRecord> = state.nodes.iter().collect();
    nodes.sort_by(|left, right| left.name.cmp(&right.name));
    // Parent and child links are reported by name so an operator can see the
    // delegation tree without looking at keys.
    let name_of = |id: &latchet_proto::identity::NodeId| {
        state
            .nodes
            .iter()
            .find(|node| node.id == *id)
            .map(|node| node.name.as_str().to_owned())
            .unwrap_or_else(|| id.short())
    };
    let nodes: Vec<Value> = nodes
        .into_iter()
        .map(|node| {
            let children: Vec<String> = state
                .nodes
                .iter()
                .filter(|child| child.parent == Some(node.id))
                .map(|child| child.name.as_str().to_owned())
                .collect();
            serde_json::json!({
                "name": node.name,
                "key": node.id,
                "short_key": node.id.short(),
                "tags": node.tags,
                "ephemeral": node.ephemeral,
                "online": node.online,
                "paused": node.paused,
                "registered_at": node.registered_at,
                "last_seen": node.last_seen,
                "expires_at": node.expires_at,
                "expired": node.expires_at.is_some_and(|expires_at| now >= expires_at),
                "endpoints": node.endpoints,
                "home_relay": node.home_relay,
                "services": node.services,
                "parent": node.parent.map(|id| name_of(&id)),
                "children": children,
                "delegable": node.delegation,
                "peer_relay_excluded": node.peer_relay_excluded,
                "peer_relay_hosting": server.is_peer_relay_hosting(node.id),
            })
        })
        .collect();
    Ok(serde_json::json!({ "nodes": nodes }))
}

/// Parameters of node.remove and node.expire.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameParams {
    /// Node name.
    pub name: String,
}

fn node_remove(
    server: &Server,
    params: Value,
    expire: bool,
    operator_uid: u32,
) -> Result<Value, ErrorObject> {
    let params: NameParams = decode(params)?;
    let name = NodeName::parse(&params.name).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The node name is not valid: {error}."),
        )
    })?;
    let mut open_key = None;
    if expire {
        server.expire_node(&name, operator_uid)?;
    } else {
        open_key = server.remove_node(&name, operator_uid)?;
    }
    let mut result = serde_json::json!({ "name": name, "removed": true, "expired": expire });
    if let Some(id) = open_key {
        result["join_key_still_valid"] = serde_json::json!(id);
    }
    Ok(result)
}

/// Parameters of node.peer_relay.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodePeerRelayParams {
    /// Node name.
    pub name: String,
    /// True to allow hosting (remove admin exclusion); false to exclude this node.
    pub allowed: bool,
}

fn node_peer_relay(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: NodePeerRelayParams = decode(params)?;
    let name = NodeName::parse(&params.name).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The node name is not valid: {error}."),
        )
    })?;
    let (id, changed) = server.set_node_peer_relay(&name, params.allowed)?;
    Ok(serde_json::json!({
        "name": name,
        "key": id,
        "allowed": params.allowed,
        "peer_relay_excluded": !params.allowed,
        "peer_relay_hosting": server.is_peer_relay_hosting(id),
        "changed": changed,
    }))
}

/// Parameters of relay.peer_relay.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayPeerRelayParams {
    /// True to enable peer relays network-wide; false to disable them.
    pub enabled: bool,
}

fn relay_peer_relay(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: RelayPeerRelayParams = decode(params)?;
    let changed = server.set_network_peer_relay(params.enabled)?;
    Ok(serde_json::json!({
        "enabled": params.enabled,
        "changed": changed,
    }))
}

/// Parameters of node.tags.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeTagsParams {
    /// Node name.
    pub name: String,
    /// Tags to add.
    #[serde(default)]
    pub add: Vec<String>,
    /// Tags to remove.
    #[serde(default)]
    pub remove: Vec<String>,
}

fn node_tags(server: &Server, params: Value, operator_uid: u32) -> Result<Value, ErrorObject> {
    let params: NodeTagsParams = decode(params)?;
    let name = NodeName::parse(&params.name).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The node name is not valid: {error}."),
        )
    })?;
    let parse = |texts: &[String]| -> Result<Vec<latchet_proto::identity::Tag>, ErrorObject> {
        texts
            .iter()
            .map(|text| {
                latchet_proto::identity::Tag::parse(text).map_err(|_| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{text} is not a valid tag."),
                    )
                    .with_hint("Tags are lowercase letters, digits and hyphens.")
                })
            })
            .collect()
    };
    let add = parse(&params.add)?;
    let remove = parse(&params.remove)?;
    if add.is_empty() && remove.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "No tag was given to add or remove.",
        )
        .with_hint("Use --add TAG or --remove TAG."));
    }
    let change = server.set_node_tags(&name, &add, &remove, operator_uid)?;
    Ok(serde_json::json!({
        "name": name,
        "tags": change.tags,
        "changed": change.changed,
    }))
}

/// The routes of the effective policy and whether each router has opted in.
///
/// A route carries traffic only when the router node has switched the router
/// role on; the list says so instead of leaving it to the first refused
/// request.
fn route_list(server: &Server) -> Result<Value, ErrorObject> {
    let (document, _) = server.policy_show();
    let state = server.snapshot();
    let routes: Vec<Value> = document
        .routes
        .iter()
        .map(|route| {
            // Each router in order of preference, with whether it can serve
            // now; `via` and the two flags beside it describe the preferred one.
            let routers: Vec<Value> = route
                .via
                .as_slice()
                .iter()
                .map(|selector| {
                    let name = match selector {
                        latchet_proto::policy::Selector::Node(name) => Some(name),
                        _ => None,
                    };
                    let node = name.and_then(|name| {
                        state
                            .nodes
                            .iter()
                            .find(|node| node.name.as_str() == name.as_str())
                    });
                    serde_json::json!({
                        "name": name.map(ToString::to_string),
                        "registered": node.is_some(),
                        "router_enabled": node.is_some_and(|node| node.offers.router()),
                    })
                })
                .collect();
            let first = routers.first().cloned().unwrap_or(Value::Null);
            serde_json::json!({
                "name": route.name,
                "via": first["name"],
                "registered": first["registered"],
                "router_enabled": first["router_enabled"],
                "routers": routers,
                "targets": route.targets.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "ports": route.ports.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "src": route.src.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(serde_json::json!({ "routes": routes }))
}

// --- policy commands -----------------------------------------------------

/// Parameters of policy.check and policy.propose.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBytesParams {
    /// The complete policy document as text.
    pub policy: String,
}

fn policy_show(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    let (document, sha256) = server.policy_show();
    let document = serde_json::to_value(&document).map_err(|_| internal())?;
    Ok(serde_json::json!({ "document": document, "sha256": sha256 }))
}

fn policy_check(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: PolicyBytesParams = decode(params)?;
    let check: PolicyCheck = server.policy_check(params.policy.as_bytes())?;
    let diff = serde_json::to_value(&check.diff).map_err(|_| internal())?;
    let warnings = serde_json::to_value(&check.warnings).map_err(|_| internal())?;
    let tests = serde_json::to_value(&check.tests).map_err(|_| internal())?;
    Ok(serde_json::json!({
        "added": check.added,
        "removed": check.removed,
        "widening": check.diff.widening,
        "diff": diff,
        "warnings": warnings,
        "tests": tests,
    }))
}

/// Parameters of policy.explain.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainParams {
    /// Source selector, node name or node id.
    pub src: String,
    /// Destination selector, node name or node id.
    pub dst: String,
    /// Port such as tcp:5432.
    pub port: String,
}

fn policy_explain(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: ExplainParams = decode(params)?;
    let report = server.explain(&params.src, &params.dst, &params.port)?;
    serde_json::to_value(report).map_err(|_| internal())
}

fn policy_suggest(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    let document = server.suggest_policy()?;
    let document = serde_json::to_value(&document).map_err(|_| internal())?;
    Ok(serde_json::json!({ "document": document }))
}

fn policy_propose(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: PolicyBytesParams = decode(params)?;
    let summary = server.propose(params.policy.as_bytes())?;
    serde_json::to_value(summary).map_err(|_| internal())
}

fn policy_proposals(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    let proposals = server.proposals();
    serde_json::to_value(serde_json::json!({ "proposals": proposals })).map_err(|_| internal())
}

/// Parameters of policy.diff, policy.reject and the id part of apply.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalIdParams {
    /// Proposal id.
    pub id: u64,
}

fn policy_diff(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: ProposalIdParams = decode(params)?;
    let report: ProposalDiffReport = server.proposal_diff(params.id)?;
    serde_json::to_value(serde_json::json!({
        "id": report.id,
        "widening": report.widening,
        "reason": report.reason,
        "diff": report.diff,
        "warnings": report.warnings,
        "policy_sha256": report.policy_sha256,
        "status": report.status,
    }))
    .map_err(|_| internal())
}

/// Parameters of policy.apply.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyParams {
    /// Proposal id.
    pub id: u64,
    /// Digest of the proposal the operator reviewed.
    pub policy_sha256: String,
    /// The id the operator typed to confirm; must equal id.
    pub yes_i_reviewed: Option<u64>,
    /// The network-key-signed policy, base64url, in a locked network.
    #[serde(default)]
    pub signed_policy: Option<String>,
}

/// The proposal and active signed policy for a locked apply.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicySignableResponse {
    /// The active signed membership cutoff.
    pub revoked_before: u64,
    /// Pending proposal id.
    pub id: u64,
    /// Exact policy document to sign.
    pub policy: String,
    /// First version above the active signed policy version.
    pub next_version: u64,
    /// Grant ids to revoke, in hex.
    pub revoked_grants: Vec<String>,
    /// Node ids to revoke, in hex.
    pub revoked_nodes: Vec<String>,
    /// SHA-256 of the canonical active signing input.
    pub active_digest: String,
    /// The active signed policy object itself.
    pub active_policy: String,
    /// SHA-256 of the proposal document, in hex.
    pub policy_sha256: String,
}

fn policy_signable(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: ProposalIdParams = decode(params)?;
    let material = server.locked_policy_material(params.id)?;
    serde_json::to_value(PolicySignableResponse {
        id: params.id,
        revoked_before: material.revoked_before,
        policy: material.policy_json,
        next_version: material.next_version,
        revoked_grants: material
            .revoked_grants
            .into_iter()
            .map(hex::encode)
            .collect(),
        revoked_nodes: material.revoked_nodes.iter().map(NodeId::to_hex).collect(),
        active_digest: material.active_digest,
        active_policy: material.active_policy,
        policy_sha256: material.policy_sha256,
    })
    .map_err(|_| internal())
}

fn policy_apply(server: &Server, params: Value, operator_uid: u32) -> Result<Value, ErrorObject> {
    let params: ApplyParams = decode(params)?;
    // The socket is not an interactive terminal, so the confirmation must be
    // explicit in the request. The command line only sends it after the
    // operator reviewed the difference, either by typing the id or by passing
    // the matching flag.
    if params.yes_i_reviewed != Some(params.id) {
        return Err(ErrorObject::from_code(ErrorCode::ConfirmationRequired));
    }
    let summary = match params.signed_policy {
        Some(signed) => server.apply_signed_proposal_checked(
            params.id,
            signed,
            Some(&params.policy_sha256),
            unix_now(),
            operator_uid,
        )?,
        None => {
            server.apply_proposal(params.id, &params.policy_sha256, unix_now(), operator_uid)?
        }
    };
    serde_json::to_value(summary).map_err(|_| internal())
}

fn audit_key(server: &Server) -> Result<Value, ErrorObject> {
    let summary = server.audit_summary();
    Ok(serde_json::json!({
        "key": summary.key,
        "origin": summary.origin,
        "leaves": summary.leaves,
        "root": summary.root,
    }))
}

/// Parameters of audit.export.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditExportParams {
    /// Directory to write the leaves file and the checkpoint into.
    pub out: String,
}

/// Parameters of backup.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupParams {
    /// File to write the bundle to, as an absolute path.
    pub out: String,
}

/// Takes a consistent snapshot of the data directory into one backup file.
///
/// The server writes the file, not the command line: the state file can be
/// larger than one admin frame, and the snapshot has to be taken under the state
/// lock the server itself uses.
fn backup(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: BackupParams = decode(params)?;
    let out = PathBuf::from(&params.out);
    if !out.is_absolute() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The backup path must be absolute.".to_owned(),
        )
        .with_hint("Pass --out with a path starting at /."));
    }
    let report = server.backup(&out)?;
    Ok(serde_json::json!({
        "out": report.out.to_string_lossy(),
        "bytes": report.bytes,
        "files": report.files,
        "network": report.network_id,
        "schema_version": report.schema_version,
        "audit_leaves": report.audit_leaves,
        "mode": "0600",
    }))
}

fn audit_export(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: AuditExportParams = decode(params)?;
    let out = std::path::PathBuf::from(&params.out);
    let report = server.audit_export(&out)?;
    Ok(serde_json::json!({
        "out": report.out.to_string_lossy(),
        "leaves": report.leaves,
        "root": report.root,
        "checkpoint_sha256": report.checkpoint_sha256,
    }))
}

/// Parameters of cross-org.record.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossOrgRecordParams {
    /// The signed object file, as an absolute path on the server host.
    pub file: String,
    /// Which side this control plane is; the role decides which entry kind a
    /// revocation may carry and whose signature slot is checked first.
    pub role: String,
}

/// Records one cross-organization object in the approval log.
///
/// The object is read here, not sent over the socket: the file may be a few
/// kilobytes and the admin frame is meant for JSON. Reading on the server side
/// also keeps the check and the append in one process.
fn cross_org_record(
    server: &Server,
    params: Value,
    operator_uid: u32,
) -> Result<Value, ErrorObject> {
    let params: CrossOrgRecordParams = decode(params)?;
    let path = PathBuf::from(&params.file);
    if !path.is_absolute() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The object path must be absolute.".to_owned(),
        )
        .with_hint("Pass --file with a path starting at /."));
    }
    let role = latchet_proto::cross_org::Role::parse(&params.role).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The role must be customer or vendor, not {}.", params.role),
        )
        .with_hint("The role is the side this control plane belongs to.")
    })?;
    let bytes = std::fs::read(&path).map_err(|error| {
        let code = if error.kind() == std::io::ErrorKind::PermissionDenied {
            ErrorCode::IoError
        } else {
            ErrorCode::NotFound
        };
        let hint = if error.kind() == std::io::ErrorKind::PermissionDenied {
            "Make the file readable by the user running latchet-server (in the official container, uid 10001 / user latchet: use chmod or chown, or place the file under --data), then retry."
        } else {
            "Check that the object file path exists and is readable, then retry."
        };
        ErrorObject::new(
            code,
            format!("The object file {} could not be read: {error}.", path.display()),
        )
        .with_hint(hint)
    })?;
    let starts_authorization =
        bytes.starts_with(latchet_proto::naming::CROSS_ORG_AUTHORIZATION_TYPE_PREFIX);
    if starts_authorization {
        let record = server.cross_org_record_approval(&bytes, role, operator_uid)?;
        Ok(serde_json::json!({
            "recorded": "cross_org_approval",
            "authorization_id": hex::encode(record.authorization_id),
            "body_sha256": hex::encode(record.body_sha256),
            "version": record.version,
            "recorded_at": record.recorded_at,
        }))
    } else {
        let record = server.cross_org_record_revocation(&bytes, role, operator_uid)?;
        Ok(serde_json::json!({
            "recorded": "cross_org_revocation",
            "network_id": latchet_proto::identity::NetworkId::from_bytes(record.network_id).to_text(),
            "list_version": record.list_version,
            "body_sha256": hex::encode(record.body_sha256),
            "recorded_at": record.recorded_at,
        }))
    }
}

/// Lists the recorded cross-organization entries.
fn cross_org_list(server: &Server) -> Result<Value, ErrorObject> {
    let entries = server.cross_org_list();
    let listed: Vec<Value> = entries
        .iter()
        .map(|entry| match entry {
            crate::cross_org::RecordedEntry::Approval(leaf) => {
                serde_json::json!({
                    "kind": "cross_org_approval",
                    "authorization_id": hex::encode(leaf.authorization_id),
                    "body_sha256": hex::encode(leaf.body_sha256),
                    "version": leaf.authorization_version,
                    "role": leaf.role.as_str(),
                    "signer_key": hex::encode(leaf.signer_key),
                    "recorded_at": leaf.recorded_at,
                })
            }
            crate::cross_org::RecordedEntry::Revocation(leaf) => {
                serde_json::json!({
                    "kind": "cross_org_revocation",
                    "network_id": latchet_proto::identity::NetworkId::from_bytes(leaf.network_id).to_text(),
                    "list_version": leaf.list_version,
                    "body_sha256": hex::encode(leaf.body_sha256),
                    "role": leaf.role.as_str(),
                    "signer_key": hex::encode(leaf.signer_key),
                    "recorded_at": leaf.recorded_at,
                })
            }
            crate::cross_org::RecordedEntry::Policy(leaf) => {
                serde_json::json!({
                    "kind": "policy_apply",
                    "policy_version": leaf.policy_version,
                    "applied_at": leaf.applied_at,
                })
            }
        })
        .collect();
    Ok(serde_json::json!({ "entries": listed }))
}

fn policy_reject(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: ProposalIdParams = decode(params)?;
    server.reject_proposal(params.id, unix_now())?;
    Ok(serde_json::json!({ "id": params.id, "rejected": true }))
}

// --- endpoint and relay commands -----------------------------------------

fn endpoint_list(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    let endpoints = server.endpoint_list()?;
    serde_json::to_value(serde_json::json!({ "endpoints": endpoints })).map_err(|_| internal())
}

/// Parameters of relay.add.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayAddParams {
    /// Relay identifier.
    pub id: String,
    /// Relay ed25519 public key, 64 lowercase hex characters.
    pub key: String,
    /// UDP addresses.
    #[serde(default)]
    pub udp: Vec<String>,
    /// TCP/TLS addresses.
    #[serde(default)]
    pub tcp: Vec<String>,
    /// Operator region label.
    #[serde(default = "default_region")]
    pub region: String,
    /// Replace an entry with this id.
    #[serde(default)]
    pub replace: bool,
}

fn default_region() -> String {
    "default".to_owned()
}

async fn relay_add(server: &Arc<Server>, params: Value) -> Result<Value, ErrorObject> {
    let params: RelayAddParams = decode(params)?;
    let id = RelayId::parse(&params.id).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The relay id is not valid: {error}."),
        )
    })?;
    let key = NodeId::from_hex(&params.key).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The relay public key is not valid: {error}."),
        )
    })?;
    let udp = relay_endpoints(&params.udp).await?;
    let tcp = relay_endpoints(&params.tcp).await?;
    let relay = Relay {
        id: id.clone(),
        key,
        udp,
        tcp,
        region: params.region,
        shared: false,
    };
    let replace = params.replace;
    run_blocking(server, move |server| {
        if replace {
            server.replace_relay(relay)?;
        } else {
            server.add_relay(relay)?;
        }
        Ok(serde_json::json!({ "id": id, "added": true }))
    })
    .await
}

async fn relay_endpoints(addresses: &[String]) -> Result<Vec<EndpointAddr>, ErrorObject> {
    let mut endpoints = Vec::with_capacity(addresses.len());
    for address in addresses {
        let endpoint = latchet_relay::advertise::resolve(address)
            .await
            .map_err(|error| {
                ErrorObject::new(ErrorCode::InvalidArgument, format!("{error}.")).with_hint(
                    "Use a reachable IPv4 address or hostname and port, and check its DNS record.",
                )
            })?;
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}

fn relay_list(server: &Server, _params: Value) -> Result<Value, ErrorObject> {
    let relays = server.list_relays();
    serde_json::to_value(serde_json::json!({ "relays": relays })).map_err(|_| internal())
}

/// Parameters of relay.remove.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayRemoveParams {
    /// Relay id.
    pub id: String,
}

fn relay_remove(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: RelayRemoveParams = decode(params)?;
    let id = RelayId::parse(&params.id).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The relay id is not valid: {error}."),
        )
    })?;
    server.remove_relay(&id)?;
    Ok(serde_json::json!({ "id": id, "removed": true }))
}

// --- access requests -------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestsListParams {
    #[serde(default)]
    status: Option<String>,
}

fn requests_list(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: RequestsListParams = decode(params)?;
    let status = match params.status.as_deref() {
        None => None,
        Some("pending") => Some(latchet_proto::control::AccessRequestStatus::Pending),
        Some("approved") => Some(latchet_proto::control::AccessRequestStatus::Approved),
        Some("denied") => Some(latchet_proto::control::AccessRequestStatus::Denied),
        Some("expired") => Some(latchet_proto::control::AccessRequestStatus::Expired),
        Some(other) => {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Unknown access request status {other:?}."),
            )
            .with_hint("Use pending, approved, denied, or expired."));
        }
    };
    let requests = server.admin_list_access_requests(status);
    serde_json::to_value(serde_json::json!({ "requests": requests })).map_err(|_| internal())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestDecisionParams {
    id: String,
    #[serde(default)]
    note: Option<String>,
}

fn requests_approve(
    server: &Server,
    params: Value,
    operator_uid: u32,
) -> Result<Value, ErrorObject> {
    let params: RequestDecisionParams = decode(params)?;
    let outcome = server.admin_approve_access_request(&params.id, params.note, operator_uid)?;
    serde_json::to_value(&outcome).map_err(|_| internal())
}

fn requests_deny(server: &Server, params: Value, operator_uid: u32) -> Result<Value, ErrorObject> {
    let params: RequestDecisionParams = decode(params)?;
    let view = server.admin_deny_access_request(&params.id, params.note, operator_uid)?;
    serde_json::to_value(&view).map_err(|_| internal())
}

// --- names and suffix ------------------------------------------------------

/// Parameters of name.add.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameAddParams {
    /// The custom name.
    pub name: String,
    /// Node names it points at.
    #[serde(default)]
    pub nodes: Vec<String>,
    /// Tags whose nodes it points at.
    #[serde(default)]
    pub tags: Vec<String>,
}

fn name_add(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: NameAddParams = decode(params)?;
    let nodes = params
        .nodes
        .iter()
        .map(|text| {
            NodeName::parse(text).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("The node name is not valid: {error}."),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let tags = params
        .tags
        .iter()
        .map(|text| {
            latchet_proto::identity::Tag::parse(text).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("The tag is not valid: {error}."),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let warnings = server.name_add(&params.name, &nodes, &tags)?;
    Ok(serde_json::json!({ "name": params.name, "added": true, "warnings": warnings }))
}

/// Parameters of name.remove.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameRemoveParams {
    /// The custom name.
    pub name: String,
}

fn name_remove(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: NameRemoveParams = decode(params)?;
    server.name_remove(&params.name)?;
    Ok(serde_json::json!({ "name": params.name, "removed": true }))
}

fn name_list(server: &Server) -> Result<Value, ErrorObject> {
    Ok(serde_json::json!({ "suffix": server.suffix(), "names": server.name_list() }))
}

/// Parameters of suffix.set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuffixSetParams {
    /// The new network suffix.
    pub suffix: String,
}

fn suffix_set(server: &Server, params: Value) -> Result<Value, ErrorObject> {
    let params: SuffixSetParams = decode(params)?;
    server.set_suffix(&params.suffix)?;
    Ok(serde_json::json!({ "suffix": server.suffix() }))
}

fn internal() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Internal,
        "The admin response could not be encoded.",
    )
}

// --- client side ---------------------------------------------------------

/// `latchet-server` with the data directory the operator passed, written so it
/// can be pasted into a shell.
pub fn server_command(data_dir: &Path) -> String {
    if data_dir == Path::new(".") {
        return "latchet-server".to_owned();
    }
    let text = data_dir.display().to_string();
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c));
    if plain {
        format!("latchet-server --data {text}")
    } else {
        format!("latchet-server --data '{}'", text.replace('\'', r"'\''"))
    }
}

/// Sends one admin command and waits for its result.
///
/// The client is synchronous: one command is one request, so the command line
/// does not need an asynchronous client, and the tests can drive it from a
/// blocking task while the server runs on the runtime.
pub fn request_blocking(
    data_dir: &Path,
    command: &str,
    params: Value,
) -> Result<Value, ErrorObject> {
    let path = socket_path(data_dir);
    let mut stream = StdUnixStream::connect(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound
            || error.kind() == io::ErrorKind::ConnectionRefused
        {
            // The default is ".", so the path is spelled out in full.
            let searched =
                std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
            let run = if data_dir == Path::new(".") {
                "latchet-server --data DIR run".to_owned()
            } else {
                format!("{} run", server_command(data_dir))
            };
            ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "No server is running for the data directory {}.",
                    searched.display()
                ),
            )
            .with_hint(format!(
                "Pass --data DIR with the server's data directory. If the server is not running, start it with `{run}`."
            ))
        } else {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The admin socket could not be opened: {error}."),
            )
        }
    })?;
    stream
        .set_read_timeout(Some(ADMIN_TIMEOUT))
        .map_err(io_error)?;
    stream
        .set_write_timeout(Some(ADMIN_TIMEOUT))
        .map_err(io_error)?;
    use std::io::{Read, Write};
    let request = serde_json::json!({ "id": 1, "command": command, "params": params });
    let payload = serde_json::to_vec(&request).map_err(|_| internal())?;
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .map_err(io_error)?;
    stream.write_all(&payload).map_err(io_error)?;
    stream.flush().map_err(io_error)?;
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).map_err(io_error)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if !(2..=MAX_ADMIN_RESPONSE).contains(&length) {
        return Err(ErrorObject::new(
            ErrorCode::IoError,
            "The server sent an admin response with an invalid length.",
        ));
    }
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body).map_err(io_error)?;
    let response: Value = serde_json::from_slice(&body).map_err(|_| {
        ErrorObject::new(
            ErrorCode::IoError,
            "The server sent a malformed admin response.",
        )
    })?;
    let Some(object) = response.as_object() else {
        return Err(ErrorObject::new(
            ErrorCode::IoError,
            "The server sent a malformed admin response.",
        ));
    };
    if let Some(error) = object.get("error") {
        let error: ErrorObject = serde_json::from_value(error.clone()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::IoError,
                "The server sent a malformed admin error.",
            )
        })?;
        return Err(error.normalised());
    }
    object.get("result").cloned().ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::IoError,
            "The server sent an admin response without a result.",
        )
    })
}

fn io_error(error: io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("The admin socket operation failed: {error}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tokio::sync::watch;

    use crate::state::{InitOptions, Server};

    fn test_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-admin-{name}-{}-{}",
            std::process::id(),
            crate::state::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        directory
    }

    fn initialized(name: &str) -> PathBuf {
        let directory = test_directory(name);
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        Server::init(&options).expect("init");
        directory
    }

    async fn start(
        directory: &Path,
    ) -> (
        Arc<Server>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let server = Server::open(directory).expect("open");
        start_server(server, directory).await
    }

    /// Serves the admin socket of an already opened server, so a test can drive
    /// the same instance it registered nodes and built maps on.
    async fn start_server(
        server: Arc<Server>,
        directory: &Path,
    ) -> (
        Arc<Server>,
        watch::Sender<bool>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(serve(Arc::clone(&server), shutdown_rx));
        let socket = socket_path(directory);
        for _ in 0..200 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(socket.exists(), "the admin socket must appear");
        (server, shutdown_tx, task)
    }

    async fn call(directory: &Path, command: &str, params: Value) -> Result<Value, ErrorObject> {
        let directory = directory.to_path_buf();
        let command = command.to_owned();
        tokio::task::spawn_blocking(move || request_blocking(&directory, &command, params))
            .await
            .expect("the blocking admin client task must not panic")
    }

    #[tokio::test]
    async fn the_socket_is_owner_only() {
        let directory = initialized("permissions");
        let (_server, shutdown, task) = start(&directory).await;
        let metadata = std::fs::metadata(socket_path(&directory)).expect("socket metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_backup_command_writes_the_bundle_a_restore_can_read() {
        let directory = initialized("backup");
        let (_server, shutdown, task) = start(&directory).await;
        let out = test_directory("backup-file").join("backup.json");
        let relative = call(
            &directory,
            "backup",
            serde_json::json!({ "out": "backup.json" }),
        )
        .await
        .expect_err("the server cannot know this process's working directory");
        assert_eq!(relative.code, ErrorCode::InvalidArgument);
        let written = call(
            &directory,
            "backup",
            serde_json::json!({ "out": out.to_string_lossy() }),
        )
        .await
        .expect("backup");
        assert_eq!(written["files"].as_array().expect("files").len(), 6);
        assert_eq!(written["mode"], "0600");
        assert_eq!(
            written["schema_version"],
            crate::state::STATE_SCHEMA_VERSION
        );
        let bundle = std::fs::read(&out).expect("the backup file exists");
        let parsed: Value = serde_json::from_slice(&bundle).expect("the bundle is JSON");
        assert_eq!(parsed["format"], crate::backup::BUNDLE_FORMAT);
        assert_eq!(
            parsed["format_version"],
            crate::backup::BUNDLE_FORMAT_VERSION
        );
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
        if let Some(parent) = out.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[tokio::test]
    async fn key_create_then_list_round_trips() {
        let directory = initialized("keys");
        let (_server, shutdown, task) = start(&directory).await;
        let created = call(
            &directory,
            "key.create",
            serde_json::json!({
                "tags": ["svc", "agent"],
                "ephemeral": false,
                "reusable": true,
                "ttl_secs": 3600,
                "max_uses": 3,
            }),
        )
        .await
        .expect("key create");
        assert_eq!(created["id"], "k2");
        assert!(created["token"]
            .as_str()
            .expect("token")
            .starts_with("latchet1."));
        assert_eq!(created["reusable"], true);
        assert_eq!(created["max_uses"], 3);

        let listed = call(&directory, "key.list", serde_json::json!({}))
            .await
            .expect("key list");
        let keys = listed["keys"].as_array().expect("keys");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0]["id"], "k1");
        assert_eq!(keys[1]["id"], "k2");
        assert_eq!(keys[1]["uses"], 0);

        let revoked = call(&directory, "key.revoke", serde_json::json!({ "id": "k2" }))
            .await
            .expect("revoke");
        assert_eq!(revoked["revoked"], true);
        let listed = call(&directory, "key.list", serde_json::json!({}))
            .await
            .expect("key list");
        assert_eq!(listed["keys"][1]["revoked"], true);
        // Revoking an unknown key is a not_found error, not a silent success.
        let missing = call(&directory, "key.revoke", serde_json::json!({ "id": "k9" }))
            .await
            .expect_err("unknown key");
        assert_eq!(missing.code, ErrorCode::NotFound);

        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_token_from_key_create_names_the_extra_control_addresses() {
        let directory = test_directory("multi-address-keys");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "control.example.net".to_owned(),
        );
        options.advertise_extra = vec!["backup.example.net".to_owned()];
        Server::init(&options).expect("init");
        let (_server, shutdown, task) = start(&directory).await;
        let created = call(
            &directory,
            "key.create",
            serde_json::json!({ "tags": ["svc"], "reusable": true }),
        )
        .await
        .expect("key create");
        let token =
            latchet_proto::identity::JoinToken::parse(created["token"].as_str().expect("token"))
                .expect("token");
        assert_eq!(token.endpoint().to_string(), "control.example.net:7300");
        assert_eq!(
            token
                .additional_endpoints()
                .iter()
                .map(|endpoint| endpoint.to_string())
                .collect::<Vec<_>>(),
            vec!["backup.example.net:7300"],
            "a token created through the admin socket lists every address"
        );
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_short_key_resolves_through_the_document_key_create_prints() {
        let directory = test_directory("short-keys");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "control.example.net".to_owned(),
        );
        options.advertise_extra = vec!["backup.example.net".to_owned()];
        Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        let created = dispatch(
            &server,
            "key.create",
            serde_json::json!({ "tags": ["svc"], "discovery_domain": "join.example.com" }),
            0,
        )
        .await
        .expect("key create");
        let text = created["token"].as_str().expect("token");
        assert!(text.len() <= 80, "{} characters", text.len());
        let key = ShortJoinKey::parse(text).expect("a short key");
        assert_eq!(
            created["discovery"]["url"],
            "https://join.example.com/.well-known/latchet-join"
        );
        let document = created["discovery"]["document"].to_string();
        let verified =
            latchet_proto::discovery::DiscoveryDocument::verify(document.as_bytes(), &key)
                .expect("the printed document verifies against the printed key");
        let token = verified.join_token(&key);
        assert_eq!(token.server_key(), server.keys().node_id(unix_now()));
        assert_eq!(token.endpoint().to_string(), "control.example.net:7300");
        assert_eq!(token.additional_endpoints().len(), 1);
        // The server stores the digest of the short secret like any other.
        let record = server
            .list_join_keys()
            .into_iter()
            .find(|record| record.display_id() == created["id"].as_str().expect("id"))
            .expect("record");
        assert!(crate::keys::digest_matches(
            &record.secret_sha256,
            token.secret()
        ));
        // Without a domain the full token is still the default.
        let full = dispatch(&server, "key.create", serde_json::json!({}), 0)
            .await
            .expect("key create");
        assert!(full["token"]
            .as_str()
            .expect("token")
            .starts_with(naming::JOIN_TOKEN_PREFIX));
        assert!(full.get("discovery").is_none());
        let refused = dispatch(
            &server,
            "key.create",
            serde_json::json!({ "discovery_domain": "Not A Domain" }),
            0,
        )
        .await
        .expect_err("bad domain");
        assert_eq!(refused.code, ErrorCode::InvalidArgument);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_locked_network_refuses_short_keys() {
        let root = test_directory("locked-short");
        let directory = root.join("data");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        options.lock = true;
        options.network_key_out = Some(root.join("network.key"));
        Server::init(&options).expect("locked init");
        let server = Server::open(&directory).expect("open");
        let before = server.list_join_keys().len();
        let error = dispatch(
            &server,
            "key.create",
            serde_json::json!({ "discovery_domain": "join.example.com" }),
            0,
        )
        .await
        .expect_err("locked");
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert_eq!(server.list_join_keys().len(), before, "no key was created");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_rotation_is_announced_and_marks_the_keys_created_before_it() {
        let directory = test_directory("rotation");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        // The lab sets a short lead; the command validation is the same.
        options.rotation_lead_secs = 1;
        Server::init(&options).expect("init");
        let (_server, shutdown, task) = start(&directory).await;
        let now = crate::state::unix_now();
        // A switch time inside the configured lead is refused.
        let error = call(
            &directory,
            "server-key.rotate",
            serde_json::json!({ "at": now }),
        )
        .await
        .expect_err("too soon");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        let created = call(
            &directory,
            "server-key.rotate",
            serde_json::json!({ "at": now + 2 }),
        )
        .await
        .expect("rotation");
        assert_eq!(created["switch_at"], now + 2);
        assert!(created["next_server_key"].as_str().is_some());
        assert_ne!(created["next_server_key"], created["current_server_key"]);
        // A second rotation is refused: one data directory, one rotation.
        let error = call(
            &directory,
            "server-key.rotate",
            serde_json::json!({ "at": now + 10 }),
        )
        .await
        .expect_err("already declared");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        // Every key created before the switch time is marked, and the switch
        // time is part of the listing.
        let listed = call(&directory, "key.list", serde_json::json!({}))
            .await
            .expect("key list");
        assert_eq!(listed["server_key_switch_at"], now + 2);
        assert_eq!(listed["server_key_next"], created["next_server_key"]);
        for entry in listed["keys"].as_array().expect("keys") {
            assert_eq!(
                entry["server_key_changed"], true,
                "a key created before the switch carries the old server key"
            );
        }
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_delegable_key_needs_its_scope_and_round_trips() {
        let directory = initialized("delegable");
        let (_server, shutdown, task) = start(&directory).await;
        let created = call(
            &directory,
            "key.create",
            serde_json::json!({
                "tags": ["orchestrator"],
                "reusable": true,
                "delegable": {"tags": ["agent", "sandbox"], "max_ttl": 900, "max_children": 5},
            }),
        )
        .await
        .expect("key create");
        assert_eq!(created["delegable"]["max_ttl"], 900);
        assert_eq!(created["delegable"]["max_children"], 5);
        assert_eq!(created["delegable"]["tags"][0], "agent");

        let listed = call(&directory, "key.list", serde_json::json!({}))
            .await
            .expect("key list");
        assert_eq!(listed["keys"][1]["delegable"]["tags"][1], "sandbox");
        assert!(listed["keys"][0]["delegable"].is_null());

        // An invalid scope is refused before any key exists.
        for delegable in [
            serde_json::json!({"tags": [], "max_ttl": 900, "max_children": 5}),
            serde_json::json!({"tags": ["agent"], "max_ttl": 0, "max_children": 5}),
            serde_json::json!({"tags": ["agent"], "max_ttl": 900, "max_children": 0}),
            serde_json::json!({"tags": ["agent"], "max_ttl": 900}),
        ] {
            let bad = call(
                &directory,
                "key.create",
                serde_json::json!({ "tags": ["orchestrator"], "delegable": delegable }),
            )
            .await
            .expect_err("an invalid scope must be refused");
            assert_eq!(bad.code, ErrorCode::InvalidArgument);
        }
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn status_reports_the_map_size_against_the_frame_limit() {
        let directory = initialized("status");
        let (_server, shutdown, task) = start(&directory).await;
        let status = call(&directory, "status", serde_json::json!({}))
            .await
            .expect("status");
        assert_eq!(
            status["frame_limit_bytes"].as_u64(),
            Some(latchet_proto::limits::MAX_CONTROL_FRAME as u64)
        );
        assert_eq!(status["registered_nodes"].as_u64(), Some(0));
        assert_eq!(status["online_nodes"].as_u64(), Some(0));
        assert_eq!(status["control_connections"].as_u64(), Some(0));
        assert_eq!(status["max_map_bytes"].as_u64(), Some(0));
        assert_eq!(status["frame_warning"].as_bool(), Some(false));
        assert_eq!(status["frame_warning_percent"].as_f64(), Some(80.0));
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn stats_report_every_documented_field() {
        let directory = test_directory("stats");
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        let secret = latchet_proto::identity::JoinToken::parse(&report.token)
            .expect("the init token")
            .secret()
            .clone();
        server
            .register(
                [9u8; 32],
                latchet_proto::control::RegisterParams {
                    join_secret: Some(secret),
                    name: Some(NodeName::parse("stats-node").expect("name")),
                    hostname: "stats-host".to_owned(),
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    version: "0.1.0".to_owned(),
                    ephemeral: None,
                    protocol: latchet_proto::naming::PROTOCOL_VERSION,
                    lock: None,
                },
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        // One real map build gives the percentiles a sample to report.
        server.netmaps().expect("maps");
        let handle = Arc::clone(&server);
        let (_server, shutdown, task) = start_server(server, &directory).await;

        let stats = call(&directory, "stats", serde_json::json!({}))
            .await
            .expect("stats");
        assert_eq!(stats["registered_nodes"].as_u64(), Some(1));
        assert_eq!(stats["online_nodes"].as_u64(), Some(1));
        assert_eq!(stats["control_connections"].as_u64(), Some(1));
        assert_eq!(stats["pending_registrations"].as_u64(), Some(0));
        let p50 = stats["push_build_ms_p50"]
            .as_f64()
            .expect("median build time");
        let p99 = stats["push_build_ms_p99"].as_f64().expect("p99 build time");
        assert!(p50 > 0.0, "a map build was recorded, got {p50}");
        assert!(p99 >= p50, "the p99 {p99} is not below the median {p50}");
        assert_eq!(stats["max_map_bytes"].as_u64(), Some(0));
        assert_eq!(
            stats["frame_limit_bytes"].as_u64(),
            Some(latchet_proto::limits::MAX_CONTROL_FRAME as u64)
        );
        assert_eq!(stats["frame_ratio_percent"].as_f64(), Some(0.0));
        assert!(
            stats["embedded_relay_sessions"].is_null(),
            "no embedded relay runs in this test"
        );
        assert!(
            stats["state_file_bytes"]
                .as_u64()
                .expect("the state file size")
                > 0
        );
        assert!(
            stats["process_rss_bytes"].is_u64() || stats["process_rss_bytes"].is_null(),
            "RSS is a number where the platform reports it and null where it does not"
        );
        // The push histogram belongs to the detailed status, not the statistics.
        assert!(stats.get("pushes").is_none());

        // An embedded relay reports its live sessions; the figure is a number
        // once one is attached and null before that.
        handle.set_relay_session_count(Some(Arc::new(FixedRelaySessions(3))));
        let stats = call(&directory, "stats", serde_json::json!({}))
            .await
            .expect("stats");
        assert_eq!(stats["embedded_relay_sessions"].as_u64(), Some(3));

        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// Stands in for an embedded relay that holds a fixed number of sessions.
    struct FixedRelaySessions(usize);

    impl crate::state::RelaySessionCount for FixedRelaySessions {
        fn session_count(&self) -> usize {
            self.0
        }
    }

    #[tokio::test]
    async fn node_list_and_relay_commands_round_trip() {
        let directory = test_directory("nodes");
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        let secret = latchet_proto::identity::JoinToken::parse(&report.token)
            .expect("the init token")
            .secret()
            .clone();
        server
            .register(
                [7u8; 32],
                latchet_proto::control::RegisterParams {
                    join_secret: Some(secret),
                    name: Some(NodeName::parse("relayed-node").expect("name")),
                    hostname: "relayed-host".to_owned(),
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    version: "0.1.0".to_owned(),
                    ephemeral: None,
                    protocol: latchet_proto::naming::PROTOCOL_VERSION,
                    lock: None,
                },
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        let handle = Arc::clone(&server);
        let (_server, shutdown, task) = start_server(server, &directory).await;
        let nodes = call(&directory, "node.list", serde_json::json!({}))
            .await
            .expect("node list");
        assert_eq!(nodes["nodes"].as_array().expect("nodes").len(), 1);
        let relays = call(&directory, "relay.list", serde_json::json!({}))
            .await
            .expect("relay list");
        assert_eq!(relays["relays"].as_array().expect("relays").len(), 0);
        let added = call(
            &directory,
            "relay.add",
            serde_json::json!({
                "id": "r1",
                "key": "1111111111111111111111111111111111111111111111111111111111111111",
                "udp": ["198.51.100.1:7301"],
                "tcp": ["198.51.100.1:7301"],
                "region": "default",
            }),
        )
        .await
        .expect("relay add");
        assert_eq!(added["id"], "r1");
        handle
            .set_endpoints(
                [7u8; 32],
                &latchet_proto::control::SetEndpointsParams {
                    candidates: Vec::new(),
                    home_relay: Some(latchet_proto::netmap::RelayId::parse("r1").expect("relay")),
                },
            )
            .expect("pin home relay");
        let relays = call(&directory, "relay.list", serde_json::json!({}))
            .await
            .expect("relay list");
        assert_eq!(relays["relays"].as_array().expect("relays").len(), 1);
        let nodes = call(&directory, "node.list", serde_json::json!({}))
            .await
            .expect("node list");
        assert_eq!(nodes["nodes"][0]["home_relay"], "r1");
        // A relay needs an address and an unused id.
        let bad = call(
            &directory,
            "relay.add",
            serde_json::json!({
                "id": "r2",
                "key": "2222222222222222222222222222222222222222222222222222222222222222",
                "udp": [],
                "tcp": [],
                "region": "default",
            }),
        )
        .await
        .expect_err("relay without address");
        assert_eq!(bad.code, ErrorCode::InvalidArgument);
        let removed = call(
            &directory,
            "relay.remove",
            serde_json::json!({ "id": "r1" }),
        )
        .await
        .expect("relay remove");
        assert_eq!(removed["id"], "r1");
        assert_eq!(removed["removed"], true);
        let relays = call(&directory, "relay.list", serde_json::json!({}))
            .await
            .expect("relay list after remove");
        assert_eq!(relays["relays"].as_array().expect("relays").len(), 0);
        let nodes = call(&directory, "node.list", serde_json::json!({}))
            .await
            .expect("node list after remove");
        assert!(nodes["nodes"][0]["home_relay"].is_null());
        let missing = call(
            &directory,
            "relay.remove",
            serde_json::json!({ "id": "r1" }),
        )
        .await
        .expect_err("removing absent relay");
        assert_eq!(missing.code, ErrorCode::NotFound);
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn node_tags_and_route_list_refuse_what_they_cannot_do() {
        let directory = initialized("node-tags-errors");
        let (_server, shutdown, task) = start(&directory).await;
        let routes = call(&directory, "route.list", serde_json::json!({}))
            .await
            .expect("route list");
        assert_eq!(routes["routes"].as_array().expect("routes").len(), 0);
        for (params, code) in [
            (
                serde_json::json!({ "name": "ghost", "add": ["web"] }),
                ErrorCode::NotFound,
            ),
            (
                serde_json::json!({ "name": "ghost" }),
                ErrorCode::InvalidArgument,
            ),
            (
                serde_json::json!({ "name": "ghost", "add": ["Not A Tag"] }),
                ErrorCode::InvalidArgument,
            ),
            (
                serde_json::json!({ "name": "ghost", "add": ["web"], "remove": ["web"] }),
                ErrorCode::InvalidArgument,
            ),
        ] {
            let error = call(&directory, "node.tags", params)
                .await
                .expect_err("the change is refused");
            assert_eq!(error.code, code);
        }
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_policy_check_lists_every_test_and_what_it_matched() {
        let directory = initialized("policy-tests");
        let (_server, shutdown, task) = start(&directory).await;
        let document = serde_json::json!({
            "rules": [{ "src": ["tag:app"], "dst": ["tag:db"], "ports": ["tcp:5432"] }],
            "tests": [
                { "src": "tag:app", "dst": "tag:db", "port": "tcp:5432", "expect": "allow" },
                { "src": "tag:app", "dst": "tag:db", "port": "tcp:22", "expect": "deny" },
            ],
            "endpoints": [],
        })
        .to_string();
        let check = call(
            &directory,
            "policy.check",
            serde_json::json!({ "policy": document }),
        )
        .await
        .expect("policy check");
        // No node is registered, so both tests pass without checking a pair;
        // the report says so instead of only saying the draft is valid.
        assert_eq!(
            check["tests"],
            serde_json::json!([
                { "src": "tag:app", "dst": "tag:db", "port": "tcp:5432", "expect": "allow", "pairs": 0 },
                { "src": "tag:app", "dst": "tag:db", "port": "tcp:22", "expect": "deny", "pairs": 0 },
            ])
        );
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_proposal_changes_nothing_until_it_is_applied() {
        let directory = initialized("policy");
        let (_server, shutdown, task) = start(&directory).await;
        let shown = call(&directory, "policy.show", serde_json::json!({}))
            .await
            .expect("policy show");
        let before = shown["sha256"].as_str().expect("sha").to_owned();
        // The starter document ships demo self tests that need two nodes to
        // mean anything; this proposal keeps the same access without them.
        let document = serde_json::json!({
            "rules": [{ "src": ["*"], "dst": ["*"], "ports": ["*"] }],
            "tests": [],
            "endpoints": [],
        })
        .to_string();

        let check = call(
            &directory,
            "policy.check",
            serde_json::json!({ "policy": document }),
        )
        .await
        .expect("policy check");
        assert_eq!(check["added"], 0);
        assert_eq!(check["removed"], 0);
        assert_eq!(check["widening"], false);
        assert_eq!(check["tests"], serde_json::json!([]));

        let proposal = call(
            &directory,
            "policy.propose",
            serde_json::json!({ "policy": document }),
        )
        .await
        .expect("propose");
        assert_eq!(proposal["id"], 1);
        assert_eq!(proposal["status"], "pending");
        let proposals = call(&directory, "policy.proposals", serde_json::json!({}))
            .await
            .expect("proposals");
        assert_eq!(proposals["proposals"].as_array().expect("list").len(), 1);

        // The effective policy is untouched by a proposal.
        let shown = call(&directory, "policy.show", serde_json::json!({}))
            .await
            .expect("policy show");
        assert_eq!(shown["sha256"].as_str(), Some(before.as_str()));

        let diff = call(&directory, "policy.diff", serde_json::json!({ "id": 1 }))
            .await
            .expect("diff");
        assert_eq!(diff["widening"], false);
        let sha = diff["policy_sha256"].as_str().expect("sha").to_owned();

        // Applying without the explicit confirmation is refused.
        let refused = call(
            &directory,
            "policy.apply",
            serde_json::json!({ "id": 1, "policy_sha256": sha }),
        )
        .await
        .expect_err("confirmation required");
        assert_eq!(refused.code, ErrorCode::ConfirmationRequired);

        // A stale digest is refused even with a confirmation.
        let stale = call(
            &directory,
            "policy.apply",
            serde_json::json!({ "id": 1, "policy_sha256": "dead", "yes_i_reviewed": 1 }),
        )
        .await
        .expect_err("stale digest");
        assert_eq!(stale.code, ErrorCode::InvalidRequest);

        let applied = call(
            &directory,
            "policy.apply",
            serde_json::json!({ "id": 1, "policy_sha256": sha, "yes_i_reviewed": 1 }),
        )
        .await
        .expect("apply");
        assert_eq!(applied["status"], "applied");
        let proposals = call(&directory, "policy.proposals", serde_json::json!({}))
            .await
            .expect("proposals");
        assert_eq!(proposals["proposals"][0]["status"], "applied");
        // Applying it again fails: it is no longer pending.
        let again = call(
            &directory,
            "policy.apply",
            serde_json::json!({ "id": 1, "policy_sha256": applied["policy_sha256"], "yes_i_reviewed": 1 }),
        )
        .await
        .expect_err("already applied");
        assert_eq!(again.code, ErrorCode::NotFound);

        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn invalid_documents_are_rejected_with_a_policy_error() {
        let directory = test_directory("invalid");
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        let (server, shutdown, task) = start(&directory).await;
        let bad = call(
            &directory,
            "policy.propose",
            serde_json::json!({ "policy": "{\"rules\":[{\"src\":[\"node:nope\"],\"dst\":[\"*\"],\"ports\":[\"tcp:1\"]}]}" }),
        )
        .await
        .expect_err("unknown node selector");
        assert_eq!(bad.code, ErrorCode::InvalidPolicy);

        // A violated self test needs two registered nodes to mean anything.
        let secret = latchet_proto::identity::JoinToken::parse(&report.token)
            .expect("token")
            .secret()
            .clone();
        for (byte, name) in [(1u8, "alpha"), (2u8, "beta")] {
            let params = latchet_proto::control::RegisterParams {
                join_secret: Some(secret.clone()),
                name: Some(NodeName::parse(name).expect("name")),
                hostname: "host".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                version: "0.1.0".to_owned(),
                ephemeral: None,
                protocol: latchet_proto::naming::PROTOCOL_VERSION,
                lock: None,
            };
            server
                .register(
                    [byte; 32],
                    params,
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        }
        let failing = call(
            &directory,
            "policy.check",
            serde_json::json!({
                "policy": "{\"rules\":[{\"src\":[\"*\"],\"dst\":[\"*\"],\"ports\":[\"tcp:1\"]}],\"tests\":[{\"src\":\"node:alpha\",\"dst\":\"node:beta\",\"port\":\"tcp:1\",\"expect\":\"deny\"}],\"endpoints\":[]}"
            }),
        )
        .await
        .expect_err("failing test");
        assert_eq!(failing.code, ErrorCode::PolicyTestFailed);
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn malformed_requests_are_refused_without_touching_state() {
        let directory = initialized("malformed");
        let (server, shutdown, task) = start(&directory).await;
        let missing_command =
            dispatch_request(&server, serde_json::json!({ "id": 1, "params": {} }), 0).await;
        assert_eq!(missing_command["error"]["code"], "invalid_request");
        let unknown = dispatch_request(
            &server,
            serde_json::json!({ "id": 2, "command": "state.rewrite", "params": {} }),
            0,
        )
        .await;
        assert_eq!(unknown["error"]["code"], "invalid_argument");
        let bad_params = dispatch_request(
            &server,
            serde_json::json!({ "id": 3, "command": "key.revoke", "params": { "id": "not-an-id" } }),
            0,
        ).await;
        assert_eq!(bad_params["error"]["code"], "invalid_argument");
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn locked_apply_checks_the_body_digest_and_audits_the_signed_object() {
        let root = test_directory("locked-apply");
        let directory = root.join("data");
        let key_file = root.join("network.key");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        options.lock = true;
        options.network_key_out = Some(key_file.clone());
        Server::init(&options).expect("locked init");
        let server = Server::open(&directory).expect("open");
        let body = server.snapshot().policy_json;
        let proposal = server.propose(body.as_bytes()).expect("proposal");
        let response = dispatch(
            &server,
            "policy.signable",
            serde_json::json!({ "id": proposal.id }),
            0,
        )
        .await
        .expect("signable");
        let material: PolicySignableResponse = serde_json::from_value(response).expect("material");
        assert_eq!(material.id, proposal.id);
        assert_eq!(material.next_version, 2);
        assert_eq!(material.policy_sha256, proposal.policy_sha256);
        assert_eq!(
            material.policy_sha256,
            crate::state::sha256_hex(material.policy.as_bytes())
        );
        let active = server
            .lock_state()
            .expect("lock")
            .verified_policy()
            .expect("active");
        assert_eq!(
            material.active_digest,
            crate::state::sha256_hex(&active.sign_bytes())
        );
        assert!(material.revoked_grants.is_empty());
        assert!(material.revoked_nodes.is_empty());

        let signed = latchet_proto::lock::SignedPolicy {
            version: 4,
            policy_bytes: material.policy.into_bytes(),
            revoked_grants: Vec::new(),
            revoked_nodes: Vec::new(),
            not_after: None,
            revoked_before: 0,
        };
        let signature = crate::lock::sign_policy(&key_file, &signed).expect("sign");
        let object = signed.encode_signed(&signature).expect("signed object");
        let mut params = serde_json::json!({
            "id": proposal.id,
            "policy_sha256": crate::state::sha256_hex(&object),
            "yes_i_reviewed": proposal.id,
            "signed_policy": latchet_proto::b64::encode(&object),
        });
        let refused = dispatch(&server, "policy.apply", params.clone(), 0)
            .await
            .expect_err("the request needs the body digest");
        assert_eq!(refused.code, ErrorCode::InvalidRequest);
        assert_eq!(server.audit_summary().leaves, 0);

        params["policy_sha256"] = serde_json::json!(material.policy_sha256);
        let applied = dispatch(&server, "policy.apply", params, 0)
            .await
            .expect("apply");
        assert_eq!(
            applied["policy_sha256"].as_str(),
            Some(proposal.policy_sha256.as_str())
        );
        let export = root.join("export");
        server.audit_export(&export).expect("export");
        let leaves = std::fs::read(export.join(naming::AUDIT_EXPORT_LEAVES_FILE)).expect("leaves");
        let entries = latchet_audit::parse_leaves_file(&leaves, 4).expect("entries");
        let leaf = latchet_audit::Leaf::decode(&entries[0]).expect("leaf");
        assert_eq!(leaf.policy_version, signed.version);
        assert_eq!(
            hex::encode(leaf.policy_sha256),
            crate::state::sha256_hex(&signed.sign_bytes())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn a_policy_apply_records_the_socket_uid_in_the_approval_log() {
        let directory = initialized("audit-uid");
        let (server, shutdown, task) = start(&directory).await;
        let (document, _) = server.policy_show();
        let policy =
            String::from_utf8(serde_json::to_vec(&document).expect("policy")).expect("utf8");
        let proposal = call(
            &directory,
            "policy.propose",
            serde_json::json!({ "policy": policy }),
        )
        .await
        .expect("propose");
        let id = proposal["id"].as_u64().expect("id");
        let sha = proposal["policy_sha256"].as_str().expect("sha").to_owned();
        call(
            &directory,
            "policy.apply",
            serde_json::json!({ "id": id, "policy_sha256": sha, "yes_i_reviewed": id }),
        )
        .await
        .expect("apply");
        // The log entry carries the uid of the socket peer, which is this test
        // process; read it back through the export.
        let summary = server.audit_summary();
        assert_eq!(summary.leaves, 1);
        let exported = test_directory("audit-uid-export");
        server.audit_export(&exported).expect("export");
        let leaves =
            std::fs::read(exported.join(naming::AUDIT_EXPORT_LEAVES_FILE)).expect("leaves");
        let entries = latchet_audit::parse_leaves_file(&leaves, 4).expect("entries");
        let leaf = latchet_audit::Leaf::decode(&entries[0]).expect("leaf");
        use std::os::unix::fs::MetadataExt;
        let file = std::fs::File::create(exported.join("uid-probe")).expect("probe file");
        let expected = file.metadata().expect("metadata").uid();
        assert_ne!(leaf.operator_uid, u32::MAX, "peer credentials were read");
        assert_eq!(leaf.operator_uid, expected);
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&exported);
    }

    #[tokio::test]
    async fn an_explain_query_reports_the_matching_rule() {
        let directory = test_directory("explain");
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        let (server, shutdown, task) = start(&directory).await;
        let secret = latchet_proto::identity::JoinToken::parse(&report.token)
            .expect("token")
            .secret()
            .clone();
        for (byte, name) in [(1u8, "alpha"), (2u8, "beta")] {
            let params = latchet_proto::control::RegisterParams {
                join_secret: Some(secret.clone()),
                name: Some(NodeName::parse(name).expect("name")),
                hostname: "host".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                version: "0.1.0".to_owned(),
                ephemeral: None,
                protocol: latchet_proto::naming::PROTOCOL_VERSION,
                lock: None,
            };
            server
                .register(
                    [byte; 32],
                    params,
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        }
        // The starter policy allows everything, so the explanation names rule 0.
        let explained = call(
            &directory,
            "policy.explain",
            serde_json::json!({ "src": "node:alpha", "dst": "node:beta", "port": "tcp:22" }),
        )
        .await
        .expect("explain");
        assert_eq!(explained["allowed"], true);
        assert_eq!(explained["reason"], "rule");
        assert_eq!(explained["rule"], 0);
        assert!(explained["hint"]
            .as_str()
            .is_some_and(|text| !text.is_empty()));
        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn a_live_admin_socket_is_never_removed_and_a_stale_one_is_replaced() {
        let directory = test_directory("admin-socket");
        std::fs::create_dir_all(&directory).expect("temp dir");
        let path = socket_path(&directory);

        // A live listener stands in for a running server: another bind must
        // fail instead of unlinking the socket out from under it.
        let live = std::os::unix::net::UnixListener::bind(&path).expect("live socket");
        let error = bind_admin_socket(&directory).expect_err("a second server must be refused");
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        assert!(path.exists(), "the live socket file must stay");
        std::os::unix::net::UnixStream::connect(&path).expect("the live socket still accepts");
        drop(live);

        // The file left by the stopped listener has no one behind it, so the
        // next start may replace it.
        assert!(path.exists(), "the test needs a leftover socket file");
        let _listener = bind_admin_socket(&directory).expect("a stale socket is replaced");
        std::os::unix::net::UnixStream::connect(&path).expect("the new socket accepts");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn peer_relay_selection_mixed_02x_wake_and_admin_exclusion() {
        use latchet_proto::control::{
            PeerRelayPunchKind, PeerRelayWakeParams, PushEvent, ReportPathsParams,
            SetEndpointsParams, SetPeerRelayParams,
        };
        use latchet_proto::identity::NodeId;
        use latchet_proto::ip::EndpointAddr;
        use latchet_proto::netmap::{Endpoint, EndpointKind};

        let directory = test_directory("peer-relay-admin");
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        let (server, shutdown, task) = start(&directory).await;
        let secret = latchet_proto::identity::JoinToken::parse(&report.token)
            .expect("token")
            .secret()
            .clone();

        let alpha = [1u8; 32];
        let beta = [2u8; 32];
        let old_node = [3u8; 32];
        let host = [4u8; 32];
        for (key, name) in [
            (alpha, "alpha"),
            (beta, "beta"),
            (old_node, "oldnode"),
            (host, "relayhost"),
        ] {
            let params = latchet_proto::control::RegisterParams {
                join_secret: Some(secret.clone()),
                name: Some(NodeName::parse(name).expect("name")),
                hostname: "host".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                version: "0.2.0".to_owned(),
                ephemeral: None,
                protocol: latchet_proto::naming::PROTOCOL_VERSION,
                lock: None,
            };
            server
                .register(key, params, "198.51.100.1:1000".parse().expect("address"))
                .expect("register");
        }

        let net_id = server.snapshot().network.id;
        let mut rx_alpha = server.subscribe_peer_relay(&net_id, alpha).unwrap();
        let mut rx_beta = server.subscribe_peer_relay(&net_id, beta).unwrap();
        let mut rx_old = server.subscribe_peer_relay(&net_id, old_node).unwrap();
        let mut rx_host = server.subscribe_peer_relay(&net_id, host).unwrap();

        // Publish endpoints for alpha and relayhost.
        server
            .set_endpoints(
                alpha,
                &SetEndpointsParams {
                    candidates: vec![Endpoint {
                        addr: EndpointAddr::parse("198.51.100.10:41000").unwrap(),
                        kind: EndpointKind::Reflexive,
                    }],
                    home_relay: None,
                },
            )
            .unwrap();
        server
            .set_endpoints(
                host,
                &SetEndpointsParams {
                    candidates: vec![Endpoint {
                        addr: EndpointAddr::parse("203.0.113.10:41234").unwrap(),
                        kind: EndpointKind::Reflexive,
                    }],
                    home_relay: None,
                },
            )
            .unwrap();

        let before_issue = crate::state::unix_now();
        // Capable nodes advertise set_peer_relay; old_node never calls it.
        server
            .set_peer_relay(
                alpha,
                SetPeerRelayParams {
                    capable: true,
                    offer_host: false,
                },
                "198.51.100.10:50000".parse().unwrap(),
            )
            .unwrap();
        server
            .set_peer_relay(
                beta,
                SetPeerRelayParams {
                    capable: true,
                    offer_host: false,
                },
                "198.51.100.11:50001".parse().unwrap(),
            )
            .unwrap();
        server
            .set_peer_relay(
                host,
                SetPeerRelayParams {
                    capable: true,
                    offer_host: true,
                },
                "203.0.113.10:50002".parse().unwrap(),
            )
            .unwrap();
        server
            .report_paths(
                host,
                ReportPathsParams {
                    direct_peers: Vec::new(),
                    udp_relay_ok: true,
                },
            )
            .unwrap();

        // 0.2.x node never receives peer_relays.
        assert!(rx_old.try_recv().is_err());

        // Drain latest peer_relays for alpha and host.
        let mut last_alpha = None;
        while let Ok(ev) = rx_alpha.try_recv() {
            last_alpha = Some(ev);
        }
        let Some(PushEvent::PeerRelays(alpha_ev)) = last_alpha else {
            panic!("alpha should have received peer_relays");
        };
        assert!(!alpha_ev.host_allowed);
        assert_eq!(alpha_ev.relays.len(), 1);
        assert_eq!(alpha_ev.relays[0].key, NodeId::from_bytes(host));
        let ticket = &alpha_ev.relays[0].ticket;
        let payload = ticket.decoded_peer_relay_payload().unwrap();
        assert!((before_issue + 1800..=crate::state::unix_now() + 1800).contains(&payload.exp));
        // Mixed 0.2.x network: peers MUST be explicitly populated with capable peers only, omitting old_node.
        assert_eq!(alpha_ev.relays[0].peers, vec![NodeId::from_bytes(beta)]);

        let mut last_host = None;
        while let Ok(ev) = rx_host.try_recv() {
            last_host = Some(ev);
        }
        let Some(PushEvent::PeerRelays(host_ev)) = last_host else {
            panic!("host should have received peer_relays");
        };
        assert!(host_ev.host_allowed);
        assert!(host_ev.relays.is_empty());

        // Drain beta queue before wake test.
        while rx_beta.try_recv().is_ok() {}

        // Wake naming 0.2.x old_node returns unsupported.
        let err = server
            .peer_relay_wake(
                alpha,
                PeerRelayWakeParams {
                    relay: NodeId::from_bytes(host),
                    peer: NodeId::from_bytes(old_node),
                    nonce: "00112233445566778899aabbccddeeff".to_owned(),
                    in_use: false,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Unsupported);

        // Wake naming capable beta delivers punch to host and wake to beta.
        server
            .peer_relay_wake(
                alpha,
                PeerRelayWakeParams {
                    relay: NodeId::from_bytes(host),
                    peer: NodeId::from_bytes(beta),
                    nonce: "00112233445566778899aabbccddeeff".to_owned(),
                    in_use: false,
                },
            )
            .unwrap();
        match rx_host.try_recv().unwrap() {
            PushEvent::PeerRelayPunch(punch) => {
                assert_eq!(punch.kind, PeerRelayPunchKind::Punch);
                assert_eq!(punch.node, NodeId::from_bytes(alpha));
                assert_eq!(punch.relay, NodeId::from_bytes(host));
                assert_eq!(
                    punch.addrs,
                    Some(vec![EndpointAddr::parse("198.51.100.10:41000").unwrap()])
                );
            }
            other => panic!("expected punch, got {other:?}"),
        }
        match rx_beta.try_recv().unwrap() {
            PushEvent::PeerRelayPunch(wake) => {
                assert_eq!(wake.kind, PeerRelayPunchKind::Wake);
                assert_eq!(wake.node, NodeId::from_bytes(alpha));
                assert_eq!(wake.relay, NodeId::from_bytes(host));
            }
            other => panic!("expected wake, got {other:?}"),
        }

        // Admin exclusion immediately pushes host_allowed: false and updates node.list.
        let res = call(
            &directory,
            "node.peer_relay",
            serde_json::json!({ "name": "relayhost", "allowed": false }),
        )
        .await
        .expect("node.peer_relay off");
        assert_eq!(res["peer_relay_excluded"], true);
        assert_eq!(res["peer_relay_hosting"], false);

        match rx_host.try_recv().unwrap() {
            PushEvent::PeerRelays(ev) => assert!(!ev.host_allowed),
            other => panic!("expected host_allowed: false push, got {other:?}"),
        }

        let listed = call(&directory, "node.list", serde_json::json!({}))
            .await
            .expect("node.list");
        let host_row = listed["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["name"] == "relayhost")
            .unwrap();
        assert_eq!(host_row["peer_relay_excluded"], true);
        assert_eq!(host_row["peer_relay_hosting"], false);

        // Network-wide kill switch persists and disables hosting even after re-allowing node.
        call(
            &directory,
            "node.peer_relay",
            serde_json::json!({ "name": "relayhost", "allowed": true }),
        )
        .await
        .expect("node.peer_relay on");
        let net_off = call(
            &directory,
            "relay.peer_relay",
            serde_json::json!({ "enabled": false }),
        )
        .await
        .expect("relay.peer_relay off");
        assert_eq!(net_off["enabled"], false);
        assert!(!server.is_peer_relay_hosting(NodeId::from_bytes(host)));

        let _ = shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn an_answer_past_the_limit_is_an_error_and_not_a_closed_socket() {
        let mut written = Vec::new();
        let large = serde_json::json!({ "id": 7, "result": "x".repeat(MAX_ADMIN_RESPONSE) });
        write_frame(&mut written, &large).await.expect("write");
        let answer: Value = serde_json::from_slice(&written[4..]).expect("json");
        assert_eq!(answer["id"], 7);
        assert_eq!(answer["error"]["code"], "resource_limit");
        written.clear();
        let mid = serde_json::json!({ "id": 8, "result": "x".repeat(2 * MAX_ADMIN_FRAME) });
        write_frame(&mut written, &mid).await.expect("write");
        assert!(written.len() > 2 * MAX_ADMIN_FRAME);
    }
}
