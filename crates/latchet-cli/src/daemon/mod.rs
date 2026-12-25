//! The daemon behind `latchet up`.
//!
//! The daemon owns one node and serves the commands that need it over a local
//! socket in the state directory. Everything the socket can do is a variant of
//! [Method]; there is deliberately no method for policy changes, public ingress,
//! join keys or node removal, because those are administration and live only on
//! the control plane's admin socket.
//!
//! A daemon run is a foreground process: it registers, serves until it is asked
//! to stop by `latchet down` or a termination signal, then removes its socket,
//! stops the TUN bridge and logs the node out.

mod access;
pub mod local_proxy;
pub mod networks;
pub mod protocol;
pub mod publications;
pub mod saved;
pub mod server;
pub mod settings;
#[cfg(feature = "test-panic")]
mod test_panic;
pub mod view;

use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use latchet_core::node::{ConnectionState, Node, NodeConfig, NodeEvent, Target};
use latchet_core::services::{ExposeOptions, LocalTarget};
use latchet_core::state::StateLocation;
use latchet_proto::discovery::JoinCredential;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeName;
use latchet_proto::naming;
use latchet_proto::policy::Proto;

use crate::config::{
    self, DeclarativeConfig, DeclarativeExpose, DeclarativeForward, ForwardKey, ForwardTarget,
};
use crate::daemon::protocol::{check_port_list, Method};
use crate::daemon::publications::{Exposed, Forwarded, Publications, StagedExpose, UdpExposed};
use crate::daemon::server::{decode, Handler, HandlerFuture};
use crate::daemon::view::{
    doctor_snapshot, peer_views, route_views, services_view, status_view, AccessRequestItemView,
    AccessRequestSubmitView, AccessRequestsView, ControlView, DialCheckView, EventView, EventsView,
    ExitNodeView, ExposeView, ForwardView, LocalDnsView, LocalProxyView, NameConflictView,
    NetworkSlotView, NetworksView, PingView, RouteConflictView, StatusView,
};
use crate::k8s_secret::{K8sSecretStore, K8sStatusPublisher, NodeStatusSnapshot, StateDigest};
use crate::sys::{socket, tun_bridge};

/// Most connection events the daemon keeps for `latchet events`.
pub const EVENT_BUFFER: usize = 256;
/// Default number of events one query returns.
pub const EVENT_DEFAULT: usize = 20;
/// Largest number of events one query returns.
pub const EVENT_MAX: usize = 256;
/// How long the daemon waits before it stops after answering `down`.
const SHUTDOWN_GRACE: Duration = Duration::from_millis(100);
/// How often the daemon checks the declarative config file for updates.
const CONFIG_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// How often the daemon mirrors changed state files to a Kubernetes Secret.
const SECRET_SYNC_INTERVAL: Duration = Duration::from_secs(2);
/// How often the daemon polls a mounted join-key file before first registration.
const JOIN_FILE_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// How often the daemon repeats the missing join-key notice while waiting.
const JOIN_FILE_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// How to start one daemon.
#[derive(Debug, Clone)]
pub struct UpOptions {
    /// Join key from the command line or the environment.
    pub join: Option<String>,
    /// File path holding a join key, polled until non-empty on first start.
    pub join_file: Option<PathBuf>,
    /// Requested node name.
    pub name: Option<String>,
    /// Optional informational hostname reported during registration.
    pub hostname: Option<String>,
    /// Create the TUN device and answer traffic to the network's local addresses from local applications.
    pub tun: bool,
    /// Answer DNS queries on its address in the local address block for the network suffix.
    ///
    /// Only meaningful together with the TUN device: without it the host has no
    /// route to the reserved address.
    pub dns: bool,
    /// Rewrite the resolver file instead of connecting per domain.
    pub dns_resolv_conf: bool,
    /// One more local address the answerer serves, for containers.
    pub dns_listen: Option<std::net::SocketAddrV4>,
    /// Serve the local proxy for browsers and proxy applications on this
    /// address, a loopback address.
    pub local_proxy: Option<std::net::SocketAddr>,
    /// Keep the userspace packet stack instead of the default system-stack mode.
    ///
    /// Only meaningful together with the TUN device.
    pub tun_userspace: bool,
    /// Keep the node key and identity in memory only.
    pub ephemeral: bool,
    /// Directory that holds the socket and, unless ephemeral, the node state.
    pub state_dir: PathBuf,
    /// Print one JSON object per event line instead of human output.
    pub json: bool,
    /// Run as a public ingress gateway for the entries of the network map.
    pub gateway: bool,
    /// Serve routed requests to external targets.
    pub router: bool,
    /// Comma-separated IPv4 networks offered by a Connector.
    pub router_cidrs: Option<String>,
    /// Run the cross-organization mode with the objects in this directory.
    pub cross_org_dir: Option<PathBuf>,
    /// Firewall mark for every socket the daemon opens.
    pub bypass_mark: Option<u32>,
    /// Send the traffic no more specific route claims through the exit node a
    /// route offers, and keep doing so at the next start. Needs the TUN device.
    pub exit_node: bool,
    /// Optional declarative config file watched for live reloads.
    pub config_file: Option<PathBuf>,
    /// Static declarative entries from CLI flags and environment variables.
    pub static_config: DeclarativeConfig,
    /// Optional Kubernetes Secret name used to persist node state.
    pub state_secret: Option<String>,
    /// Optional Kubernetes namespace override for `state_secret`.
    pub state_secret_namespace: Option<String>,
    /// Bind address for TCP and UDP forward listeners (defaults to 127.0.0.1).
    pub forward_bind: std::net::IpAddr,
    /// Optional Kubernetes ConfigMap name used to mirror public node status.
    pub status_configmap: Option<String>,
    /// Optional Kubernetes namespace override for `status_configmap`.
    pub status_configmap_namespace: Option<String>,
}

/// Starts the local proxy and, where it can, the DNS on the same address.
///
/// With the TUN bridge's own answerer already serving the address, the DNS is
/// the bridge's: a private name resolves to its mapped address.
async fn start_local_proxy(
    node: &Node,
    addr: std::net::SocketAddr,
    dns_shared_with_tun: bool,
) -> Result<
    (
        latchet_core::local_proxy::LocalProxy,
        Option<crate::sys::local_dns::LocalDns>,
        LocalProxyView,
    ),
    ErrorObject,
> {
    let proxy = node
        .local_proxy(addr, local_proxy::DaemonLocalHost::new(node.clone()))
        .await?;
    let addr = proxy.addr();
    let dns_listen = match addr {
        std::net::SocketAddr::V4(addr) => Some(addr),
        std::net::SocketAddr::V6(_) => None,
    };
    let mut dns = None;
    let mut dns_view = None;
    if let Some(listen) = dns_listen {
        if dns_shared_with_tun {
            dns_view = Some(LocalDnsView {
                address: listen.to_string(),
                answers: String::from("mapped"),
                placeholder: None,
            });
        } else {
            dns = crate::sys::local_dns::start(node.clone(), listen).await?;
            if dns.is_some() {
                dns_view = Some(LocalDnsView {
                    address: listen.to_string(),
                    answers: String::from("placeholder"),
                    placeholder: Some(naming::LOCAL_PROXY_PLACEHOLDER_ADDR.to_string()),
                });
            }
        }
    }
    let endpoints = local_proxy::ENDPOINTS
        .iter()
        .map(|(key, path, _)| ((*key).to_owned(), format!("http://{addr}{path}")))
        .collect();
    let view = LocalProxyView {
        enabled: true,
        address: Some(addr.to_string()),
        http_url: Some(format!("http://{addr}")),
        socks5_url: Some(format!("socks5h://{addr}")),
        endpoints,
        dns: dns_view,
        system_proxy: None,
    };
    Ok((proxy, dns, view))
}

fn bypass_mark_error(mark: u32, error: &std::io::Error) -> ErrorObject {
    let (code, hint) = match error.kind() {
        std::io::ErrorKind::Unsupported => (
            ErrorCode::Unsupported,
            "Socket marks only exist on Linux; start the daemon without --bypass-mark.",
        ),
        std::io::ErrorKind::PermissionDenied => (
            ErrorCode::PermissionDenied,
            "Run the daemon as root or with the CAP_NET_ADMIN capability, or start it without --bypass-mark.",
        ),
        _ => (
            ErrorCode::IoError,
            "Check that the mark is accepted by the kernel, or start the daemon without --bypass-mark.",
        ),
    };
    ErrorObject::new(
        code,
        format!("The daemon could not mark its sockets with {mark}: {error}."),
    )
    .with_hint(hint)
}

/// Marks the daemon's sockets for the exit node, where that is what keeps its
/// own traffic out of the tunnel. A mark already in force stays.
fn mark_for_exit() -> Result<(), ErrorObject> {
    if !tun_bridge::exit_uses_mark() || latchet_core::egress::bypass_mark().is_some() {
        return Ok(());
    }
    latchet_core::egress::set_bypass_mark(tun_bridge::EXIT_MARK).map_err(|error| {
        let code = match error.kind() {
            std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            _ => ErrorCode::IoError,
        };
        ErrorObject::new(
            code,
            format!("The daemon could not mark its own connections, which keeps them out of the exit node's tunnel: {error}. The setting is unchanged."),
        )
        .with_hint("The daemon needs the CAP_NET_ADMIN capability; run the installer again with --tun to give it to the service.")
    })
}

/// Starts the daemon and waits until it stops.
/// Why one run of the node ended.
enum SessionEnd {
    /// The daemon stops.
    Stopped,
    /// `latchet set` saved a change that needs a new start.
    Restart(Restart),
}

/// What a restart for a changed setting must remember.
struct Restart {
    /// The preferences from before the change, to go back to if the new start
    /// fails.
    previous: latchet_core::state::NodePreferences,
    /// The change asked for TUN mode, so a start without the device fails.
    require_tun: bool,
}

/// Runs the daemon until it is stopped.
///
/// A saved setting that only takes effect at start (TUN, gateway, local proxy)
/// starts the node again inside this process, so the privileges the service
/// was given stay. When that start fails, the settings from before the change
/// are saved again and the node starts with them; `latchet set` then reports
/// why the change did not take.
pub async fn up(options: &UpOptions) -> Result<(), ErrorObject> {
    let location = StateLocation::directory(options.state_dir.clone());
    let mut secret_sync = None;
    let mut fallback = None;
    let mut failed_change = None;
    let mut require_tun = false;
    loop {
        let required = std::mem::take(&mut require_tun);
        match run_session(options, failed_change.take(), required, &mut secret_sync).await {
            Ok(SessionEnd::Stopped) => return Ok(()),
            Ok(SessionEnd::Restart(restart)) => {
                require_tun = restart.require_tun;
                fallback = Some(restart.previous);
            }
            Err(error) => {
                let Some(previous) = fallback.take() else {
                    return Err(error);
                };
                tracing::warn!(error = %error.message, "the changed settings did not start; going back");
                let tried = latchet_core::state::load_preferences(&location)?;
                latchet_core::state::save_preferences(&location, &previous)?;
                failed_change = Some(permission_hint(error, &previous, &tried));
            }
        }
    }
}

/// A gateway that did not start is most often a service that was installed
/// without the permission for it. A TUN device that cannot start never gets
/// here: the node falls back to the local proxy instead of failing.
fn permission_hint(
    error: ErrorObject,
    before: &latchet_core::state::NodePreferences,
    tried: &latchet_core::state::NodePreferences,
) -> ErrorObject {
    let option = if tried.gateway && !before.gateway {
        "--gateway"
    } else {
        return error;
    };
    let hint = format!(
        "If the service was installed without {option}, run the installer again with {option} to give it the permission. {}",
        error.hint
    );
    error.with_hint(hint.trim_end().to_owned())
}

/// Why `latchet set tun on` did not take, when the node started without the
/// device.
fn tun_not_started(access: &view::AccessView) -> Option<ErrorObject> {
    if access.mode == "tun" {
        return None;
    }
    let reason = access
        .reason
        .as_deref()
        .unwrap_or("the TUN device did not start")
        .trim_end_matches('.');
    let code = if access.reason_code.as_deref() == Some("no_permission") {
        ErrorCode::PermissionDenied
    } else {
        ErrorCode::Unsupported
    };
    let error = ErrorObject::new(
        code,
        format!("TUN mode could not start: {reason}. The settings are unchanged."),
    );
    Some(match &access.hint {
        Some(hint) => error.with_hint(hint.clone()),
        None => error,
    })
}

fn direction_text(direction: latchet_proto::control::EventDirection) -> &'static str {
    match direction {
        latchet_proto::control::EventDirection::Outbound => "outbound",
        latchet_proto::control::EventDirection::Inbound => "inbound",
    }
}

/// A ping that got no answer, said in terms of the peer when the control
/// server knows it is offline.
fn ping_error(node: &str, offline: bool, error: ErrorObject) -> ErrorObject {
    if offline {
        return ErrorObject::new(
            ErrorCode::PeerUnreachable,
            format!("{node} is offline."),
        )
        .with_hint("Start Latchet on that machine, then ping it again. latchet peers shows which nodes are online.");
    }
    error
}

type SecretSync = (K8sSecretStore, Arc<tokio::sync::Mutex<StateDigest>>);

async fn run_session(
    options: &UpOptions,
    failed_change: Option<ErrorObject>,
    require_tun: bool,
    secret_sync: &mut Option<SecretSync>,
) -> Result<SessionEnd, ErrorObject> {
    if options.state_secret.is_some() && options.ephemeral {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--state-secret cannot be combined with --ephemeral.",
        )
        .with_hint("Drop --ephemeral to persist node state in the Kubernetes Secret, or drop --state-secret."));
    }
    // Validate the declarative configuration before creating directories,
    // binding sockets, or contacting the control plane so malformed config
    // fails fast with a non-zero exit code.
    let (initial_file_hash, initial_file_cfg) = match &options.config_file {
        Some(path) => {
            let (bytes, cfg) = config::load_config_file(path)?;
            (Some(sha256_bytes(&bytes)), cfg)
        }
        None => (None, DeclarativeConfig::default()),
    };
    let initial_desired = DeclarativeConfig::merge(&options.static_config, &initial_file_cfg)?;
    let declared = settings::startup_declarations(options, &initial_desired);
    let state_dir = options.state_dir.clone();
    if protocol::Client::connect(&state_dir).await.is_ok() {
        return Err(ErrorObject::from_code(ErrorCode::AlreadyRunning));
    }
    #[cfg(feature = "test-panic")]
    tokio::spawn(test_panic::watch(state_dir.clone()));
    // Before any socket exists: a daemon that cannot mark must not start, or its
    // traffic would loop into the tunnel the operator is about to build.
    if let Some(mark) = options.bypass_mark {
        latchet_core::egress::set_bypass_mark(mark)
            .map_err(|error| bypass_mark_error(mark, &error))?;
    }
    latchet_core::sys::create_private_dir(&state_dir).map_err(|error| {
        let err = ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The state directory {} could not be created: {error}.",
                state_dir.display()
            ),
        );
        match crate::sys::tun::state_dir_permission_hint(&state_dir, &error) {
            Some(hint) => err.with_hint(hint),
            None => err,
        }
    })?;

    // Keep the SDK out from the first state read through logout. CLI probes
    // use shared locks too, so they still recognize only an SDK as exclusive.
    let _identity_lock = if options.ephemeral {
        None
    } else {
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(state_dir.join(latchet_core::state::SDK_LOCK_FILE))
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not open the state directory lock: {error}."),
                )
            })?;
        file.try_lock_shared().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => ErrorObject::new(
                ErrorCode::AlreadyRunning,
                "An SDK node is using this state directory.",
            )
            .with_hint("Stop that node or choose a different state directory."),
            std::fs::TryLockError::Error(error) => ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not lock the state directory: {error}."),
            ),
        })?;
        Some(file)
    };

    // Restore once per process. A later pull would overwrite settings
    // restored on disk after a failed restart.
    if let (Some(secret_name), None) = (&options.state_secret, secret_sync.as_ref()) {
        let store =
            K8sSecretStore::from_env(secret_name.clone(), options.state_secret_namespace.clone())?;
        let digest = store.pull(&state_dir).await?;
        *secret_sync = Some((store, Arc::new(tokio::sync::Mutex::new(digest))));
    }
    let secret_sync = secret_sync.as_ref();

    // Migrate legacy single-node state into `networks/default/` on first start.
    if !options.ephemeral {
        networks::migrate_legacy_state_dir(&state_dir).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not migrate state directory: {error}."),
            )
        })?;
    }
    let mut manifest = if options.ephemeral {
        networks::NetworkManifest::default()
    } else {
        networks::load_manifest(&state_dir)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read networks.json: {error}."),
                )
            })?
            .unwrap_or_default()
    };
    let (primary_slot_name, primary_joined_at, manifest_needs_primary) =
        if let Some(first) = manifest.networks.first() {
            (first.dir.clone(), first.joined_at, false)
        } else {
            (networks::DEFAULT_SLOT_DIR.to_owned(), unix_now(), true)
        };
    let primary_state_dir = if options.ephemeral {
        None
    } else {
        let dir = networks::slot_state_dir(&state_dir, &primary_slot_name);
        if dir != state_dir {
            latchet_core::sys::create_private_dir(&dir).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "The network state directory {} could not be created: {error}.",
                        dir.display()
                    ),
                )
            })?;
        }
        Some(dir)
    };

    let mut saved = if options.ephemeral {
        latchet_core::state::NodePreferences::default()
    } else {
        latchet_core::state::load_preferences(&StateLocation::directory(options.state_dir.clone()))
            .map_err(|error| {
                let kind = if error.code == ErrorCode::PermissionDenied
                    || error.message.contains("Permission denied")
                    || error.message.contains("Operation not permitted")
                {
                    std::io::ErrorKind::PermissionDenied
                } else {
                    std::io::ErrorKind::Other
                };
                match crate::sys::tun::state_dir_permission_hint(
                    &options.state_dir,
                    &std::io::Error::from(kind),
                ) {
                    Some(hint) => error.with_hint(hint),
                    None => error,
                }
            })?
    };
    let flagged_exit = options.exit_node;
    let options = &settings::with_saved(options, &saved);
    if flagged_exit {
        if !options.tun {
            return Err(settings::exit_node_needs_tun());
        }
        mark_for_exit()?;
        if !options.ephemeral && !saved.exit_node {
            saved.exit_node = true;
            latchet_core::state::save_preferences(
                &StateLocation::directory(options.state_dir.clone()),
                &saved,
            )?;
        }
    } else if options.exit_node && options.tun {
        // A saved setting does not keep the node offline: it runs without the
        // exit node, and status says why.
        if let Err(error) = mark_for_exit() {
            tracing::warn!(error = %error.message, "the exit node is not used");
        }
    }

    let status_publisher = match &options.status_configmap {
        Some(cm_name) => Some(K8sStatusPublisher::from_env(
            cm_name.clone(),
            options.status_configmap_namespace.clone(),
        )?),
        None => None,
    };

    if let Some(limit) = socket::path_over_limit(&state_dir) {
        return Err(protocol::path_too_long_error(
            ErrorCode::InvalidArgument,
            &state_dir,
            limit,
        ));
    }
    let listener = socket::Listener::bind(&state_dir).map_err(|error| bind_error(&error))?;
    if !options.ephemeral {
        access::remove_leftovers(&state_dir).await;
    }
    let socket_address = listener.address();
    let started_unix = unix_now();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let waiting = WaitingStatus::new(
        state_dir.clone(),
        socket_address.clone(),
        started_unix,
        shutdown_tx.clone(),
    );
    let immediate_token = read_immediate_join_token(
        options.join.as_deref(),
        options.join_file.as_deref(),
        primary_state_dir.as_deref().unwrap_or(&state_dir),
    );
    let initial_phase = if immediate_token.is_some() {
        HandlerPhase::Starting(waiting.clone())
    } else {
        HandlerPhase::Waiting(waiting.clone())
    };
    let (phase_tx, phase_rx) = watch::channel(initial_phase);
    let handler: Arc<dyn Handler> = Arc::new(SwitchableHandler { phase: phase_rx });
    let serve = tokio::spawn(server::serve(listener, handler, shutdown_rx.clone()));

    let join_token = match immediate_token {
        Some(token) => token,
        None => {
            let Some(path) = options.join_file.as_deref() else {
                unreachable!("missing immediate token implies join_file is configured");
            };
            let in_kubernetes = is_kubernetes_join_wait(
                options.state_secret.is_some(),
                std::env::var("KUBERNETES_SERVICE_HOST").ok().as_deref(),
            );
            match wait_for_join_file(path, in_kubernetes, shutdown_rx.clone()).await {
                JoinResolution::Token(token) => {
                    let _ = phase_tx.send(HandlerPhase::Starting(waiting.clone()));
                    token
                }
                JoinResolution::Shutdown => {
                    stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                    return Ok(SessionEnd::Stopped);
                }
            }
        }
    };

    let location = match &primary_state_dir {
        Some(dir) => StateLocation::directory(dir.clone()),
        None => StateLocation::memory(),
    };
    let mut config = NodeConfig::new(location).with_daemon(true);
    if let Some(name) = &options.name {
        let name = match NodeName::parse(name) {
            Ok(name) => name,
            Err(_) => {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                return Err(ErrorObject::new(
                    ErrorCode::InvalidName,
                    format!("{name} is not a valid node name."),
                ));
            }
        };
        config = config.with_name(name);
    }
    if let Some(hostname) = &options.hostname {
        config = config.with_hostname(hostname.clone());
    }
    if let Some(token) = &join_token {
        let credential = match JoinCredential::parse(token) {
            Ok(credential) => credential,
            Err(_) => {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                return Err(ErrorObject::new(
                    ErrorCode::InvalidJoinToken,
                    "The join key could not be read.",
                ));
            }
        };
        if let JoinCredential::Token(full) = &credential {
            waiting.set_control_target(
                full.endpoints().first().map(ToString::to_string),
                Some(full.server_key().to_hex()),
            );
            // Only a first join is probed; see `probe_first_join`. `Node::start`
            // gives up after its own start-up timeout, so while the control
            // plane is not reachable the daemon keeps probing here instead:
            // one that starts alongside it (compose, CI, a reboot) must not
            // exit before it answers, and a failed start would report a
            // timeout where the real cause is the unreachable control plane.
            if matches!(latchet_core::state::load(&config.location), Ok(None))
                && !wait_for_control_plane(
                    &full.endpoints(),
                    options.json,
                    &waiting,
                    shutdown_rx.clone(),
                )
                .await
            {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                return Ok(SessionEnd::Stopped);
            }
        }
        config = config.with_join(credential);
    }
    if options.gateway {
        config = config.with_gateway(true);
    }
    if options.router || initial_desired.router == Some(true) {
        config = config.with_router(true);
        if let Some(text) = options.router_cidrs.as_deref() {
            let invalid = || {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Set --router-cidrs to 1 to 32 comma-separated IPv4 networks.",
                )
            };
            if text.len() > 608 {
                return Err(invalid());
            }
            let ranges = text
                .split(',')
                .take(33)
                .map(|s| latchet_proto::ip::Ipv4Cidr::parse(s).map_err(|_| invalid()))
                .collect::<Result<Vec<_>, _>>()?;
            if ranges.len() > 32 {
                return Err(invalid());
            }
            config.router_ranges = Some(ranges.into());
        }
    }
    if let Some(dir) = &options.cross_org_dir {
        config = config.with_cross_org_dir(dir);
    }
    config.data_plane_thread =
        std::env::var("LATCHET_DATA_PLANE_THREAD").ok().as_deref() == Some("1");

    let saved_node_id = if options.ephemeral {
        None
    } else {
        latchet_core::state::load(&config.location)
            .ok()
            .flatten()
            .map(|state| state.node_id)
    };
    let node = match Node::start(config).await {
        Ok(node) => node,
        Err(error) => {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            if join_token.is_none()
                && matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired)
            {
                if let Some(expected) = saved_node_id {
                    let clear_dir = primary_state_dir.as_deref().unwrap_or(&state_dir);
                    if latchet_core::state::clear_identity_if_matches(
                        &StateLocation::directory(clear_dir.to_path_buf()),
                        expected,
                    )? {
                        crate::sys::state_dir::record_removal(&state_dir, removal_message(&error));
                        if let Some((store, digest)) = secret_sync {
                            let mut guard = digest.lock().await;
                            store.push_if_changed(&state_dir, &mut guard).await?;
                        }
                    }
                }
            }
            return Err(missing_key_hint(error, join_token.is_some(), &state_dir));
        }
    };

    if !options.ephemeral {
        crate::sys::state_dir::clear_removal(&state_dir);
        if manifest_needs_primary {
            let mut entry = networks::NetworkEntry {
                dir: primary_slot_name.clone(),
                network_id: None,
                suffix: None,
                control: None,
                node_name: node.status().name.map(|n| n.as_str().to_owned()),
                joined_at: primary_joined_at,
            };
            if let Some(map) = node.netmap() {
                entry.network_id = Some(map.network.id.to_string());
                entry.suffix = Some(map.network.suffix.clone());
            }
            manifest.networks.push(entry);
            let _ = networks::save_manifest(&state_dir, &manifest);
        }
    }

    let want_relay = initial_desired
        .relay
        .unwrap_or_else(|| saved.relay_enabled());
    let mut peer_relay_host_slot: Option<Arc<crate::peer_relay::DaemonPeerRelayHost>> = None;
    node.install_peer_relay_host_with(|local_id, seed| {
        let host = crate::peer_relay::DaemonPeerRelayHost::new(local_id, seed, want_relay);
        peer_relay_host_slot = Some(Arc::clone(&host));
        host
    });
    let peer_relay_host = peer_relay_host_slot.expect("daemon peer-relay host installed");
    node.set_peer_relay_offer_host(want_relay);

    let bus = Arc::new(EventBus::default());
    let (removed_tx, mut removed_rx) = oneshot::channel::<ErrorObject>();
    let pump = spawn_event_pump(&node, Arc::clone(&bus), Some(removed_tx));

    let primary_slot = Arc::new(NetworkSlot {
        dir: primary_slot_name,
        joined_at: primary_joined_at,
        state_dir: primary_state_dir.clone(),
        node: node.clone(),
        peer_relay_host,
        publications: Mutex::new(Publications::default()),
        event_pump: Mutex::new(Some(pump)),
    });

    let registry = tun_bridge::NodeRegistry::new(vec![node.clone()]);
    let mut initial_slots = vec![Arc::clone(&primary_slot)];

    // Boot any additional persisted networks in first-joined precedence order.
    if !options.ephemeral && manifest.networks.len() > 1 {
        for entry in manifest.networks.iter().skip(1) {
            let slot_dir = networks::slot_state_dir(&state_dir, &entry.dir);
            let mut extra_cfg =
                NodeConfig::new(StateLocation::directory(slot_dir.clone())).with_daemon(true);
            extra_cfg.data_plane_thread =
                std::env::var("LATCHET_DATA_PLANE_THREAD").ok().as_deref() == Some("1");
            match Node::start(extra_cfg).await {
                Ok(extra_node) => {
                    let mut extra_relay: Option<Arc<crate::peer_relay::DaemonPeerRelayHost>> = None;
                    extra_node.install_peer_relay_host_with(|local_id, seed| {
                        let host =
                            crate::peer_relay::DaemonPeerRelayHost::new(local_id, seed, want_relay);
                        extra_relay = Some(Arc::clone(&host));
                        host
                    });
                    extra_node.set_peer_relay_offer_host(want_relay);
                    let extra_pump = spawn_event_pump(&extra_node, Arc::clone(&bus), None);
                    registry.push(extra_node.clone());
                    initial_slots.push(Arc::new(NetworkSlot {
                        dir: entry.dir.clone(),
                        joined_at: entry.joined_at,
                        state_dir: Some(slot_dir),
                        node: extra_node,
                        peer_relay_host: extra_relay.expect("daemon peer-relay host installed"),
                        publications: Mutex::new(Publications::default()),
                        event_pump: Mutex::new(Some(extra_pump)),
                    }));
                }
                Err(error) => {
                    tracing::warn!(
                        slot = %entry.dir,
                        error = %error.message,
                        "could not start persisted secondary network slot; continuing with remaining networks"
                    );
                }
            }
        }
    }

    if let Some((store, digest)) = secret_sync {
        let mut guard = digest.lock().await;
        if let Err(error) = store.push_if_changed(&state_dir, &mut guard).await {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            for slot in &initial_slots {
                slot.abort_pump();
                let _ = slot.node.shutdown().await;
            }
            return Err(error);
        }
    }

    // The address is read once: the listener is not rebound when the config
    // file changes.
    let local_addr = options
        .local_proxy
        .or(initial_desired.local_proxy)
        .or(saved.local_proxy);
    let local_addr = if options.tun {
        access::fixed_proxy_address(local_addr)
    } else {
        local_addr
    };
    let local_v4 = match local_addr {
        Some(std::net::SocketAddr::V4(addr)) => Some(addr),
        _ => None,
    };
    let dns_shared_with_tun = options.tun && options.dns;
    // TUN mode needs nothing from the node but its names: every address it
    // hands out comes from the local block. When it cannot run, the daemon
    // stays up and the local proxy carries the applications.
    let exit = Arc::new(tun_bridge::exit::ExitSwitch::new(options.exit_node));
    let tun_settings = options.tun.then(|| tun_bridge::TunSettings {
        dns: tun_bridge::DnsSettings {
            enabled: options.dns,
            resolv_conf: options.dns_resolv_conf,
            listen: options.dns_listen,
            local_proxy: local_v4.filter(|_| dns_shared_with_tun),
        },
        system_stack: !options.tun_userspace,
        control_host: view::control_host(primary_state_dir.as_deref().unwrap_or(&state_dir)),
        exit: Arc::clone(&exit),
        state_dir: (!options.ephemeral).then(|| state_dir.clone()),
    });
    let (access, access_task) = match access::start_registry(
        &node,
        registry.clone(),
        tun_settings,
        local_addr,
        (!options.ephemeral).then(|| state_dir.clone()),
        Arc::clone(&bus),
        options.json,
    )
    .await
    {
        Ok(started) => started,
        Err(error) => {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            for slot in &initial_slots {
                slot.abort_pump();
                let _ = slot.node.shutdown().await;
            }
            return Err(error);
        }
    };
    if require_tun {
        if let Some(error) = tun_not_started(&access.view()) {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            access_task.stop().await;
            for slot in &initial_slots {
                slot.abort_pump();
                let _ = slot.node.shutdown().await;
            }
            return Err(error);
        }
    }

    // Free heap memory goes back to the system when traffic stops, so a daemon
    // that just moved a large transfer does not stay that big.
    tokio::spawn(crate::sys::malloc::release_when_idle());

    let state = DaemonState {
        inner: Arc::new(StateInner {
            slots: RwLock::new(initial_slots),
            registry,
            state_dir: state_dir.clone(),
            socket_address,
            started_unix,
            egress_proxy: options.ephemeral
                && status_publisher.is_some()
                && !options.forward_bind.is_loopback(),
            bus,
            access,
            exit,
            persist: !options.ephemeral,
            forward_bind: options.forward_bind,
            declared: Mutex::new(declared),
            restart: Mutex::new(None),
            setting_error: Mutex::new(failed_change),
        }),
        shutdown: shutdown_tx.clone(),
    };

    if !initial_desired.is_empty() {
        if let Err(error) = state.reconcile_declarative(&initial_desired, true).await {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            access_task.stop().await;
            state.shutdown_all_slots().await;
            return Err(error);
        }
        if let Some((store, digest)) = secret_sync {
            let mut guard = digest.lock().await;
            if let Err(error) = store.push_if_changed(&state_dir, &mut guard).await {
                tracing::warn!(error = %error.message, "could not mirror updated node config to Kubernetes Secret");
            }
        }
    }

    if !options.ephemeral {
        for slot in state.all_slots() {
            if let Err(error) = state.restore_proxy_for(&slot).await {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                access_task.stop().await;
                state.shutdown_all_slots().await;
                return Err(error);
            }
            let declared_for_slot = if Arc::ptr_eq(&slot, &primary_slot) {
                &initial_desired
            } else {
                &DeclarativeConfig::default()
            };
            if let Err(error) = state.restore_saved_for(&slot, declared_for_slot).await {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                access_task.stop().await;
                state.shutdown_all_slots().await;
                return Err(error);
            }
        }
    }

    let _ = phase_tx.send(HandlerPhase::Running(state.clone()));
    print_started(&state, options.json);
    let saved_forwards = spawn_saved_forwards(state.clone(), shutdown_rx.clone());

    let config_watcher = if options.config_file.is_some() || !initial_desired.forwards.is_empty() {
        Some(spawn_config_reconciler(
            state.clone(),
            options.config_file.clone(),
            options.static_config.clone(),
            initial_file_hash,
            initial_desired,
            shutdown_rx.clone(),
        ))
    } else {
        None
    };

    let secret_watcher = secret_sync.map(|(store, digest)| {
        spawn_secret_sync(
            store.clone(),
            state_dir.clone(),
            Arc::clone(digest),
            shutdown_rx.clone(),
        )
    });

    let status_watcher = status_publisher
        .map(|publisher| spawn_status_sync(publisher, node.clone(), shutdown_rx.clone()));

    let mut removed_reason: Option<ErrorObject> = None;
    let waiting = wait_shutdown(shutdown_rx);
    let stop = async {
        tokio::select! {
            _ = crate::sys::signal::shutdown() => {}
            _ = waiting => {}
            Ok(error) = &mut removed_rx => {
                removed_reason = Some(error);
            }
        }
    };
    until_stopped(stop, serve, &shutdown_tx).await;
    saved_forwards.abort();
    if let Some(task) = config_watcher {
        task.abort();
    }
    if let Some(task) = secret_watcher {
        task.abort();
    }
    if let Some(task) = status_watcher {
        task.abort();
    }
    access_task.stop().await;
    state.shutdown_all_slots().await;
    if let Some(error) = &removed_reason {
        if !options.ephemeral {
            let clear_dir = primary_state_dir.as_deref().unwrap_or(&state_dir);
            let _ = latchet_core::state::clear_identity_if_matches(
                &StateLocation::directory(clear_dir.to_path_buf()),
                node.node_id(),
            );
            crate::sys::state_dir::record_removal(&state_dir, removal_message(error));
        }
        print_removed(error, &state_dir, options.json);
    }
    if let Some((store, digest)) = secret_sync {
        let mut guard = digest.lock().await;
        if let Err(error) = store.push_if_changed(&state_dir, &mut guard).await {
            tracing::warn!(error = %error.message, "final Kubernetes Secret state flush failed");
        }
    }
    let restart = if removed_reason.is_some() {
        None
    } else {
        state.inner.restart.lock().expect("restart").take()
    };
    print_stopped(options.json);
    Ok(match restart {
        Some(restart) => SessionEnd::Restart(restart),
        None => SessionEnd::Stopped,
    })
}

/// Waits for a stop request or for the control socket task to end, then stops
/// the socket task and waits for it.
///
/// A `latchet down` makes both ready at once; the task must not be awaited
/// again after the select already saw it finish, or the daemon panics before it
/// removes the TUN device's routes and resolver settings.
async fn until_stopped(
    stop: impl Future<Output = ()>,
    mut serve: JoinHandle<()>,
    shutdown_tx: &watch::Sender<bool>,
) {
    tokio::pin!(stop);
    let finished = tokio::select! {
        _ = &mut stop => false,
        _ = &mut serve => true,
    };
    let _ = shutdown_tx.send(true);
    if !finished {
        let _ = serve.await;
    }
}

async fn stop_before_ready(
    phase_tx: &watch::Sender<HandlerPhase<DaemonState>>,
    shutdown_tx: &watch::Sender<bool>,
    serve: JoinHandle<()>,
) {
    let _ = phase_tx.send(HandlerPhase::Stopped);
    let _ = shutdown_tx.send(true);
    let _ = serve.await;
}

/// Points a first start with no key at `latchet login` or a join key, and
/// says why when the node was removed.
fn missing_key_hint(error: ErrorObject, had_key: bool, state_dir: &Path) -> ErrorObject {
    if had_key || error.code != ErrorCode::JoinSecretRequired {
        return error;
    }
    if let Some(removal) = crate::sys::state_dir::removal_reason(state_dir) {
        return ErrorObject::new(error.code, format!("{removal} It needs to join again."))
            .with_hint(crate::sys::state_dir::rejoin_hint(
                crate::sys::state_dir::install_scope(state_dir),
                state_dir,
            ));
    }
    error.with_hint(
        "Run latchet login to sign in with your account, or pass a join key with LATCHET_JOIN, --join, or latchet up --join-file <path>.",
    )
}

enum JoinResolution {
    Token(Option<String>),
    Shutdown,
}

fn read_immediate_join_token(
    direct: Option<&str>,
    join_file: Option<&Path>,
    state_dir: &Path,
) -> Option<Option<String>> {
    if let Some(token) = direct {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(Some(trimmed.to_owned()));
        }
    }
    if state_dir.join("state.json").exists() {
        return Some(None);
    }
    let Some(path) = join_file else {
        return Some(None);
    };
    if let Ok(raw) = std::fs::read_to_string(path) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(Some(trimmed.to_owned()));
        }
    }
    None
}

fn is_kubernetes_join_wait(state_secret: bool, kubernetes_service_host: Option<&str>) -> bool {
    state_secret || kubernetes_service_host.is_some_and(|host| !host.trim().is_empty())
}

/// What to print while the daemon waits for the join key file. `unreadable` is
/// why the file could not be read, when it is there but cannot be.
fn waiting_for_join_lines(
    path: &Path,
    in_kubernetes: bool,
    pod_namespace: Option<&str>,
    unreadable: Option<&std::io::Error>,
) -> Vec<String> {
    if let Some(error) = unreadable {
        return vec![format!(
            "latchet: cannot read the join key file {}: {error}. Next: make it readable by the user Latchet runs as.",
            path.display(),
        )];
    }
    if in_kubernetes {
        let namespace = pod_namespace
            .filter(|ns| !ns.is_empty())
            .unwrap_or("latchet");
        return vec![
            format!(
                "latchet: no join key yet. Create the Secret: printf '%s' \"$LATCHET_JOIN\" | kubectl -n {namespace} create secret generic latchet-join --from-file=LATCHET_JOIN=/dev/stdin",
            ),
            String::from("latchet: this pod picks the key up by itself within a minute or two."),
        ];
    }
    vec![format!(
        "latchet: no join key yet (waiting for {}). Next: write a join key to that file. To sign in with a browser instead, run latchet down, then latchet login.",
        path.display(),
    )]
}

async fn wait_for_join_file(
    path: &Path,
    in_kubernetes: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinResolution {
    let mut last_logged: Option<Instant> = None;
    loop {
        let unreadable = match std::fs::read_to_string(path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return JoinResolution::Token(Some(trimmed.to_owned()));
                }
                None
            }
            Err(error) => (error.kind() != std::io::ErrorKind::NotFound).then_some(error),
        };
        let should_log = last_logged
            .map(|when| when.elapsed() >= JOIN_FILE_LOG_INTERVAL)
            .unwrap_or(true);
        if should_log {
            for line in waiting_for_join_lines(
                path,
                in_kubernetes,
                std::env::var("POD_NAMESPACE").ok().as_deref(),
                unreadable.as_ref(),
            ) {
                eprintln!("{line}");
            }
            last_logged = Some(Instant::now());
        }
        tokio::select! {
            _ = crate::sys::signal::shutdown() => return JoinResolution::Shutdown,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return JoinResolution::Shutdown;
                }
            }
            _ = tokio::time::sleep(JOIN_FILE_POLL_INTERVAL) => {}
        }
    }
}

/// How often the daemon repeats the "control plane unreachable" notice.
const CONTROL_WAIT_NOTICE_INTERVAL: Duration = Duration::from_secs(60);

/// The pause before probe number `attempt` (counted from 0): 2 s, 4 s, then 8 s
/// at most, so a control plane that comes up is found within seconds without
/// hammering one that stays down.
fn control_wait_delay(attempt: u32) -> Duration {
    Duration::from_secs(2u64 << attempt.min(2))
}

/// Probes the control plane until it accepts a connection. Returns `false`
/// when a shutdown request arrived first.
///
/// The first failure and then one per [CONTROL_WAIT_NOTICE_INTERVAL] are
/// reported: two lines on stderr, or with `json` one `waiting` event on stdout
/// carrying the error object, so a program reading the events keeps the error
/// code and hint.
async fn wait_for_control_plane(
    endpoints: &[latchet_proto::identity::ControlEndpoint],
    json: bool,
    waiting: &WaitingStatus,
    mut shutdown_rx: watch::Receiver<bool>,
) -> bool {
    let mut last_notice: Option<Instant> = None;
    let mut attempt = 0u32;
    loop {
        // The probe is inside the select too: a stop request that arrives
        // during a probe must not be lost between two waits.
        let error = tokio::select! {
            _ = crate::sys::signal::shutdown() => return false,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return false;
                }
                continue;
            }
            probed = crate::cli::probe_first_join(endpoints) => match probed {
                Ok(()) => {
                    waiting.set_last_error(None);
                    return true;
                }
                Err(error) => error,
            },
        };
        waiting.set_last_error(Some(error.clone()));
        if last_notice.is_none_or(|when| when.elapsed() >= CONTROL_WAIT_NOTICE_INTERVAL) {
            print_waiting(&error, json);
            last_notice = Some(Instant::now());
        }
        let delay = control_wait_delay(attempt);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = crate::sys::signal::shutdown() => return false,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return false;
                }
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

fn print_waiting(error: &ErrorObject, json_output: bool) {
    if json_output {
        println!(
            "{}",
            json!({ "event": "waiting", "phase": "waiting", "error": error })
        );
        return;
    }
    eprintln!("latchet: {} Still trying.", error.message);
    eprintln!("latchet: {}", error.hint);
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let d = digest(&SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn proto_of(text: &str) -> Proto {
    if text == "udp" {
        Proto::Udp
    } else {
        Proto::Tcp
    }
}

/// The declared-forward key that names the same local endpoint as a saved one.
fn forward_key_of(view: &ForwardView) -> Option<ForwardKey> {
    if view.unix {
        return Some(ForwardKey::Unix(PathBuf::from(&view.local)));
    }
    let port = view.local.rsplit_once(':')?.1.parse().ok()?;
    Some(if view.udp {
        ForwardKey::Udp(port)
    } else {
        ForwardKey::Tcp(port)
    })
}

/// The arguments of `latchet forward del` that name a saved forward.
fn forward_hint_target(view: &ForwardView) -> String {
    if view.unix {
        return format!("--unix {}", view.local);
    }
    let port = view.local.rsplit_once(':').map_or("", |(_, port)| port);
    if view.udp {
        format!("{port} --udp")
    } else {
        port.to_owned()
    }
}

/// Tries the saved forwards that are not up yet once a second.
///
/// A forward needs its peer in the network map, which may arrive after the
/// daemon starts; the task ends when none is waiting any more.
fn spawn_saved_forwards(
    state: DaemonState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CONFIG_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = interval.tick() => {
                    let mut any_waiting = false;
                    for slot in state.all_slots() {
                        let waiting: Vec<ForwardView> = {
                            let publications = slot.publications.lock().expect("publications");
                            let running = publications.forward_views();
                            publications
                                .saved()
                                .forward
                                .iter()
                                .filter(|view| {
                                    !running.iter().any(|v| {
                                        v.local == view.local && v.udp == view.udp && v.unix == view.unix
                                    })
                                })
                                .cloned()
                                .collect()
                        };
                        if !waiting.is_empty() {
                            any_waiting = true;
                            for view in &waiting {
                                let _ = state.restore_forward_for(&slot, view).await;
                            }
                        }
                    }
                    if !any_waiting {
                        return;
                    }
                }
            }
        }
    })
}

fn spawn_config_reconciler(
    state: DaemonState,
    config_file: Option<PathBuf>,
    static_config: DeclarativeConfig,
    mut last_hash: Option<[u8; 32]>,
    mut current_desired: DeclarativeConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CONFIG_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let mut config_changed = false;
                    if let Some(path) = &config_file {
                        match std::fs::read(path) {
                            Ok(bytes) => {
                                let hash = sha256_bytes(&bytes);
                                if last_hash != Some(hash) {
                                    match std::str::from_utf8(&bytes)
                                        .map_err(|e| ErrorObject::new(ErrorCode::InvalidArgument, format!("{}: {e}", path.display())))
                                        .and_then(|text| config::parse_config_text(&path.display().to_string(), text))
                                        .and_then(|file_cfg| DeclarativeConfig::merge(&static_config, &file_cfg))
                                    {
                                        Ok(next) => {
                                            last_hash = Some(hash);
                                            current_desired = next;
                                            config_changed = true;
                                        }
                                        Err(error) => {
                                            // Keep active publications untouched on a malformed live edit.
                                            tracing::warn!(error = %error.message, "ignoring invalid declarative config reload");
                                        }
                                    }
                                }
                            }
                            Err(error) => {
                                tracing::warn!(path = %path.display(), %error, "could not read declarative config file");
                            }
                        }
                    }
                    let has_pending_forwards = state.primary_slot().ok().is_some_and(|slot| {
                        let pubs = slot.publications.lock().expect("publications");
                        current_desired
                            .forwards
                            .iter()
                            .any(|spec| !pubs.has_declarative_forward(spec))
                    });
                    if config_changed || has_pending_forwards {
                        if let Err(error) = state.reconcile_declarative(&current_desired, false).await {
                            tracing::warn!(error = %error.message, "declarative config reconciliation reported an error");
                        } else if config_changed {
                            tracing::info!(
                                exposed = current_desired.exposes.len(),
                                forwarded = current_desired.forwards.len(),
                                "reloaded declarative node configuration"
                            );
                        }
                    }
                }
            }
        }
    })
}

fn spawn_secret_sync(
    store: K8sSecretStore,
    state_dir: PathBuf,
    digest: Arc<tokio::sync::Mutex<StateDigest>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(SECRET_SYNC_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let mut guard = digest.lock().await;
                    if let Err(error) = store.push_if_changed(&state_dir, &mut guard).await {
                        tracing::warn!(error = %error.message, "could not sync node state to Kubernetes Secret");
                    }
                }
            }
        }
    })
}

fn node_status_snapshot(node: &Node) -> Option<NodeStatusSnapshot> {
    let map = node.netmap()?;
    let name = map.self_node.name.as_str().to_owned();
    let suffix = map.network.suffix.clone();
    let fqdn = format!("{name}.{suffix}");
    let online = node.status().state.is_registered();
    Some(NodeStatusSnapshot {
        name,
        suffix,
        fqdn,
        ip6: map.self_node.ip6.to_string(),
        node_id: map.self_node.key.to_string(),
        online,
    })
}

fn spawn_status_sync(
    publisher: K8sStatusPublisher,
    node: Node,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = None;
        let mut interval = tokio::time::interval(SECRET_SYNC_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if let Some(snapshot) = node_status_snapshot(&node) {
                        if let Err(error) = publisher.publish_if_changed(&snapshot, &mut last).await {
                            tracing::warn!(error = %error.message, "could not update Kubernetes status ConfigMap");
                        }
                    }
                }
            }
        }
    })
}

#[derive(Clone)]
struct WaitingStatus {
    state_dir: PathBuf,
    socket_address: String,
    started_unix: u64,
    shutdown: watch::Sender<bool>,
    last_error: Arc<Mutex<Option<ErrorObject>>>,
    control_endpoint: Arc<Mutex<Option<String>>>,
    server_key: Arc<Mutex<Option<String>>>,
}

impl WaitingStatus {
    fn new(
        state_dir: PathBuf,
        socket_address: String,
        started_unix: u64,
        shutdown: watch::Sender<bool>,
    ) -> Self {
        Self {
            state_dir,
            socket_address,
            started_unix,
            shutdown,
            last_error: Arc::new(Mutex::new(None)),
            control_endpoint: Arc::new(Mutex::new(None)),
            server_key: Arc::new(Mutex::new(None)),
        }
    }

    fn set_last_error(&self, error: Option<ErrorObject>) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = error;
        }
    }

    fn set_control_target(&self, endpoint: Option<String>, server_key: Option<String>) {
        if let Ok(mut guard) = self.control_endpoint.lock() {
            *guard = endpoint;
        }
        if let Ok(mut guard) = self.server_key.lock() {
            *guard = server_key;
        }
    }

    fn status(&self, control_state: &str) -> StatusView {
        let last_error = self.last_error.lock().ok().and_then(|guard| guard.clone());
        let code = last_error.as_ref().map(|e| e.code.as_str().to_owned());
        StatusView {
            replicas: Default::default(),
            version: naming::PRODUCT_VERSION.to_owned(),
            commit: (!naming::BUILD_COMMIT.is_empty()).then(|| naming::BUILD_COMMIT.to_owned()),
            node: String::new(),
            name: None,
            ip6: None,
            network: None,
            control: ControlView {
                state: control_state.to_owned(),
                attempt: None,
                delay_ms: None,
                code,
                error: last_error,
            },
            control_kx: None,
            notice: None,
            update_available: None,
            ready: false,
            map_version: 0,
            peers: 0,
            shared_peers: 0,
            published: 0,
            all_tcp: false,
            state_dir: self.state_dir.display().to_string(),
            socket: self.socket_address.clone(),
            started_unix: self.started_unix,
            router: false,
            routes_waiting: Vec::new(),
            tun: None,
            access: Default::default(),
            saved: Default::default(),
            settings: None,
            peer_relay: None,
            exit_node: None,
            networks: Vec::new(),
            route_conflicts: Vec::new(),
            name_conflicts: Vec::new(),
        }
    }

    fn status_view(&self, control_state: &str) -> Result<Value, ErrorObject> {
        value(self.status(control_state))
    }

    fn doctor_snapshot(&self, control_state: &str) -> Result<Value, ErrorObject> {
        let (outbound_proxy, outbound_proxy_has_auth, outbound_no_proxy) =
            view::daemon_outbound_proxy();
        let control_endpoint = self
            .control_endpoint
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let server_key = self.server_key.lock().ok().and_then(|guard| guard.clone());
        value(crate::daemon::view::DoctorSnapshot {
            status: self.status(control_state),
            self_node: None,
            relays: Vec::new(),
            peers: Vec::new(),
            expose: Vec::new(),
            forward: Vec::new(),
            proxy: None,
            routes: Vec::new(),
            router: false,
            routes_in: Vec::new(),
            icmp_support: None,
            tun_check: None,
            names: Vec::new(),
            bypass_mark: latchet_core::egress::bypass_mark(),
            outbound_proxy,
            outbound_proxy_has_auth,
            outbound_no_proxy,
            control_endpoint,
            server_key,
        })
    }

    fn stop(&self) -> Result<Value, ErrorObject> {
        let _ = self.shutdown.send(true);
        value(json!({ "stopped": true, "logged_out": false }))
    }
}

#[derive(Clone)]
enum HandlerPhase<H: Clone = DaemonState> {
    Waiting(WaitingStatus),
    Starting(WaitingStatus),
    Running(H),
    Stopped,
}

struct SwitchableHandler<H: Clone = DaemonState> {
    phase: watch::Receiver<HandlerPhase<H>>,
}

impl<H: Handler + Clone> Handler for SwitchableHandler<H> {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        let mut rx = self.phase.clone();
        Box::pin(async move {
            loop {
                let current = rx.borrow_and_update().clone();
                match current {
                    HandlerPhase::Running(state) => return state.handle(method, params).await,
                    HandlerPhase::Stopped => {
                        return Err(ErrorObject::from_code(ErrorCode::NotRunning))
                    }
                    HandlerPhase::Waiting(waiting) => {
                        match method {
                            Method::Status => return waiting.status_view("waiting"),
                            Method::Doctor => return waiting.doctor_snapshot("waiting"),
                            Method::Events => {
                                return value(EventsView {
                                    events: Vec::new(),
                                    last_seq: 0,
                                })
                            }
                            Method::LocalProxy => return value(LocalProxyView::default()),
                            Method::Down => return waiting.stop(),
                            _ => return Err(ErrorObject::new(
                                ErrorCode::ControlUnavailable,
                                "The daemon is waiting for a join key before starting the node.",
                            )
                            .with_hint(
                                "Provide the join key or wait for the Secret to be mounted.",
                            )),
                        }
                    }
                    HandlerPhase::Starting(waiting) => match method {
                        Method::Status => return waiting.status_view("connecting"),
                        Method::Doctor => return waiting.doctor_snapshot("connecting"),
                        Method::Events => {
                            return value(EventsView {
                                events: Vec::new(),
                                last_seq: 0,
                            })
                        }
                        Method::LocalProxy => return value(LocalProxyView::default()),
                        Method::DialCheck => {
                            return Err(ErrorObject::new(
                                ErrorCode::ControlUnavailable,
                                "The daemon is still connecting to the control plane.",
                            )
                            .with_hint(
                                "Wait for the control check to pass, inspect the daemon log, and retry.",
                            ));
                        }
                        Method::Down => return waiting.stop(),
                        _ => {
                            // Keep operational calls waiting while Node::start initializes
                            // DaemonState so callers polling daemon.sock never race registration.
                            if rx.changed().await.is_err() {
                                return Err(ErrorObject::from_code(ErrorCode::NotRunning));
                            }
                        }
                    },
                }
            }
        })
    }
}

/// A UDP service is addressed by IP: a datagram flow keeps one socket to one
/// address, so a name would be resolved once and the point of resolving it per
/// connection would be lost.
fn udp_target(target: LocalTarget) -> Result<std::net::SocketAddr, ErrorObject> {
    match target {
        LocalTarget::Addr(addr) => Ok(addr),
        LocalTarget::Name(..) => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A UDP service must be given as an IP address, not a name.",
        )
        .with_hint("Write --target IP:PORT for a UDP port; a TCP port accepts a name.")),
    }
}

async fn wait_shutdown(mut shutdown: watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn bind_error(error: &std::io::Error) -> ErrorObject {
    match error.kind() {
        std::io::ErrorKind::AddrInUse => ErrorObject::from_code(ErrorCode::AlreadyRunning),
        std::io::ErrorKind::PermissionDenied => ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!("Permission denied creating the daemon socket: {error}."),
        )
        .with_hint("Check permissions on the state directory, or pass a writable --state-dir."),
        _ => ErrorObject::new(
            ErrorCode::IoError,
            format!("The daemon socket could not be created: {error}."),
        ),
    }
}

fn started_lines(status: &StatusView, state_dir: &Path) -> Vec<String> {
    let running = match &status.name {
        Some(name) => format!(
            "{} is running as {name} on {}; state in {}",
            latchet_proto::naming::PRODUCT_NAME,
            status.socket,
            state_dir.display()
        ),
        None => format!(
            "{} is running on {}; state in {}",
            latchet_proto::naming::PRODUCT_NAME,
            status.socket,
            state_dir.display()
        ),
    };
    let detail = match &status.network {
        Some(network) => format!("Connected to network {} ({}).", network.suffix, network.id),
        None => String::from(
            "Not joined to any network yet. Next: run latchet login, or pass a join key with latchet up --join-file <path>.",
        ),
    };
    vec![running, detail]
}

fn print_started(state: &DaemonState, json_output: bool) {
    let status = state.status();
    if json_output {
        match serde_json::to_string(&json!({ "event": "started", "status": status })) {
            Ok(line) => println!("{line}"),
            Err(_) => println!("{{\"event\":\"started\"}}"),
        }
        return;
    }
    for line in started_lines(&status, &state.inner.state_dir) {
        println!("{line}");
    }
    if let Some(notice) = &status.notice {
        eprintln!("{}: notice: {notice}", latchet_proto::naming::BINARY_NAME);
    }
}

fn print_stopped(json_output: bool) {
    if json_output {
        println!("{{\"event\":\"stopped\"}}");
        return;
    }
    println!("{} stopped", latchet_proto::naming::PRODUCT_NAME);
}

fn is_replaced_error(error: &ErrorObject) -> bool {
    error.code == ErrorCode::NodeRemoved
        && (error.message.to_ascii_lowercase().contains("replaced")
            || error
                .hint
                .to_ascii_lowercase()
                .contains("rejoined with a new identity"))
}

fn is_network_deleted_error(error: &ErrorObject) -> Option<&str> {
    let msg_lc = error.message.to_ascii_lowercase();
    if msg_lc.contains("network") && msg_lc.contains("deleted") {
        return Some(error.message.as_str());
    }
    let hint_lc = error.hint.to_ascii_lowercase();
    if hint_lc.contains("network") && hint_lc.contains("deleted") {
        return Some(error.hint.as_str());
    }
    None
}

/// What ended this node's membership, as one sentence.
fn removal_message(error: &ErrorObject) -> &str {
    if is_replaced_error(error) {
        "This machine rejoined with a new identity."
    } else if error.code == ErrorCode::NodeExpired {
        "This node's membership expired."
    } else if let Some(deleted) = is_network_deleted_error(error) {
        deleted
    } else {
        "An administrator removed this node from the network."
    }
}

fn print_removed(error: &ErrorObject, state_dir: &Path, json_output: bool) {
    let rejoin = crate::sys::state_dir::rejoin_hint(
        crate::sys::state_dir::install_scope(state_dir),
        state_dir,
    );
    let rejoin = rejoin.as_str();
    let (reason, message, hint) = if is_replaced_error(error) {
        (
            "replaced",
            "This machine rejoined with a new identity; exiting old daemon.",
            "Use the new node on this machine.",
        )
    } else if error.code == ErrorCode::NodeExpired {
        ("expired", removal_message(error), rejoin)
    } else if let Some(deleted_msg) = is_network_deleted_error(error) {
        (
            "removed",
            deleted_msg,
            "Ask the administrator which network to join.",
        )
    } else {
        ("removed", removal_message(error), rejoin)
    };
    if json_output {
        println!(
            "{}",
            json!({
                "event": "removed",
                "reason": reason,
                "hint": hint,
                "code": error.code.as_str(),
                "message": message,
            })
        );
        return;
    }
    eprintln!("{}: {message} {hint}", latchet_proto::naming::BINARY_NAME);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn peer_name(node: &Node, peer: latchet_proto::identity::NodeId) -> Option<String> {
    node.netmap().and_then(|map| {
        map.peers
            .iter()
            .find(|entry| entry.key == peer)
            .map(|entry| entry.name.as_str().to_owned())
    })
}

/// A bounded buffer of the connection events the daemon has seen.
#[derive(Default)]
pub struct EventBus {
    buffer: Mutex<EventBuffer>,
}

#[derive(Default)]
struct EventBuffer {
    items: VecDeque<EventView>,
    next_seq: u64,
}

impl EventBus {
    fn push(&self, mut event: EventView) {
        let mut buffer = self.buffer.lock().expect("event buffer");
        buffer.next_seq += 1;
        event.seq = buffer.next_seq;
        buffer.items.push_back(event);
        while buffer.items.len() > EVENT_BUFFER {
            buffer.items.pop_front();
        }
    }

    /// Returns the events after `after`, or the most recent ones when it is 0.
    fn query(&self, after: u64, limit: usize) -> EventsView {
        let buffer = self.buffer.lock().expect("event buffer");
        let limit = limit.clamp(1, EVENT_MAX);
        let events: Vec<EventView> = if after == 0 {
            let skip = buffer.items.len().saturating_sub(limit);
            buffer.items.iter().skip(skip).cloned().collect()
        } else {
            buffer
                .items
                .iter()
                .filter(|event| event.seq > after)
                .take(limit)
                .cloned()
                .collect()
        };
        EventsView {
            events,
            last_seq: buffer.next_seq,
        }
    }
}

fn spawn_event_pump(
    node: &Node,
    bus: Arc<EventBus>,
    mut removed_tx: Option<oneshot::Sender<ErrorObject>>,
) -> JoinHandle<()> {
    let node = node.clone();
    tokio::spawn(async move {
        let mut events = node.events();
        // Catch a terminal removal that arrived before the broadcast receiver subscribed.
        if let ConnectionState::Failed(error) = node.status().state {
            if matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired) {
                if let Some(tx) = removed_tx.take() {
                    let _ = tx.send(error);
                }
                return;
            }
        }
        while let Some(item) = events.recv_or_lag().await {
            let event = match item {
                Ok(event) => event,
                Err(_skipped) => {
                    if let ConnectionState::Failed(error) = node.status().state {
                        if matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired) {
                            if let Some(tx) = removed_tx.take() {
                                let _ = tx.send(error);
                            }
                            return;
                        }
                    }
                    continue;
                }
            };
            match event {
                NodeEvent::Control(ConnectionState::Failed(error))
                    if matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired) =>
                {
                    if let Some(tx) = removed_tx.take() {
                        let _ = tx.send(error);
                    }
                    return;
                }
                NodeEvent::Connection(connection) => bus.push(EventView {
                    seq: 0,
                    ts: connection.ts,
                    kind: String::from("connection"),
                    node: Some(connection.peer.to_hex()),
                    name: peer_name(&node, connection.peer),
                    proto: connection.proto.as_str().to_owned(),
                    port: Some(connection.port),
                    result: event_result(connection.result).to_owned(),
                    direction: Some(direction_text(connection.dir).to_owned()),
                    ingress: None,
                    source: None,
                    message: None,
                }),
                NodeEvent::UdpDrop {
                    reason,
                    peer,
                    port,
                    ts,
                } => bus.push(EventView {
                    seq: 0,
                    ts,
                    kind: String::from("udp_drop"),
                    node: peer.map(|id| id.to_hex()),
                    name: peer.and_then(|id| peer_name(&node, id)),
                    proto: String::from("udp"),
                    port,
                    result: reason.as_str().to_owned(),
                    direction: None,
                    ingress: None,
                    source: None,
                    message: None,
                }),
                NodeEvent::Ingress(ingress) => bus.push(EventView {
                    seq: 0,
                    ts: ingress.ts,
                    kind: String::from("ingress"),
                    node: Some(ingress.target.to_hex()),
                    name: peer_name(&node, ingress.target),
                    proto: String::from("tcp"),
                    port: Some(ingress.port),
                    result: ingress.result.as_str().to_owned(),
                    direction: None,
                    ingress: Some(ingress.ingress),
                    source: Some(ingress.source.to_string()),
                    message: None,
                }),
                NodeEvent::AccessRequestUpdate(update) => bus.push(EventView {
                    seq: 0,
                    ts: update.decided_at.unwrap_or(update.expires_at),
                    kind: String::from("access_request"),
                    node: None,
                    name: Some(update.target.clone()),
                    proto: update.proto.as_str().to_owned(),
                    port: Some(update.port),
                    result: update.status.as_str().to_owned(),
                    direction: None,
                    ingress: None,
                    source: None,
                    message: Some(match &update.note {
                        Some(note) => format!("{} ({note})", update.id),
                        None => update.id.clone(),
                    }),
                }),
                _ => {}
            }
        }
    })
}

fn event_result(result: latchet_proto::control::EventResult) -> &'static str {
    use latchet_proto::control::EventResult;
    match result {
        EventResult::Allowed => "allowed",
        EventResult::Denied => "denied",
        EventResult::NotPublished => "not_published",
    }
}

/// The daemon's shared state.
#[derive(Clone)]
pub struct DaemonState {
    inner: Arc<StateInner>,
    shutdown: watch::Sender<bool>,
}

/// One isolated network slot managed by the daemon.
struct NetworkSlot {
    /// Directory name under `<state_dir>/networks/` (e.g. `"default"`, `"net-2"`).
    dir: String,
    /// UNIX seconds when this network was joined.
    joined_at: u64,
    /// Per-network state directory (`<state_dir>/networks/<dir>`), or `None` when ephemeral.
    state_dir: Option<PathBuf>,
    /// Running node for this network.
    node: Node,
    /// Peer-relay host for this node.
    peer_relay_host: Arc<crate::peer_relay::DaemonPeerRelayHost>,
    /// Active and saved publications (exposes, forwards, proxy) isolated to this network.
    publications: Mutex<Publications>,
    /// Event pump task for this node.
    event_pump: Mutex<Option<JoinHandle<()>>>,
}

impl NetworkSlot {
    fn abort_pump(&self) {
        if let Some(handle) = self
            .event_pump
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }

    fn network_id(&self) -> Option<String> {
        self.node
            .netmap()
            .map(|m| m.network.id.to_string())
            .or_else(|| self.node.status().network.map(|n| n.id.to_string()))
    }

    fn suffix(&self) -> Option<String> {
        self.node
            .netmap()
            .map(|m| m.network.suffix.clone())
            .or_else(|| self.node.status().network.map(|n| n.suffix))
    }

    fn label(&self) -> String {
        self.suffix()
            .or_else(|| self.network_id())
            .unwrap_or_else(|| self.dir.clone())
    }
}

struct StateInner {
    /// Joined network slots in deterministic first-joined precedence order.
    slots: RwLock<Vec<Arc<NetworkSlot>>>,
    /// Live node registry shared with the single TUN bridge.
    registry: tun_bridge::NodeRegistry,
    state_dir: PathBuf,
    socket_address: String,
    started_unix: u64,
    egress_proxy: bool,
    bus: Arc<EventBus>,
    /// The TUN bridge or the local proxy, and how applications reach the
    /// network through them.
    access: Arc<access::Access>,
    /// Whether this machine's traffic goes through an exit node (at most one
    /// network at a time).
    exit: Arc<tun_bridge::exit::ExitSwitch>,
    /// Whether the node keeps state on disk, which is where the ports and
    /// forwards added by commands are saved.
    persist: bool,
    /// Bind address used by TCP and UDP forward listeners (defaults to 127.0.0.1).
    forward_bind: std::net::IpAddr,
    /// Settings the start command or the config file declares.
    declared: Mutex<Vec<String>>,
    /// Set when `latchet set` saved a change that needs a new start: the
    /// preferences from before it.
    restart: Mutex<Option<Restart>>,
    /// Why the last change could not be applied.
    setting_error: Mutex<Option<ErrorObject>>,
}

impl DaemonState {
    fn all_slots(&self) -> Vec<Arc<NetworkSlot>> {
        self.inner
            .slots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn primary_slot(&self) -> Result<Arc<NetworkSlot>, ErrorObject> {
        self.all_slots().into_iter().next().ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "This daemon is not joined to any network.",
            )
            .with_hint("Run latchet join <KEY> to join a network.")
        })
    }

    /// Resolves a target network slot by optional selector (network ID, suffix,
    /// slot directory name, or node name).
    ///
    /// When 2+ networks are joined and `require_explicit_when_multiple` is true,
    /// omitting `--network` is rejected so mutations never land on an unintended
    /// network.
    fn resolve_slot(
        &self,
        selector: Option<&str>,
        require_explicit_when_multiple: bool,
    ) -> Result<Arc<NetworkSlot>, ErrorObject> {
        let slots = self.all_slots();
        if slots.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::ControlUnavailable,
                "This daemon is not joined to any network.",
            )
            .with_hint("Run latchet join <KEY> to join a network."));
        }
        let Some(raw) = selector.map(str::trim).filter(|s| !s.is_empty()) else {
            if slots.len() == 1 || !require_explicit_when_multiple {
                return Ok(Arc::clone(&slots[0]));
            }
            let names: Vec<String> = slots.iter().map(|s| s.label()).collect();
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "This daemon is joined to {} networks ({}); pass --network <NAME> to choose one.",
                    slots.len(),
                    names.join(", ")
                ),
            )
            .with_hint("Run latchet networks to list joined networks, then re-run with --network <NAME>."));
        };
        let lower = raw.trim_end_matches('.').to_ascii_lowercase();
        let matches: Vec<Arc<NetworkSlot>> = slots
            .iter()
            .filter(|slot| {
                if slot.network_id().as_deref() == Some(raw) {
                    return true;
                }
                if slot
                    .suffix()
                    .is_some_and(|s| s.trim_end_matches('.').eq_ignore_ascii_case(&lower))
                {
                    return true;
                }
                if slot.dir.eq_ignore_ascii_case(&lower) {
                    return true;
                }
                slot.node
                    .status()
                    .name
                    .as_ref()
                    .is_some_and(|n| n.as_str().eq_ignore_ascii_case(&lower))
            })
            .cloned()
            .collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().unwrap()),
            0 => {
                let names: Vec<String> = slots.iter().map(|s| s.label()).collect();
                Err(ErrorObject::new(
                    ErrorCode::NotFound,
                    format!(
                        "No joined network matches {raw:?} (joined: {}).",
                        names.join(", ")
                    ),
                )
                .with_hint(
                    "Run latchet networks to see the network IDs, suffixes, and slot names.",
                ))
            }
            _ => {
                let labels: Vec<String> = matches
                    .iter()
                    .map(|s| {
                        format!(
                            "{} ({})",
                            s.label(),
                            s.network_id().unwrap_or_else(|| s.dir.clone())
                        )
                    })
                    .collect();
                Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{raw:?} matches more than one joined network: {}.",
                        labels.join(", ")
                    ),
                )
                .with_hint(
                    "Pass the full network suffix, slot name, or network ID with --network.",
                ))
            }
        }
    }

    fn slot_view(&self, slot: &NetworkSlot) -> NetworkSlotView {
        let status = slot.node.status();
        let published = slot
            .publications
            .lock()
            .expect("publications")
            .published_ports()
            .len();
        let net_id = slot.network_id();
        let exit_bound = self.inner.exit.wanted()
            && match self.inner.exit.wanted_network() {
                Some(bound) => net_id.as_deref() == Some(bound.as_str()),
                None => self
                    .primary_slot()
                    .ok()
                    .is_some_and(|p| p.node.node_id() == slot.node.node_id()),
            };
        NetworkSlotView {
            slot: slot.dir.clone(),
            id: net_id,
            suffix: slot.suffix(),
            node: slot.node.node_id().to_hex(),
            name: status.name.as_ref().map(|n| n.as_str().to_owned()),
            control: ControlView::from_state(&status.state),
            peers: status.peers.len(),
            published,
            joined_at: slot.joined_at,
            exit_node: exit_bound,
        }
    }

    fn route_conflicts(&self) -> Vec<RouteConflictView> {
        self.inner
            .registry
            .select_routes()
            .conflicts
            .into_iter()
            .map(|c| RouteConflictView {
                reason: c.reason(),
                cidr: c.cidr.to_string(),
                network_id: c.network_id,
                route_name: c.route_name,
                owner_network_id: c.winner_network_id,
                owner_cidr: c.winner_cidr.to_string(),
                owner_route_name: c.winner_network_label,
            })
            .collect()
    }

    fn name_conflicts(&self) -> Vec<NameConflictView> {
        self.inner
            .registry
            .name_conflicts()
            .into_iter()
            .map(|c| {
                let shadowed_fqdn = match c.kind {
                    latchet_tun::NameConflictKind::ShortName => {
                        format!("{}.{}", c.name, c.loser_network_label)
                    }
                    latchet_tun::NameConflictKind::CustomDomain => c.name.clone(),
                };
                NameConflictView {
                    name: c.name,
                    kind: match c.kind {
                        latchet_tun::NameConflictKind::ShortName => "short_name".to_owned(),
                        latchet_tun::NameConflictKind::CustomDomain => "custom_domain".to_owned(),
                    },
                    owner_network_id: c.winner_network_id,
                    shadowed_network_id: c.loser_network_id,
                    shadowed_fqdn,
                }
            })
            .collect()
    }

    fn networks_view(&self) -> NetworksView {
        let networks = self
            .all_slots()
            .iter()
            .map(|slot| self.slot_view(slot))
            .collect();
        NetworksView {
            networks,
            route_conflicts: self.route_conflicts(),
            name_conflicts: self.name_conflicts(),
        }
    }

    async fn shutdown_all_slots(&self) {
        let slots = self.all_slots();
        for slot in slots {
            slot.abort_pump();
            let _ = slot.node.shutdown().await;
        }
    }

    fn persist_manifest(&self) {
        if !self.inner.persist {
            return;
        }
        let entries: Vec<networks::NetworkEntry> = self
            .all_slots()
            .into_iter()
            .map(|slot| networks::NetworkEntry {
                dir: slot.dir.clone(),
                network_id: slot.network_id(),
                suffix: slot.suffix(),
                control: None,
                node_name: slot.node.status().name.map(|n| n.as_str().to_owned()),
                joined_at: slot.joined_at,
            })
            .collect();
        let manifest = networks::NetworkManifest {
            version: networks::MANIFEST_VERSION,
            networks: entries,
        };
        if let Err(error) = networks::save_manifest(&self.inner.state_dir, &manifest) {
            tracing::warn!(%error, "could not persist networks.json");
        }
    }

    async fn join_network(&self, params: JoinParams) -> Result<Value, ErrorObject> {
        let credential = JoinCredential::parse(params.join.trim()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidJoinToken,
                "The join key could not be read.",
            )
            .with_hint("Pass a valid join key from the control plane.")
        })?;
        let parsed_name = match &params.name {
            Some(name) => Some(NodeName::parse(name).map_err(|_| {
                ErrorObject::new(
                    ErrorCode::InvalidName,
                    format!("{name} is not a valid node name."),
                )
            })?),
            None => None,
        };

        let joined_at = unix_now();
        let (slot_dir_name, slot_state_dir, location) = if self.inner.persist {
            let manifest = networks::load_manifest(&self.inner.state_dir)
                .map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("Could not read networks.json: {error}."),
                    )
                })?
                .unwrap_or_default();
            let dir_name = networks::allocate_slot_dir(&manifest, params.name.as_deref());
            let dir_path = networks::slot_state_dir(&self.inner.state_dir, &dir_name);
            latchet_core::sys::create_private_dir(&dir_path).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "Could not create network state directory {}: {error}.",
                        dir_path.display()
                    ),
                )
            })?;
            (
                dir_name,
                Some(dir_path.clone()),
                StateLocation::directory(dir_path),
            )
        } else {
            let count = self.all_slots().len() + 1;
            (format!("net-{count}"), None, StateLocation::memory())
        };

        let mut config = NodeConfig::new(location)
            .with_daemon(true)
            .with_join(credential);
        if let Some(name) = parsed_name {
            config = config.with_name(name);
        }
        if let Some(hostname) = params.hostname {
            config = config.with_hostname(hostname);
        }
        if params.router {
            config = config.with_router(true);
        }
        config.data_plane_thread =
            std::env::var("LATCHET_DATA_PLANE_THREAD").ok().as_deref() == Some("1");

        let node = match Node::start(config).await {
            Ok(node) => node,
            Err(error) => {
                if let Some(dir) = &slot_state_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(error);
            }
        };

        // Prevent joining the exact same network twice in one daemon.
        if let Some(new_net_id) = node
            .netmap()
            .map(|m| m.network.id.to_string())
            .or_else(|| node.status().network.map(|n| n.id.to_string()))
        {
            if self
                .all_slots()
                .iter()
                .any(|existing| existing.network_id().as_deref() == Some(new_net_id.as_str()))
            {
                let _ = node.shutdown().await;
                if let Some(dir) = &slot_state_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("This daemon is already joined to network {new_net_id}."),
                )
                .with_hint("Run latchet networks to inspect joined networks."));
            }
        }

        let want_relay = self
            .saved_preferences()
            .map(|p| p.relay_enabled())
            .unwrap_or(true);
        let mut relay_host: Option<Arc<crate::peer_relay::DaemonPeerRelayHost>> = None;
        node.install_peer_relay_host_with(|local_id, seed| {
            let host = crate::peer_relay::DaemonPeerRelayHost::new(local_id, seed, want_relay);
            relay_host = Some(Arc::clone(&host));
            host
        });
        node.set_peer_relay_offer_host(want_relay);

        let pump = spawn_event_pump(&node, Arc::clone(&self.inner.bus), None);
        let slot = Arc::new(NetworkSlot {
            dir: slot_dir_name,
            joined_at,
            state_dir: slot_state_dir,
            node: node.clone(),
            peer_relay_host: relay_host.expect("daemon peer-relay host installed"),
            publications: Mutex::new(Publications::default()),
            event_pump: Mutex::new(Some(pump)),
        });

        {
            let mut guard = self.inner.slots.write().unwrap_or_else(|e| e.into_inner());
            guard.push(Arc::clone(&slot));
        }
        self.inner.registry.push(node);
        self.persist_manifest();

        value(self.slot_view(&slot))
    }

    async fn leave_network(&self, params: LeaveParams) -> Result<Value, ErrorObject> {
        let slot = self.resolve_slot(params.network.as_deref(), true)?;
        {
            let slots = self.inner.slots.read().unwrap_or_else(|e| e.into_inner());
            if slots.len() <= 1 {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Cannot leave the only joined network while the daemon is running.",
                )
                .with_hint(
                    "Run latchet down --logout to stop the daemon and leave this network.",
                ));
            }
        }

        let net_id = slot.network_id();
        let node_id = slot.node.node_id();

        // Remove from active slots first so no new RPCs target this slot.
        {
            let mut guard = self.inner.slots.write().unwrap_or_else(|e| e.into_inner());
            guard.retain(|s| s.node.node_id() != node_id);
        }

        // Clear exit switch if it was bound to this network.
        if let Some(id) = &net_id {
            let bridge_runs = self.inner.access.view().mode == "tun";
            self.inner.exit.clear_if_network(id, bridge_runs).await;
            if let Some(names) = self.inner.access.names() {
                names.remove_network(id);
            }
            latchet_core::routes::remove_network_isolation(id);
        }

        // Remove from shared TUN registry (triggers immediate DNS/hosts/routes update).
        self.inner.registry.remove_by_node_id(node_id);

        // Stop event pump and drop all per-network exposes/forwards/proxy.
        slot.abort_pump();
        {
            let mut pubs = slot.publications.lock().expect("publications");
            *pubs = Publications::default();
        }

        // Shut down or log out the node.
        let shutdown_res = if params.logout {
            slot.node.logout().await
        } else {
            slot.node.shutdown().await
        };

        // Remove persisted slot files/directory and update manifest.
        if self.inner.persist {
            if let Some(dir) = &slot.state_dir {
                if dir == &self.inner.state_dir {
                    networks::clear_root_slot_files(dir);
                } else {
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
            self.persist_manifest();
        }

        shutdown_res?;
        value(json!({
            "left": true,
            "slot": slot.dir,
            "network_id": net_id,
            "logged_out": params.logout,
        }))
    }

    fn status(&self) -> StatusView {
        match self.primary_slot() {
            Ok(slot) => self.status_for(&slot),
            Err(_) => StatusView {
                replicas: Default::default(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                commit: Some(latchet_proto::naming::BUILD_COMMIT.to_owned()),
                node: String::new(),
                name: None,
                ip6: None,
                network: None,
                control: ControlView::from_state(&ConnectionState::Stopped),
                control_kx: None,
                notice: None,
                update_available: None,
                ready: false,
                map_version: 0,
                peers: 0,
                shared_peers: 0,
                published: 0,
                all_tcp: false,
                state_dir: self.inner.state_dir.display().to_string(),
                socket: self.inner.socket_address.clone(),
                started_unix: self.inner.started_unix,
                router: false,
                routes_waiting: Vec::new(),
                tun: self.inner.access.tun_view(),
                access: self.inner.access.view(),
                saved: Default::default(),
                settings: None,
                peer_relay: None,
                exit_node: None,
                networks: Vec::new(),
                route_conflicts: Vec::new(),
                name_conflicts: Vec::new(),
            },
        }
    }

    fn status_for(&self, slot: &NetworkSlot) -> StatusView {
        let mut view = {
            let publications = slot.publications.lock().expect("publications");
            status_view(
                &slot.node,
                &self.inner.state_dir,
                &self.inner.socket_address,
                &publications,
                self.inner.access.tun_view().as_ref(),
                self.inner.started_unix,
            )
        };
        view.replicas = slot.node.chosen_replicas();
        view.access = self.inner.access.view();
        view.settings = self.settings_view_for(slot).ok();
        view.peer_relay = view::peer_relay_view(&slot.node, slot.node.peer_relay_offer_host());
        let slots = self.all_slots();
        if slots.len() > 1 {
            view.networks = slots.iter().map(|s| self.slot_view(s)).collect();
            view.route_conflicts = self.route_conflicts();
            view.name_conflicts = self.name_conflicts();
        }
        view
    }

    /// Reconciles active declarative publications and router consent to `desired`.
    ///
    /// Entries added via ad-hoc CLI commands are never removed. On startup
    /// (`strict_expose = true`), any expose bind error aborts startup; on live
    /// reloads, bind errors are logged while keeping unchanged publications up.
    async fn reconcile_declarative(
        &self,
        desired: &DeclarativeConfig,
        strict_expose: bool,
    ) -> Result<(), ErrorObject> {
        let slot = self.primary_slot()?;
        let removed_exposes = {
            let mut publications = slot.publications.lock().expect("publications");
            let e = publications.remove_stale_declarative_exposes(&desired.exposes);
            let _ = publications.remove_stale_declarative_forwards(&desired.forwards);
            if self.inner.egress_proxy {
                publications.required_forwards = desired.forwards.len();
            }
            e
        };
        if removed_exposes > 0 {
            // Let dropped expose handles finish unregistering before rebinding
            // the same overlay port with a new target.
            tokio::task::yield_now().await;
        }

        {
            let mut declared = self.inner.declared.lock().expect("declared settings");
            let was_declared = declared.iter().any(|name| name == "relay");
            declared.retain(|name| name != "router" && name != "relay");
            if let Some(router) = desired.router {
                declared.push("router".into());
                if slot.node.is_router() != router {
                    slot.node.set_router(router)?;
                }
            }
            let relay = match desired.relay {
                Some(on) => {
                    declared.push("relay".into());
                    Some(on)
                }
                None if was_declared => Some(self.saved_preferences()?.relay_enabled()),
                None => None,
            };
            if let Some(on) = relay {
                if slot.node.peer_relay_offer_host() != on {
                    slot.peer_relay_host.set_local_enabled(on);
                    slot.node.set_peer_relay_offer_host(on);
                }
            }
        }

        for spec in &desired.exposes {
            let already = {
                let publications = slot.publications.lock().expect("publications");
                publications.has_declarative_expose(spec)
            };
            if already {
                continue;
            }
            if let Err(error) = self.apply_declarative_expose(&slot, spec).await {
                if strict_expose {
                    return Err(error);
                }
                tracing::warn!(
                    proto = spec.proto.as_str(),
                    port = spec.overlay_port,
                    error = %error.message,
                    "could not apply declarative expose"
                );
            }
        }

        for spec in &desired.forwards {
            let already = {
                let publications = slot.publications.lock().expect("publications");
                publications.has_declarative_forward(spec)
            };
            if already {
                continue;
            }
            if let Err(error) = self.apply_declarative_forward(&slot, spec).await {
                tracing::warn!(
                    error = %error.message,
                    "declarative forward pending until target is reachable"
                );
            }
        }

        Ok(())
    }

    async fn apply_declarative_expose(
        &self,
        slot: &NetworkSlot,
        spec: &DeclarativeExpose,
    ) -> Result<(), ErrorObject> {
        match spec.proto {
            Proto::Tcp => {
                let local = latchet_core::services::parse_target(&spec.target, "local service")?;
                check_expose_target_isolated(&local)?;
                let handle = slot
                    .node
                    .expose_tcp_with_options(
                        spec.overlay_port,
                        spec.target.clone(),
                        ExposeOptions {
                            proxy_protocol: spec.proxy_protocol,
                        },
                    )
                    .await?;
                let mut publications = slot.publications.lock().expect("publications");
                publications.add_declarative_tcp_expose(
                    handle,
                    spec.overlay_port,
                    local,
                    spec.clone(),
                )
            }
            Proto::Udp => {
                let local = config::parse_udp_expose_target(&spec.target)?;
                check_expose_ip_isolated(local.ip())?;
                let listener = slot.node.bind_udp(spec.overlay_port).await?;
                let task = crate::daemon::publications::spawn_udp_forwarder(listener, local);
                let mut publications = slot.publications.lock().expect("publications");
                publications.add_declarative_udp_expose(
                    spec.overlay_port,
                    local,
                    task,
                    spec.clone(),
                )
            }
        }
    }

    async fn apply_declarative_forward(
        &self,
        slot: &NetworkSlot,
        spec: &DeclarativeForward,
    ) -> Result<(), ErrorObject> {
        let forward = match (&spec.key, &spec.target) {
            (ForwardKey::Tcp(local_port), ForwardTarget::Peer { node, port }) => {
                let listen = std::net::SocketAddr::new(self.inner.forward_bind, *local_port);
                let handle = slot
                    .node
                    .forward_tcp(listen.to_string(), Target::from(node.clone()), *port)
                    .await?;
                let local = handle.local_addr();
                Forwarded::tcp(handle, local, node.clone(), *port).with_declarative(spec.clone())
            }
            (ForwardKey::Udp(local_port), ForwardTarget::Peer { node, port }) => {
                let peer = slot.node.resolve(&Target::from(node.clone()))?;
                let local = std::net::SocketAddr::new(self.inner.forward_bind, *local_port);
                let socket = tokio::net::UdpSocket::bind(local).await.map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("Could not listen for UDP on {local}: {error}."),
                    )
                    .with_hint("Choose a free local UDP port.")
                })?;
                let view = ForwardView {
                    local: local.to_string(),
                    node: node.clone(),
                    port: *port,
                    via: None,
                    target: None,
                    unix: false,
                    udp: true,
                };
                Forwarded::udp(socket, slot.node.clone(), peer, &view)
                    .with_declarative(spec.clone())
            }
            (ForwardKey::Unix(path), ForwardTarget::Peer { node, port }) => {
                let handle = slot
                    .node
                    .forward_unix(path.clone(), Target::from(node.clone()), *port)
                    .await?;
                Forwarded::unix(handle, path.display().to_string(), node.clone(), *port)
                    .with_declarative(spec.clone())
            }
            (ForwardKey::Tcp(local_port), ForwardTarget::Via { router, host, port }) => {
                let listen = std::net::SocketAddr::new(self.inner.forward_bind, *local_port);
                let handle = slot
                    .node
                    .forward_tcp_via(
                        listen.to_string(),
                        Target::from(router.clone()),
                        host,
                        *port,
                    )
                    .await?;
                let local = handle.local_addr();
                Forwarded::via(handle, local, router.clone(), host.clone(), *port)
                    .with_declarative(spec.clone())
            }
            _ => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Unsupported declarative forward combination.",
                ));
            }
        };
        let mut publications = slot.publications.lock().expect("publications");
        publications.add_declarative_forward(forward)
    }
}

impl Handler for DaemonState {
    fn handle(&self, method: Method, params: Value) -> HandlerFuture {
        let state = self.clone();
        Box::pin(async move { state.execute(method, params).await })
    }
}

impl DaemonState {
    async fn execute(&self, method: Method, params: Value) -> Result<Value, ErrorObject> {
        match method {
            Method::Status => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                let mut status = self.status_for(&slot);
                status.exit_node = Some(self.exit_node_view_for(&slot).await);
                value(status)
            }
            Method::Stats => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                value(slot.node.stats())
            }
            Method::Peers => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                value(peer_views(&slot.node, self.inner.access.names().as_deref()))
            }
            Method::Services => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                let publications = slot.publications.lock().expect("publications");
                value(services_view(&slot.node, &publications))
            }
            Method::Events => {
                let params: EventsParams = decode(params)?;
                let events = self.inner.bus.query(params.after, params.limit as usize);
                value(events)
            }
            Method::Expose => {
                let params: ExposeParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                if let Some(view) =
                    requested_expose(&params).filter(|view| self.has_expose_for(&slot, view))
                {
                    return already_there(&view);
                }
                let view = self.expose_for(&slot, params).await?;
                self.remember_exposes_for(&slot, std::slice::from_ref(&view))?;
                value(view)
            }
            Method::ExposePorts => {
                let mut params: ExposePortsParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                check_port_list(&params.ports)?;
                let (there, missing): (Vec<_>, Vec<_>) = params.ports.iter().partition(|port| {
                    requested_expose_port(&params, **port)
                        .is_some_and(|view| self.has_expose_for(&slot, &view))
                });
                let mut answer = Vec::new();
                for port in there {
                    if let Some(view) = requested_expose_port(&params, port) {
                        answer.push(already_there(&view)?);
                    }
                }
                if !missing.is_empty() {
                    params.ports = missing;
                    let views = self.expose_ports_for(&slot, params).await?;
                    self.remember_exposes_for(&slot, &views)?;
                    for view in views {
                        answer.push(value(view)?);
                    }
                }
                value(answer)
            }
            Method::ExposeAll => {
                let params: ExposeAllParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                self.expose_all_for(&slot, params.on)
            }
            Method::Unexpose => {
                let params: UnexposeParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                self.unexpose_for(&slot, params)
            }
            Method::Forward => {
                let params: ForwardParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                let same = requested_forward(&params, self.inner.forward_bind)
                    .filter(|view| self.has_forward_for(&slot, view));
                if let Some(view) = same {
                    return already_there(&view);
                }
                let view = self.forward_for(&slot, params).await?;
                self.remember_forwards_for(&slot, std::slice::from_ref(&view))?;
                value(view)
            }
            Method::ForwardPorts => {
                let mut params: ForwardPortsParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                check_port_list(
                    &params
                        .ports
                        .iter()
                        .map(|pair| pair.local)
                        .collect::<Vec<_>>(),
                )?;
                let bind = self.inner.forward_bind;
                let mut answer = Vec::new();
                let mut missing = Vec::new();
                for pair in std::mem::take(&mut params.ports) {
                    let view =
                        loopback_forward(bind, pair.local, &params.node, pair.remote, params.udp);
                    if self.has_forward_for(&slot, &view) {
                        answer.push(already_there(&view)?);
                    } else {
                        missing.push(pair);
                    }
                }
                if !missing.is_empty() {
                    params.ports = missing;
                    let views = self.forward_ports_for(&slot, params).await?;
                    self.remember_forwards_for(&slot, &views)?;
                    for view in views {
                        answer.push(value(view)?);
                    }
                }
                value(answer)
            }
            Method::ForwardVia => {
                let params: ForwardViaParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                let same = ForwardView {
                    via: Some(params.node.clone()),
                    target: Some(params.host.clone()),
                    ..loopback_forward(
                        self.inner.forward_bind,
                        params.local_port,
                        &params.node,
                        params.port,
                        false,
                    )
                };
                if self.has_forward_for(&slot, &same) {
                    return already_there(&same);
                }
                let view = self.forward_via_for(&slot, params).await?;
                self.remember_forwards_for(&slot, std::slice::from_ref(&view))?;
                value(view)
            }
            Method::Unforward => {
                let params: UnforwardParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                self.unforward_for(&slot, params)
            }
            Method::Routes => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                value(route_views(&slot.node))
            }
            Method::Set => {
                let params: settings::SetParams = decode(params)?;
                let change = settings::Change::parse(&params)?;
                match change {
                    settings::Change::ExitNode(on) => {
                        let slot = self.resolve_slot(params.network.as_deref(), on)?;
                        self.set_exit_node_for(&slot, on).await
                    }
                    settings::Change::Router(_) | settings::Change::Relay(_) => {
                        let slot = self.resolve_slot(params.network.as_deref(), true)?;
                        self.set_setting_for(&slot, change)
                    }
                    _ => {
                        let slot = self.resolve_slot(params.network.as_deref(), false)?;
                        self.set_setting_for(&slot, change)
                    }
                }
            }
            Method::Settings => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                value(self.settings_view_for(&slot)?)
            }
            Method::Proxy => {
                let params: ProxyParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                self.proxy_for(&slot, params).await
            }
            Method::LocalProxy => value(self.inner.access.local_proxy()),
            Method::Ping => {
                let params: PingParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), false)?;
                self.ping_for(&slot, params).await
            }
            Method::Down => self.down(decode(params)?).await,
            Method::Doctor => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                let exit_node = self.exit_node_view_for(&slot).await;
                let publications = slot.publications.lock().expect("publications");
                let names = self.inner.access.names();
                let mut snapshot = doctor_snapshot(
                    &slot.node,
                    &self.inner.state_dir,
                    &self.inner.socket_address,
                    &publications,
                    self.inner.access.tun_view().as_ref(),
                    names.as_deref(),
                    self.inner.started_unix,
                );
                snapshot.status.access = self.inner.access.view();
                let slots = self.all_slots();
                if slots.len() > 1 {
                    snapshot.status.networks = slots.iter().map(|s| self.slot_view(s)).collect();
                    snapshot.status.route_conflicts = self.route_conflicts();
                    snapshot.status.name_conflicts = self.name_conflicts();
                }
                // Sockets keep the mark after the exit node was switched off,
                // when no rule looks at it any more.
                if !exit_node.enabled {
                    snapshot.bypass_mark = snapshot
                        .bypass_mark
                        .filter(|mark| *mark != tun_bridge::EXIT_MARK);
                }
                snapshot.status.exit_node = Some(exit_node);
                value(snapshot)
            }
            Method::DialCheck => {
                let params: DialCheckParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), false)?;
                self.dial_check_for(&slot, params).await
            }
            Method::PolicyExplain => {
                let params: PolicyExplainParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), false)?;
                let publications = slot.publications.lock().expect("publications");
                crate::policy::explain(
                    &slot.node,
                    &params.src,
                    &params.dst,
                    &params.port,
                    &publications.published_ports(),
                    |port| publications.all_tcp().is_some_and(|all| all.covers(port)),
                )
            }
            Method::PolicyDraftCheck => {
                let params: PolicyDraftCheckParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), false)?;
                crate::policy::draft_check(&slot.node, &params.policy)
            }
            Method::RequestAccess => {
                let params: RequestAccessDaemonParams = decode(params)?;
                let slot = self.resolve_slot(params.network.as_deref(), true)?;
                self.request_access_for(&slot, params).await
            }
            Method::ListAccessRequests => {
                let net = decode_optional_network(params)?;
                let slot = self.resolve_slot(net.as_deref(), false)?;
                self.list_access_requests_for(&slot).await
            }
            Method::Join => {
                let params: JoinParams = decode(params)?;
                self.join_network(params).await
            }
            Method::Leave => {
                let params: LeaveParams = decode(params)?;
                self.leave_network(params).await
            }
            Method::Networks => value(self.networks_view()),
        }
    }

    fn has_expose_for(&self, slot: &NetworkSlot, view: &ExposeView) -> bool {
        let publications = slot.publications.lock().expect("publications");
        publications.has_same_expose(view)
    }

    fn has_forward_for(&self, slot: &NetworkSlot, view: &ForwardView) -> bool {
        let publications = slot.publications.lock().expect("publications");
        publications.has_same_forward(view)
    }

    /// Saves ports a command published, so the next start restores them.
    ///
    /// A failed write takes the new ports down again: a port the node reports
    /// as published but would lose at the next start is worse than an error now.
    fn remember_exposes_for(
        &self,
        slot: &NetworkSlot,
        views: &[ExposeView],
    ) -> Result<(), ErrorObject> {
        let Some(dir) = slot.state_dir.as_deref() else {
            return Ok(());
        };
        if !self.inner.persist {
            return Ok(());
        }
        let mut publications = slot.publications.lock().expect("publications");
        let mut next = publications.saved().clone();
        for view in views {
            next.remove_expose(&view.proto, view.overlay_port);
        }
        next.expose.extend(views.iter().cloned());
        if let Err(error) = next.store(dir) {
            for view in views {
                let _ = publications.remove_expose(proto_of(&view.proto), view.overlay_port);
            }
            return Err(error);
        }
        *publications.saved_mut() = next;
        Ok(())
    }

    /// Saves forwards a command started, like [`DaemonState::remember_exposes_for`].
    fn remember_forwards_for(
        &self,
        slot: &NetworkSlot,
        views: &[ForwardView],
    ) -> Result<(), ErrorObject> {
        let Some(dir) = slot.state_dir.as_deref() else {
            return Ok(());
        };
        if !self.inner.persist {
            return Ok(());
        }
        let mut publications = slot.publications.lock().expect("publications");
        let mut next = publications.saved().clone();
        for view in views {
            next.remove_forward(&view.local, view.udp, view.unix);
        }
        next.forward.extend(views.iter().cloned());
        if let Err(error) = next.store(dir) {
            for view in views {
                let _ = publications.remove_forward(&view.local, view.udp, view.unix);
            }
            return Err(error);
        }
        *publications.saved_mut() = next;
        Ok(())
    }

    /// Publishes every TCP port, or stops doing so, and saves the choice.
    ///
    /// The answer says whether anything changed. Ports published on their own
    /// are left alone either way.
    fn expose_all_for(&self, slot: &NetworkSlot, on: bool) -> Result<Value, ErrorObject> {
        let mut publications = slot.publications.lock().expect("publications");
        let running = publications.all_tcp().is_some();
        let mut next = publications.saved().clone();
        next.all_tcp = on && self.inner.persist;
        let changed = running != on || publications.saved().all_tcp != next.all_tcp;
        let started = if on && !running {
            Some(slot.node.expose_all_tcp()?)
        } else {
            None
        };
        // Closing comes before the write: a state directory that cannot be
        // written must not keep the ports open.
        if !on {
            publications.set_all_tcp(None);
        }
        if self.inner.persist {
            if let Some(dir) = slot.state_dir.as_deref() {
                next.store(dir)?;
            }
        }
        if started.is_some() {
            publications.set_all_tcp(started);
        }
        *publications.saved_mut() = next;
        Ok(json!({ "all_tcp": on, "changed": changed }))
    }

    /// Stops publishing ports that commands published, all or none, and forgets
    /// them so the next start does not bring them back.
    fn unexpose_for(
        &self,
        slot: &NetworkSlot,
        params: UnexposeParams,
    ) -> Result<Value, ErrorObject> {
        check_port_list(&params.ports)?;
        let proto = if params.udp { Proto::Udp } else { Proto::Tcp };
        let mut publications = slot.publications.lock().expect("publications");
        for &port in &params.ports {
            // A saved port that did not come up at the last start is not
            // running, but it can still be forgotten.
            if let Err(error) = publications.check_expose_removable(proto, port) {
                if !publications.saved().has_expose(proto.as_str(), port) {
                    if error.code == ErrorCode::PortNotPublished
                        && proto == Proto::Tcp
                        && publications.all_tcp().is_some()
                    {
                        return Err(ErrorObject::new(
                            ErrorCode::PortNotPublished,
                            format!("Port {port}/tcp is not published on its own; this node publishes all its TCP ports."),
                        )
                        .with_hint("Run latchet expose del all, then publish the ports you want one by one."));
                    }
                    return Err(error);
                }
            }
        }
        let removed: Vec<ExposeView> = publications
            .expose_views()
            .into_iter()
            .filter(|view| {
                view.proto == proto.as_str() && params.ports.contains(&view.overlay_port)
            })
            .collect();
        for &port in &params.ports {
            let _ = publications.remove_expose(proto, port);
        }
        let mut next = publications.saved().clone();
        for &port in &params.ports {
            next.remove_expose(proto.as_str(), port);
        }
        if self.inner.persist {
            if let Some(dir) = slot.state_dir.as_deref() {
                next.store(dir)?;
            }
        }
        *publications.saved_mut() = next;
        value(removed)
    }

    /// Stops forwards that commands started, like [`DaemonState::unexpose_for`].
    fn unforward_for(
        &self,
        slot: &NetworkSlot,
        params: UnforwardParams,
    ) -> Result<Value, ErrorObject> {
        let (locals, udp, unix) = match (&params.unix, params.ports.is_empty()) {
            (Some(path), true) if !params.udp => (vec![path.clone()], false, true),
            (None, false) => {
                check_port_list(&params.ports)?;
                let locals = params
                    .ports
                    .iter()
                    .map(|port| {
                        std::net::SocketAddr::new(self.inner.forward_bind, *port).to_string()
                    })
                    .collect();
                (locals, params.udp, false)
            }
            _ => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Name the local ports to stop forwarding, or one --unix socket path.",
                )
                .with_hint("Use latchet forward del 8080, or latchet forward del --unix PATH."))
            }
        };
        let mut publications = slot.publications.lock().expect("publications");
        for local in &locals {
            if let Err(error) = publications.check_forward_removable(local, udp, unix) {
                if !publications.saved().has_forward(local, udp, unix) {
                    return Err(error);
                }
            }
        }
        let removed: Vec<ForwardView> = publications
            .forward_views()
            .into_iter()
            .filter(|view| view.udp == udp && view.unix == unix && locals.contains(&view.local))
            .collect();
        for local in &locals {
            let _ = publications.remove_forward(local, udp, unix);
        }
        let mut next = publications.saved().clone();
        for local in &locals {
            next.remove_forward(local, udp, unix);
        }
        if self.inner.persist {
            if let Some(dir) = slot.state_dir.as_deref() {
                next.store(dir)?;
            }
        }
        *publications.saved_mut() = next;
        value(removed)
    }

    /// Brings back the ports and forwards that commands saved at an earlier run.
    async fn restore_saved_for(
        &self,
        slot: &NetworkSlot,
        declared: &DeclarativeConfig,
    ) -> Result<(), ErrorObject> {
        let Some(dir) = slot.state_dir.as_deref() else {
            return Ok(());
        };
        let saved = saved::SavedPublications::load(dir)?;
        for view in &saved.expose {
            if declared.exposes.iter().any(|spec| {
                spec.proto.as_str() == view.proto && spec.overlay_port == view.overlay_port
            }) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "Port {}/{} is declared with --expose or a config file and also saved by an earlier latchet expose add.",
                        view.overlay_port, view.proto
                    ),
                )
                .with_hint(format!(
                    "Remove the port from the declaration, or start without it and run latchet expose del {}{} to drop the saved one.",
                    view.overlay_port,
                    if view.proto == "udp" { " --udp" } else { "" }
                )));
            }
        }
        for view in &saved.forward {
            let key = forward_key_of(view);
            if declared
                .forwards
                .iter()
                .any(|spec| Some(&spec.key) == key.as_ref())
            {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{} is declared with --forward or a config file and also saved by an earlier latchet forward add.",
                        view.local
                    ),
                )
                .with_hint(format!(
                    "Remove it from the declaration, or start without it and run latchet forward del {} to drop the saved one.",
                    forward_hint_target(view)
                )));
            }
        }
        {
            let mut publications = slot.publications.lock().expect("publications");
            *publications.saved_mut() = saved.clone();
            if saved.all_tcp {
                publications.set_all_tcp(Some(slot.node.expose_all_tcp()?));
            }
        }
        for view in &saved.expose {
            let params = ExposeParams {
                port: view.overlay_port,
                as_port: None,
                target: Some(view.local.clone()),
                proto: Some(view.proto.clone()),
                proxy_protocol: view.proxy_protocol,
                network: None,
            };
            if let Err(error) = self.expose_for(slot, params).await {
                tracing::warn!(
                    proto = view.proto,
                    port = view.overlay_port,
                    error = %error.message,
                    "could not restore a saved published port"
                );
            }
        }
        for view in &saved.forward {
            if let Err(error) = self.restore_forward_for(slot, view).await {
                tracing::warn!(
                    local = view.local,
                    error = %error.message,
                    "a saved forward is not up yet; trying again"
                );
            }
        }
        Ok(())
    }

    /// Starts one saved forward unless it already runs.
    async fn restore_forward_for(
        &self,
        slot: &NetworkSlot,
        view: &ForwardView,
    ) -> Result<(), ErrorObject> {
        let running = {
            let publications = slot.publications.lock().expect("publications");
            publications
                .forward_views()
                .iter()
                .any(|v| v.local == view.local && v.udp == view.udp && v.unix == view.unix)
        };
        if running {
            return Ok(());
        }
        let local_port = || {
            view.local
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse::<u16>().ok())
                .ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::StateCorrupt,
                        format!("The saved forward {} has no usable local port.", view.local),
                    )
                })
        };
        if let Some(host) = &view.target {
            let params = ForwardViaParams {
                local_port: local_port()?,
                node: view.node.clone(),
                host: host.clone(),
                port: view.port,
                network: None,
            };
            self.forward_via_for(slot, params).await.map(|_| ())
        } else {
            let params = ForwardParams {
                local_port: if view.unix { None } else { Some(local_port()?) },
                node: view.node.clone(),
                port: view.port,
                unix: view.unix.then(|| view.local.clone()),
                udp: view.udp,
                network: None,
            };
            self.forward_for(slot, params).await.map(|_| ())
        }
    }

    fn check_expose_not_duplicate_for(
        &self,
        slot: &NetworkSlot,
        proto: Proto,
        overlay_port: u16,
    ) -> Result<(), ErrorObject> {
        let existing = {
            let publications = slot.publications.lock().expect("publications");
            publications.existing_expose(proto, overlay_port)
        };
        if let Some((current_local, is_declarative)) = existing {
            let udp_flag = if proto == Proto::Udp { " --udp" } else { "" };
            if is_declarative {
                return Err(ErrorObject::new(
                    ErrorCode::ServiceInvalid,
                    format!(
                        "Port {overlay_port}/{} is already published by this node (forwarding to {current_local}, declared with --expose or a config file).",
                        proto.as_str()
                    ),
                )
                .with_hint("Change its target in --expose, LATCHET_EXPOSE, or the config file."));
            }
            return Err(ErrorObject::new(
                ErrorCode::ServiceInvalid,
                format!(
                    "Port {overlay_port}/{} is already published by this node (forwarding to {current_local}).",
                    proto.as_str()
                ),
            )
            .with_hint(format!(
                "To change its target, stop it first and add the new one: latchet expose del {overlay_port}{udp_flag} && latchet expose add {overlay_port}{udp_flag} --target HOST:PORT"
            )));
        }
        Ok(())
    }

    fn check_forward_not_duplicate_for(
        &self,
        slot: &NetworkSlot,
        local: &str,
        udp: bool,
        unix: bool,
    ) -> Result<(), ErrorObject> {
        let existing = {
            let publications = slot.publications.lock().expect("publications");
            publications.existing_forward(local, udp, unix)
        };
        if let Some((existing_target, is_declarative)) = existing {
            if is_declarative {
                return Err(ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "Local endpoint {local} is already forwarded by this node (to {existing_target}, declared with --forward or a config file)."
                    ),
                )
                .with_hint(
                    "Change its target in --forward, LATCHET_FORWARD, or the config file, or pick another local port.",
                ));
            }
            let del_arg = if unix {
                format!("--unix {local}")
            } else {
                let port = local.rsplit_once(':').map_or(local, |(_, p)| p);
                if udp {
                    format!("{port} --udp")
                } else {
                    port.to_owned()
                }
            };
            return Err(ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "Local endpoint {local} is already forwarded by this node (to {existing_target})."
                ),
            )
            .with_hint(format!(
                "To change its target, remove the existing forward first with `latchet forward del {del_arg}`, then run `latchet forward add` again."
            )));
        }
        Ok(())
    }

    async fn expose_for(
        &self,
        slot: &NetworkSlot,
        params: ExposeParams,
    ) -> Result<ExposeView, ErrorObject> {
        let overlay_port = params.as_port.unwrap_or(params.port);
        let target = params
            .target
            .unwrap_or_else(|| format!("127.0.0.1:{}", params.port));
        let local = latchet_core::services::parse_target(&target, "local service")?;
        check_expose_target_isolated(&local)?;
        let proto = params.proto.as_deref().unwrap_or("tcp");
        if params.proxy_protocol && proto != "tcp" {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "--proxy-protocol needs a TCP port: a UDP datagram has no connection to carry a header on.",
            )
            .with_hint("Drop --udp to publish the TCP service with the header, or drop --proxy-protocol."));
        }
        let view = match proto {
            "udp" => {
                self.check_expose_not_duplicate_for(slot, Proto::Udp, overlay_port)?;
                let local = udp_target(local)?;
                let listener = slot.node.bind_udp(overlay_port).await?;
                let task = crate::daemon::publications::spawn_udp_forwarder(listener, local);
                {
                    let mut publications = slot.publications.lock().expect("publications");
                    publications.add_udp_expose(overlay_port, local, task)?;
                }
                ExposeView {
                    proto: String::from("udp"),
                    overlay_port,
                    local: local.to_string(),
                    proxy_protocol: false,
                }
            }
            "tcp" => {
                self.check_expose_not_duplicate_for(slot, Proto::Tcp, overlay_port)?;
                let handle = slot
                    .node
                    .expose_tcp_with_options(
                        overlay_port,
                        target.clone(),
                        ExposeOptions {
                            proxy_protocol: params.proxy_protocol,
                        },
                    )
                    .await?;
                {
                    let mut publications = slot.publications.lock().expect("publications");
                    publications.add_expose(handle, overlay_port, local.clone())?;
                }
                ExposeView {
                    proto: String::from("tcp"),
                    overlay_port,
                    local: local.to_string(),
                    proxy_protocol: params.proxy_protocol,
                }
            }
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{other} is not a transport protocol."),
                )
                .with_hint("Use tcp or udp."))
            }
        };
        Ok(view)
    }

    async fn expose_ports_for(
        &self,
        slot: &NetworkSlot,
        params: ExposePortsParams,
    ) -> Result<Vec<ExposeView>, ErrorObject> {
        check_port_list(&params.ports)?;
        let udp = match params.proto.as_deref().unwrap_or("tcp") {
            "tcp" => false,
            "udp" => true,
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{other} is not a transport protocol."),
                )
                .with_hint("Use tcp or udp."))
            }
        };
        if udp && params.proxy_protocol {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "--proxy-protocol needs a TCP port: a UDP datagram has no connection to carry a header on.",
            )
            .with_hint("Drop --udp to publish the TCP services with the header, or drop --proxy-protocol."));
        }
        let host = params.host.as_deref().unwrap_or("127.0.0.1");
        let proxy_protocol = params.proxy_protocol;
        let staged = stage_all(&params.ports, |port| {
            self.stage_expose_for(slot, port, host, udp, proxy_protocol)
        })
        .await?;
        let views: Vec<ExposeView> = staged.iter().map(StagedExpose::view).collect();
        {
            let mut publications = slot.publications.lock().expect("publications");
            publications.add_staged_exposes(staged)?;
        }
        Ok(views)
    }

    async fn stage_expose_for(
        &self,
        slot: &NetworkSlot,
        port: u16,
        host: &str,
        udp: bool,
        proxy_protocol: bool,
    ) -> Result<StagedExpose, ErrorObject> {
        self.check_expose_not_duplicate_for(slot, if udp { Proto::Udp } else { Proto::Tcp }, port)?;
        let target = format!("{host}:{port}");
        let local = latchet_core::services::parse_target(&target, "local service")?;
        check_expose_target_isolated(&local)?;
        if udp {
            let local = udp_target(local)?;
            let listener = slot.node.bind_udp(port).await?;
            let task = crate::daemon::publications::spawn_udp_forwarder(listener, local);
            Ok(StagedExpose::Udp(UdpExposed::new(port, local, task)))
        } else {
            let handle = slot
                .node
                .expose_tcp_with_options(port, target, ExposeOptions { proxy_protocol })
                .await?;
            Ok(StagedExpose::Tcp(Exposed::new(handle, port, local)))
        }
    }

    async fn forward_ports_for(
        &self,
        slot: &NetworkSlot,
        params: ForwardPortsParams,
    ) -> Result<Vec<ForwardView>, ErrorObject> {
        let locals: Vec<u16> = params.ports.iter().map(|pair| pair.local).collect();
        let remotes: Vec<u16> = params.ports.iter().map(|pair| pair.remote).collect();
        check_port_list(&locals)?;
        check_port_list(&remotes)?;
        let peer = slot.node.resolve(&Target::from(params.node.clone()))?;
        let remote_of: std::collections::HashMap<u16, u16> = params
            .ports
            .iter()
            .map(|pair| (pair.local, pair.remote))
            .collect();
        let node = params.node.as_str();
        let udp = params.udp;
        let staged = stage_all(&locals, |local| {
            self.stage_forward_for(slot, local, remote_of[&local], node, peer, udp)
        })
        .await?;
        let views: Vec<ForwardView> = staged.iter().map(Forwarded::view).collect();
        {
            let mut publications = slot.publications.lock().expect("publications");
            publications.add_forwards(staged)?;
        }
        Ok(views)
    }

    async fn stage_forward_for(
        &self,
        slot: &NetworkSlot,
        local_port: u16,
        remote_port: u16,
        node: &str,
        peer: latchet_proto::identity::NodeId,
        udp: bool,
    ) -> Result<Forwarded, ErrorObject> {
        let local = std::net::SocketAddr::new(self.inner.forward_bind, local_port);
        self.check_forward_not_duplicate_for(slot, &local.to_string(), udp, false)?;
        if udp {
            let socket = tokio::net::UdpSocket::bind(local).await.map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not listen for UDP on {local}: {error}."),
                )
                .with_hint("Choose a free local UDP port.")
            })?;
            let view = ForwardView {
                local: local.to_string(),
                node: node.to_owned(),
                port: remote_port,
                via: None,
                target: None,
                unix: false,
                udp: true,
            };
            Ok(Forwarded::udp(socket, slot.node.clone(), peer, &view))
        } else {
            let handle = slot
                .node
                .forward_tcp(
                    local.to_string(),
                    Target::from(node.to_owned()),
                    remote_port,
                )
                .await?;
            let local = handle.local_addr();
            Ok(Forwarded::tcp(handle, local, node.to_owned(), remote_port))
        }
    }

    async fn forward_for(
        &self,
        slot: &NetworkSlot,
        params: ForwardParams,
    ) -> Result<ForwardView, ErrorObject> {
        let endpoint = forward_endpoint(params.local_port, params.unix, params.udp)?;
        let peer = slot.node.resolve(&Target::from(params.node.clone()))?;
        match endpoint {
            ForwardEndpoint::Tcp(local_port) => {
                let listen = std::net::SocketAddr::new(self.inner.forward_bind, local_port);
                self.check_forward_not_duplicate_for(slot, &listen.to_string(), false, false)?;
                let handle = slot
                    .node
                    .forward_tcp(
                        listen.to_string(),
                        Target::from(params.node.clone()),
                        params.port,
                    )
                    .await?;
                let local = handle.local_addr();
                let view = ForwardView {
                    local: local.to_string(),
                    node: params.node.clone(),
                    port: params.port,
                    via: None,
                    target: None,
                    unix: false,
                    udp: false,
                };
                {
                    let mut publications = slot.publications.lock().expect("publications");
                    publications.add_forward(handle, local, params.node, params.port)?;
                }
                Ok(view)
            }
            ForwardEndpoint::Udp(local_port) => {
                let local = std::net::SocketAddr::new(self.inner.forward_bind, local_port);
                self.check_forward_not_duplicate_for(slot, &local.to_string(), true, false)?;
                let socket = tokio::net::UdpSocket::bind(local).await.map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("Could not listen for UDP on {local}: {error}."),
                    )
                    .with_hint("Choose a free local UDP port.")
                })?;
                let view = ForwardView {
                    local: local.to_string(),
                    node: params.node,
                    port: params.port,
                    via: None,
                    target: None,
                    unix: false,
                    udp: true,
                };
                let mut publications = slot.publications.lock().expect("publications");
                publications.add_udp_forward(socket, slot.node.clone(), peer, &view)?;
                Ok(view)
            }
            ForwardEndpoint::Unix(path) => {
                let local = path.display().to_string();
                self.check_forward_not_duplicate_for(slot, &local, false, true)?;
                let handle = slot
                    .node
                    .forward_unix(path.clone(), Target::from(params.node.clone()), params.port)
                    .await?;
                let view = ForwardView {
                    local: local.clone(),
                    node: params.node.clone(),
                    port: params.port,
                    via: None,
                    target: None,
                    unix: true,
                    udp: false,
                };
                {
                    let mut publications = slot.publications.lock().expect("publications");
                    publications.add_unix_forward(handle, local, params.node, params.port)?;
                }
                Ok(view)
            }
        }
    }

    async fn forward_via_for(
        &self,
        slot: &NetworkSlot,
        params: ForwardViaParams,
    ) -> Result<ForwardView, ErrorObject> {
        let listen = std::net::SocketAddr::new(self.inner.forward_bind, params.local_port);
        self.check_forward_not_duplicate_for(slot, &listen.to_string(), false, false)?;
        let handle = slot
            .node
            .forward_tcp_via(
                listen.to_string(),
                Target::from(params.node.clone()),
                &params.host,
                params.port,
            )
            .await?;
        let local = handle.local_addr();
        let view = ForwardView {
            local: local.to_string(),
            node: params.node.clone(),
            port: params.port,
            via: Some(params.node.clone()),
            target: Some(params.host.clone()),
            unix: false,
            udp: false,
        };
        {
            let mut publications = slot.publications.lock().expect("publications");
            publications.add_forward_via(handle, local, params.node, params.host, params.port)?;
        }
        Ok(view)
    }

    async fn proxy_for(
        &self,
        slot: &NetworkSlot,
        params: ProxyParams,
    ) -> Result<Value, ErrorObject> {
        let rotating = params.new;
        let port = {
            let mut publications = slot.publications.lock().expect("publications");
            if !rotating {
                if let Some(view) = publications.proxy_view() {
                    return value(view);
                }
            }
            publications.take_proxy().map(|proxy| proxy.port())
        };
        let port = match port {
            Some(port) => port,
            None if self.inner.persist => match slot.state_dir.as_deref() {
                Some(dir) => saved::SavedProxy::load(dir)?
                    .map(|saved| saved.port)
                    .unwrap_or(0),
                None => 0,
            },
            None => 0,
        };
        let token = latchet_core::services::new_proxy_token()?;
        let mut attempts = 0;
        let proxy = loop {
            match slot
                .node
                .proxy_with(port, rotating.then(|| token.clone()))
                .await
            {
                Ok(proxy) => break proxy,
                Err(_) if rotating && attempts < 20 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        };
        if self.inner.persist {
            if let Some(dir) = slot.state_dir.as_deref() {
                let saved = saved::SavedProxy {
                    port: proxy.port(),
                    token: proxy.token().to_owned(),
                };
                saved.store(dir)?;
            }
        }
        let mut publications = slot.publications.lock().expect("publications");
        value(publications.set_proxy(proxy))
    }

    async fn restore_proxy_for(&self, slot: &NetworkSlot) -> Result<(), ErrorObject> {
        let Some(dir) = slot.state_dir.as_deref() else {
            return Ok(());
        };
        let Some(saved) = saved::SavedProxy::load(dir)? else {
            return Ok(());
        };
        let proxy = slot.node.proxy_with(saved.port, Some(saved.token)).await?;
        let mut publications = slot.publications.lock().expect("publications");
        publications.set_proxy(proxy);
        Ok(())
    }

    async fn ping_for(&self, slot: &NetworkSlot, params: PingParams) -> Result<Value, ErrorObject> {
        let target = Target::from(params.node.clone());
        let peer = resolve_for_ping(|| slot.node.resolve(&target))
            .await
            .map_err(|error| {
                if error.code == ErrorCode::NotFound {
                    error.with_hint("Run latchet peers to list the peers visible to this node. A node it has no access to is not listed: ask an administrator to allow it.")
                } else {
                    error
                }
            })?;
        if peer == slot.node.node_id() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{} is this node itself.", params.node),
            )
            .with_hint("Ping another node. latchet peers lists them."));
        }
        let started = Instant::now();
        if let Err(error) = slot.node.ping(peer).await {
            let offline = slot
                .node
                .status()
                .peers
                .iter()
                .find(|entry| entry.peer.key == peer)
                .is_some_and(|entry| !entry.online);
            return Err(ping_error(&params.node, offline, error));
        }
        let connected_ms = started.elapsed().as_millis() as u64;
        let started = Instant::now();
        let elapsed_ms = match slot.node.ping(peer).await {
            Ok(()) => started.elapsed().as_millis() as u64,
            Err(_) => connected_ms,
        };
        let status = slot.node.status();
        let entry = status
            .peers
            .iter()
            .find(|entry| entry.peer.key == peer)
            .cloned();
        let name = entry
            .as_ref()
            .map(|entry| entry.peer.name.as_str().to_owned())
            .unwrap_or_else(|| params.node.clone());
        let (path, rtt_ms) = match entry.and_then(|entry| entry.path) {
            Some(info) => (Some(info.kind.to_string()), info.rtt_ms),
            None => (None, None),
        };
        value(PingView {
            node: peer.to_hex(),
            name,
            path,
            rtt_ms,
            elapsed_ms,
        })
    }

    fn settings_view_for(&self, slot: &NetworkSlot) -> Result<settings::SettingsView, ErrorObject> {
        let saved = self.saved_preferences()?;
        let declared = self.inner.declared.lock().expect("declared settings");
        Ok(settings::SettingsView {
            router: slot.node.is_router(),
            tun: self.inner.access.wants_tun(),
            exit_node: self.inner.exit.wanted(),
            gateway: declared.iter().any(|name| name == "gateway") || saved.gateway,
            local_proxy: self.inner.access.local_proxy().address.clone(),
            relay: slot.node.peer_relay_offer_host(),
            declared: declared.clone(),
            error: self
                .inner
                .setting_error
                .lock()
                .expect("setting error")
                .clone(),
        })
    }

    fn saved_preferences(&self) -> Result<latchet_core::state::NodePreferences, ErrorObject> {
        if !self.inner.persist {
            return Ok(latchet_core::state::NodePreferences::default());
        }
        latchet_core::state::load_preferences(&StateLocation::directory(
            self.inner.state_dir.clone(),
        ))
    }

    fn set_setting_for(
        &self,
        slot: &NetworkSlot,
        change: settings::Change,
    ) -> Result<Value, ErrorObject> {
        let declared = self.inner.declared.lock().expect("declared settings");
        if declared.iter().any(|name| name == change.name()) {
            return Err(settings::declared_error(change.name()));
        }
        if let settings::Change::Router(on) = change {
            slot.node.set_router(on)?;
            *self.inner.setting_error.lock().expect("setting error") = None;
            return value(json!({ "name": change.name(), "restart": false }));
        }
        if let settings::Change::Relay(on) = change {
            if self.inner.persist {
                let before = self.saved_preferences()?;
                let after = change.applied_to(before);
                if after != before {
                    let location = StateLocation::directory(self.inner.state_dir.clone());
                    latchet_core::state::save_preferences(&location, &after)?;
                }
            }
            slot.peer_relay_host.set_local_enabled(on);
            slot.node.set_peer_relay_offer_host(on);
            *self.inner.setting_error.lock().expect("setting error") = None;
            return value(json!({ "name": change.name(), "restart": false }));
        }
        if !self.inner.persist {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A temporary node keeps no settings, so latchet set cannot change this one.",
            )
            .with_hint("Start the node with the option instead, for example latchet up --tun."));
        }
        let before = self.saved_preferences()?;
        let after = change.applied_to(before);
        let require_tun =
            change == settings::Change::Tun(true) && self.inner.access.view().mode != "tun";
        if after == before && !require_tun {
            *self.inner.setting_error.lock().expect("setting error") = None;
            return value(json!({ "name": change.name(), "restart": false }));
        }
        let location = StateLocation::directory(self.inner.state_dir.clone());
        latchet_core::state::save_preferences(&location, &after)?;
        *self.inner.restart.lock().expect("restart") = Some(Restart {
            previous: before,
            require_tun,
        });
        *self.inner.setting_error.lock().expect("setting error") = None;
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(SHUTDOWN_GRACE).await;
            let _ = shutdown.send(true);
        });
        value(json!({ "name": change.name(), "restart": true }))
    }

    async fn set_exit_node_for(&self, slot: &NetworkSlot, on: bool) -> Result<Value, ErrorObject> {
        let change = settings::Change::ExitNode(on);
        if self
            .inner
            .declared
            .lock()
            .expect("declared settings")
            .iter()
            .any(|name| name == change.name())
        {
            return Err(settings::declared_error(change.name()));
        }
        if on {
            settings::exit_node_supported()?;
            if !self.inner.access.wants_tun() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "exit-node needs TUN mode, which is off: the traffic goes to the exit node through the TUN device.",
                )
                .with_hint("Run latchet set tun on, then latchet set exit-node on."));
            }
            mark_for_exit()?;
        }
        if self.inner.persist {
            let after = change.applied_to(self.saved_preferences()?);
            let location = StateLocation::directory(self.inner.state_dir.clone());
            latchet_core::state::save_preferences(&location, &after)?;
        }
        let bridge_runs = self.inner.access.view().mode == "tun";
        let bound_net = if on { slot.network_id() } else { None };
        self.inner
            .exit
            .set_for_network(on, bound_net, bridge_runs)
            .await;
        *self.inner.setting_error.lock().expect("setting error") = None;
        value(json!({ "name": change.name(), "restart": false }))
    }

    async fn exit_node_view_for(&self, slot: &NetworkSlot) -> ExitNodeView {
        let wanted = self.inner.exit.wanted();
        let outcome = self.inner.exit.outcome();
        let tun = self.inner.access.tun_view();
        let fake_ip = tun.as_ref().is_some_and(|tun| tun.checks.fake_ip);
        let device = tun
            .map(|tun| tun.device)
            .filter(|_| wanted && outcome.installed);
        let taken = match device {
            Some(device) => tokio::task::spawn_blocking(move || {
                tun_bridge::exit::taken_elsewhere(&device, |address| {
                    crate::sys::host_net::route_get(address).ok().flatten()
                })
            })
            .await
            .unwrap_or_default(),
            None => Default::default(),
        };
        // Use the exit-bound slot's routes when inspecting exit node state.
        let exit_slot = self.inner.exit.wanted_network().and_then(|id| {
            self.all_slots()
                .into_iter()
                .find(|s| s.network_id().as_deref() == Some(id.as_str()))
        });
        let route_node = exit_slot.as_ref().map(|s| &s.node).unwrap_or(&slot.node);
        view::exit_node_view(
            wanted,
            &self.inner.access.view(),
            &outcome,
            &taken,
            fake_ip,
            &route_views(route_node),
        )
    }

    async fn down(&self, params: DownParams) -> Result<Value, ErrorObject> {
        self.inner.access.restore_system_proxy().await;
        let mut last_err = None;
        if params.logout {
            for slot in self.all_slots() {
                if let Err(error) = slot.node.logout().await {
                    last_err = Some(error);
                }
            }
        }
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(SHUTDOWN_GRACE).await;
            let _ = shutdown.send(true);
        });
        if let Some(error) = last_err {
            return Err(error);
        }
        value(json!({ "stopped": true, "logged_out": params.logout }))
    }

    async fn request_access_for(
        &self,
        slot: &NetworkSlot,
        params: RequestAccessDaemonParams,
    ) -> Result<Value, ErrorObject> {
        let proto = match params.proto.as_str() {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("Unknown protocol {other:?}."),
                )
                .with_hint("Use tcp or udp."))
            }
        };
        let mut target = params
            .target
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if let Some(suffix) = slot
            .node
            .status()
            .network
            .map(|network| network.suffix.to_ascii_lowercase())
        {
            let dot_suffix = format!(".{suffix}");
            if let Some(short) = target.strip_suffix(&dot_suffix) {
                if !short.contains('.') && NodeName::parse(short).is_ok() {
                    target = short.to_owned();
                }
            }
        }
        let wire = latchet_proto::control::RequestAccessParams {
            target: target.clone(),
            proto,
            port: params.port,
            reason: params.reason.clone(),
        };
        wire.validate().map_err(|error| {
            ErrorObject::new(ErrorCode::InvalidArgument, error.message).with_hint(error.hint)
        })?;
        let result = slot
            .node
            .request_access(wire)
            .await
            .map_err(annotate_access_request_error)?;
        value(AccessRequestSubmitView {
            id: result.id,
            target,
            proto: proto.as_str().to_owned(),
            port: params.port,
            reason: params.reason,
            status: result.status.as_str().to_owned(),
            deduplicated: result.deduplicated,
            created_at: result.created_at,
            expires_at: result.expires_at,
        })
    }

    async fn list_access_requests_for(&self, slot: &NetworkSlot) -> Result<Value, ErrorObject> {
        let list = slot
            .node
            .list_access_requests()
            .await
            .map_err(annotate_access_request_error)?;
        let requests = list
            .requests
            .into_iter()
            .map(|item| AccessRequestItemView {
                id: item.id,
                target: item.target,
                proto: item.proto.as_str().to_owned(),
                port: item.port,
                reason: item.reason,
                status: item.status.as_str().to_owned(),
                note: item.note,
                created_at: item.created_at,
                expires_at: item.expires_at,
                decided_at: item.decided_at,
            })
            .collect();
        value(AccessRequestsView { requests })
    }

    async fn dial_check_for(
        &self,
        slot: &NetworkSlot,
        params: DialCheckParams,
    ) -> Result<Value, ErrorObject> {
        let target = Target::from(params.node.clone());

        let started = Instant::now();
        let dial = async {
            match params.proto.as_str() {
                "udp" => {
                    let socket = slot.node.dial_udp_target(&target, params.port).await?;
                    socket.close();
                    Ok::<(), ErrorObject>(())
                }
                _ => {
                    let stream = slot.node.dial_tcp_target(&target, params.port).await?;
                    drop(stream);
                    Ok(())
                }
            }
        };
        let (result, code) = match tokio::time::timeout(Duration::from_secs(10), dial).await {
            Ok(Ok(())) => ("ok".to_owned(), None),
            Ok(Err(error))
                if matches!(error.code, ErrorCode::NotFound | ErrorCode::InvalidName) =>
            {
                return Err(error)
            }
            Ok(Err(error)) => (
                dial_result(error.code).to_owned(),
                Some(error.code.as_str().to_owned()),
            ),
            Err(_) => ("unreachable".to_owned(), Some("timeout".to_owned())),
        };
        value(DialCheckView {
            node: params.node,
            port: params.port,
            proto: params.proto,
            result,
            code,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

fn check_expose_ip_isolated(ip: std::net::IpAddr) -> Result<(), ErrorObject> {
    if latchet_core::routes::is_forbidden_expose_ip(None, ip) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Cannot expose {ip}: it belongs to the daemon's TUN block or another network's subnet route."),
        )
        .with_hint("Expose a local loopback or host-local service address instead; networks are strictly isolated and never bridged."));
    }
    Ok(())
}

fn check_expose_target_isolated(target: &LocalTarget) -> Result<(), ErrorObject> {
    if let LocalTarget::Addr(addr) = target {
        check_expose_ip_isolated(addr.ip())?;
    }
    Ok(())
}

fn decode_optional_network(params: Value) -> Result<Option<String>, ErrorObject> {
    if params.is_null() {
        return Ok(None);
    }
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NetworkOnlyParams {
        #[serde(default)]
        network: Option<String>,
    }
    let parsed: NetworkOnlyParams = decode(params)?;
    Ok(parsed.network)
}

fn dial_result(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::PolicyDenied => "policy_denied",
        ErrorCode::PortNotPublished => "port_not_published",
        ErrorCode::ServiceUnavailable => "service_unavailable",
        ErrorCode::PeerPaused => "peer_paused",
        _ => "unreachable",
    }
}

fn value<T: serde::Serialize>(value: T) -> Result<Value, ErrorObject> {
    serde_json::to_value(value).map_err(|error| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("The daemon could not encode the answer: {error}."),
        )
    })
}

// --- method parameters ------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsParams {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_event_limit")]
    limit: u32,
}

fn default_event_limit() -> u32 {
    EVENT_DEFAULT as u32
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposeParams {
    port: u16,
    as_port: Option<u16>,
    target: Option<String>,
    proto: Option<String>,
    /// Write a PROXY protocol header before the forwarded bytes.
    #[serde(default)]
    proxy_protocol: bool,
    #[serde(default)]
    network: Option<String>,
}

/// Parameters of `expose_all`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposeAllParams {
    on: bool,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnexposeParams {
    /// Overlay ports to stop publishing.
    ports: Vec<u16>,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnforwardParams {
    /// Local loopback ports to stop forwarding.
    #[serde(default)]
    ports: Vec<u16>,
    /// Local Unix socket path to stop forwarding.
    unix: Option<String>,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposePortsParams {
    /// Overlay ports, each forwarded to the same port on the local host.
    ports: Vec<u16>,
    /// Local host that receives the connections; 127.0.0.1 when absent.
    host: Option<String>,
    proto: Option<String>,
    /// Write a PROXY protocol header before the forwarded bytes.
    #[serde(default)]
    proxy_protocol: bool,
    #[serde(default)]
    network: Option<String>,
}

/// One local port and the port it reaches on the target node.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortPair {
    local: u16,
    remote: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardPortsParams {
    node: String,
    ports: Vec<PortPair>,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    network: Option<String>,
}

/// The answer to an add that repeats what is already in place.
fn already_there(view: &impl serde::Serialize) -> Result<Value, ErrorObject> {
    let mut answer = value(view)?;
    answer["already_exists"] = json!(true);
    Ok(answer)
}

fn exposed_view(udp: bool, port: u16, target: &str, proxy_protocol: bool) -> Option<ExposeView> {
    let local = latchet_core::services::parse_target(target, "local service").ok()?;
    let local = if udp {
        udp_target(local).ok()?.to_string()
    } else {
        local.to_string()
    };
    Some(ExposeView {
        proto: String::from(if udp { "udp" } else { "tcp" }),
        overlay_port: port,
        local,
        proxy_protocol,
    })
}

/// What `expose add` asks for; `None` when the request is not valid, which the
/// add itself then reports.
fn requested_expose(params: &ExposeParams) -> Option<ExposeView> {
    let udp = match params.proto.as_deref().unwrap_or("tcp") {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let target = params
        .target
        .clone()
        .unwrap_or_else(|| format!("127.0.0.1:{}", params.port));
    exposed_view(
        udp,
        params.as_port.unwrap_or(params.port),
        &target,
        params.proxy_protocol,
    )
}

fn requested_expose_port(params: &ExposePortsParams, port: u16) -> Option<ExposeView> {
    let udp = match params.proto.as_deref().unwrap_or("tcp") {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let host = params.host.as_deref().unwrap_or("127.0.0.1");
    exposed_view(udp, port, &format!("{host}:{port}"), params.proxy_protocol)
}

fn loopback_forward(
    bind: std::net::IpAddr,
    local_port: u16,
    node: &str,
    port: u16,
    udp: bool,
) -> ForwardView {
    ForwardView {
        local: std::net::SocketAddr::new(bind, local_port).to_string(),
        node: node.to_owned(),
        port,
        via: None,
        target: None,
        unix: false,
        udp,
    }
}

fn requested_forward(params: &ForwardParams, bind: std::net::IpAddr) -> Option<ForwardView> {
    match (params.local_port, &params.unix) {
        (Some(local), None) => Some(loopback_forward(
            bind,
            local,
            &params.node,
            params.port,
            params.udp,
        )),
        (None, Some(path)) if !params.udp => Some(ForwardView {
            local: path.clone(),
            node: params.node.clone(),
            port: params.port,
            via: None,
            target: None,
            unix: true,
            udp: false,
        }),
        _ => None,
    }
}

/// Binds every port with `stage`, in order, and returns what it bound.
///
/// The first failure stops the run and drops everything bound so far, which
/// closes those listeners again; the error names the port that failed and says
/// that none of the others were kept.
async fn stage_all<T, F, Fut>(ports: &[u16], mut stage: F) -> Result<Vec<T>, ErrorObject>
where
    F: FnMut(u16) -> Fut,
    Fut: Future<Output = Result<T, ErrorObject>>,
{
    let mut staged = Vec::with_capacity(ports.len());
    for &port in ports {
        match stage(port).await {
            Ok(item) => staged.push(item),
            Err(error) => {
                drop(staged);
                return Err(ErrorObject {
                    code: error.code,
                    message: format!(
                        "Port {port} failed, so none of the {} ports were set up: {}",
                        ports.len(),
                        error.message
                    ),
                    hint: error.hint,
                });
            }
        }
    }
    Ok(staged)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardParams {
    /// Local loopback port, for a TCP or UDP forward.
    local_port: Option<u16>,
    node: String,
    port: u16,
    /// Local Unix stream socket path, for a Unix forward.
    unix: Option<String>,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ForwardViaParams {
    local_port: u16,
    /// Router node name.
    node: String,
    /// External target: an IPv4 address or a host name.
    host: String,
    port: u16,
    #[serde(default)]
    network: Option<String>,
}

/// The local endpoint one forward request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ForwardEndpoint {
    /// A loopback TCP port.
    Tcp(u16),
    /// A loopback UDP port.
    Udp(u16),
    /// A local Unix stream socket file.
    Unix(PathBuf),
}

/// Validates the two local endpoint forms of a forward request.
///
/// Exactly one form is allowed. The two combinations that cannot mean one
/// forward produce the same hinted invalid_argument error the command line
/// produces, so a request that bypasses the command line is refused the same
/// way instead of being guessed at.
fn forward_endpoint(
    local_port: Option<u16>,
    unix: Option<String>,
    udp: bool,
) -> Result<ForwardEndpoint, ErrorObject> {
    if udp {
        return match (local_port, unix) {
            (Some(port), None) if port != 0 => Ok(ForwardEndpoint::Udp(port)),
            _ => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A UDP forward needs a nonzero local port and cannot use a Unix socket.",
            )
            .with_hint("Use latchet forward add LOCAL_PORT NODE:PORT --udp.")),
        };
    }
    match (local_port, unix) {
        (Some(port), None) => Ok(ForwardEndpoint::Tcp(port)),
        (None, Some(path)) => Ok(ForwardEndpoint::Unix(PathBuf::from(path))),
        (Some(_), Some(_)) => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A forward takes either a local loopback port or a Unix socket path, not both.",
        )
        .with_hint("Leave out one of the two.")),
        (None, None) => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A forward needs a local loopback port or a Unix socket path.",
        )
        .with_hint("Pass the local port first, or --unix PATH.")),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PingParams {
    node: String,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyParams {
    #[serde(default)]
    new: bool,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DownParams {
    #[serde(default)]
    logout: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DialCheckParams {
    node: String,
    port: u16,
    #[serde(default = "default_proto")]
    proto: String,
    #[serde(default)]
    network: Option<String>,
}

fn default_proto() -> String {
    Proto::Tcp.as_str().to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyExplainParams {
    src: String,
    dst: String,
    port: String,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraftCheckParams {
    policy: Value,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestAccessDaemonParams {
    target: String,
    #[serde(default = "default_proto")]
    proto: String,
    port: u16,
    reason: String,
    #[serde(default)]
    network: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinParams {
    /// Join key from the control plane.
    join: String,
    /// Optional requested node name in the newly joined network.
    #[serde(default)]
    name: Option<String>,
    /// Optional informational hostname reported during registration.
    #[serde(default)]
    hostname: Option<String>,
    /// Start this network slot with the router role enabled.
    #[serde(default)]
    router: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaveParams {
    /// Network selector (suffix, network ID, slot name, or node name).
    #[serde(default)]
    network: Option<String>,
    /// Also notify the control plane to remove this node's registration.
    #[serde(default)]
    logout: bool,
}

fn annotate_access_request_error(error: ErrorObject) -> ErrorObject {
    if matches!(
        error.code,
        ErrorCode::UnknownMethod | ErrorCode::Unsupported
    ) {
        return ErrorObject::new(
            error.code,
            "This control server does not support node-side access requests.",
        )
        .with_hint(
            "Upgrade the control server or ask an administrator to allow this access in policy.",
        );
    }
    error
}

/// How long a ping waits for a name that is not in the map yet.
const PING_NAME_WAIT: Duration = Duration::from_secs(2);

/// Resolves a ping target, waiting only while the name is genuinely not in the
/// map yet. A malformed name, or any other error, is returned at once: waiting
/// cannot change it, and a typo must not look like a slow peer.
async fn resolve_for_ping<F>(mut resolve: F) -> Result<latchet_proto::identity::NodeId, ErrorObject>
where
    F: FnMut() -> Result<latchet_proto::identity::NodeId, ErrorObject>,
{
    let deadline = Instant::now() + PING_NAME_WAIT;
    loop {
        match resolve() {
            Ok(peer) => return Ok(peer),
            Err(error) => {
                if error.code != ErrorCode::NotFound {
                    return Err(error);
                }
                if Instant::now() >= deadline {
                    return Err(error);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_control_wait_backs_off_to_a_ceiling() {
        let seconds: Vec<u64> = (0..6)
            .map(|attempt| super::control_wait_delay(attempt).as_secs())
            .collect();
        assert_eq!(seconds, [2, 4, 8, 8, 8, 8]);
        assert_eq!(super::control_wait_delay(u32::MAX).as_secs(), 8);
    }

    use super::*;

    /// A stop request and a finished control socket task at the same moment,
    /// as `latchet down` produces them, must not panic whichever one the
    /// select picks.
    #[tokio::test]
    async fn a_stop_that_meets_a_finished_socket_task_does_not_panic() {
        for _ in 0..64 {
            let serve = tokio::spawn(async {});
            while !serve.is_finished() {
                tokio::task::yield_now().await;
            }
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            until_stopped(std::future::ready(()), serve, &shutdown_tx).await;
            assert!(*shutdown_rx.borrow());
        }
    }

    #[test]
    fn a_forward_request_asks_for_exactly_one_local_endpoint() {
        assert_eq!(
            forward_endpoint(Some(15432), None, false).expect("tcp"),
            ForwardEndpoint::Tcp(15432)
        );
        assert_eq!(
            forward_endpoint(None, Some(String::from("/tmp/db.sock")), false).expect("unix"),
            ForwardEndpoint::Unix(PathBuf::from("/tmp/db.sock"))
        );
        let both = forward_endpoint(Some(15432), Some(String::from("/tmp/db.sock")), false)
            .expect_err("both forms");
        assert_eq!(both.code, ErrorCode::InvalidArgument);
        assert!(!both.hint.is_empty());
        let neither = forward_endpoint(None, None, false).expect_err("no form");
        assert_eq!(neither.code, ErrorCode::InvalidArgument);
        assert!(!neither.hint.is_empty());
    }

    #[test]
    fn a_udp_forward_request_needs_a_nonzero_loopback_port() {
        let params: ForwardParams = serde_json::from_value(json!({
            "local_port": 15353,
            "node": "dns",
            "port": 53,
            "udp": true,
        }))
        .expect("UDP forward params");
        assert_eq!(
            forward_endpoint(params.local_port, params.unix, params.udp).expect("UDP endpoint"),
            ForwardEndpoint::Udp(15353),
        );
        for (port, unix) in [(Some(0), None), (None, Some(String::from("/tmp/dns.sock")))] {
            let error = forward_endpoint(port, unix, true).expect_err("invalid UDP endpoint");
            assert_eq!(error.code, ErrorCode::InvalidArgument);
        }
    }

    #[test]
    fn the_wire_params_carry_the_new_options() {
        let expose: ExposeParams = serde_json::from_value(json!({
            "port": 8000,
            "proxy_protocol": true
        }))
        .expect("expose params");
        assert!(expose.proxy_protocol);
        let plain: ExposeParams = serde_json::from_value(json!({ "port": 8000 }))
            .expect("expose params without the option");
        assert!(!plain.proxy_protocol);

        let forward: ForwardParams = serde_json::from_value(json!({
            "unix": "/tmp/db.sock",
            "node": "db",
            "port": 5432
        }))
        .expect("unix forward params");
        assert_eq!(forward.local_port, None);
        assert_eq!(forward.unix.as_deref(), Some("/tmp/db.sock"));
        let loopback: ForwardParams = serde_json::from_value(json!({
            "local_port": 15432,
            "node": "db",
            "port": 5432
        }))
        .expect("loopback forward params");
        assert_eq!(loopback.local_port, Some(15432));
        assert!(loopback.unix.is_none());
    }

    #[tokio::test]
    async fn a_batch_that_fails_on_one_port_releases_the_ports_it_bound() {
        async fn free_port() -> u16 {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("bind");
            socket.local_addr().expect("addr").port()
        }
        let first = free_port().await;
        let third = free_port().await;
        let held = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("held");
        let busy = held.local_addr().expect("addr").port();
        let ports = [first, busy, third];
        let error = stage_all(&ports, |port| async move {
            tokio::net::UdpSocket::bind(("127.0.0.1", port))
                .await
                .map_err(|error| {
                    ErrorObject::new(ErrorCode::IoError, format!("Could not listen: {error}."))
                        .with_hint("Choose a free port.")
                })
        })
        .await
        .expect_err("the busy port fails the batch");
        assert!(error.message.contains(&format!("Port {busy} failed")));
        assert!(!error.hint.is_empty());
        // The port bound before the failure is free again, and the one after
        // the failure was never tried.
        tokio::net::UdpSocket::bind(("127.0.0.1", first))
            .await
            .expect("the first port was released");
        tokio::net::UdpSocket::bind(("127.0.0.1", third))
            .await
            .expect("the last port was never bound");
        drop(held);
    }

    #[test]
    fn the_wire_params_of_the_multi_port_methods_reject_unknown_members() {
        let params: ForwardPortsParams = serde_json::from_value(json!({
            "node": "gamepc",
            "ports": [{ "local": 57984, "remote": 47984 }],
        }))
        .expect("forward ports params");
        assert!(!params.udp);
        assert_eq!(params.ports[0].remote, 47984);
        assert!(serde_json::from_value::<ExposePortsParams>(json!({
            "ports": [1], "surprise": true
        }))
        .is_err());
    }

    #[tokio::test]
    async fn a_malformed_name_fails_ping_resolution_without_waiting() {
        let started = Instant::now();
        let error = resolve_for_ping(|| Err(ErrorObject::from_code(ErrorCode::InvalidName)))
            .await
            .expect_err("a malformed name is not in any map");
        assert_eq!(error.code, ErrorCode::InvalidName);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "an invalid name must not wait, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_just_joined_name_is_resolved_within_the_wait() {
        let peer = latchet_proto::identity::NodeId::from_bytes([7u8; 32]);
        let mut attempts = 0usize;
        let started = Instant::now();
        let resolved = resolve_for_ping(|| {
            attempts += 1;
            if attempts < 3 {
                Err(ErrorObject::from_code(ErrorCode::NotFound))
            } else {
                Ok(peer)
            }
        })
        .await
        .expect("the name appears while waiting");
        assert_eq!(resolved, peer);
        assert!(attempts >= 3);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the wait must be bounded, took {:?}",
            started.elapsed()
        );
    }

    #[derive(Clone)]
    struct ReadyStub;

    impl Handler for ReadyStub {
        fn handle(&self, method: Method, _params: Value) -> HandlerFuture {
            Box::pin(async move { Ok(json!({ "handled": method.as_str() })) })
        }
    }

    #[test]
    fn a_first_start_without_a_key_suggests_login() {
        let error = ErrorObject::from_code(ErrorCode::JoinSecretRequired);
        let hinted = missing_key_hint(error.clone(), false, Path::new("/nonexistent"));
        assert!(hinted.hint.contains("latchet login"), "{}", hinted.hint);
        assert!(
            hinted.hint.contains("latchet up --join-file"),
            "{}",
            hinted.hint
        );
        // A rejected key keeps the server's own hint.
        assert_eq!(
            missing_key_hint(error, true, Path::new("/nonexistent")).hint,
            ErrorObject::from_code(ErrorCode::JoinSecretRequired).hint
        );
        let other = ErrorObject::from_code(ErrorCode::StateCorrupt);
        assert_eq!(
            missing_key_hint(other.clone(), false, Path::new("/nonexistent")).hint,
            other.hint
        );
    }

    #[test]
    fn started_lines_reports_connected_network_or_next_step() {
        use crate::daemon::view::{ControlView, NetworkView};

        let mut status = StatusView {
            replicas: Default::default(),
            version: String::from("0.2.0"),
            commit: None,
            node: String::from("node1"),
            name: Some(String::from("alice")),
            ip6: None,
            network: None,
            control: ControlView {
                state: String::from("connecting"),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
            control_kx: None,
            notice: None,
            update_available: None,
            ready: false,
            map_version: 0,
            peers: 0,
            shared_peers: 0,
            published: 0,
            all_tcp: false,
            state_dir: String::from("/tmp/state"),
            socket: String::from("/tmp/state/daemon.sock"),
            started_unix: 1,
            router: false,
            routes_waiting: Vec::new(),
            tun: None,
            access: Default::default(),
            saved: Default::default(),
            settings: None,
            peer_relay: None,
            exit_node: None,
            networks: Vec::new(),
            route_conflicts: Vec::new(),
            name_conflicts: Vec::new(),
        };
        let state_dir = Path::new("/tmp/state");
        let unjoined = started_lines(&status, state_dir);
        assert_eq!(unjoined.len(), 2);
        assert!(unjoined[0].contains("alice"), "{}", unjoined[0]);
        assert!(unjoined[1].contains("latchet login"), "{}", unjoined[1]);
        assert!(
            unjoined[1].contains("latchet up --join-file"),
            "{}",
            unjoined[1]
        );

        status.network = Some(NetworkView {
            id: String::from("net_demo"),
            suffix: String::from("latchet.internal"),
        });
        let joined = started_lines(&status, state_dir);
        assert_eq!(joined.len(), 2);
        assert!(
            joined[1].contains("Connected to network latchet.internal (net_demo)."),
            "{}",
            joined[1]
        );
    }

    #[test]
    fn waiting_for_join_lines_guides_both_standalone_and_kubernetes_runs() {
        let path = Path::new("/tmp/join.token");
        assert!(!is_kubernetes_join_wait(false, None));
        assert!(!is_kubernetes_join_wait(false, Some("  ")));
        assert!(is_kubernetes_join_wait(false, Some("10.43.0.1")));
        assert!(is_kubernetes_join_wait(true, None));

        let standalone =
            waiting_for_join_lines(path, is_kubernetes_join_wait(false, None), None, None)
                .join("\n");
        assert!(standalone.contains("no join key yet"), "{standalone}");
        assert!(
            standalone.contains("waiting for /tmp/join.token"),
            "{standalone}"
        );
        assert!(
            standalone.contains("run latchet down, then latchet login"),
            "{standalone}"
        );

        let k8s_statefulset = waiting_for_join_lines(
            path,
            is_kubernetes_join_wait(false, Some("10.43.0.1")),
            None,
            None,
        )
        .join("\n");
        let named = waiting_for_join_lines(path, true, Some("m1"), None).join("\n");
        assert!(named.contains("kubectl -n m1 create secret"), "{named}");
        assert!(
            k8s_statefulset.contains("no join key yet"),
            "{k8s_statefulset}"
        );
        assert!(
            k8s_statefulset.contains("kubectl -n latchet create secret generic latchet-join"),
            "{k8s_statefulset}"
        );

        let k8s_secret =
            waiting_for_join_lines(path, is_kubernetes_join_wait(true, None), None, None)
                .join("\n");
        assert!(k8s_secret.contains("no join key yet"), "{k8s_secret}");
        assert!(k8s_secret.contains("kubectl"), "{k8s_secret}");

        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let unreadable = waiting_for_join_lines(path, false, None, Some(&denied)).join("\n");
        assert!(
            unreadable.contains("cannot read the join key file /tmp/join.token"),
            "{unreadable}"
        );
        assert!(unreadable.contains(&denied.to_string()), "{unreadable}");
        assert!(!unreadable.contains("no join key yet"), "{unreadable}");
    }

    #[test]
    fn immediate_join_token_only_enters_waiting_when_join_file_is_absent_or_empty() {
        let dir = std::env::temp_dir().join(format!("latchet-join-tok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let missing_join = dir.join("missing.token");

        assert_eq!(
            read_immediate_join_token(Some("  tok123  "), Some(&missing_join), &dir),
            Some(Some(String::from("tok123")))
        );
        assert_eq!(read_immediate_join_token(None, None, &dir), Some(None));
        assert_eq!(
            read_immediate_join_token(None, Some(&missing_join), &dir),
            None
        );

        std::fs::write(&missing_join, "  \n").expect("empty join file");
        assert_eq!(
            read_immediate_join_token(None, Some(&missing_join), &dir),
            None
        );

        std::fs::write(&missing_join, "latchet1_file\n").expect("populated join file");
        assert_eq!(
            read_immediate_join_token(None, Some(&missing_join), &dir),
            Some(Some(String::from("latchet1_file")))
        );

        std::fs::write(dir.join("state.json"), "{}").expect("state file");
        let absent = dir.join("absent.token");
        assert_eq!(
            read_immediate_join_token(None, Some(&absent), &dir),
            Some(None)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switchable_handler_waits_across_starting_and_rejects_when_waiting_or_stopped() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let waiting = WaitingStatus::new(
            PathBuf::from("/tmp/latchet-test"),
            String::from("/tmp/latchet-test/daemon.sock"),
            1,
            shutdown_tx,
        );
        let (phase_tx, phase_rx) = watch::channel(HandlerPhase::Waiting(waiting.clone()));
        let handler = SwitchableHandler { phase: phase_rx };

        let status = handler
            .handle(Method::Status, json!({}))
            .await
            .expect("waiting status");
        assert_eq!(status["control"]["state"], "waiting");

        let wait_err = handler
            .handle(Method::Expose, json!({}))
            .await
            .expect_err("operational RPC fails immediately while waiting for join file");
        assert_eq!(wait_err.code, ErrorCode::ControlUnavailable);

        let _ = phase_tx.send(HandlerPhase::Starting(waiting.clone()));
        let starting_status = handler
            .handle(Method::Status, json!({}))
            .await
            .expect("starting status");
        assert_eq!(starting_status["control"]["state"], "connecting");

        let pending = tokio::spawn(handler.handle(Method::Expose, json!({})));
        tokio::task::yield_now().await;
        assert!(!pending.is_finished(), "expose must wait while starting");

        let _ = phase_tx.send(HandlerPhase::Running(ReadyStub));
        let ok = tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .expect("pending call resolves once running")
            .expect("task ok")
            .expect("expose forwarded to ReadyStub");
        assert_eq!(ok["handled"], "expose");

        let _ = phase_tx.send(HandlerPhase::Starting(waiting));
        let stopped_call = tokio::spawn(handler.handle(Method::Peers, json!({})));
        tokio::task::yield_now().await;
        let _ = phase_tx.send(HandlerPhase::Stopped);
        let stop_err = tokio::time::timeout(Duration::from_secs(2), stopped_call)
            .await
            .expect("stopped call wakes up promptly")
            .expect("task ok")
            .expect_err("stopped startup returns not_running");
        assert_eq!(stop_err.code, ErrorCode::NotRunning);

        let down = handler
            .handle(Method::Down, json!({}))
            .await
            .expect_err("stopped down reports not_running");
        assert_eq!(down.code, ErrorCode::NotRunning);
        drop(shutdown_rx);
    }

    #[tokio::test]
    async fn switchable_handler_answers_doctor_immediately_while_starting() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let waiting = WaitingStatus::new(
            PathBuf::from("/tmp/latchet-test"),
            String::from("/tmp/latchet-test/daemon.sock"),
            1,
            shutdown_tx,
        );
        let (_phase_tx, phase_rx) = watch::channel(HandlerPhase::<ReadyStub>::Starting(waiting));
        let handler = SwitchableHandler { phase: phase_rx };

        let doctor = tokio::time::timeout(
            Duration::from_millis(500),
            handler.handle(Method::Doctor, json!({})),
        )
        .await
        .expect("doctor must not block while daemon is starting")
        .expect("doctor snapshot");
        assert_eq!(doctor["status"]["control"]["state"], "connecting");

        let events = tokio::time::timeout(
            Duration::from_millis(500),
            handler.handle(Method::Events, json!({})),
        )
        .await
        .expect("events must not block while daemon is starting")
        .expect("events view");
        assert_eq!(events["last_seq"], 0);

        let local_proxy = tokio::time::timeout(
            Duration::from_millis(500),
            handler.handle(Method::LocalProxy, json!({})),
        )
        .await
        .expect("local_proxy must not block while daemon is starting")
        .expect("local_proxy view");
        assert_eq!(local_proxy["enabled"], false);
        drop(shutdown_rx);
    }

    #[test]
    fn set_tun_on_fails_when_the_node_started_without_the_device() {
        let mut access = view::AccessView {
            mode: String::from("local-proxy"),
            wanted: String::from("tun"),
            reason_code: Some(String::from("no_permission")),
            reason: Some(String::from("this process may not create a TUN device")),
            hint: Some(String::from("Start the daemon as root.")),
            ..view::AccessView::default()
        };
        let error = tun_not_started(&access).expect("TUN is off");
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert!(
            error.message.contains("may not create a TUN device")
                && error.message.contains("unchanged"),
            "{}",
            error.message
        );
        assert_eq!(error.hint, "Start the daemon as root.");
        access.mode = String::from("tun");
        assert!(tun_not_started(&access).is_none());
    }

    #[test]
    fn a_ping_of_an_offline_peer_says_it_is_offline() {
        let timeout = ErrorObject::from_code(ErrorCode::Timeout);
        let offline = ping_error("db", true, timeout.clone());
        assert_eq!(offline.message, "db is offline.");
        assert_eq!(
            ping_error("db", false, timeout.clone()).message,
            timeout.message
        );
    }
}
