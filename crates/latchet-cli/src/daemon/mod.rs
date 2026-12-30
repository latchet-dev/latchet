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
mod host;
pub mod local_proxy;
mod machine;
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
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::digest::{digest, SHA256};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use latchet_core::lan::{Interfaces, IpNet, NotAttached, Sources};
use latchet_core::node::{ConnectionState, Node, NodeConfig, NodeEvent, Target};
use latchet_core::services::{ExposeOptions, LocalTarget};
use latchet_core::state::StateLocation;
use latchet_proto::discovery::JoinCredential;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeName};
use latchet_proto::naming;
use latchet_proto::policy::Proto;

use crate::config::{
    self, DeclarativeConfig, DeclarativeExpose, DeclarativeForward, ForwardKey, ForwardTarget,
};
pub(crate) use crate::daemon::host::{forget_offline, log_out_offline};
use crate::daemon::host::{has_ended, Ended, Host};
use crate::daemon::protocol::{check_port_list, Method};
use crate::daemon::publications::{
    Exposed, Forwarded, Listener, Publications, StagedExpose, UdpExposed, UdpForwardSocket,
};
use crate::daemon::server::{decode, BoxedStream, Handler, HandlerFuture, StreamHandlerFuture};
use crate::daemon::view::{
    doctor_snapshot, peer_views, route_views, services_view, status_view, AccessRequestItemView,
    AccessRequestSubmitView, AccessRequestsView, ControlView, DialCheckView, EventView, EventsView,
    ExitNodeView, ExposeView, ForwardView, LocalDnsView, LocalProxyView, PingView, StatusView,
};
use crate::k8s_secret::{K8sSecretStore, K8sStatusPublisher, NodeStatusSnapshot, StateDigest};
use crate::sys::{socket, tun_bridge};
use latchet_tun::joined::NO_EXIT;
use latchet_tun::networks::{Member, Networks};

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
    pub exit_node: Option<settings::ExitNodeStart>,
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
    networks: &Arc<Networks>,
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
    let host = local_proxy::DaemonLocalHost::new(Arc::clone(networks));
    let proxy = latchet_core::local_proxy::serve(addr, host).await?;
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
            dns = crate::sys::local_dns::start(Arc::clone(networks), listen).await?;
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
    /// fails. None when nobody changed one.
    previous: Option<latchet_core::state::NodePreferences>,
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
                fallback = restart.previous;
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
    let initial_desired = DeclarativeConfig::merge(&options.static_config, &initial_file_cfg)?
        .with_usual_bind(options.forward_bind)?;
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

    // Each of these keeps the state of one node in one place.
    let single = options.ephemeral
        || options.state_secret.is_some()
        || options.status_configmap.is_some()
        || options.cross_org_dir.is_some();
    let found = if options.ephemeral {
        None
    } else {
        host::Found::load(&state_dir)?
    };
    if single && found.is_some() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "This state directory is in several networks, and these start options allow one.",
        )
        .with_hint("Use another --state-dir for a node with --state-secret, --status-configmap or --cross-org-dir."));
    }

    // A state that cannot be read is reported when the node starts.
    if !options.ephemeral
        && latchet_core::state::load(&StateLocation::directory(&state_dir)).is_ok()
    {
        settle_former_network(&state_dir)?;
    }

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
    let flagged_exit = options.exit_node.clone();
    let (merged, next_saved_pref) = resolve_startup_exit(options, &saved, found.as_ref());
    let options = &merged;
    if let Some(ref flagged) = flagged_exit {
        if flagged.is_enabled() {
            if !options.tun {
                return Err(settings::exit_node_needs_tun());
            }
            mark_for_exit()?;
        }
        if !options.ephemeral {
            if let Some(pref) = next_saved_pref {
                if saved.exit_node_preference() != pref {
                    saved.set_exit_node_preference(pref);
                    latchet_core::state::save_preferences(
                        &StateLocation::directory(options.state_dir.clone()),
                        &saved,
                    )?;
                }
            }
        }
    } else if options
        .exit_node
        .as_ref()
        .is_some_and(settings::ExitNodeStart::is_enabled)
        && options.tun
    {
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
    let immediate_token = if found.is_some() {
        if options.join.is_some() && !state_dir.join(naming::STATE_FILE).exists() {
            tracing::warn!("the join key is not used: this device is in other networks already");
        }
        Some(None)
    } else {
        read_immediate_join_token(
            options.join.as_deref(),
            options.join_file.as_deref(),
            &state_dir,
        )
    };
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

    let location = if options.ephemeral {
        StateLocation::memory()
    } else {
        StateLocation::directory(state_dir.clone())
    };
    let config = match first_config(options, &initial_desired, location) {
        Ok(config) => config,
        Err(error) => {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            return Err(error);
        }
    };
    let first = host::First {
        config: config.clone(),
        desired: initial_desired.clone(),
        config_file: options.config_file.clone(),
        static_config: options.static_config.clone(),
        file_hash: initial_file_hash,
    };
    let node = if found.is_some() {
        None
    } else {
        let mut config = config;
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
        let saved_node_id = if options.ephemeral {
            None
        } else {
            latchet_core::state::load(&config.location)
                .ok()
                .flatten()
                .map(|state| state.node_id)
        };
        if !options.ephemeral && join_token.is_some() {
            if let Err(error) = latchet_core::state::note_former_network(&config.location) {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                return Err(error);
            }
        }
        match Node::start(config).await {
            Ok(node) => {
                // The settings were read before the network was known.
                let former = if options.ephemeral {
                    Ok(false)
                } else {
                    settle_former_network(&state_dir)
                };
                if !matches!(former, Ok(false)) {
                    let is_stopping = *shutdown_rx.borrow();
                    stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                    shut_down(Some(&node)).await;
                    former?;
                    // The join key can be used up.
                    if let Some((store, digest)) = secret_sync {
                        let mut guard = digest.lock().await;
                        store.push_if_changed(&state_dir, &mut guard).await?;
                    }
                    if is_stopping {
                        return Ok(SessionEnd::Stopped);
                    }
                    return Ok(SessionEnd::Restart(Restart {
                        previous: None,
                        require_tun: false,
                    }));
                }
                Some(node)
            }
            Err(error) => {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                if join_token.is_none()
                    && matches!(error.code, ErrorCode::NodeRemoved | ErrorCode::NodeExpired)
                {
                    if let Some(expected) = saved_node_id {
                        if latchet_core::state::clear_identity_if_matches(
                            &StateLocation::directory(state_dir.clone()),
                            expected,
                        )? {
                            crate::sys::state_dir::record_removal(
                                &state_dir,
                                removal_message(&error),
                            );
                            if let Some((store, digest)) = secret_sync {
                                let mut guard = digest.lock().await;
                                store.push_if_changed(&state_dir, &mut guard).await?;
                            }
                        }
                    }
                }
                return Err(missing_key_hint(error, join_token.is_some(), &state_dir));
            }
        }
    };

    if !options.ephemeral {
        crate::sys::state_dir::clear_removal(&state_dir);
    }

    if let Some((store, digest)) = secret_sync {
        let mut guard = digest.lock().await;
        if let Err(error) = store.push_if_changed(&state_dir, &mut guard).await {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            shut_down(node.as_ref()).await;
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
    let bus = Arc::new(EventBus::default());
    // TUN mode needs nothing from the node but its names: every address it
    // hands out comes from the local block. When it cannot run, the daemon
    // stays up and the local proxy carries the applications.
    let initial_exit_mode = match options.exit_node.as_ref() {
        None | Some(settings::ExitNodeStart::Explicit(settings::ExitNodeArg::Off)) => {
            tun_bridge::exit::ExitMode::Off
        }
        Some(
            settings::ExitNodeStart::Keep
            | settings::ExitNodeStart::Explicit(settings::ExitNodeArg::Auto),
        ) => tun_bridge::exit::ExitMode::Auto,
        Some(settings::ExitNodeStart::Explicit(settings::ExitNodeArg::Peer(raw))) => {
            match latchet_proto::identity::NodeId::from_hex(raw) {
                Ok(key) => tun_bridge::exit::ExitMode::Pinned(key),
                Err(_) => tun_bridge::exit::ExitMode::PinnedName(raw.clone()),
            }
        }
    };
    let exit = Arc::new(tun_bridge::exit::ExitSwitch::new_for_daemon(
        initial_exit_mode,
        (!options.ephemeral).then(|| state_dir.clone()),
        node.clone(),
    ));
    let tun_settings = options.tun.then(|| tun_bridge::TunSettings {
        dns: tun_bridge::DnsSettings {
            enabled: options.dns,
            resolv_conf: options.dns_resolv_conf,
            listen: options.dns_listen,
            local_proxy: local_v4.filter(|_| dns_shared_with_tun),
        },
        system_stack: !options.tun_userspace,
        exit: Arc::clone(&exit),
        state_dir: (!options.ephemeral).then(|| state_dir.clone()),
    });
    let networks = match (&found, &node) {
        (Some(found), _) => found.networks(),
        (None, node) => {
            let id = node
                .as_ref()
                .and_then(Node::network)
                .map_or(NetworkId::from_bytes([0; 16]), |network| network.id);
            let dir = (!options.ephemeral).then_some(state_dir.as_path());
            let host = latchet_tun::joined::control_host(&state_dir);
            let member = Member::new(node.clone(), id, host.as_deref(), dir);
            Networks::new(vec![member], None)
        }
    };
    networks.set_exit_on(
        options
            .exit_node
            .as_ref()
            .is_some_and(settings::ExitNodeStart::is_enabled)
            && options.tun,
    );
    let carrying = Arc::downgrade(&networks);
    latchet_core::egress::set_carrier(Box::new(move |address| {
        carrying.upgrade()?.view().carrier(address)
    }));
    let (access, access_task) = match access::start(
        Arc::clone(&networks),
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
            shut_down(node.as_ref()).await;
            return Err(error);
        }
    };
    if require_tun {
        if let Some(error) = tun_not_started(&access.view()) {
            stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
            access_task.stop().await;
            shut_down(node.as_ref()).await;
            return Err(error);
        }
    }

    // Free heap memory goes back to the system when traffic stops, so a daemon
    // that just moved a large transfer does not stay that big.
    tokio::spawn(crate::sys::malloc::release_when_idle());

    let (ended_tx, mut ended_rx) = mpsc::channel(latchet_tun::joined::MAX_NETWORKS);
    let machine = Arc::new(Machine {
        state_dir: state_dir.clone(),
        socket_address,
        started_unix,
        bus,
        access,
        exit,
        persist: !options.ephemeral,
        forward_bind: options.forward_bind,
        declared: Mutex::new(declared),
        restart: Mutex::new(None),
        setting_error: Mutex::new(failed_change),
        shutdown: shutdown_tx.clone(),
    });
    let setup = host::Setup {
        machine: Arc::clone(&machine),
        networks: Arc::clone(&networks),
        first,
        single,
        ended: ended_tx,
        shutdown: shutdown_rx.clone(),
    };
    let host = match (found, &node) {
        (Some(found), _) => Host::with_found(setup, found),
        (None, None) => unreachable!("a device in one network starts its node first"),
        (None, Some(node)) => {
            let id = networks
                .view()
                .first()
                .expect("the network that was just added");
            let relay = initial_desired
                .relay
                .unwrap_or_else(|| saved.relay_enabled());
            let egress_proxy = options.ephemeral
                && status_publisher.is_some()
                && !options.forward_bind.is_loopback();
            let state = DaemonState::new(
                node.clone(),
                id,
                relay,
                state_dir.clone(),
                egress_proxy,
                Arc::clone(&machine),
                networks,
            );
            if let Err(error) = state
                .bring_up(&initial_desired, !options.ephemeral, secret_sync)
                .await
            {
                stop_before_ready(&phase_tx, &shutdown_tx, serve).await;
                access_task.stop().await;
                let _ = node.shutdown().await;
                return Err(error);
            }
            Host::with_first(setup, state)
        }
    };

    let _ = phase_tx.send(HandlerPhase::Running(host.clone()));
    host.print_started(options.json);

    let secret_watcher = secret_sync.map(|(store, digest)| {
        spawn_secret_sync(
            store.clone(),
            state_dir.clone(),
            Arc::clone(digest),
            shutdown_rx.clone(),
        )
    });

    let status_watcher = status_publisher
        .zip(node.clone())
        .map(|(publisher, node)| spawn_status_sync(publisher, node, shutdown_rx.clone()));

    let mut removed_reason: Option<ErrorObject> = None;
    let waiting = wait_shutdown(shutdown_rx);
    let stop = async {
        let over = async {
            while let Some(ended) = ended_rx.recv().await {
                if host.network_ended(&ended).await {
                    return ended.error;
                }
            }
            std::future::pending().await
        };
        tokio::select! {
            _ = crate::sys::signal::shutdown() => {}
            _ = waiting => {}
            error = over => {
                removed_reason = Some(error);
            }
        }
    };
    until_stopped(stop, serve, &shutdown_tx).await;
    if let Some(task) = secret_watcher {
        task.abort();
    }
    if let Some(task) = status_watcher {
        task.abort();
    }
    access_task.stop().await;
    host.shutdown(removed_reason.is_some() && !options.ephemeral)
        .await;
    if let Some(error) = &removed_reason {
        if !options.ephemeral {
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
        machine.restart.lock().expect("restart").take()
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

async fn shut_down(node: Option<&Node>) {
    if let Some(node) = node {
        let _ = node.shutdown().await;
    }
}

/// Clears what another network left in the directory. True when it did.
pub(crate) fn settle_former_network(state_dir: &Path) -> Result<bool, ErrorObject> {
    let cleared = latchet_core::state::settle_former_network(&StateLocation::directory(state_dir))?;
    if cleared {
        tracing::warn!("this device is in another network now: the published ports, the forwards, and the router, gateway and exit node settings of the one before are cleared");
    }
    Ok(cleared)
}

/// How the node of the first network is started, without a join key.
fn first_config(
    options: &UpOptions,
    desired: &DeclarativeConfig,
    location: StateLocation,
) -> Result<NodeConfig, ErrorObject> {
    let mut config = NodeConfig::new(location).with_daemon(true);
    if let Some(name) = &options.name {
        config = config.with_name(NodeName::parse(name).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidName,
                format!("{name} is not a valid node name."),
            )
        })?);
    }
    if let Some(hostname) = &options.hostname {
        config = config.with_hostname(hostname.clone());
    }
    if options.gateway {
        config = config.with_gateway(true);
    }
    if options.router || desired.router == Some(true) {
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
    Ok(config)
}

async fn stop_before_ready(
    phase_tx: &watch::Sender<HandlerPhase<Host>>,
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
    if latchet_tun::joined::is_joined(state_dir) == Some(true) {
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

fn declares_expose(declared: &DeclarativeConfig, view: &ExposeView) -> bool {
    let mut exposes = declared.exposes.iter();
    exposes.any(|spec| spec.proto.as_str() == view.proto && spec.overlay_port == view.overlay_port)
}

fn declares_forward(declared: &DeclarativeConfig, view: &ForwardView) -> bool {
    let key = forward_key_of(view);
    let mut forwards = declared.forwards.iter();
    forwards.any(|spec| Some(&spec.key) == key.as_ref())
}

/// The declared-forward key that names the same local endpoint as a saved one.
fn forward_key_of(view: &ForwardView) -> Option<ForwardKey> {
    if view.unix {
        return Some(ForwardKey::Unix(PathBuf::from(&view.local)));
    }
    let port = view.local.rsplit_once(':')?.1.parse().ok()?;
    Some(if view.udp {
        ForwardKey::Udp(view.address, port)
    } else {
        ForwardKey::Tcp(view.address, port)
    })
}

/// The arguments of `latchet forward del` that name a saved forward.
fn forward_hint_target(view: &ForwardView) -> String {
    if view.unix {
        return format!("--unix {}", view.local);
    }
    let port = view.local.rsplit_once(':').map_or("", |(_, port)| port);
    let port = if view.address.is_some() {
        view.local.as_str()
    } else {
        port
    };
    if view.udp {
        format!("{port} --udp")
    } else {
        port.to_owned()
    }
}

/// Retries saved forwards that are not up and follows the machine's addresses
/// for forwards other machines reach. Sleeps without a timer when idle and
/// wakes on forward or network state changes.
///
/// A forward needs its peer in the network map, which may arrive after the
/// daemon starts, and its address, which DHCP or another Wi-Fi can take away.
fn spawn_saved_forwards(
    state: DaemonState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        drop(state.inner.restoring.lock().await);
        run_saved_forwards_loop(
            &state.inner.publications,
            &state.inner.forwards_wake,
            &mut shutdown_rx,
            CONFIG_POLL_INTERVAL,
            || {
                let state = state.clone();
                async move { state.addresses().await }
            },
            |view| {
                let state = state.clone();
                async move { state.restore_forward(&view).await }
            },
        )
        .await;
    })
}

async fn run_saved_forwards_loop<FAddr, AddrFut, FRestore, RestoreFut>(
    publications: &Mutex<Publications>,
    wake: &tokio::sync::Notify,
    shutdown_rx: &mut watch::Receiver<bool>,
    poll_interval: Duration,
    mut read_addresses: FAddr,
    mut restore_forward: FRestore,
) where
    FAddr: FnMut() -> AddrFut,
    AddrFut: Future<Output = std::io::Result<Addresses>>,
    FRestore: FnMut(ForwardView) -> RestoreFut,
    RestoreFut: Future<Output = Result<(), ErrorObject>>,
{
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        // Register the waiter before inspecting publications so a concurrent
        // forward addition cannot release the lock and notify before we wait.
        let notified = wake.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let (has_waiting, has_lan) = {
            let publications = publications.lock().expect("publications");
            (
                publications.has_waiting_saved_forwards(),
                publications.tracks_lan_forwards(),
            )
        };

        if !has_waiting && !has_lan {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = &mut notified => {}
            }
            continue;
        }

        let here = if has_lan {
            Some(read_addresses().await)
        } else {
            None
        };
        let (waiting, still_active) = {
            let mut publications = publications.lock().expect("publications");
            if let Some(here) = &here {
                let here = here.as_ref().ok();
                publications.follow_addresses(here.map(|here| |address| here.subnets(address)));
            }
            let waiting: Vec<ForwardView> = publications
                .saved()
                .forward
                .iter()
                .filter(|view| !publications.is_forward_running(&view.local, view.udp, view.unix))
                // One whose address is still away waits for it.
                .filter(|view| {
                    !here
                        .as_ref()
                        .is_some_and(|here| here.as_ref().is_ok_and(|here| here.away(view.address)))
                })
                .cloned()
                .collect();
            let still_active =
                publications.has_waiting_saved_forwards() || publications.tracks_lan_forwards();
            (waiting, still_active)
        };
        for view in waiting {
            let _ = restore_forward(view).await;
        }

        let needs_poll = if !still_active {
            false
        } else {
            let publications = publications.lock().expect("publications");
            publications.has_waiting_saved_forwards() || publications.tracks_lan_forwards()
        };
        if !needs_poll {
            continue;
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
            _ = &mut notified => {}
            _ = tokio::time::sleep(poll_interval) => {}
        }
    }
}

/// Reads host network interfaces on a blocking thread so kernel enumeration
/// does not stall a Tokio worker thread.
async fn read_interfaces_with<F>(read: F) -> std::io::Result<Interfaces>
where
    F: FnOnce() -> std::io::Result<Interfaces> + Send + 'static,
{
    tokio::task::spawn_blocking(read)
        .await
        .map_err(std::io::Error::other)?
}

/// The addresses of the machine as read once, and this node's tunnel.
struct Addresses {
    interfaces: Interfaces,
    tun: Option<String>,
    ip6: Option<std::net::Ipv6Addr>,
}

impl Addresses {
    /// The subnets of an address that other machines reach.
    fn subnets(&self, address: IpAddr) -> Result<Vec<IpNet>, ErrorObject> {
        self.interfaces
            .subnets_of(address, self.tun.as_deref(), self.ip6)
            .map_err(|why| match why {
                NotAttached::NotHere => ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("This machine does not have the address {address} now."),
                )
                .with_hint("Name an address this machine has on the local network."),
                NotAttached::Tunnel => ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{address} is this node's address inside the network, not on the local network."),
                )
                .with_hint("Members of the network use latchet expose. For machines without Latchet, name the local network address."),
            })
    }

    /// True for an address that other machines reach and no interface has.
    fn away(&self, address: Option<IpAddr>) -> bool {
        address.is_some_and(|address| !address.is_loopback() && !self.interfaces.has(address))
    }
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
        drop(state.inner.restoring.lock().await);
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
                                        .and_then(|next| next.with_usual_bind(state.inner.machine.forward_bind))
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
                    let has_pending_forwards = {
                        let pubs = state.inner.publications.lock().expect("publications");
                        current_desired
                            .forwards
                            .iter()
                            .any(|spec| !pubs.has_declarative_forward(spec))
                    };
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
                        state.wake_forwards();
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
            inactive: Vec::new(),
        }
    }

    fn status_view(&self, control_state: &str) -> Result<Value, ErrorObject> {
        value(self.status(control_state))
    }

    fn doctor_snapshot(&self, control_state: &str) -> Result<Value, ErrorObject> {
        value(self.snapshot(control_state))
    }

    fn snapshot(&self, control_state: &str) -> view::DoctorSnapshot {
        let (outbound_proxy, outbound_proxy_has_auth, outbound_no_proxy) =
            view::daemon_outbound_proxy();
        let control_endpoint = self
            .control_endpoint
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let server_key = self.server_key.lock().ok().and_then(|guard| guard.clone());
        view::DoctorSnapshot {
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
            bypass_interface: None,
            outbound_proxy,
            outbound_proxy_has_auth,
            outbound_no_proxy,
            control_endpoint,
            server_key,
        }
    }

    fn stop(&self) -> Result<Value, ErrorObject> {
        let _ = self.shutdown.send(true);
        value(json!({ "stopped": true, "logged_out": false }))
    }
}

#[derive(Clone)]
enum HandlerPhase<H: Clone = Host> {
    Waiting(WaitingStatus),
    Starting(WaitingStatus),
    Running(H),
    Stopped,
}

struct SwitchableHandler<H: Clone = Host> {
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
                            Method::Networks => return Ok(json!([])),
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
                        Method::Networks => return Ok(json!([])),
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

    fn handle_stream(&self, method: Method, params: Value) -> StreamHandlerFuture {
        let mut rx = self.phase.clone();
        Box::pin(async move {
            let current = rx.borrow_and_update().clone();
            match current {
                HandlerPhase::Running(state) => state.handle_stream(method, params).await,
                HandlerPhase::Stopped => Err(ErrorObject::from_code(ErrorCode::NotRunning)),
                HandlerPhase::Waiting(_) => Err(ErrorObject::new(
                    ErrorCode::ControlUnavailable,
                    "The daemon is waiting for a join key before starting the node.",
                )
                .with_hint("Provide the join key or wait for the Secret to be mounted.")),
                HandlerPhase::Starting(_) => Err(ErrorObject::new(
                    ErrorCode::ControlUnavailable,
                    "The daemon is still connecting to the control plane.",
                )
                .with_hint(
                    "Wait for the control check to pass, inspect the daemon log, and retry.",
                )),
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
    ///
    /// When `network` is set, only events belonging to that network id are
    /// returned before `limit` is applied, while `last_seq` still tracks the
    /// daemon bus so `--follow` polling stays synchronized.
    fn query(&self, after: u64, limit: usize, network: Option<&str>) -> EventsView {
        let buffer = self.buffer.lock().expect("event buffer");
        let limit = limit.clamp(1, EVENT_MAX);
        let matches_network = |event: &&EventView| match network {
            Some(id) => event.network.as_deref() == Some(id),
            None => true,
        };
        let events: Vec<EventView> = if after == 0 {
            let mut matched: Vec<EventView> = buffer
                .items
                .iter()
                .rev()
                .filter(matches_network)
                .take(limit)
                .cloned()
                .collect();
            matched.reverse();
            matched
        } else {
            buffer
                .items
                .iter()
                .filter(|event| event.seq > after)
                .filter(matches_network)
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
    state: DaemonState,
    network: NetworkId,
    bus: Arc<EventBus>,
    ended: mpsc::Sender<Ended>,
) -> JoinHandle<()> {
    let node = state.inner.node.clone();
    let id = network.to_string();
    tokio::spawn(async move {
        let mut events = node.events();
        // Catch a terminal removal that arrived before the broadcast receiver subscribed.
        if let ConnectionState::Failed(error) = node.status().state {
            if has_ended(&error) {
                let _ = ended.send(Ended { network, error }).await;
                return;
            }
        }
        while let Some(item) = events.recv_or_lag().await {
            let event = match item {
                Ok(event) => event,
                Err(_skipped) => {
                    if let ConnectionState::Failed(error) = node.status().state {
                        if has_ended(&error) {
                            let _ = ended.send(Ended { network, error }).await;
                            return;
                        }
                    }
                    state.wake_forwards();
                    continue;
                }
            };
            match event {
                NodeEvent::Control(ConnectionState::Failed(error)) if has_ended(&error) => {
                    let _ = ended.send(Ended { network, error }).await;
                    return;
                }
                NodeEvent::NetmapApplied { .. } | NodeEvent::Control(_) => {
                    state.wake_forwards();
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
                    network: Some(id.clone()),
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
                    network: Some(id.clone()),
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
                    network: Some(id.clone()),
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
                    network: Some(id.clone()),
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

/// One network this device is in, with its node running.
#[derive(Clone)]
pub struct DaemonState {
    inner: Arc<StateInner>,
}

struct StateInner {
    node: Node,
    network: NetworkId,
    networks: Arc<Networks>,
    peer_relay_host: Arc<crate::peer_relay::DaemonPeerRelayHost>,
    /// Where this network keeps its files.
    state_dir: PathBuf,
    publications: Mutex<Publications>,
    /// Wakes `spawn_saved_forwards` when forwards or network state change.
    forwards_wake: tokio::sync::Notify,
    /// Held while saved and declared ports come up beside the running
    /// network, so that what follows them does not start one twice.
    restoring: Arc<tokio::sync::Mutex<()>>,
    egress_proxy: bool,
    machine: Arc<Machine>,
}

/// What belongs to the device and not to one of its networks.
struct Machine {
    /// Where the settings of the device are, and the files of the first
    /// network.
    state_dir: PathBuf,
    socket_address: String,
    started_unix: u64,
    bus: Arc<EventBus>,
    /// The TUN bridge or the local proxy, and how applications reach the
    /// network through them.
    access: Arc<access::Access>,
    /// Whether this machine's traffic goes through an exit node.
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
    /// Ends this run of the daemon.
    shutdown: watch::Sender<bool>,
}

impl DaemonState {
    /// A network whose node runs. `relay` says whether the device offers to
    /// carry traffic for other nodes of it.
    fn new(
        node: Node,
        network: NetworkId,
        relay: bool,
        state_dir: PathBuf,
        egress_proxy: bool,
        machine: Arc<Machine>,
        networks: Arc<Networks>,
    ) -> Self {
        let mut slot: Option<Arc<crate::peer_relay::DaemonPeerRelayHost>> = None;
        node.install_peer_relay_host_with(|local_id, seed| {
            let host = crate::peer_relay::DaemonPeerRelayHost::new(local_id, seed, relay);
            slot = Some(Arc::clone(&host));
            host
        });
        node.set_peer_relay_offer_host(relay);
        Self {
            inner: Arc::new(StateInner {
                node,
                network,
                networks,
                peer_relay_host: slot.expect("daemon peer-relay host installed"),
                state_dir,
                publications: Mutex::new({
                    let mut publications = Publications::default();
                    publications.unsaved = !machine.persist;
                    publications
                }),
                forwards_wake: tokio::sync::Notify::new(),
                restoring: Arc::default(),
                egress_proxy,
                machine,
            }),
        }
    }

    /// Wakes the saved-forwards loop to re-check waiting or LAN forwards.
    fn wake_forwards(&self) {
        self.inner.forwards_wake.notify_one();
    }

    /// Publishes what the start declares and what earlier commands saved. An
    /// entry that cannot be used stops the start.
    async fn bring_up(
        &self,
        desired: &DeclarativeConfig,
        persist: bool,
        secret_sync: Option<&SecretSync>,
    ) -> Result<(), ErrorObject> {
        if !desired.is_empty() {
            self.reconcile_declarative(desired, true).await?;
            if let Some((store, digest)) = secret_sync {
                let mut guard = digest.lock().await;
                if let Err(error) = store
                    .push_if_changed(&self.inner.state_dir, &mut guard)
                    .await
                {
                    tracing::warn!(error = %error.message, "could not mirror updated node config to Kubernetes Secret");
                }
            }
        }
        if persist {
            self.restore_proxy().await?;
            self.load_saved()?;
            if let Some(error) = self.declared_twice(desired).into_iter().next() {
                return Err(error);
            }
            self.restore_saved(desired).await?;
        }
        Ok(())
    }

    /// Brings up what was declared and saved for one of several networks.
    /// What does not come up is logged: it must not take the network away.
    async fn restore_all(&self, declared: &DeclarativeConfig, network: NetworkId) {
        let mut failed = self.declared_twice(declared);
        if !declared.is_empty() {
            failed.extend(self.reconcile_declarative(declared, false).await.err());
        }
        failed.extend(self.restore_proxy().await.err());
        failed.extend(self.restore_saved(declared).await.err());
        for error in failed {
            tracing::warn!(%network, error = %error.message, "a saved port, forward or proxy of this network is not up");
        }
    }

    /// The local addresses of the names of this network. None when another
    /// network has its suffix on this device: they are that one's.
    fn names(&self) -> Option<Arc<crate::tun_names::LocalNames>> {
        let view = self.inner.networks.current();
        view.held_suffix(self.inner.network)?;
        self.inner.machine.access.names()
    }

    fn status(&self) -> StatusView {
        let mut view = {
            let publications = self.inner.publications.lock().expect("publications");
            status_view(
                &self.inner.node,
                &self.inner.state_dir,
                &self.inner.machine.socket_address,
                &publications,
                self.inner.machine.access.tun_view().as_ref(),
                self.inner.machine.started_unix,
            )
        };
        view.replicas = self.inner.node.chosen_replicas();
        view.access = self.inner.machine.access.view();
        view.peer_relay =
            view::peer_relay_view(&self.inner.node, self.inner.node.peer_relay_offer_host());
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
        let removed_exposes = {
            let mut publications = self.inner.publications.lock().expect("publications");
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
            let mut declared = self
                .inner
                .machine
                .declared
                .lock()
                .expect("declared settings");
            let was_declared = declared.iter().any(|name| name == "relay");
            declared.retain(|name| name != "router" && name != "relay");
            if let Some(router) = desired.router {
                declared.push("router".into());
                if self.inner.node.is_router() != router {
                    self.inner.node.set_router(router)?;
                }
            }
            let relay = match desired.relay {
                Some(on) => {
                    declared.push("relay".into());
                    Some(on)
                }
                None if was_declared => {
                    Some(self.inner.machine.saved_preferences()?.relay_enabled())
                }
                None => None,
            };
            if let Some(on) = relay {
                if self.inner.node.peer_relay_offer_host() != on {
                    self.inner.peer_relay_host.set_local_enabled(on);
                    self.inner.node.set_peer_relay_offer_host(on);
                }
            }
        }

        for spec in &desired.exposes {
            let already = {
                let publications = self.inner.publications.lock().expect("publications");
                publications.has_declarative_expose(spec)
            };
            if already {
                continue;
            }
            if let Err(error) = self.apply_declarative_expose(spec).await {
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

        let mut here: Option<std::io::Result<Addresses>> = None;
        for spec in &desired.forwards {
            let already = {
                let publications = self.inner.publications.lock().expect("publications");
                publications.has_declarative_forward(spec)
            };
            if already {
                continue;
            }
            // One that waits for its address is not tried until it is back.
            let waiting = self.declared_down(spec).filter(|view| {
                let publications = self.inner.publications.lock().expect("publications");
                publications.is_down(&view.local, view.udp)
            });
            if let Some(view) = waiting {
                let here = match &here {
                    Some(here) => here,
                    None => here.insert(self.addresses().await),
                };
                if here.as_ref().is_ok_and(|here| here.away(view.address)) {
                    continue;
                }
            }
            if let Err(error) = self.apply_declarative_forward(spec).await {
                let news = self.declared_down(spec).is_none_or(|view| {
                    let mut publications = self.inner.publications.lock().expect("publications");
                    publications.note_down(view, Some(spec.clone()), &error.message)
                });
                if news {
                    tracing::warn!(error = %error.message, "a declared forward is not up yet");
                }
            }
        }

        Ok(())
    }

    async fn apply_declarative_expose(&self, spec: &DeclarativeExpose) -> Result<(), ErrorObject> {
        match spec.proto {
            Proto::Tcp => {
                let local = latchet_core::services::parse_target(&spec.target, "local service")?;
                let handle = self
                    .inner
                    .node
                    .expose_tcp_with_options(
                        spec.overlay_port,
                        spec.target.clone(),
                        ExposeOptions {
                            proxy_protocol: spec.proxy_protocol,
                        },
                    )
                    .await?;
                let mut publications = self.inner.publications.lock().expect("publications");
                publications.add_declarative_tcp_expose(
                    handle,
                    spec.overlay_port,
                    local,
                    spec.clone(),
                )
            }
            Proto::Udp => {
                let local = config::parse_udp_expose_target(&spec.target)?;
                let listener = self.inner.node.bind_udp(spec.overlay_port).await?;
                let task = crate::daemon::publications::spawn_udp_forwarder(listener, local);
                let mut publications = self.inner.publications.lock().expect("publications");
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
        spec: &DeclarativeForward,
    ) -> Result<(), ErrorObject> {
        let forward = match (&spec.key, &spec.target) {
            (ForwardKey::Unix(path), ForwardTarget::Peer { node, port }) => {
                let handle = self
                    .inner
                    .node
                    .forward_unix(path.clone(), Target::from(node.clone()), *port)
                    .await?;
                Forwarded::unix(handle, path.display().to_string(), node.clone(), *port)
            }
            (ForwardKey::Tcp(address, local_port), target) => {
                let listener = self.listener(*address, *local_port, &spec.from).await?;
                match target {
                    ForwardTarget::Peer { node, port } => {
                        self.tcp_forward(listener, node, *port).await?
                    }
                    ForwardTarget::Via { router, host, port } => {
                        self.via_forward(listener, router, host, *port).await?
                    }
                }
            }
            (ForwardKey::Udp(address, local_port), ForwardTarget::Peer { node, port }) => {
                let listener = self.listener(*address, *local_port, &spec.from).await?;
                let peer = self.inner.node.resolve(&Target::from(node.clone()))?;
                self.udp_forward(listener, peer, node, *port).await?
            }
            _ => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Unsupported declarative forward combination.",
                ));
            }
        };
        {
            let mut publications = self.inner.publications.lock().expect("publications");
            publications.add_forward(forward.with_declarative(spec.clone()))?;
        }
        self.wake_forwards();
        Ok(())
    }

    /// How a declared forward with an address shows while it waits.
    fn declared_down(&self, spec: &DeclarativeForward) -> Option<ForwardView> {
        let (address, port, udp) = match spec.key {
            ForwardKey::Tcp(address, port) => (address?, port, false),
            ForwardKey::Udp(address, port) => (address?, port, true),
            ForwardKey::Unix(_) => return None,
        };
        let (node, remote, via, target) = match &spec.target {
            ForwardTarget::Peer { node, port } => (node, *port, None, None),
            ForwardTarget::Via { router, host, port } => {
                (router, *port, Some(router.clone()), Some(host.clone()))
            }
        };
        Some(ForwardView {
            via,
            target,
            address: Some(address),
            from: spec.from.iter().map(IpNet::to_string).collect(),
            ..loopback_forward(address, port, node, remote, udp)
        })
    }

    /// What a forward with an address needs to know about this machine.
    async fn addresses(&self) -> std::io::Result<Addresses> {
        let interfaces = read_interfaces_with(Interfaces::read).await?;
        Ok(Addresses {
            interfaces,
            tun: self.inner.machine.access.tun_device(),
            ip6: self.inner.node.netmap().map(|map| map.self_node.ip6),
        })
    }

    /// The address a command names; none for the usual one.
    fn named(&self, address: Option<IpAddr>) -> Option<IpAddr> {
        config::named_address(address, self.inner.machine.forward_bind)
    }

    /// Where a forward listens: the named address, or the usual one.
    async fn listener(
        &self,
        address: Option<IpAddr>,
        port: u16,
        from: &[IpNet],
    ) -> Result<Listener, ErrorObject> {
        let local = SocketAddr::new(address.unwrap_or(self.inner.machine.forward_bind), port);
        // A request that did not pass the command line gets the same rules.
        let address_checked = address.map(config::listen_address).transpose()?;
        let sources = match address_checked.filter(|address| !address.is_loopback()) {
            Some(address) => {
                let here = self.addresses().await.map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("The addresses of this machine could not be read: {error}."),
                    )
                    .with_hint("Try again.")
                })?;
                let allowed = config::allowed_sources(address, here.subnets(address)?, from)?;
                Some(Sources::new(local, allowed))
            }
            None => None,
        };
        Ok(Listener {
            local,
            address,
            from: from.to_vec(),
            sources,
        })
    }

    async fn tcp_forward(
        &self,
        listener: Listener,
        node: &str,
        port: u16,
    ) -> Result<Forwarded, ErrorObject> {
        let target = Target::from(node.to_owned());
        let handle = self
            .inner
            .node
            .forward_tcp_from(listener.local, target, port, listener.sources.clone())
            .await?;
        let local = handle.local_addr();
        Ok(Forwarded::tcp(handle, local, node.to_owned(), port).with_listener(listener))
    }

    async fn via_forward(
        &self,
        listener: Listener,
        router: &str,
        host: &str,
        port: u16,
    ) -> Result<Forwarded, ErrorObject> {
        let target = Target::from(router.to_owned());
        let handle = self
            .inner
            .node
            .forward_tcp_via_from(listener.local, target, host, port, listener.sources.clone())
            .await?;
        let local = handle.local_addr();
        Ok(
            Forwarded::via(handle, local, router.to_owned(), host.to_owned(), port)
                .with_listener(listener),
        )
    }

    async fn udp_forward(
        &self,
        listener: Listener,
        peer: latchet_proto::identity::NodeId,
        node: &str,
        port: u16,
    ) -> Result<Forwarded, ErrorObject> {
        let socket = UdpForwardSocket::bind(listener.local).await?;
        Ok(Forwarded::udp(
            socket,
            self.inner.node.clone(),
            peer,
            &listener,
            node.to_owned(),
            port,
        )
        .with_listener(listener))
    }
}

impl DaemonState {
    fn doctor(&self) -> view::DoctorSnapshot {
        let publications = self.inner.publications.lock().expect("publications");
        let mut snapshot = doctor_snapshot(
            &self.inner.node,
            &self.inner.state_dir,
            &self.inner.machine.socket_address,
            &publications,
            self.inner.machine.access.tun_view().as_ref(),
            self.names().as_deref(),
            self.inner.machine.started_unix,
        );
        snapshot.status.access = self.inner.machine.access.view();
        snapshot
    }

    /// Answers a request about this network.
    async fn execute(&self, method: Method, params: Value) -> Result<Value, ErrorObject> {
        match method {
            Method::Stats => value(self.inner.node.stats()),
            Method::Peers => value(peer_views(&self.inner.node, self.names().as_deref())),
            Method::Services => {
                let publications = self.inner.publications.lock().expect("publications");
                value(services_view(&self.inner.node, &publications))
            }
            Method::Expose => {
                let params: ExposeParams = decode(params)?;
                if let Some(view) = requested_expose(&params).filter(|view| self.has_expose(view)) {
                    return already_there(&view);
                }
                let view = self.expose(params).await?;
                self.remember_exposes(std::slice::from_ref(&view))?;
                value(view)
            }
            Method::ExposePorts => {
                let mut params: ExposePortsParams = decode(params)?;
                check_port_list(&params.ports)?;
                let (there, missing): (Vec<_>, Vec<_>) = params.ports.iter().partition(|port| {
                    requested_expose_port(&params, **port)
                        .is_some_and(|view| self.has_expose(&view))
                });
                let mut answer = Vec::new();
                for port in there {
                    if let Some(view) = requested_expose_port(&params, port) {
                        answer.push(already_there(&view)?);
                    }
                }
                if !missing.is_empty() {
                    params.ports = missing;
                    let views = self.expose_ports(params).await?;
                    self.remember_exposes(&views)?;
                    for view in views {
                        answer.push(value(view)?);
                    }
                }
                value(answer)
            }
            Method::ExposeAll => {
                let params: ExposeAllParams = decode(params)?;
                self.expose_all(params.on)
            }
            Method::Unexpose => {
                let params: UnexposeParams = decode(params)?;
                self.unexpose(params)
            }
            Method::Forward => {
                let mut params: ForwardParams = decode(params)?;
                params.address = self.named(params.address);
                let same = requested_forward(&params, self.inner.machine.forward_bind)
                    .and_then(|view| self.same_forward(&view));
                if let Some(view) = same {
                    return already_there(&view);
                }
                let view = self.forward(params).await?;
                self.remember_forwards(std::slice::from_ref(&view))?;
                value(view)
            }
            Method::ForwardPorts => {
                let mut params: ForwardPortsParams = decode(params)?;
                params.address = self.named(params.address);
                check_port_list(
                    &params
                        .ports
                        .iter()
                        .map(|pair| pair.local)
                        .collect::<Vec<_>>(),
                )?;
                let bind = self.inner.machine.forward_bind;
                let mut answer = Vec::new();
                let mut missing = Vec::new();
                for pair in std::mem::take(&mut params.ports) {
                    let view = asked_forward(
                        loopback_forward(
                            params.address.unwrap_or(bind),
                            pair.local,
                            &params.node,
                            pair.remote,
                            params.udp,
                        ),
                        params.address,
                        &params.from,
                    );
                    if let Some(view) = self.same_forward(&view) {
                        answer.push(already_there(&view)?);
                    } else {
                        missing.push(pair);
                    }
                }
                if !missing.is_empty() {
                    params.ports = missing;
                    let views = self.forward_ports(params).await?;
                    self.remember_forwards(&views)?;
                    for view in views {
                        answer.push(value(view)?);
                    }
                }
                value(answer)
            }
            Method::ForwardVia => {
                let mut params: ForwardViaParams = decode(params)?;
                params.address = self.named(params.address);
                let same = ForwardView {
                    via: Some(params.node.clone()),
                    target: Some(params.host.clone()),
                    ..loopback_forward(
                        params.address.unwrap_or(self.inner.machine.forward_bind),
                        params.local_port,
                        &params.node,
                        params.port,
                        false,
                    )
                };
                let same = asked_forward(same, params.address, &params.from);
                if let Some(same) = self.same_forward(&same) {
                    return already_there(&same);
                }
                let view = self.forward_via(params).await?;
                self.remember_forwards(std::slice::from_ref(&view))?;
                value(view)
            }
            Method::Unforward => {
                let params: UnforwardParams = decode(params)?;
                self.unforward(params)
            }
            Method::Routes => value(route_views(&self.inner.node)),
            Method::Proxy => {
                let params: ProxyParams = decode(params)?;
                self.proxy(params).await
            }
            Method::Ping => {
                let params: PingParams = decode(params)?;
                self.ping(params).await
            }
            // About the whole device; the host answers them.
            Method::Status
            | Method::Doctor
            | Method::Events
            | Method::ExitNodes
            | Method::Set
            | Method::Settings
            | Method::LocalProxy
            | Method::Down
            | Method::Networks
            | Method::Join
            | Method::Leave => Err(ErrorObject::from_code(ErrorCode::UnknownMethod)),
            Method::DialCheck => {
                let params: DialCheckParams = decode(params)?;
                self.dial_check(params).await
            }
            Method::Dial => Err(ErrorObject::new(
                ErrorCode::Unsupported,
                "The dial method requires a streaming daemon connection.",
            )),
            Method::PolicyExplain => {
                let params: PolicyExplainParams = decode(params)?;
                let publications = self.inner.publications.lock().expect("publications");
                crate::policy::explain(
                    &self.inner.node,
                    &params.src,
                    &params.dst,
                    &params.port,
                    &publications.published_ports(),
                    |port| publications.all_tcp().is_some_and(|all| all.covers(port)),
                )
            }
            Method::PolicyDraftCheck => {
                let params: PolicyDraftCheckParams = decode(params)?;
                crate::policy::draft_check(&self.inner.node, &params.policy)
            }
            Method::RequestAccess => {
                let params: RequestAccessDaemonParams = decode(params)?;
                self.request_access(params).await
            }
            Method::ListAccessRequests => self.list_access_requests().await,
        }
    }

    fn has_expose(&self, view: &ExposeView) -> bool {
        let publications = self.inner.publications.lock().expect("publications");
        publications.has_same_expose(view)
    }

    fn same_forward(&self, view: &ForwardView) -> Option<ForwardView> {
        let publications = self.inner.publications.lock().expect("publications");
        publications.same_forward(view)
    }

    /// Saves ports a command published, so the next start restores them.
    ///
    /// A failed write takes the new ports down again: a port the node reports
    /// as published but would lose at the next start is worse than an error now.
    fn remember_exposes(&self, views: &[ExposeView]) -> Result<(), ErrorObject> {
        if !self.inner.machine.persist {
            return Ok(());
        }
        let mut publications = self.inner.publications.lock().expect("publications");
        let mut next = publications.saved().clone();
        for view in views {
            next.remove_expose(&view.proto, view.overlay_port);
        }
        next.expose.extend(views.iter().cloned());
        if let Err(error) = next.store(&self.inner.state_dir) {
            for view in views {
                let _ = publications.remove_expose(proto_of(&view.proto), view.overlay_port);
            }
            return Err(error);
        }
        *publications.saved_mut() = next;
        Ok(())
    }

    /// Saves forwards a command started, like [`DaemonState::remember_exposes`].
    fn remember_forwards(&self, views: &[ForwardView]) -> Result<(), ErrorObject> {
        let mut publications = self.inner.publications.lock().expect("publications");
        let mut next = publications.saved().clone();
        for view in views {
            next.remove_forward(&view.local, view.udp, view.unix);
        }
        // A node without saved state still remembers a forward with an address,
        // so that it starts again when the address comes back.
        let persist = self.inner.machine.persist;
        let kept = views
            .iter()
            .filter(|view| persist || view.address.is_some());
        next.forward.extend(kept.map(|view| ForwardView {
            // What holds now, not what was asked for.
            sources: Vec::new(),
            ..view.clone()
        }));
        let stored = match persist {
            true => next.store(&self.inner.state_dir),
            false => Ok(()),
        };
        if let Err(error) = stored {
            for view in views {
                let _ = publications.remove_forward(&view.local, view.udp, view.unix);
            }
            return Err(error);
        }
        *publications.saved_mut() = next;
        drop(publications);
        self.wake_forwards();
        Ok(())
    }

    /// Publishes every TCP port, or stops doing so, and saves the choice.
    ///
    /// The answer says whether anything changed. Ports published on their own
    /// are left alone either way.
    fn expose_all(&self, on: bool) -> Result<Value, ErrorObject> {
        let mut publications = self.inner.publications.lock().expect("publications");
        let running = publications.all_tcp().is_some();
        let mut next = publications.saved().clone();
        next.all_tcp = on && self.inner.machine.persist;
        let changed = running != on || publications.saved().all_tcp != next.all_tcp;
        let started = if on && !running {
            Some(self.inner.node.expose_all_tcp()?)
        } else {
            None
        };
        // Closing comes before the write: a state directory that cannot be
        // written must not keep the ports open.
        if !on {
            publications.set_all_tcp(None);
        }
        if self.inner.machine.persist {
            next.store(&self.inner.state_dir)?;
        }
        if started.is_some() {
            publications.set_all_tcp(started);
        }
        *publications.saved_mut() = next;
        Ok(json!({ "all_tcp": on, "changed": changed }))
    }

    /// Stops publishing ports that commands published, all or none, and forgets
    /// them so the next start does not bring them back.
    fn unexpose(&self, params: UnexposeParams) -> Result<Value, ErrorObject> {
        check_port_list(&params.ports)?;
        let proto = if params.udp { Proto::Udp } else { Proto::Tcp };
        let mut publications = self.inner.publications.lock().expect("publications");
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
        if self.inner.machine.persist {
            next.store(&self.inner.state_dir)?;
        }
        *publications.saved_mut() = next;
        value(removed)
    }

    /// Stops forwards that commands started, like [`DaemonState::unexpose`].
    fn unforward(&self, params: UnforwardParams) -> Result<Value, ErrorObject> {
        let (locals, udp, unix) = match (&params.unix, params.ports.is_empty()) {
            (Some(path), true) if !params.udp => (vec![path.clone()], false, true),
            (None, false) => {
                check_port_list(&params.ports)?;
                let locals = params.locals(self.inner.machine.forward_bind);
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
        let mut publications = self.inner.publications.lock().expect("publications");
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
            // A saved entry that does not run has only its reason to drop.
            publications.clear_down(local, udp);
        }
        let mut next = publications.saved().clone();
        for local in &locals {
            next.remove_forward(local, udp, unix);
        }
        if self.inner.machine.persist {
            next.store(&self.inner.state_dir)?;
        }
        *publications.saved_mut() = next;
        drop(publications);
        self.wake_forwards();
        value(removed)
    }

    /// Reads the ports and forwards that commands saved at an earlier run.
    fn load_saved(&self) -> Result<(), ErrorObject> {
        let saved = saved::SavedPublications::load(&self.inner.state_dir)?;
        *self
            .inner
            .publications
            .lock()
            .expect("publications")
            .saved_mut() = saved;
        self.wake_forwards();
        Ok(())
    }

    /// An error for every saved entry on a port or local endpoint that this
    /// start declares as well: the two would disagree about what runs there,
    /// and neither may silently win.
    fn declared_twice(&self, declared: &DeclarativeConfig) -> Vec<ErrorObject> {
        let saved = {
            let publications = self.inner.publications.lock().expect("publications");
            publications.saved().clone()
        };
        let mut errors = Vec::new();
        for view in &saved.expose {
            if declares_expose(declared, view) {
                errors.push(ErrorObject::new(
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
            if declares_forward(declared, view) {
                errors.push(ErrorObject::new(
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
        errors
    }

    /// Starts what [load_saved](Self::load_saved) found and `declared` does
    /// not name. An entry that cannot come up now (a busy local port, a service
    /// name that does not resolve) is logged and kept; forwards are tried
    /// again until they work.
    async fn restore_saved(&self, declared: &DeclarativeConfig) -> Result<(), ErrorObject> {
        let saved = {
            let mut publications = self.inner.publications.lock().expect("publications");
            let saved = publications.saved().clone();
            if saved.all_tcp && publications.all_tcp().is_none() {
                publications.set_all_tcp(Some(self.inner.node.expose_all_tcp()?));
            }
            saved
        };
        // A command can take an entry back while the ones before it come up.
        let kept = |check: &dyn Fn(&saved::SavedPublications) -> bool| {
            check(
                self.inner
                    .publications
                    .lock()
                    .expect("publications")
                    .saved(),
            )
        };
        for view in &saved.expose {
            if declares_expose(declared, view)
                || !kept(&|saved| saved.has_expose(&view.proto, view.overlay_port))
            {
                continue;
            }
            let params = ExposeParams {
                port: view.overlay_port,
                as_port: None,
                target: Some(view.local.clone()),
                proto: Some(view.proto.clone()),
                proxy_protocol: view.proxy_protocol,
            };
            if let Err(error) = self.expose(params).await {
                tracing::warn!(
                    proto = view.proto,
                    port = view.overlay_port,
                    error = %error.message,
                    "could not restore a saved published port"
                );
            } else {
                // Taken back while the server was asked: it does not stay open.
                let mut publications = self.inner.publications.lock().expect("publications");
                if !publications
                    .saved()
                    .has_expose(&view.proto, view.overlay_port)
                {
                    let _ = publications.remove_expose(proto_of(&view.proto), view.overlay_port);
                }
            }
        }
        for view in &saved.forward {
            if declares_forward(declared, view)
                || !kept(&|saved| saved.has_forward(&view.local, view.udp, view.unix))
            {
                continue;
            }
            if let Err(error) = self.restore_forward(view).await {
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
    async fn restore_forward(&self, view: &ForwardView) -> Result<(), ErrorObject> {
        let running = {
            let publications = self.inner.publications.lock().expect("publications");
            publications.is_forward_running(&view.local, view.udp, view.unix)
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
        let started = if let Some(host) = &view.target {
            let params = ForwardViaParams {
                local_port: local_port()?,
                node: view.node.clone(),
                host: host.clone(),
                port: view.port,
                address: view.address,
                from: view.from.clone(),
            };
            self.forward_via(params).await.map(drop)
        } else {
            let params = ForwardParams {
                local_port: if view.unix { None } else { Some(local_port()?) },
                node: view.node.clone(),
                port: view.port,
                unix: view.unix.then(|| view.local.clone()),
                udp: view.udp,
                address: view.address,
                from: view.from.clone(),
            };
            self.forward(params).await.map(drop)
        };
        if let Err(error) = &started {
            if view.address.is_some() {
                let mut publications = self.inner.publications.lock().expect("publications");
                if publications
                    .saved()
                    .has_forward(&view.local, view.udp, view.unix)
                {
                    publications.note_down(view.clone(), None, &error.message);
                }
            }
        }
        started?;
        // Taken back while the port was opened: it does not stay open.
        let mut publications = self.inner.publications.lock().expect("publications");
        if !publications
            .saved()
            .has_forward(&view.local, view.udp, view.unix)
        {
            let _ = publications.remove_forward(&view.local, view.udp, view.unix);
        }
        Ok(())
    }

    fn check_expose_not_duplicate(
        &self,
        proto: Proto,
        overlay_port: u16,
    ) -> Result<(), ErrorObject> {
        let existing = {
            let publications = self.inner.publications.lock().expect("publications");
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

    fn check_forward_not_duplicate(
        &self,
        local: &str,
        udp: bool,
        unix: bool,
    ) -> Result<(), ErrorObject> {
        let existing = {
            let publications = self.inner.publications.lock().expect("publications");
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
                let bind = self.inner.machine.forward_bind;
                let port = match local.parse::<SocketAddr>() {
                    Ok(at) if at.ip() == bind => at.port().to_string(),
                    _ => local.to_owned(),
                };
                if udp {
                    format!("{port} --udp")
                } else {
                    port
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

    async fn expose(&self, params: ExposeParams) -> Result<ExposeView, ErrorObject> {
        let overlay_port = params.as_port.unwrap_or(params.port);
        let target = params
            .target
            .unwrap_or_else(|| format!("127.0.0.1:{}", params.port));
        let local = latchet_core::services::parse_target(&target, "local service")?;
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
                self.check_expose_not_duplicate(Proto::Udp, overlay_port)?;
                let local = udp_target(local)?;
                let listener = self.inner.node.bind_udp(overlay_port).await?;
                let task = crate::daemon::publications::spawn_udp_forwarder(listener, local);
                {
                    let mut publications = self.inner.publications.lock().expect("publications");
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
                self.check_expose_not_duplicate(Proto::Tcp, overlay_port)?;
                let handle = self
                    .inner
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
                    let mut publications = self.inner.publications.lock().expect("publications");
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

    /// Publishes several ports of one protocol: every port or none.
    ///
    /// Each port is bound first and recorded afterwards, so a failure on any
    /// port drops the ones already bound and leaves the table untouched.
    async fn expose_ports(
        &self,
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
            self.stage_expose(port, host, udp, proxy_protocol)
        })
        .await?;
        let views: Vec<ExposeView> = staged.iter().map(StagedExpose::view).collect();
        {
            let mut publications = self.inner.publications.lock().expect("publications");
            publications.add_staged_exposes(staged)?;
        }
        Ok(views)
    }

    async fn stage_expose(
        &self,
        port: u16,
        host: &str,
        udp: bool,
        proxy_protocol: bool,
    ) -> Result<StagedExpose, ErrorObject> {
        self.check_expose_not_duplicate(if udp { Proto::Udp } else { Proto::Tcp }, port)?;
        let target = format!("{host}:{port}");
        let local = latchet_core::services::parse_target(&target, "local service")?;
        if udp {
            let local = udp_target(local)?;
            let listener = self.inner.node.bind_udp(port).await?;
            let task = crate::daemon::publications::spawn_udp_forwarder(listener, local);
            Ok(StagedExpose::Udp(UdpExposed::new(port, local, task)))
        } else {
            let handle = self
                .inner
                .node
                .expose_tcp_with_options(port, target, ExposeOptions { proxy_protocol })
                .await?;
            Ok(StagedExpose::Tcp(Exposed::new(handle, port, local)))
        }
    }

    /// Forwards several loopback ports to one node: every port or none; see
    /// [`DaemonState::expose_ports`].
    async fn forward_ports(
        &self,
        params: ForwardPortsParams,
    ) -> Result<Vec<ForwardView>, ErrorObject> {
        let locals: Vec<u16> = params.ports.iter().map(|pair| pair.local).collect();
        let remotes: Vec<u16> = params.ports.iter().map(|pair| pair.remote).collect();
        check_port_list(&locals)?;
        check_port_list(&remotes)?;
        let peer = self
            .inner
            .node
            .resolve(&Target::from(params.node.clone()))?;
        let remote_of: std::collections::HashMap<u16, u16> = params
            .ports
            .iter()
            .map(|pair| (pair.local, pair.remote))
            .collect();
        let node = params.node.as_str();
        let udp = params.udp;
        let from = config::lan_sources(params.address, &params.from)?;
        let (address, from) = (params.address, &from);
        let staged = stage_all(&locals, |local| {
            let remote = remote_of[&local];
            async move {
                let listener = self.listener(address, local, from).await;
                self.stage_forward(listener, remote, node, peer, udp).await
            }
        })
        .await?;
        let views: Vec<ForwardView> = staged.iter().map(Forwarded::view).collect();
        {
            let mut publications = self.inner.publications.lock().expect("publications");
            publications.add_forwards(staged)?;
        }
        self.wake_forwards();
        Ok(views)
    }

    async fn stage_forward(
        &self,
        listener: Result<Listener, ErrorObject>,
        remote_port: u16,
        node: &str,
        peer: latchet_proto::identity::NodeId,
        udp: bool,
    ) -> Result<Forwarded, ErrorObject> {
        let listener = listener?;
        self.check_forward_not_duplicate(&listener.local.to_string(), udp, false)?;
        if udp {
            self.udp_forward(listener, peer, node, remote_port).await
        } else {
            self.tcp_forward(listener, node, remote_port).await
        }
    }

    async fn forward(&self, params: ForwardParams) -> Result<ForwardView, ErrorObject> {
        let endpoint = forward_endpoint(params.local_port, params.unix, params.udp)?;
        let from = config::lan_sources(params.address, &params.from)?;
        let peer = self
            .inner
            .node
            .resolve(&Target::from(params.node.clone()))?;
        let forward = match endpoint {
            ForwardEndpoint::Tcp(port) => {
                let listener = self.listener(params.address, port, &from).await?;
                self.check_forward_not_duplicate(&listener.local.to_string(), false, false)?;
                self.tcp_forward(listener, &params.node, params.port)
                    .await?
            }
            ForwardEndpoint::Udp(port) => {
                let listener = self.listener(params.address, port, &from).await?;
                self.check_forward_not_duplicate(&listener.local.to_string(), true, false)?;
                self.udp_forward(listener, peer, &params.node, params.port)
                    .await?
            }
            ForwardEndpoint::Unix(path) => {
                if params.address.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "A Unix socket forward has no address.",
                    )
                    .with_hint("Leave out the address, or use a port instead of --unix."));
                }
                let local = path.display().to_string();
                self.check_forward_not_duplicate(&local, false, true)?;
                let handle = self
                    .inner
                    .node
                    .forward_unix(path.clone(), Target::from(params.node.clone()), params.port)
                    .await?;
                Forwarded::unix(handle, local, params.node, params.port)
            }
        };
        self.keep_forward(forward)
    }

    async fn forward_via(&self, params: ForwardViaParams) -> Result<ForwardView, ErrorObject> {
        let from = config::lan_sources(params.address, &params.from)?;
        let listener = self
            .listener(params.address, params.local_port, &from)
            .await?;
        self.check_forward_not_duplicate(&listener.local.to_string(), false, false)?;
        let forward = self
            .via_forward(listener, &params.node, &params.host, params.port)
            .await?;
        self.keep_forward(forward)
    }

    fn keep_forward(&self, forward: Forwarded) -> Result<ForwardView, ErrorObject> {
        let view = forward.view();
        {
            let mut publications = self.inner.publications.lock().expect("publications");
            publications.add_forward(forward)?;
        }
        self.wake_forwards();
        Ok(view)
    }

    /// Returns the token protected proxy's address, starting the proxy the first
    /// time. The address is saved so the next start brings the same one back;
    /// `new` gives it a new token on the same port and the old token stops
    /// working at once.
    async fn proxy(&self, params: ProxyParams) -> Result<Value, ErrorObject> {
        let rotating = params.new;
        let port = {
            let mut publications = self.inner.publications.lock().expect("publications");
            if !rotating {
                if let Some(view) = publications.proxy_view() {
                    return value(view);
                }
            }
            // Dropping the running proxy closes its tunnels and its port.
            publications.take_proxy().map(|proxy| proxy.port())
        };
        let port = match port {
            Some(port) => port,
            None if self.inner.machine.persist => saved::SavedProxy::load(&self.inner.state_dir)?
                .map(|saved| saved.port)
                .unwrap_or(0),
            None => 0,
        };
        let token = latchet_core::services::new_proxy_token()?;
        let mut attempts = 0;
        let proxy = loop {
            match self
                .inner
                .node
                .proxy_with(port, rotating.then(|| token.clone()))
                .await
            {
                Ok(proxy) => break proxy,
                // The port of the proxy that was just dropped may take a moment to free.
                Err(_) if rotating && attempts < 20 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        };
        if self.inner.machine.persist {
            let saved = saved::SavedProxy {
                port: proxy.port(),
                token: proxy.token().to_owned(),
            };
            saved.store(&self.inner.state_dir)?;
        }
        let mut publications = self.inner.publications.lock().expect("publications");
        value(publications.set_proxy(proxy))
    }

    /// Brings back the proxy address an earlier run handed out, on the same
    /// port with the same token. A port that is taken stops the start: the
    /// address stored in other programs must not silently move.
    async fn restore_proxy(&self) -> Result<(), ErrorObject> {
        let Some(saved) = saved::SavedProxy::load(&self.inner.state_dir)? else {
            return Ok(());
        };
        let proxy = self
            .inner
            .node
            .proxy_with(saved.port, Some(saved.token))
            .await?;
        let mut publications = self.inner.publications.lock().expect("publications");
        publications.set_proxy(proxy);
        Ok(())
    }

    async fn ping(&self, params: PingParams) -> Result<Value, ErrorObject> {
        let timeout = match params.timeout_ms {
            Some(0) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Ping timeout must be greater than zero.",
                )
                .with_hint(
                    "Pass a positive duration, for example --timeout 5s or --timeout 500ms.",
                ));
            }
            Some(ms) => Some(Duration::from_millis(ms)),
            None => None,
        };
        let target = Target::from(params.node.clone());
        // A peer that joined moments ago may not be in this node's map yet: the
        // map reaches the daemon through the push path, after the peer's own
        // registration returned. Waiting briefly here keeps a name that was just
        // created from looking like a typo to a user or a script; a malformed
        // name and every other error return immediately.
        let peer = resolve_for_ping(|| self.inner.node.resolve(&target))
            .await
            .map_err(|error| {
                if error.code == ErrorCode::NotFound {
                    error.with_hint("Run latchet peers to list the peers visible to this node. A node it has no access to is not listed: ask an administrator to allow it.")
                } else {
                    error
                }
            })?;
        if peer == self.inner.node.node_id() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{} is this node itself.", params.node),
            )
            .with_hint("Ping another node. latchet peers lists them."));
        }
        let started = Instant::now();
        let first = match timeout {
            Some(limit) => match tokio::time::timeout(limit, self.inner.node.ping(peer)).await {
                Ok(result) => result,
                Err(_) => Err(ping_timeout_error(&params.node, limit)),
            },
            None => self.inner.node.ping(peer).await,
        };
        if let Err(error) = first {
            let offline = self
                .inner
                .node
                .status()
                .peers
                .iter()
                .find(|entry| entry.peer.key == peer)
                .is_some_and(|entry| !entry.online);
            return Err(ping_error(&params.node, offline, error));
        }
        // The first ping may have opened the connection; the second one tells
        // how long a message takes there and back.
        let connected_ms = started.elapsed().as_millis() as u64;
        let second_started = Instant::now();
        let second = match timeout {
            Some(limit) => {
                let remaining = limit.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    Err(ping_timeout_error(&params.node, limit))
                } else {
                    match tokio::time::timeout(remaining, self.inner.node.ping(peer)).await {
                        Ok(result) => result,
                        Err(_) => Err(ping_timeout_error(&params.node, limit)),
                    }
                }
            }
            None => self.inner.node.ping(peer).await,
        };
        let elapsed_ms = match second {
            Ok(()) => second_started.elapsed().as_millis() as u64,
            Err(_) => connected_ms,
        };
        let status = self.inner.node.status();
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

    async fn request_access(
        &self,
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
        if let Some(suffix) = self
            .inner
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
        let result = self
            .inner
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

    async fn list_access_requests(&self) -> Result<Value, ErrorObject> {
        let list = self
            .inner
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

    async fn dial_check(&self, params: DialCheckParams) -> Result<Value, ErrorObject> {
        let target = Target::from(params.node.clone());

        let started = Instant::now();
        let dial = async {
            match params.proto.as_str() {
                "udp" => {
                    let socket = self
                        .inner
                        .node
                        .dial_udp_target(&target, params.port)
                        .await?;
                    socket.close();
                    Ok::<(), ErrorObject>(())
                }
                _ => {
                    let stream = self
                        .inner
                        .node
                        .dial_tcp_target(&target, params.port)
                        .await?;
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

    async fn dial_stream(&self, params: DialParams) -> Result<(Value, BoxedStream), ErrorObject> {
        if params.port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Port 0 is not a valid port.",
            )
            .with_hint("Use a port from 1 to 65535."));
        }
        let host = params.node.trim();
        if host.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidName,
                "The target host cannot be empty.",
            )
            .with_hint("Specify a peer name, custom name, or node ID."));
        }
        let target = Target::from(host.to_owned());
        let stream = self
            .inner
            .node
            .dial_tcp_target(&target, params.port)
            .await?;
        let peer = stream.peer().to_hex();
        Ok((
            json!({
                "connected": true,
                "peer": peer,
                "port": params.port,
            }),
            Box::new(stream),
        ))
    }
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
}

/// Parameters of `expose_all`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposeAllParams {
    on: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnexposeParams {
    /// Overlay ports to stop publishing.
    ports: Vec<u16>,
    #[serde(default)]
    udp: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnforwardParams {
    /// Local ports to stop forwarding.
    #[serde(default)]
    ports: Vec<u16>,
    /// The address the forwards listen on, when it is not the usual one.
    address: Option<IpAddr>,
    /// Local Unix socket path to stop forwarding.
    unix: Option<String>,
    #[serde(default)]
    udp: bool,
}

impl UnforwardParams {
    fn locals(&self, bind: IpAddr) -> Vec<String> {
        let address = self.address.unwrap_or(bind);
        self.ports
            .iter()
            .map(|port| SocketAddr::new(address, *port).to_string())
            .collect()
    }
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
    address: Option<IpAddr>,
    #[serde(default)]
    from: Vec<String>,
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
        address: None,
        from: Vec::new(),
        sources: Vec::new(),
        not_running: None,
    }
}

/// The view a running forward would have for this address and these ranges.
fn asked_forward(view: ForwardView, address: Option<IpAddr>, from: &[String]) -> ForwardView {
    let from = from.iter().map(|text| match text.parse::<IpNet>() {
        Ok(net) => net.to_string(),
        Err(_) => text.clone(),
    });
    ForwardView {
        address,
        from: from.collect(),
        ..view
    }
}

fn requested_forward(params: &ForwardParams, bind: std::net::IpAddr) -> Option<ForwardView> {
    match (params.local_port, &params.unix) {
        (Some(local), None) => Some(asked_forward(
            loopback_forward(
                params.address.unwrap_or(bind),
                local,
                &params.node,
                params.port,
                params.udp,
            ),
            params.address,
            &params.from,
        )),
        (None, Some(path)) if !params.udp => Some(ForwardView {
            local: path.clone(),
            node: params.node.clone(),
            port: params.port,
            via: None,
            target: None,
            unix: true,
            udp: false,
            address: None,
            from: Vec::new(),
            sources: Vec::new(),
            not_running: None,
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
    /// Address to listen on; the usual one when absent.
    address: Option<IpAddr>,
    /// Ranges that may connect to an address other machines reach.
    #[serde(default)]
    from: Vec<String>,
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
    address: Option<IpAddr>,
    #[serde(default)]
    from: Vec<String>,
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

fn ping_timeout_error(node: &str, timeout: Duration) -> ErrorObject {
    let ms = timeout.as_millis();
    let label = if ms.is_multiple_of(1_000) {
        format!("{}s", ms / 1_000)
    } else {
        format!("{ms}ms")
    };
    ErrorObject::new(
        ErrorCode::Timeout,
        format!("{node} did not answer within {label}."),
    )
    .with_hint("Increase --timeout or check that the peer is reachable with latchet peers.")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PingParams {
    node: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyParams {
    #[serde(default)]
    new: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DownParams {
    #[serde(default)]
    logout: bool,
    /// Leaves every network. Without it a device in several leaves none.
    #[serde(default)]
    all: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DialCheckParams {
    node: String,
    port: u16,
    #[serde(default = "default_proto")]
    proto: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DialParams {
    node: String,
    port: u16,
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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyDraftCheckParams {
    policy: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestAccessDaemonParams {
    target: String,
    #[serde(default = "default_proto")]
    proto: String,
    port: u16,
    reason: String,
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

/// Merges CLI `--exit-node` with saved preferences (root and further networks)
/// and returns the effective `UpOptions` plus any preference update to save to
/// root `node-config.json`.
fn resolve_startup_exit(
    options: &UpOptions,
    saved: &latchet_core::state::NodePreferences,
    found: Option<&host::Found>,
) -> (UpOptions, Option<latchet_core::state::ExitNodePreference>) {
    let mut merged = settings::with_saved(options, saved);
    let further_exit = found.is_some_and(|found| found.exit_on);
    if further_exit && matches!(merged.exit_node, None | Some(settings::ExitNodeStart::Keep)) {
        merged.exit_node = Some(settings::ExitNodeStart::Explicit(
            match found.and_then(|found| found.exit_peer) {
                Some(key) => settings::ExitNodeArg::Peer(key.to_hex()),
                None => settings::ExitNodeArg::Auto,
            },
        ));
    }
    if merged.exit_node == Some(settings::ExitNodeStart::Keep) {
        merged.exit_node = Some(settings::ExitNodeStart::Explicit(
            settings::ExitNodeArg::Auto,
        ));
    }
    // The option does not say whose exit node. Once the chosen one is gone,
    // no other network takes its place by itself.
    let none = found.is_some_and(|found| found.exit == Some(NO_EXIT));
    let next_pref = if !further_exit && !none {
        options
            .exit_node
            .as_ref()
            .and_then(|flagged| match flagged {
                settings::ExitNodeStart::Keep => saved
                    .exit_node_preference()
                    .is_off()
                    .then_some(latchet_core::state::ExitNodePreference::Auto),
                settings::ExitNodeStart::Explicit(settings::ExitNodeArg::Off) => {
                    Some(latchet_core::state::ExitNodePreference::Off)
                }
                settings::ExitNodeStart::Explicit(settings::ExitNodeArg::Auto) => {
                    Some(latchet_core::state::ExitNodePreference::Auto)
                }
                settings::ExitNodeStart::Explicit(settings::ExitNodeArg::Peer(raw)) => {
                    latchet_proto::identity::NodeId::from_hex(raw)
                        .ok()
                        .map(latchet_core::state::ExitNodePreference::Pinned)
                }
            })
    } else {
        None
    };
    (merged, next_pref)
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
            inactive: Vec::new(),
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
    fn event_bus_filters_by_network_before_limit_and_preserves_last_seq() {
        let bus = EventBus::default();
        let make = |name: &str, net: &str| EventView {
            seq: 0,
            ts: 100,
            kind: String::from("connection"),
            node: None,
            name: Some(name.to_owned()),
            proto: String::from("tcp"),
            port: Some(5432),
            result: String::from("allowed"),
            direction: Some(String::from("outbound")),
            ingress: None,
            source: None,
            message: None,
            network: Some(net.to_owned()),
        };

        // Interleave events across two networks; net-1 has the latest seq (6).
        bus.push(make("a1", "net-1")); // seq 1
        bus.push(make("b1", "net-2")); // seq 2
        bus.push(make("a2", "net-1")); // seq 3
        bus.push(make("b2", "net-2")); // seq 4
        bus.push(make("b3", "net-2")); // seq 5
        bus.push(make("a3", "net-1")); // seq 6

        // Requesting count=2 for net-2 must return the last 2 net-2 events in ascending order,
        // while keeping last_seq anchored to the shared bus (6).
        let page = bus.query(0, 2, Some("net-2"));
        assert_eq!(page.last_seq, 6);
        let names: Vec<&str> = page
            .events
            .iter()
            .filter_map(|e| e.name.as_deref())
            .collect();
        assert_eq!(names, vec!["b2", "b3"]);

        // Pushing another net-1 event advances last_seq without returning stale net-2 events.
        bus.push(make("a4", "net-1")); // seq 7
        let follow_empty = bus.query(page.last_seq, 10, Some("net-2"));
        assert!(follow_empty.events.is_empty());
        assert_eq!(follow_empty.last_seq, 7);

        // Pushing a net-2 event after seq 7 is returned cleanly on the next poll.
        bus.push(make("b4", "net-2")); // seq 8
        let follow_next = bus.query(follow_empty.last_seq, 10, Some("net-2"));
        assert_eq!(follow_next.last_seq, 8);
        assert_eq!(follow_next.events.len(), 1);
        assert_eq!(follow_next.events[0].name.as_deref(), Some("b4"));

        // Unfiltered queries for other clients are completely unaffected.
        let all = bus.query(0, 10, None);
        assert_eq!(all.events.len(), 8);
        assert_eq!(all.last_seq, 8);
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

    #[test]
    fn bare_exit_node_flag_keeps_saved_choice_for_root_and_further_networks() {
        let key_root = latchet_proto::identity::NodeId::from_bytes([0x11; 32]);
        let key_further = latchet_proto::identity::NodeId::from_bytes([0x22; 32]);
        let base = UpOptions {
            join: None,
            join_file: None,
            name: None,
            hostname: None,
            tun: true,
            dns: false,
            dns_resolv_conf: false,
            dns_listen: None,
            local_proxy: None,
            tun_userspace: false,
            ephemeral: false,
            state_dir: PathBuf::from("/tmp/latchet-test"),
            json: false,
            gateway: false,
            router: false,
            router_cidrs: None,
            cross_org_dir: None,
            bypass_mark: None,
            exit_node: Some(settings::ExitNodeStart::Keep),
            config_file: None,
            static_config: DeclarativeConfig::default(),
            state_secret: None,
            state_secret_namespace: None,
            forward_bind: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            status_configmap: None,
            status_configmap_namespace: None,
        };

        // 1. Root network has a saved pinned exit: bare --exit-node keeps it
        //    and does not overwrite node-config.json with Auto.
        let mut saved_pinned = latchet_core::state::NodePreferences::default();
        saved_pinned
            .set_exit_node_preference(latchet_core::state::ExitNodePreference::Pinned(key_root));
        let (merged, next_pref) = resolve_startup_exit(&base, &saved_pinned, None);
        assert_eq!(
            merged.exit_node,
            Some(settings::ExitNodeStart::Explicit(
                settings::ExitNodeArg::Peer(key_root.to_hex())
            ))
        );
        assert_eq!(next_pref, None);

        // 2. Further network has a saved pinned exit (root is off): bare
        //    --exit-node keeps the further network's pinned choice and does
        //    not touch root node-config.json.
        let saved_off = latchet_core::state::NodePreferences::default();
        let found_further = host::Found::for_exit_test(
            Some(NetworkId::from_bytes([0xaa; 16])),
            true,
            Some(key_further),
        );
        let (merged, next_pref) = resolve_startup_exit(&base, &saved_off, Some(&found_further));
        assert_eq!(
            merged.exit_node,
            Some(settings::ExitNodeStart::Explicit(
                settings::ExitNodeArg::Peer(key_further.to_hex())
            ))
        );
        assert_eq!(next_pref, None);

        // 3. No saved exit anywhere: bare --exit-node enables Auto and saves Auto.
        let (merged, next_pref) = resolve_startup_exit(&base, &saved_off, None);
        assert_eq!(
            merged.exit_node,
            Some(settings::ExitNodeStart::Explicit(
                settings::ExitNodeArg::Auto
            ))
        );
        assert_eq!(
            next_pref,
            Some(latchet_core::state::ExitNodePreference::Auto)
        );

        // 4. Explicit --exit-node=auto overrides a saved pinned choice.
        let mut explicit_auto = base.clone();
        explicit_auto.exit_node = Some(settings::ExitNodeStart::Explicit(
            settings::ExitNodeArg::Auto,
        ));
        let (merged, next_pref) = resolve_startup_exit(&explicit_auto, &saved_pinned, None);
        assert_eq!(
            merged.exit_node,
            Some(settings::ExitNodeStart::Explicit(
                settings::ExitNodeArg::Auto
            ))
        );
        assert_eq!(
            next_pref,
            Some(latchet_core::state::ExitNodePreference::Auto)
        );
    }

    #[test]
    fn ping_params_decodes_with_and_without_timeout_ms() {
        let legacy: PingParams =
            serde_json::from_value(json!({ "node": "db" })).expect("legacy ping params");
        assert_eq!(legacy.node, "db");
        assert_eq!(legacy.timeout_ms, None);

        let with_timeout: PingParams =
            serde_json::from_value(json!({ "node": "db", "timeout_ms": 5000 }))
                .expect("ping params with timeout");
        assert_eq!(with_timeout.node, "db");
        assert_eq!(with_timeout.timeout_ms, Some(5000));

        let err = serde_json::from_value::<PingParams>(json!({ "node": "db", "extra": 1 }))
            .expect_err("unknown fields must still be rejected");
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn ping_timeout_error_routes_through_ping_error() {
        let timeout = ping_timeout_error("db", Duration::from_secs(5));
        assert_eq!(timeout.code, ErrorCode::Timeout);
        assert!(timeout.message.contains("db"));
        assert!(timeout.message.contains("5s"));

        let online = ping_error("db", false, timeout.clone());
        assert_eq!(online.code, ErrorCode::Timeout);

        let offline = ping_error("db", true, timeout);
        assert_eq!(offline.code, ErrorCode::PeerUnreachable);
        assert!(offline.message.contains("offline"));
    }

    #[tokio::test]
    async fn saved_forwards_loop_sleeps_when_idle_wakes_immediately_and_returns_to_sleep() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let publications = Arc::new(Mutex::new(Publications::default()));
        let wake = Arc::new(tokio::sync::Notify::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let addr_calls = Arc::new(AtomicUsize::new(0));
        let restore_calls = Arc::new(AtomicUsize::new(0));
        let (addr_tx, mut addr_rx) = mpsc::unbounded_channel();
        let (restore_tx, mut restore_rx) = mpsc::unbounded_channel();
        let poll_interval = Duration::from_millis(50);

        let pubs = Arc::clone(&publications);
        let wake_task = Arc::clone(&wake);
        let addr_count = Arc::clone(&addr_calls);
        let restore_count = Arc::clone(&restore_calls);
        let handle = tokio::spawn(async move {
            run_saved_forwards_loop(
                &pubs,
                &wake_task,
                &mut shutdown_rx,
                poll_interval,
                || {
                    let n = addr_count.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = addr_tx.send(n);
                    async { Err(std::io::Error::other("simulated interface read failure")) }
                },
                |_view| {
                    let n = restore_count.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = restore_tx.send(n);
                    async { Err(ErrorObject::from_code(ErrorCode::PeerUnreachable)) }
                },
            )
            .await;
        });

        // When idle, waiting multiple poll intervals causes zero ticks, zero address
        // reads, and zero restore attempts.
        tokio::time::sleep(poll_interval * 3).await;
        assert_eq!(addr_calls.load(Ordering::SeqCst), 0);
        assert_eq!(restore_calls.load(Ordering::SeqCst), 0);

        // Adding a saved loopback forward and waking triggers an immediate restore
        // attempt (well under one poll interval) without reading interfaces.
        let loopback = loopback_forward(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            8080,
            "db",
            5432,
            false,
        );
        publications
            .lock()
            .expect("publications")
            .saved_mut()
            .forward
            .push(loopback);
        wake.notify_one();
        let first = tokio::time::timeout(Duration::from_millis(25), restore_rx.recv())
            .await
            .expect("wakes immediately on notify")
            .expect("restore channel open");
        assert_eq!(first, 1);
        assert_eq!(addr_calls.load(Ordering::SeqCst), 0);

        // While the saved forward is still waiting, the poll interval retries it.
        let second = tokio::time::timeout(poll_interval * 4, restore_rx.recv())
            .await
            .expect("retries on poll interval")
            .expect("restore channel open");
        assert_eq!(second, 2);
        assert_eq!(addr_calls.load(Ordering::SeqCst), 0);

        // Removing the forward and waking returns the loop to idle sleep with zero ticks.
        publications
            .lock()
            .expect("publications")
            .saved_mut()
            .forward
            .clear();
        wake.notify_one();
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let restores_after_clear = restore_calls.load(Ordering::SeqCst);
        tokio::time::sleep(poll_interval * 3).await;
        assert_eq!(restore_calls.load(Ordering::SeqCst), restores_after_clear);
        assert_eq!(addr_calls.load(Ordering::SeqCst), 0);

        // Adding a saved LAN forward wakes immediately and reads interfaces; removing it
        // returns the loop to sleep again.
        let mut lan = loopback_forward(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 10)),
            8081,
            "db",
            5432,
            false,
        );
        lan.address = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 10)));
        publications
            .lock()
            .expect("publications")
            .saved_mut()
            .forward
            .push(lan);
        wake.notify_one();
        let first_addr = tokio::time::timeout(Duration::from_millis(25), addr_rx.recv())
            .await
            .expect("wakes immediately for LAN forward")
            .expect("addr channel open");
        assert_eq!(first_addr, 1);

        publications
            .lock()
            .expect("publications")
            .saved_mut()
            .forward
            .clear();
        wake.notify_one();
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        let addrs_after_clear = addr_calls.load(Ordering::SeqCst);
        tokio::time::sleep(poll_interval * 3).await;
        assert_eq!(addr_calls.load(Ordering::SeqCst), addrs_after_clear);

        let _ = shutdown_tx.send(true);
        handle.await.expect("saved forwards loop exited");
    }

    #[tokio::test]
    async fn addresses_read_runs_off_tokio_worker_thread_and_maps_join_error() {
        let worker_thread = std::thread::current().id();
        let interfaces = read_interfaces_with(move || {
            assert_ne!(std::thread::current().id(), worker_thread);
            Interfaces::read()
        })
        .await
        .expect("interfaces read succeeds on blocking thread");
        drop(interfaces);

        let err = read_interfaces_with(|| panic!("simulated blocking failure"))
            .await
            .expect_err("panic maps to io::Error");
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
    }
}
