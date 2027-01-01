//! Stable JSON shapes the daemon returns and the CLI prints.
//!
//! Every command with --json prints one of these structures. They are part of
//! the tool's contract: fields are never renamed or removed, and a new field is
//! only added when both sides of the tool ship together. The human output is
//! rendered from the same values, so the two cannot drift apart.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use latchet_core::node::{ConnectionState, Node};
pub use latchet_proto::control::EventResult;
use latchet_proto::errors::ErrorObject;
use latchet_proto::netmap::{PathInfo, Peer};
use latchet_proto::policy::Proto;
use serde::{Deserialize, Serialize};

use crate::daemon::publications::Publications;
use crate::daemon::saved::SavedPublications;
use crate::tun_check::TunChecks;

/// The network this node joined.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkView {
    /// Network identifier.
    pub id: String,
    /// Domain suffix of node names.
    pub suffix: String,
}

/// One network of a device that can be in several.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkStateView {
    /// The network.
    #[serde(flatten)]
    pub network: NetworkView,
    /// Whether its node runs. One that does not is started again until its
    /// server answers.
    pub running: bool,
    /// Whether this machine's traffic goes through its exit node.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exit: bool,
    /// Why the last start failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObject>,
}

/// Something a network has that does not work on this device, because another
/// network or the device itself has it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InactiveView {
    /// suffix, name, route or ipv6, or more for the number of those left out.
    pub kind: String,
    /// The suffix, name or range.
    pub value: String,
    /// The suffix of the network that has it, or none when it is this
    /// device's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Set when the owner did not simply have it first: `exit` for a route to
    /// public addresses while the exit node of the owner is in use, `limit` for
    /// the routes beyond what one network gets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The answer to a join.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JoinedView {
    /// The network.
    pub network: NetworkView,
    /// The NodeId this device has in it.
    pub node: String,
    /// The node name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// State of the control connection, as the CLI shows it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ControlView {
    /// One of waiting, connecting, registered, reconnecting, paused, failed, stopped.
    pub state: String,
    /// Consecutive failed attempts while reconnecting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// Delay before the next attempt, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
    /// Error code that ended the previous attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Permanent failure, when the node cannot register.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObject>,
}

impl ControlView {
    /// Whether the last attempt met a server with a key this device does not
    /// trust.
    pub fn has_other_key(&self) -> bool {
        let code = self.code.as_deref();
        code == Some(latchet_proto::errors::ErrorCode::ServerKeyChanged.as_str())
    }

    /// Builds the view from the node state.
    pub fn from_state(state: &ConnectionState) -> Self {
        match state {
            ConnectionState::Connecting => Self {
                state: "connecting".to_owned(),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
            ConnectionState::Registered => Self {
                state: "registered".to_owned(),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
            ConnectionState::Reconnecting {
                attempt,
                delay_ms,
                code,
            } => Self {
                state: "reconnecting".to_owned(),
                attempt: Some(*attempt),
                delay_ms: Some(*delay_ms),
                code: code.map(|code| code.as_str().to_owned()),
                error: None,
            },
            ConnectionState::Paused => Self {
                state: "paused".to_owned(),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
            ConnectionState::Failed(error) => Self {
                state: "failed".to_owned(),
                attempt: None,
                delay_ms: None,
                code: Some(error.code.as_str().to_owned()),
                error: Some(error.clone()),
            },
            ConnectionState::Stopped => Self {
                state: "stopped".to_owned(),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            },
        }
    }

    /// True when the node holds a registered control connection.
    pub fn is_registered(&self) -> bool {
        self.state == "registered"
    }
}

/// The TUN bridge of the daemon, when it runs one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunView {
    /// Interface name the kernel assigned.
    pub device: String,
    /// The local address block names resolve into, in CIDR form.
    pub local_block: String,
    /// The address of the DNS answerer in the block.
    pub dns_address: String,
    /// IPv6 /48 prefix of the network in CIDR form, when active on the TUN device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6_prefix: Option<String>,
    /// File that carries the managed hosts block.
    pub hosts_file: String,
    /// Termination mode in use: "system-stack" or "userspace".
    pub mode: String,
    /// How the DNS answerer is connected: "off", "hosts" when the machine has
    /// no per-domain resolver or another program's entry keeps the network's
    /// domain, otherwise the name of the connection.
    pub dns: String,
    /// The extra address the answerer is served on, for containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_listen: Option<String>,
    /// Address conflicts found on this host and where overlay traffic goes.
    pub checks: TunChecks,
    /// The block moves of this run, oldest first, each as one line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub moves: Vec<String>,
}

impl TunView {
    /// Looks again at whether the C library reaches systemd-resolved, when the
    /// answerer is connected to it. The answer is read from the host files at
    /// each status, not at the last name update, so a user who fixes the
    /// resolver file sees it at once. Call before [settle_dns](Self::settle_dns).
    pub fn recheck_libc(&mut self, reaches_resolved: &dyn Fn() -> bool) {
        if self.dns == "systemd-resolved" {
            self.checks.libc_skips_resolver = !reaches_resolved();
        }
    }

    /// Reports "hosts" when the connection left the network's domain to
    /// another program's entry, or when the machine's own programs do not go
    /// through the resolver it is connected to, so status says the same as
    /// doctor: for those programs only the hosts file names the peers.
    pub fn settle_dns(&mut self) {
        if self.dns != "off"
            && self.dns != "hosts"
            && (self.checks.dns_unused.is_some() || self.checks.libc_skips_resolver)
        {
            self.dns = String::from("hosts");
        }
    }
}

/// A snapshot of the running node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StatusView {
    /// Most recently accepted replica by destination.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replicas: Vec<(String, String)>,
    /// Version of the binary.
    pub version: String,
    /// Short git commit identifier of this build, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// This node's NodeId.
    pub node: String,
    /// Registered node name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Overlay IPv6 address; absent until the node has registered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6: Option<String>,
    /// The network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkView>,
    /// Control connection state.
    pub control: ControlView,
    /// Key exchange group of the control connection, such as `X25519MLKEM768`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_kx: Option<String>,
    /// A line from the control plane, such as a protocol version that will stop
    /// being supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// A newer release the control plane suggests this node runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_available: Option<String>,
    /// The result of `latchet status --ready`, including egress listeners for proxy pods.
    pub ready: bool,
    /// Version of the network map in force.
    pub map_version: u64,
    /// Number of visible peers.
    pub peers: usize,
    /// How many of them are nodes of other networks this node is shared with.
    #[serde(default)]
    pub shared_peers: usize,
    /// Number of ports this daemon publishes.
    pub published: usize,
    /// Whether every TCP port is published, besides the ports counted above.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_tcp: bool,
    /// The state directory the daemon serves.
    pub state_dir: String,
    /// The local control endpoint.
    pub socket: String,
    /// UNIX seconds when the daemon started.
    pub started_unix: u64,
    /// True when this node forwards routed requests.
    pub router: bool,
    /// Routes this node may use whose router has not turned the router role on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes_waiting: Vec<String>,
    /// TUN bridge details, when --tun is active.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tun: Option<TunView>,
    /// How applications on this host reach the network, and why that differs
    /// from what was asked for.
    #[serde(default)]
    pub access: AccessView,
    /// Ports and forwards the expose and forward commands saved, which the
    /// next start restores.
    #[serde(default, skip_serializing_if = "SavedPublications::is_empty")]
    pub saved: SavedPublications,
    /// The settings `latchet set` changes, once the node runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<crate::daemon::settings::SettingsView>,
    /// Peer-relay hosting state and aggregate counters (zero client metadata).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_relay: Option<PeerRelayView>,
    /// What this network has that another network of this device has too, so
    /// that it does not work here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inactive: Vec<InactiveView>,
    /// Whether this machine's traffic goes through an exit node, once the node
    /// runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<ExitNodeView>,
}

/// Whether this machine's traffic goes through an exit node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitNodeView {
    /// The `exit-node` setting.
    pub enabled: bool,
    /// Selection mode: `off`, `auto`, or `pinned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// `off`; `active`; `partial` when another program takes some of the
    /// traffic; `no_route` without an approved exit route; `not_working` for
    /// the reason in `reason`.
    pub state: String,
    /// The router that carries the traffic, or would when the setting is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
    /// Node key of the pinned router, when selection mode is `pinned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_key: Option<String>,
    /// Why the exit node does not carry all of the traffic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ExitNodeView {
    /// The line status shows; none while the setting is off.
    pub fn status_line(&self) -> Option<String> {
        let router = self.router.as_deref().unwrap_or("the router");
        let reason = self.reason.as_deref().unwrap_or_default();
        let mode_suffix = match self.mode.as_deref() {
            Some("pinned") => " (pinned)",
            Some("auto") => " (auto)",
            _ => "",
        };
        Some(match self.state.as_str() {
            "active" => format!("this machine's traffic goes through {router}{mode_suffix}"),
            "partial" => {
                format!(
                    "only part of this machine's traffic goes through {router}{mode_suffix}: {reason}."
                )
            }
            "no_route" | "not_working" => format!("on{mode_suffix}, but not working: {reason}."),
            _ => return None,
        })
    }

    /// How to use an exit route that this node has and does not use.
    pub fn offer(&self, tun_on: bool) -> Option<String> {
        let router = self.router.as_deref().filter(|_| self.state == "off")?;
        let command = if tun_on {
            "latchet set exit-node on"
        } else {
            "latchet set tun on, then latchet set exit-node on"
        };
        Some(format!(
            "This machine does not send its traffic through {router}. To do that, run {command}."
        ))
    }
}

/// One approved `0.0.0.0/0` exit router this node may use.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitRouterView {
    /// Router node name.
    pub name: String,
    /// Router NodeId (64-character lowercase hex).
    pub key: String,
    /// Whether the router holds a control connection.
    pub online: bool,
    /// Whether the router is intentionally paused.
    #[serde(default)]
    pub paused: bool,
    /// Whether the router has the router role turned on.
    pub router_enabled: bool,
    /// Whether this router is currently active (carrying default-route traffic).
    pub active: bool,
    /// Whether this router is explicitly pinned by the user.
    pub pinned: bool,
    /// Selected path to this router, when one is established.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Smoothed round trip time of the selected path, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
}

/// Snapshot returned by `latchet exit-node list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitNodeListView {
    /// Selection mode: `off`, `auto`, or `pinned`.
    pub mode: String,
    /// Pinned router node key (64-character lowercase hex) or unresolved name when pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<String>,
    /// Approved `0.0.0.0/0` exit routers in policy preference order.
    pub exit_nodes: Vec<ExitRouterView>,
    /// Whether the routing to an exit node is in place on this machine.
    #[serde(default)]
    pub routing_installed: bool,
    /// The network to name in suggested commands, when there is a choice.
    #[serde(skip)]
    pub hint_network: Option<String>,
}

impl Default for ExitNodeListView {
    fn default() -> Self {
        Self {
            mode: String::from("off"),
            pinned: None,
            exit_nodes: Vec::new(),
            routing_installed: false,
            hint_network: None,
        }
    }
}

/// Builds the list of approved `0.0.0.0/0` exit routers for `latchet exit-node list`.
pub fn exit_node_list_view(
    node: &Node,
    mode: &crate::sys::tun_bridge::exit::ExitMode,
    outcome: &crate::sys::tun_bridge::exit::ExitOutcome,
) -> ExitNodeListView {
    let status = node.status();
    let paths: HashMap<_, _> = status
        .peers
        .iter()
        .map(|peer| (peer.peer.key, (peer.online, peer.path.clone())))
        .collect();
    let netmap = node.netmap();
    let peers = netmap
        .as_deref()
        .map_or(&[][..], |map| map.peers.as_slice());
    let routes = node.routes();
    exit_node_list_view_from(
        peers,
        &routes,
        &paths,
        |key| node.router_failed(key),
        mode,
        outcome,
    )
}

fn exit_node_list_view_from(
    peers: &[Peer],
    routes: &[latchet_proto::routes::RouteOut],
    paths: &HashMap<latchet_proto::identity::NodeId, (bool, Option<PathInfo>)>,
    router_failed: impl Fn(latchet_proto::identity::NodeId) -> bool,
    mode: &crate::sys::tun_bridge::exit::ExitMode,
    outcome: &crate::sys::tun_bridge::exit::ExitOutcome,
) -> ExitNodeListView {
    use crate::sys::tun_bridge::exit::{is_default_route, ExitMode};

    let mut peer_by_key: HashMap<latchet_proto::identity::NodeId, &Peer> =
        HashMap::with_capacity(peers.len());
    for peer in peers {
        peer_by_key.entry(peer.key).or_insert(peer);
    }

    let mut seen_set = HashSet::new();
    let mut seen = Vec::new();
    for route in routes.iter().filter(|route| is_default_route(route)) {
        for key in route.routers() {
            if seen_set.insert(key) {
                seen.push(key);
            }
        }
    }

    let is_ready = |key: latchet_proto::identity::NodeId| {
        peer_by_key.get(&key).is_some_and(|peer| {
            let online = paths
                .get(&key)
                .map(|(online, _)| *online)
                .unwrap_or(peer.online);
            peer.offers.router() && online && !peer.paused && !router_failed(key)
        })
    };

    let active_key = if outcome.installed {
        match mode {
            ExitMode::Off | ExitMode::PinnedName(_) => None,
            ExitMode::Auto => seen.iter().copied().find(|key| is_ready(*key)),
            ExitMode::Pinned(key) => (seen_set.contains(key) && is_ready(*key)).then_some(*key),
        }
    } else {
        None
    };

    let exit_nodes = seen
        .into_iter()
        .map(|key| {
            let peer = peer_by_key.get(&key).copied();
            let (online, path) = paths
                .get(&key)
                .cloned()
                .unwrap_or_else(|| (peer.is_some_and(|p| p.online), None));
            let path = path.filter(|_| online);
            ExitRouterView {
                name: peer
                    .map(|p| p.name.as_str().to_owned())
                    .unwrap_or_else(|| key.short()),
                key: key.to_hex(),
                online,
                paused: peer.is_some_and(|p| p.paused),
                router_enabled: peer.is_some_and(|p| p.offers.router()),
                active: active_key == Some(key),
                pinned: mode.pinned_key() == Some(key),
                path: path.as_ref().map(path_text),
                rtt_ms: path.as_ref().and_then(rtt_ms),
            }
        })
        .collect();

    let pinned = match mode {
        ExitMode::Pinned(key) => Some(key.to_hex()),
        ExitMode::PinnedName(name) => Some(name.clone()),
        ExitMode::Off | ExitMode::Auto => None,
    };

    ExitNodeListView {
        mode: mode.label().to_owned(),
        pinned,
        exit_nodes,
        routing_installed: outcome.installed,
        hint_network: None,
    }
}

/// Works out the exit node view. `outcome` is what the bridge did, `taken` the
/// interfaces that carry public traffic instead of the TUN device and whether
/// they carry all of it. `fake_ip` says that names resolve to placeholder
/// addresses the router cannot reach.
#[allow(clippy::too_many_arguments)]
pub fn exit_node_view(
    mode: &crate::sys::tun_bridge::exit::ExitMode,
    pinned_name: Option<&str>,
    access: &AccessView,
    outcome: &crate::sys::tun_bridge::exit::ExitOutcome,
    taken: &(Vec<String>, bool),
    fake_ip: bool,
    ipv6_leak: Option<&str>,
    routes: &[RouteView],
) -> ExitNodeView {
    use crate::sys::tun_bridge::exit::ExitMode;

    let wanted = mode.is_enabled();
    let mode_label = Some(mode.label().to_owned());
    let pinned_key = mode.pinned_key().map(|key| key.to_hex());
    let in_use = |route: &&RouteView| route.routers.iter().any(|router| router.state == "in_use");
    let exits = || {
        routes
            .iter()
            .filter(|route| route.targets.iter().any(|target| target == "0.0.0.0/0"))
    };

    // For pinned mode, look up the specific pinned router across all 0.0.0.0/0 routes.
    let pinned_router: Option<&RouterView> = match mode {
        ExitMode::Pinned(key) => {
            let hex = key.to_hex();
            exits()
                .flat_map(|route| route.routers.iter())
                .find(|router| {
                    router.key.as_deref() == Some(hex.as_str())
                        || pinned_name.is_some_and(|name| router.name == name)
                })
        }
        ExitMode::PinnedName(name) => exits()
            .flat_map(|route| route.routers.iter())
            .find(|router| router.name.eq_ignore_ascii_case(name)),
        ExitMode::Off | ExitMode::Auto => None,
    };

    let auto_route = exits().find(in_use).or_else(|| exits().next());
    let selected_name = match mode {
        ExitMode::Pinned(key) => pinned_router
            .map(|r| r.name.clone())
            .or_else(|| pinned_name.map(str::to_owned))
            .or_else(|| Some(key.short())),
        ExitMode::PinnedName(name) => pinned_router
            .map(|r| r.name.clone())
            .or_else(|| Some(name.clone())),
        ExitMode::Off | ExitMode::Auto => auto_route.map(|route| route.via.clone()),
    };

    let view = |state: &str, reason: Option<String>| ExitNodeView {
        enabled: wanted,
        mode: mode_label.clone(),
        state: state.to_owned(),
        router: selected_name.clone(),
        pinned_key: pinned_key.clone(),
        reason,
    };
    if !wanted {
        let mut off = view("off", None);
        if !crate::sys::tun_bridge::exit_available() {
            off.router = None;
        }
        return off;
    }
    if access.wanted != "tun" {
        return view(
            "not_working",
            Some(String::from(
                "TUN mode is off, so this machine's traffic goes out directly. Run latchet set tun on",
            )),
        );
    }
    if access.mode != "tun" {
        return view(
            "not_working",
            Some(String::from(
                "the TUN device does not run, so this machine's traffic goes out directly",
            )),
        );
    }
    // Before the routes are looked at: a network that is away has none.
    if let (true, Some(reason)) = (outcome.installed, &outcome.problem) {
        return view("not_working", Some(reason.clone()));
    }
    let not_installed_reason = || -> String {
        match &outcome.problem {
            Some(problem) => {
                format!("this machine's traffic goes out directly: {problem}")
            }
            None => String::from(
                "its routing is not in place yet, so this machine's traffic goes out directly. Run latchet status again in a moment",
            ),
        }
    };

    enum Target<'a> {
        Pinned {
            router: &'a RouterView,
            blocked: String,
        },
        Auto(&'a RouteView),
    }

    let target = if mode.is_pinned() {
        if !outcome.installed {
            return view("not_working", Some(not_installed_reason()));
        }
        let blocked =
            blocked_traffic_message(ipv6_leak, crate::sys::tun_bridge::exit_covers_ipv6());
        let label = selected_name.as_deref().unwrap_or("the pinned router");
        let Some(router) = pinned_router else {
            return view(
                "no_route",
                Some(format!(
                    "{label} does not have an approved 0.0.0.0/0 exit route, so {blocked}. Run latchet exit-node list to choose another router, or run latchet set exit-node off"
                )),
            );
        };
        Target::Pinned { router, blocked }
    } else {
        let Some(route) = auto_route else {
            return view(
                "no_route",
                Some(String::from(
                    "no approved exit route reaches this node. An administrator adds a route to 0.0.0.0/0 for it",
                )),
            );
        };
        if !outcome.installed {
            return view("not_working", Some(not_installed_reason()));
        }
        Target::Auto(route)
    };

    let (others, all) = taken;
    if !others.is_empty() {
        return view(
            if *all { "not_working" } else { "partial" },
            Some(format!(
                "another VPN or proxy app sends {} through {}. Turn off that app's TUN mode or full tunnel",
                if *all {
                    "this machine's traffic"
                } else {
                    "the rest"
                },
                others.join(" and ")
            )),
        );
    }

    match target {
        Target::Pinned { router, blocked } => {
            if router.state == "router_off" {
                return view(
                    "not_working",
                    Some(format!(
                        "{} does not forward traffic, so {blocked}. Run latchet set router on there, or run latchet set exit-node off",
                        router.name
                    )),
                );
            }
            if router.state == "down" {
                return view(
                    "not_working",
                    Some(format!(
                        "{} is not reachable, so {blocked}. Start it, switch with latchet set exit-node auto, or run latchet set exit-node off",
                        router.name
                    )),
                );
            }
        }
        Target::Auto(route) => {
            if !in_use(&route) {
                let reason = if route.router_enabled {
                    format!(
                        "{} is not reachable, so public addresses are not either. Start it, or run latchet set exit-node off",
                        route.via
                    )
                } else {
                    format!(
                        "{0} does not forward traffic. Run latchet set router on there",
                        route.via
                    )
                };
                return view("not_working", Some(reason));
            }
        }
    }

    if fake_ip {
        return view(
            "partial",
            Some(String::from(
                "a proxy on this network answers name lookups with fake-ip addresses, which only it can reach, so sites opened by name do not load. Set this machine's DNS server to a public one, such as 1.1.1.1",
            )),
        );
    }
    if let Some(iface) = ipv6_leak {
        return view(
            "partial",
            Some(format!(
                "public IPv6 traffic still leaves through {iface} outside the exit node"
            )),
        );
    }
    view("active", None)
}

fn blocked_traffic_message(ipv6_leak: Option<&str>, covers_ipv6: bool) -> String {
    if let Some(iface) = ipv6_leak {
        format!(
            "public IPv4 traffic is blocked (public IPv6 traffic still leaves through {iface} outside the exit node)"
        )
    } else if !covers_ipv6 {
        String::from("public IPv4 traffic is blocked (IPv6 is not covered on this platform)")
    } else {
        String::from("public traffic is blocked")
    }
}

/// Daemon peer-relay hosting status and aggregate counters (`docs/spec/peer-relay.md` §9.2).
///
/// Privacy invariant: reports aggregate counts and rates only; never carries
/// client `NodeId`s, IP addresses, or tickets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerRelayView {
    /// One of `forwarding`, `standby`, `disabled_local`, `excluded_admin`, `ineligible`.
    pub state: String,
    /// True when local daemon configuration allows hosting peer relays.
    pub local_enabled: bool,
    /// True when the control plane currently authorizes this node to host (`host_allowed`).
    pub admin_allowed: bool,
    /// Active authenticated hosted sessions.
    pub active_sessions: usize,
    /// Configured maximum concurrent sessions (`64` by default).
    pub max_sessions: usize,
    /// Recent aggregate forwarding rate in bytes per second.
    pub rate_bps: u64,
    /// Total inbound forwarded payload bytes received from clients.
    pub forwarded_bytes_in: u64,
    /// Total outbound forwarded payload bytes relayed to clients.
    pub forwarded_bytes_out: u64,
    /// Total forwarded payload packets relayed.
    pub forwarded_packets: u64,
    /// Total packets dropped due to congestion.
    pub dropped_congestion: u64,
}

/// Builds the peer-relay status view for a running daemon node.
pub fn peer_relay_view(node: &Node, local_enabled: bool) -> Option<PeerRelayView> {
    let stats = node.peer_relay_host_stats()?;
    let admin_allowed = node.peer_relay_host_allowed();
    let event_received = node.peer_relay_event_received();
    let server_supported = node.peer_relay_server_supported();
    let status = node.status();
    let paused = matches!(status.state, ConnectionState::Paused);
    let state = if !local_enabled {
        "disabled_local"
    } else if !server_supported || paused || !event_received {
        "ineligible"
    } else if !admin_allowed {
        "excluded_admin"
    } else if stats.active_sessions > 0 {
        "forwarding"
    } else {
        "standby"
    };
    Some(PeerRelayView {
        state: state.to_owned(),
        local_enabled,
        admin_allowed,
        active_sessions: stats.active_sessions,
        max_sessions: stats.max_sessions,
        rate_bps: stats.rate_bps,
        forwarded_bytes_in: stats.forwarded_bytes_in,
        forwarded_bytes_out: stats.forwarded_bytes_out,
        forwarded_packets: stats.forwarded_packets,
        dropped_congestion: stats.dropped_congestion,
    })
}

/// How applications on this host reach the network.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessView {
    /// What runs: `tun`, `local-proxy` or `none`.
    pub mode: String,
    /// What was asked for, in the same words.
    pub wanted: String,
    /// Why `mode` is not `wanted`: `no_free_block`, `no_permission` or
    /// `device_failed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// The same reason as one sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The local proxy address applications use, when it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_proxy: Option<String>,
    /// With `no_free_block`: each candidate block and what takes it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// What the user can do about the reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl AccessView {
    /// The line status shows when TUN mode was asked for and is off.
    pub fn fallback_line(&self) -> Option<String> {
        let reason = self.reason.as_deref()?;
        let reason = reason.trim_end_matches('.');
        Some(match &self.local_proxy {
            Some(address) if self.mode == "local-proxy" => format!(
                "TUN is off: {reason}. Apps reach the network through the local proxy at {address}."
            ),
            _ => format!("TUN is off: {reason}."),
        })
    }
}

/// One published port.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceView {
    /// Transport protocol.
    pub proto: String,
    /// Port number.
    pub port: u16,
}

impl ServiceView {
    /// Builds the view from the protocol types.
    pub fn new(proto: Proto, port: u16) -> Self {
        Self {
            proto: proto.as_str().to_owned(),
            port,
        }
    }

    /// The text form used in human output and in policy messages.
    pub fn text(&self) -> String {
        format!("{}:{}", self.proto, self.port)
    }
}

/// A visible peer with what this node knows about it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerView {
    /// Peer NodeId.
    pub key: String,
    /// Peer name.
    pub name: String,
    /// Peer overlay IPv6 address.
    pub ip6: String,
    /// The local address this host gives the peer's name while TUN mode runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_addr: Option<String>,
    /// Tags the network granted the peer.
    pub tags: Vec<String>,
    /// True for a node of another network that this node is shared with.
    #[serde(default)]
    pub shared: bool,
    /// Whether the peer holds a control connection.
    pub online: bool,
    /// Whether the peer is intentionally paused in silent power mode.
    pub paused: bool,
    /// Selected path, when one is established.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Smoothed round trip time of the selected path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// Why traffic to this peer is using a relay instead of a direct UDP path;
    /// absent for direct paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    /// Key exchange group of the live session with the peer, such as
    /// `X25519MLKEM768`; absent when there is no session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kx: Option<String>,
    /// Ports the peer may reach on this node.
    pub allow_in: Vec<String>,
    /// Ports this node may reach on the peer.
    pub allow_out: Vec<String>,
    /// Ports the peer publishes.
    pub services: Vec<ServiceView>,
}

/// A port published by one node, for the services command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerServicesView {
    /// Peer NodeId.
    pub key: String,
    /// Peer name.
    pub name: String,
    /// Ports the peer publishes.
    pub services: Vec<ServiceView>,
}

/// An expose helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExposeView {
    /// Transport protocol.
    pub proto: String,
    /// Overlay port published to the network.
    pub overlay_port: u16,
    /// Local service that receives the connections.
    pub local: String,
    /// Whether a PROXY protocol header is written before the forwarded bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proxy_protocol: bool,
}

/// A forward helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardView {
    /// Local endpoint that accepts connections: a loopback address or a socket path.
    pub local: String,
    /// Target node name, or the router node name for a routed forward.
    pub node: String,
    /// Target port.
    pub port: u16,
    /// Router node name, for a forward through a route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// External target, for a forward through a route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Whether the local endpoint is a Unix stream socket file.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unix: bool,
    /// Whether the loopback endpoint forwards UDP datagrams.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp: bool,
    /// The address the command named, when it named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// The ranges given with `--from`; empty means the default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<String>,
    /// Who can connect now, for a forward that other machines reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Why a forward with an address is not running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_running: Option<String>,
}

/// One route this node may use, for the routes command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteView {
    /// Route name.
    pub name: String,
    /// Name of the router the next request goes to first.
    pub via: String,
    /// Targets, as written in the route.
    pub targets: Vec<String>,
    /// Ports the route allows, canonical.
    pub ports: Vec<String>,
    /// False while the router in `via` has not turned the router role on, so
    /// the route carries nothing through it yet.
    #[serde(default)]
    pub router_enabled: bool,
    /// Every router of the route in the policy's order of preference, with
    /// what each can do now.
    #[serde(default)]
    pub routers: Vec<RouterView>,
}

/// One router of a route and whether it can take requests now.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterView {
    /// Router node name.
    pub name: String,
    /// Router NodeId (64-character lowercase hex), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// `in_use` for the router requests go to first, `standby` for a router
    /// that is ready behind it, `down` for one that is offline, paused or
    /// failed a recent request, and `router_off` for one whose router role is
    /// off.
    pub state: String,
}

/// The routes of a node in the authored terms the command shows.
pub fn route_views(node: &Node) -> Vec<RouteView> {
    let netmap = node.netmap();
    let peers = netmap
        .as_deref()
        .map_or(&[][..], |map| map.peers.as_slice());
    route_views_from(peers, node.routes(), |key| node.router_failed(key))
}

fn route_views_from(
    peers: &[Peer],
    routes: Vec<latchet_proto::routes::RouteOut>,
    router_failed: impl Fn(latchet_proto::identity::NodeId) -> bool,
) -> Vec<RouteView> {
    let mut peer_by_key: HashMap<latchet_proto::identity::NodeId, &Peer> =
        HashMap::with_capacity(peers.len());
    for peer in peers {
        peer_by_key.entry(peer.key).or_insert(peer);
    }
    routes
        .into_iter()
        .map(|route| {
            // The same order a request takes: ready routers first.
            let mut in_use = None;
            let mut routers: Vec<RouterView> = route
                .routers()
                .map(|key| {
                    let peer = peer_by_key.get(&key).copied();
                    let state = match peer {
                        Some(peer) if !peer.offers.router() => "router_off",
                        Some(peer) if peer.online && !peer.paused && !router_failed(key) => {
                            "standby"
                        }
                        _ => "down",
                    };
                    let name = peer
                        .map(|peer| peer.name.to_string())
                        .unwrap_or_else(|| key.short());
                    RouterView {
                        name,
                        key: Some(key.to_hex()),
                        state: state.to_owned(),
                    }
                })
                .collect();
            if let Some(first) = routers.iter_mut().find(|router| router.state == "standby") {
                first.state = "in_use".to_owned();
                in_use = Some(first.name.clone());
            }
            let via = in_use.unwrap_or_else(|| {
                peer_by_key
                    .get(&route.via)
                    .map(|peer| peer.name.to_string())
                    .unwrap_or_else(|| route.via.short())
            });
            let router_enabled = routers
                .iter()
                .find(|router| router.name == via)
                .is_some_and(|router| router.state != "router_off");
            RouteView {
                name: route.name,
                via,
                targets: route.targets.iter().map(ToString::to_string).collect(),
                ports: route
                    .ports
                    .as_slice()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                router_enabled,
                routers,
            }
        })
        .collect()
}

/// The loopback proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyView {
    /// HTTP CONNECT proxy URL.
    pub http_url: String,
    /// SOCKS5 proxy URL.
    pub socks5_url: String,
    /// Port the proxy listens on.
    pub port: u16,
}

/// The local proxy for browsers and proxy applications.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalProxyView {
    /// True when the daemon was started with `--local-proxy`.
    pub enabled: bool,
    /// The address of the proxy, its documents and its DNS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// HTTP proxy URL (CONNECT and plain requests).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_url: Option<String>,
    /// SOCKS5 proxy URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks5_url: Option<String>,
    /// The documents of the port, by name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub endpoints: std::collections::BTreeMap<String, String>,
    /// The DNS on the same address, when it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<LocalDnsView>,
    /// Outcome of configuring the system PAC URL in user mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_proxy: Option<crate::sys::system_proxy::SystemProxyOutcome>,
}

/// The DNS of the local proxy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalDnsView {
    /// The UDP address it answers on.
    pub address: String,
    /// What a private name resolves to: `mapped` (the TUN device's own
    /// answerer) or `placeholder` (an address nothing routes to).
    pub answers: String,
    /// The placeholder address, when `answers` is `placeholder`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

/// Everything the services command shows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServicesView {
    /// Ports this daemon publishes to the network.
    pub published: Vec<ServiceView>,
    /// Expose helpers.
    pub expose: Vec<ExposeView>,
    /// Whether every TCP port is published, besides the ports listed here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_tcp: bool,
    /// Forward helpers.
    pub forward: Vec<ForwardView>,
    /// The loopback proxy, when it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyView>,
    /// Published ports of visible peers.
    pub peers: Vec<PeerServicesView>,
}

/// One connection, public ingress or UDP drop event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventView {
    /// Monotonic sequence number inside one daemon run.
    pub seq: u64,
    /// UNIX seconds of the attempt.
    pub ts: u64,
    /// connection, ingress or udp_drop.
    pub kind: String,
    /// Peer NodeId, or the target NodeId for an ingress, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Peer name, when it is still in the network map.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Transport protocol.
    pub proto: String,
    /// Service port, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Connection result or UDP drop reason.
    pub result: String,
    /// For a connection: `outbound` when this node opened it, `inbound` when
    /// the peer did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    /// Name of the public ingress entry, for an ingress event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingress: Option<String>,
    /// Public source address, for an ingress event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// What happened, for an event of this host's TUN mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Id of the network, while the device is in several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The answer of the events command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventsView {
    /// Events in sequence order.
    pub events: Vec<EventView>,
    /// Sequence number of the last event in the daemon buffer.
    pub last_seq: u64,
}

/// The result of one dial probe.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DialCheckView {
    /// Target node name.
    pub node: String,
    /// Target port.
    pub port: u16,
    /// Transport protocol.
    pub proto: String,
    /// ok, policy_denied, port_not_published or unreachable.
    pub result: String,
    /// Error code behind the result, for unreachable cases.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// How long the probe took.
    pub elapsed_ms: u64,
}

/// The answer of a session ping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PingView {
    /// Peer NodeId.
    pub node: String,
    /// Peer name.
    pub name: String,
    /// Selected path, when one is established.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Round trip time of the selected path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// How long a message to the peer and its answer took.
    pub elapsed_ms: u64,
}

/// The answer of `latchet request <target>:<port> --reason ...`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessRequestSubmitView {
    /// Server-assigned request identifier.
    pub id: String,
    /// Normalized target as sent to the server.
    pub target: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: String,
    /// Destination port.
    pub port: u16,
    /// Submitted reason.
    pub reason: String,
    /// Current status (`pending`).
    pub status: String,
    /// True when an identical pending request already existed.
    pub deduplicated: bool,
    /// UNIX seconds when first created.
    pub created_at: u64,
    /// UNIX seconds when an undecided request expires.
    pub expires_at: u64,
}

/// One access request entry returned by `latchet request --list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessRequestItemView {
    /// Request identifier.
    pub id: String,
    /// Requested destination.
    pub target: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: String,
    /// Destination port.
    pub port: u16,
    /// Submitted reason.
    pub reason: String,
    /// Current status (`pending`, `approved`, `denied`, or `expired`).
    pub status: String,
    /// Optional administrator note (for example a denial reason).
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

/// The answer of `latchet request --list`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessRequestsView {
    /// This node's access requests, newest first.
    pub requests: Vec<AccessRequestItemView>,
}

/// One relay of the network.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayView {
    /// Relay identifier.
    pub id: String,
    /// Relay public key, for a pinned connection check.
    pub key: String,
    /// UDP addresses.
    pub udp: Vec<String>,
    /// TCP/TLS addresses.
    pub tcp: Vec<String>,
}

/// This node's own entry in the network map.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfView {
    /// NodeId.
    pub key: String,
    /// Name.
    pub name: String,
    /// Overlay IPv6 address.
    pub ip6: String,
    /// Tags.
    pub tags: Vec<String>,
    /// UNIX seconds when the node expires, or absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// Whether this router node can send unprivileged ICMP echo probes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IcmpSupportView {
    /// True when the OS allows unprivileged ICMP echo sockets.
    pub supported: bool,
    /// Why unprivileged ICMP echo is unavailable, when `supported` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Command or action that enables unprivileged ICMP echo on this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_hint: Option<String>,
}

/// Everything the doctor needs to judge one node.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorSnapshot {
    /// The status snapshot.
    pub status: StatusView,
    /// This node's own network map entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_node: Option<SelfView>,
    /// Relays of the network.
    pub relays: Vec<RelayView>,
    /// Visible peers.
    pub peers: Vec<PeerView>,
    /// Local service helpers.
    pub expose: Vec<ExposeView>,
    /// Local forward helpers.
    pub forward: Vec<ForwardView>,
    /// The loopback proxy, when it runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyView>,
    /// Routes this node may use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<RouteView>,
    /// True when this node was started with the router role.
    #[serde(default)]
    pub router: bool,
    /// Routes this node serves as a router, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes_in: Vec<String>,
    /// Whether this router node can open an unprivileged ICMP echo socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp_support: Option<IcmpSupportView>,
    /// What TUN mode would find on this host, when it is not running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_check: Option<TunChecks>,
    /// The custom names this node sees.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// The mark the daemon puts on its own sockets so that they pass outside
    /// the tunnel; a probe needs the same one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_mark: Option<u32>,
    /// The interface the daemon keeps its own sockets on for the same reason,
    /// where there are no marks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_interface: Option<String>,
    /// Outbound proxy URL configured on the daemon (credentials stripped), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_proxy: Option<String>,
    /// True when the daemon's outbound proxy URL carries credentials.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outbound_proxy_has_auth: bool,
    /// Raw NO_PROXY setting configured on the daemon, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_no_proxy: Option<String>,
    /// Control plane endpoint known to the daemon (`host:port`), even before state is saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_endpoint: Option<String>,
    /// Control plane server public key hex known to the daemon, even before state is saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_key: Option<String>,
}

/// Builds the status view of a running node.
pub fn status_view(
    node: &Node,
    state_dir: &Path,
    socket: &str,
    publications: &Publications,
    tun: Option<&TunView>,
    started_unix: u64,
) -> StatusView {
    let routes = route_views(node);
    status_view_with_routes(
        node,
        state_dir,
        socket,
        publications,
        tun,
        started_unix,
        &routes,
    )
}

/// Builds the status view of a running node using precomputed route views so
/// callers that also need the routes do not resolve them twice.
pub fn status_view_with_routes(
    node: &Node,
    state_dir: &Path,
    socket: &str,
    publications: &Publications,
    tun: Option<&TunView>,
    started_unix: u64,
    routes: &[RouteView],
) -> StatusView {
    let status = node.status();
    StatusView {
        replicas: Default::default(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        commit: Some(latchet_proto::naming::BUILD_COMMIT.to_owned()),
        node: node.node_id().to_hex(),
        name: status.name.as_ref().map(|name| name.as_str().to_owned()),
        ip6: status.ip6.map(|ip6| ip6.to_string()),
        network: status.network.as_ref().map(|network| NetworkView {
            id: network.id.to_string(),
            suffix: network.suffix.clone(),
        }),
        control: ControlView::from_state(&status.state),
        control_kx: status.control_kx.clone(),
        notice: status.notice.clone(),
        update_available: status.update_available.clone(),
        ready: status.state.is_registered()
            && status.map_version > 0
            && publications.forwards_ready(),
        map_version: status.map_version,
        peers: status.peers.len(),
        shared_peers: status.peers.iter().filter(|peer| peer.peer.shared).count(),
        published: publications.published_ports().len(),
        all_tcp: publications.all_tcp().is_some(),
        state_dir: state_dir.display().to_string(),
        socket: socket.to_owned(),
        started_unix,
        router: node.is_router(),
        routes_waiting: routes_waiting_from(routes),
        tun: tun.cloned(),
        access: AccessView::default(),
        saved: publications.saved_listed(),
        settings: None,
        peer_relay: None,
        exit_node: None,
        inactive: Vec::new(),
    }
}

fn routes_waiting_from(routes: &[RouteView]) -> Vec<String> {
    routes
        .iter()
        .filter(|route| !route.router_enabled)
        .map(|route| route.name.clone())
        .collect()
}

/// Builds the peer list of a running node. `names` gives the local address of
/// a peer's full name while TUN mode runs.
pub fn peer_views(node: &Node, names: Option<&crate::tun_names::LocalNames>) -> Vec<PeerView> {
    let status = node.status();
    let paths: std::collections::HashMap<_, _> = status
        .peers
        .iter()
        .map(|peer| {
            (
                peer.peer.key,
                (peer.online, peer.path.clone(), peer.kx.clone()),
            )
        })
        .collect();
    let Some(map) = node.netmap() else {
        return Vec::new();
    };
    map.peers
        .iter()
        .map(|peer: &Peer| {
            let (online, path, kx) =
                paths
                    .get(&peer.key)
                    .cloned()
                    .unwrap_or((peer.online, None, None));
            // What is left of a path to a peer that went offline is not one.
            let path = path.filter(|_| online);
            PeerView {
                key: peer.key.to_hex(),
                name: peer.name.as_str().to_owned(),
                ip6: peer.ip6.to_string(),
                tun_addr: names.and_then(|names| {
                    let full = peer
                        .name
                        .with_suffix(map.network.suffix.as_str())
                        .to_ascii_lowercase();
                    names.address_of(&full).map(|address| address.to_string())
                }),
                tags: peer
                    .tags
                    .iter()
                    .map(|tag| tag.as_str().to_owned())
                    .collect(),
                shared: peer.shared,
                online,
                paused: peer.paused,
                path: path.as_ref().map(path_text),
                rtt_ms: path.as_ref().and_then(rtt_ms),
                fallback_reason: path.as_ref().and_then(|info| {
                    info.fallback_reason
                        .map(|reason| reason.as_str().to_owned())
                }),
                kx,
                allow_in: allow_list(&peer.allow_in),
                allow_out: allow_list(&peer.allow_out),
                services: peer
                    .services
                    .iter()
                    .map(|service| ServiceView::new(service.proto, service.port))
                    .collect(),
            }
        })
        .collect()
}

/// Builds the services view of a running node.
pub fn services_view(node: &Node, publications: &Publications) -> ServicesView {
    let peers = peer_views(node, None)
        .into_iter()
        .filter(|peer| !peer.services.is_empty())
        .map(|peer| PeerServicesView {
            key: peer.key,
            name: peer.name,
            services: peer.services,
        })
        .collect();
    ServicesView {
        published: publications.published_ports(),
        expose: publications.expose_views(),
        all_tcp: publications.all_tcp().is_some(),
        forward: publications.forward_views_with_down(),
        proxy: publications.proxy_view().map(without_credentials),
        peers,
    }
}

/// A list of services gets pasted into tickets, so the proxy is shown by its
/// address only; `latchet proxy` prints the URLs that hold the token.
fn without_credentials(mut proxy: ProxyView) -> ProxyView {
    let strip = |url: &mut String| {
        if let (Some(scheme), Some(at)) = (url.find("://"), url.rfind('@')) {
            url.replace_range(scheme + 3..=at, "");
        }
    };
    strip(&mut proxy.http_url);
    strip(&mut proxy.socks5_url);
    proxy
}

/// Builds the doctor snapshot of a running node.
pub fn doctor_snapshot(
    node: &Node,
    state_dir: &Path,
    socket: &str,
    publications: &Publications,
    tun: Option<&TunView>,
    names: Option<&crate::tun_names::LocalNames>,
    started_unix: u64,
) -> DoctorSnapshot {
    let self_node = node.netmap().map(|map| SelfView {
        key: map.self_node.key.to_hex(),
        name: map.self_node.name.as_str().to_owned(),
        ip6: map.self_node.ip6.to_string(),
        tags: map
            .self_node
            .tags
            .iter()
            .map(|tag| tag.as_str().to_owned())
            .collect(),
        expires_at: map.self_node.expires_at,
    });
    let relays = node
        .netmap()
        .map(|map| {
            map.relays
                .iter()
                .map(|relay| RelayView {
                    id: relay.id.to_string(),
                    key: relay.key.to_hex(),
                    udp: relay.udp.iter().map(|addr| addr.to_string()).collect(),
                    tcp: relay.tcp.iter().map(|addr| addr.to_string()).collect(),
                })
                .collect()
        })
        .unwrap_or_default();
    let router = node.is_router();
    let routes_in: Vec<String> = node
        .netmap()
        .map(|map| {
            map.self_node
                .routes_in
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|route| route.name.clone())
                .collect()
        })
        .unwrap_or_default();
    let icmp_support = (router || !routes_in.is_empty()).then(|| {
        let probed = latchet_core::sys::probe_unprivileged_icmp();
        IcmpSupportView {
            supported: probed.supported,
            reason: probed.reason,
            fix_hint: probed.fix_hint,
        }
    });
    let (outbound_proxy, outbound_proxy_has_auth, outbound_no_proxy) = daemon_outbound_proxy();
    let routes = route_views(node);
    let status = status_view_with_routes(
        node,
        state_dir,
        socket,
        publications,
        tun,
        started_unix,
        &routes,
    );
    DoctorSnapshot {
        status,
        self_node,
        relays,
        peers: peer_views(node, names),
        expose: publications.expose_views(),
        forward: publications.forward_views(),
        proxy: publications.proxy_view(),
        routes,
        tun_check: if tun.is_some() {
            None
        } else {
            host_tun_check(node, state_dir)
        },
        names: node
            .netmap()
            .and_then(|map| {
                map.names
                    .as_ref()
                    .map(|names| names.iter().map(|entry| entry.name.clone()).collect())
            })
            .unwrap_or_default(),
        router,
        routes_in,
        icmp_support,
        bypass_mark: latchet_core::egress::bypass_mark(),
        bypass_interface: None,
        outbound_proxy,
        outbound_proxy_has_auth,
        outbound_no_proxy,
        control_endpoint: None,
        server_key: None,
    }
}

/// Reads the daemon process's outbound proxy setting (without credentials) for doctor snapshots.
pub fn daemon_outbound_proxy() -> (Option<String>, bool, Option<String>) {
    let Ok(Some(settings)) = latchet_core::proxy::ProxySettings::from_environment(None, None)
    else {
        return (None, false, None);
    };
    let no_proxy = std::env::var(latchet_core::proxy::NO_PROXY_ENV)
        .ok()
        .or_else(|| std::env::var(latchet_core::proxy::NO_PROXY_ENV.to_ascii_lowercase()).ok())
        .filter(|value| !value.trim().is_empty());
    (
        Some(settings.proxy().to_string()),
        settings.proxy().has_auth(),
        no_proxy,
    )
}

/// What TUN mode would find on this host; a host that cannot be inspected
/// reports the check as not made.
fn host_tun_check(node: &Node, state_dir: &Path) -> Option<TunChecks> {
    use latchet_tun::mapping::{FLOW_IDENTITY_CIDR, HOST_MAPPING_CIDR};

    Some(crate::tun_guard::preflight_report(
        node,
        latchet_tun::joined::control_host(state_dir).as_slice(),
        state_dir,
        vec![
            (String::from("mapped host range"), HOST_MAPPING_CIDR),
            (String::from("flow identity range"), FLOW_IDENTITY_CIDR),
        ],
    ))
}

/// Renders one path for output.
pub fn path_text(path: &PathInfo) -> String {
    path.kind.to_string()
}

fn rtt_ms(path: &PathInfo) -> Option<u32> {
    path.rtt_ms
}

fn allow_list(list: &latchet_proto::policy::AllowList) -> Vec<String> {
    list.as_slice()
        .iter()
        .map(|spec| spec.to_string())
        .collect()
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    fn view(dns: &str, unused: Option<&str>) -> TunView {
        let block = latchet_tun::LocalBlock::candidates()[0];
        let mut view = TunView {
            device: String::from("latchet0"),
            local_block: block.to_string(),
            dns_address: block.dns().to_string(),
            ip6_prefix: None,
            hosts_file: String::new(),
            mode: String::from("system-stack"),
            dns: dns.to_owned(),
            dns_listen: None,
            checks: Default::default(),
            moves: Vec::new(),
        };
        view.checks.dns_unused = unused.map(str::to_owned);
        view
    }

    /// A connection that another program's rule keeps out of the network's
    /// domain is not reported as the connection.
    #[test]
    fn a_connection_left_out_by_another_rule_reads_as_hosts() {
        let mut left_out = view(
            "NRPT",
            Some("NRPT rule .latchet.internal (local) keeps the network's domain"),
        );
        left_out.settle_dns();
        assert_eq!(left_out.dns, "hosts");
        let mut connected = view("NRPT", None);
        connected.settle_dns();
        assert_eq!(connected.dns, "NRPT");
        let mut off = view("off", None);
        off.settle_dns();
        assert_eq!(off.dns, "off");
        // Connected to systemd-resolved, which the C library does not ask.
        let mut skipped = view("systemd-resolved", None);
        skipped.checks.libc_skips_resolver = true;
        skipped.settle_dns();
        assert_eq!(skipped.dns, "hosts");
        // The user fixed the resolver file after the last name update: the
        // next look says so without a restart.
        let mut fixed = view("systemd-resolved", None);
        fixed.checks.libc_skips_resolver = true;
        fixed.recheck_libc(&|| true);
        fixed.settle_dns();
        assert_eq!(fixed.dns, "systemd-resolved");
        assert!(!fixed.checks.libc_skips_resolver);
        // And the other way: it broke while the daemon ran.
        let mut broken = view("systemd-resolved", None);
        broken.recheck_libc(&|| false);
        broken.settle_dns();
        assert_eq!(broken.dns, "hosts");
        // Another connection is not looked at.
        let mut other = view("NRPT", None);
        other.recheck_libc(&|| false);
        other.settle_dns();
        assert_eq!(other.dns, "NRPT");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exit_routes(state: &str) -> Vec<RouteView> {
        vec![RouteView {
            name: String::from("exit"),
            via: String::from("gw"),
            targets: vec![String::from("0.0.0.0/0")],
            ports: Vec::new(),
            router_enabled: state != "router_off",
            routers: vec![RouterView {
                name: String::from("gw"),
                key: None,
                state: state.to_owned(),
            }],
        }]
    }

    fn access(mode: &str, wanted: &str) -> AccessView {
        AccessView {
            mode: mode.to_owned(),
            wanted: wanted.to_owned(),
            ..AccessView::default()
        }
    }

    /// Status claims an active exit node only when the routing is in place,
    /// the traffic really enters the device and the router can take it.
    #[test]
    fn the_exit_node_view_says_what_happens_and_why() {
        use crate::sys::tun_bridge::exit::{ExitMode, ExitOutcome};
        let installed = ExitOutcome {
            installed: true,
            ..ExitOutcome::default()
        };
        let refused = ExitOutcome {
            problem: Some(String::from("no default route")),
            ..ExitOutcome::default()
        };
        let free = (Vec::new(), false);
        let taken = |all| (vec![String::from("utun7")], all);
        let tun = access("tun", "tun");
        let routes = exit_routes("in_use");
        let auto = ExitMode::Auto;
        for (view, state, text) in [
            (
                exit_node_view(&auto, None, &tun, &installed, &free, false, None, &routes),
                "active",
                "through gw",
            ),
            (
                exit_node_view(&auto, None, &tun, &installed, &free, true, None, &routes),
                "partial",
                "DNS server",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &tun,
                    &installed,
                    &free,
                    false,
                    Some("eth0"),
                    &routes,
                ),
                "partial",
                "public IPv6 traffic still leaves through eth0",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &tun,
                    &installed,
                    &taken(false),
                    false,
                    None,
                    &routes,
                ),
                "partial",
                "utun7",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &tun,
                    &installed,
                    &taken(true),
                    false,
                    None,
                    &routes,
                ),
                "not_working",
                "utun7",
            ),
            (
                exit_node_view(&auto, None, &tun, &refused, &free, false, None, &routes),
                "not_working",
                "no default route",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &tun,
                    &installed,
                    &free,
                    false,
                    None,
                    &exit_routes("down"),
                ),
                "not_working",
                "gw is not reachable",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &tun,
                    &installed,
                    &free,
                    false,
                    None,
                    &exit_routes("router_off"),
                ),
                "not_working",
                "latchet set router on",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &tun,
                    &ExitOutcome::default(),
                    &free,
                    false,
                    None,
                    &[],
                ),
                "no_route",
                "no approved exit route",
            ),
            (
                exit_node_view(
                    &auto,
                    None,
                    &access("local-proxy", "local-proxy"),
                    &ExitOutcome::default(),
                    &free,
                    false,
                    None,
                    &routes,
                ),
                "not_working",
                "latchet set tun on",
            ),
        ] {
            assert!(view.enabled);
            assert_eq!(view.state, state);
            let line = view.status_line().expect("a line");
            assert!(line.contains(text), "{line}");
            assert_eq!(view.offer(true), None);
        }
    }

    /// While the setting is off, only a node that has an exit route is told
    /// how to use it.
    #[test]
    fn an_unused_exit_route_comes_with_the_command_to_use_it() {
        use crate::sys::tun_bridge::exit::{ExitMode, ExitOutcome};
        let outcome = ExitOutcome::default();
        let free = (Vec::new(), false);
        let tun = access("tun", "tun");
        let off_mode = ExitMode::Off;
        let off = exit_node_view(
            &off_mode,
            None,
            &tun,
            &outcome,
            &free,
            false,
            None,
            &exit_routes("in_use"),
        );
        assert_eq!((off.enabled, off.state.as_str()), (false, "off"));
        assert_eq!(off.status_line(), None);
        if crate::sys::tun_bridge::exit_available() {
            let offer = off.offer(true).expect("an offer");
            assert!(offer.contains("gw") && offer.contains("latchet set exit-node on"));
            assert!(off
                .offer(false)
                .expect("an offer")
                .contains("latchet set tun on"));
        }
        let none = exit_node_view(&off_mode, None, &tun, &outcome, &free, false, None, &[]);
        assert_eq!(none.offer(true), None);
    }

    #[test]
    fn pinned_exit_node_view_reports_mode_and_fail_closed_states() {
        use crate::sys::tun_bridge::exit::{ExitMode, ExitOutcome};
        let key_a = latchet_proto::identity::NodeId::from_bytes([0x11; 32]);
        let key_b = latchet_proto::identity::NodeId::from_bytes([0x22; 32]);
        let pinned_a = ExitMode::Pinned(key_a);
        let installed = ExitOutcome {
            wanted: true,
            installed: true,
            ..ExitOutcome::default()
        };
        let free = (Vec::new(), false);
        let tun = access("tun", "tun");

        let route_with = |state_a: &str| {
            vec![RouteView {
                name: String::from("exit"),
                via: String::from("us-gw"),
                targets: vec![String::from("0.0.0.0/0")],
                ports: Vec::new(),
                router_enabled: true,
                routers: vec![
                    RouterView {
                        name: String::from("eu-gw"),
                        key: Some(key_a.to_hex()),
                        state: state_a.to_owned(),
                    },
                    RouterView {
                        name: String::from("us-gw"),
                        key: Some(key_b.to_hex()),
                        state: String::from("in_use"),
                    },
                ],
            }]
        };

        // Active pinned router shows mode=pinned and router name.
        let active = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            false,
            None,
            &route_with("standby"),
        );
        assert_eq!(active.mode.as_deref(), Some("pinned"));
        assert_eq!(active.state, "active");
        assert_eq!(active.router.as_deref(), Some("eu-gw"));
        let line = active.status_line().expect("active line");
        assert!(line.contains("eu-gw") && line.contains("pinned"), "{line}");

        // Offline pinned router reports not_working and explains fail-closed blocking
        // even though another exit router (us-gw) is online.
        let down = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            false,
            None,
            &route_with("down"),
        );
        assert_eq!(down.state, "not_working");
        let line = down.status_line().expect("down line");
        assert!(
            line.contains("eu-gw") && line.contains("blocked") && line.contains("not reachable"),
            "{line}"
        );

        // Pinned router with router role off explains fail-closed blocking.
        let router_off = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            false,
            None,
            &route_with("router_off"),
        );
        assert_eq!(router_off.state, "not_working");
        let line = router_off.status_line().expect("router_off line");
        assert!(
            line.contains("eu-gw") && line.contains("latchet set router on"),
            "{line}"
        );

        // Pinned router without an approved 0.0.0.0/0 route reports no_route (fail closed).
        let unapproved = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            false,
            None,
            &[],
        );
        assert_eq!(unapproved.state, "no_route");
        let line = unapproved.status_line().expect("unapproved line");
        assert!(
            line.contains("eu-gw") && line.contains("0.0.0.0/0") && line.contains("blocked"),
            "{line}"
        );

        // When IPv6 leaks outside the exit node, status clarifies that only public IPv4 is blocked.
        let down_v6_leak = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            false,
            Some("eth0"),
            &route_with("down"),
        );
        let line = down_v6_leak.status_line().expect("down v6 leak line");
        assert!(
            line.contains("public IPv4 traffic is blocked") && line.contains("eth0"),
            "{line}"
        );
        assert!(!line.contains("macOS"), "{line}");

        // Active pinned router with an IPv6 leak reports partial with the interface name.
        let active_v6_leak = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            false,
            Some("en0"),
            &route_with("standby"),
        );
        assert_eq!(active_v6_leak.state, "partial");
        let line = active_v6_leak.status_line().expect("active v6 leak line");
        assert!(
            line.contains("public IPv6 traffic still leaves through en0"),
            "{line}"
        );

        // When IPv6 is covered and not leaking, fail-closed text never prints a macOS caveat.
        let down_line = down.status_line().expect("down line");
        assert!(
            down_line.contains("public traffic is blocked"),
            "{down_line}"
        );
        assert!(!down_line.contains("macOS"), "{down_line}");
        assert_eq!(
            blocked_traffic_message(None, false),
            "public IPv4 traffic is blocked (IPv6 is not covered on this platform)"
        );
        assert!(!blocked_traffic_message(None, false).contains("macOS"));
        assert_eq!(
            blocked_traffic_message(None, true),
            "public traffic is blocked"
        );

        // When the tunnel fails to start, status explicitly warns traffic goes out directly.
        let no_tun = AccessView {
            wanted: String::from("tun"),
            mode: String::from("local-proxy"),
            ..AccessView::default()
        };
        let tun_failed = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &no_tun,
            &installed,
            &free,
            false,
            None,
            &route_with("standby"),
        );
        assert_eq!(tun_failed.state, "not_working");
        let line = tun_failed.status_line().expect("tun failed line");
        assert!(line.contains("goes out directly"), "{line}");

        // When socket mark or routing install fails, status warns traffic goes out directly
        // even if the pinned router has no route yet.
        let mark_failed = ExitOutcome {
            wanted: true,
            installed: false,
            problem: Some(String::from(crate::sys::tun_bridge::exit::MARK_REFUSED)),
        };
        let failed_install = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &mark_failed,
            &free,
            false,
            None,
            &[],
        );
        assert_eq!(failed_install.state, "not_working");
        let line = failed_install.status_line().expect("mark failed line");
        assert!(
            line.contains("goes out directly") && line.contains("CAP_NET_ADMIN"),
            "{line}"
        );

        // Pinned mode reports partial and full traffic-hijack conflicts from another VPN/proxy.
        let taken = |all| (vec![String::from("utun7")], all);
        let taken_partial = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &taken(false),
            false,
            None,
            &route_with("standby"),
        );
        assert_eq!(taken_partial.state, "partial");
        let line = taken_partial.status_line().expect("taken partial line");
        assert!(
            line.contains("utun7") && line.contains("the rest"),
            "{line}"
        );

        let taken_all = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &taken(true),
            false,
            None,
            &route_with("standby"),
        );
        assert_eq!(taken_all.state, "not_working");
        let line = taken_all.status_line().expect("taken all line");
        assert!(
            line.contains("utun7") && line.contains("this machine's traffic"),
            "{line}"
        );

        // Pinned mode reports fake-ip DNS conflicts as partial.
        let fake_ip_view = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &free,
            true,
            None,
            &route_with("standby"),
        );
        assert_eq!(fake_ip_view.state, "partial");
        let line = fake_ip_view.status_line().expect("fake_ip line");
        assert!(line.contains("DNS server"), "{line}");

        // Traffic-hijack conflicts take precedence over a down pinned router.
        let taken_over_down_partial = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &taken(false),
            false,
            None,
            &route_with("down"),
        );
        assert_eq!(taken_over_down_partial.state, "partial");
        let line = taken_over_down_partial
            .status_line()
            .expect("taken over down partial line");
        assert!(
            line.contains("utun7") && !line.contains("not reachable"),
            "{line}"
        );

        let taken_over_down_all = exit_node_view(
            &pinned_a,
            Some("eu-gw"),
            &tun,
            &installed,
            &taken(true),
            false,
            None,
            &route_with("down"),
        );
        assert_eq!(taken_over_down_all.state, "not_working");
        let line = taken_over_down_all
            .status_line()
            .expect("taken over down all line");
        assert!(
            line.contains("utun7") && !line.contains("not reachable"),
            "{line}"
        );
    }

    #[test]
    fn a_service_list_shows_the_proxy_without_its_token() {
        let proxy = without_credentials(ProxyView {
            http_url: String::from("http://secret:secret@127.0.0.1:42119"),
            socks5_url: String::from("socks5h://secret:secret@127.0.0.1:42119"),
            port: 42119,
        });
        assert_eq!(proxy.http_url, "http://127.0.0.1:42119");
        assert_eq!(proxy.socks5_url, "socks5h://127.0.0.1:42119");
    }

    fn test_peer(
        template: &Peer,
        key: latchet_proto::identity::NodeId,
        name: &str,
        online: bool,
        paused: bool,
        router: bool,
    ) -> Peer {
        let mut peer = template.clone();
        peer.key = key;
        peer.name = latchet_proto::identity::NodeName::parse(name).expect("peer name");
        peer.online = online;
        peer.paused = paused;
        peer.offers = latchet_proto::netmap::Offers::with_router(router);
        peer
    }

    fn node_id_from_index(index: u32) -> latchet_proto::identity::NodeId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&index.to_be_bytes());
        latchet_proto::identity::NodeId::from_bytes(bytes)
    }

    fn test_route(
        name: &str,
        via: latchet_proto::identity::NodeId,
        standby: Vec<latchet_proto::identity::NodeId>,
        target: &str,
    ) -> latchet_proto::routes::RouteOut {
        latchet_proto::routes::RouteOut {
            name: name.to_owned(),
            via,
            targets: vec![latchet_proto::routes::RouteTarget::parse(target).expect("target")],
            ports: latchet_proto::policy::AllowList::canonicalise(vec![
                latchet_proto::policy::PortSpec::Any,
            ]),
            standby,
        }
    }

    #[test]
    fn route_views_and_waiting_routes_cover_all_router_states() {
        let template = latchet_tun::dns::block_fixture().2.peers[0].clone();
        let key_ready_a = node_id_from_index(1);
        let key_ready_b = node_id_from_index(2);
        let key_offline = node_id_from_index(3);
        let key_paused = node_id_from_index(4);
        let key_failed = node_id_from_index(5);
        let key_router_off = node_id_from_index(6);
        let key_missing = node_id_from_index(7);

        let peers = vec![
            test_peer(&template, key_ready_a, "gw-a", true, false, true),
            test_peer(&template, key_ready_b, "gw-b", true, false, true),
            test_peer(&template, key_offline, "gw-off", false, false, true),
            test_peer(&template, key_paused, "gw-paused", true, true, true),
            test_peer(&template, key_failed, "gw-failed", true, false, true),
            test_peer(&template, key_router_off, "gw-norouter", true, false, false),
        ];

        let routes = vec![
            // First ready router is promoted to in_use; later ready router stays standby.
            test_route(
                "ha-failover",
                key_offline,
                vec![
                    key_paused,
                    key_failed,
                    key_router_off,
                    key_missing,
                    key_ready_a,
                    key_ready_b,
                ],
                "10.10.0.0/16",
            ),
            // Primary router has router role off and no ready standby -> waiting route.
            test_route(
                "waiting-router-off",
                key_router_off,
                vec![key_offline],
                "10.20.0.0/16",
            ),
            // Primary router is missing from netmap -> falls back to short key, state down.
            test_route("missing-via", key_missing, Vec::new(), "10.30.0.0/16"),
        ];

        let views = route_views_from(&peers, routes, |key| key == key_failed);
        assert_eq!(views.len(), 3);

        let ha = &views[0];
        assert_eq!(ha.name, "ha-failover");
        assert_eq!(ha.via, "gw-a");
        assert!(ha.router_enabled);
        let states: Vec<(&str, &str)> = ha
            .routers
            .iter()
            .map(|r| (r.name.as_str(), r.state.as_str()))
            .collect();
        let missing_short = key_missing.short();
        assert_eq!(
            states,
            vec![
                ("gw-off", "down"),
                ("gw-paused", "down"),
                ("gw-failed", "down"),
                ("gw-norouter", "router_off"),
                (missing_short.as_str(), "down"),
                ("gw-a", "in_use"),
                ("gw-b", "standby"),
            ]
        );

        let waiting = &views[1];
        assert_eq!(waiting.name, "waiting-router-off");
        assert_eq!(waiting.via, "gw-norouter");
        assert!(!waiting.router_enabled);

        let missing = &views[2];
        assert_eq!(missing.name, "missing-via");
        assert_eq!(missing.via, missing_short);
        assert!(missing.router_enabled);
        assert_eq!(missing.routers[0].state, "down");

        // Status and doctor derive routes_waiting from the same RouteView slice.
        assert_eq!(
            routes_waiting_from(&views),
            vec![String::from("waiting-router-off")]
        );
    }

    #[test]
    fn exit_node_list_view_covers_states_dedup_order_and_modes() {
        use crate::sys::tun_bridge::exit::{ExitMode, ExitOutcome};

        let template = latchet_tun::dns::block_fixture().2.peers[0].clone();
        let key_off = node_id_from_index(11);
        let key_paused = node_id_from_index(12);
        let key_failed = node_id_from_index(13);
        let key_router_off = node_id_from_index(14);
        let key_ready_a = node_id_from_index(15);
        let key_ready_b = node_id_from_index(16);
        let key_missing = node_id_from_index(17);
        let key_non_exit = node_id_from_index(18);

        let peers = vec![
            test_peer(&template, key_off, "gw-off", false, false, true),
            test_peer(&template, key_paused, "gw-paused", true, true, true),
            test_peer(&template, key_failed, "gw-failed", true, false, true),
            test_peer(&template, key_router_off, "gw-norouter", true, false, false),
            test_peer(&template, key_ready_a, "gw-a", true, false, true),
            test_peer(&template, key_ready_b, "gw-b", false, false, true),
            test_peer(&template, key_non_exit, "corp-gw", true, false, true),
        ];

        // Two default routes with overlapping router keys plus one non-default route.
        let routes = vec![
            test_route("corp", key_non_exit, Vec::new(), "10.0.0.0/8"),
            test_route(
                "exit-1",
                key_off,
                vec![key_paused, key_failed, key_router_off, key_ready_a],
                "0.0.0.0/0",
            ),
            test_route(
                "exit-2",
                key_ready_a,
                vec![key_ready_b, key_missing, key_off],
                "0.0.0.0/0",
            ),
        ];

        let direct_path = PathInfo {
            kind: latchet_proto::netmap::PathKind::Direct,
            rtt_ms: Some(12),
            fallback_reason: None,
        };
        let mut paths = HashMap::new();
        // Override gw-b as online via live path, and verify offline peer strips path.
        paths.insert(key_ready_b, (true, Some(direct_path.clone())));
        paths.insert(key_off, (false, Some(direct_path)));

        let installed = ExitOutcome {
            wanted: true,
            installed: true,
            ..ExitOutcome::default()
        };

        let auto_view = exit_node_list_view_from(
            &peers,
            &routes,
            &paths,
            |key| key == key_failed,
            &ExitMode::Auto,
            &installed,
        );
        let names: Vec<&str> = auto_view
            .exit_nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect();
        let missing_short = key_missing.short();
        // First-seen deduplicated order across default routes only (corp-gw excluded).
        assert_eq!(
            names,
            vec![
                "gw-off",
                "gw-paused",
                "gw-failed",
                "gw-norouter",
                "gw-a",
                "gw-b",
                missing_short.as_str(),
            ]
        );
        assert!(auto_view.exit_nodes[0].path.is_none());
        assert!(!auto_view.exit_nodes[0].online);
        assert!(auto_view.exit_nodes[1].paused);
        assert!(!auto_view.exit_nodes[3].router_enabled);
        assert!(auto_view.exit_nodes[4].active);
        assert!(!auto_view.exit_nodes[5].active);
        assert!(auto_view.exit_nodes[5].online);
        assert_eq!(auto_view.exit_nodes[5].rtt_ms, Some(12));
        assert!(!auto_view.exit_nodes[6].online);
        assert!(!auto_view.exit_nodes[6].router_enabled);

        // Pinned mode selects the pinned ready router even when an earlier router is ready.
        let pinned_b = exit_node_list_view_from(
            &peers,
            &routes,
            &paths,
            |key| key == key_failed,
            &ExitMode::Pinned(key_ready_b),
            &installed,
        );
        assert!(!pinned_b.exit_nodes[4].active);
        assert!(pinned_b.exit_nodes[5].active);
        assert!(pinned_b.exit_nodes[5].pinned);

        // Pinned mode for a router not in any default route activates nothing.
        let pinned_non_exit = exit_node_list_view_from(
            &peers,
            &routes,
            &paths,
            |key| key == key_failed,
            &ExitMode::Pinned(key_non_exit),
            &installed,
        );
        assert!(pinned_non_exit.exit_nodes.iter().all(|n| !n.active));
    }

    #[test]
    fn indexed_views_match_linear_reference_on_large_mesh() {
        use crate::sys::tun_bridge::exit::{is_default_route, ExitMode, ExitOutcome};
        use std::time::Instant;

        let template = latchet_tun::dns::block_fixture().2.peers[0].clone();
        let peer_count: u32 = 1_500;
        let route_count: u32 = 300;
        let peers: Vec<Peer> = (0..peer_count)
            .map(|i| {
                test_peer(
                    &template,
                    node_id_from_index(i + 1),
                    &format!("node-{i:04}"),
                    !i.is_multiple_of(7),
                    i.is_multiple_of(13),
                    !i.is_multiple_of(11),
                )
            })
            .collect();

        let routes: Vec<latchet_proto::routes::RouteOut> = (0..route_count)
            .map(|r| {
                let base = (r * 5) % peer_count;
                let via = node_id_from_index(base + 1);
                let standby = vec![
                    node_id_from_index(((base + 1) % peer_count) + 1),
                    node_id_from_index(((base + 2) % peer_count) + 1),
                    node_id_from_index(((base + 3) % peer_count) + 1),
                ];
                let target = if r.is_multiple_of(2) {
                    "0.0.0.0/0".to_owned()
                } else {
                    format!("10.{}.{}.0/24", r / 256, r % 256)
                };
                test_route(&format!("route-{r:04}"), via, standby, &target)
            })
            .collect();

        let paths: HashMap<latchet_proto::identity::NodeId, (bool, Option<PathInfo>)> =
            HashMap::new();
        let router_failed =
            |key: latchet_proto::identity::NodeId| key.as_bytes()[3].is_multiple_of(19);
        let mode = ExitMode::Pinned(node_id_from_index(peer_count - 1));
        let outcome = ExitOutcome {
            wanted: true,
            installed: true,
            ..ExitOutcome::default()
        };

        // Reference implementation matching the previous clone + linear scan behavior.
        let linear_route_views = |peers: &[Peer], routes: Vec<latchet_proto::routes::RouteOut>| {
            let peers = peers.to_vec();
            let name_of = |key: latchet_proto::identity::NodeId| {
                peers
                    .iter()
                    .find(|peer| peer.key == key)
                    .map(|peer| peer.name.to_string())
                    .unwrap_or_else(|| key.short())
            };
            routes
                .into_iter()
                .map(|route| {
                    let mut in_use = None;
                    let mut routers: Vec<RouterView> = route
                        .routers()
                        .map(|key| {
                            let peer = peers.iter().find(|peer| peer.key == key);
                            let state = match peer {
                                Some(peer) if !peer.offers.router() => "router_off",
                                Some(peer)
                                    if peer.online && !peer.paused && !router_failed(key) =>
                                {
                                    "standby"
                                }
                                _ => "down",
                            };
                            RouterView {
                                name: name_of(key),
                                key: Some(key.to_hex()),
                                state: state.to_owned(),
                            }
                        })
                        .collect();
                    if let Some(first) = routers.iter_mut().find(|router| router.state == "standby")
                    {
                        first.state = "in_use".to_owned();
                        in_use = Some(first.name.clone());
                    }
                    let via = in_use.unwrap_or_else(|| name_of(route.via));
                    let router_enabled = routers
                        .iter()
                        .find(|router| router.name == via)
                        .is_some_and(|router| router.state != "router_off");
                    RouteView {
                        name: route.name,
                        via,
                        targets: route.targets.iter().map(ToString::to_string).collect(),
                        ports: route
                            .ports
                            .as_slice()
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                        router_enabled,
                        routers,
                    }
                })
                .collect::<Vec<_>>()
        };

        let linear_exit_list = |peers: &[Peer], routes: &[latchet_proto::routes::RouteOut]| {
            let peers = peers.to_vec();
            let mut seen = Vec::new();
            for route in routes.iter().filter(|route| is_default_route(route)) {
                for key in route.routers() {
                    if !seen.contains(&key) {
                        seen.push(key);
                    }
                }
            }
            let is_ready = |key: latchet_proto::identity::NodeId| {
                peers
                    .iter()
                    .find(|peer| peer.key == key)
                    .is_some_and(|peer| {
                        let online = paths
                            .get(&key)
                            .map(|(online, _)| *online)
                            .unwrap_or(peer.online);
                        peer.offers.router() && online && !peer.paused && !router_failed(key)
                    })
            };
            let active_key = match &mode {
                ExitMode::Pinned(key) if outcome.installed => {
                    (seen.contains(key) && is_ready(*key)).then_some(*key)
                }
                _ => None,
            };
            let exit_nodes = seen
                .into_iter()
                .map(|key| {
                    let peer = peers.iter().find(|peer| peer.key == key);
                    let (online, path) = paths
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| (peer.is_some_and(|p| p.online), None));
                    let path = path.filter(|_| online);
                    ExitRouterView {
                        name: peer
                            .map(|p| p.name.as_str().to_owned())
                            .unwrap_or_else(|| key.short()),
                        key: key.to_hex(),
                        online,
                        paused: peer.is_some_and(|p| p.paused),
                        router_enabled: peer.is_some_and(|p| p.offers.router()),
                        active: active_key == Some(key),
                        pinned: mode.pinned_key() == Some(key),
                        path: path.as_ref().map(path_text),
                        rtt_ms: path.as_ref().and_then(rtt_ms),
                    }
                })
                .collect();
            ExitNodeListView {
                mode: mode.label().to_owned(),
                pinned: mode.pinned_key().map(|key| key.to_hex()),
                exit_nodes,
                routing_installed: outcome.installed,
                hint_network: None,
            }
        };

        let t0 = Instant::now();
        let expected_routes = linear_route_views(&peers, routes.clone());
        let linear_route_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let actual_routes = route_views_from(&peers, routes.clone(), router_failed);
        let indexed_route_elapsed = t1.elapsed();

        let t2 = Instant::now();
        let expected_exits = linear_exit_list(&peers, &routes);
        let linear_exit_elapsed = t2.elapsed();

        let t3 = Instant::now();
        let actual_exits =
            exit_node_list_view_from(&peers, &routes, &paths, router_failed, &mode, &outcome);
        let indexed_exit_elapsed = t3.elapsed();

        assert_eq!(actual_routes, expected_routes);
        assert_eq!(actual_exits, expected_exits);
        eprintln!(
            "large mesh ({peer_count} peers, {route_count} routes): \
             route_views linear={linear_route_elapsed:?} indexed={indexed_route_elapsed:?}; \
             exit_node_list_view linear={linear_exit_elapsed:?} indexed={indexed_exit_elapsed:?}"
        );
    }
}
