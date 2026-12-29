//! Sending the traffic no other route claims through an exit node.
//!
//! An exit route is a route whose targets hold `0.0.0.0/0`. Installing it as a
//! default route with a large metric would never take effect, because the host's
//! own default route wins, and installing it with a small one would also capture
//! the daemon's transport and every more specific route the host has.
//!
//! On Linux the daemon uses policy routing instead, with rules placed just
//! before the main table's own rule:
//!
//! 1. the main table, but none of its default routes (`suppress_prefixlength
//!    0`): the LAN, other VPNs, Latchet's `fd00::/8` overlay and every other
//!    specific route keep their path;
//! 2. packets from an address this machine has on the interface of its default
//!    route use the main table: replies to connections from outside and the
//!    connections that were open before;
//! 3. every other packet without the daemon's socket mark goes to a table whose
//!    IPv4 and IPv6 default routes enter the TUN device (the TUN engine rejects
//!    public IPv6 packets immediately so dual-stack apps fall back to IPv4 and
//!    IPv6-only connections do not wait for a timeout). Kernels booted with
//!    `ipv6.disable=1` or without IPv6 policy routing skip the IPv6 rules and
//!    keep IPv4 exit routing active.
//!
//! A new outgoing connection has no source address when the kernel first looks
//! for its route, so it passes rule 2, enters the device and gets the device's
//! address. Rule 2 also answers the reverse lookup of strict reverse path
//! filtering, which asks for the way back from the machine's own address.
//!
//! Packets of the daemon itself carry the mark, skip rule 3 and leave
//! through the host's default route. Rules of other software with a smaller
//! preference number are evaluated first and keep priority.
//!
//! macOS has neither socket marks nor policy rules. There the device gets
//! `0.0.0.0/1` and `128.0.0.0/1`: together they cover everything, each is more
//! specific than the default route, and every route more specific than them
//! (the LAN, other VPNs) still wins. The daemon's own sockets to control
//! servers, relays and peers are bound to the interface of the default route. A bound socket does not find
//! the default route behind the two halves, so the same halves are added once
//! more through the original gateway for that interface alone (`-ifscope`);
//! only bound sockets use those. No address gets a route around the device:
//! every program would use such a route, and the networks name the addresses,
//! so they could choose what leaves outside the exit node. The scoped halves
//! outlive a crash of the daemon (the others go with the device), so they are
//! recorded in a file and the next start removes what the record lists.
//!
//! Windows works the same way with `netsh` active routes (`store=active`):
//! `0.0.0.0/1` and `128.0.0.0/1` (plus `::/1` and `8000::/1` while IPv6 is
//! active on the Wintun adapter) go onto the TUN adapter, and the daemon's own
//! sockets are bound to the physical default interface via `IP_UNICAST_IF` and
//! `IPV6_UNICAST_IF`. Windows routes a bound socket through that interface's
//! own default route without needing scoped half routes or host bypass routes,
//! and active routes on the Wintun adapter disappear automatically if the
//! daemon crashes.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use latchet_core::node::Node;
use latchet_core::state::{load_preferences, save_preferences, ExitNodePreference, StateLocation};
use latchet_proto::identity::NodeId;
use latchet_proto::netmap::Netmap;
pub use latchet_proto::routes::{decide_outside_route, is_default_route, FlowKind, OutsideRoute};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::sys::host_net::{
    parse_netsh_interface_metrics, parse_netsh_routes, parse_netsh_routes6, parse_netstat_routes,
    BsdRoute, NetshRoute, NetshRoute6,
};
use crate::tun::{CommandOutput, CommandRunner, RouteTool, ROUTE_METRIC};
use latchet_tun::networks::{Networks, View};
use latchet_tun::{LocalBlock, Resets};

/// The routing table that holds the default route into the TUN device.
pub const EXIT_TABLE: u32 = super::EXIT_MARK;
/// Preference of the rule that lets the main table's specific routes win.
pub const PREF_SPECIFIC: u32 = 32700;
/// Preference of the rules that keep the machine's own addresses reachable.
pub const PREF_SOURCE: u32 = 32705;
/// Most addresses with such a rule: the kernel walks the rules one by one.
pub const MAX_SOURCES: usize = 64;
/// Preference of the rule that sends unmarked traffic to [EXIT_TABLE].
pub const PREF_TUNNEL: u32 = 32710;
/// Where macOS records the routes of the transport. `/var/run` is emptied at
/// boot, exactly when the routes are gone too.
pub const BYPASS_RECORD: &str = "/var/run/latchet-exit-routes";
/// Most lines read of that file. Release 0.2.7 recorded two lines and up to 64
/// host routes.
const MAX_RECORD: usize = 66;
/// The two halves of the address space that together replace the default route.
const HALVES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
/// The two halves of the IPv6 address space installed on Windows when IPv6 is
/// active on the TUN adapter, so public IPv6 is rejected instead of leaking.
const HALVES6: [&str; 2] = ["::/1", "8000::/1"];
/// How often a bridge looks at the exit routing between network maps.
const CHECK_PERIOD: Duration = Duration::from_secs(10);
/// How long a switch waits for the bridge to act on it.
const SWITCH_WAIT: Duration = Duration::from_secs(20);
/// One address in each network that VPNs and proxy apps route instead of the
/// default route: 1/8, 2/7, 4/6, 8/5, 16/4, 32/3, 64/2 and 128/1. An exit node
/// that carries this machine's traffic carries all of them.
const SAMPLES: [Ipv4Addr; 8] = [
    Ipv4Addr::new(1, 255, 0, 1),
    Ipv4Addr::new(3, 255, 0, 1),
    Ipv4Addr::new(6, 255, 0, 1),
    Ipv4Addr::new(12, 255, 0, 1),
    Ipv4Addr::new(24, 255, 0, 1),
    Ipv4Addr::new(48, 255, 0, 1),
    Ipv4Addr::new(96, 255, 0, 1),
    Ipv4Addr::new(200, 255, 0, 1),
];

/// Sentinel `NodeId` published on `pinned_watch` while a startup
/// `--exit-node=<name>` has not yet resolved to an approved exit router.
/// No real Ed25519 peer key is all zeroes, so `decide_outside_route` fails closed.
pub const UNRESOLVED_PINNED_SENTINEL: NodeId = NodeId::from_bytes([0u8; 32]);

/// How this machine selects an exit router for default-route (`0.0.0.0/0`) traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ExitMode {
    /// Do not send default-route traffic through an exit router.
    #[default]
    Off,
    /// Automatically pick an approved exit router from the network map.
    Auto,
    /// Route default-route traffic only through this router (fail closed).
    Pinned(NodeId),
    /// Startup `--exit-node=<name>` waiting for the network map to resolve it.
    PinnedName(String),
}

impl ExitMode {
    /// True when exit-node routing is enabled (automatic or pinned).
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// True when a specific exit router is pinned (resolved or awaiting resolution).
    pub fn is_pinned(&self) -> bool {
        matches!(self, Self::Pinned(_) | Self::PinnedName(_))
    }

    /// The resolved pinned router's node key, when one is pinned.
    pub fn pinned_key(&self) -> Option<NodeId> {
        match self {
            Self::Pinned(key) => Some(*key),
            Self::Off | Self::Auto | Self::PinnedName(_) => None,
        }
    }

    /// Value published to TUN bridges via `watch::Receiver<Option<NodeId>>`.
    pub fn watch_value(&self) -> Option<NodeId> {
        match self {
            Self::Off | Self::Auto => None,
            Self::Pinned(key) => Some(*key),
            Self::PinnedName(_) => Some(UNRESOLVED_PINNED_SENTINEL),
        }
    }

    /// Mode label for JSON and status views: `"off"`, `"auto"`, or `"pinned"`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Pinned(_) | Self::PinnedName(_) => "pinned",
        }
    }
}

/// Whether this machine wants its traffic to go through an exit node, shared
/// by `latchet set`, `latchet status` and the bridge, which does the routing.
#[derive(Debug)]
pub struct ExitSwitch {
    mode: watch::Sender<ExitMode>,
    pinned: watch::Sender<Option<NodeId>>,
    outcome: watch::Sender<ExitOutcome>,
    persist_dir: Option<PathBuf>,
    node: Option<Node>,
}

/// What the bridge last did about the exit node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitOutcome {
    /// The setting the bridge acted on.
    pub wanted: bool,
    /// The routing is in place.
    pub installed: bool,
    /// Why it is not, when an exit route is offered.
    pub problem: Option<String>,
}

impl ExitSwitch {
    /// A switch in the position the node starts with.
    pub fn new(mode: ExitMode) -> Self {
        let pinned = mode.watch_value();
        Self {
            mode: watch::Sender::new(mode),
            pinned: watch::Sender::new(pinned),
            outcome: watch::Sender::default(),
            persist_dir: None,
            node: None,
        }
    }

    /// A daemon switch that persists resolved startup peer names before
    /// applying them and keeps `node`'s pinned exit synchronized for the proxy.
    pub fn new_for_daemon(
        mode: ExitMode,
        persist_dir: Option<PathBuf>,
        node: Option<Node>,
    ) -> Self {
        let pinned = mode.watch_value();
        if let Some(ref node) = node {
            node.set_pinned_exit(pinned);
        }
        Self {
            mode: watch::Sender::new(mode),
            pinned: watch::Sender::new(pinned),
            outcome: watch::Sender::default(),
            persist_dir,
            node,
        }
    }

    #[cfg(test)]
    pub(super) fn with_persist_dir(mode: ExitMode, persist_dir: PathBuf) -> Self {
        let pinned = mode.watch_value();
        Self {
            mode: watch::Sender::new(mode),
            pinned: watch::Sender::new(pinned),
            outcome: watch::Sender::default(),
            persist_dir: Some(persist_dir),
            node: None,
        }
    }

    /// Current exit mode.
    pub fn mode(&self) -> ExitMode {
        self.mode.borrow().clone()
    }

    /// True when exit-node routing is enabled (automatic or pinned).
    pub fn wanted(&self) -> bool {
        self.mode.borrow().is_enabled()
    }

    /// Subscribes to the pinned exit router `NodeId` (`None` in `Off`/`Auto` mode).
    ///
    /// Both TUN bridges watch this receiver to route default-route traffic only
    /// through the pinned router and close active default-route flows on change.
    pub fn pinned_watch(&self) -> watch::Receiver<Option<NodeId>> {
        self.pinned.subscribe()
    }

    /// Moves the switch and, with a running bridge, waits until it acted.
    pub async fn set(&self, mode: ExitMode, bridge_runs: bool) {
        let wanted = mode.is_enabled();
        let next_pinned = mode.watch_value();
        if let Some(node) = &self.node {
            node.set_pinned_exit(next_pinned);
        }
        self.mode.send_replace(mode);
        self.pinned.send_if_modified(|current| {
            if *current != next_pinned {
                *current = next_pinned;
                true
            } else {
                false
            }
        });
        if bridge_runs {
            let mut outcome = self.outcome.subscribe();
            let acted = outcome.wait_for(|outcome| outcome.wanted == wanted);
            let _ = tokio::time::timeout(SWITCH_WAIT, acted).await;
        }
    }

    /// Resolves a startup `PinnedName(name)` against `map` once the netmap
    /// arrives, persisting the resolved key before applying it.
    pub fn resolve_pinned_name(&self, map: &Netmap) {
        let name = match self.mode() {
            ExitMode::PinnedName(name) => name,
            _ => return,
        };
        if let Ok((key, _)) = resolve_exit_router(map, &name) {
            if let Some(dir) = &self.persist_dir {
                let location = StateLocation::directory(dir.clone());
                let saved = load_preferences(&location).and_then(|mut prefs| {
                    prefs.set_exit_node_preference(ExitNodePreference::Pinned(key));
                    save_preferences(&location, &prefs)
                });
                if let Err(error) = saved {
                    warn!(
                        error = %error.message,
                        peer = %name,
                        "could not save resolved exit node choice; keeping fail-closed state"
                    );
                    return;
                }
            }
            if let Some(node) = &self.node {
                node.set_pinned_exit(Some(key));
            }
            self.mode.send_replace(ExitMode::Pinned(key));
            self.pinned.send_if_modified(|current| {
                if *current != Some(key) {
                    *current = Some(key);
                    true
                } else {
                    false
                }
            });
        }
    }

    /// Resolves a startup `PinnedName(name)` against the exit network in `view`
    /// once its netmap arrives.
    pub fn resolve_pinned_name_in_view(&self, view: &View) {
        let name = match self.mode() {
            ExitMode::PinnedName(name) => name,
            _ => return,
        };
        let exit_net = view.exit_network();
        for (idx, map) in view.maps() {
            if exit_net.is_none() || exit_net == Some(map.network.id) {
                let Ok((key, _)) = resolve_exit_router(map, &name) else {
                    continue;
                };
                if let Some(dir) = &self.persist_dir {
                    let saved = latchet_tun::joined::Joined::load(dir).and_then(|mut list| {
                        if list.exit == Some(map.network.id) {
                            list.exit_peer = Some(key);
                            list.save(dir)
                        } else {
                            let location = StateLocation::directory(dir.clone());
                            let mut prefs = load_preferences(&location)?;
                            prefs.set_exit_node_preference(ExitNodePreference::Pinned(key));
                            save_preferences(&location, &prefs)
                        }
                    });
                    if let Err(error) = saved {
                        warn!(
                            error = %error.message,
                            peer = %name,
                            "could not save resolved exit node choice; keeping fail-closed state"
                        );
                        return;
                    }
                }
                if let Some(node) = view.node(idx).or_else(|| self.node.clone()) {
                    node.set_pinned_exit(Some(key));
                }
                self.mode.send_replace(ExitMode::Pinned(key));
                self.pinned.send_if_modified(|current| {
                    if *current != Some(key) {
                        *current = Some(key);
                        true
                    } else {
                        false
                    }
                });
                return;
            }
        }
    }

    /// What the bridge last did.
    pub fn outcome(&self) -> ExitOutcome {
        self.outcome.borrow().clone()
    }
}

/// Wakes a bridge when the switch moved or the exit routing is due for a look.
pub struct ExitClock {
    mode: watch::Receiver<ExitMode>,
    every: tokio::time::Interval,
}

impl ExitClock {
    /// Waits for the next wake-up. Cancelling it loses none.
    pub async fn due(&mut self) {
        tokio::select! {
            Ok(()) = self.mode.changed() => {}
            _ = self.every.tick() => {}
        }
    }
}

/// The exit node side of one bridge: follows the switch, the network map and
/// the host's network.
pub struct ExitNode {
    switch: Arc<ExitSwitch>,
    rules: ExitRules,
    /// Ends the connections through the exit node before its routing goes.
    end_connections: Box<dyn Fn() + Send>,
}

impl ExitNode {
    /// Attaches the bridge of `device` to the switch and removes what a
    /// crashed run left behind.
    pub fn new(
        switch: Arc<ExitSwitch>,
        device: &str,
        ipv6: bool,
        runner: &dyn CommandRunner,
        networks: &Arc<Networks>,
        block: LocalBlock,
        resets: Resets,
    ) -> Self {
        let mark = latchet_core::egress::bypass_mark().unwrap_or(super::EXIT_MARK);
        let networks = Arc::clone(networks);
        Self {
            switch,
            rules: ExitRules::new(device, mark, ipv6, runner),
            end_connections: Box::new(move || {
                let view = networks.view();
                // IPv6 only goes to nodes, never through an exit node.
                resets.reset(move |address| match address {
                    IpAddr::V4(address) => {
                        !block.contains(address)
                            && view.ownership().network_of_ipv4(address).is_none()
                    }
                    IpAddr::V6(_) => false,
                });
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn with_record(
        switch: Arc<ExitSwitch>,
        device: &str,
        record: PathBuf,
        runner: &dyn CommandRunner,
    ) -> Self {
        let mark = latchet_core::egress::bypass_mark().unwrap_or(super::EXIT_MARK);
        Self {
            switch,
            rules: ExitRules::with_tool(
                crate::sys::tun::ROUTE_TOOL,
                device,
                mark,
                record,
                |_| Ok(()),
                runner,
            ),
            end_connections: Box::new(|| {}),
        }
    }

    /// Stops covering IPv6 on the device after IPv6 was withdrawn from it.
    pub fn withdraw_ipv6(&mut self, runner: &dyn CommandRunner) {
        self.rules.withdraw_ipv6(runner);
    }

    /// The clock that says when to call [ExitNode::check].
    pub fn clock(&self) -> ExitClock {
        let start = tokio::time::Instant::now() + CHECK_PERIOD;
        let mut every = tokio::time::interval_at(start, CHECK_PERIOD);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ExitClock {
            mode: self.switch.mode.subscribe(),
            every,
        }
    }

    /// Acts between network maps: on a moved switch, on routing that could not
    /// be installed before or that another program removed, and on a new
    /// default gateway. `reachable` is that of [ExitNode::apply].
    pub fn check(
        &mut self,
        view: &View,
        reachable: impl Fn(&str) -> bool,
        runner: &dyn CommandRunner,
    ) {
        self.switch.resolve_pinned_name_in_view(view);
        let mode = self.switch.mode();
        let wanted = mode.is_enabled();
        let settled = wanted == self.switch.outcome().wanted;
        let active = match mode {
            ExitMode::Off => false,
            ExitMode::Auto => view.exit_offered() || held(view, &reachable),
            ExitMode::Pinned(_) | ExitMode::PinnedName(_) => {
                view.exit_connected() || held(view, &reachable)
            }
        };
        let due = wanted
            && if active && self.rules.installed() {
                self.rules.moved(runner).is_some()
                    || self.rules.netsh_changed(runner).is_some()
                    || self.rules.stale(runner)
            } else {
                active != self.rules.installed()
            };
        if !settled || due {
            self.apply(view, reachable, runner);
        } else {
            self.rules.follow_addresses(runner);
        }
    }

    /// Brings the routing in line with the switch and the network map.
    ///
    /// While the network of the exit node is away, the traffic is kept on this
    /// machine, but only once `reachable` says that an address of its control
    /// server is known: a name server may be behind the exit node.
    pub fn apply(
        &mut self,
        view: &View,
        reachable: impl Fn(&str) -> bool,
        runner: &dyn CommandRunner,
    ) {
        self.switch.resolve_pinned_name_in_view(view);
        let mode = self.switch.mode();
        let wanted = mode.is_enabled();
        let held = held(view, &reachable);
        // When a specific exit router is pinned and its network is connected,
        // keep OS exit routing rules installed even if the router goes offline
        // or loses route approval so default-route packets enter TUN and fail
        // closed rather than leaking over the host default route. While its
        // network is away, follow the same `held` conditions as automatic mode
        // so the daemon (or a local outbound proxy) can still connect.
        let active = match mode {
            ExitMode::Off => false,
            ExitMode::Auto => view.exit_offered() || held,
            ExitMode::Pinned(_) | ExitMode::PinnedName(_) => view.exit_connected() || held,
        };
        // Unmarked, the daemon's own packets would enter the tunnel they carry.
        let needs_mark = self.rules.tool == RouteTool::Ip;
        if active && needs_mark && latchet_core::egress::bypass_mark().is_none() {
            self.report(wanted, Some(String::from(MARK_REFUSED)));
            return;
        }
        if active {
            latchet_core::egress::set_exit_in_use(true);
        } else if self.rules.installed() {
            (self.end_connections)();
        }
        self.rules.set(active, runner);
        latchet_core::egress::set_exit_in_use(self.rules.installed());
        let away = if held && self.rules.installed() {
            Some(AWAY)
        } else if wanted && !active && view.exit_held().is_some() {
            latchet_core::egress::is_proxy_local().then_some(LOCAL_PROXY)
        } else {
            None
        };
        let problem = self.rules.problem.clone();
        self.report(wanted, problem.or(away.map(String::from)));
    }

    /// Tells the networks whether the exit node really carries the traffic.
    /// While it does not, the routes of the others to public addresses stay in
    /// use, or that traffic would leave outside of every network.
    pub fn tell(&self, networks: &Networks) {
        if self.switch.wanted() {
            networks.set_exit_on(self.rules.installed());
        }
    }

    /// Restores the machine's own routing when the bridge stops.
    pub fn stop(&mut self, runner: &dyn CommandRunner) {
        self.rules.set(false, runner);
        latchet_core::egress::set_exit_in_use(self.rules.installed());
        self.report(self.switch.wanted(), None);
    }

    fn report(&self, wanted: bool, problem: Option<String>) {
        self.switch.outcome.send_replace(ExitOutcome {
            wanted,
            installed: self.rules.installed(),
            problem,
        });
    }
}

/// Whether the network of the exit node is away and keeps the traffic here.
///
/// Not with an outbound proxy on this machine: its connections would be kept
/// here as well, and no network could ever connect through it.
fn held(view: &View, reachable: impl Fn(&str) -> bool) -> bool {
    view.exit_held()
        .is_some_and(|host| reachable(host) && !latchet_core::egress::is_proxy_local())
}

/// Why the traffic is not kept here meanwhile.
const LOCAL_PROXY: &str = "its network is not connected. The outbound proxy runs on this machine and needs the ordinary way out to connect it, so public addresses go that way until then";

/// Why nothing leaves after a connection was lost that only a proxy on this
/// machine can bring back. Its traffic is not told from that of other programs,
/// so letting it out would let everything out.
pub const PROXY_BEHIND_EXIT: &str = "its network lost the connection. The outbound proxy runs on this machine, so what it sends to connect again goes to the exit node as well. If this lasts, run latchet set exit-node off, and switch it on again once the network is connected";

/// Why nothing leaves while the network of the exit node is away.
const AWAY: &str = "its network is not connected, and public addresses stay unreachable until it is. Latchet keeps trying. To go without the exit node, run latchet set exit-node off";

/// Why a Linux daemon without the capability does not use an exit node.
pub const MARK_REFUSED: &str = "the daemon may not mark its own connections, which keeps them out of the tunnel. It needs the CAP_NET_ADMIN capability; run the installer again with --tun to give it to the service";

/// The interfaces that carry [SAMPLES] instead of `device`, and whether
/// `device` carries none of them.
pub fn taken_elsewhere(
    device: &str,
    lookup: impl Fn(Ipv4Addr) -> Option<String>,
) -> (Vec<String>, bool) {
    let found: Vec<String> = SAMPLES.into_iter().filter_map(lookup).collect();
    let all = !found.is_empty() && found.iter().all(|name| name != device);
    let mut others: Vec<String> = found.into_iter().filter(|name| name != device).collect();
    others.sort_unstable();
    others.dedup();
    (others, all)
}

/// Resolves a peer name or 64-character hex node key against `map` and verifies
/// that it is an approved `0.0.0.0/0` exit router for this node.
pub fn resolve_exit_router(
    map: &Netmap,
    raw: &str,
) -> Result<(NodeId, String), latchet_proto::errors::ErrorObject> {
    use latchet_proto::errors::{ErrorCode, ErrorObject};

    let suffix = map.network.suffix.as_str();
    let stripped = raw
        .trim_end_matches('.')
        .strip_suffix(&format!(".{suffix}"))
        .unwrap_or(raw);
    let peer = if let Ok(key) = NodeId::from_hex(raw) {
        map.peers.iter().find(|peer| peer.key == key)
    } else {
        map.peers
            .iter()
            .find(|peer| peer.name.as_str().eq_ignore_ascii_case(stripped))
    };
    let Some(peer) = peer else {
        return Err(ErrorObject::new(
            ErrorCode::NotFound,
            format!("Peer {raw:?} was not found in this network."),
        )
        .with_hint("Run latchet exit-node list to see approved exit routers."));
    };
    let is_approved_exit = map
        .self_node
        .routes_out
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|route| is_default_route(route))
        .any(|route| route.routers().any(|router| router == peer.key));
    if !is_approved_exit {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "Peer {} does not have an approved 0.0.0.0/0 exit route for this node.",
                peer.name
            ),
        )
        .with_hint("Run latchet exit-node list to see approved exit routers."));
    }
    Ok((peer.key, peer.name.as_str().to_owned()))
}

/// How the original default route leaves the machine on macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NextHop {
    Gateway(Ipv4Addr),
    Interface(String),
}

impl NextHop {
    fn args(&self) -> Vec<String> {
        match self {
            NextHop::Gateway(address) => vec![address.to_string()],
            NextHop::Interface(name) => vec![String::from("-interface"), name.clone()],
        }
    }

    fn record(&self) -> String {
        match self {
            NextHop::Gateway(address) => format!("gateway {address}"),
            NextHop::Interface(name) => format!("interface {name}"),
        }
    }

    fn parse(words: &mut std::str::SplitWhitespace<'_>) -> Option<Self> {
        match words.next()? {
            "gateway" => words.next()?.parse().ok().map(NextHop::Gateway),
            "interface" => {
                let name = words.next()?;
                valid_interface(name).then(|| NextHop::Interface(name.to_owned()))
            }
            _ => None,
        }
    }
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// The macOS and Windows half of the plan: what is installed right now.
#[derive(Debug, Default)]
struct Split {
    record: PathBuf,
    next_hop: Option<NextHop>,
    /// macOS: interface name of the default route; Windows: numeric interface
    /// index (`Idx`) of the default route, which the transport is bound to.
    interface: String,
}

/// What changed in Windows' routing table while exit routing is installed.
struct NetshChange {
    /// New physical default interface index, when the default route moved.
    interface: Option<u32>,
    /// IPv4 half routes missing from the TUN device (e.g. removed externally).
    missing_halves: Vec<&'static str>,
    /// IPv6 half routes missing from the TUN device (e.g. removed externally).
    missing_halves6: Vec<&'static str>,
}

type Bind = fn(Option<&str>) -> std::io::Result<()>;

/// The exit node routing of one TUN device, installed while an exit route is
/// offered.
pub struct ExitRules {
    device: String,
    mark: u32,
    tool: RouteTool,
    installed: bool,
    /// Linux: the IPv4 addresses that have a [PREF_SOURCE] rule.
    sources: Vec<IpAddr>,
    /// Linux: the IPv6 addresses that have a [PREF_SOURCE] rule.
    sources6: Vec<IpAddr>,
    /// Linux/Windows: whether the IPv6 exit rules/routes are installed.
    ipv6_installed: bool,
    /// Windows: whether IPv6 is active on the TUN adapter and should be covered
    /// by `::/1` and `8000::/1` while exit routing is active.
    ipv6_enabled: bool,
    split: Split,
    /// macOS: binds the transport to an interface, or unbinds it.
    bind: Bind,
    /// Why the routing that was asked for is not in place.
    problem: Option<String>,
}

impl ExitRules {
    /// Plans the routing for the device with this host's route tool; nothing
    /// is installed yet.
    ///
    /// `mark` is the daemon's socket mark (Linux only). What a previous run
    /// left behind after a crash is removed first, so it never piles up.
    pub fn new(device: &str, mark: u32, ipv6: bool, runner: &dyn CommandRunner) -> Self {
        Self::with_tool(
            crate::sys::tun::ROUTE_TOOL,
            device,
            mark,
            PathBuf::from(BYPASS_RECORD),
            latchet_core::egress::set_transport_interface,
            runner,
        )
        .with_ipv6(ipv6)
    }

    /// [ExitRules::new] with an explicit route tool, record file and binding.
    pub fn with_tool(
        tool: RouteTool,
        device: &str,
        mark: u32,
        record: PathBuf,
        bind: Bind,
        runner: &dyn CommandRunner,
    ) -> Self {
        let mut rules = Self {
            device: device.to_owned(),
            mark,
            tool,
            installed: false,
            sources: Vec::new(),
            sources6: Vec::new(),
            ipv6_installed: false,
            ipv6_enabled: true,
            split: Split {
                record,
                ..Split::default()
            },
            bind,
            problem: None,
        };
        // The routing of a daemon that still runs is not a leftover.
        if rules.held_elsewhere(runner).is_some() {
            return rules;
        }
        match tool {
            RouteTool::Ip => {
                rules.sources = source_rules(Family::V4, runner);
                rules.sources6 = source_rules(Family::V6, runner);
                rules.remove_policy(runner);
            }
            RouteTool::Bsd => rules.remove_recorded(runner),
            RouteTool::Netsh => {}
        }
        rules
    }

    /// Sets whether IPv6 is active on the TUN device (used on Windows to decide
    /// whether `::/1` and `8000::/1` are installed to capture public IPv6).
    pub fn with_ipv6(mut self, enabled: bool) -> Self {
        self.ipv6_enabled = enabled;
        self
    }

    /// Removes IPv6 exit routes after IPv6 was withdrawn from the TUN device.
    pub fn withdraw_ipv6(&mut self, runner: &dyn CommandRunner) {
        self.ipv6_enabled = false;
        if self.tool == RouteTool::Netsh && self.ipv6_installed {
            self.remove_netsh_ipv6(runner);
        }
    }

    /// The device of another daemon on this host whose exit routing is in
    /// place now, when there is one.
    ///
    /// The routing uses one table and one pair of rules (Linux) or the two
    /// half routes and one record (macOS) for the whole host, so a second
    /// daemon would replace the first one's and remove it on exit. Routing that
    /// names a device which is gone is a crash's leftover and does not count.
    fn held_elsewhere(&self, runner: &dyn CommandRunner) -> Option<String> {
        let device = match self.tool {
            RouteTool::Ip => {
                let table = EXIT_TABLE.to_string();
                let output = runner
                    .run("ip", &strings(&["route", "show", "table", &table]))
                    .ok()
                    .filter(|output| output.success)?;
                let device = table_default_device(&output.stdout).map(str::to_owned)?;
                let exists = runner
                    .run("ip", &strings(&["link", "show", "dev", &device]))
                    .is_ok_and(|output| output.success);
                exists.then_some(device)?
            }
            RouteTool::Bsd => {
                let text = std::fs::read_to_string(&self.split.record).ok()?;
                let device = text.lines().find_map(|line| {
                    line.strip_prefix("device ")
                        .map(str::trim)
                        .filter(|name| valid_interface(name))
                        .map(str::to_owned)
                })?;
                // The half route is there and goes into that device.
                (half_holder(HALVES[0], runner).as_ref() == Some(&device)).then_some(device)?
            }
            RouteTool::Netsh => return None,
        };
        (device != self.device).then_some(device)
    }

    /// Installs the routing when `wanted` and removes it otherwise.
    pub fn set(&mut self, wanted: bool, runner: &dyn CommandRunner) {
        if !wanted {
            self.problem = None;
            if self.installed {
                match self.tool {
                    RouteTool::Ip => self.remove_policy(runner),
                    RouteTool::Bsd => self.remove_split(runner),
                    RouteTool::Netsh => self.remove_netsh(runner),
                }
                self.installed = false;
                info!("the exit node no longer carries this machine's traffic");
            }
            return;
        }
        if !self.installed {
            if let Some(device) = self.held_elsewhere(runner) {
                self.fail(format!(
                    "another Latchet daemon on this machine already sends its traffic through an exit node on {device}"
                ));
                return;
            }
        }
        match self.tool {
            RouteTool::Ip => {
                if self.installed && self.stale(runner) {
                    warn!(
                        "another program removed the exit node's routing rules; adding them again"
                    );
                    self.remove_policy(runner);
                    self.installed = false;
                }
                if self.installed {
                    self.follow_addresses(runner);
                } else {
                    self.install_policy(runner);
                }
            }
            RouteTool::Bsd => {
                if !self.installed {
                    self.install_split(runner);
                } else if let Some((next_hop, interface)) = self.moved(runner) {
                    self.follow_route(next_hop, interface, runner);
                }
            }
            RouteTool::Netsh => {
                if !self.installed {
                    self.install_netsh(runner);
                } else if let Some(change) = self.netsh_changed(runner) {
                    self.follow_netsh(change, runner);
                }
            }
        }
    }

    /// Whether the routing is in place.
    pub fn installed(&self) -> bool {
        self.installed
    }

    /// Keeps the reason for the status output, and logs it once.
    fn fail(&mut self, problem: String) {
        if self.problem.as_ref() != Some(&problem) {
            warn!(%problem, "the exit node is not used");
            self.problem = Some(problem);
        }
    }

    /// Windows: returns what changed while exit routing is active: a new
    /// physical default interface (ranked by route metric + interface metric),
    /// or IPv4/IPv6 half routes removed externally.
    fn netsh_changed(&self, runner: &dyn CommandRunner) -> Option<NetshChange> {
        if self.tool != RouteTool::Netsh || !self.installed {
            return None;
        }
        let routes = netsh_routes(runner)?;
        let metrics = netsh_interface_metrics(runner);
        let own_idx = self.own_netsh_interface(&routes);
        let interface = self
            .original_netsh_interface(&routes, &metrics, own_idx)
            .filter(|idx| idx.to_string() != self.split.interface);
        let missing_halves: Vec<&'static str> = HALVES
            .into_iter()
            .filter(|half| {
                !self.has_own_netsh_half(half, &routes, own_idx)
                    && self.netsh_half_conflict(half, &routes, own_idx).is_none()
            })
            .collect();
        let missing_halves6: Vec<&'static str> = if self.ipv6_installed {
            netsh_routes6(runner)
                .map(|routes6| {
                    let own_idx6 = own_idx.or_else(|| self.own_netsh_interface6(&routes6));
                    HALVES6
                        .into_iter()
                        .filter(|half| {
                            !self.has_own_netsh_half6(half, &routes6, own_idx6)
                                && self
                                    .netsh_half6_conflict(half, &routes6, own_idx6)
                                    .is_none()
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        (interface.is_some() || !missing_halves.is_empty() || !missing_halves6.is_empty())
            .then_some(NetshChange {
                interface,
                missing_halves,
                missing_halves6,
            })
    }

    /// Windows: updates the bound physical interface and repairs any missing
    /// IPv4 or IPv6 half route without removing the active `/1` routes.
    fn follow_netsh(&mut self, change: NetshChange, runner: &dyn CommandRunner) {
        if let Some(interface) = change.interface {
            self.split.interface = interface.to_string();
            if let Err(error) = (self.bind)(Some(&self.split.interface)) {
                warn!(%error, "the daemon's own traffic could not follow the default route; trying again");
            }
        }
        if !change.missing_halves.is_empty() {
            let netsh = crate::sys::tun::netsh();
            for half in change.missing_halves {
                if let Err(error) = run(
                    runner,
                    &netsh,
                    &netsh_half_command(&self.device, half, false, true),
                ) {
                    warn!(%half, %error, "a missing exit half route could not be restored");
                } else {
                    latchet_core::routes::own_routes_changed();
                }
            }
        }
        if !change.missing_halves6.is_empty() {
            let netsh = crate::sys::tun::netsh();
            for half in change.missing_halves6 {
                if let Err(error) = run(
                    runner,
                    &netsh,
                    &netsh_half_command(&self.device, half, true, true),
                ) {
                    warn!(%half, %error, "a missing IPv6 exit half route could not be restored");
                } else {
                    latchet_core::routes::own_routes_changed();
                }
            }
        }
    }

    /// macOS: the default route when it is no longer the one the transport was
    /// given, because this machine joined another network, or when the halves
    /// for the transport went away with the old interface address.
    fn moved(&self, runner: &dyn CommandRunner) -> Option<(NextHop, String)> {
        if self.tool != RouteTool::Bsd || !self.installed {
            return None;
        }
        let (next_hop, interface) = self.original_route(runner)?;
        let moved = Some(&next_hop) != self.split.next_hop.as_ref()
            || interface != self.split.interface
            || self.has_scoped(runner) == Some(false);
        moved.then_some((next_hop, interface))
    }

    /// macOS: gives the transport its way through another default route. The
    /// halves into the device stay, so nothing else leaves outside meanwhile.
    fn follow_route(&mut self, next_hop: NextHop, interface: String, runner: &dyn CommandRunner) {
        self.change_scoped(false, runner);
        self.split.interface = interface;
        self.split.next_hop = Some(next_hop);
        self.change_scoped(true, runner);
        self.write_record();
        if let Err(error) = (self.bind)(Some(&self.split.interface)) {
            warn!(%error, "the daemon's own traffic could not follow the default route; trying again");
        }
    }

    /// Linux: whether another program removed the rules, which systemd-networkd
    /// does when it restarts.
    fn stale(&self, runner: &dyn CommandRunner) -> bool {
        self.tool == RouteTool::Ip
            && (family_stale(Family::V4, &self.device, runner)
                || (self.ipv6_installed && family_stale(Family::V6, &self.device, runner)))
    }

    /// Linux: gives a new address of this machine its rule and takes back the
    /// rule of one that is gone. Without a default route the rules stay: the
    /// link may come back with the same address.
    fn follow_addresses(&mut self, runner: &dyn CommandRunner) {
        if matches!(self.tool, RouteTool::Bsd | RouteTool::Netsh)
            && self.installed
            && !self.split.interface.is_empty()
        {
            // An adapter that was unplugged comes back as another interface of
            // the same name, or a previous bind attempt may now succeed.
            let _ = (self.bind)(Some(&self.split.interface));
        }
        if self.tool != RouteTool::Ip || !self.installed {
            return;
        }
        self.follow_family(Family::V4, runner);
        if self.ipv6_installed {
            self.follow_family(Family::V6, runner);
        } else {
            self.retry_ipv6(runner);
        }
    }

    fn retry_ipv6(&mut self, runner: &dyn CommandRunner) {
        if self.install_family(Family::V6, runner, true).is_ok() && self.ipv6_installed {
            info!(
                device = %self.device,
                "IPv6 exit routing is now installed"
            );
        }
    }

    fn sources(&self, family: Family) -> &[IpAddr] {
        match family {
            Family::V4 => &self.sources,
            Family::V6 => &self.sources6,
        }
    }

    fn sources_mut(&mut self, family: Family) -> &mut Vec<IpAddr> {
        match family {
            Family::V4 => &mut self.sources,
            Family::V6 => &mut self.sources6,
        }
    }

    fn follow_family(&mut self, family: Family, runner: &dyn CommandRunner) {
        let now = match host_sources(family, &self.device, runner) {
            Ok(now) if now.is_empty() || now == self.sources(family) => return,
            Ok(now) => now,
            Err(error) if family == Family::V6 && is_ipv6_unsupported(&error) => return,
            Err(error) => {
                warn!(%error, family = family.label(), "this machine's addresses could not be read");
                return;
            }
        };
        let previous = self.sources(family).to_vec();
        let mut kept = Vec::new();
        for address in &now {
            if previous.contains(address) {
                kept.push(*address);
                continue;
            }
            match run(runner, "ip", &source_rule(family, "add", *address)) {
                Ok(()) => kept.push(*address),
                Err(error) => warn!(
                    %error,
                    family = family.label(),
                    "connections to a new address may not be answered"
                ),
            }
        }
        for address in previous.iter().filter(|old| !now.contains(old)) {
            let _ = run(runner, "ip", &source_rule(family, "del", *address));
        }
        *self.sources_mut(family) = kept;
    }

    fn install_policy(&mut self, runner: &dyn CommandRunner) {
        if let Err(problem) = self.install_family(Family::V4, runner, false) {
            self.fail(problem);
            return;
        }
        if let Err(problem) = self.install_family(Family::V6, runner, false) {
            warn!(%problem, "IPv6 exit routing could not be installed; keeping IPv4 exit active");
        }
        self.installed = true;
        self.problem = None;
        info!(
            device = %self.device,
            ipv6_blocked = self.ipv6_installed,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    fn install_family(
        &mut self,
        family: Family,
        runner: &dyn CommandRunner,
        quiet: bool,
    ) -> Result<(), String> {
        let sources = match host_sources(family, &self.device, runner) {
            Ok(sources) => sources,
            Err(error) if family == Family::V6 && is_ipv6_unsupported(&error) => {
                if !quiet {
                    info!(%error, "IPv6 is unavailable in this kernel; skipping IPv6 exit rules");
                }
                self.ipv6_installed = false;
                return Ok(());
            }
            Err(error) => {
                if family == Family::V6 {
                    self.ipv6_installed = false;
                }
                return Err(format!(
                    "this machine's {}addresses could not be read, and without them connections from outside would stop working: {error}",
                    family.prefix_text()
                ));
            }
        };
        *self.sources_mut(family) = sources;
        for (index, args) in self.add_commands(family).into_iter().enumerate() {
            if let Err(error) = run(runner, "ip", &args) {
                if index > 0 {
                    self.remove_family(family, runner);
                } else {
                    self.sources_mut(family).clear();
                    if family == Family::V6 {
                        self.ipv6_installed = false;
                    }
                }
                if family == Family::V6 && is_ipv6_unsupported(&error) {
                    if !quiet {
                        info!(%error, "IPv6 policy routing is unavailable in this kernel; skipping IPv6 exit rules");
                    }
                    return Ok(());
                }
                return Err(format!(
                    "its {}routing rules could not be installed: {error}",
                    family.prefix_text()
                ));
            }
        }
        if family == Family::V6 {
            self.ipv6_installed = true;
        }
        Ok(())
    }

    fn remove_policy(&mut self, runner: &dyn CommandRunner) {
        self.remove_family(Family::V6, runner);
        self.remove_family(Family::V4, runner);
    }

    fn remove_family(&mut self, family: Family, runner: &dyn CommandRunner) {
        // Each command fails harmlessly when its rule or route is not there.
        for args in self.remove_commands(family) {
            let _ = run(runner, "ip", &args);
        }
        self.sources_mut(family).clear();
        if family == Family::V6 {
            self.ipv6_installed = false;
        }
    }

    /// The `ip` arguments that install the rules for `family`. The tunnel rule
    /// is last: before it nothing changes its path.
    fn add_commands(&self, family: Family) -> Vec<Vec<String>> {
        let table = EXIT_TABLE.to_string();
        let pref_specific = PREF_SPECIFIC.to_string();
        let pref_tunnel = PREF_TUNNEL.to_string();
        let mark = format!("{:#x}", self.mark);
        let mut commands = vec![
            family.args(&[
                "route",
                "replace",
                "default",
                "dev",
                &self.device,
                "table",
                &table,
            ]),
            family.args(&[
                "rule",
                "add",
                "pref",
                &pref_specific,
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ]),
        ];
        commands.extend(
            self.sources(family)
                .iter()
                .map(|from| source_rule(family, "add", *from)),
        );
        commands.push(family.args(&[
            "rule",
            "add",
            "pref",
            &pref_tunnel,
            "not",
            "fwmark",
            &mark,
            "table",
            &table,
        ]));
        commands
    }

    /// The `ip` arguments that remove the rules for `family` again, the tunnel
    /// rule first and whatever its mark: a killed daemon may have used another one.
    fn remove_commands(&self, family: Family) -> Vec<Vec<String>> {
        let table = EXIT_TABLE.to_string();
        let pref_specific = PREF_SPECIFIC.to_string();
        let pref_tunnel = PREF_TUNNEL.to_string();
        let mut commands =
            vec![family.args(&["rule", "del", "pref", &pref_tunnel, "table", &table])];
        commands.extend(
            self.sources(family)
                .iter()
                .map(|from| source_rule(family, "del", *from)),
        );
        commands.extend([
            family.args(&[
                "rule",
                "del",
                "pref",
                &pref_specific,
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ]),
            family.args(&[
                "route",
                "del",
                "default",
                "dev",
                &self.device,
                "table",
                &table,
            ]),
        ]);
        commands
    }

    fn install_split(&mut self, runner: &dyn CommandRunner) {
        let Some((next_hop, interface)) = self.original_route(runner) else {
            self.fail(String::from(
                "this machine has no default route to keep the daemon's own traffic on",
            ));
            return;
        };
        // Another program's half would be replaced, or removed with ours.
        for half in HALVES {
            if let Some(other) =
                half_holder(half, runner).filter(|interface| *interface != self.device)
            {
                self.fail(format!(
                    "{other} already carries {half}, which another VPN or proxy app routed there. Turn off that app's TUN mode or full tunnel"
                ));
                return;
            }
        }
        if let Err(error) = (self.bind)(Some(&interface)) {
            self.fail(format!(
                "the daemon's own traffic could not be kept on {interface}: {error}"
            ));
            return;
        }
        self.split.interface = interface;
        self.split.next_hop = Some(next_hop);
        self.write_record();
        self.change_scoped(true, runner);
        if self.has_scoped(runner) != Some(true) {
            self.fail(String::from(
                "the routes of the daemon's own traffic could not be installed",
            ));
            self.remove_split(runner);
            return;
        }
        for half in HALVES {
            // macOS's route can fail and still exit with success, so what
            // counts is the route itself.
            let added = run(runner, "route", &self.half_command(half, true));
            if added.is_err() || half_holder(half, runner).as_ref() != Some(&self.device) {
                self.fail(format!("the route for {half} could not be installed"));
                self.remove_split(runner);
                return;
            }
            // At once, as for the other routes: what this device carries for
            // others must not enter it meanwhile.
            latchet_core::routes::own_routes_changed();
        }
        self.installed = true;
        self.problem = None;
        info!(
            device = %self.device,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    /// Adds or removes the halves only bound sockets use.
    fn change_scoped(&self, add: bool, runner: &dyn CommandRunner) {
        let Some(next_hop) = &self.split.next_hop else {
            return;
        };
        for half in HALVES {
            let args = scoped_command(half, &self.split.interface, next_hop, add);
            let _ = run(runner, "route", &args);
        }
    }

    /// Whether they are in place, or none when the routes cannot be read. The
    /// system removes them when the interface loses its address.
    fn has_scoped(&self, runner: &dyn CommandRunner) -> Option<bool> {
        let table = runner
            .run("netstat", &strings(&["-rn", "-f", "inet"]))
            .ok()
            .filter(|table| table.success)?;
        let there = |half: &str| {
            // `0.0.0.0/1` is printed as `0/1`, and `128.0.0.0/1` as `128.0/1`.
            let short = if half == HALVES[0] { "0/1" } else { "128.0/1" };
            table.stdout.lines().any(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                matches!(words[..], [to, _, flags, interface, ..]
                    if to == short && flags.contains('I') && interface == self.split.interface)
            })
        };
        Some(HALVES.into_iter().all(there))
    }

    /// The next hop and interface of the default route, unless it already is
    /// this device.
    fn original_route(&self, runner: &dyn CommandRunner) -> Option<(NextHop, String)> {
        let output = runner
            .run("route", &strings(&["-n", "get", "-inet", "default"]))
            .ok()
            .filter(|output| output.success)?;
        let route = BsdRoute::parse(&output.stdout)?;
        let interface = route
            .interface
            .filter(|name| valid_interface(name) && *name != self.device)?;
        let next_hop = match route.gateway.as_deref().and_then(|text| text.parse().ok()) {
            Some(gateway) => NextHop::Gateway(gateway),
            None => NextHop::Interface(interface.clone()),
        };
        Some((next_hop, interface))
    }

    fn remove_split(&mut self, runner: &dyn CommandRunner) {
        for half in HALVES {
            // The system removes a route by its destination alone, so one that
            // another program put in its place must be left out here.
            if half_holder(half, runner).as_ref() == Some(&self.device) {
                let _ = run(runner, "route", &self.half_command(half, false));
            }
        }
        self.change_scoped(false, runner);
        self.split.next_hop = None;
        // Last, or the transport would enter the device that still has the
        // half routes.
        if let Err(error) = (self.bind)(None) {
            warn!(%error, "the daemon's own traffic stays on the interface it was bound to");
        }
        let _ = std::fs::remove_file(&self.split.record);
    }

    /// Removes the routes a previous run recorded, also those of release 0.2.7,
    /// which made one for each address of the transport.
    fn remove_recorded(&mut self, runner: &dyn CommandRunner) {
        let Ok(text) = std::fs::read_to_string(&self.split.record) else {
            return;
        };
        for line in text.lines().take(MAX_RECORD) {
            let mut words = line.split_whitespace();
            let scoped = if let Some(scope) = line.strip_prefix("scope ") {
                words = scope.split_whitespace();
                true
            } else {
                false
            };
            let Some(target) = words.next() else {
                continue;
            };
            let Some(next_hop) = NextHop::parse(&mut words) else {
                continue;
            };
            if scoped && valid_interface(target) {
                for half in HALVES {
                    let args = scoped_command(half, target, &next_hop, false);
                    let _ = run(runner, "route", &args);
                }
                continue;
            }
            let Ok(address) = target.parse::<Ipv4Addr>() else {
                continue;
            };
            let mut args = strings(&["-n", "delete", "-inet", "-host", &address.to_string()]);
            args.extend(next_hop.args());
            let _ = run(runner, "route", &args);
        }
        let _ = std::fs::remove_file(&self.split.record);
    }

    fn install_netsh(&mut self, runner: &dyn CommandRunner) {
        let Some(routes) = netsh_routes(runner) else {
            self.fail(String::from(
                "this machine's routing table could not be read",
            ));
            return;
        };
        let metrics = netsh_interface_metrics(runner);
        let own_idx = self.own_netsh_interface(&routes);
        let Some(interface) = self.original_netsh_interface(&routes, &metrics, own_idx) else {
            self.fail(String::from(
                "this machine has no default route to keep the daemon's own traffic on",
            ));
            return;
        };
        // Another program's half would be replaced, or conflict with ours.
        for half in HALVES {
            if let Some(other) = self.netsh_half_conflict(half, &routes, own_idx) {
                self.fail(format!(
                    "{other} already carries {half}, which another VPN or proxy app routed there. Turn off that app's TUN mode or full tunnel"
                ));
                return;
            }
        }
        let interface = interface.to_string();
        if let Err(error) = (self.bind)(Some(&interface)) {
            self.fail(format!(
                "the daemon's own traffic could not be kept on interface {interface}: {error}"
            ));
            return;
        }
        self.split.interface = interface;
        let netsh = crate::sys::tun::netsh();
        for half in HALVES {
            if run(
                runner,
                &netsh,
                &netsh_half_command(&self.device, half, false, true),
            )
            .is_err()
            {
                self.fail(format!("the route for {half} could not be installed"));
                self.remove_netsh(runner);
                return;
            }
            latchet_core::routes::own_routes_changed();
        }
        if self.ipv6_enabled {
            self.install_netsh_ipv6(runner);
        } else {
            self.ipv6_installed = false;
        }
        self.installed = true;
        self.problem = None;
        info!(
            device = %self.device,
            ipv6_blocked = self.ipv6_installed,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    fn install_netsh_ipv6(&mut self, runner: &dyn CommandRunner) {
        let netsh = crate::sys::tun::netsh();
        for (index, half) in HALVES6.iter().enumerate() {
            if let Err(error) = run(
                runner,
                &netsh,
                &netsh_half_command(&self.device, half, true, true),
            ) {
                for installed in &HALVES6[..index] {
                    let _ = run(
                        runner,
                        &netsh,
                        &netsh_half_command(&self.device, installed, true, false),
                    );
                }
                self.ipv6_installed = false;
                warn!(
                    %error,
                    "IPv6 exit routing could not be installed; keeping IPv4 exit active"
                );
                return;
            }
        }
        self.ipv6_installed = true;
    }

    fn remove_netsh_ipv6(&mut self, runner: &dyn CommandRunner) {
        let netsh = crate::sys::tun::netsh();
        for half in HALVES6 {
            let _ = run(
                runner,
                &netsh,
                &netsh_half_command(&self.device, half, true, false),
            );
        }
        self.ipv6_installed = false;
    }

    fn remove_netsh(&mut self, runner: &dyn CommandRunner) {
        let netsh = crate::sys::tun::netsh();
        if self.ipv6_installed {
            self.remove_netsh_ipv6(runner);
        }
        for half in HALVES {
            let _ = run(
                runner,
                &netsh,
                &netsh_half_command(&self.device, half, false, false),
            );
        }
        // Last, or the transport would enter the device that still has the
        // half routes.
        if let Err(error) = (self.bind)(None) {
            warn!(%error, "the daemon's own traffic stays on the interface it was bound to");
        }
        self.split.interface.clear();
    }

    fn own_netsh_interface(&self, routes: &[NetshRoute]) -> Option<u32> {
        routes
            .iter()
            .find(|route| route.interface_name.as_deref() == Some(self.device.as_str()))
            .map(|route| route.interface)
    }

    fn own_netsh_interface6(&self, routes: &[NetshRoute6]) -> Option<u32> {
        routes
            .iter()
            .find(|route| route.interface_name.as_deref() == Some(self.device.as_str()))
            .map(|route| route.interface)
    }

    /// The interface index (`Idx`) of Windows' active default route, excluding
    /// this TUN device. Windows ranks routes by `route metric + interface metric`.
    fn original_netsh_interface(
        &self,
        routes: &[NetshRoute],
        metrics: &HashMap<u32, u32>,
        own_idx: Option<u32>,
    ) -> Option<u32> {
        routes
            .iter()
            .filter(|route| {
                route.cidr.prefix() == 0
                    && Some(route.interface) != own_idx
                    && route.interface_name.as_deref() != Some(self.device.as_str())
            })
            .min_by_key(|route| {
                route
                    .metric
                    .saturating_add(metrics.get(&route.interface).copied().unwrap_or(0))
            })
            .map(|route| route.interface)
    }

    fn has_own_netsh_half(&self, half: &str, routes: &[NetshRoute], own_idx: Option<u32>) -> bool {
        routes.iter().any(|route| {
            route.cidr.to_string() == half
                && (Some(route.interface) == own_idx
                    || route.interface_name.as_deref() == Some(self.device.as_str()))
        })
    }

    fn has_own_netsh_half6(
        &self,
        half: &str,
        routes: &[NetshRoute6],
        own_idx: Option<u32>,
    ) -> bool {
        routes.iter().any(|route| {
            route.prefix == half
                && (Some(route.interface) == own_idx
                    || route.interface_name.as_deref() == Some(self.device.as_str()))
        })
    }

    fn netsh_half_conflict(
        &self,
        half: &str,
        routes: &[NetshRoute],
        own_idx: Option<u32>,
    ) -> Option<String> {
        routes
            .iter()
            .find(|route| {
                route.cidr.to_string() == half
                    && Some(route.interface) != own_idx
                    && route.interface_name.as_deref() != Some(self.device.as_str())
            })
            .map(|route| {
                route
                    .interface_name
                    .clone()
                    .or_else(|| route.gateway.map(|gateway| gateway.to_string()))
                    .unwrap_or_else(|| format!("interface {}", route.interface))
            })
    }

    fn netsh_half6_conflict(
        &self,
        half: &str,
        routes: &[NetshRoute6],
        own_idx: Option<u32>,
    ) -> Option<String> {
        routes
            .iter()
            .find(|route| {
                route.prefix == half
                    && Some(route.interface) != own_idx
                    && route.interface_name.as_deref() != Some(self.device.as_str())
            })
            .map(|route| {
                route
                    .interface_name
                    .clone()
                    .unwrap_or_else(|| format!("interface {}", route.interface))
            })
    }

    /// Records the device and the routes of the transport. The device line tells
    /// another daemon on this host that this one's exit routing is in place.
    fn write_record(&self) {
        let Some(next_hop) = &self.split.next_hop else {
            return;
        };
        let text = format!(
            "device {}\nscope {} {}\n",
            self.device,
            self.split.interface,
            next_hop.record()
        );
        if let Err(error) = std::fs::write(&self.split.record, text) {
            warn!(%error, "the routes of the exit node could not be recorded; a crash would leave them behind");
        }
    }

    fn half_command(&self, half: &str, add: bool) -> Vec<String> {
        strings(&[
            "-n",
            if add { "add" } else { "delete" },
            "-inet",
            "-net",
            half,
            "-interface",
            &self.device,
        ])
    }
}

/// The interface of the route for exactly this half, when macOS has one.
fn half_holder(half: &str, runner: &dyn CommandRunner) -> Option<String> {
    let output = runner
        .run("netstat", &strings(&["-rn", "-f", "inet"]))
        .ok()
        .filter(|output| output.success)?;
    let (routes, _) = parse_netstat_routes(&output.stdout);
    routes
        .into_iter()
        .find(|route| route.cidr.to_string() == half)
        .map(|route| route.device)
}

fn scoped_command(half: &str, interface: &str, next_hop: &NextHop, add: bool) -> Vec<String> {
    let mut args = strings(&[
        "-n",
        if add { "add" } else { "delete" },
        "-inet",
        "-ifscope",
        interface,
        "-net",
        half,
    ]);
    args.extend(next_hop.args());
    args
}

fn netsh_routes(runner: &dyn CommandRunner) -> Option<Vec<NetshRoute>> {
    let output = runner
        .run(
            &crate::sys::tun::netsh(),
            &strings(&["interface", "ipv4", "show", "route"]),
        )
        .ok()
        .filter(|output| output.success)?;
    Some(parse_netsh_routes(&output.stdout))
}

fn netsh_routes6(runner: &dyn CommandRunner) -> Option<Vec<NetshRoute6>> {
    let output = runner
        .run(
            &crate::sys::tun::netsh(),
            &strings(&["interface", "ipv6", "show", "route"]),
        )
        .ok()
        .filter(|output| output.success)?;
    Some(parse_netsh_routes6(&output.stdout))
}

fn netsh_interface_metrics(runner: &dyn CommandRunner) -> HashMap<u32, u32> {
    runner
        .run(
            &crate::sys::tun::netsh(),
            &strings(&["interface", "ipv4", "show", "interfaces"]),
        )
        .ok()
        .filter(|output| output.success)
        .map(|output| parse_netsh_interface_metrics(&output.stdout))
        .unwrap_or_default()
}

fn netsh_half_command(device: &str, half: &str, ipv6: bool, add: bool) -> Vec<String> {
    let mut args = vec![
        String::from("interface"),
        String::from(if ipv6 { "ipv6" } else { "ipv4" }),
        String::from(if add { "add" } else { "delete" }),
        String::from("route"),
        format!("prefix={half}"),
        format!("interface={device}"),
    ];
    if add {
        args.push(format!("metric={ROUTE_METRIC}"));
    }
    args.push(String::from("store=active"));
    args
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// Address family for Linux `ip` policy routing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn label(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }

    fn prefix_text(self) -> &'static str {
        match self {
            Self::V4 => "",
            Self::V6 => "IPv6 ",
        }
    }

    fn addr_key(self) -> &'static str {
        match self {
            Self::V4 => "inet",
            Self::V6 => "inet6",
        }
    }

    fn args(self, rest: &[&str]) -> Vec<String> {
        let mut out = Vec::with_capacity(rest.len() + usize::from(self == Self::V6));
        if self == Self::V6 {
            out.push(String::from("-6"));
        }
        out.extend(rest.iter().map(|item| (*item).to_owned()));
        out
    }

    fn parse_host_addr(self, word: &str) -> Option<IpAddr> {
        let text = word.split('/').next()?;
        match self {
            Self::V4 => text.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
            Self::V6 => text
                .parse::<Ipv6Addr>()
                .ok()
                .filter(|address| {
                    !is_link_local_v6(*address)
                        && !address.is_loopback()
                        && !address.is_unspecified()
                        && !address.is_multicast()
                })
                .map(IpAddr::V6),
        }
    }

    fn parse_rule_addr(self, word: &str) -> Option<IpAddr> {
        let text = word.split('/').next()?;
        match self {
            Self::V4 => text.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
            Self::V6 => text.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        }
    }
}

fn family_stale(family: Family, device: &str, runner: &dyn CommandRunner) -> bool {
    rules_stale(family, runner) || route_stale(family, device, runner)
}

fn rules_stale(family: Family, runner: &dyn CommandRunner) -> bool {
    read(runner, &family.args(&["rule", "show"])).is_ok_and(|listed| {
        [PREF_SPECIFIC, PREF_TUNNEL].iter().any(|pref| {
            let prefix = format!("{pref}:");
            !listed.lines().any(|line| line.starts_with(&prefix))
        })
    })
}

fn route_stale(family: Family, device: &str, runner: &dyn CommandRunner) -> bool {
    let table = EXIT_TABLE.to_string();
    let Ok(output) = runner.run("ip", &family.args(&["route", "show", "table", &table])) else {
        return false;
    };
    if output.success {
        table_default_device(&output.stdout) != Some(device)
    } else {
        output
            .stderr
            .to_ascii_lowercase()
            .contains("fib table does not exist")
    }
}

fn table_default_device(output: &str) -> Option<&str> {
    output.lines().find_map(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first() != Some(&"default") {
            return None;
        }
        let at = words.iter().position(|word| *word == "dev")?;
        words.get(at + 1).copied()
    })
}

/// The `ip` arguments that add or delete the rule of one own address.
fn source_rule(family: Family, action: &str, address: IpAddr) -> Vec<String> {
    let pref = PREF_SOURCE.to_string();
    let from = address.to_string();
    family.args(&[
        "rule", action, "pref", &pref, "from", &from, "table", "main",
    ])
}

/// The addresses with a [PREF_SOURCE] rule, which a killed daemon leaves
/// behind. They are listed as `32705: from 192.0.2.7 lookup main`.
fn source_rules(family: Family, runner: &dyn CommandRunner) -> Vec<IpAddr> {
    let listed = read(runner, &family.args(&["rule", "show"])).unwrap_or_default();
    let prefix = format!("{PREF_SOURCE}:");
    listed
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .filter_map(|rule| family.parse_rule_addr(word_after(rule, "from")?))
        .collect()
}

/// The addresses this machine has on the interfaces of its default routes,
/// without `device`, which another program may have made the default.
fn host_sources(
    family: Family,
    device: &str,
    runner: &dyn CommandRunner,
) -> std::io::Result<Vec<IpAddr>> {
    // One line per route, or per next hop of a route with several.
    let routes = read(runner, &family.args(&["route", "show", "default"]))?;
    let mut interfaces: Vec<&str> = Vec::new();
    for name in routes.lines().filter_map(|line| word_after(line, "dev")) {
        if name != device && !interfaces.contains(&name) {
            interfaces.push(name);
        }
    }
    let mut found = Vec::new();
    for name in interfaces {
        let addresses = read(runner, &family.args(&["addr", "show", "dev", name]))?;
        for address in addresses
            .lines()
            .filter_map(|line| word_after(line, family.addr_key()))
            .filter_map(|word| family.parse_host_addr(word))
        {
            if !found.contains(&address) {
                found.push(address);
            }
        }
    }
    if found.len() > MAX_SOURCES {
        warn!(
            addresses = found.len(),
            family = family.label(),
            "connections from outside only keep working on the first {MAX_SOURCES} addresses"
        );
        found.truncate(MAX_SOURCES);
    }
    Ok(found)
}

fn is_link_local_v6(address: Ipv6Addr) -> bool {
    (address.segments()[0] & 0xffc0) == 0xfe80
}

/// True when an `ip -6` command failed because IPv6 is disabled (kernel boot
/// parameter or sysctl) or the kernel was built without IPv6 policy routing.
fn is_ipv6_unsupported(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    let message = error.to_string().to_ascii_lowercase();
    message.contains("address family not supported")
        || message.contains("rule family not supported")
        || message.contains("operation not supported")
        || message.contains("protocol not supported")
        || message.contains("ipv6 is disabled")
}

fn word_after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut words = line.split_whitespace();
    words.find(|word| *word == key)?;
    words.next()
}

fn read(runner: &dyn CommandRunner, args: &[String]) -> std::io::Result<String> {
    checked(runner, "ip", args).map(|output| output.stdout)
}

fn run(runner: &dyn CommandRunner, program: &str, args: &[String]) -> std::io::Result<()> {
    checked(runner, program, args).map(|_| ())
}

fn checked(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[String],
) -> std::io::Result<CommandOutput> {
    let output = runner.run(program, args)?;
    if output.success {
        return Ok(output);
    }
    Err(std::io::Error::other(format!(
        "{program} {} failed: {}",
        args.join(" "),
        output.stderr.trim()
    )))
}

#[cfg(test)]
mod tests;
