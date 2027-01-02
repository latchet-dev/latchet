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
//! `0.0.0.0/1` and `128.0.0.0/1` (plus `::/1` and `8000::/1` while IPv6 is
//! active on the device): together they cover everything, each is more
//! specific than the default route, and every route more specific than them
//! (the LAN, other VPNs) still wins. The daemon's own sockets to control
//! servers, relays and peers are bound to the interface of the default route
//! (`IP_BOUND_IF` / `IPV6_BOUND_IF`). A bound socket does not find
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
//! sockets are bound to the physical default interface of their family via
//! `IP_UNICAST_IF` and `IPV6_UNICAST_IF`. A family without a default route is
//! bound to the interface of the other one: its packets then fail instead of
//! entering the tunnel they carry. Windows routes a bound socket through that
//! interface's own default route without needing scoped half routes or host
//! bypass routes, and active routes on the Wintun adapter disappear
//! automatically if the daemon crashes.
//!
//! Windows ignores that binding on a card that forwards packets or may send
//! them through another card (`WeakHostSend`): the daemon's own packets then
//! enter the tunnel, and nothing leaves the machine any more. Weak host sends
//! are switched off while the exit node is in use. Forwarding belongs to
//! Internet Connection Sharing and the mobile hotspot, which would stop, so
//! the exit node is not used on such a card.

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
    parse_netstat_routes6, BsdRoute, Cards, HostCards, NetshRoute, NetshRoute6,
};
use crate::tun::{CommandOutput, CommandRunner, RouteTool, ROUTE_METRIC};
use latchet_tun::exit_names::ExitNames;
use latchet_tun::networks::{ExitUse, Networks, View};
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
/// The two halves of the IPv6 address space installed on macOS and Windows
/// when IPv6 is active on the TUN device, so public IPv6 is rejected instead
/// of leaking.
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
    names: Arc<ExitNames>,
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
            names: ExitNames::new(false),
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
            names: ExitNames::new(false),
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
            names: ExitNames::new(false),
            persist_dir: Some(persist_dir),
            node: None,
        }
    }

    /// Who looks up public names. What an exit node offers is remembered for as
    /// long as the daemon runs.
    pub fn names(&self) -> &Arc<ExitNames> {
        &self.names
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

    /// How the exit node carries this machine's traffic while the routing is
    /// `in_place`. That of a pinned one stays when its network withdraws it.
    pub fn exit_use(&self, in_place: bool) -> ExitUse {
        match self.mode() {
            ExitMode::Off => ExitUse::Off,
            _ if !in_place => ExitUse::Off,
            ExitMode::Auto => ExitUse::Offered,
            ExitMode::Pinned(_) | ExitMode::PinnedName(_) => ExitUse::Always,
        }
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
                |_, _| Ok(()),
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
            ExitMode::Auto => view.exit_offered() || held(view, false, &reachable),
            ExitMode::Pinned(_) | ExitMode::PinnedName(_) => {
                view.exit_connected() || held(view, true, &reachable)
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
        let held = held(view, mode.is_pinned(), &reachable);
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
            self.switch.names.give_back();
            (self.end_connections)();
        }
        self.rules.set(active, runner);
        latchet_core::egress::set_exit_in_use(self.rules.installed());
        if active && self.rules.installed() {
            self.switch.names.routed();
        } else {
            self.switch.names.give_back();
        }
        let away = if held && self.rules.installed() {
            Some(AWAY)
        } else if wanted && !active && view.exit_held(mode.is_pinned()).is_some() {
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
            networks.set_exit_use(self.switch.exit_use(self.rules.installed()));
        }
    }

    /// Ends the connections through the exit node after another network took
    /// over: they would go on through the former one.
    pub fn end_open_flows(&self) {
        self.switch.pinned.send_modify(|_| {});
    }

    /// Restores the machine's own routing when the bridge stops.
    pub fn stop(&mut self, runner: &dyn CommandRunner) {
        self.switch.names.give_back();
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
fn held(view: &View, pinned: bool, reachable: impl Fn(&str) -> bool) -> bool {
    view.exit_held(pinned)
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

    fn from_bsd_gateway(gateway: Option<&str>, interface: &str) -> Self {
        match gateway.and_then(|text| text.parse().ok()) {
            Some(address) => NextHop::Gateway(address),
            None => NextHop::Interface(interface.to_owned()),
        }
    }
}

/// How the original IPv6 default route leaves the machine on macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NextHop6 {
    /// An IPv6 gateway address with an optional `%iface` zone (for link-local).
    Gateway(Ipv6Addr, Option<String>),
    Interface(String),
}

impl NextHop6 {
    fn args(&self) -> Vec<String> {
        match self {
            NextHop6::Gateway(address, Some(zone)) => vec![format!("{address}%{zone}")],
            NextHop6::Gateway(address, None) => vec![address.to_string()],
            NextHop6::Interface(name) => vec![String::from("-interface"), name.clone()],
        }
    }

    fn record(&self) -> String {
        match self {
            NextHop6::Gateway(address, Some(zone)) => format!("gateway {address}%{zone}"),
            NextHop6::Gateway(address, None) => format!("gateway {address}"),
            NextHop6::Interface(name) => format!("interface {name}"),
        }
    }

    fn parse(words: &mut std::str::SplitWhitespace<'_>) -> Option<Self> {
        match words.next()? {
            "gateway" => parse_ipv6_gateway(words.next()?),
            "interface" => {
                let name = words.next()?;
                valid_interface(name).then(|| NextHop6::Interface(name.to_owned()))
            }
            _ => None,
        }
    }

    fn from_bsd_gateway(gateway: Option<&str>, interface: &str) -> Self {
        match gateway.and_then(parse_ipv6_gateway) {
            Some(NextHop6::Gateway(addr, None)) if is_link_local_v6(addr) => {
                NextHop6::Gateway(addr, Some(interface.to_owned()))
            }
            Some(hop) => hop,
            None => NextHop6::Interface(interface.to_owned()),
        }
    }
}

fn parse_ipv6_gateway(text: &str) -> Option<NextHop6> {
    match text.split_once('%') {
        Some((addr, zone)) => {
            let addr: Ipv6Addr = addr.parse().ok()?;
            valid_interface(zone).then(|| NextHop6::Gateway(addr, Some(zone.to_owned())))
        }
        None => text
            .parse::<Ipv6Addr>()
            .ok()
            .map(|addr| NextHop6::Gateway(addr, None)),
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
    /// index (`Idx`) that IPv4 transport sockets are bound to.
    interface: String,
    /// macOS: next hop of the original IPv6 default route, when one exists.
    next_hop6: Option<NextHop6>,
    /// macOS: interface name of the original IPv6 default route; Windows:
    /// numeric interface index (`Idx`) that IPv6 transport sockets are bound to.
    interface6: String,
    /// macOS: interface name the daemon's transport is currently bound to.
    bound_interface: String,
    /// Windows: the cards whose weak host sends were switched off, and whether
    /// for IPv6.
    strict: Vec<(u32, bool)>,
}

/// What changed in macOS' default routes while exit routing is installed.
struct BsdChange {
    v4: Option<(NextHop, String)>,
    v4_present: bool,
    v6: Option<Option<(NextHop6, String)>>,
}

/// What changed in Windows' routing table while exit routing is installed.
struct NetshChange {
    /// The interface index IPv4 transport sockets have to move to.
    interface: Option<u32>,
    /// The interface index IPv6 transport sockets have to move to.
    interface6: Option<u32>,
    /// IPv4 half routes missing from the TUN device (e.g. removed externally).
    missing_halves: Vec<&'static str>,
    /// IPv6 half routes missing from the TUN device (e.g. removed externally).
    missing_halves6: Vec<&'static str>,
    /// The cards the transport is bound to after the change.
    cards: BoundCards,
}

/// The cards the IPv4 and the IPv6 transport are bound to on Windows, by index.
type BoundCards = (Option<u32>, Option<u32>);

type Bind = fn(Option<&str>, Option<&str>) -> std::io::Result<()>;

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
    /// Linux/macOS/Windows: whether the IPv6 exit rules/routes are installed.
    ipv6_installed: bool,
    /// macOS/Windows: whether IPv6 is active on the TUN device and should be
    /// covered by `::/1` and `8000::/1` while exit routing is active.
    ipv6_enabled: bool,
    split: Split,
    /// macOS/Windows: binds the IPv4 and the IPv6 transport to an interface
    /// each, or unbinds them.
    bind: Bind,
    /// Windows: what the network cards are set to.
    cards: Box<dyn Cards>,
    /// Why the routing that was asked for is not in place or does not work.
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
            latchet_core::egress::set_transport_interfaces,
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
            cards: Box::new(HostCards),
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

    /// Sets whether IPv6 is active on the TUN device (used on macOS and Windows
    /// to decide whether `::/1` and `8000::/1` are installed to capture public
    /// IPv6).
    pub fn with_ipv6(mut self, enabled: bool) -> Self {
        self.ipv6_enabled = enabled;
        self
    }

    /// Removes IPv6 exit routes after IPv6 was withdrawn from the TUN device.
    pub fn withdraw_ipv6(&mut self, runner: &dyn CommandRunner) {
        self.ipv6_enabled = false;
        match self.tool {
            RouteTool::Netsh if self.ipv6_installed => self.remove_netsh_ipv6(runner),
            RouteTool::Bsd => self.remove_split_ipv6(runner, true),
            _ => {}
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
                (half_holder(Family::V4, HALVES[0], runner).as_ref() == Some(&device))
                    .then_some(device)?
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
                } else if let Some(change) = self.moved(runner) {
                    self.follow_route(change, runner);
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
    /// physical IPv4 or IPv6 default interface (ranked by route metric +
    /// interface metric), or IPv4/IPv6 half routes removed externally.
    fn netsh_changed(&self, runner: &dyn CommandRunner) -> Option<NetshChange> {
        if self.tool != RouteTool::Netsh || !self.installed {
            return None;
        }
        let routes = netsh_routes(Family::V4, runner, parse_netsh_routes)?;
        let routes6 = netsh_routes(Family::V6, runner, parse_netsh_routes6);
        let own_idx = self.own_netsh_interface(&routes);
        let missing_halves: Vec<&'static str> = HALVES
            .into_iter()
            .filter(|half| {
                !self.has_own_netsh_half(half, &routes, own_idx)
                    && self.netsh_half_conflict(half, &routes, own_idx).is_none()
            })
            .collect();
        let missing_halves6: Vec<&'static str> = match &routes6 {
            Some(routes6) if self.ipv6_installed => HALVES6
                .into_iter()
                .filter(|half| {
                    !self.has_own_netsh_half(half, routes6, own_idx)
                        && self.netsh_half_conflict(half, routes6, own_idx).is_none()
                })
                .collect(),
            _ => Vec::new(),
        };
        let v4 = self.original_netsh_interface(&routes, own_idx, runner);
        let v6 = routes6
            .as_ref()
            .and_then(|routes6| self.original_netsh_interface(routes6, own_idx, runner));
        let interface = v4
            .or(v6)
            .filter(|idx| idx.to_string() != self.split.interface);
        // An unreadable table does not say that IPv6 has no default route, so
        // IPv6 then only leaves an interface that IPv4 leaves too.
        let interface6 = v6
            .or(v4.filter(|_| routes6.is_some() || interface.is_some()))
            .filter(|idx| idx.to_string() != self.split.interface6);
        // A family without a default route is bound to the other one's card.
        let bound = |moved: Option<u32>, before: &str| moved.or_else(|| before.parse().ok());
        let cards = (
            bound(interface, &self.split.interface),
            bound(interface6, &self.split.interface6),
        );
        // Another program can change the cards at any time.
        let cards_changed = self.problem != self.forwarding(cards)
            || bound_cards(cards).any(|(index, ipv6)| self.sends_weakly(index, ipv6));
        (interface.is_some()
            || interface6.is_some()
            || !missing_halves.is_empty()
            || !missing_halves6.is_empty()
            || cards_changed)
            .then_some(NetshChange {
                interface,
                interface6,
                missing_halves,
                missing_halves6,
                cards,
            })
    }

    /// Windows: updates the bound physical interfaces and repairs any missing
    /// IPv4 or IPv6 half route without removing the active `/1` routes.
    fn follow_netsh(&mut self, change: NetshChange, runner: &dyn CommandRunner) {
        if let Some(interface) = change.interface {
            self.split.interface = interface.to_string();
        }
        if let Some(interface6) = change.interface6 {
            self.split.interface6 = interface6.to_string();
        }
        // The routing stays: letting the traffic out directly is not what was
        // asked for, and the status says what is wrong.
        match self.keep_strict(change.cards) {
            Err(problem) if self.problem.as_ref() != Some(&problem) => {
                warn!(%problem, "the exit node carries no traffic");
                self.problem = Some(problem);
            }
            Err(_) => {}
            Ok(()) => self.problem = None,
        }
        if change.interface.is_some() || change.interface6.is_some() {
            if let Err(error) =
                (self.bind)(Some(&self.split.interface), Some(&self.split.interface6))
            {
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

    /// macOS: the default routes when they are no longer the ones the transport
    /// was given, because this machine joined another network, or when the
    /// halves for the transport went away with the old interface address.
    fn moved(&self, runner: &dyn CommandRunner) -> Option<BsdChange> {
        if self.tool != RouteTool::Bsd || !self.installed {
            return None;
        }
        let current_v4 = self.original_route(Family::V4, runner, NextHop::from_bsd_gateway);
        let v4_present = current_v4.is_some();
        let v4 = current_v4.filter(|(next_hop, interface)| {
            Some(next_hop) != self.split.next_hop.as_ref()
                || *interface != self.split.interface
                || *interface != self.split.bound_interface
                || self.has_scoped(runner) == Some(false)
        });
        let v6 = if self.ipv6_installed {
            match self.original_route(Family::V6, runner, NextHop6::from_bsd_gateway) {
                Some((next_hop6, interface6)) => {
                    let changed = Some(&next_hop6) != self.split.next_hop6.as_ref()
                        || interface6 != self.split.interface6
                        || (!v4_present && interface6 != self.split.bound_interface)
                        || self.has_scoped6(runner) == Some(false);
                    changed.then_some(Some((next_hop6, interface6)))
                }
                None if self.split.next_hop6.is_some() => Some(None),
                None => None,
            }
        } else if !v4_present {
            // The transport follows to a network with IPv6 alone also while
            // another program holds the IPv6 halves.
            self.original_route(Family::V6, runner, NextHop6::from_bsd_gateway)
                .filter(|(_, interface6)| *interface6 != self.split.bound_interface)
                .map(Some)
        } else {
            None
        };
        (v4.is_some() || v6.is_some()).then_some(BsdChange { v4, v4_present, v6 })
    }

    /// macOS: gives the transport its way through another default route. The
    /// halves into the device stay, so nothing else leaves outside meanwhile.
    fn follow_route(&mut self, change: BsdChange, runner: &dyn CommandRunner) {
        let v4_changed = change.v4.is_some();
        let new_interface6 = change
            .v6
            .iter()
            .flatten()
            .map(|(_, interface6)| interface6.clone())
            .next();
        if let Some((next_hop, interface)) = change.v4 {
            self.change_scoped(Family::V4, false, runner);
            self.split.interface = interface;
            self.split.next_hop = Some(next_hop);
            self.change_scoped(Family::V4, true, runner);
        }
        if let Some(next_v6) = change.v6.filter(|_| self.ipv6_installed) {
            self.change_scoped(Family::V6, false, runner);
            match next_v6 {
                Some((next_hop6, interface6)) => {
                    self.split.interface6 = interface6;
                    self.split.next_hop6 = Some(next_hop6);
                    self.change_scoped(Family::V6, true, runner);
                }
                None => {
                    self.split.interface6.clear();
                    self.split.next_hop6 = None;
                }
            }
        }
        self.write_record();
        let rebind = if v4_changed {
            Some(self.split.interface.clone())
        } else if !change.v4_present {
            new_interface6
        } else {
            None
        };
        if let Some(interface) = rebind {
            self.split.bound_interface = interface;
            if let Err(error) = (self.bind)(
                Some(&self.split.bound_interface),
                Some(&self.split.bound_interface),
            ) {
                warn!(%error, "the daemon's own traffic could not follow the default route; trying again");
            }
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
    ///
    /// macOS/Windows: re-applies the bound transport interface if needed, and
    /// retries installing the IPv6 halves when IPv6 is enabled and they are
    /// missing.
    fn follow_addresses(&mut self, runner: &dyn CommandRunner) {
        if self.tool == RouteTool::Bsd && self.installed {
            if !self.split.bound_interface.is_empty() {
                // An adapter that was unplugged comes back as another interface of
                // the same name, or a previous bind attempt may now succeed.
                let _ = (self.bind)(
                    Some(&self.split.bound_interface),
                    Some(&self.split.bound_interface),
                );
            }
            // macOS removes a route by its destination alone, so a program
            // that failed to add a half of its own takes ours with it. One
            // that another program holds is left to it.
            // A table that cannot be read is no reason to touch the routes.
            let table = runner
                .run("netstat", &strings(&["-rn", "-f", "inet"]))
                .ok()
                .filter(|table| table.success);
            let routes = table.map(|table| parse_netstat_routes(&table.stdout).0);
            for half in HALVES {
                if routes
                    .as_ref()
                    .is_none_or(|routes| routes.iter().any(|route| route.cidr.to_string() == half))
                {
                    continue;
                }
                let add = self.half_command(Family::V4, half, true);
                if let Err(error) = run(runner, "route", &add) {
                    warn!(%half, %error, "a missing exit half route could not be restored");
                } else {
                    latchet_core::routes::own_routes_changed();
                }
            }
            if self.ipv6_enabled
                && (!self.ipv6_installed || self.has_halves6(runner) == Some(false))
            {
                let quiet = !self.ipv6_installed;
                self.install_split_ipv6(runner, quiet);
                if self.ipv6_installed {
                    info!(
                        device = %self.device,
                        "IPv6 exit routing is now installed"
                    );
                }
            }
            return;
        }
        if self.tool == RouteTool::Netsh && self.installed {
            // An adapter that was unplugged comes back as another interface of
            // the same name, or a previous bind attempt may now succeed.
            let bound = (self.bind)(Some(&self.split.interface), Some(&self.split.interface6));
            // Unbound, the daemon's own IPv6 packets would enter the halves.
            if bound.is_ok()
                && self.ipv6_enabled
                && !self.ipv6_installed
                && self.install_netsh_ipv6(runner).is_ok()
            {
                info!(
                    device = %self.device,
                    "IPv6 exit routing is now installed"
                );
            }
            return;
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
        let Some((next_hop, interface)) =
            self.original_route(Family::V4, runner, NextHop::from_bsd_gateway)
        else {
            self.fail(String::from(
                "this machine has no default route to keep the daemon's own traffic on",
            ));
            return;
        };
        // Another program's half would be replaced, or removed with ours.
        for half in HALVES {
            if let Some(other) =
                half_holder(Family::V4, half, runner).filter(|interface| *interface != self.device)
            {
                self.fail(half_taken(&other, half));
                return;
            }
        }
        if let Err(error) = (self.bind)(Some(&interface), Some(&interface)) {
            // One family can be bound although the other is not.
            let _ = (self.bind)(None, None);
            self.fail(format!(
                "the daemon's own traffic could not be kept on {interface}: {error}"
            ));
            return;
        }
        self.split.bound_interface = interface.clone();
        self.split.interface = interface;
        self.split.next_hop = Some(next_hop);
        self.write_record();
        self.change_scoped(Family::V4, true, runner);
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
            let added = run(runner, "route", &self.half_command(Family::V4, half, true));
            if added.is_err()
                || half_holder(Family::V4, half, runner).as_ref() != Some(&self.device)
            {
                self.fail(format!("the route for {half} could not be installed"));
                self.remove_split(runner);
                return;
            }
            // At once, as for the other routes: what this device carries for
            // others must not enter it meanwhile.
            latchet_core::routes::own_routes_changed();
        }
        if self.ipv6_enabled {
            self.install_split_ipv6(runner, false);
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

    fn install_split_ipv6(&mut self, runner: &dyn CommandRunner, quiet: bool) {
        for half in HALVES6 {
            if let Some(other) =
                half_holder(Family::V6, half, runner).filter(|interface| *interface != self.device)
            {
                self.ipv6_installed = false;
                if !quiet {
                    warn!(
                        %other,
                        %half,
                        "another VPN or proxy app already carries {half}; keeping IPv4 exit active"
                    );
                }
                return;
            }
        }
        if let Some((next_hop6, interface6)) =
            self.original_route(Family::V6, runner, NextHop6::from_bsd_gateway)
        {
            if Some(&next_hop6) != self.split.next_hop6.as_ref()
                || interface6 != self.split.interface6
            {
                self.change_scoped(Family::V6, false, runner);
                self.split.interface6 = interface6;
                self.split.next_hop6 = Some(next_hop6);
                self.write_record();
            }
            if self.has_scoped6(runner) != Some(true) {
                self.change_scoped(Family::V6, true, runner);
                if self.has_scoped6(runner) != Some(true) {
                    if !quiet {
                        warn!(
                            "the IPv6 routes of the daemon's own traffic could not be installed; keeping IPv4 exit active"
                        );
                    }
                    self.remove_split_ipv6(runner, true);
                    return;
                }
            }
        } else if self.split.next_hop6.is_some() {
            self.change_scoped(Family::V6, false, runner);
            self.split.next_hop6 = None;
            self.split.interface6.clear();
            self.write_record();
        }
        for half in HALVES6 {
            if half_holder(Family::V6, half, runner).as_ref() == Some(&self.device) {
                continue;
            }
            let added = run(runner, "route", &self.half_command(Family::V6, half, true));
            if added.is_err()
                || half_holder(Family::V6, half, runner).as_ref() != Some(&self.device)
            {
                if !quiet {
                    warn!(
                        %half,
                        "IPv6 exit routing could not be installed; keeping IPv4 exit active"
                    );
                }
                self.remove_split_ipv6(runner, true);
                return;
            }
            latchet_core::routes::own_routes_changed();
        }
        self.ipv6_installed = true;
    }

    fn remove_split_ipv6(&mut self, runner: &dyn CommandRunner, rewrite_record: bool) {
        for half in HALVES6 {
            if half_holder(Family::V6, half, runner).as_ref() == Some(&self.device) {
                let _ = run(runner, "route", &self.half_command(Family::V6, half, false));
            }
        }
        self.change_scoped(Family::V6, false, runner);
        self.split.next_hop6 = None;
        self.split.interface6.clear();
        self.ipv6_installed = false;
        if rewrite_record && self.split.next_hop.is_some() {
            self.write_record();
        }
    }

    /// Adds or removes the halves only bound sockets use.
    fn change_scoped(&self, family: Family, add: bool, runner: &dyn CommandRunner) {
        let (halves, interface, hop_args) = match family {
            Family::V4 => {
                let Some(next_hop) = &self.split.next_hop else {
                    return;
                };
                (HALVES, self.split.interface.as_str(), next_hop.args())
            }
            Family::V6 => {
                let Some(next_hop6) = &self.split.next_hop6 else {
                    return;
                };
                if self.split.interface6.is_empty() {
                    return;
                }
                (HALVES6, self.split.interface6.as_str(), next_hop6.args())
            }
        };
        for half in halves {
            let args = scoped_command(family, half, interface, &hop_args, add);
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

    /// Whether the IPv6 scoped halves are in place, or none when the table
    /// cannot be read.
    fn has_scoped6(&self, runner: &dyn CommandRunner) -> Option<bool> {
        let table = runner
            .run("netstat", &strings(&["-rn", "-f", "inet6"]))
            .ok()
            .filter(|table| table.success)?;
        let routes = parse_netstat_routes6(&table.stdout);
        Some(HALVES6.into_iter().all(|half| {
            routes.iter().any(|route| {
                route.scoped && route.prefix == half && route.device == self.split.interface6
            })
        }))
    }

    /// Whether both unscoped IPv6 halves currently point into `self.device`, or
    /// none when the routing table cannot be read.
    fn has_halves6(&self, runner: &dyn CommandRunner) -> Option<bool> {
        let table = runner
            .run("netstat", &strings(&["-rn", "-f", "inet6"]))
            .ok()
            .filter(|table| table.success)?;
        let routes = parse_netstat_routes6(&table.stdout);
        Some(HALVES6.into_iter().all(|half| {
            routes
                .iter()
                .any(|route| !route.scoped && route.prefix == half && route.device == self.device)
        }))
    }

    /// The next hop and interface of the original default route, unless it
    /// already is this device.
    fn original_route<H>(
        &self,
        family: Family,
        runner: &dyn CommandRunner,
        parse_gateway: impl FnOnce(Option<&str>, &str) -> H,
    ) -> Option<(H, String)> {
        let output = runner
            .run(
                "route",
                &strings(&["-n", "get", family.bsd_flag(), "default"]),
            )
            .ok()
            .filter(|output| output.success)?;
        let route = BsdRoute::parse(&output.stdout)?;
        let interface = route
            .interface
            .filter(|name| valid_interface(name) && *name != self.device)?;
        let next_hop = parse_gateway(route.gateway.as_deref(), &interface);
        Some((next_hop, interface))
    }

    fn remove_split(&mut self, runner: &dyn CommandRunner) {
        // Also when IPv6 does not count as installed: one half can still be
        // ours after another program took the other.
        self.remove_split_ipv6(runner, false);
        for half in HALVES {
            // The system removes a route by its destination alone, so one that
            // another program put in its place must be left out here.
            if half_holder(Family::V4, half, runner).as_ref() == Some(&self.device) {
                let _ = run(runner, "route", &self.half_command(Family::V4, half, false));
            }
        }
        self.change_scoped(Family::V4, false, runner);
        self.split.next_hop = None;
        self.split.bound_interface.clear();
        // Last, or the transport would enter the device that still has the
        // half routes.
        if let Err(error) = (self.bind)(None, None) {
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
            if let Some(scope6) = line.strip_prefix("scope6 ") {
                let mut words = scope6.split_whitespace();
                let Some(target) = words.next() else {
                    continue;
                };
                let Some(next_hop6) = NextHop6::parse(&mut words) else {
                    continue;
                };
                if valid_interface(target) {
                    let hop_args = next_hop6.args();
                    for half in HALVES6 {
                        let args = scoped_command(Family::V6, half, target, &hop_args, false);
                        let _ = run(runner, "route", &args);
                    }
                }
                continue;
            }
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
                let hop_args = next_hop.args();
                for half in HALVES {
                    let args = scoped_command(Family::V4, half, target, &hop_args, false);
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
        let Some(routes) = netsh_routes(Family::V4, runner, parse_netsh_routes) else {
            self.fail(String::from(
                "this machine's routing table could not be read",
            ));
            return;
        };
        let own_idx = self.own_netsh_interface(&routes);
        let v4 = self.original_netsh_interface(&routes, own_idx, runner);
        let v6 = netsh_routes(Family::V6, runner, parse_netsh_routes6)
            .and_then(|routes6| self.original_netsh_interface(&routes6, own_idx, runner));
        // A family without a default route is bound as well: unbound, the
        // daemon's own packets of that family would enter its half routes.
        let (Some(interface), Some(interface6)) = (v4.or(v6), v6.or(v4)) else {
            self.fail(String::from(
                "this machine has no default route to keep the daemon's own traffic on",
            ));
            return;
        };
        // Another program's half would be replaced, or conflict with ours.
        for half in HALVES {
            if let Some(other) = self.netsh_half_conflict(half, &routes, own_idx) {
                self.fail(half_taken(&other, half));
                return;
            }
        }
        if let Err(problem) = self.keep_strict((Some(interface), Some(interface6))) {
            self.fail(problem);
            self.release_strict();
            return;
        }
        let (interface, interface6) = (interface.to_string(), interface6.to_string());
        if let Err(error) = (self.bind)(Some(&interface), Some(&interface6)) {
            // One family can be bound although the other is not.
            let _ = (self.bind)(None, None);
            self.release_strict();
            let label = if interface == interface6 {
                interface
            } else {
                format!("{interface} / {interface6}")
            };
            self.fail(format!(
                "the daemon's own traffic could not be kept on interface {label}: {error}"
            ));
            return;
        }
        self.split.interface = interface;
        self.split.interface6 = interface6;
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
        self.ipv6_installed = false;
        let covered6 = if self.ipv6_enabled {
            self.install_netsh_ipv6(runner)
        } else {
            Err(String::from(
                "this machine only has IPv6 to the internet, which the TUN device does not carry",
            ))
        };
        match covered6 {
            // All that this machine sends would leave outside the exit node.
            Err(problem) if v4.is_none() => {
                self.fail(problem);
                self.remove_netsh(runner);
                return;
            }
            Err(problem) if self.ipv6_enabled => warn!(
                %problem,
                "IPv6 exit routing could not be installed; keeping IPv4 exit active"
            ),
            _ => {}
        }
        self.installed = true;
        self.problem = None;
        info!(
            device = %self.device,
            interface = %self.split.interface,
            interface6 = %self.split.interface6,
            ipv6_blocked = self.ipv6_installed,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    fn install_netsh_ipv6(&mut self, runner: &dyn CommandRunner) -> Result<(), String> {
        let routes6 = netsh_routes(Family::V6, runner, parse_netsh_routes6)
            .ok_or("this machine's IPv6 routing table could not be read")?;
        let own_idx = self.own_netsh_interface(&routes6);
        for half in HALVES6 {
            if let Some(other) = self.netsh_half_conflict(half, &routes6, own_idx) {
                return Err(half_taken(&other, half));
            }
        }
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
                return Err(format!(
                    "the route for {half} could not be installed: {error}"
                ));
            }
            latchet_core::routes::own_routes_changed();
        }
        self.ipv6_installed = true;
        Ok(())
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
        if let Err(error) = (self.bind)(None, None) {
            warn!(%error, "the daemon's own traffic stays on the interface it was bound to");
        }
        self.release_strict();
        self.split.interface.clear();
        self.split.interface6.clear();
    }

    /// Why Windows would send the daemon's own packets into the tunnel because
    /// a card forwards packets.
    fn forwarding(&self, cards: BoundCards) -> Option<String> {
        bound_cards(cards).find_map(|(index, ipv6)| {
            let card = self.cards.state(index, ipv6).filter(|card| card.forwards)?;
            Some(forwarding_on(&card.name, ipv6))
        })
    }

    fn sends_weakly(&self, index: u32, ipv6: bool) -> bool {
        self.cards
            .state(index, ipv6)
            .is_some_and(|card| card.weak_send)
    }

    /// Makes Windows follow the binding of the transport on these cards, or
    /// says why it will not.
    fn keep_strict(&mut self, cards: BoundCards) -> Result<(), String> {
        if let Some(problem) = self.forwarding(cards) {
            return Err(problem);
        }
        for (index, ipv6) in bound_cards(cards) {
            if !self.sends_weakly(index, ipv6) {
                continue;
            }
            self.cards
                .set_weak_send(index, ipv6, false)
                .map_err(|error| {
                    format!(
                        "the daemon's own traffic could not be kept on interface {index}: {error}"
                    )
                })?;
            info!(
                interface = index,
                ipv6, "switched weak host sends off while the exit node is in use"
            );
            if !self.split.strict.contains(&(index, ipv6)) {
                self.split.strict.push((index, ipv6));
            }
        }
        Ok(())
    }

    /// Gives the cards the setting back that they had.
    fn release_strict(&mut self) {
        for (index, ipv6) in std::mem::take(&mut self.split.strict) {
            if let Err(error) = self.cards.set_weak_send(index, ipv6, true) {
                warn!(%error, interface = index, "weak host sends could not be switched on again; a restart of Windows does it");
            }
        }
    }

    fn own_netsh_interface<R: NetshRouteEntry>(&self, routes: &[R]) -> Option<u32> {
        routes
            .iter()
            .find(|route| route.interface_name() == Some(self.device.as_str()))
            .map(NetshRouteEntry::interface)
    }

    /// The interface index (`Idx`) of Windows' active default route of one
    /// family, excluding this TUN device. Windows ranks routes by the sum of
    /// route metric and interface metric. It also lists those of cards that are
    /// not connected, and uses none of them.
    fn original_netsh_interface<R: NetshRouteEntry>(
        &self,
        routes: &[R],
        own_idx: Option<u32>,
        runner: &dyn CommandRunner,
    ) -> Option<u32> {
        let metrics = netsh_interface_metrics(R::FAMILY, runner);
        routes
            .iter()
            .filter(|route| {
                route.matches_prefix(R::DEFAULT)
                    && Some(route.interface()) != own_idx
                    && route.interface_name() != Some(self.device.as_str())
                    && self
                        .cards
                        .state(route.interface(), R::FAMILY == Family::V6)
                        .is_none_or(|card| card.connected)
            })
            .min_by_key(|route| {
                route
                    .metric()
                    .saturating_add(metrics.get(&route.interface()).copied().unwrap_or(0))
            })
            .map(NetshRouteEntry::interface)
    }

    fn has_own_netsh_half<R: NetshRouteEntry>(
        &self,
        half: &str,
        routes: &[R],
        own_idx: Option<u32>,
    ) -> bool {
        routes.iter().any(|route| {
            route.matches_prefix(half)
                && (Some(route.interface()) == own_idx
                    || route.interface_name() == Some(self.device.as_str()))
        })
    }

    fn netsh_half_conflict<R: NetshRouteEntry>(
        &self,
        half: &str,
        routes: &[R],
        own_idx: Option<u32>,
    ) -> Option<String> {
        routes
            .iter()
            .find(|route| {
                route.matches_prefix(half)
                    && Some(route.interface()) != own_idx
                    && route.interface_name() != Some(self.device.as_str())
            })
            .map(|route| {
                route
                    .interface_name()
                    .map(str::to_owned)
                    .or_else(|| route.gateway_label())
                    .unwrap_or_else(|| format!("interface {}", route.interface()))
            })
    }

    /// Records the device and the routes of the transport. The device line tells
    /// another daemon on this host that this one's exit routing is in place.
    fn write_record(&self) {
        let Some(next_hop) = &self.split.next_hop else {
            return;
        };
        let mut text = format!(
            "device {}\nscope {} {}\n",
            self.device,
            self.split.interface,
            next_hop.record()
        );
        if let Some(next_hop6) = &self.split.next_hop6 {
            if !self.split.interface6.is_empty() {
                text.push_str(&format!(
                    "scope6 {} {}\n",
                    self.split.interface6,
                    next_hop6.record()
                ));
            }
        }
        if let Err(error) = std::fs::write(&self.split.record, text) {
            warn!(%error, "the routes of the exit node could not be recorded; a crash would leave them behind");
        }
    }

    fn half_command(&self, family: Family, half: &str, add: bool) -> Vec<String> {
        strings(&[
            "-n",
            if add { "add" } else { "delete" },
            family.bsd_flag(),
            "-net",
            half,
            "-interface",
            &self.device,
        ])
    }
}

/// Each bound card, and whether for IPv6.
fn bound_cards((v4, v6): BoundCards) -> impl Iterator<Item = (u32, bool)> {
    let v6 = v6.map(|index| (index, true));
    v4.map(|index| (index, false)).into_iter().chain(v6)
}

/// Why no exit node can be used through a card that forwards packets.
fn forwarding_on(card: &str, ipv6: bool) -> String {
    let family = if ipv6 { "IPv6" } else { "IPv4" };
    format!(
        "{family} forwarding is on for the network card \"{card}\", so Windows would send Latchet's own connections into the tunnel as well. Internet sharing, the mobile hotspot and some virtual machine programs switch it on. Stop them, or run Set-NetIPInterface -InterfaceAlias \"{card}\" -AddressFamily {family} -Forwarding Disabled in an administrator PowerShell. Latchet then uses the exit node by itself"
    )
}

/// Why the routing is not installed while another program holds a half.
fn half_taken(other: &str, half: &str) -> String {
    format!(
        "{other} already carries {half}, which another VPN or proxy app routed there. Turn off that app's TUN mode or full tunnel"
    )
}

/// Minimal accessors over Windows `netsh` IPv4 and IPv6 route rows.
trait NetshRouteEntry {
    const FAMILY: Family;
    const DEFAULT: &'static str;
    fn metric(&self) -> u32;
    fn interface(&self) -> u32;
    fn interface_name(&self) -> Option<&str>;
    fn matches_prefix(&self, half: &str) -> bool;
    fn gateway_label(&self) -> Option<String> {
        None
    }
}

impl NetshRouteEntry for NetshRoute {
    const FAMILY: Family = Family::V4;
    const DEFAULT: &'static str = "0.0.0.0/0";
    fn metric(&self) -> u32 {
        self.metric
    }
    fn interface(&self) -> u32 {
        self.interface
    }
    fn interface_name(&self) -> Option<&str> {
        self.interface_name.as_deref()
    }
    fn matches_prefix(&self, half: &str) -> bool {
        self.cidr.to_string() == half
    }
    fn gateway_label(&self) -> Option<String> {
        self.gateway.map(|gateway| gateway.to_string())
    }
}

impl NetshRouteEntry for NetshRoute6 {
    const FAMILY: Family = Family::V6;
    const DEFAULT: &'static str = "::/0";
    fn metric(&self) -> u32 {
        self.metric
    }
    fn interface(&self) -> u32 {
        self.interface
    }
    fn interface_name(&self) -> Option<&str> {
        self.interface_name.as_deref()
    }
    fn matches_prefix(&self, half: &str) -> bool {
        self.prefix == half
    }
}

/// The interface of the unscoped route for exactly this half, when macOS has
/// one.
fn half_holder(family: Family, half: &str, runner: &dyn CommandRunner) -> Option<String> {
    let output = runner
        .run("netstat", &strings(&["-rn", "-f", family.netstat_family()]))
        .ok()
        .filter(|output| output.success)?;
    match family {
        Family::V4 => {
            let (routes, _) = parse_netstat_routes(&output.stdout);
            routes
                .into_iter()
                .find(|route| route.cidr.to_string() == half)
                .map(|route| route.device)
        }
        Family::V6 => parse_netstat_routes6(&output.stdout)
            .into_iter()
            .find(|route| !route.scoped && route.prefix == half)
            .map(|route| route.device),
    }
}

fn scoped_command(
    family: Family,
    half: &str,
    interface: &str,
    next_hop_args: &[String],
    add: bool,
) -> Vec<String> {
    let mut args = strings(&[
        "-n",
        if add { "add" } else { "delete" },
        family.bsd_flag(),
        "-ifscope",
        interface,
        "-net",
        half,
    ]);
    args.extend(next_hop_args.iter().cloned());
    args
}

fn netsh_routes<T>(
    family: Family,
    runner: &dyn CommandRunner,
    parse: impl FnOnce(&str) -> Vec<T>,
) -> Option<Vec<T>> {
    let output = runner
        .run(
            &crate::sys::tun::netsh(),
            &strings(&["interface", family.netsh_protocol(), "show", "route"]),
        )
        .ok()
        .filter(|output| output.success)?;
    Some(parse(&output.stdout))
}

fn netsh_interface_metrics(family: Family, runner: &dyn CommandRunner) -> HashMap<u32, u32> {
    runner
        .run(
            &crate::sys::tun::netsh(),
            &strings(&["interface", family.netsh_protocol(), "show", "interfaces"]),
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

/// Address family for exit-node routing.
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

    fn bsd_flag(self) -> &'static str {
        match self {
            Self::V4 => "-inet",
            Self::V6 => "-inet6",
        }
    }

    fn netstat_family(self) -> &'static str {
        self.addr_key()
    }

    fn netsh_protocol(self) -> &'static str {
        self.label()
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
mod tests {
    use crate::sys::host_net::CardState;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use latchet_proto::routes::{RouteOut, RouteTarget};

    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
        fail_on: Option<&'static str>,
        fail_stderr: Option<&'static str>,
        /// `route -n get` / `ip ... show` answers by the last argument.
        lookups: Vec<(&'static str, &'static str)>,
        /// Optional `ip -6 ... show` answers by the last argument (falls back to `lookups`).
        v6_lookups: Vec<(&'static str, &'static str)>,
        /// Optional stderr returned when an IPv4 `ip ... show` lookup is missing.
        v4_show_stderr: Option<&'static str>,
        /// Optional stderr returned when an `ip -6 ... show` lookup is missing.
        v6_show_stderr: Option<&'static str>,
        /// The half routes of macOS and the interface each goes into.
        halves: Arc<Mutex<BTreeMap<String, String>>>,
        /// The IPv6 half routes of macOS and the interface each goes into.
        halves6: Arc<Mutex<BTreeMap<String, String>>>,
        /// Windows `netsh interface ipv4 show route` table.
        netsh_routes: Mutex<String>,
        /// Windows `netsh interface ipv6 show route` table.
        netsh_routes6: Mutex<String>,
        /// Windows `netsh interface ipv4 show interfaces` table.
        netsh_interfaces: Mutex<String>,
        /// Windows `netsh interface ipv6 show interfaces` table.
        netsh_interfaces6: Mutex<String>,
        /// The halves for one interface alone, and that interface.
        scoped: Mutex<BTreeMap<String, String>>,
        /// The IPv6 halves for one interface alone, and that interface.
        scoped6: Mutex<BTreeMap<String, String>>,
        /// The table of macOS cannot be read.
        unreadable: bool,
    }

    impl Recorder {
        fn route_half(&self, half: &str, interface: &str) {
            self.halves
                .lock()
                .expect("lock")
                .insert(half.to_owned(), interface.to_owned());
        }

        fn route_half6(&self, half: &str, interface: &str) {
            self.halves6
                .lock()
                .expect("lock")
                .insert(half.to_owned(), interface.to_owned());
        }

        /// What macOS's `route` does with a half: adding one that exists
        /// changes nothing but still succeeds, and removing one does not look
        /// at its interface.
        fn change_half(&self, args: &[String]) {
            let Some(at) = args.iter().position(|arg| arg == "-net") else {
                return;
            };
            let is_v6 = args.iter().any(|arg| arg == "-inet6");
            let half = args[at + 1].clone();
            if let Some(scope) = args.iter().position(|arg| arg == "-ifscope") {
                let mut scoped = if is_v6 {
                    self.scoped6.lock().expect("lock")
                } else {
                    self.scoped.lock().expect("lock")
                };
                if args[1] == "add" {
                    scoped.insert(half, args[scope + 1].clone());
                } else {
                    scoped.remove(&half);
                }
                return;
            }
            let mut halves = if is_v6 {
                self.halves6.lock().expect("lock")
            } else {
                self.halves.lock().expect("lock")
            };
            if args[1] == "add" {
                let interface = args.last().cloned().unwrap_or_default();
                halves.entry(half).or_insert(interface);
            } else {
                halves.remove(&half);
            }
        }

        fn netstat(&self) -> String {
            let mut table = String::from(
                "Destination Gateway Flags Netif Expire\ndefault 172.20.10.1 UGScg en0\n",
            );
            for (half, interface) in self.halves.lock().expect("lock").iter() {
                let short = half
                    .replace("0.0.0.0/", "0/")
                    .replace("128.0.0.0/", "128.0/");
                table.push_str(&format!("{short} {interface} USc {interface}\n"));
            }
            for (half, interface) in self.scoped.lock().expect("lock").iter() {
                let short = half
                    .replace("0.0.0.0/", "0/")
                    .replace("128.0.0.0/", "128.0/");
                table.push_str(&format!("{short} 172.20.10.1 UGScI {interface}\n"));
            }
            table
        }

        fn netstat6(&self) -> String {
            let mut table = String::from(
                "Destination Gateway Flags Netif Expire\ndefault fe80::1%en0 UGcg en0\n",
            );
            for (half, interface) in self.halves6.lock().expect("lock").iter() {
                table.push_str(&format!("{half} {interface} USc {interface}\n"));
            }
            for (half, interface) in self.scoped6.lock().expect("lock").iter() {
                table.push_str(&format!("{half} fe80::1%{interface} UGScI {interface}\n"));
            }
            table
        }
    }

    impl CommandRunner for Recorder {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            if program == "netstat" {
                let stdout = if args.last().map(String::as_str) == Some("inet6") {
                    self.netstat6()
                } else {
                    self.netstat()
                };
                return Ok(CommandOutput {
                    success: !self.unreadable,
                    stdout,
                    stderr: String::new(),
                });
            }
            if args.len() >= 4
                && args[0] == "interface"
                && (args[1] == "ipv4" || args[1] == "ipv6")
                && args[2] == "show"
                && (args[3] == "route" || args[3] == "interfaces")
            {
                let failed = self.fail_on.is_some_and(|needle| line.contains(needle));
                let table = if args[1] == "ipv6" {
                    if args[3] == "route" {
                        &self.netsh_routes6
                    } else {
                        &self.netsh_interfaces6
                    }
                } else if args[3] == "route" {
                    &self.netsh_routes
                } else {
                    &self.netsh_interfaces
                };
                return Ok(CommandOutput {
                    success: !failed,
                    stdout: if failed {
                        String::new()
                    } else {
                        table.lock().expect("lock").clone()
                    },
                    stderr: String::from(if failed { "netsh failed" } else { "" }),
                });
            }
            let is_bsd_v6 = program == "route" && args.iter().any(|arg| arg == "-inet6");
            let is_v6 = args.first().map(String::as_str) == Some("-6") || is_bsd_v6;
            let is_lookup = if args.first().map(String::as_str) == Some("-6") {
                matches!(args.get(2).map(String::as_str), Some("get" | "show"))
            } else {
                matches!(args.get(1).map(String::as_str), Some("get" | "show"))
            };
            if is_lookup {
                let target = args.last().cloned().unwrap_or_default();
                let answer = if is_v6 {
                    self.v6_lookups
                        .iter()
                        .find(|(address, _)| *address == target)
                        .map(|(_, answer)| *answer)
                        .or_else(|| {
                            (!is_bsd_v6 && self.v6_show_stderr.is_none()).then(|| {
                                self.lookups
                                    .iter()
                                    .find(|(address, _)| *address == target)
                                    .map(|(_, answer)| *answer)
                            })?
                        })
                } else {
                    self.lookups
                        .iter()
                        .find(|(address, _)| *address == target)
                        .map(|(_, answer)| *answer)
                };
                let stderr = if answer.is_none() {
                    if is_v6 {
                        self.v6_show_stderr.unwrap_or_default().to_owned()
                    } else {
                        self.v4_show_stderr.unwrap_or_default().to_owned()
                    }
                } else {
                    String::new()
                };
                return Ok(CommandOutput {
                    success: answer.is_some(),
                    stdout: answer.unwrap_or_default().to_owned(),
                    stderr,
                });
            }
            let failed = self.fail_on.is_some_and(|needle| line.contains(needle));
            self.calls.lock().expect("lock").push(line);
            if !failed {
                self.change_half(args);
            }
            Ok(CommandOutput {
                success: !failed,
                stdout: String::new(),
                stderr: String::from(if failed {
                    self.fail_stderr.unwrap_or("RTNETLINK answers: error")
                } else {
                    ""
                }),
            })
        }
    }

    thread_local! {
        /// The interfaces the transport was bound to, in turn.
        static BOUND: std::cell::RefCell<Vec<Option<String>>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
        assert_eq!(v4, v6, "one interface carries both families here");
        let interface = v4;
        BOUND.with_borrow_mut(|bound| bound.push(interface.map(str::to_owned)));
        Ok(())
    }

    fn with_tool(
        tool: RouteTool,
        device: &str,
        mark: u32,
        record: PathBuf,
        runner: &dyn CommandRunner,
    ) -> ExitRules {
        ExitRules::with_tool(tool, device, mark, record, bind, runner)
    }

    /// The commands so far, without those for the halves of bound sockets,
    /// which have a test of their own.
    fn take(recorder: &Recorder) -> Vec<String> {
        let calls = std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        let other = |call: &String| !call.contains("-ifscope");
        calls.into_iter().filter(other).collect()
    }

    fn record_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "latchet-exit-record-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn linux(recorder: &Recorder, mark: u32) -> ExitRules {
        with_tool(
            RouteTool::Ip,
            "latchet0",
            mark,
            record_path("linux"),
            recorder,
        )
    }

    /// The daemon installs the rules only while an exit route is offered and
    /// removes exactly what it installed.
    #[test]
    fn the_rules_follow_the_exit_route_and_are_removed_again() {
        let recorder = Recorder {
            lookups: vec![("default", "")],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        // Leftovers of an earlier run are cleared first (3 IPv6 + 3 IPv4).
        assert_eq!(take(&recorder).len(), 6);
        rules.set(false, &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip route replace default dev latchet0 table 19540",
                "ip rule add pref 32700 table main suppress_prefixlength 0",
                "ip rule add pref 32710 not fwmark 0x4c54 table 19540",
                "ip -6 route replace default dev latchet0 table 19540",
                "ip -6 rule add pref 32700 table main suppress_prefixlength 0",
                "ip -6 rule add pref 32710 not fwmark 0x4c54 table 19540",
            ]
        );
        assert!(rules.installed());
        assert!(rules.ipv6_installed);
        rules.set(true, &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(false, &recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip -6 rule del pref 32710 table 19540",
                "ip -6 rule del pref 32700 table main suppress_prefixlength 0",
                "ip -6 route del default dev latchet0 table 19540",
                "ip rule del pref 32710 table 19540",
                "ip rule del pref 32700 table main suppress_prefixlength 0",
                "ip route del default dev latchet0 table 19540",
            ]
        );
        assert!(!rules.installed());
        assert!(!rules.ipv6_installed);
    }

    const HOST: [(&str, &str); 2] = [
        (
            "default",
            "default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.7 metric 100\ndefault dev latchet0 metric 900\n",
        ),
        (
            "eth0",
            "2: eth0@if9: <BROADCAST,UP> mtu 1500\n    link/ether 02:42:ac:1e:00:28 brd ff:ff:ff:ff:ff:ff\n    inet 192.0.2.7/24 brd 192.0.2.255 scope global eth0\n    inet 198.51.100.8 peer 198.51.100.1/32 scope global secondary eth0\n    inet6 fe80::1/64 scope link\n",
        ),
    ];

    /// Someone connected from outside keeps the connection: the machine's own
    /// addresses get their rules before anything enters the tunnel and lose
    /// them after. The address of the TUN device never gets one.
    #[test]
    fn own_addresses_stay_reachable_while_the_exit_is_on() {
        let recorder = Recorder {
            lookups: HOST.to_vec(),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 7);
        take(&recorder);
        rules.set(true, &recorder);
        let calls = take(&recorder);
        assert_eq!(
            calls[2..4],
            [
                "ip rule add pref 32705 from 192.0.2.7 table main",
                "ip rule add pref 32705 from 198.51.100.8 table main",
            ]
        );
        assert!(calls[4].starts_with("ip rule add pref 32710"));
        assert_eq!(calls.len(), 8, "{calls:?}");
        rules.set(false, &recorder);
        let calls = take(&recorder);
        assert!(calls[0].starts_with("ip -6 rule del pref 32710"));
        assert!(calls[3].starts_with("ip rule del pref 32710"));
        assert_eq!(
            calls[4..6],
            [
                "ip rule del pref 32705 from 192.0.2.7 table main",
                "ip rule del pref 32705 from 198.51.100.8 table main",
            ]
        );
        assert_eq!(calls.len(), 8, "{calls:?}");
    }

    /// A new lease or a second address gets its rule while the exit is on, and
    /// only the difference is changed. A link that is down for a moment, or a
    /// failed lookup, takes nothing away.
    #[test]
    fn the_address_rules_follow_the_machine() {
        let mut recorder = Recorder {
            lookups: HOST.to_vec(),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 7);
        rules.set(true, &recorder);
        take(&recorder);
        rules.follow_addresses(&recorder);
        assert!(take(&recorder).is_empty());

        recorder.lookups[1].1 = "    inet 198.51.100.8/24\n    inet 203.0.113.5/24\n";
        rules.follow_addresses(&recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip rule add pref 32705 from 203.0.113.5 table main",
                "ip rule del pref 32705 from 192.0.2.7 table main",
            ]
        );
        recorder.lookups[0].1 = "";
        rules.follow_addresses(&recorder);
        recorder.lookups.clear();
        rules.follow_addresses(&recorder);
        assert!(take(&recorder).is_empty());
    }

    /// The rules of a killed daemon name addresses the machine may no longer
    /// have, so the next start reads them from the system.
    #[test]
    fn address_rules_of_a_killed_daemon_are_removed() {
        let recorder = Recorder {
            lookups: vec![(
                "show",
                "0:\tfrom all lookup local\n32705:\tfrom 192.0.2.99 lookup main\n32766:\tfrom all lookup main\n",
            )],
            ..Recorder::default()
        };
        linux(&recorder, 7);
        let removed: Vec<String> = take(&recorder)
            .into_iter()
            .filter(|line| line.contains("32705"))
            .collect();
        assert_eq!(
            removed,
            ["ip rule del pref 32705 from 192.0.2.99 table main"]
        );
    }

    /// Without knowing the machine's addresses the switch could lock its user
    /// out, so nothing is installed. A machine with many has a bounded list.
    #[test]
    fn unknown_addresses_stop_the_switch_and_many_are_bounded() {
        let recorder = Recorder::default();
        let mut rules = linux(&recorder, 7);
        take(&recorder);
        rules.set(true, &recorder);
        assert!(!rules.installed() && rules.problem.is_some());
        assert!(take(&recorder).is_empty());

        let many: String = (0..200)
            .map(|n| format!("inet 198.51.100.{n}/24\n"))
            .collect();
        let recorder = Recorder {
            lookups: vec![HOST[0], ("eth0", Box::leak(many.into_boxed_str()))],
            ..Recorder::default()
        };
        let found = host_sources(Family::V4, "latchet0", &recorder).expect("addresses");
        assert_eq!(found.len(), MAX_SOURCES);
    }

    /// Half-installed rules would send traffic to an empty table or skip the
    /// specific routes, so a failure removes everything again.
    #[test]
    fn a_failed_rule_leaves_nothing_behind() {
        let recorder = Recorder {
            fail_on: Some("rule add pref 32710"),
            lookups: vec![("default", "")],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 7);
        take(&recorder);
        rules.set(true, &recorder);
        let calls = take(&recorder);
        assert!(!rules.installed());
        assert_eq!(calls.len(), 6, "{calls:?}");
        assert!(calls[3..].iter().all(|line| line.contains(" del ")));
    }

    /// Replies to incoming IPv6 connections stay reachable via `PREF_SOURCE`
    /// rules for non-link-local addresses on IPv6 default-route interfaces,
    /// while link-local (`fe80::`) and TUN addresses are skipped.
    #[test]
    fn ipv6_own_addresses_stay_reachable_and_follow_changes() {
        let mut recorder = Recorder {
            lookups: vec![("default", "")],
            v6_lookups: vec![
                (
                    "default",
                    "default via fe80::1 dev eth0 proto ra metric 100\ndefault dev latchet0 metric 900\n",
                ),
                (
                    "eth0",
                    "2: eth0@if9: <BROADCAST,UP> mtu 1500\n    inet6 2001:db8:1::20/64 scope global\n    inet6 fd00:42::20/64 scope global\n    inet6 fe80::1/64 scope link\n",
                ),
            ],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        take(&recorder);
        rules.set(true, &recorder);
        let calls = take(&recorder);
        assert!(rules.installed() && rules.ipv6_installed);
        assert_eq!(
            calls[3..],
            [
                "ip -6 route replace default dev latchet0 table 19540",
                "ip -6 rule add pref 32700 table main suppress_prefixlength 0",
                "ip -6 rule add pref 32705 from 2001:db8:1::20 table main",
                "ip -6 rule add pref 32705 from fd00:42::20 table main",
                "ip -6 rule add pref 32710 not fwmark 0x4c54 table 19540",
            ]
        );

        // Dynamic IPv6 address change updates only the diff.
        recorder.v6_lookups[1].1 =
            "    inet6 fd00:42::20/64 scope global\n    inet6 2001:db8:1::99/64 scope global\n";
        rules.follow_addresses(&recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip -6 rule add pref 32705 from 2001:db8:1::99 table main",
                "ip -6 rule del pref 32705 from 2001:db8:1::20 table main",
            ]
        );

        rules.set(false, &recorder);
        let calls = take(&recorder);
        assert_eq!(
            calls[..5],
            [
                "ip -6 rule del pref 32710 table 19540",
                "ip -6 rule del pref 32705 from fd00:42::20 table main",
                "ip -6 rule del pref 32705 from 2001:db8:1::99 table main",
                "ip -6 rule del pref 32700 table main suppress_prefixlength 0",
                "ip -6 route del default dev latchet0 table 19540",
            ]
        );
    }

    /// Leftover IPv6 `PREF_SOURCE` rules from a killed daemon are cleaned up
    /// on the next start.
    #[test]
    fn ipv6_address_rules_of_a_killed_daemon_are_removed() {
        let recorder = Recorder {
            v6_lookups: vec![(
                "show",
                "0:\tfrom all lookup local\n32705:\tfrom 2001:db8:1::77 lookup main\n32766:\tfrom all lookup main\n",
            )],
            ..Recorder::default()
        };
        linux(&recorder, 7);
        let removed: Vec<String> = take(&recorder)
            .into_iter()
            .filter(|line| line.contains("-6") && line.contains("32705"))
            .collect();
        assert_eq!(
            removed,
            ["ip -6 rule del pref 32705 from 2001:db8:1::77 table main"]
        );
    }

    /// Kernels booted with `ipv6.disable=1` (or without IPv6 policy routing)
    /// skip the IPv6 rules cleanly and keep IPv4 exit routing working without
    /// triggering stale-rule loops.
    #[test]
    fn ipv6_disabled_kernel_keeps_ipv4_exit_active() {
        // Case 1: `ip -6 route show default` fails with EAFNOSUPPORT.
        let recorder = Recorder {
            lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main\n32710:\tfrom all lookup 19540\n",
                ),
            ],
            v6_show_stderr: Some("RTNETLINK answers: Address family not supported by protocol"),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        take(&recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert!(rules.problem.is_none());
        assert_eq!(
            take(&recorder),
            [
                "ip route replace default dev latchet0 table 19540",
                "ip rule add pref 32700 table main suppress_prefixlength 0",
                "ip rule add pref 32710 not fwmark 0x4c54 table 19540",
            ]
        );
        assert!(!rules.stale(&recorder));

        // Case 2: `ip -6 route show default` succeeds empty, then `ip -6 rule add`
        // fails with "Rule family not supported" (e.g. CONFIG_IPV6_MULTIPLE_TABLES=n).
        let recorder2 = Recorder {
            lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main\n32710:\tfrom all lookup 19540\n",
                ),
            ],
            fail_on: Some("-6 rule add"),
            fail_stderr: Some("Error: Rule family not supported."),
            ..Recorder::default()
        };
        let mut rules2 = linux(&recorder2, 0x4c54);
        take(&recorder2);
        rules2.set(true, &recorder2);
        assert!(rules2.installed());
        assert!(!rules2.ipv6_installed);
        assert!(rules2.problem.is_none());
        assert!(!rules2.stale(&recorder2));
    }

    /// Removing the IPv6 rules externally marks the exit routing stale so it is
    /// reinstalled on the next check.
    #[test]
    fn missing_ipv6_rules_are_detected_as_stale() {
        let mut recorder = Recorder {
            lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n",
                ),
            ],
            v6_lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n",
                ),
            ],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        rules.set(true, &recorder);
        assert!(rules.installed() && rules.ipv6_installed);
        assert!(!rules.stale(&recorder));

        recorder.v6_lookups[1].1 = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n";
        assert!(rules.stale(&recorder));
    }

    /// With `net.ipv6.conf.all.disable_ipv6=1` and `default.disable_ipv6=1`,
    /// `ip -6 route replace default dev latchet0 table 19540` fails with
    /// `Error: IPv6 is disabled on nexthop device.` IPv4 exit routing stays
    /// active and status reports `active` when no public IPv6 can leave.
    #[test]
    fn ipv6_disabled_via_sysctl_on_host_keeps_ipv4_exit_active() {
        let recorder = Recorder {
            lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n",
                ),
                ("19540", "default dev latchet0 scope link \n"),
            ],
            v6_lookups: vec![("default", "")],
            fail_on: Some("-6 route replace"),
            fail_stderr: Some("Error: IPv6 is disabled on nexthop device."),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        take(&recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert!(rules.problem.is_none());
        let calls = take(&recorder);
        // IPv4 rules were installed and never removed.
        assert!(calls
            .iter()
            .any(|c| c == "ip rule add pref 32710 not fwmark 0x4c54 table 19540"));
        assert!(!calls.iter().any(|c| c.starts_with("ip rule del")));
        assert!(!calls.iter().any(|c| c.starts_with("ip route del")));
        assert!(!rules.stale(&recorder));

        let view = crate::daemon::view::exit_node_view(
            &ExitMode::Auto,
            None,
            &crate::daemon::view::AccessView {
                wanted: String::from("tun"),
                mode: String::from("tun"),
                ..Default::default()
            },
            &ExitOutcome {
                wanted: true,
                installed: rules.installed(),
                problem: rules.problem.clone(),
            },
            &(Vec::new(), false),
            false,
            None,
            &[crate::daemon::view::RouteView {
                name: String::from("exit"),
                via: String::from("gateway1"),
                targets: vec![String::from("0.0.0.0/0")],
                ports: Vec::new(),
                router_enabled: true,
                routers: vec![crate::daemon::view::RouterView {
                    name: String::from("gateway1"),
                    key: None,
                    state: String::from("in_use"),
                }],
            }],
        );
        assert_eq!(view.state, "active");
    }

    /// With IPv6 disabled only on the TUN device (`latchet0`), `ip -6 route
    /// replace` fails while the host still has a public IPv6 default route on
    /// `eth0`. IPv4 exit routing stays active, IPv6 rules are not left
    /// half-installed, and the egress check makes status report `partial`.
    #[test]
    fn ipv6_disabled_only_on_tun_keeps_ipv4_exit_active_and_reports_partial() {
        let recorder = Recorder {
            lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n",
                ),
                ("19540", "default dev latchet0 scope link \n"),
            ],
            v6_lookups: vec![
                ("default", "default via fe80::1 dev eth0 proto ra metric 100\n"),
                (
                    "eth0",
                    "2: eth0: <BROADCAST,UP> mtu 1500\n    inet6 2001:db8:1::20/64 scope global\n",
                ),
            ],
            fail_on: Some("-6 route replace"),
            fail_stderr: Some("Error: IPv6 is disabled on nexthop device."),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        take(&recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert!(rules.problem.is_none());
        assert!(rules.sources6.is_empty());
        let calls = take(&recorder);
        assert!(calls
            .iter()
            .any(|c| c == "ip rule add pref 32710 not fwmark 0x4c54 table 19540"));
        assert!(!calls.iter().any(|c| c.starts_with("ip rule del")));
        assert!(!calls.iter().any(|c| c.starts_with("ip route del")));
        assert!(!rules.stale(&recorder));

        let view = crate::daemon::view::exit_node_view(
            &ExitMode::Auto,
            None,
            &crate::daemon::view::AccessView {
                wanted: String::from("tun"),
                mode: String::from("tun"),
                ..Default::default()
            },
            &ExitOutcome {
                wanted: true,
                installed: rules.installed(),
                problem: rules.problem.clone(),
            },
            &(Vec::new(), false),
            false,
            Some("eth0"),
            &[crate::daemon::view::RouteView {
                name: String::from("exit"),
                via: String::from("gateway1"),
                targets: vec![String::from("0.0.0.0/0")],
                ports: Vec::new(),
                router_enabled: true,
                routers: vec![crate::daemon::view::RouterView {
                    name: String::from("gateway1"),
                    key: None,
                    state: String::from("in_use"),
                }],
            }],
        );
        assert_eq!(view.state, "partial");
        assert!(
            view.reason.as_deref().unwrap_or_default().contains("eth0"),
            "{:?}",
            view.reason
        );
    }

    /// If IPv6 is disabled when the exit node starts and is enabled later, the
    /// next periodic check installs the IPv6 route and rules without requiring
    /// a daemon restart.
    #[test]
    fn ipv6_enabled_later_is_installed_on_periodic_check() {
        let mut recorder = Recorder {
            lookups: vec![
                ("default", ""),
                (
                    "show",
                    "32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n",
                ),
                ("19540", "default dev latchet0 scope link \n"),
            ],
            v6_lookups: vec![
                ("default", "default via fe80::1 dev eth0 proto ra metric 100\n"),
                (
                    "eth0",
                    "2: eth0: <BROADCAST,UP> mtu 1500\n    inet6 2001:db8:1::20/64 scope global\n",
                ),
            ],
            fail_on: Some("-6 route replace"),
            fail_stderr: Some("Error: IPv6 is disabled on nexthop device."),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        take(&recorder);

        // Periodic check while IPv6 is still disabled leaves IPv4 untouched.
        rules.follow_addresses(&recorder);
        assert!(!rules.ipv6_installed);
        let calls = take(&recorder);
        assert!(!calls.iter().any(|c| c.starts_with("ip rule del")));
        assert!(!calls.iter().any(|c| c.starts_with("ip -6 rule del")));

        // IPv6 is enabled on the host/TUN: the next periodic check installs it.
        recorder.fail_on = None;
        recorder.fail_stderr = None;
        rules.follow_addresses(&recorder);
        assert!(rules.ipv6_installed);
        assert_eq!(
            take(&recorder),
            [
                "ip -6 route replace default dev latchet0 table 19540",
                "ip -6 rule add pref 32700 table main suppress_prefixlength 0",
                "ip -6 rule add pref 32705 from 2001:db8:1::20 table main",
                "ip -6 rule add pref 32710 not fwmark 0x4c54 table 19540",
            ]
        );
    }

    /// Any failure while installing the IPv6 exit rules leaves the IPv4 rules
    /// intact rather than tearing down the whole exit node.
    #[test]
    fn unexpected_ipv6_install_failure_keeps_ipv4_exit_active() {
        let recorder = Recorder {
            lookups: vec![("default", "")],
            v6_lookups: vec![("default", "")],
            fail_on: Some("-6 rule add pref 32710"),
            fail_stderr: Some("RTNETLINK answers: Operation not permitted"),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        take(&recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert!(rules.problem.is_none());
        let calls = take(&recorder);
        assert!(calls
            .iter()
            .any(|c| c == "ip rule add pref 32710 not fwmark 0x4c54 table 19540"));
        assert!(!calls.iter().any(|c| c.starts_with("ip rule del")));
        assert!(!calls.iter().any(|c| c.starts_with("ip route del")));
        assert!(calls.iter().any(|c| c.starts_with("ip -6 rule del")));
    }

    /// Flushing the default route in table 19540 (for either IPv4 or IPv6)
    /// marks the exit routing stale and restores the route on the next check.
    #[test]
    fn flushed_table_route_is_detected_as_stale_and_restored() {
        let rules_present = "0:\tfrom all lookup local\n32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n";
        let mut recorder = Recorder {
            lookups: vec![
                ("default", ""),
                ("show", rules_present),
                ("19540", "default dev latchet0 scope link \n"),
            ],
            v6_lookups: vec![
                ("default", ""),
                ("show", rules_present),
                ("19540", "default dev latchet0 metric 1024 pref medium\n"),
            ],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        rules.set(true, &recorder);
        take(&recorder);
        assert!(rules.installed() && rules.ipv6_installed);
        assert!(!rules.stale(&recorder));

        // IPv6 table 19540 flushed (empty output).
        recorder.v6_lookups[2].1 = "";
        assert!(rules.stale(&recorder));
        rules.set(true, &recorder);
        assert!(take(&recorder).contains(&String::from(
            "ip -6 route replace default dev latchet0 table 19540"
        )));

        // Restore IPv6 table, then flush IPv4 table 19540 (empty output).
        recorder.v6_lookups[2].1 = "default dev latchet0 metric 1024 pref medium\n";
        assert!(!rules.stale(&recorder));
        recorder.lookups[2].1 = "";
        assert!(rules.stale(&recorder));
        rules.set(true, &recorder);
        assert!(take(&recorder).contains(&String::from(
            "ip route replace default dev latchet0 table 19540"
        )));

        // IPv4 table absent (iproute2 exits non-zero with "FIB table does not exist").
        recorder.lookups.pop();
        recorder.v4_show_stderr = Some("Error: ipv4: FIB table does not exist.\nDump terminated");
        assert!(rules.stale(&recorder));
    }

    const DEFAULT_ROUTE: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: 172.20.10.1\n  interface: en0\n";

    /// macOS has no policy routing: the two halves go into the device and no
    /// address gets a route around it. Turning the exit off removes them and
    /// the record.
    #[test]
    fn macos_splits_the_default_route() {
        let record = record_path("split");
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(rules.ipv6_installed);
        assert_eq!(
            take(&recorder),
            [
                "route -n add -inet -net 0.0.0.0/1 -interface utun5",
                "route -n add -inet -net 128.0.0.0/1 -interface utun5",
                "route -n add -inet6 -net ::/1 -interface utun5",
                "route -n add -inet6 -net 8000::/1 -interface utun5",
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\nscope en0 gateway 172.20.10.1\n"
        );
        rules.set(true, &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(false, &recorder);
        assert!(!rules.installed());
        assert!(!rules.ipv6_installed);
        assert_eq!(
            take(&recorder),
            [
                "route -n delete -inet6 -net ::/1 -interface utun5",
                "route -n delete -inet6 -net 8000::/1 -interface utun5",
                "route -n delete -inet -net 0.0.0.0/1 -interface utun5",
                "route -n delete -inet -net 128.0.0.0/1 -interface utun5",
            ]
        );
        assert!(!record.exists());
    }

    /// A second daemon on the host leaves the first one's exit routing alone:
    /// it removes nothing at start and installs nothing over it.
    #[test]
    fn linux_leaves_the_exit_routing_of_another_running_daemon_alone() {
        let recorder = Recorder {
            lookups: vec![
                ("19540", "default dev latchet0 scope link \n"),
                ("latchet0", "7: latchet0: <POINTOPOINT,UP> mtu 1280\n"),
            ],
            ..Recorder::default()
        };
        let mut rules = with_tool(RouteTool::Ip, "latchet1", 7, record_path("held"), &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
    }

    /// Routing that names a device which is gone is a crash's leftover.
    #[test]
    fn linux_removes_exit_routing_whose_device_is_gone() {
        let recorder = Recorder {
            lookups: vec![
                ("19540", "default dev latchet0 scope link \n"),
                ("default", ""),
            ],
            ..Recorder::default()
        };
        let mut rules = with_tool(
            RouteTool::Ip,
            "latchet1",
            7,
            record_path("stale"),
            &recorder,
        );
        assert_eq!(take(&recorder).len(), 6);
        rules.set(true, &recorder);
        assert!(rules.installed());
    }

    /// macOS: the record and the half route of another running daemon keep
    /// this one from touching either.
    #[test]
    fn macos_leaves_the_exit_routing_of_another_running_daemon_alone() {
        let record = record_path("macheld");
        std::fs::write(&record, "device utun3\n10.9.120.103 gateway 172.20.10.1\n")
            .expect("record");
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        recorder.route_half("0.0.0.0/1", "utun3");
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        assert!(record.exists());
        let _ = std::fs::remove_file(&record);
    }

    /// Release 0.2.7 recorded a host route for each address of the transport.
    /// They outlive a crash; the next start removes what the record lists, and
    /// nothing else.
    #[test]
    fn macos_removes_the_recorded_routes_of_a_crashed_run() {
        let record = record_path("crash");
        std::fs::write(
            &record,
            "10.9.120.103 gateway 172.20.10.1\n198.51.100.4 interface en0\nnonsense\n",
        )
        .expect("record");
        let recorder = Recorder::default();
        let rules = with_tool(RouteTool::Bsd, "utun7", 0, record.clone(), &recorder);
        assert!(!rules.installed());
        assert_eq!(
            take(&recorder),
            [
                "route -n delete -inet -host 10.9.120.103 172.20.10.1",
                "route -n delete -inet -host 198.51.100.4 -interface en0",
            ]
        );
        assert!(!record.exists());
    }

    /// Without a default route there is nothing to keep the daemon's own
    /// traffic on, so the exit is not used rather than cutting the node off.
    #[test]
    fn macos_without_a_default_route_installs_nothing() {
        let recorder = Recorder::default();
        let mut rules = with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record_path("nodefault"),
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
    }

    /// A half that fails to install takes the installed half with it.
    #[test]
    fn macos_a_failed_half_leaves_nothing_behind() {
        let record = record_path("halffail");
        let recorder = Recorder {
            fail_on: Some("add -inet -net 128.0.0.0/1"),
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &recorder);
        assert!(!rules.installed());
        let calls = take(&recorder);
        assert_eq!(
            &calls[2..],
            ["route -n delete -inet -net 0.0.0.0/1 -interface utun5"]
        );
        assert!(!record.exists());
        assert!(rules.problem.expect("a reason").contains("128.0.0.0/1"));
    }

    /// A proxy app in TUN mode routes 128.0.0.0/1 for itself. Its route stays,
    /// nothing of ours goes in, and the reason names the interface; once the
    /// app is off the exit node works.
    #[test]
    fn macos_leaves_the_half_route_of_another_program_alone() {
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        recorder.route_half("128.0.0.0/1", "utun7");
        let mut rules = with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record_path("otherhalf"),
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        let problem = rules.problem.clone().expect("a reason");
        assert!(problem.contains("utun7"), "{problem}");

        recorder.halves.lock().expect("lock").clear();
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert_eq!(rules.problem, None);
        // The app came back and put its own route in place of ours.
        recorder.route_half("128.0.0.0/1", "utun7");
        take(&recorder);
        rules.set(false, &recorder);
        assert!(!take(&recorder)
            .iter()
            .any(|call| call.contains("128.0.0.0/1")));
    }

    fn exit_map() -> Netmap {
        let mut map = latchet_tun::dns::block_fixture().2;
        map.self_node.routes_out = Some(vec![RouteOut {
            name: String::from("exit"),
            via: map.peers[0].key,
            targets: vec![RouteTarget::parse("0.0.0.0/0").expect("target")],
            ports: latchet_proto::policy::AllowList::canonicalise(Vec::new()),
            standby: Vec::new(),
        }]);
        map
    }

    fn mac_exit(tag: &str, wanted: bool, recorder: &Recorder) -> ExitNode {
        ExitNode {
            switch: Arc::new(ExitSwitch::new(if wanted {
                ExitMode::Auto
            } else {
                ExitMode::Off
            })),
            rules: with_tool(RouteTool::Bsd, "utun5", 0, record_path(tag), recorder),
            end_connections: Box::new(|| {}),
        }
    }

    /// An approved route alone changes nothing; the switch does, both ways and
    /// while the bridge runs, and so does losing the route.
    #[test]
    fn only_the_switch_sends_the_traffic_away() {
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut exit = mac_exit("switch", false, &recorder);
        let (ended, ends) = std::sync::mpsc::channel();
        let halves = Arc::clone(&recorder.halves);
        exit.end_connections = Box::new(move || {
            let _ = ended.send(halves.lock().expect("lock").len());
        });
        let switch = Arc::clone(&exit.switch);
        let map = exit_map();
        exit.apply(&View::of(&map), |_| true, &recorder);
        exit.check(&View::of(&map), |_| true, &recorder);
        assert!(take(&recorder).is_empty());
        assert!(!switch.outcome().installed);

        switch.mode.send_replace(ExitMode::Auto);
        exit.check(&View::of(&map), |_| true, &recorder);
        assert!(switch.outcome().installed && switch.outcome().wanted);
        assert_eq!(recorder.halves.lock().expect("lock").len(), 2);

        let without = latchet_tun::dns::block_fixture().2;
        exit.apply(&View::of(&without), |_| true, &recorder);
        assert!(!switch.outcome().installed);
        assert!(recorder.halves.lock().expect("lock").is_empty());
        exit.apply(&View::of(&map), |_| true, &recorder);
        assert!(switch.outcome().installed);

        switch.mode.send_replace(ExitMode::Off);
        exit.check(&View::of(&map), |_| true, &recorder);
        assert!(!switch.outcome().installed && !switch.outcome().wanted);
        assert!(recorder.halves.lock().expect("lock").is_empty());
        // Twice it lost its routing, which was still whole when the connections ended.
        assert_eq!(ends.try_iter().collect::<Vec<_>>(), [2, 2]);
    }

    /// A Linux daemon that could not mark its sockets installs no rule: its
    /// own packets would enter the tunnel.
    #[test]
    fn linux_without_the_mark_installs_nothing() {
        let recorder = Recorder::default();
        let mut exit = ExitNode {
            switch: Arc::new(ExitSwitch::new(ExitMode::Auto)),
            rules: linux(&recorder, 0x4c54),
            end_connections: Box::new(|| {}),
        };
        take(&recorder);
        exit.apply(&View::of(&exit_map()), |_| true, &recorder);
        assert!(take(&recorder).is_empty());
        assert_eq!(exit.switch.outcome().problem.as_deref(), Some(MARK_REFUSED));
    }

    /// In another network the transport gets its way through the new gateway,
    /// and nothing else leaves outside the device meanwhile. A failed look at
    /// the routes is no reason to touch them.
    #[test]
    fn macos_follows_the_machine_to_another_network() {
        let mut recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut exit = mac_exit("moved", true, &recorder);
        let map = exit_map();
        let calls =
            |recorder: &Recorder| std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        exit.apply(&View::of(&map), |_| true, &recorder);
        calls(&recorder);
        exit.check(&View::of(&map), |_| true, &recorder);
        recorder.unreadable = true;
        exit.check(&View::of(&map), |_| true, &recorder);
        recorder.unreadable = false;
        assert!(calls(&recorder).is_empty(), "nothing moved");

        recorder.lookups[0].1 =
            "destination: default\n    gateway: 198.51.100.1\n  interface: en5\n";
        exit.check(&View::of(&map), |_| true, &recorder);
        assert!(exit.rules.installed());
        let halves = |verb: &str, interface: &str, gateway: &str| {
            HALVES.map(|half| {
                format!("route -n {verb} -inet -ifscope {interface} -net {half} {gateway}")
            })
        };
        let (old, new) = (
            halves("delete", "en0", "172.20.10.1"),
            halves("add", "en5", "198.51.100.1"),
        );
        assert_eq!(calls(&recorder), [old, new].concat());
        assert_eq!(recorder.halves.lock().expect("lock").len(), 2);
        assert_eq!(
            std::fs::read_to_string(&exit.rules.split.record).expect("record"),
            "device utun5\nscope en5 gateway 198.51.100.1\n"
        );
        exit.stop(&recorder);
    }

    /// While the network of the exit node is away its traffic is kept here
    /// instead of leaving in the clear, as long as the network can come back.
    #[test]
    fn the_exit_of_a_network_that_is_away_holds_the_traffic() {
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut exit = mac_exit("away", true, &recorder);
        let (map, other) = (exit_map(), latchet_tun::dns::block_fixture().2);
        let away = |claims: latchet_tun::ownership::Claims| {
            let other_id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
            View::of_parts(&[
                (map.network.id, "a.example", None, Some(claims)),
                (other_id, "b.example", Some(&other), None),
            ])
        };
        let offered = latchet_tun::ownership::Claims::from_map(&map, "a.example", true);
        exit.apply(&away(offered.clone()), |_| false, &recorder);
        assert!(!exit.switch.outcome().installed);
        exit.check(
            &away(offered.clone()),
            |host| host == "a.example",
            &recorder,
        );
        let outcome = exit.switch.outcome();
        assert!(outcome.installed && outcome.problem.as_deref() == Some(AWAY));
        exit.apply(&View::of(&map), |_| true, &recorder);
        assert_eq!(exit.switch.outcome().problem, None);

        let none = latchet_tun::ownership::Claims {
            exit: false,
            ..offered
        };
        // Also between two maps.
        exit.apply(&View::of(&map), |_| true, &recorder);
        assert!(exit.switch.outcome().installed);
        exit.check(&away(none), |_| true, &recorder);
        assert!(!exit.switch.outcome().installed);
    }

    /// The transport is on the interface of the default route before the
    /// device gets the traffic, and until it has lost it.
    #[test]
    fn macos_binds_the_transport_to_the_interface_of_the_default_route() {
        let mut recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record_path("bound"), &recorder);
        let bound = || BOUND.with_borrow_mut(std::mem::take);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert_eq!(bound(), [Some(String::from("en0"))]);
        assert!(rules.moved(&recorder).is_none());
        recorder.lookups[0].1 =
            "destination: default\n    gateway: 172.20.10.1\n  interface: en5\n";
        assert!(
            rules.moved(&recorder).is_some(),
            "the same gateway, another interface"
        );
        rules.set(true, &recorder);
        assert_eq!(bound(), [Some(String::from("en5"))]);
        rules.set(false, &recorder);
        assert_eq!(bound(), [None]);
    }

    /// A bound socket finds no way behind the halves without halves of its own:
    /// they come before those of the device, go after them, are added again
    /// when the system dropped them, and do not survive a crash for long.
    #[test]
    fn macos_gives_bound_sockets_halves_of_their_own() {
        let record = record_path("scoped");
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let calls = || std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        let scoped = |verb: &str| {
            HALVES.map(|half| format!("route -n {verb} -inet -ifscope en0 -net {half} 172.20.10.1"))
        };
        let device = |verb: &str| {
            HALVES.map(|half| format!("route -n {verb} -inet -net {half} -interface utun5"))
        };
        let device6 = |verb: &str| {
            HALVES6.map(|half| format!("route -n {verb} -inet6 -net {half} -interface utun5"))
        };
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &recorder);
        assert_eq!(
            calls(),
            [scoped("add"), device("add"), device6("add")].concat()
        );
        assert!(rules.moved(&recorder).is_none());
        recorder.scoped.lock().expect("lock").clear();
        assert!(rules.moved(&recorder).is_some());

        // Killed here: the routes of the device go with it.
        recorder.halves.lock().expect("lock").clear();
        recorder.halves6.lock().expect("lock").clear();
        let mut next = with_tool(RouteTool::Bsd, "utun6", 0, record.clone(), &recorder);
        assert_eq!(calls(), scoped("delete"));
        assert!(!record.exists());
        next.set(true, &recorder);
        calls();
        next.set(false, &recorder);
        assert_eq!(calls()[4..], scoped("delete"));
    }

    const DEFAULT_ROUTE6: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: fe80::1%en0\n  interface: en0\n";

    #[test]
    fn macos_dual_stack_installs_follows_and_cleans_up_ipv6_halves_and_scoped_routes() {
        let record = record_path("macos-v6-dual");
        let mut recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        let calls =
            |recorder: &Recorder| std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(rules.ipv6_installed);
        assert_eq!(
            calls(&recorder),
            [
                "route -n add -inet -ifscope en0 -net 0.0.0.0/1 172.20.10.1",
                "route -n add -inet -ifscope en0 -net 128.0.0.0/1 172.20.10.1",
                "route -n add -inet -net 0.0.0.0/1 -interface utun5",
                "route -n add -inet -net 128.0.0.0/1 -interface utun5",
                "route -n add -inet6 -ifscope en0 -net ::/1 fe80::1%en0",
                "route -n add -inet6 -ifscope en0 -net 8000::/1 fe80::1%en0",
                "route -n add -inet6 -net ::/1 -interface utun5",
                "route -n add -inet6 -net 8000::/1 -interface utun5",
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\nscope en0 gateway 172.20.10.1\nscope6 en0 gateway fe80::1%en0\n"
        );
        assert!(rules.moved(&recorder).is_none());

        // Roaming to a new dual-stack interface updates scoped routes without
        // touching utun5 half routes.
        recorder.lookups[0].1 =
            "destination: default\n    gateway: 198.51.100.1\n  interface: en5\n";
        recorder.v6_lookups[0].1 =
            "destination: default\n    gateway: fe80::2%en5\n  interface: en5\n";
        rules.set(true, &recorder);
        assert_eq!(
            calls(&recorder),
            [
                "route -n delete -inet -ifscope en0 -net 0.0.0.0/1 172.20.10.1",
                "route -n delete -inet -ifscope en0 -net 128.0.0.0/1 172.20.10.1",
                "route -n add -inet -ifscope en5 -net 0.0.0.0/1 198.51.100.1",
                "route -n add -inet -ifscope en5 -net 128.0.0.0/1 198.51.100.1",
                "route -n delete -inet6 -ifscope en0 -net ::/1 fe80::1%en0",
                "route -n delete -inet6 -ifscope en0 -net 8000::/1 fe80::1%en0",
                "route -n add -inet6 -ifscope en5 -net ::/1 fe80::2%en5",
                "route -n add -inet6 -ifscope en5 -net 8000::/1 fe80::2%en5",
            ]
        );
        assert_eq!(recorder.halves.lock().expect("lock").len(), 2);
        assert_eq!(recorder.halves6.lock().expect("lock").len(), 2);
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\nscope en5 gateway 198.51.100.1\nscope6 en5 gateway fe80::2%en5\n"
        );

        // Roaming to an IPv4-only network removes stale IPv6 scoped routes.
        recorder.v6_lookups.clear();
        rules.set(true, &recorder);
        assert_eq!(
            calls(&recorder),
            [
                "route -n delete -inet6 -ifscope en5 -net ::/1 fe80::2%en5",
                "route -n delete -inet6 -ifscope en5 -net 8000::/1 fe80::2%en5",
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\nscope en5 gateway 198.51.100.1\n"
        );

        // Disabling removes IPv6 and IPv4 halves, scoped routes, and record.
        rules.set(false, &recorder);
        assert!(!rules.installed());
        assert!(!rules.ipv6_installed);
        assert_eq!(
            calls(&recorder),
            [
                "route -n delete -inet6 -net ::/1 -interface utun5",
                "route -n delete -inet6 -net 8000::/1 -interface utun5",
                "route -n delete -inet -net 0.0.0.0/1 -interface utun5",
                "route -n delete -inet -net 128.0.0.0/1 -interface utun5",
                "route -n delete -inet -ifscope en5 -net 0.0.0.0/1 198.51.100.1",
                "route -n delete -inet -ifscope en5 -net 128.0.0.0/1 198.51.100.1",
            ]
        );
        assert!(!record.exists());
    }

    #[test]
    fn macos_withdraw_ipv6_removes_ipv6_routes_and_keeps_ipv4_active() {
        let record = record_path("macos-v6-withdraw");
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        let calls = || std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &recorder);
        assert!(rules.installed() && rules.ipv6_installed);
        calls();

        rules.withdraw_ipv6(&recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert_eq!(
            calls(),
            [
                "route -n delete -inet6 -net ::/1 -interface utun5",
                "route -n delete -inet6 -net 8000::/1 -interface utun5",
                "route -n delete -inet6 -ifscope en0 -net ::/1 fe80::1%en0",
                "route -n delete -inet6 -ifscope en0 -net 8000::/1 fe80::1%en0",
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\nscope en0 gateway 172.20.10.1\n"
        );
        assert_eq!(recorder.halves.lock().expect("lock").len(), 2);
        assert!(recorder.halves6.lock().expect("lock").is_empty());
        let _ = std::fs::remove_file(&record);
    }

    #[test]
    fn macos_remove_recorded_cleans_up_scope6_scope_and_legacy_host_routes() {
        let record = record_path("macos-v6-crash");
        std::fs::write(
            &record,
            "device utun5\n\
             scope en0 gateway 172.20.10.1\n\
             scope6 en0 gateway fe80::1%en0\n\
             scope6 pdp0 interface pdp0\n\
             10.9.120.103 gateway 172.20.10.1\n",
        )
        .expect("record");
        let recorder = Recorder::default();
        let rules = with_tool(RouteTool::Bsd, "utun6", 0, record.clone(), &recorder);
        assert!(!rules.installed());
        let calls = std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        assert_eq!(
            calls,
            [
                "route -n delete -inet -ifscope en0 -net 0.0.0.0/1 172.20.10.1",
                "route -n delete -inet -ifscope en0 -net 128.0.0.0/1 172.20.10.1",
                "route -n delete -inet6 -ifscope en0 -net ::/1 fe80::1%en0",
                "route -n delete -inet6 -ifscope en0 -net 8000::/1 fe80::1%en0",
                "route -n delete -inet6 -ifscope pdp0 -net ::/1 -interface pdp0",
                "route -n delete -inet6 -ifscope pdp0 -net 8000::/1 -interface pdp0",
                "route -n delete -inet -host 10.9.120.103 172.20.10.1",
            ]
        );
        assert!(!record.exists());
    }

    #[test]
    fn macos_ipv6_failure_or_conflict_rolls_back_ipv6_and_keeps_ipv4_active() {
        // Conflict: another VPN holds 8000::/1 -> IPv4 stays active, IPv6 skipped.
        let record_conflict = record_path("macos-v6-conflict");
        let conflict = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        conflict.route_half6("8000::/1", "utun7");
        let mut rules = with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record_conflict.clone(),
            &conflict,
        );
        rules.set(true, &conflict);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert_eq!(rules.problem, None);
        let calls = std::mem::take(&mut *conflict.calls.lock().expect("lock"));
        assert!(!calls.iter().any(|call| call.contains("-inet6")));
        assert_eq!(
            conflict
                .halves6
                .lock()
                .expect("lock")
                .get("8000::/1")
                .map(String::as_str),
            Some("utun7")
        );
        let _ = std::fs::remove_file(&record_conflict);

        // Partial IPv6 failure: 8000::/1 add fails -> ::/1 and scope6 rolled back, IPv4 stays active.
        let record_fail = record_path("macos-v6-fail");
        let fail_v6 = Recorder {
            fail_on: Some("add -inet6 -net 8000::/1"),
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        let mut rules_fail = with_tool(RouteTool::Bsd, "utun5", 0, record_fail.clone(), &fail_v6);
        rules_fail.set(true, &fail_v6);
        assert!(rules_fail.installed());
        assert!(!rules_fail.ipv6_installed);
        assert_eq!(rules_fail.problem, None);
        let calls = std::mem::take(&mut *fail_v6.calls.lock().expect("lock"));
        assert!(calls.contains(&String::from(
            "route -n delete -inet6 -net ::/1 -interface utun5"
        )));
        assert!(calls.contains(&String::from(
            "route -n delete -inet6 -ifscope en0 -net ::/1 fe80::1%en0"
        )));
        assert!(calls.contains(&String::from(
            "route -n delete -inet6 -ifscope en0 -net 8000::/1 fe80::1%en0"
        )));
        assert!(!calls
            .iter()
            .any(|call| call.starts_with("route -n delete -inet ")));
        assert_eq!(
            std::fs::read_to_string(&record_fail).expect("record"),
            "device utun5\nscope en0 gateway 172.20.10.1\n"
        );
        let _ = std::fs::remove_file(&record_fail);

        // with_ipv6(false) skips IPv6 routes completely.
        let record_off = record_path("macos-v6-off");
        let off = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        let mut rules_off =
            with_tool(RouteTool::Bsd, "utun5", 0, record_off.clone(), &off).with_ipv6(false);
        rules_off.set(true, &off);
        assert!(rules_off.installed());
        assert!(!rules_off.ipv6_installed);
        let calls = std::mem::take(&mut *off.calls.lock().expect("lock"));
        assert!(!calls.iter().any(|call| call.contains("-inet6")));
        let _ = std::fs::remove_file(&record_off);
    }

    #[test]
    fn macos_rebinds_to_ipv6_interface_when_moving_to_ipv6_only_network() {
        static BOUND: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push(v4.filter(|_| v4 == v6).map(str::to_owned));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        let record = record_path("macos-v6-only-roam");
        let mut recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record.clone(),
            record_bind,
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(rules.installed() && rules.ipv6_installed);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [Some(String::from("en0"))]
        );
        take(&recorder);

        // Move to an IPv6-only network on en5 (no IPv4 default route).
        recorder.lookups.clear();
        recorder.v6_lookups[0].1 =
            "destination: default\n    gateway: fe80::2%en5\n  interface: en5\n";
        rules.set(true, &recorder);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [Some(String::from("en5"))]
        );

        // Periodic follow_addresses keeps the transport bound to en5.
        rules.follow_addresses(&recorder);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [Some(String::from("en5"))]
        );

        // Returning to the original IPv4+IPv6 network on en0 rebinds back to en0.
        recorder.lookups = vec![("default", DEFAULT_ROUTE)];
        recorder.v6_lookups[0].1 = DEFAULT_ROUTE6;
        rules.set(true, &recorder);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [Some(String::from("en0"))]
        );

        rules.set(false, &recorder);

        // The same move while another VPN holds an IPv6 half.
        recorder.route_half6("::/1", "utun7");
        rules.set(true, &recorder);
        assert!(rules.installed() && !rules.ipv6_installed);
        recorder.lookups.clear();
        recorder.v6_lookups[0].1 =
            "destination: default\n    gateway: fe80::2%en5\n  interface: en5\n";
        BOUND.lock().expect("lock").clear();
        take(&recorder);
        rules.set(true, &recorder);
        rules.set(true, &recorder);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [Some(String::from("en5"))]
        );
        assert!(!take(&recorder).iter().any(|call| call.contains("-inet6")));

        recorder.lookups = vec![("default", DEFAULT_ROUTE)];
        rules.set(false, &recorder);
        let _ = std::fs::remove_file(&record);
    }

    #[test]
    fn macos_puts_back_an_ipv4_half_that_another_program_removed() {
        let record = record_path("macos-v4-restore");
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let calls = || std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record, &recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        calls();

        recorder.halves.lock().expect("lock").remove("0.0.0.0/1");
        rules.follow_addresses(&recorder);
        assert_eq!(
            calls(),
            ["route -n add -inet -net 0.0.0.0/1 -interface utun5"]
        );

        recorder.halves.lock().expect("lock").remove("0.0.0.0/1");
        recorder.route_half("0.0.0.0/1", "utun7");
        rules.follow_addresses(&recorder);
        assert!(calls().is_empty());
    }

    #[test]
    fn macos_follow_addresses_recovers_missing_or_deferred_ipv6_halves() {
        // Case 1: Another VPN holds ::/1 at start, then releases it.
        let record = record_path("macos-v6-retry");
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            v6_lookups: vec![("default", DEFAULT_ROUTE6)],
            ..Recorder::default()
        };
        recorder.route_half6("::/1", "utun7");
        let calls = || std::mem::take(&mut *recorder.calls.lock().expect("lock"));
        let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        calls();

        // While utun7 still holds ::/1, follow_addresses leaves it alone.
        rules.follow_addresses(&recorder);
        assert!(!rules.ipv6_installed);
        assert!(calls().is_empty());

        // Once utun7 releases ::/1, follow_addresses installs IPv6 halves and scoped6.
        recorder.halves6.lock().expect("lock").remove("::/1");
        rules.follow_addresses(&recorder);
        assert!(rules.ipv6_installed);
        assert_eq!(
            calls(),
            [
                "route -n add -inet6 -ifscope en0 -net ::/1 fe80::1%en0",
                "route -n add -inet6 -ifscope en0 -net 8000::/1 fe80::1%en0",
                "route -n add -inet6 -net ::/1 -interface utun5",
                "route -n add -inet6 -net 8000::/1 -interface utun5",
            ]
        );

        // Once installed and present, follow_addresses does nothing.
        rules.follow_addresses(&recorder);
        assert!(calls().is_empty());

        // Case 2: Another program removes ::/1 while ipv6_installed is true.
        recorder.halves6.lock().expect("lock").remove("::/1");
        rules.follow_addresses(&recorder);
        assert!(rules.ipv6_installed);
        assert_eq!(calls(), ["route -n add -inet6 -net ::/1 -interface utun5"]);

        // Another program takes ::/1 over. The other half stays while the exit
        // node is on, and goes with it.
        recorder.route_half6("::/1", "utun7");
        rules.follow_addresses(&recorder);
        assert!(!rules.ipv6_installed);
        assert!(calls().is_empty());
        rules.set(false, &recorder);
        let off = calls();
        assert!(off.contains(&"route -n delete -inet6 -net 8000::/1 -interface utun5".to_owned()));
        assert!(!off
            .iter()
            .any(|call| call.contains("delete -inet6 -net ::/1 -interface")));
        recorder.halves6.lock().expect("lock").remove("::/1");
        rules.set(true, &recorder);
        assert!(rules.ipv6_installed);
        calls();

        // Case 3: After withdraw_ipv6 (ipv6_enabled = false), follow_addresses does not reinstall.
        rules.withdraw_ipv6(&recorder);
        calls();
        rules.follow_addresses(&recorder);
        assert!(!rules.ipv6_installed);
        assert!(calls().is_empty());

        rules.set(false, &recorder);
        let _ = std::fs::remove_file(&record);
    }

    /// Unbound, the transport would enter the tunnel it carries.
    #[test]
    fn macos_does_not_use_the_exit_node_when_the_transport_cannot_be_bound() {
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        static BOUND: Mutex<Option<String>> = Mutex::new(None);
        fn bind_ipv4_only(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            *BOUND.lock().expect("lock") = v4.map(str::to_owned);
            v6.map_or(Ok(()), |_| {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            })
        }
        let mut rules = ExitRules::with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record_path("unbound"),
            bind_ipv4_only,
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(rules.problem.is_some());
        assert!(take(&recorder).is_empty());
        // Without the exit node the transport follows the routing table again.
        assert_eq!(*BOUND.lock().expect("lock"), None);
    }

    /// systemd-networkd removes rules it did not add when it restarts.
    #[test]
    fn linux_adds_rules_again_that_another_program_removed() {
        let there = "0:\tfrom all lookup local\n32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n";
        let mut recorder = Recorder {
            lookups: vec![("default", ""), ("show", there)],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        rules.set(true, &recorder);
        take(&recorder);
        assert!(!rules.stale(&recorder));
        rules.set(true, &recorder);
        assert!(take(&recorder).is_empty());

        recorder.lookups[1].1 = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n";
        assert!(rules.stale(&recorder));
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(take(&recorder).contains(&String::from(
            "ip rule add pref 32710 not fwmark 0x4c54 table 19540"
        )));
    }

    #[test]
    fn routes_of_another_program_are_found_by_where_traffic_goes() {
        let ours = |_| Some(String::from("utun5"));
        assert_eq!(taken_elsewhere("utun5", ours), (Vec::new(), false));
        let all = |_| Some(String::from("utun7"));
        assert_eq!(
            taken_elsewhere("utun5", all),
            (vec![String::from("utun7")], true)
        );
        // 1/8 to 64/2 of a proxy app next to our 128/1.
        let part = |address: Ipv4Addr| {
            Some(String::from(if address.octets()[0] < 128 {
                "utun7"
            } else {
                "utun5"
            }))
        };
        assert_eq!(
            taken_elsewhere("utun5", part),
            (vec![String::from("utun7")], false)
        );
    }
    fn two_router_exit_map(
        a_online: bool,
        a_router: bool,
        b_online: bool,
    ) -> (Netmap, Vec<RouteOut>, NodeId, NodeId, NodeId) {
        use latchet_proto::identity::NodeName;
        use latchet_proto::netmap::Offers;
        let mut map = latchet_tun::dns::block_fixture().2;
        let template = map.peers[0].clone();

        let make_peer = |byte: u8, name: &str, online: bool, router: bool| {
            let mut peer = template.clone();
            peer.key = NodeId::from_bytes([byte; 32]);
            peer.name = NodeName::parse(name).expect("peer name");
            peer.online = online;
            peer.paused = false;
            peer.offers = Offers::with_router(router);
            peer
        };

        let peer_a = make_peer(0x11, "eu-gw", a_online, a_router);
        let peer_b = make_peer(0x22, "us-gw", b_online, true);
        let peer_c = make_peer(0x33, "db-node", true, true);
        let key_a = peer_a.key;
        let key_b = peer_b.key;
        let key_c = peer_c.key;
        map.peers.push(peer_a);
        map.peers.push(peer_b);
        map.peers.push(peer_c);
        let all_ports = latchet_proto::policy::AllowList::canonicalise(vec![
            latchet_proto::policy::PortSpec::Any,
            latchet_proto::policy::PortSpec::Icmp,
        ]);
        let routes = vec![
            RouteOut {
                name: String::from("corp"),
                via: key_c,
                targets: vec![RouteTarget::parse("10.20.0.0/16").expect("cidr")],
                ports: all_ports.clone(),
                standby: Vec::new(),
            },
            RouteOut {
                name: String::from("exit"),
                via: key_a,
                targets: vec![RouteTarget::parse("0.0.0.0/0").expect("default")],
                ports: all_ports,
                standby: vec![key_b],
            },
        ];
        map.self_node.routes_out = Some(routes.clone());
        (map, routes, key_a, key_b, key_c)
    }

    #[test]
    fn resolve_exit_router_matches_name_short_name_hex_and_rejects_invalid() {
        let (map, _routes, key_a, key_b, key_c) = two_router_exit_map(true, true, true);

        // Exact name, suffix-qualified name, and 64-char hex key all resolve.
        let (resolved, label) = resolve_exit_router(&map, "eu-gw").expect("exact name");
        assert_eq!(resolved, key_a);
        assert_eq!(label, "eu-gw");

        let qualified = format!("us-gw.{}", map.network.suffix);
        let (resolved, _) = resolve_exit_router(&map, &qualified).expect("qualified name");
        assert_eq!(resolved, key_b);

        let (resolved, _) = resolve_exit_router(&map, &key_a.to_hex()).expect("hex key");
        assert_eq!(resolved, key_a);

        // A peer that is a subnet router but not a 0.0.0.0/0 exit router is rejected with hint.
        let err = resolve_exit_router(&map, "db-node").expect_err("not an exit router");
        assert!(err.message.contains("0.0.0.0/0"), "{}", err.message);
        assert!(err.hint.contains("latchet exit-node list"), "{}", err.hint);

        // Unknown peer is rejected with actionable hint.
        let err = resolve_exit_router(&map, "does-not-exist").expect_err("unknown peer");
        assert!(err.hint.contains("latchet exit-node list"), "{}", err.hint);

        // Hex key of non-exit router is also rejected.
        let err = resolve_exit_router(&map, &key_c.to_hex()).expect_err("non-exit hex");
        assert!(err.message.contains("0.0.0.0/0"), "{}", err.message);
    }

    #[test]
    fn decide_outside_route_respects_pinning_fail_closed_and_narrower_routes() {
        let (map, routes, key_a, key_b, key_c) = two_router_exit_map(true, true, true);
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let corp = Ipv4Addr::new(10, 20, 1, 5);

        // Auto mode returns both approved exit routers in failover order.
        let auto = decide_outside_route(Some(&map), &routes, public, FlowKind::Tcp(443), None)
            .expect("auto route");
        assert!(auto.is_exit());
        assert_eq!(auto.routers(), &[key_a, key_b]);

        // Pinned mode routes only through the pinned router without failover.
        let pinned_b =
            decide_outside_route(Some(&map), &routes, public, FlowKind::Udp(53), Some(key_b))
                .expect("pinned route");
        assert!(pinned_b.is_exit());
        assert_eq!(pinned_b.routers(), &[key_b]);

        // ICMP also honors pinning.
        let pinned_icmp =
            decide_outside_route(Some(&map), &routes, public, FlowKind::Icmp, Some(key_b))
                .expect("pinned icmp");
        assert!(pinned_icmp.is_exit());
        assert_eq!(pinned_icmp.routers(), &[key_b]);

        // Narrower subnet route still wins over 0.0.0.0/0 even when pinned to an exit node.
        let subnet =
            decide_outside_route(Some(&map), &routes, corp, FlowKind::Tcp(5432), Some(key_b))
                .expect("subnet route");
        assert!(!subnet.is_exit());
        assert_eq!(subnet.routers(), &[key_c]);

        // When pinned router is offline, fail closed: do NOT fail over to online key_b.
        let (map_a_down, routes_down, key_a, _key_b, _key_c) =
            two_router_exit_map(false, true, true);
        assert!(decide_outside_route(
            Some(&map_a_down),
            &routes_down,
            public,
            FlowKind::Tcp(443),
            Some(key_a),
        )
        .is_none());

        // When pinned router is paused, fail closed without failover.
        let (mut map_a_paused, routes_paused, key_a, _key_b, _key_c) =
            two_router_exit_map(true, true, true);
        map_a_paused
            .peers
            .iter_mut()
            .find(|p| p.key == key_a)
            .expect("peer a")
            .paused = true;
        assert!(decide_outside_route(
            Some(&map_a_paused),
            &routes_paused,
            public,
            FlowKind::Tcp(443),
            Some(key_a),
        )
        .is_none());

        // When pinned router is not an approved 0.0.0.0/0 router (or unresolved sentinel), fail closed.
        assert!(
            decide_outside_route(Some(&map), &routes, public, FlowKind::Tcp(443), Some(key_c),)
                .is_none()
        );
        assert!(decide_outside_route(
            Some(&map),
            &routes,
            public,
            FlowKind::Tcp(443),
            Some(UNRESOLVED_PINNED_SENTINEL),
        )
        .is_none());
    }

    #[test]
    fn resolve_pinned_name_persists_resolved_key_before_promoting() {
        let dir = std::env::temp_dir().join(format!(
            "latchet-exit-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (map, _routes, _key_a, key_b, _key_c) = two_router_exit_map(true, true, true);
        let switch =
            ExitSwitch::with_persist_dir(ExitMode::PinnedName(String::from("us-gw")), dir.clone());
        assert_eq!(
            *switch.pinned_watch().borrow(),
            Some(UNRESOLVED_PINNED_SENTINEL)
        );

        switch.resolve_pinned_name_in_view(&View::of(&map));
        assert_eq!(switch.mode(), ExitMode::Pinned(key_b));
        assert_eq!(*switch.pinned_watch().borrow(), Some(key_b));

        let saved = load_preferences(&StateLocation::directory(dir.clone())).expect("load prefs");
        assert!(saved.exit_node);
        assert_eq!(saved.exit_node_peer, Some(key_b));
        assert_eq!(
            saved.exit_node_preference(),
            ExitNodePreference::Pinned(key_b)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_pinned_name_in_view_persists_joined_exit_peer_before_promoting() {
        let dir = std::env::temp_dir().join(format!(
            "latchet-exit-joined-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let (map, _routes, _key_a, key_b, _key_c) = two_router_exit_map(true, true, true);
        let mut joined = latchet_tun::joined::Joined::default();
        joined.exit = Some(map.network.id);
        joined.networks.push(latchet_tun::joined::Further {
            id: map.network.id,
            dir: String::from("2"),
        });
        joined.save(&dir).expect("save joined");

        let switch =
            ExitSwitch::with_persist_dir(ExitMode::PinnedName(String::from("us-gw")), dir.clone());
        assert_eq!(
            *switch.pinned_watch().borrow(),
            Some(UNRESOLVED_PINNED_SENTINEL)
        );

        switch.resolve_pinned_name_in_view(&View::of(&map));
        assert_eq!(switch.mode(), ExitMode::Pinned(key_b));
        assert_eq!(*switch.pinned_watch().borrow(), Some(key_b));

        let reloaded = latchet_tun::joined::Joined::load(&dir).expect("load joined");
        assert_eq!(reloaded.exit, Some(map.network.id));
        assert_eq!(reloaded.exit_peer, Some(key_b));

        let prefs = load_preferences(&StateLocation::directory(dir.clone())).expect("load prefs");
        assert!(!prefs.exit_node);
        assert_eq!(prefs.exit_node_peer, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn exit_switch_notifies_pinned_watch_and_keeps_rules_installed_when_pinned() {
        let key_a = NodeId::from_bytes([0x11; 32]);
        let key_b = NodeId::from_bytes([0x22; 32]);
        let switch = ExitSwitch::new(ExitMode::Off);
        let mut watch = switch.pinned_watch();
        assert_eq!(*watch.borrow(), None);

        switch.set(ExitMode::Pinned(key_a), false).await;
        watch.changed().await.expect("pinned a");
        assert_eq!(*watch.borrow(), Some(key_a));

        switch.set(ExitMode::Pinned(key_b), false).await;
        watch.changed().await.expect("pinned b");
        assert_eq!(*watch.borrow(), Some(key_b));

        switch.set(ExitMode::Auto, false).await;
        watch.changed().await.expect("back to auto");
        assert_eq!(*watch.borrow_and_update(), None);

        // Fail-closed rule retention: when pinned, losing the 0.0.0.0/0 route
        // keeps OS exit rules installed so traffic cannot leak to host default route.
        let recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE)],
            ..Recorder::default()
        };
        let mut exit = ExitNode {
            switch: Arc::new(ExitSwitch::new(ExitMode::Pinned(key_a))),
            rules: with_tool(
                RouteTool::Bsd,
                "utun5",
                0,
                record_path("pinned-fail-closed"),
                &recorder,
            ),
            end_connections: Box::new(|| {}),
        };
        let without_exit = latchet_tun::dns::block_fixture().2;
        exit.apply(&View::of(&without_exit), |_| true, &recorder);
        assert!(
            exit.switch.outcome().installed,
            "pinned exit mode must keep OS exit rules installed to fail closed"
        );
        // Then no other network may carry the public addresses either.
        assert_eq!(exit.switch.exit_use(true), ExitUse::Always);
        assert_eq!(exit.switch.exit_use(false), ExitUse::Off);
        assert_eq!(switch.exit_use(true), ExitUse::Offered);

        // Another network took over, with the same choice of exit node.
        let mut watch = exit.switch.pinned_watch();
        exit.end_open_flows();
        assert!(watch.has_changed().expect("switch"));
        assert_eq!(*watch.borrow_and_update(), Some(key_a));
    }

    #[test]
    fn pinned_exit_follows_held_conditions_while_network_is_away() {
        let key_a = NodeId::from_bytes([0x11; 32]);
        let (map, other) = (exit_map(), latchet_tun::dns::block_fixture().2);
        let away = |claims: latchet_tun::ownership::Claims| {
            let other_id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
            View::of_parts(&[
                (map.network.id, "a.example", None, Some(claims)),
                (other_id, "b.example", Some(&other), None),
            ])
        };
        let offered = latchet_tun::ownership::Claims::from_map(&map, "a.example", true);
        let none = latchet_tun::ownership::Claims {
            exit: false,
            ..offered.clone()
        };

        for (tag, mode) in [
            ("pinned-key", ExitMode::Pinned(key_a)),
            ("pinned-name", ExitMode::PinnedName(String::from("us-gw"))),
        ] {
            let recorder = Recorder {
                lookups: vec![("default", DEFAULT_ROUTE)],
                ..Recorder::default()
            };
            let mut exit = ExitNode {
                switch: Arc::new(ExitSwitch::new(mode)),
                rules: with_tool(
                    RouteTool::Bsd,
                    "utun5",
                    0,
                    record_path(&format!("away-{tag}")),
                    &recorder,
                ),
                end_connections: Box::new(|| {}),
            };

            // While the exit network is away and its control server is not yet
            // reachable, do not install exit rules (so DNS / control can connect).
            exit.apply(&away(offered.clone()), |_| false, &recorder);
            assert!(
                !exit.switch.outcome().installed,
                "{tag}: must not install rules while away and unreachable"
            );

            // Once the control host is reachable, hold traffic fail-closed.
            exit.check(
                &away(offered.clone()),
                |host| host == "a.example",
                &recorder,
            );
            let outcome = exit.switch.outcome();
            assert!(
                outcome.installed && outcome.problem.as_deref() == Some(AWAY),
                "{tag}: must hold traffic once away control host is reachable"
            );

            // A network that withdrew the exit node before it was away changes
            // nothing: the user chose that one, and has not chosen the way outside.
            exit.check(&away(none.clone()), |_| true, &recorder);
            assert!(
                exit.switch.outcome().installed,
                "{tag}: must hold traffic when the away network had withdrawn the exit"
            );

            // Once connected, keep rules installed even if the map has no 0.0.0.0/0 route.
            exit.apply(&View::of(&other), |_| true, &recorder);
            assert!(
                exit.switch.outcome().installed,
                "{tag}: must stay installed fail-closed while exit network is connected"
            );
        }
    }

    const WIN_ROUTES_ETHERNET: &str = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    25   0.0.0.0/0                  15  10.20.2.1
No       Manual    0    0.0.0.0/0                  12  10.20.1.1
No       System    256  10.20.1.0/24               12  Ethernet
No       System    256  100.127.0.0/16             19  latchet0
No       System    256  127.0.0.0/8                 1  Loopback Pseudo-Interface 1
";

    const WIN_INTERFACES_ETHERNET: &str = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
 12          25        1500  connected     Ethernet
 15          35        1500  connected     Wi-Fi
 19           5        1280  connected     latchet0
";

    fn netsh_cmd(args: &str) -> String {
        format!("{} {args}", crate::sys::tun::netsh())
    }

    #[test]
    fn windows_splits_the_default_route_and_binds_transport_to_physical_interface() {
        static BOUND: Mutex<Vec<(Option<String>, Option<String>)>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push((v4.map(str::to_owned), v6.map(str::to_owned)));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-split"),
            record_bind,
            &recorder,
        );
        assert!(take(&recorder).is_empty());

        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(rules.ipv6_installed);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("12")), Some(String::from("12")))]
        );
        let calls = take(&recorder);
        assert_eq!(
            calls,
            [
                netsh_cmd(&format!("interface ipv4 add route prefix=0.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv4 add route prefix=128.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv6 add route prefix=::/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv6 add route prefix=8000::/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
            ]
        );
        assert!(calls.iter().all(|call| call.ends_with("store=active")));
        assert!(!calls.iter().any(|call| call.contains("/32")));

        // Disabling removes IPv6 /1, IPv4 /1, and unbinds the transport last.
        rules.set(false, &recorder);
        assert!(!rules.installed());
        assert!(!rules.ipv6_installed);
        assert_eq!(
            take(&recorder),
            [
                netsh_cmd("interface ipv6 delete route prefix=::/1 interface=latchet0 store=active"),
                netsh_cmd("interface ipv6 delete route prefix=8000::/1 interface=latchet0 store=active"),
                netsh_cmd("interface ipv4 delete route prefix=0.0.0.0/1 interface=latchet0 store=active"),
                netsh_cmd("interface ipv4 delete route prefix=128.0.0.0/1 interface=latchet0 store=active"),
            ]
        );
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(None, None)]
        );
    }

    #[test]
    fn windows_picks_default_route_by_route_plus_interface_metric() {
        static BOUND: Mutex<Vec<(Option<String>, Option<String>)>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push((v4.map(str::to_owned), v6.map(str::to_owned)));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        // Interface 12 has lower route metric (0 vs 10) but higher interface
        // metric (50 vs 5), so Windows prefers interface 15 (10 + 5 = 15 < 50).
        let routes = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  12  10.20.1.1
No       Manual    10   0.0.0.0/0                  15  10.20.2.1
No       System    256  100.127.0.0/16             19  latchet0
";
        let interfaces = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
 12          50        1500  connected     Wi-Fi
 15           5        1500  connected     Ethernet
 19           5        1280  connected     latchet0
";
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(routes)),
            netsh_interfaces: Mutex::new(String::from(interfaces)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-metric"),
            record_bind,
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("15")), Some(String::from("15")))]
        );
    }

    #[test]
    fn windows_follows_network_change_without_removing_half_routes() {
        static BOUND: Mutex<Vec<(Option<String>, Option<String>)>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push((v4.map(str::to_owned), v6.map(str::to_owned)));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut exit = ExitNode {
            switch: Arc::new(ExitSwitch::new(ExitMode::Auto)),
            rules: ExitRules::with_tool(
                RouteTool::Netsh,
                "latchet0",
                0,
                record_path("win-roam"),
                record_bind,
                &recorder,
            ),
            end_connections: Box::new(|| {}),
        };
        let view = View::of(&exit_map());
        exit.apply(&view, |_| true, &recorder);
        assert!(exit.rules.installed());
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("12")), Some(String::from("12")))]
        );

        let mut active_table = String::from(WIN_ROUTES_ETHERNET);
        active_table.push_str(
            "No       Manual    5    0.0.0.0/1                  19  latchet0\n\
             No       Manual    5    128.0.0.0/1                19  latchet0\n",
        );
        *recorder.netsh_routes.lock().expect("lock") = active_table;
        *recorder.netsh_routes6.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    5    ::/1                       19  latchet0
No       Manual    5    8000::/1                   19  latchet0
",
        );
        take(&recorder);

        // Unchanged network does not touch routes.
        exit.check(&view, |_| true, &recorder);
        assert!(take(&recorder).is_empty(), "nothing moved");
        BOUND.lock().expect("lock").clear();

        // Roam to Wi-Fi on interface 15: the two /1 routes stay in place and
        // only the socket binding moves to interface 15.
        *recorder.netsh_routes.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  15  198.51.100.1
No       System    256  100.127.0.0/16             19  latchet0
No       Manual    5    0.0.0.0/1                  19  latchet0
No       Manual    5    128.0.0.0/1                19  latchet0
",
        );
        exit.check(&view, |_| true, &recorder);
        assert!(exit.rules.installed());
        assert!(
            take(&recorder).is_empty(),
            "half routes must stay in place when the physical network changes"
        );
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("15")), Some(String::from("15")))]
        );

        // If another program removes one IPv4 half route, only that half is restored.
        *recorder.netsh_routes.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  15  198.51.100.1
No       System    256  100.127.0.0/16             19  latchet0
No       Manual    5    0.0.0.0/1                  19  latchet0
",
        );
        exit.check(&view, |_| true, &recorder);
        assert_eq!(
            take(&recorder),
            [netsh_cmd(&format!(
                "interface ipv4 add route prefix=128.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active"
            ))]
        );

        // Restore IPv4 table, then remove one IPv6 half route: only that IPv6 half is restored.
        *recorder.netsh_routes.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  15  198.51.100.1
No       System    256  100.127.0.0/16             19  latchet0
No       Manual    5    0.0.0.0/1                  19  latchet0
No       Manual    5    128.0.0.0/1                19  latchet0
",
        );
        *recorder.netsh_routes6.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    5    ::/1                       19  latchet0
",
        );
        exit.check(&view, |_| true, &recorder);
        assert_eq!(
            take(&recorder),
            [netsh_cmd(&format!(
                "interface ipv6 add route prefix=8000::/1 interface=latchet0 metric={ROUTE_METRIC} store=active"
            ))]
        );

        // After IPv6 is withdrawn from the device, missing IPv6 halves are not restored.
        exit.withdraw_ipv6(&recorder);
        take(&recorder);
        exit.check(&view, |_| true, &recorder);
        assert!(take(&recorder).is_empty());
    }

    #[test]
    fn windows_does_not_use_the_exit_node_when_the_transport_cannot_be_bound() {
        static BOUND: Mutex<Option<String>> = Mutex::new(None);
        fn bind_ipv4_only(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            *BOUND.lock().expect("lock") = v4.map(str::to_owned);
            v6.map_or(Ok(()), |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "cannot bind",
                ))
            })
        }
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-bind-fail"),
            bind_ipv4_only,
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        assert!(rules.problem.expect("reason").contains("12"));
        // Without the exit node the transport follows the routing table again.
        assert_eq!(*BOUND.lock().expect("lock"), None);
    }

    #[test]
    fn windows_refuses_when_another_vpn_holds_a_half_route() {
        let mut with_vpn = String::from(WIN_ROUTES_ETHERNET);
        with_vpn.push_str("No       Manual    5    128.0.0.0/1                22  OtherVPN\n");
        let recorder = Recorder {
            netsh_routes: Mutex::new(with_vpn),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-conflict"),
            |_, _| Ok(()),
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        let problem = rules.problem.clone().expect("conflict reason");
        assert!(problem.contains("OtherVPN"), "{problem}");
        assert!(problem.contains("128.0.0.0/1"), "{problem}");

        // Once the other VPN clears its half route, activation succeeds.
        *recorder.netsh_routes.lock().expect("lock") = String::from(WIN_ROUTES_ETHERNET);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert_eq!(rules.problem, None);
    }

    #[test]
    fn windows_without_a_default_route_installs_nothing() {
        let no_default = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       System    256  10.20.1.0/24               12  Ethernet
No       System    256  100.127.0.0/16             19  latchet0
";
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(no_default)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-nodefault"),
            |_, _| Ok(()),
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        assert!(rules.problem.is_some());
    }

    #[test]
    fn windows_a_failed_half_leaves_nothing_behind() {
        static BOUND: Mutex<Vec<(Option<String>, Option<String>)>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push((v4.map(str::to_owned), v6.map(str::to_owned)));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        let recorder = Recorder {
            fail_on: Some("prefix=128.0.0.0/1"),
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-halffail"),
            record_bind,
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(!rules.installed());
        let calls = take(&recorder);
        assert_eq!(
            &calls[2..],
            [
                netsh_cmd("interface ipv4 delete route prefix=0.0.0.0/1 interface=latchet0 store=active"),
                netsh_cmd("interface ipv4 delete route prefix=128.0.0.0/1 interface=latchet0 store=active"),
            ]
        );
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [
                (Some(String::from("12")), Some(String::from("12"))),
                (None, None)
            ]
        );
        assert!(rules.problem.expect("reason").contains("128.0.0.0/1"));
    }

    #[test]
    fn windows_ipv6_disabled_or_failed_keeps_ipv4_exit_active() {
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-no-v6"),
            |_, _| Ok(()),
            &recorder,
        )
        .with_ipv6(false);
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        let calls = take(&recorder);
        assert!(!calls.iter().any(|call| call.contains("ipv6")));

        // Partial IPv6 install failure rolls back ::/1 and keeps IPv4 exit active.
        let fail_v6 = Recorder {
            fail_on: Some("prefix=8000::/1"),
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules_v6 = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-fail-v6"),
            |_, _| Ok(()),
            &fail_v6,
        )
        .with_ipv6(true);
        rules_v6.set(true, &fail_v6);
        assert!(rules_v6.installed());
        assert!(!rules_v6.ipv6_installed);
        assert_eq!(rules_v6.problem, None);
        let calls = take(&fail_v6);
        assert!(calls.contains(&netsh_cmd(
            "interface ipv6 delete route prefix=::/1 interface=latchet0 store=active"
        )));
    }

    #[test]
    fn windows_skips_ipv6_halves_when_another_vpn_holds_one_on_dual_stack() {
        let routes6 = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    1    ::/0                       15  fe80::1
No       Manual    5    8000::/1                   22  OtherVPN
";
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            netsh_routes6: Mutex::new(String::from(routes6)),
            netsh_interfaces6: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-v6-conflict"),
            |_, _| Ok(()),
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(!rules.ipv6_installed);
        assert_eq!(rules.problem, None);
        let calls = take(&recorder);
        assert_eq!(
            calls,
            [
                netsh_cmd(&format!("interface ipv4 add route prefix=0.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv4 add route prefix=128.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
            ]
        );
    }

    #[test]
    fn windows_ipv6_only_activates_and_aborts_on_ipv6_conflict() {
        static BOUND: Mutex<Vec<(Option<String>, Option<String>)>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push((v4.map(str::to_owned), v6.map(str::to_owned)));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        let no_v4_default = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       System    256  100.127.0.0/16             19  latchet0
";
        let v6_default = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    10   ::/0                       12  fe80::1
No       Manual    5    ::/0                       15  fe80::2
";
        let v6_interfaces = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
 12          50        1500  connected     Wi-Fi
 15           5        1500  connected     Ethernet
 19           5        1280  connected     latchet0
";
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(no_v4_default)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            netsh_routes6: Mutex::new(String::from(v6_default)),
            netsh_interfaces6: Mutex::new(String::from(v6_interfaces)),
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-v6-only"),
            record_bind,
            &recorder,
        );
        rules.set(true, &recorder);
        assert!(rules.installed());
        assert!(rules.ipv6_installed);
        assert_eq!(rules.problem, None);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("15")), Some(String::from("15")))]
        );
        assert_eq!(
            take(&recorder),
            [
                netsh_cmd(&format!("interface ipv4 add route prefix=0.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv4 add route prefix=128.0.0.0/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv6 add route prefix=::/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
                netsh_cmd(&format!("interface ipv6 add route prefix=8000::/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
            ]
        );

        // Without IPv6 on the device, all of the traffic would stay outside.
        let mut uncovered = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-v6-only-uncovered"),
            |_, _| Ok(()),
            &recorder,
        )
        .with_ipv6(false);
        uncovered.set(true, &recorder);
        assert!(!uncovered.installed());
        assert!(uncovered.problem.is_some());

        // On an IPv6-only host where another VPN holds ::/1, activation aborts,
        // unbinds transport sockets, and records the conflict in self.problem.
        let mut v6_conflict = String::from(v6_default);
        v6_conflict.push_str("No       Manual    5    ::/1                       22  OtherVPN\n");
        let conflict_recorder = Recorder {
            netsh_routes: Mutex::new(String::from(no_v4_default)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            netsh_routes6: Mutex::new(v6_conflict),
            netsh_interfaces6: Mutex::new(String::from(v6_interfaces)),
            ..Recorder::default()
        };
        let mut conflict_rules = ExitRules::with_tool(
            RouteTool::Netsh,
            "latchet0",
            0,
            record_path("win-v6-only-conflict"),
            record_bind,
            &conflict_recorder,
        );
        conflict_rules.set(true, &conflict_recorder);
        assert!(!conflict_rules.installed());
        assert!(!conflict_rules.ipv6_installed);
        let problem = conflict_rules.problem.clone().expect("conflict problem");
        assert!(problem.contains("OtherVPN"), "{problem}");
        assert!(problem.contains("::/1"), "{problem}");
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [
                (Some(String::from("15")), Some(String::from("15"))),
                (None, None)
            ]
        );
        let calls = take(&conflict_recorder);
        assert!(!calls.iter().any(|call| call.contains("ipv6 add")));
        assert!(calls.contains(&netsh_cmd(
            "interface ipv4 delete route prefix=0.0.0.0/1 interface=latchet0 store=active"
        )));
        assert!(calls.contains(&netsh_cmd(
            "interface ipv4 delete route prefix=128.0.0.0/1 interface=latchet0 store=active"
        )));
    }

    #[test]
    fn windows_dual_stack_binds_separate_underlays_and_roams_independently() {
        static BOUND: Mutex<Vec<(Option<String>, Option<String>)>> = Mutex::new(Vec::new());
        fn record_bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            BOUND
                .lock()
                .expect("lock")
                .push((v4.map(str::to_owned), v6.map(str::to_owned)));
            Ok(())
        }
        BOUND.lock().expect("lock").clear();

        // IPv4 prefers interface 12 (0 + 25 < 25 + 35), while IPv6 prefers
        // interface 15 (10 + 5 = 15 < 0 + 50).
        let routes6 = "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    ::/0                       12  fe80::1
No       Manual    10   ::/0                       15  fe80::2
";
        let interfaces6 = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
 12          50        1500  connected     Ethernet
 15           5        1500  connected     Wi-Fi
 19           5        1280  connected     latchet0
";
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            netsh_routes6: Mutex::new(String::from(routes6)),
            netsh_interfaces6: Mutex::new(String::from(interfaces6)),
            ..Recorder::default()
        };
        let mut exit = ExitNode {
            switch: Arc::new(ExitSwitch::new(ExitMode::Auto)),
            rules: ExitRules::with_tool(
                RouteTool::Netsh,
                "latchet0",
                0,
                record_path("win-dual-split"),
                record_bind,
                &recorder,
            ),
            end_connections: Box::new(|| {}),
        };
        let view = View::of(&exit_map());
        exit.apply(&view, |_| true, &recorder);
        assert!(exit.rules.installed());
        assert!(exit.rules.ipv6_installed);
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("12")), Some(String::from("15")))]
        );

        let mut active_v4 = String::from(WIN_ROUTES_ETHERNET);
        active_v4.push_str(
            "No       Manual    5    0.0.0.0/1                  19  latchet0\n\
             No       Manual    5    128.0.0.0/1                19  latchet0\n",
        );
        *recorder.netsh_routes.lock().expect("lock") = active_v4;
        *recorder.netsh_routes6.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    ::/0                       12  fe80::1
No       Manual    10   ::/0                       15  fe80::2
No       Manual    5    ::/1                       19  latchet0
No       Manual    5    8000::/1                   19  latchet0
",
        );
        take(&recorder);

        // IPv6 roams to interface 20 while IPv4 stays on interface 12.
        *recorder.netsh_routes6.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    ::/0                       20  fe80::3
No       Manual    5    ::/1                       19  latchet0
No       Manual    5    8000::/1                   19  latchet0
",
        );
        exit.check(&view, |_| true, &recorder);
        assert!(take(&recorder).is_empty());
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("12")), Some(String::from("20")))]
        );

        // IPv4 roams to interface 15 while IPv6 stays on interface 20.
        *recorder.netsh_routes.lock().expect("lock") = String::from(
            "\
Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name
-------  --------  ---  ------------------------  ---  ------------------------
No       Manual    0    0.0.0.0/0                  15  198.51.100.1
No       System    256  100.127.0.0/16             19  latchet0
No       Manual    5    0.0.0.0/1                  19  latchet0
No       Manual    5    128.0.0.0/1                19  latchet0
",
        );
        exit.check(&view, |_| true, &recorder);
        assert!(take(&recorder).is_empty());
        assert_eq!(
            std::mem::take(&mut *BOUND.lock().expect("lock")),
            [(Some(String::from("15")), Some(String::from("20")))]
        );
    }

    /// What `netsh` prints once the exit routing is in place.
    const WIN_HALVES: &str = "\
No       Manual    5    0.0.0.0/1                  19  latchet0
No       Manual    5    128.0.0.0/1                19  latchet0
";
    const WIN_HALVES6: &str = "\
No       Manual    5    ::/1                       19  latchet0
No       Manual    5    8000::/1                   19  latchet0
";

    fn win_exit(tag: &str, bind: Bind, recorder: &Recorder) -> ExitNode {
        ExitNode {
            switch: Arc::new(ExitSwitch::new(ExitMode::Auto)),
            rules: ExitRules::with_tool(
                RouteTool::Netsh,
                "latchet0",
                0,
                record_path(tag),
                bind,
                recorder,
            ),
            end_connections: Box::new(|| {}),
        }
    }

    /// Unplugged from a dock with both families, a laptop goes on over Wi-Fi
    /// with IPv4 alone. IPv6 stays bound too, or the daemon's own packets would
    /// enter the tunnel.
    #[test]
    fn windows_leaves_an_unplugged_adapter_for_one_with_ipv4_alone() {
        static BOUND: Mutex<(Option<String>, Option<String>)> = Mutex::new((None, None));
        fn bind(v4: Option<&str>, v6: Option<&str>) -> std::io::Result<()> {
            *BOUND.lock().expect("lock") = (v4.map(str::to_owned), v6.map(str::to_owned));
            Ok(())
        }
        let both = |idx: &str| (Some(idx.to_owned()), Some(idx.to_owned()));
        let wifi = format!("No Manual 0 0.0.0.0/0 15 198.51.100.1\n{WIN_HALVES}");
        let dock6 = "No Manual 0 ::/0 12 fe80::1\n";
        let mut recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            netsh_routes6: Mutex::new(String::from(dock6)),
            ..Recorder::default()
        };
        let mut exit = win_exit("win-undock", bind, &recorder);
        let view = View::of(&exit_map());
        exit.apply(&view, |_| true, &recorder);
        assert!(exit.rules.installed());
        assert_eq!(*BOUND.lock().expect("lock"), both("12"));

        *recorder.netsh_routes.lock().expect("lock") = wifi.clone();
        *recorder.netsh_routes6.lock().expect("lock") = String::from(WIN_HALVES6);
        exit.check(&view, |_| true, &recorder);
        assert_eq!(*BOUND.lock().expect("lock"), both("15"));

        // Back in the dock for IPv6 alone, each family has its own way.
        *recorder.netsh_routes6.lock().expect("lock") = format!("{dock6}{WIN_HALVES6}");
        exit.check(&view, |_| true, &recorder);
        let split = (Some(String::from("15")), Some(String::from("12")));
        assert_eq!(*BOUND.lock().expect("lock"), split);

        // A table that cannot be read says nothing about a default route.
        recorder.fail_on = Some("ipv6 show route");
        exit.check(&view, |_| true, &recorder);
        assert_eq!(*BOUND.lock().expect("lock"), split);
        recorder.fail_on = Some("ipv4 show route");
        *recorder.netsh_routes6.lock().expect("lock") = String::from(WIN_HALVES6);
        exit.check(&view, |_| true, &recorder);
        assert_eq!(*BOUND.lock().expect("lock"), split);

        // A host without IPv6 never has that table; IPv4 moves nevertheless.
        recorder.fail_on = Some("ipv6 show route");
        *recorder.netsh_routes.lock().expect("lock") = wifi.replace(" 15 ", " 16 ");
        exit.check(&view, |_| true, &recorder);
        assert_eq!(*BOUND.lock().expect("lock"), both("16"));
        exit.check(&view, |_| true, &recorder);
        assert_eq!(*BOUND.lock().expect("lock"), both("16"));
        assert!(exit.rules.installed());
    }

    /// Network cards whose settings a test changes.
    #[derive(Clone, Default)]
    struct TestCards(Arc<Mutex<HashMap<(u32, bool), CardState>>>);

    impl TestCards {
        fn put(&self, index: u32, ipv6: bool, change: impl FnOnce(&mut CardState)) {
            let mut cards = self.0.lock().expect("lock");
            change(cards.entry((index, ipv6)).or_insert_with(|| CardState {
                name: format!("Card {index}"),
                connected: true,
                forwards: false,
                weak_send: false,
            }));
        }

        fn weak(&self, index: u32, ipv6: bool) -> bool {
            self.state(index, ipv6).is_some_and(|card| card.weak_send)
        }
    }

    impl Cards for TestCards {
        fn state(&self, index: u32, ipv6: bool) -> Option<CardState> {
            self.0.lock().expect("lock").get(&(index, ipv6)).cloned()
        }

        fn set_weak_send(&self, index: u32, ipv6: bool, on: bool) -> std::io::Result<()> {
            self.put(index, ipv6, |card| card.weak_send = on);
            Ok(())
        }
    }

    /// Windows lists the default route of a card without a cable, and its
    /// metric can be the best one.
    #[test]
    fn windows_leaves_out_cards_that_are_not_connected() {
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let cards = TestCards::default();
        cards.put(12, false, |card| card.connected = false);
        let mut exit = win_exit("win-unplugged", |_, _| Ok(()), &recorder);
        exit.rules.cards = Box::new(cards);
        exit.apply(&View::of(&exit_map()), |_| true, &recorder);
        assert!(exit.rules.installed());
        assert_eq!(exit.rules.split.interface, "15");
    }

    /// With weak host sends on, Windows ignores which card the transport is
    /// bound to. The setting comes back once the exit node is off.
    #[test]
    fn windows_switches_weak_host_sends_off_while_the_exit_node_is_used() {
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            netsh_routes6: Mutex::new(String::from("No Manual 0 ::/0 12 fe80::1\n")),
            ..Recorder::default()
        };
        let cards = TestCards::default();
        for ipv6 in [false, true] {
            cards.put(12, ipv6, |card| card.weak_send = true);
        }
        cards.put(15, false, |card| card.weak_send = true);
        let mut exit = win_exit("win-weak", |_, _| Ok(()), &recorder);
        exit.rules.cards = Box::new(cards.clone());
        let view = View::of(&exit_map());
        exit.apply(&view, |_| true, &recorder);
        assert!(exit.rules.installed());
        assert!(!cards.weak(12, false) && !cards.weak(12, true));
        assert!(cards.weak(15, false), "an unused card keeps its setting");

        // Another program switches it on again.
        *recorder.netsh_routes.lock().expect("lock") = format!("{WIN_ROUTES_ETHERNET}{WIN_HALVES}");
        cards.put(12, false, |card| card.weak_send = true);
        exit.check(&view, |_| true, &recorder);
        assert!(!cards.weak(12, false));

        exit.stop(&recorder);
        assert!(cards.weak(12, false) && cards.weak(12, true));
    }

    /// Internet sharing would stop without forwarding, so the exit node is
    /// not used on such a card, and the status names the card.
    #[test]
    fn windows_does_not_use_the_exit_node_through_a_card_that_forwards() {
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let cards = TestCards::default();
        cards.put(12, false, |card| {
            card.forwards = true;
            card.weak_send = true;
        });
        let mut exit = win_exit("win-forward", |_, _| Ok(()), &recorder);
        exit.rules.cards = Box::new(cards.clone());
        let view = View::of(&exit_map());
        exit.apply(&view, |_| true, &recorder);
        let outcome = exit.switch.outcome();
        assert!(!outcome.installed);
        assert!(outcome.problem.is_some_and(|text| text.contains("Card 12")));
        assert!(cards.weak(12, false), "nothing was changed");
        assert!(!take(&recorder)
            .iter()
            .any(|call| call.contains("add route")));

        // It is used by itself once the sharing ended.
        cards.put(12, false, |card| card.forwards = false);
        exit.check(&view, |_| true, &recorder);
        let outcome = exit.switch.outcome();
        assert!(outcome.installed && outcome.problem.is_none());

        // Sharing started later: the traffic stays, and the status says why
        // nothing gets out.
        *recorder.netsh_routes.lock().expect("lock") = format!("{WIN_ROUTES_ETHERNET}{WIN_HALVES}");
        cards.put(12, false, |card| card.forwards = true);
        exit.check(&view, |_| true, &recorder);
        let outcome = exit.switch.outcome();
        assert!(outcome.installed && outcome.problem.is_some());
        cards.put(12, false, |card| card.forwards = false);
        exit.check(&view, |_| true, &recorder);
        assert_eq!(exit.switch.outcome().problem, None);
    }

    /// A family without a default route is sent through the other one's card,
    /// so Windows must follow that binding as well.
    #[test]
    fn windows_checks_the_card_a_family_without_a_default_route_is_bound_to() {
        let recorder = Recorder {
            netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
            netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
            ..Recorder::default()
        };
        let cards = TestCards::default();
        cards.put(12, false, |_| {});
        cards.put(12, true, |card| card.forwards = true);
        let mut exit = win_exit("win-bound-other", |_, _| Ok(()), &recorder);
        exit.rules.cards = Box::new(cards.clone());
        let view = View::of(&exit_map());
        exit.apply(&view, |_| true, &recorder);
        assert!(!exit.rules.installed());

        cards.put(12, true, |card| {
            card.forwards = false;
            card.weak_send = true;
        });
        exit.check(&view, |_| true, &recorder);
        assert!(exit.rules.installed());
        assert!(!cards.weak(12, true));

        *recorder.netsh_routes.lock().expect("lock") = format!("{WIN_ROUTES_ETHERNET}{WIN_HALVES}");
        cards.put(12, true, |card| card.weak_send = true);
        exit.check(&view, |_| true, &recorder);
        assert!(!cards.weak(12, true));

        // The default route moves, and with it the family that has none.
        *recorder.netsh_routes.lock().expect("lock") =
            format!("No Manual 0 0.0.0.0/0 15 198.51.100.1\n{WIN_HALVES}");
        cards.put(15, true, |card| card.weak_send = true);
        exit.check(&view, |_| true, &recorder);
        assert!(!cards.weak(15, true));

        exit.stop(&recorder);
        assert!(cards.weak(12, true) && cards.weak(15, true));
        assert!(!cards.weak(12, false), "it was off before");
    }

    /// What keeps the IPv6 halves away when the exit node starts can end later.
    #[test]
    fn windows_installs_the_ipv6_halves_once_nothing_is_in_their_way() {
        static BINDS: Mutex<bool> = Mutex::new(true);
        fn bind(_: Option<&str>, _: Option<&str>) -> std::io::Result<()> {
            if *BINDS.lock().expect("lock") {
                Ok(())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            }
        }
        let default6 = "No Manual 0 ::/0 12 fe80::1\n";
        let taken = format!("{default6}No Manual 5 ::/1 22 OtherVPN\n");
        let halves6 = [
            netsh_cmd(&format!("interface ipv6 add route prefix=::/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
            netsh_cmd(&format!("interface ipv6 add route prefix=8000::/1 interface=latchet0 metric={ROUTE_METRIC} store=active")),
        ];
        for (tag, fail_on, routes6) in [
            ("win-v6-taken", None, taken.as_str()),
            ("win-v6-unreadable", Some("ipv6 show route"), default6),
        ] {
            let mut recorder = Recorder {
                fail_on,
                netsh_routes: Mutex::new(String::from(WIN_ROUTES_ETHERNET)),
                netsh_interfaces: Mutex::new(String::from(WIN_INTERFACES_ETHERNET)),
                netsh_routes6: Mutex::new(String::from(routes6)),
                ..Recorder::default()
            };
            let mut exit = win_exit(tag, bind, &recorder);
            let view = View::of(&exit_map());
            exit.apply(&view, |_| true, &recorder);
            assert!(exit.rules.installed(), "{tag}");
            assert!(!exit.rules.ipv6_installed, "{tag}");
            *recorder.netsh_routes.lock().expect("lock") =
                format!("{WIN_ROUTES_ETHERNET}{WIN_HALVES}");
            take(&recorder);

            exit.check(&view, |_| true, &recorder);
            assert!(take(&recorder).is_empty(), "{tag}: still in the way");

            recorder.fail_on = None;
            *recorder.netsh_routes6.lock().expect("lock") = String::from(default6);
            *BINDS.lock().expect("lock") = false;
            exit.check(&view, |_| true, &recorder);
            assert!(take(&recorder).is_empty(), "{tag}: the daemon is not bound");

            *BINDS.lock().expect("lock") = true;
            exit.check(&view, |_| true, &recorder);
            assert!(exit.rules.ipv6_installed, "{tag}");
            assert_eq!(take(&recorder), halves6, "{tag}");
        }
    }

    /// Without the IPv4 table, another VPN in it would go unnoticed.
    #[test]
    fn windows_installs_nothing_while_the_ipv4_table_cannot_be_read() {
        let recorder = Recorder {
            fail_on: Some("ipv4 show route"),
            netsh_routes6: Mutex::new(String::from("No Manual 0 ::/0 12 fe80::1\n")),
            ..Recorder::default()
        };
        let mut exit = win_exit("win-v4-unreadable", |_, _| Ok(()), &recorder);
        exit.rules.set(true, &recorder);
        assert!(!exit.rules.installed());
        assert!(exit.rules.problem.is_some());
        assert!(take(&recorder).is_empty());
    }
}
