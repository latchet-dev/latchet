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
//!    0`): the LAN, other VPNs and every other specific route keep their path;
//! 2. packets from an address this machine has on the interface of its default
//!    route use the main table: replies to connections from outside and the
//!    connections that were open before;
//! 3. every other packet without the daemon's socket mark goes to a table whose
//!    only route is the default route into the TUN device.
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
//! (the LAN, other VPNs) still wins. The addresses the daemon's own transport
//! talks to (control plane, relays, peers' public endpoints) would then be
//! routed into the device as well, so each one the default route carried gets a
//! host route through the original gateway first. Those host routes outlive a
//! crash of the daemon (the `/1` routes go with the device), so they are
//! recorded in a file and the next start removes what the record lists.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteTarget;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::sys::host_net::{parse_netstat_routes, BsdRoute};
use crate::tun::{CommandOutput, CommandRunner, RouteTool};

/// The routing table that holds the default route into the TUN device.
pub const EXIT_TABLE: u32 = super::EXIT_MARK;
/// Preference of the rule that lets the main table's specific routes win.
pub const PREF_SPECIFIC: u32 = 32700;
/// Preference of the IPv6 link-local bypass rule (`fe80::/10`).
pub const PREF_LINK_LOCAL: u32 = 32701;
/// Preference of the rules that keep the machine's own addresses reachable.
pub const PREF_SOURCE: u32 = 32705;
/// Most addresses with such a rule: the kernel walks the rules one by one.
pub const MAX_SOURCES: usize = 64;
/// Preference of the rule that sends unmarked traffic to [EXIT_TABLE].
pub const PREF_TUNNEL: u32 = 32710;
/// Public IPv6 unicast range blocked while exit-node mode is active so
/// traffic cannot bypass the IPv4 exit tunnel.
pub const PUBLIC_IPV6: &str = "2000::/3";
/// Latchet's IPv6 overlay range, explicitly excluded from the IPv6 block.
pub const OVERLAY_IPV6: &str = "fd00::/8";
/// IPv6 link-local range, explicitly excluded so neighbor discovery keeps working.
pub const LINK_LOCAL_IPV6: &str = "fe80::/10";
/// Where macOS records the host routes and IPv6 block route that keep the
/// transport out of the device. `/var/run` is emptied at boot, exactly when
/// the routes are gone too.
pub const BYPASS_RECORD: &str = "/var/run/latchet-exit-routes";
/// Where opt-in strict `exit-dns` records the previous resolver state for
/// crash recovery.
pub const EXIT_DNS_RECORD: &str = "/var/run/latchet-exit-dns";
/// Marker written into `/etc/resolv.conf` when opt-in `exit-dns` manages it.
const EXIT_DNS_MARKER: &str = "# latchet-exit-dns: managed while exit-node is active, do not edit";
/// Most transport addresses kept out of the device; the rest of a very large
/// map reaches its peers through a relay.
pub const MAX_BYPASS: usize = 64;
/// The two halves of the address space that together replace the default route.
const HALVES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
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

/// Desired exit-node state shared between `latchet set`, `latchet status` and
/// the bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ExitConfig {
    wanted: bool,
    dns: Option<Ipv4Addr>,
}

/// Whether this machine wants its traffic to go through an exit node, shared
/// by `latchet set`, `latchet status` and the bridge, which does the routing.
#[derive(Debug)]
pub struct ExitSwitch {
    config: watch::Sender<ExitConfig>,
    outcome: watch::Sender<ExitOutcome>,
}

/// What the bridge last did about the exit node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitOutcome {
    /// The setting the bridge acted on.
    pub wanted: bool,
    /// The `exit-dns` setting the bridge acted on.
    pub dns: Option<Ipv4Addr>,
    /// The routing is in place.
    pub installed: bool,
    /// Public IPv4 DNS server currently enforced by `exit-dns`, when active.
    pub dns_active: Option<Ipv4Addr>,
    /// Why it is not, when an exit route is offered.
    pub problem: Option<String>,
}

impl ExitSwitch {
    /// A switch in the position the node starts with.
    pub fn new(wanted: bool, dns: Option<Ipv4Addr>) -> Self {
        Self {
            config: watch::Sender::new(ExitConfig { wanted, dns }),
            outcome: watch::Sender::default(),
        }
    }

    /// The position of the switch.
    pub fn wanted(&self) -> bool {
        self.config.borrow().wanted
    }

    /// The configured strict exit DNS server, when set.
    pub fn dns(&self) -> Option<Ipv4Addr> {
        self.config.borrow().dns
    }

    /// Moves the switch and, with a running bridge, waits until it acted.
    pub async fn set(&self, wanted: bool, bridge_runs: bool) {
        self.config.send_modify(|cfg| cfg.wanted = wanted);
        if bridge_runs {
            let mut outcome = self.outcome.subscribe();
            let acted = outcome.wait_for(|outcome| outcome.wanted == wanted);
            let _ = tokio::time::timeout(SWITCH_WAIT, acted).await;
        }
    }

    /// Updates the opt-in strict exit DNS server and, with a running bridge,
    /// waits until it acted.
    pub async fn set_dns(&self, dns: Option<Ipv4Addr>, bridge_runs: bool) {
        self.config.send_modify(|cfg| cfg.dns = dns);
        if bridge_runs {
            let mut outcome = self.outcome.subscribe();
            let acted = outcome.wait_for(|outcome| outcome.dns == dns);
            let _ = tokio::time::timeout(SWITCH_WAIT, acted).await;
        }
    }

    /// What the bridge last did.
    pub fn outcome(&self) -> ExitOutcome {
        self.outcome.borrow().clone()
    }
}

/// Wakes a bridge when the switch moved or the exit routing is due for a look.
pub struct ExitClock {
    config: watch::Receiver<ExitConfig>,
    every: tokio::time::Interval,
}

impl ExitClock {
    /// Waits for the next wake-up. Cancelling it loses none.
    pub async fn due(&mut self) {
        tokio::select! {
            Ok(()) = self.config.changed() => {}
            _ = self.every.tick() => {}
        }
    }
}

/// The exit node side of one bridge: follows the switch, the network map and
/// the host's network.
pub struct ExitNode {
    switch: Arc<ExitSwitch>,
    rules: ExitRules,
    dns: ExitDnsOverride,
}

impl ExitNode {
    /// Attaches the bridge of `device` to the switch and removes what a
    /// crashed run left behind.
    pub fn new(switch: Arc<ExitSwitch>, device: &str, runner: &dyn CommandRunner) -> Self {
        let mark = latchet_core::egress::bypass_mark().unwrap_or(super::EXIT_MARK);
        let rules = ExitRules::new(device, mark, runner);
        let mut dns = ExitDnsOverride::new(
            crate::sys::tun::ROUTE_TOOL,
            device,
            PathBuf::from(crate::tun::RESOLV_PATH),
            PathBuf::from(EXIT_DNS_RECORD),
        );
        if rules.held_elsewhere(runner).is_none() {
            dns.recover(runner);
        }
        Self { switch, rules, dns }
    }

    /// The clock that says when to call [ExitNode::check].
    pub fn clock(&self) -> ExitClock {
        let start = tokio::time::Instant::now() + CHECK_PERIOD;
        let mut every = tokio::time::interval_at(start, CHECK_PERIOD);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ExitClock {
            config: self.switch.config.subscribe(),
            every,
        }
    }

    /// Acts between network maps: on a moved switch, on routing that could not
    /// be installed before or that another program removed, on a new default
    /// gateway and on a new address of the control server.
    pub fn check(
        &mut self,
        map: &Netmap,
        transport: impl Fn() -> Vec<Ipv4Addr>,
        runner: &dyn CommandRunner,
    ) {
        let wanted = self.switch.wanted();
        let dns = self.switch.dns();
        let last = self.switch.outcome();
        let settled = wanted == last.wanted && dns == last.dns;
        let due = wanted
            && if self.rules.installed() {
                self.rules.moved(runner) || self.rules.stale(&transport(), runner)
            } else {
                offered(map)
            };
        if !settled || due {
            self.apply(map, transport, runner);
        } else {
            self.rules.follow_addresses(runner);
        }
    }

    /// Brings the routing in line with the switch and the network map.
    /// `transport` finds the addresses the daemon itself talks to.
    pub fn apply(
        &mut self,
        map: &Netmap,
        transport: impl Fn() -> Vec<Ipv4Addr>,
        runner: &dyn CommandRunner,
    ) {
        let wanted = self.switch.wanted();
        let dns = self.switch.dns();
        let active = wanted && offered(map);
        // Unmarked, the daemon's own packets would enter the tunnel they carry.
        let needs_mark = self.rules.tool == RouteTool::Ip;
        if active && needs_mark && latchet_core::egress::bypass_mark().is_none() {
            self.dns.remove(runner);
            self.report(wanted, dns, Some(String::from(MARK_REFUSED)));
            return;
        }
        let mut outside = Vec::new();
        if active {
            // The routing goes first: a name lookup through a tunnel that lost
            // its own path would not come back.
            if self.rules.moved(runner) {
                outside = self.rules.withdraw(runner);
            }
            outside.extend(transport());
        }
        self.rules.set(active, &outside, runner);
        if self.rules.installed() {
            if let Some(server) = dns {
                self.dns.apply(server, runner);
            } else {
                self.dns.remove(runner);
            }
        } else {
            self.dns.remove(runner);
        }
        self.report(wanted, dns, self.rules.problem.clone());
    }

    /// Restores the machine's own routing when the bridge stops.
    pub fn stop(&mut self, runner: &dyn CommandRunner) {
        self.dns.remove(runner);
        self.rules.set(false, &[], runner);
        self.report(self.switch.wanted(), self.switch.dns(), None);
    }

    fn report(&self, wanted: bool, dns: Option<Ipv4Addr>, problem: Option<String>) {
        self.switch.outcome.send_replace(ExitOutcome {
            wanted,
            dns,
            installed: self.rules.installed(),
            dns_active: self.dns.active(),
            problem,
        });
    }
}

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

/// True when a route this node may use offers to carry everything.
pub fn offered(map: &Netmap) -> bool {
    map.self_node
        .routes_out
        .as_deref()
        .unwrap_or_default()
        .iter()
        .flat_map(|route| route.targets.iter())
        .any(|target| matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
}

/// The public endpoint addresses of the peers, which the daemon may reach
/// directly through the default route.
///
/// Private, shared and link-local addresses are left out: they are reached
/// through a more specific route (the LAN, another VPN) or not at all.
pub fn peer_endpoints(map: &Netmap) -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> = map
        .peers
        .iter()
        .flat_map(|peer| peer.endpoints.iter())
        .filter_map(|endpoint| endpoint.addr.ipv4())
        .filter(|address| is_public(*address))
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// True for a publicly routable IPv4 address (not private, loopback,
/// link-local, unspecified, broadcast, multicast, or CGNAT `100.64.0.0/10`).
pub fn is_public_ipv4(address: Ipv4Addr) -> bool {
    is_public(address)
}

fn is_public(address: Ipv4Addr) -> bool {
    let shared = latchet_proto::ip::Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || shared.contains(address))
}

/// How the original default route leaves the machine.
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

    fn parse(kind: &str, value: &str) -> Option<Self> {
        match kind {
            "gateway" => value.parse().ok().map(NextHop::Gateway),
            "interface" if valid_interface(value) => Some(NextHop::Interface(value.to_owned())),
            _ => None,
        }
    }
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// The macOS half of the plan: what is installed right now.
#[derive(Debug, Default)]
struct Split {
    record: PathBuf,
    next_hop: Option<NextHop>,
    /// Host routes through the original next hop, in the order they were added.
    bypass: Vec<Ipv4Addr>,
    /// The transport addresses the host routes were last made for.
    transport: Vec<Ipv4Addr>,
    /// Whether the `2000::/3` IPv6 reject route is currently installed.
    ipv6_blocked: bool,
}

/// The exit node routing of one TUN device, installed while an exit route is
/// offered.
pub struct ExitRules {
    device: String,
    mark: u32,
    tool: RouteTool,
    installed: bool,
    /// Linux: the addresses that have a [PREF_SOURCE] rule.
    sources: Vec<Ipv4Addr>,
    split: Split,
    /// Why the routing that was asked for is not in place.
    problem: Option<String>,
}

/// The route the system would use for an address now.
fn looked_up(address: Ipv4Addr, runner: &dyn CommandRunner) -> Option<BsdRoute> {
    let output = runner
        .run(
            "route",
            &strings(&["-n", "get", "-inet", &address.to_string()]),
        )
        .ok()?;
    BsdRoute::parse(&output.stdout).filter(|_| output.success)
}

impl ExitRules {
    /// Plans the routing for the device with this host's route tool; nothing
    /// is installed yet.
    ///
    /// `mark` is the daemon's socket mark (Linux only). What a previous run
    /// left behind after a crash is removed first, so it never piles up.
    pub fn new(device: &str, mark: u32, runner: &dyn CommandRunner) -> Self {
        Self::with_tool(
            crate::sys::tun::ROUTE_TOOL,
            device,
            mark,
            PathBuf::from(BYPASS_RECORD),
            runner,
        )
    }

    /// [ExitRules::new] with an explicit route tool and record file.
    pub fn with_tool(
        tool: RouteTool,
        device: &str,
        mark: u32,
        record: PathBuf,
        runner: &dyn CommandRunner,
    ) -> Self {
        let mut rules = Self {
            device: device.to_owned(),
            mark,
            tool,
            installed: false,
            sources: Vec::new(),
            split: Split {
                record,
                ..Split::default()
            },
            problem: None,
        };
        // The routing of a daemon that still runs is not a leftover.
        if rules.held_elsewhere(runner).is_some() {
            return rules;
        }
        match tool {
            RouteTool::Ip => {
                rules.sources = source_rules(runner);
                rules.remove_policy(runner);
            }
            RouteTool::Bsd => rules.remove_recorded(runner),
            // The exit node setting is refused where there is no exit routing.
            RouteTool::Netsh => {}
        }
        rules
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
                let device = output.stdout.lines().find_map(|line| {
                    let words: Vec<&str> = line.split_whitespace().collect();
                    if words.first() != Some(&"default") {
                        return None;
                    }
                    let at = words.iter().position(|word| *word == "dev")?;
                    words.get(at + 1).map(|device| (*device).to_owned())
                })?;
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
    ///
    /// `transport` lists the addresses the daemon itself talks to; on macOS
    /// each one the default route carries keeps a path outside the device.
    pub fn set(&mut self, wanted: bool, transport: &[Ipv4Addr], runner: &dyn CommandRunner) {
        if !wanted {
            self.problem = None;
            if self.installed {
                match self.tool {
                    RouteTool::Ip => self.remove_policy(runner),
                    RouteTool::Bsd => self.remove_split(runner),
                    RouteTool::Netsh => {}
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
                if self.installed && self.stale(&[], runner) {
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
                if self.installed {
                    self.update_bypass(transport, runner);
                } else {
                    self.install_split(transport, runner);
                }
            }
            RouteTool::Netsh => {}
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

    /// True when the host routes no longer lead out of this machine because it
    /// joined another network: they name the old gateway, or went away with
    /// the old interface address. Linux needs none.
    fn moved(&self, runner: &dyn CommandRunner) -> bool {
        if self.tool != RouteTool::Bsd || !self.installed {
            return false;
        }
        let now = self.original_next_hop(runner);
        now.is_some()
            && (now != self.split.next_hop
                || self
                    .split
                    .bypass
                    .first()
                    .and_then(|address| looked_up(*address, runner))
                    .is_some_and(|route| self.in_tunnel_path(&route)))
    }

    /// True when the installed routing no longer does its job: on Linux
    /// because another program removed the rules, which systemd-networkd does
    /// when it restarts, and on macOS because the daemon talks to other
    /// addresses now.
    fn stale(&self, transport: &[Ipv4Addr], runner: &dyn CommandRunner) -> bool {
        match self.tool {
            RouteTool::Ip => {
                let v4_stale = read(runner, &["rule", "show"]).is_ok_and(|listed| {
                    [PREF_SPECIFIC, PREF_TUNNEL].iter().any(|pref| {
                        let prefix = format!("{pref}:");
                        !listed.lines().any(|line| line.starts_with(&prefix))
                    })
                });
                let v6_stale = read(runner, &["-6", "rule", "show"]).is_ok_and(|listed| {
                    [PREF_SPECIFIC, PREF_LINK_LOCAL, PREF_TUNNEL]
                        .iter()
                        .any(|pref| {
                            let prefix = format!("{pref}:");
                            !listed.lines().any(|line| line.starts_with(&prefix))
                        })
                });
                v4_stale || v6_stale
            }
            RouteTool::Bsd => transport != self.split.transport,
            RouteTool::Netsh => false,
        }
    }

    /// Removes the routing and returns the addresses that had a host route.
    fn withdraw(&mut self, runner: &dyn CommandRunner) -> Vec<Ipv4Addr> {
        let bypass = self.split.bypass.clone();
        self.set(false, &[], runner);
        bypass
    }

    /// Linux: gives a new address of this machine its rule and takes back the
    /// rule of one that is gone. Without a default route the rules stay: the
    /// link may come back with the same address.
    fn follow_addresses(&mut self, runner: &dyn CommandRunner) {
        if self.tool != RouteTool::Ip || !self.installed {
            return;
        }
        let now = match host_sources(&self.device, runner) {
            Ok(now) if now.is_empty() || now == self.sources => return,
            Ok(now) => now,
            Err(error) => {
                warn!(%error, "this machine's addresses could not be read");
                return;
            }
        };
        let mut kept = Vec::new();
        for address in &now {
            if self.sources.contains(address) {
                kept.push(*address);
                continue;
            }
            match run(runner, "ip", &source_rule("add", *address)) {
                Ok(()) => kept.push(*address),
                Err(error) => warn!(%error, "connections to a new address may not be answered"),
            }
        }
        for address in self.sources.iter().filter(|old| !now.contains(old)) {
            let _ = run(runner, "ip", &source_rule("del", *address));
        }
        self.sources = kept;
    }

    fn install_policy(&mut self, runner: &dyn CommandRunner) {
        self.sources = match host_sources(&self.device, runner) {
            Ok(sources) => sources,
            Err(error) => {
                self.fail(format!("this machine's addresses could not be read, and without them connections from outside would stop working: {error}"));
                return;
            }
        };
        for args in self.add_commands() {
            if let Err(error) = run(runner, "ip", &args) {
                if args.first().map(String::as_str) == Some("-6")
                    && error.to_string().contains("Address family not supported")
                {
                    warn!(%error, "IPv6 is unavailable in this kernel; skipping IPv6 exit block");
                    continue;
                }
                self.fail(format!("its routing rules could not be installed: {error}"));
                self.remove_policy(runner);
                return;
            }
        }
        self.installed = true;
        self.problem = None;
        info!(
            device = %self.device,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    fn remove_policy(&mut self, runner: &dyn CommandRunner) {
        // Each command fails harmlessly when its rule or route is not there.
        for args in self.remove_commands() {
            let _ = run(runner, "ip", &args);
        }
        self.sources.clear();
    }

    /// The `ip` arguments that install the rules. The tunnel rule is the last:
    /// before it nothing changes its path. Public IPv6 (`2000::/3`) is
    /// blackholed for unmarked traffic while preserving `fd00::/8` and
    /// `fe80::/10`.
    fn add_commands(&self) -> Vec<Vec<String>> {
        let table = EXIT_TABLE.to_string();
        let mark_hex = format!("{:#x}", self.mark);
        let mut commands = vec![
            strings(&[
                "route",
                "replace",
                "default",
                "dev",
                &self.device,
                "table",
                &table,
            ]),
            strings(&[
                "rule",
                "add",
                "pref",
                &PREF_SPECIFIC.to_string(),
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ]),
        ];
        commands.extend(self.sources.iter().map(|from| source_rule("add", *from)));
        commands.push(strings(&[
            "rule",
            "add",
            "pref",
            &PREF_TUNNEL.to_string(),
            "not",
            "fwmark",
            &mark_hex,
            "table",
            &table,
        ]));
        commands.extend([
            strings(&[
                "-6",
                "route",
                "replace",
                "blackhole",
                PUBLIC_IPV6,
                "table",
                &table,
            ]),
            strings(&[
                "-6",
                "rule",
                "add",
                "pref",
                &PREF_SPECIFIC.to_string(),
                "to",
                OVERLAY_IPV6,
                "table",
                "main",
            ]),
            strings(&[
                "-6",
                "rule",
                "add",
                "pref",
                &PREF_LINK_LOCAL.to_string(),
                "to",
                LINK_LOCAL_IPV6,
                "table",
                "main",
            ]),
            strings(&[
                "-6",
                "rule",
                "add",
                "pref",
                &PREF_TUNNEL.to_string(),
                "to",
                PUBLIC_IPV6,
                "not",
                "fwmark",
                &mark_hex,
                "table",
                &table,
            ]),
        ]);
        commands
    }

    /// The `ip` arguments that remove the rules again, the tunnel rule first
    /// and whatever its mark: a killed daemon may have used another one.
    fn remove_commands(&self) -> Vec<Vec<String>> {
        let table = EXIT_TABLE.to_string();
        let mut commands = vec![
            strings(&[
                "-6",
                "rule",
                "del",
                "pref",
                &PREF_TUNNEL.to_string(),
                "table",
                &table,
            ]),
            strings(&[
                "-6",
                "rule",
                "del",
                "pref",
                &PREF_LINK_LOCAL.to_string(),
                "to",
                LINK_LOCAL_IPV6,
                "table",
                "main",
            ]),
            strings(&[
                "-6",
                "rule",
                "del",
                "pref",
                &PREF_SPECIFIC.to_string(),
                "to",
                OVERLAY_IPV6,
                "table",
                "main",
            ]),
            strings(&[
                "-6",
                "route",
                "del",
                "blackhole",
                PUBLIC_IPV6,
                "table",
                &table,
            ]),
            strings(&[
                "rule",
                "del",
                "pref",
                &PREF_TUNNEL.to_string(),
                "table",
                &table,
            ]),
        ];
        commands.extend(self.sources.iter().map(|from| source_rule("del", *from)));
        commands.extend([
            strings(&[
                "rule",
                "del",
                "pref",
                &PREF_SPECIFIC.to_string(),
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ]),
            strings(&[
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

    fn install_split(&mut self, transport: &[Ipv4Addr], runner: &dyn CommandRunner) {
        let Some(next_hop) = self.original_next_hop(runner) else {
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
        self.split.next_hop = Some(next_hop);
        self.update_bypass(transport, runner);
        for half in HALVES {
            // macOS's route can fail and still exit with success, so what
            // counts is the route itself.
            let added = run(runner, "route", &self.half_command(half, true));
            if added.is_err() || half_holder(half, runner).as_ref() != Some(&self.device) {
                self.fail(format!("the route for {half} could not be installed"));
                self.remove_split(runner);
                return;
            }
        }
        if let Err(error) = run(runner, "route", &ipv6_block_command(true)) {
            self.fail(format!(
                "the IPv6 block route for {PUBLIC_IPV6} could not be installed: {error}"
            ));
            self.remove_split(runner);
            return;
        }
        self.split.ipv6_blocked = true;
        self.installed = true;
        self.problem = None;
        if let Some(next_hop) = self.split.next_hop.clone() {
            self.write_record(&next_hop);
        }
        info!(
            device = %self.device,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    /// The next hop of the default route, unless it already is this device.
    fn original_next_hop(&self, runner: &dyn CommandRunner) -> Option<NextHop> {
        let output = runner
            .run("route", &strings(&["-n", "get", "-inet", "default"]))
            .ok()
            .filter(|output| output.success)?;
        let route = BsdRoute::parse(&output.stdout)?;
        if route.interface.as_deref() == Some(self.device.as_str()) {
            return None;
        }
        if let Some(gateway) = route.gateway.as_deref().and_then(|text| text.parse().ok()) {
            return Some(NextHop::Gateway(gateway));
        }
        route
            .interface
            .filter(|name| valid_interface(name))
            .map(NextHop::Interface)
    }

    /// Adds a host route for every transport address the default route (or,
    /// once installed, this device) would carry, and removes the ones for
    /// addresses that are no longer used.
    fn update_bypass(&mut self, transport: &[Ipv4Addr], runner: &dyn CommandRunner) {
        let Some(next_hop) = self.split.next_hop.clone() else {
            return;
        };
        self.split.transport = transport.to_vec();
        // The first ones matter most and must survive the limit.
        let mut wanted: Vec<Ipv4Addr> = Vec::new();
        for address in transport {
            if wanted.len() < MAX_BYPASS && !wanted.contains(address) {
                wanted.push(*address);
            }
        }
        let mut changed = false;
        let mut kept = Vec::with_capacity(self.split.bypass.len());
        for address in std::mem::take(&mut self.split.bypass) {
            if wanted.contains(&address) {
                kept.push(address);
            } else {
                let _ = run(runner, "route", &bypass_command(address, &next_hop, false));
                changed = true;
            }
        }
        self.split.bypass = kept;
        for address in wanted {
            if self.split.bypass.contains(&address) || !self.needs_bypass(address, runner) {
                continue;
            }
            match run(runner, "route", &bypass_command(address, &next_hop, true)) {
                Ok(()) => {
                    self.split.bypass.push(address);
                    changed = true;
                }
                Err(error) => {
                    warn!(%address, %error, "a transport address could not be kept out of the exit node")
                }
            }
        }
        if changed {
            self.write_record(&next_hop);
        }
    }

    /// True when the address would leave through the default route or this
    /// device; anything more specific already keeps it out of the tunnel.
    fn needs_bypass(&self, address: Ipv4Addr, runner: &dyn CommandRunner) -> bool {
        let Some(route) = looked_up(address, runner) else {
            return false;
        };
        // The clone of the default route for an address in use looks like a
        // route of its own, and can vanish at any time. It may also stay in
        // front of the lasting route after that one is added.
        let clone_of_default = route.cloned
            && match &self.split.next_hop {
                Some(NextHop::Gateway(gateway)) => {
                    route.gateway.as_deref() == Some(gateway.to_string().as_str())
                }
                Some(NextHop::Interface(name)) => route.interface.as_ref() == Some(name),
                None => false,
            };
        clone_of_default || self.in_tunnel_path(&route)
    }

    /// True for the default route, the two halves and this device.
    fn in_tunnel_path(&self, route: &BsdRoute) -> bool {
        route.destination == "default"
            || HALVES
                .iter()
                .any(|half| half.split('/').next() == Some(route.destination.as_str()))
            || route.interface.as_deref() == Some(self.device.as_str())
    }

    fn remove_split(&mut self, runner: &dyn CommandRunner) {
        if self.split.ipv6_blocked {
            let _ = run(runner, "route", &ipv6_block_command(false));
            self.split.ipv6_blocked = false;
        }
        for half in HALVES {
            // The system removes a route by its destination alone, so one that
            // another program put in its place must be left out here.
            if half_holder(half, runner).as_ref() == Some(&self.device) {
                let _ = run(runner, "route", &self.half_command(half, false));
            }
        }
        if let Some(next_hop) = self.split.next_hop.take() {
            for address in std::mem::take(&mut self.split.bypass) {
                let _ = run(runner, "route", &bypass_command(address, &next_hop, false));
            }
        }
        let _ = std::fs::remove_file(&self.split.record);
    }

    /// Removes the host routes and IPv6 block route a previous run recorded.
    fn remove_recorded(&mut self, runner: &dyn CommandRunner) {
        let Ok(text) = std::fs::read_to_string(&self.split.record) else {
            return;
        };
        for line in text.lines().take(MAX_BYPASS + 4) {
            if let Some(prefix) = line.strip_prefix("ipv6-block ") {
                if prefix.trim() == PUBLIC_IPV6 {
                    let _ = run(runner, "route", &ipv6_block_command(false));
                }
                continue;
            }
            let mut words = line.split_whitespace();
            let (Some(address), Some(kind), Some(value)) =
                (words.next(), words.next(), words.next())
            else {
                continue;
            };
            let (Ok(address), Some(next_hop)) =
                (address.parse::<Ipv4Addr>(), NextHop::parse(kind, value))
            else {
                continue;
            };
            let _ = run(runner, "route", &bypass_command(address, &next_hop, false));
        }
        let _ = std::fs::remove_file(&self.split.record);
    }

    /// Records the device, the IPv6 block route, and the host routes. The
    /// device line tells another daemon on this host that this one's exit
    /// routing is in place.
    fn write_record(&self, next_hop: &NextHop) {
        if self.split.bypass.is_empty() && !self.installed && !self.split.ipv6_blocked {
            let _ = std::fs::remove_file(&self.split.record);
            return;
        }
        let mut text = format!("device {}\n", self.device);
        if self.split.ipv6_blocked {
            text.push_str(&format!("ipv6-block {PUBLIC_IPV6}\n"));
        }
        text.extend(
            self.split
                .bypass
                .iter()
                .map(|address| format!("{address} {}\n", next_hop.record())),
        );
        if let Err(error) = std::fs::write(&self.split.record, text) {
            warn!(%error, "the exit node host routes could not be recorded; a crash would leave them behind");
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

fn ipv6_block_command(add: bool) -> Vec<String> {
    if add {
        strings(&["-n", "add", "-inet6", "-net", PUBLIC_IPV6, "::1", "-reject"])
    } else {
        strings(&["-n", "delete", "-inet6", "-net", PUBLIC_IPV6])
    }
}

fn bypass_command(address: Ipv4Addr, next_hop: &NextHop, add: bool) -> Vec<String> {
    let mut args = strings(&[
        "-n",
        if add { "add" } else { "delete" },
        "-inet",
        "-host",
        &address.to_string(),
    ]);
    args.extend(next_hop.args());
    args
}

/// Manages opt-in strict DNS routing (`latchet set exit-dns <public-ip>`) while
/// exit-node mode is active. Never modifies host resolvers unless the operator
/// explicitly configures `exit-dns`.
struct ExitDnsOverride {
    tool: RouteTool,
    device: String,
    resolv_conf: PathBuf,
    record: PathBuf,
    active: Option<Ipv4Addr>,
    mode: Option<ExitDnsMode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExitDnsMode {
    Resolved,
    ResolvConf,
    MacOs {
        service: String,
        previous: Vec<String>,
    },
}

impl ExitDnsOverride {
    fn new(tool: RouteTool, device: &str, resolv_conf: PathBuf, record: PathBuf) -> Self {
        Self {
            tool,
            device: device.to_owned(),
            resolv_conf,
            record,
            active: None,
            mode: None,
        }
    }

    fn active(&self) -> Option<Ipv4Addr> {
        self.active
    }

    /// Applies the opt-in strict DNS override for `server`.
    fn apply(&mut self, server: Ipv4Addr, runner: &dyn CommandRunner) {
        if self.active == Some(server) {
            return;
        }
        match self.tool {
            RouteTool::Ip => self.apply_linux(server, runner),
            RouteTool::Bsd => self.apply_macos(server, runner),
            RouteTool::Netsh => {}
        }
    }

    /// Restores the host's previous DNS configuration.
    fn remove(&mut self, runner: &dyn CommandRunner) {
        let Some(mode) = self.mode.take() else {
            self.active = None;
            return;
        };
        match mode {
            ExitDnsMode::Resolved => {
                let _ = run(
                    runner,
                    "resolvectl",
                    &strings(&["default-route", &self.device, "false"]),
                );
                let _ = run(runner, "resolvectl", &strings(&["revert", &self.device]));
                let _ = std::fs::remove_file(&self.record);
            }
            ExitDnsMode::ResolvConf => {
                self.restore_resolv_conf();
            }
            ExitDnsMode::MacOs { service, previous } => {
                self.restore_macos_dns(&service, &previous, runner);
                let _ = std::fs::remove_file(&self.record);
            }
        }
        self.active = None;
    }

    /// Cleans up an override left behind by a crashed daemon.
    fn recover(&mut self, runner: &dyn CommandRunner) {
        let Ok(text) = std::fs::read_to_string(&self.record) else {
            return;
        };
        if let Some(rest) = text.strip_prefix("resolved ") {
            let device = rest.trim();
            if valid_interface(device) {
                let _ = run(
                    runner,
                    "resolvectl",
                    &strings(&["default-route", device, "false"]),
                );
                let _ = run(runner, "resolvectl", &strings(&["revert", device]));
            }
            let _ = std::fs::remove_file(&self.record);
        } else if let Some(rest) = text.strip_prefix("macos\t") {
            let mut parts = rest.lines().next().unwrap_or_default().split('\t');
            if let Some(service) = parts.next().filter(|s| !s.is_empty()) {
                let previous: Vec<String> = parts.map(str::to_owned).collect();
                self.restore_macos_dns(service, &previous, runner);
            }
            let _ = std::fs::remove_file(&self.record);
        } else {
            self.restore_resolv_conf();
        }
    }

    fn apply_linux(&mut self, server: Ipv4Addr, runner: &dyn CommandRunner) {
        let uses_resolved = std::fs::read_to_string(&self.resolv_conf)
            .map(|text| {
                text.lines().any(|line| {
                    let mut w = line.split_whitespace();
                    w.next() == Some("nameserver") && w.next() == Some("127.0.0.53")
                })
            })
            .unwrap_or(false);
        if uses_resolved {
            let ok = run(
                runner,
                "resolvectl",
                &strings(&["dns", &self.device, &server.to_string()]),
            )
            .and_then(|()| {
                run(
                    runner,
                    "resolvectl",
                    &strings(&["default-route", &self.device, "true"]),
                )
            })
            .and_then(|()| {
                run(
                    runner,
                    "resolvectl",
                    &strings(&["domain", &self.device, "~."]),
                )
            });
            match ok {
                Ok(()) => {
                    let _ = std::fs::write(&self.record, format!("resolved {}\n", self.device));
                    self.mode = Some(ExitDnsMode::Resolved);
                    self.active = Some(server);
                }
                Err(error) => {
                    warn!(%error, %server, "strict exit-dns could not be applied via resolvectl");
                }
            }
            return;
        }
        // Plain /etc/resolv.conf: back up original once, then write marked override.
        if self.mode != Some(ExitDnsMode::ResolvConf) {
            if let Ok(original) = std::fs::read(&self.resolv_conf) {
                let original_text = String::from_utf8_lossy(&original);
                if !original_text.contains(EXIT_DNS_MARKER) {
                    if let Err(error) = std::fs::write(&self.record, &original) {
                        warn!(%error, "could not back up resolv.conf for strict exit-dns");
                        return;
                    }
                }
            }
        }
        let original = std::fs::read_to_string(&self.record).unwrap_or_default();
        let mut rendered = format!("{EXIT_DNS_MARKER}\nnameserver {server}\n");
        for line in original.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with("nameserver ")
                || trimmed.starts_with("nameserver\t")
            {
                continue;
            }
            rendered.push_str(line);
            rendered.push('\n');
        }
        match std::fs::write(&self.resolv_conf, rendered) {
            Ok(()) => {
                self.mode = Some(ExitDnsMode::ResolvConf);
                self.active = Some(server);
            }
            Err(error) => {
                warn!(%error, %server, "strict exit-dns could not update resolv.conf");
            }
        }
    }

    fn restore_resolv_conf(&self) {
        let Ok(original) = std::fs::read(&self.record) else {
            return;
        };
        let still_ours = std::fs::read_to_string(&self.resolv_conf)
            .map(|current| current.contains(EXIT_DNS_MARKER))
            .unwrap_or(false);
        if still_ours {
            let _ = std::fs::write(&self.resolv_conf, original);
        }
        let _ = std::fs::remove_file(&self.record);
    }

    fn apply_macos(&mut self, server: Ipv4Addr, runner: &dyn CommandRunner) {
        let (service, previous) = match &self.mode {
            Some(ExitDnsMode::MacOs { service, previous }) => (service.clone(), previous.clone()),
            _ => {
                let Some(service) = primary_macos_service(runner) else {
                    warn!("strict exit-dns could not identify the primary macOS network service");
                    return;
                };
                let previous = macos_dns_servers(&service, runner);
                (service, previous)
            }
        };
        if let Err(error) = run(
            runner,
            "networksetup",
            &strings(&["-setdnsservers", &service, &server.to_string()]),
        ) {
            warn!(%error, %server, %service, "strict exit-dns could not be applied via networksetup");
            return;
        }
        let mut record_line = format!("macos\t{service}");
        for entry in &previous {
            record_line.push('\t');
            record_line.push_str(entry);
        }
        record_line.push('\n');
        let _ = std::fs::write(&self.record, record_line);
        self.mode = Some(ExitDnsMode::MacOs { service, previous });
        self.active = Some(server);
    }

    fn restore_macos_dns(&self, service: &str, previous: &[String], runner: &dyn CommandRunner) {
        let mut args = vec![String::from("-setdnsservers"), service.to_owned()];
        if previous.is_empty() {
            args.push(String::from("empty"));
        } else {
            args.extend(previous.iter().cloned());
        }
        let _ = run(runner, "networksetup", &args);
    }
}

fn primary_macos_service(runner: &dyn CommandRunner) -> Option<String> {
    let route_out = runner
        .run("route", &strings(&["-n", "get", "-inet", "default"]))
        .ok()
        .filter(|o| o.success)?;
    let iface = BsdRoute::parse(&route_out.stdout)?.interface?;
    let order = runner
        .run("networksetup", &strings(&["-listnetworkserviceorder"]))
        .ok()
        .filter(|o| o.success)?;
    parse_macos_service_for_device(&order.stdout, &iface)
}

fn parse_macos_service_for_device(text: &str, device: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((_, rest)) = trimmed.split_once(") ") {
            if trimmed.starts_with('(') {
                current = Some(rest.trim().to_owned());
                continue;
            }
        }
        if let Some(dev_part) = trimmed.split("Device: ").nth(1) {
            let dev = dev_part.trim_end_matches(')').trim();
            if dev == device {
                return current;
            }
        }
    }
    None
}

fn macos_dns_servers(service: &str, runner: &dyn CommandRunner) -> Vec<String> {
    let Ok(output) = runner.run("networksetup", &strings(&["-getdnsservers", service])) else {
        return Vec::new();
    };
    if !output.success {
        return Vec::new();
    }
    output
        .stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.parse::<std::net::IpAddr>().is_ok())
        .map(str::to_owned)
        .collect()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// The `ip` arguments that add or delete the rule of one own address.
fn source_rule(action: &str, address: Ipv4Addr) -> Vec<String> {
    strings(&[
        "rule",
        action,
        "pref",
        &PREF_SOURCE.to_string(),
        "from",
        &address.to_string(),
        "table",
        "main",
    ])
}

/// The addresses with a [PREF_SOURCE] rule, which a killed daemon leaves
/// behind. They are listed as `32705: from 192.0.2.7 lookup main`.
fn source_rules(runner: &dyn CommandRunner) -> Vec<Ipv4Addr> {
    let listed = read(runner, &["rule", "show"]).unwrap_or_default();
    let prefix = format!("{PREF_SOURCE}:");
    listed
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .filter_map(|rule| word_after(rule, "from")?.parse().ok())
        .collect()
}

/// The addresses this machine has on the interfaces of its default routes,
/// without `device`, which another program may have made the default.
fn host_sources(device: &str, runner: &dyn CommandRunner) -> std::io::Result<Vec<Ipv4Addr>> {
    // One line per route, or per next hop of a route with several.
    let routes = read(runner, &["route", "show", "default"])?;
    let mut interfaces: Vec<&str> = Vec::new();
    for name in routes.lines().filter_map(|line| word_after(line, "dev")) {
        if name != device && !interfaces.contains(&name) {
            interfaces.push(name);
        }
    }
    let mut found = Vec::new();
    for name in interfaces {
        let addresses = read(runner, &["addr", "show", "dev", name])?;
        for address in addresses
            .lines()
            .filter_map(|line| word_after(line, "inet"))
            .filter_map(|word| word.split('/').next()?.parse().ok())
        {
            if !found.contains(&address) {
                found.push(address);
            }
        }
    }
    if found.len() > MAX_SOURCES {
        warn!(
            addresses = found.len(),
            "connections from outside only keep working on the first {MAX_SOURCES} addresses"
        );
        found.truncate(MAX_SOURCES);
    }
    Ok(found)
}

fn word_after<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut words = line.split_whitespace();
    words.find(|word| *word == key)?;
    words.next()
}

fn read(runner: &dyn CommandRunner, args: &[&str]) -> std::io::Result<String> {
    checked(runner, "ip", &strings(args)).map(|output| output.stdout)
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
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use latchet_proto::routes::RouteOut;

    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
        fail_on: Option<&'static str>,
        /// `route -n get` answers by the last argument.
        lookups: Vec<(&'static str, &'static str)>,
        /// The half routes of macOS and the interface each goes into.
        halves: Mutex<BTreeMap<String, String>>,
    }

    impl Recorder {
        fn route_half(&self, half: &str, interface: &str) {
            self.halves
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
            let half = args[at + 1].clone();
            let mut halves = self.halves.lock().expect("lock");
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
            table
        }
    }

    impl CommandRunner for Recorder {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            if program == "netstat" {
                return Ok(CommandOutput {
                    success: true,
                    stdout: self.netstat(),
                    stderr: String::new(),
                });
            }
            if matches!(args.get(1).map(String::as_str), Some("get" | "show"))
                || (args.first().map(String::as_str) == Some("-6")
                    && args.get(2).map(String::as_str) == Some("show"))
            {
                let key = if args.first().map(String::as_str) == Some("-6") {
                    String::from("-6 show")
                } else {
                    args.last().cloned().unwrap_or_default()
                };
                let answer = self
                    .lookups
                    .iter()
                    .find(|(address, _)| *address == key)
                    .or_else(|| {
                        let target = args.last().cloned().unwrap_or_default();
                        self.lookups.iter().find(|(address, _)| *address == target)
                    })
                    .map(|(_, answer)| *answer);
                return Ok(CommandOutput {
                    success: answer.is_some(),
                    stdout: answer.unwrap_or_default().to_owned(),
                    stderr: String::new(),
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
                    "RTNETLINK answers: error"
                } else {
                    ""
                }),
            })
        }
    }

    fn take(recorder: &Recorder) -> Vec<String> {
        std::mem::take(&mut *recorder.calls.lock().expect("lock"))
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
        ExitRules::with_tool(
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
        // Leftovers of an earlier run are cleared first (4 IPv6 + 3 IPv4).
        assert_eq!(take(&recorder).len(), 7);
        rules.set(false, &[], &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &[], &recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip route replace default dev latchet0 table 19540",
                "ip rule add pref 32700 table main suppress_prefixlength 0",
                "ip rule add pref 32710 not fwmark 0x4c54 table 19540",
                "ip -6 route replace blackhole 2000::/3 table 19540",
                "ip -6 rule add pref 32700 to fd00::/8 table main",
                "ip -6 rule add pref 32701 to fe80::/10 table main",
                "ip -6 rule add pref 32710 to 2000::/3 not fwmark 0x4c54 table 19540",
            ]
        );
        assert!(rules.installed());
        rules.set(true, &[], &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(false, &[], &recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip -6 rule del pref 32710 table 19540",
                "ip -6 rule del pref 32701 to fe80::/10 table main",
                "ip -6 rule del pref 32700 to fd00::/8 table main",
                "ip -6 route del blackhole 2000::/3 table 19540",
                "ip rule del pref 32710 table 19540",
                "ip rule del pref 32700 table main suppress_prefixlength 0",
                "ip route del default dev latchet0 table 19540",
            ]
        );
        assert!(!rules.installed());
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
        rules.set(true, &[], &recorder);
        let calls = take(&recorder);
        assert_eq!(
            calls[2..4],
            [
                "ip rule add pref 32705 from 192.0.2.7 table main",
                "ip rule add pref 32705 from 198.51.100.8 table main",
            ]
        );
        assert!(calls[4].starts_with("ip rule add pref 32710"));
        assert_eq!(calls.len(), 9, "{calls:?}");
        rules.set(false, &[], &recorder);
        let calls = take(&recorder);
        assert!(calls[0].starts_with("ip -6 rule del pref 32710"));
        assert!(calls[4].starts_with("ip rule del pref 32710"));
        assert_eq!(
            calls[5..7],
            [
                "ip rule del pref 32705 from 192.0.2.7 table main",
                "ip rule del pref 32705 from 198.51.100.8 table main",
            ]
        );
        assert_eq!(calls.len(), 9, "{calls:?}");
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
        rules.set(true, &[], &recorder);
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
        rules.set(true, &[], &recorder);
        assert!(!rules.installed() && rules.problem.is_some());
        assert!(take(&recorder).is_empty());

        let many: String = (0..200)
            .map(|n| format!("inet 198.51.100.{n}/24\n"))
            .collect();
        let recorder = Recorder {
            lookups: vec![HOST[0], ("eth0", Box::leak(many.into_boxed_str()))],
            ..Recorder::default()
        };
        let found = host_sources("latchet0", &recorder).expect("addresses");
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
        rules.set(true, &[], &recorder);
        let calls = take(&recorder);
        assert!(!rules.installed());
        assert_eq!(calls.len(), 10, "{calls:?}");
        assert!(calls[3..].iter().all(|line| line.contains(" del ")));
    }

    const DEFAULT_ROUTE: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: 172.20.10.1\n  interface: en0\n";
    const VIA_DEFAULT: &str = "   route to: 10.9.120.103\ndestination: default\n       mask: default\n    gateway: 172.20.10.1\n  interface: en0\n";
    const CLONED: &str = "   route to: 198.18.64.202\ndestination: 198.18.64.202\n    gateway: 172.20.10.1\n  interface: en0\n      flags: <UP,GATEWAY,HOST,DONE,WASCLONED,IFSCOPE,IFREF,GLOBAL>\n";
    const LAN_CLONE: &str = "   route to: 172.20.10.21\ndestination: 172.20.10.21\n  interface: en0\n      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>\n";
    const ON_LAN: &str = "   route to: 172.20.10.20\ndestination: 172.20.10.0\n       mask: 255.255.255.0\n  interface: en0\n";

    /// macOS: the transport addresses the default route carries get a host
    /// route through the original gateway before the two halves go into the
    /// device; an address on the LAN keeps its path without one. Turning the
    /// exit off removes all of it and the record.
    #[test]
    fn macos_splits_the_default_route_and_keeps_the_transport_outside() {
        let record = record_path("split");
        let recorder = Recorder {
            lookups: vec![
                ("default", DEFAULT_ROUTE),
                ("10.9.120.103", VIA_DEFAULT),
                ("203.0.113.7", VIA_DEFAULT),
                ("172.20.10.20", ON_LAN),
            ],
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        assert!(take(&recorder).is_empty());
        let transport = [
            Ipv4Addr::new(10, 9, 120, 103),
            Ipv4Addr::new(172, 20, 10, 20),
            Ipv4Addr::new(203, 0, 113, 7),
        ];
        rules.set(true, &transport, &recorder);
        assert!(rules.installed());
        assert_eq!(
            take(&recorder),
            [
                "route -n add -inet -host 10.9.120.103 172.20.10.1",
                "route -n add -inet -host 203.0.113.7 172.20.10.1",
                "route -n add -inet -net 0.0.0.0/1 -interface utun5",
                "route -n add -inet -net 128.0.0.0/1 -interface utun5",
                "route -n add -inet6 -net 2000::/3 ::1 -reject",
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\nipv6-block 2000::/3\n10.9.120.103 gateway 172.20.10.1\n203.0.113.7 gateway 172.20.10.1\n"
        );
        // A relay that left the map loses its host route.
        rules.set(true, &transport[..2], &recorder);
        assert_eq!(
            take(&recorder),
            ["route -n delete -inet -host 203.0.113.7 172.20.10.1"]
        );
        rules.set(false, &[], &recorder);
        assert!(!rules.installed());
        assert_eq!(
            take(&recorder),
            [
                "route -n delete -inet6 -net 2000::/3",
                "route -n delete -inet -net 0.0.0.0/1 -interface utun5",
                "route -n delete -inet -net 128.0.0.0/1 -interface utun5",
                "route -n delete -inet -host 10.9.120.103 172.20.10.1",
            ]
        );
        assert!(!record.exists());
    }

    /// macOS keeps a host route of its own for every address in use, cloned
    /// from the default route. It vanishes with the halves, so the connection
    /// to the control server that is open while the switch moves needs a
    /// lasting one. A neighbour on the LAN has such a clone too and needs none.
    #[test]
    fn macos_does_not_rely_on_the_cloned_route_of_an_open_connection() {
        let recorder = Recorder {
            lookups: vec![
                ("default", DEFAULT_ROUTE),
                ("198.18.64.202", CLONED),
                ("172.20.10.21", LAN_CLONE),
            ],
            ..Recorder::default()
        };
        let mut rules =
            ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record_path("cloned"), &recorder);
        let transport = [
            Ipv4Addr::new(198, 18, 64, 202),
            Ipv4Addr::new(172, 20, 10, 21),
        ];
        rules.set(true, &transport, &recorder);
        assert_eq!(
            take(&recorder)[..2],
            [
                "route -n add -inet -host 198.18.64.202 172.20.10.1",
                "route -n add -inet -net 0.0.0.0/1 -interface utun5",
            ]
        );
        // Some versions keep answering with the clone afterwards. That is not
        // a move to another network, so nothing is installed again.
        assert!(!rules.moved(&recorder));
        rules.set(true, &transport, &recorder);
        assert!(take(&recorder).is_empty());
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
        let mut rules =
            ExitRules::with_tool(RouteTool::Ip, "latchet1", 7, record_path("held"), &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &[], &recorder);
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
        let mut rules = ExitRules::with_tool(
            RouteTool::Ip,
            "latchet1",
            7,
            record_path("stale"),
            &recorder,
        );
        assert_eq!(take(&recorder).len(), 7);
        rules.set(true, &[], &recorder);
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
        let mut rules = ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &[], &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        assert!(record.exists());
        let _ = std::fs::remove_file(&record);
    }

    /// The host routes and IPv6 block route outlive a crash; the next start
    /// removes what the record of the previous run lists, and nothing else.
    #[test]
    fn macos_removes_the_recorded_routes_of_a_crashed_run() {
        let record = record_path("crash");
        std::fs::write(
            &record,
            "device utun7\nipv6-block 2000::/3\n10.9.120.103 gateway 172.20.10.1\n198.51.100.4 interface en0\nnonsense\n",
        )
        .expect("record");
        let recorder = Recorder::default();
        let rules = ExitRules::with_tool(RouteTool::Bsd, "utun7", 0, record.clone(), &recorder);
        assert!(!rules.installed());
        assert_eq!(
            take(&recorder),
            [
                "route -n delete -inet6 -net 2000::/3",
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
        let mut rules = ExitRules::with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record_path("nodefault"),
            &recorder,
        );
        rules.set(true, &[Ipv4Addr::new(10, 9, 120, 103)], &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
    }

    /// A half that fails to install takes the installed half and the host
    /// routes with it.
    #[test]
    fn macos_a_failed_half_leaves_nothing_behind() {
        let record = record_path("halffail");
        let recorder = Recorder {
            fail_on: Some("add -inet -net 128.0.0.0/1"),
            lookups: vec![("default", DEFAULT_ROUTE), ("10.9.120.103", VIA_DEFAULT)],
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &[Ipv4Addr::new(10, 9, 120, 103)], &recorder);
        assert!(!rules.installed());
        let calls = take(&recorder);
        assert_eq!(
            &calls[3..],
            [
                "route -n delete -inet -net 0.0.0.0/1 -interface utun5",
                "route -n delete -inet -host 10.9.120.103 172.20.10.1",
            ]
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
            lookups: vec![("default", DEFAULT_ROUTE), ("10.9.120.103", VIA_DEFAULT)],
            ..Recorder::default()
        };
        recorder.route_half("128.0.0.0/1", "utun7");
        let mut rules = ExitRules::with_tool(
            RouteTool::Bsd,
            "utun5",
            0,
            record_path("otherhalf"),
            &recorder,
        );
        let transport = [Ipv4Addr::new(10, 9, 120, 103)];
        rules.set(true, &transport, &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        let problem = rules.problem.clone().expect("a reason");
        assert!(problem.contains("utun7"), "{problem}");

        recorder.halves.lock().expect("lock").clear();
        rules.set(true, &transport, &recorder);
        assert!(rules.installed());
        assert_eq!(rules.problem, None);
        // The app came back and put its own route in place of ours.
        recorder.route_half("128.0.0.0/1", "utun7");
        take(&recorder);
        rules.set(false, &[], &recorder);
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
            switch: Arc::new(ExitSwitch::new(wanted, None)),
            rules: ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record_path(tag), recorder),
            dns: ExitDnsOverride::new(
                RouteTool::Bsd,
                "utun5",
                record_path("resolv"),
                record_path("dns"),
            ),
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
        let switch = Arc::clone(&exit.switch);
        let map = exit_map();
        exit.apply(&map, Vec::new, &recorder);
        exit.check(&map, Vec::new, &recorder);
        assert!(take(&recorder).is_empty());
        assert!(!switch.outcome().installed);

        switch.config.send_modify(|cfg| cfg.wanted = true);
        exit.check(&map, Vec::new, &recorder);
        assert!(switch.outcome().installed && switch.outcome().wanted);
        // Two IPv4 halves (0.0.0.0/1, 128.0.0.0/1) plus the IPv6 2000::/3 reject route.
        assert_eq!(recorder.halves.lock().expect("lock").len(), 3);

        let without = latchet_tun::dns::block_fixture().2;
        exit.apply(&without, Vec::new, &recorder);
        assert!(!switch.outcome().installed);
        assert!(recorder.halves.lock().expect("lock").is_empty());
        exit.apply(&map, Vec::new, &recorder);
        assert!(switch.outcome().installed);

        switch.config.send_modify(|cfg| cfg.wanted = false);
        exit.check(&map, Vec::new, &recorder);
        assert!(!switch.outcome().installed && !switch.outcome().wanted);
        assert!(recorder.halves.lock().expect("lock").is_empty());
    }

    /// A Linux daemon that could not mark its sockets installs no rule: its
    /// own packets would enter the tunnel.
    #[test]
    fn linux_without_the_mark_installs_nothing() {
        let recorder = Recorder::default();
        let mut exit = ExitNode {
            switch: Arc::new(ExitSwitch::new(true, None)),
            rules: linux(&recorder, 0x4c54),
            dns: ExitDnsOverride::new(
                RouteTool::Ip,
                "latchet0",
                record_path("resolv"),
                record_path("dns"),
            ),
        };
        take(&recorder);
        exit.apply(&exit_map(), Vec::new, &recorder);
        assert!(take(&recorder).is_empty());
        assert_eq!(exit.switch.outcome().problem.as_deref(), Some(MARK_REFUSED));
    }

    /// Host routes that went away with the old network are put back, through
    /// the gateway of the new one, also when the lookup of an address fails
    /// at that moment.
    #[test]
    fn macos_follows_the_machine_to_another_network() {
        let mut recorder = Recorder {
            lookups: vec![("default", DEFAULT_ROUTE), ("10.9.120.103", VIA_DEFAULT)],
            ..Recorder::default()
        };
        let mut exit = mac_exit("moved", true, &recorder);
        let map = exit_map();
        let relay = || vec![Ipv4Addr::new(10, 9, 120, 103)];
        exit.apply(&map, relay, &recorder);
        recorder.lookups[1].1 =
            "destination: 10.9.120.103\n    gateway: 172.20.10.1\n  interface: en0\n";
        take(&recorder);
        exit.check(&map, relay, &recorder);
        assert!(take(&recorder).is_empty(), "nothing moved");

        recorder.lookups[0].1 =
            "destination: default\n    gateway: 198.51.100.1\n  interface: en0\n";
        recorder.lookups[1].1 = VIA_DEFAULT;
        exit.check(&map, Vec::new, &recorder);
        assert!(exit.rules.installed());
        assert!(take(&recorder).contains(&String::from(
            "route -n add -inet -host 10.9.120.103 198.51.100.1"
        )));
    }

    /// systemd-networkd removes rules it did not add when it restarts.
    #[test]
    fn linux_adds_rules_again_that_another_program_removed() {
        let v4_there = "0:\tfrom all lookup local\n32700:\tfrom all lookup main suppress_prefixlength 0\n32710:\tnot from all fwmark 0x4c54 lookup 19540\n";
        let v6_there = "0:\tfrom all lookup local\n32700:\tfrom all to fd00::/8 lookup main\n32701:\tfrom all to fe80::/10 lookup main\n32710:\tnot from all to 2000::/3 fwmark 0x4c54 lookup 19540\n";
        let mut recorder = Recorder {
            lookups: vec![("default", ""), ("show", v4_there), ("-6 show", v6_there)],
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 0x4c54);
        rules.set(true, &[], &recorder);
        take(&recorder);
        assert!(!rules.stale(&[], &recorder));
        rules.set(true, &[], &recorder);
        assert!(take(&recorder).is_empty());

        // Removing IPv4 rules marks stale.
        recorder.lookups[1].1 = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n";
        assert!(rules.stale(&[], &recorder));
        rules.set(true, &[], &recorder);
        assert!(rules.installed());
        assert!(take(&recorder).contains(&String::from(
            "ip rule add pref 32710 not fwmark 0x4c54 table 19540"
        )));

        // Restoring IPv4 but removing IPv6 rules also marks stale and reinstalls.
        recorder.lookups[1].1 = v4_there;
        recorder.lookups[2].1 = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n";
        assert!(rules.stale(&[], &recorder));
        rules.set(true, &[], &recorder);
        assert!(rules.installed());
        assert!(take(&recorder).contains(&String::from(
            "ip -6 rule add pref 32710 to 2000::/3 not fwmark 0x4c54 table 19540"
        )));
    }

    /// The control server comes first and keeps its host route in a network
    /// with more addresses than there may be routes.
    #[test]
    fn macos_keeps_the_first_transport_addresses_and_follows_new_ones() {
        let mut recorder = Recorder {
            lookups: vec![
                ("default", DEFAULT_ROUTE),
                ("203.0.113.250", VIA_DEFAULT),
                ("203.0.113.251", VIA_DEFAULT),
            ],
            ..Recorder::default()
        };
        let mut exit = mac_exit("order", true, &recorder);
        let map = exit_map();
        let crowd = |control: u8| {
            let mut addresses = vec![Ipv4Addr::new(203, 0, 113, control)];
            addresses.extend((0..100).map(|last| Ipv4Addr::new(192, 0, 2, last)));
            addresses
        };
        exit.apply(&map, || crowd(250), &recorder);
        let added = |address: &str| format!("route -n add -inet -host {address} 172.20.10.1");
        assert!(take(&recorder).contains(&added("203.0.113.250")));
        recorder.lookups[1].1 =
            "destination: 203.0.113.250\n    gateway: 172.20.10.1\n  interface: en0\n";
        exit.check(&map, || crowd(250), &recorder);
        assert!(take(&recorder).is_empty(), "nothing changed");
        exit.check(&map, || crowd(251), &recorder);
        assert!(take(&recorder).contains(&added("203.0.113.251")));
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

    #[test]
    fn only_public_peer_endpoints_are_transport_addresses() {
        assert!(is_public(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(!is_public(Ipv4Addr::new(192, 168, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(100, 100, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(169, 254, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn macos_a_failed_ipv6_block_rolls_back_the_halves() {
        let record = record_path("v6fail");
        let recorder = Recorder {
            fail_on: Some("add -inet6 -net 2000::/3"),
            lookups: vec![("default", DEFAULT_ROUTE), ("10.9.120.103", VIA_DEFAULT)],
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        rules.set(true, &[Ipv4Addr::new(10, 9, 120, 103)], &recorder);
        assert!(!rules.installed());
        assert!(rules.problem.expect("reason").contains("2000::/3"));
        assert!(recorder.halves.lock().expect("lock").is_empty());
        assert!(!record.exists());
    }

    #[test]
    fn exit_dns_override_backs_up_and_restores_plain_resolv_conf() {
        let resolv = record_path("exit-dns-resolv");
        let record = record_path("exit-dns-bak");
        let original = "search corp.example\nnameserver 192.168.1.1\n";
        std::fs::write(&resolv, original).expect("write original");
        let recorder = Recorder::default();
        let mut dns =
            ExitDnsOverride::new(RouteTool::Ip, "latchet0", resolv.clone(), record.clone());
        dns.apply(Ipv4Addr::new(1, 1, 1, 1), &recorder);
        assert_eq!(dns.active(), Some(Ipv4Addr::new(1, 1, 1, 1)));
        let updated = std::fs::read_to_string(&resolv).expect("updated");
        assert!(updated.contains(EXIT_DNS_MARKER));
        assert!(updated.contains("nameserver 1.1.1.1"));
        assert!(updated.contains("search corp.example"));
        assert!(!updated.contains("192.168.1.1"));

        dns.remove(&recorder);
        assert_eq!(dns.active(), None);
        assert_eq!(
            std::fs::read_to_string(&resolv).expect("restored"),
            original
        );
        assert!(!record.exists());
        let _ = std::fs::remove_file(&resolv);
    }

    #[test]
    fn exit_dns_override_uses_resolvectl_for_systemd_resolved() {
        let resolv = record_path("exit-dns-stub");
        let record = record_path("exit-dns-stub-rec");
        std::fs::write(&resolv, "nameserver 127.0.0.53\n").expect("write stub");
        let recorder = Recorder::default();
        let mut dns =
            ExitDnsOverride::new(RouteTool::Ip, "latchet0", resolv.clone(), record.clone());
        dns.apply(Ipv4Addr::new(9, 9, 9, 9), &recorder);
        assert_eq!(dns.active(), Some(Ipv4Addr::new(9, 9, 9, 9)));
        assert_eq!(
            take(&recorder),
            [
                "resolvectl dns latchet0 9.9.9.9",
                "resolvectl default-route latchet0 true",
                "resolvectl domain latchet0 ~.",
            ]
        );
        dns.remove(&recorder);
        assert_eq!(
            take(&recorder),
            [
                "resolvectl default-route latchet0 false",
                "resolvectl revert latchet0",
            ]
        );
        assert!(!record.exists());
        let _ = std::fs::remove_file(&resolv);
    }

    #[test]
    fn exit_dns_override_recovers_after_crash_only_if_marker_present() {
        let resolv = record_path("exit-dns-crash-resolv");
        let record = record_path("exit-dns-crash-bak");
        let original = "nameserver 192.168.1.1\n";
        std::fs::write(&record, original).expect("backup");
        std::fs::write(&resolv, format!("{EXIT_DNS_MARKER}\nnameserver 1.1.1.1\n"))
            .expect("marked");
        let recorder = Recorder::default();
        let mut dns =
            ExitDnsOverride::new(RouteTool::Ip, "latchet0", resolv.clone(), record.clone());
        dns.recover(&recorder);
        assert_eq!(
            std::fs::read_to_string(&resolv).expect("restored"),
            original
        );
        assert!(!record.exists());

        // If user edited resolv.conf after crash, leave their edits intact.
        std::fs::write(&record, original).expect("backup2");
        std::fs::write(&resolv, "nameserver 8.8.8.8\n").expect("user edit");
        dns.recover(&recorder);
        assert_eq!(
            std::fs::read_to_string(&resolv).expect("kept"),
            "nameserver 8.8.8.8\n"
        );
        assert!(!record.exists());
        let _ = std::fs::remove_file(&resolv);
    }
}
