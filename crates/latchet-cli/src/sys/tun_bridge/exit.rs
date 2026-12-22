//! Sending the traffic no other route claims through an exit node.
//!
//! An exit route is a route whose targets hold `0.0.0.0/0`. Installing it as a
//! default route with a large metric would never take effect, because the host's
//! own default route wins, and installing it with a small one would also capture
//! the daemon's transport and every more specific route the host has.
//!
//! On Linux the daemon uses policy routing instead, with two rules placed just
//! before the main table's own rule:
//!
//! 1. the main table, but none of its default routes (`suppress_prefixlength
//!    0`): the LAN, other VPNs and every other specific route keep their path;
//! 2. every packet without the daemon's socket mark goes to a table whose only
//!    route is the default route into the TUN device.
//!
//! Packets of the daemon itself carry the mark, skip both rules and leave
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

use latchet_proto::netmap::Netmap;
use latchet_proto::routes::RouteTarget;
use tracing::{info, warn};

use crate::sys::host_net::BsdRoute;
use crate::tun::{CommandRunner, RouteTool};

/// The routing table that holds the default route into the TUN device.
pub const EXIT_TABLE: u32 = super::EXIT_MARK;
/// Preference of the rule that lets the main table's specific routes win.
pub const PREF_SPECIFIC: u32 = 32700;
/// Preference of the rule that sends unmarked traffic to [EXIT_TABLE].
pub const PREF_TUNNEL: u32 = 32710;
/// Where macOS records the host routes that keep the transport out of the
/// device. `/var/run` is emptied at boot, exactly when the routes are gone too.
pub const BYPASS_RECORD: &str = "/var/run/latchet-exit-routes";
/// Most transport addresses kept out of the device; the rest of a very large
/// map reaches its peers through a relay.
pub const MAX_BYPASS: usize = 64;
/// The two halves of the address space that together replace the default route.
const HALVES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];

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
}

/// The exit node routing of one TUN device, installed while an exit route is
/// offered.
pub struct ExitRules {
    device: String,
    mark: u32,
    tool: RouteTool,
    installed: bool,
    split: Split,
    /// Whether the user was told that another daemon holds the exit routing.
    told_held: bool,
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
            split: Split {
                record,
                ..Split::default()
            },
            told_held: false,
        };
        // The routing of a daemon that still runs is not a leftover.
        if rules.held_elsewhere(runner).is_some() {
            return rules;
        }
        match tool {
            RouteTool::Ip => rules.remove_policy(runner),
            RouteTool::Bsd => rules.remove_recorded(runner),
            // The daemon refuses --exit-node where there is no exit routing.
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
                let output = runner
                    .run("route", &strings(&["-n", "get", "-inet", "1.0.0.0"]))
                    .ok()
                    .filter(|output| output.success)?;
                let route = BsdRoute::parse(&output.stdout)?;
                (route.destination == "0.0.0.0" && route.interface.as_deref() == Some(&device))
                    .then_some(device)?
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
                if !self.told_held {
                    warn!(
                        %device,
                        "another Latchet daemon on this host already sends this machine's traffic through an exit node; this daemon leaves it to that one"
                    );
                    self.told_held = true;
                }
                return;
            }
        }
        match self.tool {
            RouteTool::Ip => {
                if !self.installed {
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

    fn install_policy(&mut self, runner: &dyn CommandRunner) {
        for args in self.add_commands() {
            if let Err(error) = run(runner, "ip", &args) {
                warn!(%error, "the exit node rules could not be installed");
                self.remove_policy(runner);
                return;
            }
        }
        self.installed = true;
        info!(
            device = %self.device,
            "traffic that no more specific route claims now goes through the exit node"
        );
    }

    fn remove_policy(&self, runner: &dyn CommandRunner) {
        // Each command fails harmlessly when its rule or route is not there.
        for args in self.remove_commands() {
            let _ = run(runner, "ip", &args);
        }
    }

    /// The `ip` arguments that install the rules, in order.
    pub fn add_commands(&self) -> Vec<Vec<String>> {
        let table = EXIT_TABLE.to_string();
        vec![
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
            strings(&[
                "rule",
                "add",
                "pref",
                &PREF_TUNNEL.to_string(),
                "not",
                "fwmark",
                &format!("{:#x}", self.mark),
                "table",
                &table,
            ]),
        ]
    }

    /// The `ip` arguments that remove the rules again, in order.
    pub fn remove_commands(&self) -> Vec<Vec<String>> {
        let table = EXIT_TABLE.to_string();
        vec![
            strings(&[
                "rule",
                "del",
                "pref",
                &PREF_TUNNEL.to_string(),
                "not",
                "fwmark",
                &format!("{:#x}", self.mark),
                "table",
                &table,
            ]),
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
        ]
    }

    fn install_split(&mut self, transport: &[Ipv4Addr], runner: &dyn CommandRunner) {
        let Some(next_hop) = self.original_next_hop(runner) else {
            warn!("the exit node is not used: this machine has no default route to keep the daemon's own traffic on");
            return;
        };
        self.split.next_hop = Some(next_hop);
        self.update_bypass(transport, runner);
        for half in HALVES {
            if let Err(error) = run(runner, "route", &self.half_command(half, true)) {
                warn!(%error, "the exit node routes could not be installed");
                self.remove_split(runner);
                return;
            }
        }
        self.installed = true;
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
        let mut wanted: Vec<Ipv4Addr> = transport.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        wanted.truncate(MAX_BYPASS);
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
        let Ok(output) = runner.run(
            "route",
            &strings(&["-n", "get", "-inet", &address.to_string()]),
        ) else {
            return false;
        };
        let Some(route) = BsdRoute::parse(&output.stdout).filter(|_| output.success) else {
            return false;
        };
        route.destination == "default"
            || HALVES
                .iter()
                .any(|half| half.split('/').next() == Some(route.destination.as_str()))
            || route.interface.as_deref() == Some(self.device.as_str())
    }

    fn remove_split(&mut self, runner: &dyn CommandRunner) {
        for half in HALVES {
            let _ = run(runner, "route", &self.half_command(half, false));
        }
        if let Some(next_hop) = self.split.next_hop.take() {
            for address in std::mem::take(&mut self.split.bypass) {
                let _ = run(runner, "route", &bypass_command(address, &next_hop, false));
            }
        }
        let _ = std::fs::remove_file(&self.split.record);
    }

    /// Removes the host routes a previous run recorded.
    fn remove_recorded(&mut self, runner: &dyn CommandRunner) {
        let Ok(text) = std::fs::read_to_string(&self.split.record) else {
            return;
        };
        for line in text.lines().take(MAX_BYPASS) {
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

    /// Records the device and the host routes. The device line tells another
    /// daemon on this host that this one's exit routing is in place.
    fn write_record(&self, next_hop: &NextHop) {
        if self.split.bypass.is_empty() && !self.installed {
            let _ = std::fs::remove_file(&self.split.record);
            return;
        }
        let mut text = format!("device {}\n", self.device);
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

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn run(runner: &dyn CommandRunner, program: &str, args: &[String]) -> std::io::Result<()> {
    let output = runner.run(program, args)?;
    if output.success {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "{program} {} failed: {}",
        args.join(" "),
        output.stderr.trim()
    )))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::tun::CommandOutput;

    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
        fail_on: Option<&'static str>,
        /// `route -n get` answers by the last argument.
        lookups: Vec<(&'static str, &'static str)>,
    }

    impl CommandRunner for Recorder {
        fn run(&self, program: &str, args: &[String]) -> std::io::Result<CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            if matches!(args.get(1).map(String::as_str), Some("get" | "show")) {
                let target = args.last().cloned().unwrap_or_default();
                let answer = self
                    .lookups
                    .iter()
                    .find(|(address, _)| *address == target)
                    .map(|(_, answer)| *answer);
                return Ok(CommandOutput {
                    success: answer.is_some(),
                    stdout: answer.unwrap_or_default().to_owned(),
                    stderr: String::new(),
                });
            }
            let failed = self.fail_on.is_some_and(|needle| line.contains(needle));
            self.calls.lock().expect("lock").push(line);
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
        let recorder = Recorder::default();
        let mut rules = linux(&recorder, 0x4c54);
        // Leftovers of an earlier run are cleared first.
        assert_eq!(take(&recorder).len(), 3);
        rules.set(false, &[], &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &[], &recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip route replace default dev latchet0 table 19540",
                "ip rule add pref 32700 table main suppress_prefixlength 0",
                "ip rule add pref 32710 not fwmark 0x4c54 table 19540",
            ]
        );
        assert!(rules.installed());
        rules.set(true, &[], &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(false, &[], &recorder);
        assert_eq!(
            take(&recorder),
            [
                "ip rule del pref 32710 not fwmark 0x4c54 table 19540",
                "ip rule del pref 32700 table main suppress_prefixlength 0",
                "ip route del default dev latchet0 table 19540",
            ]
        );
        assert!(!rules.installed());
    }

    /// Half-installed rules would send traffic to an empty table or skip the
    /// specific routes, so a failure removes everything again.
    #[test]
    fn a_failed_rule_leaves_nothing_behind() {
        let recorder = Recorder {
            fail_on: Some("rule add pref 32710"),
            ..Recorder::default()
        };
        let mut rules = linux(&recorder, 7);
        take(&recorder);
        rules.set(true, &[], &recorder);
        let calls = take(&recorder);
        assert!(!rules.installed());
        assert_eq!(calls.len(), 6, "{calls:?}");
        assert!(calls[3..].iter().all(|line| line.contains(" del ")));
    }

    const DEFAULT_ROUTE: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: 172.20.10.1\n  interface: en0\n";
    const VIA_DEFAULT: &str = "   route to: 10.9.120.103\ndestination: default\n       mask: default\n    gateway: 172.20.10.1\n  interface: en0\n";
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
            ]
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("record"),
            "device utun5\n10.9.120.103 gateway 172.20.10.1\n203.0.113.7 gateway 172.20.10.1\n"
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
                "route -n delete -inet -net 0.0.0.0/1 -interface utun5",
                "route -n delete -inet -net 128.0.0.0/1 -interface utun5",
                "route -n delete -inet -host 10.9.120.103 172.20.10.1",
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
            lookups: vec![("19540", "default dev latchet0 scope link \n")],
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(
            RouteTool::Ip,
            "latchet1",
            7,
            record_path("stale"),
            &recorder,
        );
        assert_eq!(take(&recorder).len(), 3);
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
            lookups: vec![
                ("default", DEFAULT_ROUTE),
                ("1.0.0.0", "   route to: 1.0.0.0\ndestination: 0.0.0.0\n       mask: 128.0.0.0\n  interface: utun3\n"),
            ],
            ..Recorder::default()
        };
        let mut rules = ExitRules::with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
        assert!(take(&recorder).is_empty());
        rules.set(true, &[], &recorder);
        assert!(!rules.installed());
        assert!(take(&recorder).is_empty());
        assert!(record.exists());
        let _ = std::fs::remove_file(&record);
    }

    /// The host routes outlive a crash; the next start removes what the record
    /// of the previous run lists, and nothing else.
    #[test]
    fn macos_removes_the_recorded_routes_of_a_crashed_run() {
        let record = record_path("crash");
        std::fs::write(
            &record,
            "10.9.120.103 gateway 172.20.10.1\n198.51.100.4 interface en0\nnonsense\n",
        )
        .expect("record");
        let recorder = Recorder::default();
        let rules = ExitRules::with_tool(RouteTool::Bsd, "utun7", 0, record.clone(), &recorder);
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

    /// A half that fails to install takes the other half and the host routes
    /// with it.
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
                "route -n delete -inet -net 128.0.0.0/1 -interface utun5",
                "route -n delete -inet -host 10.9.120.103 172.20.10.1",
            ]
        );
        assert!(!record.exists());
    }

    #[test]
    fn only_public_peer_endpoints_are_transport_addresses() {
        assert!(is_public(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(!is_public(Ipv4Addr::new(192, 168, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(100, 100, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(169, 254, 1, 4)));
        assert!(!is_public(Ipv4Addr::new(10, 0, 0, 1)));
    }
}
