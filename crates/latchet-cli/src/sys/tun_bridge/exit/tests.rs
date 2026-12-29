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
    /// Windows `netsh interface ipv4 show route` table.
    netsh_routes: Mutex<String>,
    /// Windows `netsh interface ipv6 show route` table.
    netsh_routes6: Mutex<String>,
    /// Windows `netsh interface ipv4 show interfaces` table.
    netsh_interfaces: Mutex<String>,
    /// The halves for one interface alone, and that interface.
    scoped: Mutex<BTreeMap<String, String>>,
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

    /// What macOS's `route` does with a half: adding one that exists
    /// changes nothing but still succeeds, and removing one does not look
    /// at its interface.
    fn change_half(&self, args: &[String]) {
        let Some(at) = args.iter().position(|arg| arg == "-net") else {
            return;
        };
        let half = args[at + 1].clone();
        if let Some(scope) = args.iter().position(|arg| arg == "-ifscope") {
            let mut scoped = self.scoped.lock().expect("lock");
            if args[1] == "add" {
                scoped.insert(half, args[scope + 1].clone());
            } else {
                scoped.remove(&half);
            }
            return;
        }
        let mut halves = self.halves.lock().expect("lock");
        if args[1] == "add" {
            let interface = args.last().cloned().unwrap_or_default();
            halves.entry(half).or_insert(interface);
        } else {
            halves.remove(&half);
        }
    }

    fn netstat(&self) -> String {
        let mut table =
            String::from("Destination Gateway Flags Netif Expire\ndefault 172.20.10.1 UGScg en0\n");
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
}

impl CommandRunner for Recorder {
    fn run(&self, program: &str, args: &[String]) -> std::io::Result<CommandOutput> {
        let line = format!("{program} {}", args.join(" "));
        if program == "netstat" {
            return Ok(CommandOutput {
                success: !self.unreadable,
                stdout: self.netstat(),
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
                &self.netsh_routes6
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
        let is_v6 = args.first().map(String::as_str) == Some("-6");
        let is_lookup = if is_v6 {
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
                        self.v6_show_stderr.is_none().then(|| {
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

fn bind(interface: Option<&str>) -> std::io::Result<()> {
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
    assert_eq!(
        take(&recorder),
        [
            "route -n add -inet -net 0.0.0.0/1 -interface utun5",
            "route -n add -inet -net 128.0.0.0/1 -interface utun5",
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
    assert_eq!(
        take(&recorder),
        [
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
    std::fs::write(&record, "device utun3\n10.9.120.103 gateway 172.20.10.1\n").expect("record");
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
    let calls = |recorder: &Recorder| std::mem::take(&mut *recorder.calls.lock().expect("lock"));
    exit.apply(&View::of(&map), |_| true, &recorder);
    calls(&recorder);
    exit.check(&View::of(&map), |_| true, &recorder);
    recorder.unreadable = true;
    exit.check(&View::of(&map), |_| true, &recorder);
    recorder.unreadable = false;
    assert!(calls(&recorder).is_empty(), "nothing moved");

    recorder.lookups[0].1 = "destination: default\n    gateway: 198.51.100.1\n  interface: en5\n";
    exit.check(&View::of(&map), |_| true, &recorder);
    assert!(exit.rules.installed());
    let halves = |verb: &str, interface: &str, gateway: &str| {
        HALVES
            .map(|half| format!("route -n {verb} -inet -ifscope {interface} -net {half} {gateway}"))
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
    recorder.lookups[0].1 = "destination: default\n    gateway: 172.20.10.1\n  interface: en5\n";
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
    let mut rules = with_tool(RouteTool::Bsd, "utun5", 0, record.clone(), &recorder);
    rules.set(true, &recorder);
    assert_eq!(calls(), [scoped("add"), device("add")].concat());
    assert!(rules.moved(&recorder).is_none());
    recorder.scoped.lock().expect("lock").clear();
    assert!(rules.moved(&recorder).is_some());

    // Killed here: the routes of the device go with it.
    recorder.halves.lock().expect("lock").clear();
    let mut next = with_tool(RouteTool::Bsd, "utun6", 0, record.clone(), &recorder);
    assert_eq!(calls(), scoped("delete"));
    assert!(!record.exists());
    next.set(true, &recorder);
    calls();
    next.set(false, &recorder);
    assert_eq!(calls()[2..], scoped("delete"));
}

/// Unbound, the transport would enter the tunnel it carries.
#[test]
fn macos_does_not_use_the_exit_node_when_the_transport_cannot_be_bound() {
    let recorder = Recorder {
        lookups: vec![("default", DEFAULT_ROUTE)],
        ..Recorder::default()
    };
    let refuse = |_: Option<&str>| Err(std::io::Error::from(std::io::ErrorKind::NotFound));
    let mut rules = ExitRules::with_tool(
        RouteTool::Bsd,
        "utun5",
        0,
        record_path("unbound"),
        refuse,
        &recorder,
    );
    rules.set(true, &recorder);
    assert!(!rules.installed());
    assert!(rules.problem.is_some());
    assert!(take(&recorder).is_empty());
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
    let subnet = decide_outside_route(Some(&map), &routes, corp, FlowKind::Tcp(5432), Some(key_b))
        .expect("subnet route");
    assert!(!subnet.is_exit());
    assert_eq!(subnet.routers(), &[key_c]);

    // When pinned router is offline, fail closed: do NOT fail over to online key_b.
    let (map_a_down, routes_down, key_a, _key_b, _key_c) = two_router_exit_map(false, true, true);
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

    switch.resolve_pinned_name(&map);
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
    assert_eq!(*watch.borrow(), None);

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

        // If the away network had no saved exit claim, do not hold traffic.
        exit.check(&away(none.clone()), |_| true, &recorder);
        assert!(
            !exit.switch.outcome().installed,
            "{tag}: must not hold traffic when away network had no exit claim"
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
    static BOUND: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());
    fn record_bind(interface: Option<&str>) -> std::io::Result<()> {
        BOUND
            .lock()
            .expect("lock")
            .push(interface.map(str::to_owned));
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
        [Some(String::from("12"))]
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
            netsh_cmd(
                "interface ipv6 delete route prefix=8000::/1 interface=latchet0 store=active"
            ),
            netsh_cmd(
                "interface ipv4 delete route prefix=0.0.0.0/1 interface=latchet0 store=active"
            ),
            netsh_cmd(
                "interface ipv4 delete route prefix=128.0.0.0/1 interface=latchet0 store=active"
            ),
        ]
    );
    assert_eq!(std::mem::take(&mut *BOUND.lock().expect("lock")), [None]);
}

#[test]
fn windows_picks_default_route_by_route_plus_interface_metric() {
    static BOUND: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());
    fn record_bind(interface: Option<&str>) -> std::io::Result<()> {
        BOUND
            .lock()
            .expect("lock")
            .push(interface.map(str::to_owned));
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
        [Some(String::from("15"))]
    );
}

#[test]
fn windows_follows_network_change_without_removing_half_routes() {
    static BOUND: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());
    fn record_bind(interface: Option<&str>) -> std::io::Result<()> {
        BOUND
            .lock()
            .expect("lock")
            .push(interface.map(str::to_owned));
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
        [Some(String::from("12"))]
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
        [Some(String::from("15"))]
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
    fn refuse(_: Option<&str>) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "cannot bind",
        ))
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
        refuse,
        &recorder,
    );
    rules.set(true, &recorder);
    assert!(!rules.installed());
    assert!(take(&recorder).is_empty());
    assert!(rules.problem.expect("reason").contains("12"));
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
        |_| Ok(()),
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
        |_| Ok(()),
        &recorder,
    );
    rules.set(true, &recorder);
    assert!(!rules.installed());
    assert!(take(&recorder).is_empty());
    assert!(rules.problem.is_some());
}

#[test]
fn windows_a_failed_half_leaves_nothing_behind() {
    static BOUND: Mutex<Vec<Option<String>>> = Mutex::new(Vec::new());
    fn record_bind(interface: Option<&str>) -> std::io::Result<()> {
        BOUND
            .lock()
            .expect("lock")
            .push(interface.map(str::to_owned));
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
            netsh_cmd(
                "interface ipv4 delete route prefix=0.0.0.0/1 interface=latchet0 store=active"
            ),
            netsh_cmd(
                "interface ipv4 delete route prefix=128.0.0.0/1 interface=latchet0 store=active"
            ),
        ]
    );
    assert_eq!(
        std::mem::take(&mut *BOUND.lock().expect("lock")),
        [Some(String::from("12")), None]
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
        |_| Ok(()),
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
        |_| Ok(()),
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
