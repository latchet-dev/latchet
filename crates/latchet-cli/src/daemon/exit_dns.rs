//! Who looks up names while this machine's traffic goes through an exit node.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use latchet_proto::identity::NodeId;
use latchet_proto::netmap::Netmap;
use latchet_proto::routes::{decide_outside_route, is_private, is_special, FlowKind};
use latchet_tun::exit_names::{Failure, Standing, Why};

use crate::sys::resolver::OtherLink;

/// Who looks up the names that programs on this machine use.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitDnsView {
    /// `exit` when the exit node looks them up; `partial` when another DNS
    /// server gets some of them as well; `local` when this machine still asks
    /// its own servers; `failing` when names cannot be looked up.
    pub state: String,
    /// Why, unless the state is `exit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ExitDnsView {
    fn new(state: &str, reason: Option<String>) -> Self {
        Self {
            state: state.to_owned(),
            reason,
        }
    }

    /// What `latchet status` says after `names`.
    pub fn line(&self, router: &str) -> String {
        let reason = self.reason.as_deref();
        match self.state.as_str() {
            "exit" => format!("looked up by {router}"),
            "partial" => format!(
                "looked up by {router}, {}",
                reason.unwrap_or("but not all of them")
            ),
            "failing" => format!("not working: {}.", reason.unwrap_or("no answer")),
            _ => {
                let still =
                    format!("still looked up by this machine's own DNS servers, not by {router}");
                match reason {
                    Some(reason) => format!("{still}: {reason}."),
                    None => format!("{still}."),
                }
            }
        }
    }
}

/// The view for who looks up names now. `own` is that of the DNS servers of
/// this machine, `others` what else gets names while an exit node does.
pub(super) fn standing_view(
    standing: Standing,
    name_of: impl Fn(NodeId) -> String,
    others: &[OtherLink],
    mut own: ExitDnsView,
) -> ExitDnsView {
    let (exit, failure) = match standing {
        Standing::Exit(_) => return shared_view(others),
        Standing::Failing(exit, failure) => (name_of(exit), failure),
        Standing::Undecided => return own,
        Standing::Own(why) => {
            if own.state == "local" {
                own.reason = why_local(why, name_of);
            }
            return own;
        }
    };
    let reason = format!(
        "{exit} {}. {}, or run latchet set exit-node off",
        failure_text(failure),
        failure_hint(&exit, failure)
    );
    ExitDnsView::new("failing", Some(reason))
}

/// What is wrong with the lookups of an exit node, after its name.
pub(super) fn failure_text(failure: Failure) -> &'static str {
    match failure {
        Failure::Unreachable => "does not answer",
        Failure::Resolver => "got no answer from its DNS server",
        Failure::NotAllowed => "has no approved exit route for this machine",
        Failure::RouterOff => "does not forward traffic",
        Failure::Withdrawn => "stopped looking up names",
        Failure::UsesExit => "uses an exit node itself",
    }
}

/// What to do about it.
pub(super) fn failure_hint(exit: &str, failure: Failure) -> String {
    match failure {
        Failure::Unreachable => format!("Check that {exit} is running"),
        Failure::Resolver => format!("Check DNS on {exit}"),
        Failure::NotAllowed => String::from("Ask an administrator for one"),
        Failure::RouterOff => format!("Run latchet set router on on {exit}"),
        Failure::Withdrawn => format!("Run latchet update on {exit}"),
        Failure::UsesExit => format!("Run latchet set exit-node off on {exit}"),
    }
}

fn why_local(why: Why, name_of: impl Fn(NodeId) -> String) -> Option<String> {
    Some(match why {
        Why::NoExit => return None,
        Why::Away => String::from("the network has not connected since Latchet started"),
        Why::System => String::from(
            "that needs Linux with systemd-resolved as its DNS service and Latchet connected to it",
        ),
        Why::Old(_) => String::from("it needs Latchet 0.2.9 or later. Run latchet update on it"),
        Why::NotOffered(exit) => format!(
            "{} uses an exit node itself. Run latchet set exit-node off there",
            name_of(exit)
        ),
    })
}

/// Most domains of one link in the text.
const SHOWN_DOMAINS: usize = 3;

/// The view while an exit node looks up names. systemd-resolved prefers the
/// link with the longest matching domain and asks all links with the same one.
fn shared_view(others: &[OtherLink]) -> ExitDnsView {
    let asked: Vec<String> = others
        .iter()
        .map(|other| {
            let place = (other.link.as_deref())
                .unwrap_or("the DNS server in the settings of systemd-resolved");
            if other.domains.iter().any(|domain| domain == ".") {
                return format!("but {place} gets every name as well");
            }
            let mut domains = other.domains[..other.domains.len().min(SHOWN_DOMAINS)].join(", ");
            if other.domains.len() > SHOWN_DOMAINS {
                domains.push_str(" and others");
            }
            format!("except names under {domains}: {place} takes those")
        })
        .collect();
    match asked.is_empty() {
        true => ExitDnsView::new("exit", None),
        false => ExitDnsView::new("partial", Some(asked.join(", "))),
    }
}

/// The DNS servers the programs on this machine ask directly, and whether a
/// packet to each enters the tunnel `device`.
pub(super) fn own_servers(device: &str) -> Vec<(Ipv4Addr, bool)> {
    let text = std::fs::read_to_string(crate::tun::RESOLV_PATH).unwrap_or_default();
    crate::sys::host_net::parse_nameservers(&text)
        .into_iter()
        .map(|server| {
            let through = crate::sys::host_net::route_get(server).ok().flatten();
            (server, through.as_deref() == Some(device))
        })
        .collect()
}

/// The view while this machine asks its own DNS servers, see [own_servers].
pub(super) fn own_servers_view(
    router: &str,
    servers: &[(Ipv4Addr, bool)],
    map: Option<&Netmap>,
    pinned: Option<NodeId>,
) -> ExitDnsView {
    let routes = map
        .and_then(|map| map.self_node.routes_out.as_deref())
        .unwrap_or_default();
    // A resolver at a loopback address does not enter the tunnel, and its own
    // servers cannot be seen from here, so nothing is said about them.
    let refused = |server: Ipv4Addr| {
        !is_special(server)
            && !is_private(server)
            && decide_outside_route(map, routes, server, FlowKind::Udp(53), pinned).is_none()
    };
    let none_answers = map.is_some()
        && servers
            .iter()
            .all(|(server, tunnelled)| *tunnelled && refused(*server));
    match servers.first() {
        Some((first, _)) if none_answers => ExitDnsView::new(
            "failing",
            Some(format!(
                "this machine asks the DNS server {first}, which is reached through {router}, and the exit route does not allow udp:53. Ask an administrator to allow it, or run latchet set exit-node off"
            )),
        ),
        _ => ExitDnsView::new("local", None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(ports: &str) -> Netmap {
        let mut map = latchet_tun::dns::block_fixture().2;
        let routes = serde_json::json!([{
            "name": "exit",
            "via": map.peers[0].key.to_hex(),
            "targets": ["0.0.0.0/0"],
            "ports": [ports],
        }]);
        map.self_node.routes_out = Some(serde_json::from_value(routes).expect("routes"));
        map
    }

    #[test]
    fn names_go_to_the_servers_of_this_machine_and_status_says_so() {
        let line = |servers: &[(Ipv4Addr, bool)], map: Option<&Netmap>| {
            own_servers_view("gw", servers, map, None).line("gw")
        };
        let local = "still looked up by this machine's own DNS servers, not by gw.";
        let public = (Ipv4Addr::new(1, 1, 1, 1), true);
        let lan = (Ipv4Addr::new(192, 168, 1, 1), false);
        let stub = (Ipv4Addr::new(127, 0, 0, 53), false);
        let web = map("tcp:443");
        assert_eq!(line(&[lan], Some(&web)), local);
        // What is behind a resolver on this machine is not guessed at.
        assert_eq!(line(&[stub], Some(&web)), local);
        assert_eq!(line(&[], Some(&web)), local);
        assert_eq!(line(&[public], Some(&map("udp:53"))), local);
        assert_eq!(
            line(&[public, lan], Some(&web)),
            local,
            "the second answers"
        );
        assert_eq!(line(&[public], None), local, "the routes are not known");
        assert_eq!(
            line(&[(public.0, false)], Some(&web)),
            local,
            "it goes past the tunnel"
        );
        let refused = own_servers_view("gw", &[public], Some(&web), None);
        assert_eq!(refused.state, "failing");
        let refused = refused.line("gw");
        assert!(
            refused.starts_with("not working: ") && refused.contains("udp:53"),
            "{refused}"
        );
    }

    /// Scripts read this, and an older command line reads a newer daemon.
    #[test]
    fn the_json_field_is_optional_and_holds_state_and_reason() {
        use crate::daemon::view::ExitNodeView;
        let mut view = ExitNodeView::default();
        let without = serde_json::to_value(&view).expect("json");
        assert!(without.get("dns").is_none(), "{without}");
        view.dns = Some(ExitDnsView::new("failing", Some(String::from("why"))));
        let with = serde_json::to_value(&view).expect("json");
        assert_eq!(
            with["dns"],
            serde_json::json!({ "state": "failing", "reason": "why" })
        );
        view.dns = Some(ExitDnsView::new("exit", None));
        view.router = Some(String::from("gw"));
        let with = serde_json::to_value(&view).expect("json");
        assert_eq!(with["dns"], serde_json::json!({ "state": "exit" }));
        assert_eq!(view.names_line().as_deref(), Some("looked up by gw"));
    }

    #[test]
    fn status_says_who_looks_up_names() {
        let exit = NodeId::from_bytes([1; 32]);
        let line = |standing, others: &[OtherLink]| {
            let own = ExitDnsView::new("local", None);
            standing_view(standing, |_| String::from("gw"), others, own).line("gw")
        };
        let taken = |standing| line(standing, &[]);
        assert_eq!(taken(Standing::Exit(exit)), "looked up by gw");
        let other = |link: Option<&str>, domains: &[&str]| OtherLink {
            link: link.map(str::to_owned),
            domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
        };
        assert_eq!(
            line(Standing::Exit(exit), &[other(Some("wlan0"), &["lan"])]),
            "looked up by gw, except names under lan: wlan0 takes those"
        );
        assert_eq!(
            line(Standing::Exit(exit), &[other(None, &["."])]),
            "looked up by gw, but the DNS server in the settings of systemd-resolved gets every name as well"
        );
        let old = taken(Standing::Own(Why::Old(exit)));
        assert!(
            old.starts_with("still looked up by this machine's own DNS servers, not by gw: ")
                && old.contains("latchet update"),
            "{old}"
        );
        assert_eq!(
            taken(Standing::Failing(exit, Failure::Resolver)),
            "not working: gw got no answer from its DNS server. Check DNS on gw, or run latchet set exit-node off."
        );
    }
}
