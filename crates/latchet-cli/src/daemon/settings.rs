//! The settings `latchet set` changes: router, TUN, exit node, gateway, local
//! proxy and relay.
//!
//! They are saved in the node preferences file of the state directory and
//! read at every start, so a service definition never has to carry them. An
//! option of the command that starts the node, or the config file, declares a
//! setting instead: a declaration wins at every start, and `latchet set`
//! refuses to change a declared setting, so there is one answer to which
//! value is in force.

use std::net::{Ipv4Addr, SocketAddr};

use latchet_core::state::NodePreferences;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use serde::{Deserialize, Serialize};

use crate::config::DeclarativeConfig;
use crate::daemon::UpOptions;

/// The settings by the name `latchet set` takes.
pub const NAMES: &[&str] = &[
    "router",
    "tun",
    "exit-node",
    "exit-dns",
    "gateway",
    "local-proxy",
    "relay",
];

/// One requested change, as the command line sends it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetParams {
    /// One of [`NAMES`].
    pub name: String,
    /// `on`, `off`, or for the local proxy also a loopback `ADDRESS:PORT`.
    pub value: String,
}

fn default_relay() -> bool {
    true
}

/// The settings as `latchet set` and `latchet status` report them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsView {
    /// The node offers to forward routed requests.
    pub router: bool,
    /// The TUN device runs.
    pub tun: bool,
    /// This machine's traffic goes through an exit node when an approved route
    /// offers one.
    #[serde(default)]
    pub exit_node: bool,
    /// Optional public IPv4 DNS server forced through the exit tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_dns: Option<String>,
    /// The node serves public ingress entries.
    pub gateway: bool,
    /// Address of the local proxy, when it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_proxy: Option<String>,
    /// The daemon offers to host peer relays for other nodes in the network.
    #[serde(default = "default_relay")]
    pub relay: bool,
    /// Settings that the start command or the config file declares.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared: Vec<String>,
    /// Why the last change could not be applied; the node runs with the
    /// settings it had before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObject>,
}

impl Default for SettingsView {
    fn default() -> Self {
        Self {
            router: false,
            tun: false,
            exit_node: false,
            exit_dns: None,
            gateway: false,
            local_proxy: None,
            relay: true,
            declared: Vec::new(),
            error: None,
        }
    }
}

/// A parsed change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Switch the router role.
    Router(bool),
    /// Switch the TUN device.
    Tun(bool),
    /// Send this machine's traffic through an exit node.
    ExitNode(bool),
    /// Force DNS through the exit tunnel using a user-chosen public IPv4 server,
    /// or disable the override.
    ExitDns(Option<Ipv4Addr>),
    /// Switch the public ingress gateway.
    Gateway(bool),
    /// Serve the local proxy on this address, or stop it.
    LocalProxy(Option<SocketAddr>),
    /// Switch peer-relay hosting on or off.
    Relay(bool),
}

impl Change {
    /// The name `latchet set` takes for this setting.
    pub fn name(self) -> &'static str {
        match self {
            Change::Router(_) => "router",
            Change::Tun(_) => "tun",
            Change::ExitNode(_) => "exit-node",
            Change::ExitDns(_) => "exit-dns",
            Change::Gateway(_) => "gateway",
            Change::LocalProxy(_) => "local-proxy",
            Change::Relay(_) => "relay",
        }
    }

    /// Parses a name and value from the command line.
    pub fn parse(params: &SetParams) -> Result<Self, ErrorObject> {
        let switch = || match params.value.as_str() {
            "on" => Ok(true),
            "off" => Ok(false),
            other => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{other} is not on or off."),
            )
            .with_hint(format!("Run latchet set {} on, or off.", params.name))),
        };
        match params.name.as_str() {
            "router" => Ok(Change::Router(switch()?)),
            "tun" => Ok(Change::Tun(switch()?)),
            "exit-node" => Ok(Change::ExitNode(switch()?)),
            "exit-dns" => match params.value.as_str() {
                "off" => Ok(Change::ExitDns(None)),
                other => {
                    let ip: Ipv4Addr = other.parse().map_err(|_| {
                        ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            format!("{other} is not off or a public IPv4 address."),
                        )
                        .with_hint("Run latchet set exit-dns 1.1.1.1, or off.")
                    })?;
                    if !crate::sys::tun_bridge::exit::is_public_ipv4(ip) {
                        return Err(ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            format!(
                                "{ip} is not a public IPv4 address; a local address bypasses the exit node."
                            ),
                        )
                        .with_hint("Pick a public IPv4 DNS server, such as 1.1.1.1 or 9.9.9.9, or run latchet set exit-dns off."));
                    }
                    Ok(Change::ExitDns(Some(ip)))
                }
            },
            "gateway" => Ok(Change::Gateway(switch()?)),
            "local-proxy" => match params.value.as_str() {
                "off" => Ok(Change::LocalProxy(None)),
                other => crate::config::parse_local_proxy(other)
                    .map(|addr| Change::LocalProxy(Some(addr)))
                    .map_err(|why| {
                        ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            format!("{other} is not on, off or a loopback address: {why}."),
                        )
                        .with_hint("Run latchet set local-proxy on, off, or 127.0.0.1:PORT.")
                    }),
            },
            "relay" => Ok(Change::Relay(switch()?)),
            other => Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{other} is not a setting."),
            )
            .with_hint(format!("The settings are {}.", NAMES.join(", ")))),
        }
    }

    /// The preferences with this change made.
    pub fn applied_to(self, mut preferences: NodePreferences) -> NodePreferences {
        match self {
            Change::Router(on) => preferences.router = on,
            Change::Tun(on) => preferences.tun = on,
            Change::ExitNode(on) => preferences.exit_node = on,
            Change::ExitDns(dns) => preferences.exit_dns = dns,
            Change::Gateway(on) => preferences.gateway = on,
            Change::LocalProxy(addr) => preferences.local_proxy = addr,
            Change::Relay(on) => preferences.relay = Some(on),
        }
        preferences
    }
}

/// Declarations that stay fixed until restart. Router and relay reload with the file.
pub fn startup_declarations(options: &UpOptions, desired: &DeclarativeConfig) -> Vec<String> {
    let mut names = Vec::new();
    if options.tun {
        names.push(String::from("tun"));
    }
    if options.exit_node {
        names.push(String::from("exit-node"));
    }
    if options.gateway {
        names.push(String::from("gateway"));
    }
    if options.local_proxy.is_some() || desired.local_proxy.is_some() {
        names.push(String::from("local-proxy"));
    }
    names
}

/// The refusal for a change to a declared setting.
pub fn declared_error(name: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("{name} is set by the command or the config file that starts this node, so latchet set cannot change it."),
    )
    .with_hint("Change it where the node is started, or start the node without it.")
}

/// Refuses the exit node where the platform has no routing for it.
pub fn exit_node_supported() -> Result<(), ErrorObject> {
    if crate::sys::tun_bridge::exit_available() {
        return Ok(());
    }
    Err(ErrorObject::new(
        ErrorCode::Unsupported,
        "Sending this machine's traffic through an exit node only works on Linux and macOS.",
    )
    .with_hint("Point the apps that need the exit node at the address latchet proxy prints."))
}

/// The refusal of `--exit-node` on a node without TUN mode.
pub fn exit_node_needs_tun() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        "--exit-node needs --tun: the traffic goes to the exit node through the TUN device.",
    )
    .with_hint("Add --tun, or run latchet set tun on first.")
}

/// The start options with the saved settings added; a declaration wins.
///
/// Saved TUN brings the DNS answerer with it, as the installer always did.
pub fn with_saved(options: &UpOptions, saved: &NodePreferences) -> UpOptions {
    let mut effective = options.clone();
    if saved.tun && !options.tun {
        effective.tun = true;
        effective.dns = true;
    }
    effective.exit_node |= saved.exit_node;
    if effective.exit_dns.is_none() {
        effective.exit_dns = saved.exit_dns;
    }
    effective.gateway |= saved.gateway;
    effective
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(name: &str, value: &str) -> SetParams {
        SetParams {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn every_setting_takes_on_and_off() {
        for name in NAMES {
            if *name == "exit-dns" {
                let ip = Change::parse(&params(name, "1.1.1.1")).expect("public ip");
                let off = Change::parse(&params(name, "off")).expect("off");
                assert_eq!(ip.name(), *name);
                assert_eq!(off.name(), *name);
                assert_ne!(ip, off);
                continue;
            }
            let on = Change::parse(&params(name, "on")).expect("on");
            let off = Change::parse(&params(name, "off")).expect("off");
            assert_eq!(on.name(), *name);
            assert_eq!(off.name(), *name);
            assert_ne!(on, off);
        }
    }

    #[test]
    fn exit_dns_requires_a_public_ipv4_address_or_off() {
        assert_eq!(
            Change::parse(&params("exit-dns", "1.1.1.1")).expect("public"),
            Change::ExitDns(Some(Ipv4Addr::new(1, 1, 1, 1)))
        );
        assert_eq!(
            Change::parse(&params("exit-dns", "off")).expect("off"),
            Change::ExitDns(None)
        );
        assert!(Change::parse(&params("exit-dns", "192.168.1.1")).is_err());
        assert!(Change::parse(&params("exit-dns", "127.0.0.53")).is_err());
        assert!(Change::parse(&params("exit-dns", "100.64.0.1")).is_err());
        assert!(Change::parse(&params("exit-dns", "on")).is_err());
    }

    #[test]
    fn the_local_proxy_takes_an_address() {
        let change = Change::parse(&params("local-proxy", "127.0.0.1:9000")).expect("address");
        assert_eq!(
            change,
            Change::LocalProxy(Some("127.0.0.1:9000".parse().expect("addr")))
        );
        assert!(Change::parse(&params("local-proxy", "0.0.0.0:9000")).is_err());
    }

    #[test]
    fn unknown_names_and_values_are_refused() {
        let error = Change::parse(&params("exit", "on")).expect_err("unknown");
        assert!(error
            .hint
            .contains("router, tun, exit-node, exit-dns, gateway, local-proxy, relay"));
        assert!(Change::parse(&params("tun", "yes")).is_err());
        assert!(Change::parse(&params("relay", "maybe")).is_err());
    }

    #[test]
    fn a_change_touches_only_its_setting() {
        let before = NodePreferences {
            router: true,
            ..NodePreferences::default()
        };
        let after = Change::Tun(true).applied_to(before);
        assert!(after.router && after.tun && !after.gateway && after.local_proxy.is_none());
        assert!(!after.exit_node);
        let after = Change::ExitNode(true).applied_to(before);
        assert!(after.router && after.exit_node && !after.tun);
        assert!(!Change::ExitNode(false).applied_to(after).exit_node);
        let after = Change::ExitDns(Some(Ipv4Addr::new(1, 1, 1, 1))).applied_to(before);
        assert_eq!(after.exit_dns, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(Change::ExitDns(None).applied_to(after).exit_dns, None);
    }
}
