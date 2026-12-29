//! The settings `latchet set` changes: router, TUN, exit node, gateway, local
//! proxy and relay.
//!
//! They are saved in the node preferences file of the state directory and
//! read at every start, so a service definition never has to carry them. An
//! option of the command that starts the node, or the config file, declares a
//! setting instead: a declaration wins at every start, and `latchet set`
//! refuses to change a declared setting, so there is one answer to which
//! value is in force.

use std::net::SocketAddr;

use latchet_core::state::{ExitNodePreference, NodePreferences};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use serde::{Deserialize, Serialize};

use crate::config::DeclarativeConfig;
use crate::daemon::UpOptions;

/// The settings by the name `latchet set` takes.
pub const NAMES: &[&str] = &[
    "router",
    "tun",
    "exit-node",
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
    /// Exit node selection mode: `off`, `auto`, or `pinned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_mode: Option<String>,
    /// Pinned exit router name or node key, when `exit_node_mode` is `pinned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_peer: Option<String>,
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
            exit_node_mode: None,
            exit_node_peer: None,
            gateway: false,
            local_proxy: None,
            relay: true,
            declared: Vec::new(),
            error: None,
        }
    }
}

/// How `--exit-node` was passed at daemon startup (or restored from saved state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitNodeStart {
    /// Bare `--exit-node`: enable exit routing while keeping any saved choice
    /// (including a pinned router on the first or a further network).
    Keep,
    /// Explicit value (`off`, `on`/`auto`, or a specific peer name/key).
    Explicit(ExitNodeArg),
}

impl ExitNodeStart {
    /// True when exit-node routing is enabled (`Keep`, `Auto`, or `Peer`).
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Keep => true,
            Self::Explicit(arg) => arg.is_enabled(),
        }
    }

    /// Parses the optional value of `--exit-node[=PEER]`: `None` means the bare
    /// flag (`Keep`), and `Some(raw)` parses an explicit [`ExitNodeArg`].
    pub fn parse_flag(raw: Option<&str>) -> Result<Self, ErrorObject> {
        match raw {
            None => Ok(Self::Keep),
            Some(value) => ExitNodeArg::parse(value).map(Self::Explicit),
        }
    }
}

/// A parsed `exit-node` argument from `latchet set exit-node` or `--exit-node`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitNodeArg {
    /// Disable exit-node routing.
    Off,
    /// Automatically pick an approved exit router.
    Auto,
    /// Pin a specific exit router by peer name or 64-character hex node key.
    Peer(String),
}

impl ExitNodeArg {
    /// True when exit-node routing is enabled (`Auto` or `Peer`).
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Parses a CLI value (`off`, `on`, `auto`, a peer name, or a 64-character hex node key).
    pub fn parse(raw: &str) -> Result<Self, ErrorObject> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "exit-node value cannot be empty.",
            )
            .with_hint("Run latchet set exit-node on, auto, off, or <peer>."));
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{raw:?} is not a valid exit-node setting or peer name."),
            )
            .with_hint("Run latchet set exit-node on, auto, off, or <peer>."));
        }
        match trimmed {
            "off" => Ok(Self::Off),
            "on" | "auto" => Ok(Self::Auto),
            other => Ok(Self::Peer(other.to_owned())),
        }
    }

    /// Converts a persisted preference back into a startup argument.
    pub fn from_preference(pref: ExitNodePreference) -> Option<Self> {
        match pref {
            ExitNodePreference::Off => None,
            ExitNodePreference::Auto => Some(Self::Auto),
            ExitNodePreference::Pinned(key) => Some(Self::Peer(key.to_hex())),
        }
    }

    /// Converts to a `NodePreferences` value when no netmap lookup is needed
    /// (`off`, `auto`, or an explicit 64-character hex node key).
    pub fn to_preference_offline(&self) -> Result<ExitNodePreference, ErrorObject> {
        match self {
            Self::Off => Ok(ExitNodePreference::Off),
            Self::Auto => Ok(ExitNodePreference::Auto),
            Self::Peer(text) => NodeId::from_hex(text)
                .map(ExitNodePreference::Pinned)
                .map_err(|_| {
                    ErrorObject::new(
                        ErrorCode::NotRunning,
                        format!(
                            "Cannot resolve peer name {text:?} while the daemon is not running."
                        ),
                    )
                    .with_hint(
                        "Start the daemon with latchet up, or pass the router's 64-character hex node key.",
                    )
                }),
        }
    }
}

/// A parsed change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Switch the router role.
    Router(bool),
    /// Switch the TUN device.
    Tun(bool),
    /// Send this machine's traffic through an exit node (off, auto, or a specific peer).
    ExitNode(ExitNodeArg),
    /// Switch the public ingress gateway.
    Gateway(bool),
    /// Serve the local proxy on this address, or stop it.
    LocalProxy(Option<SocketAddr>),
    /// Switch peer-relay hosting on or off.
    Relay(bool),
}

impl Change {
    /// The name `latchet set` takes for this setting.
    pub fn name(&self) -> &'static str {
        match self {
            Change::Router(_) => "router",
            Change::Tun(_) => "tun",
            Change::ExitNode(_) => "exit-node",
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
            "exit-node" => Ok(Change::ExitNode(ExitNodeArg::parse(&params.value)?)),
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
            Change::ExitNode(ExitNodeArg::Off) => {
                preferences.set_exit_node_preference(ExitNodePreference::Off);
            }
            Change::ExitNode(ExitNodeArg::Auto) => {
                preferences.set_exit_node_preference(ExitNodePreference::Auto);
            }
            Change::ExitNode(ExitNodeArg::Peer(ref raw)) => {
                if let Ok(key) = NodeId::from_hex(raw) {
                    preferences.set_exit_node_preference(ExitNodePreference::Pinned(key));
                }
            }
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
    if options.exit_node.is_some() {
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
        "Sending this machine's traffic through an exit node only works on Linux, macOS and Windows.",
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
    match effective.exit_node {
        None => {
            effective.exit_node = ExitNodeArg::from_preference(saved.exit_node_preference())
                .map(ExitNodeStart::Explicit);
        }
        Some(ExitNodeStart::Keep) => {
            // Bare --exit-node keeps any saved choice on the first network; if
            // the first network has exit off, leave `Keep` so daemon startup can
            // still preserve a saved choice on a further network before falling
            // back to automatic mode.
            if let Some(arg) = ExitNodeArg::from_preference(saved.exit_node_preference()) {
                effective.exit_node = Some(ExitNodeStart::Explicit(arg));
            }
        }
        Some(ExitNodeStart::Explicit(_)) => {}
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
            let on = Change::parse(&params(name, "on")).expect("on");
            let off = Change::parse(&params(name, "off")).expect("off");
            assert_eq!(on.name(), *name);
            assert_eq!(off.name(), *name);
            assert_ne!(on, off);
        }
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
            .contains("router, tun, exit-node, gateway, local-proxy, relay"));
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
        assert!(after.exit_node_preference().is_off());
        let after = Change::ExitNode(ExitNodeArg::Auto).applied_to(before);
        assert!(
            after.router && after.exit_node_preference() == ExitNodePreference::Auto && !after.tun
        );
        assert!(Change::ExitNode(ExitNodeArg::Off)
            .applied_to(after)
            .exit_node_preference()
            .is_off());
        let key = NodeId::from_bytes([0x11; 32]);
        let pinned = Change::ExitNode(ExitNodeArg::Peer(key.to_hex())).applied_to(before);
        assert_eq!(
            pinned.exit_node_preference(),
            ExitNodePreference::Pinned(key)
        );
    }

    #[test]
    fn exit_node_setting_parses_off_on_auto_peer_and_key() {
        assert_eq!(
            Change::parse(&params("exit-node", "off")).expect("off"),
            Change::ExitNode(ExitNodeArg::Off)
        );
        assert_eq!(
            Change::parse(&params("exit-node", "on")).expect("on"),
            Change::ExitNode(ExitNodeArg::Auto)
        );
        assert_eq!(
            Change::parse(&params("exit-node", "auto")).expect("auto"),
            Change::ExitNode(ExitNodeArg::Auto)
        );
        assert_eq!(
            Change::parse(&params("exit-node", "eu-gw")).expect("peer"),
            Change::ExitNode(ExitNodeArg::Peer(String::from("eu-gw")))
        );
        let key = NodeId::from_bytes([0xab; 32]).to_hex();
        assert_eq!(
            Change::parse(&params("exit-node", &key)).expect("key"),
            Change::ExitNode(ExitNodeArg::Peer(key))
        );
        assert!(Change::parse(&params("exit-node", "")).is_err());
        assert!(Change::parse(&params("exit-node", "eu gw")).is_err());
    }
}
