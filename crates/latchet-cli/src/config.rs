//! Declarative node configuration for `latchet up`.
//!
//! Operators running Latchet under Kubernetes, Docker Compose, or a service
//! supervisor can declare exposed services, local forwards, and the router role
//! in a file (`--config` / `LATCHET_CONFIG`) or in environment variables
//! (`LATCHET_EXPOSE`, `LATCHET_FORWARD`, `LATCHET_ROUTER`) instead of running
//! imperative CLI commands after startup.
//!
//! Two file formats are accepted without adding third-party parser crates:
//! - Line-based syntax; each line takes the same arguments as `latchet expose add` and `latchet forward add` (`expose ...`, `forward ...`, `router on|off`).
//! - JSON (when the first non-whitespace byte is `{`), rejecting unknown fields.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use latchet_core::lan::{is_private, IpNet};
use latchet_core::services::{parse_target as parse_local_target, LocalTarget};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::policy::Proto;
use serde::Deserialize;

use crate::cli::parse_port_list;
use crate::daemon::publications::{MAX_EXPOSE, MAX_FORWARD};

/// Most `--from` ranges one forward takes.
pub(crate) const MAX_FROM: usize = 16;
/// Largest declarative config file accepted by the daemon.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Unique identity of one declared exposed port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExposeKey {
    /// Transport protocol.
    pub proto: Proto,
    /// Published port on the overlay.
    pub overlay_port: u16,
}

/// One declared exposed service after expanding any port list or range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarativeExpose {
    /// Transport protocol.
    pub proto: Proto,
    /// Published port on the overlay.
    pub overlay_port: u16,
    /// Local service target string (`HOST:PORT`).
    pub target: String,
    /// Send a PROXY protocol v2 header (TCP only).
    pub proxy_protocol: bool,
}

impl DeclarativeExpose {
    /// Stable identity of this exposed port.
    pub fn key(&self) -> ExposeKey {
        ExposeKey {
            proto: self.proto,
            overlay_port: self.overlay_port,
        }
    }
}

/// Unique local listener identity of one declared forward.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForwardKey {
    /// TCP port, on the address when one is named and on loopback otherwise.
    Tcp(Option<IpAddr>, u16),
    /// UDP port, with the address as in [ForwardKey::Tcp].
    Udp(Option<IpAddr>, u16),
    /// Local Unix stream socket path.
    Unix(PathBuf),
}

/// Destination of one declared forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardTarget {
    /// A peer node and port inside the network.
    Peer {
        /// Peer node name or NodeId.
        node: String,
        /// Remote overlay port.
        port: u16,
    },
    /// An external target reached through a router node.
    Via {
        /// Router node name or NodeId.
        router: String,
        /// External host name or IP address.
        host: String,
        /// External TCP port.
        port: u16,
    },
}

/// One declared local forward after expanding any port list or range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarativeForward {
    /// Local listener endpoint.
    pub key: ForwardKey,
    /// Destination in or via the network.
    pub target: ForwardTarget,
    /// Ranges that `--from` allows; empty means the default.
    pub from: Vec<IpNet>,
}

/// Complete desired declarative state for one daemon.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclarativeConfig {
    /// Desired exposed ports.
    pub exposes: Vec<DeclarativeExpose>,
    /// Desired local forwards.
    pub forwards: Vec<DeclarativeForward>,
    /// Desired router consent, when declared.
    pub router: Option<bool>,
    /// Desired peer-relay hosting preference, when declared.
    pub relay: Option<bool>,
    /// Address of the local proxy, when declared.
    ///
    /// Read once at start: the listener is not rebound when the file changes.
    pub local_proxy: Option<std::net::SocketAddr>,
}

/// The address `--local-proxy` listens on when it names none.
pub const DEFAULT_LOCAL_PROXY: &str = "127.0.0.1:7378";

/// Reads the value of `--local-proxy`, `LATCHET_LOCAL_PROXY` and the config
/// key: a loopback address and port, or a word that stands for the default.
pub fn parse_local_proxy(text: &str) -> Result<std::net::SocketAddr, String> {
    let text = text.trim();
    let text = match text.to_ascii_lowercase().as_str() {
        "" | "on" | "true" | "1" => DEFAULT_LOCAL_PROXY,
        _ => text,
    };
    let addr: std::net::SocketAddr = text
        .parse()
        .map_err(|_| "write an address and port such as 127.0.0.1:7378".to_owned())?;
    if !addr.ip().is_loopback() || !addr.is_ipv4() {
        return Err(
            "the local proxy takes no password, so it listens on a loopback IPv4 address only"
                .to_owned(),
        );
    }
    if addr.port() == 0 {
        return Err("the port must not be 0".to_owned());
    }
    Ok(addr)
}

impl DeclarativeConfig {
    /// True when nothing is declared.
    pub fn is_empty(&self) -> bool {
        self.exposes.is_empty()
            && self.forwards.is_empty()
            && self.router.is_none()
            && self.relay.is_none()
    }

    /// Merges static (CLI/environment) entries with a file-backed config.
    ///
    /// Duplicate ports or local forward endpoints across sources are refused so
    /// the effective state is never ambiguous. When the file declares `router`,
    /// it takes precedence so live ConfigMap edits can toggle the role.
    pub fn merge(static_cfg: &Self, file_cfg: &Self) -> Result<Self, ErrorObject> {
        let mut combined = Self {
            exposes: Vec::with_capacity(static_cfg.exposes.len() + file_cfg.exposes.len()),
            forwards: Vec::with_capacity(static_cfg.forwards.len() + file_cfg.forwards.len()),
            router: file_cfg.router.or(static_cfg.router),
            relay: static_cfg.relay.or(file_cfg.relay),
            local_proxy: file_cfg.local_proxy.or(static_cfg.local_proxy),
        };
        combined.exposes.extend(static_cfg.exposes.iter().cloned());
        combined.exposes.extend(file_cfg.exposes.iter().cloned());
        combined
            .forwards
            .extend(static_cfg.forwards.iter().cloned());
        combined.forwards.extend(file_cfg.forwards.iter().cloned());
        combined.validate_limits("declarative configuration")?;
        Ok(combined)
    }

    /// Reads an address that only names where forwards listen anyway as no
    /// address, and refuses what that shows to be declared twice.
    pub fn with_usual_bind(mut self, bind: IpAddr) -> Result<Self, ErrorObject> {
        for forward in &mut self.forwards {
            if let ForwardKey::Tcp(address, _) | ForwardKey::Udp(address, _) = &mut forward.key {
                *address = named_address(*address, bind);
            }
        }
        self.validate_limits("declarative configuration")?;
        Ok(self)
    }

    fn validate_limits(&self, source: &str) -> Result<(), ErrorObject> {
        if self.exposes.len() > MAX_EXPOSE {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{source} declares {} exposed ports, which exceeds the limit of {MAX_EXPOSE}.",
                    self.exposes.len()
                ),
            )
            .with_hint("Reduce the number of declared expose entries."));
        }
        if self.forwards.len() > MAX_FORWARD {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{source} declares {} forwards, which exceeds the limit of {MAX_FORWARD}.",
                    self.forwards.len()
                ),
            )
            .with_hint("Reduce the number of declared forward entries."));
        }
        let mut seen_exposes = BTreeSet::new();
        for item in &self.exposes {
            let key = item.key();
            if !seen_exposes.insert(key) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{source} declares {}:{} more than once.",
                        key.proto.as_str(),
                        key.overlay_port
                    ),
                )
                .with_hint("Keep at most one expose entry for each protocol and overlay port."));
            }
        }
        let mut seen_forwards = BTreeSet::new();
        for item in &self.forwards {
            if !seen_forwards.insert(item.key.clone()) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{source} declares local forward {} more than once.",
                        format_forward_key(&item.key)
                    ),
                )
                .with_hint("Keep at most one forward entry for each local port or socket."));
            }
        }
        Ok(())
    }
}

/// Reads and validates a declarative config file from disk.
pub fn load_config_file(path: &Path) -> Result<(Vec<u8>, DeclarativeConfig), ErrorObject> {
    let bytes = std::fs::read(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not read config file {}: {error}.", path.display()),
        )
        .with_hint("Check that --config / LATCHET_CONFIG points to a readable file.")
    })?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "Config file {} is {} bytes, which exceeds the {MAX_CONFIG_BYTES}-byte limit.",
                path.display(),
                bytes.len()
            ),
        )
        .with_hint("Keep the declarative config file under 64 KiB."));
    }
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "Config file {} is not valid UTF-8: {error}.",
                path.display()
            ),
        )
        .with_hint("Save the config file as plain UTF-8 text.")
    })?;
    let source = path.display().to_string();
    let config = parse_config_text(&source, text)?;
    Ok((bytes, config))
}

/// Parses declarative config text (line-based or JSON).
pub fn parse_config_text(source: &str, text: &str) -> Result<DeclarativeConfig, ErrorObject> {
    if text.len() > MAX_CONFIG_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "{source} is {} bytes, which exceeds the {MAX_CONFIG_BYTES}-byte limit.",
                text.len()
            ),
        )
        .with_hint("Keep the declarative config under 64 KiB."));
    }
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(DeclarativeConfig::default());
    }
    let config = if trimmed.starts_with('{') {
        parse_json_config(source, trimmed)?
    } else {
        parse_line_config(source, text)?
    };
    config.validate_limits(source)?;
    Ok(config)
}

/// Parses static declarative entries supplied via CLI flags and environment variables.
pub fn parse_static_config(
    exposes: &[String],
    forwards: &[String],
    router_flag: bool,
    router_env: Option<&str>,
) -> Result<DeclarativeConfig, ErrorObject> {
    let mut config = DeclarativeConfig::default();
    for (index, raw) in split_env_entries(exposes).into_iter().enumerate() {
        let label = format!("LATCHET_EXPOSE item {}", index + 1);
        let tokens = tokenize_line(&label, &raw)?;
        let slice = match tokens.first().map(String::as_str) {
            Some("expose") => &tokens[1..],
            _ => &tokens[..],
        };
        let items = parse_expose_tokens(&label, slice)?;
        config.exposes.extend(items);
    }
    for (index, raw) in split_env_entries(forwards).into_iter().enumerate() {
        let label = format!("LATCHET_FORWARD item {}", index + 1);
        let tokens = tokenize_line(&label, &raw)?;
        let slice = match tokens.first().map(String::as_str) {
            Some("forward") => &tokens[1..],
            _ => &tokens[..],
        };
        let items = parse_forward_tokens(&label, slice)?;
        config.forwards.extend(items);
    }
    config.router = if router_flag {
        Some(true)
    } else if let Some(raw) = router_env {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(parse_bool_switch("LATCHET_ROUTER", trimmed)?)
        }
    } else {
        None
    };
    config.validate_limits("CLI/environment configuration")?;
    Ok(config)
}

/// Splits repeatable CLI values and semicolon/newline-separated env vars into entries.
///
/// Semicolons and newlines separate entries instead of commas because a single
/// expose or forward entry may carry a comma-separated port list like `8080,8081`.
fn split_env_entries(values: &[String]) -> Vec<String> {
    let mut entries = Vec::new();
    for value in values {
        for piece in value.split([';', '\n']) {
            let trimmed = piece.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                entries.push(trimmed.to_owned());
            }
        }
    }
    entries
}

fn parse_line_config(source: &str, text: &str) -> Result<DeclarativeConfig, ErrorObject> {
    let mut config = DeclarativeConfig::default();
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let location = format!("{source}:{line_no}");
        let tokens = tokenize_line(&location, trimmed)?;
        if tokens.is_empty() {
            continue;
        }
        match tokens[0].as_str() {
            "expose" => {
                let items = parse_expose_tokens(&location, &tokens[1..])?;
                config.exposes.extend(items);
            }
            "forward" => {
                let items = parse_forward_tokens(&location, &tokens[1..])?;
                config.forwards.extend(items);
            }
            "router" => {
                if tokens.len() != 2 {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{location}: `router` takes exactly one value (on or off)."),
                    )
                    .with_hint("Write `router on` or `router off`."));
                }
                if config.router.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{location}: `router` is declared more than once."),
                    )
                    .with_hint("Keep a single `router on` or `router off` line."));
                }
                config.router = Some(parse_bool_switch(&location, &tokens[1])?);
            }
            "relay" => {
                if tokens.len() != 2 {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{location}: `relay` takes exactly one value (on or off)."),
                    )
                    .with_hint("Write `relay on` or `relay off`."));
                }
                if config.relay.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{location}: `relay` is declared more than once."),
                    )
                    .with_hint("Keep a single `relay on` or `relay off` line."));
                }
                config.relay = Some(parse_bool_switch(&location, &tokens[1])?);
            }
            "local-proxy" => {
                if tokens.len() > 2 || config.local_proxy.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{location}: `local-proxy` takes at most one address and may appear once."),
                    )
                    .with_hint("Write `local-proxy` or `local-proxy 127.0.0.1:7378`."));
                }
                let raw = tokens.get(1).map(String::as_str).unwrap_or("on");
                config.local_proxy = Some(parse_local_proxy(raw).map_err(|reason| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{location}: `local-proxy` is not usable: {reason}."),
                    )
                    .with_hint("Write `local-proxy` or `local-proxy 127.0.0.1:7378`.")
                })?);
            }
            other => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{location}: unknown directive `{other}`."),
                )
                .with_hint(
                    "Supported directives are `expose`, `forward`, `router`, `relay`, and `local-proxy`.",
                ));
            }
        }
    }
    Ok(config)
}

fn tokenize_line(location: &str, line: &str) -> Result<Vec<String>, ErrorObject> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else if ch == '\\' && q == '"' {
                    if let Some(escaped) = chars.next() {
                        current.push(escaped);
                    } else {
                        return Err(ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            format!("{location}: trailing backslash inside quoted string."),
                        )
                        .with_hint("Close the quoted string before the end of the line."));
                    }
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch.is_ascii_whitespace() {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else {
                    current.push(ch);
                }
            }
        }
    }
    if quote.is_some() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: unterminated quoted string."),
        )
        .with_hint("Close every quote on the same line."));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn parse_bool_switch(location: &str, raw: &str) -> Result<bool, ErrorObject> {
    match raw.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        other => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `{other}` is not a valid router setting."),
        )
        .with_hint("Use `on` or `off` (or `true`/`false`).")),
    }
}

fn parse_expose_tokens(
    location: &str,
    tokens: &[String],
) -> Result<Vec<DeclarativeExpose>, ErrorObject> {
    let mut ports_arg: Option<String> = None;
    let mut as_port: Option<u16> = None;
    let mut target: Option<String> = None;
    let mut udp = false;
    let mut proxy_protocol = false;

    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if token == "--udp" {
            udp = true;
        } else if token == "--proxy-protocol" {
            proxy_protocol = true;
        } else if let Some(val) = token.strip_prefix("--as=") {
            as_port = Some(parse_port_value(location, "--as", val)?);
        } else if token == "--as" {
            i += 1;
            let val = tokens.get(i).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{location}: `--as` requires a port number."),
                )
                .with_hint("Write `--as PORT`, for example `expose 80 --as 8080`.")
            })?;
            as_port = Some(parse_port_value(location, "--as", val)?);
        } else if let Some(val) = token.strip_prefix("--target=") {
            target = Some(val.to_owned());
        } else if token == "--target" {
            i += 1;
            let val = tokens.get(i).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{location}: `--target` requires HOST:PORT (or HOST for a port list)."),
                )
                .with_hint("Write `--target web.default.svc:80`.")
            })?;
            target = Some(val.clone());
        } else if token.starts_with('-') {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: unknown expose option `{token}`."),
            )
            .with_hint("Valid options are `--as`, `--target`, `--udp`, and `--proxy-protocol`."));
        } else if ports_arg.is_none() {
            ports_arg = Some(token.to_owned());
        } else {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: unexpected expose argument `{token}`."),
            )
            .with_hint(
                "Write `expose PORTS [--as PORT] [--target HOST:PORT] [--udp] [--proxy-protocol]`.",
            ));
        }
        i += 1;
    }

    let ports_text = ports_arg.ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `expose` requires a port or port list."),
        )
        .with_hint("Write `expose 8080` or `expose 8080 --target web.default.svc:80`.")
    })?;

    build_exposes(
        location,
        &ports_text,
        as_port,
        target.as_deref(),
        udp,
        proxy_protocol,
    )
}

fn build_exposes(
    location: &str,
    ports_text: &str,
    as_port: Option<u16>,
    target: Option<&str>,
    udp: bool,
    proxy_protocol: bool,
) -> Result<Vec<DeclarativeExpose>, ErrorObject> {
    if udp && proxy_protocol {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `--proxy-protocol` cannot be used with `--udp`."),
        )
        .with_hint("Drop `--udp` to publish a TCP service with PROXY protocol, or drop `--proxy-protocol`."));
    }
    let proto = if udp { Proto::Udp } else { Proto::Tcp };
    let is_list = ports_text.contains(',') || ports_text.contains('-');
    let ports = parse_port_list(ports_text).map_err(|error| prefix_error(location, error))?;

    if is_list {
        if as_port.is_some() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `--as` cannot be combined with a port list or range."),
            )
            .with_hint("Use one `expose` entry per port when renaming with `--as`."));
        }
        let host = match target {
            Some(host) => {
                if host.is_empty() || host.contains(':') {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "{location}: with a port list, `--target` must be a host only, got `{host}`."
                        ),
                    )
                    .with_hint("Write `--target HOST`; each port forwards to the same port on that host."));
                }
                host
            }
            None => "127.0.0.1",
        };
        let mut out = Vec::with_capacity(ports.len());
        for port in ports {
            let full_target = format!("{host}:{port}");
            validate_expose_target(location, &full_target, udp)?;
            out.push(DeclarativeExpose {
                proto,
                overlay_port: port,
                target: full_target,
                proxy_protocol,
            });
        }
        return Ok(out);
    }

    let port = ports[0];
    let overlay_port = as_port.unwrap_or(port);
    let full_target = match target {
        Some(t) => t.to_owned(),
        None => format!("127.0.0.1:{port}"),
    };
    validate_expose_target(location, &full_target, udp)?;
    Ok(vec![DeclarativeExpose {
        proto,
        overlay_port,
        target: full_target,
        proxy_protocol,
    }])
}

fn validate_expose_target(location: &str, target: &str, udp: bool) -> Result<(), ErrorObject> {
    let parsed = parse_local_target(target, "local service")
        .map_err(|error| prefix_error(location, error))?;
    if udp {
        match parsed {
            LocalTarget::Addr(_) => {}
            LocalTarget::Name(host, port) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{location}: UDP expose target `{host}:{port}` must use an IP address, not a hostname."
                    ),
                )
                .with_hint("Use an IP address such as 127.0.0.1:PORT for UDP services."));
            }
        }
    }
    Ok(())
}

fn parse_forward_tokens(
    location: &str,
    tokens: &[String],
) -> Result<Vec<DeclarativeForward>, ErrorObject> {
    let mut positionals: Vec<String> = Vec::new();
    let mut unix: Option<PathBuf> = None;
    let mut via: Option<String> = None;
    let mut udp = false;
    let mut from: Vec<String> = Vec::new();

    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if token == "--udp" {
            udp = true;
        } else if let Some(val) = token.strip_prefix("--from=") {
            from.push(val.to_owned());
        } else if token == "--from" {
            i += 1;
            let val = tokens.get(i).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{location}: `--from` requires a range of addresses."),
                )
                .with_hint("Write `forward 10.0.1.10:5432 db:5432 --from 10.0.1.20/32`.")
            })?;
            from.push(val.clone());
        } else if let Some(val) = token.strip_prefix("--unix=") {
            unix = Some(PathBuf::from(val));
        } else if token == "--unix" {
            i += 1;
            let val = tokens.get(i).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{location}: `--unix` requires a socket path."),
                )
                .with_hint("Write `forward --unix /path/to/sock NODE:PORT`.")
            })?;
            unix = Some(PathBuf::from(val));
        } else if let Some(val) = token.strip_prefix("--via=") {
            via = Some(val.to_owned());
        } else if token == "--via" {
            i += 1;
            let val = tokens.get(i).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{location}: `--via` requires a router node name."),
                )
                .with_hint("Write `forward 15432 10.0.0.5:5432 --via connector`.")
            })?;
            via = Some(val.clone());
        } else if token.starts_with('-') {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: unknown forward option `{token}`."),
            )
            .with_hint("Valid options are `--from`, `--unix`, `--via`, and `--udp`."));
        } else {
            positionals.push(token.to_owned());
        }
        i += 1;
    }

    if let Some(path) = unix {
        if !from.is_empty() {
            return Err(prefix_error(location, from_needs_address()));
        }
        if udp {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `--unix` cannot be combined with `--udp`."),
            )
            .with_hint(
                "Drop `--unix` for a loopback UDP port, or drop `--udp` for a Unix stream socket.",
            ));
        }
        if via.is_some() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `--unix` cannot be combined with `--via`."),
            )
            .with_hint("Use a loopback TCP port with `--via`."));
        }
        if !crate::sys::local_forward::unix_forward_available() {
            return Err(ErrorObject::new(
                ErrorCode::Unsupported,
                format!("{location}: Unix socket forwards are not available on this platform."),
            )
            .with_hint("Use a loopback TCP port instead."));
        }
        if positionals.len() != 1 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `forward --unix PATH` takes one target `NODE:PORT`."),
            )
            .with_hint("Write `forward --unix /run/latchet/db.sock db:5432`."));
        }
        let (node, port) = parse_host_port(location, &positionals[0])?;
        let abs = std::path::absolute(&path).map_err(|error| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: invalid Unix socket path: {error}."),
            )
            .with_hint("Use an absolute UTF-8 path for `--unix`.")
        })?;
        return Ok(vec![DeclarativeForward {
            key: ForwardKey::Unix(abs),
            target: ForwardTarget::Peer { node, port },
            from: Vec::new(),
        }]);
    }

    if positionals.len() != 2 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `forward` requires LOCAL_PORT and TARGET."),
        )
        .with_hint(
            "Write `forward 15432 db:5432` or `forward 15432 10.0.0.5:5432 --via connector`.",
        ));
    }

    let (address, first) =
        split_local(&positionals[0]).map_err(|error| prefix_error(location, error))?;
    let from = lan_sources(address, &from).map_err(|error| prefix_error(location, error))?;
    let second = &positionals[1];
    let is_list = first.contains(',') || first.contains('-');
    if is_list {
        if via.is_some() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `--via` cannot be combined with a port list or range."),
            )
            .with_hint("Write one `forward` entry per port when using `--via`."));
        }
        let locals = parse_port_list(first).map_err(|error| prefix_error(location, error))?;
        let (node, remotes) = match second.rsplit_once(':') {
            Some((node, ports)) => (
                node,
                parse_port_list(ports).map_err(|error| prefix_error(location, error))?,
            ),
            None => (second.as_str(), locals.clone()),
        };
        if node.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `{second}` does not name a node."),
            )
            .with_hint("Write `NODE` or `NODE:PORTS`."));
        }
        if remotes.len() != locals.len() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "{location}: {} local ports do not match {} remote ports on `{node}`.",
                    locals.len(),
                    remotes.len()
                ),
            )
            .with_hint("Give the same number of ports on both sides, or write only NODE."));
        }
        return Ok(locals
            .into_iter()
            .zip(remotes)
            .map(|(local, remote)| DeclarativeForward {
                key: if udp {
                    ForwardKey::Udp(address, local)
                } else {
                    ForwardKey::Tcp(address, local)
                },
                target: ForwardTarget::Peer {
                    node: node.to_owned(),
                    port: remote,
                },
                from: from.clone(),
            })
            .collect());
    }

    let local_port = parse_port_value(location, "LOCAL_PORT", first)?;
    let (host, port) = parse_host_port(location, second)?;
    if let Some(router) = via {
        if udp {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `--via` does not support `--udp`."),
            )
            .with_hint("Drop `--udp` for a TCP route through a router."));
        }
        if router.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{location}: `--via` requires a non-empty router name."),
            ));
        }
        return Ok(vec![DeclarativeForward {
            key: ForwardKey::Tcp(address, local_port),
            target: ForwardTarget::Via { router, host, port },
            from,
        }]);
    }
    Ok(vec![DeclarativeForward {
        key: if udp {
            ForwardKey::Udp(address, local_port)
        } else {
            ForwardKey::Tcp(address, local_port)
        },
        target: ForwardTarget::Peer { node: host, port },
        from,
    }])
}

fn parse_port_value(location: &str, field: &str, raw: &str) -> Result<u16, ErrorObject> {
    let port: u16 = raw.parse().map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `{raw}` is not a valid port number for {field}."),
        )
        .with_hint("Use a port number from 1 to 65535.")
    })?;
    if port == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: port 0 is not valid for {field}."),
        )
        .with_hint("Use a port number from 1 to 65535."));
    }
    Ok(port)
}

fn parse_host_port(location: &str, text: &str) -> Result<(String, u16), ErrorObject> {
    let (host, port_text) = text.rsplit_once(':').ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `{text}` is not HOST:PORT."),
        )
        .with_hint("Write the target as `NODE:PORT`, for example `db:5432`.")
    })?;
    if host.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{location}: `{text}` is missing a host or node name."),
        )
        .with_hint("Write the target as `NODE:PORT`, for example `db:5432`."));
    }
    let port = parse_port_value(location, "target port", port_text)?;
    Ok((host.to_owned(), port))
}

/// Splits `[ADDRESS:]PORTS`, where an IPv6 address is in brackets.
pub(crate) fn split_local(text: &str) -> Result<(Option<IpAddr>, &str), ErrorObject> {
    let Some((address, ports)) = text.rsplit_once(':') else {
        return Ok((None, text));
    };
    let bracketed = address
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'));
    let address = match bracketed {
        Some(inner) => inner.parse().ok().filter(IpAddr::is_ipv6),
        None => address.parse().ok().filter(IpAddr::is_ipv4),
    }
    .ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("\"{text}\" does not start with an address of this machine."),
        )
        .with_hint("Write PORT, 10.0.1.10:PORT or [fd00::5]:PORT.")
    })?;
    Ok((Some(listen_address(address)?), ports))
}

/// The same rules as for `--forward-bind`: one concrete address.
pub(crate) fn listen_address(address: IpAddr) -> Result<IpAddr, ErrorObject> {
    let refused = |why: String| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("A forward cannot listen on {address}: {why}."),
        )
        .with_hint("Name one address of this machine, such as 10.0.1.10.")
    };
    crate::cli::parse_forward_bind(&address.to_string()).map_err(refused)?;
    // Such an address only works with the name of an interface beside it.
    if matches!(address, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80) {
        return Err(
            refused(String::from("it is a link-local address")).with_hint(
                "Use another address of this machine, such as its private IPv6 or IPv4 address.",
            ),
        );
    }
    // An IPv4 address written as IPv6 would slip past the rules above.
    if address.to_canonical() != address {
        return Err(refused(String::from("write the IPv4 address itself")));
    }
    Ok(address)
}

/// The address a command names, unless it is the loopback address that
/// forwards listen on without one: both spellings are the same forward.
pub(crate) fn named_address(address: Option<IpAddr>, bind: IpAddr) -> Option<IpAddr> {
    address.filter(|address| !(address.is_loopback() && *address == bind))
}

/// Who may connect to `address`: the `--from` ranges, or else its subnets.
pub(crate) fn allowed_sources(
    address: IpAddr,
    subnets: Vec<IpNet>,
    from: &[IpNet],
) -> Result<Vec<IpNet>, ErrorObject> {
    if !from.is_empty() {
        return Ok(from.to_vec());
    }
    if subnets.iter().all(IpNet::is_single) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The subnet of {address} is that one address, so say who may connect to it with --from."),
        )
        .with_hint(
            "No other machine is in a /32 or /128 subnet; add --from with the range that should reach it.",
        ));
    }
    Ok(subnets)
}

/// The error for `--from` on a listener only this machine reaches.
fn from_needs_address() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        "--from is for a forward that other machines reach, and this one listens only on this machine.",
    )
    .with_hint("Put an address of the local network before the port, as in 10.0.1.10:5432, or drop --from.")
}

/// Checks the address and `--from` of a forward and reads the ranges.
pub(crate) fn lan_sources(
    address: Option<IpAddr>,
    from: &[String],
) -> Result<Vec<IpNet>, ErrorObject> {
    let Some(address) = address.filter(|address| !address.is_loopback()) else {
        return if from.is_empty() {
            Ok(Vec::new())
        } else {
            Err(from_needs_address())
        };
    };
    if from.len() > MAX_FROM {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("A forward takes at most {MAX_FROM} --from ranges."),
        )
        .with_hint("Use wider ranges."));
    }
    if from.is_empty() && !is_private(address) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "{address} is not a private address, so say who may connect to it with --from."
            ),
        )
        .with_hint(
            "Add --from with the range that should reach it, such as --from 203.0.113.7/32.",
        ));
    }
    from.iter()
        .map(|text| {
            let net: IpNet = text.parse().map_err(|why| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("--from {text} is not a range of addresses: {why}."),
                )
                .with_hint("Write it as 10.0.1.0/24, or 10.0.1.20/32 for one machine.")
            })?;
            if net.is_ipv4() != address.is_ipv4() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("--from {text} can never connect to {address}: one is IPv4 and the other IPv6."),
                )
                .with_hint("Give a range of the same kind as the address the forward listens on."));
            }
            Ok(net)
        })
        .collect()
}

fn prefix_error(location: &str, mut error: ErrorObject) -> ErrorObject {
    error.message = format!("{location}: {}", error.message);
    error
}

fn format_forward_key(key: &ForwardKey) -> String {
    let on = |address: &Option<IpAddr>, port| {
        SocketAddr::new(address.unwrap_or(IpAddr::from([127, 0, 0, 1])), port)
    };
    match key {
        ForwardKey::Tcp(address, port) => format!("tcp:{}", on(address, *port)),
        ForwardKey::Udp(address, port) => format!("udp:{}", on(address, *port)),
        ForwardKey::Unix(path) => format!("unix:{}", path.display()),
    }
}

/// Validates that a UDP expose target resolves to an explicit IP socket address.
pub fn parse_udp_expose_target(target: &str) -> Result<SocketAddr, ErrorObject> {
    match parse_local_target(target, "local service")? {
        LocalTarget::Addr(address) => Ok(address),
        LocalTarget::Name(host, port) => Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("UDP expose target `{host}:{port}` must use an IP address, not a hostname."),
        )
        .with_hint("Use an IP address such as 127.0.0.1:PORT for UDP services.")),
    }
}

// --- JSON format ------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonConfig {
    #[serde(default)]
    expose: Vec<JsonExpose>,
    #[serde(default)]
    forward: Vec<JsonForward>,
    #[serde(default)]
    router: Option<bool>,
    #[serde(default)]
    relay: Option<bool>,
    #[serde(default)]
    local_proxy: Option<JsonLocalProxy>,
}

/// `true` for the default address, or the address itself.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum JsonLocalProxy {
    Switch(bool),
    Address(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonExpose {
    port: u16,
    #[serde(rename = "as", default)]
    as_port: Option<u16>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    udp: bool,
    #[serde(default)]
    proxy_protocol: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonForward {
    #[serde(default)]
    local: Option<u16>,
    #[serde(default)]
    address: Option<IpAddr>,
    #[serde(default)]
    from: Vec<String>,
    #[serde(default)]
    unix: Option<PathBuf>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    via: Option<String>,
    #[serde(default)]
    host: Option<String>,
    port: u16,
    #[serde(default)]
    udp: bool,
}

fn parse_json_config(source: &str, text: &str) -> Result<DeclarativeConfig, ErrorObject> {
    let parsed: JsonConfig = serde_json::from_str(text).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{source}: invalid JSON config: {error}."),
        )
        .with_hint("Check field names and JSON syntax in the declarative config.")
    })?;
    let mut config = DeclarativeConfig {
        exposes: Vec::with_capacity(parsed.expose.len()),
        forwards: Vec::with_capacity(parsed.forward.len()),
        router: parsed.router,
        relay: parsed.relay,
        local_proxy: match parsed.local_proxy {
            None | Some(JsonLocalProxy::Switch(false)) => None,
            Some(JsonLocalProxy::Switch(true)) => {
                Some(parse_local_proxy("on").expect("the default address is a loopback address"))
            }
            Some(JsonLocalProxy::Address(text)) => {
                Some(parse_local_proxy(&text).map_err(|reason| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("{source}: `local_proxy` is not usable: {reason}."),
                    )
                    .with_hint("Write true or an address such as \"127.0.0.1:7378\".")
                })?)
            }
        },
    };
    for (idx, item) in parsed.expose.into_iter().enumerate() {
        let loc = format!("{source}:expose[{idx}]");
        if item.port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{loc}: `port` must be between 1 and 65535."),
            ));
        }
        if item.as_port == Some(0) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{loc}: `as` must be between 1 and 65535."),
            ));
        }
        let items = build_exposes(
            &loc,
            &item.port.to_string(),
            item.as_port,
            item.target.as_deref(),
            item.udp,
            item.proxy_protocol,
        )?;
        config.exposes.extend(items);
    }
    for (idx, item) in parsed.forward.into_iter().enumerate() {
        let loc = format!("{source}:forward[{idx}]");
        if item.port == 0 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{loc}: `port` must be between 1 and 65535."),
            ));
        }
        if let Some(path) = item.unix {
            if item.address.is_some() || !item.from.is_empty() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: `unix` cannot be combined with `address` or `from`."),
                ));
            }
            if item.local.is_some() || item.udp || item.via.is_some() || item.host.is_some() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "{loc}: `unix` cannot be combined with `local`, `udp`, `via`, or `host`."
                    ),
                ));
            }
            if !crate::sys::local_forward::unix_forward_available() {
                return Err(ErrorObject::new(
                    ErrorCode::Unsupported,
                    format!("{loc}: Unix socket forwards are not available on this platform."),
                ));
            }
            let node = item.node.filter(|n| !n.is_empty()).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: `node` is required for a Unix forward."),
                )
            })?;
            let abs = std::path::absolute(&path).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: invalid Unix socket path: {error}."),
                )
            })?;
            config.forwards.push(DeclarativeForward {
                key: ForwardKey::Unix(abs),
                target: ForwardTarget::Peer {
                    node,
                    port: item.port,
                },
                from: Vec::new(),
            });
            continue;
        }
        let local_port = item.local.filter(|p| *p != 0).ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("{loc}: `local` port (1..=65535) is required."),
            )
        })?;
        let address = item
            .address
            .map(listen_address)
            .transpose()
            .map_err(|error| prefix_error(&loc, error))?;
        let from = lan_sources(address, &item.from).map_err(|error| prefix_error(&loc, error))?;
        if let Some(router) = item.via {
            if item.udp {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: `via` cannot be combined with `udp`."),
                ));
            }
            if router.is_empty() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: `via` must name a router node."),
                ));
            }
            let host = item.host.filter(|h| !h.is_empty()).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: `host` is required when `via` is set."),
                )
            })?;
            config.forwards.push(DeclarativeForward {
                key: ForwardKey::Tcp(address, local_port),
                target: ForwardTarget::Via {
                    router,
                    host,
                    port: item.port,
                },
                from,
            });
        } else {
            let node = item.node.filter(|n| !n.is_empty()).ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("{loc}: `node` is required."),
                )
            })?;
            config.forwards.push(DeclarativeForward {
                key: if item.udp {
                    ForwardKey::Udp(address, local_port)
                } else {
                    ForwardKey::Tcp(address, local_port)
                },
                target: ForwardTarget::Peer {
                    node,
                    port: item.port,
                },
                from,
            });
        }
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_line_format_exposes_forwards_and_router() {
        let text = r#"
# Cluster web service and DNS responder
expose 8080 --target web.default.svc:80
expose 80 --as 8443 --target 127.0.0.1:8080 --proxy-protocol
expose 5353 --udp --target 127.0.0.1:5353
expose 9001-9002 --target api.default.svc

# Local forwards
forward 15432 db:5432
forward 15353 dns:53 --udp
forward 18080 10.20.0.5:80 --via connector
forward 20001,20002 app:8001,8002

router on
"#;
        let cfg = parse_config_text("node.conf", text).expect("valid line config");
        assert_eq!(cfg.router, Some(true));
        assert_eq!(cfg.exposes.len(), 5);
        assert_eq!(cfg.exposes[0].overlay_port, 8080);
        assert_eq!(cfg.exposes[0].target, "web.default.svc:80");
        assert!(!cfg.exposes[0].proxy_protocol);
        assert_eq!(cfg.exposes[1].overlay_port, 8443);
        assert!(cfg.exposes[1].proxy_protocol);
        assert_eq!(cfg.exposes[2].proto, Proto::Udp);
        assert_eq!(cfg.exposes[3].overlay_port, 9001);
        assert_eq!(cfg.exposes[3].target, "api.default.svc:9001");
        assert_eq!(cfg.exposes[4].overlay_port, 9002);

        assert_eq!(cfg.forwards.len(), 5);
        assert_eq!(cfg.forwards[0].key, ForwardKey::Tcp(None, 15432));
        assert_eq!(
            cfg.forwards[0].target,
            ForwardTarget::Peer {
                node: "db".to_owned(),
                port: 5432,
            }
        );
        assert_eq!(cfg.forwards[1].key, ForwardKey::Udp(None, 15353));
        assert_eq!(
            cfg.forwards[2].target,
            ForwardTarget::Via {
                router: "connector".to_owned(),
                host: "10.20.0.5".to_owned(),
                port: 80,
            }
        );
        assert_eq!(cfg.forwards[3].key, ForwardKey::Tcp(None, 20001));
        assert_eq!(cfg.forwards[4].key, ForwardKey::Tcp(None, 20002));
    }

    #[test]
    fn parses_json_format_and_rejects_unknown_fields() {
        let valid = r#"{
            "router": false,
            "expose": [
                {"port": 8080, "target": "web.default.svc:80"},
                {"port": 80, "as": 8081, "proxy_protocol": true}
            ],
            "forward": [
                {"local": 15432, "node": "db", "port": 5432},
                {"local": 18080, "via": "connector", "host": "10.0.0.5", "port": 80}
            ]
        }"#;
        let cfg = parse_config_text("node.json", valid).expect("valid json");
        assert_eq!(cfg.router, Some(false));
        assert_eq!(cfg.exposes.len(), 2);
        assert_eq!(cfg.forwards.len(), 2);

        let unknown = r#"{"router": true, "surprise": 1}"#;
        let err = parse_config_text("node.json", unknown).expect_err("unknown field rejected");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("node.json"));
    }

    #[test]
    fn reports_exact_line_number_for_malformed_config() {
        let bad = "expose 8080\nbogus 123\n";
        let err = parse_config_text("/etc/latchet/node.conf", bad).expect_err("bad directive");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(
            err.message.contains("/etc/latchet/node.conf:2"),
            "unexpected message: {}",
            err.message
        );
    }

    #[test]
    fn rejects_invalid_combinations_and_duplicates() {
        let udp_proxy = "expose 8080 --udp --proxy-protocol";
        assert!(parse_config_text("cfg", udp_proxy).is_err());

        let udp_hostname = "expose 5353 --udp --target dns.default.svc:53";
        assert!(parse_config_text("cfg", udp_hostname).is_err());

        let dup_expose = "expose 8080\nexpose 80 --as 8080\n";
        let err = parse_config_text("cfg", dup_expose).expect_err("duplicate port");
        assert!(err.message.contains("tcp:8080"));

        let dup_forward = "forward 15432 db:5432\nforward 15432 other:5432\n";
        let err = parse_config_text("cfg", dup_forward).expect_err("duplicate forward");
        assert!(err.message.contains("15432"));
    }

    #[test]
    fn parses_static_env_entries_preserving_port_list_commas() {
        let exposes = vec!["8080,8081 --target 127.0.0.1; 9090 --target web:80".to_owned()];
        let forwards = vec!["15432 db:5432\n16379 cache:6379".to_owned()];
        let cfg = parse_static_config(&exposes, &forwards, false, Some("on")).expect("static cfg");
        assert_eq!(cfg.exposes.len(), 3);
        assert_eq!(cfg.forwards.len(), 2);
        assert_eq!(cfg.router, Some(true));
    }

    #[test]
    fn merge_lets_file_router_override_static_and_rejects_port_collision() {
        let static_cfg = parse_static_config(
            &["8080 --target 127.0.0.1:8080".to_owned()],
            &[],
            true,
            None,
        )
        .expect("static");
        let file_cfg = parse_config_text("node.conf", "expose 9090\nrouter off\n").expect("file");
        let merged = DeclarativeConfig::merge(&static_cfg, &file_cfg).expect("merged");
        assert_eq!(merged.exposes.len(), 2);
        assert_eq!(merged.router, Some(false));

        let colliding = parse_config_text("node.conf", "expose 8080\n").expect("file");
        assert!(DeclarativeConfig::merge(&static_cfg, &colliding).is_err());
    }

    #[test]
    fn the_local_proxy_is_a_loopback_address_in_every_form() {
        assert_eq!(
            parse_local_proxy("on").expect("default"),
            DEFAULT_LOCAL_PROXY.parse().expect("address")
        );
        assert_eq!(
            parse_local_proxy("127.0.0.2:9000").expect("address").port(),
            9000
        );
        for bad in [
            "0.0.0.0:7378",
            "203.0.113.5:7378",
            "[::1]:7378",
            "127.0.0.1:0",
            "127.0.0.1",
            "nonsense",
        ] {
            assert!(parse_local_proxy(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_config_file_can_turn_the_local_proxy_on_in_both_syntaxes() {
        let line = parse_config_text("node.conf", "local-proxy\n").expect("line");
        assert_eq!(
            line.local_proxy,
            Some(DEFAULT_LOCAL_PROXY.parse().expect("address"))
        );
        let line = parse_config_text("node.conf", "local-proxy 127.0.0.1:9000\n").expect("line");
        assert_eq!(line.local_proxy.map(|addr| addr.port()), Some(9000));
        let json = parse_config_text("node.json", r#"{"local_proxy": true}"#).expect("json");
        assert_eq!(
            json.local_proxy,
            Some(DEFAULT_LOCAL_PROXY.parse().expect("address"))
        );
        let json =
            parse_config_text("node.json", r#"{"local_proxy": "127.0.0.1:9000"}"#).expect("json");
        assert_eq!(json.local_proxy.map(|addr| addr.port()), Some(9000));
        let off = parse_config_text("node.json", r#"{"local_proxy": false}"#).expect("json");
        assert_eq!(off.local_proxy, None);
        for bad in [
            "local-proxy 0.0.0.0:7378\n",
            "local-proxy a b\n",
            "local-proxy\nlocal-proxy\n",
        ] {
            assert!(parse_config_text("node.conf", bad).is_err(), "{bad}");
        }
        assert!(parse_config_text("node.json", r#"{"local_proxy": "0.0.0.0:1"}"#).is_err());
        // a declared proxy alone leaves nothing to reconcile
        assert!(line.is_empty());
    }

    #[test]
    fn a_forward_takes_an_address_and_the_ranges_that_may_use_it() {
        let cfg = parse_config_text(
            "node.conf",
            "forward 10.0.1.10:15432 db:5432\n\
             forward [fd00::5]:53 dns:53 --udp --from fd00::/64\n\
             forward 10.0.1.10:8000,8001 app --from=10.1.0.0/16 --from 10.2.0.0/16\n\
             forward 15432 db:5432\n\
             forward 10.0.1.11:15432 db:5432\n",
        )
        .expect("forwards with addresses");
        let lan: IpAddr = "10.0.1.10".parse().unwrap();
        assert_eq!(cfg.forwards[0].key, ForwardKey::Tcp(Some(lan), 15432));
        assert!(cfg.forwards[0].from.is_empty());
        let v6: IpAddr = "fd00::5".parse().unwrap();
        assert_eq!(cfg.forwards[1].key, ForwardKey::Udp(Some(v6), 53));
        assert_eq!(
            cfg.forwards[1].from,
            vec!["fd00::/64".parse::<IpNet>().unwrap()]
        );
        assert_eq!(cfg.forwards[3].from.len(), 2);
        assert_eq!(cfg.forwards[4].key, ForwardKey::Tcp(None, 15432));

        let json = r#"{"forward": [{"address": "10.0.1.10", "local": 1, "node": "db",
            "port": 2, "from": ["10.0.1.20/32"]}]}"#;
        let cfg = parse_config_text("node.json", json).expect("json with an address");
        assert_eq!(cfg.forwards[0].key, ForwardKey::Tcp(Some(lan), 1));
        assert_eq!(cfg.forwards[0].from.len(), 1);
    }

    #[test]
    fn a_forward_address_that_cannot_work_is_refused_with_a_hint() {
        for line in [
            "forward 0.0.0.0:1 db:2",
            "forward [::]:1 db:2",
            "forward 224.0.0.1:1 db:2",
            "forward 255.255.255.255:1 db:2",
            "forward [::ffff:0.0.0.0]:1 db:2",
            "forward host:1 db:2",
            "forward fd00::5:1 db:2",
            "forward 8.8.8.8:1 db:2",
            "forward 1 db:2 --from 10.0.0.0/8",
            "forward 127.0.0.1:1 db:2 --from 10.0.0.0/8",
            "forward 10.0.0.1:1 db:2 --from 10.0.0.1/8",
            "forward --unix /tmp/a.sock db:2 --from 10.0.0.0/8",
        ] {
            let error = parse_config_text("node.conf", line).expect_err(line);
            assert!(!error.hint.is_empty(), "{line}");
        }
        let many = " --from 10.0.0.0/8".repeat(MAX_FROM + 1);
        assert!(parse_config_text("n", &format!("forward 10.0.0.1:1 db:2{many}")).is_err());
        assert!(lan_sources(
            Some("8.8.8.8".parse().unwrap()),
            &[String::from("203.0.113.0/24")]
        )
        .is_ok());
    }

    #[test]
    fn a_forward_needs_from_when_its_subnet_is_one_address() {
        let net = |text: &str| text.parse::<IpNet>().unwrap();
        for (address, alone) in [("10.0.1.10", "10.0.1.10/32"), ("fd00::5", "fd00::5/128")] {
            let address = address.parse().unwrap();
            let error = allowed_sources(address, vec![net(alone)], &[]).expect_err(alone);
            assert!(error.hint.contains("/32"), "{}", error.hint);
            let from = [net("10.0.0.0/8")];
            assert_eq!(
                allowed_sources(address, vec![net(alone)], &from).unwrap(),
                from
            );
        }
        let address = "10.0.1.10".parse().unwrap();
        assert!(allowed_sources(address, vec![net("10.0.1.0/24")], &[]).is_ok());
    }

    #[test]
    fn a_range_of_the_other_family_is_refused() {
        for (address, from) in [("10.0.1.10", "fd00::/64"), ("fd00::5", "10.0.0.0/8")] {
            let address = Some(address.parse().unwrap());
            assert!(lan_sources(address, &[from.to_owned()]).is_err(), "{from}");
        }
    }

    #[test]
    fn a_link_local_address_takes_no_forward() {
        let error = parse_config_text("node.conf", "forward [fe80::1]:1 db:2 --from fe80::/10")
            .expect_err("link-local");
        assert!(error.hint.contains("another address"), "{}", error.hint);
    }

    #[test]
    fn the_usual_address_named_or_not_is_one_forward() {
        let usual: IpAddr = "127.0.0.1".parse().unwrap();
        let both = "forward 15432 db:1\nforward 127.0.0.1:15432 db:2\n";
        let parsed = parse_config_text("node.conf", both).expect("parse");
        let error = parsed.clone().with_usual_bind(usual).expect_err("twice");
        assert!(
            error.message.contains("more than once"),
            "{}",
            error.message
        );
        // With another usual address the two are two listeners.
        let pod = "10.42.0.15".parse().unwrap();
        assert_eq!(parsed.clone().with_usual_bind(pod).unwrap(), parsed);
        assert_eq!(named_address(Some(usual), usual), None);
        assert_eq!(named_address(Some(usual), pod), Some(usual));
        assert_eq!(named_address(Some(pod), pod), Some(pod));
    }
}
