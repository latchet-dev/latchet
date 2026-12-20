//! Shared pieces for the lab scenario helpers.
//!
//! Each binary is a tiny node driven only through the public SDK: it joins,
//! does one thing (listen, dial or watch the map) and prints one JSON object per
//! line so that a scenario script can wait for events without parsing prose.
//!
//! They take no configuration file. The join key comes from the environment
//! variable the protocol defines, and every other option is a command line flag.

use std::collections::HashMap;
use std::process::ExitCode;

use latchet::{Error, Node, Target};
use ring::digest::{digest, SHA256};
use serde_json::json;

/// Where the harness gets its join key, as the protocol defines it.
pub const JOIN_ENV: &str = "LATCHET_JOIN";
/// Default payload pattern both sides generate.
pub const DEFAULT_PATTERN: &str = "latchet-lab-pattern";
/// Read and write chunk size.
pub const BUFFER: usize = 64 * 1024;

/// Command line arguments: '--key value' pairs and '--flag' switches.
#[derive(Debug, Default)]
pub struct Args {
    values: HashMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    /// Parses the arguments after the program name.
    ///
    /// Unknown flags are rejected so that a scenario typo fails loudly instead
    /// of silently changing what the binary measured.
    pub fn parse(known: &[&str], switches: &[&str]) -> Result<Self, String> {
        let mut args = Args::default();
        let mut items = std::env::args().skip(1);
        while let Some(item) = items.next() {
            let Some(name) = item.strip_prefix("--") else {
                return Err(format!("unexpected argument {item}"));
            };
            if switches.contains(&name) {
                args.flags.push(name.to_owned());
                continue;
            }
            if !known.contains(&name) {
                return Err(format!("unknown option --{name}"));
            }
            let Some(value) = items.next() else {
                return Err(format!("--{name} needs a value"));
            };
            args.values.insert(name.to_owned(), value);
        }
        Ok(args)
    }

    /// A string value, or the fallback.
    pub fn value(&self, name: &str, fallback: &str) -> String {
        self.values
            .get(name)
            .cloned()
            .unwrap_or_else(|| fallback.to_owned())
    }

    /// A required string value.
    pub fn required(&self, name: &str) -> Result<String, String> {
        self.values
            .get(name)
            .cloned()
            .ok_or_else(|| format!("--{name} is required"))
    }

    /// A number value, or the fallback.
    pub fn number(&self, name: &str, fallback: u64) -> Result<u64, String> {
        match self.values.get(name) {
            Some(text) => text
                .parse()
                .map_err(|_| format!("--{name} must be a number, not {text}")),
            None => Ok(fallback),
        }
    }

    /// A port value, or the fallback.
    pub fn port(&self, name: &str, fallback: Option<u16>) -> Result<u16, String> {
        match self.values.get(name) {
            Some(text) => {
                let port: u16 = text
                    .parse()
                    .map_err(|_| format!("--{name} must be a port, not {text}"))?;
                if port == 0 {
                    return Err(format!("--{name} must not be 0"));
                }
                Ok(port)
            }
            None => fallback.ok_or_else(|| format!("--{name} is required")),
        }
    }

    /// True when the switch was given.
    pub fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
    }
}

/// Prints one JSON object as a single line.
pub fn emit(value: serde_json::Value) {
    println!("{value}");
}

/// Prints a failure in the fixed error shape every Latchet interface uses.
pub fn fail(error: &Error) -> ExitCode {
    emit(json!({
        "event": "error",
        "code": error.code.as_str(),
        "message": error.message,
        "hint": error.hint,
    }));
    ExitCode::FAILURE
}

/// Reports a local usage problem, which is not a protocol error.
pub fn misuse(message: &str) -> ExitCode {
    emit(json!({
        "event": "error",
        "code": "usage",
        "message": message,
        "hint": "Run the helper with --help to see the accepted options.",
    }));
    ExitCode::from(2)
}

/// Starts a node from the command line options.
///
/// The token comes from the environment so that it never shows up in a process
/// listing, which is also how the documentation tells users to pass it.
pub async fn up(args: &Args, name: Option<&str>) -> Result<Node, Error> {
    up_with(args, name, false).await
}

/// Starts a node from the command line options, optionally in gateway mode.
///
/// A gateway node must have joined with a join key that carries the `gateway`
/// tag; the option alone grants nothing, because the network map of a node
/// without the tag lists no public ingress.
pub async fn up_with(args: &Args, name: Option<&str>, gateway: bool) -> Result<Node, Error> {
    // Diagnostics go to stderr so the JSON result lines on stdout stay machine
    // readable. RUST_LOG controls the verbosity, for example latchet_core=debug.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
    join(args, name, gateway).await
}

/// Join with the caller's subscriber and keep the event channel drained.
pub async fn join(args: &Args, name: Option<&str>, gateway: bool) -> Result<Node, Error> {
    let mut builder = Node::builder().join_from_env().gateway(gateway);
    match args.values.get("state-dir") {
        Some(path) => builder = builder.state_dir(path),
        None => builder = builder.ephemeral(),
    }
    if let Some(name) = name {
        builder = builder.name(name);
    }
    let node = builder.build().await?;
    // The control client stops for good when its event channel is not
    // drained: a full channel fails the outbox flush and the client treats it
    // as a shutdown, so a node that ignores events loses its reconnect after
    // the first control-plane change. A scenario does not consume the events,
    // so the harness drains them here; a lagging broadcast receiver skips
    // instead of blocking, which is the right degradation for a lab helper.
    let mut events = node.events();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    Ok(node)
}

/// The deterministic payload both sides generate for a transfer.
///
/// Repeating a short seed makes the bytes cheap to produce and lets the dialling
/// side compare hashes without shipping a fixture file into the container.
pub fn pattern(seed: &str, len: usize) -> Vec<u8> {
    let seed = seed.as_bytes();
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(seed);
    }
    out.truncate(len);
    out
}

/// Lowercase hexadecimal text of a digest.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// The SHA-256 of a payload, in lowercase hexadecimal.
pub fn sha256(payload: &[u8]) -> String {
    hex(digest(&SHA256, payload).as_ref())
}

/// The JSON form of a target for logging.
pub fn target_text(target: &Target) -> String {
    target.to_string()
}

/// A peer as the harness prints it.
pub fn peer_json(peer: &latchet::PeerInfo) -> serde_json::Value {
    json!({
        "key": peer.key.to_hex(),
        "name": peer.name.as_str(),
        "ip6": peer.ip6.to_string(),
    })
}
/// Fills a buffer slice with the payload pattern starting at an absolute offset.
///
/// Generating the pattern in place keeps a 100 MB transfer from holding the
/// whole payload (twice) in memory inside a small lab container.
pub fn pattern_fill(buffer: &mut [u8], seed: &str, offset: usize) {
    let seed = seed.as_bytes();
    if seed.is_empty() {
        buffer.fill(0);
        return;
    }
    for (index, byte) in buffer.iter_mut().enumerate() {
        *byte = seed[(offset + index) % seed.len()];
    }
}

/// Wraps a local I/O failure as the protocol error object.
pub fn io_error(error: std::io::Error) -> Error {
    Error::new(latchet::ErrorCode::IoError, error.to_string())
}

/// The stable text form of a connection state, for status lines.
pub fn state_text(state: &latchet::ConnectionState) -> &'static str {
    state.as_str()
}
