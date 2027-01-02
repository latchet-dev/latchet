// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The latchet-relay binary: runs one relay with the configured key and limits.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use latchet_proto::identity::NodeId;
use latchet_relay::advertise;
use latchet_relay::config::{RelayConfig, RelayLimits, DEFAULT_LISTEN};
use latchet_relay::error::RelayError;
use latchet_relay::key::{load_or_create_identity, DEFAULT_KEY_FILE};
use latchet_relay::Relay;
use tokio::signal::unix::{signal, SignalKind};
use tracing::{info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "latchet-relay",
    version = latchet_proto::naming::VERSION_WITH_COMMIT,
    about = "Forward encrypted traffic between Latchet nodes",
    long_about = "Forward encrypted traffic between Latchet nodes.\n\n\
        The relay copies opaque payloads between authenticated nodes of one \
        network. It needs its own key, the public key of the control server \
        that signs relay tickets, and a listen address. It never sees \
        plaintext, keeps no per-client state before authentication, and stores \
        no payload."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start forwarding.
    Run(RunArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Startup output (one plain line per value, no timestamps, so scripts
can parse it):
  relay-key: <64 hex>      this relay's public key, to register in the network map
  relay-udp: <host:port>   the UDP address to register
  relay-tcp: <host:port>   the TCP/TLS address to register, or none

The relay also logs through the RUST_LOG filter (default: info)."
)]
struct RunArgs {
    /// Ed25519 public key of the control server that signs relay tickets, as
    /// 64 lowercase hexadecimal characters.
    ///
    /// Repeatable: during a server key rotation a relay may trust the current
    /// key, the announced next one and the previous one, at most four.
    /// Also read from LATCHET_SERVER_KEY (comma-separated for multiple keys).
    #[arg(
        long,
        value_name = "HEX",
        env = "LATCHET_SERVER_KEY",
        value_delimiter = ','
    )]
    server_key: Vec<String>,

    /// Relay pool name. Tickets must list this pool when configured.
    #[arg(long, value_name = "NAME")]
    pool: Option<String>,

    /// UDP listen address. The TCP/TLS fallback listens on the same address
    /// unless --tcp-listen is given.
    #[arg(long, value_name = "ADDR", default_value = DEFAULT_LISTEN)]
    listen: String,

    /// Address nodes use for UDP and TCP/TLS. Required when a listener uses a
    /// wildcard address. Also read from LATCHET_RELAY_ADVERTISE.
    #[arg(long, value_name = "HOST:PORT", env = "LATCHET_RELAY_ADVERTISE")]
    advertise: Option<String>,

    /// Key file that holds this relay's ed25519 seed. It is created on the
    /// first start; the public key printed at startup is the one to register.
    #[arg(long, value_name = "F")]
    key_file: Option<PathBuf>,

    /// Local signed routing table file. The relay checks it every 10 seconds.
    #[arg(long, value_name = "FILE")]
    routing_table: Option<PathBuf>,

    /// Owner-only local Unix socket exporting read-only relay statistics as JSON.
    #[arg(long, value_name = "PATH")]
    stats_socket: Option<PathBuf>,

    /// TCP/TLS fallback listen address. Defaults to the --listen address.
    #[arg(long, value_name = "ADDR")]
    tcp_listen: Option<String>,

    /// Do not open the TCP/TLS fallback listener.
    #[arg(long)]
    no_tcp: bool,

    /// Keepalive interval announced to nodes, in seconds (1 to 60).
    #[arg(long, value_name = "SECS", default_value_t = RelayLimits::default().keepalive_secs)]
    keepalive_secs: u16,

    /// Concurrent authenticated sessions.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().max_sessions)]
    max_sessions: usize,

    /// Concurrent TCP/TLS fallback connections.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().max_tcp_connections)]
    max_tcp_connections: usize,

    /// Pre-authentication datagrams per source address per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().preauth_packets_per_sec)]
    preauth_packets_per_sec: u32,

    /// Pre-authentication datagram burst per source address.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().preauth_packets_burst)]
    preauth_packets_burst: u32,

    // These two never had an effect. A start command that has them keeps working.
    #[arg(long, hide = true)]
    hellos_per_sec: Option<u32>,
    #[arg(long, hide = true)]
    hellos_burst: Option<u32>,

    /// Failed AUTH messages per source address per minute; further AUTH
    /// messages are dropped until the minute is over.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().auth_failures_per_minute)]
    auth_failures_per_minute: u32,

    /// Forwarded packets per session per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().session_packets_per_sec)]
    session_packets_per_sec: u32,

    /// Forwarded packet burst per session.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().session_packets_burst)]
    session_packets_burst: u32,

    /// Forwarded bytes per session per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().session_bytes_per_sec)]
    session_bytes_per_sec: u64,

    /// Forwarded byte burst per session.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().session_bytes_burst)]
    session_bytes_burst: u64,

    /// PEER_GONE answers per destination per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().peer_gone_per_pair_per_sec)]
    peer_gone_per_pair_per_sec: u32,

    /// PEER_GONE answers per source address per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().peer_gone_per_source_per_sec)]
    peer_gone_per_source_per_sec: u32,

    /// Pre-authentication source addresses tracked at once.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().source_table_capacity)]
    source_table_capacity: usize,

    /// Forwarded bytes per second across the whole relay; 0 is unlimited.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().total_bytes_per_sec)]
    total_bytes_per_sec: u64,

    /// Burst of the whole-relay byte budget.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().total_bytes_burst)]
    total_bytes_burst: u64,

    /// Sessions one network may hold at once.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().network_max_sessions)]
    network_max_sessions: usize,

    /// Forwarded bytes per second for one network; 0 is unlimited.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().network_bytes_per_sec)]
    network_bytes_per_sec: u64,

    /// Burst of one network's byte budget.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().network_bytes_burst)]
    network_bytes_burst: u64,

    /// Networks tracked at once.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().network_table_capacity)]
    network_table_capacity: usize,

    /// Forwarded multihop packets per relay pair per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().pair_packets_per_sec)]
    pair_packets_per_sec: u32,

    /// Burst of forwarded multihop packets per relay pair.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().pair_packets_burst)]
    pair_packets_burst: u32,

    /// Forwarded multihop bytes per relay pair per second.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().pair_bytes_per_sec)]
    pair_bytes_per_sec: u64,

    /// Burst of forwarded multihop bytes per relay pair.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().pair_bytes_burst)]
    pair_bytes_burst: u64,

    /// Maximum `(src_relay, dst_relay)` pairs tracked at once.
    #[arg(long, value_name = "N", default_value_t = RelayLimits::default().max_relay_pairs)]
    max_relay_pairs: usize,
}

impl RunArgs {
    fn limits(&self) -> RelayLimits {
        RelayLimits {
            keepalive_secs: self.keepalive_secs,
            max_sessions: self.max_sessions,
            max_tcp_connections: self.max_tcp_connections,
            preauth_packets_per_sec: self.preauth_packets_per_sec,
            preauth_packets_burst: self.preauth_packets_burst,
            auth_failures_per_minute: self.auth_failures_per_minute,
            session_packets_per_sec: self.session_packets_per_sec,
            session_packets_burst: self.session_packets_burst,
            session_bytes_per_sec: self.session_bytes_per_sec,
            session_bytes_burst: self.session_bytes_burst,
            peer_gone_per_pair_per_sec: self.peer_gone_per_pair_per_sec,
            peer_gone_per_source_per_sec: self.peer_gone_per_source_per_sec,
            source_table_capacity: self.source_table_capacity,
            total_bytes_per_sec: self.total_bytes_per_sec,
            total_bytes_burst: self.total_bytes_burst,
            network_max_sessions: self.network_max_sessions,
            network_bytes_per_sec: self.network_bytes_per_sec,
            network_bytes_burst: self.network_bytes_burst,
            network_table_capacity: self.network_table_capacity,
            pair_packets_per_sec: self.pair_packets_per_sec,
            pair_packets_burst: self.pair_packets_burst,
            pair_bytes_per_sec: self.pair_bytes_per_sec,
            pair_bytes_burst: self.pair_bytes_burst,
            max_relay_pairs: self.max_relay_pairs,
        }
    }

    fn tcp_listen(&self, listen: SocketAddr) -> Result<Option<SocketAddr>, RelayError> {
        if self.no_tcp {
            return Ok(None);
        }
        match &self.tcp_listen {
            Some(text) => Ok(Some(parse_address(text, "--tcp-listen")?)),
            None => Ok(Some(listen)),
        }
    }
}

fn parse_address(text: &str, option: &'static str) -> Result<SocketAddr, RelayError> {
    text.parse()
        .map_err(|_| RelayError::Config(option_label(option)))
}

fn option_label(option: &'static str) -> &'static str {
    if option == "--tcp-listen" {
        "the --tcp-listen value is not an IPv4 host:port address"
    } else {
        "the --listen value is not an IPv4 host:port address"
    }
}

fn main() -> ExitCode {
    {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;

        let targets = std::env::var("RUST_LOG")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .and_then(|value| value.parse::<tracing_subscriber::filter::Targets>().ok())
            .unwrap_or_else(|| "info".parse().expect("valid default log filter"));
        // Logs go to stderr so stdout carries only the three startup lines
        // a script parses.
        tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_ansi(false),
            )
            .with(targets)
            .init();
    }

    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("latchet-relay: the async runtime could not start: {error}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(dispatch(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("latchet-relay: {error}");
            match &error {
                RelayError::Advertise(_) => {
                    eprintln!(
                        "hint: Set --advertise HOST:PORT (or LATCHET_RELAY_ADVERTISE=HOST:PORT) to a reachable IPv4 address or hostname and port, and check its DNS record."
                    );
                }
                RelayError::KeyFile(io_err)
                    if io_err.kind() == std::io::ErrorKind::PermissionDenied =>
                {
                    eprintln!(
                        "hint: Make the key file directory writable by the user running latchet-relay (in the official container, uid 10001 / user latchet: mount a fresh named volume at /data or chown 10001:10001), then try again."
                    );
                }
                RelayError::Config(message)
                    if message.contains("server key") || message.contains("--server-key") =>
                {
                    eprintln!(
                        "hint: Pass --server-key <64-hex> or set LATCHET_SERVER_KEY to the server key printed by `latchet-server init`."
                    );
                }
                _ => {
                    eprintln!(
                        "hint: Check the listen address, the key file and the keys, then try again."
                    );
                }
            }
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(cli: Cli) -> Result<(), RelayError> {
    match cli.command {
        Command::Run(args) => run(args).await,
    }
}

async fn run(args: RunArgs) -> Result<(), RelayError> {
    let mut server_keys = Vec::with_capacity(args.server_key.len());
    for text in &args.server_key {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = NodeId::from_hex(trimmed).map_err(|_| {
            RelayError::Config("a --server-key value must be 64 lowercase hexadecimal characters")
        })?;
        server_keys.push(key);
    }
    if server_keys.is_empty() {
        return Err(RelayError::Config(
            "no server key was provided (--server-key or LATCHET_SERVER_KEY is required to verify relay tickets)",
        ));
    }
    let listen = parse_address(&args.listen, "--listen")?;
    let tcp_listen = args.tcp_listen(listen)?;
    let advertise_arg = args
        .advertise
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let advertised = match advertise_arg {
        Some(text) => Some(advertise::resolve(text).await?),
        None => {
            for address in std::iter::once(listen).chain(tcp_listen) {
                // A zero listen port is allocated at bind time.
                if advertise::endpoint(SocketAddr::new(address.ip(), 1)).is_none() {
                    return Err(RelayError::Advertise(format!(
                        "{address} (wildcard listener requires --advertise or LATCHET_RELAY_ADVERTISE)"
                    )));
                }
            }
            None
        }
    };
    let limits = args.limits();
    limits.validate()?;

    let key_file = args
        .key_file
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_KEY_FILE));
    let (identity, created) = load_or_create_identity(&key_file)?;
    if created {
        warn!(
            path = %key_file.display(),
            relay_key = %NodeId::from_bytes(identity.node_key()).to_hex(),
            "created a new relay key; register this public key in the network map"
        );
    }

    let mut config = RelayConfig::new(Arc::new(identity), server_keys.clone(), listen)
        .with_tcp_listen(tcp_listen)
        .with_limits(limits);
    config.routing_table = args.routing_table;
    config.stats_socket = args.stats_socket;
    config.pool = args.pool;
    // Every fallback connection is a descriptor, and the default soft limit is
    // about as large as the connection limit.
    latchet_core::sys::raise_open_file_limit();
    // Installed before the relay says it is ready, so that no early signal is lost.
    let mut interrupt = signal(SignalKind::interrupt()).map_err(RelayError::Signal)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(RelayError::Signal)?;
    let relay = Relay::bind(config).await?;
    // A script that registers this relay needs the key and the addresses, and
    // parsing a log line is fragile. These three lines are the stable interface:
    // one plain value per line, no timestamps, printed before the event loop is
    // entered.
    let udp = advertised.map_or_else(|| relay.local_addr().to_string(), |addr| addr.to_string());
    println!("relay-key: {}", relay.key().to_hex());
    println!("relay-udp: {udp}");
    match relay.tcp_local_addr() {
        Some(address) => println!(
            "relay-tcp: {}",
            advertised.map_or_else(|| address.to_string(), |addr| addr.to_string())
        ),
        None => println!("relay-tcp: none"),
    }
    info!(
        udp = %relay.local_addr(),
        tcp = ?relay.tcp_local_addr(),
        relay_key = %relay.key().to_hex(),
        server_keys = server_keys.len(),
        "relay ready"
    );

    // The relay runs until something asks it to stop, and only then are the
    // tasks joined. A container runtime asks with SIGTERM, which is ignored
    // for the first process of a container unless it is handled.
    tokio::select! {
        _ = interrupt.recv() => info!("stopping on interrupt"),
        _ = terminate.recv() => info!("stopping on terminate"),
    }
    relay.shutdown().await;
    Ok(())
}
