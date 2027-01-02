// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The latchet-server binary: create a network, run it and administer it.
//!
//! The server is one process with two listeners: the mTLS control channel that
//! nodes use, and a local admin socket that only the operator can reach. The
//! admin subcommands in this binary are thin clients of that socket; they never
//! touch the state files directly, so policy, join keys and node removal cannot
//! happen while the server is not looking.

use std::fs::{File, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use latchet_core::node::NodeConfig;
use latchet_core::state::StateLocation;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{JoinToken, LockMaterial, NodeId, Tag};
use latchet_proto::naming;
use latchet_proto::policy::{DEFAULT_INGRESS_PORT_MAX, DEFAULT_INGRESS_PORT_MIN};
use serde_json::{json, Value};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::{info, warn};

use latchet_server::admin;
use latchet_server::control::{self, ControlServer};
use latchet_server::embedded;
use latchet_server::state::{
    InitOptions, ProposalStatus, RelayLimitConfig, RelaySessionCount, Server,
    DEFAULT_RELAY_BYTES_PER_SECOND, DEFAULT_RELAY_PACKETS_PER_SECOND, SERVER_STATE_FILE,
};

/// How often expired nodes are reaped.
const REAP_INTERVAL: Duration = Duration::from_secs(1);

/// Directory under the data directory that keeps the gateway node's key.
const GATEWAY_STATE_DIR: &str = "gateway";
/// Name the in-process gateway node requests, so a policy can select it.
const GATEWAY_NODE_NAME: &str = "gateway";
/// How long the in-process gateway node may take to register and apply a map.
const GATEWAY_STARTUP_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Parser)]
#[command(
    name = "latchet-server",
    version = naming::VERSION_WITH_COMMIT,
    about = "Self-hostable Latchet control plane"
)]
struct Cli {
    /// Data directory of the server.
    #[arg(long, global = true, default_value = ".")]
    data: PathBuf,
    /// Print machine readable JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a network in a new data directory and print the first join key.
    Init {
        /// Address the control channel listens on.
        #[arg(long, default_value = "0.0.0.0:7300")]
        listen: String,
        /// Address the relay embedded in the server listens on.
        #[arg(long, default_value = "0.0.0.0:7301")]
        relay: String,
        /// Address nodes use for the embedded relay. Defaults to the listen address, or the control host for a wildcard listener.
        #[arg(long, value_name = "HOST:PORT", conflicts_with = "no_relay")]
        relay_advertise: Option<String>,
        /// Do not start the embedded relay; run a standalone relay instead.
        #[arg(long)]
        no_relay: bool,
        /// Forwarded packets per session per second for the embedded relay.
        #[arg(long, default_value_t = DEFAULT_RELAY_PACKETS_PER_SECOND)]
        relay_packets_per_second: u32,
        /// Forwarded bytes per session per second for the embedded relay.
        #[arg(long, default_value_t = DEFAULT_RELAY_BYTES_PER_SECOND)]
        relay_bytes_per_second: u64,
        /// Host name, IP address, or host:port written into join keys.
        ///
        /// Uses the --listen port when the port is omitted. Repeatable: the
        /// first address becomes the token's primary control endpoint and each
        /// further address becomes one additional endpoint a node tries when
        /// the earlier ones do not answer.
        #[arg(long, value_name = "HOST[:PORT]")]
        advertise: Vec<String>,
        /// Smallest lead time a server key rotation may have, in seconds.
        ///
        /// The protocol requires the next key to be announced at least an hour
        /// before it takes over. The shorter value exists for lab runs that must
        /// observe the switch; it is an explicit setting, not a change in the
        /// behaviour a user sees.
        #[arg(long, default_value_t = latchet_server::keys::MIN_ROTATION_LEAD_SECS)]
        rotation_lead_secs: u64,
        /// How long a relay ticket stays valid, in seconds.
        ///
        /// The protocol default is one hour. A short value exists for lab runs
        /// that need to observe session expiry; it is an explicit setting, not
        /// a change in the behaviour a user sees.
        #[arg(long, default_value_t = latchet_server::keys::TICKET_LIFETIME_SECS)]
        ticket_lifetime_secs: u64,
        /// Smallest public ingress port a policy may listen on.
        #[arg(long)]
        ingress_port_min: Option<u16>,
        /// Largest public ingress port a policy may listen on.
        #[arg(long)]
        ingress_port_max: Option<u16>,
        /// Make the network a locked one (experimental).
        ///
        /// Every membership claim and every policy is signed by a network key
        /// held outside this process, and each node verifies the signatures
        /// itself. The feature is experimental: it has not been validated for
        /// production use.
        #[arg(long)]
        lock: bool,
        /// File to write the network key's private half to, with --lock.
        ///
        /// The file is the network's trust root: anyone holding it can admit
        /// nodes and change policy. Keep it off the server, backed up, and away
        /// from the data directory.
        #[arg(long, value_name = "FILE")]
        network_key_out: Option<PathBuf>,
    },
    /// Restore a data directory from a backup file, with the server stopped.
    ///
    /// The backup is a self-contained copy of the server key, the approval log
    /// and the network lock material. It is as sensitive as the server private
    /// key itself, so keep it like one.
    Restore {
        /// Backup file written by `admin backup`.
        #[arg(long, value_name = "FILE")]
        from: PathBuf,
        /// Write into a directory that already holds files.
        ///
        /// Without this the restore refuses a non-empty target directory.
        #[arg(long)]
        force: bool,
    },
    /// Run the control plane.
    Run {
        /// Override the embedded relay address registered in the network map.
        #[arg(long, value_name = "HOST:PORT")]
        relay_advertise: Option<String>,
        /// Also run a public ingress gateway node in this process.
        ///
        /// The node joins the network like any other node, so it needs the join
        /// token of a key that carries the `gateway` tag in LATCHET_JOIN.
        #[arg(long)]
        gateway: bool,
        /// New-node registration attempts allowed per source address per minute.
        ///
        /// The default keeps a source address from filling the network with
        /// keys. A node that is already in the network reconnects without
        /// counting, so many nodes behind one address come back together after
        /// a restart. A lab run that joins many nodes behind one address raises
        /// it; production deployments should keep the default.
        #[arg(long, default_value_t = control::limits::REGISTRATION_ATTEMPTS_PER_MINUTE)]
        registration_attempts_per_minute: u32,
        /// Unauthenticated control connections accepted at the same time.
        ///
        /// A lab run that starts many nodes at once raises this; the default is
        /// the bound the control plane shipped with.
        #[arg(long, default_value_t = control::limits::MAX_UNREGISTERED)]
        max_unregistered: usize,
        /// Download site a node is sent to when its release does not match.
        ///
        /// Set it when this server's release is not on the public site, such as
        /// a staging server. Without it the address this build was made with is
        /// used.
        #[arg(long, value_name = "URL", env = "LATCHET_DOWNLOAD_URL")]
        download_url: Option<String>,
        /// Documentation site named in the same message.
        #[arg(long, value_name = "URL", env = "LATCHET_DOCS_URL")]
        docs_url: Option<String>,
        /// Serve the control channel and the relay TCP fallback on one port.
        ///
        /// The port has to be the one the network was initialised with, so the
        /// join keys keep pointing at it. Clients select a profile with ALPN.
        #[arg(long)]
        single_port: Option<String>,
    },
    /// Local administration commands; they talk to the running server.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Join key commands.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Node commands.
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
    /// Policy commands.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Node-submitted access requests.
    Requests {
        #[command(subcommand)]
        command: RequestsCommand,
    },
    /// List the routes of the effective policy and whether each router node has
    /// switched the router role on.
    Routes,
    /// Public ingress commands.
    Endpoint {
        #[command(subcommand)]
        command: EndpointCommand,
    },
    /// Relay commands.
    Relay {
        #[command(subcommand)]
        command: RelayCommand,
    },
    /// Custom names that point at nodes or tags.
    Name {
        #[command(subcommand)]
        command: NameCommand,
    },
    /// The network suffix that node names live under.
    Suffix {
        #[command(subcommand)]
        command: SuffixCommand,
    },
    /// Server key commands.
    ServerKey {
        #[command(subcommand)]
        command: ServerKeyCommand,
    },
    /// Approval log commands.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Cross-organization record and list commands.
    CrossOrg {
        #[command(subcommand)]
        command: CrossOrgCommand,
    },
    /// Connection event commands.
    Events {
        #[command(subcommand)]
        command: EventsCommand,
    },
    /// Write a consistent backup of the data directory to one file.
    ///
    /// The snapshot is taken over the admin socket under the same state lock as
    /// normal persistence. The file equals the server private key: keep it
    /// protected like the key.
    Backup {
        /// File to write the backup to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Show the control plane status, including how close the largest network
    /// map is to the control frame limit.
    Status,
    /// Show control plane statistics: node and connection counts, the
    /// registration queue, map build times, embedded relay sessions, the state
    /// file and the process. With --prometheus, print the same figures in the
    /// Prometheus text exposition format.
    Stats {
        /// Print Prometheus text for node_exporter's textfile collector.
        #[arg(long)]
        prometheus: bool,
    },
}

#[derive(Subcommand)]
enum EventsCommand {
    /// Export aggregated connection events as JSON Lines.
    Export {
        /// Only events whose latest attempt is at or after this UNIX second.
        #[arg(long, default_value_t = 0)]
        since: u64,
        /// File to write; created with mode 0600.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum ServerKeyCommand {
    /// Announce the next server key and the time it takes over.
    ///
    /// Only reachable through the local admin socket: the command generates the
    /// next key in the data directory and the running server starts presenting
    /// it at the given time. Until then every network map announces it, signed
    /// by the current key, so nodes that are online now follow the switch.
    Rotate {
        /// Switch time: an RFC 3339 UTC timestamp such as 2026-12-01T00:00:00Z,
        /// or an offset such as +1h measured from now.
        #[arg(long)]
        at: String,
    },
}

#[derive(Subcommand)]
enum CrossOrgCommand {
    /// Record one signed cross-organization object in the approval log.
    ///
    /// The object is verified under the pinned authorization keys before the
    /// entry is written; a failed verification writes nothing.
    Record {
        /// The signed object file (.coa or .corev), absolute path.
        #[arg(long, value_name = "FILE")]
        file: PathBuf,
        /// Which side this control plane is: customer or vendor.
        #[arg(long, value_name = "ROLE")]
        role: String,
    },
    /// List the recorded cross-organization entries.
    List,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Print the approval log's public key, origin and tree head.
    Key,
    /// Write every log entry and the latest checkpoint into a directory.
    //
    // The export is read-only for the network: it never changes the policy or
    // any other state, so an operator can hand it to an auditor.
    Export {
        /// Directory to write the leaves file and the checkpoint into.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
}

#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum KeyCommand {
    /// Create a join key and print its token once.
    Create {
        /// Comma separated tags granted to admitted nodes.
        #[arg(long)]
        tags: Option<String>,
        /// Admitted nodes live only as long as their connection.
        #[arg(long)]
        ephemeral: bool,
        /// The key may admit more than one node.
        #[arg(long)]
        reusable: bool,
        /// Lifetime such as 24h, 90m or 3600s, measured from creation. A node
        /// the key admits also leaves the network this long after it joins.
        #[arg(long)]
        ttl: Option<String>,
        /// Maximum number of admitted nodes; needs --reusable.
        #[arg(long)]
        max_uses: Option<u32>,
        /// Tags a node holding this key may hand to child nodes.
        ///
        /// Setting this makes the key delegable: the node that joins with it
        /// can mint narrower, shorter lived tokens without the admin socket.
        #[arg(long)]
        delegable_tags: Option<String>,
        /// Longest lifetime a minted child token may grant, such as 15m.
        #[arg(long)]
        delegable_max_ttl: Option<String>,
        /// Largest number of live child nodes one holder may have.
        #[arg(long)]
        delegable_max_children: Option<u32>,
        /// Also let the holder mint persistent children.
        ///
        /// A persistent child stays in the network until you remove it or its
        /// parent, the way a gateway stands in for devices. Without this every
        /// child is ephemeral. Needs the three delegable limits and cannot be
        /// combined with --ephemeral.
        #[arg(long)]
        delegable_persistent: bool,
        /// Confirm a delegable scope without an interactive terminal.
        #[arg(long)]
        yes_delegable: bool,
        /// Network key file of a locked network, which signs this key's grant.
        ///
        /// The admission key and the grant are created and signed on this
        /// machine; the server receives only the signed grant and the admission
        /// private key goes into the printed token.
        #[arg(long, value_name = "FILE")]
        network_key: Option<PathBuf>,
        /// The one name a node joined with this key must use.
        ///
        /// The name is signed into the grant, so a holder cannot join under a
        /// name a policy resolves to. Only meaningful with --network-key.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Allow this single-use key to replace an existing node with this exact
        /// name in an unlocked network.
        #[arg(long, value_name = "NAME")]
        replace_name: Option<String>,
        /// Print a short join key instead of the full token.
        ///
        /// The node downloads the connection details from the discovery
        /// domain, so the signed document this command prints has to be
        /// published there first.
        #[arg(long, requires = "discovery_domain")]
        short: bool,
        /// Domain that serves the discovery document of a short key.
        #[arg(long, value_name = "DOMAIN", requires = "short")]
        discovery_domain: Option<String>,
        /// Write the discovery document to this file instead of printing it.
        #[arg(long, value_name = "FILE", requires = "short")]
        discovery_out: Option<PathBuf>,
    },
    /// List join keys.
    List,
    /// Revoke a join key.
    Revoke {
        /// Key id such as k2.
        id: String,
    },
}

#[derive(Subcommand)]
enum NodeCommand {
    /// List registered nodes.
    List,
    /// Remove a node from the network.
    Remove {
        /// Node name.
        name: String,
    },
    /// Make a node expire now.
    Expire {
        /// Node name.
        name: String,
    },
    /// Add or remove tags of a registered node, without a new join.
    ///
    /// Tags decide which policy rules and routes apply to the node, so the
    /// change is written to the approval log and takes effect with the next
    /// network map.
    Tags {
        /// Node name.
        name: String,
        /// Tag to add; repeatable.
        #[arg(long, value_name = "TAG")]
        add: Vec<String>,
        /// Tag to remove; repeatable.
        #[arg(long, value_name = "TAG")]
        remove: Vec<String>,
    },
    /// Allow or exclude a node from hosting peer relaying (only narrows local consent).
    PeerRelay {
        /// Node name.
        name: String,
        /// `off` to exclude this node from hosting, or `on` to remove admin exclusion.
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Subcommand)]
enum RequestsCommand {
    /// List access requests submitted by nodes.
    List {
        /// Filter by status: pending, approved, denied, or expired.
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,
    },
    /// Approve a pending request by generating a policy proposal (does not apply policy).
    Approve {
        /// Access request identifier.
        id: String,
        /// Optional administrator note.
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    /// Deny a pending request and notify the requesting node.
    Deny {
        /// Access request identifier.
        id: String,
        /// Optional administrator note returned to the node.
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Print the effective policy.
    Show,
    /// Validate a draft policy without creating a proposal.
    Check {
        /// File containing the draft document.
        file: PathBuf,
    },
    /// Explain why a source may or may not reach a destination port.
    Explain {
        /// Source node name, selector or key.
        src: String,
        /// Destination node name, selector or key.
        dst: String,
        /// Port such as tcp:5432.
        port: String,
    },
    /// Draft a policy from the reported connection events.
    Suggest,
    /// Create a proposal from a draft policy.
    Propose {
        /// File containing the proposed document.
        file: PathBuf,
    },
    /// List proposals.
    Proposals,
    /// Print the difference of one proposal.
    Diff {
        /// Proposal id.
        id: u64,
        /// Network key file for reviewing a locked proposal locally.
        #[arg(long, value_name = "FILE")]
        network_key: Option<PathBuf>,
        /// Signed policy expiry as a Unix timestamp; after this time, nodes
        /// refuse new peer sessions and new streams while already-open streams
        /// continue until a newer map removes the peer or its access.
        #[arg(long, requires = "network_key")]
        not_after: Option<u64>,
        /// Reset node revocations and reject declarations issued before this Unix timestamp.
        #[arg(long, requires = "network_key")]
        revoked_before: Option<u64>,
    },
    /// Apply a proposal after showing its difference and asking for it.
    Apply {
        /// Proposal id.
        id: u64,
        /// Confirmation for a non-interactive run; must equal the id.
        #[arg(long = "yes-i-reviewed", value_name = "ID")]
        yes_i_reviewed: Option<u64>,
        /// Approve the exact body shown by a locked policy review.
        #[arg(long, requires = "network_key", conflicts_with = "yes_i_reviewed")]
        reviewed_digest: Option<String>,
        /// Network key file of a locked network, which signs the policy.
        ///
        /// The proposal's exact bytes are signed on this machine and the
        /// signature is what makes the change effective.
        #[arg(long, value_name = "FILE")]
        network_key: Option<PathBuf>,
        /// Signed policy expiry as a Unix timestamp; after this time, nodes
        /// refuse new peer sessions and new streams while already-open streams
        /// continue until a newer map removes the peer or its access.
        #[arg(long, requires = "network_key")]
        not_after: Option<u64>,
        /// Reset node revocations and reject declarations issued before this Unix timestamp.
        #[arg(long, requires = "network_key")]
        revoked_before: Option<u64>,
    },
    /// Reject a proposal.
    Reject {
        /// Proposal id.
        id: u64,
    },
}

#[derive(Subcommand)]
enum EndpointCommand {
    /// List public ingress entries in the effective policy.
    List,
}

#[derive(Subcommand)]
enum RelayCommand {
    /// Add a relay to the network map or replace its entry with --replace.
    Add {
        /// Relay id.
        id: String,
        /// Relay ed25519 public key, 64 lowercase hex characters.
        key: String,
        /// UDP address or hostname and port.
        #[arg(long)]
        udp: Vec<String>,
        /// TCP/TLS address or hostname and port.
        #[arg(long)]
        tcp: Vec<String>,
        /// Operator region label.
        #[arg(long, default_value = "default")]
        region: String,
        /// Replace the existing entry with this relay id.
        #[arg(long)]
        replace: bool,
    },
    /// Remove a decommissioned relay from the network map.
    Remove {
        /// Relay id.
        id: String,
    },
    /// List relays.
    List,
    /// Enable or disable peer relays for the whole network.
    PeerRelay {
        /// `off` to disable peer relaying network-wide, or `on` to enable it.
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Subcommand)]
enum NameCommand {
    /// Add a name. It resolves, on every node that can reach a target, to the target.
    Add {
        /// The name: api.example.com, or *.dev.example.com for everything below dev.
        name: String,
        /// A node the name points at; repeat for more, at most 8 targets in all.
        #[arg(long = "node")]
        nodes: Vec<String>,
        /// A tag; the name points at the visible nodes that carry it.
        #[arg(long = "tag")]
        tags: Vec<String>,
    },
    /// List the names.
    List,
    /// Remove a name.
    Remove {
        /// The name.
        name: String,
    },
}

#[derive(Subcommand)]
enum SuffixCommand {
    /// Print the suffix.
    Show,
    /// Change the suffix, for example to int.example.com.
    Set {
        /// A name with at least two labels, or one label with a hyphen or a digit.
        suffix: String,
    },
}

fn wants_json_before_separator<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args.into_iter().skip(1) {
        let arg = arg.as_ref();
        if arg == "--" {
            break;
        }
        if arg == "--json" {
            return true;
        }
    }
    false
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .map(|value| value.to_string_lossy().into_owned())
        .collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayVersion => {
            if wants_json_before_separator(&args) {
                println!(
                    "{}",
                    json!({
                        "version": naming::PRODUCT_VERSION,
                        "commit": naming::BUILD_COMMIT,
                    })
                );
                return ExitCode::SUCCESS;
            }
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            if wants_json_before_separator(&args) {
                let message = clap_error_message(&error);
                let err = ErrorObject::new(ErrorCode::InvalidArgument, message)
                    .with_hint("Run `latchet-server --help` to see valid commands and options.");
                print_error(true, &err);
                return ExitCode::FAILURE;
            }
            error.exit();
        }
    };
    init_logging();
    let server_command = admin::server_command(&cli.data);
    let result = match cli.command {
        Command::Init {
            listen,
            relay,
            relay_advertise,
            no_relay,
            relay_packets_per_second,
            relay_bytes_per_second,
            advertise,
            rotation_lead_secs,
            ticket_lifetime_secs,
            ingress_port_min,
            ingress_port_max,
            lock,
            network_key_out,
        } => init(
            cli.data,
            cli.json,
            listen,
            relay,
            relay_advertise,
            no_relay,
            relay_packets_per_second,
            relay_bytes_per_second,
            advertise,
            rotation_lead_secs,
            ticket_lifetime_secs,
            ingress_port_min,
            ingress_port_max,
            lock,
            network_key_out,
        ),
        Command::Run {
            relay_advertise,
            gateway,
            registration_attempts_per_minute,
            max_unregistered,
            download_url,
            docs_url,
            single_port,
        } => {
            run(
                cli.data,
                relay_advertise,
                gateway,
                registration_attempts_per_minute,
                max_unregistered,
                (download_url, docs_url),
                single_port,
            )
            .await
        }
        Command::Restore { from, force } => restore(cli.data, cli.json, from, force),
        Command::Admin { command } => admin_command(cli.data, cli.json, command).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(mut error) => {
            // Hints built without the command line quote bare subcommands.
            error.hint = error
                .hint
                .replace("`admin ", &format!("`{server_command} admin "))
                .replace("`run`", &format!("`{server_command} run`"));
            print_error(cli.json, &error);
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    // Parse target=level directives without EnvFilter's regex dependency;
    // logs go to stderr so --json output on stdout stays machine readable.
    let targets = std::env::var("RUST_LOG")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .and_then(|value| value.parse::<tracing_subscriber::filter::Targets>().ok())
        .unwrap_or_else(|| "info".parse().expect("valid default log filter"));
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false),
        )
        .with(targets)
        .try_init();
}

fn print_error(json_output: bool, error: &ErrorObject) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(error).unwrap_or_else(|_| error.message.clone())
        );
    } else {
        eprintln!("error: {}", error.message);
        eprintln!("hint: {}", error.hint);
    }
}

fn print_value(json_output: bool, value: &Value, human: impl FnOnce()) {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
        );
    } else {
        human();
    }
}

fn clap_error_message(error: &clap::Error) -> String {
    if error.kind() == clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        return String::from("A subcommand is required.");
    }
    let rendered = error.render().to_string();
    let mut lines = rendered.lines();
    let first_raw = lines
        .find(|line| !line.trim().is_empty())
        .unwrap_or("The command line arguments are not valid.");
    let first = first_raw
        .trim()
        .strip_prefix("error:")
        .map(str::trim)
        .unwrap_or_else(|| first_raw.trim());
    let mut message = first.to_owned();
    if message.ends_with(':') {
        let mut details = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("Usage:")
                || trimmed.starts_with("For more information")
            {
                break;
            }
            details.push(trimmed);
        }
        if details.is_empty() {
            message = message.trim_end_matches(':').trim().to_owned();
        } else {
            message = format!("{message} {}", details.join(", "));
        }
    }
    if message.ends_with('.') {
        message
    } else {
        format!("{message}.")
    }
}

fn io_error(error: std::io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("A local file or socket operation failed: {error}."),
    )
}

fn file_read_error(path: &Path, error: std::io::Error) -> ErrorObject {
    let hint = match error.kind() {
        std::io::ErrorKind::PermissionDenied => {
            "Make the file readable by the user running latchet-server (in the official container, uid 10001 / user latchet: use chmod or chown, or place the file under --data), then retry."
        }
        std::io::ErrorKind::NotFound => "Check that the file path exists and retry.",
        _ => "Check that the file exists and is readable by this user, then retry.",
    };
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not read {}: {error}.", path.display()),
    )
    .with_hint(hint)
}

/// Warns when this data directory last served on a different address.
///
/// Cold standby moves a data directory between machines, so a different last
/// address most often means a failover happened and the machine that served
/// before may still be running: two servers on one network split it. The
/// warning is all this build does about it; it never refuses to start, because
/// an operator may have a legitimate reason to move a network to a new address
/// and every other mismatch (a changed port, a moved directory) is theirs to
/// judge.
fn warn_last_run_address(config: &latchet_server::state::ServerConfig) {
    let last = config.last_run_address.trim();
    if last.is_empty() || last == config.listen.trim() {
        return;
    }
    tracing::warn!(
        last_run = %last,
        listen = %config.listen,
        "the recorded address of the last run differs from this run's address; \
         if the machine that served last is still running, two control planes may \
         be serving the same network now - stop one of them before making changes"
    );
}

/// Records this run's control address in the data directory.
///
/// Called once the run loop has exited and the state file is written anyway.
/// A failure here only means the next start misses the warning; it is logged
/// and otherwise ignored.
fn record_last_run_address(server: &Server, listen: &str) {
    if let Err(error) = server.set_last_run_address(listen) {
        tracing::warn!(%error, "the last run address could not be recorded");
    }
}

/// Resolves a command line path to an absolute one.
///
/// The admin socket writes the backup file itself, so the path in the request
/// has to mean the same thing in both processes.
fn absolute_path(path: &Path) -> Result<PathBuf, ErrorObject> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let current = std::env::current_dir().map_err(io_error)?;
    Ok(current.join(path))
}

// --- init ----------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn init(
    data: PathBuf,
    json_output: bool,
    listen: String,
    relay: String,
    relay_advertise: Option<String>,
    no_relay: bool,
    relay_packets_per_second: u32,
    relay_bytes_per_second: u64,
    advertise: Vec<String>,
    rotation_lead_secs: u64,
    ticket_lifetime_secs: u64,
    ingress_port_min: Option<u16>,
    ingress_port_max: Option<u16>,
    lock: bool,
    network_key_out: Option<PathBuf>,
) -> Result<(), ErrorObject> {
    // The first advertised host is the token's primary address; the rest are
    // the additional addresses it lists.
    let server_command = admin::server_command(&data);
    let no_advertise = advertise.is_empty();
    let mut advertise = advertise.into_iter();
    let (advertise, advertise_extra) = match advertise.next() {
        Some(host) => (host, advertise.collect()),
        None => (default_advertise(&listen)?, Vec::new()),
    };
    let mut options = InitOptions::new(data, listen, advertise);
    options.advertise_extra = advertise_extra;
    options.rotation_lead_secs = rotation_lead_secs;
    options.relay = relay_address(relay, no_relay);
    options.relay_advertise = relay_advertise;
    options.relay_limits = RelayLimitConfig {
        packets_per_second: relay_packets_per_second,
        bytes_per_second: relay_bytes_per_second,
    };
    options.ingress_port_min = ingress_port_min.unwrap_or(DEFAULT_INGRESS_PORT_MIN);
    options.ingress_port_max = ingress_port_max.unwrap_or(DEFAULT_INGRESS_PORT_MAX);
    options.ticket_lifetime_secs = ticket_lifetime_secs;
    options.lock = lock;
    options.network_key_out = network_key_out.clone();
    if options.ingress_port_min > options.ingress_port_max {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The ingress port range is inverted.".to_owned(),
        ));
    }
    let report = Server::init(&options)?;
    // A wildcard listener names no host, so the key got localhost. This stays
    // a warning because a trial on one machine wants exactly that.
    if no_advertise && options.advertise == "localhost" {
        eprintln!(
            "warning: no --advertise was given, so the join key points at localhost and only works on this machine. To let other machines join, run init again with a new, empty --data directory and --advertise HOST, where HOST is the name or IP address they use to reach this server."
        );
    }
    let relay = options.relay.clone();
    let limits = options.relay_limits;
    let value = json!({
        "data_dir": report.data_dir,
        "network": {
            "id": report.network_id.to_text(),
            "suffix": naming::DOMAIN_SUFFIX,
        },
        "server_key": report.server_key,
        "relay": relay,
        "relay_limits": {
            "packets_per_second": limits.packets_per_second,
            "bytes_per_second": limits.bytes_per_second,
        },
        "join_key_id": report.join_key_id,
        "join_key": report.token,
        "lock": options.network_key_out.is_some(),
        "network_key_file": options.network_key_out,
    });
    print_value(json_output, &value, || {
        println!(
            "initialized network {} in {}",
            report.network_id.to_text(),
            report.data_dir.display()
        );
        println!("server key: {}", report.server_key);
        match relay.as_deref() {
            Some(address) => println!(
                "embedded relay: {address} packets/s={} bytes/s={}",
                limits.packets_per_second, limits.bytes_per_second
            ),
            None => println!("embedded relay: disabled"),
        }
        if let Some(path) = options.network_key_out.as_deref() {
            println!(
                "network lock: experimental; network key written to {}",
                path.display()
            );
        }
        println!("join key id: {}", report.join_key_id);
        println!(
            "join key (shown once, pass it as {}):",
            naming::JOIN_TOKEN_ENV
        );
        println!("{}", report.token);
        if options.lock {
            println!("This join key admits one node and does not expire.");
        } else {
            println!(
                "This join key can be used by any number of machines and does not expire. When you no longer need it, revoke it while the server is running with `{server_command} admin key revoke {}`.",
                report.join_key_id
            );
        }
    });
    Ok(())
}

/// The relay address an init stores, unless the operator asked for no relay.
fn relay_address(relay: String, no_relay: bool) -> Option<String> {
    if no_relay {
        None
    } else {
        Some(relay)
    }
}

/// The advertised host used when the operator passed none.
fn default_advertise(listen: &str) -> Result<String, ErrorObject> {
    let address: SocketAddr = listen.parse().map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The listen address must be written as address:port.".to_owned(),
        )
    })?;
    let host = match address.ip() {
        ip if ip.is_unspecified() => "localhost".to_owned(),
        ip => ip.to_string(),
    };
    Ok(host)
}

// --- restore -------------------------------------------------------------

/// Restores a backup into a stopped data directory.
fn restore(
    data: PathBuf,
    json_output: bool,
    from: PathBuf,
    force: bool,
) -> Result<(), ErrorObject> {
    let report = latchet_server::backup::restore(&from, &data, force)?;
    let server_command = admin::server_command(&data);
    let value = json!({
        "data_dir": report.data_dir.to_string_lossy(),
        "files": report.files,
        "network": report.network_id,
        "schema_version": report.schema_version,
        "audit_leaves": report.audit_leaves,
    });
    print_value(json_output, &value, || {
        println!(
            "restored {} files into {}",
            report.files.len(),
            report.data_dir.display()
        );
        println!(
            "network: {}  state schema: {}  approval log entries: {}",
            report.network_id, report.schema_version, report.audit_leaves
        );
        let next_key = latchet_server::keys::SERVER_KEY_NEXT_FILE;
        if !report.files.iter().any(|name| name == next_key)
            && report.data_dir.join(next_key).exists()
        {
            println!("kept {next_key}: a server key change was announced after this backup");
        }
        println!(
            "the backup was taken at {} (UNIX seconds). Node removals, join key revocations and policy changes made after that are undone: repeat them once the server runs. Nodes that joined after it have to join again",
            report.created_at
        );
        println!(
            "start the server with `{server_command} run`; its first start verifies the approval log checkpoint signature"
        );
    });
    Ok(())
}

// --- run -----------------------------------------------------------------

async fn run(
    data: PathBuf,
    relay_advertise: Option<String>,
    gateway: bool,
    registration_attempts_per_minute: u32,
    max_unregistered: usize,
    sites: (Option<String>, Option<String>),
    single_port: Option<String>,
) -> Result<(), ErrorObject> {
    let sites = latchet_proto::control::Sites::new(sites.0.as_deref(), sites.1.as_deref())
        .map_err(|message| {
            ErrorObject::new(ErrorCode::InvalidParams, message)
                .with_hint("Pass an address such as https://get.example.com.")
        })?;
    // Checked first: the lock below would fail on a missing directory with an
    // error that does not say what to do.
    if matches!(data.join(SERVER_STATE_FILE).try_exists(), Ok(false)) {
        let server_command = admin::server_command(&data);
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The data directory {} is not initialised.",
                std::path::absolute(&data).unwrap_or(data).display()
            ),
        )
        .with_hint(format!(
            "Run `{server_command} init --advertise HOST`, where HOST is the name or IP address nodes use to reach this server, then run `{server_command} run`."
        )));
    }
    // One server per data directory. The lock is held for the whole run, so a
    // second start fails here instead of removing the live admin socket or
    // rewriting the state file underneath the running server.
    let _data_lock = acquire_data_dir_lock(&data)?;
    let server = Server::open(&data).map_err(|error| error.to_error_object())?;
    let mut config = server.config();
    if let Some(advertise) = relay_advertise {
        if config.relay.is_none() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The embedded relay is disabled.",
            )
            .with_hint("Register a standalone relay with `admin relay add`."));
        }
        config.relay_advertise = Some(advertise);
    }
    warn_last_run_address(&config);

    // Single-port mode only moves the relay fallback onto the control port, so
    // the address has to be the one join keys already name. Refusing a
    // different port here is what keeps a token from pointing at a port that
    // nothing listens on.
    let single_port = match single_port.as_deref() {
        Some(text) => {
            let address: SocketAddr = text.parse().map_err(|_| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("--single-port {text} is not an address:port."),
                )
                .with_hint("Write it as 0.0.0.0:443.")
            })?;
            let control: SocketAddr = config.listen.parse().map_err(|_| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    "The configured control listen address is not usable.".to_owned(),
                )
            })?;
            if address.port() != control.port() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "--single-port {} does not use the control port {}.",
                        address.port(),
                        control.port()
                    ),
                )
                .with_hint(
                    "Initialise the network with --listen on that port, so join keys point at the single port.",
                ));
            }
            Some(address)
        }
        None => None,
    };

    // Both listeners are bound before anything is announced: a control plane
    // that silently runs without its configured relay is worse than one that
    // does not start, and startup output must not appear for a process that is
    // about to fail.
    // The relay trusts the current server key and, after a rotation is
    // announced, the next one: the same set the protocol gives a node.
    let relay_server_keys = server.keys().relay_keys(latchet_server::state::unix_now());
    let relay = match (config.relay.as_deref(), single_port) {
        (Some(_), Some(address)) => {
            let tcp = embedded::advertise_endpoint(&config, address).await?;
            Some(
                embedded::EmbeddedRelay::bind_single_port(
                    &config,
                    server.data_dir(),
                    relay_server_keys.clone(),
                    tcp,
                )
                .await?,
            )
        }
        (Some(_), None) => Some(
            embedded::EmbeddedRelay::bind(&config, server.data_dir(), relay_server_keys).await?,
        ),
        (None, _) => None,
    };
    let listen = single_port.unwrap_or_else(|| {
        config
            .listen
            .parse()
            .expect("the control listen address was validated at init")
    });
    let listener = latchet_core::transport::bind_tcp(listen)
        .await
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The control channel could not bind {listen}: {error}."),
            )
        })?;
    let embedded = match relay {
        Some(relay) => {
            server.register_embedded_relay(relay.entry().clone())?;
            let relay = Arc::new(relay);
            // Statistics read the relay's live session count through this
            // handle, so the control plane does not have to own the relay.
            let sessions: Arc<dyn RelaySessionCount> = relay.clone();
            server.set_relay_session_count(Some(sessions));
            for line in relay.startup_lines() {
                println!("{line}");
            }
            info!(
                relay_key = %relay.key().to_hex(),
                bound_udp = %relay.udp_addr(),
                bound_tcp = ?relay.tcp_addr(),
                packets_per_second = relay.limits().session_packets_per_sec,
                bytes_per_second = relay.limits().session_bytes_per_sec,
                "embedded relay listening"
            );
            Some(relay)
        }
        None => None,
    };
    info!(listen = %listen, "control channel listening");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let persistence = server.start_persistence();
    let keys = server.keys_handle();
    let control_server = Arc::new(ControlServer::new(
        move || keys.identity(latchet_server::state::unix_now()),
        Arc::clone(&server),
        control::Config {
            registration_attempts_per_minute,
            max_unregistered,
            sites,
            ..control::Config::default()
        },
    ));
    let mut control_task = match (single_port, embedded.as_ref()) {
        (Some(_), relay) => {
            let relay = relay.cloned();
            let control = Arc::clone(&control_server);
            tokio::spawn(latchet_server::single_port::serve(
                listener,
                control,
                relay,
                shutdown_rx.clone(),
            ))
        }
        (None, _) => tokio::spawn(control_server.serve(listener, shutdown_rx.clone())),
    };
    let mut admin_task = tokio::spawn(admin::serve(Arc::clone(&server), shutdown_rx.clone()));

    // The gateway node is an ordinary node: it joins the control channel this
    // process just started listening on, and the network map tells it which
    // public ports to open. It runs only when asked for, and a node that cannot
    // join fails the whole start instead of leaving a half-enabled gateway.
    let gateway_node = if gateway {
        let node = start_gateway_node(&data).await?;
        info!(
            node = node.name().map(|name| name.as_str().to_owned()),
            "public ingress gateway node running"
        );
        Some(node)
    } else {
        None
    };

    let mut reaper = tokio::time::interval(REAP_INTERVAL);
    reaper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let ticket_refresh_interval = Duration::from_secs(
        latchet_server::keys::ticket_refresh_seconds(server.config().ticket_lifetime_secs),
    );
    let mut ticket_refresh = tokio::time::interval(ticket_refresh_interval);
    ticket_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut peer_refresh = tokio::time::interval(Duration::from_secs(
        latchet_control::peer_relay::ticket_refresh_interval_secs(
            latchet_proto::limits::DEFAULT_PEER_RELAY_TICKET_TTL_SECS,
        ),
    ));
    peer_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut interrupt = signal(SignalKind::interrupt()).map_err(io_error)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(io_error)?;

    loop {
        tokio::select! {
            _ = reaper.tick() => {
                // A server key rotation moves which keys the embedded relay
                // trusts: the announced next key joins the set, and the old key
                // leaves it seven days after the switch. Recomputing once a
                // second is cheap and needs no second timer.
                if let Some(relay) = embedded.as_ref() {
                    let wanted = server.keys().relay_keys(latchet_server::state::unix_now());
                    if wanted != relay.server_keys() {
                        match relay.set_server_keys(wanted) {
                            Ok(()) => info!("the embedded relay follows the server key rotation"),
                            Err(error) => warn!(%error, "the embedded relay key list was not updated"),
                        }
                    }
                }
                let reap_server = Arc::clone(&server);
                match tokio::task::spawn_blocking(move || reap_server.reap()).await {
                    Ok(Ok(0)) => {}
                    Ok(Ok(changes)) => info!(changes, "reaped nodes"),
                    Ok(Err(error)) => warn!(code = %error.code, "reaping failed"),
                    Err(error) => warn!(%error, "reaping task failed"),
                }
            }
            _ = peer_refresh.tick() => server.reconcile_peer_relays(true),
            _ = ticket_refresh.tick() => {
                let refresh_server = Arc::clone(&server);
                match tokio::task::spawn_blocking(move || refresh_server.refresh_maps()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => warn!(code = %error.code, "relay ticket refresh failed"),
                    Err(error) => warn!(%error, "relay ticket refresh task failed"),
                }
            }
            _ = interrupt.recv() => {
                info!("interrupt received, shutting down");
                break;
            }
            _ = terminate.recv() => {
                info!("terminate received, shutting down");
                break;
            }
            result = &mut control_task => {
                match result {
                    Ok(Ok(())) => warn!("control listener stopped"),
                    Ok(Err(error)) => warn!(%error, "control listener failed"),
                    Err(error) => warn!(%error, "control listener task failed"),
                }
                break;
            }
            result = &mut admin_task => {
                match result {
                    Ok(Ok(())) => warn!("admin socket stopped"),
                    Ok(Err(error)) => warn!(%error, "admin socket failed"),
                    Err(error) => warn!(%error, "admin socket task failed"),
                }
                break;
            }
        }
    }

    server.stop_registrations();
    let _ = shutdown_tx.send(true);
    if let Some(node) = gateway_node.as_ref() {
        let _ = node.shutdown().await;
    }
    if let Some(relay) = embedded.as_ref() {
        relay.shutdown_handle().shutdown();
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), control_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), admin_task).await;
    persistence.abort();
    if let Err(error) = server.flush() {
        warn!(%error, "the state file could not be written on shutdown");
    }
    // The relay was already told to stop above; its tasks are aborted when the
    // last handle drops, which is what ends the process cleanly.
    drop(embedded);
    tokio::time::sleep(Duration::from_millis(50)).await;
    server.save()?;
    record_last_run_address(&server, &config.listen);
    info!("state saved, exiting");
    Ok(())
}

/// Starts the node the `--gateway` option adds to this process.
///
/// The node joins with a join key from the environment, exactly as a node on
/// another machine would: the server never creates a join key for itself, so
/// adding a public ingress still needs an operator to create the gateway key and
/// to approve the policy that assigns the ingress.
async fn start_gateway_node(data: &Path) -> Result<latchet_core::node::Node, ErrorObject> {
    let text = std::env::var(naming::JOIN_TOKEN_ENV).map_err(|_| {
        ErrorObject::new(
            ErrorCode::JoinSecretRequired,
            format!("--gateway needs a join key in {}.", naming::JOIN_TOKEN_ENV),
        )
        .with_hint(format!(
            "Create a join key with the gateway tag, then start the server with it in {}.",
            naming::JOIN_TOKEN_ENV
        ))
    })?;
    let token = JoinToken::parse(&text).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidJoinToken,
            format!("The join key in {} is not valid.", naming::JOIN_TOKEN_ENV),
        )
    })?;
    let location = StateLocation::directory(data.join(GATEWAY_STATE_DIR));
    let name = latchet_proto::identity::NodeName::parse(GATEWAY_NODE_NAME).map_err(|_| {
        ErrorObject::new(
            ErrorCode::Internal,
            "The built-in gateway node name is not valid.",
        )
    })?;
    let config = NodeConfig::new(location)
        .with_name(name)
        .with_token(token)
        .with_daemon(true)
        .with_gateway(true);
    match tokio::time::timeout(
        GATEWAY_STARTUP_TIMEOUT,
        latchet_core::node::Node::start(config),
    )
    .await
    {
        Ok(Ok(node)) => Ok(node),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(ErrorObject::new(
            ErrorCode::Timeout,
            format!(
                "The gateway node did not register within {} seconds.",
                GATEWAY_STARTUP_TIMEOUT.as_secs()
            ),
        )
        .with_hint(
            "Check that the join key is valid, carries the gateway tag, and that the control channel is reachable from this host.",
        )),
    }
}

// --- admin commands ------------------------------------------------------

/// Writes the control plane statistics in the Prometheus text exposition
/// format for node_exporter's textfile collector. Every line is a gauge or a
/// counter already present in the JSON stats; nothing is computed here.
fn print_prometheus(stats: &Value) {
    let gauges = [
        (
            "latchet_registered_nodes",
            "Registered nodes.",
            "registered_nodes",
        ),
        (
            "latchet_online_nodes",
            "Nodes with a live control connection.",
            "online_nodes",
        ),
        (
            "latchet_control_connections",
            "Open control connections.",
            "control_connections",
        ),
        (
            "latchet_pending_registrations",
            "Accepted connections waiting to register.",
            "pending_registrations",
        ),
        (
            "latchet_frame_limit_bytes",
            "Control frame size limit in bytes.",
            "frame_limit_bytes",
        ),
        (
            "latchet_max_map_bytes",
            "Largest network map in bytes.",
            "max_map_bytes",
        ),
        (
            "latchet_frame_ratio_percent",
            "Largest network map as a percentage of the frame limit.",
            "frame_ratio_percent",
        ),
        (
            "latchet_embedded_relay_sessions",
            "Sessions carried by the embedded relay.",
            "embedded_relay_sessions",
        ),
        (
            "latchet_state_file_bytes",
            "Size of the persisted state file in bytes.",
            "state_file_bytes",
        ),
        (
            "latchet_process_rss_bytes",
            "Resident memory of the server process in bytes.",
            "process_rss_bytes",
        ),
    ];
    for (name, help, field) in gauges {
        println!("# HELP {name} {help}");
        println!("# TYPE {name} gauge");
        let value = stats[field]
            .as_f64()
            .or_else(|| stats[field].as_u64().map(|value| value as f64))
            .unwrap_or(0.0);
        println!("{name} {value}");
    }

    for (name, help, field) in [
        (
            "latchet_push_build_seconds_p50",
            "Median map build time in seconds.",
            "push_build_ms_p50",
        ),
        (
            "latchet_push_build_seconds_p99",
            "99th percentile map build time in seconds.",
            "push_build_ms_p99",
        ),
    ] {
        println!("# HELP {name} {help}");
        println!("# TYPE {name} gauge");
        let value = stats[field].as_f64().unwrap_or(0.0) / 1000.0;
        println!("{name} {value}");
    }
    for (name, help, field) in [
        (
            "latchet_pushes_full_total",
            "Full network map pushes.",
            "pushes",
        ),
        (
            "latchet_pushes_delta_total",
            "Delta network map pushes.",
            "pushes",
        ),
    ] {
        println!("# HELP {name} {help}");
        println!("# TYPE {name} counter");
        let key = if name.ends_with("full_total") {
            "full"
        } else {
            "delta"
        };
        let value = stats[field][key].as_u64().unwrap_or(0);
        println!("{name} {value}");
    }
}

async fn events_command(
    data: PathBuf,
    json_output: bool,
    command: EventsCommand,
) -> Result<(), ErrorObject> {
    match command {
        EventsCommand::Export { since, out } => {
            let out = absolute_path(&out)?;
            let result = request(data, "events.export", json!({ "since": since })).await?;
            let events = result["events"].as_array().cloned().unwrap_or_default();
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&out)
                .map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("The events file could not be written: {error}."),
                    )
                })?;
            for event in &events {
                let line = serde_json::to_string(event).map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::Internal,
                        format!("An event could not be encoded: {error}."),
                    )
                })?;
                writeln!(file, "{line}").map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::IoError,
                        format!("The events file could not be written: {error}."),
                    )
                })?;
            }
            if json_output {
                println!(
                    "{}",
                    json!({ "out": out.to_string_lossy(), "events": events.len() })
                );
            } else {
                println!("exported {} events to {}", events.len(), out.display());
            }
            Ok(())
        }
    }
}

async fn admin_command(
    data: PathBuf,
    json_output: bool,
    command: AdminCommand,
) -> Result<(), ErrorObject> {
    match command {
        AdminCommand::Key { command } => key_command(data, json_output, command).await,
        AdminCommand::Node { command } => node_command(data, json_output, command).await,
        AdminCommand::Policy { command } => policy_command(data, json_output, command).await,
        AdminCommand::Requests { command } => requests_command(data, json_output, command).await,
        AdminCommand::Routes => {
            let result = request(data, "route.list", json!({})).await?;
            print_value(json_output, &result, || {
                let routes = result["routes"].as_array().cloned().unwrap_or_default();
                if routes.is_empty() {
                    println!("no routes");
                }
                for route in routes {
                    let list = |key: &str| {
                        route[key]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    let note = if route["registered"] != true {
                        "  (router node is not registered)"
                    } else if route["router_enabled"] != true {
                        "  (router not enabled on the node)"
                    } else {
                        ""
                    };
                    println!(
                        "{}  via {}  {}  ports {}  src {}{}",
                        route["name"].as_str().unwrap_or("-"),
                        route["via"].as_str().unwrap_or("-"),
                        list("targets"),
                        list("ports"),
                        list("src"),
                        note
                    );
                }
            });
            Ok(())
        }
        AdminCommand::Endpoint { command } => match command {
            EndpointCommand::List => {
                let result = request(data, "endpoint.list", json!({})).await?;
                print_value(json_output, &result, || {
                    for entry in result["endpoints"].as_array().into_iter().flatten() {
                        println!(
                            "{} {} {} -> {} {} cidrs={} expires={}",
                            entry["name"].as_str().unwrap_or("-"),
                            entry["gateway"].as_str().unwrap_or("-"),
                            format_port(entry["listen"].as_u64()),
                            entry["target"].as_str().unwrap_or("-"),
                            format_port(entry["port"].as_u64()),
                            entry["allow_cidrs"],
                            entry["expires_at"],
                        );
                    }
                });
                Ok(())
            }
        },
        AdminCommand::Relay { command } => relay_command(data, json_output, command).await,
        AdminCommand::Name { command } => name_command(data, json_output, command).await,
        AdminCommand::Suffix { command } => {
            let result = match command {
                SuffixCommand::Show => request(data, "suffix.show", json!({})).await?,
                SuffixCommand::Set { suffix } => {
                    request(data, "suffix.set", json!({ "suffix": suffix })).await?
                }
            };
            print_value(json_output, &result, || {
                println!("{}", result["suffix"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
        AdminCommand::Events { command } => events_command(data, json_output, command).await,
        AdminCommand::ServerKey { command } => server_key_command(data, json_output, command).await,
        AdminCommand::Audit { command } => audit_command(data, json_output, command).await,
        AdminCommand::CrossOrg { command } => cross_org_command(data, json_output, command).await,
        AdminCommand::Backup { out } => {
            let out = absolute_path(&out)?;
            let result = request(data, "backup", json!({ "out": out.to_string_lossy() })).await?;
            print_value(json_output, &result, || {
                println!(
                    "wrote {} ({} bytes) with {} files",
                    result["out"].as_str().unwrap_or("-"),
                    result["bytes"].as_u64().unwrap_or(0),
                    result["files"].as_array().map(Vec::len).unwrap_or(0),
                );
                println!(
                    "network: {}  state schema: {}  approval log entries: {}",
                    result["network"].as_str().unwrap_or("-"),
                    result["schema_version"].as_u64().unwrap_or(0),
                    result["audit_leaves"].as_u64().unwrap_or(0),
                );
                println!(
                    "keep this file like the server private key: anyone who holds it can act as this network's control plane"
                );
            });
            Ok(())
        }
        AdminCommand::Status => {
            let result = request(data, "status", json!({})).await?;
            print_value(json_output, &result, || {
                println!(
                    "version: {}  nodes: {} registered / {} online  control connections: {}",
                    result["version"].as_u64().unwrap_or(0),
                    result["registered_nodes"].as_u64().unwrap_or(0),
                    result["online_nodes"].as_u64().unwrap_or(0),
                    result["control_connections"].as_u64().unwrap_or(0),
                );
                println!(
                    "largest network map: {} bytes of the {} byte frame limit ({:.1}%)",
                    result["max_map_bytes"].as_u64().unwrap_or(0),
                    result["frame_limit_bytes"].as_u64().unwrap_or(0),
                    result["frame_ratio_percent"].as_f64().unwrap_or(0.0),
                );
                if result["frame_warning"].as_bool().unwrap_or(false) {
                    println!("warning: above 80% of the frame limit; a node that cannot reassemble parts will fail with netmap_too_large");
                }
            });
            Ok(())
        }
        AdminCommand::Stats { prometheus } => {
            let result = request(data, "stats", json!({})).await?;
            if prometheus {
                print_prometheus(&result);
                return Ok(());
            }
            print_value(json_output, &result, || {
                println!(
                    "nodes: {} registered / {} online  control connections: {}  waiting to register: {}",
                    result["registered_nodes"].as_u64().unwrap_or(0),
                    result["online_nodes"].as_u64().unwrap_or(0),
                    result["control_connections"].as_u64().unwrap_or(0),
                    result["pending_registrations"].as_u64().unwrap_or(0),
                );
                println!(
                    "map build: p50 {:.3} ms  p99 {:.3} ms",
                    result["push_build_ms_p50"].as_f64().unwrap_or(0.0),
                    result["push_build_ms_p99"].as_f64().unwrap_or(0.0),
                );
                println!(
                    "largest network map: {} bytes of the {} byte frame limit ({:.1}%)",
                    result["max_map_bytes"].as_u64().unwrap_or(0),
                    result["frame_limit_bytes"].as_u64().unwrap_or(0),
                    result["frame_ratio_percent"].as_f64().unwrap_or(0.0),
                );
                match result["embedded_relay_sessions"].as_u64() {
                    Some(sessions) => println!("embedded relay sessions: {sessions}"),
                    None => println!("embedded relay sessions: none (no embedded relay)"),
                }
                match result["process_rss_bytes"].as_u64() {
                    Some(rss) => println!(
                        "state file: {} bytes  process RSS: {} bytes",
                        result["state_file_bytes"].as_u64().unwrap_or(0),
                        rss,
                    ),
                    None => println!(
                        "state file: {} bytes  process RSS: unknown",
                        result["state_file_bytes"].as_u64().unwrap_or(0),
                    ),
                }
            });
            Ok(())
        }
    }
}

// --- approval log --------------------------------------------------------

async fn audit_command(
    data: PathBuf,
    json_output: bool,
    command: AuditCommand,
) -> Result<(), ErrorObject> {
    match command {
        AuditCommand::Key => {
            let result = request(data, "audit.key", json!({})).await?;
            print_value(json_output, &result, || {
                println!("log key: {}", result["key"].as_str().unwrap_or("-"));
                println!("origin: {}", result["origin"].as_str().unwrap_or("-"));
                println!("entries: {}", result["leaves"].as_u64().unwrap_or(0));
                println!("root: {}", result["root"].as_str().unwrap_or("-"));
                println!(
                    "verify an export with: latchet audit verify DIR --log-key {}",
                    result["key"].as_str().unwrap_or("HEX")
                );
            });
            Ok(())
        }
        AuditCommand::Export { out } => {
            // The server writes it, and would resolve a relative path from its
            // own working directory.
            let out = absolute_path(&out)?;
            let result = request(
                data,
                "audit.export",
                json!({ "out": out.to_string_lossy() }),
            )
            .await?;
            print_value(json_output, &result, || {
                println!(
                    "exported {} entries to {}",
                    result["leaves"].as_u64().unwrap_or(0),
                    result["out"].as_str().unwrap_or("-")
                );
                println!("root: {}", result["root"].as_str().unwrap_or("-"));
                println!(
                    "checkpoint sha256: {}",
                    result["checkpoint_sha256"].as_str().unwrap_or("-")
                );
            });
            Ok(())
        }
    }
}

// --- cross-org ------------------------------------------------------------

async fn cross_org_command(
    data: PathBuf,
    json_output: bool,
    command: CrossOrgCommand,
) -> Result<(), ErrorObject> {
    match command {
        CrossOrgCommand::Record { file, role } => {
            let path = absolute_path(&file)?;
            let result = request(
                data,
                "cross-org.record",
                json!({ "file": path.to_string_lossy(), "role": role }),
            )
            .await?;
            print_value(json_output, &result, || {
                println!("recorded {}", result["recorded"].as_str().unwrap_or("-"));
                if let Some(id) = result["authorization_id"].as_str() {
                    println!("authorization id: {id}");
                    println!("version: {}", result["version"].as_u64().unwrap_or(0));
                }
                if let Some(network) = result["network_id"].as_str() {
                    println!("network: {network}");
                    println!(
                        "list version: {}",
                        result["list_version"].as_u64().unwrap_or(0)
                    );
                }
                println!(
                    "body sha256: {}",
                    result["body_sha256"].as_str().unwrap_or("-")
                );
            });
            Ok(())
        }
        CrossOrgCommand::List => {
            let result = request(data, "cross-org.list", json!({})).await?;
            print_value(json_output, &result, || {
                let entries = result["entries"].as_array().cloned().unwrap_or_default();
                if entries.is_empty() {
                    println!("no recorded entries");
                }
                for entry in &entries {
                    match entry["kind"].as_str() {
                        Some("cross_org_approval") => {
                            println!(
                                "approval  {} v{} by {} at {}",
                                entry["authorization_id"].as_str().unwrap_or("-"),
                                entry["version"].as_u64().unwrap_or(0),
                                entry["role"].as_str().unwrap_or("-"),
                                entry["recorded_at"].as_u64().unwrap_or(0),
                            );
                        }
                        Some("cross_org_revocation") => {
                            println!(
                                "revocation {} list v{} by {} at {}",
                                entry["network_id"].as_str().unwrap_or("-"),
                                entry["list_version"].as_u64().unwrap_or(0),
                                entry["role"].as_str().unwrap_or("-"),
                                entry["recorded_at"].as_u64().unwrap_or(0),
                            );
                        }
                        _ => println!("policy apply"),
                    }
                }
            });
            Ok(())
        }
    }
}

// --- server key -----------------------------------------------------------

async fn server_key_command(
    data: PathBuf,
    json_output: bool,
    command: ServerKeyCommand,
) -> Result<(), ErrorObject> {
    match command {
        ServerKeyCommand::Rotate { at } => {
            let now = latchet_server::state::unix_now();
            let at = parse_switch_at(&at, now)?;
            let result = request(data, "server-key.rotate", json!({ "at": at })).await?;
            print_value(json_output, &result, || {
                println!(
                    "current server key: {}",
                    result["current_server_key"].as_str().unwrap_or("-")
                );
                println!(
                    "next server key: {}",
                    result["next_server_key"].as_str().unwrap_or("-")
                );
                println!(
                    "switch at: {} (UNIX seconds)",
                    result["switch_at"].as_u64().unwrap_or(0)
                );
                println!(
                    "connected nodes receive the announcement with the next network map; join keys created until the switch carry the current key, those created after it carry the next one"
                );
                println!(
                    "take a new backup now: an older one does not hold the next key, and nodes accept no other after the switch"
                );
            });
            Ok(())
        }
    }
}

/// Parses a switch time: an RFC 3339 UTC timestamp or `+<duration>` from now.
fn parse_switch_at(text: &str, now: u64) -> Result<u64, ErrorObject> {
    let text = text.trim();
    if let Some(offset) = text.strip_prefix('+') {
        let seconds = parse_duration(offset)?;
        return Ok(now.saturating_add(seconds));
    }
    latchet_proto::policy::UtcTimestamp::parse(text)
        .map(|timestamp| timestamp.unix())
        .map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!(
                    "The switch time {text:?} is neither an RFC 3339 UTC timestamp nor a +duration."
                ),
            )
            .with_hint("Write it as 2026-12-01T00:00:00Z or as +1h.")
        })
}

async fn request(data: PathBuf, command: &str, params: Value) -> Result<Value, ErrorObject> {
    admin::request_blocking(&data, command, params)
}

/// Builds the delegation scope of a new key and asks for the human approval.
///
/// A delegable key is the only way a process inside the network can create node
/// identities without the admin socket, so setting it is always a deliberate
/// act: an interactive terminal shows what the holder will be able to do and
/// asks for a confirmation, and a non-interactive run has to pass
/// `--yes-delegable`.
fn delegable_scope(
    tags: Option<String>,
    max_ttl: Option<String>,
    max_children: Option<u32>,
    persistent: bool,
    json_output: bool,
    yes_delegable: bool,
) -> Result<Option<Value>, ErrorObject> {
    if tags.is_none() && max_ttl.is_none() && max_children.is_none() {
        if persistent {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "--delegable-persistent needs a delegable scope.",
            )
            .with_hint(
                "Also pass --delegable-tags, --delegable-max-ttl and --delegable-max-children.",
            ));
        }
        return Ok(None);
    }
    let (Some(tags), Some(max_ttl), Some(max_children)) = (tags, max_ttl, max_children) else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A delegable scope needs --delegable-tags, --delegable-max-ttl and --delegable-max-children together.",
        )
        .with_hint("Pass all three limits, or none of them to create a key that cannot delegate."));
    };
    let tags: Vec<String> = tags
        .split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
        .map(str::to_owned)
        .collect();
    if tags.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A delegable scope needs at least one tag.",
        )
        .with_hint(
            "Pass the tags a child node may carry, for example --delegable-tags agent,sandbox.",
        ));
    }
    let max_ttl = parse_duration(&max_ttl)?;
    confirm_delegable(
        json_output,
        yes_delegable,
        &tags,
        max_ttl,
        max_children,
        persistent,
    )?;
    Ok(Some(json!({
        "tags": tags,
        "max_ttl": max_ttl,
        "max_children": max_children,
        "persistent": persistent,
    })))
}

/// Shows what a delegable key allows and asks for the confirmation it requires.
fn confirm_delegable(
    json_output: bool,
    yes_delegable: bool,
    tags: &[String],
    max_ttl: u64,
    max_children: u32,
    persistent: bool,
) -> Result<(), ErrorObject> {
    let mut warning = format!(
        "This key makes the node that joins with it a delegating node: it can mint child join keys with tags {:?}, a lifetime up to {} seconds and at most {} live children, without the admin socket. A compromised node can mint and leak join keys inside that scope; revoking the key does not stop an already joined node, only removing the node does, together with its children.",
        tags, max_ttl, max_children
    );
    if persistent {
        warning.push_str(" Its children may also be persistent: they stay in the network until you remove them or this node, and each one is recorded in the approval log.");
    }
    if yes_delegable {
        return Ok(());
    }
    if json_output || !std::io::stdin().is_terminal() {
        return Err(ErrorObject::new(ErrorCode::ConfirmationRequired, warning)
            .with_hint("Review what the key allows, then pass --yes-delegable."));
    }
    println!("{warning}");
    print!("Type yes to create this key: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|error| {
        ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            format!("The confirmation could not be read: {error}."),
        )
    })?;
    if line.trim() == "yes" {
        Ok(())
    } else {
        Err(ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            "The confirmation was not given, so no key was created.",
        ))
    }
}

/// Creates the file the discovery document goes into.
///
/// The document holds public information only, so ordinary file permissions
/// are right.
fn create_discovery_file(path: &Path) -> Result<std::fs::File, ErrorObject> {
    std::fs::File::create(path).map_err(|error| discovery_file_error(path, &error))
}

fn discovery_file_error(path: &Path, error: &std::io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!(
            "The discovery document could not be written to {}: {error}.",
            path.display()
        ),
    )
}

async fn key_command(
    data: PathBuf,
    json_output: bool,
    command: KeyCommand,
) -> Result<(), ErrorObject> {
    match command {
        KeyCommand::Create {
            tags,
            ephemeral,
            reusable,
            ttl,
            max_uses,
            delegable_tags,
            delegable_max_ttl,
            delegable_max_children,
            delegable_persistent,
            yes_delegable,
            network_key,
            name,
            replace_name,
            short: _,
            discovery_domain,
            discovery_out,
        } => {
            let tags: Vec<String> = tags
                .unwrap_or_default()
                .split(',')
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned)
                .collect();
            let ttl_secs = match ttl {
                Some(text) => Some(parse_duration(&text)?),
                None => None,
            };
            let delegable = delegable_scope(
                delegable_tags,
                delegable_max_ttl,
                delegable_max_children,
                delegable_persistent,
                json_output,
                yes_delegable,
            )?;
            // In a locked network the admission key and the grant are created
            // and signed here, on the operator's machine; the server only ever
            // sees the signed grant.
            let lock_grant = match network_key.as_deref() {
                Some(path) => {
                    let mut grant_tags = Vec::with_capacity(tags.len());
                    for text in &tags {
                        grant_tags.push(Tag::parse(text).map_err(|error| {
                            ErrorObject::new(
                                ErrorCode::InvalidArgument,
                                format!("The tag {text:?} is not valid: {error}."),
                            )
                        })?);
                    }
                    let admit_until =
                        ttl_secs.map(|ttl| latchet_server::state::unix_now().saturating_add(ttl));
                    // The grant carries the signed-policy version it was issued
                    // at, and a node that joins with it will accept no older
                    // signed policy.
                    let status = request(data.clone(), "lock.status", json!({})).await?;
                    let policy_version = status["policy_version"].as_u64().ok_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            "This network is not locked, so it has no signed policy version.",
                        )
                        .with_hint("Drop --network-key, or initialise the network with --lock.")
                    })?;
                    // A fixed name belongs to the grant the network key signs;
                    // without a network key there is no grant to fix it in.
                    let fixed_name = match name.as_deref() {
                        Some(text) => {
                            let parsed = latchet_proto::identity::NodeName::parse(text).map_err(
                                |error| {
                                    ErrorObject::new(
                                        ErrorCode::InvalidArgument,
                                        format!("The name {text:?} is not valid: {error}."),
                                    )
                                },
                            )?;
                            Some(parsed)
                        }
                        None => None,
                    };
                    let max_members = if reusable {
                        u16::try_from(max_uses.unwrap_or(u32::from(u16::MAX))).map_err(|_| {
                            ErrorObject::new(
                                ErrorCode::InvalidArgument,
                                "A locked join key supports at most 65535 uses.",
                            )
                        })?
                    } else {
                        1
                    };
                    Some(latchet_server::lock::new_grant(
                        path,
                        grant_tags,
                        ephemeral,
                        admit_until,
                        max_members,
                        policy_version,
                        fixed_name,
                    )?)
                }
                None => None,
            };
            let mut params = json!({
                "tags": tags,
                "ephemeral": ephemeral,
                "reusable": reusable,
                "ttl_secs": ttl_secs,
                "max_uses": max_uses,
                "delegable": delegable,
            });
            if let Some(domain) = &discovery_domain {
                params["discovery_domain"] = json!(domain);
            }
            if let Some(target) = &replace_name {
                params["replace_name"] = json!(target);
            }
            // Opened before the key exists, so a path that cannot be written
            // fails the command without creating a key whose token is lost.
            let mut discovery_file = match &discovery_out {
                Some(path) => Some(create_discovery_file(path)?),
                None => None,
            };
            if let Some(new_grant) = &lock_grant {
                params["lock_grant"] = json!(latchet_proto::b64::encode(
                    &new_grant.grant.encode_signed(&new_grant.grant_signature)
                ));
            }
            let mut result = request(data, "key.create", params).await?;
            if let Some(new_grant) = lock_grant {
                let token = JoinToken::parse(result["token"].as_str().unwrap_or_default())
                    .map_err(|error| {
                        ErrorObject::new(
                            ErrorCode::Internal,
                            format!("The control plane returned an unusable join key: {error}."),
                        )
                    })?;
                result["network_key"] = json!(new_grant.network_key.to_hex());
                result["token"] = json!(token
                    .with_lock_material(LockMaterial {
                        network_key: new_grant.network_key,
                        grant: new_grant.grant,
                        grant_signature: new_grant.grant_signature,
                        admission_key: new_grant.admission_key,
                    })
                    .encode());
            }
            let document = result["discovery"]["document"].to_string();
            if let (Some(file), Some(path)) = (discovery_file.as_mut(), &discovery_out) {
                writeln!(file, "{document}").map_err(|error| discovery_file_error(path, &error))?;
            }
            print_value(json_output, &result, || {
                println!("created join key {}", result["id"].as_str().unwrap_or("-"));
                println!("tags: {}", result["tags"]);
                if !result["delegable"].is_null() {
                    println!(
                        "delegable: tags={} max ttl={}s max children={} persistent children={}",
                        result["delegable"]["tags"],
                        result["delegable"]["max_ttl"],
                        result["delegable"]["max_children"],
                        result["delegable"]["persistent"].as_bool().unwrap_or(false),
                    );
                }
                println!("ephemeral: {}", result["ephemeral"]);
                println!("reusable: {}", result["reusable"]);
                println!("ttl: {}", result["ttl_secs"]);
                println!("max uses: {}", result["max_uses"]);
                println!(
                    "join key (shown once, pass it as {}):",
                    naming::JOIN_TOKEN_ENV
                );
                println!("{}", result["token"].as_str().unwrap_or("-"));
                if let Some(url) = result["discovery"]["url"].as_str() {
                    match &discovery_out {
                        Some(path) => println!(
                            "publish {} unchanged at {url}; the key works once it is reachable there",
                            path.display()
                        ),
                        None => {
                            println!(
                                "publish this document unchanged at {url}; the key works once it is reachable there:"
                            );
                            println!("{document}");
                        }
                    }
                }
            });
            Ok(())
        }
        KeyCommand::List => {
            let result = request(data, "key.list", json!({})).await?;
            print_value(json_output, &result, || {
                if let Some(at) = result["server_key_switch_at"].as_u64() {
                    println!(
                        "server key rotates at {at} to {}",
                        result["server_key_next"].as_str().unwrap_or("-")
                    );
                }
                for key in result["keys"].as_array().into_iter().flatten() {
                    println!(
                        "{} tags={} ephemeral={} reusable={} uses={} expires={} revoked={} delegable={} server_key_changed={}",
                        key["id"].as_str().unwrap_or("-"),
                        key["tags"],
                        key["ephemeral"],
                        key["reusable"],
                        key["uses"],
                        key["expires_at"],
                        key["revoked"],
                        key["delegable"],
                        key["server_key_changed"],
                    );
                }
            });
            Ok(())
        }
        KeyCommand::Revoke { id } => {
            let result = request(data, "key.revoke", json!({ "id": id })).await?;
            print_value(json_output, &result, || {
                println!("revoked {}", result["id"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
    }
}

async fn node_command(
    data: PathBuf,
    json_output: bool,
    command: NodeCommand,
) -> Result<(), ErrorObject> {
    match command {
        NodeCommand::List => {
            let result = request(data, "node.list", json!({})).await?;
            print_value(json_output, &result, || {
                for node in result["nodes"].as_array().into_iter().flatten() {
                    println!(
                        "{} {} online={} tags={} expires={} parent={} children={}",
                        node["name"].as_str().unwrap_or("-"),
                        node["short_key"].as_str().unwrap_or("-"),
                        node["online"],
                        node["tags"],
                        node["expires_at"],
                        node["parent"],
                        node["children"],
                    );
                }
            });
            Ok(())
        }
        NodeCommand::Remove { name } => {
            let server_command = admin::server_command(&data);
            let result = request(data, "node.remove", json!({ "name": name })).await?;
            print_value(json_output, &result, || {
                println!("removed {}", result["name"].as_str().unwrap_or("-"));
                if let Some(id) = result["join_key_still_valid"].as_str() {
                    println!(
                        "The join key it used, {id}, can still admit nodes, so a machine that still has that key joins again as a new node. To stop that, run `{server_command} admin key revoke {id}`."
                    );
                }
            });
            Ok(())
        }
        NodeCommand::Tags { name, add, remove } => {
            let result = request(
                data,
                "node.tags",
                json!({ "name": name, "add": add, "remove": remove }),
            )
            .await?;
            print_value(json_output, &result, || {
                let tags: Vec<&str> = result["tags"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                println!(
                    "{} tags: {}{}",
                    result["name"].as_str().unwrap_or("-"),
                    if tags.is_empty() {
                        String::from("none")
                    } else {
                        tags.join(", ")
                    },
                    if result["changed"] == true {
                        ""
                    } else {
                        " (unchanged)"
                    }
                );
            });
            Ok(())
        }
        NodeCommand::Expire { name } => {
            let result = request(data, "node.expire", json!({ "name": name })).await?;
            print_value(json_output, &result, || {
                println!("expired {}", result["name"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
        NodeCommand::PeerRelay { name, state } => {
            let allowed = state == "on";
            let result = request(
                data,
                "node.peer_relay",
                json!({ "name": name, "allowed": allowed }),
            )
            .await?;
            print_value(json_output, &result, || {
                println!(
                    "{} peer-relay: {}{}",
                    result["name"].as_str().unwrap_or("-"),
                    if allowed { "allowed" } else { "excluded" },
                    if result["changed"] == true {
                        ""
                    } else {
                        " (unchanged)"
                    }
                );
            });
            Ok(())
        }
    }
}

async fn requests_command(
    data: PathBuf,
    json_output: bool,
    command: RequestsCommand,
) -> Result<(), ErrorObject> {
    match command {
        RequestsCommand::List { status } => {
            let result = request(data, "requests.list", json!({ "status": status })).await?;
            print_value(json_output, &result, || {
                let items = result["requests"].as_array().cloned().unwrap_or_default();
                if items.is_empty() {
                    println!("no access requests");
                    return;
                }
                for item in items {
                    let resolved = item["resolved_target"]
                        .as_str()
                        .map(|r| format!(" ({r})"))
                        .unwrap_or_else(|| " (unresolved)".to_owned());
                    let proposal = item["proposal_id"]
                        .as_u64()
                        .map(|id| format!(" proposal=#{id}"))
                        .unwrap_or_default();
                    let note = item["note"]
                        .as_str()
                        .map(|n| format!(" note={n:?}"))
                        .unwrap_or_default();
                    println!(
                        "{}  {:<8} {} -> {}:{}{}{}  reason={:?}{}",
                        item["id"].as_str().unwrap_or("-"),
                        item["status"].as_str().unwrap_or("-"),
                        item["requester_name"].as_str().unwrap_or("-"),
                        item["target"].as_str().unwrap_or("-"),
                        item["port"].as_u64().unwrap_or(0),
                        resolved,
                        proposal,
                        item["reason"].as_str().unwrap_or(""),
                        note
                    );
                }
            });
            Ok(())
        }
        RequestsCommand::Approve { id, note } => {
            let server_command = admin::server_command(&data);
            let result =
                request(data, "requests.approve", json!({ "id": id, "note": note })).await?;
            print_value(json_output, &result, || {
                let proposal_id = result["proposal"]["id"].as_u64().unwrap_or(0);
                let sha = result["proposal"]["policy_sha256"].as_str().unwrap_or("-");
                println!(
                    "Approved request {}. Generated policy proposal #{proposal_id} (sha256 {sha}).",
                    result["request"]["id"].as_str().unwrap_or("-")
                );
                println!(
                    "Review and apply with: {server_command} admin policy diff {proposal_id} && {server_command} admin policy apply {proposal_id} --yes-i-reviewed {proposal_id}"
                );
            });
            Ok(())
        }
        RequestsCommand::Deny { id, note } => {
            let result = request(data, "requests.deny", json!({ "id": id, "note": note })).await?;
            print_value(json_output, &result, || {
                println!(
                    "Denied request {} ({} -> {}:{}).",
                    result["id"].as_str().unwrap_or("-"),
                    result["requester_name"].as_str().unwrap_or("-"),
                    result["target"].as_str().unwrap_or("-"),
                    result["port"].as_u64().unwrap_or(0),
                );
            });
            Ok(())
        }
    }
}

async fn policy_command(
    data: PathBuf,
    json_output: bool,
    command: PolicyCommand,
) -> Result<(), ErrorObject> {
    match command {
        PolicyCommand::Show => {
            let result = request(data, "policy.show", json!({})).await?;
            print_value(json_output, &result, || {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result["document"])
                        .unwrap_or_else(|_| result["document"].to_string())
                );
                println!("sha256: {}", result["sha256"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
        PolicyCommand::Check { file } => {
            let bytes = read_policy_file(&file)?;
            let result = request(data, "policy.check", json!({ "policy": bytes })).await?;
            print_value(json_output, &result, || {
                println!("draft is valid");
                print_test_reports(&result["tests"]);
                println!("added {} removed {}", result["added"], result["removed"]);
                println!("widening: {}", result["widening"]);
                print_warnings(&result["warnings"]);
                print_policy_changes(&result["diff"]);
            });
            Ok(())
        }
        PolicyCommand::Explain { src, dst, port } => {
            let result = request(
                data,
                "policy.explain",
                json!({ "src": src, "dst": dst, "port": port }),
            )
            .await
            .map_err(|error| match error.code {
                ErrorCode::InvalidPolicy => error.with_hint(
                    "Name each side as a registered node, node:<name> or tag:<tag>, and the port as tcp:5432. `admin node list` shows the node names.",
                ),
                _ => error,
            })?;
            print_value(json_output, &result, || {
                if result["allowed"].as_bool().unwrap_or(false) {
                    if let Some(rule) = result["rule"].as_u64() {
                        println!("allowed by rule {rule}");
                    } else {
                        println!(
                            "allowed by {}",
                            result["reason"].as_str().unwrap_or("route")
                        );
                    }
                } else {
                    println!(
                        "denied: {}",
                        result["reason"].as_str().unwrap_or("default_deny")
                    );
                }
                println!("published: {}", result["published"]);
                println!("{}", result["hint"].as_str().unwrap_or(""));
            });
            Ok(())
        }
        PolicyCommand::Suggest => {
            let result = request(data, "policy.suggest", json!({})).await?;
            print_value(json_output, &result, || {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result["document"])
                        .unwrap_or_else(|_| result["document"].to_string())
                );
            });
            Ok(())
        }
        PolicyCommand::Propose { file } => {
            let server_command = admin::server_command(&data);
            let bytes = read_policy_file(&file)?;
            let result =
                request(data.clone(), "policy.propose", json!({ "policy": bytes })).await?;
            let findings = if json_output {
                Value::Null
            } else {
                // The proposal exists either way, so a failure here is not one
                // of the command.
                request(data, "policy.diff", json!({ "id": result["id"] }))
                    .await
                    .unwrap_or_default()
            };
            print_value(json_output, &result, || {
                println!(
                    "proposal {} created (widening: {})",
                    result["id"], result["widening"]
                );
                print_warnings(&findings["warnings"]);
                println!(
                    "apply it with: {server_command} admin policy apply {} --yes-i-reviewed {}",
                    result["id"], result["id"]
                );
            });
            Ok(())
        }
        PolicyCommand::Proposals => {
            let result = request(data, "policy.proposals", json!({})).await?;
            print_value(json_output, &result, || {
                for proposal in result["proposals"].as_array().into_iter().flatten() {
                    println!(
                        "{} status={} widening={} added={} removed={} warnings={} created={}",
                        proposal["id"],
                        proposal["status"].as_str().unwrap_or("-"),
                        proposal["widening"],
                        proposal["added"],
                        proposal["removed"],
                        proposal["warnings"],
                        proposal["created_at"],
                    );
                }
            });
            Ok(())
        }
        PolicyCommand::Diff {
            id,
            network_key: Some(path),
            not_after,
            revoked_before,
        } => {
            let mut signer = latchet_server::lock::PolicySigner::open(&path)?;
            let (review, _) =
                review_locked_policy(data, id, &mut signer, not_after, revoked_before).await?;
            show_locked_review(id, &review, json_output);
            Ok(())
        }
        PolicyCommand::Diff {
            id,
            network_key: None,
            ..
        } => {
            let result = request(data, "policy.diff", json!({ "id": id })).await?;
            print_value(json_output, &result, || {
                println!("proposal {} widening: {}", result["id"], result["widening"]);
                if let Some(reason) = result["reason"].as_str() {
                    println!("reason: {reason}");
                }
                print_policy_changes(&result["diff"]);
                print_warnings(&result["warnings"]);
            });
            Ok(())
        }
        PolicyCommand::Apply {
            id,
            yes_i_reviewed,
            reviewed_digest,
            network_key,
            not_after,
            revoked_before,
        } => {
            let (params, _signing_guard) = if let Some(path) = network_key.as_deref() {
                let mut signer = latchet_server::lock::PolicySigner::open(path)?;
                let (review, body_digest) =
                    review_locked_policy(data.clone(), id, &mut signer, not_after, revoked_before)
                        .await?;
                if !json_output {
                    show_locked_review(id, &review, false);
                    let findings =
                        request(data.clone(), "policy.diff", json!({ "id": id })).await?;
                    print_warnings(&findings["warnings"]);
                }
                let approved = confirm_locked_apply(
                    id,
                    &review.digest,
                    reviewed_digest.as_deref(),
                    json_output,
                )?;
                let (signed, guard) = signer.sign(review, &approved)?;
                (
                    json!({ "id": id, "policy_sha256": body_digest, "yes_i_reviewed": id, "signed_policy": signed }),
                    Some(guard),
                )
            } else {
                let diff = request(data.clone(), "policy.diff", json!({ "id": id })).await?;
                if let Ok(status) = serde_json::from_value(diff["status"].clone()) {
                    if status != ProposalStatus::Pending {
                        return Err(latchet_server::state::settled_proposal(id, status));
                    }
                }
                if !json_output {
                    println!("proposal {id} widening: {}", diff["widening"]);
                    if let Some(reason) = diff["reason"].as_str() {
                        println!("reason: {reason}");
                    }
                    print_policy_changes(&diff["diff"]);
                    print_warnings(&diff["warnings"]);
                }
                confirm_apply(id, yes_i_reviewed)?;
                (
                    json!({ "id": id, "policy_sha256": diff["policy_sha256"], "yes_i_reviewed": id }),
                    None,
                )
            };
            let result = request(data, "policy.apply", params).await?;
            print_value(json_output, &result, || {
                println!("applied proposal {}", result["id"]);
            });
            Ok(())
        }
        PolicyCommand::Reject { id } => {
            let result = request(data, "policy.reject", json!({ "id": id })).await?;
            print_value(json_output, &result, || {
                println!("rejected proposal {}", result["id"]);
            });
            Ok(())
        }
    }
}

async fn review_locked_policy(
    data: PathBuf,
    id: u64,
    signer: &mut latchet_server::lock::PolicySigner,
    not_after: Option<u64>,
    revoked_before: Option<u64>,
) -> Result<(latchet_server::lock::PolicyReview, String), ErrorObject> {
    let response = request(data, "policy.signable", json!({ "id": id })).await?;
    let invalid = || {
        ErrorObject::new(
            ErrorCode::InvalidRequest,
            "The server returned an invalid signable policy.",
        )
        .with_hint("Fetch the proposal again before signing.")
    };
    let material: admin::PolicySignableResponse =
        serde_json::from_value(response).map_err(|_| invalid())?;
    if material.id != id {
        return Err(invalid());
    }
    if revoked_before.is_some_and(|cutoff| cutoff <= material.revoked_before) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The new membership cutoff must be later than the active cutoff.",
        ));
    }
    let policy = latchet_proto::lock::SignedPolicy {
        version: material.next_version,
        not_after,
        revoked_before: revoked_before.unwrap_or(material.revoked_before),
        policy_bytes: material.policy.into_bytes(),
        revoked_grants: material
            .revoked_grants
            .iter()
            .map(|id| {
                let mut bytes = [0; latchet_proto::lock::GRANT_ID_LEN];
                hex::decode_to_slice(id, &mut bytes).map_err(|_| invalid())?;
                Ok(bytes)
            })
            .collect::<Result<_, ErrorObject>>()?,
        revoked_nodes: if revoked_before.is_some() {
            Vec::new()
        } else {
            material
                .revoked_nodes
                .iter()
                .map(|id| NodeId::from_hex(id).map_err(|_| invalid()))
                .collect::<Result<_, _>>()?
        },
    };
    signer.accept_restored(&material.active_policy)?;
    let review = signer.review(&material.active_digest, policy, &material.policy_sha256)?;
    Ok((review, material.policy_sha256))
}

fn show_locked_review(id: u64, review: &latchet_server::lock::PolicyReview, json_output: bool) {
    let value = json!({ "id": id, "signed_digest": review.digest, "changes": review.changes });
    print_value(json_output, &value, || {
        println!("proposal {id} signing digest {}", review.digest);
        println!(
            "{}",
            serde_json::to_string_pretty(&review.changes).expect("JSON value")
        );
    });
}

fn confirm_locked_apply(
    id: u64,
    digest: &str,
    approved: Option<&str>,
    json_output: bool,
) -> Result<String, ErrorObject> {
    let error = || {
        ErrorObject::new(ErrorCode::ConfirmationRequired, "Confirm the locked policy's signing digest.")
        .with_hint(format!(
            "Run `admin policy diff {id}` with --network-key, then pass its digest with --reviewed-digest."
        ))
    };
    let entered = if let Some(approved) = approved {
        approved.to_owned()
    } else if !json_output && std::io::stdin().is_terminal() {
        print!("Type the signing digest to apply the proposal: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|_| error())?;
        line.trim().to_owned()
    } else {
        return Err(error());
    };
    if entered != digest {
        return Err(error());
    }
    Ok(entered)
}

/// Checks the human confirmation that applying a proposal requires.
fn confirm_apply(id: u64, yes_i_reviewed: Option<u64>) -> Result<(), ErrorObject> {
    if let Some(confirmed) = yes_i_reviewed {
        if confirmed == id {
            return Ok(());
        }
        return Err(ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            format!("The confirmation refers to proposal {confirmed} but {id} is being applied."),
        ));
    }
    if !std::io::stdin().is_terminal() {
        return Err(ErrorObject::from_code(ErrorCode::ConfirmationRequired));
    }
    print!("Type the proposal id to apply it: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|error| {
        ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            format!("The confirmation could not be read: {error}."),
        )
    })?;
    if line.trim() == id.to_string() {
        Ok(())
    } else {
        Err(ErrorObject::new(
            ErrorCode::ConfirmationRequired,
            "The proposal id was not typed, so nothing was applied.".to_owned(),
        ))
    }
}

async fn relay_command(
    data: PathBuf,
    json_output: bool,
    command: RelayCommand,
) -> Result<(), ErrorObject> {
    match command {
        RelayCommand::Add {
            id,
            key,
            udp,
            tcp,
            region,
            replace,
        } => {
            let mut params =
                json!({ "id": id, "key": key, "udp": udp, "tcp": tcp, "region": region });
            if replace {
                params["replace"] = json!(true);
            }
            let result = request(data, "relay.add", params).await?;
            print_value(json_output, &result, || {
                println!("registered relay {}", result["id"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
        RelayCommand::Remove { id } => {
            let result = request(data, "relay.remove", json!({ "id": id })).await?;
            print_value(json_output, &result, || {
                println!("removed relay {}", result["id"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
        RelayCommand::List => {
            let result = request(data, "relay.list", json!({})).await?;
            print_value(json_output, &result, || {
                for relay in result["relays"].as_array().into_iter().flatten() {
                    println!(
                        "{} key={} udp={} tcp={} region={}",
                        relay["id"].as_str().unwrap_or("-"),
                        relay["key"].as_str().unwrap_or("-"),
                        relay["udp"],
                        relay["tcp"],
                        relay["region"].as_str().unwrap_or("default"),
                    );
                }
            });
            Ok(())
        }
        RelayCommand::PeerRelay { state } => {
            let enabled = state == "on";
            let result = request(data, "relay.peer_relay", json!({ "enabled": enabled })).await?;
            print_value(json_output, &result, || {
                println!(
                    "network peer-relay: {}{}",
                    if enabled { "on" } else { "off" },
                    if result["changed"] == true {
                        ""
                    } else {
                        " (unchanged)"
                    }
                );
            });
            Ok(())
        }
    }
}

async fn name_command(
    data: PathBuf,
    json_output: bool,
    command: NameCommand,
) -> Result<(), ErrorObject> {
    match command {
        NameCommand::Add { name, nodes, tags } => {
            let result = request(
                data,
                "name.add",
                json!({ "name": name, "nodes": nodes, "tags": tags }),
            )
            .await?;
            print_value(json_output, &result, || {
                println!("added {}", result["name"].as_str().unwrap_or("-"));
                for warning in result["warnings"].as_array().into_iter().flatten() {
                    eprintln!("warning: {}", warning.as_str().unwrap_or("-"));
                }
            });
            Ok(())
        }
        NameCommand::List => {
            let result = request(data, "name.list", json!({})).await?;
            print_value(json_output, &result, || {
                for entry in result["names"].as_array().into_iter().flatten() {
                    let targets: Vec<String> = entry["targets"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|target| match target["kind"].as_str() {
                            Some("tag") => format!("tag:{}", target["tag"].as_str().unwrap_or("-")),
                            _ => target["node"]
                                .as_str()
                                .unwrap_or("(removed node)")
                                .to_owned(),
                        })
                        .collect();
                    println!(
                        "{} -> {}",
                        entry["name"].as_str().unwrap_or("-"),
                        targets.join(", ")
                    );
                }
            });
            Ok(())
        }
        NameCommand::Remove { name } => {
            let result = request(data, "name.remove", json!({ "name": name })).await?;
            print_value(json_output, &result, || {
                println!("removed {}", result["name"].as_str().unwrap_or("-"));
            });
            Ok(())
        }
    }
}

fn read_policy_file(path: &Path) -> Result<String, ErrorObject> {
    let mut file = std::fs::File::open(path).map_err(|error| file_read_error(path, error))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| file_read_error(path, error))?;
    if bytes.len() > latchet_proto::limits::MAX_POLICY_FILE_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidPolicy,
            "The policy file is larger than one mebibyte.".to_owned(),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidPolicy,
            "The policy file is not UTF-8.".to_owned(),
        )
    })
}

fn format_port(port: Option<u64>) -> String {
    match port {
        Some(port) => format!("tcp:{port}"),
        None => "-".to_owned(),
    }
}

/// One line per self test, so the reviewer sees what the draft's tests checked
/// and which of them matched no registered node yet.
fn print_test_reports(tests: &Value) {
    for (index, test) in tests.as_array().into_iter().flatten().enumerate() {
        let pairs = test["pairs"].as_u64().unwrap_or(0);
        let checked = if pairs == 0 {
            String::from("passed, but no registered node matches it yet")
        } else {
            format!("passed on {pairs} node pair(s)")
        };
        println!(
            "test {index}: {} -> {} {} expect {}: {checked}",
            test["src"].as_str().unwrap_or("-"),
            test["dst"].as_str().unwrap_or("-"),
            test["port"].as_str().unwrap_or("-"),
            test["expect"].as_str().unwrap_or("-"),
        );
    }
}

fn print_warnings(warnings: &Value) {
    for warning in warnings.as_array().into_iter().flatten() {
        println!(
            "warning: {}",
            warning["message"]
                .as_str()
                .unwrap_or("a finding was reported")
        );
    }
}

fn policy_change_lines(diff: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    for (label, key) in [("added", "added"), ("removed", "removed")] {
        for entry in diff[key].as_array().into_iter().flatten() {
            let port = match entry["lo"].as_u64().zip(entry["hi"].as_u64()) {
                Some((lo, hi)) if lo == hi => format!("{lo}"),
                Some((lo, hi)) => format!("{lo}-{hi}"),
                None => "-".to_owned(),
            };
            lines.push(format!(
                "{label}: {} -> {} : {}:{}",
                entry["src"].as_str().unwrap_or("-"),
                entry["dst"].as_str().unwrap_or("-"),
                entry["proto"].as_str().unwrap_or("-"),
                port,
            ));
        }
    }
    // A public ingress has to be read field by field: which gateway opens the
    // listener, on which port, for which source networks, to which target. A
    // count of changed entries would let a widened allow_cidrs list pass under a
    // familiar name.
    for (label, key) in [
        ("public ingress added", "endpoints_added"),
        ("public ingress removed", "endpoints_removed"),
    ] {
        for entry in diff[key].as_array().into_iter().flatten() {
            lines.push(format!("{label}: {}", ingress_line(entry)));
        }
    }
    for change in diff["endpoints_changed"].as_array().into_iter().flatten() {
        lines.push(format!(
            "public ingress changed: {}: {} => {}",
            change["name"].as_str().unwrap_or("-"),
            ingress_line(&change["before"]),
            ingress_line(&change["after"]),
        ));
    }
    // A route change moves traffic through a different node, so the router and
    // the target and port lists are part of what a reviewer approves.
    for (label, key) in [
        ("route added", "routes_added"),
        ("route removed", "routes_removed"),
    ] {
        for entry in diff[key].as_array().into_iter().flatten() {
            lines.push(format!("{label}: {}", route_line(entry)));
        }
    }
    for change in diff["routes_changed"].as_array().into_iter().flatten() {
        lines.push(format!(
            "route changed: {}: {} => {}",
            change["name"].as_str().unwrap_or("-"),
            route_line(&change["before"]),
            route_line(&change["after"]),
        ));
    }
    lines
}

/// One public ingress with every field an approval decision needs.
fn ingress_line(entry: &Value) -> String {
    let expires = match entry["expires_at"].as_u64() {
        Some(seconds) => format!(", expires {seconds}"),
        None => String::new(),
    };
    format!(
        "{}: gateway {} listens tcp:{}, target {} tcp:{}, allow {}{}",
        entry["name"].as_str().unwrap_or("-"),
        entry["gateway"].as_str().unwrap_or("-"),
        entry["listen"].as_u64().unwrap_or(0),
        entry["target"].as_str().unwrap_or("-"),
        entry["port"].as_u64().unwrap_or(0),
        text_list(&entry["allow_cidrs"]),
        expires,
    )
}

/// One route with the router it uses and the targets and ports it opens.
fn route_line(entry: &Value) -> String {
    // The standby routers see the traffic too, so the reviewer has to see them.
    let mut via = entry["via"].as_str().unwrap_or("-").to_owned();
    for standby in entry["standby"].as_array().into_iter().flatten() {
        via.push_str(", ");
        via.push_str(standby.as_str().unwrap_or("-"));
    }
    format!(
        "{}: via {via}, targets {}, ports {}, src {}",
        entry["name"].as_str().unwrap_or("-"),
        text_list(&entry["targets"]),
        text_list(&entry["ports"]),
        match text_list(&entry["sources"]) {
            sources if sources.is_empty() => "no node yet".to_owned(),
            sources => sources,
        },
    )
}

fn text_list(value: &Value) -> String {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| item.as_str().unwrap_or("-"))
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| "-".to_owned())
}

fn print_policy_changes(diff: &Value) {
    for line in policy_change_lines(diff) {
        println!("  {line}");
    }
}

/// Takes the exclusive lock on the data directory for the process lifetime.
///
/// The file only makes one server per data directory visible to the next
/// process; the socket checks are what tell an operator which instance is
/// already running.
fn acquire_data_dir_lock(data_dir: &Path) -> Result<File, ErrorObject> {
    let path = data_dir.join(latchet_server::backup::SERVER_LOCK_FILE);
    let file = File::create(&path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The data directory lock {} could not be opened: {error}.",
                path.display()
            ),
        )
    })?;
    // The lock file lives in an owner-only directory; an explicit mode keeps it
    // owner-only even under a umask that would widen a new file.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The data directory lock {} could not be restricted: {error}.",
                path.display()
            ),
        )
    })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(ErrorObject::new(
            ErrorCode::AlreadyRunning,
            format!(
                "Another server is already running on the data directory {}.",
                data_dir.display()
            ),
        )
        .with_hint(
            "Stop the running server, or use a different --data directory for a second network.",
        )),
        Err(std::fs::TryLockError::Error(error)) => Err(ErrorObject::new(
            ErrorCode::IoError,
            format!("The data directory lock could not be taken: {error}."),
        )),
    }
}

/// Parses a duration such as 24h, 90m, 3600s or a bare number of seconds.
fn parse_duration(text: &str) -> Result<u64, ErrorObject> {
    let text = text.trim();
    let (digits, multiplier) = match text.chars().last() {
        Some('s') => (&text[..text.len() - 1], 1),
        Some('m') => (&text[..text.len() - 1], 60),
        Some('h') => (&text[..text.len() - 1], 60 * 60),
        Some('d') => (&text[..text.len() - 1], 24 * 60 * 60),
        _ => (text, 1),
    };
    let value: u64 = digits.parse().map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The duration {text:?} is not a number of seconds, minutes, hours or days."),
        )
    })?;
    if value == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A duration must be at least one second.".to_owned(),
        ));
    }
    value.checked_mul(multiplier).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The duration is too large.".to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_flags() -> (String, bool, u32, u64) {
        match Cli::try_parse_from([
            "latchet-server",
            "--data",
            "/tmp/latchet",
            "init",
            "--listen",
            "127.0.0.1:7300",
        ])
        .expect("the default init flags must parse")
        .command
        {
            Command::Init {
                listen,
                no_relay,
                relay_packets_per_second,
                relay_bytes_per_second,
                ..
            } => (
                listen,
                no_relay,
                relay_packets_per_second,
                relay_bytes_per_second,
            ),
            _ => panic!("expected init"),
        }
    }

    #[test]
    fn a_switch_time_is_an_rfc3339_stamp_or_an_offset_from_now() {
        let now = 1_760_000_000;
        assert_eq!(
            parse_switch_at("2026-12-01T00:00:00Z", now).expect("rfc 3339"),
            1_796_083_200
        );
        assert_eq!(parse_switch_at("+1h", now).expect("an hour"), now + 3600);
        assert_eq!(
            parse_switch_at("+90m", now).expect("ninety minutes"),
            now + 5400
        );
        assert_eq!(parse_switch_at("+45", now).expect("seconds"), now + 45);
        // Anything else is refused with a hint that names both forms.
        let error = parse_switch_at("tomorrow", now).expect_err("not a time");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error.hint.contains("+1h"), "{}", error.hint);
        let error = parse_switch_at("+0h", now).expect_err("zero duration");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn a_restore_takes_the_file_and_the_target_directory_from_the_command_line() {
        let cli = Cli::try_parse_from([
            "latchet-server",
            "restore",
            "--from",
            "/tmp/backup.json",
            "--data",
            "/tmp/restored",
        ])
        .expect("the documented restore form must parse");
        assert_eq!(cli.data, PathBuf::from("/tmp/restored"));
        match cli.command {
            Command::Restore { from, force } => {
                assert_eq!(from, PathBuf::from("/tmp/backup.json"));
                assert!(!force);
            }
            _ => panic!("expected restore"),
        }
        let cli = Cli::try_parse_from([
            "latchet-server",
            "--data",
            "/tmp/restored",
            "restore",
            "--from",
            "/tmp/backup.json",
            "--force",
        ])
        .expect("the global --data form must parse");
        assert_eq!(cli.data, PathBuf::from("/tmp/restored"));
        assert!(matches!(cli.command, Command::Restore { force: true, .. }));
    }

    #[test]
    fn a_relative_backup_path_is_resolved_before_it_reaches_the_server() {
        let absolute = absolute_path(Path::new("/tmp/backup.json")).expect("absolute");
        assert_eq!(absolute, PathBuf::from("/tmp/backup.json"));
        let relative = absolute_path(Path::new("backup.json")).expect("relative");
        assert!(relative.is_absolute());
        assert!(relative.ends_with("backup.json"));
    }

    #[test]
    fn the_init_defaults_keep_the_relay_library_limits() {
        let (listen, no_relay, packets, bytes) = init_flags();
        assert_eq!(listen, "127.0.0.1:7300");
        assert!(!no_relay);
        assert_eq!(packets, DEFAULT_RELAY_PACKETS_PER_SECOND);
        assert_eq!(bytes, DEFAULT_RELAY_BYTES_PER_SECOND);
    }

    #[test]
    fn the_relay_address_is_stored_unless_the_operator_disables_it() {
        assert_eq!(
            relay_address("0.0.0.0:7301".to_owned(), false),
            Some("0.0.0.0:7301".to_owned())
        );
        assert_eq!(relay_address("0.0.0.0:7301".to_owned(), true), None);
    }

    #[test]
    fn the_relay_limit_flags_override_the_defaults() {
        let cli = Cli::try_parse_from([
            "latchet-server",
            "init",
            "--relay-packets-per-second",
            "20000",
            "--relay-bytes-per-second",
            "67108864",
        ])
        .expect("explicit limits must parse");
        match cli.command {
            Command::Init {
                relay_packets_per_second,
                relay_bytes_per_second,
                ..
            } => {
                assert_eq!(relay_packets_per_second, 20_000);
                assert_eq!(relay_bytes_per_second, 67_108_864);
            }
            _ => panic!("expected init"),
        }
    }

    #[test]
    fn policy_change_lines_name_the_ingress_and_route_changes() {
        let diff = json!({
            "added": [],
            "removed": [],
            "endpoints_added": [{
                "name": "demo", "gateway": "gw1", "listen": 8443, "target": "web",
                "port": 8000, "allow_cidrs": ["203.0.113.0/24"], "expires_at": null
            }],
            "endpoints_removed": [],
            "endpoints_changed": [{
                "name": "api",
                "before": {
                    "name": "api", "gateway": "gw1", "listen": 8443, "target": "web",
                    "port": 8000, "allow_cidrs": ["0.0.0.0/0"], "expires_at": null
                },
                "after": {
                    "name": "api", "gateway": "gw1", "listen": 8443, "target": "web",
                    "port": 8000, "allow_cidrs": ["198.51.100.0/24"], "expires_at": null
                }
            }],
            "routes_added": [],
            "routes_removed": [],
            "routes_changed": [{
                "name": "crm-db",
                "before": {
                    "name": "crm-db", "via": "connector1", "sources": ["vendor1"],
                    "targets": ["10.20.0.0/24"], "ports": ["tcp:5432"]
                },
                "after": {
                    "name": "crm-db", "via": "connector2", "sources": ["vendor1"],
                    "targets": ["10.20.0.0/24"], "ports": ["tcp:5432"]
                }
            }],
            "widening": true
        });
        let text = policy_change_lines(&diff).join("\n");
        // Every field a reviewer needs to judge the change: the gateway and its
        // public port, the allowed source ranges, the target, and the router
        // with the route's targets and ports.
        for expected in [
            "gateway gw1",
            "listens tcp:8443",
            "target web tcp:8000",
            "allow 203.0.113.0/24",
            "allow 0.0.0.0/0 => ",
            "via connector1",
            "via connector2",
            "targets 10.20.0.0/24",
            "ports tcp:5432",
        ] {
            assert!(
                text.contains(expected),
                "the change lines do not name {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn policy_change_lines_name_the_standby_routers() {
        let diff = json!({
            "added": [], "removed": [],
            "routes_added": [{
                "name": "crm-db", "via": "connector1", "standby": ["connector2"],
                "sources": [], "targets": ["10.20.0.5"], "ports": ["tcp:5432"]
            }]
        });
        let text = policy_change_lines(&diff).join("\n");
        assert!(text.contains("via connector1, connector2,"), "{text}");
    }

    #[test]
    fn a_second_server_cannot_take_the_data_directory() {
        let directory =
            std::env::temp_dir().join(format!("latchet-server-lock-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("temp dir");
        let first = acquire_data_dir_lock(&directory).expect("the first server takes the lock");
        let error = acquire_data_dir_lock(&directory).expect_err("a second server must be refused");
        assert_eq!(error.code, ErrorCode::AlreadyRunning);
        drop(first);
        acquire_data_dir_lock(&directory).expect("the lock is free again after the first server");
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn read_policy_file_error_names_path_and_permission_hint() {
        let missing = std::env::temp_dir().join(format!(
            "latchet-missing-policy-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing);
        let err = read_policy_file(&missing).expect_err("missing policy must fail");
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(
            err.message.contains(&missing.display().to_string()),
            "error message should include path: {}",
            err.message
        );
        assert!(
            !err.hint.contains("writable"),
            "read error hint should not ask for writable: {}",
            err.hint
        );
    }

    #[test]
    fn clap_error_message_handles_missing_subcommand_and_required_args() {
        let missing_sub = Cli::try_parse_from(["latchet-server", "--json"])
            .err()
            .expect("missing subcommand");
        let missing_sub_msg = clap_error_message(&missing_sub);
        assert!(
            missing_sub_msg.contains("subcommand"),
            "expected missing subcommand message: {missing_sub_msg}"
        );
        assert!(
            !missing_sub_msg.contains("Self-hostable"),
            "unexpected about blurb: {missing_sub_msg}"
        );

        let missing_admin_sub = Cli::try_parse_from(["latchet-server", "--json", "admin"])
            .err()
            .expect("missing admin subcommand");
        let missing_admin_msg = clap_error_message(&missing_admin_sub);
        assert!(
            missing_admin_msg.contains("subcommand"),
            "expected missing subcommand message: {missing_admin_msg}"
        );

        let missing_arg = Cli::try_parse_from(["latchet-server", "--json", "restore"])
            .err()
            .expect("missing --from");
        let msg = clap_error_message(&missing_arg);
        assert!(msg.contains("--from"), "expected missing arg name: {msg}");
        assert!(!msg.contains(":."), "unexpected punctuation: {msg}");
    }

    #[test]
    fn the_no_relay_flag_selects_no_embedded_relay() {
        let cli = Cli::try_parse_from(["latchet-server", "init", "--no-relay"])
            .expect("--no-relay must parse");
        match cli.command {
            Command::Init {
                relay, no_relay, ..
            } => {
                assert!(no_relay);
                assert_eq!(relay_address(relay, no_relay), None);
            }
            _ => panic!("expected init"),
        }
    }
}
