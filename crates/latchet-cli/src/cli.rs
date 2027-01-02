//! The `latchet` command line interface.
//!
//! Every command with --json prints one stable JSON structure from
//! [crate::daemon::view]; the human output is rendered from the same values.
//! Commands that need the running node talk to the daemon socket; `doctor` is
//! the only command that also works when no daemon runs, in which case it
//! checks the network itself with a temporary node.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use latchet_core::node::{Node, NodeConfig, NodeStats};
use latchet_core::state::{self, StateLocation};
use latchet_proto::discovery::JoinCredential;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use serde_json::{json, Value};

use crate::daemon;
use crate::daemon::protocol::{self, Method};
use crate::daemon::view::{
    AccessRequestItemView, AccessRequestSubmitView, AccessRequestsView, ControlView,
    DoctorSnapshot, EventView, EventsView, ExitNodeListView, ExposeView, ForwardView,
    LocalProxyView, NetworkView, PeerView, PingView, ProxyView, RouteView, ServiceView,
    ServicesView, StatusView,
};
use crate::doctor::{self, DiagnosticReport, Inputs, TokenState, Verdict};
use crate::login::{login_command, LoginOptions};
use crate::network_report::{self, for_network, Asked};
use crate::style::Style;
use crate::sys;

/// Most local sockets that the peers of one network can hold open.
const MAX_LOCAL_SOCKETS: usize = 16_384;
/// Most connections with nodes of one network that are open at a time, on a
/// machine with little memory and on any other.
const MIN_CONNECTIONS: usize = 512;
const MAX_CONNECTIONS: usize = 4096;
/// Default daemon runtime thread count, overridable with `LATCHET_WORKER_THREADS`.
const DEFAULT_WORKER_THREADS: usize = 2;
/// Default number of events the events command shows.
const EVENTS_DEFAULT: u32 = 20;
/// Largest number of events one command asks for.
const EVENTS_MAX: u32 = 256;
/// How often --follow asks the daemon for new events.
const FOLLOW_INTERVAL: Duration = Duration::from_millis(300);
/// How long `latchet ping -c N` waits between pings.
const PING_INTERVAL: Duration = Duration::from_secs(1);
/// Default ping count when `--until-direct` is set without `-c`/`--count`.
const PING_UNTIL_DIRECT_DEFAULT_COUNT: u32 = 10;
/// Extra IPC grace added above a per-ping `--timeout` so the daemon returns a
/// structured peer timeout before the client socket expires.
const PING_IPC_GRACE: Duration = Duration::from_secs(2);
/// How long the doctor waits to start its temporary node.
const DOCTOR_NODE_TIMEOUT: Duration = Duration::from_secs(35);
/// How long the doctor waits for a control plane TCP connection.
const DOCTOR_TCP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `latchet doctor` runs before printing a progress note on stderr.
const DOCTOR_SLOW_NOTICE_DELAY: Duration = Duration::from_secs(3);

/// The Latchet command line tool.
#[derive(Debug, Parser)]
#[command(
    name = naming::BINARY_NAME,
    version = naming::VERSION_WITH_COMMIT,
    about = "Private network for applications and agents",
    long_about = None
)]
pub struct Cli {
    /// Print one JSON object instead of human readable text.
    #[arg(long, global = true)]
    pub json: bool,
    /// State directory for the daemon socket and node identity.
    ///
    /// Client commands auto-discover a running user or system daemon when omitted.
    #[arg(long, global = true, env = "LATCHET_STATE_DIR", value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Join key. Keep it in the environment or a secret store, not in scripts.
    #[arg(
        long,
        global = true,
        hide = true,
        env = naming::JOIN_TOKEN_ENV,
        value_name = "KEY",
        hide_env_values = true
    )]
    pub join: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

/// How `--dns` connects the answerer to the system resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DnsMode {
    /// Per-domain connection when the machine has one, the hosts file otherwise.
    Auto,
    /// Rewrite the resolver file.
    #[value(name = "resolv-conf")]
    ResolvConf,
}

/// A setting that is either on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Switch {
    /// Switched on.
    On,
    /// Switched off.
    Off,
}

/// Target shell for `latchet completion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum CompletionShell {
    /// Bourne Again SHell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly Interactive SHell.
    Fish,
    /// PowerShell.
    #[value(name = "powershell")]
    PowerShell,
}

impl CompletionShell {
    fn into_clap_shell(self) -> clap_complete::Shell {
        match self {
            Self::Bash => clap_complete::Shell::Bash,
            Self::Zsh => clap_complete::Shell::Zsh,
            Self::Fish => clap_complete::Shell::Fish,
            Self::PowerShell => clap_complete::Shell::PowerShell,
        }
    }
}

/// Whether the daemon offers to host peer relays (`--relay=on|off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum RelayMode {
    /// Offer to host peer relays for other nodes in the network (default).
    On,
    /// Never host peer relays on this node (client-only).
    Off,
}

/// What starts a node: shared by `up` and `login`.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct UpArgs {
    /// Ask the network for this node name.
    #[arg(long, env = "LATCHET_NAME", help_heading = "Node options")]
    pub name: Option<String>,
    /// Keep the node key in memory and leave nothing on disk.
    #[arg(long, help_heading = "Node options")]
    pub ephemeral: bool,

    /// Create a TUN device so local applications reach the network by name.
    #[arg(long, help_heading = "Access and networking")]
    pub tun: bool,
    /// Connect the DNS answerer to the system instead of relying on the hosts file.
    ///
    /// Needs --tun: the answerer listens on an address in the local address
    /// block (it ends in .255.53) that is routed into the TUN device, whether
    /// or not --dns is given. Plain
    /// --dns connects it to the system resolver for the network's domains
    /// only: through files in /etc/resolver on macOS, rules of the Name
    /// Resolution Policy Table on Windows, and on Linux through
    /// systemd-resolved, NetworkManager in its dnsmasq mode or the dnsmasq of
    /// an OpenWrt router. A Linux machine with none of them gets only the
    /// hosts file. --dns=resolv-conf puts the answerer among the
    /// machine's servers instead (through openresolv, or by editing the
    /// resolver file), where it sees every query.
    #[arg(
        long,
        value_enum,
        num_args = 0..=1,
        default_missing_value = "auto",
        value_name = "MODE",
        help_heading = "Access and networking"
    )]
    pub dns: Option<DnsMode>,
    /// Serve a local proxy for browsers and proxy applications on this machine.
    ///
    /// Listens on a loopback address (default 127.0.0.1:7378) for HTTP and
    /// SOCKS5, and on the same address over UDP for DNS. Private DNS names
    /// and network addresses (node names, custom names and routes)
    /// go through Latchet; every other destination is
    /// connected directly, so the proxy can stay set for all traffic. The same
    /// port serves a proxy auto-configuration script and name lists for Clash,
    /// Mihomo, sing-box and Surge; run `latchet local-proxy` for the addresses.
    /// It takes no password, so every program on this machine can reach
    /// whatever this node can reach, as with --tun. In user mode (non-root,
    /// non-ephemeral), when no other system proxy is active, Latchet points
    /// the automatic proxy setting (PAC) at it (per-user on Windows and
    /// Linux GNOME/KDE; machine-wide on macOS) and restores the previous
    /// setting on stop; an existing proxy is left unchanged. System services,
    /// root runs, and --ephemeral nodes do not change system proxy settings.
    #[arg(
        long,
        env = "LATCHET_LOCAL_PROXY",
        value_name = "ADDRESS:PORT",
        num_args = 0..=1,
        default_missing_value = crate::config::DEFAULT_LOCAL_PROXY,
        value_parser = crate::config::parse_local_proxy,
        help_heading = "Access and networking"
    )]
    pub local_proxy: Option<std::net::SocketAddr>,
    /// Send this machine's traffic through an exit node, and keep doing so at
    /// the next start (Linux, macOS and Windows, needs TUN mode).
    ///
    /// Pass `--exit-node` (or `--exit-node=auto`) to pick an approved exit
    /// router automatically, or `--exit-node=<peer>` to pin a specific exit
    /// router by name or 64-character hex node key. Same as `latchet set
    /// exit-node on` or `latchet set exit-node <peer>`. Takes effect while an
    /// approved route through a router offers 0.0.0.0/0 to this node. Only
    /// traffic that no more specific route of this machine claims goes there:
    /// the local network, other VPNs and the daemon's own connections keep
    /// their path. Exit routes carry IPv4. On Linux, other IPv6 traffic is
    /// blocked while the exit node is on if the kernel supports IPv6 policy
    /// routing; on macOS and Windows, public IPv6 is rejected through the TUN
    /// device while IPv6 is active on it. In automatic mode, exit routing
    /// is removed when no approved exit route remains. When a specific exit
    /// router is chosen, exit routing stays in place if that router goes
    /// offline or loses its exit route, blocking public IPv4 traffic (and
    /// public IPv6 where IPv6 exit routing is active) until it returns or you
    /// switch or turn off exit-node. Everything is removed when the daemon
    /// stops. On Linux, change the daemon's socket mark with --bypass-mark.
    #[arg(
        long,
        num_args = 0..=1,
        value_name = "PEER",
        help_heading = "Access and networking"
    )]
    pub exit_node: Option<Option<String>>,

    /// Serve the public ingress entries the network map assigns to this node.
    #[arg(long, help_heading = "Routing and relay")]
    pub gateway: bool,
    /// Forward routed requests to external targets, and keep doing so at
    /// the next start.
    ///
    /// Same as latchet set router on. Your consent only: nothing is
    /// forwarded until an administrator approves a route through this node.
    #[arg(long, help_heading = "Routing and relay")]
    pub router: bool,
    /// Limit an ephemeral router to these IPv4 networks, even under a broader route.
    #[arg(
        long,
        requires_all = ["router", "ephemeral"],
        value_name = "CIDR,...",
        help_heading = "Routing and relay"
    )]
    pub router_cidrs: Option<String>,
    /// Offer or refuse to host peer relays for other nodes in the network (default: on).
    ///
    /// Passing `--relay=off` or `--relay=on` declares the setting for this run so
    /// `latchet set relay` cannot override it.
    #[arg(
        long,
        env = "LATCHET_RELAY",
        value_enum,
        value_name = "on|off",
        help_heading = "Routing and relay"
    )]
    pub relay: Option<RelayMode>,

    /// File path holding the join key; waited on at first start until non-empty.
    #[arg(
        long,
        env = "LATCHET_JOIN_FILE",
        value_name = "FILE",
        help_heading = "Authentication"
    )]
    pub join_file: Option<PathBuf>,
    /// Informational hostname reported during registration instead of the OS hostname.
    #[arg(
        long,
        env = "LATCHET_HOSTNAME",
        value_name = "HOSTNAME",
        help_heading = "Authentication"
    )]
    pub hostname: Option<String>,

    /// Config file with the exposed services, forwards, router role and local proxy.
    ///
    /// Watched for live reloads without restarting the daemon (including
    /// Kubernetes ConfigMap symlink updates).
    #[arg(
        long,
        env = "LATCHET_CONFIG",
        value_name = "FILE",
        help_heading = "Daemon and declarative config"
    )]
    pub config: Option<PathBuf>,
    /// Declare an exposed service with the arguments of latchet expose add (repeatable; env splits on `;` or newline).
    #[arg(
        long = "expose",
        env = "LATCHET_EXPOSE",
        value_name = "SPEC",
        help_heading = "Daemon and declarative config"
    )]
    pub expose: Vec<String>,
    /// Declare a local forward with the arguments of latchet forward add (repeatable; env splits on `;` or newline).
    #[arg(
        long = "forward",
        env = "LATCHET_FORWARD",
        value_name = "SPEC",
        help_heading = "Daemon and declarative config"
    )]
    pub forward: Vec<String>,
    /// Bind address for TCP and UDP forwards instead of 127.0.0.1.
    ///
    /// Forwards on it take connections from any source; to open one forward to
    /// a local network, give its address to latchet forward add instead.
    ///
    /// Intended for Kubernetes operator egress proxies that listen on their pod IP
    /// behind a NetworkPolicy. Unspecified (0.0.0.0 / ::), multicast, and broadcast
    /// addresses are refused.
    #[arg(
        long,
        env = "LATCHET_FORWARD_BIND",
        value_name = "IP",
        value_parser = parse_forward_bind,
        help_heading = "Daemon and declarative config"
    )]
    pub forward_bind: Option<std::net::IpAddr>,
    /// Also answer DNS on this local address, for containers on this host.
    ///
    /// Needs --dns and the default system-stack mode. Point a container's
    /// DNS (for Docker, "dns" in daemon.json) at the address; it answers the
    /// same names with the same rules, and passes every other name on to the
    /// host's name servers, so list only this address. Use the bridge address
    /// of the containers, for example 172.17.0.1:53.
    #[arg(
        long,
        value_name = "ADDRESS:PORT",
        help_heading = "Daemon and declarative config"
    )]
    pub dns_listen: Option<std::net::SocketAddrV4>,
    /// Use the userspace packet stack instead of the default system-stack mode.
    ///
    /// Needs --tun. The default rewrites packets so the kernel's own TCP stack
    /// terminates every flow; this option keeps the userspace stack instead.
    #[arg(long, help_heading = "Daemon and declarative config")]
    pub tun_userspace: bool,
    /// Mark every socket the daemon opens, so a policy routing rule can keep
    /// its traffic out of the TUN device (Linux only).
    ///
    /// Needs the network administration capability, which TUN mode already
    /// has. Accepts a decimal or 0x-prefixed number other than zero. Without
    /// it no socket is marked.
    #[arg(
        long,
        value_name = "MARK",
        value_parser = parse_mark,
        help_heading = "Daemon and declarative config"
    )]
    pub bypass_mark: Option<u32>,
    /// Run the cross-organization mode with the objects in this directory.
    ///
    /// Needs --router: the connector judges every routed request against
    /// the signed authorizations in the directory before its policy route.
    #[arg(
        long,
        value_name = "DIR",
        help_heading = "Daemon and declarative config"
    )]
    pub cross_org_dir: Option<PathBuf>,

    /// Persist node identity and state in a Kubernetes Secret instead of a volume.
    #[arg(
        long,
        env = "LATCHET_STATE_SECRET",
        value_name = "SECRET",
        help_heading = "Kubernetes"
    )]
    pub state_secret: Option<String>,
    /// Namespace of the Kubernetes Secret (defaults to the pod's ServiceAccount namespace).
    #[arg(
        long,
        env = "LATCHET_STATE_SECRET_NAMESPACE",
        value_name = "NAMESPACE",
        help_heading = "Kubernetes"
    )]
    pub state_secret_namespace: Option<String>,
    /// Mirror public node identity (name, suffix, Latchet IP, online) to a Kubernetes ConfigMap.
    #[arg(
        long,
        env = "LATCHET_STATUS_CONFIGMAP",
        value_name = "CONFIGMAP",
        help_heading = "Kubernetes"
    )]
    pub status_configmap: Option<String>,
    /// Namespace of the status ConfigMap (defaults to the pod's ServiceAccount namespace).
    #[arg(
        long,
        env = "LATCHET_STATUS_CONFIGMAP_NAMESPACE",
        value_name = "NAMESPACE",
        help_heading = "Kubernetes"
    )]
    pub status_configmap_namespace: Option<String>,
}

/// What the tool can do.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the daemon in the foreground.
    Up {
        #[command(flatten)]
        args: UpArgs,
    },
    /// Sign in with your account in a browser, then run the daemon or start the installed service.
    ///
    /// Prints a link and a short code, waits until you confirm the machine in
    /// the browser, and joins the network you chose. When a system or per-user
    /// service is installed and `--state-dir` is omitted, saves the node
    /// identity in that service's state directory and starts the service when
    /// permitted. The service keeps an explicit --relay setting across restarts.
    /// The service accepts --name, --tun, --exit-node, --dns=auto, --local-proxy,
    /// --router, --gateway and --relay. Use a separate --state-dir for other up options.
    Login {
        /// Sign-in site to use.
        #[arg(
            long,
            env = naming::LOGIN_SERVER_ENV,
            value_name = "URL",
            default_value = naming::login_base(),
            help_heading = "Sign-in options"
        )]
        server: String,
        /// Print the link and code without opening a browser.
        #[arg(long, help_heading = "Sign-in options")]
        no_browser: bool,
        /// Save the join key to FILE as environment lines and exit, for installers.
        #[arg(long, hide = true, value_name = "FILE")]
        env_file: Option<PathBuf>,
        #[arg(long, hide = true)]
        kind: Option<String>,
        /// Network the confirmation page should preselect; you still confirm it.
        #[arg(
            long,
            value_name = "ID",
            value_parser = crate::login::parse_network_hint,
            help_heading = "Sign-in options"
        )]
        network: Option<String>,
        #[command(flatten)]
        args: UpArgs,
    },
    /// Show this node: identity, network, control connection and map version.
    Status {
        /// Exit 0 if the daemon is alive and not failed or stopped (for liveness probes).
        #[arg(long, conflicts_with = "ready")]
        live: bool,
        /// Exit 0 if the daemon is registered and holds a network map (for readiness probes).
        #[arg(long, conflicts_with = "live")]
        ready: bool,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Print the Latchet version and build commit.
    Version,
    /// Print shell completion script for bash, zsh, fish, or PowerShell.
    Completion {
        /// Target shell.
        #[arg(value_enum, value_name = "SHELL")]
        shell: CompletionShell,
    },
    /// List the peers this node can see.
    Peers {
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Show published ports of this node and of its peers.
    Services {
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Publish ports of this node to the network: add, del, or list them.
    ///
    /// What add publishes is saved in the state directory and comes back at the
    /// next start; del stops it and removes it from the saved set. Without add
    /// or del, lists the ports this node publishes.
    ///
    /// When the device is in several networks, add and del are about the one
    /// joined first unless --network names another.
    Expose {
        #[command(subcommand)]
        action: Option<ExposeAction>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Forward local sockets into the network: add, del, or list them.
    ///
    /// What add starts is saved in the state directory and comes back at the
    /// next start; del stops it and removes it from the saved set. Without add
    /// or del, lists the forwards of this node.
    ///
    /// When the device is in several networks, the full name of a node says
    /// which one it is in. A short name is a node of the network joined first.
    Forward {
        #[command(subcommand)]
        action: Option<ForwardAction>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Show the routes this node may use, and the router of each.
    Routes {
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Inspect approved exit nodes (0.0.0.0/0 routers) available to this node.
    #[command(name = "exit-node")]
    ExitNode {
        #[command(subcommand)]
        action: Option<ExitNodeCommand>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Read-only policy diagnostics from this node's network map.
    Policy {
        #[command(subcommand)]
        action: PolicyCommand,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Change a setting of this node: router, tun, exit-node, gateway, local-proxy or relay.
    ///
    /// A persistent node keeps settings across restarts. On an ephemeral node,
    /// only router, exit-node and relay can change at runtime, until the node
    /// stops. Pass --tun, --gateway or --local-proxy when starting it.
    ///
    /// exit-node sends this machine's traffic through the router of an approved
    /// route to 0.0.0.0/0. It needs TUN mode and works on Linux, macOS and Windows.
    ///
    /// router, exit-node and relay switch at once; the others start the node
    /// again inside the daemon, which takes a few seconds and keeps its
    /// identity. tun and
    /// gateway need the permission the installer grants with --tun and
    /// --gateway. A setting that the start command or config file declares is
    /// changed there instead.
    Set {
        /// router, tun, exit-node, gateway, local-proxy or relay.
        #[arg(value_name = "SETTING", value_parser = crate::daemon::settings::NAMES.to_vec())]
        name: String,
        /// on or off; exit-node also takes auto, a peer name, or a node key; local-proxy also takes a loopback ADDRESS:PORT.
        #[arg(value_name = "VALUE")]
        value: String,
        /// For exit-node: the network whose exit node is used, by id or
        /// suffix, when the device is in several. Without it, the one joined
        /// first.
        #[arg(long, value_name = "NETWORK")]
        network: Option<String>,
    },
    /// Print the app proxy URL: a password in the URL, reaches all this node can.
    ///
    /// The address (port and token) is saved in the state directory and comes
    /// back at the next start, so it can be stored in other programs. The URL
    /// carries a token: keep it private. A node installed with --ephemeral
    /// saves nothing. This proxy needs the token and can go through an exit
    /// node; --local-proxy is the one without a password that only takes
    /// private DNS names and network addresses.
    Proxy {
        /// Give the proxy a new token on the same port; the old URL stops
        /// working at once.
        #[arg(long)]
        new: bool,
    },
    /// Show or switch the browser and system proxy: no password, only private DNS names and routed addresses go through Latchet.
    ///
    /// Pass `on`, `off`, or a loopback `ADDRESS:PORT` to turn it on or off
    /// (same as `latchet set local-proxy ...`). With no argument, reports the
    /// proxy, the script and name lists it serves, whether the system proxy is
    /// set and to what, whether another program's tunnel carries the default
    /// route, and the proxy applications whose configuration is here. Nothing
    /// is changed when no argument is given.
    ///
    /// With --env it prints the environment variables that make curl, git and
    /// most command line programs use the proxy (PowerShell syntax on Windows):
    /// `eval "$(latchet local-proxy --env)"`. Private DNS names and the
    /// addresses of the routes this node may use go through Latchet; every
    /// other address is connected directly.
    LocalProxy {
        /// Optional: on, off, or a loopback ADDRESS:PORT (same as `latchet set local-proxy ...`).
        #[arg(value_name = "on|off", conflicts_with_all = ["env", "restore_system_proxy", "summary"])]
        action: Option<String>,
        /// Print the proxy environment variables instead of the report.
        #[arg(long, conflicts_with_all = ["restore_system_proxy", "summary"])]
        env: bool,
        /// Internal: restore the previous automatic proxy setting saved in the state directory.
        #[arg(long, hide = true, conflicts_with = "summary")]
        restore_system_proxy: bool,
        /// Internal: print one human sentence summarizing whether browsers can use the local proxy.
        #[arg(long, hide = true)]
        summary: bool,
    },
    /// Measure the round trip to a peer over an encrypted session.
    Ping {
        /// Peer node name.
        node: String,
        /// Number of pings to send (defaults to 10 with --until-direct, 1 otherwise).
        #[arg(short = 'c', long, value_name = "N")]
        count: Option<u32>,
        /// Stop once a direct path to the peer is established.
        #[arg(long)]
        until_direct: bool,
        /// Maximum time to wait for each ping reply (for example 5s, 500ms, 1m).
        #[arg(long, value_name = "DURATION")]
        timeout: Option<String>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Pipe stdin and stdout to a peer TCP port through the running daemon.
    ///
    /// Works without TUN mode, persistent forwards, or local proxy ports, and
    /// can be used directly as an OpenSSH ProxyCommand:
    /// `ssh -o ProxyCommand="latchet nc %h %p" <peer>`.
    Nc {
        /// Peer node name, custom name, or node ID.
        #[arg(value_name = "HOST")]
        host: String,
        /// Peer TCP port (1-65535).
        #[arg(value_name = "PORT")]
        port: u16,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Ask an administrator for access to a peer port, or check request status.
    ///
    /// Pass TARGET:PORT and --reason to submit a request; omit TARGET:PORT (or
    /// pass --list) to list this node's requests and their status.
    Request {
        /// Destination as NODE:PORT, CUSTOM_NAME:PORT, or NODE_ID:PORT.
        #[arg(value_name = "TARGET:PORT")]
        target: Option<String>,
        /// Why this node needs access (1 to 512 bytes; required when submitting).
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
        /// Request UDP access instead of TCP.
        #[arg(long)]
        udp: bool,
        /// List this node's access requests and their current status.
        #[arg(long)]
        list: bool,
        /// Show status for one request ID.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Log out of the network, delete the saved identity and stop the daemon.
    ///
    /// Ephemeral nodes are removed from the server immediately; permanent nodes
    /// stay listed as offline in the network until an admin removes them.
    ///
    /// When the device is in several networks, --network leaves one and the
    /// daemon keeps running for the others.
    Logout {
        /// Leave only this network, given by id or suffix.
        #[arg(long, value_name = "NETWORK", conflicts_with = "all")]
        network: Option<String>,
        /// Leave every network.
        #[arg(long)]
        all: bool,
        /// Leave the network even when its server cannot be told. The node
        /// stays listed there until an admin removes it.
        #[arg(long, requires = "network")]
        force: bool,
    },
    /// Stop the daemon of this state directory; the node stays registered.
    Down,
    /// Update Latchet to the latest release.
    ///
    /// Runs the published installer, which checks the release and restarts the
    /// node. The node keeps its identity and settings. When this is the latest
    /// release already, nothing changes.
    Update {
        /// Install this release instead of the latest, which can be an older one.
        #[arg(long, value_name = "VERSION")]
        version: Option<String>,
        /// Verify the target release manifest and signature without changing anything.
        ///
        /// Fails when this machine or release cannot update, and reports the install
        /// scope and whether elevation is needed.
        #[arg(long)]
        dry_run: bool,
    },
    /// Uninstall Latchet from this machine.
    ///
    /// Automatically detects whether Latchet was installed system-wide or for
    /// the current user (--user), stops and removes the background service,
    /// disconnects the node from the network, restores any modified system
    /// proxy, cleans up TUN DNS and routing leftovers, and removes the
    /// installed binary.
    ///
    /// The state directory (node identity and settings) is kept by default;
    /// pass --purge to log out and delete the state directory and system
    /// configuration too.
    Uninstall {
        /// Uninstall the per-user installation instead of auto-detecting.
        #[arg(long, conflicts_with = "system")]
        user: bool,
        /// Uninstall the system-wide installation instead of auto-detecting.
        #[arg(long, conflicts_with = "user")]
        system: bool,
        /// Log out and also delete the state directory and system configuration (such as /etc/latchet).
        #[arg(long)]
        purge: bool,
        /// Run without asking for confirmation.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Read statistics from the local daemon.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Show recent local events.
    Events {
        /// Keep printing new events until interrupted.
        #[arg(long)]
        follow: bool,
        /// How many events to show.
        #[arg(long, value_name = "N")]
        count: Option<u32>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Check this node and the network it joins.
    Doctor {
        /// Also try this access, as NODE:PORT (or udp:NODE:PORT / tcp:NODE:PORT); repeat for several targets.
        #[arg(long = "connect", value_name = "NODE:PORT")]
        connect: Vec<String>,
        /// Save a redacted diagnostic report to a file (or - for stdout) while displaying the normal summary (default: latchet-doctor-report.json).
        #[arg(
            long = "report",
            value_name = "PATH",
            num_args = 0..=1,
            default_missing_value = doctor::DEFAULT_DIAGNOSTIC_REPORT_PATH
        )]
        report: Option<PathBuf>,
    },
    /// Verify an exported approval log without any network access.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Cross-organization key and signature tooling, all offline.
    CrossOrg {
        #[command(subcommand)]
        command: CrossOrgCommand,
    },
}

/// What `latchet expose` does.
#[derive(Debug, Subcommand)]
pub enum ExposeAction {
    /// Publish a port to the network and forward it to a local service.
    ///
    /// PORTS is one port, or a list and ranges such as 47984,47989,48010 or
    /// 47998-48000 (at most 64). Each port of a list is published under its own
    /// number and forwarded to the same port of the local host; either every
    /// port is published or none is. A list takes no --as, and --target is then
    /// only HOST.
    ///
    /// The word all publishes every TCP port of this machine, including services
    /// that listen only on 127.0.0.1 and services started later. The network
    /// policy still decides who may connect. Stop it with expose del all.
    Add {
        /// Local port of the service, a list or range of ports, or all.
        #[arg(value_name = "PORTS")]
        ports: String,
        /// Local service as HOST:PORT, the same as --target. Without it the
        /// service is 127.0.0.1 on the same port.
        #[arg(value_name = "TARGET", conflicts_with = "target")]
        target_arg: Option<String>,
        /// Port to publish on the network, when it differs from the local port.
        #[arg(long = "as", value_name = "PORT")]
        as_port: Option<u16>,
        /// Local service as HOST:PORT; with a list of ports, only HOST.
        ///
        /// HOST is an IP address or a DNS name. A name is looked up again for
        /// every connection, so a service whose address changes keeps working.
        /// A UDP port needs an IP address.
        #[arg(long, value_name = "HOST:PORT")]
        target: Option<String>,
        /// Publish a UDP port instead of a TCP port.
        #[arg(long)]
        udp: bool,
        /// Send a PROXY protocol version 2 header to the local TCP service.
        ///
        /// The header carries the peer's IPv6 address, its node name and its
        /// tags. A local service that does not read the header will fail on it.
        #[arg(long)]
        proxy_protocol: bool,
        /// What an unquoted * turns into: the shell passes file names.
        #[arg(hide = true)]
        extra: Vec<String>,
    },
    /// List the ports this node publishes; the same as expose with no subcommand.
    #[command(visible_alias = "ls")]
    List,
    /// Stop publishing ports that expose add published.
    ///
    /// PORTS is the published port, or a list or range such as 47984,47989 or
    /// 47998-48000. The port is also removed from the saved set, so it does not
    /// come back at the next start. A port declared with --expose or a config
    /// file is changed there instead. The word all undoes expose add all and
    /// leaves ports published on their own as they are.
    #[command(visible_aliases = ["rm", "remove"])]
    Del {
        /// Published port, a list or range of ports, or all.
        #[arg(value_name = "PORTS")]
        ports: String,
        /// The ports are UDP ports.
        #[arg(long)]
        udp: bool,
        /// What an unquoted * turns into: the shell passes file names.
        #[arg(hide = true)]
        extra: Vec<String>,
    },
}

/// The network a command is about.
#[derive(Debug, Clone, Default, clap::Args)]
pub struct NetworkArg {
    /// The network, by id or suffix, when the device is in several.
    #[arg(long, value_name = "NETWORK", global = true)]
    network: Option<String>,
}

/// What `latchet forward` does.
#[derive(Debug, Subcommand)]
pub enum ForwardAction {
    /// Listen on a local socket and forward it into the network.
    ///
    /// With a local port the listener is 127.0.0.1:PORT, reachable by every
    /// local user. With --unix it is a socket file only its owner can use.
    ///
    /// An address before the port, as in 10.0.1.10:5432, opens that one
    /// forward to other machines: by default to the subnet of the address,
    /// with --from to the ranges given. They use this node's access.
    ///
    /// The local port may also be a list or range such as 47984,47989,48010 or
    /// 47998-48000 (at most 64). Then NODE alone reaches the same ports on the
    /// node, and NODE:PORTS maps them in order to other ports; the counts must
    /// match. Either every port is forwarded or none is. A list cannot be
    /// combined with --unix or --via.
    Add {
        /// Local port to listen on, or a list or range of ports, optionally
        /// after an address of this machine (10.0.1.10:5432, [fd00::5]:5432);
        /// without one, 127.0.0.1. With --unix the socket path goes to --unix
        /// and this is the target NODE:PORT.
        #[arg(value_name = "[ADDRESS:]PORT")]
        local_port: String,
        /// Target inside the network as NODE:PORT, or HOST:PORT with --via; with
        /// a list of ports, NODE or NODE:PORTS.
        #[arg(value_name = "NODE:PORT")]
        target: Option<String>,
        /// Forward a local Unix stream socket at PATH instead of a loopback port.
        ///
        /// The socket file has mode 0600. Not available on Windows.
        #[arg(long, value_name = "PATH")]
        unix: Option<PathBuf>,
        /// Router node that reaches an external target, as NODE.
        #[arg(long, value_name = "NODE")]
        via: Option<String>,
        /// Forward UDP datagrams instead of TCP connections.
        #[arg(long)]
        udp: bool,
        /// Who may connect to a forward with an address, as ADDRESS/BITS.
        /// Repeat for more (at most 16); they replace the default, the subnet
        /// of the address. Required when the address is not private.
        #[arg(long, value_name = "CIDR")]
        from: Vec<String>,
    },
    /// List the forwards of this node; the same as forward with no subcommand.
    #[command(visible_alias = "ls")]
    List,
    /// Stop forwards that forward add started.
    ///
    /// LOCAL_PORT is the local port the forward listens on, or a list or range
    /// of ports; with --unix, the socket path is given instead. The forward is
    /// also removed from the saved set, so it does not come back at the next
    /// start. A forward declared with --forward or a config file is changed
    /// there instead.
    #[command(visible_aliases = ["rm", "remove"])]
    Del {
        /// Local port, or a list or range of ports; after the address when the
        /// forward has one.
        #[arg(value_name = "[ADDRESS:]PORT", required_unless_present = "unix")]
        local_port: Option<String>,
        /// Stop the forward on the Unix socket at PATH.
        #[arg(long, value_name = "PATH", conflicts_with_all = ["local_port", "udp"])]
        unix: Option<PathBuf>,
        /// The ports are UDP ports.
        #[arg(long)]
        udp: bool,
    },
}

/// Subcommands for `latchet exit-node`.
#[derive(Debug, Subcommand)]
pub enum ExitNodeCommand {
    /// List approved 0.0.0.0/0 exit routers with online state, active status, path, and RTT.
    #[command(visible_alias = "ls")]
    List,
}

/// The read-only policy diagnostic subcommands.
#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Explain whether this node's network map allows an access and whether the port is published.
    Explain {
        /// Source node name, "self", or node id.
        #[arg(value_name = "SRC")]
        src: String,
        /// Destination node name, "self", node id, or routed target.
        #[arg(value_name = "DST")]
        dst: String,
        /// Port to check, such as tcp:5432, udp:53, or icmp.
        #[arg(value_name = "PORT")]
        port: String,
    },
    /// Validate a policy draft against this node's network map, or locally with `--offline`.
    ///
    /// Pass a JSON policy draft file, or `-` (or omit FILE) to read from standard input.
    DraftCheck {
        /// Path to a JSON policy draft file, or `-` for standard input.
        #[arg(value_name = "FILE")]
        file: Option<PathBuf>,
        /// Validate syntax, schema, and self tests locally without a running daemon.
        #[arg(long)]
        offline: bool,
        /// Path to a JSON node fixture file (`[{"name": "...", "tags": [...]}]`) for offline self tests.
        #[arg(long, value_name = "FILE", requires = "offline")]
        nodes: Option<PathBuf>,
    },
}

/// The local daemon administration subcommands.
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Show UDP drop counters since the node started.
    Stats,
}

/// The offline cross-organization subcommands.
#[derive(Debug, Subcommand)]
pub enum CrossOrgCommand {
    /// Generate an authorization key pair; the file holds the private half.
    Keygen {
        /// File to write the private key to; the public half is printed.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Build a canonical cross-organization authorization body from a JSON draft.
    Draft {
        /// JSON draft file to encode, or `-` to read from standard input.
        #[arg(long, value_name = "FILE")]
        draft: PathBuf,
        /// File to write the canonical `.coa` body bytes to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Decode a `.coa` body, signed `.coa` authorization, or `.corev` revocation list.
    Inspect {
        /// Path to the `.coa` or `.corev` file to inspect.
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
        /// Customer public key (64 hex characters in a file) to verify the customer signature.
        #[arg(long, value_name = "FILE")]
        customer_key: Option<PathBuf>,
        /// Vendor public key (64 hex characters in a file) to verify the vendor signature.
        #[arg(long, value_name = "FILE")]
        vendor_key: Option<PathBuf>,
    },
    /// Sign or co-sign a cross-organization authorization.
    ///
    /// The input is the bare body for the first signature, or the object the
    /// other side signed for the second one. The tool never edits a body.
    Sign {
        /// The authorization key's private file, written by keygen.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// The body or partially signed object to sign.
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
        /// File to write the signed or co-signed object to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Which side is signing; the role's signature slot must be empty.
        #[arg(long, value_name = "ROLE")]
        role: String,
        /// The other side's public key, 64 hex characters in a file.
        ///
        /// Needed only when co-signing an object that already carries one
        /// signature: the existing signature is verified before this side
        /// signs, so an edited body cannot be co-signed by mistake.
        #[arg(long, value_name = "FILE")]
        peer_key: Option<PathBuf>,
    },
    /// Build and sign a `.corev` cross-organization revocation list.
    Revoke {
        /// The publisher's authorization key file, written by keygen.
        #[arg(long, value_name = "FILE")]
        key: PathBuf,
        /// Which side is publishing the revocation (`customer` or `vendor`).
        #[arg(long, value_name = "ROLE")]
        role: String,
        /// File to write the signed `.corev` revocation list to.
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Cumulative JSON revocation draft file, or `-` to read from standard input.
        #[arg(long, value_name = "FILE")]
        draft: Option<PathBuf>,
        /// Monotonic revocation list version (higher than any version already accepted by the connector) for direct CLI revocations.
        #[arg(long, value_name = "VERSION")]
        list_version: Option<u64>,
        /// Publisher network ID for direct CLI revocations.
        #[arg(long, value_name = "NETWORK_ID")]
        network_id: Option<String>,
        /// Authorization ID (32 hex chars) to revoke (kind 1); repeatable.
        #[arg(long = "authorization-id", value_name = "HEX")]
        authorization_ids: Vec<String>,
        /// Vendor node public key (64 hex chars) to revoke (kind 2, vendor only); repeatable.
        #[arg(long = "vendor-subject", value_name = "HEX")]
        vendor_subjects: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Check an exported approval log against the log key.
    Verify {
        /// The directory `latchet-server admin audit export --out DIR` wrote.
        dir: PathBuf,
        /// Public half of the log key, 64 lowercase hex characters.
        #[arg(long = "log-key", value_name = "HEX")]
        log_key: String,
        /// An earlier checkpoint file to check the append-only property against.
        #[arg(long, value_name = "FILE")]
        previous: Option<PathBuf>,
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

fn version_json() -> Value {
    json!({
        "version": naming::PRODUCT_VERSION,
        "commit": naming::BUILD_COMMIT,
    })
}

/// Functional groupings for top-level `latchet --help`.
///
/// Clap 4 does not support grouping `Subcommand` variants with `help_heading`,
/// so `cli_command` builds the grouped command listing from `Cli::command()`
/// metadata while leaving `Cli::command().find_subcommand(...)` and subcommand
/// help untouched.
const SUBCOMMAND_GROUPS: &[(&str, &[&str])] = &[
    (
        "Getting started",
        &["login", "up", "status", "down", "logout"],
    ),
    (
        "Network & traffic",
        &[
            "peers",
            "services",
            "expose",
            "forward",
            "nc",
            "routes",
            "exit-node",
            "proxy",
            "local-proxy",
            "set",
            "ping",
        ],
    ),
    (
        "Access & policy",
        &["request", "policy", "audit", "cross-org"],
    ),
    (
        "Diagnostics & maintenance",
        &[
            "doctor",
            "events",
            "admin",
            "update",
            "uninstall",
            "completion",
            "version",
        ],
    ),
];

fn format_grouped_subcommands(command: &clap::Command) -> String {
    let mut abouts: std::collections::HashMap<&str, String> = std::collections::HashMap::new();
    for sub in command.get_subcommands() {
        let name = sub.get_name();
        if name == "help" {
            continue;
        }
        let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
        abouts.insert(name, about);
    }
    let width = abouts
        .keys()
        .map(|name| name.len())
        .max()
        .unwrap_or(0)
        .max("help".len());
    let mut out = String::new();
    for (heading, names) in SUBCOMMAND_GROUPS {
        out.push_str(heading);
        out.push_str(":\n");
        for name in *names {
            if let Some(about) = abouts.get(name) {
                out.push_str(&format!("  {name:<width$}  {about}\n"));
            }
        }
        out.push('\n');
    }
    out
}

/// Daemon, container, and Kubernetes flags on `UpArgs` that `latchet login`
/// accepts (and forwards to `start_up` when running in the foreground) but
/// hides from `latchet login --help` to keep onboarding help focused.
const LOGIN_HIDDEN_ARGS: &[&str] = &[
    "join_file",
    "hostname",
    "config",
    "expose",
    "forward",
    "forward_bind",
    "dns_listen",
    "tun_userspace",
    "bypass_mark",
    "cross_org_dir",
    "state_secret",
    "state_secret_namespace",
    "status_configmap",
    "status_configmap_namespace",
];

/// Builds the top-level `clap::Command` with grouped subcommand help and
/// focused per-subcommand option visibility.
pub(crate) fn cli_command() -> clap::Command {
    let command = Cli::command();
    let grouped = format_grouped_subcommands(&command);
    let template = format!(
        "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{grouped}Options:\n{{options}}\n"
    );
    let visible_join = command
        .get_arguments()
        .find(|arg| arg.get_id() == "join")
        .expect("global --join arg")
        .clone()
        .hide(false);
    command
        .help_template(template)
        .mut_subcommand("login", |mut sub| {
            for id in LOGIN_HIDDEN_ARGS {
                sub = sub.mut_arg(id, |arg| arg.hide(true));
            }
            sub
        })
        .mut_subcommand("up", |sub| {
            sub.arg(visible_join.clone().help_heading("Authentication"))
        })
        .mut_subcommand("doctor", |sub| sub.arg(visible_join))
}

/// Copies a `clap::Command` tree without hidden arguments or subcommands so
/// `clap_complete` does not emit internal flags or the hidden global `--join`.
fn strip_hidden_args(cmd: &clap::Command) -> clap::Command {
    let mut out = clap::Command::new(cmd.get_name().to_owned())
        .visible_aliases(cmd.get_visible_aliases().map(str::to_owned));
    if let Some(about) = cmd.get_about() {
        out = out.about(about.to_string());
    }
    if let Some(version) = cmd.get_version() {
        out = out.version(version.to_owned());
    }
    for arg in cmd.get_arguments().filter(|arg| !arg.is_hide_set()) {
        // Drop conflicts referencing stripped hidden args so clap's conflict
        // lookup (used by zsh completion) does not panic on unknown ids.
        let visible_conflicts: Vec<clap::Id> = cmd
            .get_arg_conflicts_with(arg)
            .into_iter()
            .filter(|other| !other.is_hide_set())
            .map(|other| other.get_id().clone())
            .collect();
        out = out.arg(
            arg.clone()
                .conflicts_with(clap::builder::Resettable::Reset)
                .conflicts_with_all(visible_conflicts),
        );
    }
    for sub in cmd.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        out = out.subcommand(strip_hidden_args(sub));
    }
    out
}

fn render_completion(shell: CompletionShell) -> Vec<u8> {
    let mut cmd = strip_hidden_args(&cli_command());
    let mut buf = Vec::new();
    clap_complete::generate(
        shell.into_clap_shell(),
        &mut cmd,
        naming::BINARY_NAME,
        &mut buf,
    );
    buf
}

fn write_completion(shell: CompletionShell, out: &mut impl std::io::Write) -> std::io::Result<()> {
    let bytes = render_completion(shell);
    match out.write_all(&bytes).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

/// Runs the command line tool and returns its exit code.
pub fn main() -> ExitCode {
    exit_on_panic();
    let args: Vec<String> = std::env::args_os()
        .map(|value| value.to_string_lossy().into_owned())
        .collect();
    let matches = match cli_command().try_get_matches_from(&args) {
        Ok(matches) => matches,
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayHelp => {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) if error.kind() == clap::error::ErrorKind::DisplayVersion => {
            if wants_json_before_separator(&args) {
                print_json(&version_json());
                return ExitCode::SUCCESS;
            }
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(error) => {
            if wants_json_before_separator(&args) {
                let message = clap_error_message(&error);
                let err = ErrorObject::new(ErrorCode::InvalidArgument, message).with_hint(
                    "Run `latchet --help` (or `latchet <command> --help`) to see valid commands and options.",
                );
                print_error(true, &err);
                return ExitCode::FAILURE;
            }
            error.exit();
        }
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    if matches!(cli.command, Command::Version) {
        if cli.json {
            print_json(&version_json());
        } else {
            println!("latchet {}", naming::VERSION_WITH_COMMIT);
        }
        return ExitCode::SUCCESS;
    }
    if let Command::Completion { shell } = cli.command {
        if let Err(err) = write_completion(shell, &mut std::io::stdout()) {
            eprintln!("error: failed to write completion script: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    init_logging();
    if matches!(cli.command, Command::Up { .. } | Command::Login { .. }) {
        // Keep the daemon in a single glibc arena so `malloc_trim` can return
        // freed transfer slabs instead of leaving them stranded across arenas.
        sys::malloc::limit_arenas(1);
        // The networks share the room for open files, so the peers of one get a
        // quarter of it at most.
        let share = latchet_core::sys::raise_open_file_limit()
            .map_or(usize::MAX, |limit| limit as usize / 4);
        latchet_core::session::limit_local_sockets(share.min(MAX_LOCAL_SOCKETS));
        // They share the memory too, and a connection can take half a megabyte.
        let room = sys::malloc::machine_memory().map_or(u64::MAX, |bytes| bytes / (512 * 1024));
        let room = usize::try_from(room).unwrap_or(usize::MAX);
        latchet_core::session::limit_connections(room.clamp(MIN_CONNECTIONS, MAX_CONNECTIONS));
    }
    let json = cli.json;
    let stderr_only = matches!(cli.command, Command::Nc { .. });
    let starting = matches!(cli.command, Command::Up { .. });
    let retry_allowed = can_retry_with_sudo(&cli);
    let given_state_dir = cli.state_dir.clone();
    let state_dir_on_cmdline =
        matches.value_source("state_dir") == Some(clap::parser::ValueSource::CommandLine);
    // While no thread is running yet: the environment is about to change.
    forget_own_proxy_environment(given_state_dir.as_deref());
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(latchet_core::runtime::worker_threads_from_env(
            DEFAULT_WORKER_THREADS,
        ))
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let error = ErrorObject::new(
                ErrorCode::IoError,
                format!("The async runtime could not start: {error}."),
            );
            print_error_with_stderr_only(json, stderr_only, &error);
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(cli));
    // A name lookup of the system can hold its thread for half a minute.
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    match result {
        Ok(code) => code,
        Err(error) => {
            if retry_allowed && error.code == ErrorCode::PermissionDenied {
                let resolved =
                    sys::state_dir::resolve_client_state_dir(given_state_dir.as_deref(), true);
                let system_dir = sys::state_dir::system_state_dir();
                let ttys = (
                    std::io::stdin().is_terminal(),
                    std::io::stdout().is_terminal(),
                    std::io::stderr().is_terminal(),
                );
                let sys_bin =
                    crate::update::installed_scope() == Some(sys::uninstall::InstallScope::System);
                let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
                if let Some(rerun) = sudo_retry_args(
                    retry_allowed,
                    error.code,
                    ttys,
                    sys_bin,
                    state_dir_on_cmdline,
                    (resolved.as_deref(), system_dir.as_deref()),
                    &raw,
                ) {
                    sys::tool::exec_with_sudo(
                        &rerun,
                        "The system daemon can only be read as root. Running this command again with sudo.",
                    );
                }
            }
            print_error_with_stderr_only(json, stderr_only, &error);
            if starting && start_cannot_succeed_by_retrying(error.code) {
                return ExitCode::from(EXIT_WILL_NOT_RETRY);
            }
            ExitCode::FAILURE
        }
    }
}

/// Read-only inspection commands eligible to re-run through `sudo`.
fn can_retry_with_sudo(cli: &Cli) -> bool {
    if cli.json || cli.join.is_some() {
        return false;
    }
    match &cli.command {
        Command::Status { .. }
        | Command::Peers { .. }
        | Command::Services { .. }
        | Command::Routes { .. }
        | Command::ExitNode { .. }
        | Command::Events { .. }
        | Command::Admin {
            command: AdminCommand::Stats,
            ..
        } => true,
        Command::Doctor { report, .. } => {
            report.is_none() || report.as_deref() == Some(Path::new("-"))
        }
        _ => false,
    }
}

/// Returns the argument list for re-running through `sudo` against the system
/// state directory, or `None` when the original error should be printed.
fn sudo_retry_args(
    can_retry: bool,
    code: ErrorCode,
    terminals: (bool, bool, bool),
    system_install: bool,
    state_dir_on_cmdline: bool,
    dirs: (Option<&Path>, Option<&Path>),
    raw_args: &[std::ffi::OsString],
) -> Option<Vec<std::ffi::OsString>> {
    let (resolved, system_dir) = (dirs.0?, dirs.1?);
    if !can_retry
        || code != ErrorCode::PermissionDenied
        || terminals != (true, true, true)
        || !system_install
        || !sys::uninstall::same_file(resolved, system_dir)
    {
        return None;
    }
    let mut args = Vec::with_capacity(raw_args.len() + 2);
    if !state_dir_on_cmdline {
        args.push(std::ffi::OsString::from("--state-dir"));
        args.push(system_dir.as_os_str().to_os_string());
    }
    args.extend(raw_args.iter().cloned());
    Some(args)
}

/// Exit status after a panic, the one an unwinding Rust program reports.
pub const EXIT_PANIC: i32 = 101;

/// Ends the process with [EXIT_PANIC] once the default hook has printed the
/// panic, from whichever thread or task it happened on.
///
/// The release build aborts on a panic, and an abort is a crash: Windows Error
/// Reporting collects it and Linux or macOS may write a core file, and either
/// holds the node key and the session keys that were in memory. An ordinary
/// exit leaves neither. The status is neither 0 nor 78, so the service manager
/// starts the node again.
///
/// Printing to a pipe whose reader has left, as in `latchet peers | head -1`,
/// also arrives here. That is no bug, so it ends quietly.
fn exit_on_panic() {
    let print = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info.payload().downcast_ref::<String>();
        if message.is_some_and(|message| output_pipe_closed(message)) {
            std::process::exit(EXIT_PIPE_CLOSED);
        }
        print(info);
        std::process::exit(EXIT_PANIC);
    }));
}

/// Exit status when the reader of the output has left, the one a shell reports
/// for a tool that the closed pipe ended.
const EXIT_PIPE_CLOSED: i32 = 141;

/// Whether this is the message `println!` or `eprintln!` panics with when the
/// other end of the pipe is closed.
fn output_pipe_closed(message: &str) -> bool {
    message.starts_with("failed printing to std")
        && message
            .rsplit_once("(os error ")
            .and_then(|(_, code)| code.strip_suffix(')')?.parse().ok())
            .is_some_and(|code| {
                std::io::Error::from_raw_os_error(code).kind() == std::io::ErrorKind::BrokenPipe
            })
}

/// Exit status of `latchet up` when starting again cannot help (`EX_CONFIG`).
/// A service manager is told not to restart on it; see the unit files.
pub const EXIT_WILL_NOT_RETRY: u8 = 78;

/// Start failures that only the person at the machine can fix: no identity and
/// no join key, a removed or expired node identity, or saved state this release
/// cannot use.
fn start_cannot_succeed_by_retrying(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::JoinSecretRequired
            | ErrorCode::StateOld
            | ErrorCode::StateCorrupt
            | ErrorCode::NodeRemoved
            | ErrorCode::NodeExpired
    )
}

fn init_logging() {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;

    // Use lightweight target=level parsing rather than EnvFilter so the CLI
    // does not bundle a regex engine.
    let targets = std::env::var("RUST_LOG")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .and_then(|value| value.parse::<tracing_subscriber::filter::Targets>().ok())
        .unwrap_or_else(|| "warn".parse().expect("valid default log filter"));
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_target(false),
        )
        .with(targets)
        .with(crate::log_limit::LogLimit::default())
        .try_init();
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

fn print_error(json: bool, error: &ErrorObject) {
    print_error_with_stderr_only(json, false, error);
}

fn print_error_with_stderr_only(json: bool, stderr_only: bool, error: &ErrorObject) {
    let error = &without_false_promise(without_deadline(error.clone()));
    if json {
        if stderr_only {
            eprintln!("{}", error_json(error));
        } else {
            println!("{}", error_json(error));
        }
        return;
    }
    eprint!("{}", format_error(error, Style::stderr()));
}

fn format_error(error: &ErrorObject, style: Style) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "{} {}", style.error("error:"), error.message);
    if !error.hint.is_empty() {
        let _ = writeln!(out, "{} {}", style.info("hint:"), error.hint);
    }
    let _ = writeln!(out, "{}", style.dim(&format!("code: {}", error.code)));
    let _ = writeln!(
        out,
        "{}",
        style.dim(&format!(
            "docs: {}",
            crate::docs_link::url_for_code(error.code)
        ))
    );
    out
}

/// The shared timeout hint speaks of a deadline, which the command line has
/// no way to set.
pub(crate) fn without_deadline(error: ErrorObject) -> ErrorObject {
    if error.hint != ErrorCode::Timeout.hint() {
        return error;
    }
    error.with_hint(TIMEOUT_HINT)
}

/// The shared rate limit hint says the client retries on its own, which a
/// command that has just failed did not.
fn without_false_promise(error: ErrorObject) -> ErrorObject {
    if error.hint != ErrorCode::RateLimited.hint() {
        return error;
    }
    error.with_hint("Wait a moment, then run the command again.")
}

/// What to do after a timeout on the command line.
pub(crate) const TIMEOUT_HINT: &str =
    "Check that both machines are online and run latchet doctor on each, then try again.";

/// The error object as printed with `--json`. The link is added here and not
/// on `ErrorObject`, which is also the wire form.
fn error_json(error: &ErrorObject) -> String {
    let mut value = serde_json::to_value(error).unwrap_or_else(|_| json!({}));
    if let Value::Object(map) = &mut value {
        map.insert(
            "docs_url".to_owned(),
            Value::String(crate::docs_link::url_for_code(error.code)),
        );
    }
    value.to_string()
}

/// Reads a firewall mark written in decimal or with a `0x` prefix.
fn parse_mark(text: &str) -> Result<u32, String> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => text.parse(),
    };
    match parsed {
        Ok(0) | Err(_) => {
            Err("a mark is a number from 1 to 4294967295, decimal or 0x-prefixed".to_owned())
        }
        Ok(mark) => Ok(mark),
    }
}

/// Validates an explicit forward listener bind address.
///
/// Unspecified (`0.0.0.0`, `::`), multicast, and IPv4 broadcast addresses are
/// refused so operator-managed proxies bind only to a concrete pod or loopback IP.
pub(crate) fn parse_forward_bind(text: &str) -> Result<std::net::IpAddr, String> {
    let trimmed = text.trim();
    let ip: std::net::IpAddr = trimmed.parse().map_err(|_| {
        "write a literal IPv4 or IPv6 address such as 127.0.0.1 or a pod IP".to_owned()
    })?;
    if ip.is_unspecified() {
        return Err(
            "unspecified addresses (0.0.0.0, ::) are not allowed; pass a specific IP".to_owned(),
        );
    }
    if ip.is_multicast() {
        return Err("multicast addresses are not allowed".to_owned());
    }
    if let std::net::IpAddr::V4(v4) = ip {
        if v4.is_broadcast() {
            return Err("broadcast addresses are not allowed".to_owned());
        }
    }
    Ok(ip)
}

/// Refuses option combinations that cannot work, before anything starts.
pub(crate) fn check_up_args(args: &UpArgs) -> Result<(), ErrorObject> {
    let UpArgs {
        tun,
        dns,
        dns_listen,
        tun_userspace,
        exit_node,
        ..
    } = args;
    let (tun, tun_userspace) = (*tun, *tun_userspace);
    if let Some(opt) = exit_node.as_ref() {
        let parsed = crate::daemon::settings::ExitNodeStart::parse_flag(opt.as_deref())?;
        if parsed.is_enabled() {
            crate::daemon::settings::exit_node_supported()?;
        }
    }
    let dns_listen = *dns_listen;
    if (dns.is_some() || dns_listen.is_some()) && !tun {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--dns and --dns-listen need --tun: the answerer works on the packets of the TUN device.",
        )
        .with_hint("Start the daemon with --tun --dns, or drop --dns and use the managed hosts block."));
    }
    if dns_listen.is_some() && dns.is_none() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--dns-listen needs --dns: it serves the same answerer on one more address.",
        )
        .with_hint("Start the daemon with --tun --dns --dns-listen ADDRESS:PORT."));
    }
    if *dns == Some(DnsMode::ResolvConf) && !sys::tun::RESOLVER_FILE {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            "--dns=resolv-conf is not available on this system: it has no resolver file.",
        )
        .with_hint("Use --dns, which sends only the network's names to the answerer."));
    }
    if dns_listen.is_some() && !sys::tun_bridge::system_stack_available() {
        return Err(ErrorObject::new(
            ErrorCode::Unsupported,
            "--dns-listen is not available on this system: it needs the system-stack mode.",
        )
        .with_hint("Start the daemon with --tun --dns and without --dns-listen."));
    }
    if dns_listen.is_some() && tun_userspace {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--dns-listen is not available together with --tun-userspace.",
        )
        .with_hint("Drop --tun-userspace to use the default system-stack mode."));
    }
    if let Some(address) = dns_listen {
        if address.ip().is_unspecified() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "--dns-listen needs one local address, not 0.0.0.0.",
            )
            .with_hint("Use the address of the container bridge, for example 172.17.0.1:53."));
        }
    }
    if tun_userspace && !tun {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--tun-userspace needs --tun: it selects how the TUN device terminates local connections.",
        )
        .with_hint("Start the daemon with --tun --tun-userspace, or drop --tun-userspace to use the default system-stack mode."));
    }

    Ok(())
}

/// How long the first-join probe waits for one control endpoint.
const FIRST_JOIN_PROBE: Duration = Duration::from_secs(3);

/// Opens one TCP connection to the control plane before a node's first join.
///
/// A network that blocks the control port otherwise leaves `latchet up` retrying
/// without a word, so the caller prints the error and keeps going. The first
/// endpoint that answers ends the probe, so a normal start adds one connection
/// and no wait. A saved registration skips it.
pub(crate) async fn probe_first_join(
    endpoints: &[latchet_proto::identity::ControlEndpoint],
) -> Result<(), ErrorObject> {
    let proxy = match latchet_core::proxy::ProxySettings::from_environment(None, None) {
        Ok(proxy) => proxy,
        Err(error) => {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The outbound proxy setting is not usable: {error}."),
            )
            .with_hint(
                "Write the proxy as http://host:port or socks5://host:port, or unset LATCHET_PROXY, HTTPS_PROXY and ALL_PROXY.",
            ));
        }
    };
    let mut proxy_failure: Option<(String, String)> = None;
    for endpoint in endpoints {
        let address = endpoint.to_string();
        if let Some(proxy) = proxy.as_ref() {
            if let Ok(target) =
                latchet_core::proxy::TargetAddr::new(endpoint.host().to_owned(), endpoint.port())
            {
                if proxy.uses_proxy_for(&target) {
                    match tokio::time::timeout(
                        FIRST_JOIN_PROBE,
                        proxy.connect(&target, FIRST_JOIN_PROBE),
                    )
                    .await
                    {
                        Ok(Ok(_)) => return Ok(()),
                        Ok(Err(error)) => {
                            proxy_failure = Some((proxy.proxy().to_string(), error.to_string()));
                            continue;
                        }
                        Err(_) => {
                            proxy_failure = Some((
                                proxy.proxy().to_string(),
                                String::from("the proxy did not answer within the time limit"),
                            ));
                            continue;
                        }
                    }
                }
            }
        }
        if matches!(
            tokio::time::timeout(
                FIRST_JOIN_PROBE,
                latchet_core::egress::connect_tcp(address.as_str()),
            )
            .await,
            Ok(Ok(_))
        ) {
            return Ok(());
        }
    }
    if let Some((proxy_url, reason)) = proxy_failure {
        return Err(ErrorObject::new(
            ErrorCode::ControlUnavailable,
            format!("Could not reach the control plane through outbound proxy {proxy_url}: {reason}."),
        )
        .with_hint(format!(
            "Check that outbound proxy {proxy_url} is reachable and tunnels TLS without decrypting it (check LATCHET_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY), or unset the proxy variable if this host connects directly."
        )));
    }
    Err(unreachable_control_error(endpoints))
}

/// The error for a control plane that did not accept a connection.
///
/// The hint names ports only: the control ports come from the endpoints, and the
/// relay port is named when the control port is the standard one, the only case
/// where it is known.
pub(crate) fn unreachable_control_error(
    endpoints: &[latchet_proto::identity::ControlEndpoint],
) -> ErrorObject {
    let mut control: Vec<u16> = endpoints.iter().map(|endpoint| endpoint.port()).collect();
    control.sort_unstable();
    control.dedup();
    let list = |ports: &[u16]| {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut allow = format!("TCP {}", list(&control));
    if control.contains(&latchet_proto::naming::DEFAULT_CONTROL_PORT) {
        let relay = latchet_proto::naming::DEFAULT_RELAY_PORT;
        allow.push_str(&format!(", and UDP and TCP {relay}"));
    }
    ErrorObject::new(
        ErrorCode::ControlUnavailable,
        "This machine could not open a connection to the network's control plane.",
    )
    .with_hint(format!(
        "Check the network connection. If this network is restricted (an office, a school, a hotel), it may be blocking Latchet's ports: allow outgoing {allow}."
    ))
}

/// Starts the daemon and keeps it in the foreground.
pub(crate) async fn start_up(
    args: UpArgs,
    state_dir: PathBuf,
    join: Option<String>,
    json: bool,
) -> Result<ExitCode, ErrorObject> {
    let UpArgs {
        name,
        tun,
        dns,
        dns_listen,
        local_proxy,
        tun_userspace,
        ephemeral,
        gateway,
        router,
        router_cidrs,
        relay,
        cross_org_dir,
        bypass_mark,
        exit_node,
        join_file,
        config,
        expose,
        forward,
        state_secret,
        state_secret_namespace,
        hostname,
        forward_bind,
        status_configmap,
        status_configmap_namespace,
    } = args;
    let exit_node = exit_node
        .as_ref()
        .map(|opt| crate::daemon::settings::ExitNodeStart::parse_flag(opt.as_deref()))
        .transpose()?;
    let router_env = std::env::var("LATCHET_ROUTER").ok();
    let mut static_config =
        crate::config::parse_static_config(&expose, &forward, router, router_env.as_deref())?;
    static_config.relay = relay.map(|mode| matches!(mode, RelayMode::On));
    daemon::up(&daemon::UpOptions {
        join,
        join_file,
        name,
        hostname,
        tun,
        dns: dns.is_some(),
        dns_resolv_conf: dns == Some(DnsMode::ResolvConf),
        dns_listen,
        local_proxy,
        tun_userspace,
        ephemeral,
        state_dir,
        json,
        gateway,
        router,
        router_cidrs,
        cross_org_dir,
        bypass_mark,
        exit_node,
        config_file: config,
        static_config,
        state_secret,
        state_secret_namespace,
        forward_bind: forward_bind.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        status_configmap,
        status_configmap_namespace,
    })
    .await?;
    Ok(ExitCode::SUCCESS)
}

/// Longest line read for `--join -`; far more than any join key.
const MAX_JOIN_LINE_BYTES: u64 = 4096;

/// The join key for `--join -`: one line of standard input, so that the key is
/// not on a command line, where other users and the sudo log can read it.
fn read_join_key() -> Result<String, ErrorObject> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("Paste the join key and press Enter:");
    }
    join_key_line(stdin.lock())
}

fn join_key_line(input: impl std::io::Read) -> Result<String, ErrorObject> {
    let refused = |what: &str| {
        ErrorObject::new(ErrorCode::InvalidJoinToken, what.to_owned())
            .with_hint("Pass --join - and give the join key on one line of standard input.")
    };
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(input.take(MAX_JOIN_LINE_BYTES + 1)),
        &mut line,
    )
    .map_err(|_| refused("The join key could not be read from standard input."))?;
    if line.len() as u64 > MAX_JOIN_LINE_BYTES {
        return Err(refused(
            "The line on standard input is too long for a join key.",
        ));
    }
    let key = line.trim();
    if key.is_empty() {
        return Err(refused("No join key arrived on standard input."));
    }
    Ok(key.to_owned())
}

async fn run(cli: Cli) -> Result<ExitCode, ErrorObject> {
    if let Command::Update { version, dry_run } = cli.command {
        return crate::update::run(version, dry_run, cli.json);
    }
    if let Command::Uninstall {
        user,
        system,
        purge,
        yes,
    } = cli.command
    {
        let scope = if user {
            Some(crate::sys::uninstall::InstallScope::User)
        } else if system {
            Some(crate::sys::uninstall::InstallScope::System)
        } else {
            None
        };
        return crate::uninstall::run(crate::uninstall::UninstallOptions {
            scope,
            state_dir: cli.state_dir,
            purge,
            yes,
            json: cli.json,
        })
        .await;
    }
    let explicit_state_dir = cli.state_dir.is_some();
    let join = match cli.join.as_deref() {
        Some("-") => Some(read_join_key()?),
        _ => cli.join.clone(),
    };
    let json = cli.json;
    if let Command::Up { args } = cli.command {
        check_up_args(&args)?;
        if !explicit_state_dir {
            if let Some(installed) = sys::state_dir::detect_installed_daemon() {
                let service_active = if installed.service_installed
                    && installed.state == sys::state_dir::InstalledState::PermissionDenied
                {
                    let scope = installed.scope;
                    tokio::task::spawn_blocking(move || sys::service::is_active(scope))
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };
                return match decide_installed_up(&installed, service_active, &args, join.as_deref())
                {
                    InstalledUpDecision::StartService => {
                        start_installed_service_from_up(&installed, json).await
                    }
                    InstalledUpDecision::StoppedNeedsPrivilege => {
                        Err(stopped_needs_privilege_error(&installed))
                    }
                    InstalledUpDecision::RefuseForegroundFlags => {
                        Err(foreground_flags_for_installed_service_error(&installed))
                    }
                    InstalledUpDecision::InstalledError => {
                        let error = installed_daemon_error(&installed);
                        let joined = installed.state == sys::state_dir::InstalledState::Running
                            && installed.registered != Some(false);
                        Err(if joined && join.is_some() {
                            let command = if crate::sys::proxy_detect::powershell_default() {
                                "latchet login --join -"
                            } else {
                                "sudo latchet login --join -"
                            };
                            error.with_hint(format!("To join another network with this key as well, run {command}. The node that is running stays in its network."))
                        } else {
                            error
                        })
                    }
                };
            }
        }
        let state_dir = resolve_state_dir(cli.state_dir.as_deref())?;
        if !args.ephemeral {
            if let Some(sdk) = latchet_core::state::active_sdk_process(&state_dir) {
                let pid_text = sdk
                    .pid
                    .map(|pid| format!(" (pid {pid})"))
                    .unwrap_or_default();
                return Err(ErrorObject::new(
                    ErrorCode::AlreadyRunning,
                    format!(
                        "An SDK process{pid_text} is already running with {}.",
                        state_dir.display()
                    ),
                )
                .with_hint(
                    "Stop the SDK process before starting a CLI daemon on the same state directory, or pass a different --state-dir.",
                ));
            }
        }
        if !explicit_state_dir && !args.ephemeral {
            refuse_if_other_standard_daemon_running(&state_dir)?;
        }
        return Box::pin(start_up(args, state_dir, join, json)).await;
    }
    let state_dir = match &cli.command {
        Command::Login { args, .. } if args.ephemeral => {
            resolve_state_dir(cli.state_dir.as_deref())?
        }
        Command::Login { .. } => resolve_client_state_dir(cli.state_dir.as_deref(), true)?,
        Command::Doctor { .. } => {
            resolve_client_state_dir(cli.state_dir.as_deref(), cli.join.is_none())?
        }
        _ => resolve_client_state_dir(cli.state_dir.as_deref(), true)?,
    };
    match cli.command {
        Command::Up { .. } | Command::Version | Command::Completion { .. } => {
            unreachable!("handled above")
        }
        Command::Login {
            server,
            no_browser,
            env_file,
            kind,
            network,
            args,
        } => {
            if !explicit_state_dir && !args.ephemeral && env_file.is_none() {
                refuse_if_other_standard_daemon_running(&state_dir)?;
            }
            let options = LoginOptions {
                no_browser,
                env_file,
                kind: kind.as_deref(),
                network: network.as_deref(),
            };
            Box::pin(login_command(&server, options, args, state_dir, join, json)).await
        }
        Command::Status {
            live,
            ready,
            network: NetworkArg { network },
        } => {
            let mut all = vec![];
            match network_report::ask::<StatusView>(&state_dir, Method::Status, network.as_deref())
                .await?
            {
                Asked::One(status) => all.push(status),
                Asked::Several(answers) => {
                    for one in answers {
                        match one.answer {
                            // Left since the networks were listed.
                            Err(error) if error.code == ErrorCode::NotFound => {}
                            answer => all.push(answer?),
                        }
                    }
                    if all.is_empty() {
                        return Err(ErrorObject::from_code(ErrorCode::NotRunning));
                    }
                }
            }
            if all.len() > 1 {
                return print_statuses(json, live, ready, &all);
            }
            let status = all.remove(0);
            if live {
                let ok = status.control.state != "failed" && status.control.state != "stopped";
                if json {
                    print_json(&status);
                } else if ok {
                    println!("live ({})", status.control.state);
                } else {
                    eprintln!("not live ({})", status.control.state);
                }
                return Ok(if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
            if ready {
                let ok = status.ready;
                if json {
                    print_json(&status);
                } else if ok {
                    println!("ready (map version {})", status.map_version);
                } else {
                    eprintln!(
                        "not ready ({}, map version {})",
                        status.control.state, status.map_version
                    );
                }
                return Ok(if ok {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
            print_status(json, &status);
            if !explicit_state_dir && !json {
                warn_other_running_daemons(&state_dir, &status.node).await;
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Peers { network } => {
            let peers: Asked<Vec<PeerView>> =
                network_report::ask(&state_dir, Method::Peers, network.network.as_deref()).await?;
            network_report::print(
                peers,
                json,
                |peers| json!({ "peers": peers }),
                |peers| print_peers(peers),
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Services { network } => {
            let services: Asked<ServicesView> =
                network_report::ask(&state_dir, Method::Services, network.network.as_deref())
                    .await?;
            network_report::print(services, json, |services| json!(services), print_services);
            Ok(ExitCode::SUCCESS)
        }
        Command::Expose {
            action: None | Some(ExposeAction::List),
            network,
        } => {
            let named = network.network.as_deref();
            list_services(&state_dir, named, json, expose_list, print_expose_list).await
        }
        Command::Forward {
            action: None | Some(ForwardAction::List),
            network,
        } => {
            let named = network.network.as_deref();
            list_services(&state_dir, named, json, forward_list, print_forward_list).await
        }
        Command::Expose {
            action:
                Some(ExposeAction::Add {
                    ports,
                    target_arg,
                    as_port,
                    target,
                    udp,
                    proxy_protocol,
                    extra,
                }),
            network: NetworkArg { network },
        } => {
            let network = network.as_deref();
            // More than PORTS and TARGET, or a first word that is neither a port
            // nor a list, is a * the shell expanded.
            refuse_file_names(&ports, &extra)?;
            if is_all(&ports) {
                all_takes_no_options(
                    udp,
                    as_port.is_some() || target.is_some() || target_arg.is_some() || proxy_protocol,
                )?;
                let answer: Value = protocol::call_typed_once(
                    &state_dir,
                    Method::ExposeAll,
                    for_network(json!({ "on": true }), network),
                )
                .await?;
                print_expose_all(json, &answer);
                return Ok(ExitCode::SUCCESS);
            }
            let target = target.or(target_arg);
            if udp && proxy_protocol {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "--proxy-protocol needs a TCP port: a UDP datagram has no connection to carry a header on.",
                )
                .with_hint("Drop --udp to publish the TCP service with the header, or drop --proxy-protocol."));
            }
            if is_port_list(&ports) {
                let ports = parse_port_list(&ports)?;
                let params =
                    expose_many_params(&ports, as_port, target.as_deref(), udp, proxy_protocol)?;
                let views: Vec<Added<ExposeView>> = protocol::call_typed_once(
                    &state_dir,
                    Method::ExposePorts,
                    for_network(params, network),
                )
                .await?;
                print_expose_many(json, &views);
                return Ok(ExitCode::SUCCESS);
            }
            let port = parse_port_list(&ports)?[0];
            let mut params = json!({
                "port": port,
                "as_port": as_port,
                "target": target,
                "proto": if udp { "udp" } else { "tcp" },
            });
            // Only sent when asked for, so a daemon without the option never has
            // to understand the member.
            if proxy_protocol {
                params["proxy_protocol"] = json!(true);
            }
            let view: Added<ExposeView> =
                protocol::call_typed_once(&state_dir, Method::Expose, for_network(params, network))
                    .await?;
            print_expose(json, &view);
            Ok(ExitCode::SUCCESS)
        }
        Command::Forward {
            action:
                Some(ForwardAction::Add {
                    local_port,
                    target,
                    unix,
                    via,
                    udp,
                    from,
                }),
            network: NetworkArg { network },
        } => {
            let network = network.as_deref();
            // The first word of a Unix forward is its target, not a listener.
            let (address, local_port) = match unix {
                Some(_) => (None, local_port.as_str()),
                None => crate::config::split_local(&local_port)?,
            };
            crate::config::lan_sources(address, &from)?;
            // Only sent when asked for, so a daemon without these members
            // never has to understand them.
            let with_listener = |mut params: Value| {
                if let Some(address) = address {
                    params["address"] = json!(address);
                }
                if !from.is_empty() {
                    params["from"] = json!(from);
                }
                for_network(params, network)
            };
            let plan = forward_plan(
                local_port,
                target.as_deref(),
                unix.as_deref(),
                via.as_deref(),
                udp,
            )?;
            if let ForwardPlan::Many { node, pairs, udp } = plan {
                let ports: Vec<Value> = pairs
                    .iter()
                    .map(|(local, remote)| json!({ "local": local, "remote": remote }))
                    .collect();
                let views: Vec<Added<ForwardView>> = protocol::call_typed_once(
                    &state_dir,
                    Method::ForwardPorts,
                    with_listener(json!({ "node": node, "ports": ports, "udp": udp })),
                )
                .await?;
                print_forward_many(json, &views);
                return Ok(ExitCode::SUCCESS);
            }
            let view: Added<ForwardView> = match plan {
                ForwardPlan::Many { .. } => unreachable!("a port list is handled above"),
                ForwardPlan::Tcp {
                    local_port,
                    node,
                    port,
                } => {
                    protocol::call_typed_once(
                        &state_dir,
                        Method::Forward,
                        with_listener(json!({ "local_port": local_port, "node": node, "port": port })),
                    )
                    .await?
                }
                ForwardPlan::Udp {
                    local_port,
                    node,
                    port,
                } => protocol::call_typed_once(
                    &state_dir,
                    Method::Forward,
                    with_listener(json!({ "local_port": local_port, "node": node, "port": port, "udp": true })),
                )
                .await?,
                ForwardPlan::Via {
                    local_port,
                    node,
                    host,
                    port,
                } => {
                    protocol::call_typed_once(
                        &state_dir,
                        Method::ForwardVia,
                        with_listener(json!({
                            "local_port": local_port,
                            "node": node,
                            "host": host,
                            "port": port,
                        })),
                    )
                    .await?
                }
                ForwardPlan::Unix { path, node, port } => {
                    let path = absolute_forward_path(&path)?;
                    let view = protocol::call_typed_once(
                        &state_dir,
                        Method::Forward,
                        with_listener(json!({ "unix": path, "node": node, "port": port })),
                    )
                    .await?;
                    if socket_is_hidden(Path::new(&path)) {
                        let params = for_network(json!({ "unix": path }), network);
                        let _: Value =
                            protocol::call_typed_once(&state_dir, Method::Unforward, params)
                                .await?;
                        return Err(hidden_socket_error(&path));
                    }
                    view
                }
            };
            print_forward(json, &view);
            Ok(ExitCode::SUCCESS)
        }
        Command::Expose {
            action: Some(ExposeAction::Del { ports, udp, extra }),
            network: NetworkArg { network },
        } => {
            let network = network.as_deref();
            refuse_file_names(&ports, &extra)?;
            if is_all(&ports) {
                all_takes_no_options(udp, false)?;
                let answer: Value = protocol::call_typed_once(
                    &state_dir,
                    Method::ExposeAll,
                    for_network(json!({ "on": false }), network),
                )
                .await?;
                if json {
                    print_json(&answer);
                } else if answer["changed"] == json!(true) {
                    println!(
                        "stopped    all TCP ports; ports published on their own stay published"
                    );
                } else {
                    println!("nothing to stop; expose add all was not active");
                }
                return Ok(ExitCode::SUCCESS);
            }
            let ports = parse_port_list(&ports)?;
            let views: Vec<Added<ExposeView>> = protocol::call_typed_once(
                &state_dir,
                Method::Unexpose,
                for_network(json!({ "ports": ports, "udp": udp }), network),
            )
            .await?;
            if json {
                print_json(&views);
            } else if views.is_empty() {
                println!("removed    the saved entry; nothing was running for it");
            } else {
                for stopped in &views {
                    let view = &stopped.view;
                    println!(
                        "stopped    {}:{} -> {}{}",
                        view.proto,
                        view.overlay_port,
                        view.local,
                        stopped.where_text()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Forward {
            action:
                Some(ForwardAction::Del {
                    local_port,
                    unix,
                    udp,
                }),
            network: NetworkArg { network },
        } => {
            let params = match (&local_port, &unix) {
                (_, Some(path)) => json!({ "unix": absolute_forward_path(path)? }),
                (Some(local), None) => {
                    let (address, ports) = crate::config::split_local(local)?;
                    let mut params = json!({ "ports": parse_port_list(ports)?, "udp": udp });
                    if let Some(address) = address {
                        params["address"] = json!(address);
                    }
                    params
                }
                (None, None) => unreachable!("clap requires a port or --unix"),
            };
            let views: Vec<Added<ForwardView>> = protocol::call_typed_once(
                &state_dir,
                Method::Unforward,
                for_network(params, network.as_deref()),
            )
            .await?;
            if json {
                print_json(&views);
            } else if views.is_empty() {
                println!("removed    the saved entry; nothing was running for it");
            } else {
                for stopped in &views {
                    let view = &stopped.view;
                    println!(
                        "stopped    {} -> {}:{}{}",
                        view.local,
                        view.node,
                        view.port,
                        stopped.where_text()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Routes { network } => {
            let network = network.network;
            let routes: Asked<Vec<RouteView>> =
                network_report::ask(&state_dir, Method::Routes, network.as_deref()).await?;
            network_report::print(
                routes,
                json,
                |routes| json!({ "routes": routes }),
                |routes| print_routes(routes),
            );
            if !json {
                let status: StatusView =
                    protocol::call_typed_once(&state_dir, Method::Status, json!({})).await?;
                let tun_on = status.access.wanted == "tun";
                if let Some(offer) = status.exit_node.and_then(|exit| exit.offer(tun_on)) {
                    println!();
                    println!("{offer}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::ExitNode { action, network } => match action.unwrap_or(ExitNodeCommand::List) {
            ExitNodeCommand::List => {
                let mut lists: Asked<ExitNodeListView> =
                    network_report::ask(&state_dir, Method::ExitNodes, network.network.as_deref())
                        .await?;
                match &mut lists {
                    Asked::One(list) => list.hint_network = network.network,
                    Asked::Several(answers) => {
                        for one in answers {
                            if let Ok(list) = &mut one.answer {
                                list.hint_network = Some(one.network.suffix.clone());
                            }
                        }
                    }
                }
                network_report::print(lists, json, |list| json!(list), print_exit_nodes);
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Set {
            name,
            value,
            network,
        } => set_command(&state_dir, &name, &value, network.as_deref(), json).await,
        Command::LocalProxy {
            restore_system_proxy: true,
            ..
        } => {
            let dir = state_dir.clone();
            let outcome = tokio::task::spawn_blocking(move || {
                crate::sys::system_proxy::restore_report(Some(&dir))
            })
            .await
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    format!("The system proxy restore did not finish: {error}."),
                )
            })?;
            match outcome {
                crate::sys::system_proxy::RestoreOutcome::Restored => {
                    if json {
                        print_json(&json!({ "restored": true }));
                    } else {
                        println!("System proxy setting restored.");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                crate::sys::system_proxy::RestoreOutcome::NothingToRestore
                | crate::sys::system_proxy::RestoreOutcome::SkippedUserChanged => {
                    if json {
                        print_json(&json!({ "restored": false }));
                    } else {
                        println!("No saved Latchet system proxy setting to restore.");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                crate::sys::system_proxy::RestoreOutcome::Failed {
                    reason,
                    manual_command,
                } => {
                    if json {
                        print_json(&json!({
                            "restored": false,
                            "error": reason,
                            "manual_command": manual_command,
                        }));
                    } else {
                        eprintln!("Could not restore the system proxy setting automatically ({reason}); backup preserved.");
                        eprintln!("Run this command to restore it manually: {manual_command}");
                    }
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::LocalProxy { summary: true, .. } => {
            let view: LocalProxyView =
                protocol::call_typed_once(&state_dir, Method::LocalProxy, json!({})).await?;
            if view.enabled {
                let pac = view
                    .endpoints
                    .get("pac")
                    .cloned()
                    .or_else(|| {
                        view.address
                            .as_deref()
                            .map(|addr| format!("http://{addr}/latchet/proxy.pac"))
                    })
                    .unwrap_or_else(|| String::from("http://127.0.0.1:7378/latchet/proxy.pac"));
                if let Some(outcome) = &view.system_proxy {
                    println!("{}", outcome.summary_line(&pac));
                } else {
                    println!(
                        "Run `latchet local-proxy` to check browser proxy status and addresses."
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::LocalProxy {
            action: Some(value),
            ..
        } => set_command(&state_dir, "local-proxy", &value, None, json).await,
        Command::LocalProxy { env: true, .. } => {
            let view: LocalProxyView =
                protocol::call_typed_once(&state_dir, Method::LocalProxy, json!({})).await?;
            let vars = crate::local_proxy::env_vars(&view).ok_or_else(|| {
                ErrorObject::new(ErrorCode::NotFound, "The local proxy is off.")
                    .with_hint("Turn it on with latchet set local-proxy on.")
            })?;
            if json {
                print_json(&json!({ "env": vars }));
            } else {
                print!(
                    "{}",
                    crate::local_proxy::render_env(
                        &vars,
                        crate::sys::proxy_detect::powershell_default()
                    )
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::LocalProxy { env: false, .. } => {
            let view: LocalProxyView =
                protocol::call_typed_once(&state_dir, Method::LocalProxy, json!({})).await?;
            let own_tun =
                protocol::call_typed_once::<StatusView>(&state_dir, Method::Status, json!({}))
                    .await
                    .ok()
                    .and_then(|status| status.tun.map(|tun| tun.device));
            let detect_view = view.clone();
            let detected = tokio::task::spawn_blocking(move || {
                crate::local_proxy::detect(&detect_view, own_tun.as_deref())
            })
            .await
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    format!("The detection did not finish: {error}."),
                )
            })?;
            let report = crate::local_proxy::report(view, detected);
            if json {
                print_json(&report);
            } else {
                crate::local_proxy::print(&report);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Proxy { new } => {
            let view: ProxyView =
                protocol::call_typed_once(&state_dir, Method::Proxy, json!({ "new": new })).await?;
            print_proxy(json, &view);
            Ok(ExitCode::SUCCESS)
        }
        Command::Ping {
            node,
            count,
            until_direct,
            timeout,
            network,
        } => {
            ping(
                &state_dir,
                node,
                count,
                until_direct,
                timeout,
                network.network.as_deref(),
                json,
            )
            .await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Nc {
            host,
            port,
            network,
        } => {
            nc(&state_dir, host, port, network.network.as_deref()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Request {
            target,
            reason,
            udp,
            list,
            id,
            network,
        } => {
            let mode = parse_request_args(
                target.as_deref(),
                reason.as_deref(),
                udp,
                list,
                id.as_deref(),
            )?;
            match mode {
                RequestAction::Submit {
                    target,
                    proto,
                    port,
                    reason,
                } => {
                    let view: AccessRequestSubmitView = protocol::call_typed_once(
                        &state_dir,
                        Method::RequestAccess,
                        network_report::for_network(
                            json!({
                                "target": target,
                                "proto": proto,
                                "port": port,
                                "reason": reason,
                            }),
                            network.network.as_deref(),
                        ),
                    )
                    .await?;
                    print_access_request_submit(json, &view);
                }
                RequestAction::List { id } => {
                    let asked: Asked<AccessRequestsView> = network_report::ask(
                        &state_dir,
                        Method::ListAccessRequests,
                        network.network.as_deref(),
                    )
                    .await?;
                    if let Some(wanted_id) = id {
                        let (item, found_network) = find_access_request(asked, &wanted_id)?;
                        print_access_request_item(json, &item, found_network.as_ref());
                    } else {
                        network_report::print(
                            asked,
                            json,
                            |view| json!(view),
                            print_access_requests,
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Logout {
            network: Some(network),
            force,
            ..
        } => leave_network(&state_dir, &network, force, json).await,
        command @ (Command::Down | Command::Logout { .. }) => {
            let logout = matches!(command, Command::Logout { .. });
            let all = matches!(command, Command::Logout { all: true, .. });
            if logout && !all {
                refuse_unnamed_logout(&state_dir).await?;
            }
            let params = if logout {
                json!({ "logout": true, "all": all })
            } else {
                json!({})
            };
            let result = protocol::call_once(&state_dir, Method::Down, params).await;
            let result = match result {
                Ok(reply) if logout && !protocol::logout_completed(&state_dir, &reply) => {
                    Err(ErrorObject::from_code(ErrorCode::NotRunning))
                }
                other => other,
            };
            let (removed, was_running) = match result {
                Ok(_) => (false, true),
                Err(error) if logout && error.code == ErrorCode::NotFound => (true, true),
                Err(error) if logout && error.code == ErrorCode::NotRunning => {
                    if let Some(sdk) = latchet_core::state::active_sdk_process(&state_dir) {
                        return Err(protocol::sdk_process_running_error(
                            &state_dir,
                            &sdk,
                            protocol::SdkCliAction::Logout,
                        ));
                    }
                    require_stopped_system_write(&state_dir)?;
                    wait_until_stopped(&state_dir).await?;
                    // Always restore any saved system proxy even if offline logout fails.
                    let dir = state_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = crate::sys::system_proxy::restore(Some(&dir));
                    })
                    .await;
                    // The daemon is gone; the saved identity can still log out.
                    let outcome = if state_dir.join(naming::STATE_FILE).exists()
                        || state_dir.join(naming::NETWORKS_FILE).exists()
                        || !latchet_tun::joined::further_dirs(&state_dir).is_empty()
                    {
                        if daemon::log_out_offline(&state_dir).await? {
                            latchet_core::control::SavedLogout::Removed
                        } else {
                            latchet_core::control::SavedLogout::LoggedOut
                        }
                    } else {
                        latchet_core::control::logout_saved(&StateLocation::directory(
                            state_dir.clone(),
                        ))
                        .await?
                    };
                    match outcome {
                        latchet_core::control::SavedLogout::Nothing => {
                            sys::state_dir::clear_removal(&state_dir);
                            if json {
                                println!("{}", json!({ "stopped": true, "logged_out": false }));
                            } else {
                                println!("no saved registration");
                            }
                            return Ok(ExitCode::SUCCESS);
                        }
                        latchet_core::control::SavedLogout::LoggedOut => (false, false),
                        latchet_core::control::SavedLogout::Removed => (true, false),
                    }
                }
                Err(error) if !logout && error.code == ErrorCode::NotRunning => {
                    if let Some(sdk) = latchet_core::state::active_sdk_process(&state_dir) {
                        return Err(protocol::sdk_process_running_error(
                            &state_dir,
                            &sdk,
                            protocol::SdkCliAction::Stop,
                        ));
                    }
                    let dir = state_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = crate::sys::system_proxy::restore(Some(&dir));
                    })
                    .await;
                    if let Some(cmd) = crate::sys::system_proxy::pending_manual_restore(&state_dir)
                    {
                        return Err(error.with_hint(format!(
                            "The daemon is already stopped, but the saved system proxy could not be restored automatically. Run: {cmd}"
                        )));
                    }
                    // Stopping what is stopped leaves what was asked for.
                    if json {
                        println!("{}", json!({ "stopped": true, "already_stopped": true }));
                    } else {
                        println!("the daemon is already stopped");
                    }
                    return Ok(ExitCode::SUCCESS);
                }
                Err(error) => return Err(error),
            };
            if was_running && !wait_for_daemon_exit(&state_dir).await {
                return Err(ErrorObject::new(
                    ErrorCode::Timeout,
                    "The daemon was told to stop and is still stopping.",
                )
                .with_hint("Run latchet down again in a moment."));
            }
            if logout {
                sys::state_dir::clear_removal(&state_dir);
            }
            let pending_restore = crate::sys::system_proxy::pending_manual_restore(&state_dir);
            if json {
                let mut value = json!({ "stopped": true });
                if removed {
                    value["removed"] = json!(true);
                }
                if let Some(cmd) = pending_restore {
                    value["restore_system_proxy_command"] = json!(cmd);
                }
                println!("{value}");
            } else {
                if removed {
                    println!("node already removed on server; local registration cleared");
                } else if logout {
                    if was_running {
                        println!("logged out; local identity removed and daemon stopped");
                    } else {
                        println!("logged out; local identity removed");
                    }
                    println!("(permanent nodes stay listed as offline until removed by an admin)");
                } else {
                    println!("daemon stopped");
                }
                if let Some(cmd) = pending_restore {
                    eprintln!(
                        "Warning: could not restore the system proxy setting automatically; backup preserved. Run: {cmd}"
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Uninstall { .. } | Command::Update { .. } => {
            unreachable!("handled before state_dir resolution")
        }
        Command::Admin {
            command: AdminCommand::Stats,
            network,
        } => {
            let stats: Asked<NodeStats> =
                network_report::ask(&state_dir, Method::Stats, network.network.as_deref()).await?;
            network_report::print(stats, json, |stats| json!(stats), print_stats);
            Ok(ExitCode::SUCCESS)
        }
        Command::Events {
            follow,
            count,
            network,
        } => {
            events(&state_dir, follow, count, network.network.as_deref(), json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor { connect, report } => {
            let targets = parse_connects(&connect)?;
            let ok = Box::pin(doctor(
                &state_dir,
                join.as_deref(),
                json,
                targets,
                report.as_deref(),
            ))
            .await?;
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        Command::Policy { action, network } => match action {
            PolicyCommand::Explain { src, dst, port } => {
                let view: crate::policy::ExplainView = protocol::call_typed_once(
                    &state_dir,
                    Method::PolicyExplain,
                    network_report::for_network(
                        json!({ "src": src, "dst": dst, "port": port }),
                        network.network.as_deref(),
                    ),
                )
                .await?;
                print_policy_explain(json, &view);
                Ok(ExitCode::SUCCESS)
            }
            PolicyCommand::DraftCheck {
                file,
                offline,
                nodes,
            } => {
                let view: crate::policy::DraftCheckView = if offline {
                    if network.network.is_some() {
                        return Err(ErrorObject::new(
                            ErrorCode::InvalidArgument,
                            "Cannot combine --network with --offline.",
                        )
                        .with_hint(
                            "Omit --network for offline validation, or omit --offline to check against a running network.",
                        ));
                    }
                    let bytes = read_policy_draft_bytes(file.as_deref())?;
                    let fixture_nodes = match nodes.as_deref() {
                        Some(path) => Some(read_offline_nodes_input(path)?),
                        None => None,
                    };
                    crate::policy::draft_check_offline(&bytes, fixture_nodes.as_deref())?
                } else {
                    let policy = read_policy_draft_input(file.as_deref())?;
                    protocol::call_typed_once(
                        &state_dir,
                        Method::PolicyDraftCheck,
                        network_report::for_network(
                            json!({ "policy": policy }),
                            network.network.as_deref(),
                        ),
                    )
                    .await?
                };
                print_policy_draft_check(json, &view);
                Ok(if view.valid {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                })
            }
        },
        Command::Audit { command } => match command {
            AuditCommand::Verify {
                dir,
                log_key,
                previous,
            } => {
                let report = crate::audit::verify(&dir, &log_key, previous.as_deref())?;
                let hex_of = |bytes: &[u8]| -> String {
                    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
                };
                if json {
                    let mut value = serde_json::json!({
                        "ok": true,
                        "origin": report.origin,
                        "size": report.size,
                        "root": hex_of(&report.root),
                    });
                    if let Some(older) = &report.previous {
                        value["previous"] = serde_json::json!({
                            "size": older.size,
                            "root": hex_of(&older.root),
                            "consistent": true,
                        });
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
                    );
                } else {
                    println!("verified {} approval log entries", report.size);
                    println!("origin: {}", report.origin);
                    println!("root: {}", hex_of(&report.root));
                    if let Some(older) = &report.previous {
                        println!(
                            "previous checkpoint: {} entries, consistent with this log",
                            older.size
                        );
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::CrossOrg { command } => match command {
            CrossOrgCommand::Keygen { out } => {
                let public = crate::cross_org::keygen(&out)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "out": out.to_string_lossy(),
                            "public_key": public,
                        }))
                        .unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    println!("wrote {} (mode 0600)", out.display());
                    println!("public key: {}", public);
                    println!(
                        "exchange this public key with the other side and pin it on the connector."
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            CrossOrgCommand::Draft { draft, out } => {
                let report = crate::cross_org::draft(&draft, &out)?;
                let id = crate::cross_org::hex_encode(&report.authorization_id);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "out": out.to_string_lossy(),
                            "authorization_id": id,
                            "version": report.version,
                            "bytes": report.bytes,
                            "subjects": report.subjects,
                            "services": report.services,
                            "not_before": report.not_before,
                            "not_after": report.not_after,
                        }))
                        .unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    println!(
                        "wrote {} canonical body bytes -> {}",
                        report.bytes,
                        out.display()
                    );
                    println!("authorization id: {}", id);
                    println!("version: {}", report.version);
                    println!(
                        "validity: {} -> {}",
                        latchet_proto::policy::UtcTimestamp::from_unix(report.not_before),
                        latchet_proto::policy::UtcTimestamp::from_unix(report.not_after)
                    );
                    println!(
                        "subjects: {}, services: {}",
                        report.subjects, report.services
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            CrossOrgCommand::Inspect {
                input,
                customer_key,
                vendor_key,
            } => {
                let report = crate::cross_org::inspect(
                    &input,
                    customer_key.as_deref(),
                    vendor_key.as_deref(),
                )?;
                match &report.object {
                    crate::cross_org::InspectedObject::Authorization(info) => {
                        let auth = &info.authorization;
                        let id = crate::cross_org::hex_encode(&auth.id);
                        let connector_key =
                            crate::cross_org::hex_encode(auth.connector_vendor_key.as_bytes());
                        let not_before_utc =
                            latchet_proto::policy::UtcTimestamp::from_unix(auth.not_before)
                                .to_string();
                        let not_after_utc =
                            latchet_proto::policy::UtcTimestamp::from_unix(auth.not_after)
                                .to_string();
                        let subjects: Vec<String> = auth
                            .subjects
                            .iter()
                            .map(|node| crate::cross_org::hex_encode(node.as_bytes()))
                            .collect();
                        let services: Vec<Value> = auth
                            .services
                            .iter()
                            .map(|svc| match &svc.target {
                                latchet_proto::cross_org::ServiceTarget::Address(ip) => json!({
                                    "kind": 1,
                                    "address": ip.to_string(),
                                    "port": svc.port,
                                }),
                                latchet_proto::cross_org::ServiceTarget::HostName(host) => json!({
                                    "kind": 2,
                                    "host": host,
                                    "port": svc.port,
                                }),
                            })
                            .collect();
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": report.verified_ok,
                                    "object_type": "authorization",
                                    "state": info.state.as_str(),
                                    "authorization_id": id,
                                    "version": auth.version,
                                    "customer_network_id": auth.customer_network_id.to_text(),
                                    "vendor_network_id": auth.vendor_network_id.to_text(),
                                    "connector_vendor_key": connector_key,
                                    "not_before": auth.not_before,
                                    "not_before_utc": not_before_utc,
                                    "not_after": auth.not_after,
                                    "not_after_utc": not_after_utc,
                                    "subjects": subjects,
                                    "services": services,
                                    "max_streams": auth.max_streams,
                                    "max_new_streams_per_sec": auth.max_new_streams_per_sec,
                                    "signatures": {
                                        "customer": {
                                            "present": info.customer_present,
                                            "status": info.customer_status.as_str(),
                                        },
                                        "vendor": {
                                            "present": info.vendor_present,
                                            "status": info.vendor_status.as_str(),
                                        },
                                    },
                                }))
                                .unwrap_or_else(|_| "{}".to_owned())
                            );
                        } else {
                            print!(
                                "{}",
                                format_cross_org_inspect(
                                    &report.object,
                                    customer_key.is_some() || vendor_key.is_some(),
                                    Style::stdout(),
                                )
                            );
                        }
                    }
                    crate::cross_org::InspectedObject::Revocation(info) => {
                        let rev = &info.revocation;
                        let issued_at_utc =
                            latchet_proto::policy::UtcTimestamp::from_unix(rev.issued_at)
                                .to_string();
                        let entries: Vec<Value> = rev
                            .entries
                            .iter()
                            .map(|entry| match entry {
                                latchet_proto::cross_org::RevocationEntry::Authorization(id) => {
                                    json!({
                                        "kind": 1,
                                        "authorization_id": crate::cross_org::hex_encode(id),
                                    })
                                }
                                latchet_proto::cross_org::RevocationEntry::VendorSubject(node) => {
                                    json!({
                                        "kind": 2,
                                        "subject": crate::cross_org::hex_encode(node.as_bytes()),
                                    })
                                }
                            })
                            .collect();
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": report.verified_ok,
                                    "object_type": "revocation",
                                    "list_version": rev.list_version,
                                    "network_id": rev.network_id.to_text(),
                                    "issued_at": rev.issued_at,
                                    "issued_at_utc": issued_at_utc,
                                    "entries": entries,
                                    "signature": {
                                        "present": info.signature_present,
                                        "verified_by": info.verified_by.map(|r| r.as_str()),
                                        "customer": info.customer_check.as_str(),
                                        "vendor": info.vendor_check.as_str(),
                                    },
                                }))
                                .unwrap_or_else(|_| "{}".to_owned())
                            );
                        } else {
                            print!(
                                "{}",
                                format_cross_org_inspect(
                                    &report.object,
                                    customer_key.is_some() || vendor_key.is_some(),
                                    Style::stdout(),
                                )
                            );
                        }
                    }
                }
                if report.verified_ok {
                    Ok(ExitCode::SUCCESS)
                } else {
                    if !json {
                        if let Some(error) = report.verification_error() {
                            print_error(false, &error);
                        }
                    }
                    Ok(ExitCode::FAILURE)
                }
            }
            CrossOrgCommand::Sign {
                key,
                input,
                out,
                role,
                peer_key,
            } => {
                let role = parse_role(&role)?;
                let report = crate::cross_org::sign(&key, &input, &out, role, peer_key.as_deref())?;
                let id = crate::cross_org::hex_encode(&report.authorization_id);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "out": out.to_string_lossy(),
                            "authorization_id": id,
                            "version": report.version,
                            "signed_by": report.signed_by.as_str(),
                            "complete": report.complete,
                        }))
                        .unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    println!(
                        "signed by {} -> {}",
                        report.signed_by.as_str(),
                        out.display()
                    );
                    println!("authorization id: {}", id);
                    println!("version: {}", report.version);
                    if report.complete {
                        println!("both signatures are in place; the object can be recorded and deployed.");
                    } else {
                        println!("one signature is missing; send this file to the other side.");
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            CrossOrgCommand::Revoke {
                key,
                role,
                out,
                draft,
                list_version,
                network_id,
                authorization_ids,
                vendor_subjects,
            } => {
                let role = parse_role(&role)?;
                let report = crate::cross_org::revoke(crate::cross_org::RevokeRequest {
                    key: &key,
                    role,
                    out: &out,
                    draft: draft.as_deref(),
                    list_version,
                    network_id: network_id.as_deref(),
                    authorization_ids: &authorization_ids,
                    vendor_subjects: &vendor_subjects,
                })?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "out": out.to_string_lossy(),
                            "list_version": report.list_version,
                            "network_id": report.network_id.to_text(),
                            "role": report.role.as_str(),
                            "entries": report.entries,
                            "issued_at": report.issued_at,
                            "bytes": report.bytes,
                        }))
                        .unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    println!(
                        "wrote {} signed revocation bytes ({}) -> {}",
                        report.bytes,
                        report.role.as_str(),
                        out.display()
                    );
                    println!("list version: {}", report.list_version);
                    println!("network id: {}", report.network_id.to_text());
                    println!("entries: {}", report.entries);
                }
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

/// Parses the --role value.
fn parse_role(text: &str) -> Result<latchet_proto::cross_org::Role, ErrorObject> {
    latchet_proto::cross_org::Role::parse(text).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("--role must be customer or vendor, not {text}."),
        )
        .with_hint("Pass --role customer or --role vendor.")
    })
}

/// A shell that loaded `latchet local-proxy --env` names this node's own proxy
/// as the way out, which leads nowhere until the node runs. `LATCHET_PROXY` is
/// asked for by name and stays.
fn forget_own_proxy_environment(state_dir: Option<&Path>) {
    let saved = resolve_state_dir(state_dir)
        .ok()
        .and_then(|dir| state::load_preferences(&StateLocation::directory(dir)).ok())
        .and_then(|saved| saved.local_proxy);
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        let own = std::env::var(name)
            .is_ok_and(|value| is_own_proxy(&value, saved.map(|address| address.port())));
        if own {
            tracing::info!("{name} names this node's own local proxy and is not used");
            std::env::remove_var(name);
        }
    }
}

/// True for the address of a local proxy of this node: loopback, on the usual
/// port or the saved one.
fn is_own_proxy(value: &str, saved_port: Option<u16>) -> bool {
    let Ok(url) = latchet_core::proxy::ProxyUrl::parse(value) else {
        return false;
    };
    let url = url.to_string();
    let Some((host, port)) = url
        .rsplit_once("://")
        .and_then(|(_, address)| address.rsplit_once(':'))
    else {
        return false;
    };
    let port = port.parse::<u16>().ok();
    (host == "127.0.0.1" || host == "localhost")
        && (port == Some(7378) || (port.is_some() && port == saved_port))
}

fn resolve_state_dir(given: Option<&Path>) -> Result<PathBuf, ErrorObject> {
    if let Some(path) = given {
        return Ok(path.to_path_buf());
    }
    sys::state_dir::default_state_dir().ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "No state directory was given and this platform defines no default one.",
        )
        .with_hint("Pass --state-dir DIRECTORY.")
    })
}

fn installed_daemon_error(found: &sys::state_dir::InstalledDaemon) -> ErrorObject {
    use sys::state_dir::{InstalledScope, InstalledState};

    let label = match found.scope {
        InstalledScope::System => "The Latchet system service",
        InstalledScope::User if found.service_installed => "The Latchet user service",
        InstalledScope::User => "The Latchet user daemon",
    };
    let label = match found.scope {
        InstalledScope::System if !found.service_installed => "The Latchet system daemon",
        _ => label,
    };
    let start_cmd = match found.scope {
        InstalledScope::System => sys::state_dir::system_start_command(),
        InstalledScope::User => {
            sys::state_dir::user_start_command(found.service_installed, &found.state_dir)
        }
    };
    match found.state {
        InstalledState::Running => {
            let hint = if found.registered == Some(false) {
                "It has not joined a network yet. Run latchet login to join, or pass --state-dir DIRECTORY to run a separate daemon."
            } else {
                "Check it with latchet status, or pass --state-dir DIRECTORY to run a separate daemon."
            };
            ErrorObject::new(
                ErrorCode::AlreadyRunning,
                format!(
                    "{label} is already running (state in {}).",
                    found.state_dir.display()
                ),
            )
            .with_hint(hint)
        }
        InstalledState::PermissionDenied => {
            let hint = match found.scope {
                InstalledScope::System => format!(
                    "Check it with {} (or start it with {}), or pass --state-dir DIRECTORY to run a separate daemon.",
                    sys::state_dir::system_status_command(),
                    start_cmd,
                ),
                InstalledScope::User => format!(
                    "Check permissions on {}, or pass --state-dir DIRECTORY to run a separate daemon.",
                    found.state_dir.display(),
                ),
            };
            ErrorObject::new(
                ErrorCode::AlreadyRunning,
                format!(
                    "{label} is already installed at {} (permission denied checking its socket).",
                    found.state_dir.display()
                ),
            )
            .with_hint(hint)
        }
        InstalledState::Stopped => {
            if found.registered == Some(false) {
                let message = match sys::state_dir::removal_reason(&found.state_dir) {
                    Some(removal) => format!("{removal} This machine is not logged in."),
                    None => format!(
                        "{label} is installed at {}, but it is not running and this machine is not logged in.",
                        found.state_dir.display()
                    ),
                };
                return ErrorObject::new(ErrorCode::NotRunning, message).with_hint(format!(
                    "Pass --state-dir DIRECTORY to run a separate daemon instead. {}",
                    sys::state_dir::rejoin_hint(Some(found.scope), &found.state_dir)
                ));
            }
            ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "{label} is installed at {}, but it is not running.",
                    found.state_dir.display()
                ),
            )
            .with_hint(format!("Start it with: {start_cmd}"))
        }
    }
}

const SERVICE_READY_TIMEOUT: Duration = Duration::from_secs(15);

fn has_foreground_up_overrides(args: &UpArgs, join: Option<&str>) -> bool {
    join.is_some()
        || args.name.is_some()
        || args.ephemeral
        || args.tun
        || args.dns.is_some()
        || args.local_proxy.is_some()
        || args.exit_node.is_some()
        || args.gateway
        || args.router
        || args.router_cidrs.is_some()
        || args.relay.is_some()
        || args.join_file.is_some()
        || args.hostname.is_some()
        || args.config.is_some()
        || !args.expose.is_empty()
        || !args.forward.is_empty()
        || args.forward_bind.is_some()
        || args.dns_listen.is_some()
        || args.tun_userspace
        || args.bypass_mark.is_some()
        || args.cross_org_dir.is_some()
        || args.state_secret.is_some()
        || args.state_secret_namespace.is_some()
        || args.status_configmap.is_some()
        || args.status_configmap_namespace.is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstalledUpDecision {
    StartService,
    StoppedNeedsPrivilege,
    RefuseForegroundFlags,
    InstalledError,
}

fn decide_installed_up(
    installed: &sys::state_dir::InstalledDaemon,
    service_active: Option<bool>,
    args: &UpArgs,
    join: Option<&str>,
) -> InstalledUpDecision {
    if !installed.service_installed {
        return InstalledUpDecision::InstalledError;
    }
    match installed.state {
        sys::state_dir::InstalledState::Stopped if installed.registered != Some(false) => {
            if has_foreground_up_overrides(args, join) {
                InstalledUpDecision::RefuseForegroundFlags
            } else {
                InstalledUpDecision::StartService
            }
        }
        sys::state_dir::InstalledState::PermissionDenied if service_active == Some(false) => {
            if has_foreground_up_overrides(args, join) {
                InstalledUpDecision::RefuseForegroundFlags
            } else {
                InstalledUpDecision::StoppedNeedsPrivilege
            }
        }
        _ => InstalledUpDecision::InstalledError,
    }
}

fn scope_name(scope: sys::state_dir::InstalledScope) -> &'static str {
    match scope {
        sys::state_dir::InstalledScope::System => "system",
        sys::state_dir::InstalledScope::User => "user",
    }
}

fn service_label(scope: sys::state_dir::InstalledScope) -> &'static str {
    match scope {
        sys::state_dir::InstalledScope::System => "Latchet system service",
        sys::state_dir::InstalledScope::User => "Latchet user service",
    }
}

fn stopped_needs_privilege_error(found: &sys::state_dir::InstalledDaemon) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::PermissionDenied,
        format!(
            "The {} at {} is installed, but it is stopped.",
            service_label(found.scope),
            found.state_dir.display()
        ),
    )
    .with_hint(sys::service::start_privilege_hint(found.scope))
}

fn foreground_flags_for_installed_service_error(
    found: &sys::state_dir::InstalledDaemon,
) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!(
            "The {} at {} is stopped, and foreground-only flags cannot be applied when starting an installed service.",
            service_label(found.scope),
            found.state_dir.display()
        ),
    )
    .with_hint(
        "Run `latchet up` without foreground flags to start the installed service, or pass `--state-dir DIRECTORY` to run a separate foreground daemon.",
    )
}

fn service_error_to_object(
    scope: sys::state_dir::InstalledScope,
    state_dir: &Path,
    error: sys::service::ServiceError,
) -> ErrorObject {
    let label = service_label(scope);
    match error {
        sys::service::ServiceError::PermissionDenied(detail) => ErrorObject::new(
            ErrorCode::PermissionDenied,
            format!("Could not start the {label}: {detail}."),
        )
        .with_hint(sys::service::start_privilege_hint(scope)),
        sys::service::ServiceError::NotFound(detail) => ErrorObject::new(
            ErrorCode::NotFound,
            format!("The {label} was not found: {detail}."),
        )
        .with_hint(
            "Reinstall the service or pass `--state-dir DIRECTORY` to run a daemon directly.",
        ),
        sys::service::ServiceError::Unsupported(detail) => {
            let start_cmd = match scope {
                sys::state_dir::InstalledScope::System => sys::state_dir::system_start_command(),
                sys::state_dir::InstalledScope::User => {
                    sys::state_dir::user_start_command(false, state_dir)
                }
            };
            ErrorObject::new(
                ErrorCode::Unsupported,
                format!("Cannot start the {label} on this machine: {detail}."),
            )
            .with_hint(format!(
                "Start it manually instead (for example: {start_cmd})."
            ))
        }
        sys::service::ServiceError::Failed(detail) => ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not start the {label}: {detail}."),
        )
        .with_hint(sys::service::service_logs_hint(scope)),
    }
}

async fn start_installed_service_from_up(
    installed: &sys::state_dir::InstalledDaemon,
    json: bool,
) -> Result<ExitCode, ErrorObject> {
    let scope = installed.scope;
    let state_dir = installed.state_dir.clone();
    tokio::task::spawn_blocking(move || sys::service::start(scope))
        .await
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("Failed to run service start task: {error}."),
            )
        })?
        .map_err(|error| service_error_to_object(scope, &state_dir, error))?;

    let status = wait_for_daemon_started(scope, &state_dir, SERVICE_READY_TIMEOUT).await?;
    let enable_command =
        tokio::task::spawn_blocking(move || sys::service::boot_disabled_enable_command(scope))
            .await
            .ok()
            .flatten();

    if json {
        let mut payload = json!({
            "started": true,
            "scope": scope_name(scope),
            "state_dir": state_dir.display().to_string(),
            "running": true,
            "node": status.node,
            "start_at_boot": enable_command.is_none(),
        });
        if let Some(cmd) = enable_command {
            payload["enable_command"] = json!(cmd);
        }
        print_json(&payload);
    } else {
        println!("started {} ({})", service_label(scope), state_dir.display());
        if let Some(cmd) = enable_command {
            println!(
                "This service is disabled and will not start at boot. To enable it, run: {cmd}"
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Refuses an implicit `latchet up` / `latchet login` when another daemon is
/// already running in another standard state directory (for example the system
/// service in `/var/lib/latchet` while running bare `latchet up` as root, which
/// would otherwise start a second node in `/root/.local/state/latchet`).
fn refuse_if_other_standard_daemon_running(selected: &Path) -> Result<(), ErrorObject> {
    if let Some(other) = sys::state_dir::other_running_daemons(selected)
        .into_iter()
        .next()
    {
        return Err(ErrorObject::new(
            ErrorCode::AlreadyRunning,
            format!(
                "Another Latchet daemon is already running in {}.",
                other.display()
            ),
        )
        .with_hint(format!(
            "Avoid running two daemons on the same machine. Check the existing node with `latchet status`, stop it first, or pass `--state-dir {}` explicitly if you intend to run a second daemon.",
            selected.display()
        )));
    }
    Ok(())
}

/// Warns on stderr when bare `latchet status` discovers additional running
/// daemons in other standard state directories on the same machine, and flags
/// when two daemons share the exact same node key.
async fn warn_other_running_daemons(selected: &Path, selected_node: &str) {
    for other in sys::state_dir::other_running_daemons(selected) {
        let same_key = protocol::call_typed_once::<StatusView>(&other, Method::Status, json!({}))
            .await
            .ok()
            .is_some_and(|view| !selected_node.is_empty() && view.node == selected_node);
        if same_key {
            eprintln!(
                "warning: another Latchet daemon is also running in {} using the same node key (showing {}); stop one daemon or wipe one state directory so they do not conflict.",
                other.display(),
                selected.display()
            );
        } else {
            eprintln!(
                "warning: another Latchet daemon is also running in {} (showing {}); stop one daemon so they do not conflict.",
                other.display(),
                selected.display()
            );
        }
    }
}

fn resolve_client_state_dir(
    given: Option<&Path>,
    allow_permission_denied_fallback: bool,
) -> Result<PathBuf, ErrorObject> {
    sys::state_dir::resolve_client_state_dir(given, allow_permission_denied_fallback).ok_or_else(
        || {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                "No state directory was given and this platform defines no default one.",
            )
            .with_hint("Pass --state-dir DIRECTORY.")
        },
    )
}

/// Leaves one network while the daemon does not run.
async fn leave_offline(
    state_dir: &Path,
    network: &str,
) -> Result<Result<serde_json::Value, ErrorObject>, ErrorObject> {
    if let Some(sdk) = latchet_core::state::active_sdk_process(state_dir) {
        return Err(protocol::sdk_process_running_error(
            state_dir,
            &sdk,
            protocol::SdkCliAction::Logout,
        ));
    }
    require_stopped_system_write(state_dir)?;
    wait_until_stopped(state_dir).await?;
    let last = daemon::forget_offline(state_dir, network)?;
    if last {
        let dir = state_dir.to_path_buf();
        let restore = move || crate::sys::system_proxy::restore(Some(&dir));
        let _ = tokio::task::spawn_blocking(restore).await;
    }
    Ok(Ok(
        json!({ "network": network, "left": true, "stopped": last, "running": false }),
    ))
}

/// Leaves one network; the daemon keeps running for the others.
async fn leave_network(
    state_dir: &Path,
    network: &str,
    force: bool,
    json: bool,
) -> Result<ExitCode, ErrorObject> {
    let answer = protocol::call_once(
        state_dir,
        Method::Leave,
        json!({ "network": network, "forget": force }),
    )
    .await;
    let answer = match answer {
        Err(error) if force && error.code == ErrorCode::NotRunning => {
            leave_offline(state_dir, network).await?
        }
        answer => answer,
    }
    .map_err(|error| match error.code {
        ErrorCode::NotRunning => error.with_hint(
            "Start it to leave one network, or add --force to leave without telling the server.",
        ),
        ErrorCode::NotFound | ErrorCode::InvalidArgument => error,
        ErrorCode::Timeout if !force => error.with_hint(
            "Try again. If the server keeps not answering, add --force to leave without telling it.",
        ),
        // Only what telling the server ran into.
        ErrorCode::ControlUnavailable | ErrorCode::ServerKeyChanged | ErrorCode::TlsInvalid
            if !force && !error.hint.contains("--force") =>
        {
            let hint = format!(
                "{} To leave without telling the server, add --force.",
                error.hint
            );
            error.with_hint(hint)
        }
        _ => error,
    })?;
    let running = answer.get("running") != Some(&json!(false));
    // The last network took the daemon with it.
    let stopped = answer["stopped"] == json!(true);
    if stopped {
        wait_for_daemon_exit(state_dir).await;
        sys::state_dir::clear_removal(state_dir);
    }
    if json {
        print_json(&answer);
    } else if stopped {
        println!("logged out; local identity removed and daemon stopped");
    } else {
        let others = if running {
            "keep running"
        } else {
            "stay joined"
        };
        println!("left {network}; the other networks {others}");
    }
    Ok(ExitCode::SUCCESS)
}

/// A device in several networks leaves none of them by accident.
async fn refuse_unnamed_logout(state_dir: &Path) -> Result<(), ErrorObject> {
    // When the daemon does not answer, the logout itself reports why.
    if let Ok(networks) = network_report::list(state_dir).await {
        if networks.len() >= 2 {
            return Err(network_report::which_network(&networks, "latchet logout"));
        }
    }
    if !state_dir.join(naming::NETWORKS_FILE).exists() {
        return Ok(());
    }
    // The files count too: a daemon that is starting lists no network yet. One
    // further network after the first was left is the only one there is.
    let further = latchet_tun::joined::Joined::load(state_dir)?.networks.len();
    if further == 1 && !state_dir.join(naming::STATE_FILE).exists() {
        return Ok(());
    }
    Err(ErrorObject::new(
        ErrorCode::InvalidArgument,
        "This device is in several networks.",
    )
    .with_hint("Run latchet logout --all to leave every one."))
}

// --- nc ---------------------------------------------------------------------

async fn nc(
    state_dir: &Path,
    host: String,
    port: u16,
    network: Option<&str>,
) -> Result<(), ErrorObject> {
    if port == 0 {
        return Err(
            ErrorObject::new(ErrorCode::InvalidArgument, "Port 0 is not a valid port.")
                .with_hint("Use a port from 1 to 65535."),
        );
    }
    let host = host.trim();
    if host.is_empty() {
        return Err(
            ErrorObject::new(ErrorCode::InvalidName, "The target host cannot be empty.")
                .with_hint("Specify a peer name, custom name, or node ID."),
        );
    }

    let (_result, stream) = protocol::dial_stream(state_dir, host, port, network).await?;
    let (mut ipc_read, mut ipc_write) = stream.into_split();

    // Read stdin on a dedicated OS thread (outside Tokio's blocking pool) so
    // exiting after remote EOF never hangs `drop(runtime)` when stdin is still
    // open (for example, an interactive terminal).
    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(8);
    std::thread::spawn(move || {
        use std::io::Read;
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if stdin_tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    let _ = stdin_tx.blocking_send(Err(error));
                    break;
                }
            }
        }
    });

    // Write stdout on a dedicated OS thread and wait for it to drain and flush
    // before returning on clean remote EOF.
    let (stdout_tx, mut stdout_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let (stdout_done_tx, stdout_done_rx) = tokio::sync::oneshot::channel::<std::io::Result<()>>();
    std::thread::spawn(move || {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        let result = (|| -> std::io::Result<()> {
            while let Some(chunk) = stdout_rx.blocking_recv() {
                stdout.write_all(&chunk)?;
                stdout.flush()?;
            }
            stdout.flush()
        })();
        let _ = stdout_done_tx.send(result);
    });

    let mut stdin_to_ipc = Box::pin(async move {
        while let Some(item) = stdin_rx.recv().await {
            let chunk = item?;
            protocol::write_stream_chunk(&mut ipc_write, &chunk).await?;
        }
        protocol::write_stream_eof(&mut ipc_write).await?;
        Ok::<_, std::io::Error>(ipc_write)
    });

    let mut ipc_to_stdout = Box::pin(async move {
        let mut buf = Vec::new();
        let mut saw_remote_eof = true;
        while let Some(n) = protocol::read_stream_chunk(&mut ipc_read, &mut buf).await? {
            if stdout_tx.send(buf[..n].to_vec()).await.is_err() {
                saw_remote_eof = false;
                break;
            }
        }
        drop(stdout_tx);
        if let Ok(result) = stdout_done_rx.await {
            result?;
        }
        Ok::<_, std::io::Error>((ipc_read, saw_remote_eof))
    });

    let io_result = tokio::select! {
        res = &mut stdin_to_ipc => {
            match res {
                // Local stdin reached EOF and write EOF was propagated: keep
                // `ipc_write` alive (so OwnedWriteHalf::drop does not send
                // SHUT_WR prematurely) while reading remaining peer bytes and
                // waiting for the daemon to finish flushing to the peer.
                Ok(_ipc_write) => match ipc_to_stdout.await {
                    Ok((mut ipc_read, true)) => wait_for_daemon_close(&mut ipc_read).await,
                    Ok((_, false)) => Ok(()),
                    Err(error) => Err(error),
                },
                // If IPC write failed because the peer already closed cleanly,
                // finish draining any remaining remote bytes and EOF frame.
                Err(write_err) => match ipc_to_stdout.await {
                    Ok(_) => Ok(()),
                    Err(_) => Err(write_err),
                },
            }
        }
        res = &mut ipc_to_stdout => {
            match res {
                // Peer closed its write half cleanly: finish sending all
                // remaining stdin bytes while watching IPC in case the daemon
                // or peer closes the connection completely. Once stdin finishes,
                // wait for the daemon to close IPC after flushing the final
                // upload bytes and shutdown to the peer.
                Ok((mut ipc_read, true)) => {
                    tokio::select! {
                        res = &mut stdin_to_ipc => match res {
                            Ok(_ipc_write) => wait_for_daemon_close(&mut ipc_read).await,
                            Err(error) => Err(error),
                        },
                        closed = wait_for_daemon_close(&mut ipc_read) => closed,
                    }
                }
                Ok((_, false)) => Ok(()),
                Err(read_err) => Err(read_err),
            }
        }
    };

    io_result.map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("The stream to {host}:{port} failed: {error}."),
        )
        .with_hint("Check that the peer and daemon are still running, then retry.")
    })
}

async fn wait_for_daemon_close(ipc_read: &mut crate::sys::socket::ReadHalf) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;
    let mut probe = [0u8; 1];
    match ipc_read.read(&mut probe).await {
        Ok(0) => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unexpected bytes after IPC stream EOF",
        )),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

// --- ping -------------------------------------------------------------------

fn resolve_ping_count(count: Option<u32>, until_direct: bool) -> Result<u32, ErrorObject> {
    let resolved = count.unwrap_or(if until_direct {
        PING_UNTIL_DIRECT_DEFAULT_COUNT
    } else {
        1
    });
    if resolved == 0 {
        return Err(
            ErrorObject::new(ErrorCode::InvalidArgument, "Ping count must be at least 1.")
                .with_hint("Pass a positive count, for example -c 5."),
        );
    }
    Ok(resolved)
}

fn parse_ping_timeout(raw: &str) -> Result<Duration, ErrorObject> {
    let trimmed = raw.trim();
    let (digits, multiplier_ms) = if let Some(digits) = trimmed.strip_suffix("ms") {
        (digits, 1u64)
    } else if let Some(digits) = trimmed.strip_suffix('s') {
        (digits, 1_000u64)
    } else if let Some(digits) = trimmed.strip_suffix('m') {
        (digits, 60_000u64)
    } else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Invalid ping timeout '{raw}'."),
        )
        .with_hint(
            "Use a positive duration with a ms, s, or m suffix, for example 500ms, 5s, or 1m.",
        ));
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Invalid ping timeout '{raw}'."),
        )
        .with_hint(
            "Use a positive duration with a ms, s, or m suffix, for example 500ms, 5s, or 1m.",
        ));
    }
    let amount = digits.parse::<u64>().ok();
    let ms = amount
        .and_then(|value| value.checked_mul(multiplier_ms))
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("Ping timeout '{raw}' must be greater than zero."),
            )
            .with_hint(
                "Use a positive duration with a ms, s, or m suffix, for example 500ms, 5s, or 1m.",
            )
        })?;
    Ok(Duration::from_millis(ms))
}

fn build_ping_params(node: &str, timeout: Option<Duration>, network: Option<&str>) -> Value {
    let params = match timeout {
        // Omit timeout_ms when --timeout is not set so older daemons with
        // deny_unknown_fields continue to accept default pings.
        Some(duration) => json!({ "node": node, "timeout_ms": duration.as_millis() as u64 }),
        None => json!({ "node": node }),
    };
    for_network(params, network)
}

async fn send_ping_once(
    state_dir: &Path,
    params: Value,
    timeout: Option<Duration>,
) -> Result<PingView, ErrorObject> {
    match timeout {
        Some(duration) => {
            protocol::call_typed_once_with_timeout(
                state_dir,
                Method::Ping,
                params,
                duration.saturating_add(PING_IPC_GRACE),
            )
            .await
        }
        None => protocol::call_typed_once(state_dir, Method::Ping, params).await,
    }
}

fn ping_not_direct_error(node: &str, count: u32) -> ErrorObject {
    let plural = if count == 1 { "ping" } else { "pings" };
    ErrorObject::new(
        ErrorCode::Timeout,
        format!("No direct path to {node} after {count} {plural}."),
    )
    .with_hint(
        "Traffic is still relayed. Increase -c / --count to keep trying, or run `latchet doctor` to check why a direct path did not form.",
    )
}

#[allow(clippy::too_many_arguments)]
async fn run_ping_probes<F, Fut, S, SFut, W>(
    node: &str,
    count: u32,
    until_direct: bool,
    json: bool,
    mut probe: F,
    mut sleep_interval: S,
    shutdown: impl std::future::Future<Output = ()>,
    out: &mut W,
) -> Result<(), ErrorObject>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<PingView, ErrorObject>>,
    S: FnMut() -> SFut,
    SFut: std::future::Future<Output = ()>,
    W: std::io::Write,
{
    tokio::pin!(shutdown);
    let mut elapsed_samples = Vec::new();
    let mut reached_direct = false;
    let mut cancelled = false;
    for index in 0..count {
        let view = tokio::select! {
            _ = &mut shutdown => {
                cancelled = true;
                break;
            }
            result = probe() => result?,
        };
        if json {
            match serde_json::to_string(&view) {
                Ok(text) => {
                    let _ = writeln!(out, "{text}");
                }
                Err(error) => eprintln!("error: the answer could not be encoded: {error}"),
            }
        } else {
            let _ = writeln!(out, "{}", format_ping_line(&view));
        }
        let _ = out.flush();
        elapsed_samples.push(view.elapsed_ms);
        if until_direct && view.path.as_deref() == Some("direct") {
            reached_direct = true;
            break;
        }
        if index + 1 < count {
            tokio::select! {
                _ = &mut shutdown => {
                    cancelled = true;
                    break;
                }
                _ = sleep_interval() => {}
            }
        }
    }
    if !json {
        if let Some(summary) = format_ping_summary(&elapsed_samples) {
            let _ = writeln!(out, "{summary}");
            let _ = out.flush();
        }
    }
    if until_direct && !reached_direct && !cancelled {
        return Err(ping_not_direct_error(node, count));
    }
    Ok(())
}

async fn ping(
    state_dir: &Path,
    node: String,
    count: Option<u32>,
    until_direct: bool,
    timeout: Option<String>,
    network: Option<&str>,
    json: bool,
) -> Result<(), ErrorObject> {
    let count = resolve_ping_count(count, until_direct)?;
    let timeout = match timeout.as_deref() {
        Some(raw) => Some(parse_ping_timeout(raw)?),
        None => None,
    };
    let params = build_ping_params(&node, timeout, network);
    if count == 1 {
        let view = send_ping_once(state_dir, params, timeout).await?;
        print_ping(json, &view);
        if until_direct && view.path.as_deref() != Some("direct") {
            return Err(ping_not_direct_error(&node, 1));
        }
        return Ok(());
    }
    let mut stdout = std::io::stdout();
    run_ping_probes(
        &node,
        count,
        until_direct,
        json,
        || send_ping_once(state_dir, params.clone(), timeout),
        || tokio::time::sleep(PING_INTERVAL),
        sys::signal::shutdown(),
        &mut stdout,
    )
    .await
}

// --- events -----------------------------------------------------------------

async fn events(
    state_dir: &Path,
    follow: bool,
    count: Option<u32>,
    network: Option<&str>,
    json: bool,
) -> Result<(), ErrorObject> {
    let count = count.unwrap_or(EVENTS_DEFAULT).clamp(1, EVENTS_MAX);
    let mut labels = std::collections::HashMap::new();
    if !follow {
        let view: EventsView = protocol::call_typed_once(
            state_dir,
            Method::Events,
            network_report::for_network(json!({ "limit": count }), network),
        )
        .await?;
        if !json {
            refresh_network_labels(state_dir, &view.events, &mut labels).await;
        }
        print_events(json, &view, &labels);
        return Ok(());
    }
    let mut last = 0u64;
    let mut first = true;
    loop {
        let params = if first {
            json!({ "limit": count })
        } else {
            json!({ "after": last, "limit": EVENTS_MAX })
        };
        let view: EventsView = protocol::call_typed_once(
            state_dir,
            Method::Events,
            network_report::for_network(params, network),
        )
        .await?;
        last = view.last_seq;
        // A follow that finds nothing new must not repeat an empty notice; in
        // JSON mode it prints nothing at all until an event arrives.
        if !view.events.is_empty() || (first && !json) {
            if !json {
                refresh_network_labels(state_dir, &view.events, &mut labels).await;
            }
            print_events(json, &view, &labels);
        }
        first = false;
        tokio::select! {
            _ = sys::signal::shutdown() => return Ok(()),
            _ = tokio::time::sleep(FOLLOW_INTERVAL) => {}
        }
    }
}

/// Populates network id -> suffix labels when multi-network events contain an
/// id not yet seen.
async fn refresh_network_labels(
    state_dir: &Path,
    events: &[EventView],
    labels: &mut std::collections::HashMap<String, String>,
) {
    let missing = events.iter().any(|event| {
        event
            .network
            .as_deref()
            .is_some_and(|id| !labels.contains_key(id))
    });
    if !missing {
        return;
    }
    if let Ok(networks) = network_report::list(state_dir).await {
        for entry in networks {
            labels.insert(entry.network.id, entry.network.suffix);
        }
    }
}

// --- doctor -----------------------------------------------------------------

struct DoctorOutcome {
    report: doctor::Report,
    snapshot: DoctorSnapshot,
    events: Vec<EventView>,
}

/// Runs `future`, calling `on_slow` once if it is still pending after `delay`.
async fn run_with_slow_notice<T, F>(
    enabled: bool,
    delay: Duration,
    on_slow: impl FnOnce(),
    future: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    if !enabled {
        return future.await;
    }
    let mut future = std::pin::pin!(future);
    tokio::select! {
        biased;
        result = &mut future => result,
        () = tokio::time::sleep(delay) => {
            on_slow();
            future.await
        }
    }
}

async fn doctor(
    state_dir: &Path,
    join: Option<&str>,
    json: bool,
    targets: Vec<doctor::ConnectTarget>,
    report_path: Option<&Path>,
) -> Result<bool, ErrorObject> {
    let outcome = match run_with_slow_notice(
        !json && std::io::stderr().is_terminal(),
        DOCTOR_SLOW_NOTICE_DELAY,
        || eprintln!("Still checking. This can take up to a minute."),
        async {
            let mut outcome = Box::pin(collect_doctor(state_dir, join, targets)).await?;
            append_network_checks(state_dir, &mut outcome).await;
            append_proxy_checks(state_dir, &mut outcome).await;
            Ok::<_, ErrorObject>(outcome)
        },
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return Err(doctor_permission_hint(
                error,
                state_dir,
                sys::state_dir::system_state_dir().as_deref(),
                report_path,
            ));
        }
    };
    emit_doctor_output(json, report_path, &outcome)?;
    Ok(outcome.report.ok)
}

/// Adds a check per network of a device that is in several. The checks before
/// it are about the network joined first.
async fn append_network_checks(state_dir: &Path, outcome: &mut DoctorOutcome) {
    if outcome.report.mode != "daemon" {
        return;
    }
    let Ok(Asked::Several(answers)) =
        network_report::ask::<StatusView>(state_dir, Method::Status, None).await
    else {
        return;
    };
    for one in answers {
        outcome
            .report
            .checks
            .push(network_report::check(&one.network.suffix, &one.answer));
    }
    outcome.report.ok = outcome
        .report
        .checks
        .iter()
        .all(|check| check.verdict != Verdict::Fail);
}

/// Replaces the generic system-daemon permission hint with a stdout-redirected
/// `sudo` command when `doctor --report <path>` needs root, so the caller's own
/// shell creates the report file with the caller's ownership.
fn doctor_permission_hint(
    error: ErrorObject,
    state_dir: &Path,
    system_dir: Option<&Path>,
    report_path: Option<&Path>,
) -> ErrorObject {
    let Some(path) = report_path else {
        return error;
    };
    if error.code != ErrorCode::PermissionDenied || path == Path::new("-") {
        return error;
    }
    let is_system_dir =
        system_dir.is_some_and(|dir| dir == state_dir || sys::uninstall::same_file(state_dir, dir));
    if !is_system_dir {
        return error;
    }
    error.with_hint(sys::state_dir::system_doctor_report_permission_hint(path))
}

/// Adds the checks about the local proxy and other programs' proxies.
///
/// They read this machine's own settings, so they run in the doctor process and
/// not in the daemon, which may run as another user.
async fn append_proxy_checks(state_dir: &Path, outcome: &mut DoctorOutcome) {
    let view = if outcome.report.mode == "daemon" {
        protocol::call_typed_once::<LocalProxyView>(state_dir, Method::LocalProxy, json!({}))
            .await
            .unwrap_or_default()
    } else {
        LocalProxyView::default()
    };
    let own_tun = outcome
        .snapshot
        .status
        .tun
        .as_ref()
        .map(|tun| tun.device.clone());
    let listening = match (view.enabled, view.address.as_deref()) {
        (true, Some(address)) => Some(crate::local_proxy::probe(address).await),
        _ => None,
    };
    let detect_view = view.clone();
    let Ok(detected) = tokio::task::spawn_blocking(move || {
        crate::local_proxy::detect(&detect_view, own_tun.as_deref())
    })
    .await
    else {
        return;
    };
    outcome
        .report
        .checks
        .extend(crate::local_proxy::checks(&view, &detected, listening));
    outcome.report.ok = outcome
        .report
        .checks
        .iter()
        .all(|check| check.verdict != Verdict::Fail);
}

async fn collect_doctor(
    state_dir: &Path,
    join: Option<&str>,
    targets: Vec<doctor::ConnectTarget>,
) -> Result<DoctorOutcome, ErrorObject> {
    match protocol::Client::connect(state_dir).await {
        Ok(_) => {
            let snapshot: DoctorSnapshot =
                protocol::call_typed_once(state_dir, Method::Doctor, json!({})).await?;
            let events = protocol::call_typed_once::<EventsView>(
                state_dir,
                Method::Events,
                json!({"limit": doctor::MAX_DIAGNOSTIC_EVENTS}),
            )
            .await
            .map(|view| view.events)
            .unwrap_or_default();
            let token = if snapshot.status.control.is_registered()
                || sys::state_dir::has_registration(state_dir)
            {
                TokenState::NotNeeded
            } else if join.is_some()
                || matches!(
                    snapshot.status.control.state.as_str(),
                    "connecting" | "reconnecting"
                )
            {
                TokenState::Unverified
            } else {
                TokenState::Missing
            };
            let prober = doctor::DaemonProber::new(state_dir);
            let report = Box::pin(doctor::report(
                Inputs {
                    mode: String::from("daemon"),
                    snapshot: snapshot.clone(),
                    token,
                    targets,
                },
                &prober,
            ))
            .await;
            return Ok(DoctorOutcome {
                report,
                snapshot,
                events,
            });
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => return Err(error),
        Err(_) => {
            if let Some(sdk) = latchet_core::state::active_sdk_process(state_dir) {
                return Err(protocol::sdk_process_running_error(
                    state_dir,
                    &sdk,
                    protocol::SdkCliAction::Doctor,
                ));
            }
            // An installed node whose daemon is stopped, or a node that was
            // removed, must report that instead of quietly spinning up a
            // throwaway node.
            let system_dir = sys::state_dir::system_state_dir();
            if join.is_none()
                && (sys::state_dir::removal_reason(state_dir).is_some()
                    || (system_dir.as_deref() == Some(state_dir)
                        && (sys::state_dir::has_saved_state(state_dir)
                            || sys::state_dir::system_service_installed()))
                    // Without the first network there is no node to try with.
                    || (!state_dir.join(naming::STATE_FILE).exists()
                        && state_dir.join(naming::NETWORKS_FILE).exists()))
            {
                return Err(protocol::not_running_error(
                    state_dir,
                    system_dir.as_deref(),
                ));
            }
        }
    }
    Box::pin(standalone_doctor(state_dir, join, targets)).await
}

async fn standalone_failure_outcome(
    state_dir: &Path,
    error: &ErrorObject,
    token: TokenState,
    targets: Vec<doctor::ConnectTarget>,
    temporary_node: bool,
) -> DoctorOutcome {
    let snapshot = failure_snapshot(state_dir, error);
    let report = Box::pin(doctor::report(
        Inputs {
            mode: String::from("standalone"),
            snapshot: snapshot.clone(),
            token,
            targets,
        },
        &NoProber,
    ))
    .await
    .with_standalone_context(temporary_node);
    DoctorOutcome {
        report,
        snapshot,
        events: Vec::new(),
    }
}

async fn standalone_doctor(
    state_dir: &Path,
    join: Option<&str>,
    targets: Vec<doctor::ConnectTarget>,
) -> Result<DoctorOutcome, ErrorObject> {
    let directory = StateLocation::directory(state_dir.to_path_buf());
    let saved = match state::load(&directory) {
        Ok(saved) => saved,
        Err(error) => {
            let token = if join.is_some() {
                TokenState::Unverified
            } else {
                TokenState::Rejected {
                    code: error.code.as_str().to_owned(),
                    message: error.message.clone(),
                }
            };
            return Ok(standalone_failure_outcome(state_dir, &error, token, targets, false).await);
        }
    };
    let temporary_node = saved.is_none();
    let token = match join {
        Some(text) => match JoinCredential::parse(text) {
            Ok(JoinCredential::Token(token)) => Some(*token),
            // A short key is only resolved when it is needed; a registered node
            // reconnects from its state and never fetches the document.
            Ok(JoinCredential::Short(_)) if saved.is_some() => None,
            Ok(JoinCredential::Short(key)) => {
                let proxy = latchet_core::proxy::ProxySettings::from_environment(None, None)
                    .ok()
                    .flatten();
                match latchet_core::discovery::resolve(&key, proxy.as_ref()).await {
                    Ok(token) => Some(token),
                    Err(error) => {
                        let token = TokenState::Rejected {
                            code: error.code.as_str().to_owned(),
                            message: error.message.clone(),
                        };
                        return Ok(standalone_failure_outcome(
                            state_dir,
                            &error,
                            token,
                            targets,
                            temporary_node,
                        )
                        .await);
                    }
                }
            }
            Err(_) => {
                let error = ErrorObject::from_code(ErrorCode::InvalidJoinToken);
                return Ok(standalone_failure_outcome(
                    state_dir,
                    &error,
                    TokenState::Invalid,
                    targets,
                    temporary_node,
                )
                .await);
            }
        },
        None => None,
    };
    let mut token_state = if saved.is_some() {
        TokenState::NotNeeded
    } else if token.is_some() {
        TokenState::Valid
    } else {
        TokenState::Missing
    };
    let endpoint = match (&saved, &token) {
        (Some(saved), _) => Some(saved.control.clone()),
        (None, Some(token)) => Some(format!(
            "{}:{}",
            token.endpoint().host(),
            token.endpoint().port()
        )),
        (None, None) => None,
    };
    let Some(endpoint) = endpoint else {
        let error = ErrorObject::from_code(ErrorCode::JoinSecretRequired);
        return Ok(standalone_failure_outcome(
            state_dir,
            &error,
            token_state,
            targets,
            temporary_node,
        )
        .await);
    };
    if !control_reachable(&endpoint).await {
        let error = ErrorObject::new(
            ErrorCode::ControlUnavailable,
            format!("The control plane at {endpoint} did not accept a TCP connection."),
        );
        if token_state == TokenState::Valid {
            token_state = TokenState::Unverified;
        }
        return Ok(standalone_failure_outcome(
            state_dir,
            &error,
            token_state,
            targets,
            temporary_node,
        )
        .await);
    }
    let location = if saved.is_some() {
        directory
    } else {
        let Some(token) = token.clone() else {
            let error = ErrorObject::from_code(ErrorCode::JoinSecretRequired);
            return Ok(standalone_failure_outcome(
                state_dir,
                &error,
                TokenState::Missing,
                targets,
                temporary_node,
            )
            .await);
        };
        let _ = token;
        StateLocation::memory()
    };
    let mut config = NodeConfig::new(location).with_daemon(true);
    if saved.is_none() {
        if let Some(token) = &token {
            config = config.with_token(token.clone());
        }
    }
    let started = Box::pin(tokio::time::timeout(
        DOCTOR_NODE_TIMEOUT,
        Node::start(config),
    ))
    .await;
    let node = match started {
        Ok(Ok(node)) => node,
        Ok(Err(error)) => {
            token_state = classify_start_failure(token_state, token.is_some(), &error);
            return Ok(standalone_failure_outcome(
                state_dir,
                &error,
                token_state,
                targets,
                temporary_node,
            )
            .await);
        }
        Err(_) => {
            let error = ErrorObject::new(
                ErrorCode::Timeout,
                format!(
                    "The node did not register within {} seconds.",
                    DOCTOR_NODE_TIMEOUT.as_secs()
                ),
            );
            let token_state = if token.is_some() {
                TokenState::Unverified
            } else {
                token_state.clone()
            };
            return Ok(standalone_failure_outcome(
                state_dir,
                &error,
                token_state,
                targets,
                temporary_node,
            )
            .await);
        }
    };
    let (report, snapshot) = Box::pin(doctor::node_report_with_snapshot(
        &node,
        "standalone",
        state_dir,
        token_state,
        targets,
    ))
    .await;
    let report = report.with_standalone_context(temporary_node);
    let _ = node.shutdown().await;
    Ok(DoctorOutcome {
        report,
        snapshot,
        events: Vec::new(),
    })
}

fn emit_doctor_output(
    json: bool,
    report_path: Option<&Path>,
    outcome: &DoctorOutcome,
) -> Result<(), ErrorObject> {
    let mut stdout = std::io::stdout().lock();
    emit_doctor_output_to_with_style(json, report_path, outcome, &mut stdout, Style::stdout())
}

#[cfg(test)]
fn emit_doctor_output_to(
    json: bool,
    report_path: Option<&Path>,
    outcome: &DoctorOutcome,
    out: &mut impl std::io::Write,
) -> Result<(), ErrorObject> {
    emit_doctor_output_to_with_style(json, report_path, outcome, out, Style::plain())
}

fn emit_doctor_output_to_with_style(
    json: bool,
    report_path: Option<&Path>,
    outcome: &DoctorOutcome,
    out: &mut impl std::io::Write,
    style: Style,
) -> Result<(), ErrorObject> {
    let Some(path) = report_path else {
        write_report_with_style(json, &outcome.report, out, style);
        return Ok(());
    };
    let diagnostic =
        DiagnosticReport::from_doctor(&outcome.report, &outcome.snapshot, &outcome.events);
    let rendered = diagnostic.render_json().map_err(|error| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("The diagnostic report could not be formatted: {error}."),
        )
    })?;
    if path == Path::new("-") {
        let _ = write!(out, "{rendered}");
        return Ok(());
    }
    if !json {
        // Print the human summary before touching the filesystem so a failed
        // report write does not hide the diagnostic checks.
        write_report_with_style(false, &outcome.report, out, style);
        let _ = out.flush();
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "Could not create directory {} for the diagnostic report: {error}.",
                        parent.display()
                    ),
                )
            })?;
        }
    }
    sys::private_file::write_private(path, rendered.as_bytes()).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "Could not write diagnostic report to {}: {error}.",
                path.display()
            ),
        )
    })?;
    if json {
        let written: DiagnosticReport = serde_json::from_str(&rendered).unwrap_or(diagnostic);
        write_json(
            out,
            &json!({
                "ok": outcome.report.ok,
                "report_path": path.display().to_string(),
                "bytes": rendered.len(),
                "report": written,
            }),
        );
    } else {
        let _ = writeln!(
            out,
            "{}saved to {}",
            style.pad_left("report", 9, Style::dim),
            path.display()
        );
    }
    Ok(())
}

fn classify_start_failure(state: TokenState, used_token: bool, error: &ErrorObject) -> TokenState {
    if !used_token {
        return state;
    }
    match error.code {
        ErrorCode::JoinSecretRequired
        | ErrorCode::JoinSecretInvalid
        | ErrorCode::JoinSecretExpired
        | ErrorCode::JoinSecretRevoked
        | ErrorCode::JoinSecretExhausted
        | ErrorCode::NodeExpired
        | ErrorCode::NodeRemoved
        | ErrorCode::NodeLimit => TokenState::Rejected {
            code: error.code.as_str().to_owned(),
            message: error.message.clone(),
        },
        _ => TokenState::Unverified,
    }
}

/// Whether the control endpoint can be reached, through the configured proxy
/// when one applies.
///
/// A host that may only leave through an HTTP CONNECT or SOCKS5 proxy cannot be
/// checked with a direct dial: it would always fail and hide the proxy diagnosis
/// that the doctor performs afterwards.
async fn control_reachable(endpoint: &str) -> bool {
    control_reachable_within(endpoint, DOCTOR_TCP_TIMEOUT).await
}

async fn control_reachable_within(endpoint: &str, limit: Duration) -> bool {
    let Some((host, port)) = split_endpoint(endpoint) else {
        return false;
    };
    let Ok(target) = latchet_core::proxy::TargetAddr::new(host, port) else {
        return false;
    };
    let proxy = latchet_core::proxy::ProxySettings::from_environment(None, None)
        .ok()
        .flatten();
    match proxy {
        Some(proxy) if proxy.uses_proxy_for(&target) => matches!(
            tokio::time::timeout(limit, proxy.connect(&target, limit)).await,
            Ok(Ok(_))
        ),
        _ => matches!(
            tokio::time::timeout(limit, latchet_core::egress::connect_tcp(endpoint)).await,
            Ok(Ok(_))
        ),
    }
}

/// Splits a control endpoint into a host and a port, accepting IPv4, IPv6 in
/// brackets and names.
fn split_endpoint(endpoint: &str) -> Option<(String, u16)> {
    if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        Some((host.to_owned(), tail.strip_prefix(':')?.parse().ok()?))
    } else {
        let (host, port) = endpoint.rsplit_once(':')?;
        Some((host.to_owned(), port.parse().ok()?))
    }
}

fn failure_snapshot(state_dir: &Path, error: &ErrorObject) -> DoctorSnapshot {
    DoctorSnapshot {
        status: StatusView {
            replicas: Default::default(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: Some(naming::BUILD_COMMIT.to_owned()),
            node: String::new(),
            name: None,
            ip6: None,
            network: None,
            control: ControlView {
                state: String::from("failed"),
                attempt: None,
                delay_ms: None,
                code: Some(error.code.as_str().to_owned()),
                error: Some(error.clone()),
            },
            control_kx: None,
            notice: None,
            update_available: None,
            ready: false,
            map_version: 0,
            netmap_rejected: None,
            router: false,
            routes_waiting: Vec::new(),
            peers: 0,
            shared_peers: 0,
            published: 0,
            all_tcp: false,
            state_dir: state_dir.display().to_string(),
            socket: String::new(),
            started_unix: 0,
            tun: None,
            access: Default::default(),
            saved: Default::default(),
            settings: None,
            peer_relay: None,
            exit_node: None,
            inactive: Vec::new(),
            removed: Vec::new(),
        },
        self_node: None,
        relays: Vec::new(),
        peers: Vec::new(),
        expose: Vec::new(),
        forward: Vec::new(),
        proxy: None,
        routes: Vec::new(),
        router: false,
        routes_in: Vec::new(),
        icmp_support: None,
        tun_check: None,
        names: Vec::new(),
        bypass_mark: None,
        bypass_interface: None,
        outbound_proxy: None,
        outbound_proxy_has_auth: false,
        outbound_no_proxy: None,
        control_endpoint: None,
        server_key: None,
    }
}

/// A prober for checks that never get to dial anything.
struct NoProber;

impl doctor::Prober for NoProber {
    fn dial(&self, _node: &str, _port: u16, _proto: &str) -> doctor::ProberFuture {
        Box::pin(async move { Err(ErrorObject::from_code(ErrorCode::NotRunning)) })
    }
}

fn parse_connect_target(value: &str) -> Result<doctor::ConnectTarget, ErrorObject> {
    let (explicit_proto, rest) = match value.strip_prefix("tcp:") {
        Some(tail) if tail.contains(':') => (Some("tcp"), tail),
        _ => match value.strip_prefix("udp:") {
            Some(tail) if tail.contains(':') => (Some("udp"), tail),
            _ => {
                if let Some(head) = value.strip_suffix("/tcp") {
                    (Some("tcp"), head)
                } else if let Some(head) = value.strip_suffix("/udp") {
                    (Some("udp"), head)
                } else {
                    (None, value)
                }
            }
        },
    };
    let (node, port) = parse_target(rest)?;
    Ok(match explicit_proto {
        Some(proto) => doctor::ConnectTarget::with_proto(node, port, proto),
        None => doctor::ConnectTarget::auto(node, port),
    })
}

fn parse_connects(values: &[String]) -> Result<Vec<doctor::ConnectTarget>, ErrorObject> {
    values
        .iter()
        .map(|value| parse_connect_target(value))
        .collect::<Result<Vec<_>, _>>()
}

/// What one `latchet forward` invocation asks the daemon to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardPlan {
    /// Several loopback ports that reach ports of one member of the network.
    Many {
        /// Member to reach.
        node: String,
        /// Local port and the port it reaches on the member, in order.
        pairs: Vec<(u16, u16)>,
        /// Forward UDP datagrams instead of TCP connections.
        udp: bool,
    },
    /// A loopback TCP port that reaches a member of the network.
    Tcp {
        /// Local loopback port to listen on.
        local_port: u16,
        /// Member to reach.
        node: String,
        /// Port on the member.
        port: u16,
    },
    /// A loopback UDP port that reaches a member of the network.
    Udp {
        /// Local loopback port to listen on.
        local_port: u16,
        /// Member to reach.
        node: String,
        /// Port on the member.
        port: u16,
    },
    /// A loopback TCP port that reaches an off-network target through a router.
    Via {
        /// Local loopback port to listen on.
        local_port: u16,
        /// Router node.
        node: String,
        /// Off-network target.
        host: String,
        /// Port on the target.
        port: u16,
    },
    /// A local Unix stream socket that reaches a member of the network.
    Unix {
        /// Path of the socket to create.
        path: PathBuf,
        /// Member to reach.
        node: String,
        /// Port on the member.
        port: u16,
    },
}

/// Reads the two positional forms of `latchet forward`.
///
/// The loopback form is `LOCAL_PORT NODE:PORT`. The Unix form is
/// `--unix PATH NODE:PORT`, which has only one positional; the combinations
/// that cannot mean one forward are refused with a hint instead of being
/// guessed at.
fn forward_plan(
    first: &str,
    second: Option<&str>,
    unix: Option<&Path>,
    via: Option<&str>,
    udp: bool,
) -> Result<ForwardPlan, ErrorObject> {
    if udp && (unix.is_some() || via.is_some()) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--udp cannot be combined with --unix or --via.",
        )
        .with_hint("Use latchet forward add LOCAL_PORT NODE:PORT --udp, or drop --udp."));
    }
    if unix.is_none() && is_port_list(first) {
        if via.is_some() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A list of ports cannot be combined with --via.",
            )
            .with_hint("Forward the ports one command at a time to use --via."));
        }
        return forward_many_plan(first, second, udp);
    }
    match unix {
        Some(path) => {
            if let Some(extra) = second {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "A Unix forward takes one target, but \"{first}\" and \"{extra}\" were both given."
                    ),
                )
                .with_hint("Write it as: latchet forward add --unix PATH NODE:PORT."));
            }
            if via.is_some() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "--unix forwards into the network and cannot be combined with --via, which reaches a target outside the network through a router.",
                )
                .with_hint("Drop --via, or forward a loopback TCP port instead."));
            }
            let (node, port) = parse_target(first)?;
            Ok(ForwardPlan::Unix {
                path: path.to_path_buf(),
                node,
                port,
            })
        }
        None => {
            let Some(target) = second else {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "The forward target is missing.",
                )
                .with_hint(
                    "Write it as latchet forward add LOCAL_PORT NODE:PORT, or latchet forward add --unix PATH NODE:PORT.",
                ));
            };
            let local_port: u16 = first.parse().map_err(|_| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("\"{first}\" is not a local port number."),
                )
                .with_hint(
                    "Write the local port first, as in: latchet forward add 15432 NODE:PORT.",
                )
            })?;
            if local_port == 0 {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Port 0 is not a valid local port.",
                )
                .with_hint("Pick a free port above 1024."));
            }
            let (host, port) = parse_target(target)?;
            match via {
                Some(router) => Ok(ForwardPlan::Via {
                    local_port,
                    node: router.to_owned(),
                    host,
                    port,
                }),
                None if udp => Ok(ForwardPlan::Udp {
                    local_port,
                    node: host,
                    port,
                }),
                None => Ok(ForwardPlan::Tcp {
                    local_port,
                    node: host,
                    port,
                }),
            }
        }
    }
}

/// Whether a port argument is a list or a range rather than one port.
///
/// A plain number keeps the single-port path, so its behavior does not change.
fn is_port_list(text: &str) -> bool {
    text.contains(',') || text.contains('-')
}

/// Whether the ports argument of `latchet expose` means every TCP port.
fn is_all(ports: &str) -> bool {
    ports == "all" || ports == "*"
}

/// Catches `latchet expose add *` without quotes: the shell replaced the star
/// with the names of the files in the current directory.
fn refuse_file_names(ports: &str, extra: &[String]) -> Result<(), ErrorObject> {
    let looks_like_ports = ports
        .chars()
        .all(|c| c.is_ascii_digit() || c == ',' || c == '-');
    if extra.is_empty() && (is_all(ports) || looks_like_ports) {
        return Ok(());
    }
    let message = if extra.is_empty() {
        format!("\"{ports}\" is not a port number.")
    } else {
        String::from("Too many arguments; a * without quotes becomes a list of file names.")
    };
    Err(
        ErrorObject::new(ErrorCode::InvalidArgument, message).with_hint(
            "Write ports as 47984, 47984,47989 or 47998-48000, or the word all for every TCP port.",
        ),
    )
}

/// `all` is TCP only and always means the same port of 127.0.0.1.
fn all_takes_no_options(udp: bool, others: bool) -> Result<(), ErrorObject> {
    if udp {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "all covers TCP ports only: without a connection there is no way to tell whether a UDP port has a service.",
        )
        .with_hint("Name the UDP ports, for example latchet expose add 9000 --udp."));
    }
    if others {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "all takes no other options: every port goes to the same port of 127.0.0.1.",
        )
        .with_hint("Publish a port that needs another target or a header on its own; it takes precedence over all."));
    }
    Ok(())
}

/// Reads `47984`, `47984,47989`, `47998-48000` and mixes of them.
///
/// The result keeps the order written. A range must ascend, no port may repeat
/// and at most 64 ports are accepted, so the daemon never has to allocate
/// what a hostile argument claims.
pub(crate) fn parse_port_list(text: &str) -> Result<Vec<u16>, ErrorObject> {
    use crate::daemon::protocol::{check_port_list, MAX_PORTS_PER_COMMAND};
    let not_a_port = |piece: &str| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("\"{piece}\" is not a port number."),
        )
        .with_hint("Write ports as 47984, 47984,47989 or 47998-48000.")
    };
    let parse_one = |piece: &str| piece.parse::<u16>().map_err(|_| not_a_port(piece));
    let mut ports = Vec::new();
    for piece in text.split(',') {
        match piece.split_once('-') {
            None => ports.push(parse_one(piece)?),
            Some((low, high)) => {
                let (low, high) = (parse_one(low)?, parse_one(high)?);
                if low > high {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!("The range {low}-{high} runs downwards."),
                    )
                    .with_hint(format!("Write the smaller port first: {high}-{low}.")));
                }
                if ports.len() + usize::from(high - low) + 1 > MAX_PORTS_PER_COMMAND {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "More than {MAX_PORTS_PER_COMMAND} ports were given, and one command takes at most that many."
                        ),
                    )
                    .with_hint("Split the ports over several commands."));
                }
                ports.extend(low..=high);
            }
        }
    }
    check_port_list(&ports)?;
    Ok(ports)
}

/// The daemon request for `latchet expose` with a list or range of ports.
fn expose_many_params(
    ports: &[u16],
    as_port: Option<u16>,
    target: Option<&str>,
    udp: bool,
    proxy_protocol: bool,
) -> Result<Value, ErrorObject> {
    if as_port.is_some() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "--as renames one port, but several ports were given.",
        )
        .with_hint(
            "Publish the ports under their own numbers, or run one command per port to rename it.",
        ));
    }
    if let Some(target) = target {
        if target.is_empty() || target.contains(':') {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("With several ports --target is a host only, but \"{target}\" is not."),
            )
            .with_hint("Write --target HOST: every port goes to the same port of that host."));
        }
    }
    let mut params = json!({
        "ports": ports,
        "host": target,
        "proto": if udp { "udp" } else { "tcp" },
    });
    if proxy_protocol {
        params["proxy_protocol"] = json!(true);
    }
    Ok(params)
}

/// Reads the forward of a list or range: `PORTS NODE` or `PORTS NODE:PORTS`.
fn forward_many_plan(
    first: &str,
    second: Option<&str>,
    udp: bool,
) -> Result<ForwardPlan, ErrorObject> {
    let locals = parse_port_list(first)?;
    let Some(target) = second else {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The forward target is missing.",
        )
        .with_hint("Write it as latchet forward add 47984,47989 NODE or latchet forward add 57984,57989 NODE:47984,47989."));
    };
    let (node, remotes) = match target.rsplit_once(':') {
        Some((node, ports)) => (node, parse_port_list(ports)?),
        None => (target, locals.clone()),
    };
    if node.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("\"{target}\" does not name a node."),
        )
        .with_hint("Write the target as NODE or NODE:PORTS, for example gamepc:47984,47989."));
    }
    if remotes.len() != locals.len() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "{} local ports were given but {} ports on {node}; they are matched in order, so the counts must be equal.",
                locals.len(),
                remotes.len()
            ),
        )
        .with_hint("Give the same number of ports on both sides, or write only NODE to use the same ports."));
    }
    Ok(ForwardPlan::Many {
        node: node.to_owned(),
        pairs: locals.into_iter().zip(remotes).collect(),
        udp,
    })
}

/// The absolute form of a Unix socket path, as the daemon must receive it.
///
/// The daemon may run in another working directory, so a relative path is
/// resolved here, where the user typed it. The path travels in JSON, which is
/// UTF-8 text, so a path that is not valid UTF-8 is refused instead of being
/// mangled.
fn absolute_forward_path(path: &Path) -> Result<String, ErrorObject> {
    if !sys::local_forward::unix_forward_available() {
        return Err(unsupported_unix_forward());
    }
    let absolute = std::path::absolute(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The Unix socket path could not be resolved: {error}."),
        )
        .with_hint("Pass an absolute path, for example --unix /run/latchet/db.sock.")
    })?;
    absolute.to_str().map(str::to_owned).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The Unix socket path is not valid UTF-8.",
        )
        .with_hint("Use a path that is plain UTF-8 text.")
    })
}

/// True when the daemon said it created a socket in a temporary directory and
/// there is none: a service with a private /tmp made it where nobody sees it.
fn socket_is_hidden(path: &Path) -> bool {
    (path.starts_with("/tmp") || path.starts_with("/var/tmp"))
        && std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn hidden_socket_error(path: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("The Latchet service has a private /tmp, so no other program would see {path}. No forward was added."),
    )
    .with_hint("Use a directory outside /tmp: /run/latchet/ with the system service.")
}

fn unsupported_unix_forward() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Unsupported,
        "Forwarding a local Unix stream socket is not available on this platform.",
    )
    .with_hint("Forward a loopback TCP port instead: latchet forward add LOCAL_PORT NODE:PORT.")
}

fn parse_target(text: &str) -> Result<(String, u16), ErrorObject> {
    let (node, port) = text.rsplit_once(':').ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{text} is not NODE:PORT."),
        )
        .with_hint("Write the target as db:5432.")
    })?;
    let port: u16 = port.parse().map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{text} does not end in a port number."),
        )
        .with_hint("Write the target as db:5432.")
    })?;
    if node.is_empty() || port == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("{text} is not NODE:PORT."),
        )
        .with_hint("Write the target as db:5432."));
    }
    Ok((node.to_owned(), port))
}

// --- human output -----------------------------------------------------------

/// The settings as one line, by the names `latchet set` takes.
fn settings_text(settings: &crate::daemon::settings::SettingsView) -> String {
    let on_off = |on: bool| if on { "on" } else { "off" };
    let local_proxy = settings.local_proxy.as_deref().unwrap_or("off");
    let exit_node_owned;
    let exit_node = match settings.exit_node_mode.as_deref() {
        Some("pinned") => {
            exit_node_owned = match settings.exit_node_peer.as_deref() {
                Some(peer) => format!("pinned ({peer})"),
                None => String::from("pinned"),
            };
            exit_node_owned.as_str()
        }
        Some("auto") => "auto",
        Some("off") => "off",
        _ => on_off(settings.exit_node),
    };
    [
        ("router", on_off(settings.router)),
        ("tun", on_off(settings.tun)),
        ("exit-node", exit_node),
        ("gateway", on_off(settings.gateway)),
        ("local-proxy", local_proxy),
        ("relay", on_off(settings.relay)),
    ]
    .iter()
    .map(|(name, value)| {
        if settings.declared.iter().any(|declared| declared == name) {
            format!("{name} {value} (start option)")
        } else {
            format!("{name} {value}")
        }
    })
    .collect::<Vec<_>>()
    .join(", ")
}

/// `latchet set NAME VALUE`: saves the setting and, when the node has to start
/// again for it, waits until it runs and says whether the change took.
async fn set_command(
    state_dir: &Path,
    name: &str,
    value: &str,
    network: Option<&str>,
    json: bool,
) -> Result<ExitCode, ErrorObject> {
    let started = Instant::now();
    let reply: Value = loop {
        let params = for_network(json!({ "name": name, "value": value }), network);
        match protocol::call_typed_once(state_dir, Method::Set, params).await {
            Ok(reply) => break reply,
            Err(error) if error.code == ErrorCode::NotRunning && network.is_none() => {
                if let Some(sdk) = latchet_core::state::active_sdk_process(state_dir) {
                    let action = protocol::SdkCliAction::Inspect;
                    return Err(protocol::sdk_process_running_error(state_dir, &sdk, action));
                }
                require_stopped_system_write(state_dir)?;
                // Like a service that is enabled without being started: the
                // setting is saved and the node uses it when it starts.
                if !daemon_holds(state_dir) {
                    return set_saved(state_dir, name, value, json);
                }
                // One that starts answers in a moment, one that stops goes.
                if started.elapsed() > DAEMON_EXIT_WAIT {
                    return Err(starting_or_stopping());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Err(error) => return Err(error),
        }
    };
    if reply["restart"] == json!(true) {
        // The daemon answers, then stops this run of the node and starts the
        // next one; the settings call succeeds once the next one runs.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = Instant::now();
        loop {
            match protocol::call_typed_once::<crate::daemon::settings::SettingsView>(
                state_dir,
                Method::Settings,
                json!({}),
            )
            .await
            {
                Ok(settings) => {
                    if let Some(error) = settings.error {
                        return Err(error);
                    }
                    break;
                }
                Err(_) if started.elapsed() < Duration::from_secs(60) => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => {
                    return Err(ErrorObject::new(
                        error.code,
                        "The node did not come back within 60 seconds after the change.",
                    )
                    .with_hint("Read the daemon log, then run latchet status."))
                }
            }
        }
    }
    let settings: crate::daemon::settings::SettingsView =
        protocol::call_typed_once(state_dir, Method::Settings, json!({})).await?;
    let mut proxy_note: Option<String> = None;
    if name == "local-proxy" {
        if settings.local_proxy.is_some() {
            if let Ok(view) = protocol::call_typed_once::<LocalProxyView>(
                state_dir,
                Method::LocalProxy,
                json!({}),
            )
            .await
            {
                let pac_url = view
                    .endpoints
                    .get("pac")
                    .cloned()
                    .or_else(|| {
                        view.address
                            .as_deref()
                            .map(|addr| format!("http://{addr}/latchet/proxy.pac"))
                    })
                    .unwrap_or_else(|| String::from("http://127.0.0.1:7378/latchet/proxy.pac"));
                if let Some(outcome) = view.system_proxy {
                    proxy_note = Some(outcome.summary_line(&pac_url));
                }
            }
        } else if let Some(cmd) = crate::sys::system_proxy::pending_manual_restore(state_dir) {
            proxy_note = Some(format!(
                "Local proxy stopped, but the previous system proxy could not be restored automatically; backup preserved. Run: {cmd}"
            ));
        } else {
            proxy_note = Some(String::from(
                "Local proxy stopped; any system proxy setting Latchet configured was restored.",
            ));
        }
    }
    if json {
        print_json(&settings);
    } else {
        println!("settings {}", settings_text(&settings));
        if name == "router" && settings.router {
            println!("This node may forward traffic now. Nothing is forwarded until an administrator adds a route through it.");
        }
        if settings.exit_node && matches!(name, "exit-node" | "tun") {
            let status: StatusView =
                protocol::call_typed_once(state_dir, Method::Status, json!({})).await?;
            if let Some(line) = status
                .exit_node
                .as_ref()
                .and_then(|exit| exit.status_line())
            {
                println!("exit     {line}");
            }
            if let Some(line) = status.exit_node.and_then(|exit| exit.names_line()) {
                println!("names    {line}");
            }
        }
        if let Some(note) = proxy_note {
            println!("{note}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

const DAEMON_EXIT_WAIT: Duration = Duration::from_secs(30);

/// Whether a daemon has the state directory now, see [wait_for_daemon_exit].
fn daemon_holds(state_dir: &Path) -> bool {
    let lock = std::fs::File::open(state_dir.join(latchet_core::state::SDK_LOCK_FILE));
    lock.is_ok_and(|lock| matches!(lock.try_lock(), Err(std::fs::TryLockError::WouldBlock)))
}

/// Waits until the daemon's process has released the state directory: it
/// answers before it has removed its device, routes and names. A daemon holds a
/// shared lock on the directory for its whole life; where this account cannot
/// open that file there is nothing to wait on.
async fn wait_for_daemon_exit(state_dir: &Path) -> bool {
    let Ok(lock) = std::fs::File::open(state_dir.join(latchet_core::state::SDK_LOCK_FILE)) else {
        return true;
    };
    let started = Instant::now();
    while matches!(lock.try_lock(), Err(std::fs::TryLockError::WouldBlock)) {
        if started.elapsed() > DAEMON_EXIT_WAIT {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// Reads saved control server endpoints (`(network_id, control_endpoint)`) from
/// `state_dir` and any joined further networks under `networks/`.
fn saved_control_servers(state_dir: &Path) -> Vec<(String, String)> {
    let mut servers = Vec::new();
    let mut read_dir = |dir: &Path| {
        let location = StateLocation::directory(dir.to_path_buf());
        if let Ok(Some(saved)) = state::load(&location) {
            if !saved.control.is_empty() {
                servers.push((saved.network.id.to_string(), saved.control));
            }
        }
    };
    read_dir(state_dir);
    if let Ok(joined) = latchet_tun::joined::Joined::load(state_dir) {
        for further in joined.networks {
            read_dir(&further.path(state_dir));
        }
    }
    servers
}

fn unanswered_servers(
    state_dir: &Path,
    networks: &[crate::daemon::view::NetworkStateView],
) -> Vec<String> {
    let saved = saved_control_servers(state_dir);
    let mut servers: Vec<String> = networks
        .iter()
        .filter(|net| !net.running)
        .filter_map(|net| {
            saved
                .iter()
                .find(|(id, _)| id == &net.network.id)
                .map(|(_, server)| server.clone())
        })
        .collect();
    if servers.is_empty() {
        servers = saved.into_iter().map(|(_, server)| server).collect();
    }
    let mut seen = std::collections::HashSet::new();
    servers.retain(|server| seen.insert(server.clone()));
    servers
}

fn still_connecting_timeout_error(
    scope: sys::state_dir::InstalledScope,
    state_dir: &Path,
    networks: &[crate::daemon::view::NetworkStateView],
) -> ErrorObject {
    let label = service_label(scope);
    let servers = unanswered_servers(state_dir, networks);
    let (message, hint) = match servers.as_slice() {
        [] => (
            format!("The {label} is running and still connecting, but the server does not answer."),
            "It connects on its own as soon as the server answers. Run `latchet status` to check.",
        ),
        [server] => (
            format!(
                "The {label} is running and still connecting, but the server at {server} does not answer."
            ),
            "It connects on its own as soon as the server answers. Run `latchet status` to check.",
        ),
        many => (
            format!(
                "The {label} is running and still connecting, but these servers do not answer: {}.",
                many.join(", ")
            ),
            "It connects on its own as soon as a server answers. Run `latchet status` to check.",
        ),
    };
    ErrorObject::new(ErrorCode::Timeout, message).with_hint(hint)
}

fn status_terminal_error(
    scope: sys::state_dir::InstalledScope,
    state_dir: &Path,
    status: &StatusView,
) -> Option<ErrorObject> {
    match status.control.state.as_str() {
        "failed" => Some(status.control.error.clone().unwrap_or_else(|| {
            ErrorObject::new(
                ErrorCode::ControlUnavailable,
                format!(
                    "The {} at {} failed to start.",
                    service_label(scope),
                    state_dir.display()
                ),
            )
            .with_hint(sys::service::service_logs_hint(scope))
        })),
        "waiting" => Some(
            ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "The {} at {} started, but it is waiting for a join key.",
                    service_label(scope),
                    state_dir.display()
                ),
            )
            .with_hint(sys::state_dir::rejoin_hint(Some(scope), state_dir)),
        ),
        "stopped" => Some(
            ErrorObject::new(
                ErrorCode::NotRunning,
                format!(
                    "The {} at {} stopped before the node became ready.",
                    service_label(scope),
                    state_dir.display()
                ),
            )
            .with_hint(sys::service::service_logs_hint(scope)),
        ),
        _ => None,
    }
}

fn is_connected_status(status: &StatusView) -> bool {
    matches!(
        status.control.state.as_str(),
        "registered" | "reconnecting" | "paused"
    ) && !status.node.is_empty()
}

/// Waits until the newly started daemon has at least one connected network (not
/// just an open socket while `Node::start` is still running and could still
/// fail and exit).
async fn wait_for_daemon_started(
    scope: sys::state_dir::InstalledScope,
    state_dir: &Path,
    timeout: Duration,
) -> Result<StatusView, ErrorObject> {
    wait_for_daemon_started_with(
        scope,
        state_dir,
        timeout,
        Duration::from_millis(100),
        Duration::from_millis(500),
        |dir| {
            let dir = dir.to_path_buf();
            async move { network_report::list(&dir).await }
        },
        |dir, network| {
            let dir = dir.to_path_buf();
            async move {
                let params = network_report::for_network(json!({}), network.as_deref());
                protocol::call_typed_once::<StatusView>(&dir, Method::Status, params).await
            }
        },
        sys::state_dir::removal_reason,
        move || tokio::task::spawn_blocking(move || sys::service::is_active(scope)),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn wait_for_daemon_started_with<N, NFut, F, Fut, A, AFut>(
    scope: sys::state_dir::InstalledScope,
    state_dir: &Path,
    timeout: Duration,
    poll_interval: Duration,
    exit_check_grace: Duration,
    mut query_networks: N,
    mut query_status: F,
    mut removal_reason: impl FnMut(&Path) -> Option<String>,
    mut check_service_active: A,
) -> Result<StatusView, ErrorObject>
where
    N: FnMut(&Path) -> NFut,
    NFut: std::future::Future<
        Output = Result<Vec<crate::daemon::view::NetworkStateView>, ErrorObject>,
    >,
    F: FnMut(&Path, Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<StatusView, ErrorObject>>,
    A: FnMut() -> AFut,
    AFut: std::future::Future<Output = Result<Option<bool>, tokio::task::JoinError>>,
{
    let started = Instant::now();
    let mut saw_socket = false;
    let mut still_connecting = false;
    let mut last_networks: Vec<crate::daemon::view::NetworkStateView> = Vec::new();
    let mut last_error: Option<ErrorObject> = None;

    loop {
        let poll_error = match query_networks(state_dir).await {
            Ok(networks) => {
                saw_socket = true;
                last_error = None;
                if networks.is_empty() {
                    match query_status(state_dir, None).await {
                        Ok(status) => {
                            if let Some(error) = status_terminal_error(scope, state_dir, &status) {
                                return Err(error);
                            }
                            if is_connected_status(&status) {
                                return Ok(status);
                            }
                            still_connecting = true;
                            if let Some(error) = status.control.error {
                                last_error = Some(error);
                            }
                            None
                        }
                        Err(error) => Some(error),
                    }
                } else {
                    let mut all_terminal = true;
                    let mut first_terminal: Option<ErrorObject> = None;
                    let mut transport_error: Option<ErrorObject> = None;

                    for network in &networks {
                        if !network.running {
                            all_terminal = false;
                            if let Some(error) = &network.error {
                                last_error = Some(error.clone());
                            }
                            continue;
                        }
                        match query_status(state_dir, Some(network.network.id.clone())).await {
                            Ok(status) => {
                                if is_connected_status(&status) {
                                    return Ok(status);
                                }
                                if let Some(error) =
                                    status_terminal_error(scope, state_dir, &status)
                                {
                                    if first_terminal.is_none() {
                                        first_terminal = Some(error.clone());
                                    }
                                    last_error = Some(error);
                                } else {
                                    all_terminal = false;
                                    if let Some(error) = status.control.error {
                                        last_error = Some(error);
                                    }
                                }
                            }
                            Err(error)
                                if matches!(
                                    error.code,
                                    ErrorCode::PermissionDenied | ErrorCode::NotRunning
                                ) =>
                            {
                                transport_error = Some(error);
                                break;
                            }
                            Err(error) => {
                                all_terminal = false;
                                last_error = Some(error);
                            }
                        }
                    }

                    if let Some(error) = transport_error {
                        Some(error)
                    } else if let Some(error) = first_terminal.filter(|_| all_terminal) {
                        return Err(error);
                    } else {
                        still_connecting = true;
                        last_networks = networks;
                        None
                    }
                }
            }
            Err(error) => Some(error),
        };

        if let Some(error) = poll_error {
            if error.code == ErrorCode::PermissionDenied {
                return Err(error);
            }
            if let Some(reason) = removal_reason(state_dir) {
                return Err(ErrorObject::new(
                    ErrorCode::NodeRemoved,
                    format!("{reason} This machine is not logged in."),
                )
                .with_hint(sys::state_dir::rejoin_hint(Some(scope), state_dir)));
            }
            if error.code == ErrorCode::NotRunning {
                let exited_after_socket = saw_socket;
                let manager_stopped = started.elapsed() >= exit_check_grace
                    && check_service_active().await.ok().flatten() == Some(false);
                if exited_after_socket || manager_stopped {
                    return Err(last_error.unwrap_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::NotRunning,
                            format!(
                                "Started the {}, but the daemon exited before the node was ready.",
                                service_label(scope)
                            ),
                        )
                        .with_hint(sys::service::service_logs_hint(scope))
                    }));
                }
            } else {
                last_error = Some(error);
            }
        }

        if started.elapsed() >= timeout {
            if let Some(reason) = removal_reason(state_dir) {
                return Err(ErrorObject::new(
                    ErrorCode::NodeRemoved,
                    format!("{reason} This machine is not logged in."),
                )
                .with_hint(sys::state_dir::rejoin_hint(Some(scope), state_dir)));
            }
            if let Some(error) = last_error {
                return Err(error);
            }
            if still_connecting {
                return Err(still_connecting_timeout_error(
                    scope,
                    state_dir,
                    &last_networks,
                ));
            }
            return Err(ErrorObject::new(
                ErrorCode::Timeout,
                format!(
                    "Started the {}, but the node at {} did not become ready in time.",
                    service_label(scope),
                    state_dir.display()
                ),
            )
            .with_hint(sys::service::service_logs_hint(scope)));
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// Waits before the files of a daemon that does not answer are changed: one
/// that starts has the networks in memory already.
async fn wait_until_stopped(state_dir: &Path) -> Result<(), ErrorObject> {
    if wait_for_daemon_exit(state_dir).await {
        return Ok(());
    }
    Err(starting_or_stopping())
}

fn starting_or_stopping() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Timeout,
        "Latchet is starting or stopping on this device.",
    )
    .with_hint("Run the command again in a moment.")
}

/// Refuses early when a command must write the state of the stopped system
/// daemon and this account cannot. The running daemon does such changes for
/// whoever may use its socket; a stopped one leaves them to administrators.
fn require_stopped_system_write(state_dir: &Path) -> Result<(), ErrorObject> {
    if sys::state_dir::system_state_dir().as_deref() != Some(state_dir) {
        return Ok(());
    }
    match std::fs::read_dir(state_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(ErrorObject::new(
                ErrorCode::PermissionDenied,
                "Latchet is not running, and changing it while it is stopped needs administrator rights.",
            )
            .with_hint(sys::state_dir::system_admin_hint()))
        }
        _ => Ok(()),
    }
}

/// Saves a setting while no daemon runs.
fn set_saved(
    state_dir: &Path,
    name: &str,
    value: &str,
    json: bool,
) -> Result<ExitCode, ErrorObject> {
    require_stopped_system_write(state_dir)?;
    let change = crate::daemon::settings::Change::parse(&crate::daemon::settings::SetParams {
        name: name.to_owned(),
        value: value.to_owned(),
    })?;
    if let crate::daemon::settings::Change::ExitNode(ref arg) = change {
        if arg.is_enabled() {
            crate::daemon::settings::exit_node_supported()?;
        }
        let _ = arg.to_preference_offline()?;
    }
    let location = StateLocation::directory(state_dir.to_path_buf());
    crate::daemon::settle_former_network(state_dir)?;
    let mut saved = change
        .clone()
        .applied_to(state::load_preferences(&location)?);
    if let crate::daemon::settings::Change::ExitNode(ref arg) = change {
        let on = arg.is_enabled();
        let arg_pref = arg.to_preference_offline()?;
        let mut list = latchet_tun::joined::Joined::load(state_dir)?;
        // The first network the device is in. When the one it joined first was
        // left, that is one of the list, which says so itself.
        let left = !state_dir.join(naming::STATE_FILE).exists();
        let through = list.networks.first().filter(|_| on && left).map(|n| n.id);
        let through_peer = through.and_then(|_| arg_pref.pinned());
        if through.is_some() {
            saved.exit_node = false;
            saved.exit_node_peer = None;
        }
        // In the order in which a crash in between never leaves none on.
        if through.is_none() {
            state::save_preferences(&location, &saved)?;
        }
        if list.exit != through || list.exit_peer != through_peer {
            list.exit = through;
            list.exit_peer = through_peer;
            list.save(state_dir)?;
        }
    }
    state::save_preferences(&location, &saved)?;
    if !state_dir.join(naming::STATE_FILE).exists() {
        state::note_chosen(&location, change.name())?;
    }
    let mut pending_restore: Option<String> = None;
    if name == "local-proxy" && saved.local_proxy.is_none() {
        if let crate::sys::system_proxy::RestoreOutcome::Failed { manual_command, .. } =
            crate::sys::system_proxy::restore_report(Some(state_dir))
        {
            pending_restore = Some(manual_command);
        }
    }
    let joined = latchet_tun::joined::Joined::load(state_dir)?;
    let further_exit = joined.exit_on();
    let pref = if further_exit && !saved.exit_node {
        match joined.exit_peer {
            Some(key) => state::ExitNodePreference::Pinned(key),
            None => state::ExitNodePreference::Auto,
        }
    } else {
        saved.exit_node_preference()
    };
    let (exit_node_mode, exit_node_peer) = match pref {
        state::ExitNodePreference::Off => (Some(String::from("off")), None),
        state::ExitNodePreference::Auto => (Some(String::from("auto")), None),
        state::ExitNodePreference::Pinned(key) => {
            (Some(String::from("pinned")), Some(key.to_hex()))
        }
    };
    let exit_node = pref.is_enabled();
    let settings = crate::daemon::settings::SettingsView {
        router: saved.router,
        tun: saved.tun,
        exit_node,
        exit_node_mode,
        exit_node_peer,
        gateway: saved.gateway,
        local_proxy: saved.local_proxy.map(|addr| addr.to_string()),
        relay: saved.relay_enabled(),
        ..Default::default()
    };
    if json {
        print_json(&settings);
    } else {
        println!("settings {}", settings_text(&settings));
        println!("The node is not running; it uses these settings when it starts.");
        if let Some(cmd) = pending_restore {
            eprintln!(
                "Warning: could not restore the system proxy setting automatically; backup preserved. Run: {cmd}"
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `latchet expose list` and `latchet forward list`.
async fn list_services(
    state_dir: &Path,
    named: Option<&str>,
    json: bool,
    entries: fn(&ServicesView) -> Vec<Value>,
    print: fn(&ServicesView),
) -> Result<ExitCode, ErrorObject> {
    let services = match network_report::ask(state_dir, Method::Services, named).await {
        Ok(services) => services,
        Err(error) => {
            if !json && error.code == ErrorCode::ControlUnavailable {
                if let Some(saved) = saved_services(state_dir, named).await {
                    if !entries(&saved).is_empty() {
                        println!("saved, starts again once the network connects:");
                        print(&saved);
                    }
                }
            }
            return Err(error);
        }
    };
    let away = away_services(state_dir, &services).await;
    print_service_lists(json, services, away, entries, print)
}

/// What is saved for a network that is not connected. A list without it reads
/// as if it were gone.
async fn saved_services(state_dir: &Path, network: Option<&str>) -> Option<ServicesView> {
    #[derive(serde::Deserialize)]
    struct Status {
        #[serde(default)]
        saved: crate::daemon::saved::SavedPublications,
    }
    let params = for_network(json!({}), network);
    let status: Status = protocol::call_typed_once(state_dir, Method::Status, params)
        .await
        .ok()?;
    let mut saved = status.saved;
    let why = || Some(String::from("the network is not connected"));
    for expose in &mut saved.expose {
        expose.not_running = why();
    }
    for forward in &mut saved.forward {
        forward.not_running = why();
    }
    (!saved.is_empty()).then(|| ServicesView {
        expose: saved.expose,
        all_tcp: saved.all_tcp,
        forward: saved.forward,
        ..ServicesView::default()
    })
}

/// [saved_services] of each of several networks that could not answer.
async fn away_services(
    state_dir: &Path,
    services: &Asked<ServicesView>,
) -> Vec<(crate::daemon::view::NetworkView, ServicesView)> {
    let mut away = Vec::new();
    if let Asked::Several(answers) = services {
        for one in answers.iter().filter(|one| one.answer.is_err()) {
            if let Some(saved) = saved_services(state_dir, Some(&one.network.id)).await {
                away.push((one.network.clone(), saved));
            }
        }
    }
    away
}

fn print_service_lists(
    json: bool,
    services: Asked<ServicesView>,
    away: Vec<(crate::daemon::view::NetworkView, ServicesView)>,
    entries: fn(&ServicesView) -> Vec<Value>,
    print: fn(&ServicesView),
) -> Result<ExitCode, ErrorObject> {
    match services {
        Asked::One(services) if json => print_json(&entries(&services)),
        Asked::Several(answers) if json => {
            let mut all = merged_entries(answers, entries);
            all.extend(away_entries(&away, entries));
            print_json(&all)
        }
        services => {
            network_report::print(services, false, |_| Value::Null, print);
            for (network, saved) in away.iter().filter(|(_, saved)| !entries(saved).is_empty()) {
                println!();
                println!(
                    "network {}, saved, starts again once it connects",
                    network.suffix
                );
                print(saved);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn away_entries(
    away: &[(crate::daemon::view::NetworkView, ServicesView)],
    entries: fn(&ServicesView) -> Vec<Value>,
) -> Vec<Value> {
    let mut all = Vec::new();
    for (network, saved) in away {
        for mut entry in entries(saved) {
            entry["network"] = json!(network);
            all.push(entry);
        }
    }
    all
}

fn forward_list(services: &ServicesView) -> Vec<Value> {
    services.forward.iter().map(|view| json!(view)).collect()
}

/// One list made of the lists of several networks.
fn merged_entries(
    answers: Vec<network_report::Answer<ServicesView>>,
    entries: impl Fn(&ServicesView) -> Vec<Value>,
) -> Vec<Value> {
    let mut all = Vec::new();
    for one in answers {
        // A network that is away has an entry with its error: without one the
        // list would look complete.
        let listed = match one.answer {
            Ok(services) => entries(&services),
            Err(error) => vec![json!({ "error": error })],
        };
        for mut entry in listed {
            entry["network"] = json!(one.network);
            all.push(entry);
        }
    }
    all
}

fn expose_list(services: &ServicesView) -> Vec<Value> {
    let mut entries: Vec<Value> = services.expose.iter().map(|view| json!(view)).collect();
    if services.all_tcp {
        entries.push(json!({ "proto": "tcp", "all": true, "local": "127.0.0.1" }));
    }
    entries
}

fn print_expose_list(services: &ServicesView) {
    if services.all_tcp {
        println!("{ALL_TCP_LINE}");
    } else if services.published.is_empty() {
        println!("no ports are published");
    }
    for published in &services.published {
        let target = services
            .expose
            .iter()
            .find(|expose| expose.overlay_port == published.port && expose.proto == published.proto)
            .map(|expose| expose.local.clone())
            .unwrap_or_else(|| String::from("-"));
        println!("{} -> {}", published.text(), target);
    }
    for expose in &services.expose {
        if let Some(why) = &expose.not_running {
            println!(
                "{}:{} -> {}  (not running: {why})",
                expose.proto, expose.overlay_port, expose.local
            );
        }
    }
}

fn print_forward_list(services: &ServicesView) {
    if services.forward.is_empty() {
        println!("no forwards");
    }
    for forward in &services.forward {
        print_forward_line(forward);
    }
}

fn format_forward_line(forward: &ForwardView) -> String {
    let listener = if forward.unix {
        format!("{} (Unix socket)", forward.local)
    } else if forward.udp {
        format!("{} (UDP)", forward.local)
    } else {
        forward.local.clone()
    };
    let state = match &forward.not_running {
        Some(why) => format!("  (not running: {why})"),
        None if forward.sources.is_empty() => String::new(),
        None => format!("  from {}", forward.sources.join(", ")),
    };
    match (&forward.via, &forward.target) {
        (Some(via), Some(target)) => {
            format!("{listener} -> {via} -> {target}:{}{state}", forward.port)
        }
        _ => format!("{listener} -> {}:{}{state}", forward.node, forward.port),
    }
}

fn print_forward_line(forward: &ForwardView) {
    println!("{}", format_forward_line(forward));
}

/// Says who can now connect to a forward that other machines reach.
fn lan_line(forward: &ForwardView) -> Option<String> {
    if forward.sources.is_empty() {
        return None;
    }
    let target = match (&forward.via, &forward.target) {
        (Some(via), Some(target)) => format!("{target}:{} through {via}", forward.port),
        _ => format!("{}:{}", forward.node, forward.port),
    };
    Some(format!(
        "Machines in {} can reach {target} at {}. They use this node's access.",
        forward.sources.join(", "),
        forward.local
    ))
}

#[cfg(test)]
fn status_lines(status: &StatusView) -> Vec<String> {
    status_lines_with_upgrade_command(status, crate::update::upgrade_command())
}

#[cfg(test)]
fn status_lines_with_upgrade_command(
    status: &StatusView,
    upgrade_cmd: Option<&str>,
) -> Vec<String> {
    status_lines_with_style(status, upgrade_cmd, Style::plain())
}

fn status_lines_with_style(
    status: &StatusView,
    upgrade_cmd: Option<&str>,
    style: Style,
) -> Vec<String> {
    let label = |name: &str| style.pad_left(name, 9, Style::dim);
    let mut lines = Vec::new();
    lines.push(format!("{}{}", label("node"), status.node));
    if let Some(name) = &status.name {
        lines.push(format!("{}{name}", label("name")));
    }
    if let Some(network) = &status.network {
        lines.push(format!(
            "{}{} ({})",
            label("network"),
            network.suffix,
            network.id
        ));
    }
    if let Some(ip6) = &status.ip6 {
        lines.push(format!("{}{ip6}", label("ip6")));
    }
    let control = control_text(&status.control);
    let styled_control = match status.control.state.as_str() {
        "registered" => style.ok(&control),
        "connecting" | "reconnecting" => style.warn(&control),
        "failed" => style.error(&control),
        _ => control,
    };
    lines.push(format!("{}{styled_control}", label("control")));
    if status.control.state == "failed" {
        if let Some(error) = &status.control.error {
            let hint = error.hint.trim();
            if !hint.is_empty() {
                lines.push(format!("{}{hint}", label("control")));
            }
            lines.push(format!(
                "{}{}",
                label("control"),
                style.dim(&format!(
                    "docs: {}",
                    crate::docs_link::url_for_code(error.code)
                ))
            ));
        }
    }
    if let Some(notice) = &status.notice {
        lines.push(format!("{}{}", label("notice"), style.warn(notice)));
    }
    if let Some(version) = &status.update_available {
        let update_text = match upgrade_cmd {
            Some(cmd) => format!("{version} is available, run: {cmd}"),
            None => format!("{version} is available"),
        };
        lines.push(format!("{}{}", label("update"), style.info(&update_text)));
    }
    lines.push(format!("{}version {}", label("map"), status.map_version));
    if let Some(error) = &status.netmap_rejected {
        let text = format!("a newer one was refused: {}", error.message);
        lines.push(format!("{}{}", label("map"), style.error(&text)));
    }
    match status.shared_peers {
        0 if status.peers == 0 && status.control.state == "registered" => lines.push(format!(
            "{}0 {}",
            label("peers"),
            style.dim("(only nodes that a rule connects with this one are listed)")
        )),
        0 => lines.push(format!("{}{}", label("peers"), status.peers)),
        shared => lines.push(format!(
            "{}{} ({shared} from other networks)",
            label("peers"),
            status.peers
        )),
    }
    lines.push(format!("{}{} published", label("ports"), status.published));
    if status.all_tcp {
        lines.push(format!("{}{ALL_TCP_LINE}", label("ports")));
    }
    match &status.settings {
        Some(settings) => lines.push(format!("{}{}", label("settings"), settings_text(settings))),
        None => lines.push(format!(
            "{}{}",
            label("router"),
            if status.router { "on" } else { "off" }
        )),
    }
    if let Some(pr) = &status.peer_relay {
        let declared = status
            .settings
            .as_ref()
            .is_some_and(|settings| settings.declared.iter().any(|name| name == "relay"));
        lines.push(format!(
            "{}{}",
            label("relay"),
            peer_relay_status_line(pr, declared)
        ));
    }
    let down = |why: &Option<String>| match why {
        Some(why) => format!("  {}", style.warn(&format!("(not running: {why})"))),
        None => String::new(),
    };
    for view in &status.saved.expose {
        lines.push(format!(
            "{}publishes {}:{} -> {}{}",
            label("saved"),
            view.proto,
            view.overlay_port,
            view.local,
            down(&view.not_running)
        ));
    }
    for view in &status.saved.forward {
        match &view.target {
            Some(target) => lines.push(format!(
                "{}forwards {} -> {} -> {}:{}{}",
                label("saved"),
                view.local,
                view.node,
                target,
                view.port,
                down(&view.not_running)
            )),
            None => lines.push(format!(
                "{}forwards {} -> {}:{}{}",
                label("saved"),
                view.local,
                view.node,
                view.port,
                down(&view.not_running)
            )),
        }
    }
    for removed in &status.removed {
        lines.push(format!("{}{}", label("removed"), style.warn(removed)));
    }
    for inactive in &status.inactive {
        lines.push(format!(
            "{}{}",
            label("inactive"),
            network_report::inactive_text(inactive)
        ));
    }
    if let (Some(error), "connecting") = (&status.control.error, status.control.state.as_str()) {
        lines.push(format!("{}{}", label("control"), error.message));
    }
    for name in &status.routes_waiting {
        lines.push(format!(
            "{}{}",
            label("route"),
            style.warn(&format!("{name}: router not enabled on the node"))
        ));
    }
    lines.push(format!("{}{}", label("state"), status.state_dir));
    if !status.socket.is_empty() {
        lines.push(format!("{}{}", label("socket"), status.socket));
    }
    if let Some(line) = status.access.fallback_line() {
        lines.push(format!("{}{line}", label("tun")));
        if let Some(hint) = &status.access.hint {
            lines.push(format!("{}{hint}", label("tun")));
        }
    }
    if let Some(line) = status
        .exit_node
        .as_ref()
        .and_then(|exit| exit.status_line())
    {
        lines.push(format!("{}{line}", label("exit")));
    }
    if let Some(line) = status.exit_node.as_ref().and_then(|exit| exit.names_line()) {
        lines.push(format!("{}{line}", label("names")));
    }
    if let Some(tun) = &status.tun {
        if let Some(ip6_prefix) = &tun.ip6_prefix {
            lines.push(format!(
                "{}{} for {}, {ip6_prefix}",
                label("tun"),
                tun.device,
                tun.local_block
            ));
        } else {
            lines.push(format!(
                "{}{} for {}",
                label("tun"),
                tun.device,
                tun.local_block
            ));
        }
        for moved in &tun.moves {
            lines.push(format!("{}{moved}", label("tun")));
        }
        for note in &tun.checks.notes {
            let text = note_text(note);
            let styled = match note.level {
                crate::tun_names::NoteLevel::Error => style.error(&text),
                crate::tun_names::NoteLevel::Hint => text,
            };
            lines.push(format!("{}{styled}", label("tun")));
        }
        for conflict in &tun.checks.conflicts {
            lines.push(format!(
                "{}{}",
                label("tun"),
                style.warn(&format!("conflict: {}", conflict.text()))
            ));
        }
        for skipped in &tun.checks.skipped_routes {
            lines.push(format!(
                "{}{}",
                label("tun"),
                style.warn(&format!("route skipped: {}", skipped.text()))
            ));
        }
        if tun.checks.egress.state == crate::tun_check::EgressState::Error {
            for leak in &tun.checks.egress.leaks {
                lines.push(format!(
                    "{}{}",
                    label("tun"),
                    style.error(&format!(
                        "ERROR: traffic to {} leaves through {} instead of {}",
                        leak.address, leak.device, tun.device
                    ))
                ));
            }
        }
    }
    lines
}

/// Shows every network of a device that is in several. It is live or ready
/// when all of them are.
fn print_statuses(
    json: bool,
    live: bool,
    ready: bool,
    all: &[StatusView],
) -> Result<ExitCode, ErrorObject> {
    let good = |status: &StatusView| {
        if live {
            status.control.state != "failed" && status.control.state != "stopped"
        } else {
            !ready || status.ready
        }
    };
    let ok = all.iter().all(good);
    if json {
        let mut value = json!(all[0]);
        if ready {
            value["ready"] = json!(ok);
        }
        value["networks"] = json!(all);
        print_json(&value);
    } else if live || ready {
        let word = if live { "live" } else { "ready" };
        if ok {
            println!("{word} ({} networks)", all.len());
        }
        for status in all.iter().filter(|status| !good(status)) {
            let network = status.network.as_ref();
            eprintln!(
                "not {word} ({}: {})",
                network.map_or("-", |network| network.suffix.as_str()),
                control_text(&status.control)
            );
        }
    } else {
        for (index, status) in all.iter().enumerate() {
            if index == 0 {
                print_status(false, status);
                continue;
            }
            // What belongs to the device was shown with the first one.
            let own = StatusView {
                settings: None,
                tun: None,
                access: Default::default(),
                exit_node: None,
                update_available: None,
                socket: String::new(),
                ..status.clone()
            };
            println!();
            let style = Style::stdout();
            let router_prefix = style.pad_left("router", 9, Style::dim);
            for line in status_lines_with_style(&own, crate::update::upgrade_command(), style) {
                if !line.starts_with(&router_prefix) {
                    println!("{line}");
                }
            }
        }
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_status(json: bool, status: &StatusView) {
    if json {
        print_json(status);
        return;
    }
    for line in status_lines_with_style(status, crate::update::upgrade_command(), Style::stdout()) {
        println!("{line}");
    }
}

/// One name resolution note as a line: where, what was done, what is left.
pub(crate) fn note_text(note: &crate::tun_names::Note) -> String {
    let mut line = match note.level {
        crate::tun_names::NoteLevel::Error => format!("names broken: {}: {}", note.place, note.did),
        crate::tun_names::NoteLevel::Hint => format!("{}: {}", note.place, note.did),
    };
    if !note.todo.is_empty() {
        line.push(' ');
        line.push_str(&note.todo);
    }
    line
}

fn format_human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_human_rate(bps: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bps as f64;
    if b >= MIB {
        let mib = b / MIB;
        if (mib - mib.round()).abs() < 0.05 {
            format!("{:.0} MiB/s", mib)
        } else {
            format!("{mib:.1} MiB/s")
        }
    } else if b >= KIB {
        format!("{:.0} KiB/s", b / KIB)
    } else {
        format!("{bps} B/s")
    }
}

fn peer_relay_status_line(pr: &crate::daemon::view::PeerRelayView, declared: bool) -> String {
    match pr.state.as_str() {
        "forwarding" => format!(
            "forwarding ({}/{} sessions, {}, {} relayed)",
            pr.active_sessions,
            pr.max_sessions,
            format_human_rate(pr.rate_bps),
            format_human_bytes(pr.forwarded_bytes_out),
        ),
        "standby" => format!(
            "standby (on, {}/{} sessions)",
            pr.active_sessions, pr.max_sessions
        ),
        "disabled_local" if declared => {
            String::from("off (change the start command or config file to enable)")
        }
        "disabled_local" => {
            String::from("off (disabled locally; run latchet set relay on to enable)")
        }
        // The server combines administrator policy and network eligibility in one flag.
        _ => String::from("ineligible"),
    }
}

fn control_text(control: &ControlView) -> String {
    match control.state.as_str() {
        "registered" => String::from("registered"),
        "connecting" => String::from("connecting"),
        "reconnecting" if control.has_other_key() => {
            String::from("reconnecting: the server has another key now")
        }
        "reconnecting" => match control.attempt {
            Some(attempt) => format!("reconnecting (attempt {attempt})"),
            None => String::from("reconnecting"),
        },
        "failed" => match &control.error {
            Some(error) => format!("failed: {}", error.message),
            None => String::from("failed"),
        },
        "stopped" => String::from("stopped"),
        other => other.to_owned(),
    }
}

fn print_peers(peers: &[PeerView]) {
    print!("{}", format_peers(peers, Style::stdout()));
}

fn format_peers(peers: &[PeerView], style: Style) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if peers.is_empty() {
        let _ = writeln!(
            out,
            "no other nodes visible yet (either this is the only node in the network, or no policy rule allows another node)"
        );
        return out;
    }
    let name_width = peers
        .iter()
        .map(|peer| peer.name.chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    let _ = writeln!(
        out,
        "{}  {}  {}  {}  {}",
        style.pad_left("NAME", name_width, Style::bold),
        style.pad_left("ONLINE", 8, Style::bold),
        style.pad_left("PATH", 12, Style::bold),
        style.pad_right("RTT", 4, Style::bold),
        style.bold("PORTS"),
    );
    for peer in peers {
        let ports = if peer.services.is_empty() {
            style.dim("-")
        } else {
            peer.services
                .iter()
                .map(ServiceView::text)
                .collect::<Vec<_>>()
                .join(",")
        };
        let online = if peer.paused {
            style.pad_left("paused", 8, Style::warn)
        } else if peer.online {
            style.pad_left("yes", 8, Style::ok)
        } else {
            style.pad_left("no", 8, Style::red)
        };
        let path = style.pad_left(peer.path.as_deref().unwrap_or("-"), 12, |s, text| {
            if text == "-" {
                s.dim(text)
            } else {
                text.to_owned()
            }
        });
        let rtt_raw = peer
            .rtt_ms
            .map(|rtt| format!("{rtt}ms"))
            .unwrap_or_else(|| String::from("-"));
        let rtt = style.pad_right(&rtt_raw, 4, |s, text| {
            if text == "-" {
                s.dim(text)
            } else {
                text.to_owned()
            }
        });
        let shared = if peer.shared {
            format!("  {}", style.dim("(from another network)"))
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{:<name_width$}  {online}  {path}  {rtt}  {ports}{shared}",
            peer.name,
        );
    }
    out
}

fn print_services(services: &ServicesView) {
    print!("{}", format_services(services, Style::stdout()));
}

fn format_services(services: &ServicesView, style: Style) -> String {
    use std::fmt::Write as _;

    let label = |name: &str| style.pad_left(name, 11, Style::bold);
    let mut out = String::new();
    if services.all_tcp {
        let _ = writeln!(out, "{}{ALL_TCP_LINE}", label("published"));
    }
    if services.published.is_empty() {
        if !services.all_tcp {
            let _ = writeln!(out, "{}{}", label("published"), style.dim("no ports"));
        }
    } else {
        for published in &services.published {
            let target = services
                .expose
                .iter()
                .find(|expose| {
                    expose.overlay_port == published.port && expose.proto == published.proto
                })
                .map(|expose| expose.local.clone())
                .unwrap_or_else(|| String::from("-"));
            let _ = writeln!(
                out,
                "{}{} -> {target}",
                label("published"),
                published.text()
            );
        }
    }
    for forward in &services.forward {
        let _ = writeln!(out, "{}{}", label("forward"), format_forward_line(forward));
    }
    if let Some(proxy) = &services.proxy {
        let _ = writeln!(out, "{}{}", label("proxy"), proxy.http_url);
    }
    if services.peers.is_empty() {
        let _ = writeln!(
            out,
            "{}{}",
            label("peer ports"),
            style.dim("none are published by a visible peer")
        );
    } else {
        for peer in &services.peers {
            let ports = peer
                .services
                .iter()
                .map(ServiceView::text)
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(out, "{}{}: {ports}", label("peer"), peer.name);
        }
    }
    out
}

fn format_cross_org_inspect(
    object: &crate::cross_org::InspectedObject,
    has_verify_key: bool,
    style: Style,
) -> String {
    match object {
        crate::cross_org::InspectedObject::Authorization(info) => {
            format_cross_org_authorization_inspect(info, style)
        }
        crate::cross_org::InspectedObject::Revocation(info) => {
            format_cross_org_revocation_inspect(info, has_verify_key, style)
        }
    }
}

fn format_cross_org_authorization_inspect(
    info: &crate::cross_org::InspectedAuthorization,
    style: Style,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let auth = &info.authorization;
    let id = crate::cross_org::hex_encode(&auth.id);
    let connector_key = crate::cross_org::hex_encode(auth.connector_vendor_key.as_bytes());
    let not_before_utc =
        latchet_proto::policy::UtcTimestamp::from_unix(auth.not_before).to_string();
    let not_after_utc = latchet_proto::policy::UtcTimestamp::from_unix(auth.not_after).to_string();
    let subjects: Vec<String> = auth
        .subjects
        .iter()
        .map(|node| crate::cross_org::hex_encode(node.as_bytes()))
        .collect();
    let state_text = match info.state {
        crate::cross_org::AuthorizationState::FullySigned => style.ok(info.state.human_label()),
        crate::cross_org::AuthorizationState::PartiallySigned => {
            style.warn(info.state.human_label())
        }
        crate::cross_org::AuthorizationState::BareBody
        | crate::cross_org::AuthorizationState::UnsignedSlots => {
            style.dim(info.state.human_label())
        }
    };
    let format_sig = |status: crate::cross_org::SignatureSlotStatus| match status {
        crate::cross_org::SignatureSlotStatus::Valid => style.ok(status.human_label()),
        crate::cross_org::SignatureSlotStatus::Invalid
        | crate::cross_org::SignatureSlotStatus::Missing => style.error(status.human_label()),
        crate::cross_org::SignatureSlotStatus::Present => style.warn(status.human_label()),
        crate::cross_org::SignatureSlotStatus::Empty => style.dim(status.human_label()),
    };
    let _ = writeln!(
        out,
        "{} authorization ({state_text})",
        style.bold("object:")
    );
    let _ = writeln!(out, "{} {id}", style.bold("authorization id:"));
    let _ = writeln!(out, "{} {}", style.bold("version:"), auth.version);
    let _ = writeln!(
        out,
        "{} {}",
        style.bold("customer network:"),
        auth.customer_network_id.to_text()
    );
    let _ = writeln!(
        out,
        "{} {}",
        style.bold("vendor network:"),
        auth.vendor_network_id.to_text()
    );
    let _ = writeln!(
        out,
        "{} {connector_key}",
        style.bold("connector vendor key:")
    );
    let _ = writeln!(
        out,
        "{} {not_before_utc} ({})",
        style.bold("not before:"),
        auth.not_before
    );
    let _ = writeln!(
        out,
        "{} {not_after_utc} ({})",
        style.bold("not after:"),
        auth.not_after
    );
    let _ = writeln!(
        out,
        "{} {} concurrent streams, {} new streams/sec",
        style.bold("limits:"),
        auth.max_streams,
        auth.max_new_streams_per_sec
    );
    let _ = writeln!(
        out,
        "{}",
        style.bold(&format!("subjects ({}):", subjects.len()))
    );
    for subject in &subjects {
        let _ = writeln!(out, "  - {subject}");
    }
    let _ = writeln!(
        out,
        "{}",
        style.bold(&format!("services ({}):", auth.services.len()))
    );
    for svc in &auth.services {
        match &svc.target {
            latchet_proto::cross_org::ServiceTarget::Address(ip) => {
                let _ = writeln!(out, "  - tcp {ip}:{} (address)", svc.port);
            }
            latchet_proto::cross_org::ServiceTarget::HostName(host) => {
                let _ = writeln!(out, "  - tcp {host}:{} (host)", svc.port);
            }
        }
    }
    let _ = writeln!(
        out,
        "{} {}",
        style.bold("customer signature:"),
        format_sig(info.customer_status)
    );
    let _ = writeln!(
        out,
        "{} {}",
        style.bold("vendor signature:"),
        format_sig(info.vendor_status)
    );
    out
}

fn format_cross_org_revocation_inspect(
    info: &crate::cross_org::InspectedRevocation,
    has_verify_key: bool,
    style: Style,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let rev = &info.revocation;
    let issued_at_utc = latchet_proto::policy::UtcTimestamp::from_unix(rev.issued_at).to_string();
    let _ = writeln!(out, "{} revocation", style.bold("object:"));
    let _ = writeln!(out, "{} {}", style.bold("list version:"), rev.list_version);
    let _ = writeln!(
        out,
        "{} {}",
        style.bold("network id:"),
        rev.network_id.to_text()
    );
    let _ = writeln!(
        out,
        "{} {issued_at_utc} ({})",
        style.bold("issued at:"),
        rev.issued_at
    );
    let _ = writeln!(
        out,
        "{}",
        style.bold(&format!("entries ({}):", rev.entries.len()))
    );
    for entry in &rev.entries {
        match entry {
            latchet_proto::cross_org::RevocationEntry::Authorization(id) => {
                let _ = writeln!(
                    out,
                    "  - authorization {}",
                    crate::cross_org::hex_encode(id)
                );
            }
            latchet_proto::cross_org::RevocationEntry::VendorSubject(node) => {
                let _ = writeln!(
                    out,
                    "  - vendor subject {}",
                    crate::cross_org::hex_encode(node.as_bytes())
                );
            }
        }
    }
    if let Some(role) = info.verified_by {
        let _ = writeln!(
            out,
            "{} {} (verified by {})",
            style.bold("signature:"),
            style.ok("valid"),
            role.as_str()
        );
    } else if !info.signature_present {
        if has_verify_key {
            let _ = writeln!(
                out,
                "{} {}",
                style.bold("signature:"),
                style.error("missing")
            );
        } else {
            let _ = writeln!(
                out,
                "{} {}",
                style.bold("signature:"),
                style.dim("not signed")
            );
        }
    } else if has_verify_key {
        let summary = if info.customer_check == crate::cross_org::RevocationKeyCheck::RoleNotAllowed
            && info.vendor_check == crate::cross_org::RevocationKeyCheck::Unchecked
        {
            "role not allowed"
        } else {
            "invalid"
        };
        let _ = writeln!(
            out,
            "{} {} (customer: {}, vendor: {})",
            style.bold("signature:"),
            style.error(summary),
            info.customer_check.human_label(),
            info.vendor_check.human_label()
        );
    } else {
        let _ = writeln!(
            out,
            "{} {}",
            style.bold("signature:"),
            style.warn("present (not verified)")
        );
    }
    out
}

/// What an add command reports: the helper, and whether it was there before.
#[derive(serde::Serialize, serde::Deserialize)]
struct Added<T> {
    #[serde(flatten)]
    view: T,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    already_exists: bool,
    /// The network, when the device is in several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network: Option<NetworkView>,
}

impl<T> Added<T> {
    /// What a line about it ends with.
    fn where_text(&self) -> String {
        let network = self.network.as_ref();
        network.map_or(String::new(), |network| format!(" ({})", network.suffix))
    }
}

fn print_expose(json: bool, added: &Added<ExposeView>) {
    if json {
        print_json(added);
        return;
    }
    let view = &added.view;
    let header = if view.proxy_protocol {
        " (PROXY protocol header)"
    } else {
        ""
    };
    let already = if added.already_exists {
        " (already exists)"
    } else {
        ""
    };
    println!(
        "published  {}:{} -> {}{header}{already}{}",
        view.proto,
        view.overlay_port,
        view.local,
        added.where_text()
    );
}

/// How the lists show `expose add all`.
const ALL_TCP_LINE: &str = "all TCP ports -> 127.0.0.1";

fn print_expose_all(json: bool, answer: &Value) {
    if json {
        print_json(answer);
        return;
    }
    let already = if answer["changed"] == json!(true) {
        ""
    } else {
        " (already active)"
    };
    println!("published  {ALL_TCP_LINE}{already}");
    println!(
        "Every node your network policy allows can now reach every TCP service on this machine,"
    );
    println!("including services that listen only on 127.0.0.1 and services you start later.");
    println!("Stop it with: latchet expose del all");
}

fn print_expose_many(json: bool, views: &[Added<ExposeView>]) {
    if json {
        print_json(&views);
        return;
    }
    for view in views {
        print_expose(false, view);
    }
}

fn print_forward_many(json: bool, views: &[Added<ForwardView>]) {
    if json {
        print_json(&views);
        return;
    }
    for view in views {
        print_forward(false, view);
    }
}

fn print_forward(json: bool, added: &Added<ForwardView>) {
    if json {
        print_json(added);
        return;
    }
    let view = &added.view;
    let already = if added.already_exists {
        " (already exists)"
    } else {
        ""
    };
    let listener = if view.unix {
        format!("{} (Unix socket)", view.local)
    } else if view.udp {
        format!("{} (UDP)", view.local)
    } else {
        view.local.clone()
    };
    match (&view.via, &view.target) {
        (Some(via), Some(target)) => {
            println!(
                "forwarding {listener} -> {} -> {}:{}{already}{}",
                via,
                target,
                view.port,
                added.where_text()
            )
        }
        _ => println!(
            "forwarding {listener} -> {}:{}{already}{}",
            view.node,
            view.port,
            added.where_text()
        ),
    }
    if let Some(line) = lan_line(view) {
        println!("{line}");
    }
}

fn format_exit_nodes_text(list: &ExitNodeListView) -> String {
    let mut out = String::new();
    let selection = match (list.mode.as_str(), list.pinned.as_deref()) {
        ("pinned", Some(target)) => {
            let label = list
                .exit_nodes
                .iter()
                .find(|router| router.pinned)
                .map(|router| router.name.as_str())
                .unwrap_or(target);
            format!("pinned ({label})")
        }
        (mode, _) => mode.to_owned(),
    };
    out.push_str(&format!("selection {selection}\n"));
    if list.exit_nodes.is_empty() {
        if list.mode == "pinned" {
            // A daemon of an earlier release does not say; nothing is claimed.
            let traffic = match (list.routing_installed, &list.ipv6_leak) {
                (None, _) => String::new(),
                (Some(false), _) => String::from("; public traffic goes out directly"),
                (Some(true), None) => String::from("; public traffic stays blocked"),
                (Some(true), Some(interface)) => format!(
                    "; public IPv4 traffic stays blocked, but public IPv6 traffic still leaves through {interface}"
                ),
            };
            let network = list
                .hint_network
                .as_ref()
                .map_or(String::new(), |name| format!(" --network {name}"));
            out.push_str(&format!(
                "no approved exit nodes available to this node{traffic}.\n\
                 Run latchet set exit-node off or latchet set exit-node auto{network} to clear the pin."
            ));
        } else {
            out.push_str("no approved exit nodes available to this node");
        }
        return out;
    }
    let name_width = list
        .exit_nodes
        .iter()
        .map(|router| router.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    out.push_str(&format!(
        "{:<name_width$}  {:<8}  {:<8}  {:<12}  {:>6}  KEY",
        "NAME", "ONLINE", "ACTIVE", "PATH", "RTT"
    ));
    for router in &list.exit_nodes {
        let online = if router.paused {
            "paused"
        } else if !router.router_enabled {
            "off"
        } else if router.online {
            "yes"
        } else {
            "no"
        };
        let active = if router.active && router.pinned {
            "yes*"
        } else if router.active {
            "yes"
        } else if router.pinned {
            "pinned"
        } else {
            "no"
        };
        let path = router.path.as_deref().unwrap_or("-");
        let rtt = router
            .rtt_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| String::from("-"));
        out.push_str(&format!(
            "\n{:<name_width$}  {:<8}  {:<8}  {:<12}  {:>6}  {}",
            router.name, online, active, path, rtt, router.key
        ));
    }
    out
}

fn print_exit_nodes(list: &ExitNodeListView) {
    println!("{}", format_exit_nodes_text(list));
}

fn print_routes(routes: &[RouteView]) {
    if routes.is_empty() {
        println!("no routes available to this node");
        return;
    }
    let name_width = routes
        .iter()
        .map(|route| route.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    for route in routes {
        println!(
            "{:<name_width$}  via {:<12}  {}  ports {}{}",
            route.name,
            route.via,
            route.targets.join(","),
            route.ports.join(","),
            if route.router_enabled {
                ""
            } else {
                "  (router not enabled on the node)"
            }
        );
        // A route with standby routers lists each one, so a router that is
        // down shows here before a request runs into it.
        if route.routers.len() > 1 {
            let states: Vec<String> = route
                .routers
                .iter()
                .map(|router| {
                    let state = match router.state.as_str() {
                        "in_use" => "in use",
                        "router_off" => "router not enabled",
                        other => other,
                    };
                    format!("{} {state}", router.name)
                })
                .collect();
            println!("{:<name_width$}  routers {}", "", states.join(", "));
        }
    }
}

/// Largest policy draft file or stdin payload accepted by `latchet policy draft-check`.
const MAX_POLICY_DRAFT_BYTES: usize = 1024 * 1024;

fn read_policy_draft_bytes(file: Option<&Path>) -> Result<Vec<u8>, ErrorObject> {
    use std::io::Read as _;

    let from_stdin = file.is_none() || file == Some(Path::new("-"));
    let mut bytes = Vec::new();
    let limit = (MAX_POLICY_DRAFT_BYTES as u64) + 1;
    if from_stdin {
        std::io::stdin()
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read policy draft from standard input: {error}."),
                )
                .with_hint("Pass a readable JSON file path or pipe the policy document on stdin.")
            })?;
    } else {
        let path = file.expect("checked non-stdin file");
        let handle = std::fs::File::open(path).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not open {}: {error}.", path.display()),
            )
            .with_hint("Check the file path and permissions, or pass `-` to read from stdin.")
        })?;
        handle
            .take(limit)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!("Could not read {}: {error}.", path.display()),
                )
                .with_hint("Check that the path is a readable file.")
            })?;
    }
    validate_policy_draft_raw_bytes(&bytes)?;
    Ok(bytes)
}

fn validate_policy_draft_raw_bytes(bytes: &[u8]) -> Result<(), ErrorObject> {
    if bytes.len() > MAX_POLICY_DRAFT_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The policy draft is larger than the {} byte limit.",
                MAX_POLICY_DRAFT_BYTES
            ),
        )
        .with_hint("Pass a smaller JSON policy document."));
    }
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The policy draft input is empty.",
        )
        .with_hint("Pass a JSON policy draft file or pipe JSON to standard input."));
    }
    Ok(())
}

fn read_policy_draft_input(file: Option<&Path>) -> Result<Value, ErrorObject> {
    let bytes = read_policy_draft_bytes(file)?;
    parse_policy_draft_bytes(&bytes)
}

fn parse_policy_draft_bytes(bytes: &[u8]) -> Result<Value, ErrorObject> {
    validate_policy_draft_raw_bytes(bytes)?;
    serde_json::from_slice::<Value>(bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The policy draft is not valid JSON: {error}."),
        )
        .with_hint("Fix the JSON syntax and run `latchet policy draft-check` again.")
    })
}

fn read_offline_nodes_input(path: &Path) -> Result<Vec<crate::policy::OfflineNode>, ErrorObject> {
    use std::io::Read as _;

    let handle = std::fs::File::open(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!("Could not open {}: {error}.", path.display()),
        )
        .with_hint("Check the --nodes fixture file path and permissions.")
    })?;
    let mut bytes = Vec::new();
    let limit = (MAX_POLICY_DRAFT_BYTES as u64) + 1;
    handle
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("Could not read {}: {error}.", path.display()),
            )
            .with_hint("Check that the --nodes path is a readable file.")
        })?;
    parse_offline_nodes_bytes(&bytes)
}

fn parse_offline_nodes_bytes(bytes: &[u8]) -> Result<Vec<crate::policy::OfflineNode>, ErrorObject> {
    if bytes.len() > MAX_POLICY_DRAFT_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The offline nodes fixture is larger than the {} byte limit.",
                MAX_POLICY_DRAFT_BYTES
            ),
        )
        .with_hint("Pass a smaller JSON nodes fixture file."));
    }
    crate::policy::parse_offline_nodes(bytes)
}

fn format_policy_explain(view: &crate::policy::ExplainView) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if let Some(network) = &view.network {
        let _ = writeln!(out, "network: {}", network.suffix);
    }
    let verdict = match view.allowed {
        Some(true) => "allowed",
        Some(false) => "denied",
        None => "unknown",
    };
    match view.direction.as_deref() {
        Some(direction) => {
            let _ = writeln!(out, "verdict: {verdict} ({direction})");
        }
        None => {
            let _ = writeln!(out, "verdict: {verdict}");
        }
    }
    let _ = writeln!(out, "query: {} -> {} {}", view.src, view.dst, view.port);
    if let Some(published) = view.published {
        let _ = writeln!(out, "published: {}", if published { "yes" } else { "no" });
    }
    if let Some(route) = view.route.as_deref() {
        match view.via.as_deref() {
            Some(via) => {
                let _ = writeln!(out, "route: {route} (via {via})");
            }
            None => {
                let _ = writeln!(out, "route: {route}");
            }
        }
    }
    let _ = writeln!(out, "reason: {}", view.reason);
    let _ = writeln!(out, "map version: {}", view.map_version);
    out
}

fn print_policy_explain(json: bool, view: &crate::policy::ExplainView) {
    if json {
        print_json(view);
        return;
    }
    print!("{}", format_policy_explain(view));
}

fn format_policy_draft_check(view: &crate::policy::DraftCheckView) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if let Some(network) = &view.network {
        let _ = writeln!(out, "network: {}", network.suffix);
    }
    let _ = writeln!(out, "valid: {}", if view.valid { "yes" } else { "no" });
    let widening = match view.widening {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let _ = writeln!(out, "widening: {widening}");
    let _ = writeln!(out, "scope: {}", view.diff.scope);
    if !view.errors.is_empty() {
        let _ = writeln!(out, "errors:");
        for error in &view.errors {
            let _ = writeln!(out, "  - {error}");
        }
    }
    if !view.tests.is_empty() {
        let passed = view
            .tests
            .iter()
            .filter(|test| test.passed == Some(true) && test.pairs > 0)
            .count();
        let unmatched = view
            .tests
            .iter()
            .filter(|test| test.passed.is_none() || test.pairs == 0)
            .count();
        if unmatched > 0 {
            let _ = writeln!(
                out,
                "tests: {passed}/{} passed ({unmatched} matched no pair)",
                view.tests.len()
            );
        } else {
            let _ = writeln!(out, "tests: {passed}/{} passed", view.tests.len());
        }
        for test in &view.tests {
            let status = match test.passed {
                Some(true) if test.pairs > 0 => "pass",
                Some(false) => "fail",
                _ => "unmatched",
            };
            let _ = write!(
                out,
                "  [{status}] {} -> {} {} (expect {}, {} pairs)",
                test.src, test.dst, test.port, test.expect, test.pairs
            );
            if let Some(note) = test.note.as_deref() {
                let _ = write!(out, " -- {note}");
            }
            let _ = writeln!(out);
        }
    }
    let truncated = if view.diff.truncated {
        " (truncated)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "diff: +{} -{}{truncated}",
        view.diff.added.len(),
        view.diff.removed.len()
    );
    for entry in &view.diff.added {
        let _ = writeln!(
            out,
            "  + {} -> {}: {}",
            entry.src,
            entry.dst,
            entry.ports.join(", ")
        );
    }
    for entry in &view.diff.removed {
        let _ = writeln!(
            out,
            "  - {} -> {}: {}",
            entry.src,
            entry.dst,
            entry.ports.join(", ")
        );
    }
    if !view.routes.is_empty() {
        let _ = writeln!(out, "routes:");
        for route in &view.routes {
            let _ = writeln!(out, "  - {route}");
        }
    }
    if !view.endpoints.is_empty() {
        let _ = writeln!(out, "endpoints:");
        for endpoint in &view.endpoints {
            let _ = writeln!(out, "  - {endpoint}");
        }
    }
    if !view.notes.is_empty() {
        let _ = writeln!(out, "notes:");
        for note in &view.notes {
            let _ = writeln!(out, "  - {note}");
        }
    }
    out
}

fn print_policy_draft_check(json: bool, view: &crate::policy::DraftCheckView) {
    if json {
        print_json(view);
        return;
    }
    print!("{}", format_policy_draft_check(view));
}

fn print_proxy(json: bool, view: &ProxyView) {
    if json {
        print_json(view);
        return;
    }
    println!("http proxy    {}", view.http_url);
    println!("socks5 proxy  {}", view.socks5_url);
}

fn format_ping_line(view: &PingView) -> String {
    let path = view.path.as_deref().unwrap_or("unknown path");
    let took = match view.elapsed_ms {
        0 => String::from("under 1 ms"),
        ms => format!("{ms} ms"),
    };
    format!(
        "pong from {} ({}) via {path} in {took}",
        view.name, view.node
    )
}

fn format_ping_summary(elapsed_ms: &[u64]) -> Option<String> {
    if elapsed_ms.len() <= 1 {
        return None;
    }
    let min = *elapsed_ms.iter().min()?;
    let max = *elapsed_ms.iter().max()?;
    let sum: u128 = elapsed_ms.iter().map(|&ms| u128::from(ms)).sum();
    let avg = (sum / elapsed_ms.len() as u128) as u64;
    Some(format!(
        "{} replies, rtt min/avg/max = {min}/{avg}/{max} ms",
        elapsed_ms.len()
    ))
}

fn print_ping(json: bool, view: &PingView) {
    if json {
        print_json(view);
        return;
    }
    println!("{}", format_ping_line(view));
}

#[derive(Debug, PartialEq, Eq)]
enum RequestAction {
    Submit {
        target: String,
        proto: &'static str,
        port: u16,
        reason: String,
    },
    List {
        id: Option<String>,
    },
}

fn parse_request_args(
    target: Option<&str>,
    reason: Option<&str>,
    udp: bool,
    list: bool,
    id: Option<&str>,
) -> Result<RequestAction, ErrorObject> {
    if list || id.is_some() || target.is_none() {
        if target.is_some() || reason.is_some() || udp {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "Cannot combine --list or --id with a new request target, --reason, or --udp.",
            )
            .with_hint(
                "Run `latchet request <target>:<port> --reason \"...\"` to submit a request, or `latchet request --list` to check status.",
            ));
        }
        if let Some(id_val) = id {
            latchet_proto::control::validate_access_request_id(id_val).map_err(|_| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    format!("Request id {id_val:?} is not valid."),
                )
                .with_hint("Use an id returned by `latchet request` or `latchet request --list`.")
            })?;
        }
        return Ok(RequestAction::List {
            id: id.map(str::to_owned),
        });
    }

    let raw_target = target.expect("checked Some above").trim();
    let (host_part, port_part) = raw_target.rsplit_once(':').ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Target {raw_target:?} must include a port as TARGET:PORT."),
        )
        .with_hint("Write the target as `db:5432`, `api.internal:443`, or `<node-id>:5432`.")
    })?;
    let port: u16 = port_part.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("Port {port_part:?} must be an integer between 1 and 65535."),
        )
        .with_hint("Write the target as `db:5432` with a port from 1 to 65535.")
    })?;
    let normalized_host = host_part.trim().trim_end_matches('.').to_ascii_lowercase();
    latchet_proto::control::validate_access_request_target(&normalized_host).map_err(|error| {
        ErrorObject::new(ErrorCode::InvalidArgument, error.message).with_hint(
            "Use a node name (like `db`), a custom name (like `api.internal`), or a 64-character hex NodeId.",
        )
    })?;
    let raw_reason = reason.ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A reason is required when submitting an access request.",
        )
        .with_hint("Pass `--reason \"why this node needs access\"`.")
    })?;
    latchet_proto::control::validate_access_request_text(
        raw_reason,
        latchet_proto::limits::MAX_ACCESS_REQUEST_REASON_LEN,
        "reason",
    )
    .map_err(|error| {
        ErrorObject::new(ErrorCode::InvalidArgument, error.message).with_hint(
            "Provide a single-line reason between 1 and 512 UTF-8 bytes without control characters.",
        )
    })?;
    Ok(RequestAction::Submit {
        target: normalized_host,
        proto: if udp { "udp" } else { "tcp" },
        port,
        reason: raw_reason.to_owned(),
    })
}

fn print_access_request_submit(json: bool, view: &AccessRequestSubmitView) {
    if json {
        print_json(view);
        return;
    }
    if view.deduplicated {
        println!(
            "Access request for {}:{} ({}) is already pending (id: {}).",
            view.target, view.port, view.proto, view.id
        );
    } else {
        println!(
            "Requested {} access to {}:{} (id: {}). Waiting for an administrator to approve.",
            view.proto, view.target, view.port, view.id
        );
    }
}

fn print_stats(stats: &NodeStats) {
    println!("UDP datagrams dropped");
    println!("  Reassembly timed out: {}", stats.udp_reassembly_timeout);
    println!("  Reassembly limit reached: {}", stats.udp_reassembly_limit);
    println!("  Invalid fragments: {}", stats.udp_invalid_fragment);
    println!("  Send failed: {}", stats.udp_send_dropped);
    println!("  Delivery failed: {}", stats.udp_receive_dropped);
}

fn find_access_request(
    asked: Asked<AccessRequestsView>,
    wanted_id: &str,
) -> Result<
    (
        AccessRequestItemView,
        Option<crate::daemon::view::NetworkView>,
    ),
    ErrorObject,
> {
    let not_found = || {
        ErrorObject::new(
            ErrorCode::NotFound,
            format!("No access request with id {wanted_id} was found for this node."),
        )
        .with_hint("Run `latchet request --list` to see this node's access requests.")
    };
    match asked {
        Asked::One(view) => view
            .requests
            .into_iter()
            .find(|item| item.id == wanted_id)
            .map(|item| (item, None))
            .ok_or_else(not_found),
        Asked::Several(answers) => {
            let (mut answered, mut failed) = (false, None);
            for one in answers {
                match one.answer {
                    Ok(view) => {
                        answered = true;
                        if let Some(item) =
                            view.requests.into_iter().find(|item| item.id == wanted_id)
                        {
                            return Ok((item, Some(one.network)));
                        }
                    }
                    Err(error) => {
                        eprintln!("{}: {}", one.network.suffix, error.message);
                        failed = Some(error);
                    }
                }
            }
            if let Some(error) = failed.filter(|_| !answered) {
                return Err(error);
            }
            Err(not_found())
        }
    }
}

fn format_access_request_item(
    item: &AccessRequestItemView,
    network: Option<&crate::daemon::view::NetworkView>,
) -> String {
    let mut line = String::new();
    if let Some(network) = network {
        line.push_str(&format!("network {}\n", network.suffix));
    }
    line.push_str(&format!(
        "{}  {:<8} {}:{} ({})  {}",
        item.id, item.status, item.target, item.port, item.proto, item.reason
    ));
    if let Some(note) = &item.note {
        line.push_str(&format!("  [note: {note}]"));
    }
    line
}

fn print_access_request_item(
    json: bool,
    item: &AccessRequestItemView,
    network: Option<&crate::daemon::view::NetworkView>,
) {
    if json {
        if let Some(network) = network {
            let mut value = json!(item);
            value["network"] = json!(network);
            print_json(&value);
        } else {
            print_json(item);
        }
        return;
    }
    println!("{}", format_access_request_item(item, network));
}

fn print_access_requests(view: &AccessRequestsView) {
    if view.requests.is_empty() {
        println!("no access requests");
        return;
    }
    for item in &view.requests {
        print_access_request_item(false, item, None);
    }
}

fn print_events(json: bool, view: &EventsView, labels: &std::collections::HashMap<String, String>) {
    if json {
        print_json(view);
        return;
    }
    let events = &view.events;
    if events.is_empty() {
        println!("no events yet");
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    for event in events {
        let age = now.saturating_sub(event.ts);
        println!("{}", event_line(event, age, labels));
    }
}

fn event_network_label<'a>(
    event: &'a EventView,
    labels: &'a std::collections::HashMap<String, String>,
) -> Option<&'a str> {
    event
        .network
        .as_deref()
        .map(|id| labels.get(id).map(String::as_str).unwrap_or(id))
}

fn event_line(
    event: &EventView,
    age: u64,
    labels: &std::collections::HashMap<String, String>,
) -> String {
    let port = event
        .port
        .map_or_else(|| "?".to_owned(), |port| port.to_string());
    let node = event
        .node
        .as_deref()
        .map_or_else(|| "unknown".to_owned(), short_key);
    let network = event_network_label(event, labels);
    let prefix = match network {
        Some(label) => format!("[{label}] "),
        None => String::new(),
    };
    match event.kind.as_str() {
        "tun" | "network" => format!(
            "{prefix}{:<6} {}",
            age_text(age),
            event.message.as_deref().unwrap_or(&event.result)
        ),
        "ingress" => format!(
            "{prefix}{:<6} {:<13} {}:{}  from {} via ingress {}",
            age_text(age),
            event.result,
            event.proto,
            port,
            event.source.as_deref().unwrap_or("unknown source"),
            event.ingress.as_deref().unwrap_or("unknown")
        ),
        "udp_drop" => format!(
            "{prefix}{:<6} {}:{}  dropped ({}, peer {})",
            age_text(age),
            event.proto,
            port,
            event.result,
            event.name.as_deref().unwrap_or(&node)
        ),
        "access_request" => format!(
            "{prefix}{:<6} access request {:<8} {}:{} on {}  {}",
            age_text(age),
            event.result,
            event.proto,
            port,
            event.name.as_deref().unwrap_or("unknown"),
            event.message.as_deref().unwrap_or("")
        ),
        _ => {
            if let Some(id) = event.network.as_deref() {
                if let Some(suffix) = labels.get(id) {
                    return format!(
                        "[{suffix}] {}",
                        connection_line_unlabeled(event, age, &port, &node)
                    );
                }
            }
            connection_line(event, age, &port, &node)
        }
    }
}

/// One connection event: `to` the peer this node dialled, `from` the peer that
/// dialled this node.
fn connection_line(event: &EventView, age: u64, port: &str, node: &str) -> String {
    let body = connection_line_unlabeled(event, age, port, node);
    match event.network.as_deref() {
        Some(label) => format!("[{label}] {body}"),
        None => body,
    }
}

fn connection_line_unlabeled(event: &EventView, age: u64, port: &str, node: &str) -> String {
    let word = if event.direction.as_deref() == Some("outbound") {
        "to"
    } else {
        "from"
    };
    format!(
        "{:<6} {:<13} {}:{port}  {word} {} ({node})",
        age_text(age),
        event.result,
        event.proto,
        event.name.as_deref().unwrap_or("unknown"),
    )
}

fn age_text(seconds: u64) -> String {
    if seconds < 2 {
        return String::from("now");
    }
    if seconds < 60 {
        return format!("{seconds}s ago");
    }
    if seconds < 3600 {
        return format!("{}m ago", seconds / 60);
    }
    format!("{}h ago", seconds / 3600)
}

fn short_key(key: &str) -> String {
    key.chars().take(10).collect()
}

fn write_report_with_style(
    json: bool,
    report: &doctor::Report,
    out: &mut impl std::io::Write,
    style: Style,
) {
    if json {
        write_json(out, report);
        return;
    }
    let _ = write!(out, "{}", format_report_with_style(report, style));
}

#[cfg(test)]
fn format_report(report: &doctor::Report) -> String {
    format_report_with_style(report, Style::plain())
}

fn format_report_with_style(report: &doctor::Report, style: Style) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if let Some(notice) = &report.notice {
        let _ = writeln!(out, "{} {notice}", style.warn("Note:"));
    }
    let width = report
        .checks
        .iter()
        .map(|check| check.name.chars().count())
        .max()
        .unwrap_or(10)
        .max(10);
    let mut ok_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;
    for check in &report.checks {
        let verdict = match check.verdict {
            Verdict::Ok => {
                ok_count += 1;
                style.pad_left("ok", 4, Style::ok)
            }
            Verdict::Warn => {
                warn_count += 1;
                style.pad_left("warn", 4, Style::warn)
            }
            Verdict::Fail => {
                fail_count += 1;
                style.pad_left("fail", 4, Style::error)
            }
        };
        let _ = writeln!(out, "{:<width$} {verdict} {}", check.name, check.message);
        if check.verdict != Verdict::Ok && !check.hint.is_empty() {
            let _ = writeln!(
                out,
                "{:<width$}      {}",
                "",
                style.dim(&format!("fix: {}", check.hint))
            );
        }
        if check.verdict != Verdict::Ok {
            if let Some(url) = crate::docs_link::url_for_check(&check.name, check.code.as_deref()) {
                let _ = writeln!(
                    out,
                    "{:<width$}      {}",
                    "",
                    style.dim(&format!("docs: {url}"))
                );
            }
        }
    }
    if !report.relays.is_empty() {
        let _ = writeln!(out, "{}", style.bold("Relays:"));
        let id_width = report
            .relays
            .iter()
            .map(|relay| relay.id.chars().count())
            .max()
            .unwrap_or(8)
            .max(8);
        for relay in &report.relays {
            if relay.reachable {
                let rtt = relay
                    .rtt_ms
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| String::from("-"));
                let _ = writeln!(
                    out,
                    "  {:<id_width$} {}    {rtt}",
                    relay.id,
                    style.ok("reachable")
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {:<id_width$} {}",
                    relay.id,
                    style.error("unreachable")
                );
            }
        }
    }
    let ok_summary = if ok_count > 0 {
        style.ok(&format!("{ok_count} ok"))
    } else {
        format!("{ok_count} ok")
    };
    let warn_summary = if warn_count > 0 {
        style.warn(&format!("{warn_count} warn"))
    } else {
        format!("{warn_count} warn")
    };
    let fail_summary = if fail_count > 0 {
        style.error(&format!("{fail_count} fail"))
    } else {
        format!("{fail_count} fail")
    };
    let _ = writeln!(
        out,
        "{} {ok_summary}, {warn_summary}, {fail_summary}.",
        style.bold("Summary:")
    );
    out
}

pub(crate) fn print_json<T: serde::Serialize>(value: &T) {
    let mut stdout = std::io::stdout().lock();
    write_json(&mut stdout, value);
}

fn write_json<T: serde::Serialize>(out: &mut impl std::io::Write, value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => {
            let _ = writeln!(out, "{text}");
        }
        Err(error) => eprintln!("error: the answer could not be encoded: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The help of --dns names how each system is connected, and the help
    /// of local-proxy says that routed addresses go through it too.
    #[test]
    fn the_help_names_every_system_and_what_the_local_proxy_carries() {
        use clap::CommandFactory as _;
        let mut command = Cli::command();
        command.build();
        let up = command.find_subcommand("up").expect("up");
        let dns = up
            .get_arguments()
            .find(|argument| argument.get_id() == "dns")
            .and_then(|argument| argument.get_long_help())
            .expect("dns help")
            .to_string();
        for system in ["macOS", "Windows", "Linux"] {
            assert!(dns.contains(system), "{system}: {dns}");
        }
        let proxy = command.find_subcommand("local-proxy").expect("local-proxy");
        let about = format!(
            "{} {}",
            proxy.get_about().expect("about"),
            proxy.get_long_about().expect("long about")
        );
        assert!(about.contains("routed addresses"), "{about}");
        assert!(about.contains("routes this node may use"), "{about}");
    }

    /// A full network turns the join away for good; doctor says so instead
    /// of calling the key unverified.
    #[test]
    fn a_full_network_is_a_rejected_join_in_doctor() {
        let error = ErrorObject::new(ErrorCode::NodeLimit, "The network is full.");
        match classify_start_failure(TokenState::Unverified, true, &error) {
            TokenState::Rejected { code, .. } => assert_eq!(code, "node_limit"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            classify_start_failure(TokenState::Unverified, false, &error),
            TokenState::Unverified
        ));
    }

    #[test]
    fn a_name_note_says_when_names_are_broken() {
        use crate::tun_names::{Note, NoteLevel};
        let note = |level| Note {
            place: String::from("hosts, line 3"),
            did: String::from("left alone."),
            todo: String::from("Delete that line."),
            level,
        };
        assert_eq!(
            note_text(&note(NoteLevel::Hint)),
            "hosts, line 3: left alone. Delete that line."
        );
        assert_eq!(
            note_text(&note(NoteLevel::Error)),
            "names broken: hosts, line 3: left alone. Delete that line."
        );
    }

    /// The human line and the JSON state use the same word for every state
    /// the daemon reports, and `ready` is set only for a registered node.
    #[test]
    fn the_human_control_line_uses_the_json_state_word() {
        for state in [
            "connecting",
            "registered",
            "reconnecting",
            "failed",
            "stopped",
        ] {
            let control = ControlView {
                state: state.to_owned(),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            };
            assert!(control_text(&control).starts_with(state), "{state}");
        }
    }

    fn minimal_status_view(control: ControlView) -> StatusView {
        let mut view: StatusView = serde_json::from_value(json!({
            "version": "t", "node": "n", "control": {"state": "registered"},
            "ready": false, "map_version": 1, "peers": 0, "published": 0,
            "state_dir": "/s", "socket": "", "started_unix": 0, "router": false
        }))
        .expect("status");
        view.control = control;
        view
    }

    #[test]
    fn failed_control_status_shows_recovery_hint_and_docs_link() {
        let error = ErrorObject::new(ErrorCode::NodeRemoved, "node was removed");
        let view = minimal_status_view(ControlView {
            state: String::from("failed"),
            attempt: None,
            delay_ms: None,
            code: Some(error.code.as_str().to_owned()),
            error: Some(error.clone()),
        });
        let lines = status_lines(&view);
        let control_lines: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .filter(|line| line.starts_with("control  "))
            .collect();
        assert_eq!(
            control_lines,
            vec![
                "control  failed: node was removed",
                &format!("control  {}", error.hint),
                &format!(
                    "control  docs: {}",
                    crate::docs_link::url_for_code(ErrorCode::NodeRemoved)
                ),
            ]
        );
    }

    #[test]
    fn failed_control_status_skips_empty_or_whitespace_hint() {
        for blank in ["", "   \t "] {
            let error = ErrorObject::new(ErrorCode::JoinSecretRequired, "join secret required")
                .with_hint(blank);
            let view = minimal_status_view(ControlView {
                state: String::from("failed"),
                attempt: None,
                delay_ms: None,
                code: Some(error.code.as_str().to_owned()),
                error: Some(error),
            });
            let lines = status_lines(&view);
            let control_lines: Vec<&str> = lines
                .iter()
                .map(String::as_str)
                .filter(|line| line.starts_with("control  "))
                .collect();
            assert_eq!(
                control_lines,
                vec![
                    "control  failed: join secret required",
                    &format!(
                        "control  docs: {}",
                        crate::docs_link::url_for_code(ErrorCode::JoinSecretRequired)
                    ),
                ]
            );
        }
    }

    #[test]
    fn failed_control_status_without_error_object_shows_failed_only() {
        let view = minimal_status_view(ControlView {
            state: String::from("failed"),
            attempt: None,
            delay_ms: None,
            code: None,
            error: None,
        });
        let lines = status_lines(&view);
        let control_lines: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .filter(|line| line.starts_with("control  "))
            .collect();
        assert_eq!(control_lines, vec!["control  failed"]);
    }

    #[test]
    fn peer_relay_status_line_formats_all_states_without_prefix_and_aligns_in_status() {
        let base = |state: &str| crate::daemon::view::PeerRelayView {
            state: state.to_owned(),
            local_enabled: state != "disabled_local",
            admin_allowed: matches!(state, "forwarding" | "standby"),
            active_sessions: if state == "forwarding" { 3 } else { 0 },
            max_sessions: 64,
            rate_bps: if state == "forwarding" { 403 * 1024 } else { 0 },
            forwarded_bytes_in: 0,
            forwarded_bytes_out: if state == "forwarding" {
                20 * 1024 * 1024
            } else {
                0
            },
            forwarded_packets: 0,
            dropped_congestion: 0,
        };

        assert_eq!(
            peer_relay_status_line(&base("forwarding"), false),
            "forwarding (3/64 sessions, 403 KiB/s, 20.0 MiB relayed)"
        );
        assert_eq!(
            peer_relay_status_line(&base("standby"), false),
            "standby (on, 0/64 sessions)"
        );
        assert_eq!(
            peer_relay_status_line(&base("disabled_local"), false),
            "off (disabled locally; run latchet set relay on to enable)"
        );
        assert_eq!(
            peer_relay_status_line(&base("disabled_local"), true),
            "off (change the start command or config file to enable)"
        );
        assert_eq!(
            peer_relay_status_line(&base("excluded_admin"), false),
            "ineligible"
        );
        assert_eq!(
            peer_relay_status_line(&base("ineligible"), false),
            "ineligible"
        );

        let mut view = minimal_status_view(ControlView {
            state: String::from("registered"),
            attempt: None,
            delay_ms: None,
            code: None,
            error: None,
        });
        view.peer_relay = Some(base("ineligible"));
        let lines = status_lines(&view);
        assert!(
            lines.iter().any(|line| line == "relay    ineligible"),
            "expected aligned relay line in {lines:?}"
        );
    }

    #[test]
    fn status_update_line_shows_upgrade_command_when_available() {
        let mut view = minimal_status_view(ControlView {
            state: String::from("registered"),
            attempt: None,
            delay_ms: None,
            code: None,
            error: None,
        });
        view.update_available = Some(String::from("0.2.8"));

        for (cmd, expected) in [
            (
                Some("latchet update"),
                "update   0.2.8 is available, run: latchet update",
            ),
            (
                Some("brew upgrade latchet-dev/tap/latchet"),
                "update   0.2.8 is available, run: brew upgrade latchet-dev/tap/latchet",
            ),
            (
                Some("winget upgrade Latchet.Latchet"),
                "update   0.2.8 is available, run: winget upgrade Latchet.Latchet",
            ),
            (None, "update   0.2.8 is available"),
        ] {
            let lines = status_lines_with_upgrade_command(&view, cmd);
            assert!(
                lines.iter().any(|line| line == expected),
                "expected {expected:?} in {lines:?}"
            );
        }
    }

    #[test]
    fn the_json_status_carries_a_ready_flag() {
        let view: StatusView = serde_json::from_value(json!({
            "version": "t", "node": "n", "control": {"state": "registered"},
            "ready": true, "map_version": 1, "peers": 0, "published": 0,
            "state_dir": "/s", "socket": "", "started_unix": 0, "router": false
        }))
        .expect("status");
        assert!(view.ready);
        assert!(serde_json::to_value(&view).expect("json")["ready"] == true);
    }

    #[test]
    fn the_json_error_carries_a_link_to_its_troubleshooting_section() {
        let error = ErrorObject::new(ErrorCode::PolicyDenied, "No rule allows this.");
        let value: Value = serde_json::from_str(&error_json(&error)).expect("json");
        assert_eq!(value["code"], "policy_denied");
        assert_eq!(
            value["docs_url"],
            format!("{}/troubleshooting#policy_denied", naming::docs_base())
        );
    }

    #[test]
    fn port_lists_ranges_and_mixes_expand_in_order() {
        assert_eq!(
            parse_port_list("47984,47989,48010").expect("list"),
            vec![47984, 47989, 48010]
        );
        assert_eq!(
            parse_port_list("47998-48000").expect("range"),
            vec![47998, 47999, 48000]
        );
        assert_eq!(
            parse_port_list("47984,47998-48000").expect("mix"),
            vec![47984, 47998, 47999, 48000]
        );
        assert!(!is_port_list("47984"));
        assert!(is_port_list("47984,47989") && is_port_list("1-2"));
    }

    #[test]
    fn a_star_the_shell_expanded_is_explained() {
        let parse = |args: &[&str]| {
            let all = [&["latchet", "expose", "add"], args].concat();
            match Cli::try_parse_from(all).expect("parses").command {
                Command::Expose {
                    action: Some(ExposeAction::Add { ports, extra, .. }),
                    ..
                } => refuse_file_names(&ports, &extra),
                other => panic!("unexpected command {other:?}"),
            }
        };
        for good in [
            &["all"][..],
            &["*"],
            &["80"],
            &["80,443"],
            &["80", "127.0.0.1:8080"],
        ] {
            parse(good).expect("accepted");
        }
        for bad in [
            &["Cargo.toml"][..],
            &["a", "b"],
            &["a", "b", "c"],
            &["80", "b", "c"],
        ] {
            let error = parse(bad).expect_err("refused");
            assert!(error.hint.contains("the word all"), "{}", error.hint);
        }
        assert!(all_takes_no_options(true, false).is_err());
        assert!(all_takes_no_options(false, true).is_err());
    }

    #[test]
    fn bad_port_lists_name_the_problem_and_carry_a_hint() {
        let too_many = (1..=65)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(",");
        for (text, needle) in [
            ("48000-47998", "runs downwards"),
            ("100,101,100", "Port 100 appears more than once"),
            ("100-102,101", "Port 101 appears more than once"),
            (too_many.as_str(), "at most 64"),
            ("1-100", "at most that many"),
            ("100,,101", "is not a port number"),
            ("100-", "is not a port number"),
            ("0,1", "Port 0"),
            ("70000,1", "is not a port number"),
        ] {
            let error = parse_port_list(text).expect_err(text);
            assert_eq!(error.code, ErrorCode::InvalidArgument, "{text}");
            assert!(error.message.contains(needle), "{text}: {}", error.message);
            assert!(!error.hint.is_empty(), "{text}");
        }
        let sixty_four = (1..=64)
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(parse_port_list(&sixty_four).expect("64 ports").len(), 64);
    }

    #[test]
    fn a_forward_of_a_list_without_a_node_port_reuses_the_ports() {
        assert_eq!(
            forward_plan("47984,47989", Some("gamepc"), None, None, false).expect("plan"),
            ForwardPlan::Many {
                node: String::from("gamepc"),
                pairs: vec![(47984, 47984), (47989, 47989)],
                udp: false,
            }
        );
    }

    #[test]
    fn a_forward_of_a_list_maps_ports_in_order() {
        assert_eq!(
            forward_plan(
                "57984,57989,58010",
                Some("gamepc:47984,47989,48010"),
                None,
                None,
                false
            )
            .expect("plan"),
            ForwardPlan::Many {
                node: String::from("gamepc"),
                pairs: vec![(57984, 47984), (57989, 47989), (58010, 48010)],
                udp: false,
            }
        );
        assert_eq!(
            forward_plan("58000-58002", Some("gamepc:48000-48002"), None, None, true)
                .expect("UDP range"),
            ForwardPlan::Many {
                node: String::from("gamepc"),
                pairs: vec![(58000, 48000), (58001, 48001), (58002, 48002)],
                udp: true,
            }
        );
    }

    #[test]
    fn a_forward_of_a_list_refuses_a_count_mismatch_and_other_listeners() {
        let mismatch = forward_plan("1001,1002", Some("gamepc:2001"), None, None, false)
            .expect_err("count mismatch");
        assert!(mismatch.message.contains("counts must be equal"));
        assert!(!mismatch.hint.is_empty());
        let missing = forward_plan("1001,1002", None, None, None, false).expect_err("no node");
        assert!(!missing.hint.is_empty());
        let via = forward_plan(
            "1001,1002",
            Some("10.0.0.5:80,81"),
            None,
            Some("router"),
            false,
        )
        .expect_err("--via");
        assert!(via.message.contains("--via") && !via.hint.is_empty());
        let unix = forward_plan(
            "1001,1002",
            Some("gamepc"),
            Some(Path::new("/tmp/a.sock")),
            None,
            false,
        )
        .expect_err("--unix");
        assert_eq!(unix.code, ErrorCode::InvalidArgument);
        let duplicate = forward_plan("1001,1002", Some("gamepc:2001,2001"), None, None, false)
            .expect_err("duplicate remote port");
        assert!(duplicate.message.contains("Port 2001"));
    }

    #[test]
    fn an_expose_of_a_list_takes_no_rename_and_only_a_host_target() {
        let params =
            expose_many_params(&[1, 2], None, Some("10.0.0.4"), true, false).expect("params");
        assert_eq!(
            params,
            json!({ "ports": [1, 2], "host": "10.0.0.4", "proto": "udp" })
        );
        let params = expose_many_params(&[1, 2], None, None, false, true).expect("params");
        assert_eq!(params["proxy_protocol"], json!(true));
        assert_eq!(params["host"], Value::Null);
        for error in [
            expose_many_params(&[1, 2], Some(9), None, false, false).expect_err("--as"),
            expose_many_params(&[1, 2], None, Some("10.0.0.4:80"), false, false)
                .expect_err("--target with a port"),
        ] {
            assert_eq!(error.code, ErrorCode::InvalidArgument);
            assert!(!error.hint.is_empty());
        }
    }

    #[test]
    fn set_takes_a_setting_and_a_value() {
        for name in crate::daemon::settings::NAMES {
            let command = Cli::try_parse_from(["latchet", "set", name, "on"])
                .expect("set command")
                .command;
            let Command::Set {
                name: parsed,
                value,
                ..
            } = command
            else {
                panic!("expected set command");
            };
            assert_eq!(parsed, *name);
            assert_eq!(value, "on");
        }
        assert!(Cli::try_parse_from(["latchet", "set", "exit", "on"]).is_err());
        assert!(Cli::try_parse_from(["latchet", "set", "router"]).is_err());
        assert!(Cli::try_parse_from(["latchet", "set"]).is_err());
        // Only `latchet set relay off|on` is accepted; `--relay=` on `set` is explicitly refused.
        assert!(Cli::try_parse_from(["latchet", "set", "--relay=off"]).is_err());
        assert!(Cli::try_parse_from(["latchet", "set", "--relay", "off"]).is_err());
        assert!(Cli::try_parse_from(["latchet", "up", "--relay=off"]).is_ok());
        assert!(Cli::try_parse_from(["latchet", "up", "--relay=on"]).is_ok());
    }

    #[test]
    fn a_command_names_one_network_and_logout_one_or_all() {
        for line in [
            "status --network beta-owl",
            "status --ready --network beta-owl",
            "peers --network beta-owl",
            "services --network beta-owl",
            "routes --network beta-owl",
            "expose add 5432 --network beta-owl",
            "expose list --network beta-owl",
            "forward add 5432 db:5432 --network beta-owl",
            "set exit-node on --network beta-owl",
            "ping db --network beta-owl",
            "nc db 5432 --network beta-owl",
            "logout --network beta-owl",
            "logout --all",
        ] {
            let args = std::iter::once("latchet").chain(line.split(' '));
            assert!(Cli::try_parse_from(args).is_ok(), "{line}");
        }
        for line in ["logout --network beta-owl --all", "down --network beta-owl"] {
            let args = std::iter::once("latchet").chain(line.split(' '));
            assert!(Cli::try_parse_from(args).is_err(), "{line}");
        }
    }

    #[test]
    fn expose_and_forward_take_add_del_or_nothing() {
        for args in [
            vec!["latchet", "expose"],
            vec!["latchet", "expose", "del", "22"],
            vec!["latchet", "forward"],
            vec!["latchet", "forward", "del", "8080"],
            vec!["latchet", "forward", "add", "8080", "db:5432"],
        ] {
            Cli::try_parse_from(&args).unwrap_or_else(|error| panic!("{args:?}: {error}"));
        }
        for args in [
            vec!["latchet", "expose", "22"],
            vec!["latchet", "unexpose", "22"],
            vec!["latchet", "forward", "8080", "db:5432"],
            vec!["latchet", "unforward", "8080"],
        ] {
            assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn the_single_port_commands_parse_as_before() {
        let command = Cli::try_parse_from(["latchet", "expose", "add", "8000", "--as", "80"])
            .expect("expose command");
        let Command::Expose {
            action: Some(ExposeAction::Add { ports, as_port, .. }),
            ..
        } = command.command
        else {
            panic!("expected expose command");
        };
        assert!(!is_port_list(&ports));
        assert_eq!(parse_port_list(&ports).expect("one port"), vec![8000]);
        assert_eq!(as_port, Some(80));
    }

    #[test]
    fn expose_add_takes_the_target_as_a_second_argument() {
        let command = Cli::try_parse_from(["latchet", "expose", "add", "8000", "127.0.0.1:8080"])
            .expect("expose with a target argument");
        let Command::Expose {
            action: Some(ExposeAction::Add {
                target_arg, target, ..
            }),
            ..
        } = command.command
        else {
            panic!("expected expose add");
        };
        assert_eq!(target_arg.as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(target, None);
        assert!(Cli::try_parse_from([
            "latchet",
            "expose",
            "add",
            "8000",
            "127.0.0.1:8080",
            "--target",
            "127.0.0.1:9000",
        ])
        .is_err());
    }

    #[test]
    fn the_common_short_names_parse() {
        for argv in [
            &["latchet", "expose", "rm", "8000"][..],
            &["latchet", "expose", "remove", "8000"],
            &["latchet", "forward", "rm", "18000"],
            &["latchet", "expose", "ls"],
            &["latchet", "expose", "list"],
            &["latchet", "forward", "ls"],
        ] {
            Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
        }
        let command = Cli::try_parse_from(["latchet", "logout"]).expect("logout");
        assert!(matches!(command.command, Command::Logout { .. }));
        // `down` only stops the daemon; logging out has the one command above.
        assert!(Cli::try_parse_from(["latchet", "down", "--logout"]).is_err());
        let command = Cli::try_parse_from(["latchet", "down"]).expect("down");
        assert!(matches!(command.command, Command::Down));
    }

    #[test]
    fn the_blocked_network_hint_names_ports_from_the_endpoints_and_no_addresses() {
        let endpoint =
            |text: &str| latchet_proto::identity::ControlEndpoint::parse(text).expect("endpoint");
        let standard =
            unreachable_control_error(&[endpoint("203.0.113.9:7300"), endpoint("a.example:7300")]);
        assert_eq!(standard.code, ErrorCode::ControlUnavailable);
        assert!(
            standard.hint.contains("TCP 7300, and UDP and TCP 7301"),
            "{}",
            standard.hint
        );
        for text in [&standard.hint, &standard.message] {
            assert!(
                !text.contains("203.0.113.9") && !text.contains("a.example"),
                "{text}"
            );
        }
        let custom =
            unreachable_control_error(&[endpoint("a.example:9443"), endpoint("b.example:9444")]);
        assert!(custom.hint.contains("TCP 9443, 9444"), "{}", custom.hint);
        assert!(!custom.hint.contains("7301"), "{}", custom.hint);
    }

    #[tokio::test]
    async fn the_first_join_probe_passes_on_an_open_port_and_fails_on_a_closed_one() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let open = listener.local_addr().expect("address");
        let closed = {
            let free = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            free.local_addr().expect("address")
        };
        let endpoint = |address: std::net::SocketAddr| {
            latchet_proto::identity::ControlEndpoint::parse(&address.to_string()).expect("endpoint")
        };
        assert!(probe_first_join(&[endpoint(open)]).await.is_ok());
        // The second endpoint answers although the first does not.
        assert!(probe_first_join(&[endpoint(closed), endpoint(open)])
            .await
            .is_ok());
        let error = probe_first_join(&[endpoint(closed)])
            .await
            .expect_err("closed");
        assert_eq!(error.code, ErrorCode::ControlUnavailable);
    }

    #[test]
    fn a_loopback_forward_takes_a_port_and_a_target() {
        let plan = forward_plan("15432", Some("db:5432"), None, None, false).expect("plan");
        assert_eq!(
            plan,
            ForwardPlan::Tcp {
                local_port: 15432,
                node: String::from("db"),
                port: 5432,
            }
        );
    }

    #[test]
    fn an_explicit_udp_forward_takes_a_loopback_port_and_node() {
        let command =
            Cli::try_parse_from(["latchet", "forward", "add", "15353", "dns:53", "--udp"])
                .expect("UDP forward command")
                .command;
        let Command::Forward {
            action:
                Some(ForwardAction::Add {
                    local_port,
                    target,
                    unix,
                    via,
                    udp,
                    from: _,
                }),
            ..
        } = command
        else {
            panic!("expected forward command");
        };
        assert_eq!(
            forward_plan(
                &local_port,
                target.as_deref(),
                unix.as_deref(),
                via.as_deref(),
                udp
            )
            .expect("UDP forward plan"),
            ForwardPlan::Udp {
                local_port: 15353,
                node: String::from("dns"),
                port: 53
            },
        );
    }

    #[test]
    fn a_udp_forward_refuses_a_unix_socket_or_router() {
        for (unix, via) in [
            (Some(Path::new("/tmp/dns.sock")), None),
            (None, Some("router")),
        ] {
            let error = forward_plan("15353", Some("dns:53"), unix, via, true)
                .expect_err("conflicting UDP forward options");
            assert_eq!(error.code, ErrorCode::InvalidArgument);
            assert!(!error.hint.is_empty());
        }
    }

    #[test]
    fn a_bypass_mark_is_a_nonzero_decimal_or_hex_number() {
        assert_eq!(parse_mark("19540"), Ok(19540));
        assert_eq!(parse_mark("0x4c54"), Ok(0x4c54));
        assert_eq!(parse_mark("0X1"), Ok(1));
        for bad in ["0", "0x0", "", "-1", "0x", "4294967296", "mark"] {
            assert!(parse_mark(bad).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn a_bypass_mark_of_zero_is_refused_before_any_socket_is_touched() {
        let error = latchet_core::egress::set_bypass_mark(0).expect_err("zero is no mark");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(latchet_core::egress::bypass_mark(), None);
    }

    #[test]
    fn a_routed_forward_takes_the_router_from_the_flag() {
        let plan = forward_plan(
            "15432",
            Some("10.20.0.5:5432"),
            None,
            Some("connector1"),
            false,
        )
        .expect("plan");
        assert_eq!(
            plan,
            ForwardPlan::Via {
                local_port: 15432,
                node: String::from("connector1"),
                host: String::from("10.20.0.5"),
                port: 5432,
            }
        );
    }

    #[test]
    fn a_unix_forward_takes_its_target_as_the_only_positional() {
        let path = Path::new("/run/user/1000/latchet-db.sock");
        let plan = forward_plan("db:5432", None, Some(path), None, false).expect("plan");
        assert_eq!(
            plan,
            ForwardPlan::Unix {
                path: path.to_path_buf(),
                node: String::from("db"),
                port: 5432,
            }
        );
    }

    #[test]
    fn a_unix_forward_refuses_a_second_positional() {
        let path = Path::new("/tmp/db.sock");
        let error =
            forward_plan("18000", Some("db:5432"), Some(path), None, false).expect_err("refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!error.hint.is_empty());
    }

    #[test]
    fn a_unix_forward_refuses_a_router() {
        let path = Path::new("/tmp/db.sock");
        let error = forward_plan("db:5432", None, Some(path), Some("connector1"), false)
            .expect_err("refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!error.hint.is_empty());
    }

    #[test]
    fn a_forward_without_a_target_is_refused() {
        let error = forward_plan("18000", None, None, None, false).expect_err("refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!error.hint.is_empty());
    }

    #[test]
    fn a_forward_with_an_unusable_local_port_is_refused() {
        for bad in ["http", "0", "70000"] {
            let error = forward_plan(bad, Some("db:5432"), None, None, false).expect_err(bad);
            assert_eq!(error.code, ErrorCode::InvalidArgument, "{bad}");
            assert!(!error.hint.is_empty(), "{bad}");
        }
    }

    #[test]
    fn a_unix_path_becomes_absolute_and_keeps_its_text() {
        let relative = Path::new("db.sock");
        let result = absolute_forward_path(relative);
        if sys::local_forward::unix_forward_available() {
            let text = result.expect("path");
            let path = Path::new(&text);
            assert!(path.is_absolute(), "{text}");
            assert_eq!(path.file_name(), relative.file_name());
        } else {
            let error = result.expect_err("Unix forward is unavailable");
            assert_eq!(error.code, ErrorCode::Unsupported);
            assert!(!error.hint.is_empty());
        }
    }

    #[test]
    fn doctor_report_flag_accepts_default_or_explicit_path() {
        let default_cli = Cli::try_parse_from(["latchet", "doctor", "--report"]).expect("default");
        match default_cli.command {
            Command::Doctor { connect, report } => {
                assert!(connect.is_empty());
                assert_eq!(
                    report.as_deref(),
                    Some(Path::new(doctor::DEFAULT_DIAGNOSTIC_REPORT_PATH))
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let explicit_cli = Cli::try_parse_from([
            "latchet",
            "doctor",
            "--report",
            "/tmp/diag.json",
            "--connect",
            "api:8000",
        ])
        .expect("explicit");
        match explicit_cli.command {
            Command::Doctor { connect, report } => {
                assert_eq!(connect, vec![String::from("api:8000")]);
                assert_eq!(report.as_deref(), Some(Path::new("/tmp/diag.json")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let stdout_cli =
            Cli::try_parse_from(["latchet", "doctor", "--report", "-"]).expect("stdout report");
        match stdout_cli.command {
            Command::Doctor { connect, report } => {
                assert!(connect.is_empty());
                assert_eq!(report.as_deref(), Some(Path::new("-")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let flag_before_connect =
            Cli::try_parse_from(["latchet", "doctor", "--report", "--connect", "db:5432"])
                .expect("default before connect");
        match flag_before_connect.command {
            Command::Doctor { connect, report } => {
                assert_eq!(connect, vec![String::from("db:5432")]);
                assert_eq!(
                    report.as_deref(),
                    Some(Path::new(doctor::DEFAULT_DIAGNOSTIC_REPORT_PATH))
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn local_proxy_accepts_on_off_and_address_shorthand() {
        for value in ["on", "off", "127.0.0.1:9000"] {
            let cli = Cli::try_parse_from(["latchet", "local-proxy", value]).expect(value);
            match cli.command {
                Command::LocalProxy { action, env, .. } => {
                    assert_eq!(action.as_deref(), Some(value));
                    assert!(!env);
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
        assert!(Cli::try_parse_from(["latchet", "local-proxy", "on", "--env"]).is_err());
    }

    #[test]
    fn uninstall_flags_parse_and_user_conflicts_with_system() {
        let bare = Cli::try_parse_from(["latchet", "uninstall"]).expect("bare uninstall");
        match bare.command {
            Command::Uninstall {
                user,
                system,
                purge,
                yes,
            } => {
                assert!(!user && !system && !purge && !yes);
                assert!(!bare.json);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let full = Cli::try_parse_from([
            "latchet",
            "uninstall",
            "--user",
            "--purge",
            "--yes",
            "--json",
            "--state-dir",
            "/tmp/my-latchet",
        ])
        .expect("full user uninstall");
        assert!(full.json);
        assert_eq!(
            full.state_dir.as_deref(),
            Some(Path::new("/tmp/my-latchet"))
        );
        match full.command {
            Command::Uninstall {
                user,
                system,
                purge,
                yes,
            } => {
                assert!(user && !system && purge && yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let short_y = Cli::try_parse_from(["latchet", "uninstall", "--system", "-y"])
            .expect("system uninstall with -y");
        match short_y.command {
            Command::Uninstall {
                user,
                system,
                purge,
                yes,
            } => {
                assert!(!user && system && !purge && yes);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(Cli::try_parse_from(["latchet", "uninstall", "--user", "--system"]).is_err());
    }

    #[test]
    fn installed_daemon_error_covers_running_stopped_unjoined_and_user_installs() {
        use sys::state_dir::{InstalledDaemon, InstalledScope, InstalledState};

        let running_sys = installed_daemon_error(&InstalledDaemon {
            scope: InstalledScope::System,
            state_dir: PathBuf::from("/var/lib/latchet"),
            state: InstalledState::Running,
            registered: Some(true),
            service_installed: true,
        });
        assert_eq!(running_sys.code, ErrorCode::AlreadyRunning);
        assert!(
            running_sys
                .message
                .contains("system service is already running"),
            "{}",
            running_sys.message
        );
        assert!(
            running_sys.hint.contains("--state-dir"),
            "{}",
            running_sys.hint
        );

        let running_unjoined = installed_daemon_error(&InstalledDaemon {
            scope: InstalledScope::System,
            state_dir: PathBuf::from("/var/lib/latchet"),
            state: InstalledState::Running,
            registered: Some(false),
            service_installed: true,
        });
        assert_eq!(running_unjoined.code, ErrorCode::AlreadyRunning);
        assert!(
            running_unjoined.hint.contains("latchet login"),
            "{}",
            running_unjoined.hint
        );

        let stopped_unjoined = installed_daemon_error(&InstalledDaemon {
            scope: InstalledScope::System,
            state_dir: PathBuf::from("/var/lib/latchet"),
            state: InstalledState::Stopped,
            registered: Some(false),
            service_installed: true,
        });
        assert_eq!(stopped_unjoined.code, ErrorCode::NotRunning);
        #[cfg(unix)]
        assert!(
            stopped_unjoined.hint.ends_with("LATCHET_JOIN=KEY sh"),
            "{}",
            stopped_unjoined.hint
        );
        assert!(
            stopped_unjoined.hint.contains("latchet login"),
            "{}",
            stopped_unjoined.hint
        );
        assert!(
            stopped_unjoined.hint.contains("--state-dir"),
            "{}",
            stopped_unjoined.hint
        );

        let denied_sys = installed_daemon_error(&InstalledDaemon {
            scope: InstalledScope::System,
            state_dir: PathBuf::from("/var/lib/latchet"),
            state: InstalledState::PermissionDenied,
            registered: None,
            service_installed: true,
        });
        assert_eq!(denied_sys.code, ErrorCode::AlreadyRunning);
        assert!(
            denied_sys
                .hint
                .contains(&sys::state_dir::system_start_command()),
            "{}",
            denied_sys.hint
        );
        assert!(
            denied_sys.hint.contains("--state-dir"),
            "{}",
            denied_sys.hint
        );

        let user_stopped = installed_daemon_error(&InstalledDaemon {
            scope: InstalledScope::User,
            state_dir: PathBuf::from("/home/u/.latchet"),
            state: InstalledState::Stopped,
            registered: Some(false),
            service_installed: false,
        });
        assert_eq!(user_stopped.code, ErrorCode::NotRunning);
        assert!(
            user_stopped.message.contains("user daemon"),
            "{}",
            user_stopped.message
        );
        assert!(
            user_stopped.hint.contains("latchet login"),
            "{}",
            user_stopped.hint
        );
        assert!(
            user_stopped.hint.contains("--state-dir"),
            "{}",
            user_stopped.hint
        );
    }

    #[test]
    fn request_args_parse_submit_list_and_reject_bad_inputs() {
        let submit = parse_request_args(
            Some("DB.Internal.:5432"),
            Some("Run read-only migration check"),
            false,
            false,
            None,
        )
        .unwrap();
        assert_eq!(
            submit,
            RequestAction::Submit {
                target: "db.internal".into(),
                proto: "tcp",
                port: 5432,
                reason: "Run read-only migration check".into(),
            }
        );

        let udp =
            parse_request_args(Some("db:514"), Some("Send syslog"), true, false, None).unwrap();
        assert_eq!(
            udp,
            RequestAction::Submit {
                target: "db".into(),
                proto: "udp",
                port: 514,
                reason: "Send syslog".into(),
            }
        );

        assert_eq!(
            parse_request_args(None, None, false, false, None).unwrap(),
            RequestAction::List { id: None }
        );
        assert_eq!(
            parse_request_args(None, None, false, true, Some("ar_1")).unwrap(),
            RequestAction::List {
                id: Some("ar_1".into())
            }
        );

        for (target, reason) in [
            (Some("db"), Some("missing port")),
            (Some("db:0"), Some("port zero")),
            (Some("10.0.0.1:5432"), Some("ip literal")),
            (Some("db:5432"), None),
            (Some("db:5432"), Some("   ")),
            (Some("db:5432"), Some("bad\nline")),
        ] {
            assert_eq!(
                parse_request_args(target, reason, false, false, None)
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidArgument
            );
        }

        // PolicyDenied default hint must point to latchet request.
        assert!(
            ErrorCode::PolicyDenied.hint().contains("latchet request"),
            "PolicyDenied hint must recommend latchet request: {}",
            ErrorCode::PolicyDenied.hint()
        );
    }

    #[test]
    fn forward_bind_accepts_specific_ips_and_refuses_wildcards() {
        assert_eq!(
            parse_forward_bind("127.0.0.1").expect("loopback"),
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_forward_bind("10.42.0.15").expect("pod ip"),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 42, 0, 15))
        );
        assert!(parse_forward_bind("fd00::5").is_ok());
        assert!(parse_forward_bind("0.0.0.0").is_err());
        assert!(parse_forward_bind("::").is_err());
        assert!(parse_forward_bind("255.255.255.255").is_err());
        assert!(parse_forward_bind("224.0.0.1").is_err());
        assert!(parse_forward_bind("ff02::1").is_err());
        assert!(parse_forward_bind("example.com").is_err());
    }

    #[test]
    fn parse_connect_target_supports_explicit_protocols_and_tcp_udp_node_names() {
        let auto = parse_connect_target("web:8080").expect("plain");
        assert_eq!(auto.node, "web");
        assert_eq!(auto.port, 8080);
        assert_eq!(auto.proto, None);

        let udp_prefix = parse_connect_target("udp:dns:5353").expect("udp prefix");
        assert_eq!(udp_prefix.node, "dns");
        assert_eq!(udp_prefix.port, 5353);
        assert_eq!(udp_prefix.proto.as_deref(), Some("udp"));

        let tcp_suffix = parse_connect_target("api:8443/tcp").expect("tcp suffix");
        assert_eq!(tcp_suffix.node, "api");
        assert_eq!(tcp_suffix.port, 8443);
        assert_eq!(tcp_suffix.proto.as_deref(), Some("tcp"));

        let udp_suffix = parse_connect_target("metrics:9090/udp").expect("udp suffix");
        assert_eq!(udp_suffix.node, "metrics");
        assert_eq!(udp_suffix.port, 9090);
        assert_eq!(udp_suffix.proto.as_deref(), Some("udp"));

        let node_named_tcp = parse_connect_target("tcp:8080").expect("node named tcp");
        assert_eq!(node_named_tcp.node, "tcp");
        assert_eq!(node_named_tcp.port, 8080);
        assert_eq!(node_named_tcp.proto, None);

        let node_named_udp = parse_connect_target("udp:9090").expect("node named udp");
        assert_eq!(node_named_udp.node, "udp");
        assert_eq!(node_named_udp.port, 9090);
        assert_eq!(node_named_udp.proto, None);
    }

    #[test]
    fn a_connection_event_says_which_side_opened_it() {
        let mut event: EventView = serde_json::from_value(json!({
            "seq": 1, "ts": 0, "kind": "connection", "name": "db",
            "proto": "tcp", "port": 80, "result": "denied", "direction": "outbound",
        }))
        .expect("event");
        let line = connection_line(&event, 0, "80", "abc");
        assert!(line.contains("tcp:80  to db (abc)"), "{line}");
        event.direction = Some(String::from("inbound"));
        let line = connection_line(&event, 0, "80", "abc");
        assert!(line.contains("tcp:80  from db (abc)"), "{line}");
    }

    #[test]
    fn printed_hints_promise_nothing_the_command_line_lacks() {
        let timeout = without_deadline(ErrorObject::from_code(ErrorCode::Timeout));
        assert!(!timeout.hint.contains("deadline"), "{}", timeout.hint);
        let limited = without_false_promise(ErrorObject::from_code(ErrorCode::RateLimited));
        assert!(!limited.hint.contains("automatically"), "{}", limited.hint);
    }

    #[test]
    fn policy_subcommands_parse_explain_and_draft_check() {
        let explain = Cli::try_parse_from([
            "latchet", "policy", "explain", "api", "db", "tcp:5432", "--json",
        ])
        .expect("policy explain");
        assert!(explain.json);
        match explain.command {
            Command::Policy {
                action: PolicyCommand::Explain { src, dst, port },
                ..
            } => {
                assert_eq!(src, "api");
                assert_eq!(dst, "db");
                assert_eq!(port, "tcp:5432");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let draft_file = Cli::try_parse_from([
            "latchet",
            "policy",
            "draft-check",
            "latchet-policy.json",
            "--json",
        ])
        .expect("policy draft-check file");
        assert!(draft_file.json);
        match draft_file.command {
            Command::Policy {
                action:
                    PolicyCommand::DraftCheck {
                        file,
                        offline,
                        nodes,
                    },
                ..
            } => {
                assert_eq!(file.as_deref(), Some(Path::new("latchet-policy.json")));
                assert!(!offline);
                assert!(nodes.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let draft_dash =
            Cli::try_parse_from(["latchet", "policy", "draft-check", "-"]).expect("dash stdin");
        match draft_dash.command {
            Command::Policy {
                action:
                    PolicyCommand::DraftCheck {
                        file,
                        offline,
                        nodes,
                    },
                ..
            } => {
                assert_eq!(file.as_deref(), Some(Path::new("-")));
                assert!(!offline);
                assert!(nodes.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let draft_stdin =
            Cli::try_parse_from(["latchet", "policy", "draft-check"]).expect("omitted stdin");
        match draft_stdin.command {
            Command::Policy {
                action:
                    PolicyCommand::DraftCheck {
                        file,
                        offline,
                        nodes,
                    },
                ..
            } => {
                assert!(file.is_none());
                assert!(!offline);
                assert!(nodes.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let draft_offline = Cli::try_parse_from([
            "latchet",
            "policy",
            "draft-check",
            "--offline",
            "--nodes",
            "nodes.json",
            "latchet-policy.json",
            "--json",
        ])
        .expect("offline draft-check with nodes");
        assert!(draft_offline.json);
        match draft_offline.command {
            Command::Policy {
                action:
                    PolicyCommand::DraftCheck {
                        file,
                        offline,
                        nodes,
                    },
                ..
            } => {
                assert_eq!(file.as_deref(), Some(Path::new("latchet-policy.json")));
                assert!(offline);
                assert_eq!(nodes.as_deref(), Some(Path::new("nodes.json")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let nodes_without_offline = Cli::try_parse_from([
            "latchet",
            "policy",
            "draft-check",
            "--nodes",
            "nodes.json",
            "latchet-policy.json",
        ]);
        assert!(
            nodes_without_offline.is_err(),
            "--nodes must require --offline"
        );
    }

    #[test]
    fn offline_nodes_bytes_enforces_size_limit_and_schema() {
        let valid =
            parse_offline_nodes_bytes(br#"[{"name":"api","tags":["app"]}]"#).expect("valid nodes");
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].name.as_str(), "api");

        let oversized = vec![b' '; MAX_POLICY_DRAFT_BYTES + 1];
        let err = parse_offline_nodes_bytes(&oversized).expect_err("oversized nodes");
        assert_eq!(err.code, ErrorCode::InvalidArgument);

        let invalid = parse_offline_nodes_bytes(br#"{"not":"an-array"}"#).expect_err("invalid");
        assert_eq!(invalid.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn policy_draft_bytes_rejects_empty_invalid_and_oversized_inputs() {
        let valid = parse_policy_draft_bytes(br#"{"rules":[]}"#).expect("valid json");
        assert_eq!(valid, json!({"rules": []}));

        let empty = parse_policy_draft_bytes(b"   \n\t ").expect_err("empty");
        assert_eq!(empty.code, ErrorCode::InvalidArgument);

        let malformed = parse_policy_draft_bytes(b"{not json").expect_err("malformed");
        assert_eq!(malformed.code, ErrorCode::InvalidArgument);

        let oversized = vec![b' '; MAX_POLICY_DRAFT_BYTES + 1];
        let err = parse_policy_draft_bytes(&oversized).expect_err("oversized");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn policy_human_and_json_views_are_concise_and_stable() {
        let explain = crate::policy::ExplainView {
            src: String::from("api"),
            dst: String::from("db"),
            port: String::from("tcp:5432"),
            allowed: Some(true),
            direction: Some(String::from("out")),
            published: Some(false),
            reason: String::from(
                "Policy allows api to reach db on tcp:5432, but db does not publish tcp:5432.",
            ),
            route: None,
            via: None,
            map_version: 7,
            network: None,
        };
        let rendered = format_policy_explain(&explain);
        assert!(rendered.contains("verdict: allowed (out)"), "{rendered}");
        assert!(rendered.contains("published: no"), "{rendered}");
        assert!(rendered.contains("map version: 7"), "{rendered}");
        let encoded = serde_json::to_value(&explain).expect("encode explain");
        assert_eq!(encoded["allowed"], json!(true));
        assert_eq!(encoded["published"], json!(false));
        assert_eq!(encoded["map_version"], json!(7));
        assert!(encoded.get("route").is_none());

        let draft = crate::policy::DraftCheckView {
            valid: false,
            errors: vec![String::from("test 0 failed")],
            tests: vec![
                crate::policy::DraftTestView {
                    index: 0,
                    src: String::from("node:api"),
                    dst: String::from("node:db"),
                    port: String::from("tcp:5432"),
                    expect: String::from("deny"),
                    passed: Some(false),
                    pairs: 1,
                    note: None,
                },
                crate::policy::DraftTestView {
                    index: 1,
                    src: String::from("node:other"),
                    dst: String::from("node:db"),
                    port: String::from("tcp:5432"),
                    expect: String::from("allow"),
                    passed: None,
                    pairs: 0,
                    note: Some(String::from(
                        "No visible node matches one of the selectors.",
                    )),
                },
            ],
            diff: crate::policy::DraftDiffView {
                scope: String::from("this node's network map"),
                added: vec![crate::policy::DiffEntryView {
                    src: String::from("api"),
                    dst: String::from("db"),
                    ports: vec![String::from("tcp:5432")],
                }],
                removed: Vec::new(),
                truncated: false,
            },
            widening: Some(true),
            routes: vec![String::from(
                "corp: via node:router, src [node:api], targets [10.0.0.0/8], ports [tcp:443]",
            )],
            endpoints: Vec::new(),
            notes: vec![String::from("advisory local netmap scope")],
            network: None,
        };
        let rendered = format_policy_draft_check(&draft);
        assert!(rendered.contains("valid: no"), "{rendered}");
        assert!(rendered.contains("widening: yes"), "{rendered}");
        assert!(
            rendered.contains("tests: 0/2 passed (1 matched no pair)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[fail] node:api -> node:db"),
            "{rendered}"
        );
        assert!(
            rendered.contains("[unmatched] node:other -> node:db"),
            "{rendered}"
        );
        assert!(rendered.contains("+ api -> db: tcp:5432"), "{rendered}");
        assert!(rendered.contains("routes:\n  - corp:"), "{rendered}");
        assert!(
            rendered.contains("advisory local netmap scope"),
            "{rendered}"
        );
        let encoded = serde_json::to_value(&draft).expect("encode draft");
        assert_eq!(encoded["valid"], json!(false));
        assert_eq!(encoded["widening"], json!(true));
        assert_eq!(encoded["tests"][1]["passed"], json!(null));
        assert_eq!(encoded["routes"].as_array().map(Vec::len), Some(1));
        assert_eq!(encoded["diff"]["added"][0]["src"], json!("api"));

        let unknown_widening = crate::policy::DraftCheckView {
            valid: true,
            errors: Vec::new(),
            tests: Vec::new(),
            diff: crate::policy::DraftDiffView {
                scope: String::from("this node's network map"),
                added: Vec::new(),
                removed: Vec::new(),
                truncated: false,
            },
            widening: None,
            routes: Vec::new(),
            endpoints: Vec::new(),
            notes: Vec::new(),
            network: None,
        };
        let rendered_unknown = format_policy_draft_check(&unknown_widening);
        assert!(
            rendered_unknown.contains("widening: unknown"),
            "{rendered_unknown}"
        );
        let encoded_unknown = serde_json::to_value(&unknown_widening).expect("encode unknown");
        assert_eq!(encoded_unknown["widening"], json!(null));
    }

    #[test]
    fn diagnostic_commands_accept_network_arg() {
        let explain = Cli::try_parse_from([
            "latchet",
            "policy",
            "explain",
            "self",
            "db",
            "tcp:5432",
            "--network",
            "staging",
        ])
        .expect("policy explain --network");
        match explain.command {
            Command::Policy {
                action: PolicyCommand::Explain { src, dst, port },
                network,
            } => {
                assert_eq!(src, "self");
                assert_eq!(dst, "db");
                assert_eq!(port, "tcp:5432");
                assert_eq!(network.network.as_deref(), Some("staging"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let draft = Cli::try_parse_from([
            "latchet",
            "policy",
            "--network",
            "staging",
            "draft-check",
            "draft.json",
        ])
        .expect("policy --network draft-check");
        match draft.command {
            Command::Policy {
                action: PolicyCommand::DraftCheck { file, .. },
                network,
            } => {
                assert_eq!(file.as_deref(), Some(Path::new("draft.json")));
                assert_eq!(network.network.as_deref(), Some("staging"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let stats = Cli::try_parse_from(["latchet", "admin", "stats", "--network", "staging"])
            .expect("admin stats --network");
        match stats.command {
            Command::Admin {
                command: AdminCommand::Stats,
                network,
            } => assert_eq!(network.network.as_deref(), Some("staging")),
            other => panic!("unexpected command: {other:?}"),
        }

        let events = Cli::try_parse_from([
            "latchet",
            "events",
            "--network",
            "staging",
            "--count",
            "20",
            "--follow",
        ])
        .expect("events --network");
        match events.command {
            Command::Events {
                follow,
                count,
                network,
            } => {
                assert!(follow);
                assert_eq!(count, Some(20));
                assert_eq!(network.network.as_deref(), Some("staging"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let submit = Cli::try_parse_from([
            "latchet",
            "request",
            "db:5432",
            "--network",
            "staging",
            "--reason",
            "migration",
        ])
        .expect("request submit --network");
        match submit.command {
            Command::Request {
                target,
                reason,
                network,
                ..
            } => {
                assert_eq!(target.as_deref(), Some("db:5432"));
                assert_eq!(reason.as_deref(), Some("migration"));
                assert_eq!(network.network.as_deref(), Some("staging"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let list = Cli::try_parse_from(["latchet", "request", "--list", "--network", "staging"])
            .expect("request --list --network");
        match list.command {
            Command::Request { list, network, .. } => {
                assert!(list);
                assert_eq!(network.network.as_deref(), Some("staging"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn policy_views_render_network_label_only_when_present() {
        let mut explain = crate::policy::ExplainView {
            src: String::from("self"),
            dst: String::from("db"),
            port: String::from("tcp:5432"),
            allowed: Some(true),
            direction: Some(String::from("out")),
            published: Some(true),
            reason: String::from("allowed"),
            route: None,
            via: None,
            map_version: 3,
            network: None,
        };
        let single_text = format_policy_explain(&explain);
        assert!(!single_text.contains("network:"), "{single_text}");
        let single_json = serde_json::to_value(&explain).expect("single explain json");
        assert!(single_json.get("network").is_none());

        explain.network = Some(crate::daemon::view::NetworkView {
            id: String::from("net-2"),
            suffix: String::from("staging"),
        });
        let multi_text = format_policy_explain(&explain);
        assert!(multi_text.starts_with("network: staging\n"), "{multi_text}");
        let multi_json = serde_json::to_value(&explain).expect("multi explain json");
        assert_eq!(multi_json["network"]["suffix"], json!("staging"));

        let mut draft = crate::policy::DraftCheckView {
            valid: true,
            errors: Vec::new(),
            tests: Vec::new(),
            diff: crate::policy::DraftDiffView {
                scope: String::from("this node's network map"),
                added: Vec::new(),
                removed: Vec::new(),
                truncated: false,
            },
            widening: Some(false),
            routes: Vec::new(),
            endpoints: Vec::new(),
            notes: Vec::new(),
            network: None,
        };
        assert!(!format_policy_draft_check(&draft).contains("network:"));
        assert!(serde_json::to_value(&draft)
            .expect("single draft json")
            .get("network")
            .is_none());

        draft.network = Some(crate::daemon::view::NetworkView {
            id: String::from("net-2"),
            suffix: String::from("staging"),
        });
        let draft_text = format_policy_draft_check(&draft);
        assert!(draft_text.starts_with("network: staging\n"), "{draft_text}");
        assert_eq!(
            serde_json::to_value(&draft).expect("multi draft json")["network"]["suffix"],
            json!("staging")
        );
    }

    #[test]
    fn event_lines_prefix_network_suffix_in_multi_network_mode() {
        let mut labels = std::collections::HashMap::new();
        labels.insert(String::from("net-2"), String::from("staging"));

        let mut conn: EventView = serde_json::from_value(json!({
            "seq": 1, "ts": 0, "kind": "connection", "name": "db",
            "node": "abcdef1234567890", "proto": "tcp", "port": 5432,
            "result": "allowed", "direction": "outbound",
        }))
        .expect("conn event");
        let single_line = event_line(&conn, 0, &labels);
        assert!(!single_line.starts_with('['), "{single_line}");

        conn.network = Some(String::from("net-2"));
        let multi_line = event_line(&conn, 0, &labels);
        assert!(multi_line.starts_with("[staging] "), "{multi_line}");
        assert!(multi_line.contains("tcp:5432  to db"), "{multi_line}");

        let direct_conn = connection_line(&conn, 0, "5432", "abcdef1234");
        assert!(direct_conn.starts_with("[net-2] "), "{direct_conn}");

        let udp_drop: EventView = serde_json::from_value(json!({
            "seq": 2, "ts": 0, "kind": "udp_drop", "name": "db",
            "proto": "udp", "port": 53, "result": "timeout", "network": "net-2",
        }))
        .expect("udp_drop event");
        let udp_line = event_line(&udp_drop, 0, &labels);
        assert!(udp_line.starts_with("[staging] "), "{udp_line}");
        assert!(udp_line.contains("udp:53  dropped"), "{udp_line}");

        let access_req: EventView = serde_json::from_value(json!({
            "seq": 3, "ts": 0, "kind": "access_request", "name": "db",
            "proto": "tcp", "port": 5432, "result": "denied",
            "message": "not now", "network": "net-2",
        }))
        .expect("access_request event");
        let req_line = event_line(&access_req, 0, &labels);
        assert!(req_line.starts_with("[staging] "), "{req_line}");
        assert!(req_line.contains("access request denied"), "{req_line}");
    }

    #[test]
    fn find_access_request_labels_network_on_multi_network_lookup() {
        let item = AccessRequestItemView {
            id: String::from("ar_2"),
            target: String::from("db"),
            proto: String::from("tcp"),
            port: 5432,
            reason: String::from("migration"),
            status: String::from("pending"),
            note: None,
            created_at: 100,
            expires_at: 200,
            decided_at: None,
        };

        let (found_one, net_one) = find_access_request(
            Asked::One(AccessRequestsView {
                requests: vec![item.clone()],
            }),
            "ar_2",
        )
        .expect("single-network lookup");
        assert_eq!(found_one.id, "ar_2");
        assert!(net_one.is_none());
        let single_text = format_access_request_item(&found_one, net_one.as_ref());
        assert!(!single_text.contains("network "), "{single_text}");

        let beta = crate::daemon::view::NetworkView {
            id: String::from("net-2"),
            suffix: String::from("beta-owl"),
        };
        let asked = Asked::Several(vec![
            network_report::Answer {
                network: crate::daemon::view::NetworkView {
                    id: String::from("net-1"),
                    suffix: String::from("alpha-fox"),
                },
                answer: Err(ErrorObject::from_code(ErrorCode::ControlUnavailable)),
            },
            network_report::Answer {
                network: beta.clone(),
                answer: Ok(AccessRequestsView {
                    requests: vec![item],
                }),
            },
        ]);
        let (found_multi, net_multi) =
            find_access_request(asked, "ar_2").expect("multi-network lookup");
        assert_eq!(found_multi.id, "ar_2");
        assert_eq!(net_multi, Some(beta));
        let multi_text = format_access_request_item(&found_multi, net_multi.as_ref());
        assert!(multi_text.starts_with("network beta-owl\n"), "{multi_text}");
    }

    fn render_cli_help(argv: &[&str]) -> String {
        let error = cli_command()
            .try_get_matches_from(argv)
            .expect_err("expected help output");
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
        error.render().to_string()
    }

    #[test]
    fn top_level_help_groups_all_subcommands_and_keeps_subcommand_help_intact() {
        let help = render_cli_help(&["latchet", "--help"]);

        for heading in [
            "Getting started:",
            "Network & traffic:",
            "Access & policy:",
            "Diagnostics & maintenance:",
        ] {
            assert!(help.contains(heading), "missing heading {heading}:\n{help}");
        }

        // Onboarding section comes first.
        let getting_started_pos = help.find("Getting started:").expect("getting started");
        let network_pos = help.find("Network & traffic:").expect("network");
        assert!(getting_started_pos < network_pos);

        // Every registered subcommand (except clap's synthetic `help`) is grouped once.
        let raw = Cli::command();
        let registered: std::collections::BTreeSet<&str> = raw
            .get_subcommands()
            .map(clap::Command::get_name)
            .filter(|name| *name != "help")
            .collect();
        let mut grouped = std::collections::BTreeSet::new();
        for (_, names) in SUBCOMMAND_GROUPS {
            for name in *names {
                assert!(
                    grouped.insert(*name),
                    "subcommand {name} listed more than once"
                );
                assert!(
                    help.contains(&format!("  {name} ")),
                    "subcommand {name} missing from top-level help:\n{help}"
                );
            }
        }
        assert_eq!(registered, grouped, "SUBCOMMAND_GROUPS must match Command");
        assert_eq!(registered.len(), 27);

        // Subcommand --help still renders normal clap help, with `--join` visible on `up` and `doctor`
        // and hidden on unrelated subcommands.
        let up_help = render_cli_help(&["latchet", "up", "--help"]);
        assert!(up_help.contains("--join <KEY>"), "{up_help}");
        assert!(up_help.contains("--state-secret <SECRET>"), "{up_help}");
        assert!(up_help.contains("Authentication:"), "{up_help}");
        assert!(up_help.contains("Kubernetes:"), "{up_help}");
        let auth_pos = up_help.find("Authentication:").expect("Authentication");
        let join_pos = up_help.find("--join <KEY>").expect("--join");
        let daemon_pos = up_help
            .find("Daemon and declarative config:")
            .expect("Daemon heading");
        assert!(
            auth_pos < join_pos && join_pos < daemon_pos,
            "expected --join under Authentication:\n{up_help}"
        );

        let doctor_help = render_cli_help(&["latchet", "doctor", "--help"]);
        assert!(doctor_help.contains("--join <KEY>"), "{doctor_help}");

        let status_help = render_cli_help(&["latchet", "status", "--help"]);
        assert!(!status_help.contains("--join"), "{status_help}");

        let expose_add_help = render_cli_help(&["latchet", "expose", "add", "--help"]);
        assert!(!expose_add_help.contains("--join"), "{expose_add_help}");
    }

    #[test]
    fn login_help_shows_shared_options_and_hides_daemon_and_k8s_flags() {
        let help = render_cli_help(&["latchet", "login", "--help"]);

        for heading in [
            "Sign-in options:",
            "Node options:",
            "Access and networking:",
            "Routing and relay:",
        ] {
            assert!(help.contains(heading), "missing heading {heading}:\n{help}");
        }
        for flag in [
            "--server",
            "--no-browser",
            "--network",
            "--name",
            "--ephemeral",
            "--tun",
            "--dns",
            "--local-proxy",
            "--exit-node",
            "--gateway",
            "--router",
            "--router-cidrs",
            "--relay",
        ] {
            assert!(help.contains(flag), "missing flag {flag}:\n{help}");
        }
        for omitted in [
            "--join",
            "--join-file",
            "--bypass-mark",
            "--tun-userspace",
            "--dns-listen",
            "--config",
            "--expose",
            "--forward",
            "--forward-bind",
            "--cross-org-dir",
            "--state-secret",
            "--state-secret-namespace",
            "--status-configmap",
            "--status-configmap-namespace",
            "--hostname",
        ] {
            assert!(
                !help.contains(&format!("{omitted} ")) && !help.contains(&format!("{omitted}\n")),
                "login --help must omit {omitted}:\n{help}"
            );
        }
    }

    #[test]
    fn dns_and_local_proxy_accept_space_and_equals_values_on_up_and_login() {
        let default_proxy: std::net::SocketAddr = crate::config::DEFAULT_LOCAL_PROXY
            .parse()
            .expect("default local proxy");

        for sub in ["up", "login"] {
            let parse_up_args = |extra: &[&str]| -> UpArgs {
                let mut argv = vec!["latchet", sub];
                argv.extend_from_slice(extra);
                let matches = cli_command()
                    .try_get_matches_from(&argv)
                    .unwrap_or_else(|err| panic!("{argv:?} failed: {err}"));
                let cli = Cli::from_arg_matches(&matches).expect("from_arg_matches");
                match cli.command {
                    Command::Up { args } | Command::Login { args, .. } => args,
                    other => panic!("unexpected command: {other:?}"),
                }
            };

            assert_eq!(parse_up_args(&["--dns"]).dns, Some(DnsMode::Auto));
            assert_eq!(parse_up_args(&["--dns", "auto"]).dns, Some(DnsMode::Auto));
            assert_eq!(parse_up_args(&["--dns=auto"]).dns, Some(DnsMode::Auto));
            assert_eq!(
                parse_up_args(&["--dns", "resolv-conf"]).dns,
                Some(DnsMode::ResolvConf)
            );
            assert_eq!(
                parse_up_args(&["--dns=resolv-conf"]).dns,
                Some(DnsMode::ResolvConf)
            );

            let dns_then_tun = parse_up_args(&["--dns", "--tun"]);
            assert_eq!(dns_then_tun.dns, Some(DnsMode::Auto));
            assert!(dns_then_tun.tun);

            assert_eq!(
                parse_up_args(&["--local-proxy"]).local_proxy,
                Some(default_proxy)
            );
            assert_eq!(
                parse_up_args(&["--local-proxy", "127.0.0.1:7378"]).local_proxy,
                Some(default_proxy)
            );
            assert_eq!(
                parse_up_args(&["--local-proxy=127.0.0.1:7378"]).local_proxy,
                Some(default_proxy)
            );
        }
    }

    #[test]
    fn global_join_and_login_hidden_up_flags_still_parse() {
        for argv in [
            ["latchet", "--join", "KEY", "up"],
            ["latchet", "up", "--join", "KEY"],
        ] {
            let matches = cli_command()
                .try_get_matches_from(argv)
                .unwrap_or_else(|err| panic!("{argv:?} failed: {err}"));
            let cli = Cli::from_arg_matches(&matches).expect("from_arg_matches");
            assert_eq!(cli.join.as_deref(), Some("KEY"));
            assert!(matches!(cli.command, Command::Up { .. }));
        }

        for argv in [
            ["latchet", "--join", "KEY", "doctor"],
            ["latchet", "doctor", "--join", "KEY"],
        ] {
            let matches = cli_command()
                .try_get_matches_from(argv)
                .unwrap_or_else(|err| panic!("{argv:?} failed: {err}"));
            let cli = Cli::from_arg_matches(&matches).expect("from_arg_matches");
            assert_eq!(cli.join.as_deref(), Some("KEY"));
            assert!(matches!(cli.command, Command::Doctor { .. }));
        }

        let login_matches = cli_command()
            .try_get_matches_from([
                "latchet",
                "login",
                "--expose",
                "8080",
                "--hostname",
                "devbox",
            ])
            .expect("login with hidden UpArgs flags");
        let login_cli = Cli::from_arg_matches(&login_matches).expect("from_arg_matches");
        match login_cli.command {
            Command::Login { args, .. } => {
                assert_eq!(args.expose, vec![String::from("8080")]);
                assert_eq!(args.hostname.as_deref(), Some("devbox"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[tokio::test]
    async fn slow_notice_fires_only_when_enabled_and_delayed() {
        let mut fired = 0usize;
        let out =
            run_with_slow_notice(true, Duration::from_secs(10), || fired += 1, async { 1 }).await;
        assert_eq!((out, fired), (1, 0));

        let out = run_with_slow_notice(false, Duration::from_millis(1), || fired += 1, async {
            tokio::time::sleep(Duration::from_millis(15)).await;
            2
        })
        .await;
        assert_eq!((out, fired), (2, 0));

        // It ends only after the notice, however busy the machine is.
        let (notice, noticed) = tokio::sync::oneshot::channel();
        let on_slow = || {
            fired += 1;
            let _ = notice.send(3);
        };
        let out = run_with_slow_notice(true, Duration::from_millis(5), on_slow, noticed).await;
        assert_eq!((out, fired), (Ok(3), 1));
    }

    #[test]
    fn format_report_renders_relay_list() {
        let report = doctor::Report {
            ok: true,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: vec![
                doctor::RelayProbeResult {
                    id: String::from("us-east"),
                    reachable: true,
                    rtt_ms: Some(12),
                },
                doctor::RelayProbeResult {
                    id: String::from("eu-west"),
                    reachable: true,
                    rtt_ms: Some(84),
                },
                doctor::RelayProbeResult {
                    id: String::from("sa-east"),
                    reachable: false,
                    rtt_ms: None,
                },
            ],
            checks: vec![doctor::Check::ok(
                "relay",
                String::from("Relay us-east answered over UDP in 12 ms."),
            )],
        };
        let text = format_report(&report);
        assert!(text.contains("Relays:\n"), "{text}");
        assert!(text.contains("  us-east  reachable    12 ms\n"), "{text}");
        assert!(text.contains("  eu-west  reachable    84 ms\n"), "{text}");
        assert!(text.contains("  sa-east  unreachable\n"), "{text}");
        assert!(text.contains("Summary: 1 ok, 0 warn, 0 fail.\n"), "{text}");
    }

    #[test]
    fn completion_subcommand_parses_supported_shells_only() {
        for (arg, expected) in [
            ("bash", CompletionShell::Bash),
            ("zsh", CompletionShell::Zsh),
            ("fish", CompletionShell::Fish),
            ("powershell", CompletionShell::PowerShell),
        ] {
            let matches = cli_command()
                .try_get_matches_from(["latchet", "completion", arg])
                .unwrap_or_else(|err| panic!("completion {arg} failed: {err}"));
            let cli = Cli::from_arg_matches(&matches).expect("from_arg_matches");
            assert!(
                matches!(cli.command, Command::Completion { shell } if shell == expected),
                "unexpected command for {arg}: {:?}",
                cli.command
            );
        }

        let err = cli_command()
            .try_get_matches_from(["latchet", "completion", "elvish"])
            .expect_err("elvish must not be accepted");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn completion_generates_non_empty_scripts_for_all_shells() {
        for (shell, marker) in [
            (CompletionShell::Bash, "_latchet()"),
            (CompletionShell::Zsh, "#compdef latchet"),
            (CompletionShell::Fish, "complete -c latchet"),
            (CompletionShell::PowerShell, "Register-ArgumentCompleter"),
        ] {
            let mut buf = Vec::new();
            write_completion(shell, &mut buf).expect("write_completion into Vec");
            let script = String::from_utf8(buf)
                .unwrap_or_else(|err| panic!("{shell:?} completion is not valid UTF-8: {err}"));
            assert!(
                !script.trim().is_empty(),
                "{shell:?} completion script should not be empty"
            );
            assert!(
                script.contains(naming::BINARY_NAME),
                "{shell:?} completion script missing binary name"
            );
            assert!(
                script.contains(marker),
                "{shell:?} completion script missing expected marker {marker:?}"
            );
            assert!(
                script.contains("completion") && script.contains("status") && script.contains("up"),
                "{shell:?} completion script missing expected subcommands"
            );
            let join_flag = if shell == CompletionShell::Fish {
                "-l join"
            } else {
                "--join"
            };
            assert!(
                script.contains(join_flag),
                "{shell:?} completion script should include {join_flag} on up/doctor"
            );
            for hidden in ["env-file", "kind", "restore-system-proxy", "summary"] {
                let flag = if shell == CompletionShell::Fish {
                    format!("-l {hidden}")
                } else {
                    format!("--{hidden}")
                };
                assert!(
                    !script.contains(&flag),
                    "{shell:?} completion script should omit hidden flag {flag}"
                );
            }
        }

        // Global `--join` is hidden on root and unrelated subcommands; only `up`
        // and `doctor` expose it.
        let stripped = strip_hidden_args(&cli_command());
        assert!(
            stripped.get_arguments().all(|arg| arg.get_id() != "join"),
            "root completion command must omit hidden global --join"
        );
        for name in ["up", "doctor"] {
            let sub = stripped
                .find_subcommand(name)
                .unwrap_or_else(|| panic!("missing {name} subcommand"));
            assert!(
                sub.get_arguments().any(|arg| arg.get_id() == "join"),
                "{name} completion subcommand must keep visible --join"
            );
        }
        for name in ["status", "peers", "login", "completion"] {
            let sub = stripped
                .find_subcommand(name)
                .unwrap_or_else(|| panic!("missing {name} subcommand"));
            assert!(
                sub.get_arguments().all(|arg| arg.get_id() != "join"),
                "{name} completion subcommand must not inherit hidden global --join"
            );
        }
    }

    #[test]
    fn completion_treats_broken_pipe_as_success_and_propagates_other_io_errors() {
        struct FailingWriter(std::io::ErrorKind);
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(self.0, "simulated write error"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        write_completion(
            CompletionShell::Bash,
            &mut FailingWriter(std::io::ErrorKind::BrokenPipe),
        )
        .expect("BrokenPipe should be treated as a normal end");

        let err = write_completion(
            CompletionShell::Bash,
            &mut FailingWriter(std::io::ErrorKind::PermissionDenied),
        )
        .expect_err("non-BrokenPipe write error should propagate");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn ping_count_defaults_to_one_and_accepts_short_and_long_flags() {
        let default_cli = Cli::try_parse_from(["latchet", "ping", "db"]).expect("default ping");
        match default_cli.command {
            Command::Ping {
                node,
                count,
                until_direct,
                timeout,
                network,
            } => {
                assert_eq!(node, "db");
                assert_eq!(count, None);
                assert!(!until_direct);
                assert_eq!(timeout, None);
                assert_eq!(network.network, None);
                assert_eq!(resolve_ping_count(count, until_direct).unwrap(), 1);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let short_cli =
            Cli::try_parse_from(["latchet", "ping", "db", "-c", "3"]).expect("ping -c 3");
        match short_cli.command {
            Command::Ping {
                node,
                count,
                until_direct,
                timeout,
                network,
            } => {
                assert_eq!(node, "db");
                assert_eq!(count, Some(3));
                assert!(!until_direct);
                assert_eq!(timeout, None);
                assert_eq!(network.network, None);
                assert_eq!(resolve_ping_count(count, until_direct).unwrap(), 3);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let long_cli =
            Cli::try_parse_from(["latchet", "ping", "db", "--count", "5"]).expect("ping --count 5");
        match long_cli.command {
            Command::Ping {
                node,
                count,
                until_direct,
                timeout,
                network,
            } => {
                assert_eq!(node, "db");
                assert_eq!(count, Some(5));
                assert!(!until_direct);
                assert_eq!(timeout, None);
                assert_eq!(network.network, None);
                assert_eq!(resolve_ping_count(count, until_direct).unwrap(), 5);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let until_direct_cli = Cli::try_parse_from(["latchet", "ping", "db", "--until-direct"])
            .expect("ping --until-direct");
        match until_direct_cli.command {
            Command::Ping {
                node,
                count,
                until_direct,
                timeout,
                network,
            } => {
                assert_eq!(node, "db");
                assert_eq!(count, None);
                assert!(until_direct);
                assert_eq!(timeout, None);
                assert_eq!(network.network, None);
                assert_eq!(resolve_ping_count(count, until_direct).unwrap(), 10);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let combined_cli = Cli::try_parse_from([
            "latchet",
            "ping",
            "db",
            "--until-direct",
            "-c",
            "4",
            "--timeout",
            "5s",
        ])
        .expect("ping --until-direct -c 4 --timeout 5s");
        match combined_cli.command {
            Command::Ping {
                node,
                count,
                until_direct,
                timeout,
                network,
            } => {
                assert_eq!(node, "db");
                assert_eq!(count, Some(4));
                assert!(until_direct);
                assert_eq!(timeout.as_deref(), Some("5s"));
                assert_eq!(network.network, None);
                assert_eq!(resolve_ping_count(count, until_direct).unwrap(), 4);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let zero_err = resolve_ping_count(Some(0), false).expect_err("count 0 must fail");
        assert_eq!(zero_err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn ping_timeout_parser_accepts_ms_s_m_and_rejects_invalid_or_zero() {
        assert_eq!(
            parse_ping_timeout("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_ping_timeout("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_ping_timeout("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(
            parse_ping_timeout(" 15s ").unwrap(),
            Duration::from_secs(15)
        );

        for bad in [
            "",
            "0ms",
            "0s",
            "0m",
            "-5s",
            "+5s",
            "5",
            "5h",
            "1.5s",
            "abc",
            "ms",
            "99999999999999999999m",
        ] {
            let err = parse_ping_timeout(bad).unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::InvalidArgument,
                "unexpected error code for {bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn ping_params_omits_timeout_ms_when_unset() {
        assert_eq!(build_ping_params("db", None, None), json!({ "node": "db" }));
        assert_eq!(
            build_ping_params("db", Some(Duration::from_millis(2500)), None),
            json!({ "node": "db", "timeout_ms": 2500 })
        );
        assert_eq!(
            build_ping_params("db", None, Some("beta-owl")),
            json!({ "node": "db", "network": "beta-owl" })
        );
        assert_eq!(
            build_ping_params("db", Some(Duration::from_millis(2500)), Some("beta-owl")),
            json!({ "node": "db", "timeout_ms": 2500, "network": "beta-owl" })
        );
    }

    #[test]
    fn ping_and_nc_parse_optional_network_flag_and_dial_params() {
        let ping_cli = Cli::try_parse_from(["latchet", "ping", "db", "--network", "beta-owl"])
            .expect("ping --network");
        match ping_cli.command {
            Command::Ping { node, network, .. } => {
                assert_eq!(node, "db");
                assert_eq!(network.network.as_deref(), Some("beta-owl"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let nc_default = Cli::try_parse_from(["latchet", "nc", "db", "5432"]).expect("default nc");
        match nc_default.command {
            Command::Nc {
                host,
                port,
                network,
            } => {
                assert_eq!(host, "db");
                assert_eq!(port, 5432);
                assert_eq!(network.network, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let nc_network =
            Cli::try_parse_from(["latchet", "nc", "db", "5432", "--network", "beta-owl"])
                .expect("nc --network");
        match nc_network.command {
            Command::Nc {
                host,
                port,
                network,
            } => {
                assert_eq!(host, "db");
                assert_eq!(port, 5432);
                assert_eq!(network.network.as_deref(), Some("beta-owl"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert_eq!(
            protocol::build_dial_params("db", 5432, None),
            json!({ "node": "db", "port": 5432 })
        );
        assert_eq!(
            protocol::build_dial_params("db", 5432, Some("beta-owl")),
            json!({ "node": "db", "port": 5432, "network": "beta-owl" })
        );
    }

    fn sample_ping_view(path: Option<&str>, elapsed_ms: u64) -> PingView {
        PingView {
            node: String::from("0123456789abcdef"),
            name: String::from("db"),
            path: path.map(str::to_owned),
            rtt_ms: Some(elapsed_ms as u32),
            elapsed_ms,
        }
    }

    #[tokio::test]
    async fn ping_until_direct_stops_immediately_without_sleeping_and_prints_summary() {
        let mut replies = std::collections::VecDeque::from([
            sample_ping_view(None, 30),
            sample_ping_view(Some("relay"), 20),
            sample_ping_view(Some("direct"), 4),
            sample_ping_view(Some("direct"), 3),
        ]);
        let mut probes = 0u32;
        let mut sleeps = 0u32;
        let mut out = Vec::new();

        run_ping_probes(
            "db",
            10,
            true,
            false,
            || {
                probes += 1;
                let next = replies.pop_front().expect("reply");
                async move { Ok(next) }
            },
            || {
                sleeps += 1;
                async {}
            },
            std::future::pending(),
            &mut out,
        )
        .await
        .expect("ping loop");

        assert_eq!(probes, 3, "should stop as soon as direct path is seen");
        assert_eq!(
            sleeps, 2,
            "should sleep only between non-direct probes and not after direct reply"
        );
        let text = String::from_utf8(out).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("via unknown path in 30 ms"));
        assert!(lines[1].contains("via relay in 20 ms"));
        assert!(lines[2].contains("via direct in 4 ms"));
        assert_eq!(lines[3], "3 replies, rtt min/avg/max = 4/18/30 ms");
    }

    #[tokio::test]
    async fn ping_until_direct_first_probe_direct_omits_summary_and_sleeps() {
        let mut sleeps = 0u32;
        let mut out = Vec::new();

        run_ping_probes(
            "db",
            10,
            true,
            false,
            || async { Ok(sample_ping_view(Some("direct"), 5)) },
            || {
                sleeps += 1;
                async {}
            },
            std::future::pending(),
            &mut out,
        )
        .await
        .expect("ping loop");

        assert_eq!(sleeps, 0);
        let text = String::from_utf8(out).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("via direct in 5 ms"));
    }

    #[tokio::test]
    async fn ping_until_direct_returns_error_when_peer_stays_relayed_and_keeps_json_lines() {
        let mut probes = 0u32;
        let mut sleeps = 0u32;
        let mut out = Vec::new();

        let err = run_ping_probes(
            "db",
            3,
            true,
            true,
            || {
                probes += 1;
                let elapsed = u64::from(probes) * 10;
                async move { Ok(sample_ping_view(Some("relay"), elapsed)) }
            },
            || {
                sleeps += 1;
                async {}
            },
            std::future::pending(),
            &mut out,
        )
        .await
        .expect_err("exhausted --until-direct must return an error");

        assert_eq!(err.code, ErrorCode::Timeout);
        assert!(err.message.contains("db"));
        assert!(err.message.contains("3 pings"));
        assert!(!err.hint.is_empty());
        assert_eq!(probes, 3);
        assert_eq!(sleeps, 2);
        let text = String::from_utf8(out).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "json mode must emit one PingView per line with no summary"
        );
        for (idx, line) in lines.iter().enumerate() {
            let parsed: PingView = serde_json::from_str(line).expect("valid PingView json line");
            assert_eq!(parsed.name, "db");
            assert_eq!(parsed.path.as_deref(), Some("relay"));
            assert_eq!(parsed.elapsed_ms, (idx as u64 + 1) * 10);
        }
    }

    #[tokio::test]
    async fn ping_until_direct_ctrl_c_returns_ok_even_without_direct_reply() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let mut tx = Some(tx);
        let mut probes = 0u32;
        let mut out = Vec::new();

        run_ping_probes(
            "db",
            10,
            true,
            false,
            || {
                probes += 1;
                async { Ok(sample_ping_view(Some("relay"), 15)) }
            },
            || {
                if let Some(sender) = tx.take() {
                    let _ = sender.send(());
                }
                std::future::pending::<()>()
            },
            async {
                let _ = rx.await;
            },
            &mut out,
        )
        .await
        .expect("Ctrl-C during --until-direct must still exit 0");

        assert_eq!(probes, 1);
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("via relay in 15 ms"));
    }

    #[test]
    fn sudo_retry_decision_table() {
        let (sys, other) = (Path::new("/var/lib/latchet"), Path::new("/tmp/other"));
        let (pd, nr, tty) = (
            ErrorCode::PermissionDenied,
            ErrorCode::NotRunning,
            (true, true, true),
        );
        let explicit = "--state-dir /var/lib/latchet status";
        let cases = [
            ("status", pd, tty, true, sys, true),
            ("peers", pd, tty, true, sys, true),
            ("services", pd, tty, true, sys, true),
            ("routes", pd, tty, true, sys, true),
            ("events --follow", pd, tty, true, sys, true),
            ("admin stats", pd, tty, true, sys, true),
            ("doctor", pd, tty, true, sys, true),
            ("doctor --report -", pd, tty, true, sys, true),
            (explicit, pd, tty, true, sys, true),
            ("doctor --report", pd, tty, true, sys, false),
            ("doctor --report /tmp/out.json", pd, tty, true, sys, false),
            ("--json doctor --report", pd, tty, true, sys, false),
            ("--join KEY doctor", pd, tty, true, sys, false),
            ("--json status", pd, tty, true, sys, false),
            ("down", pd, tty, true, sys, false),
            ("status", pd, (false, true, true), true, sys, false),
            ("status", pd, (true, false, true), true, sys, false),
            ("status", pd, (true, true, false), true, sys, false),
            ("status", nr, tty, true, sys, false),
            ("status", pd, tty, false, sys, false),
            ("status", pd, tty, true, other, false),
        ];
        for (cmd, code, ttys, sys_bin, dir, retry) in cases {
            let argv: Vec<&str> = std::iter::once("latchet")
                .chain(cmd.split_whitespace())
                .collect();
            let m = cli_command().try_get_matches_from(&argv).expect("parse");
            let cli = Cli::from_arg_matches(&m).expect("from_arg_matches");
            let on_cli =
                m.value_source("state_dir") == Some(clap::parser::ValueSource::CommandLine);
            let raw: Vec<std::ffi::OsString> = argv[1..].iter().map(Into::into).collect();
            let got = sudo_retry_args(
                can_retry_with_sudo(&cli),
                code,
                ttys,
                sys_bin,
                on_cli,
                (Some(dir), Some(sys)),
                &raw,
            );
            let mut want: Vec<std::ffi::OsString> = Vec::new();
            if !on_cli {
                want.extend(["--state-dir".into(), sys.as_os_str().to_os_string()]);
            }
            want.extend(raw);
            assert_eq!(got, retry.then_some(want), "case `{cmd}`");
        }
    }

    #[test]
    fn cross_org_draft_inspect_and_revoke_parse_flags() {
        let draft_cli = Cli::try_parse_from([
            "latchet",
            "cross-org",
            "draft",
            "--draft",
            "-",
            "--out",
            "body.coa",
        ])
        .expect("draft stdin");
        match draft_cli.command {
            Command::CrossOrg {
                command: CrossOrgCommand::Draft { draft, out },
            } => {
                assert_eq!(draft, PathBuf::from("-"));
                assert_eq!(out, PathBuf::from("body.coa"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let inspect_cli = Cli::try_parse_from([
            "latchet",
            "cross-org",
            "inspect",
            "--input",
            "auth.coa",
            "--customer-key",
            "cak.pub",
            "--vendor-key",
            "vak.pub",
        ])
        .expect("inspect");
        match inspect_cli.command {
            Command::CrossOrg {
                command:
                    CrossOrgCommand::Inspect {
                        input,
                        customer_key,
                        vendor_key,
                    },
            } => {
                assert_eq!(input, PathBuf::from("auth.coa"));
                assert_eq!(customer_key, Some(PathBuf::from("cak.pub")));
                assert_eq!(vendor_key, Some(PathBuf::from("vak.pub")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let revoke_cli = Cli::try_parse_from([
            "latchet",
            "cross-org",
            "revoke",
            "--key",
            "vak.pem",
            "--role",
            "vendor",
            "--out",
            "rev.corev",
            "--list-version",
            "3",
            "--network-id",
            "net1",
            "--authorization-id",
            "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d",
            "--vendor-subject",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ])
        .expect("revoke flags");
        match revoke_cli.command {
            Command::CrossOrg {
                command:
                    CrossOrgCommand::Revoke {
                        key,
                        role,
                        out,
                        draft,
                        list_version,
                        network_id,
                        authorization_ids,
                        vendor_subjects,
                    },
            } => {
                assert_eq!(key, PathBuf::from("vak.pem"));
                assert_eq!(role, "vendor");
                assert_eq!(out, PathBuf::from("rev.corev"));
                assert!(draft.is_none());
                assert_eq!(list_version, Some(3));
                assert_eq!(network_id.as_deref(), Some("net1"));
                assert_eq!(authorization_ids.len(), 1);
                assert_eq!(vendor_subjects.len(), 1);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    fn sample_doctor_outcome() -> DoctorOutcome {
        let report = doctor::Report {
            ok: false,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: None,
            access: None,
            relays: vec![doctor::RelayProbeResult {
                id: String::from("relay-eu"),
                reachable: true,
                rtt_ms: Some(24),
            }],
            checks: vec![
                doctor::Check::ok("daemon", String::from("daemon is running")),
                doctor::Check::warn(
                    "udp",
                    String::from("direct UDP blocked"),
                    String::from("open UDP 41641 or rely on TCP relay"),
                ),
            ],
        };
        DoctorOutcome {
            report,
            snapshot: failure_snapshot(
                Path::new("/tmp"),
                &ErrorObject::new(ErrorCode::Internal, "test"),
            ),
            events: Vec::new(),
        }
    }

    #[test]
    fn emit_doctor_output_human_report_prints_summary_and_saved_path() {
        let dir = std::env::temp_dir().join(format!(
            "latchet-doctor-human-report-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let report_file = dir.join("out.json");
        let outcome = sample_doctor_outcome();

        let mut out = Vec::new();
        emit_doctor_output_to(false, Some(&report_file), &outcome, &mut out).expect("emit");
        let stdout = String::from_utf8(out).expect("utf8");

        assert!(
            stdout.contains("daemon     ok   daemon is running"),
            "{stdout}"
        );
        assert!(
            stdout.contains("udp        warn direct UDP blocked"),
            "{stdout}"
        );
        assert!(
            stdout.contains("fix: open UDP 41641 or rely on TCP relay"),
            "{stdout}"
        );
        assert!(stdout.contains("Relays:"), "{stdout}");
        assert!(stdout.contains("relay-eu reachable    24 ms"), "{stdout}");
        assert!(
            stdout.contains("Summary: 1 ok, 1 warn, 0 fail."),
            "{stdout}"
        );
        assert!(
            stdout.contains(&format!("report   saved to {}", report_file.display())),
            "{stdout}"
        );
        assert!(
            !stdout.contains("\"format\":"),
            "human --report must not dump raw JSON to stdout: {stdout}"
        );

        let saved: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&report_file).expect("read saved report"),
        )
        .expect("valid json");
        assert_eq!(saved["format"], doctor::DIAGNOSTIC_REPORT_FORMAT);

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn emit_doctor_output_dash_writes_raw_json_to_stdout_without_file() {
        let outcome = sample_doctor_outcome();
        let mut out = Vec::new();
        emit_doctor_output_to(false, Some(Path::new("-")), &outcome, &mut out).expect("emit");
        let stdout = String::from_utf8(out).expect("utf8");
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).expect("raw diagnostic JSON on stdout");
        assert_eq!(parsed["format"], doctor::DIAGNOSTIC_REPORT_FORMAT);
        assert_eq!(parsed["mode"], "daemon");
        assert!(
            !Path::new("-").exists(),
            "--report - must not create a file named `-`"
        );
    }

    #[test]
    fn emit_doctor_output_json_report_writes_file_and_envelope() {
        let dir =
            std::env::temp_dir().join(format!("latchet-doctor-json-report-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let report_file = dir.join("out.json");
        let outcome = sample_doctor_outcome();

        let mut out = Vec::new();
        emit_doctor_output_to(true, Some(&report_file), &outcome, &mut out).expect("emit");
        let stdout = String::from_utf8(out).expect("utf8");
        let envelope: serde_json::Value =
            serde_json::from_str(&stdout).expect("json envelope on stdout");
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["report_path"], report_file.display().to_string());
        assert!(envelope["bytes"].as_u64().unwrap_or(0) > 0);
        assert_eq!(
            envelope["report"]["format"],
            doctor::DIAGNOSTIC_REPORT_FORMAT
        );

        let saved: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&report_file).expect("read saved report"),
        )
        .expect("valid json file");
        assert_eq!(saved["format"], doctor::DIAGNOSTIC_REPORT_FORMAT);

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn emit_doctor_output_human_report_prints_summary_before_write_error() {
        let dir =
            std::env::temp_dir().join(format!("latchet-doctor-write-fail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let outcome = sample_doctor_outcome();

        // Passing an existing directory as the report file path forces write_private to fail.
        let mut out = Vec::new();
        let err = emit_doctor_output_to(false, Some(&dir), &outcome, &mut out)
            .expect_err("writing to directory must fail");
        assert_eq!(err.code, ErrorCode::IoError);

        let stdout = String::from_utf8(out).expect("utf8");
        assert!(
            stdout.contains("Summary: 1 ok, 1 warn, 0 fail."),
            "human summary must still be printed when file write fails: {stdout}"
        );
        assert!(
            !stdout.contains("report   saved to"),
            "failed write must not print saved path: {stdout}"
        );

        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn doctor_permission_hint_rewrites_system_file_report_hint() {
        let sys = Path::new("/var/lib/latchet");
        let other = Path::new("/tmp/latchet");
        let base = ErrorObject::new(ErrorCode::PermissionDenied, "denied").with_hint("orig");

        let rewritten = doctor_permission_hint(
            base.clone(),
            sys,
            Some(sys),
            Some(Path::new("latchet-doctor-report.json")),
        );
        assert_eq!(
            rewritten.hint,
            sys::state_dir::system_doctor_report_permission_hint(Path::new(
                "latchet-doctor-report.json"
            ))
        );

        let dash = doctor_permission_hint(base.clone(), sys, Some(sys), Some(Path::new("-")));
        assert_eq!(dash.hint, "orig");

        let no_report = doctor_permission_hint(base.clone(), sys, Some(sys), None);
        assert_eq!(no_report.hint, "orig");

        let non_sys = doctor_permission_hint(
            base.clone(),
            other,
            Some(sys),
            Some(Path::new("latchet-doctor-report.json")),
        );
        assert_eq!(non_sys.hint, "orig");

        let other_err = doctor_permission_hint(
            ErrorObject::new(ErrorCode::NotRunning, "stopped").with_hint("orig"),
            sys,
            Some(sys),
            Some(Path::new("latchet-doctor-report.json")),
        );
        assert_eq!(other_err.hint, "orig");
    }

    fn strip_ansi(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' && chars.peek() == Some(&'[') {
                chars.next();
                for esc in chars.by_ref() {
                    if esc == 'm' {
                        break;
                    }
                }
            } else {
                out.push(ch);
            }
        }
        out
    }

    #[test]
    fn format_error_plain_and_styled() {
        let err = ErrorObject::new(ErrorCode::NotRunning, "The daemon is not running.")
            .with_hint("Run latchet up first.");
        let plain = format_error(&err, Style::plain());
        assert!(!plain.contains("\x1b["), "{plain}");
        assert!(plain.contains("error: The daemon is not running.\n"));
        assert!(plain.contains("hint: Run latchet up first.\n"));
        assert!(plain.contains("code: not_running\n"));
        assert!(plain.contains("docs: "));

        let styled = format_error(&err, Style::styled());
        assert!(styled.contains("\x1b[1;31merror:\x1b[0m The daemon is not running.\n"));
        assert!(styled.contains("\x1b[36mhint:\x1b[0m Run latchet up first.\n"));
        assert!(styled.contains("\x1b[2mcode: not_running\x1b[0m\n"));
        assert!(styled.contains("\x1b[2mdocs: "));
        assert_eq!(strip_ansi(&styled), plain);
    }

    #[test]
    fn status_plain_and_styled_highlight_failures_leaks_and_warnings() {
        let error = ErrorObject::new(ErrorCode::NodeRemoved, "node was removed")
            .with_hint("Join again with a new key.");
        let mut view = minimal_status_view(ControlView {
            state: String::from("failed"),
            attempt: None,
            delay_ms: None,
            code: Some(error.code.as_str().to_owned()),
            error: Some(error),
        });
        view.notice = Some(String::from("relay fallback active"));
        view.tun = Some(crate::daemon::view::TunView {
            device: String::from("latchet0"),
            local_block: String::from("100.64.0.0/16"),
            dns_address: String::from("100.64.0.1"),
            ip6_prefix: None,
            hosts_file: String::from("/etc/hosts"),
            mode: String::from("system-stack"),
            dns: String::from("hosts"),
            dns_listen: None,
            checks: crate::tun_check::TunChecks {
                conflicts: vec![crate::tun_check::Conflict {
                    range: String::from("100.64.0.0/16"),
                    with: String::from("eth1"),
                }],
                skipped_routes: vec![crate::tun_check::Conflict {
                    range: String::from("route 10.0.0.0/8"),
                    with: String::from("interface eth0"),
                }],
                egress: crate::tun_check::Egress {
                    state: crate::tun_check::EgressState::Error,
                    checked: 1,
                    total: 1,
                    leaks: vec![crate::tun_check::EgressLeak {
                        address: String::from("100.64.0.5"),
                        device: String::from("eth0"),
                    }],
                },
                ..Default::default()
            },
            moves: Vec::new(),
        });

        let plain = status_lines_with_style(&view, None, Style::plain()).join("\n");
        let styled = status_lines_with_style(&view, None, Style::styled()).join("\n");

        assert!(!plain.contains("\x1b["), "{plain}");
        assert!(styled.contains("\x1b[2mcontrol\x1b[0m  \x1b[1;31mfailed: node was removed\x1b[0m"));
        assert!(styled.contains("\x1b[2mnotice\x1b[0m   \x1b[33mrelay fallback active\x1b[0m"));
        assert!(styled.contains("\x1b[33mconflict: 100.64.0.0/16 overlaps eth1\x1b[0m"));
        assert!(styled.contains("\x1b[33mroute skipped: "));
        assert!(styled.contains(
            "\x1b[1;31mERROR: traffic to 100.64.0.5 leaves through eth0 instead of latchet0\x1b[0m"
        ));
        assert_eq!(strip_ansi(&styled), plain);
    }

    #[test]
    fn status_zero_peer_policy_hint_only_shows_when_registered_with_no_peers() {
        let registered_zero = minimal_status_view(ControlView {
            state: String::from("registered"),
            attempt: None,
            delay_ms: None,
            code: None,
            error: None,
        });
        let plain = status_lines_with_style(&registered_zero, None, Style::plain()).join("\n");
        let styled = status_lines_with_style(&registered_zero, None, Style::styled()).join("\n");
        assert!(
            plain.contains("peers    0 (only nodes that a rule connects with this one are listed)"),
            "{plain}"
        );
        assert!(
            styled.contains(
                "\x1b[2mpeers\x1b[0m    0 \x1b[2m(only nodes that a rule connects with this one are listed)\x1b[0m"
            ),
            "{styled}"
        );
        assert_eq!(strip_ansi(&styled), plain);

        for state in ["connecting", "reconnecting", "failed"] {
            let unregistered = minimal_status_view(ControlView {
                state: String::from(state),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            });
            let lines = status_lines(&unregistered);
            assert!(
                lines.iter().any(|line| line == "peers    0"),
                "state {state} should show bare 0 peers in {lines:?}"
            );
            assert!(
                !lines.iter().any(|line| line.contains("a rule connects")),
                "state {state} should not show policy hint in {lines:?}"
            );
        }

        let mut with_peers = registered_zero.clone();
        with_peers.peers = 2;
        let lines = status_lines(&with_peers);
        assert!(lines.iter().any(|line| line == "peers    2"), "{lines:?}");
        assert!(
            !lines.iter().any(|line| line.contains("a rule connects")),
            "{lines:?}"
        );

        let mut with_shared = registered_zero;
        with_shared.peers = 2;
        with_shared.shared_peers = 1;
        let lines = status_lines(&with_shared);
        assert!(
            lines
                .iter()
                .any(|line| line == "peers    2 (1 from other networks)"),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line.contains("a rule connects")),
            "{lines:?}"
        );
    }

    #[test]
    fn doctor_report_plain_and_styled_preserve_alignment() {
        let report = doctor::Report {
            ok: false,
            mode: String::from("daemon"),
            temporary_node: false,
            notice: Some(String::from("daemon check")),
            access: None,
            relays: vec![
                doctor::RelayProbeResult {
                    id: String::from("us-east"),
                    reachable: true,
                    rtt_ms: Some(12),
                },
                doctor::RelayProbeResult {
                    id: String::from("sa-east"),
                    reachable: false,
                    rtt_ms: None,
                },
            ],
            checks: vec![
                doctor::Check::ok("daemon", String::from("running")),
                doctor::Check::warn(
                    "udp",
                    String::from("direct UDP blocked"),
                    String::from("open UDP 41641"),
                ),
                doctor::Check {
                    name: String::from("control"),
                    verdict: Verdict::Fail,
                    code: Some(ErrorCode::NotRunning.as_str().to_owned()),
                    message: String::from("connection refused"),
                    hint: String::from("check network access"),
                    fallback_reasons: Vec::new(),
                },
            ],
        };

        let plain = format_report_with_style(&report, Style::plain());
        let styled = format_report_with_style(&report, Style::styled());

        assert!(!plain.contains("\x1b["), "{plain}");
        assert!(styled.contains("\x1b[32mok\x1b[0m   running"));
        assert!(styled.contains("\x1b[33mwarn\x1b[0m direct UDP blocked"));
        assert!(styled.contains("\x1b[1;31mfail\x1b[0m connection refused"));
        assert!(styled.contains("\x1b[2mfix: open UDP 41641\x1b[0m"));
        assert!(styled.contains("\x1b[1mRelays:\x1b[0m\n"));
        assert!(styled.contains("\x1b[32mreachable\x1b[0m    12 ms"));
        assert!(styled.contains("\x1b[1;31munreachable\x1b[0m\n"));
        assert!(styled.contains("\x1b[1mSummary:\x1b[0m "));
        assert_eq!(strip_ansi(&styled), plain);
    }

    #[test]
    fn peers_and_services_plain_and_styled_preserve_alignment() {
        let peers = vec![
            PeerView {
                key: String::from("k1"),
                name: String::from("api-server"),
                ip6: String::from("fd00::1"),
                tun_addr: None,
                tags: Vec::new(),
                shared: false,
                online: true,
                paused: false,
                path: Some(String::from("direct")),
                rtt_ms: Some(8),
                fallback_reason: None,
                kx: None,
                allow_in: Vec::new(),
                allow_out: Vec::new(),
                services: vec![ServiceView {
                    proto: String::from("tcp"),
                    port: 8080,
                }],
            },
            PeerView {
                key: String::from("k2"),
                name: String::from("db"),
                ip6: String::from("fd00::2"),
                tun_addr: None,
                tags: Vec::new(),
                shared: true,
                online: false,
                paused: true,
                path: None,
                rtt_ms: None,
                fallback_reason: None,
                kx: None,
                allow_in: Vec::new(),
                allow_out: Vec::new(),
                services: Vec::new(),
            },
            PeerView {
                key: String::from("k3"),
                name: String::from("worker"),
                ip6: String::from("fd00::3"),
                tun_addr: None,
                tags: Vec::new(),
                shared: false,
                online: false,
                paused: false,
                path: None,
                rtt_ms: None,
                fallback_reason: None,
                kx: None,
                allow_in: Vec::new(),
                allow_out: Vec::new(),
                services: Vec::new(),
            },
        ];

        let plain_peers = format_peers(&peers, Style::plain());
        let styled_peers = format_peers(&peers, Style::styled());
        assert!(!plain_peers.contains("\x1b["), "{plain_peers}");
        assert!(styled_peers.contains("\x1b[1mNAME\x1b[0m"));
        assert!(styled_peers.contains("\x1b[32myes\x1b[0m     "));
        assert!(styled_peers.contains("\x1b[33mpaused\x1b[0m  "));
        assert!(styled_peers.contains("\x1b[31mno\x1b[0m      "));
        assert_eq!(strip_ansi(&styled_peers), plain_peers);

        let services = ServicesView {
            published: Vec::new(),
            expose: Vec::new(),
            all_tcp: false,
            forward: Vec::new(),
            proxy: None,
            peers: Vec::new(),
        };
        let plain_services = format_services(&services, Style::plain());
        let styled_services = format_services(&services, Style::styled());
        assert!(!plain_services.contains("\x1b["), "{plain_services}");
        assert!(styled_services.contains("\x1b[1mpublished\x1b[0m  \x1b[2mno ports\x1b[0m"));
        assert!(styled_services.contains("\x1b[1mpeer ports\x1b[0m "));
        assert_eq!(strip_ansi(&styled_services), plain_services);
    }

    #[test]
    fn format_services_renders_forward_sources_and_not_running() {
        let services = ServicesView {
            published: Vec::new(),
            expose: Vec::new(),
            all_tcp: false,
            forward: vec![
                ForwardView {
                    local: String::from("127.0.0.1:5432"),
                    node: String::from("db"),
                    port: 5432,
                    via: None,
                    target: None,
                    unix: false,
                    udp: false,
                    address: None,
                    from: Vec::new(),
                    sources: Vec::new(),
                    not_running: None,
                },
                ForwardView {
                    local: String::from("10.0.1.10:5432"),
                    node: String::from("db"),
                    port: 5432,
                    via: None,
                    target: None,
                    unix: false,
                    udp: false,
                    address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 10))),
                    from: vec![String::from("10.0.1.0/24")],
                    sources: vec![String::from("10.0.1.0/24"), String::from("10.0.2.0/24")],
                    not_running: None,
                },
                ForwardView {
                    local: String::from("10.0.1.10:8080"),
                    node: String::from("router"),
                    port: 8080,
                    via: Some(String::from("router")),
                    target: Some(String::from("10.0.3.5")),
                    unix: false,
                    udp: true,
                    address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, 10))),
                    from: vec![String::from("10.0.1.0/24")],
                    sources: vec![String::from("10.0.1.0/24")],
                    not_running: Some(String::from("address not assigned")),
                },
            ],
            proxy: None,
            peers: Vec::new(),
        };

        let plain = format_services(&services, Style::plain());
        let styled = format_services(&services, Style::styled());
        assert!(!plain.contains("\x1b["), "{plain}");
        assert!(styled.contains("\x1b[1mforward\x1b[0m    "), "{styled}");
        assert_eq!(strip_ansi(&styled), plain);

        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(
            lines[1], "forward    127.0.0.1:5432 -> db:5432",
            "loopback forward should have no trailing spaces: {plain}"
        );
        assert_eq!(
            lines[2], "forward    10.0.1.10:5432 -> db:5432  from 10.0.1.0/24, 10.0.2.0/24",
            "{plain}"
        );
        assert_eq!(
            lines[3],
            "forward    10.0.1.10:8080 (UDP) -> router -> 10.0.3.5:8080  (not running: address not assigned)",
            "{plain}"
        );
    }

    #[test]
    fn cross_org_inspect_plain_and_styled() {
        let auth = latchet_proto::cross_org::CrossOrgAuthorization {
            version: 1,
            id: [0x11; 16],
            customer_network_id: latchet_proto::identity::NetworkId::from_bytes([0x22; 16]),
            vendor_network_id: latchet_proto::identity::NetworkId::from_bytes([0x33; 16]),
            connector_vendor_key: latchet_proto::identity::NodeId::from_bytes([0x44; 32]),
            not_before: 1_700_000_000,
            not_after: 1_700_086_400,
            max_streams: 64,
            max_new_streams_per_sec: 50,
            subjects: Vec::new(),
            services: Vec::new(),
        };
        let object = crate::cross_org::InspectedObject::Authorization(
            crate::cross_org::InspectedAuthorization {
                authorization: auth,
                state: crate::cross_org::AuthorizationState::FullySigned,
                customer_present: true,
                vendor_present: true,
                customer_status: crate::cross_org::SignatureSlotStatus::Valid,
                vendor_status: crate::cross_org::SignatureSlotStatus::Invalid,
            },
        );
        let plain = format_cross_org_inspect(&object, true, Style::plain());
        let styled = format_cross_org_inspect(&object, true, Style::styled());
        assert!(!plain.contains("\x1b["), "{plain}");
        assert!(
            styled.contains("\x1b[1mobject:\x1b[0m authorization (\x1b[32mfully signed\x1b[0m)"),
            "{styled}"
        );
        assert!(plain.contains("limits: 64 concurrent streams, 50 new streams/sec"));
        assert!(!plain.contains("fully_signed"));
        assert!(!plain.contains("max_streams"));
        assert!(!plain.contains("max_new_streams_per_sec"));
        assert!(styled.contains("\x1b[1mcustomer signature:\x1b[0m \x1b[32mvalid\x1b[0m"));
        assert!(styled.contains("\x1b[1mvendor signature:\x1b[0m \x1b[1;31minvalid\x1b[0m"));
        assert_eq!(strip_ansi(&styled), plain);
    }

    #[test]
    fn cross_org_inspect_formats_all_authorization_and_revocation_states() {
        let auth = latchet_proto::cross_org::CrossOrgAuthorization {
            version: 2,
            id: [0x11; 16],
            customer_network_id: latchet_proto::identity::NetworkId::from_bytes([0x22; 16]),
            vendor_network_id: latchet_proto::identity::NetworkId::from_bytes([0x33; 16]),
            connector_vendor_key: latchet_proto::identity::NodeId::from_bytes([0x44; 32]),
            not_before: 1_700_000_000,
            not_after: 1_700_086_400,
            max_streams: 32,
            max_new_streams_per_sec: 10,
            subjects: Vec::new(),
            services: Vec::new(),
        };

        for (state, customer_status, vendor_status, expected_state, expected_cust, expected_vend) in [
            (
                crate::cross_org::AuthorizationState::BareBody,
                crate::cross_org::SignatureSlotStatus::Empty,
                crate::cross_org::SignatureSlotStatus::Missing,
                "unsigned body",
                "not signed",
                "missing",
            ),
            (
                crate::cross_org::AuthorizationState::UnsignedSlots,
                crate::cross_org::SignatureSlotStatus::Empty,
                crate::cross_org::SignatureSlotStatus::Empty,
                "unsigned (empty slots)",
                "not signed",
                "not signed",
            ),
            (
                crate::cross_org::AuthorizationState::PartiallySigned,
                crate::cross_org::SignatureSlotStatus::Present,
                crate::cross_org::SignatureSlotStatus::Empty,
                "partially signed",
                "present (not verified)",
                "not signed",
            ),
            (
                crate::cross_org::AuthorizationState::FullySigned,
                crate::cross_org::SignatureSlotStatus::Valid,
                crate::cross_org::SignatureSlotStatus::Invalid,
                "fully signed",
                "valid",
                "invalid",
            ),
        ] {
            let info = crate::cross_org::InspectedAuthorization {
                authorization: auth.clone(),
                state,
                customer_present: matches!(
                    customer_status,
                    crate::cross_org::SignatureSlotStatus::Present
                        | crate::cross_org::SignatureSlotStatus::Valid
                        | crate::cross_org::SignatureSlotStatus::Invalid
                ),
                vendor_present: matches!(
                    vendor_status,
                    crate::cross_org::SignatureSlotStatus::Present
                        | crate::cross_org::SignatureSlotStatus::Valid
                        | crate::cross_org::SignatureSlotStatus::Invalid
                ),
                customer_status,
                vendor_status,
            };
            let plain = format_cross_org_authorization_inspect(&info, Style::plain());
            assert!(
                plain.contains(&format!("object: authorization ({expected_state})")),
                "{plain}"
            );
            assert!(
                plain.contains(&format!("customer signature: {expected_cust}")),
                "{plain}"
            );
            assert!(
                plain.contains(&format!("vendor signature: {expected_vend}")),
                "{plain}"
            );
            assert!(plain.contains("limits: 32 concurrent streams, 10 new streams/sec"));
            for forbidden in [
                "bare_body",
                "unsigned_slots",
                "partially_signed",
                "fully_signed",
                "max_streams",
                "max_new_streams_per_sec",
            ] {
                assert!(
                    !plain.contains(forbidden),
                    "unexpected {forbidden} in {plain}"
                );
            }
        }

        let rev = latchet_proto::cross_org::CrossOrgRevocation {
            list_version: 3,
            network_id: latchet_proto::identity::NetworkId::from_bytes([0xAA; 16]),
            issued_at: 1_700_000_000,
            entries: vec![
                latchet_proto::cross_org::RevocationEntry::Authorization([0x11; 16]),
                latchet_proto::cross_org::RevocationEntry::VendorSubject(
                    latchet_proto::identity::NodeId::from_bytes([0x55; 32]),
                ),
            ],
        };

        let rev_role_not_allowed = crate::cross_org::InspectedRevocation {
            revocation: rev.clone(),
            signature_present: true,
            verified_by: None,
            customer_check: crate::cross_org::RevocationKeyCheck::RoleNotAllowed,
            vendor_check: crate::cross_org::RevocationKeyCheck::Unchecked,
        };
        let plain =
            format_cross_org_revocation_inspect(&rev_role_not_allowed, true, Style::plain());
        assert!(plain.contains("  - authorization 11111111111111111111111111111111"));
        assert!(plain.contains(&format!("  - vendor subject {}", "55".repeat(32))));
        assert!(
            plain.contains(
                "signature: role not allowed (customer: role not allowed, vendor: not checked)"
            ),
            "{plain}"
        );
        for forbidden in ["kind 1", "kind 2", "vendor_subject", "role_not_allowed"] {
            assert!(
                !plain.contains(forbidden),
                "unexpected {forbidden} in {plain}"
            );
        }

        let rev_missing = crate::cross_org::InspectedRevocation {
            revocation: rev.clone(),
            signature_present: false,
            verified_by: None,
            customer_check: crate::cross_org::RevocationKeyCheck::Missing,
            vendor_check: crate::cross_org::RevocationKeyCheck::Unchecked,
        };
        let plain_missing = format_cross_org_revocation_inspect(&rev_missing, true, Style::plain());
        assert!(
            plain_missing.contains("signature: missing"),
            "{plain_missing}"
        );
        let plain_unsigned =
            format_cross_org_revocation_inspect(&rev_missing, false, Style::plain());
        assert!(
            plain_unsigned.contains("signature: not signed"),
            "{plain_unsigned}"
        );

        let rev_unverified = crate::cross_org::InspectedRevocation {
            revocation: rev,
            signature_present: true,
            verified_by: None,
            customer_check: crate::cross_org::RevocationKeyCheck::Unchecked,
            vendor_check: crate::cross_org::RevocationKeyCheck::Unchecked,
        };
        let plain_unverified =
            format_cross_org_revocation_inspect(&rev_unverified, false, Style::plain());
        assert!(
            plain_unverified.contains("signature: present (not verified)"),
            "{plain_unverified}"
        );
    }

    #[test]
    fn decide_installed_up_handles_stopped_unjoined_running_privilege_and_foreground_flags() {
        use sys::state_dir::{InstalledDaemon, InstalledScope, InstalledState};

        let stopped_registered = InstalledDaemon {
            scope: InstalledScope::System,
            state_dir: PathBuf::from("/var/lib/latchet"),
            state: InstalledState::Stopped,
            registered: Some(true),
            service_installed: true,
        };
        assert_eq!(
            decide_installed_up(&stopped_registered, None, &UpArgs::default(), None),
            InstalledUpDecision::StartService
        );

        let stopped_unknown_reg = InstalledDaemon {
            registered: None,
            ..stopped_registered.clone()
        };
        assert_eq!(
            decide_installed_up(&stopped_unknown_reg, None, &UpArgs::default(), None),
            InstalledUpDecision::StartService
        );

        let stopped_unjoined = InstalledDaemon {
            registered: Some(false),
            ..stopped_registered.clone()
        };
        assert_eq!(
            decide_installed_up(&stopped_unjoined, None, &UpArgs::default(), None),
            InstalledUpDecision::InstalledError
        );
        let unjoined_err = installed_daemon_error(&stopped_unjoined);
        assert_eq!(unjoined_err.code, ErrorCode::NotRunning);

        let stopped_no_service = InstalledDaemon {
            service_installed: false,
            ..stopped_registered.clone()
        };
        assert_eq!(
            decide_installed_up(&stopped_no_service, None, &UpArgs::default(), None),
            InstalledUpDecision::InstalledError
        );

        let running = InstalledDaemon {
            state: InstalledState::Running,
            ..stopped_registered.clone()
        };
        assert_eq!(
            decide_installed_up(&running, None, &UpArgs::default(), None),
            InstalledUpDecision::InstalledError
        );

        // Without root on Linux, /var/lib/latchet returns PermissionDenied even when stopped.
        let denied = InstalledDaemon {
            state: InstalledState::PermissionDenied,
            registered: None,
            ..stopped_registered.clone()
        };
        assert_eq!(
            decide_installed_up(&denied, Some(false), &UpArgs::default(), None),
            InstalledUpDecision::StoppedNeedsPrivilege
        );
        let priv_err = stopped_needs_privilege_error(&denied);
        assert_eq!(priv_err.code, ErrorCode::PermissionDenied);
        assert!(priv_err.message.contains("stopped"));
        assert!(priv_err.hint.contains("up"));

        assert_eq!(
            decide_installed_up(&denied, Some(true), &UpArgs::default(), None),
            InstalledUpDecision::InstalledError
        );
        assert_eq!(
            decide_installed_up(&denied, None, &UpArgs::default(), None),
            InstalledUpDecision::InstalledError
        );

        // Foreground-only flags must be rejected unless `--state-dir` is explicit.
        assert_eq!(
            decide_installed_up(&stopped_registered, None, &UpArgs::default(), Some("KEY")),
            InstalledUpDecision::RefuseForegroundFlags
        );
        for args in [
            UpArgs {
                ephemeral: true,
                ..UpArgs::default()
            },
            UpArgs {
                config: Some(PathBuf::from("/tmp/latchet.conf")),
                ..UpArgs::default()
            },
            UpArgs {
                expose: vec![String::from("8080")],
                ..UpArgs::default()
            },
            UpArgs {
                forward: vec![String::from("8080 db:8080")],
                ..UpArgs::default()
            },
        ] {
            assert_eq!(
                decide_installed_up(&stopped_registered, None, &args, None),
                InstalledUpDecision::RefuseForegroundFlags
            );
            assert_eq!(
                decide_installed_up(&denied, Some(false), &args, None),
                InstalledUpDecision::RefuseForegroundFlags
            );
        }
    }

    #[tokio::test]
    async fn wait_for_daemon_started_waits_for_real_node_state_and_detects_failures() {
        use sys::state_dir::InstalledScope;

        let make_status = |node: &str, state: &str, error: Option<ErrorObject>| {
            let mut view = minimal_status_view(ControlView {
                state: state.to_owned(),
                attempt: None,
                delay_ms: None,
                code: error.as_ref().map(|e| e.code.as_str().to_owned()),
                error,
            });
            view.node = node.to_owned();
            view
        };

        // Connecting with empty node id must keep polling until registered with a real node id.
        let calls = std::cell::Cell::new(0usize);
        let started = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-started"),
            Duration::from_secs(1),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| {
                let n = calls.get() + 1;
                calls.set(n);
                let response = if n == 1 {
                    Err(ErrorObject::from_code(ErrorCode::NotRunning))
                } else {
                    Ok(Vec::new())
                };
                async move { response }
            },
            |_, _| {
                let n = calls.get();
                let response = if n == 2 {
                    Ok(make_status("", "connecting", None))
                } else {
                    Ok(make_status("node-123", "registered", None))
                };
                async move { response }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect("node registered");
        assert_eq!(started.node, "node-123");
        assert_eq!(calls.get(), 3);

        // Daemon opens socket while starting, then node is removed and daemon exits.
        let mut removed_calls = 0usize;
        let removed = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-removed"),
            Duration::from_secs(1),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| {
                removed_calls += 1;
                let response = if removed_calls == 1 {
                    Ok(Vec::new())
                } else {
                    Err(ErrorObject::from_code(ErrorCode::NotRunning))
                };
                async move { response }
            },
            |_, _| {
                let view = make_status("", "connecting", None);
                async move { Ok(view) }
            },
            |_| Some(String::from("This node was removed from the network.")),
            || async { Ok(Some(false)) },
        )
        .await
        .expect_err("removed node must fail");
        assert_eq!(removed.code, ErrorCode::NodeRemoved);
        assert!(removed.message.contains("removed"));

        // Daemon opens socket while starting, then exits without removal file.
        let mut exit_calls = 0usize;
        let exited = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-exited"),
            Duration::from_secs(1),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| {
                exit_calls += 1;
                let response = if exit_calls == 1 {
                    Ok(Vec::new())
                } else {
                    Err(ErrorObject::from_code(ErrorCode::NotRunning))
                };
                async move { response }
            },
            |_, _| {
                let view = make_status("", "connecting", None);
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(false)) },
        )
        .await
        .expect_err("early daemon exit must fail");
        assert_eq!(exited.code, ErrorCode::NotRunning);

        // Daemon never opens socket (e.g. unusable state directory) and service manager reports stopped.
        let died_early = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-unusable"),
            Duration::from_secs(1),
            Duration::from_millis(5),
            Duration::from_millis(10),
            |_| async { Err(ErrorObject::from_code(ErrorCode::NotRunning)) },
            |_, _| async { Err(ErrorObject::from_code(ErrorCode::NotRunning)) },
            |_| None,
            || async { Ok(Some(false)) },
        )
        .await
        .expect_err("service exiting before socket bind must fail");
        assert_eq!(died_early.code, ErrorCode::NotRunning);

        // Daemon reports permanent control failure.
        let failed = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-failed"),
            Duration::from_secs(1),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| async { Ok(Vec::new()) },
            |_, _| {
                let err = ErrorObject::new(ErrorCode::NodeRemoved, "Node was removed.");
                let view = make_status("node-123", "failed", Some(err));
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("failed control state must fail");
        assert_eq!(failed.code, ErrorCode::NodeRemoved);

        // Timeout while stuck connecting says the service is running and still connecting.
        let timed_out = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-timeout"),
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| async { Ok(Vec::new()) },
            |_, _| {
                let view = make_status("", "connecting", None);
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("stuck connecting must time out");
        assert_eq!(timed_out.code, ErrorCode::Timeout);
        assert!(timed_out.message.contains("running and still connecting"));
    }

    #[tokio::test]
    async fn wait_for_daemon_started_handles_two_networks() {
        use latchet_proto::identity::NetworkId;
        use latchet_tun::joined::{Further, Joined};
        use sys::state_dir::InstalledScope;

        let make_status = |node: &str, state: &str| {
            let mut view = minimal_status_view(ControlView {
                state: state.to_owned(),
                attempt: None,
                delay_ms: None,
                code: None,
                error: None,
            });
            view.node = node.to_owned();
            view
        };

        let first_id = NetworkId::from_bytes([1; 16]);
        let second_id = NetworkId::from_bytes([2; 16]);
        let make_network =
            |id: NetworkId, suffix: &str, running: bool| crate::daemon::view::NetworkStateView {
                network: crate::daemon::view::NetworkView {
                    id: id.to_string(),
                    suffix: suffix.to_owned(),
                },
                running,
                exit: false,
                error: None,
            };

        let dir =
            std::env::temp_dir().join(format!("latchet-wait-two-networks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let further = Further {
            id: second_id,
            dir: String::from("2"),
        };
        std::fs::create_dir_all(further.path(&dir)).unwrap();
        let write_state = |path: &Path, id: NetworkId, suffix: &str, control: &str| {
            let state = json!({
                "version": 1,
                "node_id": "11".repeat(32),
                "name": "box",
                "control": control,
                "server_key": "22".repeat(32),
                "network": {
                    "id": id.to_string(),
                    "suffix": suffix,
                },
            });
            std::fs::write(path.join(naming::STATE_FILE), state.to_string()).unwrap();
        };
        write_state(&dir, first_id, "first.latchet", "first.example:443");
        write_state(
            &further.path(&dir),
            second_id,
            "second.latchet",
            "second.example:443",
        );
        let mut list = Joined::default();
        list.networks.push(further);
        list.save(&dir).unwrap();

        // First network cannot reach its server, while the second network connects.
        let mut polls = 0usize;
        let started = wait_for_daemon_started_with(
            InstalledScope::System,
            &dir,
            Duration::from_secs(1),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| {
                polls += 1;
                let nets = if polls == 1 {
                    vec![
                        make_network(first_id, "first.latchet", false),
                        make_network(second_id, "second.latchet", false),
                    ]
                } else {
                    vec![
                        make_network(first_id, "first.latchet", false),
                        make_network(second_id, "second.latchet", true),
                    ]
                };
                async move { Ok(nets) }
            },
            |_, network| {
                let view = if network.as_deref() == Some(&second_id.to_string()) {
                    make_status("node-second", "registered")
                } else {
                    make_status("node-first", "connecting")
                };
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect("connected second network counts as started");
        assert_eq!(started.node, "node-second");
        assert_eq!(polls, 2);

        // Neither network connects: timeout says the service runs and is still connecting,
        // and names the servers that do not answer.
        let timed_out = wait_for_daemon_started_with(
            InstalledScope::System,
            &dir,
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| {
                let nets = vec![
                    make_network(first_id, "first.latchet", false),
                    make_network(second_id, "second.latchet", false),
                ];
                async move { Ok(nets) }
            },
            |_, _| {
                let view = make_status("", "connecting");
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("unconnected networks must time out");
        assert_eq!(timed_out.code, ErrorCode::Timeout);
        assert!(
            timed_out.message.contains("running and still connecting"),
            "unexpected message: {}",
            timed_out.message
        );
        assert!(
            timed_out.message.contains("first.example:443")
                && timed_out.message.contains("second.example:443"),
            "expected both unanswered servers in message: {}",
            timed_out.message
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_for_daemon_started_preserves_known_network_error_at_timeout() {
        use latchet_proto::identity::NetworkId;
        use sys::state_dir::InstalledScope;

        let make_status = |node: &str, state: &str, error: Option<ErrorObject>| {
            let mut view = minimal_status_view(ControlView {
                state: state.to_owned(),
                attempt: None,
                delay_ms: None,
                code: error.as_ref().map(|e| e.code.as_str().to_owned()),
                error,
            });
            view.node = node.to_owned();
            view
        };

        // A network in Method::Networks with a changed server key must keep its own
        // error message and hint at timeout instead of saying the server does not answer.
        let key_error = ErrorObject::from_code(ErrorCode::ServerKeyChanged);
        let net_id = NetworkId::from_bytes([7; 16]);
        let key_err_for_poll = key_error.clone();
        let timed_out = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-server-key-changed"),
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(50),
            move |_| {
                let nets = vec![crate::daemon::view::NetworkStateView {
                    network: crate::daemon::view::NetworkView {
                        id: net_id.to_string(),
                        suffix: String::from("corp.latchet"),
                    },
                    running: false,
                    exit: false,
                    error: Some(key_err_for_poll.clone()),
                }];
                async move { Ok(nets) }
            },
            |_, _| {
                let view = make_status("", "connecting", None);
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("server key mismatch must fail at timeout");
        assert_eq!(timed_out.code, ErrorCode::ServerKeyChanged);
        assert_eq!(timed_out.message, key_error.message);
        assert_eq!(timed_out.hint, key_error.hint);
        assert!(!timed_out.message.contains("does not answer"));
        assert!(!timed_out.hint.contains("connects on its own"));

        // A TLS failure reported on StatusView.control.error while connecting must
        // likewise be shown with its own message and hint at timeout.
        let tls_error = ErrorObject::from_code(ErrorCode::TlsInvalid);
        let tls_err_for_poll = tls_error.clone();
        let timed_out_tls = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-tls-failure"),
            Duration::from_millis(20),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| async { Ok(Vec::new()) },
            move |_, _| {
                let view = make_status("", "connecting", Some(tls_err_for_poll.clone()));
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("TLS failure must fail at timeout");
        assert_eq!(timed_out_tls.code, ErrorCode::TlsInvalid);
        assert_eq!(timed_out_tls.message, tls_error.message);
        assert_eq!(timed_out_tls.hint, tls_error.hint);
        assert!(!timed_out_tls.message.contains("does not answer"));
        assert!(!timed_out_tls.hint.contains("connects on its own"));

        // A transient error on an early poll (e.g. socket timeout once) that is gone
        // on later daemon answers must not mask "still connecting" at timeout.
        let mut transient_poll = 0usize;
        let cleared_poll_err = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-transient-poll-error"),
            Duration::from_millis(30),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| {
                transient_poll += 1;
                let response = if transient_poll == 1 {
                    Err(ErrorObject::new(
                        ErrorCode::Internal,
                        "socket timed out once",
                    ))
                } else {
                    Ok(Vec::new())
                };
                async move { response }
            },
            |_, _| {
                let view = make_status("", "connecting", None);
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("stuck connecting after transient poll error must time out");
        assert!(transient_poll >= 2);
        assert_eq!(cleared_poll_err.code, ErrorCode::Timeout);
        assert!(cleared_poll_err
            .message
            .contains("running and still connecting"));

        // A control error reported on an earlier poll that later disappears must also
        // fall back to "still connecting" at timeout.
        let mut transient_ctrl_poll = 0usize;
        let cleared_ctrl_err = wait_for_daemon_started_with(
            InstalledScope::System,
            Path::new("/tmp/test-transient-control-error"),
            Duration::from_millis(30),
            Duration::from_millis(5),
            Duration::from_millis(50),
            |_| async { Ok(Vec::new()) },
            |_, _| {
                transient_ctrl_poll += 1;
                let err = if transient_ctrl_poll == 1 {
                    Some(ErrorObject::from_code(ErrorCode::TlsInvalid))
                } else {
                    None
                };
                let view = make_status("", "connecting", err);
                async move { Ok(view) }
            },
            |_| None,
            || async { Ok(Some(true)) },
        )
        .await
        .expect_err("stuck connecting after cleared control error must time out");
        assert!(transient_ctrl_poll >= 2);
        assert_eq!(cleared_ctrl_err.code, ErrorCode::Timeout);
        assert!(cleared_ctrl_err
            .message
            .contains("running and still connecting"));
    }

    #[test]
    fn exit_node_cli_flags_and_subcommands_parse() {
        let parse = |argv: &[&str]| -> Cli {
            let matches = cli_command()
                .try_get_matches_from(argv)
                .unwrap_or_else(|err| panic!("{argv:?} failed: {err}"));
            Cli::from_arg_matches(&matches).expect("from_arg_matches")
        };

        // Bare --exit-node parses as Some(None) (keep any saved choice) on both `up` and `login`.
        for sub in ["up", "login"] {
            let cli = parse(&["latchet", sub, "--tun", "--exit-node"]);
            let args = match cli.command {
                Command::Up { args } | Command::Login { args, .. } => args,
                other => panic!("unexpected command: {other:?}"),
            };
            assert!(args.tun);
            assert_eq!(args.exit_node, Some(None));

            let cli = parse(&["latchet", sub, "--exit-node", "--tun"]);
            let args = match cli.command {
                Command::Up { args } | Command::Login { args, .. } => args,
                other => panic!("unexpected command: {other:?}"),
            };
            assert!(args.tun);
            assert_eq!(args.exit_node, Some(None));

            let cli = parse(&["latchet", sub, "--tun", "--exit-node=auto"]);
            let args = match cli.command {
                Command::Up { args } | Command::Login { args, .. } => args,
                other => panic!("unexpected command: {other:?}"),
            };
            assert_eq!(
                args.exit_node.as_ref().and_then(|v| v.as_deref()),
                Some("auto")
            );

            let cli = parse(&["latchet", sub, "--tun", "--exit-node=eu-gw"]);
            let args = match cli.command {
                Command::Up { args } | Command::Login { args, .. } => args,
                other => panic!("unexpected command: {other:?}"),
            };
            assert_eq!(
                args.exit_node.as_ref().and_then(|v| v.as_deref()),
                Some("eu-gw")
            );

            let cli = parse(&["latchet", sub, "--tun", "--exit-node", "us-gw"]);
            let args = match cli.command {
                Command::Up { args } | Command::Login { args, .. } => args,
                other => panic!("unexpected command: {other:?}"),
            };
            assert_eq!(
                args.exit_node.as_ref().and_then(|v| v.as_deref()),
                Some("us-gw")
            );
        }

        // `latchet exit-node list`, `ls`, bare `exit-node`, `--json`, and `--network`.
        for argv in [
            &["latchet", "exit-node", "list"][..],
            &["latchet", "exit-node", "ls"][..],
            &["latchet", "exit-node"][..],
            &["latchet", "exit-node", "list", "--json"][..],
            &["latchet", "exit-node", "list", "--network", "beta-owl"][..],
            &["latchet", "exit-node", "--network", "beta-owl", "list"][..],
        ] {
            let cli = parse(argv);
            assert!(matches!(cli.command, Command::ExitNode { .. }));
        }

        // `latchet set exit-node` accepts off/on/auto/peer, optionally with `--network`.
        for val in ["off", "on", "auto", "eu-gw"] {
            let cli = parse(&["latchet", "set", "exit-node", val]);
            match cli.command {
                Command::Set { name, value, .. } => {
                    assert_eq!(name, "exit-node");
                    assert_eq!(value, val);
                }
                other => panic!("unexpected command: {other:?}"),
            }
            let cli = parse(&["latchet", "set", "exit-node", val, "--network", "beta-owl"]);
            match cli.command {
                Command::Set {
                    name,
                    value,
                    network,
                } => {
                    assert_eq!(name, "exit-node");
                    assert_eq!(value, val);
                    assert_eq!(network.as_deref(), Some("beta-owl"));
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
    }

    #[test]
    fn exit_node_list_and_settings_text_render_selection_modes() {
        let empty_off = ExitNodeListView::default();
        assert_eq!(empty_off.mode, "off");
        assert_eq!(empty_off.pinned, None);
        assert!(empty_off.exit_nodes.is_empty());
        let rendered_off = format_exit_nodes_text(&empty_off);
        assert_eq!(
            rendered_off,
            "selection off\nno approved exit nodes available to this node"
        );
        assert!(!rendered_off.contains("latchet set exit-node"));

        let empty_auto = ExitNodeListView {
            mode: String::from("auto"),
            ..Default::default()
        };
        let rendered_auto = format_exit_nodes_text(&empty_auto);
        assert_eq!(
            rendered_auto,
            "selection auto\nno approved exit nodes available to this node"
        );
        assert!(!rendered_auto.contains("latchet set exit-node"));

        let empty_pinned = ExitNodeListView {
            mode: String::from("pinned"),
            pinned: Some(String::from("eu-gw")),
            routing_installed: Some(true),
            ..Default::default()
        };
        let rendered_pinned = format_exit_nodes_text(&empty_pinned);
        assert!(
            rendered_pinned.starts_with("selection pinned (eu-gw)\n"),
            "{rendered_pinned}"
        );
        assert!(
            rendered_pinned.contains("no approved exit nodes available to this node"),
            "{rendered_pinned}"
        );
        assert!(
            rendered_pinned.contains("public traffic stays blocked"),
            "{rendered_pinned}"
        );
        assert!(
            rendered_pinned.contains("latchet set exit-node off"),
            "{rendered_pinned}"
        );
        assert!(
            rendered_pinned.contains("latchet set exit-node auto"),
            "{rendered_pinned}"
        );

        let leaking = format_exit_nodes_text(&ExitNodeListView {
            ipv6_leak: Some(String::from("en0")),
            ..empty_pinned.clone()
        });
        assert!(
            leaking.contains("public IPv6 traffic still leaves through en0")
                && !leaking.contains("public traffic stays blocked"),
            "{leaking}"
        );

        let unsaid = format_exit_nodes_text(&ExitNodeListView {
            routing_installed: None,
            ..empty_pinned.clone()
        });
        assert!(!unsaid.contains("public traffic"), "{unsaid}");

        let not_routed = format_exit_nodes_text(&ExitNodeListView {
            routing_installed: Some(false),
            hint_network: Some(String::from("beta-owl")),
            ..empty_pinned
        });
        assert!(
            not_routed.contains("public traffic goes out directly"),
            "{not_routed}"
        );
        assert!(
            not_routed.contains("latchet set exit-node auto --network beta-owl"),
            "{not_routed}"
        );

        let populated = ExitNodeListView {
            mode: String::from("pinned"),
            pinned: Some("11".repeat(32)),
            exit_nodes: vec![
                crate::daemon::view::ExitRouterView {
                    name: String::from("eu-gw"),
                    key: "11".repeat(32),
                    online: true,
                    paused: false,
                    router_enabled: true,
                    active: true,
                    pinned: true,
                    path: Some(String::from("direct")),
                    rtt_ms: Some(14),
                },
                crate::daemon::view::ExitRouterView {
                    name: String::from("us-gw"),
                    key: "22".repeat(32),
                    online: false,
                    paused: false,
                    router_enabled: true,
                    active: false,
                    pinned: false,
                    path: None,
                    rtt_ms: None,
                },
            ],
            ..Default::default()
        };
        let rendered = format_exit_nodes_text(&populated);
        assert!(rendered.contains("selection pinned (eu-gw)"), "{rendered}");
        assert!(rendered.contains("eu-gw"), "{rendered}");
        assert!(rendered.contains("yes*"), "{rendered}");
        assert!(rendered.contains("14ms"), "{rendered}");
        assert!(rendered.contains("us-gw"), "{rendered}");

        let pinned_settings = crate::daemon::settings::SettingsView {
            exit_node: true,
            exit_node_mode: Some(String::from("pinned")),
            exit_node_peer: Some(String::from("eu-gw")),
            ..Default::default()
        };
        assert!(settings_text(&pinned_settings).contains("exit-node pinned (eu-gw)"));

        let auto_settings = crate::daemon::settings::SettingsView {
            exit_node: true,
            exit_node_mode: Some(String::from("auto")),
            ..Default::default()
        };
        assert!(settings_text(&auto_settings).contains("exit-node auto"));
    }

    #[test]
    fn exit_node_list_json_preserves_single_multi_and_error_fallback_shapes() {
        let network = |id: &str, suffix: &str| crate::daemon::view::NetworkView {
            id: id.to_owned(),
            suffix: suffix.to_owned(),
        };
        let beta_list = ExitNodeListView {
            mode: String::from("pinned"),
            pinned: Some("11".repeat(32)),
            exit_nodes: vec![crate::daemon::view::ExitRouterView {
                name: String::from("eu-gw"),
                key: "11".repeat(32),
                online: true,
                paused: false,
                router_enabled: true,
                active: true,
                pinned: true,
                path: Some(String::from("direct")),
                rtt_ms: Some(12),
            }],
            ..Default::default()
        };

        let single = network_report::json_value(&Asked::One(beta_list.clone()), |list| json!(list));
        assert_eq!(single["mode"], "pinned");
        assert_eq!(single["exit_nodes"][0]["name"], "eu-gw");
        assert!(single.get("networks").is_none());

        let multi = network_report::json_value(
            &Asked::Several(vec![
                network_report::Answer {
                    network: network("net-a", "alpha-cat"),
                    answer: Ok(ExitNodeListView::default()),
                },
                network_report::Answer {
                    network: network("net-b", "beta-owl"),
                    answer: Ok(beta_list.clone()),
                },
            ]),
            |list| json!(list),
        );
        assert_eq!(multi["mode"], "off");
        assert_eq!(multi["exit_nodes"], json!([]));
        assert_eq!(multi["networks"][0]["network"]["suffix"], "alpha-cat");
        assert_eq!(multi["networks"][0]["mode"], "off");
        assert_eq!(multi["networks"][1]["network"]["suffix"], "beta-owl");
        assert_eq!(multi["networks"][1]["mode"], "pinned");
        assert_eq!(multi["networks"][1]["exit_nodes"][0]["name"], "eu-gw");

        let first_errored = network_report::json_value(
            &Asked::Several(vec![
                network_report::Answer {
                    network: network("net-a", "alpha-cat"),
                    answer: Err(ErrorObject::new(
                        ErrorCode::ControlUnavailable,
                        "alpha-cat is offline",
                    )),
                },
                network_report::Answer {
                    network: network("net-b", "beta-owl"),
                    answer: Ok(beta_list),
                },
            ]),
            |list| json!(list),
        );
        assert_eq!(first_errored["mode"], "off");
        assert!(first_errored.get("pinned").is_none());
        assert_eq!(first_errored["exit_nodes"], json!([]));
        assert_eq!(
            first_errored["networks"][0]["error"]["code"],
            "control_unavailable"
        );
        assert_eq!(
            first_errored["networks"][0]["network"]["suffix"],
            "alpha-cat"
        );
        assert_eq!(first_errored["networks"][1]["mode"], "pinned");
        assert_eq!(
            first_errored["networks"][1]["network"]["suffix"],
            "beta-owl"
        );
    }

    #[tokio::test]
    async fn exit_node_list_fans_out_across_networks_and_handles_partial_errors() {
        use std::sync::Arc;
        use tokio::sync::watch;

        use crate::daemon::server::{serve, Handler, HandlerFuture};
        use crate::sys::socket::Listener;

        struct ExitNodesHandler {
            fail_first: bool,
        }

        impl Handler for ExitNodesHandler {
            fn handle(&self, method: Method, params: Value) -> HandlerFuture {
                let fail_first = self.fail_first;
                let result = match method {
                    Method::Networks => Ok(json!([
                        { "id": "net-a", "suffix": "alpha-cat", "running": true },
                        { "id": "net-b", "suffix": "beta-owl", "running": true, "exit": true }
                    ])),
                    Method::ExitNodes => {
                        let network = params
                            .get("network")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        match network {
                            "net-a" | "alpha-cat" if fail_first => Err(ErrorObject::new(
                                ErrorCode::ControlUnavailable,
                                "alpha-cat is disconnected",
                            )),
                            "net-a" | "alpha-cat" => Ok(json!(ExitNodeListView::default())),
                            "net-b" | "beta-owl" => Ok(json!(ExitNodeListView {
                                mode: String::from("pinned"),
                                pinned: Some("11".repeat(32)),
                                exit_nodes: vec![crate::daemon::view::ExitRouterView {
                                    name: String::from("eu-gw"),
                                    key: "11".repeat(32),
                                    online: true,
                                    paused: false,
                                    router_enabled: true,
                                    active: true,
                                    pinned: true,
                                    path: Some(String::from("direct")),
                                    rtt_ms: Some(15),
                                }],
                                ..Default::default()
                            })),
                            other => Err(ErrorObject::new(
                                ErrorCode::NotFound,
                                format!("unknown network {other}"),
                            )),
                        }
                    }
                    other => Err(ErrorObject::new(
                        ErrorCode::Unsupported,
                        format!("unexpected method {other:?}"),
                    )),
                };
                Box::pin(async move { result })
            }
        }

        let dir_ok = std::env::temp_dir().join(format!("l-ex-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir_ok).expect("create temp socket dir");
        let listener = Listener::bind(&dir_ok).expect("bind socket");
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            Arc::new(ExitNodesHandler { fail_first: false }),
            rx,
        ));

        let all: Asked<ExitNodeListView> = network_report::ask(&dir_ok, Method::ExitNodes, None)
            .await
            .expect("multi-network exit-node ask succeeds");
        let Asked::Several(answers) = all else {
            panic!("expected Asked::Several for two networks");
        };
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].network.suffix, "alpha-cat");
        assert_eq!(answers[0].answer.as_ref().unwrap().mode, "off");
        assert_eq!(answers[1].network.suffix, "beta-owl");
        let beta = answers[1].answer.as_ref().unwrap();
        assert_eq!(beta.mode, "pinned");
        assert_eq!(beta.exit_nodes.len(), 1);
        assert!(beta.exit_nodes[0].active);

        let named: Asked<ExitNodeListView> =
            network_report::ask(&dir_ok, Method::ExitNodes, Some("beta-owl"))
                .await
                .expect("named network exit-node ask succeeds");
        let Asked::One(only_beta) = named else {
            panic!("expected Asked::One when --network is specified");
        };
        assert_eq!(only_beta.mode, "pinned");
        assert_eq!(only_beta.exit_nodes[0].name, "eu-gw");

        let _ = shutdown.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir_ok);

        let dir_err = std::env::temp_dir().join(format!("l-ex-err-{}", std::process::id()));
        std::fs::create_dir_all(&dir_err).expect("create temp socket dir");
        let listener = Listener::bind(&dir_err).expect("bind socket");
        let (shutdown, rx) = watch::channel(false);
        let server = tokio::spawn(serve(
            listener,
            Arc::new(ExitNodesHandler { fail_first: true }),
            rx,
        ));

        let partial: Asked<ExitNodeListView> =
            network_report::ask(&dir_err, Method::ExitNodes, None)
                .await
                .expect("partial-error exit-node ask succeeds");
        let Asked::Several(answers) = partial else {
            panic!("expected Asked::Several on partial error");
        };
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].network.suffix, "alpha-cat");
        let err = answers[0]
            .answer
            .as_ref()
            .expect_err("disconnected network should return error");
        assert_eq!(err.code, ErrorCode::ControlUnavailable);
        assert_eq!(answers[1].network.suffix, "beta-owl");
        assert_eq!(answers[1].answer.as_ref().unwrap().mode, "pinned");

        let _ = shutdown.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir_err);
    }

    #[test]
    fn a_join_key_is_read_as_one_line() {
        let cli = Cli::try_parse_from(["latchet", "login", "--join", "-"]).expect("parse");
        assert_eq!(cli.join.as_deref(), Some("-"));
        let read = |text: &str| join_key_line(text.as_bytes());
        assert_eq!(read("  KEY \r\nnot this\n").expect("key"), "KEY");
        assert_eq!(read("KEY").expect("key"), "KEY");
        assert!(read("").is_err());
        assert!(read("\nKEY\n").is_err());
        assert!(read(&"a".repeat(MAX_JOIN_LINE_BYTES as usize + 1)).is_err());
    }

    #[tokio::test]
    async fn a_plain_logout_goes_by_the_files_when_no_daemon_lists_networks() {
        use latchet_proto::identity::NetworkId;
        use latchet_tun::joined::{Further, Joined};

        let dir = std::env::temp_dir().join(format!("latchet-logout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut list = Joined::default();
        list.networks.push(Further {
            id: NetworkId::from_bytes([2; 16]),
            dir: String::from("2"),
        });
        list.save(&dir).unwrap();
        // The first network was left: there is only one to leave.
        refuse_unnamed_logout(&dir).await.expect("one network");
        std::fs::write(dir.join(naming::STATE_FILE), "{}").unwrap();
        assert!(refuse_unnamed_logout(&dir).await.is_err());
        std::fs::remove_file(dir.join(naming::STATE_FILE)).unwrap();
        list.networks.push(Further {
            id: NetworkId::from_bytes([3; 16]),
            dir: String::from("3"),
        });
        list.save(&dir).unwrap();
        assert!(refuse_unnamed_logout(&dir).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With the first network left, the exit node is that of the next one, as
    /// it is while the daemon runs, and the setting alone would not say so.
    #[test]
    fn an_exit_node_set_while_stopped_is_that_of_the_network_left() {
        use latchet_tun::joined::{Further, Joined};
        if crate::daemon::settings::exit_node_supported().is_err() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("latchet-set-exit-{}", std::process::id()));
        let further = Further {
            id: latchet_proto::identity::NetworkId::from_bytes([2; 16]),
            dir: String::from("2"),
        };
        std::fs::create_dir_all(further.path(&dir)).unwrap();
        let mut list = Joined::default();
        list.networks.push(further.clone());
        list.save(&dir).unwrap();
        let set = |value| {
            set_saved(&dir, "exit-node", value, true).unwrap();
            let location = StateLocation::directory(dir.clone());
            let exit = Joined::load(&dir).unwrap().exit;
            (exit, state::load_preferences(&location).unwrap().exit_node)
        };
        assert_eq!(set("on"), (Some(further.id), false));
        assert_eq!(set("off"), (None, false));
        // The network joined first counts while the device is in it.
        std::fs::write(dir.join(naming::STATE_FILE), "{}").unwrap();
        assert_eq!(set("on"), (None, true));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn status_names_a_network_the_device_was_removed_from() {
        let mut status = minimal_status_view(
            serde_json::from_value(json!({ "state": "registered" })).expect("control"),
        );
        status.removed = vec![String::from("This device is no longer in b.latchet.")];
        let lines = status_lines(&status);
        assert!(
            lines.iter().any(
                |line| line.starts_with("removed") && line.ends_with("no longer in b.latchet.")
            ),
            "{lines:?}"
        );
    }

    #[tokio::test]
    async fn the_forwards_of_a_network_that_is_away_are_still_listed() {
        use crate::daemon::server::{serve, Handler, HandlerFuture};
        use crate::sys::socket::Listener;

        struct OneAway;
        impl Handler for OneAway {
            fn handle(&self, method: Method, params: Value) -> HandlerFuture {
                let away = params["network"] == "net-a";
                let result = match method {
                    Method::Networks => Ok(json!([
                        { "id": "net-a", "suffix": "away-owl", "running": false },
                        { "id": "net-b", "suffix": "home-cat", "running": true }
                    ])),
                    Method::Services if !away => Ok(json!(ServicesView::default())),
                    Method::Status if away => Ok(json!({ "saved": { "forward": [
                        { "local": "127.0.0.1:5432", "node": "db", "port": 5432 }
                    ] } })),
                    _ => Err(ErrorObject::from_code(ErrorCode::ControlUnavailable)),
                };
                Box::pin(async move { result })
            }
        }

        let dir = std::env::temp_dir().join(format!("l-away-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp socket dir");
        let listener = Listener::bind(&dir).expect("bind socket");
        let (shutdown, rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(serve(listener, std::sync::Arc::new(OneAway), rx));

        let services: Asked<ServicesView> = network_report::ask(&dir, Method::Services, None)
            .await
            .expect("ask");
        let away = away_services(&dir, &services).await;
        let listed = away_entries(&away, forward_list);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["local"], "127.0.0.1:5432");
        assert_eq!(listed[0]["network"]["suffix"], "away-owl");
        assert_eq!(listed[0]["not_running"], "the network is not connected");

        let _ = shutdown.send(true);
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_list_of_several_networks_names_the_one_that_is_away() {
        let network = |suffix: &str| crate::daemon::view::NetworkView {
            id: suffix.to_owned(),
            suffix: suffix.to_owned(),
        };
        let answers = vec![
            network_report::Answer {
                network: network("away-owl"),
                answer: Err(ErrorObject::from_code(ErrorCode::ControlUnavailable)),
            },
            network_report::Answer {
                network: network("home-cat"),
                answer: Ok(ServicesView {
                    all_tcp: true,
                    ..ServicesView::default()
                }),
            },
        ];
        let all = merged_entries(answers, expose_list);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["error"]["code"], "control_unavailable");
        assert_eq!(all[0]["network"]["suffix"], "away-owl");
        assert_eq!(all[1]["all"], true);
        assert_eq!(all[1]["network"]["suffix"], "home-cat");
    }

    #[test]
    fn update_flags_parse_dry_run_and_version() {
        let plain = Cli::try_parse_from(["latchet", "update"]).expect("plain update");
        assert!(matches!(
            plain.command,
            Command::Update {
                version: None,
                dry_run: false,
            }
        ));

        let dry = Cli::try_parse_from(["latchet", "update", "--dry-run"]).expect("update dry-run");
        assert!(matches!(
            dry.command,
            Command::Update {
                version: None,
                dry_run: true,
            }
        ));

        let dry_json = Cli::try_parse_from([
            "latchet",
            "update",
            "--version",
            "0.2.8",
            "--dry-run",
            "--json",
        ])
        .expect("update dry-run json");
        assert!(dry_json.json);
        assert!(matches!(
            dry_json.command,
            Command::Update {
                version: Some(ref version),
                dry_run: true,
            } if version == "0.2.8"
        ));
    }

    #[test]
    fn update_help_describes_dry_run_verification_failure_and_elevation() {
        let help = render_cli_help(&["latchet", "update", "--help"]);
        let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains("--dry-run"), "{help}");
        assert!(
            normalized.contains("Verify the target release manifest and signature"),
            "expected release verification in --help:\n{help}"
        );
        assert!(
            normalized.contains("Fails when this machine or release cannot update"),
            "expected failure parity in --help:\n{help}"
        );
        assert!(
            normalized.contains("whether elevation is needed"),
            "expected elevation reporting in --help:\n{help}"
        );

        let short_help = render_cli_help(&["latchet", "update", "-h"]);
        let short_normalized = short_help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(short_help.contains("--dry-run"), "{short_help}");
        assert!(
            short_normalized.contains(
                "Verify the target release manifest and signature without changing anything"
            ),
            "expected concise summary in -h:\n{short_help}"
        );
    }

    #[test]
    fn a_proxy_variable_naming_this_nodes_local_proxy_is_recognised() {
        assert!(is_own_proxy("http://127.0.0.1:7378", None));
        assert!(is_own_proxy("socks5://127.0.0.1:7378", None));
        assert!(is_own_proxy("http://localhost:9000", Some(9000)));
        assert!(!is_own_proxy("http://127.0.0.1:7890", None));
        assert!(!is_own_proxy("http://proxy.corp:7378", None));
    }
}
