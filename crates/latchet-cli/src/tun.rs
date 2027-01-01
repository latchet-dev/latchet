//! The TUN mode bridge.
//!
//! One running bridge owns a TUN device, the managed hosts block, the overlay
//! route and the packet stack that terminates local TCP and UDP traffic. The
//! stack knows nothing about devices or the operating system; this module is
//! where the two meet and where the flows the stack hands out are attached to
//! the peer network.
//!
//! The daemon creates a bridge only with --tun. Creating and configuring a TUN
//! device, changing the routing table and writing the hosts file need root
//! (CAP_NET_ADMIN on Linux, Administrator on Windows), and nothing in this
//! module runs before `TunBridge::start` is called, so a daemon started without
//! --tun never touches any of it.
//!
//! Every IPv4 address TUN mode hands out is local to this machine and lies in
//! one local address block, chosen so that nothing else on the host uses it.
//! The device gets the block's adapter address as a host address (`/32`) and
//! the whole block is routed into it in one route; nothing outside the block
//! (another overlay tool, a carrier-grade NAT uplink, the rest of the LAN) is
//! taken over.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::policy::Proto;
use latchet_proto::routes::RouteOut;
use latchet_tun::dns::{Domains, Responder};
use latchet_tun::mapping::{
    relay_representative_ipv6, route_for_hostname, MappingTable, HOST_MAPPING_IPV6_NET,
    HOST_MAPPING_IPV6_PREFIX, LOCAL_DEVICE_IPV6,
};
use latchet_tun::{
    Config as StackConfig, Event, HostSources, IpPacketIo, LocalBlock, Resets, Stack, StackUpdate,
    TcpFlow, UdpFlow,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::sys::tun::{TunConfig, TunDevice};
use crate::tun_names::{lock_files, NameFiles};

/// Marks the beginning of the block of host names a version without instance
/// tags wrote; it is still recognised so that such a block is cleaned up.
pub const HOSTS_BEGIN: &str = "# latchet: managed host names below, do not edit";
/// Marks the end of that block.
pub const HOSTS_END: &str = "# latchet: end of managed host names";
/// Marks the beginning of the resolver block a version without instance tags
/// wrote.
pub const RESOLV_BEGIN: &str = "# latchet: managed resolver block below, do not edit";
/// Marks the end of that block.
pub const RESOLV_END: &str = "# latchet: end of managed resolver block";
/// The tag that tells two daemons on one machine apart in the files they both
/// edit: the first eight hex digits of the SHA-256 of the state directory.
///
/// A node without a state directory has nothing to tell it from another such
/// node, and gets a fixed tag.
pub fn instance_tag(location: &latchet_core::state::StateLocation) -> String {
    use latchet_core::state::StateLocation;
    let StateLocation::Directory(path) = location else {
        return String::from("00000000");
    };
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
    let digest = ring::digest::digest(&ring::digest::SHA256, path.as_os_str().as_encoded_bytes());
    digest.as_ref()[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A marker line of this program for the given instance. An empty instance
/// gives the line of a version that had no tags.
pub(crate) fn mark(instance: &str, rest: &str) -> String {
    if instance.is_empty() {
        format!("# latchet: {rest}")
    } else {
        format!("# latchet[{instance}]: {rest}")
    }
}

/// The begin and end lines of the blocks of one instance and of the untagged
/// kind, which every instance may clean up.
fn block_marks(instance: &str, begin: &str, end: &str) -> Vec<(String, String)> {
    let mut marks = vec![(mark(instance, begin), mark(instance, end))];
    if !instance.is_empty() {
        marks.push((mark("", begin), mark("", end)));
    }
    marks
}

const HOSTS_BEGIN_TEXT: &str = "managed host names below, do not edit";
const HOSTS_END_TEXT: &str = "end of managed host names";
const RESOLV_BEGIN_TEXT: &str = "managed resolver block below, do not edit";
const RESOLV_END_TEXT: &str = "end of managed resolver block";

/// Capacity of the channel that hands new flows from the stack to the bridge.
const EVENT_QUEUE: usize = 32;
/// Capacity of the pipes between one UDP flow and one network association.
pub const UDP_QUEUE: usize = 16;
/// Capacity of the channel that carries DNS record updates into the packet loop.
const DNS_UPDATE_QUEUE: usize = 4;

fn io_failure(message: String) -> ErrorObject {
    ErrorObject::new(ErrorCode::IoError, message)
}

fn permission_failure(action: &str, error: &io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::PermissionDenied,
        format!("Starting TUN mode needs permission to {action}: {error}."),
    )
    .with_hint(crate::sys::tun::PERMISSION_HINT)
}

fn stack_failure(error: latchet_tun::ConfigError) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        format!("The TUN stack cannot use this configuration: {error}."),
    )
}

/// Peer streams prepared by the connect handshake, keyed by endpoints.
#[allow(clippy::type_complexity)]
type ReadyStreams = Arc<
    std::sync::Mutex<HashMap<(std::net::SocketAddr, std::net::SocketAddr), Box<dyn PeerStream>>>,
>;

/// One TCP or UDP flow, as the peer network sees it.
pub type PeerFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'static>>;

/// A bidirectional byte stream to one peer.
pub trait PeerStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> PeerStream for T {}

/// The two bounded pipes of one UDP flow.
///
/// The bridge writes the datagrams the local application sends into
/// `to_network` and reads the payloads the peer sends back from
/// `from_network`. Closing either side ends the flow.
pub struct UdpPipes {
    /// Datagrams from the local application, on their way to the network.
    pub to_network: mpsc::Sender<Vec<u8>>,
    /// Payloads from the network, on their way to the local application.
    pub from_network: mpsc::Receiver<Vec<u8>>,
}

/// What the bridge needs from the running node.
///
/// The daemon implements this on top of its node handle: `dial_tcp` resolves the
/// overlay address to a peer and opens a network stream, `open_udp` opens one
/// network UDP association and pumps it through [UdpPipes].
pub trait PeerNetwork: Send + Sync + 'static {
    /// Opens a TCP connection to a port on the peer that owns the overlay address.
    fn dial_tcp(&self, peer: IpAddr, port: u16) -> PeerFuture<Box<dyn PeerStream>>;
    /// Opens a UDP association to a port on the peer that owns the overlay address.
    fn open_udp(&self, peer: IpAddr, port: u16) -> PeerFuture<UdpPipes>;
    /// The routes this node may use, as the network map compiled them.
    ///
    /// The flow tasks read them to decide whether a mapped host name may be
    /// requested and through which router. A network without routes returns an
    /// empty list.
    fn routes(&self) -> Vec<RouteOut> {
        Vec::new()
    }
    /// Opens a TCP connection to a host name through a router node.
    fn dial_tcp_host(
        &self,
        _router: NodeId,
        _host: &str,
        _port: u16,
    ) -> PeerFuture<Box<dyn PeerStream>> {
        Box::pin(async { Err(io::Error::other("this network cannot route a host name")) })
    }
    /// Opens a UDP association to a host name through a router node.
    fn open_udp_host(&self, _router: NodeId, _host: &str, _port: u16) -> PeerFuture<UdpPipes> {
        Box::pin(async { Err(io::Error::other("this network cannot route a host name")) })
    }
    /// Opens a TCP connection to a custom name of the network, choosing the
    /// target when it is called. `None` when the name is not a custom name.
    fn dial_tcp_name(&self, _name: &str, _port: u16) -> Option<PeerFuture<Box<dyn PeerStream>>> {
        None
    }
    /// Opens a UDP association to a custom name, like [PeerNetwork::dial_tcp_name].
    fn open_udp_name(&self, _name: &str, _port: u16) -> Option<PeerFuture<UdpPipes>> {
        None
    }
    /// Optional watch receiver notified whenever the pinned exit router changes.
    fn exit_watch(&self) -> Option<watch::Receiver<Option<NodeId>>> {
        None
    }
    /// True when traffic to `(peer, port, proto)` uses the default (`0.0.0.0/0`)
    /// exit route and should be closed when the exit router selection changes.
    fn is_exit_destination(&self, _peer: IpAddr, _port: u16, _proto: Proto) -> bool {
        false
    }
    /// The measured path to the peer that owns `peer`, if it is visible.
    fn peer_route(&self, _peer: IpAddr) -> Option<latchet_tun::PeerRoute> {
        None
    }
    /// Sends one session ping to the peer that owns `peer`, if it is visible.
    fn ping(&self, _peer: IpAddr) -> Option<PeerFuture<()>> {
        None
    }
    /// Sends one routed ICMP echo through an exit/router node when a route
    /// covering `destination` (or its mapped `host`) explicitly allows `icmp`.
    /// Returns the echoed payload bytes on reply.
    fn ping_routed(
        &self,
        _destination: Ipv4Addr,
        _host: Option<&str>,
        _id: u16,
        _seq: u16,
        _payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        None
    }
    /// Returns the Latchet path to the exit router serving `destination` (or
    /// its mapped `host`) when an `icmp`-enabled route covers it.
    fn routed_icmp_path(
        &self,
        _destination: Ipv4Addr,
        _host: Option<&str>,
    ) -> Option<latchet_tun::RoutedIcmpPath> {
        None
    }
    /// Sends one session ping to the exit router serving `destination` (or its
    /// mapped `host`), used when a traceroute probe expires at the exit router.
    fn ping_exit(&self, _destination: Ipv4Addr, _host: Option<&str>) -> Option<PeerFuture<()>> {
        None
    }
    /// Sends one TTL-limited traceroute probe through the exit router serving
    /// `destination` (or its mapped `host`).
    fn probe_routed(
        &self,
        _destination: Ipv4Addr,
        _host: Option<&str>,
        _id: u16,
        _seq: u16,
        _ttl: u8,
        _payload: Vec<u8>,
    ) -> Option<PeerFuture<latchet_tun::RoutedProbeReply>> {
        None
    }
    /// Forwards a raw DNS query to the active exit node over `STREAM_DNS_QUERY_VIA`.
    fn dns_query_exit(&self, _query: Vec<u8>) -> Option<PeerFuture<Vec<u8>>> {
        None
    }
}

/// The result of running one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Whether the command reported success.
    pub success: bool,
    /// What the command wrote to standard output.
    pub stdout: String,
    /// What the command wrote to standard error.
    pub stderr: String,
}

/// Runs the commands that change the kernel routing table.
///
/// Tests use a recording implementation; the daemon uses [SystemRunner].
pub trait CommandRunner: Send + Sync {
    /// Runs one program with its arguments.
    fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput>;
    /// Runs one program and writes `input` to its standard input.
    fn run_with_input(
        &self,
        program: &str,
        args: &[String],
        input: &str,
    ) -> io::Result<CommandOutput> {
        let _ = (program, args, input);
        Err(io::Error::other(
            "this command runner cannot write to standard input",
        ))
    }
    /// Like [`run_with_input`](Self::run_with_input), with the environment of
    /// the child set to `env` on top of a copy of this process's.
    fn run_with_input_env(
        &self,
        program: &str,
        args: &[String],
        input: &str,
        env: &[(&str, String)],
    ) -> io::Result<CommandOutput> {
        let _ = (program, args, input, env);
        Err(io::Error::other(
            "this command runner cannot set the environment of a command",
        ))
    }
}

/// Runs commands through the operating system.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
        let output = crate::sys::tool::command(program)
            .args(args)
            .env("LC_ALL", "C")
            .output()?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn run_with_input(
        &self,
        program: &str,
        args: &[String],
        input: &str,
    ) -> io::Result<CommandOutput> {
        self.run_with_input_env(program, args, input, &[])
    }

    fn run_with_input_env(
        &self,
        program: &str,
        args: &[String],
        input: &str,
        env: &[(&str, String)],
    ) -> io::Result<CommandOutput> {
        use std::io::Write as _;
        let mut child = crate::sys::tool::command(program)
            .args(args)
            // Output is read by text, so it must not be translated; the
            // caller's own variables come after and win.
            .env("LC_ALL", "C")
            .envs(env.iter().map(|(name, value)| (name, value)))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        Ok(CommandOutput {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// The metric of every route the bridge installs.
///
/// Routes are chosen by the longest prefix first, so the metric only matters
/// against a route for exactly the same destination: with a larger metric than
/// the usual ones (0 for addresses of an interface, 100 to 600 for DHCP), a
/// route the host already had for the same destination keeps priority.
pub const ROUTE_METRIC: u32 = 1024;

/// The priority of the `ip rule` that sends a local address block to the main
/// table (Linux).
///
/// Tailscale keeps its own table behind rules at 5210 to 5270 and, with an
/// exit node, puts a default route in it; a block route in the main table
/// would never be consulted. 5200 is the highest priority below those that no
/// common tool uses (WireGuard's quick scripts, NetworkManager and
/// systemd-networkd stay at 32000 and above, IPsec at 220), so the rule only
/// moves our block ahead of Tailscale and nothing else.
pub const BYPASS_RULE_PRIORITY: u32 = 5200;

fn rule_command_for(cidr: &str, add: bool) -> (String, Vec<String>) {
    let mut args = Vec::with_capacity(8);
    if cidr.contains(':') {
        args.push(String::from("-6"));
    }
    args.extend(
        ["rule", if add { "add" } else { "del" }, "to"]
            .iter()
            .map(|word| word.to_string()),
    );
    args.push(cidr.to_owned());
    args.push(String::from("lookup"));
    args.push(String::from("main"));
    args.push(String::from("pref"));
    args.push(BYPASS_RULE_PRIORITY.to_string());
    (String::from("ip"), args)
}

/// The file in the state directory that lists the destinations of the bypass
/// rules this node wrote. The kernel rule cannot carry a mark of its own, so a
/// killed run is recognised by this list: it is written before the rule, and
/// only what it names is ever removed at the next start.
pub const RULE_RECORD_FILE: &str = "bypass-rules";

static RULE_RECORD_LOCK: Mutex<()> = Mutex::new(());

fn read_rule_record(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn write_rule_record(path: &Path, entries: &[String]) -> io::Result<()> {
    if entries.is_empty() {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    let mut text = entries.join("\n");
    text.push('\n');
    std::fs::write(path, text)
}

fn change_rule_record(path: &Path, cidr: &str, add: bool) -> io::Result<()> {
    let _guard = RULE_RECORD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut entries = read_rule_record(path);
    let present = entries.iter().any(|entry| entry == cidr);
    if add == present {
        return Ok(());
    }
    if add {
        entries.push(cidr.to_owned());
    } else {
        entries.retain(|entry| entry != cidr);
    }
    write_rule_record(path, &entries)
}

/// Removes the bypass rules a killed run of this node left, whatever the
/// block of this run is, and nothing else: only the destinations the state
/// directory's record names, one rule each, at the one priority this program
/// uses.
///
/// A destination that the main routing table still has a route for is in use
/// by a device that is up (another node on this host that took the block after
/// the killed run), so its rule is not deleted; only the record is dropped. A
/// record is also kept when the answer is unclear: a rule that cannot be
/// removed for lack of permission or any other reason except "no such rule"
/// stays on the list for a start that can.
pub fn remove_recorded_rules(state_dir: &Path, runner: &dyn CommandRunner) {
    remove_recorded_rules_with(crate::sys::tun::ROUTE_TOOL, state_dir, runner);
}

/// What the main table says about a destination.
enum RouteHeld {
    Yes,
    No,
    Unknown,
}

fn route_held(cidr: &str, runner: &dyn CommandRunner) -> RouteHeld {
    let mut args = Vec::with_capacity(5);
    if cidr.contains(':') {
        args.push(String::from("-6"));
    }
    args.extend(["route", "show", "exact"].map(String::from));
    args.push(cidr.to_owned());
    match runner.run("ip", &args) {
        Ok(output) if output.success && output.stdout.trim().is_empty() => RouteHeld::No,
        Ok(output) if output.success => RouteHeld::Yes,
        _ => RouteHeld::Unknown,
    }
}

fn remove_recorded_rules_with(tool: RouteTool, state_dir: &Path, runner: &dyn CommandRunner) {
    let path = state_dir.join(RULE_RECORD_FILE);
    let _guard = RULE_RECORD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let entries = read_rule_record(&path);
    if entries.is_empty() {
        return;
    }
    let mut kept = Vec::new();
    if tool == RouteTool::Ip {
        for cidr in entries {
            match route_held(&cidr, runner) {
                RouteHeld::Yes => {
                    info!(destination = %cidr, "a route holds the destination, so its routing rule is left alone");
                    continue;
                }
                RouteHeld::Unknown => {
                    kept.push(cidr);
                    continue;
                }
                RouteHeld::No => {}
            }
            let (program, args) = rule_command_for(&cidr, false);
            match runner.run(&program, &args) {
                Ok(output) if output.success => {
                    info!(destination = %cidr, "removed the routing rule an earlier run left behind");
                }
                // The tool runs with LC_ALL=C, so this is the kernel's own
                // text for "there is no such rule".
                Ok(output) if output.stderr.contains("No such file or directory") => {}
                _ => kept.push(cidr),
            }
        }
    }
    if let Err(error) = write_rule_record(&path, &kept) {
        warn!(%error, "the list of routing rules could not be updated");
    }
}

/// One route installed while the bridge runs (IPv4 or IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    network: IpAddr,
    prefix_len: u8,
    device: String,
    /// Also keep the route ahead of other tools' routing tables (see
    /// [BYPASS_RULE_PRIORITY]); only the `ip` tool has such rules.
    bypass_rule: bool,
    /// The state-directory file that lists the bypass rules this node wrote,
    /// so a start after a killed run can remove them; see [remove_recorded_rules].
    rule_record: Option<PathBuf>,
}

impl RoutePlan {
    /// Plans an IPv4 route through the TUN interface.
    pub fn new(
        overlay: Ipv4Addr,
        prefix_len: u8,
        device: impl Into<String>,
    ) -> Result<Self, ErrorObject> {
        let device = device.into();
        if prefix_len > 32 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The prefix length must be 32 or shorter.",
            ));
        }
        if device.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The TUN interface needs a name.",
            ));
        }
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        Ok(Self {
            network: IpAddr::V4(Ipv4Addr::from(u32::from(overlay) & mask)),
            prefix_len,
            device,
            bypass_rule: false,
            rule_record: None,
        })
    }

    /// Plans an IPv6 route through the TUN interface.
    pub fn new_v6(
        overlay: Ipv6Addr,
        prefix_len: u8,
        device: impl Into<String>,
    ) -> Result<Self, ErrorObject> {
        let device = device.into();
        if prefix_len > 128 {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The IPv6 prefix length must be 128 or shorter.",
            ));
        }
        if device.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The TUN interface needs a name.",
            ));
        }
        let mask = if prefix_len == 0 {
            0u128
        } else {
            u128::MAX << (128 - prefix_len)
        };
        Ok(Self {
            network: IpAddr::V6(Ipv6Addr::from(u128::from(overlay) & mask)),
            prefix_len,
            device,
            bypass_rule: false,
            rule_record: None,
        })
    }

    /// Whether the route takes this address.
    pub fn covers(&self, address: IpAddr) -> bool {
        let differ = match (self.network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                (network.to_bits() ^ address.to_bits()).leading_zeros()
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                (network.to_bits() ^ address.to_bits()).leading_zeros()
            }
            _ => return false,
        };
        differ >= u32::from(self.prefix_len)
    }

    /// The route that sends a whole local address block into the device.
    pub fn block(block: LocalBlock, device: impl Into<String>) -> Result<Self, ErrorObject> {
        Ok(Self::new(block.network(), block.cidr().prefix(), device)?.with_bypass_rule())
    }

    /// Makes the route win against routing tables other tools put in front of
    /// the main one, such as Tailscale's exit-node table.
    pub fn with_bypass_rule(mut self) -> Self {
        self.bypass_rule = true;
        self
    }

    /// Records the bypass rule in the state directory before it is written,
    /// and forgets it once removed. Without a state directory nothing is kept.
    pub fn with_rule_record(mut self, state_dir: Option<&Path>) -> Self {
        self.rule_record = state_dir.map(|dir| dir.join(RULE_RECORD_FILE));
        self
    }

    /// The `ip rule` command that adds or removes the bypass rule, if this
    /// route has one with `tool`. It matches on priority and destination only,
    /// so it removes nothing but the rule this route added.
    pub fn rule_command(&self, tool: RouteTool, add: bool) -> Option<(String, Vec<String>)> {
        if !self.bypass_rule || tool != RouteTool::Ip {
            return None;
        }
        Some(rule_command_for(&self.cidr(), add))
    }

    /// The overlay network in CIDR form.
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }

    /// True for an IPv6 route.
    pub fn is_v6(&self) -> bool {
        self.network.is_ipv6()
    }

    /// The command that removes the route again with this host's route tool.
    pub fn remove_command(&self) -> (String, Vec<String>) {
        self.command_for(crate::sys::tun::ROUTE_TOOL, false)
    }

    /// The command that installs (`add`) or removes the route with `tool`.
    ///
    /// `ip` replaces the route and carries [ROUTE_METRIC]. The BSD tool has no
    /// metric and no replace: a single address becomes a host route and
    /// anything wider a network route, both bound to the device by name.
    /// `netsh` adds the route for the running system only, so a route never
    /// outlives a restart, and carries [ROUTE_METRIC] like `ip`.
    pub fn command_for(&self, tool: RouteTool, add: bool) -> (String, Vec<String>) {
        match tool {
            RouteTool::Ip => {
                let mut args = Vec::with_capacity(8);
                if self.network.is_ipv6() {
                    args.push(String::from("-6"));
                }
                args.push(String::from("route"));
                args.push(String::from(if add { "replace" } else { "del" }));
                args.push(self.cidr());
                args.push(String::from("dev"));
                args.push(self.device.clone());
                args.push(String::from("metric"));
                args.push(ROUTE_METRIC.to_string());
                (String::from("ip"), args)
            }
            RouteTool::Bsd => {
                let host = match self.network {
                    IpAddr::V4(_) => self.prefix_len == 32,
                    IpAddr::V6(_) => self.prefix_len == 128,
                };
                let mut args = vec![
                    String::from("-n"),
                    String::from(if add { "add" } else { "delete" }),
                    String::from(if self.network.is_ipv6() {
                        "-inet6"
                    } else {
                        "-inet"
                    }),
                ];
                if host {
                    args.push(String::from("-host"));
                    args.push(self.network.to_string());
                } else {
                    args.push(String::from("-net"));
                    args.push(self.cidr());
                }
                args.push(String::from("-interface"));
                args.push(self.device.clone());
                (String::from("route"), args)
            }
            RouteTool::Netsh => {
                let mut args = vec![
                    String::from("interface"),
                    String::from(if self.network.is_ipv6() {
                        "ipv6"
                    } else {
                        "ipv4"
                    }),
                    String::from(if add { "add" } else { "delete" }),
                    String::from("route"),
                    format!("prefix={}", self.cidr()),
                    format!("interface={}", self.device),
                ];
                if add {
                    args.push(format!("metric={ROUTE_METRIC}"));
                }
                args.push(String::from("store=active"));
                (crate::sys::tun::netsh(), args)
            }
        }
    }

    /// Installs the route.
    pub fn add(&self, runner: &dyn CommandRunner) -> io::Result<()> {
        self.add_with(crate::sys::tun::ROUTE_TOOL, runner)
    }

    /// Removes the route.
    pub fn remove(&self, runner: &dyn CommandRunner) -> io::Result<()> {
        self.remove_with(crate::sys::tun::ROUTE_TOOL, runner)
    }

    fn add_with(&self, tool: RouteTool, runner: &dyn CommandRunner) -> io::Result<()> {
        // Rules a crashed run left behind are removed first, or the new one
        // would stack on top of them.
        self.delete_rules(tool, runner);
        if let (Some(path), true) = (&self.rule_record, self.rule_command(tool, true).is_some()) {
            // Noted before the rule exists: a kill between the two steps then
            // leaves a note without a rule, never a rule without a note.
            if let Err(error) = change_rule_record(path, &self.cidr(), true) {
                warn!(%error, "the routing rule could not be noted in the state directory");
            }
        }
        let rule_error = match self.rule_command(tool, true) {
            Some((program, args)) => run_checked(runner, &program, &args).err(),
            None => None,
        };
        let (program, args) = self.command_for(tool, true);
        if let Err(error) = run_checked(runner, &program, &args) {
            self.undo_rule(tool, runner, rule_error.is_none());
            return Err(error);
        }
        if let Some(error) = rule_error {
            // Without the rule the route still works on a host that has no
            // competing table, so only a shadowed route is a failure: traffic
            // meant for the private network would leave in clear.
            if !self.is_selected(runner) {
                let (program, args) = self.command_for(tool, false);
                let _ = run_checked(runner, &program, &args);
                self.undo_rule(tool, runner, false);
                // AddrInUse marks a destination another table holds, so the
                // caller can try another block instead of giving up.
                return Err(io::Error::new(io::ErrorKind::AddrInUse, format!(
                    "another routing table shadows {} and the rule that keeps it first could not be added: {error}",
                    self.cidr()
                )));
            }
            warn!(route = %self.cidr(), %error, "the rule that keeps the route first could not be added");
        }
        Ok(())
    }

    /// Takes back what a failed `add_with` did to the rule: the note in the
    /// state directory always, the rule itself only when this call added it
    /// (`added`), since deleting one this call did not add could take another
    /// node's.
    fn undo_rule(&self, tool: RouteTool, runner: &dyn CommandRunner, added: bool) {
        let Some((program, args)) = self.rule_command(tool, false) else {
            return;
        };
        if added {
            let _ = runner.run(&program, &args);
        }
        if let Some(path) = &self.rule_record {
            let _ = change_rule_record(path, &self.cidr(), false);
        }
    }

    /// Whether the kernel picks this route's device for its own network (Linux).
    fn is_selected(&self, runner: &dyn CommandRunner) -> bool {
        let mut args = Vec::with_capacity(4);
        if self.network.is_ipv6() {
            args.push(String::from("-6"));
        }
        args.extend(["route", "get"].map(String::from));
        args.push(self.network.to_string());
        match runner.run("ip", &args) {
            Ok(output) if output.success => {
                let mut words = output.stdout.split_whitespace();
                words.any(|word| word == "dev") && words.next() == Some(self.device.as_str())
            }
            _ => false,
        }
    }

    fn remove_with(&self, tool: RouteTool, runner: &dyn CommandRunner) -> io::Result<()> {
        self.delete_rules(tool, runner);
        if let (Some(path), true) = (&self.rule_record, self.rule_command(tool, true).is_some()) {
            let _ = change_rule_record(path, &self.cidr(), false);
        }
        let (program, args) = self.command_for(tool, false);
        let output = runner.run(&program, &args)?;
        // Linux takes the routes of a device away with its last address.
        if tool == RouteTool::Ip && output.stderr.contains("No such process") {
            return Ok(());
        }
        checked(&program, &args, &output)
    }

    /// Deletes every copy of the bypass rule; `ip rule del` removes one per call
    /// and fails once none is left.
    fn delete_rules(&self, tool: RouteTool, runner: &dyn CommandRunner) {
        let Some((program, args)) = self.rule_command(tool, false) else {
            return;
        };
        for _ in 0..8 {
            match runner.run(&program, &args) {
                Ok(output) if output.success => {}
                _ => break,
            }
        }
    }
}

/// The program that changes the kernel routing table on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTool {
    /// `ip` from iproute2 (Linux).
    Ip,
    /// The BSD `route` and `ifconfig` (macOS).
    Bsd,
    /// `netsh` (Windows).
    Netsh,
}

/// Makes the installed routes equal to `desired`: adds the missing ones, then
/// removes the ones no longer wanted. They are added in the order given, which
/// is that of the networks: many routes of a later one do not hold up those of
/// an earlier one. The connections that lose their route are reset before it is
/// removed.
///
/// A route that fails to install is logged and left out, so the next call
/// tries it again. What the routes of `addresses` carry goes on when one of
/// these goes.
pub fn sync_routes(
    installed: &mut Vec<RoutePlan>,
    desired: Vec<RoutePlan>,
    runner: &dyn CommandRunner,
    resets: &Resets,
    addresses: &OverlayAddresses,
) {
    sync_routes_with(
        crate::sys::tun::ROUTE_TOOL,
        installed,
        desired,
        runner,
        resets,
        addresses,
    );
}

fn sync_routes_with(
    tool: RouteTool,
    installed: &mut Vec<RoutePlan>,
    desired: Vec<RoutePlan>,
    runner: &dyn CommandRunner,
    resets: &Resets,
    addresses: &OverlayAddresses,
) {
    let unwanted: Vec<RoutePlan> = installed
        .extract_if(.., |plan| !desired.contains(plan))
        .collect();
    for plan in desired {
        // Also when it is there twice.
        if installed.contains(&plan) {
            continue;
        }
        match plan.add_with(tool, runner) {
            Ok(()) => {
                installed.push(plan);
                // At once: the rest can take long, and an open association
                // must not enter the device meanwhile.
                latchet_core::routes::own_routes_changed();
            }
            Err(error) => warn!(route = %plan.cidr(), %error, "a route could not be added"),
        }
    }
    // Last: one of the new routes can take over a part of an old one, and what
    // it carries must not leave another way in between.
    if !unwanted.is_empty() {
        let (gone, mut kept) = (unwanted.clone(), installed.clone());
        kept.extend(
            unwanted
                .iter()
                .flat_map(|plan| addresses.routes(&plan.device)),
        );
        resets.reset(move |address| {
            let covered = |plans: &[RoutePlan]| plans.iter().any(|plan| plan.covers(address));
            covered(&gone) && !covered(&kept)
        });
    }
    for plan in unwanted {
        if let Err(error) = plan.remove_with(tool, runner) {
            warn!(route = %plan.cidr(), %error, "a route could not be removed");
        }
    }
}

/// The routes that keep traffic for the networks that are away on this
/// machine. Each range comes in two halves: the address of a network that
/// comes back brings a route for the whole range, and removing one of ours
/// must not remove that one.
pub fn away_ipv6_routes(view: &latchet_tun::networks::View, device: &str) -> Vec<RoutePlan> {
    let halves = view.away_ipv6().into_iter().flat_map(|network| {
        let mut upper = network.octets();
        upper[6] = 0x80;
        [network, Ipv6Addr::from(upper)]
    });
    halves
        .filter_map(|half| RoutePlan::new_v6(half, OVERLAY_V6_PREFIX + 1, device).ok())
        .collect()
}

/// Assigns an IPv6 overlay address to the TUN device without duplicate-address
/// detection delay (`nodad`), so listeners can bind the address immediately.
pub fn configure_ipv6_address(
    runner: &dyn CommandRunner,
    device: &str,
    address: Ipv6Addr,
    prefix_len: u8,
) -> io::Result<()> {
    let (program, args) =
        ipv6_address_command(crate::sys::tun::ROUTE_TOOL, device, address, prefix_len);
    run_checked(runner, &program, &args)
}

/// Gives the device its address, or takes it away, where that is a step of its
/// own ([crate::sys::tun::ADDRESS_AFTER_ROUTES]).
///
/// A connection that is open while the daemon restarts sends again as soon as
/// its address exists. Without a route into the device that would leave in clear
/// through another interface, so the address comes after the routes of the
/// block, the networks and the exit node, and goes before those of the block and
/// the networks.
pub fn device_address(
    runner: &dyn CommandRunner,
    device: &str,
    address: Ipv4Addr,
    add: bool,
) -> io::Result<()> {
    if !crate::sys::tun::ADDRESS_AFTER_ROUTES {
        return Ok(());
    }
    let action = if add { "replace" } else { "del" };
    let address = format!("{address}/32");
    let args = ["addr", action, &address, "dev", device].map(String::from);
    run_checked(runner, "ip", &args)
}

/// The prefix length the IPv6 overlay address is added with.
pub const OVERLAY_V6_PREFIX: u8 = 48;

/// The metric of the routes of [keep_ipv6_here]: any route into a device wins.
const UNREACHABLE_METRIC: &str = "4278198272";
/// The `ip route` protocol number that marks them.
const UNREACHABLE_PROTOCOL: &str = "76";

/// Makes the /48 around `address` unreachable whenever no device carries it.
///
/// Linux goes on sending on an open IPv6 connection when its source address is
/// gone. So while the daemon is stopped or starts again, what a program sends to
/// a node would leave in clear through the ordinary default route. The route
/// therefore stays when the daemon ends; `latchet uninstall` or a restart of the
/// machine removes it.
fn keep_ipv6_here(runner: &dyn CommandRunner, address: Ipv6Addr) {
    if crate::sys::tun::ROUTE_TOOL != RouteTool::Ip {
        return;
    }
    let mut prefix = [0; 6];
    prefix.copy_from_slice(&address.octets()[..6]);
    let network = format!("{}/48", overlay_v6_network(prefix));
    let args = [
        "-6",
        "route",
        "replace",
        "unreachable",
        &network,
        "metric",
        UNREACHABLE_METRIC,
        "proto",
        UNREACHABLE_PROTOCOL,
    ];
    if let Err(error) = run_checked(runner, "ip", &args.map(String::from)) {
        warn!(
            %network,
            %error,
            "open IPv6 connections to nodes are not held back while the daemon is stopped"
        );
    }
}

/// Removes the routes of [keep_ipv6_here].
pub fn forget_ipv6(runner: &dyn CommandRunner) {
    if crate::sys::tun::ROUTE_TOOL == RouteTool::Ip {
        let args = [
            "-6",
            "route",
            "flush",
            "type",
            "unreachable",
            "proto",
            UNREACHABLE_PROTOCOL,
        ];
        let _ = run_checked(runner, "ip", &args.map(String::from));
    }
}

/// The prefix length [LOCAL_DEVICE_IPV6] is added with: it routes nothing.
pub const DEVICE_V6_PREFIX: u8 = 128;

/// The IPv6 addresses of this node on the device, one for each network.
#[derive(Debug, Default)]
pub struct OverlayAddresses {
    on_device: Vec<Ipv6Addr>,
}

impl OverlayAddresses {
    /// The routes that came with the addresses, to the nodes of each network.
    fn routes(&self, device: &str) -> Vec<RoutePlan> {
        let route = |address: &Ipv6Addr| RoutePlan::new_v6(*address, OVERLAY_V6_PREFIX, device);
        self.on_device
            .iter()
            .filter_map(|a| route(a).ok())
            .collect()
    }

    /// Makes the device carry exactly `wanted`. An address that could not be
    /// added is tried again with the next network map.
    pub fn sync(
        &mut self,
        runner: &dyn CommandRunner,
        device: &str,
        wanted: &[Ipv6Addr],
        resets: &Resets,
    ) {
        self.on_device.retain(|address| {
            let kept = wanted.contains(address);
            if !kept {
                // With the address goes the route to the nodes of its network.
                if let Ok(route) = RoutePlan::new_v6(*address, OVERLAY_V6_PREFIX, device) {
                    resets.reset(move |address| route.covers(address));
                }
                remove_ipv6_address(runner, device, *address, OVERLAY_V6_PREFIX);
            }
            kept
        });
        for address in wanted {
            if self.on_device.contains(address) {
                continue;
            }
            keep_ipv6_here(runner, *address);
            match configure_ipv6_address(runner, device, *address, OVERLAY_V6_PREFIX) {
                Ok(()) => self.on_device.push(*address),
                Err(error) => warn!(
                    device = %device,
                    %error,
                    "the IPv6 address of a network could not be added to the TUN device"
                ),
            }
        }
    }
}

/// Takes the IPv6 overlay address off the device again; with it goes the
/// connected route of its prefix. A failure is logged, not returned: the
/// address is removed with the device at the latest.
pub fn remove_ipv6_address(
    runner: &dyn CommandRunner,
    device: &str,
    address: Ipv6Addr,
    prefix_len: u8,
) {
    let (program, args) = match crate::sys::tun::ROUTE_TOOL {
        RouteTool::Ip => (
            String::from("ip"),
            vec![
                String::from("-6"),
                String::from("addr"),
                String::from("del"),
                format!("{address}/{prefix_len}"),
                String::from("dev"),
                device.to_owned(),
            ],
        ),
        RouteTool::Bsd => (
            String::from("ifconfig"),
            vec![
                device.to_owned(),
                String::from("inet6"),
                format!("{address}/{prefix_len}"),
                String::from("-alias"),
            ],
        ),
        RouteTool::Netsh => (
            crate::sys::tun::netsh(),
            vec![
                String::from("interface"),
                String::from("ipv6"),
                String::from("delete"),
                String::from("address"),
                format!("interface={device}"),
                format!("address={address}"),
                String::from("store=active"),
            ],
        ),
    };
    if let Err(error) = run_checked(runner, &program, &args) {
        warn!(%error, "the IPv6 overlay address could not be removed from the TUN device");
    }
}

/// The command that adds the IPv6 overlay address with `tool`.
pub fn ipv6_address_command(
    tool: RouteTool,
    device: &str,
    address: Ipv6Addr,
    prefix_len: u8,
) -> (String, Vec<String>) {
    match tool {
        RouteTool::Ip => (
            String::from("ip"),
            vec![
                String::from("-6"),
                String::from("addr"),
                String::from("replace"),
                format!("{address}/{prefix_len}"),
                String::from("dev"),
                device.to_owned(),
                String::from("nodad"),
            ],
        ),
        RouteTool::Bsd => (
            String::from("ifconfig"),
            vec![
                device.to_owned(),
                String::from("inet6"),
                format!("{address}/{prefix_len}"),
                String::from("alias"),
            ],
        ),
        RouteTool::Netsh => (
            crate::sys::tun::netsh(),
            vec![
                String::from("interface"),
                String::from("ipv6"),
                String::from("add"),
                String::from("address"),
                format!("interface={device}"),
                format!("address={address}/{prefix_len}"),
                String::from("store=active"),
            ],
        ),
    }
}

/// Converts a 6-byte ULA /48 network prefix into its network `Ipv6Addr`.
pub fn overlay_v6_network(prefix: [u8; 6]) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&prefix);
    Ipv6Addr::from(octets)
}

fn run_checked(runner: &dyn CommandRunner, program: &str, args: &[String]) -> io::Result<()> {
    checked(program, args, &runner.run(program, args)?)
}

fn checked(program: &str, args: &[String], output: &CommandOutput) -> io::Result<()> {
    if output.success {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{program} {} failed: {}",
        args.join(" "),
        output.stderr.trim()
    )))
}
/// Most claims [HostsBlock::claims] reports.
pub const MAX_CLAIMS: usize = 64;

/// A hosts line of another program that gives one of our names to a
/// different address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostsClaim {
    /// The line number in the file, counted from 1.
    pub line: usize,
    /// The name, in lower case.
    pub name: String,
    /// The address the line gives it.
    pub address: IpAddr,
}

/// The managed block of overlay host names in a hosts file.
///
/// The block is the only part of the file this type touches: every unrelated
/// line is kept in order, and rewriting the block is idempotent so a daemon
/// that restarts cleans up the block of a previous run instead of stacking
/// another one on top.
pub struct HostsBlock {
    path: PathBuf,
    /// Which daemon's block this is; see [instance_tag].
    instance: String,
}

impl HostsBlock {
    /// Addresses one hosts file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            instance: String::new(),
        }
    }

    /// Makes the block belong to one daemon: another daemon's block in the
    /// same file is neither rewritten nor removed.
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = instance.into();
        self
    }

    /// The file this block lives in.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rewrites the managed block and reports whether the file changed.
    ///
    /// Entries whose address is unspecified or whose name is not a plain DNS
    /// name are skipped: a name that is written into the hosts file must not be
    /// able to add lines of its own.
    pub fn write(&self, entries: &[(IpAddr, String)]) -> io::Result<bool> {
        let _lock = lock_directory_of(&self.path);
        let current = self.read()?;
        let next = render(
            &current,
            Some(&block(&self.instance, entries)),
            &self.instance,
        );
        self.rewrite(&current, &next)
    }

    /// Removes the managed block and reports whether the file changed.
    pub fn remove(&self) -> io::Result<bool> {
        let _lock = lock_directory_of(&self.path);
        let current = self.read()?;
        let next = render(&current, None, &self.instance);
        self.rewrite(&current, &next)
    }

    /// The lines outside the block that give a name of `entries` to another
    /// address, with their line numbers.
    ///
    /// The hosts file answers with the first line that has a name, and the
    /// block is the last thing in it, so such a line wins over ours. It is
    /// never changed; this only lets the user be told where it is. At most
    /// [MAX_CLAIMS] are returned.
    pub fn claims(&self, entries: &[(IpAddr, String)]) -> io::Result<Vec<HostsClaim>> {
        let mut ours: std::collections::HashMap<&str, Vec<IpAddr>> =
            std::collections::HashMap::new();
        for (address, name) in entries {
            ours.entry(name.as_str()).or_default().push(*address);
        }
        let mut found = Vec::new();
        let marks = block_marks(&self.instance, HOSTS_BEGIN_TEXT, HOSTS_END_TEXT);
        let mut inside: Option<&str> = None;
        let text = self.read()?;
        let others = other_instance_lines(&text, &self.instance);
        for (index, line) in text.lines().enumerate() {
            if others.contains(&index) {
                continue;
            }
            let trimmed = line.trim();
            if let Some(end) = inside {
                if trimmed == end {
                    inside = None;
                }
                continue;
            }
            if let Some((_, end)) = marks.iter().find(|(begin, _)| trimmed == begin) {
                inside = Some(end);
                continue;
            }
            let text = trimmed.split('#').next().unwrap_or("");
            let mut fields = text.split_whitespace();
            let Some(address) = fields.next().and_then(|field| field.parse::<IpAddr>().ok()) else {
                continue;
            };
            for name in fields {
                let name = name.to_ascii_lowercase();
                if ours
                    .get(name.as_str())
                    .is_some_and(|addresses| !addresses.contains(&address))
                    && found.len() < MAX_CLAIMS
                {
                    found.push(HostsClaim {
                        line: index + 1,
                        name,
                        address,
                    });
                }
            }
        }
        Ok(found)
    }

    /// Whether the managed block of another daemon on this machine names one
    /// of `entries`: both daemons are in the same network, and the hosts file
    /// answers with whichever block comes first.
    pub fn shares_names_with_other_instance(&self, entries: &[(IpAddr, String)]) -> bool {
        let Ok(text) = self.read() else {
            return false;
        };
        let others = other_instance_lines(&text, &self.instance);
        text.lines()
            .enumerate()
            .filter(|(index, _)| others.contains(index))
            .any(|(_, line)| {
                line.split('#')
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .skip(1)
                    .any(|name| {
                        entries
                            .iter()
                            .any(|(_, ours)| ours.eq_ignore_ascii_case(name))
                    })
            })
    }

    fn read(&self) -> io::Result<String> {
        match std::fs::read_to_string(&self.path) {
            Ok(content) => Ok(content),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(error) => Err(error),
        }
    }

    fn rewrite(&self, current: &str, next: &str) -> io::Result<bool> {
        if current == next {
            return Ok(false);
        }
        let metadata = std::fs::symlink_metadata(&self.path).ok();
        if metadata
            .as_ref()
            .is_some_and(|metadata| metadata.file_type().is_symlink())
        {
            // A symlinked hosts file must keep being a symlink. A link to
            // nothing is not followed: writing would create a file wherever
            // it points.
            if std::fs::metadata(&self.path).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "{} is a link to a file that does not exist",
                        self.path.display()
                    ),
                ));
            }
            std::fs::write(&self.path, next)?;
            return Ok(true);
        }
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("hosts");
        let temporary = parent.join(temporary_name(name, &self.instance));
        let _ = std::fs::remove_file(&temporary);
        let prepared = crate::sys::tun::create_world_readable(&temporary).and_then(|mut file| {
            use std::io::Write as _;
            file.write_all(next.as_bytes())?;
            if let Some(metadata) = metadata.as_ref() {
                // The replacement keeps whatever permissions this machine
                // gave its hosts file; a new one stays world readable.
                file.set_permissions(metadata.permissions())?;
            }
            Ok(())
        });
        let renamed = prepared.and_then(|()| std::fs::rename(&temporary, &self.path));
        let Err(error) = renamed else {
            return Ok(true);
        };
        let _ = std::fs::remove_file(&temporary);
        if metadata.is_none() {
            return Err(error);
        }
        // A hosts file that is a mount point (a container, for example) cannot
        // be replaced by a rename, so the block is rewritten in place as a
        // fallback.
        std::fs::write(&self.path, next)?;
        Ok(true)
    }
}

/// The indexes of the lines inside the managed host name blocks of daemons
/// other than `instance`, found by their `# latchet[<tag>]:` markers. A block
/// without an end line runs up to the next marker line, like [strip_blocks].
fn other_instance_lines(text: &str, instance: &str) -> std::collections::HashSet<usize> {
    let begin_suffix = format!("]: {HOSTS_BEGIN_TEXT}");
    let mut found = std::collections::HashSet::new();
    let mut inside: Option<String> = None;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(end) = &inside {
            if trimmed == end {
                found.insert(index);
                inside = None;
                continue;
            }
            if !trimmed.starts_with("# latchet") {
                found.insert(index);
                continue;
            }
            inside = None;
        }
        let Some(tag) = trimmed
            .strip_prefix("# latchet[")
            .and_then(|rest| rest.strip_suffix(begin_suffix.as_str()))
        else {
            continue;
        };
        if tag != instance && !tag.is_empty() {
            inside = Some(mark(tag, HOSTS_END_TEXT));
            found.insert(index);
        }
    }
    found
}

fn render(current: &str, block: Option<&str>, instance: &str) -> String {
    let mut next = strip_managed(current, instance);
    if let Some(block) = block {
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(block);
    }
    next
}

/// Drops this instance's block and the untagged one of an older version; the
/// blocks of other instances stay.
fn strip_managed(current: &str, instance: &str) -> String {
    strip_blocks(
        current,
        &block_marks(instance, HOSTS_BEGIN_TEXT, HOSTS_END_TEXT),
        usize::MAX,
        |_, line| {
            let mut words = line.split_whitespace();
            let address = words.next().and_then(|word| word.parse::<IpAddr>().ok());
            address.is_some() && words.next().is_some()
        },
    )
}

/// Removes the blocks that start with one of the begin lines and end with the
/// matching end line.
///
/// A begin line whose end line is gone (edited by hand, or cut short by a
/// crash) must not swallow everything after it, which would include the
/// user's own lines and the blocks of other instances. Then the begin line
/// goes together with the lines right after it that look like the entries this
/// program writes (`is_entry` is given each one's position, at most `max_entries` of them), and nothing
/// else.
fn strip_blocks(
    text: &str,
    marks: &[(String, String)],
    max_entries: usize,
    is_entry: impl Fn(usize, &str) -> bool,
) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut kept = String::with_capacity(text.len());
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim();
        if let Some((_, end)) = marks.iter().find(|(begin, _)| trimmed == begin) {
            let closed = lines[index + 1..]
                .iter()
                .map(|line| line.trim())
                .take_while(|line| !line.starts_with("# latchet") || line == end)
                .position(|line| line == end);
            if let Some(offset) = closed {
                index += offset + 2;
            } else {
                let orphans = lines[index + 1..]
                    .iter()
                    .take(max_entries)
                    .enumerate()
                    .take_while(|(position, line)| is_entry(*position, line.trim()))
                    .count();
                tracing::warn!(
                    "a block of Latchet lines has no end line; its entries were removed"
                );
                index += 1 + orphans;
            }
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
        index += 1;
    }
    kept
}

fn block(instance: &str, entries: &[(IpAddr, String)]) -> String {
    let mut lines: Vec<(IpAddr, usize, &str)> = entries
        .iter()
        .enumerate()
        .filter(|(_, (address, name))| !address.is_unspecified() && valid_host_name(name))
        .map(|(position, (address, name))| (*address, position, name.as_str()))
        .collect();
    // Grouped by address, but each address keeps the order the entries came
    // in: a reverse lookup in the hosts file answers with the first name on an
    // address, which must be the full name, as the answerer's PTR record is.
    lines.sort_unstable();
    let mut seen = std::collections::HashSet::new();
    lines.retain(|(address, _, name)| seen.insert((*address, *name)));
    let mut out = String::new();
    out.push_str(&mark(instance, HOSTS_BEGIN_TEXT));
    out.push('\n');
    for (address, _, name) in lines {
        out.push_str(&address.to_string());
        out.push('\t');
        out.push_str(name);
        out.push('\n');
    }
    out.push_str(&mark(instance, HOSTS_END_TEXT));
    out.push('\n');
    out
}

/// True for a name that is safe to write as a hosts file entry.
pub(crate) fn valid_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// The managed block of resolver configuration in the system resolver file.
///
/// The daemon uses the block when the system has no way to route a domain
/// suffix to one resolver: the first name server becomes the reserved overlay
/// answerer and the search list names the suffixes it answers for. Everything
/// else in the file is kept, so names the machine resolved before still resolve
/// through the following servers.
///
/// The file is restored to the exact bytes it had before the first write. The
/// original is copied to a backup file before the first write, so a process that
/// is killed without running its cleanup still restores the file on the next
/// start, as long as the file still carries this daemon's block: one that was
/// rewritten since (by DHCP, an administrator or another daemon) is newer than
/// the backup and is kept. Every write goes through a temporary file and a rename, and falls back
/// to an in-place write for a resolver file that is a mount point, as in a
/// container.
pub struct ResolvBlock {
    path: PathBuf,
    backup: PathBuf,
    instance: String,
    /// Why the file was not changed, when it could not or should not be.
    blocked: Mutex<Option<String>>,
}

impl ResolvBlock {
    /// Addresses one resolver file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let backup = PathBuf::from(format!("{}.latchet.bak", path.display()));
        Self {
            path,
            backup,
            instance: String::new(),
            blocked: Mutex::new(None),
        }
    }

    /// Makes the block and its backup belong to one daemon.
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = instance.into();
        if !self.instance.is_empty() {
            self.backup = PathBuf::from(format!(
                "{}.latchet-{}.bak",
                self.path.display(),
                self.instance
            ));
        }
        self
    }

    /// The file the block lives in.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file that keeps the bytes the first run found.
    pub fn backup_path(&self) -> &Path {
        &self.backup
    }

    /// Rewrites the managed block and reports whether the file changed.
    ///
    /// A file that is a link to another program's file, or that cannot be
    /// written, is left as it is: the names are then carried by the hosts
    /// file, and [ResolvBlock::conflict] says why the file was not used.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let _lock = lock_directory_of(&self.path);
        let reason = managed_elsewhere(&self.path)
            .map(|target| format!("it is a link to {target}, which another program manages"))
            .or_else(|| {
                // Two daemons that each restore the file they found would put
                // back each other's stale answerer; the first one keeps it.
                read_file_or_empty(&self.path)
                    .ok()
                    .filter(|bytes| {
                        other_instance_resolver(&String::from_utf8_lossy(bytes), &self.instance)
                    })
                    .map(|_| String::from("another Latchet daemon on this host manages it"))
            });
        let result = match reason {
            Some(reason) => Err(io::Error::other(reason)),
            None => self.write_block(resolver, domains),
        };
        let mut blocked = self
            .blocked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match result {
            Ok(changed) => {
                *blocked = None;
                Ok(changed)
            }
            Err(error) => {
                *blocked = Some(plain_reason(&error));
                Ok(false)
            }
        }
    }

    /// Why the last write left the file alone, as a conflict to tell the user.
    pub fn conflict(&self) -> Option<crate::sys::resolver::ResolverConflict> {
        let reason = self
            .blocked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()?;
        Some(crate::sys::resolver::ResolverConflict {
            place: format!("{} ({reason})", self.path.display()),
            did: String::from(
                "Latchet did not change the file and uses the hosts file for the names.",
            ),
            todo: String::from("Let Latchet write the file, or start without --dns=resolv-conf."),
        })
    }

    fn write_block(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let suffixes = &domains.search;
        let original = self.original()?;
        let original = String::from_utf8_lossy(&original);
        let next = render_resolver(&original, resolver, suffixes, &self.instance);
        let current = read_file_or_empty(&self.path)?;
        if current == next.as_bytes() {
            return Ok(false);
        }
        write_file(&self.path, next.as_bytes(), &self.instance)?;
        Ok(true)
    }

    /// Restores the exact bytes the first run found and drops the backup.
    ///
    /// The backup is written back only while the file still carries this
    /// daemon's block and no other daemon's. A file someone rewrote after a
    /// crash holds newer settings than the backup; putting the backup back
    /// would undo them, so only the stale backup goes.
    pub fn remove(&self) -> io::Result<bool> {
        let _lock = lock_directory_of(&self.path);
        let original = match std::fs::read(&self.backup) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let current = read_file_or_empty(&self.path)?;
        // A file that became another program's link after a crash is not ours
        // to restore into either.
        if managed_elsewhere(&self.path).is_some() || !self.holds_own_block(&current) {
            std::fs::remove_file(&self.backup)?;
            return Ok(false);
        }
        let changed = current != original;
        if changed {
            write_file(&self.path, &original, &self.instance)?;
        }
        std::fs::remove_file(&self.backup)?;
        Ok(changed)
    }

    /// True when `current` is still the file this daemon wrote: its block is
    /// there and no other daemon's is.
    fn holds_own_block(&self, current: &[u8]) -> bool {
        let text = String::from_utf8_lossy(current);
        let own = mark(&self.instance, RESOLV_BEGIN_TEXT);
        text.lines().any(|line| line.trim() == own)
            && !other_instance_resolver(&text, &self.instance)
    }

    /// The bytes the file had before this module touched it.
    ///
    /// A backup that exists while the file still carries this daemon's block
    /// belongs to a run that did not clean up; it is the original, and the
    /// file on disk is the rewritten one. A backup next to a file without the
    /// block is older than the file and is replaced. A block an older version
    /// without tags left is not part of the original: its answerer is gone.
    /// The backup of such a version is not taken over, since nothing tells
    /// whose it is.
    fn original(&self) -> io::Result<Vec<u8>> {
        let current = read_file_or_empty(&self.path)?;
        if self.holds_own_block(&current) {
            match std::fs::read(&self.backup) {
                Ok(bytes) => return Ok(bytes),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let text = String::from_utf8_lossy(&current);
        let stripped = strip_resolver_managed(&text, &self.instance);
        let original = if stripped == text {
            current
        } else {
            stripped.into_bytes()
        };
        // The backup is written before the file is touched, so a crash after
        // this point can still restore the original.
        latchet_core::sys::write_atomic_private(&self.backup, &original)?;
        Ok(original)
    }
}

/// How the system resolver learns about the network's domains.
///
/// The connections are tried in a fixed order and the first one the machine
/// has is used: systemd-resolved, NetworkManager in its dnsmasq mode, the
/// dnsmasq of an OpenWrt router. Each routes only the named domains to the
/// answerer, so every other name keeps going where it went. When the machine
/// has none of them the answerer is not connected and only the hosts file
/// names the peers. Putting the answerer among the machine's servers, where it
/// sees every query, happens only when asked for with `--dns=resolv-conf`:
/// through openresolv where it owns the resolver file, otherwise by editing
/// the file.
pub enum Resolver {
    /// A marked block in the resolver file.
    Managed(ResolvBlock),
    /// The device's own configuration through systemd-resolved.
    Resolved(crate::sys::resolver::ResolvedLink),
    /// The device's configuration through NetworkManager.
    NetworkManager(crate::sys::resolver::NetworkManagerLink),
    /// An interface entry in openresolv.
    Openresolv(crate::sys::resolver::OpenresolvLink),
    /// Forwarding entries in the dnsmasq of an OpenWrt router.
    Dnsmasq(crate::sys::resolver::DnsmasqLink),
    /// Per-domain resolver files (macOS).
    Directory(crate::sys::resolver::ResolverDir),
    /// Name Resolution Policy Table rules (Windows).
    Nrpt(crate::sys::nrpt::NrptRules),
}

impl Resolver {
    /// The resolver configuration for these options, when DNS answering is on
    /// and the machine offers a connection.
    pub fn for_options(
        options: &TunOptions,
        device: &str,
        runner: Arc<dyn CommandRunner>,
    ) -> Option<Self> {
        if !options.dns {
            return None;
        }
        if options.dns_resolv_conf {
            // openresolv owns the resolver file where it is installed, and an
            // edit of the file would be overwritten by it.
            if let Some(link) = crate::sys::resolver::OpenresolvLink::detect(device, runner) {
                return Some(Resolver::Openresolv(link));
            }
            return Some(Resolver::Managed(
                ResolvBlock::new(options.resolv_path.clone()).with_instance(&options.instance),
            ));
        }
        crate::sys::resolver::detect(device, &options.instance, runner)
    }

    /// What the connection is called in messages.
    pub fn kind(&self) -> &'static str {
        match self {
            Resolver::Managed(_) => "resolv.conf",
            Resolver::Resolved(_) => "systemd-resolved",
            Resolver::NetworkManager(_) => "NetworkManager",
            Resolver::Openresolv(_) => "openresolv",
            Resolver::Dnsmasq(_) => "dnsmasq",
            Resolver::Directory(_) => "resolver files",
            Resolver::Nrpt(_) => "NRPT",
        }
    }

    /// Points the resolver at the answerer and names the domains it answers.
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        match self {
            Resolver::Managed(block) => block.write(resolver, domains),
            Resolver::Resolved(link) => link.write(resolver, domains),
            Resolver::NetworkManager(link) => link.write(resolver, domains),
            Resolver::Openresolv(link) => link.write(resolver, domains),
            Resolver::Dnsmasq(link) => link.write(resolver, domains),
            Resolver::Directory(files) => files.write(resolver, domains),
            Resolver::Nrpt(rules) => rules.write(resolver, domains),
        }
    }

    /// What of other programs the connection found covering the network's
    /// domains and left alone. Reading it may run a command, so it is asked
    /// for only when a name does not resolve.
    pub fn conflicts(&self, domains: &Domains) -> Vec<crate::sys::resolver::ResolverConflict> {
        match self {
            Resolver::Managed(block) => block.conflict().into_iter().collect(),
            Resolver::Resolved(link) => link.conflicts(domains),
            Resolver::Directory(files) => files.conflicts(domains),
            Resolver::Nrpt(rules) => rules.conflicts(),
            _ => Vec::new(),
        }
    }

    /// Where another program kept the network's domain for itself, so the
    /// last write did not connect the answerer for it, when that happened.
    ///
    /// Only connections that step aside for another program's configuration
    /// say so: the NRPT rules, the resolver files and the resolver file
    /// block. The others are connected per link next to whatever else is
    /// there. Reading it costs no command.
    pub fn left_to_others(&self, domains: &Domains) -> Option<String> {
        let conflicts = match self {
            Resolver::Managed(block) => block.conflict().into_iter().collect(),
            Resolver::Directory(files) => files.conflicts(domains),
            Resolver::Nrpt(rules) => rules.conflicts(),
            _ => Vec::new(),
        };
        conflicts.into_iter().next().map(|conflict| conflict.place)
    }

    /// True when the connection is systemd-resolved and the C library of this
    /// machine does not go through it, so only programs that ask resolved
    /// directly get the per-domain settings.
    pub fn libc_bypasses_resolver(&self) -> bool {
        matches!(self, Resolver::Resolved(_)) && !crate::sys::resolver::libc_reaches_resolved_now()
    }

    /// Restores the resolver configuration this process found.
    pub fn remove(&self) -> io::Result<()> {
        match self {
            Resolver::Managed(block) => block.remove().map(|_changed| ()),
            Resolver::Resolved(link) => link.revert(),
            Resolver::NetworkManager(link) => link.revert(),
            Resolver::Openresolv(link) => link.revert(),
            Resolver::Dnsmasq(link) => link.revert(),
            Resolver::Directory(files) => files.revert(),
            Resolver::Nrpt(rules) => rules.revert(),
        }
    }
}

/// The error text without the operating system's code, which only the
/// developers read.
pub(crate) fn plain_reason(error: &io::Error) -> String {
    let text = error.to_string();
    match text.find(" (os error") {
        Some(end) => text[..end].to_owned(),
        None => text,
    }
}

/// Where `path` really is, when it is a link into a place only another
/// program writes: the runtime directories of the system's resolvers.
///
/// A link into an ordinary file stays a link and is written through, so the
/// machine keeps what it had after the restore.
fn managed_elsewhere(path: &Path) -> Option<String> {
    if !std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return None;
    }
    let target = std::fs::canonicalize(path)
        .or_else(|_| std::fs::read_link(path))
        .ok()?;
    // macOS resolves /var/run to /private/var/run.
    [
        "/run/",
        "/var/run/",
        "/private/var/run/",
        "/usr/lib/systemd/",
        "/lib/systemd/",
    ]
    .iter()
    .any(|prefix| target.starts_with(prefix))
    .then(|| target.display().to_string())
}

/// True when `text` holds the resolver block of another daemon than
/// `instance`. The untagged block of an older version is every daemon's to
/// clean up and does not count.
fn other_instance_resolver(text: &str, instance: &str) -> bool {
    let own = mark(instance, RESOLV_BEGIN_TEXT);
    let tail = format!("]: {RESOLV_BEGIN_TEXT}");
    text.lines()
        .map(str::trim)
        .any(|line| line != own && line.starts_with("# latchet[") && line.ends_with(&tail))
}

/// The temporary file a daemon writes before it renames it over `name`;
/// each daemon has its own, so two never write into one.
fn temporary_name(name: &str, instance: &str) -> String {
    if instance.is_empty() {
        format!(".{name}.latchet.tmp")
    } else {
        format!(".{name}.latchet-{instance}.tmp")
    }
}

/// Locks the directory of a file several daemons on this host change, while
/// one of them reads, changes and writes it back; without it each would
/// write back what it read and drop the other's block. The lock is advisory
/// and released when the returned handle is dropped. Where the directory
/// cannot be locked the file is changed without it.
fn lock_directory_of(path: &Path) -> Option<std::fs::File> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let directory = std::fs::File::open(parent).ok()?;
    // Any user can hold this lock, so it is not waited for without end.
    for _ in 0..50 {
        match directory.try_lock() {
            Ok(()) => return Some(directory),
            Err(std::fs::TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(std::fs::TryLockError::Error(_)) => return None,
        }
    }
    warn!(path = %path.display(), "another program keeps the directory of this file locked; the file is changed without the lock");
    None
}

fn read_file_or_empty(path: &Path) -> io::Result<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// Replaces a file with new bytes.
///
/// The replacement is a temporary file in the same directory plus a rename, so a
/// reader never sees a half written resolver file; a file that is a mount point
/// (a container's resolver file usually is) cannot be replaced that way and is
/// written in place instead.
fn write_file(path: &Path, bytes: &[u8], instance: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("resolv.conf");
    // A resolver file that is a symlink (systemd-resolved manages it that way)
    // must stay one: a rename would replace the link with a plain file, and the
    // machine would keep stale name servers after this process restored it.
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        // A link to nothing is not followed: writing would create a file
        // wherever it points.
        if std::fs::metadata(path).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is a link to a file that does not exist", path.display()),
            ));
        }
        return std::fs::write(path, bytes);
    }
    let temporary = parent.join(temporary_name(name, instance));
    let _ = std::fs::remove_file(&temporary);
    let metadata = std::fs::metadata(path).ok();
    // Every program reads the resolver file; a new one must not inherit the
    // daemon's umask.
    let prepared = crate::sys::tun::create_world_readable(&temporary).and_then(|mut file| {
        use std::io::Write as _;
        file.write_all(bytes)?;
        if let Some(metadata) = metadata.as_ref() {
            file.set_permissions(metadata.permissions())?;
        }
        Ok(())
    });
    let renamed = prepared.and_then(|()| std::fs::rename(&temporary, path));
    let Err(error) = renamed else {
        return Ok(());
    };
    let _ = std::fs::remove_file(&temporary);
    // Only a file that exists can be a mount point a rename cannot replace;
    // writing in place there keeps its permissions.
    if metadata.is_none() {
        return Err(error);
    }
    std::fs::write(path, bytes)
}

/// Renders the resolver file with the managed block on top.
fn render_resolver(
    original: &str,
    resolver: Ipv4Addr,
    suffixes: &[String],
    instance: &str,
) -> String {
    let mut search: Vec<String> = Vec::new();
    for suffix in suffixes {
        if valid_host_name(suffix) && !search.contains(suffix) {
            search.push(suffix.clone());
        }
    }
    for line in original.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("search ")
            .or_else(|| trimmed.strip_prefix("domain "));
        if let Some(rest) = rest {
            for value in rest.split_whitespace() {
                let value = value.to_owned();
                if valid_host_name(&value) && !search.contains(&value) {
                    search.push(value);
                }
            }
        }
    }
    let kept = strip_resolver_managed(original, instance);
    let mut out = String::new();
    out.push_str(&mark(instance, RESOLV_BEGIN_TEXT));
    out.push('\n');
    out.push_str("nameserver ");
    out.push_str(&resolver.to_string());
    out.push('\n');
    if !search.is_empty() {
        out.push_str("search ");
        out.push_str(&search.join(" "));
        out.push('\n');
    }
    out.push_str(&mark(instance, RESOLV_END_TEXT));
    out.push('\n');
    // The original follows without its own search and domain directives: the
    // resolver lets the last one win, so the merged list above must be the only
    // one, or the suffixes this node answers for would stop being searched.
    for line in kept.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("search ") || trimmed.starts_with("domain ") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Removes a managed resolver block left in the text.
fn strip_resolver_managed(text: &str, instance: &str) -> String {
    // The block holds one nameserver line and at most one search line.
    strip_blocks(
        text,
        &block_marks(instance, RESOLV_BEGIN_TEXT, RESOLV_END_TEXT),
        2,
        |position, line| match position {
            0 => line.starts_with("nameserver "),
            _ => line.starts_with("search "),
        },
    )
}

/// How the bridge runs.
#[derive(Debug, Clone)]
pub struct TunOptions {
    /// Interface name; the kernel appends a number when the name is taken.
    pub device_name: String,
    /// The local address block: the device gets its adapter address and the
    /// whole block is routed into the device.
    pub block: LocalBlock,
    /// The device carries IPv6; found out when it is created.
    pub ipv6: bool,
    /// Interface MTU, which bounds the size of one packet.
    pub mtu: usize,
    /// The hosts file whose managed block names the peers.
    pub hosts_path: PathBuf,
    /// The resolver file whose managed block sends suffix queries to the node.
    pub resolv_path: PathBuf,
    /// The tag of this daemon in the shared files; see [instance_tag].
    pub instance: String,
    /// Connect the answerer to the system resolver.
    pub dns: bool,
    /// Write the resolver file instead of looking for a per-domain connection.
    pub dns_resolv_conf: bool,
    /// The node's state directory, where the routing rules it writes are
    /// noted so that a killed run's rules can be removed at the next start.
    pub state_dir: Option<PathBuf>,
}

/// The interface name the bridge asks for.
pub const DEVICE_NAME: &str = "latchet0";

/// The system resolver file.
pub const RESOLV_PATH: &str = "/etc/resolv.conf";

impl TunOptions {
    /// Options for one local address block.
    pub fn new(block: LocalBlock) -> Self {
        Self {
            device_name: String::from(DEVICE_NAME),
            block,
            ipv6: false,
            // RFC 8200 and Linux require at least a 1280-byte MTU to attach IPv6
            // addresses and routes to a TUN interface; TCP streams and fragmented
            // UDP datagrams run over smaller QUIC initial MTUs without issue.
            mtu: 1280,
            hosts_path: crate::sys::tun::default_hosts_path(),
            resolv_path: PathBuf::from(RESOLV_PATH),
            instance: String::new(),
            dns: false,
            dns_resolv_conf: false,
            state_dir: None,
        }
    }
}
/// A running TUN bridge.
///
/// The packet loop, the flow tasks and the cleanup all live behind this handle.
/// Dropping it stops the bridge and removes the route and the managed hosts
/// block; [TunBridge::shutdown] does the same and reports cleanup failures.
pub struct TunBridge {
    device_name: String,
    block: LocalBlock,
    route: RoutePlan,
    /// Kernel routes for the IP and CIDR targets of the routes this node may
    /// use, installed in addition to the block route.
    extra_routes: Mutex<Vec<RoutePlan>>,
    /// Routes the IPv6 mapping configuration always needs.
    fixed_routes: Mutex<Vec<RoutePlan>>,
    /// The hosts block and the resolver connection.
    files: Arc<Mutex<NameFiles>>,
    /// The stack's answerer, shared with the extra DNS listeners.
    responder: Arc<Mutex<Responder>>,
    /// Control channel to the running packet stack.
    dns_updates: mpsc::Sender<StackUpdate>,
    runner: Arc<dyn CommandRunner>,
    shutdown: watch::Sender<bool>,
    closed: watch::Receiver<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    cleaned: AtomicBool,
    /// True when the stack and the device carry IPv6.
    ipv6: bool,
    /// This node's IPv6 address in each network.
    overlay_v6: Mutex<OverlayAddresses>,
    resets: Resets,
}

impl std::fmt::Debug for TunBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunBridge")
            .field("device", &self.device_name)
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl TunBridge {
    /// Creates the device and starts the bridge.
    ///
    /// This is the only function here that needs root. Everything after the
    /// device exists uses ordinary file and process calls.
    pub async fn start(
        mut options: TunOptions,
        network: Arc<dyn PeerNetwork>,
    ) -> Result<Self, BridgeStartError> {
        let device = TunDevice::open(&TunConfig {
            name: options.device_name.clone(),
            address: options.block.self_addr(),
            mtu: options.mtu,
        })
        .map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => permission_failure("create the TUN device", &error),
            _ => crate::sys::tun::open_failure(&error),
        })?;
        let name = device.name().to_owned();
        info!(device = %name, "TUN device created");
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
        let owner = reserved_ipv6_owner(&name);
        options.ipv6 = give_device_ipv6(runner.as_ref(), &name, owner);
        start_with_io(device, name, options, network, runner).await
    }

    /// Gives the device its address: the last step of a start, see
    /// [device_address].
    pub fn give_address(&self) -> Result<(), ErrorObject> {
        device_address(
            self.runner.as_ref(),
            &self.device_name,
            self.block.self_addr(),
            true,
        )
        .map_err(|error| {
            io_failure(format!(
                "The address of the TUN device could not be set: {error}."
            ))
        })
    }

    /// The interface name the kernel assigned.
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// True when the device carries the IPv6 overlay: it was asked for and
    /// the device accepted the address.
    pub fn has_ipv6(&self) -> bool {
        self.ipv6
    }

    /// Waits until the packet loop stopped, by itself or after [shutdown].
    ///
    /// [shutdown]: TunBridge::shutdown
    pub async fn closed(&self) {
        let mut closed = self.closed.clone();
        loop {
            if *closed.borrow() {
                return;
            }
            if closed.changed().await.is_err() {
                return;
            }
        }
    }

    /// Installs the kernel routes for the route targets this node may reach.
    ///
    /// Only addresses and CIDRs are installed: a host name target can only be
    /// reached through the proxy, because the kernel route table has no entry to
    /// make for a name. A catch-all (0.0.0.0/0) target is skipped on purpose:
    /// installing it would capture the control channel and the relay traffic
    /// too, so an exit route is used through the proxy instead.
    pub fn update_routes(
        &self,
        targets: &[(Ipv4Addr, u8)],
        further: Vec<RoutePlan>,
    ) -> Result<(), ErrorObject> {
        let mut desired = further;
        for (address, prefix) in targets {
            if *prefix == 0 {
                continue;
            }
            if let Ok(plan) = RoutePlan::new(*address, *prefix, self.device_name.clone()) {
                desired.push(plan);
            }
        }
        desired.extend(self.fixed_routes().iter().cloned());
        let mut installed = self
            .extra_routes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let addresses = self
            .overlay_v6
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        sync_routes(
            &mut installed,
            desired,
            self.runner.as_ref(),
            &self.resets,
            &addresses,
        );
        Ok(())
    }

    fn fixed_routes(&self) -> std::sync::MutexGuard<'_, Vec<RoutePlan>> {
        self.fixed_routes
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Gives the device this node's IPv6 address in every network, and takes
    /// off the ones of networks that are gone.
    pub fn update_ipv6(&self, addresses: &[Ipv6Addr]) {
        if self.ipv6 {
            self.overlay_v6
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .sync(
                    self.runner.as_ref(),
                    &self.device_name,
                    addresses,
                    &self.resets,
                );
        }
    }

    /// Takes IPv6 off the device: its addresses and every IPv6 route.
    /// Failures are logged; what is left is removed with the device.
    pub fn withdraw_ipv6(&self) {
        self.resets.reset(|address| address.is_ipv6());
        self.fixed_routes().retain(|plan| !plan.is_v6());
        let mut installed = self
            .extra_routes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        installed.retain(|plan| {
            if plan.is_v6() {
                if let Err(error) = plan.remove(self.runner.as_ref()) {
                    warn!(route = %plan.cidr(), %error, "an IPv6 route could not be removed");
                }
                false
            } else {
                true
            }
        });
        drop(installed);
        self.update_ipv6(&[]);
        remove_ipv6_address(
            self.runner.as_ref(),
            &self.device_name,
            LOCAL_DEVICE_IPV6,
            DEVICE_V6_PREFIX,
        );
    }

    /// Ends connections before their route goes.
    pub fn resets(&self) -> &Resets {
        &self.resets
    }

    /// The hosts block and the resolver connection, for the name task.
    pub fn name_files(&self) -> Arc<Mutex<NameFiles>> {
        Arc::clone(&self.files)
    }

    /// The answerer, for new records and for the extra DNS listeners.
    pub fn responder(&self) -> Arc<Mutex<Responder>> {
        Arc::clone(&self.responder)
    }

    /// What the DNS answerer is connected to, when it is.
    pub fn dns_connection(&self) -> Option<&'static str> {
        lock_files(&self.files).resolver_kind()
    }

    /// Enables or disables deferring refused UDP DNS queries for exit-node forwarding.
    pub fn set_defer_dns(&self, defer: bool) {
        let _ = self.dns_updates.try_send(StackUpdate::DeferDns(defer));
    }

    /// The local address block of the bridge.
    pub fn block(&self) -> LocalBlock {
        self.block
    }

    /// Stops the bridge, removes the route and the managed hosts block, and
    /// waits until the packet loop has let go of the device.
    ///
    /// The device is closed when this returns: a Wintun adapter with the same
    /// fixed GUID, or a device with the same name and address, can be created
    /// again at once.
    pub async fn shutdown(self) -> Result<(), ErrorObject> {
        let result = self.release();
        for task in self.take_tasks() {
            task.abort();
            let _ = task.await;
        }
        result.map_err(|error| io_failure(format!("The TUN mode cleanup failed: {error}.")))
    }

    fn take_tasks(&self) -> Vec<JoinHandle<()>> {
        self.tasks
            .lock()
            .map(|mut tasks| std::mem::take(&mut *tasks))
            .unwrap_or_default()
    }

    /// Removes the routes and the name files, once.
    fn release(&self) -> io::Result<()> {
        self.shutdown.send_replace(true);
        let first = !self.cleaned.swap(true, Ordering::AcqRel);
        let mut result = Ok(());
        if first {
            if let Err(error) = device_address(
                self.runner.as_ref(),
                &self.device_name,
                self.block.self_addr(),
                false,
            ) {
                debug!(%error, "the address of the TUN device could not be removed");
            }
            // Remove the routes first: after this the kernel stops handing
            // overlay and routed packets to the device, so the file edits that
            // follow cannot race new flows. The fixed routes are among the
            // installed ones; a fixed route that failed to install is not.
            if let Ok(mut routes) = self.extra_routes.lock() {
                for plan in routes.drain(..) {
                    if let Err(error) = plan.remove(self.runner.as_ref()) {
                        if result.is_ok() {
                            result = Err(error);
                        }
                    }
                }
            }
            if let Err(error) = self.route.remove(self.runner.as_ref()) {
                result = Err(error);
            }
            if let Err(error) = lock_files(&self.files).close() {
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        result
    }
}

impl Drop for TunBridge {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            warn!(%error, "TUN mode cleanup failed");
        }
        // Without an await the device closes a moment later, when the
        // runtime drops the aborted packet loop.
        for task in self.take_tasks() {
            task.abort();
        }
    }
}

/// Why a TUN bridge did not start.
#[derive(Debug)]
pub enum BridgeStartError {
    /// The route for the block could not be installed because another routing
    /// table holds the block; another block may work.
    BlockTaken(String),
    /// Anything else.
    Failed(ErrorObject),
}

impl std::fmt::Display for BridgeStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeStartError::BlockTaken(reason) => f.write_str(reason),
            BridgeStartError::Failed(error) => f.write_str(&error.message),
        }
    }
}

impl From<ErrorObject> for BridgeStartError {
    fn from(error: ErrorObject) -> Self {
        BridgeStartError::Failed(error)
    }
}

/// The start error of a block route that could not be added.
pub fn block_route_failure(error: io::Error) -> BridgeStartError {
    if error.kind() == io::ErrorKind::AddrInUse {
        return BridgeStartError::BlockTaken(error.to_string());
    }
    if error.kind() == io::ErrorKind::NotFound && crate::sys::tun::ROUTE_TOOL == RouteTool::Ip {
        return BridgeStartError::Failed(
            ErrorObject::new(
                ErrorCode::IoError,
                "TUN mode needs the ip command, which is not installed on this machine.",
            )
            .with_hint(
                "Install iproute2 (apt install iproute2, or apk add iproute2), then run latchet up --tun again.",
            ),
        );
    }
    BridgeStartError::Failed(io_failure(format!(
        "The local address route could not be added: {error}."
    )))
}

/// Starts the bridge over an arbitrary packet interface.
///
/// Tests use this with an in-memory pair; [TunBridge::start] passes the real
/// device.
/// The other device on this host that routes the reserved IPv6 range of
/// mapped names, when there is one.
///
/// The range is the same for every daemon, so a second daemon that routed it
/// too would take the first one's IPv6 connections and remove its routes on
/// exit. The first one keeps it; the second runs IPv4 only.
pub fn reserved_ipv6_owner(device: &str) -> Option<String> {
    crate::sys::host_net::route_device_v6(HOST_MAPPING_IPV6_NET, HOST_MAPPING_IPV6_PREFIX)
        .ok()
        .flatten()
        .filter(|owner| owner != device)
}

/// Adds the device's own IPv6 address, and says whether the device carries
/// IPv6: not when it refuses the address, or when `owner`, another device,
/// routes the reserved range already.
pub fn give_device_ipv6(runner: &dyn CommandRunner, device: &str, owner: Option<String>) -> bool {
    if let Some(owner) = owner {
        warn!(
            device = %device,
            %owner,
            "another TUN device on this host already routes the reserved IPv6 range; continuing with IPv4 only"
        );
        return false;
    }
    keep_ipv6_here(runner, LOCAL_DEVICE_IPV6);
    if let Err(error) = configure_ipv6_address(runner, device, LOCAL_DEVICE_IPV6, DEVICE_V6_PREFIX)
    {
        warn!(
            device = %device,
            %error,
            "an IPv6 address could not be added to the TUN device; continuing with IPv4 only"
        );
        return false;
    }
    true
}

/// The addresses the device takes traffic from: its own and those of the
/// host's other interfaces.
pub fn host_sources(block: LocalBlock) -> HostSources {
    let is_device = move |source| match source {
        IpAddr::V4(source) => source == block.self_addr(),
        IpAddr::V6(source) => {
            source == LOCAL_DEVICE_IPV6 || latchet_core::routes::is_own_ipv6(source)
        }
    };
    HostSources::new(is_device, latchet_core::egress::interface_addresses)
}

async fn start_with_io<IO: IpPacketIo + 'static>(
    io: IO,
    device_name: String,
    options: TunOptions,
    network: Arc<dyn PeerNetwork>,
    runner: Arc<dyn CommandRunner>,
) -> Result<TunBridge, BridgeStartError> {
    start_with_io_and_resolver(io, device_name, options, network, runner, None).await
}

async fn start_with_io_and_resolver<IO: IpPacketIo + 'static>(
    io: IO,
    device_name: String,
    options: TunOptions,
    network: Arc<dyn PeerNetwork>,
    runner: Arc<dyn CommandRunner>,
    resolver: Option<Resolver>,
) -> Result<TunBridge, BridgeStartError> {
    let block = options.block;
    let route = RoutePlan::block(block, device_name.clone())?
        .with_rule_record(options.state_dir.as_deref());
    route.add(runner.as_ref()).map_err(block_route_failure)?;
    let hosts = HostsBlock::new(options.hosts_path.clone()).with_instance(&options.instance);
    // Writing an empty block first removes a block left behind by a previous
    // run that did not shut down cleanly.
    // A hosts file that cannot be written does not stop TUN mode: the
    // resolver connection can carry the names, and when it cannot either, the
    // name check tells the user which file and why.
    if let Err(error) = hosts.write(&[]) {
        warn!(%error, "the managed hosts block could not be written");
    }
    let resolv = match resolver {
        Some(resolver) => Some(resolver),
        None => Resolver::for_options(&options, &device_name, Arc::clone(&runner)),
    };
    if options.dns && resolv.is_none() {
        warn!(
            "this machine has no per-domain resolver to connect the DNS answerer to; only the hosts file names the peers (use --dns=resolv-conf to rewrite the resolver file)"
        );
    }
    // The answerer always runs: the hosts block and the pinned addresses need
    // no resolver, and a container may query it on the extra address.
    let mut stack_config = StackConfig::for_block(block);
    stack_config.mtu = options.mtu;
    stack_config.overlay_v6 = options
        .ipv6
        .then_some((LOCAL_DEVICE_IPV6, DEVICE_V6_PREFIX));
    let stack = match Stack::new(stack_config) {
        Ok(stack) => stack,
        Err(error) => {
            let _ = hosts.remove();
            let _ = route.remove(runner.as_ref());
            return Err(stack_failure(error).into());
        }
    };
    let (Some(responder), mapping) = (stack.responder(), stack.mapping()) else {
        let _ = hosts.remove();
        let _ = route.remove(runner.as_ref());
        return Err(io_failure(String::from(
            "The TUN packet stack started without its DNS answerer.",
        ))
        .into());
    };
    let files = Arc::new(Mutex::new(NameFiles::new(Some(hosts), resolv, block.dns())));
    // The mapped IPv6 names live outside the block; the host has to route them
    // into the device, or a local application would send the connection to its
    // ordinary network.
    let mut fixed_routes: Vec<RoutePlan> = Vec::new();
    if options.ipv6 {
        if let Ok(plan) = RoutePlan::new_v6(
            HOST_MAPPING_IPV6_NET,
            HOST_MAPPING_IPV6_PREFIX,
            device_name.clone(),
        ) {
            fixed_routes.push(
                plan.with_bypass_rule()
                    .with_rule_record(options.state_dir.as_deref()),
            );
        }
    }
    let (events, event_queue) = mpsc::channel(EVENT_QUEUE);
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (closed_tx, closed) = watch::channel(false);
    let (dns_updates, dns_queue) = mpsc::channel(DNS_UPDATE_QUEUE);
    let packet_closed = closed_tx.clone();
    let mut stack = stack;
    let resets = stack.resets();
    stack.set_defer_icmp(true);
    stack.set_defer_tcp(true);
    stack.set_sources(host_sources(block));
    let packet_loop = tokio::spawn(async move {
        let result = latchet_tun::run_controlled(stack, io, events, dns_queue).await;
        if let Err(error) = result {
            debug!(%error, "the TUN packet loop stopped");
        }
        packet_closed.send_replace(true);
    });
    let icmp_updates = dns_updates.clone();
    let supervisor = tokio::spawn(supervise_flows(
        event_queue,
        network,
        shutdown_rx,
        closed_tx,
        mapping,
        icmp_updates,
        Arc::clone(&responder),
        block,
    ));
    let bridge = TunBridge {
        device_name,
        block,
        route,
        extra_routes: Mutex::new(Vec::new()),
        fixed_routes: Mutex::new(fixed_routes),
        files,
        responder,
        dns_updates,
        runner,
        shutdown,
        closed,
        tasks: Mutex::new(vec![packet_loop, supervisor]),
        cleaned: AtomicBool::new(false),
        ipv6: options.ipv6,
        overlay_v6: Mutex::default(),
        resets,
    };
    // Install the routes the device needs before the caller treats the bridge as
    // started; a failure is logged by the route helper and does not stop the
    // bridge, because the kernel's own route for the device address is what ordinary traffic needs.
    let _ = bridge.update_routes(&[], Vec::new());
    Ok(bridge)
}

/// The IP and CIDR targets of the routes a node may use, for the kernel routes.
///
/// Host name targets are left out: the kernel cannot route a name, so they stay
/// reachable only through the proxy.
pub fn route_targets(routes: &[RouteOut]) -> Vec<(Ipv4Addr, u8)> {
    // The same rule the packet mode uses: an address or a network can become a
    // kernel route, a host name cannot.
    latchet_tun::ipv4_route_targets(routes)
}

/// The shared ping limits of one TUN bridge.
///
/// Wraps [`latchet_tun::ProbeSlots`] behind a mutex so async probe tasks can
/// share slot accounting across the bridge.
#[derive(Default)]
struct PingSlots {
    slots: std::sync::Mutex<latchet_tun::ProbeSlots>,
}

impl PingSlots {
    fn admit(&self, destination: IpAddr, tag: u8) -> bool {
        self.slots
            .lock()
            .expect("ping slots")
            .admit((destination, tag))
    }

    fn release(&self, destination: IpAddr, tag: u8) {
        self.slots
            .lock()
            .expect("ping slots")
            .release((destination, tag));
    }

    #[cfg(test)]
    fn dropped(&self) -> u64 {
        self.slots.lock().expect("ping slots").dropped()
    }
}

fn relay_hop_source(block: LocalBlock, destination: IpAddr, relay: &str) -> IpAddr {
    match destination {
        IpAddr::V4(_) => IpAddr::V4(block.relay_hop(relay)),
        IpAddr::V6(_) => IpAddr::V6(relay_representative_ipv6(relay)),
    }
}

enum RoutedProbeKind {
    Icmp { id: u16, seq: u16, payload: Vec<u8> },
    Transport { protocol: u8 },
}

struct ProbeContext<'a> {
    network: &'a Arc<dyn PeerNetwork>,
    pings: &'a Arc<PingSlots>,
    flows: &'a mut JoinSet<()>,
    updates: &'a mpsc::Sender<StackUpdate>,
    block: LocalBlock,
}

/// Checks whether a probe toward a visible peer expires at a relay hop (or with
/// TTL 0) before reaching the peer. Returns `true` when the probe was handled
/// and the caller should skip further dispatch.
async fn handle_peer_relay_expiration(
    route: Option<&latchet_tun::PeerRoute>,
    destination: IpAddr,
    ttl: u8,
    packet: &[u8],
    block: LocalBlock,
    updates: &mpsc::Sender<StackUpdate>,
) -> bool {
    let Some(route) = route else {
        return false;
    };
    match latchet_tun::classify_peer_probe(route, ttl) {
        latchet_tun::PeerProbeDecision::RelayHop(relay) => {
            let source = relay_hop_source(block, destination, relay);
            if let Some(error) = latchet_tun::stack::time_exceeded(packet, source) {
                let _ = updates.send(StackUpdate::Packet(error)).await;
            }
            true
        }
        latchet_tun::PeerProbeDecision::ExpiredSilent => true,
        latchet_tun::PeerProbeDecision::Arrived => false,
    }
}

/// Dispatches an IPv4 traceroute probe (ICMP, UDP, or TCP SYN) toward a routed
/// off-network destination using the shared 3-case probe policy.
async fn dispatch_routed_traceroute(
    ctx: &mut ProbeContext<'_>,
    dest_v4: Ipv4Addr,
    host: Option<&str>,
    ttl: u8,
    packet: Vec<u8>,
    kind: RoutedProbeKind,
) {
    let destination = IpAddr::V4(dest_v4);
    let Some(routed) = ctx.network.routed_icmp_path(dest_v4, host) else {
        return;
    };
    let remaining_ttl = match latchet_tun::classify_routed_probe(&routed, ttl) {
        latchet_tun::RoutedProbeDecision::RelayHop(relay) => {
            let source = relay_hop_source(ctx.block, destination, relay);
            if let Some(error) = latchet_tun::stack::time_exceeded(&packet, source) {
                let _ = ctx.updates.send(StackUpdate::Packet(error)).await;
            }
            return;
        }
        latchet_tun::RoutedProbeDecision::ExpiredSilent => return,
        latchet_tun::RoutedProbeDecision::ExitRouter { router_ip } => {
            let Some(ping) = ctx.network.ping_exit(dest_v4, host) else {
                return;
            };
            let Some(reply) = router_ip.and_then(|router_ip| {
                latchet_tun::stack::time_exceeded(&packet, IpAddr::V4(router_ip))
            }) else {
                return;
            };
            if !ctx.pings.admit(destination, ttl) {
                return;
            }
            let updates = ctx.updates.clone();
            let pings = Arc::clone(ctx.pings);
            ctx.flows.spawn(async move {
                let answered = tokio::time::timeout(latchet_tun::EXIT_PING_TIMEOUT, ping)
                    .await
                    .is_ok_and(|result| result.is_ok());
                pings.release(destination, ttl);
                if answered {
                    let _ = updates.send(StackUpdate::Packet(reply)).await;
                }
            });
            return;
        }
        latchet_tun::RoutedProbeDecision::PastExit { remaining_ttl } => remaining_ttl,
    };

    let (id, seq, probe_payload, transport_protocol) = match kind {
        RoutedProbeKind::Icmp { id, seq, payload } => (id, seq, payload, None),
        RoutedProbeKind::Transport { protocol } => {
            let Some((id, seq)) = latchet_tun::stack::parse_ipv4_probe_id_seq(&packet) else {
                return;
            };
            (id, seq, Vec::new(), Some(protocol))
        }
    };
    let Some(probe) =
        ctx.network
            .probe_routed(dest_v4, host, id, seq, remaining_ttl, probe_payload)
    else {
        return;
    };
    if !ctx.pings.admit(destination, ttl) {
        return;
    }
    let updates = ctx.updates.clone();
    let pings = Arc::clone(ctx.pings);
    ctx.flows.spawn(async move {
        let outcome = tokio::time::timeout(latchet_tun::ROUTED_PROBE_TIMEOUT, probe)
            .await
            .ok()
            .and_then(|result| result.ok());
        pings.release(destination, ttl);
        let reply = match outcome {
            Some(latchet_tun::RoutedProbeReply::TimeExceeded { hop }) => {
                latchet_tun::stack::time_exceeded(&packet, IpAddr::V4(hop))
            }
            Some(latchet_tun::RoutedProbeReply::Reached {
                payload: reply_payload,
            }) => match transport_protocol {
                None => latchet_tun::stack::echo_reply_with_payload(&packet, &reply_payload),
                Some(17) => latchet_tun::stack::port_unreachable(&packet, destination),
                Some(_) => latchet_tun::stack::tcp_probe_reset(&packet),
            },
            None => None,
        };
        if let Some(reply) = reply {
            let _ = updates.send(StackUpdate::Packet(reply)).await;
        }
    });
}

/// Serves DNS-over-TCP (RFC 1035 §4.2.2) on `stream`: answers mesh names
/// locally from `responder` and forwards refused queries via `forward`.
pub(crate) async fn serve_tcp_dns_stream<S, F>(
    mut stream: S,
    responder: Arc<Mutex<Responder>>,
    forward: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(Vec<u8>) -> Option<PeerFuture<Vec<u8>>>,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const MAX_QUERIES_PER_CONN: usize = 8;
    const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    for _ in 0..MAX_QUERIES_PER_CONN {
        let mut len_buf = [0u8; 2];
        let Ok(Ok(_)) = tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await
        else {
            break;
        };
        let len = u16::from_be_bytes(len_buf) as usize;
        if !(latchet_proto::session::MIN_DNS_MESSAGE_LEN..=latchet_proto::limits::MAX_DNS_QUERY_LEN)
            .contains(&len)
        {
            break;
        }
        let mut query = vec![0u8; len];
        let Ok(Ok(_)) = tokio::time::timeout(IDLE_TIMEOUT, stream.read_exact(&mut query)).await
        else {
            break;
        };
        let local = latchet_tun::lock_responder(&responder).answer(&query, latchet_tun::now_ms());
        let reply = match local {
            Some(ref r) if !latchet_tun::dns::is_refused(r) => local,
            local_refused => match forward(query.clone()) {
                Some(fut) => match tokio::time::timeout(IDLE_TIMEOUT, fut).await {
                    Ok(Ok(answer)) => Some(answer),
                    _ => latchet_tun::dns::servfail_reply(&query),
                },
                None => local_refused,
            },
        };
        let Some(reply) = reply else {
            break;
        };
        let Ok(reply_len) = u16::try_from(reply.len()) else {
            break;
        };
        if stream.write_all(&reply_len.to_be_bytes()).await.is_err()
            || stream.write_all(&reply).await.is_err()
        {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

/// Turns new flows into network streams and associations until shutdown.
#[allow(clippy::too_many_arguments)]
async fn supervise_flows(
    mut events: mpsc::Receiver<Event>,
    network: Arc<dyn PeerNetwork>,
    mut shutdown: watch::Receiver<bool>,
    closed: watch::Sender<bool>,
    mapping: Option<Arc<MappingTable>>,
    updates: mpsc::Sender<StackUpdate>,
    responder: Arc<Mutex<Responder>>,
    block: LocalBlock,
) {
    let mut flows = JoinSet::new();
    let pings = Arc::new(PingSlots::default());
    let dns_slots = Arc::new(tokio::sync::Semaphore::new(64));
    let ready: ReadyStreams = Arc::new(std::sync::Mutex::new(HashMap::new()));
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Tcp(flow)) => {
                    if flow.remote_addr()
                        == SocketAddr::new(IpAddr::V4(block.dns()), latchet_tun::dns::PORT)
                    {
                        let responder = Arc::clone(&responder);
                        let network = Arc::clone(&network);
                        flows.spawn(async move {
                            serve_tcp_dns_stream(flow, responder, move |query| {
                                network.dns_query_exit(query)
                            })
                            .await;
                        });
                    } else {
                        flows.spawn(run_tcp_flow(
                            flow,
                            Arc::clone(&network),
                            mapping.clone(),
                            Arc::clone(&ready),
                        ));
                    }
                }
                Some(Event::Udp(flow)) => {
                    flows.spawn(run_udp_flow(flow, Arc::clone(&network), mapping.clone()));
                }
                Some(Event::Dns {
                    src,
                    src_port,
                    query,
                }) => {
                    let Some(forward) = network.dns_query_exit(query.clone()) else {
                        if let Some(reply) = latchet_tun::dns::servfail_reply(&query) {
                            if let Some(packet) = latchet_tun::stack::udp_dns_reply(
                                block.dns(),
                                src,
                                src_port,
                                &reply,
                            ) {
                                let _ = updates.try_send(StackUpdate::Packet(packet));
                            }
                        }
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&dns_slots).try_acquire_owned() else {
                        continue;
                    };
                    let updates = updates.clone();
                    let dns_addr = block.dns();
                    flows.spawn(async move {
                        let _permit = permit;
                        let wire = match tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            forward,
                        )
                        .await
                        {
                            Ok(Ok(answer)) => Some(answer),
                            _ => latchet_tun::dns::servfail_reply(&query),
                        };
                        if let Some(wire) = wire {
                            if let Some(packet) =
                                latchet_tun::stack::udp_dns_reply(dns_addr, src, src_port, &wire)
                            {
                                let _ = updates.send(StackUpdate::Packet(packet)).await;
                            }
                        }
                    });
                }
                Some(Event::TcpConnect {
                    app,
                    remote,
                    packet,
                }) => {
                    let updates = updates.clone();
                    let network = Arc::clone(&network);
                    let ready = Arc::clone(&ready);
                    let mapping = mapping.clone();
                    flows.spawn(async move {
                        let peer = remote.ip();
                        let mapped = mapped_host(&mapping, peer);
                        let is_exit = mapped.is_none()
                            && network.is_exit_destination(peer, remote.port(), Proto::Tcp);
                        let mut exit_watch = is_exit.then(|| network.exit_watch()).flatten();
                        // A host name behind a route is dialled through its
                        // router, exactly as an undeferred flow would be.
                        let dial = async {
                            match mapped {
                                Some(host) => dial_mapped_tcp(&network, &mapping, &host, remote).await,
                                None => network.dial_tcp(peer, remote.port()).await,
                            }
                        };
                        let dialed = if let Some(ref mut rx) = exit_watch {
                            tokio::select! {
                                res = tokio::time::timeout(std::time::Duration::from_secs(10), dial) => res,
                                _ = rx.changed() => {
                                    let _ = updates.send(StackUpdate::TcpFailed { app, remote }).await;
                                    return;
                                }
                            }
                        } else {
                            tokio::time::timeout(std::time::Duration::from_secs(10), dial).await
                        };
                        match dialed {
                            Ok(Ok(stream)) => {
                                ready
                                    .lock()
                                    .expect("ready streams")
                                    .insert((app, remote), stream);
                                let _ = updates.send(StackUpdate::TcpReady { app, remote }).await;
                            }
                            Ok(Err(error)) => {
                                // Same rule as the system-stack mode: refusals
                                // reset, an unreachable peer stays silent.
                                if !latchet_tun::rewrite::dial_should_stay_silent(&error) {
                                    if let Some(reset) =
                                        latchet_tun::stack::tcp_refused(app, remote, &packet)
                                    {
                                        let _ = updates.send(StackUpdate::Packet(reset)).await;
                                    }
                                }
                                let _ = updates.send(StackUpdate::TcpFailed { app, remote }).await;
                            }
                            Err(_) => {
                                // A timeout stays silent; the application's own
                                // connect timeout is the observable result.
                                let _ = updates.send(StackUpdate::TcpFailed { app, remote }).await;
                            }
                        }
                    });
                }
                Some(Event::Icmp {
                    destination,
                    ttl,
                    packet,
                }) => {
                    let route = network.peer_route(destination);
                    if handle_peer_relay_expiration(
                        route.as_ref(),
                        destination,
                        ttl,
                        &packet,
                        block,
                        &updates,
                    )
                    .await
                    {
                        continue;
                    }
                    if let Some(ping) = network.ping(destination) {
                        if route.is_none() && ttl <= 2 {
                            continue;
                        }
                        if !pings.admit(destination, 0) {
                            continue;
                        }
                        let updates = updates.clone();
                        let pings = Arc::clone(&pings);
                        flows.spawn(async move {
                            let answered =
                                tokio::time::timeout(latchet_tun::EXIT_PING_TIMEOUT, ping)
                                    .await
                                    .is_ok_and(|result| result.is_ok());
                            pings.release(destination, 0);
                            let _ = updates
                                .send(StackUpdate::IcmpReply {
                                    request: packet,
                                    answered,
                                })
                                .await;
                        });
                    } else if let IpAddr::V4(dest_v4) = destination {
                        let Some((id, seq, payload)) = latchet_tun::stack::echo_request(&packet)
                        else {
                            continue;
                        };
                        let payload = payload.to_vec();
                        let host = mapped_host(&mapping, destination);
                        if ttl > 0 && ttl <= latchet_tun::MAX_TRACEROUTE_TTL {
                            let mut ctx = ProbeContext {
                                network: &network,
                                pings: &pings,
                                flows: &mut flows,
                                updates: &updates,
                                block,
                            };
                            dispatch_routed_traceroute(
                                &mut ctx,
                                dest_v4,
                                host.as_deref(),
                                ttl,
                                packet,
                                RoutedProbeKind::Icmp { id, seq, payload },
                            )
                            .await;
                            continue;
                        }
                        let Some(ping) =
                            network.ping_routed(dest_v4, host.as_deref(), id, seq, payload)
                        else {
                            continue;
                        };
                        if !pings.admit(destination, 0) {
                            continue;
                        }
                        let updates = updates.clone();
                        let pings = Arc::clone(&pings);
                        flows.spawn(async move {
                            let reply_payload =
                                tokio::time::timeout(latchet_tun::ROUTED_PROBE_TIMEOUT, ping)
                                    .await
                                    .ok()
                                    .and_then(|result| result.ok());
                            pings.release(destination, 0);
                            if let Some(reply_payload) = reply_payload {
                                if let Some(reply) = latchet_tun::stack::echo_reply_with_payload(
                                    &packet,
                                    &reply_payload,
                                ) {
                                    let _ = updates.send(StackUpdate::Packet(reply)).await;
                                }
                            }
                        });
                    }
                }
                Some(Event::Probe {
                    destination,
                    ttl,
                    protocol,
                    packet,
                }) => {
                    let route = network.peer_route(destination);
                    if handle_peer_relay_expiration(
                        route.as_ref(),
                        destination,
                        ttl,
                        &packet,
                        block,
                        &updates,
                    )
                    .await
                    {
                        continue;
                    }
                    if route.is_some() {
                        let Some(ping) = network.ping(destination) else { continue };
                        let reply = if protocol == 17 {
                            latchet_tun::stack::port_unreachable(&packet, destination)
                        } else {
                            latchet_tun::stack::tcp_probe_reset(&packet)
                        };
                        let Some(reply) = reply else { continue };
                        if !pings.admit(destination, ttl) {
                            continue;
                        }
                        let updates = updates.clone();
                        let pings = Arc::clone(&pings);
                        flows.spawn(async move {
                            let answered =
                                tokio::time::timeout(latchet_tun::EXIT_PING_TIMEOUT, ping)
                                    .await
                                    .is_ok_and(|result| result.is_ok());
                            pings.release(destination, ttl);
                            if answered {
                                let _ = updates.send(StackUpdate::Packet(reply)).await;
                            }
                        });
                    } else if let IpAddr::V4(dest_v4) = destination {
                        if ttl == 0 || ttl > latchet_tun::MAX_TRACEROUTE_TTL {
                            continue;
                        }
                        let host = mapped_host(&mapping, destination);
                        let mut ctx = ProbeContext {
                            network: &network,
                            pings: &pings,
                            flows: &mut flows,
                            updates: &updates,
                            block,
                        };
                        dispatch_routed_traceroute(
                            &mut ctx,
                            dest_v4,
                            host.as_deref(),
                            ttl,
                            packet,
                            RoutedProbeKind::Transport { protocol },
                        )
                        .await;
                    }
                }
                None => break,
            },
            Some(finished) = flows.join_next(), if !flows.is_empty() => {
                if let Err(error) = finished {
                    debug!(%error, "a TUN flow task ended unexpectedly");
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    flows.shutdown().await;
    closed.send_replace(true);
}

/// The name a destination address stands for, when the answerer mapped it.
///
/// A mapped address is not a real one: it is the stand-in the local resolver
/// answered with for a host name a route covers.
fn mapped_host(mapping: &Option<Arc<MappingTable>>, address: IpAddr) -> Option<String> {
    mapping
        .as_ref()
        .and_then(|table| table.lookup_ip(address, latchet_tun::now_ms()))
}

/// Opens a TCP connection to the name behind a mapped address.
async fn dial_mapped_tcp(
    network: &Arc<dyn PeerNetwork>,
    mapping: &Option<Arc<MappingTable>>,
    host: &str,
    remote: SocketAddr,
) -> io::Result<Box<dyn PeerStream>> {
    let port = remote.port();
    // A custom name picks its target now, so a target that went away or a name
    // that moved takes effect for this connection.
    let dial = match network.dial_tcp_name(host, port) {
        Some(dial) => dial,
        None => {
            let router = mapped_router(network, host, Proto::Tcp, port)?;
            network.dial_tcp_host(router, host, port)
        }
    };
    still_mapped(mapping, remote.ip(), host)?;
    dial.await
}

/// Opens a UDP association to the name behind a mapped address.
async fn open_mapped_udp(
    network: &Arc<dyn PeerNetwork>,
    mapping: &Option<Arc<MappingTable>>,
    host: &str,
    remote: SocketAddr,
) -> io::Result<UdpPipes> {
    let port = remote.port();
    let open = match network.open_udp_name(host, port) {
        Some(open) => open,
        None => {
            let router = mapped_router(network, host, Proto::Udp, port)?;
            network.open_udp_host(router, host, port)
        }
    };
    still_mapped(mapping, remote.ip(), host)?;
    open.await
}

/// The router of the route that covers a host name and port.
fn mapped_router(
    network: &Arc<dyn PeerNetwork>,
    host: &str,
    proto: Proto,
    port: u16,
) -> io::Result<NodeId> {
    route_for_hostname(&network.routes(), host, proto, port)
        .map(|route| route.via)
        .ok_or_else(|| {
            io::Error::other(format!(
                "no route allows a connection to {host} on port {port}"
            ))
        })
}

/// Fails when an address stands for the name no more. Asked once the network
/// is picked: a name that went to another network loses its address before
/// that network is picked for it.
fn still_mapped(
    mapping: &Option<Arc<MappingTable>>,
    address: IpAddr,
    host: &str,
) -> io::Result<()> {
    if mapped_host(mapping, address).as_deref() == Some(host) {
        return Ok(());
    }
    Err(io::Error::from(io::ErrorKind::HostUnreachable))
}

/// Serves one terminated TCP connection by copying it to a network stream.
async fn run_tcp_flow(
    mut flow: TcpFlow,
    network: Arc<dyn PeerNetwork>,
    mapping: Option<Arc<MappingTable>>,
    ready: ReadyStreams,
) {
    let remote = flow.remote_addr();
    let local = flow.local_addr();
    let peer = remote.ip();
    let port = remote.port();
    let mapped = mapped_host(&mapping, peer);
    let is_exit = mapped.is_none() && network.is_exit_destination(peer, port, Proto::Tcp);
    let mut exit_watch = if is_exit {
        network.exit_watch().map(|mut rx| {
            let _ = rx.borrow_and_update();
            rx
        })
    } else {
        None
    };
    // The connect handshake already dialled this peer; bridge the stream that
    // established reachability instead of opening a second one.
    let prepared = ready
        .lock()
        .expect("ready streams")
        .remove(&(local, remote));
    let stream = match prepared {
        Some(stream) => Ok(stream),
        None => {
            let dial = async {
                match mapped {
                    Some(host) => dial_mapped_tcp(&network, &mapping, &host, remote).await,
                    None => network.dial_tcp(peer, port).await,
                }
            };
            if let Some(ref mut watch) = exit_watch {
                tokio::select! {
                    biased;
                    _ = watch.changed() => {
                        flow.abort();
                        return;
                    }
                    result = dial => result,
                }
            } else {
                dial.await
            }
        }
    };
    let mut stream = match stream {
        Ok(stream) => stream,
        Err(error) => {
            debug!(%remote, %error, "closing a TUN TCP flow: the peer could not be reached");
            flow.abort();
            return;
        }
    };
    if let Some(mut watch) = exit_watch {
        tokio::select! {
            biased;
            _ = watch.changed() => {
                flow.abort();
            }
            result = flow.bridge(&mut stream) => {
                if let Err(error) = result {
                    debug!(%remote, %error, "a TUN TCP flow ended");
                }
            }
        }
    } else if let Err(error) = flow.bridge(&mut stream).await {
        debug!(%remote, %error, "a TUN TCP flow ended");
    }
}

/// Serves one UDP flow by pumping it through one network association.
async fn run_udp_flow(
    mut flow: UdpFlow,
    network: Arc<dyn PeerNetwork>,
    mapping: Option<Arc<MappingTable>>,
) {
    let remote = flow.remote_addr();
    let peer = remote.ip();
    let port = remote.port();
    let mapped = mapped_host(&mapping, peer);
    let is_exit = mapped.is_none() && network.is_exit_destination(peer, port, Proto::Udp);
    let mut exit_watch = if is_exit {
        network.exit_watch().map(|mut rx| {
            let _ = rx.borrow_and_update();
            rx
        })
    } else {
        None
    };
    let open = async {
        match mapped {
            Some(host) => open_mapped_udp(&network, &mapping, &host, remote).await,
            None => network.open_udp(peer, port).await,
        }
    };
    let pipes = if let Some(ref mut watch) = exit_watch {
        tokio::select! {
            biased;
            _ = watch.changed() => return,
            result = open => result,
        }
    } else {
        open.await
    };
    let mut pipes = match pipes {
        Ok(pipes) => pipes,
        Err(error) => {
            debug!(%remote, %error, "closing a TUN UDP flow: the peer could not be reached");
            return;
        }
    };
    loop {
        tokio::select! {
            biased;
            _ = async {
                match exit_watch.as_mut() {
                    Some(watch) => { let _ = watch.changed().await; }
                    None => std::future::pending::<()>().await,
                }
            } => break,
            datagram = flow.recv() => match datagram {
                Some(payload) => {
                    if pipes.to_network.send(payload).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            payload = pipes.from_network.recv() => match payload {
                Some(payload) => {
                    if flow.send(payload).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
        UdpPacket,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The adapter address of the first candidate block.
    const LOCAL_APP: Ipv4Addr = Ipv4Addr::new(100, 127, 1, 1);
    const OVERLAY: Ipv4Addr = Ipv4Addr::new(100, 127, 0, 0);
    const PREFIX_LEN: u8 = 16;
    /// An address in the pinned range of that block.
    const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(100, 127, 64, 5);

    fn test_block() -> LocalBlock {
        LocalBlock::candidates()[0]
    }
    /// A destination outside the overlay that a route's target covers.
    const ROUTED_TARGET: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 6);
    const WINDOW: u16 = 65535;
    const WAIT: Duration = Duration::from_secs(5);

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "latchet-tun-bridge-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        dir
    }

    fn entry(address: impl Into<IpAddr>, name: &str) -> (IpAddr, String) {
        (address.into(), name.to_owned())
    }

    #[test]
    fn hosts_block_keeps_unrelated_lines_and_is_idempotent() {
        let dir = temp_dir();
        let path = dir.join("hosts");
        std::fs::write(
            &path,
            "127.0.0.1 localhost\n# a comment\n10.1.2.3 legacy.example\n",
        )
        .expect("hosts file");
        let hosts = HostsBlock::new(&path);
        let entries = [entry(Ipv4Addr::new(100, 64, 0, 5), "db.latchet.internal")];
        assert!(hosts.write(&entries).expect("write"));
        let written = std::fs::read_to_string(&path).expect("read");
        assert!(written.contains("127.0.0.1 localhost"));
        assert!(written.contains("# a comment"));
        assert!(written.contains("10.1.2.3 legacy.example"));
        assert!(written.contains("100.64.0.5\tdb.latchet.internal"));
        assert!(written.contains(HOSTS_BEGIN));
        assert!(written.contains(HOSTS_END));

        assert!(
            !hosts.write(&entries).expect("second write"),
            "rewriting the same block must not change the file"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), written);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two daemons on one machine keep separate blocks; an untagged block of
    /// an older version is cleaned up by either.
    #[test]
    fn hosts_blocks_of_two_instances_do_not_touch_each_other() {
        let path = temp_dir().join("hosts");
        std::fs::write(
            &path,
            format!("127.0.0.1 localhost\n{HOSTS_BEGIN}\n100.64.0.9 old.latchet.internal\n{HOSTS_END}\n"),
        )
        .expect("hosts");
        let first = HostsBlock::new(&path).with_instance("aaaaaaaa");
        let second = HostsBlock::new(&path).with_instance("bbbbbbbb");
        let one = vec![(
            IpAddr::from([100, 127, 0, 1]),
            String::from("a.one.internal"),
        )];
        let two = vec![(
            IpAddr::from([100, 128, 0, 1]),
            String::from("b.two.internal"),
        )];
        first.write(&one).expect("first");
        second.write(&[]).expect("second start");
        second.write(&two).expect("second");
        let written = std::fs::read_to_string(&path).expect("hosts");
        assert!(written.contains("a.one.internal"), "{written}");
        assert!(written.contains("b.two.internal"), "{written}");
        assert!(!written.contains("old.latchet.internal"), "{written}");
        assert!(written.contains("127.0.0.1 localhost"));
        second.remove().expect("second stops");
        let written = std::fs::read_to_string(&path).expect("hosts");
        assert!(written.contains("a.one.internal"), "{written}");
        assert!(!written.contains("b.two.internal"), "{written}");
        first.remove().expect("first stops");
        assert_eq!(
            std::fs::read_to_string(&path).expect("hosts"),
            "127.0.0.1 localhost\n"
        );
    }

    /// A daemon that writes its hosts block while another one keeps
    /// rewriting its own still finds its block afterwards: the other never
    /// writes back a file it read before this write.
    ///
    /// Unix only: the lock is taken on the hosts directory, which Windows
    /// cannot open as a file, and one daemon per machine is the Windows
    /// support range.
    #[cfg(unix)]
    #[test]
    fn a_hosts_block_written_while_another_daemon_writes_is_kept() {
        let path = temp_dir().join("hosts");
        for trial in 0..20u8 {
            std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts");
            let busy = HostsBlock::new(&path).with_instance("bbbbbbbb");
            let started = Arc::new(std::sync::Barrier::new(2));
            let writer = {
                let started = Arc::clone(&started);
                std::thread::spawn(move || {
                    started.wait();
                    for round in 0..50u8 {
                        let entries = vec![(
                            IpAddr::from([100, 127, 1, round]),
                            String::from("b.two.internal"),
                        )];
                        busy.write(&entries).expect("write");
                    }
                })
            };
            started.wait();
            std::thread::sleep(std::time::Duration::from_millis(2));
            let once = HostsBlock::new(&path).with_instance("aaaaaaaa");
            once.write(&[(
                IpAddr::from([100, 127, 0, 1]),
                String::from("a.one.internal"),
            )])
            .expect("write");
            writer.join().expect("writer");
            let written = std::fs::read_to_string(&path).expect("hosts");
            assert!(
                written.contains("a.one.internal"),
                "trial {trial}: {written}"
            );
            assert!(
                written.contains("b.two.internal"),
                "trial {trial}: {written}"
            );
        }
    }

    /// A second daemon with --dns=resolv-conf leaves the resolver file to the
    /// first: restoring what each found would bring back a stale answerer.
    #[test]
    fn a_second_daemon_leaves_the_resolver_file_to_the_first() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        let original = "nameserver 1.1.1.1\n";
        std::fs::write(&path, original).expect("resolver file");
        let domains = Domains {
            search: vec![String::from("latchet.internal")],
            route: Vec::new(),
            all_domains: false,
        };
        let first = ResolvBlock::new(&path).with_instance("aaaaaaaa");
        let second = ResolvBlock::new(&path).with_instance("bbbbbbbb");
        assert!(first
            .write(Ipv4Addr::new(100, 127, 255, 53), &domains)
            .expect("first"));
        let by_first = std::fs::read_to_string(&path).expect("resolver file");
        assert!(!second
            .write(Ipv4Addr::new(198, 19, 255, 53), &domains)
            .expect("second"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("resolver file"),
            by_first
        );
        let conflict = second.conflict().expect("a conflict");
        assert!(
            conflict.place.contains("another Latchet daemon"),
            "{conflict:?}"
        );
        assert!(!second.backup_path().exists());
        second.remove().expect("second stops");
        assert_eq!(
            std::fs::read_to_string(&path).expect("resolver file"),
            by_first
        );
        first.remove().expect("first stops");
        assert_eq!(
            std::fs::read_to_string(&path).expect("resolver file"),
            original
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// macOS keeps the resolver runtime files under /private/var/run; a link
    /// there belongs to the system.
    #[cfg(unix)]
    #[test]
    fn a_resolver_file_linked_into_the_macos_run_directory_is_managed_elsewhere() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        std::os::unix::fs::symlink("/private/var/run/resolv.conf", &path).expect("link");
        assert_eq!(
            managed_elsewhere(&path).as_deref(),
            Some("/private/var/run/resolv.conf")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_instance_tag_follows_the_state_directory() {
        use latchet_core::state::StateLocation;
        let one = instance_tag(&StateLocation::directory("/nonexistent/a"));
        let two = instance_tag(&StateLocation::directory("/nonexistent/b"));
        assert_eq!(one.len(), 8);
        assert_ne!(one, two);
        assert_eq!(
            one,
            instance_tag(&StateLocation::directory("/nonexistent/a"))
        );
        assert_eq!(instance_tag(&StateLocation::Memory), "00000000");
    }

    /// The resolver file backup is per instance. The untagged backup of an
    /// older version is not taken over, since nothing tells whose it is, but
    /// the untagged block it left is not restored either.
    #[test]
    fn an_untagged_resolver_backup_is_not_taken_over() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        std::fs::write(&path, "nameserver 10.0.0.1\n").expect("file");
        let legacy = ResolvBlock::new(&path);
        let legacy_backup = legacy.backup_path().to_path_buf();
        legacy
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("older write");
        assert!(legacy_backup.exists());
        let block = ResolvBlock::new(&path).with_instance("aaaaaaaa");
        assert_ne!(block.backup_path(), legacy_backup);
        // A cleanup of this instance leaves the untagged file and backup alone.
        let before = std::fs::read(&path).expect("file");
        assert!(!block.remove().expect("nothing of ours"));
        assert_eq!(std::fs::read(&path).expect("file"), before);
        assert!(legacy_backup.exists());
        block
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("write");
        assert!(legacy_backup.exists());
        let text = std::fs::read_to_string(&path).expect("file");
        assert!(text.contains("latchet[aaaaaaaa]"), "{text}");
        assert!(!text.contains("# latchet: "), "{text}");
        block.remove().expect("remove");
        assert_eq!(
            std::fs::read_to_string(&path).expect("file"),
            "nameserver 10.0.0.1\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A resolver file rewritten after a crash (by DHCP, an administrator)
    /// is newer than the backup the killed run kept: the cleanup keeps it and
    /// drops the backup, and the next write starts from it.
    #[test]
    fn a_resolver_file_rewritten_after_a_crash_is_not_restored_over() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        std::fs::write(&path, "nameserver 10.0.0.1\n").expect("file");
        let block = ResolvBlock::new(&path).with_instance("aaaaaaaa");
        block
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("write");
        assert!(block.backup_path().exists());
        // Killed here; DHCP writes the file anew.
        std::fs::write(&path, "nameserver 10.0.0.2\n").expect("dhcp");
        assert!(!block.remove().expect("stale backup"));
        assert_eq!(
            std::fs::read_to_string(&path).expect("file"),
            "nameserver 10.0.0.2\n"
        );
        assert!(!block.backup_path().exists());

        // The same with the next start writing before any cleanup ran.
        block
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("write");
        std::fs::write(&path, "nameserver 10.0.0.3\n").expect("dhcp");
        block
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("write again");
        block.remove().expect("remove");
        assert_eq!(
            std::fs::read_to_string(&path).expect("file"),
            "nameserver 10.0.0.3\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The cleanup of one daemon does not touch a file another daemon on the
    /// host has its block in.
    #[test]
    fn a_resolver_file_of_another_daemon_is_not_restored_over() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        std::fs::write(&path, "nameserver 10.0.0.1\n").expect("file");
        let mine = ResolvBlock::new(&path).with_instance("aaaaaaaa");
        mine.write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("write");
        // Killed; the file is rewritten, and another daemon takes it.
        std::fs::write(&path, "nameserver 10.0.0.2\n").expect("dhcp");
        let theirs = ResolvBlock::new(&path).with_instance("bbbbbbbb");
        theirs
            .write(Ipv4Addr::new(198, 19, 255, 53), &resolver_domains())
            .expect("theirs");
        let by_them = std::fs::read(&path).expect("file");
        assert!(!mine.remove().expect("not ours"));
        assert_eq!(std::fs::read(&path).expect("file"), by_them);
        assert!(!mine.backup_path().exists());
        assert!(theirs.backup_path().exists());
        theirs.remove().expect("theirs stops");
        assert_eq!(
            std::fs::read_to_string(&path).expect("file"),
            "nameserver 10.0.0.2\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_block_puts_the_full_name_first_on_its_address() {
        let pinned = Ipv4Addr::new(100, 127, 70, 9);
        let other = Ipv4Addr::new(100, 127, 64, 1);
        let text = block(
            "",
            &[
                entry(pinned, "web1.latchet.internal"),
                entry(pinned, "web1"),
                entry(other, "api.latchet.internal"),
                entry(pinned, "web1.latchet.internal"),
            ],
        );
        let lines: Vec<&str> = text.lines().skip(1).take(3).collect();
        assert_eq!(
            lines,
            [
                "100.127.64.1\tapi.latchet.internal",
                "100.127.70.9\tweb1.latchet.internal",
                "100.127.70.9\tweb1",
            ]
        );
    }

    #[test]
    fn hosts_block_replaces_a_previous_block() {
        let dir = temp_dir();
        let path = dir.join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts file");
        let hosts = HostsBlock::new(&path);
        hosts
            .write(&[entry(Ipv4Addr::new(100, 64, 0, 5), "old.latchet.internal")])
            .expect("first write");
        hosts
            .write(&[entry(Ipv4Addr::new(100, 64, 0, 7), "new.latchet.internal")])
            .expect("second write");
        let written = std::fs::read_to_string(&path).expect("read");
        assert_eq!(written.matches(HOSTS_BEGIN).count(), 1);
        assert!(written.contains("100.64.0.7\tnew.latchet.internal"));
        assert!(!written.contains("old.latchet.internal"));
        assert!(written.contains("127.0.0.1 localhost"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_block_removes_a_stale_block_without_an_end_marker() {
        let dir = temp_dir();
        let path = dir.join("hosts");
        let stale =
            format!("127.0.0.1 localhost\n{HOSTS_BEGIN}\n100.64.0.9 stale.latchet.internal\n");
        std::fs::write(&path, stale).expect("hosts file");
        let hosts = HostsBlock::new(&path);
        hosts
            .write(&[entry(Ipv4Addr::new(100, 64, 0, 5), "db.latchet.internal")])
            .expect("write");
        let written = std::fs::read_to_string(&path).expect("read");
        assert!(!written.contains("stale.latchet.internal"));
        assert!(written.contains("127.0.0.1 localhost"));
        assert!(written.contains("100.64.0.5\tdb.latchet.internal"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_block_without_its_end_line_does_not_take_the_lines_after_it() {
        let dir = temp_dir();
        let path = dir.join("hosts");
        let cut = format!(
            "127.0.0.1 localhost\n{HOSTS_BEGIN}\n100.64.0.9\tstale.latchet.internal\n\n# mine\n10.0.0.7 printer\n"
        );
        std::fs::write(&path, cut).expect("hosts file");
        HostsBlock::new(&path)
            .write(&[entry(Ipv4Addr::new(100, 64, 0, 5), "db.latchet.internal")])
            .expect("write");
        let written = std::fs::read_to_string(&path).expect("read");
        assert!(!written.contains("stale.latchet.internal"), "{written}");
        assert!(written.contains("# mine\n10.0.0.7 printer"), "{written}");
        assert!(written.contains("100.64.0.5\tdb.latchet.internal"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_resolver_block_without_its_end_line_keeps_the_original_nameservers() {
        let text = format!(
            "{}\nnameserver 100.127.255.53\nsearch latchet.internal\nnameserver 192.0.2.1\n",
            mark("", RESOLV_BEGIN_TEXT)
        );
        assert_eq!(strip_resolver_managed(&text, ""), "nameserver 192.0.2.1\n");
    }

    #[test]
    fn a_resolver_block_without_search_does_not_take_the_next_nameserver() {
        let text = format!(
            "{}\nnameserver 100.127.255.53\nnameserver 192.0.2.1\n",
            mark("", RESOLV_BEGIN_TEXT)
        );
        assert_eq!(strip_resolver_managed(&text, ""), "nameserver 192.0.2.1\n");
    }

    #[test]
    fn hosts_block_removes_the_block_again() {
        let dir = temp_dir();
        let path = dir.join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts file");
        let hosts = HostsBlock::new(&path);
        hosts
            .write(&[entry(Ipv4Addr::new(100, 64, 0, 5), "db.latchet.internal")])
            .expect("write");
        assert!(hosts.remove().expect("remove"));
        let written = std::fs::read_to_string(&path).expect("read");
        assert!(!written.contains(HOSTS_BEGIN));
        assert!(!written.contains("db.latchet.internal"));
        assert!(written.contains("127.0.0.1 localhost"));
        assert!(!hosts.remove().expect("second remove"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hosts_block_skips_names_that_could_add_lines() {
        let dir = temp_dir();
        let path = dir.join("hosts");
        let hosts = HostsBlock::new(&path);
        hosts
            .write(&[
                entry(Ipv4Addr::new(100, 64, 0, 5), "db.latchet.internal"),
                entry(Ipv4Addr::new(100, 64, 0, 6), "bad name\n100.64.0.9 evil"),
                entry(Ipv4Addr::new(100, 64, 0, 7), "UPPER.latchet.internal"),
                entry(Ipv4Addr::new(100, 64, 0, 8), ""),
                entry(Ipv4Addr::UNSPECIFIED, "zero.latchet.internal"),
            ])
            .expect("write");
        let written = std::fs::read_to_string(&path).expect("read");
        assert!(written.contains("db.latchet.internal"));
        assert!(!written.contains("evil"));
        assert!(!written.contains("UPPER"));
        assert!(!written.contains("zero.latchet.internal"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Default)]
    struct FakeRunner {
        commands: Mutex<Vec<(String, Vec<String>)>>,
        failing: Mutex<bool>,
    }

    impl FakeRunner {
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.commands.lock().expect("runner lock").clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            self.commands
                .lock()
                .expect("runner lock")
                .push((program.to_owned(), args.to_vec()));
            Ok(CommandOutput {
                success: !*self.failing.lock().expect("runner lock"),
                stdout: String::new(),
                stderr: String::from("RTNETLINK answers: Operation not permitted"),
            })
        }
    }

    /// The resets of a bridge without a packet loop.
    fn no_packets() -> Resets {
        latchet_tun::resets::channel().0
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// The resolver block puts the answerer first, merges the search domains the
    /// machine already had, and leaves everything else in place.
    #[test]
    fn resolv_block_answers_for_the_suffix_and_keeps_the_rest() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        let original = "nameserver 1.1.1.1\nsearch corp.example\noptions timeout:2\n";
        std::fs::write(&path, original).expect("resolver file");
        let block = ResolvBlock::new(&path);
        let suffixes = Domains {
            search: vec![String::from("latchet.internal")],
            route: Vec::new(),
            all_domains: false,
        };
        assert!(block
            .write(Ipv4Addr::new(100, 127, 255, 53), &suffixes)
            .expect("write"));
        let written = std::fs::read_to_string(&path).expect("read");
        assert!(written.contains(RESOLV_BEGIN));
        assert!(written.contains(RESOLV_END));
        assert!(written.contains("nameserver 100.127.255.53"));
        assert!(written.contains("search latchet.internal corp.example"));
        assert!(written.contains("nameserver 1.1.1.1"));
        assert!(written.contains("options timeout:2"));
        // Only the merged search directive remains: a resolver lets the last one
        // win, so a second line would silently drop the suffix.
        assert_eq!(written.matches("\nsearch ").count(), 1);
        // Writing the same thing again changes nothing.
        assert!(!block
            .write(Ipv4Addr::new(100, 127, 255, 53), &suffixes)
            .expect("second write"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Removing the block restores the exact bytes the file had before the first
    /// write, and leaves no backup behind.
    #[test]
    fn resolv_block_restores_the_original_bytes() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        let original = "nameserver 1.1.1.1\nsearch corp.example\n# a comment\n";
        std::fs::write(&path, original).expect("resolver file");
        let block = ResolvBlock::new(&path);
        block
            .write(
                Ipv4Addr::new(100, 127, 255, 53),
                &Domains {
                    search: vec![String::from("latchet.internal")],
                    route: Vec::new(),
                    all_domains: false,
                },
            )
            .expect("write");
        assert_ne!(std::fs::read(&path).expect("read"), original.as_bytes());
        assert!(block.remove().expect("remove"));
        assert_eq!(std::fs::read(&path).expect("read"), original.as_bytes());
        assert!(!block.backup_path().exists());
        assert!(!block.remove().expect("second remove"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run that was killed before its cleanup left the backup behind; the next
    /// write uses the backup as the original, so the restore is still exact.
    #[test]
    fn a_stale_backup_still_restores_the_original() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        let original = "nameserver 1.1.1.1\n";
        std::fs::write(&path, original).expect("resolver file");
        let first = ResolvBlock::new(&path);
        first
            .write(
                Ipv4Addr::new(100, 127, 255, 53),
                &Domains {
                    search: vec![String::from("latchet.internal")],
                    route: Vec::new(),
                    all_domains: false,
                },
            )
            .expect("write");
        // Simulate a crash: the backup exists and the file is the rewritten one.
        let second = ResolvBlock::new(&path);
        second
            .write(
                Ipv4Addr::new(100, 127, 255, 53),
                &Domains {
                    search: vec![String::from("other.internal")],
                    route: Vec::new(),
                    all_domains: false,
                },
            )
            .expect("second write");
        assert!(std::fs::read_to_string(&path)
            .expect("read")
            .contains("other.internal"));
        second.remove().expect("remove");
        assert_eq!(std::fs::read(&path).expect("read"), original.as_bytes());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bridge without DNS leaves the resolver file alone.
    #[test]
    fn a_resolver_file_is_untouched_without_dns() {
        let dir = temp_dir();
        let path = dir.join("resolv.conf");
        let original = "nameserver 1.1.1.1\n";
        std::fs::write(&path, original).expect("resolver file");
        let block = ResolvBlock::new(&path);
        assert!(!block.remove().expect("remove"));
        assert_eq!(std::fs::read(&path).expect("read"), original.as_bytes());
        assert!(!block.backup_path().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn resolver_domains() -> Domains {
        Domains {
            search: vec![String::from("latchet.internal")],
            route: vec![String::from("latchet.internal")],
            all_domains: false,
        }
    }

    /// A resolver file that cannot be written, or that is a link into
    /// another program's runtime directory, is left alone: no error, nothing
    /// written, and the reason is kept for the user.
    #[test]
    fn a_resolver_file_that_cannot_be_used_is_left_alone_and_explained() {
        let dir = temp_dir();
        // A path below a regular file can be neither read nor written.
        let file = dir.join("plain");
        std::fs::write(&file, "x").expect("file");
        let blocked = ResolvBlock::new(file.join("resolv.conf"));
        assert!(!blocked
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("not an error"));
        let conflict = blocked.conflict().expect("a conflict");
        assert!(conflict.place.contains("resolv.conf"), "{conflict:?}");
        assert!(!conflict.place.contains("os error"), "{conflict:?}");

        #[cfg(unix)]
        {
            let link = dir.join("resolv.conf");
            std::os::unix::fs::symlink("/run/latchet-test-managed/stub-resolv.conf", &link)
                .expect("symlink");
            let managed = ResolvBlock::new(&link);
            assert!(!managed
                .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
                .expect("not an error"));
            let conflict = managed.conflict().expect("a conflict");
            assert!(
                conflict.place.contains("/run/latchet-test-managed"),
                "{conflict:?}"
            );
            assert!(!dir.join("resolv.conf.latchet.bak").exists());
        }

        // A normal file is used and leaves no conflict behind.
        let plain = dir.join("normal.conf");
        std::fs::write(&plain, "nameserver 10.0.0.1\n").expect("file");
        let used = ResolvBlock::new(&plain);
        assert!(used
            .write(Ipv4Addr::new(100, 127, 255, 53), &resolver_domains())
            .expect("write"));
        assert!(used.conflict().is_none());
        used.remove().expect("remove");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A backup left by a crashed run, with the resolver file since turned
    /// into a link to another program's file: the backup is dropped and the
    /// other program's file is not written.
    #[cfg(unix)]
    #[test]
    fn a_stale_backup_is_not_restored_through_a_link_to_another_program() {
        let dir = temp_dir();
        let link = dir.join("resolv.conf");
        std::os::unix::fs::symlink("/run/latchet-test-managed/stub-resolv.conf", &link)
            .expect("symlink");
        let block = ResolvBlock::new(&link);
        std::fs::write(block.backup_path(), "nameserver 10.0.0.1\n").expect("backup");
        assert!(!block.remove().expect("remove"));
        assert!(!block.backup_path().exists());
        assert!(!Path::new("/run/latchet-test-managed/stub-resolv.conf").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only lines outside the block that give one of our names another
    /// address are claims, with their numbers.
    #[test]
    fn hosts_claims_name_the_foreign_lines_outside_the_block() {
        let path = temp_dir().join("hosts");
        std::fs::write(
            &path,
            "127.0.0.1 localhost\n10.9.9.9 db other # note\n10.9.9.8 DB.latchet.internal\n10.1.1.1 unrelated\n",
        )
        .expect("hosts");
        let hosts = HostsBlock::new(&path);
        let ours = vec![
            entry([100, 127, 4, 4], "db"),
            entry([100, 127, 4, 4], "db.latchet.internal"),
            entry([100, 127, 4, 5], "same"),
        ];
        hosts.write(&ours).expect("write");
        let claims = hosts.claims(&ours).expect("claims");
        let found: Vec<(usize, &str)> = claims
            .iter()
            .map(|claim| (claim.line, claim.name.as_str()))
            .collect();
        assert_eq!(found, vec![(2, "db"), (3, "db.latchet.internal")]);
        // Our own block is never a claim against itself.
        assert!(claims
            .iter()
            .all(|claim| claim.address != IpAddr::from([100, 127, 4, 4])));
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    /// The block of another daemon on the machine is not a foreign line, and
    /// the daemon that comes second can tell the names are shared.
    #[test]
    fn another_daemons_block_is_not_a_claim() {
        let path = temp_dir().join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").expect("hosts");
        let first = HostsBlock::new(&path).with_instance("aaaa1111");
        let second = HostsBlock::new(&path).with_instance("bbbb2222");
        first
            .write(&[entry([198, 19, 0, 2], "db.latchet.internal")])
            .expect("first");
        let ours = vec![entry([100, 127, 0, 2], "db.latchet.internal")];
        second.write(&ours).expect("second");
        assert!(second.claims(&ours).expect("claims").is_empty());
        assert!(second.shares_names_with_other_instance(&ours));
        assert!(first.shares_names_with_other_instance(&ours));
        // A line outside any block is still a claim.
        let mut text = std::fs::read_to_string(&path).expect("read");
        text.push_str("10.9.9.9 db.latchet.internal\n");
        std::fs::write(&path, text).expect("write");
        let claims = second.claims(&ours).expect("claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].address, IpAddr::from([10, 9, 9, 9]));
        // Removing one block leaves the other.
        first.remove().expect("remove");
        assert!(!second.shares_names_with_other_instance(&ours));
        let _ = std::fs::remove_dir_all(path.parent().expect("dir"));
    }

    #[test]
    fn route_plan_masks_the_network_address() {
        let plan = RoutePlan::new(Ipv4Addr::new(100, 64, 0, 5), 10, "latchet0").expect("plan");
        assert_eq!(plan.cidr(), "100.64.0.0/10");
        let wide = RoutePlan::new(Ipv4Addr::new(198, 51, 100, 1), 24, "latchet1").expect("plan");
        assert_eq!(wide.cidr(), "198.51.100.0/24");
        assert!(RoutePlan::new(OVERLAY, 33, "latchet0").is_err());
        assert!(RoutePlan::new(OVERLAY, PREFIX_LEN, "").is_err());
    }

    /// The bridge routes exactly its local block, one route for all of it.
    #[test]
    fn the_block_route_covers_the_whole_block_and_nothing_else() {
        for block in LocalBlock::candidates() {
            let plan = RoutePlan::block(block, "latchet0").expect("plan");
            assert_eq!(plan.cidr(), block.to_string());
        }
        let plan = RoutePlan::block(test_block(), "latchet0").expect("plan");
        assert_eq!(
            plan.command_for(RouteTool::Ip, true).1,
            strings(&[
                "route",
                "replace",
                "100.127.0.0/16",
                "dev",
                "latchet0",
                "metric",
                "1024"
            ])
        );
    }

    /// Route targets come and go with the network map: their routes follow,
    /// and a route that stays is not touched again.
    #[test]
    fn peer_host_routes_follow_the_map() {
        let runner = FakeRunner::default();
        let plan = |last: u8| {
            RoutePlan::new(Ipv4Addr::new(10, 235, 0, last), 32, "latchet0").expect("plan")
        };
        let mut installed = Vec::new();
        sync_routes_with(
            RouteTool::Ip,
            &mut installed,
            vec![plan(2), plan(3)],
            &runner,
            &no_packets(),
            &OverlayAddresses::default(),
        );
        sync_routes_with(
            RouteTool::Ip,
            &mut installed,
            vec![plan(3), plan(4)],
            &runner,
            &no_packets(),
            &OverlayAddresses::default(),
        );
        let calls: Vec<String> = runner
            .calls()
            .into_iter()
            .map(|(_, args)| args[1..3].join(" "))
            .collect();
        assert_eq!(
            calls,
            [
                "replace 10.235.0.2/32",
                "replace 10.235.0.3/32",
                "replace 10.235.0.4/32",
                "del 10.235.0.2/32"
            ]
        );
        let mut left: Vec<String> = installed.iter().map(RoutePlan::cidr).collect();
        left.sort();
        assert_eq!(left, ["10.235.0.3/32", "10.235.0.4/32"]);
    }

    /// netsh routes exist for the running system only, carry the metric on
    /// the add, and the delete names the same prefix and interface.
    #[test]
    fn netsh_route_plans_are_for_the_running_system_only() {
        let plan = RoutePlan::new(Ipv4Addr::new(100, 64, 0, 9), 32, "latchet0").expect("plan");
        let (program, add) = plan.command_for(RouteTool::Netsh, true);
        assert!(program.ends_with("netsh.exe"));
        assert_eq!(
            add,
            strings(&[
                "interface",
                "ipv4",
                "add",
                "route",
                "prefix=100.64.0.9/32",
                "interface=latchet0",
                "metric=1024",
                "store=active",
            ])
        );
        let (_, delete) = plan.command_for(RouteTool::Netsh, false);
        assert_eq!(
            delete,
            strings(&[
                "interface",
                "ipv4",
                "delete",
                "route",
                "prefix=100.64.0.9/32",
                "interface=latchet0",
                "store=active",
            ])
        );
        let v6 = RoutePlan::new_v6("fd81:a0f3:8d5a:1::".parse().expect("v6"), 64, "latchet0")
            .expect("plan");
        let (_, add6) = v6.command_for(RouteTool::Netsh, true);
        assert_eq!(add6[1], "ipv6");
        assert_eq!(add6[4], "prefix=fd81:a0f3:8d5a:1::/64");
    }

    /// macOS has no metric and no replace: a peer is a host route and a range
    /// a network route, both bound to the utun device, and the delete names
    /// the same route as the add.
    #[test]
    fn bsd_route_plans_bind_hosts_and_networks_to_the_device() {
        let line = |plan: &RoutePlan, add: bool| {
            let (program, args) = plan.command_for(RouteTool::Bsd, add);
            format!("{program} {}", args.join(" "))
        };
        let peer = RoutePlan::new(Ipv4Addr::new(10, 235, 0, 2), 32, "utun5").expect("plan");
        assert_eq!(
            line(&peer, true),
            "route -n add -inet -host 10.235.0.2 -interface utun5"
        );
        assert_eq!(
            line(&peer, false),
            "route -n delete -inet -host 10.235.0.2 -interface utun5"
        );
        let block = RoutePlan::block(test_block(), "utun5").expect("plan");
        assert_eq!(
            line(&block, true),
            "route -n add -inet -net 100.127.0.0/16 -interface utun5"
        );
        let mapped = RoutePlan::new_v6(HOST_MAPPING_IPV6_NET, HOST_MAPPING_IPV6_PREFIX, "utun5")
            .expect("plan");
        assert_eq!(
            line(&mapped, false),
            format!(
                "route -n delete -inet6 -net {HOST_MAPPING_IPV6_NET}/{HOST_MAPPING_IPV6_PREFIX} -interface utun5"
            )
        );
        let (program, args) = ipv6_address_command(
            RouteTool::Bsd,
            "utun5",
            "fd88:833a:6602:7b4e::1".parse().expect("address"),
            48,
        );
        assert_eq!(
            format!("{program} {}", args.join(" ")),
            "ifconfig utun5 inet6 fd88:833a:6602:7b4e::1/48 alias"
        );
    }

    /// The address of a network that came back brings a route of its own.
    #[test]
    fn connections_stay_when_a_network_comes_back() {
        let back = Ipv6Addr::new(0xfd88, 0x833a, 0x6602, 0, 0, 0, 0, 1);
        let other = Ipv6Addr::new(0xfd99, 0x833a, 0x6602, 0, 0, 0, 0, 1);
        let half = |address| RoutePlan::new_v6(address, 49, "latchet0").expect("plan");
        let mut installed = vec![half(back), half(other)];
        let (resets, mut requests) = latchet_tun::resets::channel();
        let mut addresses = OverlayAddresses::default();
        addresses.sync(&FakeRunner::default(), "latchet0", &[back], &resets);
        let routes = std::thread::spawn(move || {
            let runner = FakeRunner::default();
            sync_routes(&mut installed, vec![], &runner, &resets, &addresses);
        });
        let request = requests.blocking_recv().expect("a request");
        assert!(!request.covers(back.into()));
        assert!(request.covers(other.into()));
        drop(request);
        routes.join().expect("routes");
    }

    /// The peer routes follow the map with the BSD tool exactly as with `ip`.
    #[test]
    fn bsd_peer_host_routes_follow_the_map() {
        let runner = FakeRunner::default();
        let plan =
            |last: u8| RoutePlan::new(Ipv4Addr::new(10, 235, 0, last), 32, "utun5").expect("plan");
        let mut installed: Vec<RoutePlan> = Vec::new();
        sync_routes_with(
            RouteTool::Bsd,
            &mut installed,
            vec![plan(2), plan(3)],
            &runner,
            &no_packets(),
            &OverlayAddresses::default(),
        );
        sync_routes_with(
            RouteTool::Bsd,
            &mut installed,
            vec![plan(3), plan(4)],
            &runner,
            &no_packets(),
            &OverlayAddresses::default(),
        );
        let lines: Vec<String> = runner
            .calls()
            .into_iter()
            .map(|(program, args)| format!("{program} {}", args.join(" ")))
            .collect();
        assert_eq!(
            lines,
            [
                "route -n add -inet -host 10.235.0.2 -interface utun5",
                "route -n add -inet -host 10.235.0.3 -interface utun5",
                "route -n add -inet -host 10.235.0.4 -interface utun5",
                "route -n delete -inet -host 10.235.0.2 -interface utun5",
            ]
        );
    }

    #[test]
    fn a_block_route_is_added_with_its_rule() {
        let block = LocalBlock::candidate(Ipv4Addr::new(100, 127, 0, 0)).expect("block");
        let plan = RoutePlan::block(block, "latchet0").expect("plan");
        let runner = FakeRunner::default();
        plan.add_with(RouteTool::Ip, &runner).expect("add");
        let lines: Vec<String> = runner
            .calls()
            .into_iter()
            .map(|(program, args)| format!("{program} {}", args.join(" ")))
            .collect();
        assert_eq!(
            lines[0],
            "ip rule del to 100.127.0.0/16 lookup main pref 5200"
        );
        assert!(lines.contains(&String::from(
            "ip rule add to 100.127.0.0/16 lookup main pref 5200"
        )));
        assert!(lines
            .last()
            .expect("call")
            .starts_with("ip route replace 100.127.0.0/16 dev latchet0"));
        assert!(RoutePlan::new(OVERLAY, PREFIX_LEN, "latchet0")
            .expect("plan")
            .rule_command(RouteTool::Ip, true)
            .is_none());
        assert!(plan.rule_command(RouteTool::Bsd, true).is_none());
    }

    /// Answers `ip rule del` like the kernel: the rules in `present` exist
    /// once, every other deletion finds nothing. `routes` are the destinations
    /// the main table has a route for; `denial` is what a failing deletion says.
    struct RuleTable {
        present: Mutex<Vec<String>>,
        routes: Vec<String>,
        permitted: bool,
        denial: &'static str,
    }

    impl RuleTable {
        fn new(present: Vec<String>, permitted: bool) -> Self {
            Self {
                present: Mutex::new(present),
                routes: Vec::new(),
                permitted,
                denial: "RTNETLINK answers: Operation not permitted",
            }
        }
    }

    impl CommandRunner for RuleTable {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            if let Some(cidr) = line
                .strip_prefix("ip route show exact ")
                .or_else(|| line.strip_prefix("ip -6 route show exact "))
            {
                return Ok(CommandOutput {
                    success: true,
                    stdout: if self.routes.iter().any(|route| route == cidr) {
                        format!("{cidr} dev latchet1 scope link\n")
                    } else {
                        String::new()
                    },
                    stderr: String::new(),
                });
            }
            let mut present = self.present.lock().expect("runner lock");
            let (success, stderr) = if !self.permitted {
                (false, self.denial)
            } else if let Some(at) = present.iter().position(|rule| *rule == line) {
                present.remove(at);
                (true, "")
            } else {
                (false, "RTNETLINK answers: No such file or directory")
            };
            Ok(CommandOutput {
                success,
                stdout: String::new(),
                stderr: stderr.to_owned(),
            })
        }
    }

    /// A killed run's rule is removed by the next start even when that start
    /// has another block, and a similar rule of someone else stays.
    #[test]
    fn a_killed_runs_bypass_rule_is_removed_at_the_next_start() {
        let dir = temp_dir();
        let block = LocalBlock::candidate(Ipv4Addr::new(100, 127, 0, 0)).expect("block");
        let plan = RoutePlan::block(block, "latchet0")
            .expect("plan")
            .with_rule_record(Some(&dir));
        let ours = "ip rule del to 100.127.0.0/16 lookup main pref 5200";
        let table = RuleTable::new(
            vec![
                ours.to_owned(),
                "ip rule del to 100.127.0.0/16 lookup main pref 5300".to_owned(),
                "ip rule del to 198.19.0.0/16 lookup main pref 5200".to_owned(),
            ],
            true,
        );
        plan.add_with(RouteTool::Ip, &FakeRunner::default())
            .expect("add");
        assert_eq!(
            std::fs::read_to_string(dir.join(RULE_RECORD_FILE)).expect("record"),
            "100.127.0.0/16\n"
        );
        // The run is killed here: the record stays. The next start removes it.
        remove_recorded_rules_with(RouteTool::Ip, &dir, &table);
        let left = table.present.lock().expect("runner lock").clone();
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(!left.iter().any(|rule| rule == ours));
        assert!(!dir.join(RULE_RECORD_FILE).exists());
    }

    #[test]
    fn a_clean_removal_forgets_the_rule_and_a_denied_one_is_kept() {
        let dir = temp_dir();
        let block = LocalBlock::candidate(Ipv4Addr::new(100, 127, 0, 0)).expect("block");
        let plan = RoutePlan::block(block, "latchet0")
            .expect("plan")
            .with_rule_record(Some(&dir));
        plan.add_with(RouteTool::Ip, &FakeRunner::default())
            .expect("add");
        let denied = RuleTable::new(Vec::new(), false);
        remove_recorded_rules_with(RouteTool::Ip, &dir, &denied);
        assert!(
            dir.join(RULE_RECORD_FILE).exists(),
            "kept for a start that may"
        );
        plan.remove_with(RouteTool::Ip, &FakeRunner::default())
            .expect("remove");
        assert!(!dir.join(RULE_RECORD_FILE).exists());
    }

    /// A failure that is not "no such rule" keeps the note, whatever words the
    /// tool used for it: a translated or unusual message must not make the
    /// rule unreachable for a start that has the rights.
    #[test]
    fn only_a_missing_rule_forgets_the_note() {
        for (denial, kept) in [
            ("RTNETLINK answers: Operation not permitted", true),
            ("RTNETLINK answers: Operation nicht erlaubt", true),
            ("Permission denied", true),
            ("RTNETLINK answers: No such file or directory", false),
        ] {
            let dir = temp_dir();
            std::fs::write(dir.join(RULE_RECORD_FILE), "100.127.0.0/16\n").expect("record");
            let mut table = RuleTable::new(Vec::new(), false);
            table.denial = denial;
            remove_recorded_rules_with(RouteTool::Ip, &dir, &table);
            assert_eq!(dir.join(RULE_RECORD_FILE).exists(), kept, "{denial}");
        }
    }

    /// The rule of a block that a live device routes belongs to that device's
    /// node, not to the killed run the note is from.
    #[test]
    fn a_rule_of_a_block_another_node_routes_is_not_removed() {
        let dir = temp_dir();
        std::fs::write(
            dir.join(RULE_RECORD_FILE),
            "100.127.0.0/16\nfd81:a0f3:8d5a::/64\n198.19.0.0/16\n",
        )
        .expect("record");
        let theirs = "ip rule del to 100.127.0.0/16 lookup main pref 5200";
        let theirs6 = "ip -6 rule del to fd81:a0f3:8d5a::/64 lookup main pref 5200";
        let stale = "ip rule del to 198.19.0.0/16 lookup main pref 5200";
        let mut table = RuleTable::new(
            vec![theirs.to_owned(), theirs6.to_owned(), stale.to_owned()],
            true,
        );
        table.routes = vec![
            String::from("100.127.0.0/16"),
            String::from("fd81:a0f3:8d5a::/64"),
        ];
        remove_recorded_rules_with(RouteTool::Ip, &dir, &table);
        let left = table.present.lock().expect("runner lock").clone();
        assert!(left.contains(&theirs.to_owned()), "{left:?}");
        assert!(!left.contains(&stale.to_owned()), "{left:?}");
        assert!(!dir.join(RULE_RECORD_FILE).exists());
    }

    /// A route that cannot be added takes back the note and the rule this
    /// call wrote, so the next start does not delete a rule that a node using
    /// the block by then owns.
    #[test]
    fn a_failed_route_add_takes_back_its_rule_and_note() {
        let dir = temp_dir();
        let block = LocalBlock::candidate(Ipv4Addr::new(100, 127, 0, 0)).expect("block");
        let plan = RoutePlan::block(block, "latchet0")
            .expect("plan")
            .with_rule_record(Some(&dir));
        let calls = FailingRoute::default();
        let error = plan
            .add_with(RouteTool::Ip, &calls)
            .expect_err("route fails");
        assert!(error.to_string().contains("route"), "{error}");
        assert!(!dir.join(RULE_RECORD_FILE).exists());
        let seen = calls.calls.lock().expect("runner lock").clone();
        let adds = seen.iter().filter(|l| l.starts_with("ip rule add")).count();
        // One deletion before the add, one after the failure.
        let dels = seen.iter().filter(|l| l.starts_with("ip rule del")).count();
        assert_eq!(adds, 1, "{seen:?}");
        assert!(dels >= 2, "{seen:?}");
        assert!(seen.last().expect("call").starts_with("ip rule del"));
    }

    /// The same when another table shadows the route and the rule that would
    /// keep it first could not be added: nothing of this call is left, and no
    /// rule is deleted that this call did not add.
    #[test]
    fn a_shadowed_block_leaves_no_note() {
        let dir = temp_dir();
        let block = LocalBlock::candidate(Ipv4Addr::new(100, 127, 0, 0)).expect("block");
        let plan = RoutePlan::block(block, "latchet0")
            .expect("plan")
            .with_rule_record(Some(&dir));
        let runner = NoRuleRunner {
            selected: "100.127.0.1 dev tailscale0",
            calls: Mutex::default(),
        };
        let error = plan.add_with(RouteTool::Ip, &runner).expect_err("shadowed");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(!dir.join(RULE_RECORD_FILE).exists());
    }

    /// Everything succeeds except `ip route replace`.
    #[derive(Default)]
    struct FailingRoute {
        calls: Mutex<Vec<String>>,
    }

    impl CommandRunner for FailingRoute {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            let success = !line.contains("route replace");
            self.calls.lock().expect("runner lock").push(line);
            Ok(CommandOutput {
                success,
                stdout: String::new(),
                stderr: String::from("RTNETLINK answers: Device or resource busy"),
            })
        }
    }

    /// Rule additions fail; `ip route get` answers with `selected`.
    struct NoRuleRunner {
        selected: &'static str,
        calls: Mutex<Vec<String>>,
    }

    impl CommandRunner for NoRuleRunner {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            let line = format!("{program} {}", args.join(" "));
            let stdout = if line.contains("route get") {
                self.selected.to_owned()
            } else {
                String::new()
            };
            let success = !line.contains("rule ");
            self.calls.lock().expect("runner lock").push(line);
            Ok(CommandOutput {
                success,
                stdout,
                stderr: String::from("denied"),
            })
        }
    }

    #[test]
    fn a_shadowed_block_route_is_an_error_when_its_rule_cannot_be_added() {
        let block = LocalBlock::candidate(Ipv4Addr::new(100, 127, 0, 0)).expect("block");
        let plan = RoutePlan::block(block, "latchet0").expect("plan");
        let shadowed = NoRuleRunner {
            selected: "100.127.0.0 dev tailscale0 table 52",
            calls: Mutex::default(),
        };
        let error = plan
            .add_with(RouteTool::Ip, &shadowed)
            .expect_err("a shadowed route must fail");
        assert!(error.to_string().contains("shadows"), "{error}");
        let calls = shadowed.calls.lock().expect("runner lock");
        assert!(calls.last().expect("call").starts_with("ip route del"));

        let clear = NoRuleRunner {
            selected: "local 100.127.0.0 dev latchet0 src 100.127.0.1",
            calls: Mutex::default(),
        };
        plan.add_with(RouteTool::Ip, &clear)
            .expect("an unshadowed route works without the rule");
    }

    #[test]
    fn route_plan_adds_and_removes_through_the_runner() {
        let plan = RoutePlan::new(OVERLAY, PREFIX_LEN, "latchet0").expect("plan");
        let runner = FakeRunner::default();
        plan.add_with(RouteTool::Ip, &runner).expect("add");
        plan.remove_with(RouteTool::Ip, &runner).expect("remove");
        let calls = runner.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "ip");
        assert_eq!(
            calls[0].1,
            strings(&[
                "route",
                "replace",
                "100.127.0.0/16",
                "dev",
                "latchet0",
                "metric",
                "1024"
            ])
        );
        assert_eq!(
            calls[1].1,
            strings(&[
                "route",
                "del",
                "100.127.0.0/16",
                "dev",
                "latchet0",
                "metric",
                "1024"
            ])
        );

        let failing = FakeRunner::default();
        *failing.failing.lock().expect("runner lock") = true;
        let error = plan
            .add(&failing)
            .expect_err("a failed command must be an error");
        assert!(error.to_string().contains("Operation not permitted"));
    }
    struct PacketSide {
        to_bridge: mpsc::UnboundedSender<Vec<u8>>,
        from_bridge: mpsc::UnboundedReceiver<Vec<u8>>,
    }

    struct AppIo {
        inbound: mpsc::UnboundedReceiver<Vec<u8>>,
        outbound: mpsc::UnboundedSender<Vec<u8>>,
    }

    fn packet_pair() -> (AppIo, PacketSide) {
        let (app_to_bridge, bridge_inbound) = mpsc::unbounded_channel();
        let (bridge_outbound, bridge_to_app) = mpsc::unbounded_channel();
        let io = AppIo {
            inbound: bridge_inbound,
            outbound: bridge_outbound,
        };
        let app = PacketSide {
            to_bridge: app_to_bridge,
            from_bridge: bridge_to_app,
        };
        (io, app)
    }

    impl AsyncRead for AppIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.inbound.poll_recv(cx) {
                Poll::Ready(Some(packet)) => {
                    if buf.remaining() < packet.len() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "packet does not fit the read buffer",
                        )));
                    }
                    buf.put_slice(&packet);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(None) => Poll::Ready(Ok(())),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for AppIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.outbound.send(buf.to_vec()) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(_) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "the application side is gone",
                ))),
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl IpPacketIo for AppIo {}

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TcpInfo {
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct UdpInfo {
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    }

    impl PacketSide {
        fn send(&self, packet: Vec<u8>) {
            self.to_bridge.send(packet).expect("the bridge is gone");
        }

        async fn expect_tcp(&mut self, wanted: impl Fn(&TcpInfo) -> bool) -> TcpInfo {
            let deadline = tokio::time::Instant::now() + WAIT;
            loop {
                let packet = tokio::time::timeout_at(deadline, self.from_bridge.recv())
                    .await
                    .expect("timed out waiting for a TCP packet")
                    .expect("the bridge stopped");
                if let Some(info) = parse_tcp(&packet) {
                    if wanted(&info) {
                        return info;
                    }
                }
            }
        }

        async fn expect_udp(&mut self, wanted: impl Fn(&UdpInfo) -> bool) -> UdpInfo {
            let deadline = tokio::time::Instant::now() + WAIT;
            loop {
                let packet = tokio::time::timeout_at(deadline, self.from_bridge.recv())
                    .await
                    .expect("timed out waiting for a UDP packet")
                    .expect("the bridge stopped");
                if let Some(info) = parse_udp(&packet) {
                    if wanted(&info) {
                        return info;
                    }
                }
            }
        }
    }

    struct UdpSide {
        to_network: mpsc::Receiver<Vec<u8>>,
        from_network: mpsc::Sender<Vec<u8>>,
    }

    struct FakeNetwork {
        dials: mpsc::UnboundedSender<tokio::io::DuplexStream>,
        targets: mpsc::UnboundedSender<(Ipv4Addr, u16)>,
        udp: mpsc::UnboundedSender<UdpSide>,
        fail_dial: AtomicBool,
        lose: AtomicBool,
    }

    /// A stream whose connection to the node is lost.
    struct Lost;

    impl tokio::io::AsyncRead for Lost {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
        }
    }

    impl tokio::io::AsyncWrite for Lost {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// The fake network plus the receivers of what the bridge dialled.
    type FakeNetworkParts = (
        Arc<FakeNetwork>,
        mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
        mpsc::UnboundedReceiver<(Ipv4Addr, u16)>,
        mpsc::UnboundedReceiver<UdpSide>,
    );

    fn fake_network() -> FakeNetworkParts {
        let (dials, dial_receiver) = mpsc::unbounded_channel();
        let (targets, target_receiver) = mpsc::unbounded_channel();
        let (udp, udp_receiver) = mpsc::unbounded_channel();
        let network = Arc::new(FakeNetwork {
            dials,
            targets,
            udp,
            fail_dial: AtomicBool::new(false),
            lose: AtomicBool::new(false),
        });
        (network, dial_receiver, target_receiver, udp_receiver)
    }

    impl PeerNetwork for FakeNetwork {
        fn dial_tcp(&self, peer: IpAddr, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            let dials = self.dials.clone();
            let targets = self.targets.clone();
            let fail = self.fail_dial.load(Ordering::Relaxed);
            let lose = self.lose.load(Ordering::Relaxed);
            Box::pin(async move {
                if lose {
                    return Ok(Box::new(Lost) as Box<dyn PeerStream>);
                }
                if fail {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "the test network refuses this dial",
                    ));
                }
                let (bridge_side, peer_side) = tokio::io::duplex(4096);
                if let IpAddr::V4(v4) = peer {
                    let _ = targets.send((v4, port));
                }
                dials
                    .send(peer_side)
                    .map_err(|_| io::Error::other("the test peer is gone"))?;
                Ok(Box::new(bridge_side) as Box<dyn PeerStream>)
            })
        }

        fn open_udp(&self, _peer: IpAddr, _port: u16) -> PeerFuture<UdpPipes> {
            let udp = self.udp.clone();
            Box::pin(async move {
                let (to_network, to_association) = mpsc::channel(UDP_QUEUE);
                let (from_association, from_network) = mpsc::channel(UDP_QUEUE);
                udp.send(UdpSide {
                    to_network: to_association,
                    from_network: from_association,
                })
                .map_err(|_| io::Error::other("the test peer is gone"))?;
                Ok(UdpPipes {
                    to_network,
                    from_network,
                })
            })
        }
    }

    /// The name behind a mapped address goes to another network after the
    /// flow looked it up: the flow must not follow it there.
    #[tokio::test]
    async fn a_flow_does_not_follow_a_mapped_name_to_another_network() {
        struct Moving(Arc<MappingTable>);
        impl PeerNetwork for Moving {
            fn dial_tcp(&self, _: IpAddr, _: u16) -> PeerFuture<Box<dyn PeerStream>> {
                unreachable!("the address is mapped")
            }
            fn open_udp(&self, _: IpAddr, _: u16) -> PeerFuture<UdpPipes> {
                unreachable!("the address is mapped")
            }
            fn dial_tcp_name(&self, _: &str, _: u16) -> Option<PeerFuture<Box<dyn PeerStream>>> {
                self.0.retain(|_| false);
                Some(Box::pin(async {
                    Ok(Box::new(tokio::io::duplex(1).0) as Box<dyn PeerStream>)
                }))
            }
        }
        let name = "db.corp.example";
        let mapping = Arc::new(MappingTable::new(
            LocalBlock::candidates()[0].dynamic(),
            8,
            60_000,
        ));
        let address = mapping.bind(name, latchet_tun::now_ms()).expect("address");
        let network: Arc<dyn PeerNetwork> = Arc::new(Moving(Arc::clone(&mapping)));
        let remote = SocketAddr::from((address, 80));
        let dialed = dial_mapped_tcp(&network, &Some(mapping), name, remote).await;
        assert!(dialed.is_err());
    }

    fn v4(address: SocketAddr) -> Ipv4Addr {
        match address.ip() {
            IpAddr::V4(address) => address,
            IpAddr::V6(_) => unreachable!("the tests use IPv4 addresses"),
        }
    }

    fn ipv4_frame(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        next_header: IpProtocol,
        payload_len: usize,
    ) -> (Vec<u8>, usize) {
        let repr = Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header,
            payload_len,
            hop_limit: 64,
        };
        let mut packet = vec![0u8; repr.buffer_len() + payload_len];
        {
            let mut ipv4 = Ipv4Packet::new_unchecked(&mut packet[..]);
            repr.emit(&mut ipv4, &ChecksumCapabilities::default());
        }
        let header_len = repr.buffer_len();
        (packet, header_len)
    }

    fn tcp_packet(
        src: SocketAddr,
        dst: SocketAddr,
        control: TcpControl,
        seq: u32,
        ack: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let repr = TcpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
            control,
            seq_number: TcpSeqNumber(seq as i32),
            ack_number: ack.map(|value| TcpSeqNumber(value as i32)),
            window_len: WINDOW,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload,
        };
        let (mut packet, header_len) =
            ipv4_frame(v4(src), v4(dst), IpProtocol::Tcp, repr.buffer_len());
        let checksums = ChecksumCapabilities::default();
        let mut tcp = TcpPacket::new_unchecked(&mut packet[header_len..]);
        repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(v4(src)),
            &IpAddress::Ipv4(v4(dst)),
            &checksums,
        );
        packet
    }

    fn udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let payload_len = 8 + payload.len();
        let (mut packet, header_len) = ipv4_frame(v4(src), v4(dst), IpProtocol::Udp, payload_len);
        let mut udp = UdpPacket::new_unchecked(&mut packet[header_len..]);
        udp.set_src_port(src.port());
        udp.set_dst_port(dst.port());
        udp.set_len(payload_len as u16);
        udp.payload_mut().copy_from_slice(payload);
        udp.fill_checksum(&IpAddress::Ipv4(v4(src)), &IpAddress::Ipv4(v4(dst)));
        packet
    }

    fn parse_tcp(packet: &[u8]) -> Option<TcpInfo> {
        let ipv4 = Ipv4Packet::new_checked(packet).ok()?;
        if ipv4.next_header() != IpProtocol::Tcp {
            return None;
        }
        let tcp = TcpPacket::new_checked(ipv4.payload()).ok()?;
        let repr = TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(ipv4.src_addr()),
            &IpAddress::Ipv4(ipv4.dst_addr()),
            &ChecksumCapabilities::default(),
        )
        .ok()?;
        Some(TcpInfo {
            control: repr.control,
            seq: repr.seq_number.0 as u32,
            ack: repr.ack_number.map(|value| value.0 as u32),
            src_port: repr.src_port,
            dst_port: repr.dst_port,
            payload: repr.payload.to_vec(),
        })
    }

    fn parse_udp(packet: &[u8]) -> Option<UdpInfo> {
        let ipv4 = Ipv4Packet::new_checked(packet).ok()?;
        if ipv4.next_header() != IpProtocol::Udp {
            return None;
        }
        let udp = UdpPacket::new_checked(ipv4.payload()).ok()?;
        Some(UdpInfo {
            src_port: udp.src_port(),
            dst_port: udp.dst_port(),
            payload: udp.payload().to_vec(),
        })
    }

    async fn handshake(app: &mut PacketSide, local: SocketAddr, remote: SocketAddr) -> (u32, u32) {
        let client_seq = 1_000u32;
        app.send(tcp_packet(
            local,
            remote,
            TcpControl::Syn,
            client_seq,
            None,
            &[],
        ));
        let syn_ack = app.expect_tcp(|info| info.control == TcpControl::Syn).await;
        let peer_next = syn_ack.seq.wrapping_add(1);
        app.send(tcp_packet(
            local,
            remote,
            TcpControl::None,
            client_seq + 1,
            Some(peer_next),
            &[],
        ));
        (client_seq + 1, peer_next)
    }

    /// A device that refuses its IPv6 address leaves the bridge without IPv6,
    /// so the names and the leak check do not count on an address the device
    /// does not have.
    #[tokio::test]
    async fn a_device_that_refuses_ipv6_leaves_the_bridge_without_it() {
        for refused in [true, false] {
            let dir = temp_dir();
            let hosts_path = dir.join("hosts");
            std::fs::write(&hosts_path, "").expect("hosts file");
            let runner = Arc::new(FakeRunner::default());
            *runner.failing.lock().expect("runner lock") = refused;
            let mut options = TunOptions::new(test_block());
            options.hosts_path = hosts_path;
            options.ipv6 = give_device_ipv6(runner.as_ref(), "test0", None);
            *runner.failing.lock().expect("runner lock") = false;
            let (io, _app) = packet_pair();
            let (network, ..) = fake_network();
            let bridge = start_with_io(io, String::from("test0"), options, network, runner)
                .await
                .expect("bridge");
            assert_eq!(bridge.has_ipv6(), !refused, "refused: {refused}");
            bridge.shutdown().await.expect("shutdown");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A second daemon whose reserved IPv6 range another device routes runs
    /// IPv4 only and does not touch the device's IPv6.
    #[test]
    fn a_reserved_ipv6_range_routed_by_another_device_leaves_ipv6_off() {
        let runner = FakeRunner::default();
        let owner = Some(String::from("latchet0"));
        assert!(!give_device_ipv6(&runner, "latchet1", owner));
        assert!(runner.calls().is_empty());
    }

    /// The connections of one network stay when another one comes or goes, so
    /// only what changed is touched.
    #[test]
    fn the_device_carries_one_ipv6_address_for_each_network() {
        let runner = FakeRunner::default();
        let [a, b] = ["fd88:833a:6602::1", "fd99:1:2::1"].map(|text| text.parse().expect("ip"));
        let touched = || {
            let calls = runner.calls().into_iter();
            calls
                .filter(|(_, args)| !args.iter().any(|word| word == "unreachable"))
                .count()
        };
        let mut addresses = OverlayAddresses::default();
        addresses.sync(&runner, "test0", &[a], &no_packets());
        addresses.sync(&runner, "test0", &[a, b], &no_packets());
        assert_eq!(touched(), 2);
        addresses.sync(&runner, "test0", &[b], &no_packets());
        assert_eq!(touched(), 3);
        // One the device refused is tried again.
        *runner.failing.lock().expect("runner lock") = true;
        addresses.sync(&runner, "test0", &[a, b], &no_packets());
        *runner.failing.lock().expect("runner lock") = false;
        addresses.sync(&runner, "test0", &[a, b], &no_packets());
        assert_eq!(touched(), 5);
        // What a program still sends to a node without the device stays here.
        if crate::sys::tun::ROUTE_TOOL == RouteTool::Ip {
            let lines: Vec<_> = runner.calls().iter().map(|call| call.1.join(" ")).collect();
            let held = lines.iter().position(|line| {
                line.starts_with("-6 route replace unreachable fd88:833a:6602::/48 metric")
            });
            let given = lines.iter().position(|line| line.contains(" addr "));
            assert!(held.expect("route") < given.expect("address"));
        }
    }

    struct TestBridge {
        bridge: TunBridge,
        app: PacketSide,
        dials: mpsc::UnboundedReceiver<tokio::io::DuplexStream>,
        targets: mpsc::UnboundedReceiver<(Ipv4Addr, u16)>,
        udp: mpsc::UnboundedReceiver<UdpSide>,
        network: Arc<FakeNetwork>,
        runner: Arc<FakeRunner>,
        hosts_path: PathBuf,
        dir: PathBuf,
    }

    async fn test_bridge() -> TestBridge {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("hosts file");
        let (io, app) = packet_pair();
        let (network, dials, targets, udp) = fake_network();
        let runner = Arc::new(FakeRunner::default());
        let mut options = TunOptions::new(test_block());
        options.hosts_path = hosts_path.clone();
        let bridge = start_with_io(
            io,
            String::from("test0"),
            options,
            network.clone(),
            runner.clone(),
        )
        .await
        .expect("bridge");
        TestBridge {
            bridge,
            app,
            dials,
            targets,
            udp,
            network,
            runner,
            hosts_path,
            dir,
        }
    }

    impl TestBridge {
        async fn finish(self) {
            self.bridge.shutdown().await.expect("shutdown");
            let written = std::fs::read_to_string(&self.hosts_path).expect("hosts file");
            assert!(
                !written.contains(HOSTS_BEGIN),
                "the managed block must be gone"
            );
            assert!(written.contains("127.0.0.1 localhost"));
            // The rules that keep the route first and the address of the device
            // are checked on their own.
            let calls: Vec<_> = self
                .runner
                .calls()
                .into_iter()
                .filter(|(_, args)| !args.iter().any(|word| word == "rule" || word == "addr"))
                .collect();
            assert_eq!(calls.len(), 2, "expected the route to be added and removed");
            // The host's own route tool; both forms are checked one by one above.
            let removal = RoutePlan::block(test_block(), "test0")
                .expect("plan")
                .remove_command();
            assert_eq!(calls[1], removal);
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[tokio::test]
    async fn a_tcp_flow_is_forwarded_to_the_peer_network() {
        let mut test = test_bridge().await;
        let local = SocketAddr::from((LOCAL_APP, 20_000));
        let remote = SocketAddr::from((REMOTE_IP, 8000));
        let (app_next, peer_next) = handshake(&mut test.app, local, remote).await;

        let mut peer = tokio::time::timeout(WAIT, test.dials.recv())
            .await
            .expect("the bridge did not dial the peer")
            .expect("the dial channel closed");

        test.app.send(tcp_packet(
            local,
            remote,
            TcpControl::None,
            app_next,
            Some(peer_next),
            b"ping",
        ));
        let mut buffer = [0u8; 16];
        let read = tokio::time::timeout(WAIT, peer.read(&mut buffer))
            .await
            .expect("the peer did not receive the payload")
            .expect("the peer read failed");
        assert_eq!(&buffer[..read], b"ping");

        peer.write_all(b"pong").await.expect("peer write");
        let reply = test.app.expect_tcp(|info| info.payload == b"pong").await;
        assert_eq!(reply.src_port, 8000);
        assert_eq!(reply.dst_port, 20_000);
        test.finish().await;
    }

    /// A packet the kernel routes into the device for a route's target is a
    /// flow like any other: the node decides whether a route covers the target
    /// when the flow is opened, so the stack must not drop it for being outside
    /// the overlay.
    #[tokio::test]
    async fn a_flow_to_a_routed_target_outside_the_overlay_is_forwarded() {
        let mut test = test_bridge().await;
        let local = SocketAddr::from((LOCAL_APP, 20_001));
        let remote = SocketAddr::from((ROUTED_TARGET, 8080));
        let (app_next, peer_next) = handshake(&mut test.app, local, remote).await;

        let target = tokio::time::timeout(WAIT, test.targets.recv())
            .await
            .expect("the bridge did not dial the routed target")
            .expect("the dial channel closed");
        assert_eq!(target, (ROUTED_TARGET, 8080));

        let mut peer = tokio::time::timeout(WAIT, test.dials.recv())
            .await
            .expect("the bridge did not open the peer stream")
            .expect("the dial channel closed");
        test.app.send(tcp_packet(
            local,
            remote,
            TcpControl::None,
            app_next,
            Some(peer_next),
            b"ping",
        ));
        let mut buffer = [0u8; 16];
        let read = tokio::time::timeout(WAIT, peer.read(&mut buffer))
            .await
            .expect("the peer did not receive the payload")
            .expect("the peer read failed");
        assert_eq!(&buffer[..read], b"ping");
        test.finish().await;
    }

    #[tokio::test]
    async fn a_failed_dial_resets_the_local_connection() {
        let mut test = test_bridge().await;
        test.network.fail_dial.store(true, Ordering::Relaxed);
        let local = SocketAddr::from((LOCAL_APP, 20_000));
        let remote = SocketAddr::from((REMOTE_IP, 8000));
        // No SYN-ACK: the upstream dial is refused before the stack answers.
        test.app
            .send(tcp_packet(local, remote, TcpControl::Syn, 1_000, None, &[]));
        let reset = test
            .app
            .expect_tcp(|info| info.control == TcpControl::Rst)
            .await;
        assert_eq!(reset.dst_port, 20_000);
        test.finish().await;
    }

    /// An end of file would leave the application sending on a connection whose
    /// network is gone.
    #[tokio::test]
    async fn a_lost_connection_to_the_node_resets_the_local_one() {
        let mut test = test_bridge().await;
        test.network.lose.store(true, Ordering::Relaxed);
        let local = SocketAddr::from((LOCAL_APP, 20_000));
        let remote = SocketAddr::from((REMOTE_IP, 8000));
        handshake(&mut test.app, local, remote).await;
        let end = test
            .app
            .expect_tcp(|info| matches!(info.control, TcpControl::Rst | TcpControl::Fin))
            .await;
        assert_eq!(end.control, TcpControl::Rst);
        test.finish().await;
    }

    /// The application must have its reset while the route is still there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_connection_is_reset_before_its_route_goes() {
        let mut test = test_bridge().await;
        let target = (Ipv4Addr::new(10, 77, 1, 0), 24);
        let routes = |targets: &[_]| test.bridge.update_routes(targets, Vec::new());
        routes(&[target]).expect("routes");
        let local = SocketAddr::from((LOCAL_APP, 20_000));
        let remote = SocketAddr::from((Ipv4Addr::new(10, 77, 1, 7), 8000));
        handshake(&mut test.app, local, remote).await;
        let started = std::time::Instant::now();
        routes(&[]).expect("routes");
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "it waited in vain"
        );
        let mut reset = false;
        while let Ok(packet) = test.app.from_bridge.try_recv() {
            reset |= parse_tcp(&packet).is_some_and(|info| info.control == TcpControl::Rst);
        }
        assert!(reset);
        test.bridge.shutdown().await.expect("shutdown");
        let _ = std::fs::remove_dir_all(&test.dir);
    }

    #[tokio::test]
    async fn a_udp_flow_is_forwarded_to_the_peer_network() {
        let mut test = test_bridge().await;
        let local = SocketAddr::from((LOCAL_APP, 5_000));
        let remote = SocketAddr::from((REMOTE_IP, 9_000));
        test.app.send(udp_packet(local, remote, b"ping"));

        let mut association = tokio::time::timeout(WAIT, test.udp.recv())
            .await
            .expect("the bridge did not open an association")
            .expect("the association channel closed");
        let payload = tokio::time::timeout(WAIT, association.to_network.recv())
            .await
            .expect("no datagram reached the association")
            .expect("the association closed");
        assert_eq!(payload, b"ping");

        association
            .from_network
            .send(b"pong".to_vec())
            .await
            .expect("send the reply");
        let reply = test.app.expect_udp(|info| !info.payload.is_empty()).await;
        assert_eq!(reply.payload, b"pong");
        assert_eq!(reply.src_port, 9_000);
        assert_eq!(reply.dst_port, 5_000);
        test.finish().await;
    }

    #[test]
    fn options_default_to_the_overlay_addressing_and_the_system_hosts_file() {
        let options = TunOptions::new(test_block());
        assert_eq!(options.device_name, "latchet0");
        assert_eq!(options.mtu, 1280);
        assert_eq!(options.hosts_path, crate::sys::tun::default_hosts_path());
    }

    /// The whole bridge over a real TUN device: the kernel routes overlay
    /// traffic into the device, the stack terminates it, the bridge dials the
    /// fake peer network and echoes the bytes back to the client.
    ///
    /// Without /dev/net/tun or permission to create an interface the test
    /// reports that and returns, like the other TUN probe.
    #[test]
    fn a_real_tun_device_carries_a_tcp_connection() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let dir = temp_dir();
            let hosts_path = dir.join("hosts");
            std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("hosts file");
            let (network, mut dials, _targets, _udp) = fake_network();
            let echo = tokio::spawn(async move {
                while let Some(peer) = dials.recv().await {
                    tokio::spawn(async move {
                        let (mut reader, mut writer) = tokio::io::split(peer);
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
            });
            let mut options = TunOptions::new(test_block());
            options.hosts_path = hosts_path.clone();
            let bridge = match TunBridge::start(options, network).await {
                Ok(bridge) => bridge,
                Err(error) => {
                    eprintln!(
                        "skipping the TUN bridge probe: no usable TUN device ({error}). \
                         Run it on a machine with access to /dev/net/tun. \
                         The rest of the test suite does not need a device."
                    );
                    let _ = std::fs::remove_dir_all(&dir);
                    return;
                }
            };
            bridge.give_address().expect("address");
            eprintln!("TUN bridge probe using interface {}", bridge.device_name());
            // The block route already sends the pinned peer address into the
            // device; the device itself only has a host address.
            crate::tun_names::lock_files(&bridge.name_files())
                .write(&crate::tun_names::NameSet {
                    block: Some(test_block()),
                    hosts: vec![(IpAddr::V4(LOCAL_APP), String::from("self.latchet.internal"))],
                    domains: Domains::default(),
                    ..Default::default()
                })
                .expect("hosts block");
            let hosts = std::fs::read_to_string(&hosts_path).expect("hosts file");
            assert!(hosts.contains("100.127.1.1\tself.latchet.internal"));

            let payload: Vec<u8> = (0..16 * 1024).map(|index| (index % 251) as u8).collect();
            let expected = payload.clone();
            let exchanged = tokio::time::timeout(
                Duration::from_secs(20),
                tokio::task::spawn_blocking(move || exchange(&payload)),
            )
            .await
            .expect("the TUN exchange timed out")
            .expect("the client thread panicked")
            .expect("the TUN exchange failed");
            assert_eq!(exchanged, expected);

            bridge.shutdown().await.expect("shutdown");
            let after = std::fs::read_to_string(&hosts_path).expect("hosts file");
            assert!(!after.contains(HOSTS_BEGIN));
            echo.abort();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    fn exchange(payload: &[u8]) -> std::io::Result<Vec<u8>> {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let address = SocketAddr::from((REMOTE_IP, 8000));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match TcpStream::connect_timeout(&address, Duration::from_millis(500)) {
                Ok(stream) => break stream,
                Err(error) if std::time::Instant::now() < deadline => {
                    let _ = error;
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => return Err(error),
            }
        };
        stream.set_nodelay(true)?;
        let mut writer = stream.try_clone()?;
        let payload = payload.to_vec();
        let sender = std::thread::spawn(move || -> std::io::Result<()> {
            writer.write_all(&payload)?;
            writer.shutdown(std::net::Shutdown::Write)
        });
        let mut received = Vec::new();
        stream.read_to_end(&mut received)?;
        sender
            .join()
            .map_err(|_| std::io::Error::other("the sender thread panicked"))??;
        Ok(received)
    }

    #[test]
    fn the_resolver_is_touched_only_when_asked_for() {
        let mut options = TunOptions::new(test_block());
        let runner: Arc<dyn CommandRunner> = Arc::new(FakeRunner::default());
        assert!(
            Resolver::for_options(&options, "test0", Arc::clone(&runner)).is_none(),
            "without --dns the resolver must not be touched at all"
        );
        options.dns = true;
        options.dns_resolv_conf = true;
        match Resolver::for_options(&options, "test0", runner) {
            Some(Resolver::Managed(_)) => {}
            _ => panic!("--dns=resolv-conf must use the resolver file"),
        }
    }

    /// A machine that runs systemd-resolved owns /etc/resolv.conf. The bridge
    /// must configure the device through resolvectl, leave the file byte for
    /// byte as it found it, and revert the link on exit.
    #[tokio::test]
    async fn a_systemd_resolved_link_configures_the_device_and_leaves_the_file_alone() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(
            &hosts_path,
            "127.0.0.1 localhost
",
        )
        .expect("hosts file");
        let resolv_path = dir.join("resolv.conf");
        let original = "nameserver 127.0.0.53
options edns0
";
        std::fs::write(&resolv_path, original).expect("resolver file");
        let (io, _app) = packet_pair();
        let (network, _dials, _targets, _udp) = fake_network();
        let runner = Arc::new(FakeRunner::default());
        let mut options = TunOptions::new(test_block());
        options.hosts_path = hosts_path.clone();
        options.resolv_path = resolv_path.clone();
        options.dns = true;
        let link = crate::sys::resolver::ResolvedLink::new(
            "resolvectl",
            "test0",
            runner.clone() as Arc<dyn CommandRunner>,
        );
        let bridge = start_with_io_and_resolver(
            io,
            String::from("test0"),
            options,
            network,
            runner.clone(),
            Some(Resolver::Resolved(link)),
        )
        .await
        .expect("bridge");
        crate::tun_names::lock_files(&bridge.name_files())
            .write(&crate::tun_names::NameSet {
                block: Some(test_block()),
                hosts: Vec::new(),
                domains: Domains {
                    search: vec![String::from("latchet.internal")],
                    route: vec![String::from("latchet.internal")],
                    all_domains: false,
                },
                ..Default::default()
            })
            .expect("dns update");
        assert_eq!(
            std::fs::read_to_string(&resolv_path).expect("resolver file"),
            original,
            "systemd-resolved owns the file; the bridge must not edit it"
        );
        assert!(
            !std::fs::read_to_string(&resolv_path)
                .expect("resolver file")
                .contains(RESOLV_BEGIN),
            "no managed block may be written when systemd-resolved is running"
        );
        bridge.shutdown().await.expect("shutdown");
        assert_eq!(
            std::fs::read_to_string(&resolv_path).expect("resolver file"),
            original
        );
        let calls: Vec<(String, Vec<String>)> = runner
            .calls()
            .into_iter()
            .filter(|(program, _)| program == "resolvectl")
            .collect();
        assert_eq!(
            calls[0].1,
            strings(&["dns", "test0", "100.127.255.53"]),
            "the device must point at the reserved answerer"
        );
        assert_eq!(
            calls[1].1,
            strings(&["domain", "test0", "~latchet.internal", "latchet.internal"]),
            "the network suffix is routed to the device and searched"
        );
        assert_eq!(
            calls.last().expect("a revert call").1,
            strings(&["revert", "test0"]),
            "exit must revert the link"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_ping_limits_drop_and_count_excess_requests() {
        let slots = PingSlots::default();
        let destination = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5));
        for _ in 0..4 {
            assert!(slots.admit(destination, 0));
        }
        assert!(!slots.admit(destination, 0));
        assert_eq!(slots.dropped(), 1);
        // Distinct traceroute TTL tags to the same destination share the total cap
        // without being blocked by another tag's per-slot limit.
        assert!(slots.admit(destination, 1));
        slots.release(destination, 1);
        for _ in 0..4 {
            slots.release(destination, 0);
        }
        assert!(slots.admit(destination, 0));
        slots.release(destination, 0);

        for last in 1..=64u8 {
            let address = IpAddr::V4(Ipv4Addr::new(100, 64, 1, last));
            assert!(slots.admit(address, 0), "address {address} should fit");
        }
        assert!(!slots.admit(IpAddr::V4(Ipv4Addr::new(100, 64, 2, 1)), 0));
        assert_eq!(slots.dropped(), 2);
    }

    #[test]
    fn ipv6_route_plan_and_address_commands_use_ip_minus_6_and_nodad() {
        let plan = RoutePlan::new_v6("fd88:833a:6602:7b4e::1".parse().unwrap(), 48, "latchet0")
            .expect("v6 route");
        assert_eq!(plan.cidr(), "fd88:833a:6602::/48");
        assert_eq!(
            plan.command_for(RouteTool::Ip, true),
            (
                String::from("ip"),
                strings(&[
                    "-6",
                    "route",
                    "replace",
                    "fd88:833a:6602::/48",
                    "dev",
                    "latchet0",
                    "metric",
                    "1024"
                ])
            )
        );
        assert_eq!(
            plan.command_for(RouteTool::Ip, false),
            (
                String::from("ip"),
                strings(&[
                    "-6",
                    "route",
                    "del",
                    "fd88:833a:6602::/48",
                    "dev",
                    "latchet0",
                    "metric",
                    "1024"
                ])
            )
        );

        let runner = FakeRunner::default();
        let addr: Ipv6Addr = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128".parse().unwrap();
        let (program, args) = ipv6_address_command(RouteTool::Ip, "latchet0", addr, 48);
        run_checked(&runner, &program, &args).expect("addr replace");
        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "ip");
        assert_eq!(
            calls[0].1,
            strings(&[
                "-6",
                "addr",
                "replace",
                "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128/48",
                "dev",
                "latchet0",
                "nodad",
            ])
        );
    }

    /// A routing table: it keeps the routes and rules it was asked to add and
    /// refuses to remove one it does not have, as `ip route del` does.
    #[derive(Default)]
    struct RouteTable {
        entries: Mutex<Vec<String>>,
        refused: Mutex<Vec<String>>,
    }

    impl CommandRunner for RouteTable {
        fn run(&self, program: &str, args: &[String]) -> io::Result<CommandOutput> {
            let action = args
                .iter()
                .position(|word| ["replace", "add", "del", "delete"].contains(&word.as_str()));
            let mut success = true;
            if let Some(at) = action {
                let mut key: Vec<String> = args.to_vec();
                key[at] = String::from("*");
                // `netsh` carries the metric on add only, as a `metric=` word.
                key.retain(|word| !word.starts_with("metric="));
                let key = format!("{program} {}", key.join(" "));
                let mut entries = self.entries.lock().expect("table lock");
                if matches!(args[at].as_str(), "replace" | "add") {
                    if !entries.contains(&key) {
                        entries.push(key);
                    }
                } else if let Some(index) = entries.iter().position(|entry| *entry == key) {
                    entries.remove(index);
                } else {
                    success = false;
                    if !args.iter().any(|word| word == "rule") {
                        self.refused.lock().expect("table lock").push(key);
                    }
                }
            }
            Ok(CommandOutput {
                success,
                stdout: String::new(),
                stderr: String::from("RTNETLINK answers: No such process"),
            })
        }
    }

    /// The fixed IPv6 route is one of the installed routes; the cleanup must
    /// remove it once, or the second removal fails and the whole shutdown
    /// reports an error.
    #[tokio::test]
    async fn each_route_is_removed_once_with_the_ipv6_mapping() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("hosts file");
        let (io, _app) = packet_pair();
        let (network, _dials, _targets, _udp) = fake_network();
        let table = Arc::new(RouteTable::default());
        let mut options = TunOptions::new(test_block());
        options.hosts_path = hosts_path;
        options.ipv6 = true;
        let bridge = start_with_io(
            io,
            String::from("test0"),
            options,
            network,
            table.clone() as Arc<dyn CommandRunner>,
        )
        .await
        .expect("bridge");
        bridge.give_address().expect("address");
        let installed = table.entries.lock().expect("table lock").len();
        assert!(installed >= 2, "the block route and the IPv6 route");
        bridge
            .shutdown()
            .await
            .expect("every route is removed exactly once");
        assert!(table.refused.lock().expect("table lock").is_empty());
        assert!(table.entries.lock().expect("table lock").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An open connection sends as soon as the address of the device exists, so
    /// the route of the block has to be there for all that time.
    #[tokio::test]
    async fn the_device_has_its_address_only_while_the_block_is_routed() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("hosts file");
        let (io, _app) = packet_pair();
        let (network, _dials, _targets, _udp) = fake_network();
        let runner = Arc::new(FakeRunner::default());
        let mut options = TunOptions::new(test_block());
        options.hosts_path = hosts_path;
        let bridge = start_with_io(
            io,
            String::from("test0"),
            options,
            network,
            runner.clone() as Arc<dyn CommandRunner>,
        )
        .await
        .expect("bridge");
        bridge
            .update_routes(&[(Ipv4Addr::new(10, 77, 1, 0), 24)], Vec::new())
            .expect("routes");
        bridge.give_address().expect("address");
        bridge.shutdown().await.expect("shutdown");
        let calls: Vec<_> = runner
            .calls()
            .into_iter()
            .map(|(_, args)| args.join(" "))
            .collect();
        let at = |start: &str| calls.iter().position(|call| call.starts_with(start));
        if crate::sys::tun::ADDRESS_AFTER_ROUTES {
            assert!(at("route replace").expect("route") < at("addr replace").expect("address"));
            let routed = at("route replace 10.77.1.0/24").expect("route");
            assert!(routed < at("addr replace").expect("address"));
            assert!(at("addr del").expect("address") < at("route del").expect("route"));
        } else {
            assert_eq!(at("addr"), None);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// When shutdown returns, the packet loop has dropped the device: a new
    /// device with the same name, address or fixed Wintun GUID can be created
    /// at once.
    #[tokio::test]
    async fn shutdown_returns_after_the_device_is_closed() {
        let mut test = test_bridge().await;
        test.bridge.shutdown().await.expect("shutdown");
        loop {
            match test.app.from_bridge.try_recv() {
                Ok(_) => continue,
                Err(mpsc::error::TryRecvError::Disconnected) => break,
                Err(mpsc::error::TryRecvError::Empty) => {
                    panic!("the packet loop still holds the device after shutdown")
                }
            }
        }
        let _ = std::fs::remove_dir_all(&test.dir);
    }

    /// A block route another table shadows, whose rule cannot be added, is a
    /// taken block, so the caller can try the next one.
    #[tokio::test]
    async fn a_shadowed_block_route_is_reported_as_a_taken_block() {
        let dir = temp_dir();
        let hosts_path = dir.join("hosts");
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("hosts file");
        let (io, _app) = packet_pair();
        let (network, _dials, _targets, _udp) = fake_network();
        let runner = Arc::new(NoRuleRunner {
            selected: "100.127.0.0 dev tailscale0 table 52",
            calls: Mutex::default(),
        });
        let mut options = TunOptions::new(test_block());
        options.hosts_path = hosts_path;
        let result = start_with_io(
            io,
            String::from("test0"),
            options,
            network,
            runner as Arc<dyn CommandRunner>,
        )
        .await;
        if crate::sys::tun::ROUTE_TOOL == RouteTool::Ip {
            match result {
                Err(BridgeStartError::BlockTaken(reason)) => {
                    assert!(reason.contains("shadows"), "{reason}")
                }
                Err(other) => panic!("expected a taken block, got {other}"),
                Ok(_) => panic!("a shadowed block route must not start"),
            }
        }
        assert!(matches!(
            block_route_failure(io::Error::other("no ip")),
            BridgeStartError::Failed(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
