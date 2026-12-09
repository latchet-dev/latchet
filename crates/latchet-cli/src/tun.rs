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
//! The overlay subnet is not part of the network map, because it is a server
//! setting rather than protocol state, and a network may use any private range.
//! So the device gets its address as a host address (`/32`) and every peer gets
//! one host route, kept in step with the network map: nothing else in the range
//! (another overlay tool, a carrier-grade NAT uplink, the rest of the LAN) is
//! taken over.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::naming::DNS_OVERLAY_ADDR;
use latchet_proto::netmap::Netmap;
use latchet_proto::policy::Proto;
use latchet_proto::routes::RouteOut;
use latchet_tun::dns::{Domains, Records};
use latchet_tun::mapping::{
    relay_representative_ipv6, route_for_hostname, MappingTable, HOST_MAPPING_IPV6_NET,
    HOST_MAPPING_IPV6_PREFIX, MAPPED_RANGES_CIDR,
};
use latchet_tun::{Config as StackConfig, Event, IpPacketIo, Stack, StackUpdate, TcpFlow, UdpFlow};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::sys::tun::{TunConfig, TunDevice};

/// Marks the beginning of the block of host names this module manages.
pub const HOSTS_BEGIN: &str = "# latchet: managed host names below, do not edit";
/// Marks the end of the managed block.
pub const HOSTS_END: &str = "# latchet: end of managed host names";
/// Marks the beginning of the block of resolver configuration this module manages.
pub const RESOLV_BEGIN: &str = "# latchet: managed resolver block below, do not edit";
/// Marks the end of the resolver block.
pub const RESOLV_END: &str = "# latchet: end of managed resolver block";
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
        let output = std::process::Command::new(program).args(args).output()?;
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
        let mut child = std::process::Command::new(program)
            .args(args)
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

/// One route installed while the bridge runs (IPv4 or IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    network: IpAddr,
    prefix_len: u8,
    device: String,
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
                "The overlay prefix length must be 32 or shorter.",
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
                "The IPv6 overlay prefix length must be 128 or shorter.",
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
        })
    }

    /// The route for the hop addresses that stand for relays in traceroute
    /// replies.
    ///
    /// Replies come from these addresses, so the host needs a route back to
    /// them or its reverse-path filter drops the replies. It is the only part of
    /// the shared `100.64.0.0/10` range Latchet routes by itself: the addresses
    /// of the peers are reached through the route the kernel adds for the
    /// device address, and routing the whole range would capture the traffic of
    /// everything else that lives there (carrier-grade NAT uplinks, other
    /// overlay tools).
    pub fn relay_hops(device: impl Into<String>) -> Result<Self, ErrorObject> {
        let range =
            latchet_proto::ip::Ipv4Cidr::parse(latchet_proto::naming::RELAY_ROUTE_IPV4_CIDR)
                .map_err(|error| {
                    io_failure(format!("The relay hop address range is invalid: {error}."))
                })?;
        Self::new(range.network(), range.prefix(), device)
    }

    /// The overlay network in CIDR form.
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }

    /// The command that installs the route with this host's route tool.
    pub fn add_command(&self) -> (String, Vec<String>) {
        self.command_for(crate::sys::tun::ROUTE_TOOL, true)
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
        let (program, args) = self.command_for(tool, true);
        run_checked(runner, &program, &args)
    }

    fn remove_with(&self, tool: RouteTool, runner: &dyn CommandRunner) -> io::Result<()> {
        let (program, args) = self.command_for(tool, false);
        run_checked(runner, &program, &args)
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

/// Makes the installed routes equal to `desired`: removes the ones no longer
/// wanted, then adds the missing ones.
///
/// A route that fails to install is logged and left out, so the next call
/// tries it again.
pub fn sync_routes(
    installed: &mut Vec<RoutePlan>,
    desired: Vec<RoutePlan>,
    runner: &dyn CommandRunner,
) {
    sync_routes_with(crate::sys::tun::ROUTE_TOOL, installed, desired, runner);
}

fn sync_routes_with(
    tool: RouteTool,
    installed: &mut Vec<RoutePlan>,
    mut desired: Vec<RoutePlan>,
    runner: &dyn CommandRunner,
) {
    desired.sort_by_key(RoutePlan::cidr);
    desired.dedup();
    installed.retain(|plan| {
        if desired.contains(plan) {
            return true;
        }
        if let Err(error) = plan.remove_with(tool, runner) {
            warn!(route = %plan.cidr(), %error, "a route could not be removed");
        }
        false
    });
    for plan in desired {
        if installed.contains(&plan) {
            continue;
        }
        match plan.add_with(tool, runner) {
            Ok(()) => installed.push(plan),
            Err(error) => warn!(route = %plan.cidr(), %error, "a route could not be added"),
        }
    }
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
    let output = runner.run(program, args)?;
    if output.success {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{program} {} failed: {}",
        args.join(" "),
        output.stderr.trim()
    )))
}
/// The managed block of overlay host names in a hosts file.
///
/// The block is the only part of the file this type touches: every unrelated
/// line is kept in order, and rewriting the block is idempotent so a daemon
/// that restarts cleans up the block of a previous run instead of stacking
/// another one on top.
pub struct HostsBlock {
    path: PathBuf,
}

impl HostsBlock {
    /// Addresses one hosts file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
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
        let current = self.read()?;
        let next = render(&current, Some(&block(entries)));
        self.rewrite(&current, &next)
    }

    /// Removes the managed block and reports whether the file changed.
    pub fn remove(&self) -> io::Result<bool> {
        let current = self.read()?;
        let next = render(&current, None);
        self.rewrite(&current, &next)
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
            // A symlinked hosts file must keep being a symlink.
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
        let temporary = parent.join(format!(".{name}.latchet.tmp"));
        let _ = std::fs::remove_file(&temporary);
        let prepared = std::fs::write(&temporary, next).and_then(|()| {
            if let Some(metadata) = metadata.as_ref() {
                // A hosts file is world readable; the replacement must keep
                // whatever permissions this machine gave it.
                std::fs::set_permissions(&temporary, metadata.permissions())?;
            }
            Ok(())
        });
        if prepared.is_ok() && std::fs::rename(&temporary, &self.path).is_ok() {
            return Ok(true);
        }
        let _ = std::fs::remove_file(&temporary);
        // A hosts file that is a mount point (a container, for example) cannot
        // be replaced by a rename, so the block is rewritten in place as a
        // fallback.
        std::fs::write(&self.path, next)?;
        Ok(true)
    }
}

fn render(current: &str, block: Option<&str>) -> String {
    let mut next = strip_managed(current);
    if let Some(block) = block {
        if !next.is_empty() && !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(block);
    }
    next
}

fn strip_managed(current: &str) -> String {
    let mut kept = String::with_capacity(current.len());
    let mut inside = false;
    for line in current.lines() {
        let trimmed = line.trim();
        if inside {
            if trimmed == HOSTS_END {
                inside = false;
            }
            continue;
        }
        if trimmed == HOSTS_BEGIN {
            inside = true;
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

fn block(entries: &[(IpAddr, String)]) -> String {
    let mut lines: Vec<(IpAddr, &str)> = entries
        .iter()
        .filter(|(address, name)| !address.is_unspecified() && valid_host_name(name))
        .map(|(address, name)| (*address, name.as_str()))
        .collect();
    lines.sort();
    lines.dedup();
    let mut out = String::new();
    out.push_str(HOSTS_BEGIN);
    out.push('\n');
    for (address, name) in lines {
        out.push_str(&address.to_string());
        out.push('\t');
        out.push_str(name);
        out.push('\n');
    }
    out.push_str(HOSTS_END);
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
/// start. Every write goes through a temporary file and a rename, and falls back
/// to an in-place write for a resolver file that is a mount point, as in a
/// container.
pub struct ResolvBlock {
    path: PathBuf,
    backup: PathBuf,
}

impl ResolvBlock {
    /// Addresses one resolver file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let backup = PathBuf::from(format!("{}.latchet.bak", path.display()));
        Self { path, backup }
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
    pub fn write(&self, resolver: Ipv4Addr, domains: &Domains) -> io::Result<bool> {
        let suffixes = &domains.search;
        let original = self.original()?;
        let original = String::from_utf8_lossy(&original);
        let next = render_resolver(&original, resolver, suffixes);
        let current = read_file_or_empty(&self.path)?;
        if current == next.as_bytes() {
            return Ok(false);
        }
        write_file(&self.path, next.as_bytes())?;
        Ok(true)
    }

    /// Restores the exact bytes the first run found and drops the backup.
    pub fn remove(&self) -> io::Result<bool> {
        let original = match std::fs::read(&self.backup) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let current = read_file_or_empty(&self.path)?;
        let changed = current != original;
        if changed {
            write_file(&self.path, &original)?;
        }
        std::fs::remove_file(&self.backup)?;
        Ok(changed)
    }

    /// The bytes the file had before this module touched it.
    ///
    /// A backup that exists belongs to a run that did not clean up; it is the
    /// original, and the file on disk is the rewritten one, so the original is
    /// used as is.
    fn original(&self) -> io::Result<Vec<u8>> {
        match std::fs::read(&self.backup) {
            Ok(bytes) => Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let current = read_file_or_empty(&self.path)?;
                // The backup is written before the file is touched, so a crash
                // after this point can still restore the original.
                latchet_core::sys::write_atomic_private(&self.backup, &current)?;
                Ok(current)
            }
            Err(error) => Err(error),
        }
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
            return Some(Resolver::Managed(ResolvBlock::new(
                options.resolv_path.clone(),
            )));
        }
        crate::sys::resolver::detect(device, runner)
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
fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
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
        return std::fs::write(path, bytes);
    }
    let temporary = parent.join(format!(".{name}.latchet.tmp"));
    let _ = std::fs::remove_file(&temporary);
    let metadata = std::fs::metadata(path).ok();
    let prepared = std::fs::write(&temporary, bytes).and_then(|()| {
        if let Some(metadata) = metadata.as_ref() {
            std::fs::set_permissions(&temporary, metadata.permissions())?;
        }
        Ok(())
    });
    if prepared.is_ok() && std::fs::rename(&temporary, path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&temporary);
    std::fs::write(path, bytes)
}

/// Renders the resolver file with the managed block on top.
fn render_resolver(original: &str, resolver: Ipv4Addr, suffixes: &[String]) -> String {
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
    let kept = strip_resolver_managed(original);
    let mut out = String::new();
    out.push_str(RESOLV_BEGIN);
    out.push('\n');
    out.push_str("nameserver ");
    out.push_str(&resolver.to_string());
    out.push('\n');
    if !search.is_empty() {
        out.push_str("search ");
        out.push_str(&search.join(" "));
        out.push('\n');
    }
    out.push_str(RESOLV_END);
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
fn strip_resolver_managed(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if inside {
            if trimmed == RESOLV_END {
                inside = false;
            }
            continue;
        }
        if trimmed == RESOLV_BEGIN {
            inside = true;
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

/// How the bridge runs.
#[derive(Debug, Clone)]
pub struct TunOptions {
    /// Interface name; the kernel appends a number when the name is taken.
    pub device_name: String,
    /// This node's own overlay address.
    pub address: Ipv4Addr,
    /// Network address of the overlay subnet.
    pub overlay: Ipv4Addr,
    /// Prefix length of the overlay subnet.
    pub prefix_len: u8,
    /// Optional derived IPv6 overlay address of this node.
    pub address_v6: Option<Ipv6Addr>,
    /// Optional IPv6 overlay subnet (network address and prefix length).
    pub overlay_v6: Option<(Ipv6Addr, u8)>,
    /// Interface MTU, which bounds the size of one packet.
    pub mtu: usize,
    /// The hosts file whose managed block names the peers.
    pub hosts_path: PathBuf,
    /// The resolver file whose managed block sends suffix queries to the node.
    pub resolv_path: PathBuf,
    /// Answer DNS queries on the reserved address and map route host names.
    pub dns: bool,
    /// Write the resolver file instead of looking for a per-domain connection.
    pub dns_resolv_conf: bool,
}

impl TunOptions {
    /// Options for one overlay subnet and this node's address in it.
    pub fn new(address: Ipv4Addr, overlay: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            device_name: String::from("latchet0"),
            address,
            overlay,
            prefix_len,
            address_v6: None,
            overlay_v6: None,
            // RFC 8200 and Linux require at least a 1280-byte MTU to attach IPv6
            // addresses and routes to a TUN interface; TCP streams and fragmented
            // UDP datagrams run over smaller QUIC initial MTUs without issue.
            mtu: 1280,
            hosts_path: crate::sys::tun::default_hosts_path(),
            resolv_path: PathBuf::from("/etc/resolv.conf"),
            dns: false,
            dns_resolv_conf: false,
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
    hosts: HostsBlock,
    route: RoutePlan,
    /// Kernel routes for the IP and CIDR targets of the routes this node may
    /// use, installed in addition to the overlay route.
    extra_routes: Mutex<Vec<RoutePlan>>,
    /// Routes the DNS and mapping configuration always needs.
    fixed_routes: Vec<RoutePlan>,
    /// The resolver configuration, when DNS answering is enabled.
    resolv: Option<Resolver>,
    /// Channel that hands new DNS records to the packet loop.
    dns_updates: Option<mpsc::Sender<StackUpdate>>,
    runner: Arc<dyn CommandRunner>,
    shutdown: watch::Sender<bool>,
    closed: watch::Receiver<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    cleaned: AtomicBool,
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
    ) -> Result<Self, ErrorObject> {
        let device = TunDevice::open(&TunConfig {
            name: options.device_name.clone(),
            address: options.address,
            mtu: options.mtu,
        })
        .map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => permission_failure("create the TUN device", &error),
            _ => crate::sys::tun::open_failure(&error),
        })?;
        let name = device.name().to_owned();
        info!(device = %name, "TUN device created");
        let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
        if let (Some(addr6), Some((_, prefix6))) = (options.address_v6, options.overlay_v6) {
            if let Err(error) = configure_ipv6_address(runner.as_ref(), &name, addr6, prefix6) {
                warn!(
                    device = %name,
                    %error,
                    "IPv6 overlay address could not be added to TUN device; continuing with IPv4 only"
                );
                options.address_v6 = None;
                options.overlay_v6 = None;
            }
        }
        start_with_io(device, name, options, network, runner).await
    }

    /// The interface name the kernel assigned.
    pub fn device_name(&self) -> &str {
        &self.device_name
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

    /// Replaces the managed hosts block.
    ///
    /// The daemon calls this whenever a network map is applied, with the
    /// entries from [hosts_entries].
    pub fn update_hosts(&self, entries: &[(IpAddr, String)]) -> Result<(), ErrorObject> {
        self.hosts
            .write(entries)
            .map(|_changed| ())
            .map_err(|error| {
                io_failure(format!(
                    "The managed hosts block could not be updated: {error}."
                ))
            })
    }

    /// Installs the kernel routes for the peers and the route targets this
    /// node may reach; a peer is passed as its address with prefix 32.
    ///
    /// Only addresses and CIDRs are installed: a host name target can only be
    /// reached through the proxy, because the kernel route table has no entry to
    /// make for a name. A catch-all (0.0.0.0/0) target is skipped on purpose:
    /// installing it would capture the control channel and the relay traffic
    /// too, so an exit route is used through the proxy instead.
    pub fn update_routes(&self, targets: &[(Ipv4Addr, u8)]) -> Result<(), ErrorObject> {
        let mut desired: Vec<RoutePlan> = Vec::new();
        for (address, prefix) in targets {
            if *prefix == 0 {
                continue;
            }
            if let Ok(plan) = RoutePlan::new(*address, *prefix, self.device_name.clone()) {
                desired.push(plan);
            }
        }
        desired.extend(self.fixed_routes.iter().cloned());
        let mut installed = self
            .extra_routes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        sync_routes(&mut installed, desired, self.runner.as_ref());
        Ok(())
    }

    /// Replaces the names the DNS answerer knows and the resolver block.
    ///
    /// The daemon calls this whenever a network map is applied and once when the
    /// bridge starts. The records go to the packet loop through a bounded
    /// channel; a full channel means the loop has not caught up, and dropping the
    /// update is safe because the next map replaces it. The resolver block
    /// points the local resolver at the reserved address and names the suffixes
    /// the answerer answers for.
    pub fn update_dns(&self, records: &Records, domains: &Domains) -> Result<(), ErrorObject> {
        if let Some(updates) = self.dns_updates.as_ref() {
            match updates.try_send(StackUpdate::DnsRecords(Box::new(records.clone()))) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(io_failure(String::from(
                        "The packet loop stopped, so the DNS records cannot be updated.",
                    )))
                }
            }
        }
        if let Some(resolv) = self.resolv.as_ref() {
            resolv.write(DNS_OVERLAY_ADDR, domains).map_err(|error| {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    permission_failure("update the system resolver", &error)
                } else {
                    io_failure(format!(
                        "The system resolver could not be updated: {error}."
                    ))
                    .with_hint("Fix the problem named above, then start the daemon again.")
                }
            })?;
        }
        Ok(())
    }

    /// What the DNS answerer is connected to, when it is.
    pub fn dns_connection(&self) -> Option<&'static str> {
        self.resolv.as_ref().map(Resolver::kind)
    }

    /// The address the DNS answerer listens on, when DNS answering is enabled.
    pub fn dns_address(&self) -> Option<Ipv4Addr> {
        self.resolv.as_ref().map(|_| DNS_OVERLAY_ADDR)
    }

    /// Stops the bridge and removes the route and the managed hosts block.
    pub fn shutdown(self) -> Result<(), ErrorObject> {
        self.cleanup()
            .map_err(|error| io_failure(format!("The TUN mode cleanup failed: {error}.")))
    }

    fn cleanup(&self) -> io::Result<()> {
        self.shutdown.send_replace(true);
        let first = !self.cleaned.swap(true, Ordering::AcqRel);
        let mut result = Ok(());
        if first {
            // Remove the routes first: after this the kernel stops handing
            // overlay and routed packets to the device, so the file edits that
            // follow cannot race new flows.
            if let Ok(mut routes) = self.extra_routes.lock() {
                for plan in routes.drain(..) {
                    if let Err(error) = plan.remove(self.runner.as_ref()) {
                        if result.is_ok() {
                            result = Err(error);
                        }
                    }
                }
            }
            for plan in &self.fixed_routes {
                if let Err(error) = plan.remove(self.runner.as_ref()) {
                    if result.is_ok() {
                        result = Err(error);
                    }
                }
            }
            if let Some(resolv) = self.resolv.as_ref() {
                if let Err(error) = resolv.remove() {
                    if result.is_ok() {
                        result = Err(error);
                    }
                }
            }
            if let Err(error) = self.route.remove(self.runner.as_ref()) {
                result = Err(error);
            }
            if let Err(error) = self.hosts.remove() {
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        result
    }
}

impl Drop for TunBridge {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            warn!(%error, "TUN mode cleanup failed");
        }
    }
}

/// Starts the bridge over an arbitrary packet interface.
///
/// Tests use this with an in-memory pair; [TunBridge::start] passes the real
/// device.
async fn start_with_io<IO: IpPacketIo + 'static>(
    io: IO,
    device_name: String,
    options: TunOptions,
    network: Arc<dyn PeerNetwork>,
    runner: Arc<dyn CommandRunner>,
) -> Result<TunBridge, ErrorObject> {
    start_with_io_and_resolver(io, device_name, options, network, runner, None).await
}

async fn start_with_io_and_resolver<IO: IpPacketIo + 'static>(
    io: IO,
    device_name: String,
    options: TunOptions,
    network: Arc<dyn PeerNetwork>,
    runner: Arc<dyn CommandRunner>,
    resolver: Option<Resolver>,
) -> Result<TunBridge, ErrorObject> {
    let route = RoutePlan::relay_hops(device_name.clone())?;
    route.add(runner.as_ref()).map_err(|error| {
        io_failure(format!(
            "The relay hop address route could not be added: {error}."
        ))
    })?;
    let hosts = HostsBlock::new(options.hosts_path.clone());
    // Writing an empty block first removes a block left behind by a previous
    // run that did not shut down cleanly.
    if let Err(error) = hosts.write(&[]) {
        let _ = route.remove(runner.as_ref());
        return Err(permission_failure("update the hosts file", &error));
    }
    let resolv = match resolver {
        Some(resolver) => Some(resolver),
        None => Resolver::for_options(&options, &device_name, Arc::clone(&runner)),
    };
    // Without a way to hand the answerer the right domains only the hosts file
    // names the peers; the resolver file is not touched unless asked for.
    let dns_active = options.dns && resolv.is_some();
    if options.dns && resolv.is_none() {
        warn!(
            "this machine has no per-domain resolver to connect the DNS answerer to; only the hosts file names the peers (use --dns=resolv-conf to rewrite the resolver file)"
        );
    }
    let mut stack_config = StackConfig::new(options.overlay, options.prefix_len);
    stack_config.mtu = options.mtu;
    stack_config.overlay_v6 = options.overlay_v6;
    if dns_active {
        stack_config.dns = Some(DNS_OVERLAY_ADDR);
    }
    let stack = match Stack::new(stack_config) {
        Ok(stack) => stack,
        Err(error) => {
            let _ = hosts.remove();
            let _ = route.remove(runner.as_ref());
            return Err(stack_failure(error));
        }
    };
    // The mapping table is shared by the answerer inside the stack, which hands
    // addresses out, and the flow tasks, which turn a connection to one of those
    // addresses back into the host name a route covers.
    let mapping = stack.mapping();
    // The answerer and the mapped names live outside the overlay: the host has to
    // route both into the device, or a local application would send the query and
    // the connection to its ordinary network.
    let mut fixed_routes: Vec<RoutePlan> = Vec::new();
    if dns_active {
        for (address, prefix) in [
            (DNS_OVERLAY_ADDR, 32u8),
            (MAPPED_RANGES_CIDR.network(), MAPPED_RANGES_CIDR.prefix()),
        ] {
            match RoutePlan::new(address, prefix, device_name.clone()) {
                Ok(plan) => fixed_routes.push(plan),
                Err(error) => {
                    let _ = hosts.remove();
                    let _ = route.remove(runner.as_ref());
                    return Err(error);
                }
            }
        }
        if options.overlay_v6.is_some() {
            if let Ok(plan) = RoutePlan::new_v6(
                HOST_MAPPING_IPV6_NET,
                HOST_MAPPING_IPV6_PREFIX,
                device_name.clone(),
            ) {
                fixed_routes.push(plan);
            }
        }
    }
    let (events, event_queue) = mpsc::channel(EVENT_QUEUE);
    let (shutdown, shutdown_rx) = watch::channel(false);
    let (closed_tx, closed) = watch::channel(false);
    let (dns_updates, dns_queue) = mpsc::channel(DNS_UPDATE_QUEUE);
    let packet_closed = closed_tx.clone();
    let mut stack = stack;
    stack.set_defer_icmp(true);
    stack.set_defer_tcp(true);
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
    ));
    let bridge = TunBridge {
        device_name,
        hosts,
        route,
        extra_routes: Mutex::new(Vec::new()),
        fixed_routes,
        resolv,
        dns_updates: Some(dns_updates),
        runner,
        shutdown,
        closed,
        tasks: Mutex::new(vec![packet_loop, supervisor]),
        cleaned: AtomicBool::new(false),
    };
    // Install the routes the device needs before the caller treats the bridge as
    // started; a failure is logged by the route helper and does not stop the
    // bridge, because the kernel's own route for the device address is what ordinary traffic needs.
    let _ = bridge.update_routes(&[]);
    Ok(bridge)
}

/// The names this node and its peers answer to, as hosts file entries (IPv4 and IPv6).
pub fn hosts_entries(netmap: &Netmap) -> Vec<(IpAddr, String)> {
    let suffix = netmap.network.suffix.as_str();
    let mut entries = Vec::with_capacity(4 * netmap.peers.len() + 4);
    // The short name is written next to the full one: without a resolver there
    // is no search domain, and a hosts file is the only thing that can make
    // `ssh db` work.
    entries.push((
        IpAddr::V4(netmap.self_node.ip),
        netmap.self_node.name.with_suffix(suffix),
    ));
    entries.push((
        IpAddr::V4(netmap.self_node.ip),
        netmap.self_node.name.as_str().to_owned(),
    ));
    if let Some(ip6) = netmap.self_node.ip6 {
        entries.push((IpAddr::V6(ip6), netmap.self_node.name.with_suffix(suffix)));
        entries.push((IpAddr::V6(ip6), netmap.self_node.name.as_str().to_owned()));
    }
    for peer in &netmap.peers {
        entries.push((IpAddr::V4(peer.ip), peer.name.with_suffix(suffix)));
        entries.push((IpAddr::V4(peer.ip), peer.name.as_str().to_owned()));
        if let Some(ip6) = peer.ip6 {
            entries.push((IpAddr::V6(ip6), peer.name.with_suffix(suffix)));
            entries.push((IpAddr::V6(ip6), peer.name.as_str().to_owned()));
        }
    }
    // An exact custom name points at the first visible target that is online, or
    // at the first one when none is. A hosts file cannot choose again when a
    // connection is made, and cannot hold a wildcard; the next map rewrites it.
    for entry in netmap.names.iter().flatten() {
        if entry.name.starts_with("*.") {
            continue;
        }
        let chosen = entry
            .targets
            .iter()
            .filter_map(|target| {
                let key = target.node();
                if key == netmap.self_node.key {
                    return Some((true, netmap.self_node.ip, netmap.self_node.ip6));
                }
                netmap
                    .peers
                    .iter()
                    .find(|peer| peer.key == key)
                    .map(|peer| (peer.online, peer.ip, peer.ip6))
            })
            .min_by_key(|(online, _, _)| !*online);
        if let Some((_, ip4, ip6)) = chosen {
            entries.push((IpAddr::V4(ip4), entry.name.clone()));
            if let Some(ip6) = ip6 {
                entries.push((IpAddr::V6(ip6), entry.name.clone()));
            }
        }
    }
    // Windows looks these labels up by itself; a hosts line for one would
    // answer for the whole machine.
    entries.retain(|(_, name)| {
        !latchet_proto::identity::is_reserved_label(name.split('.').next().unwrap_or(""))
    });
    entries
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

/// The network's overlay range as status shows it.
///
/// The server reports the range at registration; before that, the only thing
/// known for certain is this node's own address.
pub fn overlay_range_text(
    reported: Option<latchet_proto::ip::Ipv4Cidr>,
    address: Ipv4Addr,
) -> String {
    match reported {
        Some(range) => range.to_string(),
        None => format!("{address}/32"),
    }
}

/// The shared ping limits of one TUN bridge.
///
/// Four requests per `(destination, ttl_tag)` slot and 64 in total may be in
/// flight. Ordinary ping uses `ttl_tag == 0`; traceroute probes use their IPv4
/// TTL (`1..=30`). A request over either bound is dropped and added to the
/// bridge's drop counter.
#[derive(Default)]
struct PingSlots {
    per_destination: std::sync::Mutex<HashMap<(IpAddr, u8), u8>>,
    total: AtomicU32,
    dropped: Arc<AtomicU64>,
}

impl PingSlots {
    fn admit(&self, destination: IpAddr, tag: u8) -> bool {
        let mut per = self.per_destination.lock().expect("ping slots");
        let in_flight = per.get(&(destination, tag)).copied().unwrap_or(0);
        let total = self.total.load(Ordering::Relaxed);
        if in_flight >= 4 || total >= 64 {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        *per.entry((destination, tag)).or_insert(0) += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        true
    }

    fn release(&self, destination: IpAddr, tag: u8) {
        let mut per = self.per_destination.lock().expect("ping slots");
        if let Some(count) = per.get_mut(&(destination, tag)) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per.remove(&(destination, tag));
            }
        }
        let _ = self
            .total
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
    }
}

fn relay_hop_source(destination: IpAddr, relay: &str) -> IpAddr {
    match destination {
        IpAddr::V4(_) => IpAddr::V4(latchet_proto::naming::relay_representative_address(relay)),
        IpAddr::V6(_) => IpAddr::V6(relay_representative_ipv6(relay)),
    }
}

/// Turns new flows into network streams and associations until shutdown.
async fn supervise_flows(
    mut events: mpsc::Receiver<Event>,
    network: Arc<dyn PeerNetwork>,
    mut shutdown: watch::Receiver<bool>,
    closed: watch::Sender<bool>,
    mapping: Option<Arc<MappingTable>>,
    updates: mpsc::Sender<StackUpdate>,
) {
    let mut flows = JoinSet::new();
    let pings = Arc::new(PingSlots::default());
    let ready: ReadyStreams = Arc::new(std::sync::Mutex::new(HashMap::new()));
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(Event::Tcp(flow)) => {
                    flows.spawn(run_tcp_flow(
                        flow,
                        Arc::clone(&network),
                        mapping.clone(),
                        Arc::clone(&ready),
                    ));
                }
                Some(Event::Udp(flow)) => {
                    flows.spawn(run_udp_flow(flow, Arc::clone(&network), mapping.clone()));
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
                        // A host name behind a route is dialled through its
                        // router, exactly as an undeferred flow would be.
                        let dial = async {
                            match mapped_host(&mapping, peer) {
                                Some(host) => dial_mapped_tcp(&network, &host, remote.port()).await,
                                None => network.dial_tcp(peer, remote.port()).await,
                            }
                        };
                        let dialed =
                            tokio::time::timeout(std::time::Duration::from_secs(10), dial).await;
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
                    if let Some(route) = route.as_ref() {
                        let hops = if route.relay.is_some() { 2 } else { 1 };
                        if u16::from(ttl) < hops {
                            if let Some(relay) = route.relay.as_ref() {
                                let source = relay_hop_source(destination, relay.as_str());
                                if let Some(error) = latchet_tun::stack::time_exceeded(&packet, source) {
                                    let _ = updates.send(StackUpdate::Packet(error)).await;
                                }
                            }
                            continue;
                        }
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
                            let answered = tokio::time::timeout(
                                std::time::Duration::from_secs(1),
                                ping,
                            )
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
                        let Some((id, seq, payload)) = latchet_tun::stack::parse_ipv4_echo(&packet)
                        else {
                            continue;
                        };
                        let host = mapped_host(&mapping, destination);
                        if ttl > 0 && ttl <= latchet_tun::MAX_TRACEROUTE_TTL {
                            let Some(routed) = network.routed_icmp_path(dest_v4, host.as_deref())
                            else {
                                continue;
                            };
                            let hops = routed.latchet_hops();
                            if ttl < hops {
                                if let Some(relay) = routed.relay.as_ref() {
                                    let source = relay_hop_source(destination, relay.as_str());
                                    if let Some(error) =
                                        latchet_tun::stack::time_exceeded(&packet, source)
                                    {
                                        let _ = updates.send(StackUpdate::Packet(error)).await;
                                    }
                                }
                                continue;
                            }
                            if ttl == hops {
                                let Some(ping) = network.ping_exit(dest_v4, host.as_deref()) else {
                                    continue;
                                };
                                let Some(reply) = latchet_tun::stack::time_exceeded(
                                    &packet,
                                    IpAddr::V4(routed.router_ip),
                                ) else {
                                    continue;
                                };
                                if !pings.admit(destination, ttl) {
                                    continue;
                                }
                                let updates = updates.clone();
                                let pings = Arc::clone(&pings);
                                flows.spawn(async move {
                                    let answered = tokio::time::timeout(
                                        std::time::Duration::from_secs(1),
                                        ping,
                                    )
                                    .await
                                    .is_ok_and(|result| result.is_ok());
                                    pings.release(destination, ttl);
                                    if answered {
                                        let _ = updates.send(StackUpdate::Packet(reply)).await;
                                    }
                                });
                                continue;
                            }
                            let Some(remaining_ttl) = routed.remaining_ttl(ttl) else {
                                continue;
                            };
                            let Some(probe) = network.probe_routed(
                                dest_v4,
                                host.as_deref(),
                                id,
                                seq,
                                remaining_ttl,
                                payload,
                            ) else {
                                continue;
                            };
                            if !pings.admit(destination, ttl) {
                                continue;
                            }
                            let updates = updates.clone();
                            let pings = Arc::clone(&pings);
                            flows.spawn(async move {
                                let outcome = tokio::time::timeout(
                                    std::time::Duration::from_secs(2),
                                    probe,
                                )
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
                                    }) => latchet_tun::stack::echo_reply_with_payload(
                                        &packet,
                                        &reply_payload,
                                    ),
                                    None => None,
                                };
                                if let Some(reply) = reply {
                                    let _ = updates.send(StackUpdate::Packet(reply)).await;
                                }
                            });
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
                            let reply_payload = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                ping,
                            )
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
                    if let Some(route) = route.as_ref() {
                        let hops = if route.relay.is_some() { 2 } else { 1 };
                        if u16::from(ttl) < hops {
                            if let Some(relay) = route.relay.as_ref() {
                                let source = relay_hop_source(destination, relay.as_str());
                                if let Some(error) = latchet_tun::stack::time_exceeded(&packet, source) {
                                    let _ = updates.send(StackUpdate::Packet(error)).await;
                                }
                            }
                            continue;
                        }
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
                            let answered = tokio::time::timeout(
                                std::time::Duration::from_secs(1),
                                ping,
                            )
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
                        let Some(routed) = network.routed_icmp_path(dest_v4, host.as_deref()) else {
                            continue;
                        };
                        let hops = routed.latchet_hops();
                        if ttl < hops {
                            if let Some(relay) = routed.relay.as_ref() {
                                let source = relay_hop_source(destination, relay.as_str());
                                if let Some(error) =
                                    latchet_tun::stack::time_exceeded(&packet, source)
                                {
                                    let _ = updates.send(StackUpdate::Packet(error)).await;
                                }
                            }
                            continue;
                        }
                        if ttl == hops {
                            let Some(ping) = network.ping_exit(dest_v4, host.as_deref()) else {
                                continue;
                            };
                            let Some(reply) = latchet_tun::stack::time_exceeded(
                                &packet,
                                IpAddr::V4(routed.router_ip),
                            ) else {
                                continue;
                            };
                            if !pings.admit(destination, ttl) {
                                continue;
                            }
                            let updates = updates.clone();
                            let pings = Arc::clone(&pings);
                            flows.spawn(async move {
                                let answered = tokio::time::timeout(
                                    std::time::Duration::from_secs(1),
                                    ping,
                                )
                                .await
                                .is_ok_and(|result| result.is_ok());
                                pings.release(destination, ttl);
                                if answered {
                                    let _ = updates.send(StackUpdate::Packet(reply)).await;
                                }
                            });
                            continue;
                        }
                        let Some(remaining_ttl) = routed.remaining_ttl(ttl) else {
                            continue;
                        };
                        let Some((id, seq)) =
                            latchet_tun::stack::parse_ipv4_probe_id_seq(&packet)
                        else {
                            continue;
                        };
                        let Some(probe) = network.probe_routed(
                            dest_v4,
                            host.as_deref(),
                            id,
                            seq,
                            remaining_ttl,
                            Vec::new(),
                        ) else {
                            continue;
                        };
                        if !pings.admit(destination, ttl) {
                            continue;
                        }
                        let updates = updates.clone();
                        let pings = Arc::clone(&pings);
                        flows.spawn(async move {
                            let outcome = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                probe,
                            )
                            .await
                            .ok()
                            .and_then(|result| result.ok());
                            pings.release(destination, ttl);
                            let reply = match outcome {
                                Some(latchet_tun::RoutedProbeReply::TimeExceeded { hop }) => {
                                    latchet_tun::stack::time_exceeded(&packet, IpAddr::V4(hop))
                                }
                                Some(latchet_tun::RoutedProbeReply::Reached { .. }) => {
                                    if protocol == 17 {
                                        latchet_tun::stack::port_unreachable(&packet, destination)
                                    } else {
                                        latchet_tun::stack::tcp_probe_reset(&packet)
                                    }
                                }
                                None => None,
                            };
                            if let Some(reply) = reply {
                                let _ = updates.send(StackUpdate::Packet(reply)).await;
                            }
                        });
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

/// Opens a TCP connection to a mapped host name through its route.
async fn dial_mapped_tcp(
    network: &Arc<dyn PeerNetwork>,
    host: &str,
    port: u16,
) -> io::Result<Box<dyn PeerStream>> {
    // A custom name picks its target now, so a target that went away or a name
    // that moved takes effect for this connection.
    if let Some(dial) = network.dial_tcp_name(host, port) {
        return dial.await;
    }
    let routes = network.routes();
    let Some(route) = route_for_hostname(&routes, host, Proto::Tcp, port) else {
        return Err(io::Error::other(format!(
            "no route allows a connection to {host} on port {port}"
        )));
    };
    network.dial_tcp_host(route.via, host, port).await
}

/// Opens a UDP association to a mapped host name through its route.
async fn open_mapped_udp(
    network: &Arc<dyn PeerNetwork>,
    host: &str,
    port: u16,
) -> io::Result<UdpPipes> {
    if let Some(open) = network.open_udp_name(host, port) {
        return open.await;
    }
    let routes = network.routes();
    let Some(route) = route_for_hostname(&routes, host, Proto::Udp, port) else {
        return Err(io::Error::other(format!(
            "no route allows a connection to {host} on port {port}"
        )));
    };
    network.open_udp_host(route.via, host, port).await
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
    // The connect handshake already dialled this peer; bridge the stream that
    // established reachability instead of opening a second one.
    let prepared = ready
        .lock()
        .expect("ready streams")
        .remove(&(local, remote));
    let stream = match prepared {
        Some(stream) => Ok(stream),
        None => match mapped_host(&mapping, peer) {
            Some(host) => dial_mapped_tcp(&network, &host, port).await,
            None => network.dial_tcp(peer, port).await,
        },
    };
    let mut stream = match stream {
        Ok(stream) => stream,
        Err(error) => {
            debug!(%remote, %error, "closing a TUN TCP flow: the peer could not be reached");
            flow.abort();
            return;
        }
    };
    if let Err(error) = tokio::io::copy_bidirectional(&mut flow, &mut stream).await {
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
    let pipes = match mapped_host(&mapping, peer) {
        Some(host) => open_mapped_udp(&network, &host, port).await,
        None => network.open_udp(peer, port).await,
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

    const LOCAL_APP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);
    const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
    const PREFIX_LEN: u8 = 24;
    const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);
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

    #[test]
    fn route_plan_masks_the_network_address() {
        let plan = RoutePlan::new(Ipv4Addr::new(100, 64, 0, 5), 10, "latchet0").expect("plan");
        assert_eq!(plan.cidr(), "100.64.0.0/10");
        let wide = RoutePlan::new(Ipv4Addr::new(198, 51, 100, 1), 24, "latchet1").expect("plan");
        assert_eq!(wide.cidr(), "198.51.100.0/24");
        assert!(RoutePlan::new(OVERLAY, 33, "latchet0").is_err());
        assert!(RoutePlan::new(OVERLAY, PREFIX_LEN, "").is_err());
    }

    /// The bridge routes only the relay hop addresses by itself, not the whole
    /// shared 100.64.0.0/10 range.
    #[test]
    fn the_relay_hop_route_stays_inside_the_reserved_block() {
        let plan = RoutePlan::relay_hops("latchet0").expect("plan");
        assert_eq!(plan.cidr(), "100.127.0.0/24");
        assert_eq!(
            plan.command_for(RouteTool::Ip, true).1,
            strings(&[
                "route",
                "replace",
                "100.127.0.0/24",
                "dev",
                "latchet0",
                "metric",
                "1024"
            ])
        );
    }

    /// Peers come and go with the network map: their host routes follow, and a
    /// route that stays is not touched again.
    /// Status names the range the server allocates from; before registration
    /// it names only this node's address.
    #[test]
    fn status_shows_the_reported_overlay_range() {
        let custom = latchet_proto::ip::Ipv4Cidr::parse("10.235.0.0/24").expect("cidr");
        assert_eq!(
            overlay_range_text(Some(custom), Ipv4Addr::new(10, 235, 0, 3)),
            "10.235.0.0/24"
        );
        assert_eq!(
            overlay_range_text(None, Ipv4Addr::new(10, 235, 0, 3)),
            "10.235.0.3/32"
        );
    }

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
        );
        sync_routes_with(
            RouteTool::Ip,
            &mut installed,
            vec![plan(3), plan(4)],
            &runner,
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
                "del 10.235.0.2/32",
                "replace 10.235.0.4/32"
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
        let hops = RoutePlan::relay_hops("utun5").expect("plan");
        assert_eq!(
            line(&hops, true),
            format!(
                "route -n add -inet -net {} -interface utun5",
                latchet_proto::naming::RELAY_ROUTE_IPV4_CIDR
            )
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
        );
        sync_routes_with(
            RouteTool::Bsd,
            &mut installed,
            vec![plan(3), plan(4)],
            &runner,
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
                "route -n delete -inet -host 10.235.0.2 -interface utun5",
                "route -n add -inet -host 10.235.0.4 -interface utun5",
            ]
        );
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
                "10.233.0.0/24",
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
                "10.233.0.0/24",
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
        });
        (network, dial_receiver, target_receiver, udp_receiver)
    }

    impl PeerNetwork for FakeNetwork {
        fn dial_tcp(&self, peer: IpAddr, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            let dials = self.dials.clone();
            let targets = self.targets.clone();
            let fail = self.fail_dial.load(Ordering::Relaxed);
            Box::pin(async move {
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
        let mut options = TunOptions::new(LOCAL_APP, OVERLAY, PREFIX_LEN);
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
        fn finish(self) {
            self.bridge.shutdown().expect("shutdown");
            let written = std::fs::read_to_string(&self.hosts_path).expect("hosts file");
            assert!(
                !written.contains(HOSTS_BEGIN),
                "the managed block must be gone"
            );
            assert!(written.contains("127.0.0.1 localhost"));
            let calls = self.runner.calls();
            assert_eq!(calls.len(), 2, "expected the route to be added and removed");
            // The host's own route tool; both forms are checked one by one above.
            let removal = RoutePlan::relay_hops("test0")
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
        test.finish();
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
        test.finish();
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
        test.finish();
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
        test.finish();
    }

    #[test]
    fn options_default_to_the_overlay_addressing_and_the_system_hosts_file() {
        let options = TunOptions::new(LOCAL_APP, Ipv4Addr::new(100, 64, 0, 0), 10);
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
            let mut options = TunOptions::new(LOCAL_APP, OVERLAY, PREFIX_LEN);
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
            eprintln!("TUN bridge probe using interface {}", bridge.device_name());
            // The peer gets its host route, as the daemon gives every peer one;
            // the device itself only has a host address.
            bridge
                .update_routes(&[(REMOTE_IP, 32)])
                .expect("peer route");
            bridge
                .update_hosts(&[(IpAddr::V4(LOCAL_APP), String::from("self.latchet.internal"))])
                .expect("hosts block");
            let hosts = std::fs::read_to_string(&hosts_path).expect("hosts file");
            assert!(hosts.contains("10.233.0.1\tself.latchet.internal"));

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

            bridge.shutdown().expect("shutdown");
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

    fn hosts_map() -> Netmap {
        use latchet_proto::identity::{NetworkId, NodeName};
        use latchet_proto::names::{NameEntry, NameTarget};
        use latchet_proto::netmap::{Network, Peer, RelayTicket, SelfNode};
        let key = |byte: u8| NodeId::from_bytes([byte; 32]);
        let peer = |byte: u8, name: &str, ip: [u8; 4], online: bool| Peer {
            key: key(byte),
            name: NodeName::parse(name).expect("name"),
            ip: Ipv4Addr::from(ip),
            ip6: None,
            tags: Vec::new(),
            online,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: latchet_proto::policy::AllowList::empty(),
            allow_out: latchet_proto::policy::AllowList::empty(),
            lock: None,
            offers: Default::default(),
        };
        Netmap {
            version: 1,
            network: Network {
                id: NetworkId::from_bytes([7; 16]),
                suffix: String::from("latchet.internal"),
            },
            self_node: SelfNode {
                key: key(1),
                name: NodeName::parse("me").expect("name"),
                ip: Ipv4Addr::new(100, 64, 0, 1),
                ip6: None,
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![
                peer(2, "db1", [100, 64, 0, 2], false),
                peer(3, "db2", [100, 64, 0, 3], true),
            ],
            relays: Vec::new(),
            relay_ticket: RelayTicket::from_raw(b"{}", &[0; 64]),
            endpoints: Vec::new(),
            server_time: 0,
            server_key_next: None,
            lock_policy: None,
            names: Some(vec![
                NameEntry {
                    name: String::from("*.dev.example.com"),
                    targets: vec![NameTarget::Node { key: key(3) }],
                },
                NameEntry {
                    name: String::from("db.example.com"),
                    targets: vec![
                        NameTarget::Node { key: key(2) },
                        NameTarget::Node { key: key(3) },
                    ],
                },
            ]),
            multihop_offers: None,
        }
    }

    #[test]
    fn the_hosts_block_never_names_proxy_discovery_labels() {
        let mut map = hosts_map();
        map.peers[0].name = latchet_proto::identity::NodeName::parse("wpad").expect("name");
        let entries = hosts_entries(&map);
        assert!(!entries.iter().any(|(_, name)| name.starts_with("wpad")));
        assert!(entries.iter().any(|(_, name)| name == "me"));
    }

    /// Without a resolver the hosts file has to carry everything it can: the
    /// short and the full node names, and the exact custom names pointing at an
    /// online target; a wildcard cannot be written and is left out.
    #[test]
    fn the_hosts_block_carries_short_names_and_exact_custom_names() {
        let mut map = hosts_map();
        let v6_self: Ipv6Addr = "fd88:833a:6602:7b4e:61b8:69b4:5cb:a128".parse().unwrap();
        let v6_peer: Ipv6Addr = "fd88:833a:6602:ed53:8f7b:d3f9:387f:220e".parse().unwrap();
        map.self_node.ip6 = Some(v6_self);
        map.peers[1].ip6 = Some(v6_peer);
        let entries = hosts_entries(&map);
        let has = |address: [u8; 4], name: &str| {
            entries.contains(&(IpAddr::V4(Ipv4Addr::from(address)), name.to_owned()))
        };
        assert!(has([100, 64, 0, 1], "me.latchet.internal"));
        assert!(has([100, 64, 0, 1], "me"));
        assert!(has([100, 64, 0, 2], "db1.latchet.internal"));
        assert!(has([100, 64, 0, 3], "db2"));
        // The first target is offline, so the online one is used.
        assert!(has([100, 64, 0, 3], "db.example.com"));
        // IPv6 addresses are written alongside IPv4 for nodes and exact custom names.
        assert!(entries.contains(&(IpAddr::V6(v6_self), String::from("me.latchet.internal"))));
        assert!(entries.contains(&(IpAddr::V6(v6_peer), String::from("db2.latchet.internal"))));
        assert!(entries.contains(&(IpAddr::V6(v6_peer), String::from("db.example.com"))));
        assert!(!entries.iter().any(|(_, name)| name.contains('*')));
        assert!(!entries
            .iter()
            .any(|(_, name)| name.ends_with("dev.example.com")));
    }

    #[test]
    fn the_resolver_is_touched_only_when_asked_for() {
        let mut options = TunOptions::new(LOCAL_APP, OVERLAY, PREFIX_LEN);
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
        let mut options = TunOptions::new(LOCAL_APP, OVERLAY, PREFIX_LEN);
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
        bridge
            .update_dns(
                &Records::empty(),
                &Domains {
                    search: vec![String::from("latchet.internal")],
                    route: vec![String::from("latchet.internal")],
                },
            )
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
        bridge.shutdown().expect("shutdown");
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
        assert_eq!(slots.dropped.load(Ordering::Relaxed), 1);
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
        assert_eq!(slots.dropped.load(Ordering::Relaxed), 2);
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
}
