//! Reads the host's addresses and routes for the TUN conflict checks.
//!
//! The route installer in this crate drives the system tools, so the readers do
//! the same: no netlink or routing socket code of our own. Linux is read with
//! `ip`; macOS with `ifconfig`, `netstat -rn` and `route -n get`; Windows with
//! `route print`, which gives the interface addresses and routes the block
//! choice needs but no per-address lookup. Where a reader has no tool it says
//! "unsupported" and the callers report the check as not made.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::time::Duration;

use latchet_proto::ip::Ipv4Cidr;

use crate::tun_check::{HostFacts, LocalRoute, Subnet};

/// Most lines of command output or resolver file that are read.
const MAX_LINES: usize = 4096;

/// Reads interface subnets, main-table routes, default gateways, the system
/// name servers and the addresses of the control plane hosts.
///
/// `own_adapter` is the address of the adapter this process runs, once it
/// exists. Windows names the interface of a route by its address, so that is
/// how its rows are told apart there; elsewhere the device name does it.
///
/// `probe` says whether and how the fake-ip probe runs; see [FakeIp].
///
/// An error means the host cannot be inspected here.
pub fn gather(
    resolv_conf: &Path,
    control_hosts: &[String],
    own_adapter: Option<Ipv4Addr>,
    probe: FakeIp<'_>,
) -> io::Result<HostFacts> {
    let (interfaces, (routes, gateways)) = if cfg!(target_os = "macos") {
        let addresses = run_tool("ifconfig", &[])?;
        let routes = run_tool("netstat", &["-rn", "-f", "inet"])?;
        (parse_ifconfig(&addresses), parse_netstat_routes(&routes))
    } else if cfg!(windows) {
        parse_route_print(&run_tool("route", &["print", "-4"])?, own_adapter)
    } else {
        let addresses = run_ip(&["-4", "-o", "addr", "show"])?;
        let routes = run_ip(&["-4", "route", "show", "table", "main"])?;
        (parse_addresses(&addresses), parse_routes(&routes))
    };
    let mut facts = HostFacts {
        interfaces,
        ..HostFacts::default()
    };
    facts.tailscale = tailscale_marker();
    facts.routes = routes;
    facts.gateways = gateways;
    if cfg!(windows) {
        // Windows keeps its name servers per interface, not in a file.
        if let Ok(text) = run_tool(
            &crate::sys::tun::netsh(),
            &["interface", "ipv4", "show", "dnsservers"],
        ) {
            facts.nameservers = parse_netsh_dns_servers(&text);
        }
    } else if let Ok(text) = std::fs::read_to_string(resolv_conf) {
        facts.nameservers = parse_nameservers(&text);
    }
    facts.control_of = lookup_all(control_hosts, LOOKUP_WAIT, resolve_ipv4);
    for host in control_hosts {
        facts.control.extend(&facts.control_of[host]);
    }
    facts.fake_ip = match probe {
        FakeIp::Probe => fake_ip_probe().flatten(),
        FakeIp::Remembered(probe) => probe.answer(
            &facts.nameservers,
            &facts.gateways,
            std::time::Instant::now(),
            fake_ip_probe,
        ),
        FakeIp::Skip => None,
    };
    Ok(facts)
}

/// How long one reading waits for the control servers' names. A name server
/// belongs to one network, and the start of the others waits for it.
const LOOKUP_WAIT: Duration = Duration::from_secs(3);

/// Looks every host up at once and returns what was found in time, with an
/// entry for each host. A lookup that takes longer is dropped when it is done.
///
/// An address of this device itself is left out: a route of a network can cover
/// the name of its own server.
fn lookup_all(
    hosts: &[String],
    wait: Duration,
    lookup: fn(&str) -> Vec<Ipv4Addr>,
) -> std::collections::HashMap<String, Vec<Ipv4Addr>> {
    let mut found: std::collections::HashMap<_, _> = hosts
        .iter()
        .map(|host| (host.clone(), Vec::new()))
        .collect();
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut open = 0;
    for host in found.keys().cloned() {
        let sender = sender.clone();
        let thread = std::thread::Builder::new().name(String::from("control-lookup"));
        let started = thread.spawn(move || {
            let addresses = lookup(&host);
            let _ = sender.send((host, addresses));
        });
        open += usize::from(started.is_ok());
    }
    let until = std::time::Instant::now() + wait;
    for _ in 0..open {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let Ok((host, mut addresses)) = receiver.recv_timeout(left) else {
            break;
        };
        addresses.retain(|address| !latchet_core::routes::is_own_address((*address).into()));
        found.insert(host, addresses);
    }
    found
}

/// How a reading of the host learns whether the system resolver hands out
/// fake-ip addresses.
#[derive(Clone, Copy)]
pub enum FakeIp<'a> {
    /// Asks the resolver now.
    Probe,
    /// Uses the last answer of a running bridge while it still stands; see
    /// [FakeIpProbe].
    Remembered(&'a FakeIpProbe),
    /// Does not ask: the caller does not look at the answer, and the lookup
    /// may wait for a slow resolver.
    Skip,
}

/// The last fake-ip probe and the name servers and default gateways it was
/// made under.
///
/// A fake-ip DNS server usually comes with a change of the host's name servers
/// or of the router it sits on, so the probe, a lookup through the system
/// resolver that may wait for a slow server, is not repeated every monitor
/// round while neither changed. Not always: behind systemd-resolved the name
/// server stays 127.0.0.53, and a router can switch fake-ip on in place. So an
/// answer stands for [FAKE_IP_PROBE_KEEP] at most, and a lookup that did not
/// finish (no network yet at boot, a resolver that does not answer) is not
/// remembered at all.
#[derive(Default)]
pub struct FakeIpProbe {
    last: std::sync::Mutex<Option<ProbeRecord>>,
}

struct ProbeRecord {
    nameservers: Vec<Ipv4Addr>,
    gateways: Vec<Ipv4Addr>,
    at: std::time::Instant,
    answer: Option<Ipv4Addr>,
}

/// How long a fake-ip probe answer stands while the name servers and the
/// gateways stay the same.
pub const FAKE_IP_PROBE_KEEP: Duration = Duration::from_secs(300);

impl FakeIpProbe {
    /// The fake-ip answer under these name servers and gateways at `now`: the
    /// last one when neither changed and it is recent, otherwise a new
    /// `probe`. The probe gives `None` when the lookup did not finish, and
    /// `Some` of its answer otherwise.
    pub fn answer(
        &self,
        nameservers: &[Ipv4Addr],
        gateways: &[Ipv4Addr],
        now: std::time::Instant,
        probe: impl FnOnce() -> Option<Option<Ipv4Addr>>,
    ) -> Option<Ipv4Addr> {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(record) = last.as_ref() {
            if record.nameservers == nameservers
                && record.gateways == gateways
                && now.saturating_duration_since(record.at) < FAKE_IP_PROBE_KEEP
            {
                return record.answer;
            }
        }
        let Some(answer) = probe() else {
            *last = None;
            return None;
        };
        *last = Some(ProbeRecord {
            nameservers: nameservers.to_vec(),
            gateways: gateways.to_vec(),
            at: now,
            answer,
        });
        answer
    }

    /// Drops the remembered answer, so the next reading asks again: a finding
    /// that must be confirmed is not confirmed by the answer that led to it.
    pub fn forget(&self) {
        *self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

/// How long the fake-ip probe waits for the system resolver. A resolver that
/// does not answer in time is no fake-ip server as far as the block choice
/// goes, and the start does not wait for it.
const FAKE_IP_PROBE_WAIT: Duration = Duration::from_millis(1500);

/// Looks the public probe name up through the system resolver and returns the
/// answer that can only be a fake-ip address, if there is one, or `None` when
/// the lookup did not finish with an answer.
///
/// The lookup runs on its own thread so the wait is bounded; a lookup that
/// outlasts it finishes in the background and is dropped.
fn fake_ip_probe() -> Option<Option<Ipv4Addr>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(String::from("fake-ip-probe"))
        .spawn(move || {
            // The trailing dot keeps the search domains out of the lookup.
            let name = format!("{}.", latchet_proto::naming::FAKE_IP_PROBE_NAME);
            let _ = sender.send(resolve_ipv4(&name));
        })
        .ok()?;
    let answers = receiver.recv_timeout(FAKE_IP_PROBE_WAIT).ok()?;
    if answers.is_empty() {
        // The name always resolves somewhere; no address is a failed lookup.
        return None;
    }
    Some(latchet_tun::block::fake_ip_answer(&answers))
}

/// Finds Tailscale's footprint on this Linux host: its interface, or the
/// firewall chain it puts in front of every packet from 100.64.0.0/10.
///
/// Returns a short description of what was found. The chain is read with the
/// firewall tools, which need privilege; without it only the interface can be
/// seen, and a host that cannot be read this way reports nothing.
pub fn tailscale_marker() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    if let Ok(link) = run_ip(&["-o", "link", "show", "dev", TAILSCALE_DEVICE]) {
        if link_is_up(&link) {
            return Some(format!("the interface {TAILSCALE_DEVICE}"));
        }
    }
    let chain_exists = |program: &str, args: &[&str]| {
        crate::sys::tool::command(program)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    };
    if chain_exists("iptables", &["-S", TAILSCALE_CHAIN])
        || chain_exists(
            "nft",
            &["list", "chain", "ip", "ts-filter", TAILSCALE_CHAIN],
        )
    {
        return Some(format!("the firewall chain {TAILSCALE_CHAIN}"));
    }
    None
}

/// The interface Tailscale creates on Linux.
const TAILSCALE_DEVICE: &str = "tailscale0";
/// The firewall chain Tailscale drops foreign 100.64.0.0/10 sources in.
const TAILSCALE_CHAIN: &str = "ts-input";

/// Whether `ip -o link show` output describes an interface with the UP flag.
pub fn link_is_up(text: &str) -> bool {
    text.lines().take(MAX_LINES).any(|line| {
        line.split_once('<')
            .and_then(|(_, rest)| rest.split_once('>'))
            .is_some_and(|(flags, _)| flags.split(',').any(|flag| flag == "UP"))
    })
}

/// Asks the kernel which interface it would send a packet for `address` through.
///
/// `Ok(None)` means the kernel has no route. Platforms without the tool return
/// an `Unsupported` error.
pub fn route_get(address: Ipv4Addr) -> io::Result<Option<String>> {
    #[cfg(target_os = "windows")]
    {
        windows_best_interface(std::net::IpAddr::V4(address))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if cfg!(target_os = "macos") {
            return bsd_route_get(&["-n", "get", "-inet", &address.to_string()]);
        }
        if !cfg!(target_os = "linux") {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let output = crate::sys::tool::command("ip")
            .args(["-4", "route", "get", &address.to_string()])
            .output()
            .map_err(unsupported_when_missing)?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(parse_route_get(&String::from_utf8_lossy(&output.stdout)))
    }
}

/// Asks the kernel which interface it would send an IPv6 packet for `address` through.
pub fn route_get_v6(address: Ipv6Addr) -> io::Result<Option<String>> {
    #[cfg(target_os = "windows")]
    {
        windows_best_interface(std::net::IpAddr::V6(address))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if cfg!(target_os = "macos") {
            return bsd_route_get(&["-n", "get", "-inet6", &address.to_string()]);
        }
        if !cfg!(target_os = "linux") {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let output = crate::sys::tool::command("ip")
            .args(["-6", "route", "get", &address.to_string()])
            .output()
            .map_err(unsupported_when_missing)?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(parse_route_get(&String::from_utf8_lossy(&output.stdout)))
    }
}

/// Public IPv6 unicast address probed on Linux, macOS, and Windows to verify
/// default IPv6 egress is blocked while exit-node mode is active.
pub const PUBLIC_IPV6_PROBE: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

/// Checks on Linux, macOS, and Windows whether an unmarked socket connecting to
/// [PUBLIC_IPV6_PROBE] would leave through an interface other than `device`
/// (the TUN device).
///
/// Connecting an unmarked IPv6 UDP socket triggers OS source address selection
/// without sending any packet: on Linux the subsequent `ip -6 route get ...
/// from <local>` reflects the actual second-pass route lookup, on macOS
/// `route -n get -inet6` resolves the egress interface for [PUBLIC_IPV6_PROBE],
/// and on Windows `GetBestInterfaceEx` returns the egress interface for
/// [PUBLIC_IPV6_PROBE].
///
/// Returns `Ok(Some(iface))` when public IPv6 would leave through `iface`
/// (`iface != device`), `Ok(None)` when routed into `device`, blocked,
/// unreachable, or IPv6 is disabled, and `Err(Unsupported)` on other platforms.
pub fn public_ipv6_egress(device: &str) -> io::Result<Option<String>> {
    #[cfg(target_os = "windows")]
    {
        let Ok(socket) = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
            return Ok(None);
        };
        if socket.connect((PUBLIC_IPV6_PROBE, 53)).is_err() {
            return Ok(None);
        }
        Ok(
            windows_best_interface(std::net::IpAddr::V6(PUBLIC_IPV6_PROBE))?
                .filter(|iface| iface != device),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        if cfg!(target_os = "macos") {
            let can_connect = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
                .and_then(|socket| socket.connect((PUBLIC_IPV6_PROBE, 53)))
                .is_ok();
            return macos_public_ipv6_egress(device, can_connect, route_get_v6);
        }
        if !cfg!(target_os = "linux") {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let Ok(socket) = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
            return Ok(None);
        };
        if socket.connect((PUBLIC_IPV6_PROBE, 53)).is_err() {
            return Ok(None);
        }
        let local = match socket.local_addr() {
            Ok(std::net::SocketAddr::V6(addr)) => *addr.ip(),
            _ => return Ok(None),
        };
        let output = crate::sys::tool::command("ip")
            .args([
                "-6",
                "route",
                "get",
                &PUBLIC_IPV6_PROBE.to_string(),
                "from",
                &local.to_string(),
            ])
            .output()
            .map_err(unsupported_when_missing)?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(
            parse_route_get_egress(&String::from_utf8_lossy(&output.stdout))
                .filter(|iface| iface != device),
        )
    }
}

#[cfg(any(not(target_os = "windows"), test))]
fn macos_public_ipv6_egress(
    device: &str,
    can_connect: bool,
    route_lookup: impl FnOnce(Ipv6Addr) -> io::Result<Option<String>>,
) -> io::Result<Option<String>> {
    if !can_connect {
        return Ok(None);
    }
    Ok(route_lookup(PUBLIC_IPV6_PROBE)?
        .filter(|iface| iface != device && iface != "lo" && iface != "lo0"))
}

/// Asks Windows which non-loopback interface alias carries packets to `address`.
#[cfg(target_os = "windows")]
fn windows_best_interface(address: std::net::IpAddr) -> io::Result<Option<String>> {
    use std::net::IpAddr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterfaceEx;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN,
        SOCKADDR_IN6, SOCKADDR_IN6_0,
    };

    let mut index: u32 = 0;
    let status = match address {
        IpAddr::V4(v4) => {
            let addr = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `addr` is a valid initialized `SOCKADDR_IN` whose first
            // field is `sa_family = AF_INET`, and `index` is a writable u32.
            unsafe {
                GetBestInterfaceEx((&addr as *const SOCKADDR_IN).cast::<SOCKADDR>(), &mut index)
            }
        }
        IpAddr::V6(v6) => {
            let addr = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
            // SAFETY: `addr` is a valid initialized `SOCKADDR_IN6` whose first
            // field is `sa_family = AF_INET6`, and `index` is a writable u32.
            unsafe {
                GetBestInterfaceEx(
                    (&addr as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                    &mut index,
                )
            }
        }
    };
    if status != NO_ERROR {
        return Ok(None);
    }
    Ok(interface_alias(index))
}

/// The name of a network card, none for the loopback interface.
#[cfg(target_os = "windows")]
fn interface_alias(index: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, IF_TYPE_SOFTWARE_LOOPBACK,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH};

    let mut luid = NET_LUID_LH::default();
    // SAFETY: `luid` is a writable `NET_LUID_LH`.
    if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } != NO_ERROR {
        return None;
    }
    // SAFETY: `luid` was initialized by `ConvertInterfaceIndexToLuid`; the top
    // 16 bits of `NET_LUID_LH.Value` hold `IfType`.
    if ((unsafe { luid.Value } >> 48) as u32) == IF_TYPE_SOFTWARE_LOOPBACK {
        return None;
    }
    let mut alias = vec![0u16; IF_MAX_STRING_SIZE as usize + 1];
    // SAFETY: `luid` is initialized and `alias` is a writable UTF-16 buffer of
    // length `alias.len()`.
    if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) } != NO_ERROR {
        return None;
    }
    let end = alias
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(alias.len());
    let name = String::from_utf16_lossy(&alias[..end]);
    (!name.is_empty()).then_some(name)
}

/// How Windows treats what is sent from one network card, for one address
/// family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardState {
    /// The name of the card.
    pub name: String,
    /// False without a cable or a wireless network.
    pub connected: bool,
    /// IP forwarding is on, as Internet Connection Sharing needs it.
    pub forwards: bool,
    /// Packets with an address of this card may leave through another one.
    pub weak_send: bool,
}

/// The network cards of this host, by interface index.
///
/// Windows follows `IP_UNICAST_IF` only on a card with neither forwarding nor
/// weak host sends. With one of them it looks the route up as if the socket
/// were not bound.
pub trait Cards: Send {
    /// The state of a card, or `None` when it is not known.
    fn state(&self, index: u32, ipv6: bool) -> Option<CardState>;
    /// Switches weak host sends of a card until the next start of Windows.
    fn set_weak_send(&self, index: u32, ipv6: bool, on: bool) -> io::Result<()>;
}

/// [Cards] of the running system. Only Windows answers.
pub struct HostCards;

#[cfg(not(target_os = "windows"))]
impl Cards for HostCards {
    fn state(&self, _index: u32, _ipv6: bool) -> Option<CardState> {
        None
    }

    fn set_weak_send(&self, _index: u32, _ipv6: bool, _on: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(target_os = "windows")]
impl Cards for HostCards {
    fn state(&self, index: u32, ipv6: bool) -> Option<CardState> {
        let row = ip_interface(index, ipv6).ok()?;
        Some(CardState {
            name: interface_alias(index).unwrap_or_else(|| format!("interface {index}")),
            connected: row.Connected,
            forwards: row.ForwardingEnabled,
            weak_send: row.WeakHostSend,
        })
    }

    fn set_weak_send(&self, index: u32, ipv6: bool, on: bool) -> io::Result<()> {
        use windows_sys::Win32::Foundation::NO_ERROR;
        use windows_sys::Win32::NetworkManagement::IpHelper::SetIpInterfaceEntry;

        let mut row = ip_interface(index, ipv6)?;
        row.WeakHostSend = on;
        if !ipv6 {
            // Windows refuses the IPv4 row it just gave with another value.
            row.SitePrefixLength = 0;
        }
        // SAFETY: `row` was filled in by `GetIpInterfaceEntry`.
        match unsafe { SetIpInterfaceEntry(&mut row) } {
            NO_ERROR => Ok(()),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
}

#[cfg(target_os = "windows")]
fn ip_interface(
    index: u32,
    ipv6: bool,
) -> io::Result<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPINTERFACE_ROW> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut row = MIB_IPINTERFACE_ROW::default();
    // SAFETY: `row` is a writable `MIB_IPINTERFACE_ROW`.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = if ipv6 { AF_INET6 } else { AF_INET };
    row.InterfaceIndex = index;
    // SAFETY: `row` is initialized and names the card by family and index.
    match unsafe { GetIpInterfaceEntry(&mut row) } {
        NO_ERROR => Ok(row),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// Parses `ip route get` output for an active non-loopback egress interface,
/// ignoring blackhole, unreachable, prohibit, throw, and loopback routes.
pub fn parse_route_get_egress(text: &str) -> Option<String> {
    let first = text.lines().next()?;
    let tokens: Vec<&str> = first.split_whitespace().collect();
    if matches!(
        tokens.first(),
        Some(&"blackhole" | &"unreachable" | &"prohibit" | &"throw")
    ) {
        return None;
    }
    let at = tokens.iter().position(|token| *token == "dev")?;
    tokens
        .get(at + 1)
        .filter(|device| **device != "lo" && **device != "lo0")
        .map(|device| (*device).to_owned())
}

/// The interface of the route for exactly `network/prefix`, when the main
/// table has one.
///
/// Linux reads it with `ip -6 route show exact`, macOS with `route -n get`,
/// which answers for the route that matches and names its destination.
/// Elsewhere the answer is `Unsupported`.
pub fn route_device_v6(network: Ipv6Addr, prefix: u8) -> io::Result<Option<String>> {
    if cfg!(target_os = "macos") {
        let text = run_tool("route", &["-n", "get", "-inet6", &network.to_string()]);
        return Ok(text.ok().and_then(|text| exact_bsd_route(&text, network)));
    }
    if !cfg!(target_os = "linux") {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let text = run_ip(&[
        "-6",
        "route",
        "show",
        "exact",
        &format!("{network}/{prefix}"),
    ])?;
    Ok(text.lines().find_map(parse_route_get))
}

/// The interface of a `route -n get` answer whose destination is `network`
/// itself, not a wider route such as the default one.
fn exact_bsd_route(text: &str, network: Ipv6Addr) -> Option<String> {
    let route = BsdRoute::parse(text)?;
    let destination = route
        .destination
        .split('%')
        .next()?
        .parse::<Ipv6Addr>()
        .ok()?;
    (destination == network)
        .then_some(route.interface)
        .flatten()
}

/// Reports whether IPv6 is disabled on this Linux host (or on `device` if given).
///
/// Returns `None` on non-Linux platforms where `/proc/sys/net/ipv6` does not apply.
pub fn ipv6_disabled(device: Option<&str>) -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    Some(ipv6_disabled_at(Path::new("/proc/sys/net/ipv6"), device))
}

/// Inspects a sysctl directory shaped like `/proc/sys/net/ipv6`.
pub fn ipv6_disabled_at(ipv6_root: &Path, device: Option<&str>) -> bool {
    if !ipv6_root.is_dir() {
        return true;
    }
    let is_one = |rel: &str| {
        std::fs::read_to_string(ipv6_root.join(rel))
            .map(|text| text.trim() == "1")
            .unwrap_or(false)
    };
    if is_one("conf/all/disable_ipv6") || is_one("conf/default/disable_ipv6") {
        return true;
    }
    if let Some(dev) = device {
        if !dev.is_empty() && !dev.contains('/') && is_one(&format!("conf/{dev}/disable_ipv6")) {
            return true;
        }
    }
    false
}

fn run_ip(args: &[&str]) -> io::Result<String> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::from(io::ErrorKind::Unsupported));
    }
    let output = crate::sys::tool::command("ip")
        .args(args)
        .output()
        .map_err(unsupported_when_missing)?;
    if !output.status.success() {
        return Err(io::Error::other("the ip tool could not list the addresses"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `route` with the arguments of one lookup and returns the interface.
#[cfg(not(target_os = "windows"))]
fn bsd_route_get(args: &[&str]) -> io::Result<Option<String>> {
    let output = crate::sys::tool::command("route")
        .args(args)
        .output()
        .map_err(unsupported_when_missing)?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(BsdRoute::parse(&String::from_utf8_lossy(&output.stdout)).and_then(|route| route.interface))
}

fn run_tool(program: &str, args: &[&str]) -> io::Result<String> {
    let output = crate::sys::tool::command(program)
        .args(args)
        .output()
        .map_err(unsupported_when_missing)?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{program} could not read the host"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn unsupported_when_missing(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::NotFound {
        io::Error::from(io::ErrorKind::Unsupported)
    } else {
        error
    }
}

/// The IPv4 addresses of a host name, or the address itself.
pub fn resolve_ipv4(host: &str) -> Vec<Ipv4Addr> {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return vec![address];
    }
    match (host, 0).to_socket_addrs() {
        Ok(found) => found
            .filter_map(|address| match address.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Parses `ip -4 -o addr show`.
pub fn parse_addresses(text: &str) -> Vec<Subnet> {
    let mut subnets = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let (Some(device), Some(at)) = (
            tokens.get(1),
            tokens.iter().position(|token| *token == "inet"),
        ) else {
            continue;
        };
        let Some(first) = tokens.get(at + 1) else {
            continue;
        };
        let device = device.trim_end_matches(':');
        // A point-to-point address prints "local peer remote/prefix": the
        // remote end is the subnet, and the local end is an address of this
        // host as well, wherever it lies.
        if first.contains('/') {
            if let Some(cidr) = parse_destination(first) {
                subnets.push(Subnet {
                    device: device.to_owned(),
                    cidr,
                });
            }
            continue;
        }
        let remote = tokens
            .iter()
            .position(|token| *token == "peer")
            .and_then(|peer| tokens.get(peer + 1).copied())
            .and_then(parse_destination);
        let local = first.parse::<Ipv4Addr>().ok();
        push_point_to_point(&mut subnets, device, local, remote);
    }
    subnets
}

/// Parses `ip -4 route show table main` into non-default routes and the
/// gateways of default routes.
pub fn parse_routes(text: &str) -> (Vec<LocalRoute>, Vec<Ipv4Addr>) {
    let mut routes = Vec::new();
    let mut gateways = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        if line.starts_with(char::is_whitespace) {
            // Continuation lines of a multipath route.
            continue;
        }
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        if matches!(
            tokens.first(),
            Some(&"blackhole" | &"unreachable" | &"prohibit" | &"throw")
        ) {
            tokens.remove(0);
        }
        let Some(destination) = tokens.first() else {
            continue;
        };
        let value_after = |key: &str| {
            tokens
                .iter()
                .position(|token| *token == key)
                .and_then(|at| tokens.get(at + 1))
                .copied()
        };
        if *destination == "default" || *destination == "0.0.0.0/0" {
            if let Some(gateway) = value_after("via").and_then(|via| via.parse().ok()) {
                gateways.push(gateway);
            }
            continue;
        }
        let Some(cidr) = parse_destination(destination) else {
            continue;
        };
        routes.push(LocalRoute {
            cidr,
            device: value_after("dev").unwrap_or_default().to_owned(),
        });
    }
    (routes, gateways)
}

/// Parses Windows `route print -4` into interface addresses, non-default
/// routes and the gateways of default routes.
///
/// Only the rows of the active route table are read: the destination, the
/// netmask, the gateway, the interface address and the metric. The headings and the gateway word for directly attached
/// routes are translated on localised systems, so neither is relied on.
/// Windows names the interface of a route by its address; that address stands
/// for the interface here, and every distinct one counts as an interface
/// address. Rows of `own`, the adapter this process created, are left out: the
/// block route through it is not a conflict with itself. The adapter of
/// another daemon on the same host stays in, so a second one picks another
/// block.
pub fn parse_route_print(
    text: &str,
    own: Option<Ipv4Addr>,
) -> (Vec<Subnet>, (Vec<LocalRoute>, Vec<Ipv4Addr>)) {
    let mut interfaces: Vec<Subnet> = Vec::new();
    let mut routes = Vec::new();
    let mut gateways = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // The gateway word can be several words long once translated, so the
        // columns are taken from both ends.
        let [destination, mask, middle @ .., interface, metric] = tokens.as_slice() else {
            continue;
        };
        if middle.is_empty() {
            // Four columns: the persistent routes, which the active table
            // already lists when they apply.
            continue;
        }
        let gateway = middle.join(" ");
        let (Ok(destination), Ok(mask), Ok(interface), Ok(_)) = (
            destination.parse::<Ipv4Addr>(),
            mask.parse::<Ipv4Addr>(),
            interface.parse::<Ipv4Addr>(),
            metric.parse::<u32>(),
        ) else {
            continue;
        };
        let mask = u32::from(mask);
        let prefix = mask.leading_ones();
        if mask.checked_shl(prefix).unwrap_or(0) != 0 || Some(interface) == own {
            continue;
        }
        let device = interface.to_string();
        if !interface.is_loopback() && !interfaces.iter().any(|subnet| subnet.device == device) {
            interfaces.push(Subnet {
                device: device.clone(),
                cidr: Ipv4Cidr::new(interface, 32),
            });
        }
        if prefix == 0 {
            if let Ok(gateway) = gateway.parse() {
                gateways.push(gateway);
            }
            continue;
        }
        routes.push(LocalRoute {
            cidr: Ipv4Cidr::new(destination, prefix as u8),
            device,
        });
    }
    (interfaces, (routes, gateways))
}

/// One active IPv4 route from Windows `netsh interface ipv4 show route`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetshRoute {
    pub cidr: Ipv4Cidr,
    pub metric: u32,
    /// Windows interface index (`Idx`), accepted by `netsh interface ipv4 add|delete route`.
    pub interface: u32,
    /// Gateway IPv4 address when routed through a next hop; `None` when on-link.
    pub gateway: Option<Ipv4Addr>,
    /// Interface name when the route is on-link and Windows printed the alias.
    pub interface_name: Option<String>,
}

/// Parses rows of a Windows `netsh interface ipv4|ipv6 show route` table in a
/// locale-safe way by anchoring each row on its CIDR column.
fn parse_netsh_table<C, T>(
    text: &str,
    parse_cidr: impl Fn(&str) -> Option<C>,
    build: impl Fn(C, u32, u32, &str) -> T,
) -> Vec<T> {
    let mut routes = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let mut tokens: Vec<(usize, &str)> = Vec::new();
        let mut offset = 0;
        for part in line.split_whitespace() {
            let start = line[offset..]
                .find(part)
                .map(|at| offset + at)
                .unwrap_or(offset);
            tokens.push((start, part));
            offset = start + part.len();
        }
        let Some((cidr_pos, cidr)) = tokens
            .iter()
            .enumerate()
            .find_map(|(pos, (_, token))| parse_cidr(token).map(|c| (pos, c)))
        else {
            continue;
        };
        if cidr_pos == 0 || cidr_pos + 1 >= tokens.len() {
            continue;
        }
        let Ok(metric) = tokens[cidr_pos - 1].1.parse::<u32>() else {
            continue;
        };
        let (idx_start, idx_str) = tokens[cidr_pos + 1];
        let Ok(interface) = idx_str.parse::<u32>() else {
            continue;
        };
        let tail = line[idx_start + idx_str.len()..].trim();
        routes.push(build(cidr, metric, interface, tail));
    }
    routes
}

/// Parses Windows `netsh interface ipv4 show route` in a locale-safe way.
///
/// The headings and the first two columns (`Publish`, `Type`) are translated on
/// localised systems and may vary in word count, so each row is anchored on its
/// `a.b.c.d/p` prefix column: the token before it is the metric, the token
/// after it is the interface index, and the trimmed remainder is either the
/// gateway address or the interface alias.
pub fn parse_netsh_routes(text: &str) -> Vec<NetshRoute> {
    parse_netsh_table(
        text,
        parse_ipv4_cidr_strict,
        |cidr, metric, interface, tail| {
            let (gateway, interface_name) = if tail.is_empty() {
                (None, None)
            } else if let Ok(address) = tail.parse::<Ipv4Addr>() {
                if address.is_unspecified() {
                    (None, None)
                } else {
                    (Some(address), None)
                }
            } else {
                (None, Some(tail.to_owned()))
            };
            NetshRoute {
                cidr,
                metric,
                interface,
                gateway,
                interface_name,
            }
        },
    )
}

fn parse_ipv4_cidr_strict(text: &str) -> Option<Ipv4Cidr> {
    let (addr, prefix) = text.split_once('/')?;
    let addr: Ipv4Addr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= 32).then(|| Ipv4Cidr::new(addr, prefix))
}

/// One active IPv6 route from Windows `netsh interface ipv6 show route`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetshRoute6 {
    /// Canonical `addr/prefix` string (e.g. `::/1`, `8000::/1`).
    pub prefix: String,
    /// Route metric (`Met`).
    pub metric: u32,
    /// Windows interface index (`Idx`).
    pub interface: u32,
    /// Interface name when the route is on-link and Windows printed the alias.
    pub interface_name: Option<String>,
}

/// Parses Windows `netsh interface ipv6 show route` in a locale-safe way.
///
/// Mirrors [parse_netsh_routes]: each row is anchored on its `ipv6/prefix`
/// column, with the metric immediately before it and the interface index
/// immediately after it.
pub fn parse_netsh_routes6(text: &str) -> Vec<NetshRoute6> {
    parse_netsh_table(
        text,
        parse_ipv6_cidr_strict,
        |prefix, metric, interface, tail| {
            let interface_name = if tail.is_empty() || tail.parse::<Ipv6Addr>().is_ok() {
                None
            } else {
                Some(tail.to_owned())
            };
            NetshRoute6 {
                prefix,
                metric,
                interface,
                interface_name,
            }
        },
    )
}

fn parse_ipv6_cidr_strict(text: &str) -> Option<String> {
    let (addr, prefix) = text.split_once('/')?;
    let addr: Ipv6Addr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= 128).then(|| format!("{addr}/{prefix}"))
}

/// Parses Windows `netsh interface ipv4|ipv6 show interfaces` in a locale-safe
/// way, returning a map of interface index (`Idx`) to interface metric (`Met`).
///
/// Windows selects routes by `route metric + interface metric`. Every data row
/// starts with three unsigned integers (`Idx`, `Met`, `MTU`) regardless of
/// system locale, followed by the localized state and interface alias.
pub fn parse_netsh_interface_metrics(text: &str) -> std::collections::HashMap<u32, u32> {
    let mut metrics = std::collections::HashMap::new();
    for line in text.lines().take(MAX_LINES) {
        let mut words = line.split_whitespace();
        let (Some(idx), Some(metric), Some(mtu)) = (words.next(), words.next(), words.next())
        else {
            continue;
        };
        if let (Ok(idx), Ok(metric), Ok(_mtu)) = (
            idx.parse::<u32>(),
            metric.parse::<u32>(),
            mtu.parse::<u32>(),
        ) {
            metrics.insert(idx, metric);
        }
    }
    metrics
}

/// Parses the name servers of a resolver file.
pub fn parse_nameservers(text: &str) -> Vec<Ipv4Addr> {
    text.lines()
        .take(MAX_LINES)
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next().and_then(|word| word.parse().ok()))
                .flatten()
        })
        .collect()
}

/// Parses `netsh interface ipv4 show dnsservers`: every IPv4 address in it.
///
/// The labels are translated on localised systems, so only the addresses are
/// read; the output names interfaces and servers and nothing else that parses
/// as an address.
pub fn parse_netsh_dns_servers(text: &str) -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> = Vec::new();
    for word in text.lines().take(MAX_LINES).flat_map(str::split_whitespace) {
        if let Ok(address) = word.parse::<Ipv4Addr>() {
            if !address.is_unspecified() && !found.contains(&address) {
                found.push(address);
            }
        }
    }
    found
}

/// Parses the interface of `ip -4 route get` output.
pub fn parse_route_get(text: &str) -> Option<String> {
    let first = text.lines().next()?;
    let tokens: Vec<&str> = first.split_whitespace().collect();
    let at = tokens.iter().position(|token| *token == "dev")?;
    tokens.get(at + 1).map(|device| (*device).to_owned())
}

/// The subnet of a point-to-point address's remote end, and its local end as
/// one address when the remote subnet does not hold it: another VPN may put
/// its local end in a candidate block while the remote end lies elsewhere.
fn push_point_to_point(
    subnets: &mut Vec<Subnet>,
    device: &str,
    local: Option<Ipv4Addr>,
    remote: Option<Ipv4Cidr>,
) {
    if let Some(cidr) = remote {
        subnets.push(Subnet {
            device: device.to_owned(),
            cidr,
        });
    }
    if let Some(local) = local.filter(|local| !remote.is_some_and(|cidr| cidr.contains(*local))) {
        subnets.push(Subnet {
            device: device.to_owned(),
            cidr: Ipv4Cidr::new(local, 32),
        });
    }
}

/// Parses macOS `ifconfig`: the IPv4 subnet of every interface address.
///
/// A point-to-point address (`inet A --> B netmask M`) counts as the subnet of
/// its remote end, and its local end as one address, as on Linux.
pub fn parse_ifconfig(text: &str) -> Vec<Subnet> {
    let mut subnets = Vec::new();
    let mut device = String::new();
    for line in text.lines().take(MAX_LINES) {
        if !line.starts_with(char::is_whitespace) {
            if let Some((name, _)) = line.split_once(':') {
                device = name.to_owned();
            }
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() != Some(&"inet") {
            continue;
        }
        let Some(local) = tokens.get(1).and_then(|text| text.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        let value_after = |key: &str| {
            tokens
                .iter()
                .position(|token| *token == key)
                .and_then(|at| tokens.get(at + 1))
                .copied()
        };
        let Some(prefix) = value_after("netmask").and_then(parse_hex_mask) else {
            continue;
        };
        match value_after("-->").and_then(|text| text.parse::<Ipv4Addr>().ok()) {
            Some(remote) => push_point_to_point(
                &mut subnets,
                &device,
                Some(local),
                Some(Ipv4Cidr::new(remote, prefix)),
            ),
            None => subnets.push(Subnet {
                device: device.clone(),
                cidr: Ipv4Cidr::new(local, prefix),
            }),
        }
    }
    subnets
}

/// A netmask as `ifconfig` prints it (`0xffffff00`), as a prefix length.
fn parse_hex_mask(text: &str) -> Option<u8> {
    let mask = u32::from_str_radix(text.strip_prefix("0x")?, 16).ok()?;
    let prefix = mask.leading_ones();
    // A mask with holes is not a prefix.
    (mask.checked_shl(prefix).unwrap_or(0) == 0).then_some(prefix as u8)
}

/// Parses macOS `netstat -rn -f inet` into non-default routes and the gateways
/// of default routes, like [parse_routes].
///
/// Interface-scoped routes (flag `I`) only apply to sockets bound to that
/// interface, and cloned neighbour entries (flag `W`) are the link layer cache,
/// not routes anybody configured; both are left out.
pub fn parse_netstat_routes(text: &str) -> (Vec<LocalRoute>, Vec<Ipv4Addr>) {
    let mut routes = Vec::new();
    let mut gateways = Vec::new();
    let mut netif = None;
    for line in text.lines().take(MAX_LINES) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&"Destination") {
            netif = tokens.iter().position(|token| *token == "Netif");
            continue;
        }
        let (Some(netif), Some(destination), Some(gateway), Some(flags)) =
            (netif, tokens.first(), tokens.get(1), tokens.get(2))
        else {
            continue;
        };
        if flags.contains('I') || flags.contains('W') {
            continue;
        }
        if *destination == "default" {
            if let Ok(gateway) = gateway.parse() {
                gateways.push(gateway);
            }
            continue;
        }
        let Some(cidr) = parse_bsd_destination(destination, flags.contains('H')) else {
            continue;
        };
        routes.push(LocalRoute {
            cidr,
            device: tokens.get(netif).copied().unwrap_or_default().to_owned(),
        });
    }
    (routes, gateways)
}

/// One IPv6 prefix route from macOS `netstat -rn -f inet6`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsdNetstatRoute6 {
    /// Canonical `addr/prefix` string (e.g. `::/1`, `8000::/1`).
    pub prefix: String,
    /// True when the route carries the `I` (interface-scoped) flag.
    pub scoped: bool,
    /// The `Netif` column of the route.
    pub device: String,
}

/// Parses macOS `netstat -rn -f inet6` prefix routes, skipping cloned
/// neighbour entries (`W`) and keeping track of interface-scoped (`I`) routes.
pub fn parse_netstat_routes6(text: &str) -> Vec<BsdNetstatRoute6> {
    let mut routes = Vec::new();
    let mut netif = None;
    for line in text.lines().take(MAX_LINES) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() == Some(&"Destination") {
            netif = tokens.iter().position(|token| *token == "Netif");
            continue;
        }
        let (Some(netif), Some(destination), Some(flags)) = (netif, tokens.first(), tokens.get(2))
        else {
            continue;
        };
        if flags.contains('W') {
            continue;
        }
        let Some(prefix) = parse_bsd_ipv6_prefix(destination) else {
            continue;
        };
        let Some(device) = tokens.get(netif).copied().filter(|name| !name.is_empty()) else {
            continue;
        };
        routes.push(BsdNetstatRoute6 {
            prefix,
            scoped: flags.contains('I'),
            device: device.to_owned(),
        });
    }
    routes
}

fn parse_bsd_ipv6_prefix(text: &str) -> Option<String> {
    let (addr, prefix) = text.split_once('/')?;
    let addr = addr.split('%').next()?;
    let addr: Ipv6Addr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    (prefix <= 128).then(|| format!("{addr}/{prefix}"))
}

/// A BSD route destination as `netstat` prints it: trailing zero octets are
/// left out (`172.20.10/24`), and so is the prefix when it is the address
/// class's own (`127` is `127.0.0.0/8`, `192.0.2` is `192.0.2.0/24`, and
/// `192.0` is `192.0.0.0/24` too). A host route (flag `H`) has no mask.
fn parse_bsd_destination(text: &str, host: bool) -> Option<Ipv4Cidr> {
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
        None => (text, None),
    };
    let mut octets = [0u8; 4];
    let mut count = 0;
    for part in address.split('.') {
        if count == 4 {
            return None;
        }
        octets[count] = part.parse().ok()?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    let prefix = match prefix {
        Some(prefix) => prefix,
        None if host => 32,
        None => match octets[0] {
            0..=127 => 8,
            128..=191 => 16,
            192..=223 => 24,
            _ => 4,
        },
    };
    (prefix <= 32).then(|| Ipv4Cidr::new(Ipv4Addr::from(octets), prefix))
}

/// The answer of `route -n get` on macOS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BsdRoute {
    /// The destination of the route that matched (`default` for the default
    /// route).
    pub destination: String,
    /// The next hop, when the route has one.
    pub gateway: Option<String>,
    /// The interface the packet would leave through.
    pub interface: Option<String>,
    /// The system made this host route itself from a wider one, for an address
    /// that is in use. It goes away when the wider route changes.
    pub cloned: bool,
}

impl BsdRoute {
    /// Parses the `key: value` lines; `None` when there is no destination.
    pub fn parse(text: &str) -> Option<Self> {
        let mut route = BsdRoute::default();
        for line in text.lines().take(MAX_LINES) {
            let Some((key, value)) = line.trim().split_once(':') else {
                continue;
            };
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match key.trim() {
                "destination" => route.destination = value.to_owned(),
                "gateway" => route.gateway = Some(value.to_owned()),
                "interface" => route.interface = Some(value.to_owned()),
                "flags" => {
                    route.cloned = value
                        .trim_matches(['<', '>'])
                        .split(',')
                        .any(|flag| flag == "WASCLONED");
                }
                _ => {}
            }
        }
        (!route.destination.is_empty()).then_some(route)
    }
}

fn parse_destination(text: &str) -> Option<Ipv4Cidr> {
    match text.split_once('/') {
        Some((address, prefix)) => {
            let address: Ipv4Addr = address.parse().ok()?;
            let prefix: u8 = prefix.parse().ok()?;
            (prefix <= 32).then(|| Ipv4Cidr::new(address, prefix))
        }
        None => text.parse().ok().map(|address| Ipv4Cidr::new(address, 32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_server_that_does_not_answer_holds_up_no_other_lookup() {
        let lookup = |host: &str| {
            if host == "slow" {
                std::thread::sleep(Duration::from_secs(20));
            }
            vec![Ipv4Addr::new(192, 0, 2, 1)]
        };
        let hosts = ["slow", "quick"].map(String::from);
        let begun = std::time::Instant::now();
        let found = lookup_all(&hosts, Duration::from_millis(500), lookup);
        assert!(begun.elapsed() < Duration::from_secs(10));
        assert!(found["slow"].is_empty());
        assert_eq!(found["quick"], [Ipv4Addr::new(192, 0, 2, 1)]);
    }

    /// The probe runs at the first reading and again only after the name
    /// servers or the default gateways changed, or the answer got old; in
    /// between the last answer stands.
    #[test]
    fn the_fake_ip_probe_runs_again_only_when_dns_or_gateway_changed_or_it_aged() {
        let probe = FakeIpProbe::default();
        let runs = std::cell::Cell::new(0);
        let start = std::time::Instant::now();
        let fake = Some(Ipv4Addr::new(198, 18, 61, 252));
        let ask_at = |servers: &[Ipv4Addr],
                      gateways: &[Ipv4Addr],
                      at: std::time::Instant,
                      says: Option<Option<Ipv4Addr>>| {
            probe.answer(servers, gateways, at, || {
                runs.set(runs.get() + 1);
                says
            })
        };
        let ask = |servers: &[Ipv4Addr], gateways: &[Ipv4Addr], says: Option<Ipv4Addr>| {
            ask_at(servers, gateways, start, Some(says))
        };
        let plain = [Ipv4Addr::new(192, 168, 1, 1)];
        let router = [Ipv4Addr::new(192, 168, 1, 1)];
        assert_eq!(ask(&plain, &router, None), None);
        assert_eq!(runs.get(), 1);
        // Nothing changed: the answer is the last one, whatever the probe
        // would say now.
        assert_eq!(ask(&plain, &router, fake), None);
        assert_eq!(runs.get(), 1);
        // Another name server.
        let other = [Ipv4Addr::new(127, 0, 0, 99)];
        assert_eq!(ask(&other, &router, fake), fake);
        assert_eq!(runs.get(), 2);
        assert_eq!(ask(&other, &router, None), fake);
        assert_eq!(runs.get(), 2);
        // Another router.
        let moved = [Ipv4Addr::new(10, 0, 0, 1)];
        assert_eq!(ask(&other, &moved, None), None);
        assert_eq!(runs.get(), 3);
        // The same name server and router (127.0.0.53 behind
        // systemd-resolved) after a while: asked again.
        let later = start + FAKE_IP_PROBE_KEEP;
        assert_eq!(ask_at(&other, &moved, later, Some(fake)), fake);
        assert_eq!(runs.get(), 4);
        // Forgotten: asked again at once.
        probe.forget();
        assert_eq!(ask_at(&other, &moved, later, Some(None)), None);
        assert_eq!(runs.get(), 5);
    }

    /// A lookup that did not finish (no network yet at boot) is not taken for
    /// a resolver without fake-ip: the next reading asks again and sees the
    /// fake-ip answer the router gives once it is up.
    #[test]
    fn a_fake_ip_probe_that_did_not_finish_is_not_remembered() {
        let probe = FakeIpProbe::default();
        let runs = std::cell::Cell::new(0);
        let now = std::time::Instant::now();
        let servers = [Ipv4Addr::new(127, 0, 0, 53)];
        let router = [Ipv4Addr::new(192, 168, 1, 1)];
        let fake = Some(Ipv4Addr::new(198, 18, 0, 7));
        let ask = |says: Option<Option<Ipv4Addr>>| {
            probe.answer(&servers, &router, now, || {
                runs.set(runs.get() + 1);
                says
            })
        };
        assert_eq!(ask(None), None);
        assert_eq!(ask(Some(fake)), fake);
        assert_eq!(runs.get(), 2);
        assert_eq!(ask(None), fake);
        assert_eq!(runs.get(), 2);
    }

    #[test]
    fn interface_addresses_are_read_with_their_prefix_and_peer_form() {
        let text = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n\
                    2: eth0    inet 172.30.0.10/24 brd 172.30.0.255 scope global eth0\\       valid_lft forever\n\
                    5: ppp0    inet 10.9.0.1 peer 10.9.0.2/32 scope global ppp0\\       valid_lft forever\n";
        let subnets = parse_addresses(text);
        assert_eq!(subnets.len(), 4);
        assert_eq!(subnets[1].device, "eth0");
        assert_eq!(subnets[1].cidr, Ipv4Cidr::parse("172.30.0.0/24").unwrap());
        assert_eq!(subnets[2].cidr, Ipv4Cidr::parse("10.9.0.2/32").unwrap());
        // The local end of a point-to-point address is this host's too.
        assert_eq!(subnets[3].device, "ppp0");
        assert_eq!(subnets[3].cidr, Ipv4Cidr::parse("10.9.0.1/32").unwrap());
    }

    #[test]
    fn an_interface_counts_only_when_it_is_up() {
        let up = "5: tailscale0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1280 qdisc fq_codel state UNKNOWN mode DEFAULT group default qlen 500\\    link/none";
        let down = "5: tailscale0: <POINTOPOINT,MULTICAST,NOARP> mtu 1280 qdisc noop state DOWN mode DEFAULT group default qlen 500\\    link/none";
        assert!(link_is_up(up));
        assert!(!link_is_up(down));
        assert!(!link_is_up(""));
        assert!(!link_is_up("Device \"tailscale0\" does not exist."));
    }

    #[test]
    fn routes_split_into_gateways_and_destinations() {
        let text = "default via 172.30.0.1 dev eth0 \n\
                    172.30.0.0/24 dev eth0 proto kernel scope link src 172.30.0.10\n\
                    10.1.2.3 dev wg0 scope link\n\
                    blackhole 192.0.2.0/24\n\
                    10.50.0.0/16 proto static\n\tnexthop via 172.30.0.2 dev eth0 weight 1\n";
        let (routes, gateways) = parse_routes(text);
        assert_eq!(gateways, vec![Ipv4Addr::new(172, 30, 0, 1)]);
        assert_eq!(routes.len(), 4);
        assert_eq!(routes[1].cidr, Ipv4Cidr::parse("10.1.2.3/32").unwrap());
        assert_eq!(routes[1].device, "wg0");
        assert_eq!(routes[2].device, "");
    }

    #[test]
    fn name_servers_ignore_comments_and_non_ipv4() {
        let text = "# comment\nnameserver 10.99.1.1\nnameserver ::1\nsearch example\nnameserver 8.8.8.8 # x\n";
        assert_eq!(
            parse_nameservers(text),
            vec![Ipv4Addr::new(10, 99, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
        );
    }

    /// Windows lists its name servers per interface; every one counts, also
    /// on a translated system.
    #[test]
    fn windows_name_servers_come_from_netsh() {
        let text = "\r\nConfiguration for interface \"Ethernet\"\r\n\
                    \x20   DNS servers configured through DHCP:  198.18.0.2\r\n\
                    \x20                                         10.213.0.53\r\n\
                    \x20   Register with which suffix:           Primary only\r\n\r\n\
                    Konfiguration der Schnittstelle \"WLAN\"\r\n\
                    \x20   Statisch konfigurierte DNS-Server:    198.18.0.2\r\n\
                    \x20   Statically Configured DNS Servers:    None\r\n";
        assert_eq!(
            parse_netsh_dns_servers(text),
            vec![Ipv4Addr::new(198, 18, 0, 2), Ipv4Addr::new(10, 213, 0, 53)]
        );
    }

    #[test]
    fn a_macos_route_counts_only_for_its_own_destination() {
        let network: Ipv6Addr = "fd81:a0f3:8d5a:1::".parse().unwrap();
        let exact = "   route to: fd81:a0f3:8d5a:1::\ndestination: fd81:a0f3:8d5a:1::\n       mask: ffff:ffff:ffff:ffff::\n  interface: utun7\n";
        assert_eq!(exact_bsd_route(exact, network), Some(String::from("utun7")));
        let default = "   route to: fd81:a0f3:8d5a:1::\ndestination: default\n       mask: default\n    gateway: fe80::1%en0\n  interface: en0\n";
        assert_eq!(exact_bsd_route(default, network), None);
    }

    #[test]
    fn the_egress_device_comes_from_the_first_line() {
        assert_eq!(
            parse_route_get("100.64.0.5 dev latchet0 src 100.64.0.2 uid 0 \n    cache \n"),
            Some(String::from("latchet0"))
        );
        assert_eq!(
            parse_route_get("local 100.64.0.2 dev lo table local src 100.64.0.2 uid 0\n"),
            Some(String::from("lo"))
        );
        assert_eq!(parse_route_get(""), None);
    }

    #[test]
    fn macos_interface_addresses_are_read_with_their_mask_and_peer_form() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\
                    \tinet 127.0.0.1 netmask 0xff000000\n\
                    \tinet6 ::1 prefixlen 128\n\
                    en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
                    \tether 00:00:5e:00:53:01\n\
                    \tinet 172.20.10.95 netmask 0xffffff00 broadcast 172.20.10.255\n\
                    utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\
                    \tinet 10.235.0.3 --> 10.235.0.3 netmask 0xffffffff\n\
                    utun6: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\
                    \tinet 100.127.9.9 --> 10.8.0.1 netmask 0xffffffff\n";
        let subnets = parse_ifconfig(text);
        assert_eq!(subnets.len(), 5);
        // A local end outside the remote subnet is an address of this host.
        assert_eq!(subnets[3].cidr, Ipv4Cidr::parse("10.8.0.1/32").unwrap());
        assert_eq!(subnets[4].device, "utun6");
        assert_eq!(subnets[4].cidr, Ipv4Cidr::parse("100.127.9.9/32").unwrap());
        assert_eq!(subnets[0].cidr, Ipv4Cidr::parse("127.0.0.0/8").unwrap());
        assert_eq!(subnets[1].device, "en0");
        assert_eq!(subnets[1].cidr, Ipv4Cidr::parse("172.20.10.0/24").unwrap());
        assert_eq!(subnets[2].device, "utun4");
        assert_eq!(subnets[2].cidr, Ipv4Cidr::parse("10.235.0.3/32").unwrap());
    }

    #[test]
    fn macos_routes_expand_short_destinations_and_skip_scoped_and_cloned_entries() {
        let text = "Routing tables\n\nInternet:\n\
                    Destination        Gateway            Flags               Netif Expire\n\
                    default            172.20.10.1        UGScg                 en0       \n\
                    default            172.20.10.1        UGScIg                en0       \n\
                    default            link#20            UCSIg               utun3       \n\
                    127                127.0.0.1          UCS                   lo0       \n\
                    169.254            link#11            UCS                   en0      !\n\
                    172.20.10/24       link#11            UCS                   en0      !\n\
                    172.20.10.1        0:0:5e:0:53:2     UHLWIir               en0   1186\n\
                    10.235.0.2         10.235.0.3         UH                  utun4       \n\
                    192.0.2/24         link#21            UCS                 vpn0        \n\
                    192.0               link#22            UCS                 en7         \n\
                    10.1               10.9.0.1           UGHS                en7         \n";
        let (routes, gateways) = parse_netstat_routes(text);
        assert_eq!(gateways, vec![Ipv4Addr::new(172, 20, 10, 1)]);
        let listed: Vec<String> = routes
            .iter()
            .map(|route| format!("{} {}", route.cidr, route.device))
            .collect();
        assert_eq!(
            listed,
            [
                "127.0.0.0/8 lo0",
                "169.254.0.0/16 en0",
                "172.20.10.0/24 en0",
                "10.235.0.2/32 utun4",
                "192.0.2.0/24 vpn0",
                "192.0.0.0/24 en7",
                "10.1.0.0/32 en7",
            ]
        );
    }

    #[test]
    fn macos_route_get_names_destination_gateway_and_interface() {
        let text = "   route to: 10.9.120.103\n\
                    destination: default\n\
                           mask: default\n\
                        gateway: 172.20.10.1\n\
                      interface: en0\n\
                          flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        let route = BsdRoute::parse(text).expect("route");
        assert_eq!(route.destination, "default");
        assert_eq!(route.gateway.as_deref(), Some("172.20.10.1"));
        assert_eq!(route.interface.as_deref(), Some("en0"));
        assert_eq!(
            BsdRoute::parse("route: writing to routing socket: not in table\n"),
            None
        );
    }

    #[test]
    fn windows_route_print_lists_interfaces_routes_and_gateways_but_not_our_adapter() {
        let text = "\
===========================================================================
Interface List
 12...00 15 5d 01 02 03 ......Microsoft Hyper-V Network Adapter
  1...........................Software Loopback Interface 1
===========================================================================

IPv4-Routentabelle
===========================================================================
Aktive Routen:
     Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik
          0.0.0.0          0.0.0.0      10.20.1.1     10.20.1.50     25
        127.0.0.0        255.0.0.0   Auf Verbindung        127.0.0.1    331
       100.64.0.0      255.192.0.0   Auf Verbindung  100.101.102.103      5
  100.101.102.103  255.255.255.255   Auf Verbindung  100.101.102.103    261
      10.20.1.0    255.255.255.0   Auf Verbindung     10.20.1.50    281
      198.19.0.0      255.255.0.0   Auf Verbindung       198.19.1.1      5
        224.0.0.0        240.0.0.0   Auf Verbindung        127.0.0.1    331
===========================================================================
Ständige Routen:
  Netzwerkadresse          Netzmaske  Gatewayadresse  Metrik
       10.9.0.0      255.255.0.0       10.20.1.1       1
===========================================================================
";
        let (interfaces, (routes, gateways)) =
            parse_route_print(text, Some(Ipv4Addr::new(198, 19, 1, 1)));
        let devices: Vec<&str> = interfaces
            .iter()
            .map(|subnet| subnet.device.as_str())
            .collect();
        assert_eq!(devices, ["10.20.1.50", "100.101.102.103"]);
        assert_eq!(gateways, [Ipv4Addr::new(10, 20, 1, 1)]);
        let listed: Vec<String> = routes
            .iter()
            .map(|route| {
                format!(
                    "{}/{} {}",
                    route.cidr.network(),
                    route.cidr.prefix(),
                    route.device
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                "127.0.0.0/8 127.0.0.1",
                "100.64.0.0/10 100.101.102.103",
                "100.101.102.103/32 100.101.102.103",
                "10.20.1.0/24 10.20.1.50",
                "224.0.0.0/4 127.0.0.1",
            ]
        );
        // Tailscale's range pushes the choice past the first candidate.
        let facts = HostFacts {
            interfaces,
            routes,
            gateways,
            ..HostFacts::default()
        };
        let host = crate::tun_check::block_facts(&facts, "latchet0", &[], &[]);
        let chosen = latchet_tun::choose(&latchet_tun::LocalBlock::candidates(), None, &host)
            .expect("a free block");
        assert_eq!(chosen.network(), Ipv4Addr::new(198, 19, 0, 0));
    }

    #[test]
    fn windows_route_print_counts_the_adapter_of_another_daemon() {
        // A first daemon on this host runs 100.127.0.0/16; before a second one
        // has an adapter of its own, that adapter is someone else's.
        let text = "\
          0.0.0.0          0.0.0.0      10.20.1.1     10.20.1.50     25
      10.20.1.0    255.255.255.0         On-link     10.20.1.50    281
      100.127.0.0      255.255.0.0         On-link      100.127.1.1      5
";
        let (interfaces, (routes, gateways)) = parse_route_print(text, None);
        let facts = HostFacts {
            interfaces,
            routes,
            gateways,
            ..HostFacts::default()
        };
        let host = crate::tun_check::block_facts(&facts, "", &[], &[]);
        let chosen = latchet_tun::choose(&latchet_tun::LocalBlock::candidates(), None, &host)
            .expect("a free block");
        assert_eq!(chosen.network(), Ipv4Addr::new(198, 19, 0, 0));
        // The daemon that owns that adapter does not see itself.
        let (interfaces, (routes, _)) =
            parse_route_print(text, Some(Ipv4Addr::new(100, 127, 1, 1)));
        assert!(interfaces
            .iter()
            .all(|subnet| subnet.device != "100.127.1.1"));
        assert!(routes.iter().all(|route| route.device != "100.127.1.1"));
    }

    #[test]
    fn windows_route_print_in_a_legacy_code_page_still_parses() {
        // A Chinese Windows 10 prints the gateway word in GBK; lossy decoding
        // turns it into replacement characters, still one column.
        let raw: &[u8] =
            b"          0.0.0.0          0.0.0.0    10.20.120.1  10.20.120.160     25\r
        127.0.0.0        255.0.0.0     \xd4\xda\xc1\xb4\xc2\xb7\xc9\xcf         127.0.0.1    331\r
    10.20.120.0    255.255.255.0     \xd4\xda\xc1\xb4\xc2\xb7\xc9\xcf   10.20.120.160    281\r
";
        let (interfaces, (routes, gateways)) =
            parse_route_print(&String::from_utf8_lossy(raw), None);
        assert_eq!(gateways, [Ipv4Addr::new(10, 20, 120, 1)]);
        assert_eq!(interfaces.len(), 1);
        assert_eq!(interfaces[0].device, "10.20.120.160");
        assert_eq!(routes.len(), 2);
        assert_eq!(
            routes[1].cidr,
            Ipv4Cidr::new(Ipv4Addr::new(10, 20, 120, 0), 24)
        );
    }

    #[test]
    fn windows_netsh_show_route_parses_localised_and_half_routes() {
        let text = "\
Veröff.  Typ       Met  Präfix                    Idx  Gateway/Schnittstellenname
-------  --------  ---  ------------------------  ---  --------------------------
Nein     Manuell   25   0.0.0.0/0                  15  10.20.2.1
Nein     Manuell   0    0.0.0.0/0                  12  10.20.1.1
Nein     Manuell   5    0.0.0.0/1                  19  latchet0
Nein     Manuell   5    128.0.0.0/1                19  latchet0
Nein     System    256  10.20.1.0/24               12  Ethernet 2
Nein     System    256  127.0.0.0/8                 1  Loopback Pseudo-Interface 1
";
        let routes = parse_netsh_routes(text);
        assert_eq!(routes.len(), 6);
        assert_eq!(
            routes[0],
            NetshRoute {
                cidr: Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0),
                metric: 25,
                interface: 15,
                gateway: Some(Ipv4Addr::new(10, 20, 2, 1)),
                interface_name: None,
            }
        );
        assert_eq!(
            routes[1],
            NetshRoute {
                cidr: Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 0),
                metric: 0,
                interface: 12,
                gateway: Some(Ipv4Addr::new(10, 20, 1, 1)),
                interface_name: None,
            }
        );
        assert_eq!(
            routes[2],
            NetshRoute {
                cidr: Ipv4Cidr::new(Ipv4Addr::UNSPECIFIED, 1),
                metric: 5,
                interface: 19,
                gateway: None,
                interface_name: Some(String::from("latchet0")),
            }
        );
        assert_eq!(
            routes[4].interface_name.as_deref(),
            Some("Ethernet 2"),
            "spaces in interface names are kept"
        );
        assert_eq!(
            routes[5].interface_name.as_deref(),
            Some("Loopback Pseudo-Interface 1")
        );
    }

    #[test]
    fn parses_netsh_interface_metrics_regardless_of_locale() {
        let text = "\
Idx     Met         MTU          State                Name
---  ----------  ----------  ------------  ---------------------------
  1          75  4294967295  connected     Loopback Pseudo-Interface 1
 12          25        1500  Verbunden     Ethernet
 15          50        1500  connecté      Wi-Fi
 19           5        1280  connected     latchet0
";
        let metrics = parse_netsh_interface_metrics(text);
        assert_eq!(metrics.get(&1), Some(&75));
        assert_eq!(metrics.get(&12), Some(&25));
        assert_eq!(metrics.get(&15), Some(&50));
        assert_eq!(metrics.get(&19), Some(&5));
        assert_eq!(metrics.len(), 4);
    }

    #[test]
    fn netsh_ipv6_routes_are_parsed_regardless_of_locale() {
        let text = "\
Veröffentl.  Typ      Met  Präfix                    Idx  Gateway/Schnittstellenname
-----------  -------  ---  ------------------------  ---  --------------------------
Nein         Manuell  5    ::/1                       19  latchet0
Nein         Manuell  5    8000::/1                   19  latchet0
Nein         Manuell  1    ::/0                       12  fe80::1
";
        let routes = parse_netsh_routes6(text);
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].prefix, "::/1");
        assert_eq!(routes[0].metric, 5);
        assert_eq!(routes[0].interface, 19);
        assert_eq!(routes[0].interface_name.as_deref(), Some("latchet0"));
        assert_eq!(routes[1].prefix, "8000::/1");
        assert_eq!(routes[1].metric, 5);
        assert_eq!(routes[1].interface, 19);
        assert_eq!(routes[1].interface_name.as_deref(), Some("latchet0"));
        assert_eq!(routes[2].prefix, "::/0");
        assert_eq!(routes[2].metric, 1);
        assert_eq!(routes[2].interface, 12);
        assert_eq!(routes[2].interface_name, None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_route_get_resolves_default_interface_alias() {
        let iface = route_get(Ipv4Addr::new(1, 1, 1, 1)).expect("route_get");
        assert!(iface.is_some_and(|name| !name.is_empty()));
    }

    #[test]
    fn ipv6_disabled_detects_missing_tree_and_sysctl_flags() {
        let root = std::env::temp_dir().join(format!(
            "latchet-ipv6-sysctl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        // Missing /proc/sys/net/ipv6 means kernel booted with ipv6.disable=1.
        assert!(ipv6_disabled_at(&root, None));

        let conf = root.join("conf");
        std::fs::create_dir_all(conf.join("all")).unwrap();
        std::fs::create_dir_all(conf.join("default")).unwrap();
        std::fs::create_dir_all(conf.join("latchet0")).unwrap();
        std::fs::write(conf.join("all/disable_ipv6"), "0\n").unwrap();
        std::fs::write(conf.join("default/disable_ipv6"), "0\n").unwrap();
        std::fs::write(conf.join("latchet0/disable_ipv6"), "0\n").unwrap();
        assert!(!ipv6_disabled_at(&root, Some("latchet0")));

        std::fs::write(conf.join("latchet0/disable_ipv6"), "1\n").unwrap();
        assert!(ipv6_disabled_at(&root, Some("latchet0")));
        assert!(!ipv6_disabled_at(&root, None));

        std::fs::write(conf.join("latchet0/disable_ipv6"), "0\n").unwrap();
        std::fs::write(conf.join("all/disable_ipv6"), "1\n").unwrap();
        assert!(ipv6_disabled_at(&root, Some("latchet0")));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn route_get_egress_ignores_unreachable_blackhole_and_loopback() {
        assert_eq!(
            parse_route_get_egress(
                "2606:4700:4700::1111 from 2001:db8::2 via fe80::1 dev eth0 table main\n"
            ),
            Some(String::from("eth0"))
        );
        assert_eq!(
            parse_route_get_egress(
                "2606:4700:4700::1111 from fd88:833a:6602::1 dev latchet0 table 19540\n"
            ),
            Some(String::from("latchet0"))
        );
        assert_eq!(
            parse_route_get_egress("unreachable 2606:4700:4700::1111 dev lo table 19540\n"),
            None
        );
        assert_eq!(
            parse_route_get_egress("blackhole 2606:4700:4700::1111 dev lo table 19540\n"),
            None
        );
        assert_eq!(
            parse_route_get_egress("2606:4700:4700::1111 dev lo src ::1\n"),
            None
        );
    }

    #[test]
    fn macos_public_ipv6_egress_reports_physical_interface_and_ignores_utun_or_no_route() {
        assert_eq!(
            macos_public_ipv6_egress("utun5", true, |addr| {
                assert_eq!(addr, PUBLIC_IPV6_PROBE);
                Ok(Some(String::from("en0")))
            })
            .expect("egress"),
            Some(String::from("en0"))
        );
        assert_eq!(
            macos_public_ipv6_egress("utun5", true, |_| Ok(Some(String::from("utun5"))))
                .expect("egress"),
            None
        );
        assert_eq!(
            macos_public_ipv6_egress("utun5", true, |_| Ok(Some(String::from("lo0"))))
                .expect("egress"),
            None
        );
        assert_eq!(
            macos_public_ipv6_egress("utun5", true, |_| Ok(None)).expect("egress"),
            None
        );
        assert_eq!(
            macos_public_ipv6_egress("utun5", false, |_| Ok(Some(String::from("en0"))))
                .expect("egress"),
            None
        );
    }

    #[test]
    fn macos_netstat_ipv6_parses_unscoped_and_scoped_halves() {
        let text = "Routing tables\n\nInternet6:\n\
                    Destination                             Gateway                         Flags         Netif Expire\n\
                    default                                 fe80::1%en0                     UGcg            en0\n\
                    ::/1                                    utun5                           USc           utun5\n\
                    ::/1                                    fe80::1%en0                     UGScI           en0\n\
                    8000::/1                                utun5                           USc           utun5\n\
                    8000::/1                                fe80::1%en0                     UGScI           en0\n\
                    fe80::%en0/64                           link#11                         UCI             en0\n\
                    2001:db8::/64                           fe80::1%en0                     UHLWIi          en0\n";
        let routes = parse_netstat_routes6(text);
        assert_eq!(
            routes,
            vec![
                BsdNetstatRoute6 {
                    prefix: String::from("::/1"),
                    scoped: false,
                    device: String::from("utun5"),
                },
                BsdNetstatRoute6 {
                    prefix: String::from("::/1"),
                    scoped: true,
                    device: String::from("en0"),
                },
                BsdNetstatRoute6 {
                    prefix: String::from("8000::/1"),
                    scoped: false,
                    device: String::from("utun5"),
                },
                BsdNetstatRoute6 {
                    prefix: String::from("8000::/1"),
                    scoped: true,
                    device: String::from("en0"),
                },
                BsdNetstatRoute6 {
                    prefix: String::from("fe80::/64"),
                    scoped: true,
                    device: String::from("en0"),
                },
            ]
        );
    }
}
