//! Packet mode: the host owns the virtual network device.
//!
//! A mobile system extension or a desktop daemon creates the virtual interface
//! itself and hands this library whole IP packets: outbound packets come back
//! through a callback, inbound packets go in through [latchet_packet_input]. The
//! packet stack behind the interface is the same device independent one the
//! daemon uses: TCP is terminated locally and becomes a network stream, UDP
//! becomes a network association. ICMP echo to the network's own addresses is
//! answered in the stack; echo to any other address is sent through the router
//! whose route allows `icmp` there, and stays unanswered without one. Nothing
//! a peer sends is ever parsed as an IP packet; the only producer of packets into
//! this path is the host's own kernel.
//!
//! # Lifetime and capacity
//!
//! One node can have at most one packet interface attached: two stacks writing
//! the same node's connections would race. One interface can carry several
//! networks, each with its own node: [latchet_packet_open] starts it without
//! any, [latchet_packet_add] and [latchet_packet_remove] change them while it
//! runs. [latchet_packet_reserve] keeps the place of a network whose node is
//! not running, and [latchet_packet_release] gives it up.
//! [latchet_packet_attach] opens an interface with one node on it.
//! Attaching reserves a bounded inbound
//! queue ([PACKET_QUEUE] packets), a bounded event queue between the stack and
//! the flow tasks, and the stack's own configured limits. Input that arrives
//! while the queue is full is refused with a status code instead of being
//! buffered, so a host that stops reading can only lose packets it was told
//! about. [latchet_packet_detach] stops the interface and releases everything it
//! holds; the node handle may be released before or after it.
//!
//! # Attach and detach
//!
//! Attach reserves the node's one interface slot first and starts the packet
//! loop only once the slot is its own, so a second attach that loses the race
//! never starts a loop and its callback is never called.
//!
//! Detach returns when the write callback can no longer run: it stops the
//! loop and waits until the loop has really ended, which includes a callback
//! that was in progress. Until then the interface is "detaching": input is
//! refused, the node still counts as having an interface, and another thread
//! that calls detach on the same handle waits for the same end instead of
//! returning early. So after any detach call returned successfully, the caller
//! may release whatever the callback's context points at.
//!
//! # Threading
//!
//! [latchet_packet_input] may be called from any thread. The write callback is
//! invoked from the library's runtime threads, one packet at a time and never
//! concurrently with itself; it must not block, and it must not call
//! [latchet_packet_detach] (detach waits for that thread, so the call is
//! refused with an error) although it may call [latchet_packet_input]. A non-zero return means the host did not take the
//! packet; the stack treats the packet as lost, which TCP retransmits and UDP
//! tolerates.
//!
//! # Exit routes
//!
//! `routes` in [latchet_packet_config_json] never holds the default route.
//! `exit` says whether an approved route offers it; the host decides, usually
//! after asking the user, whether to add `0.0.0.0/0` to its interface. Once it
//! does, the host has to take care of the following.
//!
//! The library's own sockets (control server, relays, direct paths) must stay
//! outside the tunnel, or the tunnel carries itself. The library has no
//! per-socket protect hook and does not hand out its socket descriptors, so
//! `VpnService.protect` cannot be applied to them.
//!
//! - Android: exclude the app that runs the library with
//!   `VpnService.Builder.addDisallowedApplication(getPackageName())`, or do not
//!   use an allow list that contains it. That app's own traffic then bypasses
//!   the tunnel too.
//! - iOS: run the node inside the packet tunnel provider. The system is
//!   understood to keep a provider's own sockets out of its tunnel; this
//!   library has not verified that on a device. A node in the containing app is
//!   not excluded.
//!
//! The interface carries IPv4 and, when the network map provides an overlay
//! IPv6 address, the `/48` overlay IPv6 prefix. Exit routes are IPv4 only.
//! Public IPv6 keeps using the physical network unless the host also captures
//! `::/0`; the stack rejects non-overlay IPv6 packets it receives with ICMPv6
//! destination unreachable (administratively prohibited).
//!
//! A router refuses private addresses under an exit route, so the host should
//! leave the local network's ranges outside the tunnel, while keeping every
//! entry of `routes` inside it. TCP to an address and port no route allows is
//! accepted locally and then reset; UDP is dropped. Nothing is sent to the
//! physical network in either case.
//!
//! The resolver at `dns` answers only the network's own names and refuses all
//! others, and the library chooses no public resolver. Queries the host sends
//! to a public resolver address through the interface go through the exit
//! router, which needs `udp:53` (and `tcp:53` for large answers) in the route.
//! Queries the host forwards from a socket outside the tunnel do not.
//!
//! # Buffers
//!
//! The input buffer is copied before it is queued, so the caller keeps ownership
//! of its memory and may reuse it as soon as the call returns. Each packet must
//! be at most [MTU] bytes; a longer one is refused instead of truncated.

use std::ffi::{c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use latchet::{Error, ErrorCode, Node};
use latchet_core::node::{Node as CoreNode, Target as CoreTarget};
use latchet_core::pace::Pace;
use latchet_core::session::TcpStream as CoreTcpStream;
use latchet_core::state::{self, StateLocation};
use latchet_core::udp::UdpSocket as CoreUdpSocket;
use latchet_proto::errors::ErrorObject;
use latchet_proto::identity::{NetworkId, NodeId as ProtoNodeId};
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::netmap::Netmap;
use latchet_proto::policy::Proto;
use latchet_proto::routes::{
    check_host_icmp_dial, decide_outside_route, FlowKind, HostPattern, OutsideRoute, RouteOut,
    RouteTarget,
};
use latchet_tun::block::{self, HostAddress, HostFacts, LocalBlock};
use latchet_tun::dns::Records;
use latchet_tun::joined::{self, MAX_NETWORKS};
use latchet_tun::mapping::{ipv4_route_targets, route_for_hostname, MappingTable};
use latchet_tun::names::LocalNames;
use latchet_tun::networks::{ExitUse, Member, Networks, View};
use latchet_tun::ownership::{Claim, Why};
use latchet_tun::stack::{echo_reply_with_payload, echo_request};
use latchet_tun::{
    lock_responder, run_controlled, Config as StackConfig, Event, IpPacketIo, Resets, Responder,
    Stack, StackUpdate, TcpFlow, UdpFlow, LOCAL_DEVICE_IPV6,
};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};

use crate::convert::{optional_string_in, require_out, string_in, write_out, write_string_out};
use crate::error::FfiError;
use crate::handle::{registry, Entry};
use crate::{call, node_of, runtime, LatchetNode};

/// An opaque handle to one attached packet interface.
///
/// The host keeps the virtual interface; this handle names the packet stack that
/// terminates what the interface carries.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatchetPacket(u64);

impl LatchetPacket {
    /// Builds a handle value. Any integer can be built; only a value the library
    /// returned addresses a live packet interface.
    pub fn from_raw(value: u64) -> Self {
        Self(value)
    }

    /// The integer behind the handle.
    pub fn raw(self) -> u64 {
        self.0
    }
}

/// Largest IP packet the interface accepts and produces.
pub const MTU: usize = 1500;

/// How many inbound packets wait between the host and the stack.
const PACKET_QUEUE: usize = 64;

/// How many new flows wait between the stack and the flow tasks.
const EVENT_QUEUE: usize = 32;

/// How many routed echo requests wait for their answer at once.
const PING_LIMIT: usize = 8;

/// How long a routed echo request waits for its answer.
const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// Default time an attach waits for the first network map, in milliseconds.
const ATTACH_TIMEOUT_MS: u64 = 30_000;

/// Prefix length of the network's ULA overlay IPv6 subnet.
const OVERLAY_V6_PREFIX: u8 = 48;

/// Maximum number of CIDR prefixes accepted in one `latchet_packet_reset_routes` call.
const MAX_RESET_ROUTES: usize = 4096;

/// Derives the `/48` overlay IPv6 network address from a node's `0xfd...`
/// overlay address.
fn overlay_v6_network(address: Ipv6Addr) -> Option<Ipv6Addr> {
    if address.octets()[0] != 0xfd {
        return None;
    }
    let mut octets = [0u8; 16];
    octets[..6].copy_from_slice(&address.octets()[..6]);
    Some(Ipv6Addr::from(octets))
}

/// Builds the packet stack configuration for the chosen local block.
fn stack_config(block: LocalBlock) -> StackConfig {
    let mut config = StackConfig::for_block(block);
    config.mtu = MTU;
    // The stack takes the overlay addresses of every network; the host routes
    // only those of the networks that have one.
    config.overlay_v6 = Some((LOCAL_DEVICE_IPV6, 128));
    // Keep room for QUIC, the network map and the system extension itself.
    #[cfg(feature = "packet-extension")]
    {
        config.max_connections = 64;
        config.max_pending_handshakes = 16;
        config.max_udp_associations = 32;
        config.flow_channel_len = 2;
    }
    config
}

/// The C callback that receives one outbound IP packet.
///
/// `context` is the pointer the caller passed to `latchet_packet_attach`,
/// `packet` points at the packet and `len` is its length. The function returns
/// zero when it took the packet, and any other value to report that the packet
/// was dropped. It is called on a library thread, one packet at a time.
pub type LatchetPacketWrite =
    Option<unsafe extern "C" fn(context: *mut c_void, packet: *const u8, len: usize) -> i32>;

/// Where one packet interface is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The slot is taken but the packet loop has not started; the handle has
    /// not been given to the caller yet.
    Reserved,
    /// The packet loop runs and the callback may be called.
    Attached,
    /// A detach is stopping the loop; the callback may still be running.
    Detaching,
    /// The loop has ended; the callback will not be called again.
    Detached,
}

/// State behind one packet interface.
pub(crate) struct PacketState {
    /// Inbound packets on their way to the stack.
    inbound: mpsc::Sender<Vec<u8>>,
    /// The networks the interface carries. A node is held here, so it keeps
    /// working even when the caller releases its handle first.
    slots: Mutex<Vec<Slot>>,
    /// The phase, and the signal every waiting detach listens to.
    phase: Mutex<Phase>,
    phase_changed: Condvar,
    /// Tasks the interface owns and stops when it is released.
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The block and seed the running interface uses. The configuration the
    /// host reads while the interface runs has to describe this block, not a
    /// new choice: the stack, the answerer and the pinned names stay on it
    /// until detach.
    addresses: Mutex<Option<LocalAddresses>>,
    device: OnceLock<Arc<Device>>,
    /// Reset handle for the running packet stack, wired when the packet loop starts.
    resets: OnceLock<Resets>,
    /// Optional node key of the user-chosen exit router for default-route
    /// (`0.0.0.0/0`) traffic. `None` means automatic router selection.
    pinned_exit: watch::Sender<Option<ProtoNodeId>>,
}

/// The node of one network on an interface.
#[derive(Clone)]
struct Slot {
    handle: u64,
    /// None in a test and until the network is known.
    network: Option<NetworkId>,
    node: Option<Arc<Node>>,
    /// Closed when the network is taken off, which ends its flows.
    on: watch::Receiver<()>,
    _on: Arc<watch::Sender<()>>,
}

impl Slot {
    fn new(handle: u64, network: Option<NetworkId>, node: Option<Arc<Node>>) -> Self {
        let (sender, on) = watch::channel(());
        Self {
            handle,
            network,
            node,
            on,
            _on: Arc::new(sender),
        }
    }
}

impl PacketState {
    /// A reserved interface: the slot is taken, nothing runs yet.
    fn reserved(inbound: mpsc::Sender<Vec<u8>>, slots: Vec<Slot>) -> Self {
        let (pinned_exit, _) = watch::channel(None);
        Self {
            inbound,
            slots: Mutex::new(slots),
            phase: Mutex::new(Phase::Reserved),
            phase_changed: Condvar::new(),
            tasks: Mutex::new(Vec::new()),
            addresses: Mutex::new(None),
            device: OnceLock::new(),
            resets: OnceLock::new(),
            pinned_exit,
        }
    }

    /// Chooses the exit router. `exit` also says which network the default
    /// route belongs to while an exit node is on, or that none is on; without
    /// it that stays as it is.
    fn set_pinned_exit(
        &self,
        exit: Option<Option<NetworkId>>,
        router: Option<ProtoNodeId>,
    ) -> Result<(), FfiError> {
        if self.pinned_exit.is_closed() {
            return Err(FfiError::protocol(Error::new(
                ErrorCode::Cancelled,
                "The packet interface is no longer running.",
            )));
        }
        let moved = match (exit, self.device.get()) {
            (Some(exit), Some(device)) => device.set_exit(exit),
            _ => false,
        };
        self.pinned_exit.send_if_modified(|current| {
            if moved || *current != router {
                *current = router;
                true
            } else {
                false
            }
        });
        Ok(())
    }

    #[cfg(test)]
    fn pinned_exit(&self) -> Option<ProtoNodeId> {
        *self.pinned_exit.borrow()
    }

    fn slots(&self) -> std::sync::MutexGuard<'_, Vec<Slot>> {
        self.slots
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// True when the interface carries the network of this node.
    pub(crate) fn carries(&self, node_handle: u64) -> bool {
        self.slots().iter().any(|slot| slot.handle == node_handle)
    }

    fn device(&self) -> Result<&Arc<Device>, FfiError> {
        if !self.accepts_input() {
            return Err(unknown_packet());
        }
        self.device.get().ok_or_else(unknown_packet)
    }

    fn resets(&self) -> Result<&Resets, FfiError> {
        if !self.accepts_input() {
            return Err(unknown_packet());
        }
        self.resets.get().ok_or_else(unknown_packet)
    }

    /// The block and seed the interface runs on, once it has them.
    fn addresses(&self) -> Option<LocalAddresses> {
        *self
            .addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn set_addresses(&self, addresses: LocalAddresses) {
        *self
            .addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(addresses);
    }

    fn phase(&self) -> std::sync::MutexGuard<'_, Phase> {
        self.phase
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// True while packets may be fed in.
    fn accepts_input(&self) -> bool {
        *self.phase() == Phase::Attached
    }

    /// Starts the interface's tasks, unless the reservation is already gone.
    ///
    /// `spawn` runs under the phase lock, so a detach either sees the
    /// interface before any task exists or after all of them are recorded.
    fn start(&self, spawn: impl FnOnce() -> Vec<JoinHandle<()>>) -> bool {
        let mut phase = self.phase();
        if *phase != Phase::Reserved {
            return false;
        }
        *self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = spawn();
        *phase = Phase::Attached;
        true
    }

    /// Stops the interface and returns once the callback cannot run any more.
    ///
    /// The first caller does the work; a caller that arrives while it is in
    /// progress waits for the same end. Aborting a task only takes effect at
    /// one of its await points, so a task that is inside the write callback
    /// finishes that call first: waiting for the task handles is what makes
    /// "the callback is not called again" true.
    fn detach(&self) -> Result<(), FfiError> {
        {
            let mut phase = self.phase();
            loop {
                match *phase {
                    Phase::Detached => return Ok(()),
                    Phase::Detaching => {
                        phase = self
                            .phase_changed
                            .wait(phase)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
                    Phase::Reserved | Phase::Attached => {
                        *phase = Phase::Detaching;
                        break;
                    }
                }
            }
        }
        let tasks = {
            let mut tasks = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            std::mem::take(&mut *tasks)
        };
        for task in &tasks {
            task.abort();
        }
        // The end is signalled even when the wait below fails, so a second
        // detach can never wait for ever.
        let waited = runtime().map(|runtime| {
            runtime.block_on(async move {
                for task in tasks {
                    let _ = task.await;
                }
            });
        });
        *self.phase() = Phase::Detached;
        self.phase_changed.notify_all();
        waited
    }
}

impl std::fmt::Debug for PacketState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PacketState")
            .finish_non_exhaustive()
    }
}

impl Drop for PacketState {
    fn drop(&mut self) {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

/// The write callback with the pointer already turned into an integer.
///
/// A raw pointer is not `Send`, so the context is stored as an address and
/// turned back into a pointer at the point of the call. The caller guaranteed
/// that the pointer stays valid until detach.
#[derive(Clone, Copy)]
struct WriteHandle {
    function: unsafe extern "C" fn(context: *mut c_void, packet: *const u8, len: usize) -> i32,
    context: usize,
}

impl WriteHandle {
    fn new(
        function: unsafe extern "C" fn(context: *mut c_void, packet: *const u8, len: usize) -> i32,
        context: *mut c_void,
    ) -> Self {
        Self {
            function,
            context: context as usize,
        }
    }

    fn write(&self, packet: &[u8]) -> bool {
        let context = self.context as *mut c_void;
        // SAFETY: the caller supplied the function and the context pointer and
        // promised the context stays valid until detach; the packet slice is
        // valid for the duration of the call.
        unsafe { (self.function)(context, packet.as_ptr(), packet.len()) == 0 }
    }
}

/// The attribute of a `PacketIo` that makes it transportable between tasks.
///
/// The callback is copied out of the caller's pointer before the task starts, so
/// the only shared value is the integer address the caller promised to keep
/// valid.
unsafe impl Send for WriteHandle {}

/// One packet interface as the stack's packet source and sink.
struct PacketIo {
    inbound: mpsc::Receiver<Vec<u8>>,
    write: WriteHandle,
}

impl AsyncRead for PacketIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match self.inbound.poll_recv(context) {
            Poll::Ready(Some(packet)) => {
                if buffer.remaining() < packet.len() {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "the packet does not fit the stack's read buffer",
                    )));
                }
                buffer.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            // The sender is gone: the interface was detached.
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for PacketIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let _accepted = self.write.write(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl IpPacketIo for PacketIo {}

/// The local address block and the seed that spreads names over it.
///
/// Every address the interface hands out lives in this one block; none of them
/// comes from the network. The block is chosen once for the node and kept in
/// the state directory, so a restart gives the same addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalAddresses {
    block: LocalBlock,
    seed: [u8; 16],
}

/// What the phone already uses, as far as a library can see.
///
/// A mobile system does not let an app read its routing table, so only the
/// interface addresses and the routes of this network are known. An address in
/// the carrier-grade NAT range (cellular networks hand those out) rules out the
/// candidates inside it. The address a candidate gives to the tunnel itself is
/// ignored: once the host has configured its interface, that address is on the
/// device and must not push the choice to another block.
fn host_facts(interfaces: &[(String, Ipv4Addr)], route_targets: &[(Ipv4Addr, u8)]) -> HostFacts {
    let own: Vec<Ipv4Addr> = LocalBlock::candidates()
        .iter()
        .map(LocalBlock::self_addr)
        .collect();
    let mut facts = HostFacts::default();
    let cgnat = Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10);
    for (name, address) in interfaces {
        if own.contains(address) || address.is_loopback() {
            continue;
        }
        if cgnat.contains(*address) && facts.cgnat_occupied.is_none() {
            facts.cgnat_occupied = Some(format!("the interface {name}"));
        }
        facts.addresses.push(HostAddress {
            address: *address,
            owner: format!("the interface {name}"),
        });
    }
    facts.route_targets = route_targets
        .iter()
        .filter(|(_, prefix)| *prefix != 0)
        .map(|(network, prefix)| Ipv4Cidr::new(*network, *prefix))
        .collect();
    facts
}

/// The IPv4 addresses of the device's interfaces.
fn interface_addresses() -> Vec<(String, Ipv4Addr)> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|interface| match interface.addr {
            if_addrs::IfAddr::V4(v4) => Some((interface.name, v4.ip)),
            if_addrs::IfAddr::V6(_) => None,
        })
        .collect()
}

/// Picks the block: the stored one while it is still usable, else the first
/// usable candidate.
fn pick_block(stored: Option<Ipv4Addr>, facts: &HostFacts) -> Result<LocalBlock, FfiError> {
    let stored = stored.and_then(LocalBlock::candidate);
    block::choose(&LocalBlock::candidates(), stored, facts).map_err(|blocked| {
        let reasons: Vec<String> = blocked
            .iter()
            .map(|entry| format!("{}: {}", entry.block, entry.reason))
            .collect();
        FfiError::unsupported(
            format!(
                "No local address block is free on this device ({}).",
                reasons.join("; ")
            ),
            "Disconnect the other VPN or tunnel that uses these address ranges, then attach again.",
        )
    })
}

/// Chooses the block for the state in `location` and returns it with the
/// address seed, remembering both there when it is a directory.
///
/// The seed is the same random one the desktop daemon keeps, so the slots the
/// names land on cannot be worked out from anything public.
fn local_addresses(
    location: &StateLocation,
    routes: &[(Ipv4Addr, u8)],
) -> Result<LocalAddresses, FfiError> {
    // A damaged preferences file is the daemon's to report; here it only means
    // nothing was stored, and nothing is written over it.
    let preferences = state::load_preferences(location).unwrap_or_default();
    let facts = host_facts(&interface_addresses(), routes);
    let block = pick_block(preferences.local_block, &facts)?;
    // The choice is a cache: when it cannot be written the next attach
    // chooses again, so a failure to keep it is not an error here.
    let kept = state::keep_local_block(location, block.network())
        .map_err(|error| FfiError::internal(error.message))?;
    Ok(LocalAddresses {
        block,
        seed: kept.seed,
    })
}

/// Where a node keeps its state, as the interface's own state directory.
fn location_of(node: &Node) -> StateLocation {
    node.runtime_unstable()
        .state_dir()
        .map(StateLocation::directory)
        .unwrap_or(StateLocation::Memory)
}

/// The block the host configures: the running interface's when one is
/// attached, so the routes and the resolver match what the stack answers;
/// otherwise a choice made now.
fn config_block(
    node_handle: u64,
    choose: impl FnOnce() -> Result<LocalAddresses, FfiError>,
) -> Result<LocalBlock, FfiError> {
    let attached = registry()
        .packet_for(node_handle)
        .and_then(|state| state.addresses());
    match attached {
        Some(addresses) => Ok(addresses.block),
        None => choose().map(|addresses| addresses.block),
    }
}

/// The networks of one interface and the names and addresses they have on it.
struct Device {
    networks: Arc<Networks>,
    responder: Arc<Mutex<Responder>>,
    names: Names,
    /// The maps the names were made from. Both the map watcher and the reader
    /// of the configuration hold this lock while they look at the maps, so an
    /// older update that waited cannot overwrite newer names.
    applied: Mutex<Vec<(NetworkId, u64)>>,
    /// Counts the changes of the maps, for a host that waits for the next one.
    revision: Mutex<(u64, Vec<(NetworkId, u64)>)>,
    /// The networks that keep their place without a node, and the state
    /// directory of each. Held while the networks on the interface change, so
    /// a network never loses its place between two of those changes.
    reserved: Mutex<Vec<(NetworkId, PathBuf)>>,
    /// The network whose exit node is on, or none, as the host last said.
    exit: Mutex<Option<Option<NetworkId>>>,
    /// Control channel to the running packet stack, when started.
    dns_updates: Mutex<Option<mpsc::Sender<StackUpdate>>>,
}

impl Device {
    fn new(networks: Arc<Networks>, responder: Arc<Mutex<Responder>>, names: Names) -> Self {
        Self {
            networks,
            responder,
            names,
            applied: Mutex::default(),
            revision: Mutex::default(),
            reserved: Mutex::default(),
            exit: Mutex::default(),
            dns_updates: Mutex::default(),
        }
    }

    fn set_dns_updates(&self, updates: mpsc::Sender<StackUpdate>) {
        *self
            .dns_updates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(updates);
    }

    fn reserved(&self) -> std::sync::MutexGuard<'_, Vec<(NetworkId, PathBuf)>> {
        self.reserved
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Puts the current maps in force, when they changed or `force` is set,
    /// and returns what is in force.
    fn refresh(&self, force: bool) -> Arc<View> {
        let mut applied = self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let versions = self.networks.map_versions();
        if force || *applied != versions {
            self.publish(&self.networks.refresh());
            *applied = versions;
        }
        self.networks.view()
    }

    /// Has the answerer give the names of these maps from now on.
    fn publish(&self, view: &Arc<View>) {
        let table = &self.names.table;
        let (records, ()) = table.apply(view, |_, _, _| ());
        table.switch(&self.networks, view, &self.responder, records);
    }

    /// Whether no network has `name`, neither in the names in force nor in the
    /// maps that came since. Those are not waited for: a network that sends one
    /// after the other would keep the names of the whole device from resolving.
    fn may_forward(&self, name: &str) -> bool {
        let applied = self
            .applied
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let latest = self.networks.current();
        // Nothing says whose name it is before a network sent its first map.
        // One that was connected before left word of its names.
        (latest.is_ready() || latest.is_known_whole())
            // Only the names in force tell a short name.
            && (name.trim_end_matches('.').contains('.')
                || *applied == self.networks.map_versions())
            && !lock_responder(&self.responder).owns(name)
            // A network that is away has no records yet, but its names stay
            // its own.
            && latest.ownership().network_of_name(name).is_none()
    }

    /// The number of the current state of the networks. It changes whenever
    /// one of them applied another map, was added or was taken off.
    fn revision(&self) -> u64 {
        let mut revision = self
            .revision
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let versions = self.networks.map_versions();
        if revision.1 != versions {
            *revision = (revision.0 + 1, versions);
        }
        revision.0
    }

    fn add(&self, node: &Node, network: NetworkId) {
        let core = node.runtime_unstable();
        self.join(Some(core.clone()), network, core.state_dir());
    }

    /// Puts a network on the interface, or its node in the place it has.
    fn join(&self, node: Option<CoreNode>, network: NetworkId, dir: Option<&Path>) {
        let host = dir.and_then(joined::control_host);
        self.networks
            .add(Member::new(node, network, host.as_deref(), dir));
        self.refresh(true);
    }

    /// Gives the default route to a network, or says that no exit node is on;
    /// true when that is a change.
    fn set_exit(&self, exit: Option<NetworkId>) -> bool {
        let mut current = self
            .exit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *current == Some(exit) {
            return false;
        }
        *current = Some(exit);
        self.networks.set_exit(Some(exit.unwrap_or(NOBODY)));
        // The host sends everything here while the user has an exit node on,
        // whether the network still offers one or not.
        self.networks.set_exit_use(match exit {
            Some(_) => ExitUse::Always,
            None => ExitUse::Off,
        });
        self.refresh(true);
        if let Some(updates) = self
            .dns_updates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            let _ = updates.try_send(StackUpdate::DeferDns(exit.is_some()));
        }
        true
    }

    /// Takes a network off. When it had the default route, no other network
    /// gets that route until one is chosen.
    fn remove(&self, network: NetworkId) {
        if self.networks.view().exit_network() == Some(network) {
            self.networks.set_exit(Some(network));
        }
        self.networks.remove(network);
        self.refresh(true);
    }
}

/// Where the interface sends a connection to one destination address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    /// A host name that was mapped to an address for a while.
    Mapped(String),
    /// A node, by its full name.
    Node(String),
    /// An address of the network's routes, outside the local block.
    Outside,
}

/// The tables that turn a destination address back into a name.
#[derive(Clone)]
struct Names {
    block: LocalBlock,
    mapping: Arc<MappingTable>,
    table: Arc<LocalNames>,
}

impl Names {
    /// Classifies a destination address.
    ///
    /// An address inside the local block has to be one this node handed out:
    /// anything else is refused, and never falls through to a lookup by
    /// literal address.
    fn destination(&self, address: Ipv4Addr, now_ms: u64) -> Result<Destination, Error> {
        if let Some(name) = self.mapping.lookup(address, now_ms) {
            return Ok(Destination::Mapped(name));
        }
        if !self.block.contains(address) {
            return Ok(Destination::Outside);
        }
        match self.table.name_of(address) {
            Some(name) => Ok(Destination::Node(name)),
            None => Err(Error::new(
                ErrorCode::NotFound,
                format!("{address} is not the address of any name this device resolved."),
            )
            .with_hint("Connect by name; the address comes from the interface's resolver.")),
        }
    }
}

fn unknown_packet() -> FfiError {
    FfiError::argument(
        "The packet interface handle is not valid.",
        "Use the handle latchet_packet_attach returned, and release it once with latchet_packet_detach.",
    )
}

fn packet_of(handle: LatchetPacket) -> Result<Arc<PacketState>, FfiError> {
    if handle.raw() == 0 {
        return Err(unknown_packet());
    }
    registry().packet(handle.raw()).ok_or_else(unknown_packet)
}

/// Waits until the node has applied its first network map.
///
/// The packet interface needs the node's own address and the peer addresses
/// before it can answer anything, and a node that just joined may still be
/// waiting for its first map. Attach blocks for a bounded time instead of
/// returning an interface that would drop the first packets.
fn wait_for_map(node: &Node, timeout: Duration) -> Result<(), FfiError> {
    let runtime = runtime()?;
    let started = Instant::now();
    loop {
        if node.status().map_version > 0 {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(FfiError::timeout(
                "Waiting for the first network map",
                timeout.as_millis() as u64,
            ));
        }
        runtime.block_on(tokio::time::sleep(Duration::from_millis(50)));
    }
}

/// Attaches one packet interface to a running node.
///
/// The callback receives every IP packet the node wants to send to the local
/// kernel; `context` is passed back to it unchanged and must stay valid until
/// detach. On success `out_handle` holds the interface handle, which the caller
/// releases with `latchet_packet_detach`. A node can have one interface attached
/// at a time.
///
/// # Safety
///
/// `out_handle` must be writable for one handle, `write_function` must not be
/// null, and `context` must stay valid until the handle is detached.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_attach(
    node: LatchetNode,
    write_function: LatchetPacketWrite,
    context: *mut c_void,
    out_handle: *mut LatchetPacket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node_handle = node.raw();
        let node = node_of(node)?;
        let Some(function) = write_function else {
            return Err(FfiError::argument(
                "write_function must not be null.",
                "Pass a C function that takes one outbound IP packet.",
            ));
        };
        require_out(out_handle, "out_handle")?;
        wait_for_map(&node, Duration::from_millis(ATTACH_TIMEOUT_MS))?;

        // The slot is reserved before anything is started: the check and the
        // insert happen under one lock, so of two concurrent attaches only one
        // goes on, and the other never starts a packet loop whose callback
        // could fire after its attach had already failed.
        let (inbound, inbound_queue) = mpsc::channel(PACKET_QUEUE);
        let network = network_of(&node)?;
        let slot = Slot::new(node_handle, Some(network), Some(node.clone()));
        let state = Arc::new(PacketState::reserved(inbound, vec![slot]));
        let identifier = {
            let mut registry = registry();
            if registry.packet_for(node_handle).is_some() {
                return Err(already_attached());
            }
            registry.insert(Entry::Packet(Arc::clone(&state)))
        };
        // From here on a failure has to give the slot back.
        let started = local_addresses(
            &location_of(&node),
            &ipv4_route_targets(&node.runtime_unstable().routes()),
        )
        .and_then(|addresses| {
            let write = WriteHandle::new(function, context);
            let location = location_of(&node);
            start_interface(
                &state,
                &location,
                addresses,
                write,
                inbound_queue,
                |device| {
                    device.add(&node, network);
                },
            )
        });
        if let Err(error) = started {
            let taken = registry().take_packet(identifier);
            drop(taken);
            return Err(error);
        }
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(out_handle, LatchetPacket(identifier), "out_handle")? };
        Ok(())
    })
}

fn already_attached() -> FfiError {
    FfiError::argument(
        "This node already has a packet interface attached.",
        "Detach the existing interface with latchet_packet_detach, or take the node off it with latchet_packet_remove, before attaching another.",
    )
}

/// The network a node is in. A node that was started again knows it from its
/// state before it reaches the control server.
fn network_of(node: &Node) -> Result<NetworkId, FfiError> {
    let core = node.runtime_unstable();
    let known = core.network().map(|network| network.id);
    known
        .or_else(|| {
            let saved = state::load(&location_of(node)).ok().flatten()?;
            Some(saved.network.id)
        })
        .ok_or_else(|| {
            FfiError::argument(
                "This node has not joined a network yet.",
                "Wait until the node is connected once, then add it.",
            )
        })
}

/// Opens a packet interface that carries no network yet.
///
/// One interface can carry several networks: add the node of each with
/// `latchet_packet_add`. The callback and `context` are those of
/// `latchet_packet_attach`, and the interface is released with
/// `latchet_packet_detach`.
///
/// `state_dir` is where the interface keeps its local address block and the
/// addresses of the peer names, or null to keep nothing. Give the state
/// directory of the network the device joined first: the addresses then stay
/// what they were while that was the only network. The block is chosen here and
/// stays until detach.
///
/// # Safety
///
/// `state_dir` must be null or a readable, NUL-terminated UTF-8 string of at
/// most `64 KiB`, `out_handle` must be writable for one handle,
/// `write_function` must not be null, and `context` must stay valid until the
/// handle is detached.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_open(
    state_dir: *const c_char,
    write_function: LatchetPacketWrite,
    context: *mut c_void,
    out_handle: *mut LatchetPacket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let Some(function) = write_function else {
            return Err(FfiError::argument(
                "write_function must not be null.",
                "Pass a C function that takes one outbound IP packet.",
            ));
        };
        require_out(out_handle, "out_handle")?;
        // SAFETY: the caller guarantees `state_dir` is null or a readable
        // NUL-terminated UTF-8 string within the cap.
        let dir = unsafe { optional_string_in(state_dir, "state_dir") }?;
        let location = match dir.filter(|dir| !dir.is_empty()) {
            Some(dir) => StateLocation::directory(PathBuf::from(dir)),
            None => StateLocation::Memory,
        };
        let addresses = local_addresses(&location, &[])?;
        let (inbound, inbound_queue) = mpsc::channel(PACKET_QUEUE);
        let state = Arc::new(PacketState::reserved(inbound, Vec::new()));
        let write = WriteHandle::new(function, context);
        start_interface(&state, &location, addresses, write, inbound_queue, |_| ())?;
        let identifier = registry().insert(Entry::Packet(state));
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(out_handle, LatchetPacket(identifier), "out_handle")? };
        Ok(())
    })
}

/// Adds the network of a node to an interface.
///
/// The networks already on it keep their connections. The node only has to
/// have joined: one whose control server cannot be reached is added too, and
/// takes part once it has its first map. When two networks ask for the same
/// name or address, the one added or reserved first has it: reserve them with
/// `latchet_packet_reserve` in the order the device joined them, and the order
/// in which their nodes come up does not matter. Read the configuration again
/// afterwards.
///
/// # Safety
///
/// `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_add(
    handle: LatchetPacket,
    node: LatchetNode,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node_handle = node.raw();
        let node = node_of(node)?;
        let state = packet_of(handle)?;
        let device = Arc::clone(state.device()?);
        let network = network_of(&node)?;
        let reserved = device.reserved();
        {
            let registry = registry();
            if registry.packet_for(node_handle).is_some() {
                return Err(already_attached());
            }
            let mut slots = state.slots();
            let dir = node.runtime_unstable().state_dir();
            let place = reserved.iter().find(|(id, _)| *id == network);
            if slots.iter().any(|slot| slot.network == Some(network))
                || place.is_some_and(|(_, own)| !dir.is_some_and(|dir| same_dir(dir, own)))
            {
                return Err(same_network());
            }
            if place.is_none() {
                check_room(&slots, &reserved)?;
            }
            slots.push(Slot::new(node_handle, Some(network), Some(node.clone())));
        }
        let _runtime = runtime()?.enter();
        device.add(&node, network);
        Ok(())
    })
}

/// Takes the network of a node off an interface.
///
/// Its connections through the interface end; the other networks keep theirs.
/// The interface stays open, also without any network. A network that is
/// reserved waits in its place for the next node. The node keeps running:
/// close it yourself, or add it again later. A node that is not on the
/// interface is not an error.
///
/// # Safety
///
/// `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_remove(
    handle: LatchetPacket,
    node: LatchetNode,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        let device = Arc::clone(state.device()?);
        let reserved = device.reserved();
        let taken = {
            let mut slots = state.slots();
            let place = slots.iter().position(|slot| slot.handle == node.raw());
            place.map(|place| slots.remove(place))
        };
        if let Some(network) = taken.and_then(|slot| slot.network) {
            match reserved.iter().find(|(id, _)| *id == network) {
                Some((_, dir)) => device.join(None, network, Some(dir)),
                None => device.remove(network),
            }
        }
        Ok(())
    })
}

fn same_network() -> FfiError {
    FfiError::argument(
        "Another node on this interface is in the same network.",
        "Use one node per network.",
    )
}

/// Whether two paths name the same directory, also when one goes through a link.
fn same_dir(a: &Path, b: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path);
    a == b || matches!((real(a), real(b)), (Ok(a), Ok(b)) if a == b)
}

/// Refuses one more network than an interface can carry.
fn check_room(slots: &[Slot], reserved: &[(NetworkId, PathBuf)]) -> Result<(), FfiError> {
    let is_reserved = |slot: &&Slot| {
        reserved
            .iter()
            .any(|(network, _)| slot.network == Some(*network))
    };
    let count = reserved.len() + slots.iter().filter(|slot| !is_reserved(slot)).count();
    if count < MAX_NETWORKS {
        return Ok(());
    }
    Err(FfiError::unsupported(
        format!("An interface can carry {MAX_NETWORKS} networks."),
        "Take another network off first.",
    ))
}

/// Keeps the place of a saved network on an interface.
///
/// `state_dir` is the state directory of a node that joined the network. The
/// node does not have to run. The network has the names and routes it had when
/// it last sent a map, so no other network gets them, and traffic for them
/// fails until its node is added. `latchet_packet_add` then puts the node in
/// this place, and after `latchet_packet_remove` the network waits in it again.
///
/// Reserve every network the device is in before you start the first node, in
/// the order the device joined them, and each new one once it is saved. The
/// call does nothing for a directory that is reserved already. It fails when
/// the directory holds no joined network.
///
/// # Safety
///
/// `state_dir` must be a readable, NUL-terminated UTF-8 string of at most
/// `64 KiB`, and `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_reserve(
    handle: LatchetPacket,
    state_dir: *const c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        let device = Arc::clone(state.device()?);
        // SAFETY: the caller guarantees the same contract.
        let dir = unsafe { state_dir_in(state_dir) }?;
        let saved = state::load(&StateLocation::directory(&dir))
            .map_err(|error| FfiError::protocol(Error::new(error.code, error.message)))?
            .ok_or_else(|| {
                FfiError::argument(
                    "state_dir holds no network this device joined.",
                    "Pass the state directory of a node that was connected once.",
                )
            })?;
        let network = saved.network.id;
        let mut reserved = device.reserved();
        if let Some((_, own)) = reserved.iter().find(|(id, _)| *id == network) {
            return if same_dir(own, &dir) {
                Ok(())
            } else {
                Err(same_network())
            };
        }
        let running = {
            let slots = state.slots();
            let running = slots.iter().any(|slot| slot.network == Some(network));
            if !running {
                check_room(&slots, &reserved)?;
            }
            running
        };
        reserved.push((network, dir.clone()));
        if !running {
            let _runtime = runtime()?.enter();
            device.join(None, network, Some(&dir));
        }
        Ok(())
    })
}

/// Gives up the place `latchet_packet_reserve` kept for a network.
///
/// Call it when the user leaves the network or its server ended the
/// membership, not when the network cannot be reached. Pass the `state_dir`
/// given to `latchet_packet_reserve`; the directory may be gone already. What
/// the network had is then free for the others. A node of it that is still on
/// the interface stays until `latchet_packet_remove`. A directory that is not
/// reserved is not an error.
///
/// # Safety
///
/// `state_dir` must be a readable, NUL-terminated UTF-8 string of at most
/// `64 KiB`, and `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_release(
    handle: LatchetPacket,
    state_dir: *const c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        let device = Arc::clone(state.device()?);
        // SAFETY: the caller guarantees the same contract.
        let dir = unsafe { state_dir_in(state_dir) }?;
        let mut reserved = device.reserved();
        let Some(place) = reserved.iter().position(|(_, own)| *own == dir) else {
            return Ok(());
        };
        let (network, _) = reserved.remove(place);
        let running = |slot: &Slot| slot.network == Some(network);
        if !state.slots().iter().any(running) {
            device.remove(network);
        }
        Ok(())
    })
}

/// Reads a state directory that has to be given.
///
/// # Safety
///
/// `state_dir` must be null or a readable, NUL-terminated string.
unsafe fn state_dir_in(state_dir: *const c_char) -> Result<PathBuf, FfiError> {
    // SAFETY: the caller guarantees the same contract.
    let dir = unsafe { optional_string_in(state_dir, "state_dir") }?;
    dir.filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            FfiError::argument(
                "state_dir must not be empty.",
                "Pass the state directory of a joined network.",
            )
        })
}

/// Builds the packet stack of a reserved interface and starts its tasks.
/// `fill` adds the first networks before anything runs.
fn start_interface(
    state: &Arc<PacketState>,
    location: &StateLocation,
    addresses: LocalAddresses,
    write: WriteHandle,
    inbound_queue: mpsc::Receiver<Vec<u8>>,
    fill: impl FnOnce(&Device),
) -> Result<(), FfiError> {
    let LocalAddresses { block, seed } = addresses;
    let mut stack = Stack::new(stack_config(block)).map_err(|error| {
        FfiError::internal(format!(
            "The packet stack rejected its configuration: {error}."
        ))
    })?;
    let resolver = stack
        .responder()
        .ok_or_else(|| FfiError::internal("The packet stack did not create its DNS responder."))?;
    let mapping = lock_responder(&resolver).mapping().clone();
    mapping.begin_anywhere();
    let runtime = runtime()?;
    let _runtime = runtime.enter();
    let names = Names {
        block,
        mapping,
        table: Arc::new(LocalNames::new(block, seed, location, false)),
    };
    let networks = Networks::new(Vec::new(), None);
    let device = Arc::new(Device::new(networks, resolver, names));
    fill(&device);
    let _ = state.device.set(Arc::clone(&device));
    state.set_addresses(addresses);

    stack.set_defer_routed_icmp(true);
    let _ = state.resets.set(stack.resets());
    let (events, event_queue) = mpsc::channel(EVENT_QUEUE);
    let (updates, update_queue) = mpsc::channel(PING_LIMIT);
    let io = PacketIo {
        inbound: inbound_queue,
        write,
    };
    let started = state.start(|| {
        let mut stack = stack;
        stack.set_defer_dns(device.networks.view().exit_active());
        device.set_dns_updates(updates.clone());
        let packet_task = runtime.spawn(async move {
            // The loop ends when the host detaches: the inbound queue closes and
            // the stack reads end of file, or the stack reports a device error.
            let _ = run_controlled(stack, io, events, update_queue).await;
        });
        let exit_watch = state.pinned_exit.subscribe();
        let pump_task = runtime.spawn(pump_flows(
            event_queue,
            updates,
            Arc::downgrade(state),
            Arc::clone(&device),
            exit_watch,
        ));
        // The extension consumes map notifications itself. Only publish
        // records when it takes the matching system settings snapshot.
        if cfg!(feature = "packet-extension") {
            vec![packet_task, pump_task]
        } else {
            let watch_task = runtime.spawn(watch_netmaps(device));
            vec![packet_task, pump_task, watch_task]
        }
    });
    if started {
        Ok(())
    } else {
        Err(unknown_packet())
    }
}

/// Feeds one inbound IP packet into the attached interface.
///
/// The packet must be one whole IP packet no longer than the interface MTU,
/// exactly as the host's kernel handed it over. The bytes are copied before the
/// call returns. A full queue is reported as an error instead of growing without
/// bound; the packet is then the host's to drop.
///
/// # Safety
///
/// `bytes` must point at `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_input(
    handle: LatchetPacket,
    bytes: *const u8,
    len: usize,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        if bytes.is_null() {
            return Err(FfiError::argument(
                "bytes must not be null.",
                "Pass the address of one IP packet.",
            ));
        }
        if len == 0 || len > MTU {
            return Err(FfiError::argument(
                format!("A packet must be between 1 and {MTU} bytes, not {len}."),
                "Pass one whole IP packet from the virtual interface, up to the interface MTU.",
            ));
        }
        if !state.accepts_input() {
            return Err(unknown_packet());
        }
        let permit = match state.inbound.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                return Err(FfiError::full(
                    "The packet queue is full; the packet was dropped.",
                    "Call latchet_packet_input from the interface read loop as packets arrive; TCP retransmits a dropped packet.",
                ));
            }
            Err(mpsc::error::TrySendError::Closed(())) => return Err(unknown_packet()),
        };
        // SAFETY: the caller guarantees the pointer is readable for len bytes.
        let packet = unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec();
        permit.send(packet);
        Ok(())
    })
}

/// Detaches one packet interface and releases its handle.
///
/// When this returns `LATCHET_OK` the write callback is not running and will
/// not be called again, so the caller may release whatever `context` points
/// at. That holds for every caller: a detach that arrives while another one is
/// in progress waits for the same end. Detaching a handle that is not attached
/// (zero, or one that was already detached) does nothing and reports success,
/// so the call is safe to repeat.
///
/// The write callback must not call this function: it would wait for itself.
/// Such a call is refused with an error and the interface stays attached.
///
/// # Safety
///
/// The handle must be a value returned by `latchet_packet_attach` or zero.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_detach(
    handle: LatchetPacket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(FfiError::argument(
                "latchet_packet_detach was called from the write callback.",
                "Detach from one of your own threads; the callback only has to return.",
            ));
        }
        // The registry lock is released before the interface is stopped: a
        // write callback that calls latchet_packet_input needs the registry,
        // and holding the lock while waiting for the packet loop would
        // deadlock the two.
        let state = { registry().packet(handle.raw()) };
        let Some(state) = state else {
            return Ok(());
        };
        let outcome = state.detach();
        // The entry leaves the table only now, so the node keeps counting as
        // having an interface for as long as the callback could still run.
        let taken = registry().take_packet(handle.raw());
        drop(taken);
        outcome
    })
}

/// One parsed IPv4 or IPv6 CIDR prefix for synchronous route resets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrPrefix {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl CidrPrefix {
    fn parse(text: &str) -> Result<Self, FfiError> {
        let Some((addr_text, prefix_text)) = text.split_once('/') else {
            return Err(FfiError::argument(
                format!("Invalid CIDR route {text:?}: missing '/' prefix length."),
                "Pass each withdrawn route as an IPv4 or IPv6 CIDR prefix such as 10.0.0.0/8 or fd00::/48.",
            ));
        };
        let ip: IpAddr = addr_text.parse().map_err(|_| {
            FfiError::argument(
                format!("Invalid IP address in CIDR route {text:?}."),
                "Pass each withdrawn route as an IPv4 or IPv6 CIDR prefix.",
            )
        })?;
        let prefix: u8 = prefix_text.parse().map_err(|_| {
            FfiError::argument(
                format!("Invalid prefix length in CIDR route {text:?}."),
                "Pass an integer prefix length (0..=32 for IPv4, 0..=128 for IPv6).",
            )
        })?;
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix,
                })
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix,
                })
            }
            _ => Err(FfiError::argument(
                format!("Prefix length {prefix} is out of range in CIDR route {text:?}."),
                "Pass a prefix length in 0..=32 for IPv4 or 0..=128 for IPv6.",
            )),
        }
    }

    fn contains(self, address: IpAddr) -> bool {
        match (self, address) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                prefix == 0 || (u32::from(v4) & (u32::MAX << (32 - prefix))) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                prefix == 0 || (u128::from(v6) & (u128::MAX << (128 - prefix))) == network
            }
            _ => false,
        }
    }
}

/// Resets active, pending, and deferred-SYN TCP connections matching any of
/// the given CIDR prefixes and waits until the TCP RST packets have been
/// written through the write callback (or the bounded reset timeout expires).
///
/// Call this before withdrawing routes from the host's virtual interface so
/// local applications receive resets while the previous tunnel interface is
/// still active.
///
/// The write callback must not call this function: it would wait for itself.
/// Such a call is refused with an error without blocking.
///
/// # Safety
///
/// When `count` is non-zero, `routes` must point to `count` readable,
/// NUL-terminated UTF-8 CIDR strings (each at most `64 KiB`). `out_error` must
/// be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_reset_routes(
    handle: LatchetPacket,
    routes: *const *const c_char,
    count: usize,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(FfiError::argument(
                "latchet_packet_reset_routes was called from the write callback.",
                "Call latchet_packet_reset_routes from one of your own threads; the callback only has to return.",
            ));
        }
        let state = packet_of(handle)?;
        let resets = state.resets()?.clone();
        if count > MAX_RESET_ROUTES {
            return Err(FfiError::argument(
                format!("Too many routes ({count}); at most {MAX_RESET_ROUTES} are allowed."),
                "Pass only the withdrawn CIDR prefixes.",
            ));
        }
        if count == 0 {
            return Ok(());
        }
        if routes.is_null() {
            return Err(FfiError::argument(
                "routes must not be null when count is non-zero.",
                "Pass an array of CIDR strings or set count to zero.",
            ));
        }
        let mut prefixes = Vec::with_capacity(count);
        for index in 0..count {
            // SAFETY: the caller guarantees `routes` points to `count` readable
            // C string pointers.
            let entry = unsafe { *routes.add(index) };
            // SAFETY: the caller guarantees each entry is a readable,
            // NUL-terminated UTF-8 string within the cap.
            let text = unsafe { string_in(entry, "routes entry") }?;
            prefixes.push(CidrPrefix::parse(&text)?);
        }
        resets.reset(move |address| prefixes.iter().any(|prefix| prefix.contains(address)));
        Ok(())
    })
}

/// Resets all active, pending, and deferred-SYN TCP connections on the
/// interface and waits until the TCP RST packets have been written through the
/// write callback (or the bounded reset timeout expires).
///
/// Call this before closing the host's virtual interface on disconnect so local
/// applications receive resets while the tunnel interface is still active.
///
/// The write callback must not call this function: it would wait for itself.
/// Such a call is refused with an error without blocking.
///
/// # Safety
///
/// `out_error` must be null or writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_reset_all(
    handle: LatchetPacket,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(FfiError::argument(
                "latchet_packet_reset_all was called from the write callback.",
                "Call latchet_packet_reset_all from one of your own threads; the callback only has to return.",
            ));
        }
        let state = packet_of(handle)?;
        let resets = state.resets()?.clone();
        resets.reset(|_| true);
        Ok(())
    })
}

/// The routes the host points at its interface: the one local block, which
/// holds every name this node resolves, the DNS address and the mapped ranges,
/// plus the routed targets.
///
/// No route is listed per peer: a peer's address is chosen on this device, so
/// the block covers it. A route's catch-all target is left out on purpose: an
/// approval alone must never capture all of a device's traffic, so the host
/// adds the default route itself after reading `exit`.
fn config_routes(block: LocalBlock, targets: &[(Ipv4Addr, u8)]) -> Vec<String> {
    let mut routes: Vec<String> = vec![block.cidr().to_string()];
    routes.extend(
        targets
            .iter()
            .filter(|(_, prefix)| *prefix != 0)
            .map(|(target, prefix)| format!("{target}/{prefix}")),
    );
    routes.dedup();
    routes
}

/// Waits for a map change or a three-second status heartbeat.
/// Call on a worker thread with the last map version seen by the host.
/// On return, read status and apply the packet configuration if it changed.
/// Returns a non-zero status once the node has stopped.
#[no_mangle]
pub extern "C" fn latchet_packet_wait(node: LatchetNode, version: u64) -> i32 {
    call(std::ptr::null_mut(), || {
        let node = node_of(node)?;
        let mut events = node.events();
        // Subscribe before comparing so updates during settings installation
        // or before this wait cannot slip through.
        let status = node.status();
        if matches!(status.state, latchet::ConnectionState::Stopped) {
            return Err(FfiError::protocol(latchet::Error::new(
                latchet::ErrorCode::Cancelled,
                "The node has stopped.",
            )));
        }
        if status.map_version == version {
            let ended = runtime()?.block_on(async {
                matches!(
                    tokio::time::timeout(Duration::from_secs(3), events.recv()).await,
                    Ok(None)
                )
            });
            if ended {
                return Err(FfiError::protocol(latchet::Error::new(
                    latchet::ErrorCode::Cancelled,
                    "The node has stopped.",
                )));
            }
        }
        Ok(())
    })
}

/// Returns 1 only if the current attached resolver permits forwarding
/// this DNS question to the system resolver. Recheck queued refusals just
/// before forwarding, since the network may now own the name.
///
/// # Safety
///
/// `bytes` must be readable for `len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_can_forward(
    node: LatchetNode,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if bytes.is_null() || len == 0 || len > MTU {
        return 0;
    }
    let mut allowed = false;
    call(std::ptr::null_mut(), || {
        // SAFETY: the caller supplies a readable buffer for this call.
        let message = unsafe { std::slice::from_raw_parts(bytes, len) };
        let Ok(query) = latchet_tun::dns::parse_query(message) else {
            return Ok(());
        };
        let Some(state) = registry().packet_for(node.raw()) else {
            return Ok(());
        };
        allowed = state
            .device
            .get()
            .is_some_and(|device| device.may_forward(&query.name));
        Ok(())
    });
    i32::from(allowed)
}

/// Returns 1 only if no network on the interface owns the name this DNS
/// question asks for, so that it may be sent to the system resolver.
///
/// The names of a network that was added but cannot be reached count as its
/// own too. Ask just before forwarding: a network may own the name by now.
///
/// # Safety
///
/// `bytes` must be readable for `len` bytes for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_may_forward(
    handle: LatchetPacket,
    bytes: *const u8,
    len: usize,
) -> i32 {
    if bytes.is_null() || len == 0 || len > MTU {
        return 0;
    }
    let mut allowed = false;
    call(std::ptr::null_mut(), || {
        // SAFETY: the caller supplies a readable buffer for this call.
        let message = unsafe { std::slice::from_raw_parts(bytes, len) };
        if let Ok(query) = latchet_tun::dns::parse_query(message) {
            allowed = packet_of(handle)?.device()?.may_forward(&query.name);
        }
        Ok(())
    });
    i32::from(allowed)
}

/// Waits until the networks on an interface changed, for up to three seconds.
///
/// `version` holds the number of the state the host has seen, zero at first,
/// and receives the current one. When it changed, read the configuration again
/// with `latchet_packet_describe`. Call it on a worker thread. It returns a
/// non-zero status once the interface was detached.
///
/// # Safety
///
/// `version` must be readable and writable for one number.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_changed(
    handle: LatchetPacket,
    version: *mut u64,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        require_out(version, "version")?;
        let state = packet_of(handle)?;
        let device = Arc::clone(state.device()?);
        drop(state);
        // Subscribed before the comparison, so no change slips through.
        let mut applied = device.networks.applied();
        // SAFETY: checked against null above; the caller lets it be read.
        let seen = unsafe { version.read_unaligned() };
        if device.revision() == seen {
            runtime()?.block_on(async {
                let _ = tokio::time::timeout(Duration::from_secs(3), async {
                    while applied.changed().await.is_ok() && device.revision() == seen {}
                })
                .await;
            });
        }
        packet_of(handle)?.device()?;
        // SAFETY: the out parameter was checked against null above.
        unsafe { write_out(version, device.revision(), "version") }
    })
}

/// Sets or clears the chosen exit router for default-route traffic.
///
/// Pass a router's 64-character lowercase hexadecimal node key to send
/// default-route (`0.0.0.0/0`) traffic through that router only (failing if it
/// is unreachable rather than failing over to a standby router), or `NULL` (or
/// an empty string) to clear the choice and return to automatic router
/// selection. Changing the choice closes existing default-route connections;
/// narrower routes are not affected.
///
/// A new attach starts with no chosen exit, so call this before the first
/// packet and after every attach. An unknown key is accepted, but nothing then
/// leaves through the default route until a valid online exit router is chosen
/// or the choice is cleared.
///
/// # Safety
///
/// `router` must be null or point to a readable, NUL-terminated UTF-8 string of
/// at most `64 KiB`.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_set_exit(
    handle: LatchetPacket,
    router: *const c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        if !state.accepts_input() {
            return Err(unknown_packet());
        }
        // SAFETY: the caller guarantees `router` is null or a readable
        // NUL-terminated UTF-8 string within the cap.
        let router = unsafe { router_in(router) }?;
        state.set_pinned_exit(None, router)
    })
}

/// Reads the node key of an exit router; null and an empty text choose none.
///
/// # Safety
///
/// `router` must be null or a readable, NUL-terminated string.
unsafe fn router_in(router: *const c_char) -> Result<Option<ProtoNodeId>, FfiError> {
    // SAFETY: the caller guarantees the same contract.
    let text = unsafe { optional_string_in(router, "router") }?;
    let Some(text) = text.filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    ProtoNodeId::from_hex(&text).map(Some).map_err(|_| {
        FfiError::argument(
            "router must be a 64-character lowercase hexadecimal node key.",
            "Pass the router's node key, or NULL to clear the chosen exit.",
        )
    })
}

/// Says whether an exit node is on, of which network, and by which router.
///
/// `state_dir` is the state directory of the network, reserved or with its node
/// on the interface; null means that no exit node is on, and nothing leaves
/// through the default route. While one is on, no other network gets a route to
/// public addresses. When the network is taken off, or `state_dir` is that of no
/// network on the interface, nothing leaves through either until this is called
/// again. That way the traffic of a host that lost its exit network is held and
/// not handed to another one.
///
/// When the user switches the exit node off, the interface still has its
/// default route for a moment. Pass a directory of no network first, and null
/// once that route is gone, or another network with public routes gets what
/// comes in meanwhile.
///
/// Until this is called the default route belongs to the network that was added
/// first. `router` is the one of
/// `latchet_packet_set_exit`: a node key, or null to let the library choose
/// among the exit routers of that network. A change closes the existing
/// default-route connections. Read the configuration again afterwards.
///
/// # Safety
///
/// `state_dir` and `router` must each be null or point to a readable,
/// NUL-terminated UTF-8 string of at most `64 KiB`.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_choose_exit(
    handle: LatchetPacket,
    state_dir: *const c_char,
    router: *const c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        let device = Arc::clone(state.device()?);
        // SAFETY: the caller guarantees the same contract.
        let router = unsafe { router_in(router) }?;
        if state_dir.is_null() {
            return state.set_pinned_exit(Some(None), router);
        }
        // SAFETY: the caller guarantees the same contract.
        let dir = unsafe { state_dir_in(state_dir) }?;
        let reserved = device.reserved();
        let place = reserved.iter().find(|(_, own)| same_dir(own, &dir));
        let network = place.map(|(network, _)| *network).or_else(|| {
            let slots = state.slots();
            let of_dir = |slot: &&Slot| {
                let node = slot.node.as_ref();
                node.and_then(|node| node.runtime_unstable().state_dir())
                    .is_some_and(|own| same_dir(own, &dir))
            };
            slots.iter().find(of_dir).and_then(|slot| slot.network)
        });
        state.set_pinned_exit(Some(Some(network.unwrap_or(NOBODY))), router)
    })
}

/// Stands for an exit network that is not on the interface.
const NOBODY: NetworkId = NetworkId::NONE;

/// Who carries the traffic when the host opts into an approved exit route.
#[derive(Serialize)]
struct ExitDocument {
    via: Vec<String>,
}

/// The routers of the routes that offer the default route, preferred first.
fn exit_document(map: &Netmap) -> Option<ExitDocument> {
    let mut via: Vec<String> = Vec::new();
    let exits = map.self_node.routes_out.iter().flatten().filter(|route| {
        route
            .targets
            .iter()
            .any(|target| matches!(target, RouteTarget::Cidr(cidr) if cidr.prefix() == 0))
    });
    for router in exits.flat_map(|route| route.routers()) {
        if let Some(peer) = map.peers.iter().find(|peer| peer.key == router) {
            let name = peer.name.as_str().to_owned();
            if !via.contains(&name) {
                via.push(name);
            }
        }
    }
    (!via.is_empty()).then_some(ExitDocument { via })
}

/// The IPv6 address of a network on the interface and its range.
#[derive(Serialize)]
struct Ipv6Document {
    /// None while the network is away.
    #[serde(skip_serializing_if = "Option::is_none")]
    address_v6: Option<String>,
    overlay_v6: String,
}

impl Ipv6Document {
    fn of(map: &Netmap) -> Option<Self> {
        let address = map.self_node.ip6;
        let network = overlay_v6_network(address)?;
        Some(Self {
            address_v6: Some(address.to_string()),
            overlay_v6: format!("{network}/{OVERLAY_V6_PREFIX}"),
        })
    }

    /// The range of a network that is away. Routed to the interface, traffic
    /// for it fails there instead of leaving in the clear.
    fn away(network: NetworkId) -> Self {
        let mut octets = [0u8; 16];
        octets[..6].copy_from_slice(&latchet_proto::names::network_prefix(&network));
        Self {
            address_v6: None,
            overlay_v6: format!("{}/{OVERLAY_V6_PREFIX}", Ipv6Addr::from(octets)),
        }
    }
}

/// Something a network asked for that is not in force on this device.
#[derive(Serialize)]
struct RefusedDocument {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    /// The network that has it, or null when it belongs to the device.
    owner: Option<String>,
    /// `exit` for a route to public addresses while the exit node of the owner
    /// is on, `limit` for the routes beyond what one network gets.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

/// One network on the interface.
#[derive(Serialize)]
struct NetworkDocument {
    id: String,
    /// Null until its first map arrived.
    suffix: Option<String>,
    exit: Option<ExitDocument>,
    #[serde(flatten)]
    ipv6: Option<Ipv6Document>,
    refused: Vec<RefusedDocument>,
}

fn network_documents(view: &View) -> Vec<NetworkDocument> {
    let ids: Vec<NetworkId> = view.networks().collect();
    let ownership = view.ownership();
    let document = |(index, id): (usize, &NetworkId)| {
        let map = view.maps().find(|(at, _)| *at == index).map(|(_, map)| map);
        let refused = ownership.refused().iter().filter(|it| it.network == index);
        NetworkDocument {
            id: id.to_string(),
            suffix: map.map(|map| map.network.suffix.clone()),
            exit: map.and_then(exit_document),
            ipv6: ownership
                .holds_ipv6(index)
                .then(|| map.map_or_else(|| Some(Ipv6Document::away(*id)), Ipv6Document::of))
                .flatten(),
            refused: refused
                .map(|refused| {
                    let (kind, value) = match &refused.claim {
                        Claim::Suffix(suffix) => ("suffix", Some(suffix.clone())),
                        Claim::Name(name) => ("name", Some(name.clone())),
                        Claim::Route(cidr) => ("route", Some(cidr.to_string())),
                        Claim::Ipv6 => ("ipv6", None),
                    };
                    let owner = refused.owner.and_then(|owner| ids.get(owner));
                    RefusedDocument {
                        kind,
                        value,
                        owner: owner.map(ToString::to_string),
                        reason: refused.why.map(|why| match why {
                            Why::Exit => "exit",
                            Why::Limit => "limit",
                        }),
                    }
                })
                .collect(),
        }
    };
    ids.iter().enumerate().map(document).collect()
}

/// Encodes the configuration of an interface on `block`. `domains` are those
/// the interface answers for; `networks` adds what is particular to each.
fn packet_config(
    block: LocalBlock,
    view: &View,
    domains: Option<Vec<String>>,
    networks: bool,
) -> Result<String, FfiError> {
    #[derive(Serialize)]
    struct PacketConfigDocument {
        address: String,
        prefix_len: u8,
        mtu: usize,
        dns: String,
        dns_port: u16,
        suffix: String,
        mapping: String,
        flow_identities: String,
        routes: Vec<String>,
        exit: Option<ExitDocument>,
        #[serde(skip_serializing_if = "Option::is_none")]
        domains: Option<Vec<String>>,
        #[serde(flatten)]
        ipv6: Option<Ipv6Document>,
        #[serde(skip_serializing_if = "Option::is_none")]
        networks: Option<Vec<NetworkDocument>>,
    }
    let targets: Vec<(Ipv4Addr, u8)> = view
        .targets()
        .iter()
        .map(|target| (target.cidr.network(), target.cidr.prefix()))
        .collect();
    let first = view.maps().next().map(|(_, map)| map);
    let exit_network = view.exit_network();
    let exit = view
        .maps()
        .find(|(_, map)| Some(map.network.id) == exit_network)
        .and_then(|(_, map)| exit_document(map));
    let document = PacketConfigDocument {
        address: block.self_addr().to_string(),
        prefix_len: 32,
        mtu: MTU,
        dns: block.dns().to_string(),
        dns_port: latchet_tun::dns::PORT,
        suffix: first
            .map(|map| map.network.suffix.clone())
            .unwrap_or_default(),
        mapping: block.dynamic().to_string(),
        flow_identities: block.flow_identities().to_string(),
        domains,
        routes: config_routes(block, &targets),
        exit,
        ipv6: first.and_then(Ipv6Document::of),
        networks: networks.then(|| network_documents(view)),
    };
    serde_json::to_string(&document)
        .map_err(|error| FfiError::internal(format!("Failed to encode config: {error}")))
}

/// The domains the answerer has now. Hosts that route all DNS compare the
/// entire JSON to decide whether to rebuild the interface, so only a host with
/// split DNS gets them.
fn live_domains(device: &Device) -> Option<Vec<String>> {
    cfg!(feature = "packet-extension")
        .then(|| lock_responder(&device.responder).records().domains().route)
}

/// Returns what the host has to configure for all networks on the interface.
///
/// The object is that of `latchet_packet_config_json` for the interface as a
/// whole, with the routes and, in a system extension, the domains of every
/// network, and with `networks`: one object per network in the order they were
/// added, each with `id`, `suffix` (null until its first map arrived), `exit`,
/// `address_v6` and `overlay_v6` as described there, and `refused`. The host
/// configures the IPv6 address and range of every network that has them. A
/// network that is away can have `overlay_v6` alone: route it to the interface
/// all the same, or traffic for that network leaves outside of it.
///
/// `refused` lists what the network asked for and does not get because another
/// one has it: `kind` is `suffix`, `name`, `route` or `ipv6`, `value` says
/// which, and `owner` is the id of the network that has it, or null when it
/// belongs to the device itself.
///
/// The string is owned by the caller and must be released with
/// `latchet_string_free`.
///
/// # Safety
///
/// `out_json` must be writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_describe(
    handle: LatchetPacket,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let state = packet_of(handle)?;
        let device = state.device()?;
        let view = device.refresh(false);
        let encoded = packet_config(device.names.block, &view, live_domains(device), true)?;
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &encoded, "out_json")? };
        Ok(())
    })
}

/// Returns what the host has to configure on its virtual interface as JSON.
///
/// The object carries the interface address with prefix length 32, the MTU,
/// the resolver address and port, the network suffix, the reserved host mapping
/// and flow identity ranges, and the routes the host has to point at the
/// interface: the one local address block, followed by the routed targets. All
/// local addresses come from that block, which the library picks so that it does
/// not collide with an address already on the device, and keeps for the node
/// (in the state directory when there is one). A peer that joins adds no route.
/// A route's catch-all target is never listed. When an approved route offers
/// one, `exit` is `{"via": [router names, preferred first]}`, otherwise `null`;
/// it says nothing about whether those routers are online. When the node's
/// current network map carries an overlay IPv6 address, `address_v6` is the
/// node's `/128` overlay IPv6 address and `overlay_v6` is the `/48` overlay
/// IPv6 CIDR; both fields are omitted otherwise. See the module documentation
/// for what a host must do before it routes `0.0.0.0/0` here. The routed
/// targets, `exit`, `address_v6`, and `overlay_v6` come from the node's current
/// network map, so the host should call it again after the map changes.
///
/// While an interface is attached the block is the one it runs on: the call
/// does not choose again and writes nothing, even when the device moved to a
/// network whose addresses overlap the block. The block changes only when the
/// host detaches and attaches again.
///
/// The string is owned by the caller and must be released with
/// `latchet_string_free`.
///
/// # Safety
///
/// `out_json` must be writable for one string pointer.
#[no_mangle]
pub unsafe extern "C" fn latchet_packet_config_json(
    node: LatchetNode,
    out_json: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    call(out_error, || {
        let node_handle = node.raw();
        let node = node_of(node)?;
        let core = node.runtime_unstable();
        let block = config_block(node_handle, || {
            local_addresses(&location_of(&node), &ipv4_route_targets(&core.routes()))
        })?;
        let attached = registry().packet_for(node_handle);
        let encoded = match attached.as_ref().and_then(|state| state.device.get()) {
            Some(device) => {
                let view = device.refresh(false);
                packet_config(block, &view, live_domains(device), false)?
            }
            None => {
                let map = core.netmap();
                let domains = cfg!(feature = "packet-extension")
                    .then(|| Some(Records::block_domains(map.as_deref()?, block).route))
                    .flatten();
                let view = map.as_deref().map(View::of).unwrap_or_default();
                packet_config(block, &view, domains, false)?
            }
        };
        // SAFETY: the out parameter is checked against null by the helper.
        unsafe { write_string_out(out_json, &encoded, "out_json")? };
        Ok(())
    })
}

/// The network a flow goes to and what ends it.
struct Way {
    node: Arc<Node>,
    on: watch::Receiver<()>,
}

/// Finds the network behind a destination address.
fn way_to(state: &Weak<PacketState>, device: &Device, address: IpAddr) -> Option<Way> {
    let view = device.networks.view();
    let name = match address {
        IpAddr::V4(address) => {
            match device
                .names
                .destination(address, latchet_tun::now_ms())
                .ok()?
            {
                Destination::Mapped(name) | Destination::Node(name) => Some(name),
                Destination::Outside => None,
            }
        }
        IpAddr::V6(_) => None,
    };
    let place = view.behind(address, name.as_deref())?;
    let network = view.networks().nth(place)?;
    let state = state.upgrade()?;
    let slots = state.slots();
    let slot = slots.iter().find(|slot| slot.network == Some(network))?;
    Some(Way {
        node: slot.node.clone()?,
        on: slot.on.clone(),
    })
}

/// Runs a flow until it ends or its network is taken off the interface, then
/// calls `end` while the flow still exists.
async fn while_on(
    mut on: watch::Receiver<()>,
    end: impl FnOnce(),
    flow: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(flow);
    tokio::select! {
        _ = on.changed() => end(),
        () = &mut flow => {}
    }
}

/// Serves new flows until the event queue closes.
async fn pump_flows(
    mut events: mpsc::Receiver<Event>,
    updates: mpsc::Sender<StackUpdate>,
    state: Weak<PacketState>,
    device: Arc<Device>,
    exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let mut flows = JoinSet::new();
    let pings = Arc::new(Semaphore::new(PING_LIMIT));
    let dns_slots = Arc::new(Semaphore::new(64));
    let names = &device.names;
    let resolver = std::net::SocketAddr::from((names.block.dns(), latchet_tun::dns::PORT));
    loop {
        tokio::select! {
            event = events.recv() => {
                // Marked as seen before the network is chosen: a flow that
                // was given the old exit network is told of the new one.
                let mut exit = exit_watch.clone();
                exit.borrow_and_update();
                match event {
                    Some(Event::Tcp(flow)) if flow.remote_addr() == resolver => {
                        let dev = Arc::clone(&device);
                        let exit_rx = exit.clone();
                        let forwarder: crate::sys::ExitDnsForwarder = Arc::new(move |query| {
                            let pinned = *exit_rx.borrow();
                            exit_dns_forward(&dev, pinned, query)
                        });
                        flows.spawn(crate::sys::serve_dns(
                            flow,
                            device.responder.clone(),
                            forwarder,
                        ));
                    }
                    Some(Event::Dns { src, src_port, query }) => {
                        let pinned = *exit.borrow();
                        let Some(forward) = exit_dns_forward(&device, pinned, query.clone()) else {
                            if let Some(reply) = latchet_tun::dns::servfail_reply(&query) {
                                if let Some(packet) = latchet_tun::stack::udp_dns_reply(
                                    names.block.dns(),
                                    src,
                                    src_port,
                                    &reply,
                                ) {
                                    let _ = updates.try_send(StackUpdate::Packet(packet));
                                }
                            }
                            continue;
                        };
                        let Ok(permit) = dns_slots.clone().try_acquire_owned() else {
                            continue;
                        };
                        let updates = updates.clone();
                        let dns_addr = names.block.dns();
                        flows.spawn(async move {
                            let _permit = permit;
                            let wire = match tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                forward,
                            )
                            .await
                            {
                                Ok(Some(answer)) => Some(answer),
                                _ => latchet_tun::dns::servfail_reply(&query),
                            };
                            if let Some(wire) = wire {
                                if let Some(packet) = latchet_tun::stack::udp_dns_reply(
                                    dns_addr, src, src_port, &wire,
                                ) {
                                    let _ = updates.send(StackUpdate::Packet(packet)).await;
                                }
                            }
                        });
                    }
                    Some(Event::Tcp(flow)) => match way_to(&state, &device, flow.remote_addr().ip()) {
                        Some(way) => {
                            // Without a reset a cut transfer looks complete.
                            let end = flow.aborter();
                            let serve = serve_tcp(flow, way.node, names.clone(), exit);
                            flows.spawn(while_on(way.on, end, serve));
                        }
                        None => flow.abort(),
                    },
                    Some(Event::Udp(flow)) => {
                        if let Some(way) = way_to(&state, &device, flow.remote_addr().ip()) {
                            let serve = serve_udp(flow, way.node, names.clone(), exit);
                            flows.spawn(while_on(way.on, || {}, serve));
                        }
                    }
                    Some(Event::Icmp { destination: IpAddr::V4(destination), packet, .. }) => {
                        let Ok(permit) = pings.clone().try_acquire_owned() else {
                            continue;
                        };
                        if let Some(way) = way_to(&state, &device, destination.into()) {
                            let (names, updates) = (names.clone(), updates.clone());
                            flows.spawn(while_on(way.on, || {}, async move {
                                serve_ping(destination, packet, &way.node, &names, &updates, exit).await;
                                drop(permit);
                            }));
                        }
                    }
                    Some(Event::TcpConnect { .. })
                    | Some(Event::Icmp { .. })
                    | Some(Event::Probe { .. }) => {
                        // Packet-mode FFI does not run the deferred TUN stack, so
                        // this path is explicit rather than a silent wildcard.
                    }
                    None => break,
                }
            },
            Some(_finished) = flows.join_next(), if !flows.is_empty() => {}
        }
    }
    flows.shutdown().await;
}

/// Forwards a raw DNS query to the active exit router over `STREAM_DNS_QUERY_VIA`,
/// returning `None` when exit mode is not active.
fn exit_dns_forward(
    device: &Device,
    pinned: Option<ProtoNodeId>,
    query: Vec<u8>,
) -> Option<crate::sys::ExitDnsFuture> {
    let view = device.networks.view();
    let node = view.exit_node()?;
    let routers = exit_dns_routers(&node, pinned);
    Some(Box::pin(async move {
        if routers.is_empty() {
            return None;
        }
        node.dns_query_via_routers(&routers, query).await.ok()
    }))
}

fn exit_dns_routers(node: &CoreNode, pinned: Option<ProtoNodeId>) -> Vec<ProtoNodeId> {
    let Some(map) = node.netmap() else {
        return Vec::new();
    };
    let routes = map.self_node.routes_out.as_deref().unwrap_or_default();
    if let Some(pinned) = pinned {
        let approved = routes.iter().any(|route| {
            latchet_proto::routes::is_exit_route(&route.targets)
                && (route.via == pinned || route.standby.contains(&pinned))
        });
        return if approved { vec![pinned] } else { Vec::new() };
    }
    let mut routers = Vec::new();
    for route in routes {
        if !latchet_proto::routes::is_exit_route(&route.targets) {
            continue;
        }
        if !routers.contains(&route.via) {
            routers.push(route.via);
        }
        for &standby in &route.standby {
            if !routers.contains(&standby) {
                routers.push(standby);
            }
        }
    }
    routers
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlowDecision {
    Node(String),
    MappedCustom(String),
    /// Hostname route with no exit chosen: keep main's `*_via` dial calls.
    MappedRouteAuto(ProtoNodeId, String),
    /// Hostname route while an exit is chosen: dial only the hostname route's
    /// own routers so default-route standbys are never added.
    MappedRoute(Vec<ProtoNodeId>, String),
    Outside(OutsideRoute),
}

impl FlowDecision {
    fn is_exit(&self) -> bool {
        matches!(self, Self::Outside(OutsideRoute::Exit(_)))
    }
}

fn route_matches_hostname(route: &RouteOut, host: &str, kind: FlowKind) -> bool {
    let port_allowed = match kind {
        FlowKind::Tcp(port) => route.admits(Proto::Tcp, port),
        FlowKind::Udp(port) => route.admits(Proto::Udp, port),
        FlowKind::Icmp => route.admits_icmp(),
    };
    port_allowed
        && route.targets.iter().any(|target| match target {
            RouteTarget::Host(pattern) => pattern.matches(host),
            RouteTarget::Ip(_) | RouteTarget::Cidr(_) => false,
        })
}

fn hostname_route_routers(
    routes: &[RouteOut],
    host: &str,
    kind: FlowKind,
) -> Option<Vec<ProtoNodeId>> {
    match kind {
        FlowKind::Tcp(port) | FlowKind::Udp(port) => {
            let proto = match kind {
                FlowKind::Tcp(_) => Proto::Tcp,
                FlowKind::Udp(_) => Proto::Udp,
                FlowKind::Icmp => unreachable!(),
            };
            let primary = route_for_hostname(routes, host, proto, port)?.via;
            let mut routers = Vec::new();
            for route in routes
                .iter()
                .filter(|r| r.via == primary && route_matches_hostname(r, host, kind))
            {
                for router in route.routers() {
                    if !routers.contains(&router) {
                        routers.push(router);
                    }
                }
            }
            Some(routers)
        }
        FlowKind::Icmp => {
            let mut primary: Option<ProtoNodeId> = None;
            let mut routers = Vec::new();
            for route in routes
                .iter()
                .filter(|r| route_matches_hostname(r, host, kind))
            {
                if primary
                    .replace(route.via)
                    .is_some_and(|via| via != route.via)
                {
                    return None;
                }
                for router in route.routers() {
                    if !routers.contains(&router) {
                        routers.push(router);
                    }
                }
            }
            primary.map(|_| routers)
        }
    }
}

/// The one router whose routes allow ICMP to a host name. Two candidates are
/// as good as none, as on the desktop.
fn icmp_router(routes: &[RouteOut], host: &str) -> Option<ProtoNodeId> {
    let pattern = HostPattern::parse(host).ok()?;
    let mut found = None;
    for route in routes {
        if check_host_icmp_dial(routes, route.via, &pattern).is_ok()
            && found.replace(route.via).is_some_and(|via| via != route.via)
        {
            return None;
        }
    }
    found
}

/// Decides once per flow where the flow goes and whether it uses the default
/// exit route.
fn decide_flow(
    node: &Node,
    names: &Names,
    address: Ipv4Addr,
    kind: FlowKind,
    pinned: Option<ProtoNodeId>,
) -> Option<FlowDecision> {
    let destination = names.destination(address, latchet_tun::now_ms()).ok()?;
    let core = node.runtime_unstable();
    match destination {
        Destination::Node(name) => Some(FlowDecision::Node(name)),
        Destination::Mapped(name) => {
            if is_custom_name(node, &name) {
                return Some(FlowDecision::MappedCustom(name));
            }
            let routes = core.routes();
            if pinned.is_some() {
                let routers = hostname_route_routers(&routes, &name, kind)?;
                Some(FlowDecision::MappedRoute(routers, name))
            } else {
                let router = match kind {
                    FlowKind::Tcp(port) => {
                        route_for_hostname(&routes, &name, Proto::Tcp, port).map(router_of)?
                    }
                    FlowKind::Udp(port) => {
                        route_for_hostname(&routes, &name, Proto::Udp, port).map(router_of)?
                    }
                    FlowKind::Icmp => icmp_router(&routes, &name)?,
                };
                Some(FlowDecision::MappedRouteAuto(router, name))
            }
        }
        Destination::Outside => {
            let routes = core.routes();
            let map = core.netmap();
            let route = decide_outside_route(map.as_deref(), &routes, address, kind, pinned)?;
            Some(FlowDecision::Outside(route))
        }
    }
}

async fn send_ping(
    node: &Node,
    decision: FlowDecision,
    address: Ipv4Addr,
    id: u16,
    sequence: u16,
    payload: Vec<u8>,
) -> Option<latchet_core::sys::IcmpEchoOutcome> {
    let core = node.runtime_unstable();
    match decision {
        FlowDecision::MappedRouteAuto(router, name) => core
            .icmp_echo_via(router, &name, id, sequence, payload)
            .await
            .ok(),
        FlowDecision::MappedRoute(routers, name) => core
            .icmp_echo_via_routers(&routers, &name, id, sequence, payload)
            .await
            .ok(),
        FlowDecision::Outside(route) => {
            let target = address.to_string();
            core.icmp_echo_via_routers(route.routers(), &target, id, sequence, payload)
                .await
                .ok()
        }
        FlowDecision::Node(_) | FlowDecision::MappedCustom(_) => None,
    }
}

/// Answers one deferred echo request when the target, reached through its
/// router, answered.
async fn serve_ping(
    address: Ipv4Addr,
    request: Vec<u8>,
    node: &Node,
    names: &Names,
    updates: &mpsc::Sender<StackUpdate>,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let pinned = *exit_watch.borrow();
    let Some(decision) = decide_flow(node, names, address, FlowKind::Icmp, pinned) else {
        return;
    };
    match decision {
        // A custom name stands for a node of this network, not a routed target.
        FlowDecision::MappedCustom(_) => {
            let _ = updates
                .send(StackUpdate::IcmpReply {
                    request,
                    answered: true,
                })
                .await;
            return;
        }
        FlowDecision::Node(_) => return,
        _ => {}
    }
    let Some((id, sequence, payload)) = echo_request(&request) else {
        return;
    };
    let is_exit = decision.is_exit();
    let echo = send_ping(node, decision, address, id, sequence, payload.to_vec());
    let outcome = tokio::select! {
        biased;
        _ = exit_watch.changed(), if is_exit => None,
        result = tokio::time::timeout(PING_TIMEOUT, echo) => result.ok().flatten(),
    };
    if let Some(outcome) = outcome {
        if let Some(reply) = echo_reply_with_payload(&request, &outcome.payload) {
            let _ = updates.send(StackUpdate::Packet(reply)).await;
        }
    }
}

/// Keeps the answerer's names current as network maps arrive.
async fn watch_netmaps(device: Arc<Device>) {
    let mut applied = device.networks.applied();
    let mut pace = Pace::default();
    loop {
        applied.mark_unchanged();
        pace.run(|| device.refresh(false));
        pace.wait().await;
        if applied.changed().await.is_err() {
            return;
        }
    }
}

/// The router a route names, as a dial target.
fn router_of(route: &latchet_proto::routes::RouteOut) -> ProtoNodeId {
    route.via
}

/// True when the network's custom names cover the name: such a name picks its
/// target when the connection is made.
fn is_custom_name(node: &Node, name: &str) -> bool {
    node.runtime_unstable().netmap().is_some_and(|map| {
        map.names
            .as_deref()
            .is_some_and(|names| latchet_proto::names::lookup_name(names, name).is_some())
    })
}

/// Opens the network stream behind one terminated TCP connection.
async fn dial(
    node: &Node,
    decision: FlowDecision,
    address: Ipv4Addr,
    port: u16,
) -> Result<CoreTcpStream, ErrorObject> {
    let core = node.runtime_unstable();
    match decision {
        FlowDecision::Node(name) | FlowDecision::MappedCustom(name) => {
            core.dial_tcp_target(&CoreTarget::from(name.as_str()), port)
                .await
        }
        FlowDecision::MappedRouteAuto(router, name) => core.dial_tcp_via(router, &name, port).await,
        FlowDecision::MappedRoute(routers, name) => {
            core.dial_tcp_via_routers(&routers, &name, port).await
        }
        FlowDecision::Outside(route) => {
            let ip = address.to_string();
            core.dial_tcp_via_routers(route.routers(), &ip, port).await
        }
    }
}

/// Opens the network association behind one UDP flow, with the same routing
/// rule as [dial].
async fn dial_udp(
    node: &Node,
    decision: FlowDecision,
    address: Ipv4Addr,
    port: u16,
) -> Result<CoreUdpSocket, ErrorObject> {
    let core = node.runtime_unstable();
    match decision {
        FlowDecision::Node(name) | FlowDecision::MappedCustom(name) => {
            core.dial_udp_target(&CoreTarget::from(name.as_str()), port)
                .await
        }
        FlowDecision::MappedRouteAuto(router, name) => core.dial_udp_via(router, &name, port).await,
        FlowDecision::MappedRoute(routers, name) => {
            core.dial_udp_via_routers(&routers, &name, port).await
        }
        FlowDecision::Outside(route) => {
            let ip = address.to_string();
            core.dial_udp_via_routers(route.routers(), &ip, port).await
        }
    }
}

async fn bridge_tcp(
    mut flow: TcpFlow,
    stream: CoreTcpStream,
    is_exit: bool,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let mut stream = stream.reset_unless_finished();
    if is_exit {
        tokio::select! {
            biased;
            _ = exit_watch.changed() => flow.abort(),
            _ = flow.bridge(&mut stream) => {}
        }
    } else {
        let _ = flow.bridge(&mut stream).await;
    }
}

/// Serves one terminated TCP connection by copying it to a network stream.
async fn serve_tcp(
    flow: TcpFlow,
    node: Arc<Node>,
    names: Names,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let remote = flow.remote_addr();
    if let std::net::IpAddr::V6(peer) = remote.ip() {
        match node
            .runtime_unstable()
            .dial_tcp_to_v6(peer, remote.port())
            .await
        {
            Ok(stream) => {
                bridge_tcp(flow, stream, false, exit_watch).await;
            }
            Err(_error) => {
                flow.abort();
            }
        }
        return;
    }
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        flow.abort();
        return;
    };
    let pinned = *exit_watch.borrow();
    let Some(decision) = decide_flow(&node, &names, peer, FlowKind::Tcp(remote.port()), pinned)
    else {
        flow.abort();
        return;
    };
    let is_exit = decision.is_exit();
    let dialed = tokio::select! {
        biased;
        _ = exit_watch.changed(), if is_exit => None,
        result = dial(&node, decision, peer, remote.port()) => Some(result),
    };
    match dialed {
        Some(Ok(stream)) => {
            bridge_tcp(flow, stream, is_exit, exit_watch).await;
        }
        Some(Err(_)) | None => {
            flow.abort();
        }
    }
}

async fn bridge_udp(
    mut flow: UdpFlow,
    socket: CoreUdpSocket,
    is_exit: bool,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    loop {
        tokio::select! {
            biased;
            _ = exit_watch.changed(), if is_exit => {
                break;
            }
            datagram = flow.recv() => match datagram {
                Some(payload) => {
                    if socket.send(&payload).is_err() {
                        break;
                    }
                }
                None => break,
            },
            reply = socket.recv() => match reply {
                Some(payload) => {
                    if flow.send(payload).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }
    socket.close();
}

/// Serves one UDP flow by pumping it through one network association.
async fn serve_udp(
    flow: UdpFlow,
    node: Arc<Node>,
    names: Names,
    mut exit_watch: watch::Receiver<Option<ProtoNodeId>>,
) {
    let remote = flow.remote_addr();
    if let std::net::IpAddr::V6(peer) = remote.ip() {
        if let Ok(socket) = node
            .runtime_unstable()
            .dial_udp_to_v6(peer, remote.port())
            .await
        {
            bridge_udp(flow, socket, false, exit_watch).await;
        }
        return;
    }
    let std::net::IpAddr::V4(peer) = remote.ip() else {
        return;
    };
    let pinned = *exit_watch.borrow();
    let Some(decision) = decide_flow(&node, &names, peer, FlowKind::Udp(remote.port()), pinned)
    else {
        return;
    };
    let is_exit = decision.is_exit();
    let socket = tokio::select! {
        biased;
        _ = exit_watch.changed(), if is_exit => return,
        result = dial_udp(&node, decision, peer, remote.port()) => match result {
            Ok(socket) => socket,
            Err(_) => return,
        },
    };
    bridge_udp(flow, socket, is_exit, exit_watch).await;
}

#[cfg(test)]
#[path = "tests/packet_support.rs"]
mod test_support;

#[cfg(test)]
#[path = "tests/packet.rs"]
mod tests;
